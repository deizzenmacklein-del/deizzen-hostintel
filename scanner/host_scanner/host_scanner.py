"""Host scanner engine."""
import asyncio
import inspect
import ipaddress
import ssl
import socket
import threading
import time
import re
from datetime import datetime, timezone
from urllib.parse import urlparse, urljoin
from config.settings import Config
from intelligence.dns.dns_intel import dns_full, resolve_ptr
from intelligence.ip_intelligence.ip_intel import ip_lookup_basic, rdap_lookup, classify_ip
from intelligence.cdn_detection.cdn import detect_cdn, detect_server_tech
from intelligence.redirect_intel.redirect_intel import (
    build_redirect_intel,
    count_redirects,
    primary_redirect,
    sanitize_url,
)
from intelligence.realtime import (
    assess_freshness,
    classify_dns_state,
    domain_registration,
    format_realtime_lines,
    summarize_providers,
    validate_target,
)
from security.ssrf import is_private_ip
from database.db import get_db, now_iso
from bot.services.cancel_service import is_scan_cancelled_async


SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "x-xss-protection",
]


def normalize_target(target):
    target = target.strip()
    if not target:
        return None
    if "://" not in target:
        if "/" in target:
            hostpart = target.split("/")[0]
        else:
            hostpart = target
        try:
            import ipaddress
            ipaddress.ip_address(hostpart)
            return "http://" + target, hostpart, None
        except ValueError:
            pass
        return "https://" + target, hostpart, None
    parsed = urlparse(target)
    host = parsed.hostname
    return target, host, parsed


def _now():
    return datetime.now(timezone.utc).isoformat()


def _is_ip_literal(host):
    try:
        ipaddress.ip_address(str(host or "").strip("[]"))
        return True
    except ValueError:
        return False


def _status_text(code):
    """A real HTTP status with its reason phrase, or a clear placeholder."""
    if code is None:
        return "no response"
    try:
        number = int(code)
    except (TypeError, ValueError):
        return str(code)
    from http import HTTPStatus
    try:
        return f"{number} {HTTPStatus(number).phrase}"
    except ValueError:
        return str(number)


def _cert_remaining_days(not_after):
    if not not_after:
        return None
    try:
        expires = ssl.cert_time_to_seconds(not_after)
        return int((expires - time.time()) // 86400)
    except Exception:
        return None


def _classify_ip(ip):
    return classify_ip(ip)


def _measure_connection(host, port, scheme):
    """Best-effort granular timing probe. Returns dict of ms values."""
    timings = {
        "dns_ms": None, "tcp_ms": None, "tls_ms": None, "error": None,
        "tls_version": None, "cipher": None, "certificate_status": None,
        "cert_not_before": None, "cert_not_after": None,
        "cert_issuer": None, "cert_subject": None, "cert_san": [],
        "cert_remaining_days": None,
    }
    try:
        t0 = time.time()
        infos = socket.getaddrinfo(host, port)
        timings["dns_ms"] = int((time.time() - t0) * 1000)
        ip = infos[0][4][0]
        t1 = time.time()
        sock = socket.create_connection((ip, port), timeout=Config.CONN_TIMEOUT)
        timings["tcp_ms"] = int((time.time() - t1) * 1000)
        if scheme == "https":
            t2 = time.time()
            ctx = ssl.create_default_context()  # verify cert + hostname
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            timings["tls_ms"] = int((time.time() - t2) * 1000)
            # The verified handshake already proves the certificate.  Keep the
            # real protocol and certificate facts instead of discarding them.
            try:
                timings["tls_version"] = ssock.version()
                try:
                    cipher = ssock.cipher()
                    timings["cipher"] = cipher[0] if cipher else None
                except Exception:
                    pass
                cert = ssock.getpeercert() or {}
                if cert:
                    timings["certificate_status"] = "CERTIFICATE VALID"
                    timings["cert_not_before"] = cert.get("notBefore")
                    timings["cert_not_after"] = cert.get("notAfter")
                    timings["cert_remaining_days"] = _cert_remaining_days(cert.get("notAfter"))
                    issuer = []
                    for rdn in cert.get("issuer") or ():
                        for key, value in rdn:
                            if key in ("organizationName", "commonName"):
                                issuer.append(value)
                    if issuer:
                        timings["cert_issuer"] = ", ".join(issuer)
                    subject = []
                    for rdn in cert.get("subject") or ():
                        for key, value in rdn:
                            if key == "commonName":
                                subject.append(value)
                    if subject:
                        timings["cert_subject"] = ", ".join(subject)
                    sans = [
                        str(value) for key, value in (cert.get("subjectAltName") or ())
                        if key == "DNS" and value
                    ]
                    timings["cert_san"] = sans
            except Exception:
                pass
            try:
                ssock.close()
            except Exception:
                pass
        else:
            try:
                sock.close()
            except Exception:
                pass
    except Exception as e:
        timings["error"] = str(e)
    return timings


async def scan_host(target, mode="auto", options=None, job_id=None, progress=None):
    """Perform a full host scan with fresh direct checks.

    The registry is not consulted and a cached result is never returned as a
    new scan.  Every section records its own observation time.

    When ``job_id`` is provided, the scan cooperatively checks the job's cancel
    flag between stages and stops as cancelled when it is set.  This keeps the
    Telegram cancel button hooked into real work cancellation rather than only
    editing the message.
    """
    started_at = _now()
    result = {
        "target": target,
        "timestamp": started_at,
        "started_at": started_at,
        "data_class": "LIVE RESULT",
        "scan_mode": "FRESH DIRECT CHECKS",
        "errors": [],
        "status": "SUCCESS",
        "coverage": {},
    }
    options = options or {}

    async def _emit(percent, stage):
        """Report a stage that really finished.  Progress never breaks a scan."""
        if progress is None:
            return
        try:
            await progress(percent, stage)
        except Exception:
            pass

    db = None
    if job_id is not None:
        try:
            db = await get_db()
        except Exception:
            db = None
        if db is not None and await is_scan_cancelled_async(db, job_id):
            result["status"] = "CANCELLED"
            result["errors"].append("scan cancelled before work started")
            result["completed_at"] = _now()
            result["freshness"] = assess_freshness(result)
            return result
    ok, validated_host, target_error = validate_target(target)
    if not ok:
        result["status"] = "ERROR"
        result["errors"].append(f"Invalid target: {target_error}")
        result["coverage"]["dns"] = "NOT TESTED"
        result["completed_at"] = _now()
        result["freshness"] = assess_freshness(result)
        return result
    url, host, parsed = normalize_target(target)
    result["host"] = host or validated_host
    await _emit(8, "Target validated")

    # DNS, domain registration and the HTTP probe are independent live
    # lookups.  They run together, so a slow RDAP endpoint or a slow web
    # server does not add its full time to the scan.  No check is skipped and
    # every result keeps its own observation time.
    cancel_event = threading.Event()
    want_dns = mode in ("auto",) or bool(options and options.get("dns"))
    dns_task = None
    if want_dns:
        dns_task = asyncio.ensure_future(_dns_lookup(host, cancel_event))
    registration_task = (
        asyncio.ensure_future(_registration_lookup(host)) if host else None
    )
    http_task = asyncio.ensure_future(_http_lookup(host, target, url))
    want_subdomains = bool(options.get("subdomains")) and bool(host) and not _is_ip_literal(host)
    subdomain_task = (
        asyncio.ensure_future(_subdomain_lookup(host)) if want_subdomains else None
    )
    # The ISP Ledger candidate is mandated for every .com target, so it is
    # checked even when the wider subdomain discovery is off.
    isp_candidate = _isp_ledger_candidate(host) if host and not _is_ip_literal(host) else None
    isp_task = (
        asyncio.ensure_future(_isp_ledger_lookup(isp_candidate)) if isp_candidate else None
    )
    pending = [
        t for t in (dns_task, registration_task, http_task, subdomain_task, isp_task)
        if t is not None
    ]
    stage_map = {
        dns_task: (28, "DNS records complete"),
        registration_task: (34, "domain registration complete"),
        http_task: (52, "HTTP and HTTPS probes complete"),
        subdomain_task: (66, "subdomain verification complete"),
        isp_task: (64, "priority candidate checked"),
    }
    try:
        remaining = set(pending)
        while remaining:
            finished, remaining = await asyncio.wait(
                remaining, return_when=asyncio.FIRST_COMPLETED
            )
            for task in finished:
                percent, stage = stage_map[task]
                await _emit(percent, stage)
    except asyncio.CancelledError:
        # The DNS worker thread cannot be killed.  It stops between bounded
        # DNS queries, and the caller stops waiting immediately.
        cancel_event.set()
        for task in pending:
            task.cancel()
        result["status"] = "CANCELLED"
        result["errors"].append("DNS work cancelled")
        result["completed_at"] = _now()
        result["freshness"] = assess_freshness(result)
        raise
    dns_result = dns_task.result() if dns_task is not None else None
    registration = registration_task.result() if registration_task is not None else None
    http_result = http_task.result()
    subdomains = subdomain_task.result() if subdomain_task is not None else None
    isp_ledger = isp_task.result() if isp_task is not None else None
    result["subdomains"] = subdomains
    if isp_ledger is not None:
        result["isp_ledger"] = isp_ledger
    if isinstance(subdomains, dict) and subdomains.get("error"):
        result["errors"].append(f"Subdomains: {subdomains['error']}")
    if isinstance(dns_result, dict) and dns_result.get("error"):
        result["errors"].append(f"DNS: {dns_result['error']}")
    result["dns"] = dns_result
    result["coverage"]["dns"] = "COMPLETED" if dns_result and not dns_result.get("error") else "PARTIALLY COMPLETED"
    result["registration"] = registration
    if job_id is not None and db is not None and await is_scan_cancelled_async(db, job_id):
        result["status"] = "CANCELLED"
        result["errors"].append("scan cancelled during lookup stage")
        result["completed_at"] = _now()
        result["freshness"] = assess_freshness(result)
        return result
    result["coverage"]["registration"] = (
        registration.get("status") if registration else "NOT TESTED"
    )

    # DNSSEC result (separate status; records alone never prove validation).
    dnssec = (dns_result or {}).get("dnssec") if isinstance(dns_result, dict) else None
    if _is_ip_literal(host):
        dnssec = {
            "status": "NOT APPLICABLE",
            "reason": "DNSSEC validates domain names, not IP addresses",
            "validation_source": "NOT APPLICABLE",
            "confidence": "NOT APPLICABLE",
        }
        if isinstance(dns_result, dict):
            dns_result["dnssec"] = dnssec
    result["dnssec"] = dnssec
    if dnssec and dnssec.get("status") == "NOT APPLICABLE":
        result["coverage"]["dnssec"] = "NOT APPLICABLE"
    elif dnssec:
        result["coverage"]["dnssec"] = (
            "COMPLETED" if dnssec.get("status") and dnssec.get("status") != "DNSSEC INDETERMINATE"
            else "PARTIALLY COMPLETED"
        )
    else:
        result["coverage"]["dnssec"] = "NOT TESTED"

    # Determine IP
    ip = None
    if dns_result and isinstance(dns_result, dict):
        if dns_result.get("A", {}).get("values"):
            ip = dns_result["A"]["values"][0]
        elif dns_result.get("AAAA", {}).get("values"):
            ip = dns_result["AAAA"]["values"][0]
    if not ip:
        try:
            ip = await asyncio.to_thread(socket.gethostbyname, host)
        except Exception:
            pass
    result["ip"] = ip

    # Real reverse DNS (PTR) for the address that was just observed.  The DNS
    # stage already runs a PTR lookup for every A and AAAA address, so reuse
    # that answer.  A direct lookup runs only when DNS was not part of this
    # scan.  A missing record is reported as such; it is never fabricated.
    result["reverse_dns"] = None
    result["reverse_dns_error"] = None
    if ip:
        ptr_name, ptr_error = _ptr_from_dns(dns_result, ip)
        if dns_result is None or ptr_error == "DNS lookup failed":
            try:
                ptr_values, ptr_error = await asyncio.to_thread(resolve_ptr, ip)
            except Exception as e:
                ptr_values, ptr_error = [], str(e)
            ptr_name = next((str(v) for v in (ptr_values or []) if str(v).strip()), None)
        # Store the real name only.  A missing record stays empty in data and
        # becomes "No PTR record found" at display time.
        result["reverse_dns"] = ptr_name
        result["reverse_dns_error"] = None if ptr_name else (ptr_error or "NO_PTR_RECORD")

    # SSRF check
    if ip and is_private_ip(ip):
        result["errors"].append("Private/blocked IP - scan aborted for safety")
        result["status"] = "ERROR"
        result["coverage"]["ip_intelligence"] = "NOT APPLICABLE"
        result["dns_state"] = classify_dns_state(
            result.get("dns"), None, registration, None, hostname=host
        )
        result["completed_at"] = _now()
        result["freshness"] = assess_freshness(result)
        return result

    # HTTP/HTTPS analysis was collected with the DNS and registration lookups.
    result["http"] = http_result
    if isinstance(http_result, dict):
        for key in (
            "tls_version", "certificate_status", "cert_issuer", "cert_not_after",
            "cert_not_before", "cert_subject", "cert_san", "cert_remaining_days",
            "cipher",
        ):
            if http_result.get(key):
                result[key] = http_result[key]
        # The TLS handshake used this hostname as SNI.  An IP literal sends no
        # SNI, so it is never invented for one.
        if host and not _is_ip_literal(host) and (
            http_result.get("https_status") is not None
            or http_result.get("tls_version")
        ):
            result["sni"] = host
    result["coverage"]["http"] = "COMPLETED" if http_result and not (http_result.get("errors")) else "PARTIALLY COMPLETED"
    if subdomains is not None:
        result["coverage"]["subdomains"] = (
            "PARTIALLY COMPLETED" if subdomains.get("error") else "COMPLETED"
        )
    else:
        result["coverage"]["subdomains"] = "NOT TESTED"
    if job_id is not None and db is not None and await is_scan_cancelled_async(db, job_id):
        result["status"] = "CANCELLED"
        result["errors"].append("scan cancelled during HTTP stage")
        result["completed_at"] = _now()
        result["freshness"] = assess_freshness(result)
        return result

    # IP intelligence: the geolocation lookup and the RDAP lookup are
    # independent, so they run at the same time.
    ip_intel = None
    if ip:
        try:
            ip_intel, rdap = await asyncio.gather(
                ip_lookup_basic(ip), rdap_lookup(ip)
            )
            ip_intel["rdap"] = rdap
            ip_intel["classification"] = _classify_ip(ip)
            ip_intel["reverse_dns"] = result.get("reverse_dns")
            ip_intel["reverse_dns_error"] = result.get("reverse_dns_error")
        except Exception as e:
            ip_intel = {"error": str(e)}
            result["errors"].append(f"IP intel: {e}")
    result["ip_intel"] = ip_intel
    result["coverage"]["ip_intelligence"] = "COMPLETED" if ip_intel and not ip_intel.get("error") else "PARTIALLY COMPLETED"
    await _emit(58, "reverse DNS and IP intelligence complete")

    # Server tech
    headers = {}
    body_snippet = None
    if http_result:
        headers = http_result.get("headers") or {}
        body_snippet = http_result.get("body_snippet")
        server = http_result.get("server_header")
        result["server_tech"] = detect_server_tech(headers, body_snippet)
        result["cdn"] = detect_cdn(headers, server, ip_intel)
    else:
        result["server_tech"] = {"technologies": [], "classification": "UNKNOWN"}
        result["cdn"] = {"classification": "NOT DETECTED", "provider": None, "evidence": []}

    # OS indicator heuristic (only if server header implies)
    os_indicator = None
    sh = (headers.get("server") or "").lower() if headers else ""
    if "ubuntu" in sh:
        os_indicator = "Ubuntu (inferred from header)"
    elif "debian" in sh:
        os_indicator = "Debian (inferred from header)"
    result["os_indicator"] = os_indicator

    result["coverage"]["technology"] = "COMPLETED" if result["server_tech"].get("technologies") else "PARTIALLY COMPLETED"
    result["coverage"]["cdn"] = "COMPLETED" if result["cdn"].get("provider") else "PARTIALLY COMPLETED"
    result["coverage"]["tls"] = "COMPLETED" if result.get("tls_version") else "NOT TESTED"
    await _emit(70, "technology and CDN detection complete")

    # Controlled port/service identification (only when asked).
    result["ports"] = None
    if options and options.get("ports"):
        try:
            from scanner.port_scanner.port_scanner import scan_ports
            wanted = options.get("ports")
            # Automatic host scans check the three ports users ask about most;
            # an explicit list is still confined to the configured allowlist.
            if isinstance(wanted, (list, tuple, set)):
                ports_to_test = [int(p) for p in wanted]
            else:
                ports_to_test = [80, 443, 22]
            result["ports"] = await scan_ports(host, ports=ports_to_test)
            errors = [
                p for p in (result["ports"] or [])
                if isinstance(p, dict) and p.get("error") == "port not in allowlist"
            ]
            result["coverage"]["ports"] = (
                "PARTIALLY COMPLETED" if errors else "COMPLETED"
            )
        except Exception as e:
            result["ports"] = {"error": str(e)[:200]}
            result["coverage"]["ports"] = "FAILED"
        await _emit(90, "port and service checks complete")
        if job_id is not None and db is not None and await is_scan_cancelled_async(db, job_id):
            result["status"] = "CANCELLED"
            result["errors"].append("scan cancelled during port stage")
            result["completed_at"] = _now()
            result["freshness"] = assess_freshness(result)
            return result
    else:
        result["coverage"]["ports"] = "NOT TESTED (allowlisted, on request)"
    result["coverage"]["performance"] = "COMPLETED" if http_result and http_result.get("response_time_ms") is not None else "PARTIALLY COMPLETED"
    result["providers"] = None
    result["provider_summary"] = None
    if options and options.get("providers"):
        try:
            from intelligence.providers.provider_intel import provider_intel_bundle
            result["providers"] = await provider_intel_bundle(host, ip)
            result["provider_summary"] = summarize_providers(result["providers"])
        except Exception as e:
            result["providers"] = {"error": str(e)}

    # One honest DNS / reachability state for this live observation.
    result["dns_state"] = classify_dns_state(
        result.get("dns"), result.get("http"), registration, result.get("ports"),
        hostname=host,
    )
    result["coverage"]["dns_state"] = result["dns_state"]["state"]
    if (
        result.get("status") == "SUCCESS"
        and not (result["dns_state"].get("flags") or {}).get("application_responding")
    ):
        # DNS evidence exists, but no application answered.  This is not a
        # complete live picture, so the overall status is PARTIAL.
        result["status"] = "PARTIAL"
    result["completed_at"] = _now()
    result["freshness"] = assess_freshness(result)
    await _emit(100, "all stages complete")
    return result


SUBDOMAIN_LABELS = [
    "www", "mail", "api", "dev", "staging", "admin", "blog", "shop", "app", "cdn",
]

# A mandated priority check may not hold a scan open; an unfinished check is
# reported as unverified and never produces an alert.
ISP_LEDGER_VERIFY_TIMEOUT = 20


async def _probe_subdomain(host):
    """True only when a candidate answers on HTTPS or HTTP."""
    from security.ssrf import pinned_fetch
    for scheme in ("https", "http"):
        try:
            response, _, error = await pinned_fetch(
                f"{scheme}://{host}",
                timeout=min(Config.CONN_TIMEOUT, 5),
                max_redirects=3,
            )
            if response is not None and not error:
                return True
        except asyncio.CancelledError:
            raise
        except Exception:
            continue
    return False


async def _subdomain_lookup(host):
    """Bounded subdomain discovery that never fails the host scan."""
    from discovery.subdomain_discovery.subdomain_discovery import (
        discover_working_subdomains,
    )
    try:
        return await asyncio.wait_for(
            discover_working_subdomains(
                host, labels=SUBDOMAIN_LABELS, probe=_probe_subdomain,
            ),
            timeout=30,
        )
    except asyncio.TimeoutError:
        return {
            "domain": host,
            "candidates": [],
            "error": "subdomain verification timed out",
        }
    except asyncio.CancelledError:
        raise
    except Exception as e:
        return {"domain": host, "candidates": [], "error": str(e)[:160]}


def _isp_ledger_candidate(host):
    """The special .com candidate, resolved without ever breaking a scan."""
    try:
        from discovery.subdomain_discovery.subdomain_discovery import (
            isp_ledger_candidate,
        )
        return isp_ledger_candidate(host)
    except Exception:
        return None


async def _isp_ledger_lookup(candidate):
    """Verify the mandated ISP Ledger candidate; never fails the host scan."""
    from discovery.subdomain_discovery.subdomain_discovery import (
        verify_special_candidate,
    )
    try:
        return await asyncio.wait_for(
            verify_special_candidate(
                candidate, timeout=min(Config.CONN_TIMEOUT, 5),
            ),
            timeout=ISP_LEDGER_VERIFY_TIMEOUT,
        )
    except asyncio.TimeoutError:
        return {
            "host": candidate,
            "verified": False,
            "reason": "verification timed out",
        }
    except asyncio.CancelledError:
        raise
    except Exception as e:
        return {
            "host": candidate,
            "verified": False,
            "reason": str(e)[:160],
        }


async def _dns_lookup(host, cancel_event):
    """Run the blocking DNS collector in a worker thread."""
    try:
        if _dns_accepts_cancel():
            return await asyncio.to_thread(
                dns_full, host, cancel_check=cancel_event.is_set
            )
        return await asyncio.to_thread(dns_full, host)
    except asyncio.CancelledError:
        raise
    except Exception as e:
        return {"error": str(e), "observed_at": _now()}


async def _registration_lookup(host):
    """RDAP registration lookup that never stops the scan on its own error."""
    try:
        return await domain_registration(host)
    except asyncio.CancelledError:
        raise
    except Exception as e:
        return {
            "status": "LOOKUP FAILED",
            "source": "RDAP (rdap.org)",
            "error": str(e)[:160],
            "observed_at": _now(),
        }


async def _http_lookup(host, target, url):
    """HTTP probe with its own error record."""
    try:
        return await http_analyze(host, target, url)
    except asyncio.CancelledError:
        raise
    except Exception as e:
        return {
            "errors": [f"request failed: {str(e)[:160]}"],
            "observed_at": _now(),
        }


def _ptr_from_dns(dns_result, ip):
    """The PTR name for one address from the DNS stage result."""
    if not isinstance(dns_result, dict):
        return None, "DNS lookup failed"
    ptr = dns_result.get("PTR") or {}
    if not ptr and dns_result.get("error"):
        return None, "DNS lookup failed"
    for row in ptr.get("values") or []:
        if not isinstance(row, dict) or str(row.get("ip")) != str(ip):
            continue
        names = [str(v) for v in (row.get("values") or []) if str(v).strip()]
        if names:
            return names[0], None
        return None, row.get("error") or "NO_PTR_RECORD"
    return None, ptr.get("error") or "NO_PTR_RECORD"


def _dns_accepts_cancel():
    try:
        return "cancel_check" in inspect.signature(dns_full).parameters
    except Exception:
        return False


def _has_reputation_keys():
    from config.settings import Config
    return any([Config.IPINFO_TOKEN, Config.ABUSEIPDB_KEY, Config.SHODAN_KEY, Config.VIRUSTOTAL_KEY, Config.SECURITYTRAILS_KEY])


async def http_analyze(host, original_target, normalized_url, parsed=None):
    """HTTP/HTTPS analysis with redirect tracking, timings, cookies, security headers."""
    result = {
        "http_status": None,
        "https_status": None,
        "final_url": None,
        "redirect": None,
        "redirects": {},
        "redirect_chain": [],
        "redirect_statuses": [],
        "headers": {},
        "content_type": None,
        "content_length": None,
        "response_time_ms": None,
        "server_header": None,
        "cookies": [],
        "security_headers": {"present": [], "missing": []},
        "compression": None,
        "cache_headers": {},
        "supported_methods": [],
        "http_to_https_redirect": False,
        "page_title": None,
        "canonical": None,
        "protocol_version": None,
        "timings": {},
        "body_snippet": None,
        "observed_at": None,
        "errors": [],
    }
    parsed = parsed or urlparse(original_target if "://" in (original_target or "") else "")
    path = parsed.path if (parsed and parsed.path) else ""
    if not path:
        path = ""

    from security.ssrf import pinned_fetch
    schemes_data = {}

    async def _fetch_scheme(scheme):
        """Fetch one scheme, keeping its real hop trace and its own error."""
        start_url = f"{scheme}://{host}{path}"
        trace = []
        try:
            start = time.time()
            r, chain, err = await pinned_fetch(
                start_url, timeout=Config.RESP_TIMEOUT,
                max_redirects=Config.MAX_REDIRECTS, trace=trace,
            )
            elapsed = int((time.time() - start) * 1000)
            if err:
                return {
                    "error": f"{scheme}: {err}",
                    "failure": err,
                    "trace": trace,
                    "chain": chain or [start_url],
                    "final_url": (chain or [start_url])[-1],
                    "status": None,
                }
            return {
                "status": r.status_code,
                "final_url": str(r.url),
                "chain": chain,
                "trace": trace,
                "headers": dict(r.headers),
                "content_type": r.headers.get("content-type"),
                "content_length": r.headers.get("content-length"),
                "elapsed": elapsed,
                "server": r.headers.get("server"),
                "text": r.text[:20000] if (r.headers.get("content-type", "").startswith("text")) else "",
                "error": None,
                "failure": None,
            }
        except asyncio.CancelledError:
            raise
        except Exception as e:
            return {
                "error": f"{scheme}: {str(e)[:120]}",
                "failure": str(e)[:120],
                "trace": trace,
                "chain": [start_url],
                "final_url": start_url,
                "status": None,
            }

    # HTTPS and HTTP are separate endpoints.  Probe both at the same time
    # instead of waiting for one to finish before the other starts.
    fetched = await asyncio.gather(_fetch_scheme("https"), _fetch_scheme("http"))
    redirect_evidence = {}
    for scheme, data in zip(("https", "http"), fetched):
        start_url = f"{scheme}://{host}{path}"
        redirect_evidence[scheme] = build_redirect_intel(
            start_url,
            trace=data.get("trace"),
            final_url=data.get("final_url"),
            final_status=data.get("status"),
            error=data.get("failure"),
        )
        if data.get("error"):
            result["errors"].append(data["error"])
            continue
        schemes_data[scheme] = data
        if scheme == "https":
            result["https_status"] = data["status"]
        else:
            result["http_status"] = data["status"]
        if result["final_url"] is None:
            result["final_url"] = data["final_url"]
        if not result["headers"]:
            result["headers"] = data["headers"]
        if result["content_type"] is None:
            result["content_type"] = data["content_type"]
        if result["content_length"] is None:
            result["content_length"] = data["content_length"]
        if result["response_time_ms"] is None:
            result["response_time_ms"] = data["elapsed"]
        if result["server_header"] is None:
            result["server_header"] = data["server"]

    result["redirects"] = redirect_evidence
    result["redirect"] = primary_redirect(
        redirect_evidence.get("http"), redirect_evidence.get("https"),
    )
    primary_intel = result["redirect"] or {}
    # The chain fields describe the same chain the report presents.
    if primary_intel:
        result["redirect_chain"] = [
            hop.get("url") for hop in primary_intel.get("hops") or []
            if hop.get("url")
        ]
        result["redirect_statuses"] = [
            hop.get("status") for hop in primary_intel.get("hops") or []
            if hop.get("status") is not None
        ]

    # http->https redirect detection comes from the real HTTP hop trace.
    http_data = schemes_data.get("http")
    https_data = schemes_data.get("https")
    http_intel = redirect_evidence.get("http") or {}
    if http_intel.get("redirected") and str(http_intel.get("final_url") or "").startswith("https://"):
        result["http_to_https_redirect"] = True

    # Use https headers for analysis if available else http
    primary = https_data or http_data
    if primary:
        h = {k.lower(): v for k, v in (primary.get("headers") or {}).items()}
        result["headers"] = primary.get("headers") or result["headers"]
        result["content_type"] = primary.get("content_type") or result["content_type"]
        result["content_length"] = primary.get("content_length") or result["content_length"]
        result["server_header"] = primary.get("server") or result["server_header"]
        result["response_time_ms"] = primary.get("elapsed") or result["response_time_ms"]
        result["protocol_version"] = primary.get("headers", {}).get("via")  # best-effort
        # body snippet
        text = primary.get("text") or ""
        result["body_snippet"] = text[:5000] if text else None
        # page title
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if m:
            result["page_title"] = m.group(1).strip()[:200]
        cm = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)["\']', text, re.IGNORECASE)
        if cm:
            result["canonical"] = cm.group(1)
        # compression
        result["compression"] = h.get("content-encoding")
        # cache headers
        for key in ("cache-control", "etag", "last-modified", "expires", "age", "vary"):
            if key in h:
                result["cache_headers"][key] = h[key]
        # security headers
        present = []
        missing = []
        for sh in SECURITY_HEADERS:
            if sh in h:
                present.append(sh)
            else:
                missing.append(sh)
        result["security_headers"] = {"present": present, "missing": missing}
        # cookies
        cookies = []
        # httpx cookies from response not available here; parse Set-Cookie headers
        set_cookie = h.get("set-cookie")
        if set_cookie:
            # may be combined; split carefully
            parts = [p.strip() for p in set_cookie.split(",")]
            # naive: treat each segment with '=' as a cookie start
            current = None
            for seg in parts:
                if "=" in seg and not seg.lower().startswith(("path=", "domain=", "expires=", "max-age=", "secure", "httponly", "samesite=")):
                    if current:
                        cookies.append(current)
                    current = {"name": seg.split("=", 1)[0].strip(), "raw": seg}
                    current.update({"secure": False, "httponly": False, "samesite": None, "path": None, "domain": None})
                else:
                    if current is not None:
                        low = seg.lower()
                        if low == "secure":
                            current["secure"] = True
                        elif low == "httponly":
                            current["httponly"] = True
                        elif low.startswith("samesite="):
                            current["samesite"] = seg.split("=", 1)[1]
                        elif low.startswith("path="):
                            current["path"] = seg.split("=", 1)[1]
                        elif low.startswith("domain="):
                            current["domain"] = seg.split("=", 1)[1]
                        current["raw"] = current.get("raw", "") + "; " + seg
            if current:
                cookies.append(current)
        result["cookies"] = cookies

        # OPTIONS and HEAD use the same pinned transport as GET.  Both probes
        # are independent, so they run together.
        primary_scheme = "https" if https_data else "http"

        async def _probe(method):
            try:
                resp, _, perr = await pinned_fetch(
                    f"{primary_scheme}://{host}{path}",
                    timeout=Config.CONN_TIMEOUT,
                    max_redirects=Config.MAX_REDIRECTS,
                    method=method,
                )
                return resp, perr
            except asyncio.CancelledError:
                raise
            except Exception:
                return None, "probe_failed"

        options_probe, head_probe = await asyncio.gather(
            _probe("OPTIONS"), _probe("HEAD")
        )
        ro, oerr = options_probe
        if not oerr and ro:
            allow = ro.headers.get("allow")
            if allow:
                result["supported_methods"] = [m.strip() for m in allow.split(",")]
        rh, herr = head_probe
        result["head_status"] = rh.status_code if (rh and not herr) else None

    # timings: measure connection for primary
    scheme_for_timing = "https" if https_data else "http"
    port = 443 if scheme_for_timing == "https" else 80
    try:
        t = await asyncio.to_thread(_measure_connection, host, port, scheme_for_timing)
        result["timings"] = t
        for key in (
            "tls_version", "cipher", "certificate_status", "cert_issuer",
            "cert_not_after", "cert_not_before", "cert_subject", "cert_san",
            "cert_remaining_days",
        ):
            if t.get(key):
                result[key] = t[key]
    except Exception as e:
        result["timings"] = {"error": str(e)}

    # body snippet already set; ensure server tech gets it
    result["observed_at"] = _now()
    return result


def format_host_report(scan):
    """Detailed plain-text host intelligence report.

    Values that were not observed remain ``None`` or say ``NOT TESTED``.
    Security-header presence is intentionally not part of this report.
    """
    from intelligence.ip_intelligence.ip_intel import (
        format_country, format_hosting, split_asn,
    )
    scan = scan or {}
    lines = []
    lines.append("⚡ POWERED BY DEIZZEN 001")
    lines.append("")
    lines.append("HOST INTELLIGENCE REPORT")
    lines.append(f"Target: {scan.get('target')}")
    lines.append(f"Host: {scan.get('host')}")
    lines.append(f"Timestamp: {scan.get('timestamp')}")
    lines.extend(format_realtime_lines(scan))
    lines.append("")
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    dns = scan.get("dns") or {}
    cdn = scan.get("cdn") or {}
    st = scan.get("server_tech") or {}
    asn, asn_org = split_asn(ipi.get("asn"))

    # Part 1 Executive Summary
    lines.append("🎯 PART 1: EXECUTIVE SUMMARY")
    lines.append(f"Overall status: {scan.get('status')}")
    lines.append(f"Resolved IP: {scan.get('ip')}")
    lines.append(f"HTTPS status: {http.get('https_status')}  HTTP status: {http.get('http_status')}")
    lines.append(f"Server: {http.get('server_header')}")
    provider = cdn.get("provider")
    lines.append(
        f"CDN/Proxy: {provider or 'Not detected'} ({cdn.get('classification') or 'UNKNOWN'})"
    )
    lines.append(f"Country: {format_country(ipi.get('country'))}  ISP: {ipi.get('isp')}")
    lines.append(f"ASN: {asn}")
    if asn_org and not ipi.get("org"):
        lines.append(f"ASN organisation: {asn_org}")
    lines.append(f"Hosting: {format_hosting(ipi)}")
    lines.append(f"Technologies: {st.get('technologies')}")
    registration = scan.get("registration") or {}
    if registration:
        lines.append(
            f"Registration: {registration.get('status')}  "
            f"registrar: {registration.get('registrar')}  "
            f"registered: {registration.get('registered_at')}"
        )
    if scan.get("errors"):
        lines.append("Critical warnings:")
        for error in scan.get("errors", []):
            lines.append(f"  - {error}")
    lines.append("")

    # Part 2 DNS
    lines.append("📡 PART 2: DOMAIN & DNS INTELLIGENCE")
    if _is_ip_literal(scan.get("host") or scan.get("target") or ""):
        lines.append("DNS records: NOT APPLICABLE to an IP target.")
    else:
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR"):
            record = dns.get(rtype) or {}
            if rtype == "PTR":
                lines.append(f"PTR: {record.get('values')}")
            else:
                lines.append(
                    f"{rtype}: values={record.get('values')} ttl={record.get('ttl')} "
                    f"err={record.get('error')}"
                )
    rc = dns.get("resolver_comparison")
    if rc:
        lines.append(f"Resolver comparison: consistent={rc.get('consistent')} status={rc.get('status')}")
    if dns.get("dnssec"):
        from intelligence.dns.dnssec import format_dnssec_lines
        lines.append("")
        lines.extend(format_dnssec_lines(dns["dnssec"]))
    lines.append("")

    # Part 3 IP/Network
    lines.append("🌐 PART 3: IP, ASN & NETWORK INTELLIGENCE")
    lines.append(f"IP: {scan.get('ip')}")
    classification = ipi.get("classification") or {}
    if isinstance(classification, dict):
        public = classification.get("public")
        scope = "public" if public is True else ("private/reserved" if public is False else "unknown")
        version = classification.get("version")
        lines.append(
            f"Address scope: {scope}" + (f"  version: IPv{version}" if version else "")
        )
    else:
        lines.append(f"Classification: {classification}")
    lines.append(
        f"Country: {format_country(ipi.get('country'))}  Region: {ipi.get('region')}  "
        f"City: {ipi.get('city')}"
    )
    lines.append(f"ISP: {ipi.get('isp')}  Org: {ipi.get('org')}")
    lines.append(f"ASN: {asn}")
    reverse = scan.get("reverse_dns") or ipi.get("reverse_dns")
    if not reverse:
        error = str(scan.get("reverse_dns_error") or "").upper()
        reverse = "Reverse lookup unavailable" if "FAILED" in error else "No PTR record found"
    lines.append(f"Hosting: {format_hosting(ipi)}  Reverse DNS: {reverse}")
    rdap = ipi.get("rdap") or {}
    lines.append(f"RDAP name: {rdap.get('name')}  handle: {rdap.get('handle')}  type: {rdap.get('type')}")
    lines.append(f"RDAP org: {rdap.get('org_name')}  abuse: {rdap.get('abuse_contact')}")
    lines.append(
        f"RDAP range: {rdap.get('startAddress')} - {rdap.get('endAddress')}  "
        f"cidr: {rdap.get('cidr')}"
    )
    lines.append("")

    # Part 4 Hosting/Geo
    lines.append("☁️ PART 4: HOSTING & GEOLOCATION INTELLIGENCE")
    lines.append(f"Lat: {ipi.get('lat')}  Lon: {ipi.get('lon')}  Timezone: {ipi.get('timezone')}")
    lines.append(f"Mobile: {ipi.get('mobile')}  Proxy: {ipi.get('proxy')}")
    lines.append("Note: geolocation is approximate, not exact physical server address.")
    lines.append("")

    # Part 5 HTTP/HTTPS
    lines.append("🚀 PART 5: HTTP & HTTPS ANALYSIS")
    lines.append(f"HTTP status: {http.get('http_status')}  HTTPS status: {http.get('https_status')}")
    lines.append(f"Final URL: {http.get('final_url')}")
    lines.append(f"Redirect chain: {http.get('redirect_chain')}")
    lines.append(f"Redirect statuses: {http.get('redirect_statuses')}")
    redirect = http.get("redirect") or {}
    if redirect:
        lines.append(f"Redirect result: {redirect.get('completion')}")
        if redirect.get("redirected"):
            lines.append(f"Redirect original: {redirect.get('original_url')}")
            lines.append(f"Redirect status: {_status_text(redirect.get('status'))}")
            lines.append(f"Redirect destination: {redirect.get('destination')}")
            lines.append(f"Redirect hops: {redirect.get('redirects')}")
            if redirect.get("intermediate"):
                lines.append(f"Redirect intermediate: {redirect.get('intermediate')}")
            # Only a response that was actually read is a final state; a loop,
            # hop limit or failed hop has none.
            if redirect.get("final_status") is not None:
                lines.append(f"Final destination: {redirect.get('final_url')}")
                lines.append(f"Final status: {_status_text(redirect.get('final_status'))}")
        if redirect.get("error"):
            lines.append(f"Redirect error: {redirect.get('error')}")
        for scheme in ("https", "http"):
            detail = (http.get("redirects") or {}).get(scheme) or {}
            if not detail:
                continue
            lines.append(
                f"{scheme.upper()} redirect: {detail.get('completion')} "
                f"({detail.get('redirects')} hop(s), "
                f"final {_status_text(detail.get('final_status'))})"
            )
    lines.append(f"Content type: {http.get('content_type')}  Length: {http.get('content_length')}")
    lines.append(f"Response time ms: {http.get('response_time_ms')}")
    lines.append(f"HTTP->HTTPS redirect: {http.get('http_to_https_redirect')}")
    lines.append(f"Protocol version hint: {http.get('protocol_version')}")
    lines.append(f"Compression: {http.get('compression')}")
    lines.append(f"Cache headers: {http.get('cache_headers')}")
    lines.append(f"Cookies: {http.get('cookies')}")
    lines.append(f"Supported methods: {http.get('supported_methods')}")
    lines.append(f"Page title: {http.get('page_title')}")
    lines.append(f"Canonical: {http.get('canonical')}")
    lines.append(f"Timings: {http.get('timings')}")
    lines.append("")

    # Part 6 Server/Tech
    lines.append("🧠 PART 6: SERVER & TECHNOLOGY FINGERPRINTING")
    lines.append(f"Technologies: {st.get('technologies')}")
    lines.append(f"Confidence: {st.get('confidence')}")
    lines.append(f"Evidence: {st.get('evidence')}")
    lines.append(f"OS indicator: {scan.get('os_indicator')}")
    lines.append("")

    # Part 7 TLS & SNI
    lines.append("🔒 PART 7: TLS, CERTIFICATE & SNI ANALYSIS")
    if scan.get("tls_version") or scan.get("certificate_status"):
        lines.append(f"SNI: {scan.get('sni') or 'Not sent'}")
        lines.append(f"TLS version: {scan.get('tls_version')}")
        lines.append(f"Cipher: {scan.get('cipher')}")
        lines.append(f"Certificate: {scan.get('certificate_status')}")
        lines.append(f"Issuer: {scan.get('cert_issuer')}")
        lines.append(f"Subject: {scan.get('cert_subject')}")
        lines.append(f"Valid from: {scan.get('cert_not_before')}")
        lines.append(f"Valid until: {scan.get('cert_not_after')}")
        lines.append(f"Remaining days: {scan.get('cert_remaining_days')}")
        sans = scan.get("cert_san")
        if sans:
            lines.append(f"SANs: {', '.join(str(s) for s in sans)}")
        lines.append("Note: certificate validity comes from the verified TLS handshake.")
    else:
        lines.append("TLS: NOT TESTED in this scan. Use /sni for a dedicated inspection.")
    lines.append("")

    # Part 8 CDN
    lines.append("☁️ PART 8: CDN, PROXY & INFRASTRUCTURE")
    lines.append(f"Provider: {provider or 'Not detected'}")
    lines.append(f"Evidence: {cdn.get('evidence')}")
    lines.append(f"Origin uncertainty: {cdn.get('origin_uncertainty')}")
    lines.append("")

    # Part 9 Subdomains
    lines.append("🗂️ PART 9: VERIFIED SUBDOMAINS")
    subdomains = scan.get("subdomains")
    if isinstance(subdomains, dict):
        working = subdomains.get("confirmed") or []
        checked = len(subdomains.get("candidates") or [])
        if working:
            for host in working:
                lines.append(f"- {host} (LIVE)")
        elif subdomains.get("error"):
            lines.append(f"Subdomain discovery: unavailable ({subdomains.get('error')})")
        else:
            lines.append(f"No working subdomains verified ({checked} checked).")
    else:
        lines.append("Subdomain discovery was not part of this scan.")
    finding = scan.get("isp_ledger") or {}
    if finding.get("verified"):
        lines.append("")
        lines.append("Investigation finding: VERIFIED (HTTP 200)")
        lines.append(f"Service host: {finding.get('host')}")
        if finding.get("final_url"):
            lines.append(f"Final URL: {sanitize_url(finding.get('final_url'))}")
        lines.append(f"Redirect hops: {count_redirects(finding.get('redirects'))}")
        lines.append("Note: special priority candidate, not an ordinary subdomain result.")
    lines.append("")

    # Part 10 Ports
    lines.append("🔌 PART 10: PORT & SERVICE RESULTS")
    ports = scan.get("ports")
    if isinstance(ports, list) and ports:
        from scanner.port_scanner.port_scanner import (
            format_port_lines, summarize_port_results,
        )
        psum = summarize_port_results(ports)
        lines.append(
            f"Ports tested: {psum['tested']}  Open: {psum['open']}  "
            f"Identified: {psum['identified']}"
        )
        lines.append(f"Open ports: {psum['open_ports']}")
        lines.append(f"Open but not identified: {psum['not_identified_open']}")
        lines.extend(format_port_lines(ports))
        lines.append("Note: an open port is not proof of a vulnerable service.")
    elif isinstance(ports, dict) and ports.get("error"):
        lines.append(f"Port diagnostics failed: {ports.get('error')}")
    else:
        lines.append("Port scanning not performed in this scan. Use /ports.")
    lines.append("")

    # Part 11 Security/Reputation
    lines.append("🛡️ PART 11: SECURITY & REPUTATION")
    lines.append(
        f"SSRF protection: active. Private IP blocked: "
        f"{bool(scan.get('ip') and is_private_ip(scan.get('ip')))}"
    )
    lines.append(f"Reputation providers available: {_has_reputation_keys()}")
    prov = scan.get("providers")
    if prov:
        lines.append(f"Provider results: {prov}")
    lines.append("")

    # Part 12 Performance
    lines.append("⚡ PART 12: PERFORMANCE & AVAILABILITY")
    lines.append(f"Response time ms: {http.get('response_time_ms')}")
    lines.append(f"Timings: {http.get('timings')}")
    lines.append("")

    # Part 13 Sources/Coverage
    lines.append("🧾 PART 13: SOURCES, EVIDENCE & LIMITATIONS")
    lines.append(f"Coverage: {scan.get('coverage')}")
    provider_summary = scan.get("provider_summary") or {}
    if provider_summary:
        lines.append(
            f"Provider status: {provider_summary.get('source_status')} "
            f"(completed={provider_summary.get('completed')}, "
            f"unavailable={provider_summary.get('unavailable')})"
        )
        for row in provider_summary.get("providers", [])[:8]:
            lines.append(
                f"  - {row.get('provider')}: {row.get('status')} "
                f"observed={row.get('observed_at')} error={row.get('error')}"
            )
        lines.append(provider_summary.get("note"))
    lines.append("Sources: DNS (dnspython), ip-api.com, RDAP (rdap.org), direct HTTP/TLS.")
    lines.append("DNSSEC: local chain check from the IANA root trust anchors; AD flag is resolver-reported.")
    lines.append("Ports: allowlisted ports only; read-only banner and HTTP HEAD identification.")
    lines.append("Limitations: approximate geolocation; origin IP uncertainty behind CDN.")
    lines.append("")
    lines.append("⚡ POWERED BY DEIZZEN 001")
    lines.append("")
    lines.append("⚠️ ERRORS")
    for error in (scan.get("errors") or []) + (http.get("errors") or []):
        lines.append(f"- {error}")
    return "\n".join(lines)
