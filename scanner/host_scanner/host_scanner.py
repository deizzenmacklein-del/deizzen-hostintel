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
from urllib.parse import urlparse
from config.settings import Config
from intelligence.dns.dns_intel import dns_full, resolve_ptr
from intelligence.ip_intelligence.ip_intel import ip_lookup_basic, rdap_lookup, classify_ip
from intelligence.cdn_detection.cdn import detect_cdn, detect_server_tech
from intelligence.redirect_intel.redirect_intel import (
    build_redirect_intel,
    primary_redirect,
)
from intelligence.realtime import (
    assess_freshness,
    classify_dns_state,
    domain_registration,
    summarize_providers,
    validate_target,
)
from security.ssrf import is_private_ip
from database.db import get_db
from bot.services.cancel_service import is_scan_cancelled_async


CACHE_HEADERS = (
    "cache-control",
    "expires",
    "age",
    "etag",
    "last-modified",
    "vary",
    "pragma",
    "cdn-cache-control",
    "surrogate-control",
    "cf-cache-status",
    "x-cache",
    "x-cache-hits",
    "x-served-by",
    "via",
)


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


def _certificate_time_text(value):
    """An X.509-style UTC timestamp for the report parser."""
    return value.astimezone(timezone.utc).strftime("%b %d %H:%M:%S %Y GMT")


def _certificate_details(der, host):
    """Read real certificate facts without trusting the peer.

    Used only after a verified handshake failed, so the report can name the
    actual reason (expired, mismatch, untrusted) instead of saying no TLS
    handshake happened.  Nothing is fetched over this connection.
    """
    from cryptography import x509
    from cryptography.x509.oid import NameOID

    cert = x509.load_der_x509_certificate(der)
    not_before = getattr(cert, "not_valid_before_utc", None)
    if not_before is None:
        not_before = cert.not_valid_before.replace(tzinfo=timezone.utc)
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)

    def _names(name, oid):
        try:
            return [attr.value for attr in name.get_attributes_for_oid(oid)]
        except Exception:
            return []

    subject_cn = _names(cert.subject, NameOID.COMMON_NAME)
    issuer = _names(cert.issuer, NameOID.ORGANIZATION_NAME)
    issuer.extend(_names(cert.issuer, NameOID.COMMON_NAME))
    sans = []
    try:
        extension = cert.extensions.get_extension_for_class(
            x509.SubjectAlternativeName
        )
        sans = extension.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass
    except Exception:
        pass

    hostname_ok = None
    if not _is_ip_literal(host):
        certificate = {
            "subject": tuple((("commonName", name),) for name in subject_cn),
            "subjectAltName": tuple(("DNS", name) for name in sans),
        }
        try:
            ssl.match_hostname(certificate, host)
            hostname_ok = True
        except Exception:
            hostname_ok = False

    from cryptography.hazmat.primitives import hashes
    return {
        "cert_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "cert_not_before": _certificate_time_text(not_before),
        "cert_not_after": _certificate_time_text(not_after),
        "cert_remaining_days": int(
            (not_after - datetime.now(timezone.utc)).total_seconds() // 86400
        ),
        "cert_issuer": ", ".join(issuer) or None,
        "cert_subject": ", ".join(subject_cn) or None,
        "cert_san": sans,
        "hostname_ok": hostname_ok,
    }


def _chain_summary(cert):
    """One presented certificate, summarised for the report."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.x509.oid import NameOID
    try:
        subject = [attr.value for attr in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    except Exception:
        subject = []
    try:
        issuer = [attr.value for attr in cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)]
    except Exception:
        issuer = []
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        try:
            not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
        except Exception:
            not_after = None
    return {
        "subject": ", ".join(subject) or None,
        "issuer": ", ".join(issuer) or None,
        "fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
        "not_after": not_after.isoformat() if not_after else None,
    }


def _certificate_chain(ssock, host, ip, port):
    """Best-effort certificate chain actually presented by the endpoint.

    Python exposes the chain directly on newer runtimes.  Where it does not,
    ``openssl s_client`` is used read-only.  An unavailable chain is recorded
    as not collected, never as complete.
    """
    from cryptography import x509
    records = []
    obj = getattr(ssock, "_sslobj", None) if ssock is not None else None
    getter = getattr(obj, "get_unverified_chain", None) if obj is not None else None
    if callable(getter):
        try:
            for cert in getter() or []:
                try:
                    der = cert.public_bytes(ssl._ssl.ENCODING_DER)  # type: ignore[attr-defined]
                    records.append(_chain_summary(x509.load_der_x509_certificate(der)))
                except Exception:
                    continue
        except Exception:
            records = []
    if records:
        return records
    import shutil
    import subprocess
    if not shutil.which("openssl") or not ip:
        return []
    command = ["openssl", "s_client", "-showcerts", "-connect", "%s:%s" % (ip, port)]
    if host and not _is_ip_literal(host):
        command[3:3] = ["-servername", host]
    try:
        completed = subprocess.run(
            command, input=b"", stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=5,
        )
        blocks = re.findall(
            b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----",
            completed.stdout or b"", re.DOTALL,
        )
        for block in blocks[:8]:
            try:
                records.append(_chain_summary(x509.load_pem_x509_certificate(block)))
            except Exception:
                continue
    except Exception:
        return []
    return records


def _certificate_status(details, verify_error):
    """The specific certificate state behind a failed verification."""
    now = datetime.now(timezone.utc)
    not_before = None
    not_after = None
    try:
        not_before = datetime.strptime(
            details.get("cert_not_before") or "", "%b %d %H:%M:%S %Y GMT"
        ).replace(tzinfo=timezone.utc)
    except Exception:
        pass
    try:
        not_after = datetime.strptime(
            details.get("cert_not_after") or "", "%b %d %H:%M:%S %Y GMT"
        ).replace(tzinfo=timezone.utc)
    except Exception:
        pass
    text = str(verify_error or "").upper()
    if not_after is not None and not_after < now:
        return "CERTIFICATE EXPIRED"
    if not_before is not None and not_before > now:
        return "CERTIFICATE NOT YET VALID"
    if details.get("hostname_ok") is False:
        return "CERTIFICATE HOSTNAME MISMATCH"
    if "EXPIRED" in text:
        return "CERTIFICATE EXPIRED"
    if "NOT YET" in text:
        return "CERTIFICATE NOT YET VALID"
    if "HOSTNAME" in text or "MISMATCH" in text:
        return "CERTIFICATE HOSTNAME MISMATCH"
    return "CERTIFICATE INVALID"


def _capture_unverified_certificate(host, ip, port, timings, verify_error):
    """Collect certificate facts after a verified handshake was refused."""
    started = time.time()
    sock = None
    ssock = None
    timings["certificate_error"] = str(
        verify_error or "certificate verification failed"
    )[:300]
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        sock = socket.create_connection((ip, port), timeout=Config.CONN_TIMEOUT)
        ssock = ctx.wrap_socket(
            sock, server_hostname=None if _is_ip_literal(host) else host
        )
        timings["tls_ms"] = int((time.time() - started) * 1000)
        timings["tls_version"] = ssock.version()
        try:
            cipher = ssock.cipher()
            timings["cipher"] = cipher[0] if cipher else None
        except Exception:
            pass
        der = ssock.getpeercert(binary_form=True)
        if der:
            details = _certificate_details(der, host)
            timings.update(details)
            timings["certificate_status"] = _certificate_status(details, verify_error)
            timings["tls_verification"] = "TLS UNVERIFIED"
        chain = _certificate_chain(ssock, host, ip, port)
        timings["certificate_chain"] = chain
        timings["certificate_chain_status"] = (
            "PRESENTED (%d certificate(s))" % len(chain) if chain else "NOT COLLECTED"
        )
    except Exception as exc:
        if not timings.get("certificate_error"):
            timings["certificate_error"] = str(exc)[:300]
    finally:
        for obj in (ssock, sock):
            try:
                obj.close()
            except Exception:
                pass


def _measure_connection(host, port, scheme):
    """Best-effort granular timing probe. Returns dict of ms values."""
    timings = {
        "dns_ms": None, "tcp_ms": None, "tls_ms": None, "error": None,
        "tls_version": None, "cipher": None, "certificate_status": None,
        "cert_not_before": None, "cert_not_after": None,
        "cert_issuer": None, "cert_subject": None, "cert_san": [],
        "cert_remaining_days": None,
        "certificate_error": None, "tls_verification": None,
        "certificate_chain": [], "certificate_chain_status": "NOT COLLECTED",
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
            try:
                ssock = ctx.wrap_socket(sock, server_hostname=host)
            except ssl.SSLCertVerificationError as verify_error:
                # The verified endpoint refused the certificate.  Read the
                # certificate facts over a separate, explicitly unverified
                # connection so the report can say why; never use it for data.
                _capture_unverified_certificate(host, ip, port, timings, verify_error)
                timings["error"] = str(verify_error)
                try:
                    sock.close()
                except Exception:
                    pass
                return timings
            timings["tls_ms"] = int((time.time() - t2) * 1000)
            timings["tls_verification"] = "TLS VERIFIED"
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
            chain = _certificate_chain(ssock, host, ip, port)
            timings["certificate_chain"] = chain
            timings["certificate_chain_status"] = (
                "PRESENTED (%d certificate(s))" % len(chain) if chain else "NOT COLLECTED"
            )
            if chain and chain[0].get("fingerprint"):
                timings["cert_fingerprint"] = chain[0]["fingerprint"]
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
        "job_id": job_id,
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
    # Empty options means a comprehensive scan.  Explicit per-category options
    # come from Automatic/Bulk (all true) or Custom (only chosen categories).
    explicit = any(
        key in options for key in ("dns", "http", "ip", "server")
    )

    def _enabled(key):
        if not explicit:
            return True
        return bool(options.get(key))

    want_dns = _enabled("dns")
    want_http = _enabled("http")
    want_ip = _enabled("ip")
    want_server = _enabled("server")
    dns_task = None
    if want_dns:
        dns_task = asyncio.ensure_future(_dns_lookup(host, cancel_event))
    registration_task = (
        asyncio.ensure_future(_registration_lookup(host))
        if host and want_dns else None
    )
    http_task = (
        asyncio.ensure_future(_http_lookup(host, target, url))
        if want_http else None
    )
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
    # A .spot/.wifi name is a local hotspot namespace.  The provider sites are
    # public, so they are checked separately from the unreachable local name.
    try:
        from discovery.response_intel.hotspot import is_hotspot_target
        want_provider = bool(host) and is_hotspot_target(host)
    except Exception:
        want_provider = False
    provider_task = (
        asyncio.ensure_future(_provider_lookup(host)) if want_provider else None
    )
    pending = [
        t for t in (
            dns_task, registration_task, http_task, subdomain_task, isp_task,
            provider_task,
        )
        if t is not None
    ]
    stage_map = {
        dns_task: (28, "DNS records complete"),
        registration_task: (34, "domain registration complete"),
        http_task: (52, "HTTP and HTTPS probes complete"),
        subdomain_task: (66, "subdomain verification complete"),
        isp_task: (64, "priority candidate checked"),
        provider_task: (68, "hotspot provider intelligence complete"),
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
    http_result = http_task.result() if http_task is not None else {}
    subdomains = subdomain_task.result() if subdomain_task is not None else None
    isp_ledger = isp_task.result() if isp_task is not None else None
    provider_intel = provider_task.result() if provider_task is not None else None
    result["subdomains"] = subdomains
    if provider_intel:
        result["provider_intel"] = provider_intel
        result["coverage"]["hotspot_provider"] = (
            "COMPLETED" if provider_intel.get("domains") else "NOT TESTED"
        )
    if isp_ledger is not None:
        result["isp_ledger"] = isp_ledger
    if isinstance(subdomains, dict) and subdomains.get("error"):
        result["errors"].append(f"Subdomains: {subdomains['error']}")
    if isinstance(dns_result, dict) and dns_result.get("error"):
        result["errors"].append(f"DNS: {dns_result['error']}")
    result["dns"] = dns_result
    if want_dns:
        result["coverage"]["dns"] = "COMPLETED" if dns_result and not dns_result.get("error") else "PARTIALLY COMPLETED"
    else:
        result["coverage"]["dns"] = "NOT TESTED (not selected)"
    # A public NXDOMAIN is not proof that a local or custom namespace does not
    # exist.  Keep the namespace with the result so the report can say so.
    try:
        from discovery.response_intel.namespace import namespace_for, namespace_note
        if isinstance(dns_result, dict):
            dns_addresses = []
            for record in ("A", "AAAA"):
                dns_addresses.extend((dns_result.get(record) or {}).get("values") or [])
            # A missing AAAA record does not cancel a real A answer.  Only a
            # failure with no address at all is used for the namespace state.
            dns_error = None if dns_addresses else _dns_failure(dns_result)
            result["namespace"] = namespace_for(host, dns_addresses, dns_error)
            result["namespace_note"] = namespace_note(
                host, result["namespace"], dns_error,
            )
        else:
            result["namespace"] = None
            result["namespace_note"] = None
    except Exception:
        result["namespace"] = None
        result["namespace_note"] = None
    result["registration"] = registration
    if job_id is not None and db is not None and await is_scan_cancelled_async(db, job_id):
        result["status"] = "CANCELLED"
        result["errors"].append("scan cancelled during lookup stage")
        result["completed_at"] = _now()
        result["freshness"] = assess_freshness(result)
        return result
    result["coverage"]["registration"] = (
        registration.get("status") if registration else
        ("NOT TESTED (not selected)" if not want_dns else "NOT TESTED")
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
    if ip and (want_dns or want_ip):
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
            "cert_fingerprint", "cipher", "certificate_error", "tls_verification",
        ):
            if http_result.get(key):
                result[key] = http_result[key]
        # The TLS handshake used this hostname as SNI.  An IP literal sends no
        # SNI, so it is never invented for one.
        if host and not _is_ip_literal(host) and (
            http_result.get("https_status") is not None
            or http_result.get("tls_version")
            or http_result.get("certificate_error")
        ):
            result["sni"] = host
    if want_http:
        result["coverage"]["http"] = "COMPLETED" if http_result and not (http_result.get("errors")) else "PARTIALLY COMPLETED"
    else:
        result["coverage"]["http"] = "NOT TESTED (not selected)"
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
    if ip and want_ip:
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
    if want_ip:
        result["coverage"]["ip_intelligence"] = "COMPLETED" if ip_intel and not ip_intel.get("error") else "PARTIALLY COMPLETED"
    else:
        result["coverage"]["ip_intelligence"] = "NOT TESTED (not selected)"
    await _emit(58, "reverse DNS and IP intelligence complete")

    # Server tech
    headers = {}
    body_snippet = None
    if want_server and http_result:
        headers = http_result.get("headers") or {}
        body_snippet = http_result.get("body_snippet")
        server = http_result.get("server_header")
        result["server_tech"] = detect_server_tech(headers, body_snippet)
        result["cdn"] = detect_cdn(headers, server, ip_intel)
        if result["cdn"].get("provider"):
            result["cdn"]["observed_address"] = ip
            result["cdn"]["origin_evidence"] = (
                "No verified origin address: the observed address may be a CDN "
                "or proxy edge, not the origin server."
            )
        else:
            result["cdn"]["origin_evidence"] = (
                "No CDN or proxy signal was observed; no origin address was inferred."
            )
    elif not want_server:
        result["server_tech"] = {"technologies": [], "classification": "NOT TESTED"}
        result["cdn"] = {"classification": "NOT TESTED", "provider": None, "evidence": []}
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

    # Response references are extracted from the body the scan already
    # fetched.  This is passive analysis: no discovered URL is requested and
    # no script is executed.  A fuller resource set is collected by
    # Subdomain Discovery when the user asks for discovery.
    if body_snippet:
        try:
            from discovery.response_intel.extractor import extract_references, hosts_from_san
            from intelligence.redirect_intel.redirect_intel import sanitize_url as safe_url
        except Exception:
            extract_references = None
        if extract_references is not None:
            source_url = (http_result or {}).get("final_url") or (http_result or {}).get("tested_url")
            content_type = (http_result or {}).get("content_type")
            refs = extract_references(
                body_snippet, base_url=source_url, content_type=content_type,
                source_url=source_url, max_refs=120,
            )
            hosts = []
            for ref in refs:
                host = str(ref.get("host") or "").lower()
                if host and host not in hosts:
                    hosts.append(host)
            certificate_hosts = hosts_from_san(
                result.get("cert_san") or (http_result or {}).get("cert_san")
            )
            # The full Host Scanner now performs a bounded, independent check
            # of hosts discovered in the fetched page. Each result preserves
            # the original host, redirect destination, HTTP status and CDN
            # evidence. Private/custom namespaces are identified but are not
            # probed from the remote production VPS.
            embedded_scans = []
            if hosts:
                try:
                    from discovery.response_intel.miner import _scan_embedded_hosts
                    await _emit(72, "checking embedded page hosts")
                    embedded_stop = threading.Event()

                    async def _watch_embedded_cancel():
                        while not embedded_stop.is_set():
                            if db is not None and job_id is not None:
                                if await is_scan_cancelled_async(db, job_id):
                                    cancel_event.set()
                                    return
                            await asyncio.sleep(0.4)

                    embedded_watcher = (
                        asyncio.create_task(_watch_embedded_cancel())
                        if db is not None and job_id is not None else None
                    )
                    try:
                        embedded_scans = await _scan_embedded_hosts(
                            [name for name in hosts if name != host],
                            fetch=None, cancel_check=cancel_event.is_set, limit=20,
                        )
                    finally:
                        embedded_stop.set()
                        if embedded_watcher is not None:
                            embedded_watcher.cancel()
                            try:
                                await embedded_watcher
                            except (asyncio.CancelledError, Exception):
                                pass
                    if db is not None and job_id is not None and await is_scan_cancelled_async(db, job_id):
                        result["status"] = "CANCELLED"
                        result["errors"].append("scan cancelled during embedded host checks")
                        result["completed_at"] = _now()
                        result["freshness"] = assess_freshness(result)
                        return result
                except Exception as exc:
                    result["errors"].append(
                        "Embedded host checks: %s" % str(exc)[:180]
                    )
            portal_resource = {
                "url": (http_result or {}).get("tested_url") or source_url,
                "final_url": (http_result or {}).get("final_url") or source_url,
                "status": (http_result or {}).get("https_status")
                    if str((http_result or {}).get("final_url") or source_url or "").lower().startswith("https:")
                    else (http_result or {}).get("http_status"),
                "expected_status": (
                    204 if "generate_204" in str((http_result or {}).get("tested_url") or source_url or "").lower() else None
                ),
                "title": (http_result or {}).get("page_title") or "",
                "text_sample": body_snippet or "",
                "references": refs,
            }
            try:
                from discovery.response_intel.captive import detect_captive_portal
                portal_intel = detect_captive_portal(host, [portal_resource])
            except Exception:
                portal_intel = {"intercepted": False, "status": "NOT TESTED"}
            result["coverage"]["embedded_host_checks"] = (
                "COMPLETED" if embedded_scans and all(
                    item.get("state") not in ("CHECK_ERROR", "CANCELLED")
                    for item in embedded_scans
                ) else "PARTIALLY COMPLETED" if embedded_scans else "NO HOST REFERENCES"
            )
            result["response_intel"] = {
                "source_url": safe_url(source_url),
                "content_type": content_type,
                "resource_count": 1,
                "references": refs,
                "hosts": hosts[:50],
                "certificate_hosts": certificate_hosts[:50],
                "embedded_host_scans": embedded_scans,
                "captive_portal": portal_intel,
                "observed_at": _now(),
            }

    if want_server:
        result["coverage"]["technology"] = "COMPLETED" if result["server_tech"].get("technologies") else "PARTIALLY COMPLETED"
        result["coverage"]["cdn"] = "COMPLETED" if result["cdn"].get("provider") else "PARTIALLY COMPLETED"
    else:
        result["coverage"]["technology"] = "NOT TESTED (not selected)"
        result["coverage"]["cdn"] = "NOT TESTED (not selected)"
    result["coverage"]["tls"] = ("COMPLETED" if result.get("tls_version") else "NOT TESTED") if want_http else "NOT TESTED (not selected)"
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
            port_cancel = threading.Event()
            stop_watch = threading.Event()

            async def _watch_port_cancel():
                while not stop_watch.is_set():
                    if await is_scan_cancelled_async(db, job_id):
                        port_cancel.set()
                        return
                    await asyncio.sleep(0.4)

            watcher = None
            if job_id is not None and db is not None:
                watcher = asyncio.create_task(_watch_port_cancel())
            try:
                result["ports"] = await scan_ports(
                    host, ports=ports_to_test, cancel_check=port_cancel.is_set,
                )
            finally:
                stop_watch.set()
                if watcher is not None:
                    watcher.cancel()
                    try:
                        await watcher
                    except (asyncio.CancelledError, Exception):
                        pass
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
    result["coverage"]["performance"] = (
        ("COMPLETED" if http_result and http_result.get("response_time_ms") is not None else "PARTIALLY COMPLETED")
        if want_http else "NOT TESTED (not selected)"
    )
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
    "www", "login", "captive", "portal", "mail", "webmail", "api", "app",
    "admin", "dev", "staging", "test", "blog", "shop", "cdn", "static",
    "vpn", "gateway", "proxy", "support", "docs", "status", "auth", "sso",
]

# A mandated priority check may not hold a scan open; an unfinished check is
# reported as unverified and never produces an alert.
ISP_LEDGER_VERIFY_TIMEOUT = 20


async def _probe_subdomain(host):
    """Verify one candidate on HTTPS or HTTP and keep the response evidence.

    The evidence includes the response identity (status, content type, server,
    title) so a wildcard answer can be attributed to a real virtual host when
    the candidate does not serve the wildcard default.
    """
    from security.ssrf import pinned_fetch
    attempts = []
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        trace = []
        try:
            response, chain, error = await pinned_fetch(
                url,
                timeout=max(3, min(
                    Config.RESP_TIMEOUT,
                    int(getattr(Config, "DISCOVERY_PROBE_TIMEOUT", 6) or 6),
                )),
                max_redirects=3,
                trace=trace,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            response, chain, error = None, [url], str(exc)[:160]
        headers = {}
        if response is not None:
            headers = {
                str(key).lower(): value
                for key, value in (response.headers or {}).items()
            }
        title = None
        if response is not None and str(headers.get("content-type") or "").startswith("text"):
            match = re.search(r"<title[^>]*>(.*?)</title>", response.text or "", re.I | re.S)
            if match:
                title = match.group(1).strip()[:160]
        attempts.append({
            "scheme": scheme,
            "url": url,
            "status": getattr(response, "status_code", None),
            "final_url": (chain or [url])[-1],
            "redirects": [dict(hop) for hop in trace],
            "error": error,
            "server": headers.get("server"),
            "content_type": headers.get("content-type"),
            "content_length": headers.get("content-length"),
            "title": title,
        })
        if response is not None and not error:
            return {
                "ok": True,
                "responded": True,
                "scheme": scheme,
                "status": getattr(response, "status_code", None),
                "final_url": (chain or [url])[-1],
                "server": headers.get("server"),
                "content_type": headers.get("content-type"),
                "content_length": headers.get("content-length"),
                "title": title,
                "attempts": attempts,
            }
    return {"ok": False, "responded": False, "attempts": attempts}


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
            timeout=60,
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


async def _provider_lookup(host):
    """Public hotspot provider checks; never fails the host scan."""
    try:
        from discovery.response_intel.hotspot import investigate
        return await asyncio.wait_for(investigate(host), timeout=30)
    except asyncio.TimeoutError:
        return {
            "provider": "WISPMAN", "target": host, "domains": [],
            "status": "NO PROVIDER RESPONSE",
            "error": "provider investigation timed out",
        }
    except asyncio.CancelledError:
        raise
    except Exception as e:
        return {
            "provider": "WISPMAN", "target": host, "domains": [],
            "status": "NO PROVIDER RESPONSE", "error": str(e)[:160],
        }


def _dns_failure(dns_result):
    """The first real resolver failure, including per-record NXDOMAIN."""
    if not isinstance(dns_result, dict):
        return None
    if dns_result.get("error"):
        return dns_result.get("error")
    for name in ("A", "AAAA", "CNAME"):
        record = dns_result.get(name)
        if isinstance(record, dict) and record.get("error"):
            return record.get("error")
    return None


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


def _parse_set_cookie(value):
    """Parse a Set-Cookie header into the cookie attributes the report needs.

    The transport combines repeated headers with ``", "``; an Expires date also
    contains a comma.  Splitting only before a new ``name=`` token keeps the
    date intact.
    """
    import re
    cookies = []
    if not value:
        return cookies
    segments = re.split(r",\s*(?=[^;,]+=)", str(value))
    for segment in segments:
        parts = [part.strip() for part in segment.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name, cookie_value = parts[0].split("=", 1)
        cookie = {
            "name": name.strip(), "value": cookie_value.strip(),
            "raw": segment.strip(), "secure": False, "httponly": False,
            "samesite": None, "path": None, "domain": None,
            "expires": None, "max_age": None,
        }
        for attribute in parts[1:]:
            low = attribute.lower()
            if low == "secure":
                cookie["secure"] = True
            elif low == "httponly":
                cookie["httponly"] = True
            elif "=" in attribute:
                key, attr_value = attribute.split("=", 1)
                key = key.strip().lower()
                attr_value = attr_value.strip()
                if key in ("expires", "max-age", "path", "domain", "samesite"):
                    cookie["max_age" if key == "max-age" else key] = attr_value
        cookies.append(cookie)
    return cookies


async def http_analyze(host, original_target, normalized_url, parsed=None):
    """HTTP/HTTPS analysis with redirect tracking, timings, cookies, security headers."""
    result = {
        "http_status": None,
        "https_status": None,
        "tested_url": None,
        "request_method": "GET",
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
        "websocket": None,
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
    result["tested_url"] = f"https://{host}{path}"
    result["request_method"] = "GET"

    from intelligence.http_engines.host_adapter import (
        fetch_scheme as engine_fetch_scheme,
        probe_api as engine_probe_api,
        probe_method as engine_probe_method,
    )
    schemes_data = {}
    engine_rows = []

    async def _fetch_scheme(scheme):
        """Fetch one scheme with curl, keeping its real hop trace and error."""
        start_url = f"{scheme}://{host}{path}"
        try:
            data = await engine_fetch_scheme(
                scheme, host, path,
                timeout=Config.RESP_TIMEOUT,
                max_redirects=Config.MAX_REDIRECTS,
            )
        except asyncio.CancelledError:
            raise
        except Exception as e:
            return {
                "error": f"{scheme}: {str(e)[:120]}",
                "failure": str(e)[:120],
                "trace": [],
                "chain": [start_url],
                "final_url": start_url,
                "status": None,
                "timings": {},
            }
        if data.get("engine_record"):
            engine_rows.append(data["engine_record"])
        return data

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
    if http_data or https_data:
        primary_scheme = "https" if https_data else "http"
        result["tested_url"] = f"{primary_scheme}://{host}{path}"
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
        result["content_bytes"] = primary.get("bytes")
        result["server_header"] = primary.get("server") or result["server_header"]
        result["response_time_ms"] = primary.get("elapsed") or result["response_time_ms"]
        result["protocol_version"] = primary.get("http_version")
        # body snippet
        text = primary.get("text") or ""
        # Keep a bounded body sample large enough to mine references without
        # turning the scan record into a full page archive.
        result["body_snippet"] = text[:20000] if text else None
        # page title
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if m:
            result["page_title"] = m.group(1).strip()[:200]
        cm = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)["\']', text, re.IGNORECASE)
        if cm:
            result["canonical"] = cm.group(1)
        # compression
        result["compression"] = h.get("content-encoding")
        # Cache and intermediary headers, kept exactly as returned.
        for key in CACHE_HEADERS:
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
        # Parse Set-Cookie into the attributes the report presents.  curl
        # keeps only the attributes, never the cookie value.
        result["cookies"] = (
            primary.get("cookies") or _parse_set_cookie(h.get("set-cookie"))
        )
        # WebSocket upgrade detection from the actual response.  HTTP 101 is
        # direct evidence; an Upgrade/Connection pair is an advertised
        # capability, not a completed handshake.
        upgrade = str(h.get("upgrade") or "").lower()
        connection = str(h.get("connection") or "").lower()
        status_code = result.get("https_status")
        if status_code is None:
            status_code = result.get("http_status")
        if status_code == 101:
            result["websocket"] = "HTTP 101 Switching Protocols"
        elif "websocket" in upgrade and "upgrade" in connection:
            result["websocket"] = "Upgrade advertised · WebSocket"
        else:
            result["websocket"] = "Not Detected"

        # OPTIONS and HEAD use the same pinned transport as GET.  Both probes
        # are independent, so they run together.
        primary_scheme = "https" if https_data else "http"

        async def _probe(method):
            try:
                return await engine_probe_method(
                    f"{primary_scheme}://{host}{path}", method,
                    timeout=Config.CONN_TIMEOUT,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                return {"status": None, "allowed": None, "engine_record": None}

        options_probe, head_probe = await asyncio.gather(
            _probe("OPTIONS"), _probe("HEAD")
        )
        if options_probe.get("engine_record"):
            engine_rows.append(options_probe["engine_record"])
        if head_probe.get("engine_record"):
            engine_rows.append(head_probe["engine_record"])
        allow = options_probe.get("allowed")
        if allow:
            result["supported_methods"] = [m.strip() for m in allow.split(",")]
        result["head_status"] = head_probe.get("status")

        # A JSON endpoint is the one case where HTTPie adds real evidence
        # (API structure and a second engine's status).  It is recorded as
        # corroboration and never replaces the curl response.
        content_type = str(result.get("content_type") or "").lower()
        if "json" in content_type or path.rstrip("/").endswith(("/api", "/graphql")):
            try:
                api_result, api_record = await engine_probe_api(
                    f"{primary_scheme}://{host}{path}",
                    timeout=Config.RESP_TIMEOUT,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                api_result, api_record = None, None
            if api_record:
                engine_rows.append(api_record)
            if api_result is not None and api_result.status is not None:
                result["api_engine"] = {
                    "engine": api_result.engine,
                    "version": api_result.engine_version,
                    "status": api_result.status,
                    "content_type": api_result.content_type,
                    "body_sha256": api_result.body_sha256,
                    "peer_verified": (api_result.extra or {}).get("peer_verified", False),
                }

    # Timings come from the endpoint that actually answered.  TLS facts are
    # collected separately when HTTPS failed, so an expired or mismatched
    # certificate is still reported as that specific state.
    scheme_for_timing = "https" if (
        https_data or str(result.get("tested_url") or "").startswith("https://")
    ) else "http"
    port = 443 if scheme_for_timing == "https" else 80
    certificate_fields = (
        "tls_version", "cipher", "certificate_status", "cert_issuer",
        "cert_not_after", "cert_not_before", "cert_subject", "cert_san",
        "cert_remaining_days", "cert_fingerprint", "certificate_error", "tls_verification",
        "certificate_chain", "certificate_chain_status",
    )
    try:
        t = await asyncio.to_thread(_measure_connection, host, port, scheme_for_timing)
        result["timings"] = t
        primary_timings = (https_data or http_data or {}).get("timings") or {}
        if primary_timings.get("ttfb_ms") is not None:
            result["timings"]["ttfb_ms"] = primary_timings["ttfb_ms"]
        for key in certificate_fields:
            if t.get(key):
                result[key] = t[key]
        if (
            https_data is None and scheme_for_timing != "https"
            and not _is_ip_literal(host)
        ):
            tls_t = await asyncio.to_thread(_measure_connection, host, 443, "https")
            for key in certificate_fields:
                if tls_t.get(key):
                    result[key] = tls_t[key]
    except Exception as e:
        result["timings"] = {"error": str(e)}

    # Keep one provenance row per request the scan actually made.  A record
    # names the engine and version, so a report never claims an engine that
    # was not used.
    result["engines"] = engine_rows
    result["transport"] = (
        "curl (pinned)" if any(
            row.get("engine") == "curl" for row in engine_rows
        ) else "not established"
    )
    # body snippet already set; ensure server tech gets it
    result["observed_at"] = _now()
    return result


def format_host_report(scan):
    """Detailed plain-text host intelligence report.

    The Full Report is composed from the same section builders as the Telegram
    submenus, so it never repeats raw placeholders or diverges from the views.
    """
    from bot.ui.host_report import full_report_text
    return full_report_text(scan or {})
