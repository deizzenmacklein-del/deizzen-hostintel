"""Real-time assessment helpers.

The bot must investigate what exists now.  A registry record, a cache entry or
an external provider is never a condition for a scan.  This module keeps the
labels for live, cached and historical data, validates targets, separates DNS
states, and marks which discoveries may enter the registry.

Nothing here invents evidence.  A missing answer stays missing, and an
application that answers is not called healthy.
"""
import ipaddress
import re
from datetime import datetime, timezone

import httpx

from config.settings import Config

DATA_LIVE = "LIVE RESULT"
DATA_CACHED = "CACHED INTELLIGENCE"
DATA_HISTORICAL = "HISTORICAL RESULT"

DNS_REGISTRATION_VERIFIED = "DOMAIN REGISTRATION VERIFIED"
DNS_AVAILABLE = "DNS RECORDS AVAILABLE"
DNS_NOT_CONFIGURED = "DNS NOT CONFIGURED"
DNS_PROPAGATION = "DNS PROPAGATION OR RESOLVER DISAGREEMENT"
DNS_APP_UNAVAILABLE = "HOST RESOLVES BUT APPLICATION IS UNAVAILABLE"
DNS_LOOKUP_FAILED = "LOOKUP FAILED OR TIMED OUT"

_RE_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_RE_HOST = re.compile(r"^[a-z0-9._:-]+$")
_MULTI_SUFFIXES = (
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au",
    "co.jp", "co.nz", "co.za", "com.br", "com.mx", "com.tr", "com.sg",
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "sc.ke", "me.ke",
    "co.in", "com.ng", "co.tz", "co.ug",
)


def utc_now_iso():
    return datetime.now(timezone.utc).isoformat()


def _host_only(target):
    text = (target or "").strip()
    if "://" in text:
        from urllib.parse import urlparse
        try:
            return urlparse(text).hostname or ""
        except Exception:
            return ""
    text = text.split("/")[0]
    if text.startswith("["):  # IPv6 literal with optional port
        text = text.split("]")[0].lstrip("[")
    elif text.count(":") == 1:  # host:port (not IPv6)
        text = text.split(":")[0]
    return text.lower().rstrip(".")


def validate_target(target):
    """Validate a user target before any lookup.

    Returns ``(ok, host, error)``.  URLs are accepted, but userinfo is not.
    """
    text = (target or "").strip()
    if not text:
        return False, None, "empty target"
    if len(text) > 2048:
        return False, None, "target too long"
    if _RE_CTRL.search(text):
        return False, None, "control characters are not allowed"
    if "://" in text:
        from urllib.parse import urlparse
        try:
            parsed = urlparse(text)
        except Exception:
            return False, None, "invalid URL"
        if parsed.scheme not in ("http", "https"):
            return False, None, "only http and https URLs are accepted"
        if parsed.username or parsed.password:
            return False, None, "credentials in URLs are not allowed"
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host:
            return False, None, "URL has no host"
    else:
        raw = text.split("/")[0]
        if "@" in raw:
            return False, None, "credentials in targets are not allowed"
        host = _host_only(raw)
    if not host:
        return False, None, "target has no host"
    if len(host) > 253:
        return False, None, "hostname too long"
    try:
        ipaddress.ip_address(host)
        return True, host, None
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except Exception:
        return False, None, "invalid hostname"
    if not _RE_HOST.match(ascii_host):
        return False, None, "invalid hostname"
    if ".." in ascii_host or ascii_host.startswith(".") or ascii_host.endswith("."):
        return False, None, "invalid hostname"
    labels = ascii_host.split(".")
    if any(not label for label in labels):
        return False, None, "invalid hostname"
    return True, ascii_host, None


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def registrable_domain(host):
    """Best-effort registrable domain for an RDAP query.

    This is a heuristic.  It says so in the evidence text; it is not a public
    suffix list replacement.
    """
    host = (host or "").strip().lower().rstrip(".")
    if not host or _is_ip(host):
        return None
    labels = host.split(".")
    if len(labels) < 2:
        return host
    suffix = ".".join(labels[-2:])
    if suffix in _MULTI_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return suffix


async def domain_registration(host, timeout=None):
    """Check domain registration with RDAP.

    A registration is only reported as verified when an RDAP domain record is
    returned.  A 404 is ``NOT FOUND``, not proof that the domain is free.
    """
    result = {
        "status": "NOT APPLICABLE",
        "source": "RDAP (rdap.org)",
        "queried_domain": None,
        "handle": None,
        "registrar": None,
        "registered_at": None,
        "updated_at": None,
        "nameservers": [],
        "observed_at": utc_now_iso(),
        "error": None,
        "note": "registrable domain inferred from the hostname",
    }
    domain = registrable_domain(host)
    if not domain:
        return result
    result["status"] = "LOOKUP FAILED"
    result["queried_domain"] = domain
    timeout = timeout or getattr(Config, "RDAP_TIMEOUT", 6) or 6
    try:
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=True) as client:
            response = await client.get(
                f"https://rdap.org/domain/{domain}",
                headers={"Accept": "application/rdap+json, application/json"},
            )
        result["observed_at"] = utc_now_iso()
        if response.status_code == 404:
            result["status"] = "NOT FOUND (RDAP)"
            result["error"] = "RDAP returned 404"
            return result
        if response.status_code != 200:
            result["status"] = "LOOKUP FAILED"
            result["error"] = f"RDAP HTTP {response.status_code}"
            return result
        data = response.json()
        if not isinstance(data, dict) or not data.get("handle"):
            result["status"] = "LOOKUP FAILED"
            result["error"] = "RDAP response has no domain handle"
            return result
        result["status"] = "REGISTERED (RDAP)"
        result["handle"] = data.get("handle")
        result["nameservers"] = [
            ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")
        ][:8]
        for event in data.get("events", []) or []:
            action = (event.get("eventAction") or "").lower()
            when = event.get("eventDate")
            if action == "registration":
                result["registered_at"] = when
            elif action == "last changed":
                result["updated_at"] = when
        for entity in data.get("entities", []) or []:
            roles = entity.get("roles") or []
            if "registrar" not in roles:
                continue
            vcard = entity.get("vcardArray") or []
            if len(vcard) > 1:
                for item in vcard[1]:
                    if item and item[0] == "fn":
                        result["registrar"] = item[3]
                        break
            if result["registrar"]:
                break
    except Exception as e:
        result["status"] = "LOOKUP FAILED"
        result["error"] = f"{type(e).__name__}: {str(e)[:160]}"
    return result


def _dns_values(dns, rtype):
    block = (dns or {}).get(rtype) or {}
    return list(block.get("values") or []), block.get("error")


def classify_dns_state(dns_result, http_result=None, registration=None, ports=None,
                       hostname=None):
    """Return one honest DNS / reachability state plus its evidence flags."""
    dns = dns_result or {}
    http = http_result or {}
    registration = registration or {}
    ports = ports if isinstance(ports, list) else []

    a_values, a_error = _dns_values(dns, "A")
    aaaa_values, aaaa_error = _dns_values(dns, "AAAA")
    cname_values, _ = _dns_values(dns, "CNAME")
    ns_values, _ = _dns_values(dns, "NS")
    resolved = bool(a_values or aaaa_values)
    any_name_record = bool(resolved or cname_values)
    comparison = dns.get("resolver_comparison") or {}
    comparison_status = comparison.get("status")
    if comparison_status is None:
        if comparison.get("error"):
            comparison_status = "INCONCLUSIVE"
        elif comparison.get("consistent") is False:
            comparison_status = "DISAGREEMENT"
        elif comparison.get("consistent") is True:
            comparison_status = "CONSISTENT"
        else:
            comparison_status = "NOT CHECKED"
    http_status = http.get("https_status")
    if http_status is None:
        http_status = http.get("http_status")
    open_ports = [p.get("port") for p in ports if p.get("status") == "OPEN"]
    lookup_errors = {str(a_error or ""), str(aaaa_error or "")}
    lookup_failed = bool(lookup_errors & {"TIMEOUT", "SERVFAIL"}) or "TIMEOUT" in str(
        dns.get("error") or ""
    )

    state = DNS_LOOKUP_FAILED
    detail = "DNS lookup did not complete"
    responding = http_status is not None or bool(open_ports)
    queried_domain = (registration.get("queried_domain") or "").lower().rstrip(".")
    hostname = (hostname or "").lower().rstrip(".")
    registration_applies = not hostname or not queried_domain or hostname == queried_domain
    if comparison_status == "DISAGREEMENT" and any_name_record and not responding:
        state = DNS_PROPAGATION
        detail = (
            "resolvers returned different address sets and no application answered; "
            "this is a propagation or resolver disagreement, not proof that the host is offline"
        )
    elif lookup_failed and not any_name_record:
        state = DNS_LOOKUP_FAILED
        detail = f"DNS lookup failed ({', '.join(sorted(e for e in lookup_errors if e)) or 'error'})"
    elif (
        registration.get("status") == "REGISTERED (RDAP)"
        and not any_name_record and registration_applies
    ):
        state = DNS_REGISTRATION_VERIFIED
        detail = (
            f"RDAP returned a domain record for {registration.get('queried_domain')}, "
            "but no A, AAAA or CNAME record was observed"
        )
    elif not any_name_record:
        if a_error == "NXDOMAIN" or aaaa_error == "NXDOMAIN":
            state = DNS_NOT_CONFIGURED
            detail = "the name does not exist (NXDOMAIN); no address record was returned"
        elif ns_values:
            state = DNS_NOT_CONFIGURED
            detail = "the name has NS records but no A, AAAA or CNAME record"
        else:
            state = DNS_NOT_CONFIGURED
            detail = "no A, AAAA or CNAME record was returned"
    elif http_status is not None:
        state = DNS_AVAILABLE
        detail = (
            f"DNS resolves and an HTTP server answered with status {http_status}; "
            "a response is not proof that the application is healthy"
        )
        if comparison_status == "DISAGREEMENT":
            detail += (
                "; resolvers returned different address sets, which can be load "
                "balancing or a CDN edge, not necessarily a fault"
            )
    elif open_ports:
        state = DNS_AVAILABLE
        detail = f"DNS resolves and these allowlisted ports are open: {open_ports}"
    else:
        state = DNS_APP_UNAVAILABLE
        detail = "DNS resolves, but no HTTP response or open allowlisted port was observed"

    flags = {
        "registration_verified": registration.get("status") == "REGISTERED (RDAP)",
        "registration_status": registration.get("status"),
        "dns_records_available": bool(any_name_record),
        "dns_configured": bool(any_name_record or ns_values),
        "dns_disagreement": comparison_status == "DISAGREEMENT",
        "resolver_answers_differ": comparison_status == "DISAGREEMENT",
        "resolver_comparison": comparison_status,
        "host_resolves": resolved,
        "application_responding": http_status is not None or bool(open_ports),
        "lookup_failed": lookup_failed,
    }
    if http_status is not None:
        app_state = f"HTTP RESPONDING (status {http_status}); health not proven"
    elif open_ports:
        app_state = f"TCP SERVICE REACHABLE ({open_ports}); application health not proven"
    elif any_name_record:
        app_state = "NO HTTP RESPONSE AND NO OPEN ALLOWLISTED PORT"
    else:
        app_state = "NOT REACHED"
    return {
        "state": state,
        "detail": detail,
        "application_state": app_state,
        "flags": flags,
        "observed_at": utc_now_iso(),
    }


def observation_times(scan):
    """Collect the real observation time of each section."""
    scan = scan or {}
    dns = scan.get("dns") or {}
    http = scan.get("http") or {}
    dnssec = scan.get("dnssec") or dns.get("dnssec") or {}
    registration = scan.get("registration") or {}
    ports = scan.get("ports") if isinstance(scan.get("ports"), list) else []
    ip_intel = scan.get("ip_intel") or {}
    return {
        "scan_started_at": scan.get("started_at") or scan.get("scan_started_at"),
        "scan_completed_at": scan.get("completed_at") or scan.get("scan_completed_at"),
        "dns_observed_at": dns.get("observed_at") or dns.get("timestamp"),
        "dnssec_observed_at": dnssec.get("timestamp"),
        "http_observed_at": http.get("observed_at"),
        "registration_observed_at": registration.get("observed_at"),
        "ip_intel_observed_at": ip_intel.get("observed_at"),
        "port_observations": [
            {"port": p.get("port"), "observed_at": p.get("timestamp")} for p in ports
        ],
    }


def assess_freshness(scan, data_class=DATA_LIVE, note=None):
    """Attach a clear data class and every observation timestamp."""
    scan = scan or {}
    if note is None:
        if data_class == DATA_LIVE:
            note = (
                "This scan ran fresh direct checks.  Cached or historical data was "
                "not used as the result of this scan."
            )
        elif data_class == DATA_HISTORICAL:
            note = "This is stored evidence from an earlier observation, not a live check."
        else:
            note = "This is stored intelligence, not a new observation."
    return {
        "data_class": data_class,
        "live": data_class == DATA_LIVE,
        "note": note,
        "observations": observation_times(scan),
    }


def qualifies_for_registry(scan):
    """Decide if a scan produced a qualifying discovery.

    A blocked or unresolved target is never registered.  A DNS answer, an HTTP
    response (including 403 or 500) or an open allowlisted port is enough to
    create a unique host record.
    """
    scan = scan or {}
    host = scan.get("host")
    if not host:
        return False, "no host was identified"
    if scan.get("status") == "ERROR" and not scan.get("ip"):
        return False, "scan failed before a usable address was observed"
    dns = scan.get("dns") or {}
    a = (dns.get("A") or {}).get("values") or []
    aaaa = (dns.get("AAAA") or {}).get("values") or []
    http = scan.get("http") or {}
    ports = scan.get("ports") if isinstance(scan.get("ports"), list) else []
    http_status = http.get("https_status")
    if http_status is None:
        http_status = http.get("http_status")
    open_ports = [p for p in ports if p.get("status") == "OPEN"]
    if not (a or aaaa or http_status is not None or open_ports):
        return False, "no DNS answer, HTTP response or open allowlisted port"
    return True, "a live observation qualifies this host for the registry"


def registry_payload(scan, source="live_scan"):
    scan = scan or {}
    http = scan.get("http") or {}
    status = http.get("https_status")
    if status is None:
        status = http.get("http_status")
    tech = (scan.get("server_tech") or {}).get("technologies") or []
    cdn = (scan.get("cdn") or {}).get("provider")
    dnssec = (scan.get("dnssec") or (scan.get("dns") or {}).get("dnssec") or {})
    dns_state = scan.get("dns_state") or {}
    return {
        "resolved_ip": scan.get("ip"),
        "http_status": status,
        "server_tech": str(tech),
        "os_indicator": scan.get("os_indicator"),
        "cdn_proxy": str(cdn) if cdn else None,
        "discovery_source": source,
        "confidence": "VERIFIED",
        "dns_state": dns_state.get("state"),
        "dnssec_status": dnssec.get("status"),
        "ports": (scan.get("ports") if isinstance(scan.get("ports"), list) else None),
    }


def summarize_providers(bundle):
    """Summarize enrichment providers.  Direct observations stay primary."""
    bundle = bundle or {}
    rows = []
    for name, item in bundle.items():
        item = item or {}
        rows.append({
            "provider": item.get("provider") or name,
            "status": item.get("status") or "UNKNOWN",
            "available": bool(item.get("available")),
            "observed_at": item.get("observed_at"),
            "error": item.get("error"),
            "stale": bool(item.get("stale")),
            "conflict": bool(item.get("conflict")),
            "conflict_detail": item.get("conflict_detail"),
        })
    completed = [r for r in rows if r["status"] == "COMPLETED"]
    unavailable = [r for r in rows if r["status"] in ("UNAVAILABLE", "NOT APPLICABLE")]
    errors = [r for r in rows if r["status"] == "PROVIDER ERROR"]
    conflicts = [r for r in rows if r.get("conflict")]
    if completed and (errors or conflicts):
        source_status = "PARTIAL"
    elif completed:
        source_status = "COMPLETED"
    elif unavailable and len(unavailable) == len(rows):
        source_status = "UNAVAILABLE"
    else:
        source_status = "FAILED"
    return {
        "providers": rows,
        "source_status": source_status,
        "completed": len(completed),
        "unavailable": len(unavailable),
        "errors": len(errors),
        "conflicts": conflicts,
        "note": (
            "External providers are enrichment only.  Direct DNS, HTTP and port "
            "observations are the primary evidence."
        ),
    }


def format_realtime_lines(scan, indent="  "):
    scan = scan or {}
    freshness = scan.get("freshness") or assess_freshness(scan)
    dns_state = scan.get("dns_state") or {}
    lines = [
        f"Data class: {freshness.get('data_class')}",
        f"{indent}Note: {freshness.get('note')}",
        f"{indent}Scan started: {(freshness.get('observations') or {}).get('scan_started_at')}",
        f"{indent}Scan completed: {(freshness.get('observations') or {}).get('scan_completed_at')}",
        f"{indent}DNS observed: {(freshness.get('observations') or {}).get('dns_observed_at')}",
        f"{indent}HTTP observed: {(freshness.get('observations') or {}).get('http_observed_at')}",
        f"DNS state: {dns_state.get('state')}",
        f"{indent}{dns_state.get('detail')}",
        f"{indent}Application: {dns_state.get('application_state')}",
    ]
    registration = scan.get("registration") or {}
    if registration:
        lines.append(
            f"Registration: {registration.get('status')} "
            f"(source {registration.get('source')}; domain {registration.get('queried_domain')})"
        )
    return lines
