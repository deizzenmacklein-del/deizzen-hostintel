"""Host Scanner report composition.

One source of truth for every Host Scanner view: the short intelligence
overview, each detailed submenu, the Full Report and the PDF.  A section only
contains values that the scan actually observed.  Missing checks are shown as
``NOT TESTED``/``INCONCLUSIVE`` with a reason; they are never filled with
invented values or repeated placeholders.

Rows use a tiny grammar consumed by :func:`render_section` and
:func:`full_report_text`::

    ("field", "🌐 Host", "example.com")
    ("bullet", "", "A: 93.184.216.34")
    ("note", "", "The resolver did not return a CAA record.")
"""
from __future__ import annotations

from bot.ui.emoji import get as _emoji_get
import ipaddress
import ssl
from datetime import datetime, timezone
from http import HTTPStatus

from bot.ui import design

G = design.GLYPH

CERT_VALID = "VALID"
CERT_EXPIRED = "EXPIRED"
CERT_NOT_YET_VALID = "NOT YET VALID"
CERT_HOSTNAME_MISMATCH = "HOSTNAME MISMATCH"
CERT_INVALID = "INVALID OR UNTRUSTED"
CERT_UNAVAILABLE = "UNAVAILABLE"
CERT_UNABLE = "UNABLE TO VERIFY"

CERT_MARKS = {
    CERT_VALID: G["verified"],
    CERT_EXPIRED: G["failed"],
    CERT_NOT_YET_VALID: G["warning"],
    CERT_HOSTNAME_MISMATCH: G["failed"],
    CERT_INVALID: G["failed"],
    CERT_UNAVAILABLE: G["inconclusive"],
    CERT_UNABLE: G["inconclusive"],
}

DNSSEC_MARKS = {
    "SIGNED AND VALIDATED": G["verified"],
    "SIGNED BUT NOT VALIDATED": G["warning"],
    "SIGNED BUT VALIDATION FAILED": G["failed"],
    "UNSIGNED": G["inconclusive"],
    "INCONCLUSIVE": G["inconclusive"],
    "UNABLE TO VERIFY": G["inconclusive"],
}

PORT_MARKS = {
    "OPEN": G["port_open"],
    "CLOSED": G["port_closed"],
    "FILTERED": G["port_filtered"],
    "UNREACHABLE": G["failed"],
    "UNTESTED": G["inconclusive"],
}

PORT_WORDS = {
    "OPEN": "OPEN",
    "CLOSED": "CLOSED",
    "TIMEOUT": "FILTERED",
    "ERROR": "UNREACHABLE",
    "NOT TESTED": "UNTESTED",
}

MISSING = {"", "none", "null", "n/a", "na", "unknown", "not tested", "[]", "{}"}

LOCAL_NAMESPACES = ("LOCAL / NON-PUBLIC", "PRIVATE NETWORK HOST")


# ---------------------------------------------------------------------------
# Small value helpers
# ---------------------------------------------------------------------------

def present(value):
    """True when a value is a real observation, not an empty placeholder."""
    if value is None:
        return False
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return str(value).strip().lower() not in MISSING


def text_value(value, separator=", "):
    """A copyable value for a report row."""
    if isinstance(value, (list, tuple, set)):
        values = [str(item).strip() for item in value if present(item)]
        return separator.join(values) if values else None
    if isinstance(value, dict):
        values = [f"{key}: {val}" for key, val in value.items() if present(val)]
        return separator.join(values) if values else None
    return str(value).strip() if present(value) else None


def title_value(value):
    text = text_value(value)
    return text.title() if text and text.islower() else text


def status_text(code):
    """A real HTTP status with its reason phrase."""
    if code is None:
        return None
    try:
        number = int(code)
    except (TypeError, ValueError):
        return str(code)
    try:
        return f"{number} {HTTPStatus(number).phrase}"
    except ValueError:
        return str(number)


def parse_time(value):
    """Parse an ISO timestamp or an X.509 ``notBefore``/``notAfter`` value."""
    text = str(value or "").strip()
    if not text:
        return None
    try:
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        parsed = datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed
    except ValueError:
        pass
    try:
        return datetime.fromtimestamp(ssl.cert_time_to_seconds(text), timezone.utc)
    except Exception:
        return None


def is_ip_target(scan):
    host = str((scan or {}).get("host") or (scan or {}).get("target") or "").strip("[]")
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def host_name(scan):
    return (scan or {}).get("host") or (scan or {}).get("target") or None


def safe_url(value):
    """A user-facing URL with credentials and sensitive query values removed."""
    if not present(value):
        return None
    try:
        from intelligence.redirect_intel.redirect_intel import sanitize_url
        return sanitize_url(value)
    except Exception:
        return str(value)


def target_url(scan):
    http = (scan or {}).get("http") or {}
    for key in ("tested_url", "final_url"):
        if present(http.get(key)):
            return safe_url(http.get(key))
    host = host_name(scan)
    return f"https://{host}/" if host else None


def final_url(scan):
    """Only a final URL that the HTTP request actually reached."""
    http = (scan or {}).get("http") or {}
    return safe_url(http.get("final_url")) if present(http.get("final_url")) else None


def _record_values(record):
    if not isinstance(record, dict):
        return []
    return [str(item) for item in (record.get("values") or []) if present(item)]


def _record_text(record, max_values=6, max_chars=600):
    """A readable record value: real records, bounded to avoid raw dumps."""
    values = _record_values(record)
    if not values:
        return None
    shown = values[:max_values]
    text = ", ".join(shown)
    hidden = len(values) - len(shown)
    if hidden > 0:
        text += f" (+{hidden} more)"
    if len(text) > max_chars:
        text = text[: max_chars - 1].rstrip() + "…"
    ttl = (record or {}).get("ttl")
    if ttl is not None:
        text += f" · TTL {ttl}s"
    return text


def _addresses(scan):
    dns = (scan or {}).get("dns") or {}
    out = []
    for rtype in ("A", "AAAA"):
        out.extend(_record_values(dns.get(rtype)))
    if not out and present((scan or {}).get("ip")):
        out.append(str(scan.get("ip")))
    return out


def _load_priority_candidates(host):
    if not host:
        return []
    try:
        from discovery.subdomain_discovery.subdomain_discovery import priority_candidates
        return [item for item in priority_candidates(host) if not item.get("special")]
    except Exception:
        return []


def _status_mark(mark, word):
    return f"{mark} {word}" if mark else str(word)


# ---------------------------------------------------------------------------
# Certificate and DNSSEC interpretation
# ---------------------------------------------------------------------------

def certificate_state(scan):
    """One honest certificate state, derived from observed TLS facts."""
    scan = scan or {}
    raw = str(scan.get("certificate_status") or "").upper()
    error = str(scan.get("certificate_error") or "").upper()
    not_before = parse_time(scan.get("cert_not_before"))
    not_after = parse_time(scan.get("cert_not_after"))
    now = datetime.now(timezone.utc)
    remaining = scan.get("cert_remaining_days")
    try:
        remaining = int(remaining) if remaining is not None else None
    except (TypeError, ValueError):
        remaining = None
    if remaining is None and not_after is not None:
        remaining = int((not_after - now).total_seconds() // 86400)
    https_status = ((scan.get("http") or {}).get("https_status"))
    observed = bool(
        raw or scan.get("cert_not_after") or scan.get("cert_not_before")
        or scan.get("cert_issuer") or scan.get("cert_subject")
        or scan.get("tls_version") or https_status is not None
        or scan.get("certificate_error")
    )
    if not observed:
        return {
            "state": CERT_UNAVAILABLE,
            "reason": "No TLS handshake or certificate details were recorded.",
            "remaining": None, "overdue": None,
            "not_before": not_before, "not_after": not_after,
        }
    if "UNAVAILABLE" in raw and not (scan.get("cert_not_after") or https_status is not None):
        state, reason = CERT_UNAVAILABLE, "No certificate was available from the TLS handshake."
    elif "HOSTNAME MISMATCH" in raw or "HOSTNAME MISMATCH" in error or "MISMATCH" in error:
        state, reason = CERT_HOSTNAME_MISMATCH, "The certificate does not match the scanned hostname."
    elif "EXPIRED" in raw or "EXPIRED" in error or (
        not_after is not None and not_after < now
    ) or (remaining is not None and remaining < 0):
        state, reason = CERT_EXPIRED, "The certificate expiry date has passed."
    elif "NOT YET" in raw or "NOT YET" in error or (
        not_before is not None and not_before > now
    ):
        state, reason = CERT_NOT_YET_VALID, "The certificate validity period has not started."
    elif any(
        marker in raw for marker in ("INVALID", "UNTRUSTED", "VERIFICATION FAILED", "REVOKED")
    ) or any(marker in error for marker in (
        "FAILED", "UNTRUSTED", "INVALID", "REVOKED", "SELF-SIGNED", "SELF SIGNED",
        "UNABLE TO GET LOCAL ISSUER", "CERTIFICATE VERIFY",
    )) or str(scan.get("tls_verification") or "").upper() in (
        "FAILED", "TLS NOT VERIFIED", "UNTRUSTED",
    ):
        state, reason = CERT_INVALID, "The certificate chain or trust verification failed."
    elif "VALID" in raw or "VERIFIED" in raw:
        state, reason = CERT_VALID, "The certificate is within its validity period and the trust check passed."
    else:
        state, reason = CERT_UNABLE, "TLS was observed, but the certificate state could not be established."
    overdue = None
    if state == CERT_EXPIRED:
        if not_after is not None:
            overdue = max(0, int((now - not_after).total_seconds() // 86400))
        elif remaining is not None:
            overdue = abs(remaining)
    return {
        "state": state,
        "reason": reason,
        "remaining": remaining,
        "overdue": overdue,
        "not_before": not_before,
        "not_after": not_after,
    }


def dnssec_state(ds):
    """Map the DNSSEC engine's status to the required five report states."""
    if not isinstance(ds, dict) or not ds:
        return None, None
    status = str(ds.get("status") or "").upper()
    if "NOT APPLICABLE" in status:
        return "NOT APPLICABLE", G["info"]
    if "VALIDATED" in status and "NOT" not in status and "FAILED" not in status:
        return "SIGNED AND VALIDATED", G["verified"]
    if "NOT VALIDATED" in status:
        return "SIGNED BUT NOT VALIDATED", G["warning"]
    if "VALIDATION FAILED" in status or "INVALID" in status:
        return "SIGNED BUT VALIDATION FAILED", G["failed"]
    if "NOT ENABLED" in status:
        return "UNSIGNED", G["info"]
    if "NXDOMAIN" in status or "LOOKUP FAILED" in status:
        return "UNABLE TO VERIFY", G["inconclusive"]
    return "INCONCLUSIVE", G["inconclusive"]


def _port_group(row):
    status = str((row or {}).get("status") or "").upper()
    error = str((row or {}).get("error") or "").upper()
    if status == "FILTERED" and ("DNS" in error or "BLOCKED" in error):
        return "UNREACHABLE"
    return PORT_WORDS.get(status, status or "UNTESTED")


def _header_set(scan):
    http = (scan or {}).get("http") or {}
    headers = http.get("security_headers") or {}
    present_headers = {str(item).lower() for item in headers.get("present") or []}
    missing_headers = {str(item).lower() for item in headers.get("missing") or []}
    if not present_headers and not missing_headers:
        observed = (http.get("headers") or {})
        if observed:
            names = {str(key).lower() for key in observed}
            known = {
                "strict-transport-security", "content-security-policy",
                "x-frame-options", "x-content-type-options", "referrer-policy",
                "permissions-policy",
            }
            present_headers = names & known
            missing_headers = known - names
    return present_headers, missing_headers


# ---------------------------------------------------------------------------
# Redirect
# ---------------------------------------------------------------------------

def redirect_summary(scan):
    """Rows for the concise redirect block."""
    intel = ((scan or {}).get("http") or {}).get("redirect") or {}
    if not intel:
        return []
    completion = str(intel.get("completion") or "")
    if not intel.get("redirected"):
        if completion in ("FAILED", "LOOP", "LIMIT REACHED", "NOT TESTED", "NO DESTINATION"):
            return [(
                "field", f"{G['redirect']} Redirect check",
                f"FAILED · {intel.get('error') or 'no final response'}",
            )]
        return [("field", f"{G['redirect']} Redirect", "None detected")]
    rows = [
        ("field", f"{G['start']} Original", intel.get("original_url")),
        ("field", f"{G['status']} Status", status_text(intel.get("status"))),
        ("field", f"{G['destination']} Destination", intel.get("destination")),
        ("field", f"{G['hop']} Redirects", intel.get("redirects")),
    ]
    if intel.get("final_status") is not None:
        rows.append(("field", f"{G['status']} Final status", status_text(intel.get("final_status"))))
        if intel.get("final_url") and intel.get("final_url") != intel.get("destination"):
            rows.append(("field", f"{G['destination']} Final destination", intel.get("final_url")))
    if completion in ("LOOP", "LIMIT REACHED", "FAILED", "NO DESTINATION"):
        rows.append(("field", f"{G['warning']} Completion", completion))
    if intel.get("error"):
        rows.append(("note", "", f"Redirect error: {intel.get('error')}"))
    return rows


def redirect_detail(scan):
    """Per-hop redirect evidence for both HTTP and HTTPS probes."""
    evidence = ((scan or {}).get("http") or {}).get("redirects") or {}
    rows = []
    if any(
        (evidence.get(scheme) or {}).get("redirected")
        or (evidence.get(scheme) or {}).get("error")
        for scheme in ("https", "http")
    ):
        rows.append(("field", f"{G['redirect']} Redirect evidence", "per-hop trace"))
    for scheme in ("https", "http"):
        data = evidence.get(scheme) or {}
        if not data:
            continue
        completion = str(data.get("completion") or "")
        word = "None detected" if completion == "NONE" else (completion or "INCONCLUSIVE")
        rows.append(("field", f"{G['redirect']} {scheme.upper()} redirect", word))
        if data.get("redirected"):
            rows.append(("bullet", "", f"{G['start']} original {data.get('original_url')}"))
            for hop in data.get("hops") or []:
                status = status_text(hop.get("status"))
                target = hop.get("location")
                timing = hop.get("elapsed_ms")
                suffix = f" · {timing} ms" if isinstance(timing, int) else ""
                rows.append(("bullet", "", (
                    f"{G['hop']} {status} -> {target}{suffix}" if target
                    else f"{G['hop']} {status}{suffix}"
                )))
            if data.get("final_status") is not None:
                rows.append(("bullet", "", f"{G['destination']} final {status_text(data.get('final_status'))} · {data.get('final_url')}"))
            rows.append(("field", f"{G['hop']} Hop count", data.get("redirects")))
        elif data.get("error"):
            rows.append(("bullet", "", f"{G['failed']} error {data.get('error')}"))
    return rows


# ---------------------------------------------------------------------------
# DNS
# ---------------------------------------------------------------------------

DNS_GLYPHS = {
    "A": G["location"],
    "AAAA": G["ip"],
    "CNAME": G["redirect"],
    "MX": G["mail"],
    "NS": G["server"],
    "TXT": G["txt"],
    "SOA": G["issuer"],
    "CAA": G["security"],
    "PTR": G["request"],
}

DNS_LABELS = {
    "A": "A RECORDS",
    "AAAA": "AAAA RECORDS",
    "CNAME": "CNAME RECORD",
    "MX": "MX RECORDS",
    "NS": "NS RECORDS",
    "TXT": "TXT RECORDS",
    "SOA": "SOA RECORD",
    "CAA": "CAA RECORDS",
    "PTR": "PTR RECORD",
}


def _ptr_rows(dns):
    rows = []
    missing = []
    for row in (dns.get("PTR") or {}).get("values") or []:
        if not isinstance(row, dict):
            continue
        names = [str(name) for name in row.get("values") or [] if present(name)]
        ip = row.get("ip")
        error = str(row.get("error") or "").upper()
        if names:
            rows.append(("field", f"{G['request']} PTR {ip}", ", ".join(names)))
        elif present(ip):
            if error in ("", "NXDOMAIN", "NO_ANSWER", "NO_PTR_RECORD", "NO_IPS"):
                missing.append(str(ip))
            else:
                rows.append(("field", f"{G['warning']} PTR {ip}", f"Lookup failed ({error})"))
    if missing:
        rows.append(("note", "", f"No PTR record returned for {len(missing)} resolved address(es)."))
    return rows


def dns_rows(scan, include_dnssec=True):
    scan = scan or {}
    dns = scan.get("dns") or {}
    if is_ip_target(scan):
        rows = []
        if present(scan.get("reverse_dns")):
            rows.append(("field", f"{G['request']} Reverse DNS", scan.get("reverse_dns")))
        else:
            error = str(scan.get("reverse_dns_error") or "").upper()
            if error in ("", "NO_PTR_RECORD", "NO_PTR", "NO_IPS"):
                rows.append(("note", "", "No PTR record was returned for this address."))
            else:
                rows.append(("field", f"{G['warning']} PTR lookup", f"FAILED · {error}"))
        rows.append(("note", "", "DNS records do not apply to an IP address target."))
        return rows, True
    if not isinstance(dns, dict) or not dns:
        return [("note", "", "DNS was not assessed in this scan.")], False

    dns_error = str(dns.get("error") or "").strip()
    namespace_value = str(scan.get("namespace") or "").strip()
    local_namespace = namespace_value in LOCAL_NAMESPACES
    record_types = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
    observed_types = [rtype for rtype in record_types if rtype in dns]
    if dns_error and not observed_types:
        # A failed resolver is not an empty answer.  Never report it as
        # "no records", which would turn an incomplete check into a negative
        # finding.
        if local_namespace:
            return [
                ("field", f"{G['network']} Namespace", namespace_value),
                ("note", "", scan.get("namespace_note") or
                 "A public resolver cannot verify a local namespace."),
                ("field", f"{G['dns']} Public DNS", f"FAILED · {dns_error}"),
            ], True
        return [("field", f"{G['failed']} DNS lookup", f"FAILED · {dns_error}")], True

    rows = []
    has_values = False
    missing = []
    failed = []
    nxdomain = []
    not_performed = []
    if dns_error:
        rows.append(("field", f"{G['warning']} DNS lookup", f"PARTIAL · {dns_error}"))
    for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
        if rtype not in dns:
            not_performed.append(rtype)
            continue
        record = dns.get(rtype) or {}
        value = _record_text(record)
        if value:
            rows.append(("field", f"{DNS_GLYPHS[rtype]} {DNS_LABELS[rtype]}", value))
            has_values = True
            continue
        error = str(record.get("error") or "").upper()
        if error == "NXDOMAIN":
            nxdomain.append(rtype)
        elif error in ("", "NO_ANSWER"):
            missing.append(rtype)
        else:
            failed.append((rtype, error or "LOOKUP FAILED"))
    if dns.get("null_mx") or dns.get("mx_is_null"):
        rows.append(("note", "", "NULL MX record: this domain accepts no mail."))
    rows.extend(_ptr_rows(dns))
    if "PTR" not in dns and not is_ip_target(scan):
        rows.append(("note", "", "PTR lookup was not performed in this scan."))

    if nxdomain and not has_values:
        if local_namespace:
            rows.insert(0, ("field", f"{G['network']} Namespace", namespace_value))
            if present(scan.get("namespace_note")):
                rows.insert(1, ("note", "", scan.get("namespace_note")))
            rows.insert(2, ("field", f"{G['dns']} Public DNS",
                            "NXDOMAIN · not resolvable from the production VPS"))
        else:
            rows.insert(0, ("field", f"{G['failed']} Domain status", "NXDOMAIN · the domain does not exist"))
    elif nxdomain:
        rows.append(("note", "", f"NXDOMAIN returned for: {', '.join(nxdomain)}."))
    if missing:
        rows.append(("note", "", f"No record returned for: {', '.join(missing)}."))
    if not_performed:
        rows.append(("note", "", f"Not queried in this scan: {', '.join(not_performed)}."))
    if failed:
        rows.append(("field", f"{G['warning']} Failed queries",
                     ", ".join(f"{rtype} ({error})" for rtype, error in failed)))
    if not has_values and not nxdomain and not failed and not dns_error:
        rows.append(("note", "", "The resolver returned no records for this name."))

    resolver = dns.get("resolver") or {}
    resolver_addresses = resolver.get("addresses") if isinstance(resolver, dict) else None
    if present(resolver_addresses):
        rows.append(("field", f"{G['domain']} DNS resolver",
                     ", ".join(str(item) for item in resolver_addresses)))
    else:
        rows.append(("field", f"{G['domain']} DNS resolver",
                     "System resolver (address not exposed)"))
    registration = scan.get("registration") or {}
    if present(registration.get("registrar")):
        rows.append(("field", f"{G['provider']} Registrar", registration.get("registrar")))
    if present(registration.get("registered_at")):
        rows.append(("field", f"{G['expiry']} Registered", registration.get("registered_at")))
    ds = dns.get("dnssec") or scan.get("dnssec") or {}
    if ds and include_dnssec:
        word, mark = dnssec_state(ds)
        rows.append(("field", f"{G['dnssec']} DNSSEC", _status_mark(mark, word)))
    rc = dns.get("resolver_comparison") or {}
    if rc.get("status"):
        comparison = str(rc.get("status"))
        if comparison == "DISAGREEMENT":
            comparison = f"{G['warning']} DISAGREEMENT"
        elif comparison == "INCONCLUSIVE":
            comparison = f"{G['inconclusive']} INCONCLUSIVE"
        rows.append(("field", f"{G['info']} Resolver comparison", comparison))
    return rows, bool(has_values or nxdomain or failed or missing or dns_error)


# ---------------------------------------------------------------------------
# DNSSEC
# ---------------------------------------------------------------------------

def dnssec_rows(scan):
    scan = scan or {}
    namespace_value = str(scan.get("namespace") or "").strip()
    if namespace_value in LOCAL_NAMESPACES:
        return [
            ("field", f"{G['network']} Namespace", namespace_value),
            ("field", f"{G['dnssec']} Validation status",
             f"{G['inconclusive']} NOT APPLICABLE"),
            ("note", "",
             "Public DNSSEC does not validate a local or custom namespace. "
             "There is no public zone to sign until the name resolves from an "
             "authorized local vantage."),
        ], True
    dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    ds = dns.get("dnssec") or scan.get("dnssec") or {}
    if not isinstance(ds, dict) or not ds:
        return [("note", "", "DNSSEC was not assessed in this scan.")], False
    word, mark = dnssec_state(ds)
    rows = [
        ("field", f"{G['domain']} Domain", host_name(scan)),
        ("field", f"{G['dnssec']} Validation status", _status_mark(mark, word)),
    ]
    if present(ds.get("reason")):
        rows.append(("field", f"{G['info']} Conclusion", ds.get("reason")))
    if present(ds.get("signed_zone")):
        rows.append(("field", f"{G['domain']} Signed zone", ds.get("signed_zone")))
    if present(ds.get("insecure_at")):
        rows.append(("field", f"{G['warning']} Insecure delegation", ds.get("insecure_at")))
    if word == "NOT APPLICABLE":
        return rows, True

    keys = ds.get("dnskey_records") or []
    key_count = ds.get("dnskey_count")
    if key_count is None:
        key_count = len(keys)
    key_text = f"{key_count} DNSKEY record(s)"
    if keys:
        key_text += " · " + ", ".join(
            f"tag {key.get('key_tag')} / {key.get('algorithm')}"
            for key in keys[:4] if isinstance(key, dict)
        )
    rows.append(("field", f"{G['cipher']} DNSKEY evidence", key_text))

    ds_records = ds.get("ds_records") or []
    ds_count = ds.get("ds_count")
    if ds_count is None:
        ds_count = len(ds_records)
    ds_text = f"{ds_count} parent DS record(s)"
    if ds_records:
        ds_text += " · " + ", ".join(
            f"tag {rec.get('key_tag')} / {rec.get('algorithm')}"
            for rec in ds_records[:4] if isinstance(rec, dict)
        )
    rows.append(("field", f"{G['issuer']} Parent DS evidence", ds_text))

    signatures = ds.get("signatures") or []
    sig_text = f"{len(signatures)} RRSIG record(s)"
    sig_status = ds.get("signature_status")
    if present(sig_status):
        sig_text += f" · {sig_status}"
    if signatures:
        first = signatures[0]
        if isinstance(first, dict):
            state = "expired" if first.get("expired") else (
                "not yet valid" if first.get("not_yet_valid") else "valid"
            )
            sig_text += f" · {first.get('type_covered')} key {first.get('key_tag')} ({state})"
    rows.append(("field", f"{G['txt']} RRSIG evidence", sig_text))

    ad_label = str(ds.get("ad_label") or "").strip()
    if ad_label:
        ad_text = ad_label.replace("RESOLVER-REPORTED VALIDATION (AD FLAG)", "AD flag set")
        ad_text = ad_text.replace("NO AD FLAG FROM RESOLVER", "AD flag not set")
        ad_text = ad_text.replace("RESOLVER AD FLAG UNKNOWN", "AD flag not observed")
        rows.append(("field", f"{G['domain']} Resolver validation", ad_text))
    source = str(ds.get("validation_source") or "").strip()
    if present(source) and "RECORDS AND RESOLVER" not in source.upper():
        rows.append(("field", f"{G['info']} Validation source", source))
    steps = ds.get("chain_steps") or []
    for step in steps[:3]:
        if isinstance(step, dict):
            rows.append(("bullet", "", (
                f"{G['hop']} {step.get('zone')}: DS {step.get('ds')}, "
                f"DNSKEY {step.get('dnskey')}, signature {step.get('signature')}"
            )))
    if ds.get("denial_proof"):
        proof = ds.get("denial_proof") or {}
        rows.append(("field", f"{G['info']} Denial proof",
                     f"{proof.get('result')} ({proof.get('proof') or 'none'})"))
    if word in ("SIGNED BUT VALIDATION FAILED", "INCONCLUSIVE", "UNABLE TO VERIFY"):
        for error in (ds.get("local_errors") or [])[:3]:
            rows.append(("field", f"{G['warning']} Validation issue", error))
    if word == "SIGNED AND VALIDATED":
        rows.append(("note", "", "A resolver AD flag alone is not proof; this result was verified locally."))
    elif ad_label and "REPORTED VALIDATION" in ad_label.upper():
        rows.append(("note", "", "The resolver AD flag is not local chain validation."))
    return rows, True


# ---------------------------------------------------------------------------
# IP, hosting and technology
# ---------------------------------------------------------------------------

def _format_country(value):
    try:
        from intelligence.ip_intelligence.ip_intel import format_country
        return format_country(value)
    except Exception:
        return text_value(value)


def _format_hosting(value):
    try:
        from intelligence.ip_intelligence.ip_intel import format_hosting
        return format_hosting(value)
    except Exception:
        return text_value(value)


def _split_asn(value):
    try:
        from intelligence.ip_intelligence.ip_intel import split_asn
        return split_asn(value)
    except Exception:
        return text_value(value), None


def ip_rows(scan):
    scan = scan or {}
    ipi = scan.get("ip_intel") or {}
    rows = []
    addresses = _addresses(scan)
    if addresses:
        rows.append(("field", f"{G['ip']} IP address", ", ".join(addresses)))
    if present(scan.get("reverse_dns")):
        rows.append(("field", f"{G['request']} Reverse DNS", scan.get("reverse_dns")))
    if ipi.get("error"):
        rows.append(("field", f"{G['warning']} IP intelligence", f"Unavailable · {ipi.get('error')}"))
        return rows, True
    classification = ipi.get("classification") or {}
    if isinstance(classification, dict) and classification.get("public") is not None:
        scope = "Public" if classification.get("public") else "Private or reserved"
        rows.append(("field", f"{G['info']} Address scope", scope))
    country = _format_country(ipi.get("country"))
    if present(country):
        rows.append(("field", f"{G['location']} Country", country))
    place = " · ".join(str(item) for item in (ipi.get("city"), ipi.get("region")) if present(item))
    if place:
        rows.append(("field", f"{G['location']} Location", place))
    if present(ipi.get("isp")):
        rows.append(("field", f"{G['provider']} ISP", ipi.get("isp")))
    if present(ipi.get("org")):
        rows.append(("field", f"{G['provider']} Organization", ipi.get("org")))
    asn, asn_org = _split_asn(ipi.get("asn"))
    if present(asn):
        rows.append(("field", f"{G['job']} ASN", asn))
    if not present(ipi.get("org")) and present(asn_org):
        rows.append(("field", f"{G['provider']} Organization", asn_org))
    hosting = _format_hosting(ipi)
    if present(hosting):
        rows.append(("field", f"{G['provider']} Hosting", hosting))
    rdap = ipi.get("rdap") or {}
    if rdap:
        registry = []
        for key, label in (
            ("name", "name"), ("handle", "handle"), ("type", "type"),
            ("org_name", "organization"), ("abuse_contact", "abuse contact"),
        ):
            if present(rdap.get(key)):
                registry.append(f"{label} {rdap.get(key)}")
        if present(rdap.get("cidr")):
            registry.append(f"range {rdap.get('cidr')}")
        elif present(rdap.get("startAddress")) or present(rdap.get("endAddress")):
            registry.append(f"range {rdap.get('startAddress') or '?'} - {rdap.get('endAddress') or '?'}")
        if registry:
            rows.append(("field", f"{G['history']} RDAP", " · ".join(registry)))
    if not rows:
        return [("note", "", "No IP or hosting intelligence was recorded in this scan.")], False
    return rows, True


def tech_rows(scan):
    scan = scan or {}
    http = scan.get("http") or {}
    st = scan.get("server_tech") or {}
    rows = []
    server = http.get("server_header") or st.get("server_header")
    if present(server):
        rows.append(("field", f"{G['server']} Server software", server))
    technologies = st.get("technologies") or []
    confirmed = st.get("confirmed_technologies")
    possible = st.get("possible_technologies")
    if not isinstance(confirmed, list) or not isinstance(possible, list):
        classification = str(st.get("classification") or "").upper()
        if classification == "POSSIBLE":
            confirmed, possible = [], list(technologies)
        else:
            confirmed, possible = list(technologies), []
    if present(confirmed):
        rows.append(("field", f"{G['verified']} Confirmed technologies", confirmed))
    if present(possible):
        rows.append(("field", f"{G['warning']} Possible fingerprints", possible))
    if not present(confirmed) and not present(possible) and present(technologies):
        rows.append(("field", f"{G['tech']} Detected technologies", technologies))
    classification = str(st.get("classification") or "").upper()
    if present(classification) and classification not in ("UNKNOWN",):
        rows.append(("field", f"{G['info']} Fingerprint", classification))
    if present(st.get("confidence")) and present(technologies):
        rows.append(("field", f"{G['status']} Fingerprint confidence", st.get("confidence")))
    evidence = st.get("evidence") or []
    if present(evidence):
        if isinstance(evidence, (list, tuple)):
            rows.append(("bullet", "", f"{G['info']} Supporting evidence: {', '.join(str(item) for item in evidence[:8])}"))
        else:
            rows.append(("bullet", "", f"{G['info']} Supporting evidence: {evidence}"))
    if present(scan.get("os_indicator")):
        rows.append(("field", f"{G['server']} OS indicator", scan.get("os_indicator")))
    if not rows:
        if http.get("http_status") is not None or http.get("https_status") is not None:
            return [("note", "", "No server or technology fingerprint was disclosed.")], True
        return [("note", "", "No HTTP response was available for technology fingerprinting.")], False
    return rows, True


# ---------------------------------------------------------------------------
# HTTP and TLS
# ---------------------------------------------------------------------------

def _cookie_fields(cookies):
    rows = []
    for cookie in cookies or []:
        if not isinstance(cookie, dict):
            continue
        name = cookie.get("name") or "cookie"
        parts = []
        for key in ("domain", "path", "expires", "max_age"):
            if present(cookie.get(key)):
                parts.append(f"{key} {cookie.get(key)}")
        if cookie.get("secure") is True:
            parts.append("Secure")
        if cookie.get("httponly") is True:
            parts.append("HttpOnly")
        if present(cookie.get("samesite")):
            parts.append(f"SameSite {cookie.get('samesite')}")
        rows.append(("field", f"{G['cookie']} Cookie {name}", " · ".join(parts) or "observed"))
    return rows


CACHE_CONTROL_DIRECTIVES = (
    "public", "private", "no-cache", "no-store", "max-age", "s-maxage",
    "must-revalidate", "proxy-revalidate", "immutable",
    "stale-while-revalidate", "stale-if-error",
)

CACHE_HEADER_ROWS = (
    ("expires", G["expiry"], "Expires"),
    ("age", G["status"], "Age"),
    ("etag", G["tag"], "ETag"),
    ("last-modified", G["time"], "Last-Modified"),
    ("vary", G["hop"], "Vary"),
    ("pragma", G["info"], "Pragma"),
    ("cf-cache-status", G["cdn"], "CF-Cache-Status"),
    ("x-cache", G["cdn"], "X-Cache"),
    ("x-cache-hits", G["status"], "X-Cache-Hits"),
    ("x-served-by", G["cdn"], "X-Served-By"),
    ("via", G["connection"], "Via"),
    ("cdn-cache-control", G["cdn"], "CDN-Cache-Control"),
    ("surrogate-control", G["cdn"], "Surrogate-Control"),
)


def _cache_directives(value):
    """Parse a real Cache-Control value into a directive -> value mapping."""
    directives = {}
    for part in str(value or "").split(","):
        part = part.strip()
        if not part:
            continue
        name, _, argument = part.partition("=")
        name = name.strip().lower()
        argument = argument.strip().strip('"')
        if not name:
            continue
        directives[name] = argument or "present"
    return directives


def _cache_interpretation(headers, directives):
    """Header-based cache meaning, without inventing a HIT or MISS."""
    words = []
    if "no-store" in directives:
        words.append("explicitly non-cacheable (no-store)")
    elif "no-cache" in directives:
        words.append("revalidation required before reuse (no-cache)")
    elif "private" in directives:
        words.append("private/browser caching only")
    elif "public" in directives or "s-maxage" in directives:
        words.append("shared caching permitted")
    elif "max-age" in directives:
        words.append("cache lifetime declared by max-age")

    if "must-revalidate" in directives or "proxy-revalidate" in directives:
        words.append("stale reuse requires revalidation")
    if "immutable" in directives:
        words.append("response marked immutable while fresh")
    if "stale-while-revalidate" in directives:
        words.append("stale-while-revalidate window declared")
    if "stale-if-error" in directives:
        words.append("stale-if-error fallback declared")
    if present(headers.get("age")):
        words.append(f"Age header reports {headers.get('age')} seconds of cache age")
    if present(headers.get("cf-cache-status")):
        words.append(f"CDN cache status {headers.get('cf-cache-status')}")
    if present(headers.get("x-cache")):
        words.append(f"intermediary cache header {headers.get('x-cache')}")
    if not words:
        if present(headers.get("expires")) or present(headers.get("etag")) or present(headers.get("last-modified")):
            words.append("validator or expiry header present without an explicit Cache-Control policy")
        else:
            words.append("no explicit cache policy in the response headers; actual cache behaviour is not proven")
    return "; ".join(words)


def cache_rows(scan, include_interpretation=True):
    """Detailed HTTP cache evidence from the headers actually returned."""
    http = (scan or {}).get("http") or {}
    headers = http.get("cache_headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    cache_control = headers.get("cache-control")
    directives = _cache_directives(cache_control)
    rows = []
    if present(cache_control):
        rows.append(("field", f"{G['cache']} Cache-Control", cache_control))
    for name in CACHE_CONTROL_DIRECTIVES:
        if name in directives:
            value = directives[name]
            if name in ("max-age", "s-maxage", "stale-while-revalidate", "stale-if-error"):
                value = f"{value} seconds"
            label = {
                "max-age": "Max-Age",
                "s-maxage": "Shared Cache Lifetime",
                "public": "Public",
                "private": "Private",
                "no-cache": "No-Cache",
                "no-store": "No-Store",
                "must-revalidate": "Must-Revalidate",
                "proxy-revalidate": "Proxy-Revalidate",
                "immutable": "Immutable",
                "stale-while-revalidate": "Stale-While-Revalidate",
                "stale-if-error": "Stale-If-Error",
            }.get(name, name.title())
            glyph = G["ttl"] if "max-age" in name else G["cache"]
            rows.append(("field", f"{glyph} {label}", value))
    for key, glyph, label in CACHE_HEADER_ROWS:
        if present(headers.get(key)):
            rows.append(("field", f"{glyph} {label}", headers.get(key)))
    if include_interpretation and (rows or http.get("http_status") is not None
                                   or http.get("https_status") is not None):
        rows.append(("field", f"{G['verified']} Cache interpretation",
                     _cache_interpretation(headers, directives)))
        rows.append(("note", "", "Header-based interpretation; no repeated request was used to measure a cache HIT or MISS."))
    return rows


def cache_overview_rows(scan):
    """A short first-page cache summary backed by the same headers."""
    http = (scan or {}).get("http") or {}
    headers = http.get("cache_headers") or {}
    if not isinstance(headers, dict):
        headers = {}
    directives = _cache_directives(headers.get("cache-control"))
    rows = []
    if present(headers.get("cache-control")):
        rows.append(("field", f"{G['cache']} Cache-Control", headers.get("cache-control")))
    if "max-age" in directives:
        rows.append(("field", f"{G['ttl']} Max-Age", f"{directives['max-age']} seconds"))
    if "s-maxage" in directives:
        rows.append(("field", f"{G['ttl']} Shared Cache", f"{directives['s-maxage']} seconds"))
    if present(headers.get("cf-cache-status")):
        rows.append(("field", f"{G['cdn']} CDN cache", headers.get("cf-cache-status")))
    if present(headers.get("age")):
        rows.append(("field", f"{G['status']} Age", f"{headers.get('age')} seconds"))
    if present(headers.get("expires")):
        rows.append(("field", f"{G['expiry']} Expires", headers.get("expires")))
    if not rows and (
        http.get("http_status") is not None or http.get("https_status") is not None
    ):
        rows.append(("field", f"{G['cache']} Cache policy", "No explicit cache headers returned"))
    if rows:
        rows.append(("field", f"{G['verified']} Interpretation",
                     _cache_interpretation(headers, directives)))
    return rows


def http_rows(scan, include_security_headers=True, include_redirect_detail=True, include_timings=True, include_redirect_summary=True, include_server=True):
    scan = scan or {}
    http = scan.get("http") or {}
    if not http:
        return [("note", "", "HTTP and HTTPS were not assessed in this scan.")], False
    tested = safe_url(http.get("tested_url")) or target_url(scan)
    rows = []
    if present(tested):
        rows.append(("field", f"{G['start']} Tested URL", tested))
    method = http.get("request_method") or ("GET" if (http.get("http_status") is not None or http.get("https_status") is not None) else "GET (attempted)")
    rows.append(("field", f"{G['request']} Request method", method))
    if http.get("http_status") is not None:
        rows.append(("field", f"{G['status']} HTTP status", status_text(http.get("http_status"))))
    if http.get("https_status") is not None:
        rows.append(("field", f"{G['status']} HTTPS status", status_text(http.get("https_status"))))
    if present(final_url(scan)):
        rows.append(("field", f"{G['destination']} Final URL", final_url(scan)))
    if include_server and present(http.get("server_header")):
        rows.append(("field", f"{G['server']} Server", http.get("server_header")))
    if include_redirect_summary:
        for row in redirect_summary(scan):
            rows.append(row)
    if present(http.get("content_type")):
        rows.append(("field", f"{G['info']} Content type", http.get("content_type")))
    if present(http.get("content_length")):
        rows.append(("field", f"{G['info']} Content length", http.get("content_length")))
    if present(http.get("page_title")):
        rows.append(("field", f"{G['info']} Page title", http.get("page_title")))
    if present(http.get("canonical")):
        rows.append(("field", f"{G['destination']} Canonical URL", safe_url(http.get("canonical"))))
    if present(http.get("compression")):
        rows.append(("field", f"{G['performance']} Compression", http.get("compression")))
    rows.extend(cache_rows(scan))
    rows.extend(_cookie_fields(http.get("cookies")))

    present_headers, missing_headers = _header_set(scan)
    if include_security_headers and (present_headers or missing_headers):
        if present_headers:
            rows.append(("field", f"{G['security']} Security headers set", ", ".join(sorted(present_headers))))
        if missing_headers:
            rows.append(("field", f"{G['warning']} Security headers not set", ", ".join(sorted(missing_headers))))
    if present(http.get("websocket")):
        rows.append(("field", f"{G['connection']} WebSocket upgrade", http.get("websocket")))
    observed_headers = http.get("headers")
    if include_security_headers and isinstance(observed_headers, dict) and observed_headers:
        header_bits = [
            f"{key}: {value}" for key, value in list(observed_headers.items())[:15]
        ]
        header_text = "; ".join(header_bits)
        if len(header_text) > 600:
            header_text = header_text[:600] + "..."
        rows.append(("field", f"{G['request']} Response headers", header_text))
    if include_timings:
        timings = http.get("timings") if isinstance(http.get("timings"), dict) else {}
        for key, emoji, label in (
            ("dns_ms", G["dns"], "DNS resolution"),
            ("tcp_ms", G["connection"], "TCP connection"),
            ("tls_ms", G["tls"], "TLS handshake"),
            ("ttfb_ms", G["request"], "Time to first byte"),
        ):
            value = _timing(timings.get(key))
            if value:
                rows.append(("field", f"{emoji} {label}", value))
        response = _timing(http.get("response_time_ms"))
        if response:
            rows.append(("field", f"{G['time']} Total request time", response))
    methods = http.get("supported_methods") or []
    if present(methods):
        rows.append(("field", f"{G['request']} OPTIONS allows", methods))
    head_status = http.get("head_status")
    if head_status is not None:
        rows.append(("field", f"{G['request']} HEAD status", status_text(head_status)))
    for record in (http.get("engines") or [])[:4]:
        if not isinstance(record, dict):
            continue
        if record.get("status") is not None:
            state = f"HTTP {record.get('status')}"
            if record.get("reason"):
                state += " · " + str(record.get("reason")).replace("_", " ")
        else:
            state = str(record.get("reason") or "no response").replace("_", " ")
        parts = [
            str(record.get("engine") or "engine"),
            str(record.get("version") or "version unknown"),
            str(record.get("role") or "request").replace("_", " "),
            state,
        ]
        if record.get("peer_verified") is False:
            parts.append("peer address not asserted")
        rows.append(("field", f"{G['tech']} Engine", " · ".join(parts)))
    api_engine = http.get("api_engine") or {}
    if api_engine.get("engine"):
        rows.append(("field", f"{G['request']} API engine", (
            f"{api_engine.get('engine')} {api_engine.get('version') or ''} · "
            f"HTTP {api_engine.get('status')} · "
            f"{'JSON' if api_engine.get('content_type') else 'no content type'}"
        ).strip()))
    if include_redirect_detail:
        rows.extend(redirect_detail(scan))
    errors = [str(item) for item in (http.get("errors") or []) if present(item)]
    if errors:
        for error in errors[:3]:
            rows.append(("field", f"{G['failed']} Request error", error))
    namespace_value = str(scan.get("namespace") or "").strip()
    if namespace_value in LOCAL_NAMESPACES:
        rows.append(("note", "",
                     "This is a local or custom namespace. The production VPS "
                     "cannot route to it, so an unreachable request here is not "
                     "proof that the host is offline."))
    if not rows or (len(rows) == 1 and rows[0][0] == "field" and rows[0][1].endswith("Tested URL")):
        return [("note", "", "No HTTP or HTTPS response was observed.")], True
    return rows, True


def tls_rows(scan):
    scan = scan or {}
    state = certificate_state(scan)
    http = scan.get("http") or {}
    established = bool(
        scan.get("tls_version") or scan.get("cert_not_after")
        or scan.get("certificate_status") or scan.get("certificate_error")
        or http.get("https_status") is not None
    )
    if not established:
        return [("note", "", "No TLS handshake was established for this host.")], False
    rows = [("field", f"{G['host']} Host", host_name(scan))]
    mark = CERT_MARKS.get(state["state"], G["inconclusive"])
    rows.append(("field", f"{G['tls']} Certificate status", _status_mark(mark, state["state"])))
    verification = str(scan.get("tls_verification") or scan.get("trust_status") or "").upper()
    if state["state"] == CERT_HOSTNAME_MISMATCH:
        rows.append(("field", f"{G['security']} Hostname verification", f"{G['failed']} MISMATCH"))
    elif state["state"] == CERT_VALID and (
        not verification or verification == "VERIFIED"
        or verification.startswith("TLS VERIFIED")
    ):
        rows.append(("field", f"{G['security']} Hostname verification", f"{G['verified']} VERIFIED"))
    else:
        rows.append(("field", f"{G['security']} Hostname verification", f"{G['inconclusive']} UNABLE TO VERIFY"))
    if present(scan.get("sni")):
        rows.append(("field", f"{G['tls']} SNI", scan.get("sni")))
    if present(scan.get("cert_issuer")):
        rows.append(("field", f"{G['issuer']} Issuer", scan.get("cert_issuer")))
    if present(scan.get("cert_subject")):
        rows.append(("field", f"{G['subject']} Subject", scan.get("cert_subject")))
    if state["not_before"] is not None:
        rows.append(("field", f"{G['expiry']} Valid from", state["not_before"].isoformat()))
    if state["not_after"] is not None:
        rows.append(("field", f"{G['expiry']} Expires on", state["not_after"].isoformat()))
    if state["remaining"] is not None:
        if state["state"] == CERT_EXPIRED and state["overdue"] is not None:
            overdue = state["overdue"]
            rows.append(("field", f"{G['countdown']} Days overdue", (
                "less than 1 day" if overdue == 0 else f"{overdue} days"
            )))
        else:
            rows.append(("field", f"{G['countdown']} Remaining validity", f"{state['remaining']} days"))
    if present(scan.get("tls_version")):
        rows.append(("field", f"{G['tls']} TLS version", scan.get("tls_version")))
    if present(scan.get("cipher") or scan.get("cipher_suite")):
        rows.append(("field", f"{G['cipher']} Cipher suite", scan.get("cipher") or scan.get("cipher_suite")))
    sans = scan.get("cert_san")
    if present(sans):
        rows.append(("field", f"{G['subject']} SANs", sans))
    chain = scan.get("certificate_chain") or scan.get("cert_chain")
    if isinstance(chain, (list, tuple)) and chain:
        rows.append(("field", f"{G['issuer']} Certificate chain",
                     f"{len(chain)} certificate(s) presented by the endpoint"))
        for index, item in enumerate(chain[:5], start=1):
            if not isinstance(item, dict):
                continue
            subject = item.get("subject") or "subject not disclosed"
            issuer = item.get("issuer") or "issuer not disclosed"
            rows.append(("bullet", "", f"{G['subject']} {index}. {subject} — issued by {issuer}"))
        rows.append(("note", "", (
            "The chain is the sequence the endpoint presented; trust is decided "
            "by the verified handshake above."
        )))
    elif present(chain):
        rows.append(("field", f"{G['issuer']} Certificate chain", chain))
    else:
        rows.append(("note", "", "The certificate chain was not collected for this handshake."))
    if present(scan.get("certificate_error")):
        rows.append(("field", f"{G['failed']} Certificate error", scan.get("certificate_error")))
    if state["state"] != CERT_VALID:
        rows.append(("note", "", state["reason"]))
    return rows, True


# ---------------------------------------------------------------------------
# Ports
# ---------------------------------------------------------------------------

def _port_service(row):
    service = row.get("service") or "not identified"
    product = " ".join(str(item) for item in (row.get("product"), row.get("version")) if present(item))
    if product:
        service += f" · {product}"
    return service


def port_rows(scan):
    scan = scan or {}
    ports = scan.get("ports")
    if isinstance(ports, dict) and ports.get("error"):
        return [("field", f"{G['failed']} Port check", f"FAILED · {ports.get('error')}")], True
    if not isinstance(ports, list) or not ports:
        return [("field", f"{G['inconclusive']} Port scan",
                 "NOT TESTED · no port scan was performed")], True
    groups = {"OPEN": [], "CLOSED": [], "FILTERED": [], "UNREACHABLE": [], "UNTESTED": []}
    for row in ports:
        if isinstance(row, dict):
            groups.setdefault(_port_group(row), []).append(row)
    open_ports = sorted(groups.get("OPEN") or [], key=lambda item: item.get("port") or 0)
    closed = sorted(groups.get("CLOSED") or [], key=lambda item: item.get("port") or 0)
    filtered = sorted(groups.get("FILTERED") or [], key=lambda item: item.get("port") or 0)
    unreachable = sorted(groups.get("UNREACHABLE") or [], key=lambda item: item.get("port") or 0)
    untested = sorted(groups.get("UNTESTED") or [], key=lambda item: item.get("port") or 0)
    rows = [("field", f"{G['info']} Ports tested", len(ports))]
    rows.append(("field", f"{G['port_open']} Open", ", ".join(str(row.get("port")) for row in open_ports) or "None"))
    for row in open_ports:
        port = row.get("port")
        detail = [f"OPEN · {_port_service(row)}"]
        if present(row.get("confidence")) and str(row.get("confidence")).upper() != "NONE":
            detail.append(f"confidence {row.get('confidence')}")
        if row.get("latency_ms") is not None:
            detail.append(f"{row.get('latency_ms')} ms")
        if present(row.get("response_behavior")):
            detail.append(str(row.get("response_behavior")))
        rows.append(("field", f"{G['port_open']} Port {port}/{row.get('transport') or 'TCP'}", " · ".join(detail)))
        if present(row.get("banner")):
            rows.append(("bullet", "", f"{G['request']} {str(row.get('banner'))[:180]}"))
        evidence = row.get("evidence") or []
        if present(evidence):
            rows.append(("bullet", "", f"{G['info']} Evidence: {', '.join(str(item) for item in evidence[:6])}"))
        tls = row.get("tls") or {}
        if tls:
            tls_bits = [str(item) for item in (
                tls.get("trust"), tls.get("tls_version"),
                f"issuer {tls.get('cert_issuer')}" if present(tls.get("cert_issuer")) else None,
            ) if present(item)]
            if tls_bits:
                rows.append(("bullet", "", f"{G['tls']} {' · '.join(tls_bits)}"))
            if present(tls.get("error")):
                rows.append(("bullet", "", f"{G['failed']} {tls.get('error')}"))
    if closed:
        rows.append(("field", f"{G['port_closed']} Closed", ", ".join(f"{row.get('port')}/TCP" for row in closed)))
    if filtered:
        rows.append(("field", f"{G['port_filtered']} Filtered", ", ".join(f"{row.get('port')}/TCP" for row in filtered)))
    if unreachable:
        reasons = []
        for row in unreachable:
            reason = row.get("error") or "connection error"
            reasons.append(f"{row.get('port')}/TCP ({reason})")
        rows.append(("field", f"{G['failed']} Unreachable", ", ".join(reasons)))
    if untested:
        rows.append(("field", f"{G['inconclusive']} Untested", ", ".join(f"{row.get('port')}/TCP" for row in untested)))
    rows.append(("note", "", "An open port is not proof of a vulnerable service."))
    return rows, True


# ---------------------------------------------------------------------------
# Security, CDN and performance
# ---------------------------------------------------------------------------

def security_findings(scan):
    """Confirmed, potential, failed and inconclusive checks from real evidence."""
    scan = scan or {}
    http = scan.get("http") or {}
    confirmed, potential, failed, inconclusive = [], [], [], []
    state = certificate_state(scan)
    if state["state"] == CERT_VALID:
        confirmed.append("TLS certificate is valid and matches the hostname.")
    elif state["state"] == CERT_EXPIRED:
        confirmed.append("TLS certificate has expired.")
    elif state["state"] == CERT_HOSTNAME_MISMATCH:
        confirmed.append("TLS certificate does not match the hostname.")
    elif state["state"] == CERT_INVALID:
        confirmed.append("TLS certificate trust verification failed.")
    elif state["state"] == CERT_NOT_YET_VALID:
        confirmed.append("TLS certificate is not yet valid.")

    https_status = http.get("https_status")
    http_status = http.get("http_status")
    present_headers, missing_headers = _header_set(scan)
    if https_status is not None:
        if "strict-transport-security" in missing_headers:
            potential.append("HSTS is not set on the HTTPS response.")
        key_missing = [
            name for name in (
                "content-security-policy", "x-frame-options",
                "x-content-type-options", "referrer-policy",
            ) if name in missing_headers
        ]
        if key_missing:
            potential.append(f"Missing header protections: {', '.join(key_missing)}.")
        if http_status is not None and not http.get("http_to_https_redirect"):
            potential.append("HTTP is served without an HTTPS redirect.")
        version = str(scan.get("tls_version") or "").upper()
        if version in ("TLSV1", "TLSV1.1", "SSLv3", "SSLV3"):
            potential.append(f"Legacy TLS version negotiated: {scan.get('tls_version')}.")
    elif http_status is not None:
        potential.append("HTTPS did not respond; the service is reachable over HTTP only.")
    else:
        inconclusive.append("HTTP security headers were not checked because no HTTP response was observed.")

    if not (scan.get("tls_version") or https_status is not None):
        inconclusive.append("TLS trust was not verified because no TLS handshake was established.")
    if state["state"] in (CERT_UNAVAILABLE, CERT_UNABLE) and https_status is not None:
        inconclusive.append("The certificate could not be evaluated from the recorded handshake data.")

    errors = [str(item) for item in (http.get("errors") or []) if present(item)]
    for error in errors[:2]:
        failed.append(f"Request check failed: {error}")
    return {
        "confirmed": confirmed,
        "potential": potential,
        "failed": failed,
        "inconclusive": inconclusive,
    }


def security_rows(scan):
    findings = security_findings(scan)
    rows = []
    for key, emoji, title in (
        ("confirmed", G["verified"], "Confirmed findings"),
        ("potential", G["warning"], "Potential risks"),
        ("failed", G["failed"], "Failed checks"),
        ("inconclusive", G["inconclusive"], "Inconclusive checks"),
    ):
        values = findings.get(key) or []
        if not values:
            continue
        rows.append(("field", f"{emoji} {title}", values[0]))
        for value in values[1:6]:
            rows.append(("bullet", "", value))
    if not rows:
        rows.append(("note", "", "No security findings were established by the checks that ran."))
    checks_ran = bool(
        (scan.get("http") or {}).get("http_status") is not None
        or (scan.get("http") or {}).get("https_status") is not None
        or scan.get("tls_version") or scan.get("certificate_status")
    )
    return rows, checks_ran


def cdn_rows(scan):
    scan = scan or {}
    cdn = scan.get("cdn") or {}
    http = scan.get("http") or {}
    provider = cdn.get("provider")
    classification = str(cdn.get("classification") or "").upper()
    if not cdn:
        if http.get("http_status") is None and http.get("https_status") is None:
            return [("note", "", "CDN and proxy detection could not run without an HTTP response.")], False
        return [("note", "", "No CDN or proxy evidence was detected.")], True
    if provider:
        mark = G["verified"] if classification in ("CONFIRMED", "DETECTED") else G["warning"]
        word = "CONFIRMED" if classification in ("CONFIRMED", "DETECTED") else "POSSIBLE"
        rows = [
            ("field", f"{G['provider']} Provider", title_value(provider)),
            ("field", f"{G['cdn']} Status", f"{mark} {word}"),
        ]
        confidence = "HIGH" if word == "CONFIRMED" else "MEDIUM"
        rows.append(("field", f"{G['status']} Detection confidence", confidence))
        evidence = cdn.get("evidence") or []
        if present(evidence):
            rows.append(("field", f"{G['info']} Supporting evidence", text_value(evidence)))
        if present(cdn.get("observed_address")):
            rows.append(("field", f"{G['ip']} Observed address", cdn.get("observed_address")))
        if present(cdn.get("origin_evidence")):
            rows.append(("field", f"{G['info']} Origin evidence", cdn.get("origin_evidence")))
        elif present(cdn.get("origin_uncertainty")):
            rows.append(("note", "", "The observed address may be a CDN edge, not the origin server."))
        return rows, True
    if http.get("http_status") is not None or http.get("https_status") is not None:
        return [
            ("field", f"{G['cdn']} Status", f"{G['inconclusive']} NO EVIDENCE FOUND"),
            ("note", "", "No CDN or proxy header was observed; this does not prove one is absent."),
        ], True
    return [("note", "", "CDN and proxy status could not be verified.")], False


def _timing(value):
    try:
        return f"{int(value)} ms"
    except (TypeError, ValueError):
        return None


def perf_rows(scan):
    scan = scan or {}
    http = scan.get("http") or {}
    timings = http.get("timings") if isinstance(http.get("timings"), dict) else {}
    rows = []
    for key, emoji, label in (
        ("dns_ms", G["dns"], "DNS resolution"),
        ("tcp_ms", G["connection"], "TCP connection"),
        ("tls_ms", G["tls"], "TLS handshake"),
        ("ttfb_ms", G["request"], "Time to first byte"),
    ):
        value = _timing((timings or {}).get(key))
        if value:
            rows.append(("field", f"{emoji} {label}", value))
    response = _timing(http.get("response_time_ms"))
    if response:
        rows.append(("field", f"{G['time']} Total request time", response))
        try:
            from intelligence.coverage import performance_rating
            rating = performance_rating(http.get("response_time_ms"))
        except Exception:
            rating = None
        if rating:
            rows.append(("field", f"{G['performance']} Rating", rating.upper()))
    if not rows:
        return [("note", "", "No timing measurements were recorded in this scan.")], False
    return rows, True


# ---------------------------------------------------------------------------
# Subdomain discovery
# ---------------------------------------------------------------------------

DISCOVERY_MARKS = {
    "LIVE": G["verified"],
    "UNVERIFIED": G["warning"],
    "UNRESOLVED": G["failed"],
    "UNAVAILABLE": G["inconclusive"],
}

DISCOVERY_WORDS = {
    "LIVE": "LIVE · HTTP/HTTPS verified",
    "UNVERIFIED": "UNVERIFIED · DNS only",
    "UNRESOLVED": "UNRESOLVED · no DNS record",
    "UNAVAILABLE": "UNAVAILABLE · DNS lookup failed",
}


def _candidate_http_text(candidate):
    evidence = candidate.get("http")
    if isinstance(evidence, dict):
        attempts = evidence.get("attempts") or []
        for attempt in attempts:
            if not isinstance(attempt, dict):
                continue
            status = status_text(attempt.get("status"))
            scheme = str(attempt.get("scheme") or "").upper()
            final = attempt.get("final_url")
            if attempt.get("error"):
                continue
            if status:
                text = f"{scheme} {status}"
                if final and final != attempt.get("url"):
                    text += f" -> {safe_url(final)}"
                return text
        if evidence.get("responded") is True:
            return "Response confirmed"
        if evidence.get("responded") is False:
            return "No HTTP/HTTPS response"
    status = str(candidate.get("status") or "").upper()
    if status == "LIVE":
        return "Response confirmed"
    if status in ("UNRESOLVED", "UNAVAILABLE"):
        return "Not tested (no DNS)" if status == "UNRESOLVED" else "Not tested (DNS unavailable)"
    if status == "UNVERIFIED":
        return "No HTTP/HTTPS response"
    return "Not tested"


def _candidate_dns_text(candidate):
    addresses = candidate.get("addresses") or []
    if addresses:
        return ", ".join(str(item) for item in addresses)
    error = str(candidate.get("error") or "").upper()
    if error == "NXDOMAIN":
        return "No record (NXDOMAIN)"
    if error:
        return f"Lookup failed ({error})"
    if str(candidate.get("status") or "").upper() == "LIVE":
        return "Resolved (address not recorded)"
    return "No record returned"


def _isp_finding_rows(scan):
    finding = (scan or {}).get("isp_ledger") or {}
    if not finding.get("verified"):
        return []
    try:
        from intelligence.redirect_intel.redirect_intel import count_redirects, sanitize_url
        hops = count_redirects(finding.get("redirects"))
        final = sanitize_url(finding.get("final_url")) if finding.get("final_url") else None
    except Exception:
        hops = len(finding.get("redirects") or [])
        final = finding.get("final_url")
    rows = [
        ("field", f"{G['domain']} Investigation finding", f"{G['verified']} VERIFIED · HTTP 200"),
        ("field", f"{G['host']} Service host", finding.get("host")),
    ]
    if final:
        rows.append(("field", f"{G['destination']} Final URL", final))
    rows.append(("field", f"{G['hop']} Redirect hops", hops))
    rows.append(("note", "", "Special priority candidate. It is not an ordinary subdomain result."))
    return rows


def _provider_intel(scan):
    """Provider evidence from the scan or the response-intelligence payload."""
    scan = scan or {}
    value = scan.get("provider_intel")
    if not isinstance(value, dict):
        value = (scan.get("response_intel") or {}).get("provider_intel")
    return value if isinstance(value, dict) else {}


def _provider_status_text(item):
    status = (item or {}).get("status")
    if status is None:
        return "NO RESPONSE"
    return f"HTTP {status_text(status)}"


def _provider_mark(item):
    """A green mark only for a successful provider response."""
    status = (item or {}).get("status")
    if status is None:
        return G["failed"]
    try:
        return G["verified"] if 200 <= int(status) < 400 else G["warning"]
    except (TypeError, ValueError):
        return G["inconclusive"]


def hotspot_rows(scan):
    """Public WISPMAN provider evidence for a local .spot/.wifi target."""
    provider = _provider_intel(scan)
    if not provider:
        return [], False
    rows = [
        ("field", f"{G['provider']} Provider", provider.get("provider") or "WISPMAN"),
        ("field", f"{G['network']} Target namespace",
         provider.get("namespace") or scan.get("namespace") or "LOCAL / NON-PUBLIC"),
        ("field", f"{G['status']} Correlation", provider.get("status") or "INCONCLUSIVE"),
        ("field", f"{G['request']} Provider domains tested",
         f"{provider.get('reachable', 0)}/{provider.get('tested', 0)} answered"),
    ]
    for item in provider.get("domains") or []:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "")
        if not host:
            continue
        mark = _provider_mark(item)
        detail = _provider_status_text(item)
        if item.get("title"):
            detail += f" · {item.get('title')}"
        if item.get("server"):
            detail += f" · {item.get('server')}"
        rows.append(("field", f"{mark} Provider domain", f"{host} · {detail}"))
        if item.get("final_url") and item.get("final_url") != item.get("url"):
            rows.append(("bullet", "", f"{G['destination']} {item.get('final_url')}"))
        if item.get("relation"):
            rows.append(("bullet", "", f"{G['evidence']} {item.get('relation')}"))
        if item.get("error"):
            rows.append(("bullet", "", f"{G['failed']} {item.get('error')}"))
    if provider.get("note"):
        rows.append(("note", "", provider.get("note")))
    else:
        rows.append(("note", "",
                     "Provider availability is not proof that this local name "
                     "belongs to that provider or that it is online."))
    rows.append(("note", "",
                 "Run Host Scanner on a provider domain for a full assessment."))
    return rows, True


def _provider_overview_rows(scan):
    """Compact first-page provider summary; details live in the section."""
    provider = _provider_intel(scan)
    if not provider:
        return []
    domains = [
        str(item.get("host")) for item in provider.get("domains") or []
        if isinstance(item, dict) and item.get("host")
    ]
    rows = [
        ("field", f"{G['provider']} Provider",
         f"{provider.get('provider') or 'WISPMAN'} · "
         f"{provider.get('reachable', 0)}/{provider.get('tested', 0)} answered"),
    ]
    if domains:
        rows.append(("field", f"{G['request']} Domains", ", ".join(domains)))
    if provider.get("status"):
        rows.append(("field", f"{G['status']} Correlation", provider.get("status")))
    return rows


def discovery_rows(scan):
    scan = scan or {}
    result = scan.get("subdomains")
    finding = _isp_finding_rows(scan)
    if not isinstance(result, dict) or not (result.get("candidates") or result.get("error")):
        if finding:
            return finding, True
        return [("note", "", "Subdomain discovery was not part of this scan.")], False
    rows = []
    domain = result.get("domain") or host_name(scan)
    if present(domain):
        rows.append(("field", f"{G['domain']} Target", domain))
    candidates = [item for item in (result.get("candidates") or []) if isinstance(item, dict)]
    by_host = {str(item.get("host") or "").lower(): item for item in candidates}
    priority = _load_priority_candidates(domain)
    priority_hosts = []
    for item in priority:
        name = str(item.get("host") or "")
        if name and name.lower() not in (host.lower() for host in priority_hosts):
            priority_hosts.append(name)
    if not priority_hosts:
        priority_hosts = [
            str(item.get("host")) for item in candidates
            if str(item.get("kind") or "") in ("priority", "isp_ledger")
        ]
    if priority_hosts:
        rows.append(("field", f"{G['candidates']} Priority candidates", ", ".join(priority_hosts)))
        for name in priority_hosts:
            candidate = by_host.get(name.lower())
            if candidate is None:
                rows.append(("field", f"{G['inconclusive']} {name}", "NOT TESTED"))
                continue
            status = str(candidate.get("status") or "UNVERIFIED").upper()
            mark = DISCOVERY_MARKS.get(status, G["inconclusive"])
            rows.append(("field", f"{mark} {name}", DISCOVERY_WORDS.get(status, status)))
            rows.append(("bullet", "", f"{G['dns']} DNS: {_candidate_dns_text(candidate)}"))
            rows.append(("bullet", "", f"{G['http']} HTTP/HTTPS: {_candidate_http_text(candidate)}"))
            rows.append(("bullet", "", f"{G['status']} Final status: {status}"))
            if candidate.get("wildcard"):
                rows.append(("bullet", "", f"{G['warning']} Wildcard DNS: response is not uniquely attributable"))
    working = [
        item for item in candidates
        if str(item.get("status") or "").upper() == "LIVE"
        and str(item.get("host") or "").lower() not in (name.lower() for name in priority_hosts)
    ]
    if working:
        rows.append(("field", f"{G['verified']} Working subdomains",
                     ", ".join(str(item.get("host")) for item in working[:10])))
    checked = len(candidates)
    live = sum(1 for item in candidates if str(item.get("status") or "").upper() == "LIVE")
    rows.append(("field", f"{G['status']} Discovery summary", f"{checked} checked · {live} verified working"))
    if result.get("error"):
        rows.append(("field", f"{G['warning']} Discovery issue", result.get("error")))
    if finding:
        rows.extend(finding)
    return rows, True


def discovery_summary(scan):
    scan = scan or {}
    result = scan.get("subdomains")
    if isinstance(result, dict) and result.get("candidates"):
        candidates = result.get("candidates") or []
        checked = len(candidates)
        live = sum(1 for item in candidates if str(item.get("status") or "").upper() == "LIVE")
        return f"{checked} checked · {live} verified working"
    if isinstance(result, dict) and result.get("error"):
        return f"Unavailable · {result.get('error')}"
    finding = (scan.get("isp_ledger") or {})
    if finding.get("verified"):
        return "Special finding verified"
    return None


def response_rows(scan):
    """Passive response references already extracted from the fetched body."""
    intel = (scan or {}).get("response_intel")
    if not isinstance(intel, dict) or not intel:
        return [], False
    references = [item for item in intel.get("references") or [] if isinstance(item, dict)]
    hosts = [
        str(item) for item in intel.get("hosts") or []
        if str(item).strip() and str(item) != host_name(scan)
    ]
    certificate_hosts = [
        str(item) for item in intel.get("certificate_hosts") or [] if str(item).strip()
    ]
    rows = []
    if present(intel.get("source_url")):
        rows.append(("field", f"{G['request']} Source resource", safe_url(intel.get("source_url"))))
    rows.append(("field", f"{G['request']} Resources analysed", intel.get("resource_count") or 1))
    rows.append(("field", f"{G['hop']} References extracted", len(references)))
    if hosts:
        rows.append(("field", f"{G['host']} Referenced hosts", ", ".join(hosts[:8])))
    if certificate_hosts:
        rows.append(("field", f"{G['tls']} Certificate names",
                     ", ".join(certificate_hosts[:8])))
    portal = intel.get("captive_portal") or {}
    if portal:
        rows.append(("field", f"{G['security']} Captive portal",
                     portal.get("status") or ("INTERCEPTED" if portal.get("intercepted") else "NOT DETECTED")))
        if portal.get("portal_host"):
            rows.append(("field", f"{G['destination']} Portal destination",
                         portal.get("portal_host")))
    embedded = [item for item in intel.get("embedded_host_scans") or [] if isinstance(item, dict)]
    if embedded:
        checked = sum(1 for item in embedded if item.get("probed"))
        rows.append(("field", f"{G['host']} Embedded hosts checked", f"{checked}/{len(embedded)}"))
        for item in embedded[:8]:
            host = str(item.get("host") or "")
            state = str(item.get("state") or "UNKNOWN")
            status = item.get("status")
            detail = f"{host} · {state}" + (f" · HTTP {status}" if status is not None else "")
            provider = item.get("cloud_provider")
            if provider:
                detail += f" · {provider} ({item.get('cloud_classification') or 'signal'})"
            rows.append(("note", "", detail))
    rows.append(("note", "", "Embedded public hosts are checked independently. Local/private destinations are identified but require an authorized local-network vantage; redirects are not attributed to the original host."))
    return rows, True


# ---------------------------------------------------------------------------
# Section catalogue
# ---------------------------------------------------------------------------

def _summary_rows(scan):
    rows = [
        ("field", f"{G['host']} Host", host_name(scan)),
    ]
    target = (scan or {}).get("target")
    if present(target) and str(target) != str(host_name(scan)):
        target_text = safe_url(target) or str(target)
        rows.append(("field", f"{G['start']} Target", target_text))
    url = target_url(scan)
    if present(url):
        rows.append(("field", f"{G['start']} URL", url))
    if not is_ip_target(scan) and present(host_name(scan)):
        try:
            from discovery.subdomain_discovery.subdomain_discovery import registrable_domain
            root = registrable_domain(host_name(scan))
        except Exception:
            root = None
        if present(root) and root != host_name(scan):
            rows.append(("field", f"{G['domain']} Domain", root))
    state = scan.get("status")
    if present(state):
        rows.append(("field", f"{G['status']} Scan status", state))
    namespace_value = str(scan.get("namespace") or "").strip()
    if namespace_value:
        rows.append(("field", f"{G['network']} Namespace", namespace_value))
    return rows


def section_definitions(scan, full=False):
    """Every Host Scanner section in the order the Full Report presents it."""
    scan = scan or {}
    definitions = []

    def add(key, emoji, title, rows, available):
        if rows:
            definitions.append({
                "key": key, "emoji": emoji, "title": title,
                "rows": rows, "available": bool(available),
            })

    add("summary", G["host"], "HOST & DOMAIN SUMMARY", _summary_rows(scan), True)
    dns_data, dns_ok = dns_rows(scan, include_dnssec=not full)
    add("dns", G["dns"], "DNS & DOMAIN DETAILS", dns_data, dns_ok)
    dnssec_data, dnssec_ok = dnssec_rows(scan)
    add("dnssec", G["dnssec"], "DNSSEC", dnssec_data, dnssec_ok)
    ip_data, ip_ok = ip_rows(scan)
    add("ip", G["ip"], "IP & HOSTING", ip_data, ip_ok)
    tech_data, tech_ok = tech_rows(scan)
    add("tech", G["server"], "SERVER & TECHNOLOGY", tech_data, tech_ok)
    http_data, http_ok = http_rows(
        scan, include_security_headers=not full, include_redirect_detail=not full,
        include_timings=not full, include_redirect_summary=not full,
        include_server=not full,
    )
    add("http", G["http"], "HTTP / HTTPS", http_data, http_ok)
    tls_data, tls_ok = tls_rows(scan)
    add("tls", G["tls"], "TLS & CERTIFICATES", tls_data, tls_ok)
    port_data, port_ok = port_rows(scan)
    add("ports", G["ports"], "PORTS & SERVICES", port_data, port_ok)
    security_data, security_ok = security_rows(scan)
    add("security", G["security"], "SECURITY", security_data, security_ok)
    cdn_data, cdn_ok = cdn_rows(scan)
    add("cdn", G["cdn"], "CDN / PROXY", cdn_data, cdn_ok)
    perf_data, perf_ok = perf_rows(scan)
    add("perf", G["performance"], "PERFORMANCE", perf_data, perf_ok)
    discovery_data, discovery_ok = discovery_rows(scan)
    add("related", G["discovery"], "SUBDOMAIN DISCOVERY", discovery_data, discovery_ok)
    hotspot_data, hotspot_ok = hotspot_rows(scan)
    add("hotspot", G["provider"], "HOTSPOT PROVIDER INTELLIGENCE", hotspot_data, hotspot_ok)
    redirect_data = redirect_detail(scan)
    if not redirect_data:
        intel = ((scan.get("http") or {}).get("redirect") or {})
        if intel:
            redirect_data = redirect_summary(scan)
        elif (scan.get("http") or {}).get("https_status") is not None or (scan.get("http") or {}).get("http_status") is not None:
            redirect_data = [("note", "", "No redirect evidence was recorded in this scan.")]
    add("redirect", G["redirect"], "REDIRECT INTELLIGENCE", redirect_data, bool(redirect_data))
    response_data, response_ok = response_rows(scan)
    add("response", G["request"], "RESPONSE INTELLIGENCE", response_data, response_ok)
    return definitions


def get_section(scan, key):
    for section in section_definitions(scan, full=False):
        if section["key"] == key:
            return section
    return None


def render_section(section):
    """Render one section as plain report lines."""
    if not section:
        return ""
    lines = [design.category(section["emoji"], section["title"])]
    for kind, label, value in section.get("rows") or []:
        if kind == "field":
            if not present(value):
                continue
            lines.append(design.field(label, value))
        elif kind == "bullet":
            if present(value):
                lines.append(design.bullet(value))
        elif kind == "note":
            if present(value):
                lines.append(design.note(value))
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Overview and Full Report
# ---------------------------------------------------------------------------

def _overview_block(emoji, title, rows):
    body = []
    for kind, label, value in rows:
        if kind == "field" and present(value):
            body.append(design.field(label, value))
        elif kind == "bullet" and present(value):
            body.append(design.bullet(value))
        elif kind == "note" and present(value):
            body.append(design.note(value))
    if not body:
        return []
    return [design.category(emoji, title), *body, ""]


def dns_overview_rows(scan):
    """Short DNS facts for the first page, with material failures intact."""
    dns = (scan or {}).get("dns")
    if not isinstance(dns, dict) or not dns:
        return [("field", f"{G['inconclusive']} DNS status", "NOT TESTED")]
    if dns.get("error"):
        return [("field", f"{G['failed']} DNS status", f"FAILED · {dns.get('error')}")]
    rows = []
    status = "RESPONDED" if any(
        isinstance(dns.get(name), dict) and (dns.get(name) or {}).get("values")
        for name in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
    ) else "NO ANSWER RECORDED"
    rows.append(("field", f"{G['dns']} DNS status", status))
    for name, glyph, label in (
        ("A", G["ip"], "A records"),
        ("AAAA", G["ip"], "AAAA records"),
        ("CNAME", G["hop"], "CNAME"),
        ("NS", G["server"], "Nameservers"),
    ):
        record = dns.get(name)
        if isinstance(record, dict) and present(_record_values(record)):
            rows.append(("field", f"{glyph} {label}", _record_text(record, max_values=3, max_chars=220)))
    failures = [
        f"{name} ({(dns.get(name) or {}).get('error')})"
        for name in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
        if isinstance(dns.get(name), dict) and (dns.get(name) or {}).get("error")
        not in (None, "NO_ANSWER", "NO_IPS", "NO_RECORD")
    ]
    if failures:
        rows.append(("field", f"{G['warning']} Resolver errors", ", ".join(failures[:4])))
    return rows


def discovery_overview_text(scan):
    """The compact target overview shown before the discovery dashboard.

    Subdomain Discovery owns discovery, not host intelligence.  This overview
    is deliberately smaller than the Host Intelligence Report: hostname, IP,
    reverse DNS, provider, country, server/technology, HTTP status, SNI and
    certificate expiry, and redirect behaviour.  A field without real evidence
    is omitted instead of being filled with a placeholder.
    """
    scan = scan or {}
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    st = scan.get("server_tech") or {}
    host = host_name(scan)
    lines = [design.BRAND, design.RULE, f"{G['discovery']} SUBDOMAIN DISCOVERY OVERVIEW"]
    if present(host):
        lines.append(design.note(f"TARGET {host}"))
    lines.append("")
    rows = []
    if present(host):
        rows.append(("field", f"{G['host']} Hostname", host))
    if present(scan.get("namespace")):
        rows.append(("field", f"{G['network']} Namespace", scan.get("namespace")))
    provider_rows = _provider_overview_rows(scan)
    if provider_rows:
        rows.extend(provider_rows)
    addresses = _addresses(scan)
    if addresses:
        rows.append(("field", f"{G['ip']} IP address", ", ".join(addresses)))
    if present(scan.get("reverse_dns")):
        rows.append(("field", (_emoji_get('ui.reverse_dns_e5fe6d', '🔄') + " Reverse DNS"), scan.get("reverse_dns")))
    if present(_format_hosting(ipi)):
        rows.append(("field", f"{G['provider']} Provider", _format_hosting(ipi)))
    if present(_format_country(ipi.get("country"))):
        rows.append(("field", f"{G['location']} Country", _format_country(ipi.get("country"))))
    server_parts = [
        http.get("server_header"),
        st.get("server_header"),
        text_value(st.get("technologies")),
    ]
    server = " · ".join(dict.fromkeys(
        str(value) for value in server_parts if present(value)
    ))
    if server:
        rows.append(("field", f"{G['server']} Server / technology", server))
    statuses = []
    if http.get("http_status") is not None:
        statuses.append(f"HTTP {status_text(http.get('http_status'))}")
    if http.get("https_status") is not None:
        statuses.append(f"HTTPS {status_text(http.get('https_status'))}")
    if statuses:
        rows.append(("field", f"{G['status']} HTTP status", " · ".join(statuses)))
    state = certificate_state(scan)
    if state["state"] != CERT_UNAVAILABLE:
        if present(scan.get("sni")):
            rows.append(("field", f"{G['tls']} SNI", scan.get("sni")))
        if state["not_after"] is not None:
            expiry = state["not_after"].isoformat()
            if state["remaining"] is not None and state["state"] != CERT_EXPIRED:
                expiry += f" · {state['remaining']} days remaining"
            elif state["state"] == CERT_EXPIRED and state["overdue"] is not None:
                expiry += f" · expired {state['overdue']} days ago"
            rows.append(("field", f"{G['expiry']} Certificate expiry", expiry))
    intel = http.get("redirect") or {}
    if intel:
        if intel.get("redirected"):
            summary = (
                f"{status_text(intel.get('status'))} → "
                f"{safe_url(intel.get('destination'))}"
            )
            hops = intel.get("redirects")
            if hops is not None:
                summary += f" · {hops} redirect{'s' if hops != 1 else ''}"
            if intel.get("final_status") is not None:
                summary += f" · final {status_text(intel.get('final_status'))}"
        elif str(intel.get("completion") or "").upper() in (
            "FAILED", "LOOP", "LIMIT REACHED", "NOT TESTED", "NO DESTINATION",
        ):
            summary = f"FAILED · {intel.get('error') or 'no final response'}"
        else:
            summary = "None detected"
        rows.append(("field", f"{G['redirect']} Redirect", summary))
    lines.extend(_overview_block(G["domain"], "Target Overview", rows))
    lines.extend(design.footer())
    return "\n".join(lines)


def overview_text(scan):
    """The concise Host Intelligence Report shown after a scan."""
    scan = scan or {}
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    ipi = scan.get("ip_intel") or {}
    cdn = scan.get("cdn") or {}
    st = scan.get("server_tech") or {}
    host = host_name(scan)
    meta_parts = []
    if present(host):
        meta_parts.append(f"TARGET {host}")
    if present(scan.get("timestamp")):
        meta_parts.append(str(scan.get("timestamp")))
    meta = " · ".join(meta_parts)
    lines = [design.BRAND, design.RULE, f"{G['host']} HOST INTELLIGENCE REPORT"]
    if meta:
        lines.append(design.note(meta))
    lines.append("")

    lines.extend(_overview_block(G["domain"], "Target Information", [
        ("field", f"{G['host']} Host", host),
        ("field", f"{G['start']} URL", target_url(scan)),
        ("field", f"{G['network']} Namespace", scan.get("namespace")),
    ]))

    addresses = _addresses(scan)
    lines.extend(_overview_block(G["ip"], "IP Information", [
        ("field", f"{G['ip']} IP", ", ".join(addresses)),
        ("field", f"{G['request']} Reverse DNS", scan.get("reverse_dns")),
    ]))

    lines.extend(_overview_block(G["dns"], "DNS Overview", dns_overview_rows(scan)))

    lines.extend(_overview_block(
        G["provider"], "Hotspot Provider", _provider_overview_rows(scan),
    ))

    asn, asn_org = _split_asn(ipi.get("asn"))
    hosting_rows = [
        ("field", f"{G['provider']} Provider", _format_hosting(ipi)),
        ("field", f"{G['job']} ASN", asn),
        ("field", f"{G['provider']} Organization", ipi.get("org") or asn_org),
        ("field", f"{G['location']} Country", _format_country(ipi.get("country"))),
    ]
    lines.extend(_overview_block(G["provider"], "Hosting Provider", hosting_rows))

    server_rows = [
        ("field", f"{G['server']} Server", http.get("server_header") or st.get("server_header")),
        ("field", f"{G['tech']} Technologies", st.get("technologies")),
    ]
    lines.extend(_overview_block(G["server"], "Server", server_rows))

    status_rows = []
    if http.get("request_method"):
        status_rows.append(("field", f"{G['request']} Method", http.get("request_method")))
    if http.get("http_status") is not None:
        status_rows.append(("field", f"{G['status']} HTTP", status_text(http.get("http_status"))))
    if http.get("https_status") is not None:
        status_rows.append(("field", f"{G['status']} HTTPS", status_text(http.get("https_status"))))
    if present(http.get("content_type")):
        status_rows.append(("field", f"{G['info']} Content type", http.get("content_type")))
    if present(final_url(scan)):
        status_rows.append(("field", f"{G['destination']} Final URL", final_url(scan)))
    if present(http.get("websocket")):
        status_rows.append(("field", f"{G['connection']} WebSocket upgrade", http.get("websocket")))
    lines.extend(_overview_block(G["http"], "HTTP / HTTPS", status_rows))
    lines.extend(_overview_block(G["cache"], "HTTP Cache", cache_overview_rows(scan)))

    state = certificate_state(scan)
    cert_rows = []
    if state["state"] != CERT_UNAVAILABLE:
        mark = CERT_MARKS.get(state["state"], G["inconclusive"])
        cert_rows.append(("field", f"{G['tls']} Status", _status_mark(mark, state["state"])))
        if present(scan.get("cert_issuer")):
            cert_rows.append(("field", f"{G['issuer']} Issuer", scan.get("cert_issuer")))
        if present(scan.get("sni")):
            cert_rows.append(("field", f"{G['tls']} SNI", scan.get("sni")))
        if state["state"] == CERT_HOSTNAME_MISMATCH:
            cert_rows.append(("field", f"{G['security']} Hostname", f"{G['failed']} MISMATCH"))
        elif state["state"] == CERT_VALID:
            cert_rows.append(("field", f"{G['security']} Hostname", f"{G['verified']} VERIFIED"))
        elif state["state"] in (CERT_EXPIRED, CERT_NOT_YET_VALID, CERT_INVALID):
            cert_rows.append(("field", f"{G['security']} Hostname", f"{G['inconclusive']} UNABLE TO VERIFY"))
        if state["not_after"] is not None:
            cert_rows.append(("field", f"{G['expiry']} Expires", state["not_after"].isoformat()))
        if state["remaining"] is not None and state["state"] != CERT_EXPIRED:
            cert_rows.append(("field", f"{G['countdown']} Remaining", f"{state['remaining']} days"))
        if state["state"] == CERT_EXPIRED and state["overdue"] is not None:
            cert_rows.append(("field", f"{G['countdown']} Overdue", f"{state['overdue']} days"))
        if present(scan.get("tls_version")):
            cert_rows.append(("field", f"{G['tls']} TLS version", scan.get("tls_version")))
        if present(scan.get("cipher_suite")):
            cert_rows.append(("field", f"{G['cipher']} Cipher", scan.get("cipher_suite")))
    lines.extend(_overview_block(G["tls"], "TLS Certificate", cert_rows))

    redirect = redirect_summary(scan)
    lines.extend(_overview_block(G["redirect"], "Redirect Intelligence", redirect))

    response_intel = scan.get("response_intel") or {}
    if response_intel.get("references") or response_intel.get("hosts"):
        referenced = [
            str(item) for item in (response_intel.get("hosts") or [])
            if str(item) and str(item) != host_name(scan)
        ]
        response_main = [
            ("field", f"{G['request']} References",
             len(response_intel.get("references") or [])),
        ]
        if referenced:
            response_main.append((
                "field", f"{G['host']} Referenced hosts",
                ", ".join(referenced[:6]),
            ))
        if response_intel.get("certificate_hosts"):
            response_main.append((
                "field", f"{G['tls']} Certificate names",
                ", ".join(response_intel["certificate_hosts"][:6]),
            ))
        embedded = [item for item in response_intel.get("embedded_host_scans") or [] if isinstance(item, dict)]
        if embedded:
            checked = sum(1 for item in embedded if item.get("probed"))
            response_main.append(("field", f"{G['host']} Embedded hosts checked", f"{checked}/{len(embedded)}"))
            response_main.append(("field", f"{G['status']} Embedded results", ", ".join(
                f"{item.get('host')}: {item.get('state')}"
                + (f" HTTP {item.get('status')}" if item.get("status") is not None else "")
                for item in embedded[:5]
            )))
        lines.extend(_overview_block(G["request"], "Response References & Embedded Host Checks", response_main))

    ports = scan.get("ports")
    port_rows_main = []
    if isinstance(ports, list) and ports:
        open_ports = sorted(
            (row for row in ports if isinstance(row, dict) and _port_group(row) == "OPEN"),
            key=lambda row: row.get("port") or 0,
        )
        filtered = [row for row in ports if isinstance(row, dict) and _port_group(row) == "FILTERED"]
        port_rows_main.append(("field", f"{G['info']} Tested", len(ports)))
        port_rows_main.append(("field", f"{G['port_open']} Open", ", ".join(str(row.get("port")) for row in open_ports) or "None"))
        if filtered:
            port_rows_main.append(("field", f"{G['port_filtered']} Filtered", ", ".join(str(row.get("port")) for row in filtered)))
    elif isinstance(ports, dict) and ports.get("error"):
        port_rows_main.append(("field", f"{G['failed']} Port check", f"FAILED · {ports.get('error')}"))
    else:
        port_rows_main.append(("field", f"{G['inconclusive']} Port scan", "NOT TESTED"))
    lines.extend(_overview_block(G["ports"], "Port Summary", port_rows_main))

    security = security_findings(scan)
    security_main = []
    for value in (security.get("confirmed") or [])[:2]:
        security_main.append(("bullet", "", f"{G['verified']} {value}"))
    for value in (security.get("potential") or [])[:2]:
        security_main.append(("bullet", "", f"{G['warning']} {value}"))
    for key, glyph in (("failed", G["failed"]), ("inconclusive", G["inconclusive"])):
        values = security.get(key) or []
        if values:
            security_main.append(("bullet", "", f"{glyph} {values[0]}"))
    lines.extend(_overview_block(G["security"], "Security Findings", security_main))

    cdn_rows_main = []
    provider = cdn.get("provider")
    classification = str(cdn.get("classification") or "").upper()
    if provider:
        word = "CONFIRMED" if classification in ("CONFIRMED", "DETECTED") else "POSSIBLE"
        mark = G["verified"] if word == "CONFIRMED" else G["warning"]
        cdn_rows_main.append(("field", f"{G['provider']} Provider", title_value(provider)))
        cdn_rows_main.append(("field", f"{G['cdn']} Status", f"{mark} {word}"))
    elif http.get("http_status") is not None or http.get("https_status") is not None:
        cdn_rows_main.append(("field", f"{G['cdn']} Status", f"{G['inconclusive']} NO EVIDENCE FOUND"))
    lines.extend(_overview_block(G["cdn"], "CDN / Proxy", cdn_rows_main))

    ds = dns.get("dnssec") or scan.get("dnssec") or {}
    if ds:
        word, mark = dnssec_state(ds)
        lines.extend(_overview_block(G["dnssec"], "DNSSEC", [
            ("field", f"{G['dnssec']} Status", _status_mark(mark, word)),
            ("field", f"{G['info']} Reason", ds.get("reason")),
        ]))

    discovery = discovery_summary(scan)
    discovery_rows_main = [("field", f"{G['status']} Summary", discovery)]
    subdomains = scan.get("subdomains")
    if isinstance(subdomains, dict):
        live_hosts = [
            str(item.get("host")) for item in (subdomains.get("candidates") or [])
            if isinstance(item, dict) and str(item.get("status") or "").upper() == "LIVE"
        ]
        if live_hosts:
            discovery_rows_main.append(("field", f"{G['verified']} Verified", ", ".join(live_hosts[:6])))
    lines.extend(_overview_block(G["discovery"], "Subdomain Discovery", discovery_rows_main))

    tail = []
    if present(scan.get("timestamp")):
        tail.append(design.field(f"{G['time']} Scan Time", scan.get("timestamp")))
    if present(scan.get("job_id")):
        tail.append(design.field(f"{G['reference']} Scan Reference", scan.get("job_id")))
    if tail:
        lines.extend(tail)
    lines.append("")
    errors = [
        str(error) for error in
        list(scan.get("errors") or []) + list(http.get("errors") or [])
        if present(error)
    ]
    if errors:
        lines.append(design.category(G["warning"], "Warnings"))
        for error in dict.fromkeys(errors[:5]):
            lines.append(design.bullet(error[:240]))
        lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def full_report_text(scan):
    """The organized technical report: one section per Host Scanner submenu."""
    scan = scan or {}
    meta_parts = []
    if present(host_name(scan)):
        meta_parts.append(f"TARGET {host_name(scan)}")
    if present(scan.get("timestamp")):
        meta_parts.append(str(scan.get("timestamp")))
    meta = " · ".join(meta_parts)
    lines = [design.BRAND, design.RULE, f"{G['report']} FULL HOST INTELLIGENCE REPORT"]
    if meta:
        lines.append(design.note(meta))
    lines.append("")
    sections = [item for item in section_definitions(scan, full=True) if item["available"]]
    for index, section in enumerate(sections, start=1):
        lines.append(design.category(section["emoji"], f"{index}. {section['title']}"))
        for kind, label, value in section.get("rows") or []:
            if kind == "field" and present(value):
                lines.append(design.field(label, value))
            elif kind == "bullet" and present(value):
                lines.append(design.bullet(value))
            elif kind == "note" and present(value):
                lines.append(design.note(value))
        lines.append("")
    errors = [
        str(error) for error in
        list(scan.get("errors") or []) + list((scan.get("http") or {}).get("errors") or [])
        if present(error)
    ]
    if errors:
        lines.append(design.category(G["warning"], "WARNINGS"))
        for error in dict.fromkeys(errors[:5]):
            lines.append(design.bullet(error[:240]))
        lines.append("")
    if present(scan.get("timestamp")):
        lines.append(design.field(f"{G['time']} Scan Time", scan.get("timestamp")))
    if present(scan.get("job_id")):
        lines.append(design.field(f"{G['reference']} Scan Reference", scan.get("job_id")))
    lines.extend(design.footer())
    return "\n".join(lines)
