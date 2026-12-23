"""Interactive navigation and intelligence report composition.

Host Scanner views are composed by ``bot.ui.host_report``; this module adds
the scan summaries and the SNI/WebSocket/port views.  Every line is plain text
in the grammar of ``bot.ui.design``; ``bot.ui.formatting`` adds the Telegram
hierarchy.
"""
from http import HTTPStatus
from bot.ui.emoji import get as _emoji_get

from bot.ui import design
from bot.ui.design import GLYPH, bullet, category, field, note

PAGE_SIZE = 3500

def _chunk(text, size=PAGE_SIZE):
    text = text or ""
    if len(text) <= size:
        return [text] if text else [""]
    lines, pages, buf, used = text.split("\n"), [], [], 0
    for line in lines:
        if buf and used + len(line) + 1 > size:
            pages.append("\n".join(buf))
            buf, used = [], 0
        buf.append(line)
        used += len(line) + 1
    if buf:
        pages.append("\n".join(buf))
    return pages or [""]


def _block(emoji, title, lines):
    """A category only when it has content."""
    body = [ln for ln in lines if ln and ln.strip()]
    if not body:
        return []
    return [category(emoji, title), *body, ""]


def _http_status(http):
    for key in ("https_status", "http_status"):
        value = http.get(key)
        if value is not None:
            return key.upper().replace("_STATUS", ""), value
    return None, None


def _dns_summary(dns):
    a = (dns.get("A") or {}).get("values") or []
    aaaa = (dns.get("AAAA") or {}).get("values") or []
    return list(a) + list(aaaa)


def _confirmed_public_nxdomain(scan):
    """Require independent public-resolver NXDOMAIN evidence for DEAD."""
    if str((scan or {}).get("namespace") or "").upper() != "PUBLIC DNS · NXDOMAIN":
        return False
    dns = (scan or {}).get("dns") or {}
    if _dns_summary(dns) or (scan or {}).get("ip") or any(
        ((dns.get(record) or {}).get("values") or [])
        for record in ("CNAME",)
    ):
        return False
    comparison = dns.get("resolver_comparison") or {}
    results = comparison.get("results") or []
    observed = {
        str(item.get("resolver") or "").lower(): str(item.get("error") or "").upper()
        for item in results if isinstance(item, dict)
    }
    return observed.get("google") == "NXDOMAIN" and observed.get("cloudflare") == "NXDOMAIN"


def host_status(scan):
    """Evidence-based host status: REACHABLE, RESOLVES, UNREACHABLE or UNKNOWN."""
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    ds = scan.get("dns_state") or {}
    state = str(ds.get("state") or "").upper()
    scan_status = str(scan.get("status") or "").upper()
    if scan_status in (
        "CANCELLED", "CANCELED", "INTERRUPTED", "ERROR", "FAILED",
        "TIMEOUT", "LOOKUP FAILED",
    ):
        return "UNKNOWN"
    if http.get("http_status") is not None or http.get("https_status") is not None:
        return "REACHABLE"
    if _dns_summary(dns) or scan.get("ip"):
        return "RESOLVES"
    if "AVAILABLE" in state or "RESOLVES" in state:
        return "RESOLVES"

    # A public NXDOMAIN observation is the only DNS-only condition that may
    # produce the legacy DEAD label. Local/custom namespaces and incomplete
    # vantage-specific checks are never proof of non-existence.
    if _confirmed_public_nxdomain(scan):
        return "UNREACHABLE"
    # DNS errors, resolver disagreement, scope rejection, and scans that did
    # not run DNS/HTTP are inconclusive rather than negative host evidence.
    flags = ds.get("flags") or {}
    if flags.get("lookup_failed") or flags.get("dns_disagreement"):
        return "UNKNOWN"
    if state in ("DNS_LOOKUP_FAILED", "DNS_PROPAGATION"):
        return "UNKNOWN"
    namespace = str(scan.get("namespace") or "").upper()
    if namespace in (
        "LOCAL / NON-PUBLIC", "PRIVATE NETWORK HOST", "INTERCEPTED BY CAPTIVE PORTAL",
        "DNS INCONCLUSIVE", "NOT RESOLVED",
    ):
        return "UNKNOWN"
    return "UNKNOWN"


HOST_WORKING = "WORKING / REACHABLE"
HOST_DNS_ONLY = "DNS RESOLVED / HTTP UNAVAILABLE"
HOST_DEAD = "DEAD / NON-RESOLVING"
HOST_INCONCLUSIVE = "INCONCLUSIVE"

DEAD_HOST_MESSAGE = (
    "The requested hostname is currently non-resolving or unavailable. "
    "Further host-level investigation cannot proceed using this hostname. "
    "For additional investigation, kindly proceed to Subdomain Discovery "
    "to identify and verify alternative hostnames."
)


def host_classification(scan):
    """One shared host state used by every report and menu.

    A DNS answer alone is not proof that the service works. Only a real
    application response is reachable. A bare DNS answer is reported as
    DNS RESOLVED / HTTP UNAVAILABLE. DEAD is reserved for an observed public
    NXDOMAIN; local namespaces and incomplete checks remain INCONCLUSIVE.
    """
    status = host_status(scan)
    if status == "REACHABLE":
        return HOST_WORKING
    if status == "RESOLVES":
        return HOST_DNS_ONLY
    if status == "UNREACHABLE":
        return HOST_DEAD
    return HOST_INCONCLUSIVE


def host_is_dead(scan):
    """True only when the evidence conclusively shows a dead host."""
    return host_classification(scan) == HOST_DEAD


def _scan_alive(scan):
    """Backward-compatible helper: True only when the host is REACHABLE."""
    return host_status(scan) == "REACHABLE"


def host_state(scan):
    """LIVE for an HTTP responder, DEAD only for confirmed public NXDOMAIN."""
    state = host_classification(scan)
    if state == HOST_WORKING:
        return "LIVE"
    if state == HOST_DEAD:
        return "DEAD"
    return "UNKNOWN"


def host_state_line(scan):
    """Status field value with its indicator and real state."""
    state = host_classification(scan)
    if state == HOST_WORKING:
        http = scan.get("http") or {}
        _scheme, code = _http_status(http)
        if isinstance(code, int) and code >= 400:
            return f"{GLYPH['partial']} HTTP_ERROR · REACHABLE ({code})"
        redirects = http.get("redirects") or {}
        redirected = bool(http.get("http_to_https_redirect") or http.get("redirect_chain"))
        if isinstance(redirects, dict):
            redirected = redirected or any(
                bool((redirects.get(scheme) or {}).get("redirected"))
                for scheme in ("http", "https")
            )
        if redirected:
            return f"{GLYPH['partial']} REDIRECTED · REACHABLE"
        return f"{GLYPH['ok']} LIVE"
    if state == HOST_DNS_ONLY:
        return f"{GLYPH['partial']} {HOST_DNS_ONLY}"
    if state == HOST_DEAD:
        return f"{GLYPH['bad']} {HOST_DEAD}"
    return f"{GLYPH['unknown']} {state}"


def scan_completion_summary(scan):
    """Clean completion notice: status and essential results only."""
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    addresses = _dns_summary(dns)
    if not addresses and scan.get("ip"):
        addresses = [scan.get("ip")]
    ip_text = ", ".join(str(x) for x in addresses) if addresses else "—"
    _proto, code = _http_status(http)
    if code is None:
        http_text = "—"
    elif isinstance(code, int) and 200 <= code < 300:
        http_text = f"{code} OK"
    else:
        http_text = str(code)
    final_url = http.get("final_url")
    if final_url:
        try:
            from intelligence.redirect_intel.redirect_intel import sanitize_url
            final_url = sanitize_url(final_url)
        except Exception:
            final_url = None
    final_url = final_url or "—"
    server = http.get("server_header") or "—"
    status = str(scan.get("status") or "").upper()
    # A partial scan produced evidence but not the complete picture.  A dead
    # or DNS-only host must not be announced as a full success.
    state = host_classification(scan)
    if status == "PARTIAL":
        heading = f"{GLYPH['done']} SCAN COMPLETED · PARTIAL EVIDENCE"
    elif state == HOST_WORKING:
        heading = f"{GLYPH['done']} SCAN COMPLETED SUCCESSFULLY"
    elif state == HOST_DNS_ONLY:
        heading = f"{GLYPH['partial']} SCAN COMPLETED · {HOST_DNS_ONLY}"
    elif state == HOST_DEAD:
        heading = f"{GLYPH['bad']} HOST NOT REACHABLE · {HOST_DEAD}"
    else:
        heading = f"{GLYPH['unknown']} SCAN COMPLETED · {state}"
    return "\n".join([
        heading,
        "",
        "Your scan information is ready. Save it as PDF, CSV or Excel below.",
        "",
        f"{GLYPH['status']} Status: {host_state_line(scan)}",
        f"{GLYPH['ip']} IP: {ip_text}",
        f"{GLYPH['http']} HTTP: {http_text}",
        f"{GLYPH['start']} URL: {final_url}",
        f"{GLYPH['server']} Server: {server}",
    ])


def summary_for(kind, scan):
    """Summary selected by the stored job kind, not by key guessing."""
    if kind == "SNI_SCAN":
        return _sni_summary(scan)
    if kind == "WS_TEST":
        return _ws_summary(scan)
    if kind == "PORT_SCAN":
        return _port_summary(scan)
    return _host_summary(scan)


def exec_summary(scan):
    """The persistent summary of a completed scan."""
    if "handshake_success" in scan:
        return _sni_summary(scan)
    if "endpoint" in scan and "handshake_ok" in scan:
        return _ws_summary(scan)
    if "ports" in scan and "http" not in scan and "dns" not in scan:
        return _port_summary(scan)
    return _host_summary(scan)


def _report_signature(title, meta=None):
    """One real bold heading, followed by a quiet observation line."""
    lines = [design.BRAND, design.RULE, str(title or "").strip().upper()]
    if meta:
        lines.append(design.note(meta))
    return lines


def _status_text(code):
    """A real HTTP status with its reason phrase."""
    try:
        number = int(code)
    except (TypeError, ValueError):
        return design.UNKNOWN if code is None else str(code)
    try:
        phrase = HTTPStatus(number).phrase
    except ValueError:
        phrase = None
    return f"{number} {phrase}" if phrase else str(number)


def _completion_text(value):
    """A completion state as report words.

    ``NONE`` is a tested result with no redirect, not an unknown state, and
    the field formatter would otherwise print it as ``UNKNOWN``.
    """
    word = str(value or "").strip()
    return "None detected" if word == "NONE" else word


def _redirect_evidence(scan):
    """Full per-hop redirect evidence for both schemes."""
    evidence = (scan.get("http") or {}).get("redirects") or {}
    rows = []
    for scheme in ("https", "http"):
        data = evidence.get(scheme) or {}
        if not data:
            continue
        rows.append(field(f"{scheme.upper()} redirect", _completion_text(data.get("completion"))))
        if data.get("redirected"):
            rows.append(bullet(f"original {data.get('original_url')}"))
            for hop in data.get("hops") or []:
                status = _status_text(hop.get("status"))
                target = hop.get("location")
                timing = hop.get("elapsed_ms")
                suffix = f" · {timing} ms" if isinstance(timing, int) else ""
                # Only a redirect response has a destination; the final
                # response must not be given an invented Location.
                rows.append(bullet(
                    f"{status} -> {target}{suffix}" if target else f"{status}{suffix}"
                ))
            # Only a response that was actually read is a final observation.
            # A loop, hop limit or failed hop has none; its completion state
            # above already says so.
            if data.get("final_status") is not None:
                rows.append(bullet(
                    f"final {_status_text(data.get('final_status'))} · {data.get('final_url')}"
                ))
        elif data.get("error"):
            rows.append(bullet(f"error {data.get('error')}"))
    if not rows:
        return []
    return ["", category(GLYPH["redirect"], "Redirect Evidence"), *rows]


def _host_summary(scan):
    """The concise Host Intelligence Report, composed from real scan values."""
    from bot.ui.host_report import overview_text
    return overview_text(scan)


def _sni_summary(scan):
    lines = design.signature(
        "SNI & TLS Report",
        meta=f"TARGET {scan.get('hostname')} · {scan.get('dest_ip') or 'IP not given'}",
    )
    lines.append("")
    lines.extend(_block(GLYPH["tls"], "Target Intelligence", [
        field("Hostname", scan.get("hostname")),
        field("Destination IP", scan.get("dest_ip")),
    ]))
    lines.extend(_block(GLYPH["security"], "Security Intelligence", [
        field("Trust", scan.get("trust_status") or design.UNKNOWN),
        field("Handshake", scan.get("handshake_status") or design.UNKNOWN),
        field("Certificate", scan.get("certificate_status") or design.UNKNOWN),
        field("TLS version", scan.get("tls_version")),
    ]))
    lines.extend(_block(GLYPH["evidence"], "Certificate Intelligence", [
        field("Issuer", scan.get("cert_issuer")),
        field("Expires", f"{scan.get('cert_not_after')} ({scan.get('cert_remaining_days')} days)"),
    ]))
    lines.extend(design.footer())
    return "\n".join(lines)


def _ws_summary(scan):
    lines = design.signature(
        "WebSocket Report",
        meta=f"ENDPOINT {scan.get('endpoint')}",
    )
    lines.append("")
    upgrade = f"{GLYPH['ok']} OK" if scan.get("handshake_ok") else f"{GLYPH['bad']} FAILED"
    lines.extend(_block(GLYPH["network"], "Endpoint Intelligence", [
        field("Endpoint", scan.get("endpoint")),
        field("Upgrade", upgrade),
        design.status_field("Status", scan.get("status")),
        field("TLS", f"{design.flag(scan.get('tls_ok'))} · verified {design.flag(scan.get('tls_verified'))}"),
        field("HTTP status", scan.get("status_code")),
        field("Latency", f"{scan.get('latency_ms')} ms"),
    ]))
    lines.extend(design.footer())
    return "\n".join(lines)


def _port_summary(scan):
    from scanner.port_scanner.port_scanner import summarize_port_results
    ports = scan.get("ports") or []
    summary = summarize_port_results(ports if isinstance(ports, list) else [])
    lines = design.signature(
        "Port & Service Report",
        meta=f"TARGET {scan.get('host')} · {scan.get('data_class') or 'LIVE RESULT'}",
    )
    lines.append("")
    fields = [
        field("Target", scan.get("host")),
        field("Observed", scan.get("timestamp")),
    ]
    if str(scan.get("status") or "").upper() == "CANCELLED":
        fields.extend([
            field("Scan state", "CANCELLED · partial evidence"),
            field("Untested ports", "NOT TESTED, not CLOSED"),
        ])
    fields += [
        field("Ports tested", summary["tested"]),
        field("Open", summary["open"]),
        field("Identified", summary["identified"]),
        field("Open ports", summary["open_ports"]),
        field("Open, not identified", summary["not_identified_open"]),
    ]
    if summary.get("untested"):
        fields.append(field("Not tested (cancelled)", summary["untested_ports"]))
    lines.extend(_block(GLYPH["ports"], "Port Intelligence", fields))
    if summary["services"]:
        services = [category(GLYPH["ports"], "Identified Services")]
        for svc in summary["services"][:6]:
            product = " ".join(
                str(x) for x in (svc["product"], svc["version"]) if x
            ).strip()
            services.append(bullet(
                f"{svc['port']} · {svc['service']} {product} ({svc['confidence']})"
            ))
        services.append("")
        lines.extend(services)
    lines.append(category(GLYPH["security"], "Policy & Limitations"))
    lines.append(note("Allowlisted ports only. Read-only identification."))
    lines.append(note("An open port is not proof of a vulnerable service."))
    lines.extend(design.footer())
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Section views behind the result menu
# --------------------------------------------------------------------------

def section_text(scan, section):
    # Host Scanner views share one composer, so a submenu, the Full Report and
    # the PDF always use the same values and emoji vocabulary.
    host_sections = {
        "summary", "dns", "dnssec", "ip", "tech", "http", "tls", "security",
        "ports", "cdn", "perf", "related", "hotspot", "redirect",
    }
    is_sni = "handshake_success" in scan
    is_ws = "endpoint" in scan and "handshake_ok" in scan
    if section in host_sections and not is_sni and not is_ws:
        from bot.ui.host_report import get_section, render_section
        rendered = render_section(get_section(scan, section))
        if rendered:
            return rendered
        return "No data was recorded for this section."
    http = scan.get("http") or {}

    if section == "http":
        lines = [category(GLYPH["http"], "HTTP / HTTPS Analysis")]
        lines.append(field("HTTP status", http.get("http_status")))
        lines.append(field("HTTPS status", http.get("https_status")))
        lines.append(field("Final URL", http.get("final_url")))
        lines.append(field("Redirect chain", http.get("redirect_chain")))
        lines.append(field("Redirect statuses", http.get("redirect_statuses")))
        lines.extend(_redirect_evidence(scan))
        lines.append(field("Content type", http.get("content_type")))
        lines.append(field("Content length", http.get("content_length")))
        lines.append(field("Server", http.get("server_header")))
        lines.append(field("Response time", f"{http.get('response_time_ms')} ms" if http.get("response_time_ms") is not None else None))
        lines.append(field("HTTP to HTTPS", design.flag(http.get("http_to_https_redirect"))))
        lines.append(field("Compression", http.get("compression")))
        lines.append(field("Cache", http.get("cache_headers")))
        lines.append("")
        lines.append(category(GLYPH["evidence"], "Supporting Details"))
        lines.append(field("Cookies", http.get("cookies")))
        lines.append(field("Methods", http.get("supported_methods")))
        lines.append(field("Page title", http.get("page_title")))
        lines.append(field("Canonical", http.get("canonical")))
        lines.append(field("Timings", http.get("timings")))
        return "\n".join(lines)

    if section == "tls":
        if "handshake_success" in scan:
            lines = [category(GLYPH["tls"], "TLS & Certificates")]
            lines.append(field("Hostname", scan.get("hostname")))
            lines.append(field("Destination IP", scan.get("dest_ip")))
            lines.append(field("Trust", scan.get("trust_status")))
            lines.append(field("Handshake", f"{scan.get('handshake_status')} ({scan.get('tls_version')})"))
            lines.append(field("TLS verification", scan.get("tls_verification")))
            lines.append(field("Certificate", scan.get("certificate_status")))
            lines.append("")
            lines.append(category(GLYPH["evidence"], "Certificate"))
            lines.append(field("Subject", scan.get("cert_subject")))
            lines.append(field("Issuer", scan.get("cert_issuer")))
            lines.append(field("Valid", f"{scan.get('cert_not_before')} to {scan.get('cert_not_after')}"))
            lines.append(field("Remaining days", scan.get("cert_remaining_days")))
            lines.append(field("SANs", scan.get("cert_san")))
            lines.append("")
            lines.append(category(GLYPH["tech"], "Handshake Details"))
            lines.append(field("ALPN", scan.get("alpn")))
            lines.append(field("Cipher", scan.get("cipher_suite")))
            if scan.get("certificate_error"):
                lines.append("")
                lines.append(design.warning(f"{_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')} Certificate error: {scan.get('certificate_error')}"))
            return "\n".join(lines)
        if scan.get("tls_version") or scan.get("certificate_status"):
            lines = [category(GLYPH["tls"], "TLS & Certificates")]
            lines.append(field("SNI", scan.get("sni") or design.NOT_TESTED))
            lines.append(field("TLS version", scan.get("tls_version")))
            lines.append(field("Cipher", scan.get("cipher")))
            lines.append(field("Certificate", scan.get("certificate_status")))
            lines.append(field("Issuer", scan.get("cert_issuer")))
            lines.append(field("Subject", scan.get("cert_subject")))
            lines.append(field("Valid from", scan.get("cert_not_before")))
            lines.append(field("Expires", scan.get("cert_not_after")))
            lines.append(field("Remaining days", scan.get("cert_remaining_days")))
            sans = scan.get("cert_san")
            if sans:
                lines.append(field("SANs", sans))
            lines.append("")
            lines.append(note("Certificate validity comes from the verified TLS handshake."))
            return "\n".join(lines)
        lines = [category(GLYPH["tls"], "TLS & Certificates")]
        lines.append(design.evidence(
            design.NOT_TESTED, "No TLS handshake was established for this host.",
        ))
        lines.append(note("Use the TLS & Certificate section for the full certificate evidence."))
        return "\n".join(lines)

    if section == "full":
        from scanner.host_scanner.host_scanner import format_host_report
        return format_host_report(scan)

    if section == "export":
        lines = [category(GLYPH["report"], "Export Report")]
        lines.append(note("Tap PDF, CSV or Excel on the report menu to receive a file."))
        return "\n".join(lines)

    if section == "menu":
        return exec_summary(scan)
    return "Unknown section."


def section_pages(scan, section, cached=None):
    """Return list of page strings for a section (paginated)."""
    cached = cached or {}
    if section == "full":
        kind = cached.get("kind")
        if kind == "HOST_SCAN":
            try:
                from scanner.host_scanner.host_scanner import format_host_report
                text = format_host_report(scan)
            except Exception as e:
                text = f"{_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')} Error generating report: {e}"
        elif kind == "SNI_SCAN":
            try:
                from scanner.sni_analyzer.sni_analyzer import format_sni_report
                text = format_sni_report(scan)
            except Exception as e:
                text = f"{_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')} Error generating report: {e}"
        elif kind == "WS_TEST":
            try:
                from scanner.websocket_tester.websocket_tester import format_ws_report
                text = format_ws_report(scan)
            except Exception as e:
                text = f"{_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')} Error generating report: {e}"
        elif kind == "PORT_SCAN":
            try:
                from scanner.port_scanner.port_scanner import format_port_report
                text = format_port_report(scan.get("host"), scan.get("ports") or [], scan.get("allowlist"))
            except Exception as e:
                text = f"{_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')} Error generating report: {e}"
        else:
            text = cached.get("report") or section_text(scan, section)
    elif section == "menu":
        text = exec_summary(scan)
    else:
        text = section_text(scan, section)
    pages = _chunk(text, PAGE_SIZE)
    return pages or [""]


def clamp_page(page, total):
    try:
        p = int(page)
    except (TypeError, ValueError):
        p = 1
    if p < 1:
        p = 1
    if p > total:
        p = total
    if total < 1:
        total = 1
    return p, total
