"""Interactive navigation and intelligence report composition.

Reports are organized by significance: a signature heading, an intelligence
overview generated from real findings, grouped technical categories, coverage,
and only then supporting details.  Every line is plain text in the grammar of
``bot.ui.design``; ``bot.ui.formatting`` adds the Telegram hierarchy.
"""
from bot.ui import design
from bot.ui.design import field, note, bullet, category, GLYPH
from bot.ui.subdomain_view import subdomain_section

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


def _present(value):
    return value not in (None, "", [], {}, "None", "null")


def _reverse_dns(scan):
    """The real PTR result for the address that was observed."""
    ipi = scan.get("ip_intel") or {}
    name = ipi.get("reverse_dns") or scan.get("reverse_dns")
    if name:
        return name
    if not scan.get("ip"):
        return None
    error = str(scan.get("reverse_dns_error") or ipi.get("reverse_dns_error") or "").upper()
    if "FAILED" in error:
        return "Reverse lookup unavailable"
    return "No PTR record found"


def _dnssec_line(scan):
    """One DNSSEC line: the real status, or a clear reason why it is absent."""
    from intelligence.dns.dnssec import format_dnssec_lines
    ds = (scan.get("dns") or {}).get("dnssec") or scan.get("dnssec")
    if not ds:
        return "DNSSEC: not assessed in this scan"
    status = str(ds.get("status") or "").strip()
    if not status:
        return "DNSSEC: no status returned"
    if "VALIDATED" in status.upper() and "NOT" not in status.upper():
        word = "DNSSEC: VALIDATED"
    elif "NOT ENABLED" in status.upper():
        word = "DNSSEC: NOT ENABLED"
    elif "FAILED" in status.upper() or "SIGNED BUT NOT VALIDATED" in status.upper():
        word = f"DNSSEC: INVALID ({status})"
    else:
        word = f"DNSSEC: {status}"
    details = [r for r in format_dnssec_lines(ds, indent="") if r.strip()]
    extra = ""
    if len(details) > 1:
        extra = "" + details[1].split("  ", 1)[-1]
    return word + (f" · {extra}" if extra else "")


def _coverage_lines(scan):
    """Coverage with actual discoveries, not generic status words."""
    from intelligence.coverage import coverage_text
    return [category(GLYPH["coverage"], "Intelligence Coverage"), *coverage_text(scan), ""]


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


def host_status(scan):
    """Evidence-based host status: REACHABLE, RESOLVES, UNREACHABLE or UNKNOWN."""
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    ds = scan.get("dns_state") or {}
    state = str(ds.get("state") or "").upper()
    scan_status = str(scan.get("status") or "").upper()
    if scan_status in ("CANCELLED", "ERROR", "FAILED", "LOOKUP FAILED"):
        return "UNKNOWN"
    if http.get("http_status") is not None or http.get("https_status") is not None:
        return "REACHABLE"
    flags = ds.get("flags") or {}
    if flags.get("application_responding"):
        return "REACHABLE"
    if _dns_summary(dns) or scan.get("ip"):
        return "RESOLVES"
    if "AVAILABLE" in state or "RESOLVES" in state:
        return "RESOLVES"
    if scan_status in ("SUCCESS", "PARTIAL"):
        return "UNREACHABLE"
    return "UNKNOWN"


def _scan_alive(scan):
    """Backward-compatible helper: True only when the host is REACHABLE."""
    return host_status(scan) == "REACHABLE"


def host_state(scan):
    """Display status in two words only: LIVE or DEAD."""
    return "LIVE" if host_status(scan) in ("REACHABLE", "RESOLVES") else "DEAD"


def host_state_line(scan):
    """Status field value with its indicator."""
    if host_state(scan) == "LIVE":
        return f"{GLYPH['ok']} LIVE"
    return f"{GLYPH['bad']} DEAD"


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
    final_url = http.get("final_url") or "—"
    server = http.get("server_header") or "—"
    return "\n".join([
        f"{GLYPH['done']} DEIZZEN SCAN COMPLETE",
        "",
        f"Status: {host_state_line(scan)}",
        f"📍 IP: {ip_text}",
        f"🚀 HTTP: {http_text}",
        f"🔗 URL: {final_url}",
        f"🖥️ Server: {server}",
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


def _host_summary(scan):
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    cdn = scan.get("cdn") or {}
    st = scan.get("server_tech") or {}
    dns = scan.get("dns") or {}
    lines = design.signature(
        "DEIZZEN HOST INTELLIGENCE REPORT",
        meta=f"{scan.get('host') or scan.get('target') or 'target'} · {scan.get('timestamp') or 'time not recorded'}",
    )
    lines.append("")

    network_fields = []
    a = (dns.get("A") or {}).get("values")
    aaaa = (dns.get("AAAA") or {}).get("values")
    if _present(a):
        network_fields.append(field("🌐 IPv4", a))
    if _present(aaaa):
        network_fields.append(field("🌐 IPv6", aaaa))
    hosting = ipi.get("hosting") or ipi.get("isp")
    if _present(hosting):
        network_fields.append(field("🏢 Hosting provider", hosting))
    if _present(ipi.get("org")):
        network_fields.append(field("🏢 Organization", ipi.get("org")))
    if _present(ipi.get("asn")):
        network_fields.append(field("🆔 ASN", ipi.get("asn")))
    if _present(ipi.get("country")):
        network_fields.append(field("📍 Country", ipi.get("country")))
    if _present(_reverse_dns(scan)):
        network_fields.append(field("📡 Reverse DNS", _reverse_dns(scan)))
    network_fields.append(field("☁️ CDN / proxy", cdn.get("provider") or "Not detected"))
    if http.get("http_status") is not None:
        network_fields.append(field("🚀 HTTP status", http.get("http_status")))
    if http.get("https_status") is not None:
        network_fields.append(field("🔒 HTTPS status", http.get("https_status")))
    network_fields.append(field(
        "🔄 HTTP to HTTPS", "YES" if http.get("http_to_https_redirect") else "NO",
    ))
    if scan.get("tls_version") or scan.get("certificate_status"):
        network_fields.append(field(
            "🔒 TLS",
            " · ".join(str(x) for x in (scan.get("tls_version"), scan.get("certificate_status")) if x),
        ))
    sh = http.get("security_headers") or {}
    if _present(sh.get("present")):
        network_fields.append(field("Security headers present", sh.get("present")))
    if _present(sh.get("missing")):
        network_fields.append(field("Security headers missing", sh.get("missing")))
    network_fields.append(field("Status", host_state_line(scan)))
    lines.extend(_block(GLYPH["network"], "Network Intelligence", network_fields))

    tech_fields = []
    if http.get("server_header"):
        tech_fields.append(field("🖥️ Server", http.get("server_header")))
    if _present(http.get("final_url")):
        tech_fields.append(field("🔗 Final URL", http.get("final_url")))
    techs = st.get("technologies")
    if _present(techs):
        tech_fields.append(field("🧠 Technologies", techs))
    if _present(st.get("confidence")):
        tech_fields.append(field("📊 Confidence", st.get("confidence")))
    if scan.get("os_indicator"):
        tech_fields.append(field("🖥️ OS indicator", scan.get("os_indicator")))
    lines.extend(_block(GLYPH["tech"], "Technology Intelligence", tech_fields))

    lines.append(_dnssec_line(scan))
    lines.extend(_coverage_lines(scan))

    # Concise discovery section: real names with their checked status only.
    subdomain_lines = subdomain_section(scan.get("subdomains"), limit=6)
    if subdomain_lines:
        lines.append("")
        lines.extend(subdomain_lines)

    errors = [e for e in (scan.get("errors") or []) if str(e).strip()]
    if errors:
        lines.append(category(GLYPH["warning"], "Warnings"))
        for err in errors[:5]:
            lines.append(bullet(str(err)[:240]))
        lines.append("")

    lines.extend(design.footer())
    return "\n".join(lines)
