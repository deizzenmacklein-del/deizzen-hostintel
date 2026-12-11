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
        field("Ports tested", summary["tested"]),
        field("Open", summary["open"]),
        field("Identified", summary["identified"]),
        field("Open ports", summary["open_ports"]),
        field("Open, not identified", summary["not_identified_open"]),
    ]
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
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    dns = scan.get("dns") or {}
    cdn = scan.get("cdn") or {}
    st = scan.get("server_tech") or {}

    if section == "dns":
        lines = [category(GLYPH["dns"], "DNS & Domain Details")]
        for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
            record = dns.get(rtype, {})
            value = record.get("values")
            if not _present(value):
                value = design.UNKNOWN
            if record.get("ttl") is not None:
                value = f"{value} · TTL {record.get('ttl')}"
            lines.append(field(rtype, value))
            if record.get("error"):
                lines.append(note(f"{rtype} lookup error: {record.get('error')}"))
        ptr_names = []
        for row in (dns.get("PTR") or {}).get("values") or []:
            if isinstance(row, dict):
                ptr_names.extend(row.get("values") or [])
        lines.append(field("PTR", ptr_names))
        rc = dns.get("resolver_comparison")
        if rc:
            lines.append("")
            lines.append(category(GLYPH["dns"], "Resolver Comparison"))
            lines.append(field("Status", rc.get("status")))
            lines.append(field("Consistent", design.flag(rc.get("consistent"))))
            for row in (rc.get("results") or [])[:6]:
                value = row.get("values")
                detail = f"{row.get('resolver')}: {value or design.UNKNOWN}"
                if row.get("error"):
                    detail += f" · error {row.get('error')}"
                lines.append(bullet(detail))
        state = scan.get("dns_state") or {}
        if state:
            lines.append("")
            lines.append(category(GLYPH["network"], "DNS State"))
            lines.append(field("State", state.get("state")))
            if state.get("detail"):
                lines.append(note(state.get("detail")))
            lines.append(field("Application", state.get("application_state")))
        registration = scan.get("registration") or {}
        if registration:
            lines.append("")
            lines.append(category(GLYPH["history"], "Registration"))
            lines.append(field("Status", registration.get("status")))
            lines.append(field("Domain", registration.get("queried_domain")))
            lines.append(field("Registrar", registration.get("registrar")))
            lines.append(field("Source", registration.get("source")))
        if dns.get("null_mx") or dns.get("mx_is_null"):
            lines.append(design.evidence(
                design.CONFIRMED, "NULL MX record: this domain accepts no mail.",
            ))
        lines.append("")
        lines.append(category(GLYPH["security"], "DNSSEC"))
        from intelligence.dns.dnssec import format_dnssec_lines
        details = [
            raw.strip() for raw in format_dnssec_lines(
                dns.get("dnssec") or scan.get("dnssec"), indent="",
            ) if raw.strip()
        ]
        if details:
            for raw in details:
                lines.append(raw if ":" in raw else bullet(raw))
        else:
            lines.append(design.evidence(
                design.NOT_TESTED, "DNSSEC was not assessed for this scan.",
            ))
        return "\n".join(lines)

    if section == "dnssec":
        ds = dns.get("dnssec") or scan.get("dnssec") or {}
        lines = [category(GLYPH["security"], "DNSSEC Intelligence")]
        if not ds:
            lines.append(design.evidence(
                design.NOT_TESTED, "DNSSEC was not assessed for this scan.",
            ))
            return "\n".join(lines)
        from intelligence.dns.dnssec import format_dnssec_lines
        lines.append(field("Status", ds.get("status")))
        for raw in format_dnssec_lines(ds, indent=""):
            stripped = raw.strip()
            if stripped:
                lines.append(stripped if ":" in stripped else bullet(stripped))
        keys = ds.get("dnskey_records") or []
        if keys:
            lines.append("")
            lines.append(category(GLYPH["security"], "DNSKEY Records"))
            for key in keys[:8]:
                lines.append(bullet(
                    f"tag {key.get('key_tag')} · algorithm {key.get('algorithm')} · flags {key.get('flags')}"
                ))
        ds_records = ds.get("ds_records") or []
        if ds_records:
            lines.append("")
            lines.append(category(GLYPH["security"], "DS Records at Parent"))
            for rec in ds_records[:8]:
                lines.append(bullet(
                    f"tag {rec.get('key_tag')} · algorithm {rec.get('algorithm')} · "
                    f"digest {rec.get('digest_type')} {rec.get('digest')}"
                ))
        lines.append("")
        lines.append(note("An AD flag is resolver-reported, not local cryptographic proof."))
        return "\n".join(lines)

    if section == "ip":
        lines = [category(GLYPH["ip"], "IP & Network Intelligence")]
        lines.append(field("IP", scan.get("ip")))
        if ipi.get("observed_at"):
            lines.append(field("Observed at", ipi.get("observed_at")))
        cls = ipi.get("classification") or {}
        if cls:
            if isinstance(cls, dict):
                for key, value in list(cls.items())[:6]:
                    lines.append(field(key.replace("_", " "), value))
            else:
                lines.append(field("Classification", cls))
        lines.append(field("Country", ipi.get("country")))
        lines.append(field("Region", ipi.get("region")))
        lines.append(field("City", ipi.get("city")))
        lines.append(field("ISP", ipi.get("isp")))
        lines.append(field("Organisation", ipi.get("org")))
        lines.append(field("ASN", ipi.get("asn")))
        lines.append(field("Hosting", ipi.get("hosting")))
        lines.append(field("Reverse DNS", _reverse_dns(scan)))
        rdap = ipi.get("rdap") or {}
        if rdap:
            lines.append("")
            lines.append(category(GLYPH["history"], "Registry Reference (RDAP)"))
            for key in ("name", "handle", "type", "org_name", "abuse_contact", "cidr"):
                if _present(rdap.get(key)):
                    lines.append(field(key.replace("_", " "), rdap.get(key)))
        lines.append("")
        lines.append(note("Geolocation is approximate. An edge IP may not be the origin."))
        return "\n".join(lines)

    if section == "tech":
        lines = [category(GLYPH["server"], "Server & Technology")]
        lines.append(field("Technologies", st.get("technologies")))
        lines.append(field("Confidence", st.get("confidence")))
        lines.append(field("OS indicator", scan.get("os_indicator")))
        lines.append(field("Server header", http.get("server_header")))
        evidence_text = st.get("evidence")
        if _present(evidence_text):
            lines.append("")
            lines.append(category(GLYPH["evidence"], "Evidence"))
            if isinstance(evidence_text, (list, tuple)):
                for item in evidence_text[:10]:
                    lines.append(bullet(item))
            else:
                lines.append(note(evidence_text))
        return "\n".join(lines)

    if section == "http":
        lines = [category(GLYPH["http"], "HTTP / HTTPS Analysis")]
        lines.append(field("HTTP status", http.get("http_status")))
        lines.append(field("HTTPS status", http.get("https_status")))
        lines.append(field("Final URL", http.get("final_url")))
        lines.append(field("Redirect chain", http.get("redirect_chain")))
        lines.append(field("Redirect statuses", http.get("redirect_statuses")))
        lines.append(field("Content type", http.get("content_type")))
        lines.append(field("Content length", http.get("content_length")))
        lines.append(field("Server", http.get("server_header")))
        lines.append(field("Response time", f"{http.get('response_time_ms')} ms" if http.get("response_time_ms") is not None else None))
        lines.append(field("HTTP to HTTPS", design.flag(http.get("http_to_https_redirect"))))
        lines.append(field("Compression", http.get("compression")))
        lines.append(field("Cache", http.get("cache_headers")))
        sh = http.get("security_headers", {}) or {}
        lines.append("")
        lines.append(category(GLYPH["security"], "Security Headers"))
        lines.append(field("Present", sh.get("present")))
        lines.append(field("Missing", sh.get("missing")))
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
                lines.append(design.warning(f"Certificate error: {scan.get('certificate_error')}"))
            return "\n".join(lines)
        lines = [category(GLYPH["tls"], "TLS & Certificates")]
        lines.append(design.evidence(
            design.NOT_TESTED, "TLS details are available with the SNI Analyzer.",
        ))
        return "\n".join(lines)

    if section == "security":
        lines = [category(GLYPH["security"], "Security Analysis")]
        lines.append(field("SSRF protection", "ACTIVE"))
        lines.append(field("Reputation providers", "AVAILABLE" if _has_keys() else "MISSING KEYS"))
        prov = scan.get("providers")
        if prov:
            lines.append(field("Provider results", prov))
        sh = http.get("security_headers", {}) or {}
        lines.append(field("Headers present", sh.get("present")))
        lines.append(field("Headers missing", sh.get("missing")))
        lines.append("")
        lines.append(note("A missing header is an observation, not a confirmed vulnerability."))
        return "\n".join(lines)

    if section == "cdn":
        lines = [category(GLYPH["cdn"], "CDN & Hosting")]
        lines.append(field("Provider", cdn.get("provider")))
        lines.append(field("Classification", cdn.get("classification")))
        lines.append(field("Origin uncertainty", cdn.get("origin_uncertainty")))
        evidence_text = cdn.get("evidence")
        if _present(evidence_text):
            lines.append("")
            lines.append(category(GLYPH["evidence"], "Evidence"))
            if isinstance(evidence_text, (list, tuple)):
                for item in evidence_text[:10]:
                    lines.append(bullet(item))
            else:
                lines.append(note(evidence_text))
        return "\n".join(lines)

    if section == "related":
        lines = [category(GLYPH["network"], "Related Hosts")]
        lines.append(design.evidence(
            design.NOT_TESTED, "Related hosts are not part of this scan.",
        ))
        lines.append(note("Use Host Discovery for subdomain and related host intelligence."))
        return "\n".join(lines)

    if section == "ports":
        ports = scan.get("ports")
        if isinstance(ports, list) and ports:
            from scanner.port_scanner.port_scanner import (
                format_port_lines, summarize_port_results, format_port_evidence_all,
            )
            summary = summarize_port_results(ports)
            lines = [category(GLYPH["ports"], "Port & Service Identification")]
            lines.append(field("Tested", summary["tested"]))
            lines.append(field("Open", summary["open"]))
            lines.append(field("Identified", summary["identified"]))
            lines.append(field("Open ports", summary["open_ports"]))
            lines.append(field("Open, not identified", summary["not_identified_open"]))
            ev = scan.get("evidence")
            if ev:
                lines.append(field("Evidence", ev))
            lines.append("")
            lines.append(category(GLYPH["ports"], "Compact Results"))
            for raw in format_port_lines(ports):
                if raw.strip():
                    lines.append(bullet(raw.strip()))
            lines.append("")
            lines.append(category(GLYPH["evidence"], "Detailed Evidence"))
            for raw in format_port_evidence_all(ports):
                stripped = raw.strip()
                if not stripped:
                    continue
                lines.append(stripped if stripped.endswith(":") else bullet(stripped))
            lines.append("")
            lines.append(note("An open port is not proof of a vulnerable service."))
            return "\n".join(lines)
        if isinstance(ports, dict) and ports.get("error"):
            lines = [category(GLYPH["ports"], "Port Results")]
            lines.append(design.evidence(design.FAILED, f"Diagnostics failed: {ports.get('error')}"))
            return "\n".join(lines)
        lines = [category(GLYPH["ports"], "Port & Service Results")]
        lines.append(design.evidence(design.NOT_TESTED, "No port data in this scan."))
        lines.append(note("Ports are allowlisted and tested on request."))
        return "\n".join(lines)

    if section == "perf":
        lines = [category(GLYPH["performance"], "Performance Details")]
        response = http.get("response_time_ms")
        lines.append(field("Response time", f"{response} ms" if response is not None else None))
        lines.append(field("Timings", http.get("timings")))
        return "\n".join(lines)

    if section == "full":
        from scanner.host_scanner.host_scanner import format_host_report
        return format_host_report(scan)

    if section == "export":
        lines = [category(GLYPH["report"], "Export Report")]
        lines.append(note("Tap PDF or TXT on the report menu to receive a file."))
        return "\n".join(lines)

    if section == "menu":
        return exec_summary(scan)
    return "Unknown section."


def _has_keys():
    from config.settings import Config
    return any([
        Config.IPINFO_TOKEN, Config.ABUSEIPDB_KEY, Config.SHODAN_KEY,
        Config.VIRUSTOTAL_KEY, Config.SECURITYTRAILS_KEY,
    ])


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
                text = f"Error generating report: {e}"
        elif kind == "SNI_SCAN":
            try:
                from scanner.sni_analyzer.sni_analyzer import format_sni_report
                text = format_sni_report(scan)
            except Exception as e:
                text = f"Error generating report: {e}"
        elif kind == "WS_TEST":
            try:
                from scanner.websocket_tester.websocket_tester import format_ws_report
                text = format_ws_report(scan)
            except Exception as e:
                text = f"Error generating report: {e}"
        elif kind == "PORT_SCAN":
            try:
                from scanner.port_scanner.port_scanner import format_port_report
                text = format_port_report(scan.get("host"), scan.get("ports") or [], scan.get("allowlist"))
            except Exception as e:
                text = f"Error generating report: {e}"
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
