"""Interactive navigation and intelligence report composition.

Reports are organized by significance: a signature heading, an intelligence
overview generated from real findings, grouped technical categories, coverage,
and only then supporting details.  Every line is plain text in the grammar of
``bot.ui.design``; ``bot.ui.formatting`` adds the Telegram hierarchy.
"""
import ipaddress
from http import HTTPStatus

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
    """One DNSSEC line with the real status and the reason it was reached."""
    ds = (scan.get("dns") or {}).get("dnssec") or scan.get("dnssec")
    if not ds:
        return "DNSSEC: not assessed in this scan"
    status = str(ds.get("status") or "").strip()
    if not status:
        return "DNSSEC: no status returned"
    upper = status.upper()
    if "VALIDATED" in upper and "NOT" not in upper:
        word = "DNSSEC: VALIDATED"
    elif "NOT ENABLED" in upper:
        word = "DNSSEC: NOT ENABLED"
    elif "FAILED" in upper or "SIGNED BUT NOT VALIDATED" in upper:
        word = f"DNSSEC: INVALID ({status})"
    else:
        word = status if upper.startswith("DNSSEC") else f"DNSSEC: {status}"
    reason = str(ds.get("reason") or "").strip()
    if reason:
        word += f" · {reason}"
    return word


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


def _report_signature(title, meta=None):
    """One real bold heading, followed by a quiet observation line."""
    lines = [design.BRAND, design.RULE, str(title or "").strip().upper()]
    if meta:
        lines.append(design.note(meta))
    return lines


def _is_ip_target(scan):
    try:
        ipaddress.ip_address(str(scan.get("host") or scan.get("target") or "").strip("[]"))
        return True
    except ValueError:
        return False


def _dns_record_text(record):
    values = (record or {}).get("values") or []
    if not values:
        return None
    text = ", ".join(str(value) for value in values)
    if record.get("ttl") is not None:
        text += f" · TTL {record['ttl']}"
    return text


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


def _redirect_block(scan):
    """Concise redirect summary from real hop evidence.

    A failed check is reported as a failure and is never shown as
    "none detected".  The full hop evidence stays in the detailed HTTP view
    and the Full Report.
    """
    intel = (scan.get("http") or {}).get("redirect") or {}
    if not intel:
        return []
    completion = str(intel.get("completion") or "")
    if not intel.get("redirected"):
        if completion in ("FAILED", "LOOP", "LIMIT REACHED", "NOT TESTED", "NO DESTINATION"):
            return [field("🔀 Redirect check", f"{completion} · {intel.get('error') or 'no final response'}")]
        return [field("🔀 Redirect", "None detected")]
    fields = [
        field("Original", intel.get("original_url")),
        field("Status", _status_text(intel.get("status"))),
        field("Destination", intel.get("destination") or design.UNKNOWN),
        field("Redirects", intel.get("redirects")),
    ]
    if intel.get("final_status") is not None:
        fields.append(field("Final status", _status_text(intel.get("final_status"))))
        if intel.get("final_url") and intel.get("final_url") != intel.get("destination"):
            fields.append(field("Final destination", intel.get("final_url")))
    if completion in ("LOOP", "LIMIT REACHED", "FAILED", "NO DESTINATION"):
        fields.append(field("Completion", completion))
    if intel.get("error"):
        fields.append(note(f"Redirect error: {intel.get('error')}"))
    return _block("🔀", "Redirect Intelligence", fields)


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
                # Only a redirect response has a destination; the final
                # response must not be given an invented Location.
                rows.append(bullet(f"{status} -> {target}" if target else status))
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
    return ["", category("🔀", "Redirect Evidence"), *rows]


def _isp_ledger_lines(scan):
    """Internal investigation evidence for a verified priority finding.

    The special candidate is never listed as an ordinary subdomain result.
    """
    finding = scan.get("isp_ledger") or {}
    if not finding.get("verified"):
        return []
    from intelligence.redirect_intel.redirect_intel import count_redirects, sanitize_url
    lines = [category("🔎", "Investigation Finding")]
    lines.append(field("Status", "VERIFIED · HTTP 200"))
    lines.append(field("Service host", finding.get("host")))
    if finding.get("final_url"):
        lines.append(field("Final URL", sanitize_url(finding.get("final_url"))))
    if finding.get("redirects"):
        lines.append(field("Redirect hops", count_redirects(finding.get("redirects"))))
    lines.append(note("Special priority candidate. Not an ordinary subdomain result."))
    return lines


def _host_summary(scan):
    from intelligence.ip_intelligence.ip_intel import (
        format_country, format_hosting, split_asn,
    )
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    cdn = scan.get("cdn") or {}
    st = scan.get("server_tech") or {}
    dns = scan.get("dns") or {}
    lines = _report_signature(
        "HOST INTELLIGENCE REPORT",
        meta=f"TARGET {scan.get('host') or scan.get('target') or 'unknown'} · {scan.get('timestamp') or 'time not recorded'}",
    )
    lines.append("")

    # Network and hosting intelligence, only from values this scan observed.
    network_fields = []
    a = (dns.get("A") or {}).get("values")
    aaaa = (dns.get("AAAA") or {}).get("values")
    if _present(a):
        network_fields.append(field("🌐 IPv4", a))
    if _present(aaaa):
        network_fields.append(field("🌐 IPv6", aaaa))
    if not _present(a) and not _present(aaaa) and _present(scan.get("ip")):
        network_fields.append(field("📍 Resolved IP", scan.get("ip")))
    hosting = format_hosting(ipi)
    if _present(hosting):
        network_fields.append(field("🏢 Hosting provider", hosting))
    asn, asn_org = split_asn(ipi.get("asn"))
    if _present(asn):
        network_fields.append(field("🆔 ASN", asn))
    if _present(ipi.get("org")):
        network_fields.append(field("🏢 Organization", ipi.get("org")))
    elif _present(asn_org):
        network_fields.append(field("🏢 Organization", asn_org))
    country = format_country(ipi.get("country"))
    if _present(country):
        network_fields.append(field("📍 Country", country))
    if _present(ipi.get("city")) or _present(ipi.get("region")):
        place = " · ".join(str(x) for x in (ipi.get("city"), ipi.get("region")) if _present(x))
        network_fields.append(field("🗺️ Location", place))
    if _present(_reverse_dns(scan)):
        network_fields.append(field("📡 Reverse DNS", _reverse_dns(scan)))
    provider = cdn.get("provider")
    if _present(provider):
        network_fields.append(field(
            "☁️ CDN / proxy",
            f"{str(provider).title()} · {cdn.get('classification') or design.DETECTED}",
        ))
    elif http.get("http_status") is not None or http.get("https_status") is not None:
        network_fields.append(field("☁️ CDN / proxy", "Not detected"))
    if http.get("http_status") is not None:
        network_fields.append(field("🚀 HTTP status", http.get("http_status")))
    if http.get("https_status") is not None:
        network_fields.append(field("🔒 HTTPS status", http.get("https_status")))
    if http.get("http_status") is not None or http.get("https_status") is not None:
        network_fields.append(field(
            "🔄 HTTP to HTTPS", "YES" if http.get("http_to_https_redirect") else "NO",
        ))
    if _present(scan.get("tls_version")):
        network_fields.append(field("🔒 TLS version", scan.get("tls_version")))
    certificate = scan.get("certificate_status")
    expires = scan.get("cert_not_after")
    if _present(certificate) or _present(expires):
        cert_text = certificate or "CERTIFICATE OBSERVED"
        if _present(expires):
            cert_text += f" · expires {expires}"
        days = scan.get("cert_remaining_days")
        if days is not None:
            cert_text += f" ({days} days remaining)"
        network_fields.append(field("📅 Certificate", cert_text))
    if _present(scan.get("sni")):
        network_fields.append(field("🔐 SNI", scan.get("sni")))
    network_fields.append(field("Status", host_state_line(scan)))
    lines.extend(_block(GLYPH["network"], "Network Intelligence", network_fields))
    lines.extend(_redirect_block(scan))

    # DNS records other than the addresses already shown above.  An IP
    # target has no domain records, so it is not reported as NXDOMAIN noise.
    dns_fields = []
    if _is_ip_target(scan):
        dns_fields.append(field("📡 DNS records", "Not applicable to an IP target"))
    else:
        for rtype in ("CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
            record = dns.get(rtype) or {}
            text = _dns_record_text(record)
            if _present(text):
                dns_fields.append(field(f"📡 {rtype}", text))
            elif record.get("error") and str(record.get("error")) not in ("NO_ANSWER",):
                dns_fields.append(field(f"📡 {rtype}", f"Not available ({record.get('error')})"))
    lines.extend(_block(GLYPH["dns"], "DNS Intelligence", dns_fields))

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

    # Only tested ports are shown.  No port is described as open without a
    # successful TCP observation in this scan.
    ports = scan.get("ports")
    if isinstance(ports, list) and ports:
        port_fields = []
        open_ports = [
            str(row.get("port")) for row in ports
            if isinstance(row, dict) and row.get("status") == "OPEN"
        ]
        port_fields.append(field("🔌 Tested", len(ports)))
        port_fields.append(field("🟢 Open", ", ".join(open_ports) if open_ports else "None"))
        for row in sorted(ports, key=lambda item: item.get("port", 0)):
            service = row.get("service") or "not identified"
            product = " ".join(
                str(x) for x in (row.get("product"), row.get("version")) if x
            ).strip()
            if product:
                service += f" · {product}"
            port_fields.append(field(
                f"Port {row.get('port')}/{row.get('transport') or 'TCP'}",
                f"{row.get('status') or design.UNKNOWN} · {service}",
            ))
        lines.extend(_block(GLYPH["ports"], "Port & Service Intelligence", port_fields))
    elif isinstance(ports, dict) and ports.get("error"):
        lines.extend(_block(GLYPH["ports"], "Port & Service Intelligence", [
            field("Port check", f"FAILED · {ports.get('error')}"),
        ]))

    lines.append(_dnssec_line(scan))
    lines.extend(_coverage_lines(scan))

    # Only names proven to answer in this scan are presented as working.
    subdomain_lines = subdomain_section(scan.get("subdomains"), limit=6, live_only=True)
    if subdomain_lines:
        lines.append("")
        lines.extend(subdomain_lines)

    finding_lines = _isp_ledger_lines(scan)
    if finding_lines:
        lines.append("")
        lines.extend(finding_lines)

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
        if _is_ip_target(scan):
            lines.append(field("Target type", "IP address"))
            lines.append(field("DNS records", "Not applicable to an IP target"))
            lines.append(field("Reverse DNS", _reverse_dns(scan)))
            lines.append("")
            lines.append(note("Choose a domain name to inspect DNS records and DNSSEC."))
            return "\n".join(lines)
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
        from intelligence.ip_intelligence.ip_intel import (
            format_country, format_hosting, split_asn,
        )
        lines = [category(GLYPH["ip"], "IP & Network Intelligence")]
        lines.append(field("IP", scan.get("ip")))
        if ipi.get("observed_at"):
            lines.append(field("Observed at", ipi.get("observed_at")))
        cls = ipi.get("classification") or {}
        if isinstance(cls, dict) and cls:
            if cls.get("public") is True:
                lines.append(field("Scope", "Public address"))
            elif cls.get("public") is False:
                lines.append(field("Scope", "Private or reserved address"))
            if cls.get("version"):
                lines.append(field("IP version", f"IPv{cls.get('version')}"))
        elif cls:
            lines.append(field("Classification", cls))
        lines.append(field("Country", format_country(ipi.get("country"))))
        lines.append(field("Region", ipi.get("region")))
        lines.append(field("City", ipi.get("city")))
        lines.append(field("ISP", ipi.get("isp")))
        lines.append(field("Organisation", ipi.get("org")))
        asn, asn_org = split_asn(ipi.get("asn"))
        lines.append(field("ASN", asn))
        if not ipi.get("org") and asn_org:
            lines.append(field("ASN organisation", asn_org))
        lines.append(field("Hosting", format_hosting(ipi)))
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
                lines.append(design.warning(f"Certificate error: {scan.get('certificate_error')}"))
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
            if _present(sans):
                lines.append(field("SANs", sans))
            lines.append("")
            lines.append(note("Certificate validity comes from the verified TLS handshake."))
            return "\n".join(lines)
        lines = [category(GLYPH["tls"], "TLS & Certificates")]
        lines.append(design.evidence(
            design.NOT_TESTED, "No TLS handshake was established for this host.",
        ))
        lines.append(note("Use the SNI Analyzer for a dedicated TLS inspection."))
        return "\n".join(lines)

    if section == "security":
        lines = [category(GLYPH["security"], "Security Analysis")]
        lines.append(field("SSRF protection", "ACTIVE"))
        lines.append(field("Reputation providers", "AVAILABLE" if _has_keys() else "MISSING KEYS"))
        prov = scan.get("providers")
        if prov:
            lines.append(field("Provider results", prov))
        lines.append("")
        lines.append(note("Security analysis is limited to the checks shown here."))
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
        subdomains = scan.get("subdomains")
        if isinstance(subdomains, dict) and subdomains.get("candidates"):
            lines = subdomain_section(subdomains, limit=20, live_only=True)
            lines.append("")
            lines.append(note("Only names that answered on HTTP or HTTPS are listed."))
        else:
            lines = [category(GLYPH["network"], "Subdomain Discovery")]
            lines.append(design.evidence(
                design.NOT_TESTED, "No working subdomains were verified in this scan.",
            ))
            lines.append(note("Use Host Discovery for the wider subdomain report."))
        finding = _isp_ledger_lines(scan)
        if finding:
            lines.append("")
            lines.extend(finding)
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
