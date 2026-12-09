"""Interactive navigation for stored scan results."""
import textwrap
from bot.scan_cache import get_scan

PAGE_SIZE = 3500


def _chunk(text, size=PAGE_SIZE):
    text = text or ""
    if len(text) <= size:
        return [text] if text else [""]
    out = []
    i = 0
    while i < len(text):
        out.append(text[i:i + size])
        i += size
    return out


def exec_summary(scan):
    if "handshake_success" in scan:
        lines = ["⚡ DEIZZEN HOSTINTEL", "━━━━━━━━━━━━━━━━━━", ""]
        lines.append(f"🌐 HOST: {scan.get('hostname')}")
        lines.append(f"📍 IP: {scan.get('dest_ip')}")
        lines.append(f"🔐 TRUST: {scan.get('trust_status') or 'UNKNOWN'}")
        lines.append(f"🤝 HANDSHAKE: {scan.get('handshake_status') or 'UNKNOWN'}")
        lines.append(f"📜 CERT: {scan.get('certificate_status') or 'UNKNOWN'}")
        lines.append(f"🔒 TLS: {scan.get('tls_version')}")
        lines.append(f"🧾 ISSUER: {scan.get('cert_issuer')}")
        lines.append(f"⏳ EXPIRES: {scan.get('cert_not_after')} ({scan.get('cert_remaining_days')} days)")
        lines.append("")
        lines.append("⚡ POWERED BY DEIZZEN 001")
        return "\n".join(lines)
    if "endpoint" in scan and "handshake_ok" in scan:
        lines = ["⚡ DEIZZEN HOSTINTEL", "━━━━━━━━━━━━━━━━━━", ""]
        lines.append(f"🔌 ENDPOINT: {scan.get('endpoint')}")
        lines.append(f"📟 STATUS: {scan.get('status')}")
        lines.append(f"🔐 TLS: {scan.get('tls_ok')} verified={scan.get('tls_verified')}")
        lines.append(f"📈 HTTP: {scan.get('status_code')}")
        lines.append(f"⏱️ LATENCY: {scan.get('latency_ms')} ms")
        lines.append("")
        lines.append("⚡ POWERED BY DEIZZEN 001")
        return "\n".join(lines)
    if "ports" in scan and "http" not in scan and "dns" not in scan:
        from scanner.port_scanner.port_scanner import summarize_port_results
        ports = scan.get("ports") or []
        summary = summarize_port_results(ports if isinstance(ports, list) else [])
        lines = ["⚡ DEIZZEN HOSTINTEL", "━━━━━━━━━━━━━━━━━━", ""]
        lines.append(f"🔌 TARGET: {scan.get('host')}")
        lines.append(f"🧭 DATA: {scan.get('data_class') or 'LIVE RESULT'}")
        lines.append(f"🕒 OBSERVED: {scan.get('timestamp')}")
        lines.append(f"🧪 PORTS TESTED: {summary['tested']}")
        lines.append(f"🟢 OPEN: {summary['open']} {summary['open_ports'] or ''}".rstrip())
        lines.append(f"🔎 IDENTIFIED: {summary['identified']}")
        if summary["services"]:
            for svc in summary["services"][:6]:
                lines.append(
                    f"  - {svc['port']}: {svc['service']} {svc['product'] or ''} "
                    f"{svc['version'] or ''} ({svc['confidence']})"
                )
        if summary["not_identified_open"]:
            lines.append(f"❔ OPEN, NOT IDENTIFIED: {summary['not_identified_open']}")
        lines.append("")
        lines.append("Policy: allowlisted ports only. Read-only identification.")
        lines.append("An open port is not proof of a vulnerable service.")
        lines.append("")
        lines.append("⚡ POWERED BY DEIZZEN 001")
        return "\n".join(lines)
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    cdn = scan.get("cdn") or {}
    st = scan.get("server_tech") or {}
    status = scan.get("status")
    emoji = "🟢" if status == "SUCCESS" else "🔴"
    lines = []
    lines.append("⚡ DEIZZEN HOSTINTEL")
    lines.append("━━━━━━━━━━━━━━━━━━")
    lines.append("")
    freshness = scan.get("freshness") or {}
    dns_state = scan.get("dns_state") or {}
    lines.append(f"🌐 TARGET: {scan.get('host')}")
    lines.append(
        f"🧭 DATA: {scan.get('view_data_class') or freshness.get('data_class') or scan.get('data_class') or 'LIVE RESULT'}"
    )
    lines.append(f"{emoji} STATUS: {status}")
    lines.append(f"📡 DNS STATE: {dns_state.get('state') or 'NOT ASSESSED'}")
    lines.append(f"📟 HTTP: {http.get('http_status')}  HTTPS: {http.get('https_status')}")
    lines.append(f"📍 IP: {scan.get('ip')}")
    lines.append(f"🏢 PROVIDER: {ipi.get('isp') or ipi.get('org')}")
    lines.append(f"🖥️ SERVER: {http.get('server_header')}")
    lines.append(f"☁️ CDN: {cdn.get('provider')} ({cdn.get('classification')})")
    dnssec = (scan.get("dnssec") or (scan.get("dns") or {}).get("dnssec") or {})
    lines.append(f"🔏 DNSSEC: {dnssec.get('status') or 'NOT TESTED'}")
    lines.append(f"⏱️ RESPONSE: {http.get('response_time_ms')} ms")
    lines.append("")
    lines.append("🧠 INTELLIGENCE COVERAGE")
    cov = scan.get("coverage") or {}
    for k in ("dns", "dnssec", "ip_intelligence", "http", "tls", "technology", "cdn", "ports", "performance"):
        v = cov.get(k, "NOT TESTED")
        lines.append(f"{k.upper()}: {v}")
    lines.append("")
    lines.append("⚡ POWERED BY DEIZZEN 001")
    return "\n".join(lines)


def section_text(scan, section):
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    dns = scan.get("dns") or {}
    cdn = scan.get("cdn") or {}
    st = scan.get("server_tech") or {}
    if section == "dns":
        lines = ["📡 DNS & DOMAIN DETAILS"]
        for rtype in ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]:
            v = dns.get(rtype, {})
            lines.append(f"{rtype}: values={v.get('values')} ttl={v.get('ttl')} err={v.get('error')}")
        ptrs = dns.get("PTR", {})
        lines.append(f"PTR: {ptrs.get('values')}")
        rc = dns.get("resolver_comparison")
        if rc:
            lines.append(
                f"Resolver comparison: status={rc.get('status')} "
                f"consistent={rc.get('consistent')}"
            )
            for row in (rc.get("results") or []):
                lines.append(
                    f"  - {row.get('resolver')}: {row.get('values')} err={row.get('error')}"
                )
        state = scan.get("dns_state") or {}
        if state:
            lines.append(f"DNS state: {state.get('state')}")
            lines.append(f"  {state.get('detail')}")
            lines.append(f"Application: {state.get('application_state')}")
        registration = scan.get("registration") or {}
        if registration:
            lines.append(
                f"Registration: {registration.get('status')} "
                f"(domain {registration.get('queried_domain')}, registrar "
                f"{registration.get('registrar')}, source {registration.get('source')})"
            )
        if dns.get("null_mx") or dns.get("mx_is_null"):
            lines.append("MX: NULL MX detected (no mail service).")
        from intelligence.dns.dnssec import format_dnssec_lines
        lines.append("")
        lines.append("🔏 DNSSEC")
        lines.extend(format_dnssec_lines(dns.get("dnssec") or scan.get("dnssec"), indent="  "))
        return "\n".join(lines)
    if section == "dnssec":
        ds = dns.get("dnssec") or scan.get("dnssec") or {}
        lines = ["🔏 DNSSEC INTELLIGENCE"]
        if not ds:
            lines.append("DNSSEC was not assessed for this scan.")
            return "\n".join(lines)
        from intelligence.dns.dnssec import format_dnssec_lines
        lines.extend(format_dnssec_lines(ds, indent=""))
        keys = ds.get("dnskey_records") or []
        if keys:
            lines.append("DNSKEY records:")
            for key in keys[:8]:
                lines.append(
                    f"  - tag {key.get('key_tag')} algorithm {key.get('algorithm')} "
                    f"flags {key.get('flags')}"
                )
        ds_records = ds.get("ds_records") or []
        if ds_records:
            lines.append("DS records (parent side):")
            for rec in ds_records[:8]:
                lines.append(
                    f"  - tag {rec.get('key_tag')} algorithm {rec.get('algorithm')} "
                    f"digest type {rec.get('digest_type')} {rec.get('digest')}"
                )
        lines.append("")
        lines.append("An AD flag is resolver-reported, not local cryptographic proof.")
        return "\n".join(lines)
    if section == "ip":
        lines = ["🌍 IP & NETWORK INTELLIGENCE"]
        lines.append(f"IP: {scan.get('ip')}")
        if ipi.get("observed_at"):
            lines.append(f"Observed at: {ipi.get('observed_at')}")
        cls = ipi.get("classification") or {}
        lines.append(f"Classification: {cls}")
        lines.append(f"Country: {ipi.get('country')} Region: {ipi.get('region')} City: {ipi.get('city')}")
        lines.append(f"ISP: {ipi.get('isp')} Org: {ipi.get('org')}")
        lines.append(f"ASN: {ipi.get('asn')}")
        lines.append(f"Hosting: {ipi.get('hosting')} Reverse DNS: {ipi.get('reverse_dns')}")
        rdap = ipi.get("rdap") or {}
        lines.append(f"RDAP: {rdap}")
        lines.append("Note: geolocation approximate; edge IP may not be origin.")
        return "\n".join(lines)
    if section == "tech":
        lines = ["🖥️ SERVER & TECHNOLOGY"]
        lines.append(f"Technologies: {st.get('technologies')}")
        lines.append(f"Classification: {st.get('classification')} Confidence: {st.get('confidence')}")
        lines.append(f"Evidence: {st.get('evidence')}")
        lines.append(f"OS indicator: {scan.get('os_indicator')}")
        lines.append(f"Server header: {http.get('server_header')}")
        return "\n".join(lines)
    if section == "http":
        lines = ["🌐 HTTP / HTTPS ANALYSIS"]
        lines.append(f"HTTP status: {http.get('http_status')} HTTPS status: {http.get('https_status')}")
        lines.append(f"Final URL: {http.get('final_url')}")
        lines.append(f"Redirect chain: {http.get('redirect_chain')}")
        lines.append(f"Redirect statuses: {http.get('redirect_statuses')}")
        lines.append(f"Content type: {http.get('content_type')} Length: {http.get('content_length')}")
        lines.append(f"Response time ms: {http.get('response_time_ms')}")
        lines.append(f"HTTP->HTTPS redirect: {http.get('http_to_https_redirect')}")
        lines.append(f"Compression: {http.get('compression')}")
        lines.append(f"Cache: {http.get('cache_headers')}")
        lines.append(f"Security headers present: {http.get('security_headers', {}).get('present')}")
        lines.append(f"Security headers missing: {http.get('security_headers', {}).get('missing')}")
        lines.append(f"Cookies: {http.get('cookies')}")
        lines.append(f"Supported methods: {http.get('supported_methods')}")
        lines.append(f"Page title: {http.get('page_title')}")
        lines.append(f"Canonical: {http.get('canonical')}")
        lines.append(f"Timings: {http.get('timings')}")
        return "\n".join(lines)
    if section == "tls":
        if "handshake_success" in scan:
            lines = ["🔐 TLS & CERTIFICATES"]
            lines.append(f"Hostname: {scan.get('hostname')}  Dest IP: {scan.get('dest_ip')}")
            lines.append(f"Trust status: {scan.get('trust_status')}")
            lines.append(f"Handshake: {scan.get('handshake_status')} ({scan.get('tls_version')})")
            lines.append(f"TLS verification: {scan.get('tls_verification')}")
            lines.append(f"Certificate: {scan.get('certificate_status')}")
            lines.append(f"Subject: {scan.get('cert_subject')}")
            lines.append(f"Issuer: {scan.get('cert_issuer')}")
            lines.append(f"Valid: {scan.get('cert_not_before')} -> {scan.get('cert_not_after')}")
            lines.append(f"Remaining days: {scan.get('cert_remaining_days')}")
            lines.append(f"SANs: {scan.get('cert_san')}")
            lines.append(f"ALPN: {scan.get('alpn')}  Cipher: {scan.get('cipher_suite')}")
            if scan.get("certificate_error"):
                lines.append(f"Certificate error: {scan.get('certificate_error')}")
            return "\n".join(lines)
        return "🔐 TLS & CERTIFICATES\nTLS details available via /sni command for this host."
    if section == "security":
        lines = ["🛡️ SECURITY ANALYSIS"]
        lines.append(f"SSRF protection: active")
        lines.append(f"Reputation providers available: {_has_keys()}")
        prov = scan.get("providers")
        if prov:
            lines.append(f"Provider results: {prov}")
        sh = http.get("security_headers", {})
        lines.append(f"Present: {sh.get('present')}")
        lines.append(f"Missing: {sh.get('missing')}")
        return "\n".join(lines)
    if section == "cdn":
        lines = ["☁️ CDN & HOSTING"]
        lines.append(f"Provider: {cdn.get('provider')} Classification: {cdn.get('classification')}")
        lines.append(f"Evidence: {cdn.get('evidence')}")
        lines.append(f"Origin uncertainty: {cdn.get('origin_uncertainty')}")
        return "\n".join(lines)
    if section == "related":
        return "🔎 RELATED HOSTS\nUse /discover <target> for subdomain and related host intelligence."
    if section == "ports":
        ports = scan.get("ports")
        if isinstance(ports, list) and ports:
            from scanner.port_scanner.port_scanner import (
                format_port_lines, summarize_port_results,
            )
            summary = summarize_port_results(ports)
            lines = ["🔌 PORT & SERVICE IDENTIFICATION"]
            lines.append(
                f"Tested: {summary['tested']}  Open: {summary['open']}  "
                f"Identified: {summary['identified']}"
            )
            lines.append(f"Open ports: {summary['open_ports']}")
            lines.append(f"Open but not identified: {summary['not_identified_open']}")
            lines.append("")
            evidence = scan.get("evidence")
            if evidence:
                lines.append(f"Evidence characteristics: {evidence}")
            from scanner.port_scanner.port_scanner import format_port_evidence_all
            lines.append("--- COMPACT ---")
            lines.extend(format_port_lines(ports))
            lines.append("")
            lines.append("--- DETAILED EVIDENCE ---")
            lines.extend(format_port_evidence_all(ports))
            lines.append("")
            lines.append("An open port is not proof of a vulnerable service.")
            return "\n".join(lines)
        if isinstance(ports, dict) and ports.get("error"):
            return f"🔌 PORT RESULTS\nDiagnostics failed: {ports.get('error')}"
        return "🔌 PORT & SERVICE RESULTS\nNo port data in this scan. Ports are allowlisted and tested on request. Use /ports <host>."
    if section == "perf":
        lines = ["⚡ PERFORMANCE DETAILS"]
        lines.append(f"Response time ms: {http.get('response_time_ms')}")
        lines.append(f"Timings: {http.get('timings')}")
        return "\n".join(lines)
    if section == "full":
        from scanner.host_scanner.host_scanner import format_host_report
        return format_host_report(scan)
    if section == "export":
        return "📁 EXPORT REPORT\nUse the exported TXT/PDF files sent after the scan."
    if section == "menu":
        return exec_summary(scan)
    return "Unknown section."


def _has_keys():
    from config.settings import Config
    return any([Config.IPINFO_TOKEN, Config.ABUSEIPDB_KEY, Config.SHODAN_KEY, Config.VIRUSTOTAL_KEY, Config.SECURITYTRAILS_KEY])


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
    if not pages:
        pages = [""]
    return pages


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
