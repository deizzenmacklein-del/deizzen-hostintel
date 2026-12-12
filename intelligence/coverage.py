"""Intelligence coverage built from real findings.

Coverage never repeats a generic status word when a real value exists.  Each
row carries the actual discovered data, or a clear reason why it is missing.
"""

_FAST_MS = 300
_MODERATE_MS = 1000


def _first(value):
    if isinstance(value, (list, tuple, set)):
        for item in value:
            if str(item).strip():
                return str(item)
        return None
    text = str(value or "").strip()
    return text or None


def _dns_value(dns, scan):
    if not isinstance(dns, dict) or not dns:
        if scan.get("ip"):
            return f"{scan.get('ip')} · no DNS record detail", "warn"
        return "Not tested in this scan", "unknown"
    addresses = []
    for rtype in ("A", "AAAA"):
        addresses.extend((dns.get(rtype) or {}).get("values") or [])
    record_types = [
        rtype for rtype in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")
        if (dns.get(rtype) or {}).get("values")
    ]
    if addresses:
        text = ", ".join(str(a) for a in addresses)
        if record_types:
            text += " · " + ", ".join(record_types)
        key_records = []
        for rtype in ("MX", "NS"):
            values = (dns.get(rtype) or {}).get("values") or []
            if values:
                key_records.append(f"{rtype} {values[0]}")
        if key_records:
            text += " · " + " · ".join(key_records)
        return text[:220], "ok"
    if scan.get("ip"):
        return f"{scan.get('ip')} · no A/AAAA record detail", "warn"
    errors = [r.get("error") for r in dns.values() if isinstance(r, dict) and r.get("error")]
    if errors:
        return f"No address · {_first(errors)}", "warn"
    return "No A/AAAA record", "bad"


def _dnssec_value(scan, dns):
    data = scan.get("dnssec") or (dns.get("dnssec") if isinstance(dns, dict) else None)
    status = str((data or {}).get("status") or "").upper()
    if not status:
        return "Not tested", "unknown"
    if "VALIDATED" in status and "NOT" not in status:
        return "Secure", "ok"
    if "NOT ENABLED" in status:
        return "Unsigned", "warn"
    if "FAILED" in status or "SIGNED BUT NOT VALIDATED" in status:
        return "Invalid", "bad"
    return status.title(), "unknown"


def _ip_value(scan):
    ipi = scan.get("ip_intel") or {}
    ip = scan.get("ip")
    if not ip:
        return "No IP resolved", "bad"
    if ipi.get("error"):
        return f"{ip} · intelligence unavailable: {str(ipi.get('error'))[:120]}", "warn"
    from intelligence.ip_intelligence.ip_intel import format_asn, format_country
    parts = [str(ip)]
    country = format_country(ipi.get("country"))
    if country:
        parts.append(str(country))
    asn = format_asn(ipi.get("asn"))
    if asn:
        parts.append(str(asn))
    elif ipi.get("org"):
        parts.append(str(ipi.get("org")))
    if ipi.get("hosting") is True:
        parts.append("hosting")
    return " · ".join(parts), "ok"


def _http_value(scan):
    http = scan.get("http") or {}
    https_code = http.get("https_status")
    http_code = http.get("http_status")
    value = https_code if https_code is not None else http_code
    if value is not None:
        text = f"HTTPS {value}" if https_code is not None else f"HTTP {value}"
        if https_code is not None and http_code is not None:
            text += f" · HTTP {http_code}"
        tone = "ok" if isinstance(value, int) and 200 <= value < 400 else "warn"
        return text, tone
    errors = [e for e in (http.get("errors") or []) if str(e).strip()]
    if errors:
        return f"No response · {str(errors[0])[:120]}", "bad"
    return "No response", "bad"


def _tls_value(scan):
    version = scan.get("tls_version")
    certificate = scan.get("certificate_status")
    hostname = scan.get("hostname") or scan.get("host")
    if version or certificate:
        parts = []
        if version:
            parts.append(str(version))
        if certificate:
            parts.append(str(certificate))
        if hostname:
            parts.append(f"SNI {hostname}")
        tone = "ok" if "VALID" in str(certificate or "").upper() else "warn"
        return " · ".join(parts), tone
    return "Not tested in this scan · use SNI Analyzer", "unknown"


def _technology_value(scan):
    tech = scan.get("server_tech") or {}
    values = tech.get("technologies")
    if isinstance(values, (list, tuple, set)):
        values = [str(v) for v in values if str(v).strip()]
        if values:
            return ", ".join(values), "ok"
        return "None detected", "unknown"
    text = str(values or "").strip()
    if text and text.lower() not in ("none", "[]", "unknown", "null"):
        return text, "ok"
    server = (scan.get("http") or {}).get("server_header")
    if server:
        return f"Server header only · {server}", "warn"
    return "None detected", "unknown"


def _cdn_value(scan):
    cdn = scan.get("cdn") or {}
    provider = cdn.get("provider")
    if provider:
        return str(provider), "ok"
    return "Not detected", "unknown"


def _ports_value(scan):
    ports = scan.get("ports")
    if isinstance(ports, list):
        try:
            from scanner.port_scanner.port_scanner import summarize_port_results
            summary = summarize_port_results(ports)
        except Exception:
            summary = {}
        if summary.get("open_ports"):
            return str(summary["open_ports"]), "ok"
        if summary:
            return f"No open ports · {summary.get('tested', 0)} tested", "ok"
        return "No open ports", "ok"
    if isinstance(ports, dict) and ports.get("error"):
        return f"Failed · {str(ports.get('error'))[:120]}", "bad"
    return "Not tested · allowlisted, on request", "unknown"


def performance_rating(value):
    """Speed rating for a response time, or None when there is no number."""
    try:
        ms = int(value)
    except (TypeError, ValueError):
        return None
    if ms < _FAST_MS:
        return "fast"
    if ms < _MODERATE_MS:
        return "moderate"
    return "slow"


def _performance_value(scan):
    http = scan.get("http") or {}
    value = http.get("response_time_ms")
    if value is None:
        return "No response time", "unknown"
    rating = performance_rating(value)
    if rating is None:
        return f"{value} ms", "unknown"
    ms = int(value)
    return f"{ms} ms · {rating}", "ok" if ms < _MODERATE_MS else "warn"


def coverage_rows(scan):
    """Return real coverage rows: icon, label, value and tone."""
    scan = scan or {}
    dns = scan.get("dns") or {}
    dns_value, dns_tone = _dns_value(dns, scan)
    http_value, http_tone = _http_value(scan)
    tls_value, tls_tone = _tls_value(scan)
    technology, technology_tone = _technology_value(scan)
    cdn, cdn_tone = _cdn_value(scan)
    ports, ports_tone = _ports_value(scan)
    performance, performance_tone = _performance_value(scan)
    ip_value, ip_tone = _ip_value(scan)
    dnssec_value, dnssec_tone = _dnssec_value(scan, dns)
    return [
        {"icon": "📡", "label": "DNS", "value": dns_value, "tone": dns_tone},
        {"icon": "🔐", "label": "DNSSEC", "value": dnssec_value, "tone": dnssec_tone},
        {"icon": "📍", "label": "IP Intelligence", "value": ip_value, "tone": ip_tone},
        {"icon": "🌐", "label": "HTTP", "value": http_value, "tone": http_tone},
        {"icon": "🔒", "label": "TLS", "value": tls_value, "tone": tls_tone},
        {"icon": "🧠", "label": "Technology", "value": technology, "tone": technology_tone},
        {"icon": "☁️", "label": "CDN", "value": cdn, "tone": cdn_tone},
        {"icon": "🔌", "label": "Ports", "value": ports, "tone": ports_tone},
        {"icon": "⚡", "label": "Performance", "value": performance, "tone": performance_tone},
    ]


def coverage_text(scan):
    """Coverage as plain report lines with the real values."""
    return [
        f"{row['icon']} {row['label']}: {row['value']}"
        for row in coverage_rows(scan)
    ]
