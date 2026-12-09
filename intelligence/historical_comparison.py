"""Historical comparison helpers for repeated scans."""


def _setdiff(a, b):
    return sorted(set(a or []) - set(b or []))


def compare_host_scans(old, new):
    """Compare two host scan result dicts. Returns change summary."""
    old = old or {}
    new = new or {}
    old_ip = old.get("ip")
    new_ip = new.get("ip")
    old_dns = (old.get("dns") or {})
    new_dns = (new.get("dns") or {})
    old_http = (old.get("http") or {})
    new_http = (new.get("http") or {})
    old_cdn = (old.get("cdn") or {}).get("provider")
    new_cdn = (new.get("cdn") or {}).get("provider")
    old_tech = (old.get("server_tech") or {}).get("technologies") or []
    new_tech = (new.get("server_tech") or {}).get("technologies") or []

    ip_changes = []
    if old_ip != new_ip:
        ip_changes.append({"old": old_ip, "new": new_ip})

    dns_changes = {}
    for rtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        ov = (old_dns.get(rtype) or {}).get("values")
        nv = (new_dns.get(rtype) or {}).get("values")
        if (ov or []) != (nv or []):
            dns_changes[rtype] = {"old": ov, "new": nv}

    cert_changed = False  # host scan has no cert; placeholder

    changes = {
        "ip_changed": bool(ip_changes),
        "ip_changes": ip_changes,
        "new_ips": _setdiff([new_ip], [old_ip]) if new_ip and new_ip != old_ip else [],
        "removed_ips": _setdiff([old_ip], [new_ip]) if old_ip and old_ip != new_ip else [],
        "dns_changes": dns_changes,
        "http_status_changed": old_http.get("https_status") != new_http.get("https_status") or old_http.get("http_status") != new_http.get("http_status"),
        "redirect_changed": old_http.get("final_url") != new_http.get("final_url"),
        "server_changed": old_http.get("server_header") != new_http.get("server_header"),
        "cdn_changed": old_cdn != new_cdn,
        "tech_changed": old_tech != new_tech,
        "cdn": {"old": old_cdn, "new": new_cdn},
    }
    # classify
    summary = []
    if changes["ip_changed"]:
        summary.append("IP CHANGED")
    if changes["dns_changes"]:
        summary.append("DNS CHANGED")
    if changes["http_status_changed"]:
        summary.append("HTTP STATUS CHANGED")
    if changes["cdn_changed"]:
        summary.append("CDN CHANGED")
    if changes["server_changed"]:
        summary.append("SERVER CHANGED")
    if not summary:
        summary.append("UNCHANGED")
    changes["summary"] = summary
    return changes


def compare_sni_scans(old, new):
    old = old or {}
    new = new or {}
    changes = {
        "tls_version_changed": old.get("tls_version") != new.get("tls_version"),
        "cipher_changed": old.get("cipher_suite") != new.get("cipher_suite"),
        "cert_changed": old.get("cert_fingerprint_sha256") != new.get("cert_fingerprint_sha256"),
        "trusted_changed": old.get("trusted") != new.get("trusted"),
        "hostname_match_changed": old.get("hostname_match") != new.get("hostname_match"),
    }
    summary = []
    if changes["cert_changed"]:
        summary.append("CERTIFICATE CHANGED")
    if changes["tls_version_changed"]:
        summary.append("TLS VERSION CHANGED")
    if changes["trusted_changed"]:
        summary.append("TRUST STATUS CHANGED")
    if not any(changes.values()):
        summary.append("UNCHANGED")
    changes["summary"] = summary
    return changes


# aliases
compare_scans = compare_host_scans
diff_scans = compare_host_scans
history_compare = compare_host_scans
