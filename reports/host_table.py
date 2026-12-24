"""One canonical host-table model shared by CSV, Excel and the PDF data model.

Columns are fixed and ordered.  Rows are numbered 1, 2, 3, ... with the root
domain first and each subdomain on its own row.  A missing value is ``-`` and
multiple values use ``; `` in one cell.
"""
import json

HOST_TABLE_COLUMNS = [
    "No.", "Host", "Parent domain", "Record type", "IP addresses",
    "DNS status", "A/AAAA", "CNAME", "MX", "NS", "TXT", "HTTP", "HTTPS",
    "Server", "Technology", "CDN", "TLS issuer", "TLS expiry",
    "Open ports", "Subdomain count", "Classification", "Verification",
    "Last scan",
]


def _present(value):
    if value is None:
        return False
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return str(value).strip().lower() not in ("", "none", "null", "n/a", "na", "unknown")


def _text(value, separator="; "):
    if value is None:
        return "-"
    if isinstance(value, (list, tuple, set)):
        values = [str(item).strip() for item in value if _present(item)]
        return separator.join(values) if values else "-"
    if isinstance(value, dict):
        values = []
        for key, val in value.items():
            if _present(val):
                if isinstance(val, (list, tuple, set)):
                    values.extend(str(item).strip() for item in val if _present(item))
                else:
                    values.append(str(val).strip())
        return separator.join(dict.fromkeys(values)) if values else "-"
    text = str(value).strip()
    return text if text and text.lower() not in ("none", "null", "n/a", "na") else "-"


def _parse_json(value):
    if isinstance(value, str) and value.strip().startswith(("{", "[")):
        try:
            return json.loads(value)
        except Exception:
            return value
    return value


def _dns_block(container):
    """DNS records that belong to exactly one host container.

    A subdomain row passes only its own candidate item.  It never reads the
    root scan DNS block, so root records cannot leak into child rows.
    """
    if not isinstance(container, dict):
        return {}
    for key in ("dns", "dns_records"):
        block = _parse_json(container.get(key))
        if isinstance(block, dict) and block:
            return block
    return {}


def _dns_values(block, key):
    if not isinstance(block, dict):
        return []
    value = block.get(key)
    if value is None:
        value = block.get(key.upper())
    if value is None:
        return []
    if isinstance(value, dict):
        for field in ("values", "value", "records", "addresses"):
            if field in value and value.get(field) is not None:
                return _dns_values({"v": value.get(field)}, "v")
        return []
    if isinstance(value, (list, tuple, set)):
        out = []
        for entry in value:
            if isinstance(entry, dict):
                text = entry.get("value") or entry.get("address") or entry.get("exchange") or entry.get("host") or entry.get("data")
                if _present(text):
                    out.append(str(text).strip())
            elif _present(entry):
                out.append(str(entry).strip())
        return out
    return [str(value).strip()] if _present(value) else []


def _first(*values):
    for value in values:
        text = _text(value)
        if text != "-":
            return text
    return "-"


def _addresses(row):
    return [str(item).strip() for item in (row.get("addresses") or []) if _present(item)]


def _tls_fields(container):
    if not isinstance(container, dict):
        return "-", "-"
    tls = container.get("tls")
    if not isinstance(tls, dict):
        tls = {}
    cert = container.get("certificate") or container.get("cert") or {}
    if not isinstance(cert, dict):
        cert = {}
    issuer = _first(
        tls.get("issuer"), tls.get("cert_issuer"), cert.get("issuer"),
        cert.get("issuer_org"), container.get("tls_issuer"),
        container.get("cert_issuer"), container.get("issuer"),
    )
    expiry = _first(
        tls.get("expiry"), tls.get("not_after"), tls.get("valid_to"),
        tls.get("cert_not_after"), cert.get("not_after"), cert.get("expiry"),
        container.get("tls_expiry"), container.get("cert_not_after"),
        container.get("cert_expiry"),
    )
    return issuer, expiry


def _open_ports(container):
    ports = container.get("ports") if isinstance(container, dict) else None
    ports = _parse_json(ports)
    opened = []
    if isinstance(ports, dict):
        entries = ports.get("open") or ports.get("results") or ports.get("ports") or []
    elif isinstance(ports, list):
        entries = ports
    else:
        entries = []
    for entry in entries:
        if isinstance(entry, dict):
            if str(entry.get("status") or "").upper() == "OPEN" or entry.get("open") is True:
                value = entry.get("port") or entry.get("number")
                if _present(value):
                    opened.append(str(value))
        elif _present(entry):
            opened.append(str(entry))
    return "; ".join(dict.fromkeys(opened)) if opened else "-"


def _candidate_values(item, key):
    if not isinstance(item, dict):
        return []
    value = item.get(key)
    if _present(value):
        return _text(value).split("; ") if isinstance(value, (list, tuple, set)) else [str(value)]
    return []


def build_host_table(scan, job_id=None, scan_type="HOST_SCAN", generated_at=None):
    """Return ``(columns, rows)`` for the canonical host table."""
    from reports.xlsx_report import _host_inventory_records

    scan = scan if isinstance(scan, dict) else {}
    records = _host_inventory_records(scan)
    inventory = records.get("rows") or []
    root_dns = _dns_block(scan)
    root_http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
    root_tls_issuer, root_tls_expiry = _tls_fields(scan)
    root_cdn = _first(
        ((scan.get("cdn") or {}).get("provider") if isinstance(scan.get("cdn"), dict) else None),
        ((scan.get("ip_intel") or {}).get("hosting") if isinstance(scan.get("ip_intel"), dict) else None),
    )
    last_scan = _first(
        scan.get("timestamp"), scan.get("finished_at"), scan.get("completed_at"),
        scan.get("started_at"), scan.get("created_at"), generated_at,
    )
    subdomain_count = max(0, len(inventory) - 1)
    rows = []
    for index, row in enumerate(inventory, start=1):
        item = row.get("candidate") if isinstance(row.get("candidate"), dict) else {}
        is_root = bool(row.get("is_main"))
        dns = root_dns if is_root else _dns_block(item)
        addresses = _addresses(row)
        a_aaaa = _dns_values(dns, "A") + _dns_values(dns, "AAAA")
        if not a_aaaa:
            a_aaaa = addresses
        cname = _dns_values(dns, "CNAME")
        mx = _dns_values(dns, "MX")
        ns = _dns_values(dns, "NS")
        txt = _dns_values(dns, "TXT")
        if is_root:
            issuer, expiry = root_tls_issuer, root_tls_expiry
            ports = _open_ports(scan)
            cdn = root_cdn
        else:
            issuer, expiry = _tls_fields(item)
            ports = _open_ports(item)
            cdn = _first(
                item.get("cdn"), item.get("cdn_provider"),
                (item.get("ip_intel") or {}).get("hosting") if isinstance(item.get("ip_intel"), dict) else None,
            )
        rows.append([
            index,
            _first(row.get("hostname")),
            _first(row.get("parent_domain")) if not is_root else _first(
                (scan.get("subdomains") or {}).get("domain") if isinstance(scan.get("subdomains"), dict) else None,
                row.get("hostname"),
            ),
            _first(str(row.get("record_type") or "").replace(", ", "; ")),
            "; ".join(dict.fromkeys(addresses)) if addresses else "-",
            _first(row.get("dns_status")),
            _text(a_aaaa),
            _text(cname),
            _text(mx),
            _text(ns),
            _text(txt),
            _first(row.get("http_status")),
            _first(row.get("https_status")),
            _first(row.get("server")),
            _first(str(row.get("technology") or "").replace(", ", "; ")),
            _first(cdn),
            issuer,
            expiry,
            ports,
            subdomain_count if is_root else "-",
            _first(row.get("classification")),
            _first(row.get("verification")),
            last_scan,
        ])
    return list(HOST_TABLE_COLUMNS), rows
