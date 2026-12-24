"""Approved one-row-per-host scan export layout for Excel and CSV.

The approved workbook has no branding, metadata sheet, footer or extra text.
Row 1 holds the coloured group headers, row 2 holds the column names and data
starts on row 3.  CSV has one header row, a UTF-8 BOM and formula-safe cells.
Every value comes from the stored scan through the same helpers the PDF uses.
"""
import csv
import io
import json
import re
import zipfile
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reports.branding import export_text, neutralize_formula

GROUPS = (
    ("HOST", (
        "No.", "Host", "IP", "Status", "HTTP", "HTTPS", "Server", "Technology",
    )),
    ("CERTIFICATE", (
        "TLS status", "Expiry date", "Days left", "TLS version", "Issuer",
        "Hostname check", "SNI", "Certificate names",
    )),
    ("PORTS", ("Open", "Filtered", "Tested")),
    ("DNS", (
        "DNS status", "A records", "A TTL", "AAAA", "CNAME", "MX", "TXT",
        "Name servers", "NS TTL", "DNSSEC", "DNSSEC reason",
    )),
    ("HOSTING", ("Country", "ASN", "Organization", "Provider", "CDN / proxy")),
    ("WEB", (
        "Method", "URL", "Final URL", "Content type", "Redirects",
        "Redirect from", "Redirect code", "Redirect to", "Final status",
        "WebSocket", "Cache policy", "Cache interpretation", "Namespace",
    )),
    ("FINDINGS", (
        "Security findings", "Subdomains checked", "Live subdomains",
        "References", "Referenced hosts", "Warnings", "Scanned (UTC)",
        "Scan reference",
    )),
)

COLUMNS = [header for _group, headers in GROUPS for header in headers]
_GROUP_STYLES = {name: index + 2 for index, (name, _headers) in enumerate(GROUPS)}
_ILLEGAL_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")


def _present(value):
    if value is None:
        return False
    if isinstance(value, (list, tuple, set, dict)):
        return bool(value)
    return str(value).strip().lower() not in (
        "", "none", "null", "n/a", "na", "unknown",
    )


def _first(*values):
    for value in values:
        if isinstance(value, (list, tuple, set, dict)):
            text = _join(value)
        else:
            text = str(value).strip() if _present(value) else ""
        if text and text != "-":
            return text
    return "-"


def _join(value, separator="; "):
    if value is None:
        return "-"
    if isinstance(value, dict):
        items = []
        for key, val in value.items():
            if _present(val):
                items.append("%s: %s" % (key, val))
        return separator.join(items) if items else "-"
    if isinstance(value, (list, tuple, set)):
        items = []
        for item in value:
            if isinstance(item, dict):
                text = _first(
                    item.get("value"), item.get("address"), item.get("exchange"),
                    item.get("host"), item.get("data"), item.get("ip"),
                    item.get("name"),
                )
                if text != "-":
                    items.append(text)
            elif _present(item):
                items.append(str(item).strip())
        return separator.join(dict.fromkeys(items)) if items else "-"
    text = export_text(str(value))
    return text if text and text.lower() not in ("none", "null", "n/a", "na") else "-"


def _parse_json(value):
    if isinstance(value, str) and value.strip().startswith(("{", "[")):
        try:
            return json.loads(value)
        except Exception:
            return value
    return value


def _dns_values(dns, rtype):
    dns = dns if isinstance(dns, dict) else {}
    record = dns.get(rtype)
    if record is None:
        record = dns.get(rtype.upper())
    if record is None:
        return [], None
    if isinstance(record, dict):
        values = record.get("values")
        if values is None:
            values = record.get("value") or record.get("records") or []
        ttl = record.get("ttl")
    else:
        values, ttl = record, None
    return values if isinstance(values, (list, tuple)) else (
        [values] if _present(values) else []
    ), ttl


def _addresses(scan, candidate=None):
    if isinstance(candidate, dict):
        dns = candidate.get("dns") if isinstance(candidate.get("dns"), dict) else {}
        values = []
        for rtype in ("A", "AAAA"):
            records, _ttl = _dns_values(dns, rtype)
            values.extend(str(item) for item in records if _present(item))
        values.extend(
            str(item) for item in (candidate.get("addresses") or [])
            if _present(item)
        )
        return list(dict.fromkeys(values))
    dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    values = []
    for rtype in ("A", "AAAA"):
        records, _ttl = _dns_values(dns, rtype)
        values.extend(str(item) for item in records if _present(item))
    if not values and _present(scan.get("ip")):
        values.append(str(scan.get("ip")))
    return list(dict.fromkeys(values))


def _http_block(scan, candidate=None):
    if isinstance(candidate, dict):
        return candidate.get("http") if isinstance(candidate.get("http"), dict) else {}
    return scan.get("http") if isinstance(scan.get("http"), dict) else {}


def _http_status_text(code):
    if code is None:
        return ""
    try:
        from http import HTTPStatus
        number = int(code)
        try:
            return "%d %s" % (number, HTTPStatus(number).phrase)
        except ValueError:
            return str(number)
    except (TypeError, ValueError):
        return str(code)


def _http_status(scan, candidate=None):
    http = _http_block(scan, candidate)
    if candidate is not None:
        attempts = [a for a in (http.get("attempts") or []) if isinstance(a, dict)]
        statuses = {}
        for attempt in attempts:
            scheme = str(attempt.get("scheme") or "").lower()
            if attempt.get("status") is not None:
                statuses[scheme] = attempt.get("status")
        for scheme in ("http", "https"):
            if statuses.get(scheme) is not None:
                http = {**http, scheme + "_status": statuses[scheme]}
        if not statuses:
            for scheme in ("http", "https"):
                value = _first(candidate.get(scheme + "_status"))
                if value != "-":
                    http = {**http, scheme + "_status": value}
    return http.get("http_status"), http.get("https_status")


def _http_value(code, http, candidate=None):
    if code is not None:
        return _http_status_text(code)
    if not http:
        return "Not Tested"
    if candidate is not None and code is None:
        return "Not Tested"
    if any("http:" in str(e).lower() or "https:" in str(e).lower()
           for e in (http.get("errors") or [])):
        return "No Response"
    return "Not Tested"


def _server(scan, candidate=None):
    http = _http_block(scan, candidate)
    headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
    if isinstance(candidate, dict):
        candidate_headers = candidate.get("headers") if isinstance(candidate.get("headers"), dict) else {}
        for attempt in reversed([
            value for value in (http.get("attempts") or []) if isinstance(value, dict)
        ]):
            server = _first(attempt.get("server"))
            if server != "-":
                return server
        return _first(
            http.get("server_header"), http.get("server"), candidate.get("server"),
            candidate_headers.get("server"), candidate_headers.get("Server"),
        )
    st = scan.get("server_tech") if isinstance(scan.get("server_tech"), dict) else {}
    return _first(
        http.get("server_header"), http.get("server"),
        st.get("server_header"), headers.get("server"), headers.get("Server"),
    )


def _technology(scan, candidate=None):
    if isinstance(candidate, dict):
        value = _first(
            candidate.get("web_technology"), candidate.get("technologies"),
            candidate.get("technology"),
        )
        if value != "-":
            return ("; ".join(str(x) for x in value) if isinstance(value, (list, tuple)) else value)
        st = candidate.get("server_tech") if isinstance(candidate.get("server_tech"), dict) else {}
        return _join(st.get("technologies") or [])
    st = scan.get("server_tech") if isinstance(scan.get("server_tech"), dict) else {}
    values = st.get("technologies") or []
    if not values:
        values = list(st.get("confirmed_technologies") or []) + list(
            st.get("possible_technologies") or []
        )
    return _join(values)


def _cert_fields(scan, candidate=None):
    from bot.ui import host_report as hr
    if isinstance(candidate, dict):
        scan = {
            key: candidate.get(key) for key in (
                "certificate_status", "cert_not_before", "cert_not_after",
                "cert_issuer", "cert_subject", "cert_san", "certificate_error",
                "cert_remaining_days", "tls_version", "tls_verification",
                "trust_status", "sni", "http", "response_intel",
            ) if candidate.get(key) is not None
        }
    state = hr.certificate_state(scan)
    raw_status = scan.get("certificate_status")
    https_status = ((scan.get("http") or {}).get("https_status"))
    observed = bool(
        raw_status or scan.get("cert_not_after") or scan.get("cert_not_before")
        or scan.get("cert_issuer") or scan.get("cert_subject")
        or scan.get("tls_version") or https_status is not None
        or scan.get("certificate_error")
    )
    status = state.get("state") if observed else "Not Tested"
    expiry = state.get("not_after") or hr.parse_time(scan.get("cert_not_after"))
    expiry_text = expiry.isoformat() if expiry else "-"
    remaining = state.get("remaining")
    if remaining is None:
        remaining = scan.get("cert_remaining_days")
    days = "-" if remaining is None else str(remaining)
    verification = str(scan.get("tls_verification") or scan.get("trust_status") or "").upper()
    if state.get("state") == hr.CERT_HOSTNAME_MISMATCH:
        check = "MISMATCH"
    elif state.get("state") == hr.CERT_VALID and (
        not verification or verification == "VERIFIED"
        or verification.startswith("TLS VERIFIED")
    ):
        check = "VERIFIED"
    elif observed:
        check = "UNABLE TO VERIFY"
    else:
        check = "-"
    sans = scan.get("cert_san")
    intel = scan.get("response_intel") if isinstance(scan.get("response_intel"), dict) else {}
    names = []
    if isinstance(sans, (list, tuple, set)):
        names.extend(str(x) for x in sans if _present(x))
    elif _present(sans):
        names.append(str(sans))
    names.extend(str(x) for x in (intel.get("certificate_hosts") or []) if _present(x))
    return {
        "status": status,
        "expiry": expiry_text,
        "days": days,
        "tls_version": _first(scan.get("tls_version")),
        "issuer": _first(scan.get("cert_issuer")),
        "hostname_check": check,
        "sni": _first(scan.get("sni")),
        "names": _join(list(dict.fromkeys(names))),
    }


def _ports(scan, candidate=None):
    ports = scan.get("ports")
    if candidate is not None:
        ports = candidate.get("ports") or candidate.get("open_ports") or []
    ports = _parse_json(ports)
    if isinstance(ports, dict):
        if ports.get("error"):
            return "-", "-", "-"
        ports = ports.get("results") or ports.get("open") or ports.get("ports") or []
    if not isinstance(ports, list):
        return "-", "-", "-"
    opened, filtered = [], []
    for entry in ports:
        if not isinstance(entry, dict):
            if _present(entry):
                opened.append(str(entry))
            continue
        number = entry.get("port") or entry.get("number")
        if not _present(number):
            continue
        status = str(entry.get("status") or "").upper()
        if status == "OPEN" or entry.get("open") is True:
            opened.append(str(number))
        elif status in ("FILTERED", "TIMEOUT"):
            filtered.append(str(number))
    tested = len(ports)
    return (
        "; ".join(dict.fromkeys(opened)) if opened else "None",
        "; ".join(dict.fromkeys(filtered)) if filtered else "None",
        str(tested),
    )


def _dns_status(scan, candidate=None):
    from reports.xlsx_report import _main_dns_status, _candidate_dns_status
    dns = (candidate or {}).get("dns") if isinstance(candidate, dict) else None
    if not isinstance(dns, dict) or not dns:
        dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    addresses = _addresses(scan, candidate)
    if candidate is not None:
        return _candidate_dns_status(candidate, addresses)
    return _main_dns_status(scan, dns, addresses)


def _dnssec(scan):
    from bot.ui import host_report as hr
    dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
    ds = dns.get("dnssec") or scan.get("dnssec") or {}
    if not isinstance(ds, dict) or not ds:
        return "-", "-"
    word, _mark = hr.dnssec_state(ds)
    reasons = []
    if _present(ds.get("reason")):
        reasons.append(str(ds.get("reason")))
    for error in ds.get("local_errors") or []:
        if _present(error):
            reasons.append(str(error))
    return _first(word), _join(reasons)


def _hosting(scan, candidate=None):
    from bot.ui import host_report as hr
    ipi = scan.get("ip_intel") if isinstance(scan.get("ip_intel"), dict) else {}
    if isinstance(candidate, dict):
        ipi = candidate.get("ip_intel") if isinstance(candidate.get("ip_intel"), dict) else {}
    country = hr._format_country(ipi.get("country"))
    asn, asn_org = hr._split_asn(ipi.get("asn"))
    org = _first(ipi.get("org"), asn_org, ipi.get("isp"))
    provider = _first(
        ipi.get("hosting"), ipi.get("provider"), ipi.get("isp"),
        hr._format_hosting(ipi),
    )
    cdn = scan.get("cdn") if isinstance(scan.get("cdn"), dict) and candidate is None else {}
    cdn_provider = _first(
        cdn.get("provider"),
        (candidate or {}).get("cdn") if isinstance(candidate, dict) else None,
        (candidate or {}).get("cdn_provider") if isinstance(candidate, dict) else None,
    )
    if cdn_provider == "-" and cdn.get("classification"):
        cdn_provider = _first(cdn.get("classification"))
    if cdn_provider != "-":
        cdn_provider = hr.title_value(cdn_provider)
    return {
        "country": _first(country),
        "asn": _first(asn),
        "org": org,
        "provider": provider,
        "cdn": cdn_provider,
    }


def _web(scan, candidate=None):
    from bot.ui import host_report as hr
    http = _http_block(scan, candidate)
    intel = http.get("redirect") if isinstance(http.get("redirect"), dict) else {}
    redirects_detail = http.get("redirects") if isinstance(http.get("redirects"), dict) else {}
    hops = []
    redirect_from = "-"
    redirect_code = "-"
    redirect_to = "-"
    for scheme in ("https", "http"):
        data = redirects_detail.get(scheme) or {}
        if isinstance(data, dict) and data.get("hops"):
            scheme_hops = [h for h in data.get("hops") or [] if isinstance(h, dict)]
            if scheme_hops:
                hops = scheme_hops
                redirect_from = _first(data.get("original_url"))
                first_hop = scheme_hops[0]
                last_hop = scheme_hops[-1]
                redirect_code = _first(first_hop.get("status"))
                redirect_to = _first(last_hop.get("location"))
                break
    if intel:
        if not redirect_from or redirect_from == "-":
            redirect_from = _first(intel.get("original_url"))
        if not redirect_code or redirect_code == "-":
            redirect_code = _first(intel.get("status"))
        if not redirect_to or redirect_to == "-":
            redirect_to = _first(intel.get("destination"), intel.get("final_url"))
        if not hops and intel.get("redirects") is not None:
            try:
                hops = [None] * int(intel.get("redirects") or 0)
            except (TypeError, ValueError):
                hops = []
    tested = bool(
        http.get("tested_url") or http.get("final_url") or http.get("errors")
        or http.get("http_status") is not None or http.get("https_status") is not None
        or (isinstance(candidate, dict) and (
            candidate.get("http_status") is not None
            or candidate.get("https_status") is not None
            or http.get("attempts")
        ))
    )
    if hops:
        redirect_count = str(len(hops))
    elif intel and not intel.get("redirected"):
        redirect_count = "0"
    elif tested and redirects_detail:
        redirect_count = "0"
    else:
        redirect_count = "-" if not tested else "0"
    method = http.get("request_method") or (
        "GET" if (http.get("http_status") is not None or http.get("https_status") is not None)
        else "GET (attempted)"
    )
    headers = http.get("cache_headers") if isinstance(http.get("cache_headers"), dict) else {}
    if not headers:
        all_headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
        headers = {str(k).lower(): v for k, v in all_headers.items()}
    cache_control = _first(headers.get("cache-control"))
    from bot.ui import host_report as hr
    directives = hr._cache_directives(
        headers.get("cache-control") if _present(headers.get("cache-control")) else ""
    )
    if tested or headers:
        cache_policy = cache_control if cache_control != "-" else "No explicit cache headers returned"
        cache_interpretation = hr._cache_interpretation(headers, directives)
    else:
        cache_policy = "-"
        cache_interpretation = "-"
    final_status = intel.get("final_status")
    if final_status is None and intel.get("status") is not None and intel.get("redirected"):
        final_status = http.get("https_status") if http.get("https_status") is not None else http.get("http_status")
    websocket = _first(
        http.get("websocket"), scan.get("websocket_basic"), scan.get("websocket"),
        (candidate or {}).get("websocket") if isinstance(candidate, dict) else None,
    )
    if websocket == "-" and isinstance(scan.get("websocket_basic"), dict):
        websocket = _first(scan["websocket_basic"].get("status"))
    root_url = "-" if isinstance(candidate, dict) else hr.target_url(scan)
    root_final = "-" if isinstance(candidate, dict) else hr.final_url(scan)
    return {
        "method": _first(method),
        "url": _first(
            http.get("tested_url"), http.get("url"),
            (candidate or {}).get("url") if isinstance(candidate, dict) else None,
            root_url,
        ),
        "final_url": _first(root_final, http.get("final_url")),
        "content_type": _first(
            http.get("content_type"),
            (http.get("headers") or {}).get("content-type") if isinstance(http.get("headers"), dict) else None,
            (http.get("headers") or {}).get("Content-Type") if isinstance(http.get("headers"), dict) else None,
        ),
        "redirects": redirect_count,
        "redirect_from": redirect_from,
        "redirect_code": redirect_code,
        "redirect_to": redirect_to,
        "final_status": _http_status_text(final_status) if final_status is not None else "-",
        "websocket": websocket,
        "cache_policy": cache_policy,
        "cache_interpretation": cache_interpretation,
        "namespace": _first(scan.get("namespace")),
    }


def _subdomains(scan):
    result = scan.get("subdomains") if isinstance(scan.get("subdomains"), dict) else {}
    candidates = [
        item for item in (result.get("candidates") or [])
        if isinstance(item, dict) and item.get("host")
    ]
    checked = len(candidates)
    live = sum(1 for item in candidates if str(item.get("status") or "").upper() == "LIVE")
    return checked, live, bool(result)


def _findings(scan, job_id=None):
    from bot.ui import host_report as hr
    from reports.report_model import host_warnings
    findings = hr.security_findings(scan)
    parts = []
    for key in ("confirmed", "potential", "failed", "inconclusive"):
        parts.extend(str(item) for item in (findings.get(key) or []) if _present(item))
    intel = scan.get("response_intel") if isinstance(scan.get("response_intel"), dict) else {}
    references = intel.get("references")
    if isinstance(references, list):
        ref_text = str(len(references))
    elif _present(references):
        ref_text = _join(references)
    else:
        ref_text = "-"
    checked, live, has_discovery = _subdomains(scan)
    scanned = _first(
        scan.get("timestamp"), scan.get("completed_at"), scan.get("finished_at"),
        scan.get("started_at"), scan.get("created_at"),
    )
    if scanned != "-":
        try:
            from reports.csv_report import _friendly_time
            scanned = _friendly_time(scanned) or scanned
        except Exception:
            pass
    return {
        "security": _join(parts),
        "checked": str(checked) if has_discovery else "-",
        "live": str(live) if has_discovery else "-",
        "references": ref_text,
        "referenced_hosts": _join(intel.get("hosts")),
        "warnings": _join(host_warnings(scan)),
        "scanned": scanned,
        "reference": _first(job_id, scan.get("job_id")),
    }


def approved_row(scan, job_id=None, candidate=None, number=1):
    """Return one approved data row (list) for a stored host scan."""
    from bot.ui import host_report as hr
    scan = scan if isinstance(scan, dict) else {}
    candidate = candidate if isinstance(candidate, dict) else None
    target = _first(
        (candidate or {}).get("host"),
        scan.get("host"), scan.get("target"), scan.get("hostname"),
        scan.get("domain"), scan.get("endpoint"),
    )
    addresses = _addresses(scan, candidate)
    http_scan = _http_block(scan, candidate)
    http_code, https_code = _http_status(scan, candidate)
    cert = _cert_fields(scan, candidate)
    ports_open, ports_filtered, ports_tested = _ports(scan, candidate)
    dnssec_source = {"dns": candidate.get("dns")} if candidate is not None else scan
    dnssec_status, dnssec_reason = _dnssec(dnssec_source)
    hosting = _hosting(scan, candidate)
    web = _web(scan, candidate)
    findings = _findings(scan, job_id)
    if candidate is not None:
        findings = {
            "security": "-", "checked": "-", "live": "-",
            "references": "-", "referenced_hosts": "-", "warnings": "-",
            "scanned": findings["scanned"], "reference": findings["reference"],
        }
    try:
        from reports.pdf_report import _state
        state = _state(scan)
    except Exception:
        state = _first(scan.get("status"))
    if candidate is not None:
        dns = candidate.get("dns") if isinstance(candidate.get("dns"), dict) else {}
        dns_status = _dns_status(scan, candidate)
    else:
        dns = scan.get("dns") if isinstance(scan.get("dns"), dict) else {}
        dns_status = _dns_status(scan, candidate)
    a_records, a_ttl = _dns_values(dns, "A")
    aaaa_records, _aaaa_ttl = _dns_values(dns, "AAAA")
    cname, _cname_ttl = _dns_values(dns, "CNAME")
    mx, _mx_ttl = _dns_values(dns, "MX")
    txt, _txt_ttl = _dns_values(dns, "TXT")
    ns, ns_ttl = _dns_values(dns, "NS")
    if candidate is None and not ns and _present(scan.get("nameserver")):
        ns = [str(scan.get("nameserver"))]
    values = [
        str(number),
        target,
        _join(addresses),
        state,
        _http_value(http_code, http_scan, candidate),
        _http_value(https_code, http_scan, candidate),
        _server(scan, candidate),
        _technology(scan, candidate),
        cert["status"],
        cert["expiry"],
        cert["days"],
        cert["tls_version"],
        cert["issuer"],
        cert["hostname_check"],
        cert["sni"],
        cert["names"],
        ports_open,
        ports_filtered,
        ports_tested,
        dns_status,
        _join(a_records),
        str(a_ttl) if a_ttl is not None else "-",
        _join(aaaa_records),
        _join(cname),
        _join(mx),
        _join(txt),
        _join(ns),
        str(ns_ttl) if ns_ttl is not None else "-",
        dnssec_status,
        dnssec_reason,
        hosting["country"],
        hosting["asn"],
        hosting["org"],
        hosting["provider"],
        hosting["cdn"],
        web["method"],
        web["url"],
        web["final_url"],
        web["content_type"],
        web["redirects"],
        web["redirect_from"],
        web["redirect_code"],
        web["redirect_to"],
        web["final_status"],
        web["websocket"],
        web["cache_policy"],
        web["cache_interpretation"],
        web["namespace"],
        findings["security"],
        findings["checked"],
        findings["live"],
        findings["references"],
        findings["referenced_hosts"],
        findings["warnings"],
        findings["scanned"],
        findings["reference"],
    ]
    return [export_text(value) if str(value).strip() else "-" for value in values]


def main_export_rows(scan, job_id=None):
    """Main file: one row for the scanned host only."""
    return [approved_row(scan, job_id=job_id, number=1)]


def verified_subdomain_rows(scan, job_id=None):
    """Admin-only file: one approved row per verified live subdomain."""
    from reports.xlsx_report import _host_inventory_records
    scan = scan if isinstance(scan, dict) else {}
    records = _host_inventory_records(scan)
    candidates = [
        row.get("candidate") for row in records.get("rows") or []
        if row.get("verification") == "VERIFIED" and not row.get("is_main")
        and isinstance(row.get("candidate"), dict)
    ]
    return [
        approved_row(scan, job_id=job_id, candidate=item, number=index)
        for index, item in enumerate(candidates, start=1)
    ]


def _clean_cell(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "YES" if value else "NO"
    return _ILLEGAL_XML.sub("", str(value))


def approved_csv(rows):
    """One header row, UTF-8 BOM and formula-safe cells."""
    out = io.StringIO(newline="")
    writer = csv.writer(out, lineterminator="\r\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow([neutralize_formula(_clean_cell(header)) for header in COLUMNS])
    for row in rows or []:
        values = list(row)[:len(COLUMNS)]
        values.extend(["-"] * (len(COLUMNS) - len(values)))
        writer.writerow([
            neutralize_formula(_clean_cell(value if value not in (None, "") else "-"))
            for value in values
        ])
    return ("\ufeff" + out.getvalue()).encode("utf-8")


def _col_name(index):
    name = ""
    index += 1
    while index:
        index, rem = divmod(index - 1, 26)
        name = chr(65 + rem) + name
    return name


def _cell(ref, value, style):
    text = neutralize_formula(_clean_cell(value))
    if text == "":
        return '<c r="%s" s="%d"/>' % (ref, style)
    return '<c r="%s" s="%d" t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (
        ref, style, escape(text),
    )


def approved_xlsx(rows, sheet_title="Host Scan"):
    """Single worksheet with group row 1, names row 2 and data from row 3."""
    rows = [list(row)[:len(COLUMNS)] + ["-"] * max(0, len(COLUMNS) - len(row))
            for row in (rows or [])]
    max_cols = len(COLUMNS)
    widths = [16] * max_cols
    for index, header in enumerate(COLUMNS):
        widths[index] = max(widths[index], min(44, len(header) + 2))
    for row in rows:
        for index, value in enumerate(row):
            widths[index] = max(widths[index], min(48, len(_clean_cell(value)) + 2))

    lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        '<sheetViews><sheetView workbookViewId="0">'
        '<pane xSplit="2" ySplit="2" topLeftCell="C3" activePane="bottomRight" state="frozen"/>'
        '</sheetView></sheetViews>',
        "<cols>",
    ]
    for index, width in enumerate(widths):
        lines.append('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (
            index + 1, index + 1, width,
        ))
    lines.append("</cols><sheetData>")

    # Row 1: merged coloured group headers.
    group_cells = []
    merges = []
    col = 0
    for group, headers in GROUPS:
        start = col + 1
        end = col + len(headers)
        style = _GROUP_STYLES[group]
        group_cells.append(_cell("%s1" % _col_name(col), group, style))
        for offset in range(col + 1, end):
            group_cells.append('<c r="%s1" s="%d"/>' % (_col_name(offset), style))
        merges.append('<mergeCell ref="%s1:%s1"/>' % (
            _col_name(start - 1), _col_name(end - 1),
        ))
        col = end
    lines.append('<row r="1" ht="24" customHeight="1">%s</row>' % "".join(group_cells))

    # Row 2: column names.
    header_cells = [
        _cell("%s2" % _col_name(index), header, 9)
        for index, header in enumerate(COLUMNS)
    ]
    lines.append('<row r="2" ht="30" customHeight="1">%s</row>' % "".join(header_cells))

    # Data from row 3.
    for row_index, row in enumerate(rows, start=3):
        cells = [
            _cell("%s%d" % (_col_name(index), row_index), value, 0)
            for index, value in enumerate(row)
        ]
        lines.append('<row r="%d">%s</row>' % (row_index, "".join(cells)))
    lines.append("</sheetData>")
    last_row = max(2, len(rows) + 2)
    lines.append('<autoFilter ref="A2:%s%d"/>' % (_col_name(max_cols - 1), last_row))
    lines.append("<mergeCells count=\"%d\">%s</mergeCells>" % (len(merges), "".join(merges)))
    lines.append("</worksheet>")
    sheet_xml = "".join(lines)

    fills = (
        ("FFDDEBF7", "FF1E5AA8"), ("FFE2EFDA", "FF1E5AA8"),
        ("FFFFF2CC", "FF1E5AA8"), ("FFE4DFEC", "FF1E5AA8"),
        ("FFFCE4D6", "FF1E5AA8"), ("FFD9E1F2", "FF1E5AA8"),
        ("FFF2DCDB", "FF1E5AA8"),
    )
    fill_xml = (
        '<fills count="%d"><fill><patternFill patternType="none"/></fill>'
        '<fill><patternFill patternType="gray125"/></fill>%s</fills>'
        % (len(fills) + 2, "".join(
            '<fill><patternFill patternType="solid"><fgColor rgb="%s"/></patternFill></fill>'
            % color for color, _font in fills
        ))
    )
    group_styles = []
    for index, (_color, font_color) in enumerate(fills):
        group_styles.append(
            '<xf numFmtId="0" fontId="1" fillId="%d" borderId="1" xfId="0" '
            'applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1">'
            '<alignment horizontal="center" vertical="center" wrapText="1"/></xf>'
            % (index + 2)
        )
    styles = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
        '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
        '<font><b/><sz val="11"/><color rgb="FF1E5AA8"/><name val="Calibri"/></font></fonts>'
        + fill_xml +
        '<borders count="2"><border><left/><right/><top/><bottom/><diagonal/></border>'
        '<border><left style="thin"><color rgb="FFDCE4EF"/></left>'
        '<right style="thin"><color rgb="FFDCE4EF"/></right>'
        '<top style="thin"><color rgb="FFDCE4EF"/></top>'
        '<bottom style="thin"><color rgb="FFDCE4EF"/></bottom><diagonal/></border></borders>'
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
        '<cellXfs count="10">'
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="1" xfId="0" applyBorder="1" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1">'
        '<alignment vertical="top" wrapText="1"/></xf>'
        + "".join(group_styles) +
        '<xf numFmtId="0" fontId="1" fillId="0" borderId="1" xfId="0" applyFont="1" applyBorder="1" applyAlignment="1">'
        '<alignment horizontal="center" vertical="center" wrapText="1"/></xf>'
        '</cellXfs>'
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
        '</styleSheet>'
    )

    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
        '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
        '</Types>'
    )
    workbook = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        '<sheets><sheet name="%s" sheetId="1" r:id="rId1"/></sheets></workbook>'
        % escape(sheet_title[:31])
    )
    wb_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
        '</Relationships>'
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
        '</Relationships>'
    )
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", content_types)
        archive.writestr("_rels/.rels", root_rels)
        archive.writestr("xl/workbook.xml", workbook)
        archive.writestr("xl/_rels/workbook.xml.rels", wb_rels)
        archive.writestr("xl/styles.xml", styles)
        archive.writestr("xl/worksheets/sheet1.xml", sheet_xml)
    return buffer.getvalue()


def host_scan_csv(scan, job_id=None, **kwargs):
    return approved_csv(main_export_rows(scan, job_id=job_id))


def host_scan_xlsx(scan, job_id=None, **kwargs):
    return approved_xlsx(main_export_rows(scan, job_id=job_id), sheet_title="Host Scan")


def subdomains_csv(scan, job_id=None):
    return approved_csv(verified_subdomain_rows(scan, job_id=job_id))


def subdomains_xlsx(scan, job_id=None):
    return approved_xlsx(verified_subdomain_rows(scan, job_id=job_id),
                         sheet_title="Verified Subdomains")
