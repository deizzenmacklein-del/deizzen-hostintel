"""Host scanner engine."""
import httpx
import ssl
import socket
import time
import re
from urllib.parse import urlparse, urljoin
from config.settings import Config
from intelligence.dns.dns_intel import dns_full
from intelligence.ip_intelligence.ip_intel import ip_lookup_basic, rdap_lookup, classify_ip
from intelligence.cdn_detection.cdn import detect_cdn, detect_server_tech
from security.ssrf import is_private_ip


SECURITY_HEADERS = [
    "strict-transport-security",
    "content-security-policy",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
    "permissions-policy",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "x-xss-protection",
]


def normalize_target(target):
    target = target.strip()
    if not target:
        return None
    if "://" not in target:
        if "/" in target:
            hostpart = target.split("/")[0]
        else:
            hostpart = target
        try:
            import ipaddress
            ipaddress.ip_address(hostpart)
            return "http://" + target, hostpart, None
        except ValueError:
            pass
        return "https://" + target, hostpart, None
    parsed = urlparse(target)
    host = parsed.hostname
    return target, host, parsed


def _now():
    return __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()


def _classify_ip(ip):
    return classify_ip(ip)


def _measure_connection(host, port, scheme):
    """Best-effort granular timing probe. Returns dict of ms values."""
    timings = {"dns_ms": None, "tcp_ms": None, "tls_ms": None, "error": None}
    try:
        t0 = time.time()
        infos = socket.getaddrinfo(host, port)
        timings["dns_ms"] = int((time.time() - t0) * 1000)
        ip = infos[0][4][0]
        t1 = time.time()
        sock = socket.create_connection((ip, port), timeout=Config.CONN_TIMEOUT)
        timings["tcp_ms"] = int((time.time() - t1) * 1000)
        if scheme == "https":
            t2 = time.time()
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            ssock = ctx.wrap_socket(sock, server_hostname=host)
            timings["tls_ms"] = int((time.time() - t2) * 1000)
            try:
                ssock.close()
            except Exception:
                pass
        else:
            try:
                sock.close()
            except Exception:
                pass
    except Exception as e:
        timings["error"] = str(e)
    return timings


async def scan_host(target, mode="auto", options=None):
    """Perform a full host scan. Returns dict with sections."""
    result = {
        "target": target,
        "timestamp": _now(),
        "errors": [],
        "status": "SUCCESS",
        "coverage": {},
    }
    options = options or {}
    url, host, parsed = normalize_target(target)
    result["host"] = host

    # DNS
    dns_result = None
    if mode in ("auto",) or (options and options.get("dns")):
        try:
            dns_result = dns_full(host)
        except Exception as e:
            dns_result = {"error": str(e)}
            result["errors"].append(f"DNS: {e}")
    result["dns"] = dns_result
    result["coverage"]["dns"] = "COMPLETED" if dns_result and not dns_result.get("error") else "PARTIALLY COMPLETED"

    # Determine IP
    ip = None
    if dns_result and isinstance(dns_result, dict):
        if dns_result.get("A", {}).get("values"):
            ip = dns_result["A"]["values"][0]
        elif dns_result.get("AAAA", {}).get("values"):
            ip = dns_result["AAAA"]["values"][0]
    if not ip:
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            pass
    result["ip"] = ip

    # SSRF check
    if ip and is_private_ip(ip):
        result["errors"].append("Private/blocked IP - scan aborted for safety")
        result["status"] = "ERROR"
        result["coverage"]["ip_intelligence"] = "NOT APPLICABLE"
        return result

    # HTTP/HTTPS analysis
    http_result = await http_analyze(host, target, url)
    result["http"] = http_result
    result["coverage"]["http"] = "COMPLETED" if http_result and not (http_result.get("errors")) else "PARTIALLY COMPLETED"

    # IP intelligence
    ip_intel = None
    if ip:
        try:
            ip_intel = await ip_lookup_basic(ip)
            rdap = await rdap_lookup(ip)
            ip_intel["rdap"] = rdap
            ip_intel["classification"] = _classify_ip(ip)
        except Exception as e:
            ip_intel = {"error": str(e)}
            result["errors"].append(f"IP intel: {e}")
    result["ip_intel"] = ip_intel
    result["coverage"]["ip_intelligence"] = "COMPLETED" if ip_intel and not ip_intel.get("error") else "PARTIALLY COMPLETED"

    # Server tech
    headers = {}
    body_snippet = None
    if http_result:
        headers = http_result.get("headers") or {}
        body_snippet = http_result.get("body_snippet")
        server = http_result.get("server_header")
        result["server_tech"] = detect_server_tech(headers, body_snippet)
        result["cdn"] = detect_cdn(headers, server, ip_intel)
    else:
        result["server_tech"] = {"technologies": [], "classification": "UNKNOWN"}
        result["cdn"] = {"classification": "NOT DETECTED", "provider": None, "evidence": []}

    # OS indicator heuristic (only if server header implies)
    os_indicator = None
    sh = (headers.get("server") or "").lower() if headers else ""
    if "ubuntu" in sh:
        os_indicator = "Ubuntu (inferred from header)"
    elif "debian" in sh:
        os_indicator = "Debian (inferred from header)"
    result["os_indicator"] = os_indicator

    result["coverage"]["technology"] = "COMPLETED" if result["server_tech"].get("technologies") else "PARTIALLY COMPLETED"
    result["coverage"]["cdn"] = "COMPLETED" if result["cdn"].get("provider") else "PARTIALLY COMPLETED"
    result["coverage"]["tls"] = "NOT APPLICABLE (use /sni)"
    result["coverage"]["subdomains"] = "NOT TESTED"
    result["coverage"]["reputation"] = "UNAVAILABLE (provider keys missing)" if not _has_reputation_keys() else "PARTIALLY COMPLETED"
    result["coverage"]["performance"] = "COMPLETED" if http_result and http_result.get("response_time_ms") is not None else "PARTIALLY COMPLETED"
    result["providers"] = None
    if options and options.get("providers"):
        try:
            from intelligence.providers.provider_intel import provider_intel_bundle
            result["providers"] = await provider_intel_bundle(host, ip)
            result["coverage"]["reputation"] = "PARTIALLY COMPLETED"
        except Exception as e:
            result["providers"] = {"error": str(e)}

    return result


def _has_reputation_keys():
    from config.settings import Config
    return any([Config.IPINFO_TOKEN, Config.ABUSEIPDB_KEY, Config.SHODAN_KEY, Config.VIRUSTOTAL_KEY, Config.SECURITYTRAILS_KEY])


async def http_analyze(host, original_target, normalized_url, parsed=None):
    """HTTP/HTTPS analysis with redirect tracking, timings, cookies, security headers."""
    result = {
        "http_status": None,
        "https_status": None,
        "final_url": None,
        "redirect_chain": [],
        "redirect_statuses": [],
        "headers": {},
        "content_type": None,
        "content_length": None,
        "response_time_ms": None,
        "server_header": None,
        "cookies": [],
        "security_headers": {"present": [], "missing": []},
        "compression": None,
        "cache_headers": {},
        "supported_methods": [],
        "http_to_https_redirect": False,
        "page_title": None,
        "canonical": None,
        "protocol_version": None,
        "timings": {},
        "body_snippet": None,
        "errors": [],
    }
    parsed = parsed or urlparse(original_target if "://" in (original_target or "") else "")
    path = parsed.path if (parsed and parsed.path) else ""
    if not path:
        path = ""

    schemes_data = {}
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{path}"
        try:
            start = time.time()
            async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT, follow_redirects=True, max_redirects=Config.MAX_REDIRECTS, verify=False) as c:
                r = await c.get(url)
                elapsed = int((time.time() - start) * 1000)
                chain = [str(resp.url) for resp in r.history] + [str(r.url)]
                statuses = [resp.status_code for resp in r.history] + [r.status_code]
                data = {
                    "status": r.status_code,
                    "final_url": str(r.url),
                    "chain": chain,
                    "statuses": statuses,
                    "headers": dict(r.headers),
                    "content_type": r.headers.get("content-type"),
                    "content_length": r.headers.get("content-length"),
                    "elapsed": elapsed,
                    "server": r.headers.get("server"),
                    "text": r.text[:20000] if r.headers.get("content-type", "").startswith("text") else "",
                }
                schemes_data[scheme] = data
                if scheme == "https":
                    result["https_status"] = r.status_code
                else:
                    result["http_status"] = r.status_code
                if result["final_url"] is None:
                    result["final_url"] = str(r.url)
                if not result["redirect_chain"]:
                    result["redirect_chain"] = chain
                    result["redirect_statuses"] = statuses
                if not result["headers"]:
                    result["headers"] = dict(r.headers)
                if result["content_type"] is None:
                    result["content_type"] = r.headers.get("content-type")
                if result["content_length"] is None:
                    result["content_length"] = r.headers.get("content-length")
                if result["response_time_ms"] is None:
                    result["response_time_ms"] = elapsed
                if result["server_header"] is None:
                    result["server_header"] = r.headers.get("server")
        except httpx.ConnectError:
            result["errors"].append(f"{scheme}: connection refused/error")
        except httpx.TimeoutException:
            result["errors"].append(f"{scheme}: timeout")
        except Exception as e:
            result["errors"].append(f"{scheme}: {str(e)[:120]}")

    # http->https redirect detection
    http_data = schemes_data.get("http")
    https_data = schemes_data.get("https")
    if http_data and https_data:
        if http_data.get("final_url", "").startswith("https://"):
            result["http_to_https_redirect"] = True

    # Use https headers for analysis if available else http
    primary = https_data or http_data
    if primary:
        h = {k.lower(): v for k, v in (primary.get("headers") or {}).items()}
        result["headers"] = primary.get("headers") or result["headers"]
        result["content_type"] = primary.get("content_type") or result["content_type"]
        result["content_length"] = primary.get("content_length") or result["content_length"]
        result["server_header"] = primary.get("server") or result["server_header"]
        result["response_time_ms"] = primary.get("elapsed") or result["response_time_ms"]
        result["redirect_chain"] = primary.get("chain") or result["redirect_chain"]
        result["redirect_statuses"] = primary.get("statuses") or result["redirect_statuses"]
        result["protocol_version"] = primary.get("headers", {}).get("via")  # best-effort
        # body snippet
        text = primary.get("text") or ""
        result["body_snippet"] = text[:5000] if text else None
        # page title
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.IGNORECASE | re.DOTALL)
        if m:
            result["page_title"] = m.group(1).strip()[:200]
        cm = re.search(r'<link[^>]+rel=["\']canonical["\'][^>]+href=["\']([^"\']+)["\']', text, re.IGNORECASE)
        if cm:
            result["canonical"] = cm.group(1)
        # compression
        result["compression"] = h.get("content-encoding")
        # cache headers
        for key in ("cache-control", "etag", "last-modified", "expires", "age", "vary"):
            if key in h:
                result["cache_headers"][key] = h[key]
        # security headers
        present = []
        missing = []
        for sh in SECURITY_HEADERS:
            if sh in h:
                present.append(sh)
            else:
                missing.append(sh)
        result["security_headers"] = {"present": present, "missing": missing}
        # cookies
        cookies = []
        # httpx cookies from response not available here; parse Set-Cookie headers
        set_cookie = h.get("set-cookie")
        if set_cookie:
            # may be combined; split carefully
            parts = [p.strip() for p in set_cookie.split(",")]
            # naive: treat each segment with '=' as a cookie start
            current = None
            for seg in parts:
                if "=" in seg and not seg.lower().startswith(("path=", "domain=", "expires=", "max-age=", "secure", "httponly", "samesite=")):
                    if current:
                        cookies.append(current)
                    current = {"name": seg.split("=", 1)[0].strip(), "raw": seg}
                    current.update({"secure": False, "httponly": False, "samesite": None, "path": None, "domain": None})
                else:
                    if current is not None:
                        low = seg.lower()
                        if low == "secure":
                            current["secure"] = True
                        elif low == "httponly":
                            current["httponly"] = True
                        elif low.startswith("samesite="):
                            current["samesite"] = seg.split("=", 1)[1]
                        elif low.startswith("path="):
                            current["path"] = seg.split("=", 1)[1]
                        elif low.startswith("domain="):
                            current["domain"] = seg.split("=", 1)[1]
                        current["raw"] = current.get("raw", "") + "; " + seg
            if current:
                cookies.append(current)
        result["cookies"] = cookies

        # supported methods via OPTIONS (best-effort)
        try:
            async with httpx.AsyncClient(timeout=Config.CONN_TIMEOUT, verify=False) as c:
                ro = await c.options(f"{primary_scheme}://{host}{path}" if False else f"{'https' if https_data else 'http'}://{host}{path}")
                allow = ro.headers.get("allow")
                if allow:
                    result["supported_methods"] = [m.strip() for m in allow.split(",")]
        except Exception:
            pass
        # HEAD check
        try:
            async with httpx.AsyncClient(timeout=Config.CONN_TIMEOUT, follow_redirects=True, verify=False) as c:
                rh = await c.head(f"{'https' if https_data else 'http'}://{host}{path}")
                if "HEAD" not in result["supported_methods"]:
                    # record as tested
                    pass
                result["head_status"] = rh.status_code
        except Exception:
            result["head_status"] = None

    # timings: measure connection for primary
    scheme_for_timing = "https" if https_data else "http"
    port = 443 if scheme_for_timing == "https" else 80
    try:
        t = _measure_connection(host, port, scheme_for_timing)
        result["timings"] = t
    except Exception as e:
        result["timings"] = {"error": str(e)}

    # body snippet already set; ensure server tech gets it
    return result


# fix: primary_scheme variable not defined; patch below by recomputing not needed
# (the OPTIONS block uses ternary on https_data which is in scope)


def format_host_report(scan):
    lines = []
    lines.append("⚡ POWERED BY DEIZZEN 001")
    lines.append("")
    lines.append("=== HOST INTELLIGENCE REPORT ===")
    lines.append(f"Target: {scan.get('target')}")
    lines.append(f"Host: {scan.get('host')}")
    lines.append(f"Timestamp: {scan.get('timestamp')}")
    lines.append("")
    # Part 1 Executive Summary
    lines.append("--- PART 1: EXECUTIVE SUMMARY ---")
    http = scan.get("http") or {}
    ipi = scan.get("ip_intel") or {}
    dns = scan.get("dns") or {}
    status = scan.get("status")
    lines.append(f"Overall status: {status}")
    lines.append(f"Resolved IP: {scan.get('ip')}")
    lines.append(f"HTTPS status: {http.get('https_status')}  HTTP status: {http.get('http_status')}")
    lines.append(f"Server: {http.get('server_header')}")
    cdn = scan.get("cdn") or {}
    lines.append(f"CDN/Proxy: {cdn.get('provider')} ({cdn.get('classification')})")
    lines.append(f"Country: {ipi.get('country')}  ISP: {ipi.get('isp')}")
    lines.append(f"ASN: {ipi.get('asn')}")
    st = scan.get("server_tech") or {}
    lines.append(f"Technologies: {st.get('technologies')}")
    if scan.get("errors"):
        lines.append("Critical warnings:")
        for e in scan.get("errors", []):
            lines.append(f"  - {e}")
    lines.append("")
    # Part 2 DNS
    lines.append("--- PART 2: DOMAIN & DNS INTELLIGENCE ---")
    for rtype in ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "PTR"]:
        v = dns.get(rtype, {})
        if rtype == "PTR":
            lines.append(f"{rtype}: {v.get('values')}")
        else:
            lines.append(f"{rtype}: values={v.get('values')} ttl={v.get('ttl')} err={v.get('error')}")
    rc = dns.get("resolver_comparison")
    if rc:
        lines.append(f"Resolver comparison: consistent={rc.get('consistent')}")
    lines.append("")
    # Part 3 IP/Network
    lines.append("--- PART 3: IP, ASN & NETWORK INTELLIGENCE ---")
    lines.append(f"IP: {scan.get('ip')}")
    cls = ipi.get("classification") or {}
    lines.append(f"Classification: {cls}")
    lines.append(f"Country: {ipi.get('country')}  Region: {ipi.get('region')}  City: {ipi.get('city')}")
    lines.append(f"ISP: {ipi.get('isp')}  Org: {ipi.get('org')}")
    lines.append(f"ASN: {ipi.get('asn')}")
    lines.append(f"Hosting: {ipi.get('hosting')}  Reverse DNS: {ipi.get('reverse_dns')}")
    rdap = ipi.get("rdap") or {}
    lines.append(f"RDAP name: {rdap.get('name')}  handle: {rdap.get('handle')}  type: {rdap.get('type')}")
    lines.append(f"RDAP org: {rdap.get('org_name')}  abuse: {rdap.get('abuse_contact')}")
    lines.append(f"RDAP range: {rdap.get('startAddress')} - {rdap.get('endAddress')}  cidr: {rdap.get('cidr')}")
    lines.append("")
    # Part 4 Hosting/Geo
    lines.append("--- PART 4: HOSTING & GEOLOCATION INTELLIGENCE ---")
    lines.append(f"Lat: {ipi.get('lat')}  Lon: {ipi.get('lon')}  Timezone: {ipi.get('timezone')}")
    lines.append(f"Mobile: {ipi.get('mobile')}  Proxy: {ipi.get('proxy')}")
    lines.append("Note: geolocation is approximate, not exact physical server address.")
    lines.append("")
    # Part 5 HTTP/HTTPS
    lines.append("--- PART 5: HTTP & HTTPS ANALYSIS ---")
    lines.append(f"HTTP status: {http.get('http_status')}  HTTPS status: {http.get('https_status')}")
    lines.append(f"Final URL: {http.get('final_url')}")
    lines.append(f"Redirect chain: {http.get('redirect_chain')}")
    lines.append(f"Redirect statuses: {http.get('redirect_statuses')}")
    lines.append(f"Content type: {http.get('content_type')}  Length: {http.get('content_length')}")
    lines.append(f"Response time ms: {http.get('response_time_ms')}")
    lines.append(f"HTTP->HTTPS redirect: {http.get('http_to_https_redirect')}")
    lines.append(f"Protocol version hint: {http.get('protocol_version')}")
    lines.append(f"Compression: {http.get('compression')}")
    lines.append(f"Cache headers: {http.get('cache_headers')}")
    lines.append(f"Security headers present: {http.get('security_headers', {}).get('present')}")
    lines.append(f"Security headers missing: {http.get('security_headers', {}).get('missing')}")
    lines.append(f"Cookies: {http.get('cookies')}")
    lines.append(f"Supported methods: {http.get('supported_methods')}")
    lines.append(f"Page title: {http.get('page_title')}")
    lines.append(f"Canonical: {http.get('canonical')}")
    lines.append(f"Timings: {http.get('timings')}")
    lines.append("")
    # Part 6 Server/Tech
    lines.append("--- PART 6: SERVER & TECHNOLOGY FINGERPRINTING ---")
    lines.append(f"Technologies: {st.get('technologies')}")
    lines.append(f"Classification: {st.get('classification')}  Confidence: {st.get('confidence')}")
    lines.append(f"Evidence: {st.get('evidence')}")
    lines.append(f"OS indicator: {scan.get('os_indicator')}")
    lines.append("")
    # Part 7 TLS (not applicable here)
    lines.append("--- PART 7: TLS & CERTIFICATE ANALYSIS ---")
    lines.append("TLS details available via /sni command.")
    lines.append("")
    # Part 8 CDN
    lines.append("--- PART 8: CDN, PROXY & INFRASTRUCTURE ---")
    lines.append(f"Provider: {cdn.get('provider')}  Classification: {cdn.get('classification')}")
    lines.append(f"Evidence: {cdn.get('evidence')}")
    lines.append(f"Origin uncertainty: {cdn.get('origin_uncertainty')}")
    lines.append("")
    # Part 9 Related
    lines.append("--- PART 9: RELATED DOMAINS & SUBDOMAINS ---")
    lines.append("Use /discover for subdomain and related host intelligence.")
    lines.append("")
    # Part 10 Ports
    lines.append("--- PART 10: PORT & SERVICE RESULTS ---")
    lines.append("Port scanning not performed by default (allowlist required).")
    lines.append("")
    # Part 11 Security/Reputation
    lines.append("--- PART 11: SECURITY & REPUTATION ---")
    lines.append(f"SSRF protection: active. Private IP blocked: {scan.get('ip') and is_private_ip(scan.get('ip'))}")
    lines.append(f"Reputation providers available: {_has_reputation_keys()}")
    prov = scan.get("providers")
    if prov:
        lines.append(f"Provider results: {prov}")
    lines.append("")
    # Part 12 Performance
    lines.append("--- PART 12: PERFORMANCE & AVAILABILITY ---")
    lines.append(f"Response time ms: {http.get('response_time_ms')}")
    lines.append(f"Timings: {http.get('timings')}")
    lines.append("")
    # Part 13 Sources/Coverage
    lines.append("--- PART 13: SOURCES, EVIDENCE & LIMITATIONS ---")
    lines.append(f"Coverage: {scan.get('coverage')}")
    lines.append("Sources: DNS (dnspython), ip-api.com, RDAP (rdap.org), direct HTTP/TLS.")
    lines.append("Limitations: approximate geolocation; origin IP uncertainty behind CDN.")
    lines.append("")
    lines.append("⚡ POWERED BY DEIZZEN 001")
    lines.append("")
    lines.append("--- ERRORS ---")
    for e in (scan.get("errors") or []) + (http.get("errors") or []):
        lines.append(f"- {e}")
    return "\n".join(lines)