"""Host scanner engine."""
import httpx
import ssl
import socket
import time
from urllib.parse import urlparse, urljoin
from config.settings import Config
from intelligence.dns.dns_intel import dns_full
from intelligence.ip_intelligence.ip_intel import ip_lookup_basic, rdap_lookup
from intelligence.cdn_detection.cdn import detect_cdn, detect_server_tech
from security.ssrf import is_private_ip


def normalize_target(target):
    target = target.strip()
    if not target:
        return None
    # If it's an IP
    # Add scheme if missing
    if "://" not in target:
        # could be host or host/path
        if "/" in target:
            hostpart = target.split("/")[0]
        else:
            hostpart = target
        # detect IP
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


async def scan_host(target, mode="auto", options=None):
    """Perform a full host scan. Returns dict with sections."""
    result = {
        "target": target,
        "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "errors": [],
        "status": "SUCCESS",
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

    # Determine IP
    ip = None
    if dns_result and dns_result.get("A", {}).get("values"):
        ip = dns_result["A"]["values"][0]
    elif dns_result and dns_result.get("AAAA", {}).get("values"):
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
        return result

    # HTTP/HTTPS analysis
    http_result = await http_analyze(host, target, url)
    result["http"] = http_result

    # IP intelligence
    ip_intel = None
    if ip:
        try:
            ip_intel = await ip_lookup_basic(ip)
            rdap = await rdap_lookup(ip)
            ip_intel["rdap"] = rdap
        except Exception as e:
            ip_intel = {"error": str(e)}
            result["errors"].append(f"IP intel: {e}")
    result["ip_intel"] = ip_intel

    # Server tech
    headers = {}
    if http_result:
        headers = http_result.get("headers") or {}
        server = http_result.get("server_header")
        result["server_tech"] = detect_server_tech(headers, None)
        result["cdn"] = detect_cdn(headers, server, ip_intel)

    # OS indicator heuristic (only if server header implies)
    os_indicator = None
    sh = (headers.get("server") or "").lower() if headers else ""
    if "ubuntu" in sh:
        os_indicator = "Ubuntu (inferred from header)"
    result["os_indicator"] = os_indicator

    return result


async def http_analyze(host, original_target, normalized_url):
    """HTTP/HTTPS analysis with redirect tracking."""
    result = {
        "http_status": None,
        "https_status": None,
        "final_url": None,
        "redirect_chain": [],
        "headers": {},
        "content_type": None,
        "response_time_ms": None,
        "server_header": None,
        "errors": [],
    }
    # Test both HTTPS and HTTP independently
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}"
        try:
            parsed = __import__("urllib.parse", fromlist=["urlparse"]).urlparse(original_target if "://" in original_target else "")
            if parsed.path:
                url = f"{scheme}://{host}{parsed.path}"
        except Exception:
            pass
        try:
            start = time.time()
            async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT, follow_redirects=True, max_redirects=Config.MAX_REDIRECTS, verify=False) as c:
                r = await c.get(url)
                elapsed = int((time.time() - start) * 1000)
                chain = [str(resp.url) for resp in r.history] + [str(r.url)]
                if scheme == "https":
                    result["https_status"] = r.status_code
                else:
                    result["http_status"] = r.status_code
                if result["final_url"] is None:
                    result["final_url"] = str(r.url)
                if not result["redirect_chain"]:
                    result["redirect_chain"] = chain
                if not result["headers"]:
                    result["headers"] = dict(r.headers)
                if result["content_type"] is None:
                    result["content_type"] = r.headers.get("content-type")
                if result["response_time_ms"] is None:
                    result["response_time_ms"] = elapsed
                if result["server_header"] is None:
                    result["server_header"] = r.headers.get("server")
        except httpx.ConnectError as e:
            result["errors"].append(f"{scheme}: connection refused/error")
        except httpx.TimeoutException:
            result["errors"].append(f"{scheme}: timeout")
        except Exception as e:
            result["errors"].append(f"{scheme}: {str(e)[:120]}")
    return result


def format_host_report(scan):
    lines = []
    lines.append("=== HOST SCAN REPORT ===")
    lines.append(f"Target: {scan.get('target')}")
    lines.append(f"Host: {scan.get('host')}")
    lines.append(f"Timestamp: {scan.get('timestamp')}")
    lines.append("")
    lines.append("--- Target Information ---")
    lines.append(f"IP: {scan.get('ip')}")
    lines.append("")
    lines.append("--- DNS Intelligence ---")
    dns = scan.get("dns") or {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        v = dns.get(rtype, {})
        lines.append(f"{rtype}: {v.get('values')}")
        if v.get("error"):
            lines.append(f"  error: {v.get('error')}")
    lines.append("")
    lines.append("--- HTTP/HTTPS Analysis ---")
    h = scan.get("http") or {}
    lines.append(f"HTTP status: {h.get('http_status')}")
    lines.append(f"HTTPS status: {h.get('https_status')}")
    lines.append(f"Final URL: {h.get('final_url')}")
    lines.append(f"Redirect chain: {h.get('redirect_chain')}")
    lines.append(f"Content type: {h.get('content_type')}")
    lines.append(f"Response time ms: {h.get('response_time_ms')}")
    lines.append(f"Server header: {h.get('server_header')}")
    lines.append("")
    lines.append("--- IP & Hosting Information ---")
    ipi = scan.get("ip_intel") or {}
    lines.append(f"Country: {ipi.get('country')}")
    lines.append(f"ISP: {ipi.get('isp')}")
    lines.append(f"Org: {ipi.get('org')}")
    lines.append(f"ASN: {ipi.get('asn')}")
    lines.append(f"Hosting: {ipi.get('hosting')}")
    lines.append(f"Reverse DNS: {ipi.get('reverse_dns')}")
    rdap = ipi.get("rdap") or {}
    lines.append(f"RDAP name: {rdap.get('name')}")
    lines.append(f"RDAP org: {rdap.get('org_name')}")
    lines.append("")
    lines.append("--- Server Information ---")
    st = scan.get("server_tech") or {}
    lines.append(f"Technologies: {st.get('technologies')}")
    cdn = scan.get("cdn") or {}
    lines.append(f"CDN: {cdn.get('provider')} ({cdn.get('classification')})")
    lines.append(f"OS indicator: {scan.get('os_indicator')}")
    lines.append("")
    lines.append("--- Errors ---")
    for e in (scan.get("errors") or []) + (h.get("errors") or []):
        lines.append(f"- {e}")
    return "\n".join(lines)
