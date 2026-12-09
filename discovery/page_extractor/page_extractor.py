"""Page URL/hostname extraction engine."""
import httpx
import re
from urllib.parse import urlparse, urljoin
from config.settings import Config


async def fetch_page(url):
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT, follow_redirects=True, max_redirects=Config.MAX_REDIRECTS, verify=False) as c:
            r = await c.get(url)
            return r.status_code, str(r.url), r.text, dict(r.headers)
    except Exception as e:
        return None, url, "", {"error": str(e)}


def extract_hosts_from_text(text, base_url):
    hosts = set()
    urls = set()
    # regex for urls
    url_pattern = re.compile(r'https?://[^\s"\'<>]+', re.IGNORECASE)
    for m in url_pattern.findall(text):
        urls.add(m.rstrip(".,;:"))
    # href/src attributes
    attr_pattern = re.compile(r'(?:href|src|action)\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
    for m in attr_pattern.findall(text):
        if m.startswith("http"):
            urls.add(m)
        else:
            try:
                urls.add(urljoin(base_url, m))
            except Exception:
                pass
    for u in urls:
        try:
            p = urlparse(u)
            if p.hostname:
                hosts.add(p.hostname.lower())
        except Exception:
            pass
    return hosts, urls


async def extract_from_page(url):
    status, final_url, text, headers = await fetch_page(url)
    if not text:
        return {"url": url, "status": status, "hosts": [], "urls": []}
    hosts, urls = extract_hosts_from_text(text, final_url or url)
    return {"url": url, "final_url": final_url, "status": status, "hosts": sorted(hosts), "urls": sorted(urls)[:200]}
