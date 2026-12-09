"""URL and hostname extraction from fetched content.

Provides a proper parser-based extractor (no fragile grep). Returns
normalized absolute URLs, relative links, unique hostnames, subdomains,
resource hosts and redirect destinations.
"""
import re
from urllib.parse import urljoin, urlparse, urlunparse
from html.parser import HTMLParser


class _LinkExtractor(HTMLParser):
    def __init__(self, base_url):
        super().__init__()
        self.base_url = base_url
        self.links = []

    def handle_starttag(self, tag, attrs):
        for name, value in attrs:
            if name in ("href", "src", "action", "data-src", "poster"):
                if value:
                    self.links.append((tag, value))


def _normalize_url(url):
    try:
        p = urlparse(url)
        if not p.scheme:
            return None
        # strip fragment
        p = p._replace(fragment="")
        return urlunparse(p)
    except Exception:
        return url


def extract_urls(text, base_url=None):
    """Extract URLs from text/HTML.

    Returns dict with keys:
      absolute_http, absolute_https, relative, all_urls, hostnames,
      subdomains, resource_hosts, unique_hosts.
    """
    result = {
        "absolute_http": [],
        "absolute_https": [],
        "relative": [],
        "all_urls": [],
        "hostnames": [],
        "subdomains": [],
        "resource_hosts": [],
        "unique_hosts": [],
    }
    if not text:
        return result
    base_host = None
    if base_url:
        try:
            base_host = urlparse(base_url).hostname
        except Exception:
            base_host = None

    found = set()
    # HTML parser
    try:
        parser = _LinkExtractor(base_url or "")
        parser.feed(text)
        for tag, val in parser.links:
            val = val.strip()
            if val.startswith("http://"):
                result["absolute_http"].append(val)
                found.add(val)
            elif val.startswith("https://"):
                result["absolute_https"].append(val)
                found.add(val)
            elif val.startswith("//"):
                # protocol-relative
                if base_url:
                    scheme = urlparse(base_url).scheme or "https"
                    full = scheme + ":" + val
                    if scheme == "https":
                        result["absolute_https"].append(full)
                    else:
                        result["absolute_http"].append(full)
                    found.add(full)
            elif val and not val.startswith(("mailto:", "javascript:", "#", "tel:")):
                result["relative"].append(val)
                if base_url:
                    full = urljoin(base_url, val)
                    found.add(full)
                    if full.startswith("https://"):
                        result["absolute_https"].append(full)
                    elif full.startswith("http://"):
                        result["absolute_http"].append(full)
    except Exception:
        pass

    # regex fallback for absolute URLs
    for m in re.finditer(r"https?://[^\s\"'<>]+", text):
        u = m.group(0).rstrip(".,;)")
        found.add(u)
        if u.startswith("https://"):
            if u not in result["absolute_https"]:
                result["absolute_https"].append(u)
        else:
            if u not in result["absolute_http"]:
                result["absolute_http"].append(u)

    # dedupe preserving order
    def _dedup(lst):
        seen = set()
        out = []
        for x in lst:
            if x not in seen:
                seen.add(x)
                out.append(x)
        return out

    result["absolute_http"] = _dedup(result["absolute_http"])
    result["absolute_https"] = _dedup(result["absolute_https"])
    result["relative"] = _dedup(result["relative"])
    result["all_urls"] = _dedup(sorted(found))

    hosts = []
    for u in found:
        try:
            h = urlparse(u).hostname
            if h:
                hosts.append(h)
        except Exception:
            pass
    result["hostnames"] = _dedup(hosts)
    result["unique_hosts"] = sorted(set(hosts))

    # subdomains vs base
    if base_host:
        subs = []
        for h in hosts:
            if h != base_host and (h.endswith("." + base_host) or base_host in h):
                subs.append(h)
        result["subdomains"] = _dedup(subs)

    # resource hosts: hosts differing from base
    res_hosts = [h for h in hosts if h != base_host]
    result["resource_hosts"] = _dedup(res_hosts)

    return result


def extract_hostnames_from_text(text):
    """Extract bare hostnames (no scheme) from text."""
    if not text:
        return []
    pattern = re.compile(r"\b([a-zA-Z0-9][a-zA-Z0-9\-\.]*\.[a-zA-Z]{2,})\b")
    seen = set()
    out = []
    for m in pattern.finditer(text):
        h = m.group(1)
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out
