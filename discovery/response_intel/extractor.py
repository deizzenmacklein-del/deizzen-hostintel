"""Structured URL and hostname extraction from real response content.

The extractor is deliberately passive: it reads HTML, JavaScript, CSS, JSON,
XML and plain text, and returns references with their provenance.  It never
executes scripts, follows a discovered URL, or turns a reference into a
verified host.  Sensitive query values are redacted in the stored evidence
while the hostname and path remain useful.
"""
from __future__ import annotations

import json
import re
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit

from intelligence.redirect_intel.redirect_intel import sanitize_url

URL_RE = re.compile(r"""(?:(?:https?|wss?)://|//)[^\s"'<>\\]+""", re.IGNORECASE)
HOST_RE = re.compile(
    r"(?<![\w@.-])"
    r"((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
    r"(?:[a-z]{2,24}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?))"
    r"(?![\w.-])",
    re.IGNORECASE,
)
QUOTED_RE = re.compile(r"""["']([^"']{3,400})["']""")
CSS_URL_RE = re.compile(r"""url\(\s*["']?([^"')]+)["']?\s*\)""", re.IGNORECASE)
CSS_IMPORT_RE = re.compile(r"""@import\s+(?:url\()?["']([^"']+)["']""", re.IGNORECASE)

URL_ATTRIBUTES = (
    "href", "src", "action", "poster", "data-src", "data-url", "data-href",
    "data-endpoint", "formaction", "cite", "longdesc", "manifest",
)


def _looks_reference(value):
    """True for a value that is actually a URL or path, not arbitrary text."""
    text = str(value or "").strip()
    if not text or len(text) > 2048:
        return False
    if text.startswith(("http://", "https://", "ws://", "wss://", "//", "/", "./", "../", "?")):
        return True
    return is_hostname(text.split("/")[0])
URL_KEYS = {
    "url", "uri", "href", "src", "link", "endpoint", "api", "base", "base_url",
    "baseurl", "host", "hostname", "domain", "origin", "redirect", "redirect_uri",
    "callback", "webhook", "socket", "websocket", "ws", "wss", "canonical",
    "action", "form", "form_action", "resource", "asset", "image", "icon",
    "logo", "manifest", "sitemap", "service", "server", "gateway", "portal",
    "provider", "cdn", "static", "login", "auth", "register", "prices",
    "hosts", "hostnames", "domains", "related_hosts", "related_domains",
}
FILE_SUFFIXES = {
    "js", "mjs", "css", "map", "json", "xml", "html", "htm", "txt", "php",
    "png", "jpg", "jpeg", "gif", "svg", "webp", "ico", "woff", "woff2", "ttf",
    "eot", "pdf", "zip", "gz", "tar", "mp4", "mp3", "webm", "wasm", "min",
}
SKIP_SCHEMES = ("javascript:", "data:", "mailto:", "tel:", "blob:", "about:")


def normalise_host(value):
    """Return a lower-case hostname without scheme, path, port or trailing dot."""
    text = str(value or "").strip().strip("\"'<>()[]")
    if not text:
        return ""
    if "://" in text:
        try:
            text = urlsplit(text).hostname or ""
        except Exception:
            return ""
    else:
        text = text.split("/")[0].split("?")[0].split("#")[0]
        text = text.split(":")[0]
    return text.strip().strip(".").lower()


def is_hostname(value):
    """A conservative hostname check used only for extracted references."""
    host = normalise_host(value)
    if not host or "." not in host or "*" in host or len(host) > 253:
        return False
    labels = host.split(".")
    if any(not label for label in labels):
        return False
    for label in labels:
        if len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[a-z0-9_-]+", label):
            return False
    if labels[-1] in FILE_SUFFIXES:
        return False
    if len(labels[-1]) < 2:
        return False
    return True


def _is_ip(value):
    import ipaddress
    try:
        ipaddress.ip_address(str(value).strip("[]"))
        return True
    except ValueError:
        return False


def _clean_url(value, base_url=None):
    text = str(value or "").strip().strip("\"'<>")
    text = text.rstrip(".,;:!?)]}")
    if not text or text.lower().startswith(SKIP_SCHEMES):
        return None
    if text.startswith("//"):
        scheme = "https"
        if base_url:
            try:
                scheme = urlsplit(base_url).scheme or "https"
            except Exception:
                scheme = "https"
        text = scheme + ":" + text
    elif text.startswith("/"):
        if not base_url:
            return None
        try:
            text = urljoin(base_url, text)
        except Exception:
            return None
    elif "://" not in text:
        # A bare hostname reference becomes an HTTPS URL for analysis, but it
        # is never fetched automatically.  A relative resource such as
        # ``prices.json`` is resolved against the document URL instead.
        candidate = text.split("/")[0].split(":")[0]
        if is_hostname(candidate):
            text = "https://" + text
        elif base_url:
            try:
                text = urljoin(base_url, text)
            except Exception:
                return None
        else:
            return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme not in ("http", "https", "ws", "wss"):
        return None
    if not parts.hostname:
        return None
    return text


def _reference(value, base_url, source_url, location, kind, content_type):
    """Build one provenance record for a URL or bare hostname."""
    if not value:
        return None
    url = _clean_url(value, base_url)
    host = ""
    if url:
        try:
            host = (urlsplit(url).hostname or "").lower().rstrip(".")
        except ValueError:
            host = ""
    if not host:
        host = normalise_host(value)
    if not is_hostname(host) and not _is_ip(host):
        return None
    if _is_ip(host):
        # IP literals are evidence of a relationship, not a subdomain name.
        return {
            "host": host,
            "url": sanitize_url(url) if url else None,
            "source_url": sanitize_url(source_url) if source_url else None,
            "location": str(location or "")[:120],
            "kind": "ip",
            "content_type": content_type,
            "value": sanitize_url(url) if url else host,
        }
    return {
        "host": host,
        "url": sanitize_url(url) if url else None,
        "source_url": sanitize_url(source_url) if source_url else None,
        "location": str(location or "")[:120],
        "kind": kind,
        "content_type": content_type,
        "value": sanitize_url(url) if url else host,
    }


class _HTMLExtractor(HTMLParser):
    def __init__(self, base_url, source_url):
        super().__init__(convert_charrefs=True)
        self.base_url = base_url
        self.source_url = source_url
        self.references = []
        self.title = ""
        self._in_title = False

    def _add(self, value, tag, attr):
        record = _reference(
            value, self.base_url, self.source_url,
            f"{tag}[{attr}]", "url", "html",
        )
        if record:
            self.references.append(record)

    def handle_starttag(self, tag, attrs):
        values = dict(attrs)
        for name, value in attrs:
            if not value:
                continue
            if name in URL_ATTRIBUTES:
                self._add(value, tag, name)
            elif name.startswith("data-") and _looks_reference(value):
                self._add(value, tag, name)
            elif tag == "meta" and name in ("content", "itemprop") and _looks_reference(value):
                self._add(value, tag, name)
        if tag == "link" and str(values.get("rel") or "").lower() in (
            "canonical", "alternate", "manifest", "icon", "preconnect", "dns-prefetch",
        ):
            self._add(values.get("href"), tag, "href")
        if tag == "title":
            self._in_title = True

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data


def _json_walk(value, path, base_url, source_url, out, depth=0, key_hint=None):
    if depth > 12:
        return
    if isinstance(value, dict):
        for key, item in value.items():
            child = path + "[%s]" % json.dumps(str(key))
            if isinstance(item, str):
                _json_string(key, item, child, base_url, source_url, out)
            else:
                _json_walk(item, child, base_url, source_url, out, depth + 1, key)
    elif isinstance(value, list):
        for index, item in enumerate(value[:200]):
            child = path + "[%d]" % index
            if isinstance(item, str):
                _json_string(key_hint, item, child, base_url, source_url, out)
            else:
                _json_walk(item, child, base_url, source_url, out, depth + 1, key_hint)


def _json_string(key, value, path, base_url, source_url, out):
    text = str(value or "").strip()
    if not text or len(text) > 2048:
        return
    key = str(key or "").lower()
    location = "$" + path
    for match in URL_RE.findall(text):
        record = _reference(match, base_url, source_url, location, "url", "json")
        if record:
            out.append(record)
    if key in URL_KEYS or text.startswith(("http://", "https://", "ws://", "wss://")):
        if is_hostname(text.split("/")[0]) or _is_ip(text.split("/")[0]) or "://" in text:
            record = _reference(text, base_url, source_url, location, "hostname", "json")
            if record:
                out.append(record)
    # A value such as "api.example.com/v1" inside a URL-ish key is useful.
    if key in URL_KEYS and "/" in text:
        head = text.split("/")[0]
        if is_hostname(head):
            record = _reference(head, base_url, source_url, location, "hostname", "json")
            if record:
                out.append(record)


def _quote_hosts(text, base_url, source_url, location, content_type, out):
    for match in QUOTED_RE.finditer(text):
        value = match.group(1).strip()
        if not value or len(value) > 300:
            continue
        if "://" in value or value.startswith("//"):
            record = _reference(value, base_url, source_url, location, "url", content_type)
        elif is_hostname(value):
            record = _reference(value, base_url, source_url, location, "hostname", content_type)
        else:
            continue
        if record:
            out.append(record)


def _kind_hint(content_type, source_url, text):
    ctype = str(content_type or "").lower()
    url = str(source_url or "").lower()
    stripped = str(text or "").lstrip()
    if "json" in ctype or url.endswith(".json") or stripped.startswith(("{", "[")):
        return "json"
    if (
        "html" in ctype or url.endswith((".html", ".htm"))
        or stripped.lower().startswith(("<!doctype", "<html", "<head", "<body", "<a ", "<div", "<meta", "<script", "<link"))
        or (stripped.startswith("<") and ">" in stripped[:200])
    ):
        return "html"
    if "css" in ctype or url.endswith(".css"):
        return "css"
    if "xml" in ctype or url.endswith((".xml", ".svg")):
        return "xml"
    if "javascript" in ctype or url.endswith((".js", ".mjs")):
        return "javascript"
    return "text"


def extract_references(text, base_url=None, content_type=None, source_url=None,
                       max_refs=300):
    """Extract URL and hostname references with source and location.

    ``base_url`` resolves relative links.  ``source_url`` is the resource that
    contained the reference; it is stored in sanitized form so a report can
    point back to the exact evidence without leaking query secrets.
    """
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="replace")
    text = str(text or "")
    if not text:
        return []
    base_url = base_url or source_url
    source_url = source_url or base_url
    kind = _kind_hint(content_type, source_url, text)
    references = []

    if kind == "json":
        try:
            parsed = json.loads(text)
        except (ValueError, TypeError):
            parsed = None
        if parsed is not None:
            _json_walk(parsed, "", base_url, source_url, references)
        else:
            for match in URL_RE.findall(text):
                record = _reference(match, base_url, source_url, "json:regex", "url", "json")
                if record:
                    references.append(record)
    elif kind == "html":
        parser = _HTMLExtractor(base_url, source_url)
        try:
            parser.feed(text)
            parser.close()
        except Exception:
            pass
        references.extend(parser.references)
        if parser.title:
            references.append({
                "host": "",
                "url": None,
                "source_url": sanitize_url(source_url) if source_url else None,
                "location": "title",
                "kind": "title",
                "content_type": "html",
                "value": parser.title[:200],
            })
        for match in URL_RE.findall(text):
            record = _reference(match, base_url, source_url, "html:text", "url", "html")
            if record:
                references.append(record)
        _quote_hosts(text, base_url, source_url, "html:script", "html", references)
    elif kind == "css":
        for match in CSS_URL_RE.findall(text):
            record = _reference(match, base_url, source_url, "css:url", "url", "css")
            if record:
                references.append(record)
        for match in CSS_IMPORT_RE.findall(text):
            record = _reference(match, base_url, source_url, "css:import", "url", "css")
            if record:
                references.append(record)
        for match in URL_RE.findall(text):
            record = _reference(match, base_url, source_url, "css:text", "url", "css")
            if record:
                references.append(record)
    elif kind in ("xml", "text", "javascript"):
        for match in URL_RE.findall(text):
            record = _reference(match, base_url, source_url, kind + ":url", "url", kind)
            if record:
                references.append(record)
        _quote_hosts(text, base_url, source_url, kind + ":text", kind, references)
        # Plain JSON-like and configuration text often carries a hostname
        # without a scheme.  Only accept a conservative hostname shape.
        for match in HOST_RE.findall(text):
            if is_hostname(match):
                record = _reference(match, base_url, source_url, kind + ":hostname", "hostname", kind)
                if record:
                    references.append(record)

    # Deduplicate while keeping the first provenance and preserving order.
    seen = set()
    unique = []
    for item in references:
        if not item or not item.get("host"):
            # Keep title evidence for display, but not as a candidate.
            if item and item.get("kind") == "title":
                unique.append(item)
            continue
        key = (
            item.get("host"), item.get("url"), item.get("source_url"),
            item.get("location"), item.get("kind"),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
        if len(unique) >= max_refs:
            break
    return unique


def hosts_from_san(san):
    """Hostnames present in a certificate SAN value, without wildcard entries."""
    values = []
    if isinstance(san, (list, tuple, set)):
        values = [str(item) for item in san]
    else:
        values = re.split(r"[,;\s]+", str(san or ""))
    hosts = []
    for value in values:
        host = normalise_host(value)
        if not host or "*" in host or not is_hostname(host):
            continue
        if host not in hosts:
            hosts.append(host)
    return hosts


def hosts_from_references(references):
    """Unique hostnames from a reference list, preserving first occurrence."""
    hosts = []
    for item in references or []:
        host = normalise_host(item.get("host"))
        if host and host not in hosts:
            hosts.append(host)
    return hosts
