"""One evidence record for every HTTP engine.

curl, ProjectDiscovery httpx and the embedded async engine all describe a
request in the same shape, so a report can show which engine produced which
fact and where two engines disagree.  A record never invents a value: a field
that was not measured stays ``None``.

``status`` is the HTTP status of the final response.  ``reason`` explains why
there is no status (``blocked_destination``, ``connect_failed``, ``timeout``,
``engine_unavailable`` ...).  A missing response is never recorded as a
negative HTTP result.
"""
from __future__ import annotations

import hashlib
import re
import time

ENGINE_CURL = "curl"
ENGINE_PD_HTTPX = "pd-httpx"
ENGINE_HTTPIE = "httpie"
ENGINE_WGET2 = "wget2"
ENGINE_REQWEST = "reqwest"
ENGINE_OHA = "oha"
ENGINE_ASYNC = "async"

PROFILE_DETAIL = "detail"
PROFILE_BATCH = "batch"
PROFILE_API = "api"
PROFILE_RESOURCE = "resource"
PROFILE_PERFORMANCE = "performance"
PROFILE_EMBEDDED = "embedded"

# One client identity for every engine, so a status difference is a real
# difference and not a user-agent choice.
USER_AGENT = "Mozilla/5.0 (compatible; DEIZZEN-HOSTINTEL/1.0)"

REASON_ENGINE_UNAVAILABLE = "engine_unavailable"
REASON_BLOCKED = "blocked_destination"
REASON_TIMEOUT = "timeout"
REASON_CONNECT = "connect_failed"

# Response headers worth keeping.  Cookies, authorization and anything that can
# carry a credential are never stored.
SAFE_HEADERS = frozenset({
    "content-type", "content-length", "server", "location", "cache-control",
    "expires", "age", "etag", "last-modified", "vary", "pragma", "via",
    "x-cache", "x-cache-hits", "cf-cache-status", "x-served-by", "x-powered-by",
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "referrer-policy", "permissions-policy",
    "x-robots-tag", "alt-svc", "access-control-allow-origin",
})

MAX_HEADER_VALUE = 400

_SECRET_QUERY = re.compile(
    r"(?i)(token|access_token|api[_-]?key|apikey|key|password|passwd|secret|"
    r"signature|sig|auth|session|code)=([^&#\s]+)"
)


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sanitize_url(value):
    """Sanitise a URL, including one that only parses partially."""
    text = str(value or "")
    if not text:
        return None
    try:
        from intelligence.redirect_intel.redirect_intel import sanitize_url as clean
        cleaned = clean(text)
        if cleaned:
            return cleaned
    except Exception:
        pass
    return _SECRET_QUERY.sub(r"\1=REDACTED", text)


def sanitize_text(value):
    """Redact sensitive query values inside arbitrary engine output."""
    text = str(value or "")
    return _SECRET_QUERY.sub(r"\1=REDACTED", text)


def safe_headers(headers):
    """Keep non-sensitive headers, with redirect targets sanitised."""
    output = {}
    items = headers.items() if isinstance(headers, dict) else (headers or [])
    for key, value in items:
        name = str(key).lower().strip()
        if name not in SAFE_HEADERS:
            continue
        text = str(value)[:MAX_HEADER_VALUE]
        if name == "location" and text.lower().startswith(("http://", "https://")):
            # Only an absolute redirect target can be sanitised as a URL; a
            # relative Location such as ``/final`` must stay usable.
            output[name] = sanitize_url(text)
        else:
            output[name] = sanitize_text(text)
    return output


def body_title(text):
    """The page title when the body really is HTML."""
    if not text:
        return None
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    match = re.search(r"<title[^>]*>(.*?)</title>", str(text), re.I | re.S)
    if not match:
        return None
    return re.sub(r"\s+", " ", match.group(1)).strip()[:160] or None


def body_digest(content):
    if content is None:
        return None
    data = content.encode("utf-8", "replace") if isinstance(content, str) else content
    return hashlib.sha256(data).hexdigest()


class ProbeResult:
    """The measured outcome of one HTTP request, from one engine."""

    __slots__ = (
        "engine", "engine_version", "profile", "target", "url", "final_url",
        "status", "reason", "headers", "content_type", "body_bytes",
        "body_sample", "body_sha256", "title", "ip", "http_version",
        "timings", "redirects", "tls", "requested_urls", "truncated", "error",
        "observed_at", "engine_command", "extra",
    )

    def __init__(self, engine, target, url, profile=PROFILE_DETAIL, extra=None,
                 **kwargs):
        self.engine = engine
        self.target = target
        self.url = url
        self.profile = profile
        self.engine_version = kwargs.pop("engine_version", None)
        self.final_url = kwargs.pop("final_url", None) or url
        self.status = kwargs.pop("status", None)
        self.reason = kwargs.pop("reason", None)
        self.headers = kwargs.pop("headers", None) or {}
        self.content_type = kwargs.pop("content_type", None)
        self.body_bytes = kwargs.pop("body_bytes", None)
        self.body_sample = kwargs.pop("body_sample", None)
        self.body_sha256 = kwargs.pop("body_sha256", None)
        self.title = kwargs.pop("title", None)
        self.ip = kwargs.pop("ip", None)
        self.http_version = kwargs.pop("http_version", None)
        self.timings = kwargs.pop("timings", None) or {}
        self.redirects = kwargs.pop("redirects", None) or []
        self.tls = kwargs.pop("tls", None) or {}
        self.requested_urls = kwargs.pop("requested_urls", None) or [url]
        self.truncated = bool(kwargs.pop("truncated", False))
        self.error = kwargs.pop("error", None)
        self.observed_at = kwargs.pop("observed_at", None) or now_iso()
        self.engine_command = kwargs.pop("engine_command", None)
        # ``extra`` is explicit: a nested dict passed as a keyword used to be
        # buried one level deep, which hid provenance from every report.
        self.extra = dict(extra or {})

    @property
    def responded(self):
        return self.status is not None

    @property
    def reachable(self):
        """Any HTTP response (including 4xx/5xx) proves the service answered."""
        return self.status is not None

    def to_dict(self):
        data = {
            "engine": self.engine,
            "engine_version": self.engine_version,
            "profile": self.profile,
            "target": self.target,
            "url": sanitize_url(self.url),
            "final_url": sanitize_url(self.final_url),
            "status": self.status,
            "reason": self.reason,
            "headers": dict(self.headers),
            "content_type": self.content_type,
            "body_bytes": self.body_bytes,
            "body_sha256": self.body_sha256,
            "title": self.title,
            "ip": self.ip,
            "http_version": self.http_version,
            "timings": dict(self.timings),
            "redirects": [
                {
                    "url": sanitize_url(hop.get("url")),
                    "status": hop.get("status"),
                    "location": sanitize_url(hop.get("location")),
                }
                for hop in self.redirects if isinstance(hop, dict)
            ],
            "tls": dict(self.tls),
            "requested_urls": [sanitize_url(item) for item in self.requested_urls],
            "truncated": self.truncated,
            "error": sanitize_text(self.error)[:300] if self.error else None,
            "observed_at": self.observed_at,
            "engine_command": self.engine_command,
        }
        data.update(self.extra)
        return data


def unavailable(engine, target, url=None, reason=REASON_ENGINE_UNAVAILABLE, detail=None,
                profile=PROFILE_DETAIL, engine_version=None):
    """An honest record for an engine that could not run.

    It is not a failed HTTP probe: ``status`` stays ``None`` and the reason
    says the engine was unavailable, so classification is never affected.
    """
    return ProbeResult(
        engine, target, url or target, profile=profile,
        engine_version=engine_version, reason=reason, error=detail,
    )


def url_identity(value):
    """A comparable URL: sanitised, lowercase host, empty path as ``/``."""
    cleaned = sanitize_url(value)
    if not cleaned:
        return None
    try:
        from urllib.parse import urlsplit, urlunsplit
        parts = urlsplit(cleaned)
    except ValueError:
        return cleaned
    if not parts.scheme or not parts.netloc:
        return cleaned
    return urlunsplit((
        parts.scheme.lower(), parts.netloc.lower(), parts.path or "/",
        parts.query, "",
    ))


def compare(first, second):
    """Differences between two engine records for the same target.

    Only measured facts are compared.  A missing status in one record is a
    real disagreement only when the other engine did get a response; it is
    reported as such rather than silently resolved.
    """
    if not isinstance(first, ProbeResult) or not isinstance(second, ProbeResult):
        return []
    findings = []
    a_ok, b_ok = first.reachable, second.reachable
    if a_ok != b_ok:
        findings.append({
            "kind": "reachability",
            "detail": "%s %s; %s %s" % (
                first.engine,
                "answered HTTP %s" % first.status if a_ok else "no response (%s)" % (first.reason or "unknown"),
                second.engine,
                "answered HTTP %s" % second.status if b_ok else "no response (%s)" % (second.reason or "unknown"),
            ),
        })
    elif a_ok and b_ok and first.status != second.status:
        findings.append({
            "kind": "status",
            "detail": "%s reported HTTP %s, %s reported HTTP %s" % (
                first.engine, first.status, second.engine, second.status,
            ),
        })
    if first.ip and second.ip and first.ip != second.ip:
        findings.append({
            "kind": "address",
            "detail": "%s connected to %s, %s connected to %s" % (
                first.engine, first.ip, second.engine, second.ip,
            ),
        })
    first_url = url_identity(first.final_url)
    second_url = url_identity(second.final_url)
    if first_url and second_url and first_url != second_url:
        findings.append({
            "kind": "destination",
            "detail": "%s ended at %s, %s ended at %s" % (
                first.engine, first_url, second.engine, second_url,
            ),
        })
    return findings


def engine_summary(records):
    """Counts, versions and disagreements for a set of engine records."""
    records = [item for item in records or [] if isinstance(item, ProbeResult)]
    by_engine = {}
    for item in records:
        row = by_engine.setdefault(item.engine, {
            "engine": item.engine,
            "version": item.engine_version,
            "requests": 0,
            "responded": 0,
            "failed": 0,
            "bytes": 0,
            "duration_ms": 0,
        })
        row["requests"] += 1
        row["version"] = row["version"] or item.engine_version
        if item.reachable:
            row["responded"] += 1
        else:
            row["failed"] += 1
        row["bytes"] += int(item.body_bytes or 0)
        row["duration_ms"] += int((item.timings or {}).get("total_ms") or 0)
    engines = sorted(by_engine.values(), key=lambda item: item["engine"])
    return {
        "engines": engines,
        "requests": len(records),
        "responded": sum(1 for item in records if item.reachable),
        "failed": sum(1 for item in records if not item.reachable),
        "bytes": sum(int(item.body_bytes or 0) for item in records),
        "duration_ms": sum(
            int((item.timings or {}).get("total_ms") or 0) for item in records
        ),
        "disagreements": [
            finding
            for item in records for finding in (item.extra or {}).get("disagreements") or []
        ],
    }
