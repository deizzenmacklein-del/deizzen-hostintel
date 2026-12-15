"""Redirect intelligence built from real HTTP hop evidence.

The pinned transport records one trace entry per response it reads.  This
module turns that trace into the fields a report shows:

    original URL, first status, destination, hop count, intermediate hosts,
    final URL, final status and a completion state.

A redirect is never inferred from a status code alone, and a failed check is
never reported as "no redirect".  User-facing URLs are sanitised: userinfo
and sensitive query values are removed, while the raw evidence stays in the
scan result for reproducibility.
"""
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit, urlunsplit

REDIRECT_CODES = (301, 302, 303, 307, 308)

# Completion states, kept as words so a report never invents a result.
COMPLETE = "COMPLETE"
NONE = "NONE"
LOOP = "LOOP"
LIMIT = "LIMIT REACHED"
FAILED = "FAILED"
NO_DESTINATION = "NO DESTINATION"
NOT_TESTED = "NOT TESTED"

_SENSITIVE_KEYS = (
    "token", "secret", "password", "passwd", "auth", "session", "signature",
    "sig", "apikey", "api_key", "access_key", "key", "credential", "code",
)


def _sensitive(key):
    name = str(key or "").strip().lower()
    return any(word in name for word in _SENSITIVE_KEYS)


def _host_part(parts):
    try:
        host = parts.hostname or ""
    except ValueError:
        host = ""
    try:
        port = parts.port
    except ValueError:
        # An unparseable port must not make us fall back to the raw URL.
        port = None
    if not host:
        return ""
    if ":" in host:  # IPv6 literal
        host = "[%s]" % host
    if port:
        host = "%s:%s" % (host, port)
    return host


def _redacted_query(query):
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    return urlencode([
        (key, "redacted" if _sensitive(key) else value) for key, value in pairs
    ], doseq=True)


def sanitize_url(url):
    """A copyable URL with userinfo and sensitive query values removed.

    A malformed URL never falls back to its raw text: that text may still
    carry credentials or secret query values.
    """
    if not url:
        return None
    try:
        parts = urlsplit(str(url))
    except ValueError:
        return "invalid URL"
    query = _redacted_query(parts.query)
    netloc = _host_part(parts)
    return urlunsplit((parts.scheme, netloc, parts.path, query, ""))


def _absolute(base, location):
    if not location:
        return None
    if not base:
        return location
    try:
        return urljoin(base, location)
    except ValueError:
        return location


def _hops(trace):
    hops = []
    for item in trace or ():
        if not isinstance(item, dict):
            continue
        url = item.get("url")
        location = item.get("location")
        destination = _absolute(url, location)
        hops.append({
            "url": sanitize_url(url),
            "status": item.get("status"),
            "location": sanitize_url(destination),
            "connect_ms": item.get("connect_ms"),
            "elapsed_ms": item.get("elapsed_ms"),
            "raw_url": url,
            "raw_location": destination,
        })
    return hops


def _completion(hops, redirects, final_status, error):
    if error == "redirect_loop":
        return LOOP
    if error == "too_many_redirects":
        return LIMIT
    if error:
        return FAILED
    if redirects and not redirects[-1].get("location"):
        return NO_DESTINATION
    if redirects:
        return COMPLETE if final_status is not None else FAILED
    if final_status is not None:
        return NONE
    return NOT_TESTED


def count_redirects(hops):
    """Redirect responses in a hop trace; the final response is not one."""
    return sum(
        1 for hop in hops or ()
        if isinstance(hop, dict) and hop.get("status") in REDIRECT_CODES
    )


def build_redirect_intel(original_url, trace=None, final_status=None,
                         final_url=None, error=None):
    """Turn a pinned-transport hop trace into redirect evidence."""
    hops = _hops(trace)
    redirects = [hop for hop in hops if hop.get("status") in REDIRECT_CODES]
    completion = _completion(hops, redirects, final_status, error)
    destination = redirects[0].get("location") if redirects else None
    intermediate = [
        hop.get("location") for hop in redirects[:-1] if hop.get("location")
    ]
    return {
        "original_url": sanitize_url(original_url),
        "status": redirects[0].get("status") if redirects else final_status,
        "destination": destination,
        "redirects": len(redirects),
        "intermediate": intermediate,
        "final_url": sanitize_url(final_url) if final_url else destination,
        "final_status": final_status,
        "completion": completion,
        "redirected": bool(redirects),
        "error": error,
        "hops": hops,
        "evidence": [
            {
                "url": hop.get("raw_url"),
                "status": hop.get("status"),
                "location": hop.get("raw_location"),
            }
            for hop in hops
        ],
    }


def primary_redirect(http_intel, https_intel):
    """Pick the chain the report presents: HTTPS first, then HTTP.

    An HTTPS redirect is the user-facing canonical behaviour.  When only the
    HTTP endpoint redirects (for example HTTP to HTTPS), that chain is shown.
    """
    for intel in (https_intel, http_intel):
        if intel and intel.get("redirected"):
            return intel
    return https_intel or http_intel or {}
