"""Captive portal and connectivity-check intelligence.

A portal can return HTTP 200 for a destination that never answered.  This
module compares the requested URL, the real redirect hops, the expected status
and the response content before calling a host verified.  Detection is
evidence-based and keeps the original and portal destinations separate.
"""
from urllib.parse import urlsplit

from discovery.response_intel import namespace

PORTAL_PATH_WORDS = (
    "login", "signin", "sign-in", "captive", "portal", "hotspot", "wifi",
    "connect", "auth", "redirect", "dst", "continue",
)


def _host(value):
    try:
        return (urlsplit(str(value or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _portal_text(text):
    lowered = str(text or "").lower()
    return any(word in lowered for word in PORTAL_PATH_WORDS)


def examine_resource(resource):
    """Return portal evidence for one fetched resource.

    The result distinguishes a real destination response from a portal page:
    a cross-host redirect to a login-style destination, a custom/private
    destination, an unexpected 200 where 204 was expected, or a page with
    login/captive content.
    """
    original_url = resource.get("url") or ""
    final_url = resource.get("final_url") or original_url
    original_host = _host(original_url)
    final_host = _host(final_url)
    status = resource.get("status")
    expected = resource.get("expected_status")
    body = resource.get("text_sample") or ""
    title = resource.get("title") or ""
    indicators = []

    if final_host and original_host and final_host != original_host:
        indicators.append("redirected to a different host")
    if final_host and namespace.is_custom_namespace(final_host):
        indicators.append("final destination is a custom or local namespace")
    if final_host and namespace.is_private_address(final_host):
        indicators.append("final destination is a private address")
    if expected == 204 and status is not None and int(status) != 204:
        indicators.append("expected HTTP %s, received %s" % (expected, status))
    if expected == 204 and status == 200:
        indicators.append("connectivity check returned 200 instead of 204")
    if _portal_text(title + " " + body):
        indicators.append("response contains login or captive-portal wording")
    if namespace.portal_like_url(final_url) and final_host != original_host:
        indicators.append("final URL path is portal-like")

    strong = (
        (expected == 204 and status == 200)
        or (
            final_host and original_host and final_host != original_host
            and (
                namespace.is_custom_namespace(final_host)
                or namespace.is_private_address(final_host)
            )
        )
        or (
            final_host and original_host and final_host != original_host
            and any("portal" in item or "login" in item for item in indicators)
        )
        or (
            final_host and original_host and final_host != original_host
            and _portal_text(title + " " + body)
        )
    )
    return {
        "intercepted": bool(strong),
        "original_url": resource.get("url"),
        "final_url": resource.get("final_url"),
        "original_host": original_host,
        "final_host": final_host,
        "status": status,
        "expected_status": expected,
        "indicators": indicators,
        "confidence": 0.9 if strong else (0.35 if indicators else 0.0),
    }


def detect_captive_portal(domain, resources):
    """Pick the clearest portal observation from a resource set."""
    examinations = []
    tested = []
    for resource in resources or []:
        if not isinstance(resource, dict) or resource.get("status") is None:
            continue
        tested.append(resource)
        evidence = examine_resource(resource)
        if evidence["indicators"]:
            examinations.append(evidence)
    intercepted = [item for item in examinations if item["intercepted"]]
    chosen = (intercepted or examinations or tested or [None])[0]
    if isinstance(chosen, dict) and "indicators" not in chosen:
        # A completed check with no portal signal still has a real result.
        chosen = {
            "original_url": chosen.get("url"),
            "final_url": chosen.get("final_url"),
            "original_host": _host(chosen.get("url")),
            "final_host": _host(chosen.get("final_url")),
            "status": chosen.get("status"),
            "expected_status": chosen.get("expected_status"),
            "indicators": [],
            "confidence": 0.0,
        }
    embedded = []
    if chosen:
        for resource in resources or []:
            if not isinstance(resource, dict):
                continue
            refs = resource.get("references") or []
            if resource.get("final_url") == chosen.get("final_url") or resource is resources[0]:
                for ref in refs:
                    host = str((ref or {}).get("host") or "").lower()
                    if host and host not in embedded:
                        embedded.append(host)
    has_evidence = bool(tested)
    return {
        "intercepted": bool(intercepted),
        "status": (
            namespace.INTERCEPTED if intercepted
            else "NO INTERCEPTION SIGNAL" if has_evidence
            else "NOT TESTED"
        ),
        "original_url": (chosen or {}).get("original_url"),
        "final_url": (chosen or {}).get("final_url"),
        "original_host": (chosen or {}).get("original_host"),
        "portal_host": (chosen or {}).get("final_host") if intercepted else None,
        "status_code": (chosen or {}).get("status"),
        "expected_status": (chosen or {}).get("expected_status"),
        "indicators": (chosen or {}).get("indicators") or [],
        "confidence": (chosen or {}).get("confidence", 0.0),
        "embedded_hosts": embedded[:50],
        "vantage": "production VPS",
        "note": (
            "A portal response is not attributed to the original destination."
            if intercepted else
            "No portal interception was observed in the checked resources."
            if has_evidence else
            "No connectivity-check resource was fetched."
        ),
    }
