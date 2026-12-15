"""Hotspot provider intelligence for local ``.spot`` and ``.wifi`` names.

A ``.spot`` hostname is a hotspot namespace: public DNS usually cannot resolve
it, so the production VPS cannot verify it directly.  The useful public
investigation is the hotspot software provider behind that kind of deployment.
For WISPMAN namespaces the provider's public sites are checked directly and
their real HTTP evidence is recorded.

A provider domain answering is not proof that the submitted ``.spot`` name
belongs to that provider.  Correlation is only reported when a provider page
references the full target or a distinctive target label; a generic portal
word or bare namespace reference stays unconfirmed.
"""
from __future__ import annotations

import asyncio
import re
import time

from discovery.response_intel import namespace
from intelligence.redirect_intel.redirect_intel import sanitize_url

PROVIDER = "WISPMAN"
# Public provider sites investigated for every local hotspot target.
WISPMAN_DOMAINS = (
    "wispman.africa",
    "wispman.net",
    "wispman.co.ke",
)
HOTSPOT_SUFFIXES = (".spot", ".wifi")

HOTSPOT_SIGNALS = (
    "hotspot",
    "wi-fi",
    "wifi",
    "captive portal",
    "isp management",
    "hotspot management",
    "voucher",
    "mikrotik",
    "radius",
    "pppoe",
    "broadband",
    "isp billing",
    "network management",
)

NO_CORRELATION = "REACHABLE · NO DIRECT CORRELATION EVIDENCE"
REFERENCES_TARGET = "REFERENCES TARGET"
REFERENCES_NAMESPACE = "REFERENCES LOCAL NAMESPACE"
PLATFORM_SIGNAL = "HOTSPOT PLATFORM SIGNALS"
NO_RESPONSE = "NO RESPONSE"

# Labels that describe a portal function rather than a specific hotspot.  A
# provider page containing "login" or "portal" must not be read as a
# reference to ``login.example.spot``; only the full host, or a distinctive
# label, counts as target correlation.
GENERIC_LABELS = {
    "login", "signin", "sign-in", "portal", "hotspot", "wifi", "wi-fi",
    "connect", "gateway", "admin", "www", "api", "mail", "captive",
    "authenticate", "network", "internet", "guest", "user",
}


def is_hotspot_target(host):
    """True for a local hotspot namespace, not for a public domain."""
    value = namespace.normalise(host)
    return bool(value) and value.endswith(HOTSPOT_SUFFIXES)


def _signals(text):
    lowered = str(text or "").lower()
    return [word for word in HOTSPOT_SIGNALS if word in lowered][:6]


def _mentions(text, needle):
    needle = str(needle or "").strip().lower()
    if not needle:
        return False
    pattern = r"(?<![a-z0-9-])" + re.escape(needle) + r"(?![a-z0-9-])"
    return re.search(pattern, str(text or "").lower()) is not None


def _relation(title, text, final_url, host, reachable):
    combined = " ".join([str(title or ""), str(text or ""), str(final_url or "")])
    if _mentions(combined, host):
        return REFERENCES_TARGET
    label = host.split(".")[0]
    if label not in GENERIC_LABELS and len(label) >= 4 and _mentions(combined, label):
        return REFERENCES_TARGET
    if ".spot" in combined.lower() or ".wifi" in combined.lower():
        return REFERENCES_NAMESPACE
    if _signals(combined):
        return PLATFORM_SIGNAL
    if reachable:
        return NO_CORRELATION
    return NO_RESPONSE


async def _probe(domain, fetch, target, cancel_check):
    from discovery.response_intel import miner

    if cancel_check is not None and cancel_check():
        return None
    resource = await miner._fetch_one(
        "https://" + domain + "/", fetch, cancel_check=cancel_check,
    )
    if not isinstance(resource, dict):
        return {
            "host": domain, "url": "https://" + domain + "/", "status": None,
            "reachable": False, "error": "no response record", "relation": NO_RESPONSE,
        }
    status = resource.get("status")
    title = str(resource.get("title") or "")
    text = str(resource.get("text_sample") or "")
    final_url = resource.get("final_url")
    headers = resource.get("headers") or {}
    reachable = status is not None
    return {
        "host": domain,
        "url": sanitize_url(resource.get("url") or ("https://" + domain + "/")),
        "final_url": sanitize_url(final_url),
        "status": status,
        "reachable": reachable,
        "title": title or None,
        "server": headers.get("server") or None,
        "content_type": resource.get("content_type") or None,
        "elapsed_ms": resource.get("elapsed_ms"),
        "redirects": len(resource.get("redirects") or []),
        "error": resource.get("error"),
        "signals": _signals(" ".join([title, text, str(final_url or "")])),
        "relation": _relation(title, text, final_url, target, reachable),
    }


async def investigate(target, fetch=None, cancel_check=None):
    """Check the WISPMAN provider sites for one local hotspot target.

    The result contains only real HTTP observations.  It is an empty mapping
    for a public target, so callers can treat it as optional evidence.
    """
    host = namespace.normalise(target)
    if not is_hotspot_target(host):
        return {}
    from discovery.response_intel import miner

    fetch = fetch or miner._default_fetch
    observed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    results = await asyncio.gather(*(
        _probe(domain, fetch, host, cancel_check) for domain in WISPMAN_DOMAINS
    ), return_exceptions=True)
    domains = []
    for name, item in zip(WISPMAN_DOMAINS, results):
        if isinstance(item, Exception):
            domains.append({
                "host": name,
                "url": "https://" + name + "/",
                "status": None,
                "reachable": False,
                "error": str(item)[:160],
                "relation": NO_RESPONSE,
            })
        elif item is not None:
            domains.append(item)
    reachable = [item for item in domains if item.get("reachable")]
    correlated = [
        item for item in domains if item.get("relation") == REFERENCES_TARGET
    ]
    if correlated:
        status = "CORRELATED WITH TARGET"
    elif reachable:
        status = "PROVIDERS REACHABLE · CORRELATION UNCONFIRMED"
    else:
        status = "NO PROVIDER RESPONSE"
    if correlated:
        note = (
            "A provider page referenced this target. That is correlation "
            "evidence, not proof of ownership or of the local host's state."
        )
    elif reachable:
        note = (
            "WISPMAN provider domains answered, but no page referenced this "
            "target. The provider association is not confirmed. A local "
            "vantage is still required to verify the hotspot name itself."
        )
    else:
        note = (
            "No WISPMAN provider domain returned a response from the "
            "production VPS. No provider conclusion was drawn."
        )
    return {
        "provider": PROVIDER,
        "target": host,
        "namespace": namespace.namespace_for(host),
        "domains": domains,
        "tested": len(domains),
        "reachable": len(reachable),
        "correlated": bool(correlated),
        "status": status,
        "note": note,
        "observed_at": observed_at,
    }
