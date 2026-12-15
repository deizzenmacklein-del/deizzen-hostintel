"""Bounded, evidence-producing response resource miner.

The miner fetches the target homepage and a small, contextual resource set
(``/prices.json`` is included for every target because network, hotspot and
billing sites use it) through the existing pinned transport.  It records the
real status, redirect hops, content type, size, fingerprint and extracted
references.  It never follows an extracted URL and never executes content.
"""
from __future__ import annotations

import asyncio
import hashlib
import re
import time
from urllib.parse import urljoin, urlsplit

from discovery.response_intel import captive, hotspot, namespace
from discovery.response_intel.extractor import (
    extract_references, hosts_from_references, normalise_host,
)
from intelligence.redirect_intel.redirect_intel import sanitize_url

MAX_BYTES = 512_000
RESOURCE_TIMEOUT = 8
MAX_REDIRECTS = 3
DEFAULT_MAX_RESOURCES = 6

CONTEXT_RESOURCES = (
    ("/prices.json", 200),
    ("/robots.txt", 200),
    ("/sitemap.xml", 200),
    ("/manifest.json", 200),
    ("/.well-known/security.txt", 200),
)

NETWORK_HINTS = (
    "isp", "wifi", "wi-fi", "hotspot", "captive", "portal", "billing",
    "network", "broadband", "login", "connectivity", "gateway", "pricing",
    "prices", "subscription", "internet",
)


def _host(value):
    try:
        return (urlsplit(str(value or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _normalise_text(value):
    return re.sub(r"\s+", " ", str(value or "")).strip().lower()


def _fingerprint(status, content_type, body):
    digest = hashlib.sha256()
    digest.update(str(status).encode())
    digest.update(b"|")
    digest.update(str(content_type or "").encode())
    digest.update(b"|")
    digest.update(_normalise_text(body).encode("utf-8", errors="replace")[:65536])
    return digest.hexdigest()[:24]


def _safe_headers(headers):
    """Keep only non-sensitive response headers used by the report."""
    keep = {
        "content-type", "content-length", "server", "location", "cache-control",
        "via", "x-cache", "cf-cache-status", "age", "etag", "last-modified",
        "vary", "strict-transport-security", "content-security-policy",
        "x-frame-options", "x-content-type-options", "referrer-policy",
    }
    output = {}
    for key, value in (headers or {}).items():
        name = str(key).lower()
        if name not in keep:
            continue
        if name == "location":
            output[name] = sanitize_url(value)
        else:
            output[name] = str(value)[:300]
    return output


def _redirect_hops(trace, base_url):
    hops = []
    for item in trace or []:
        if not isinstance(item, dict):
            continue
        location = item.get("location")
        destination = None
        if location:
            try:
                destination = urljoin(item.get("url") or base_url, location)
            except ValueError:
                destination = location
        hops.append({
            "url": sanitize_url(item.get("url") or base_url),
            "status": item.get("status"),
            "location": sanitize_url(destination),
            "elapsed_ms": item.get("elapsed_ms"),
        })
    return hops


def _resource_from_response(url, response, chain, error, trace, text_sample=None):
    status = getattr(response, "status_code", None) if response is not None else None
    headers = dict(getattr(response, "headers", {}) or {}) if response is not None else {}
    content = getattr(response, "content", b"") if response is not None else b""
    if isinstance(content, str):
        content = content.encode("utf-8", errors="replace")
    text = text_sample
    if text is None and response is not None:
        text = getattr(response, "text", None)
    if text is None and content:
        text = bytes(content).decode("utf-8", errors="replace")
    text = str(text or "")
    content_type = headers.get("content-type") or headers.get("Content-Type")
    final_url = str(getattr(response, "url", "") or (chain or [url])[-1])
    final_host = _host(final_url)
    original_host = _host(url)
    text_like = (
        not content_type
        or any(word in str(content_type).lower() for word in (
            "text/", "json", "xml", "javascript", "html", "css",
        ))
    )
    refs = extract_references(
        text[:200_000], base_url=final_url, content_type=content_type,
        source_url=final_url, max_refs=120,
    ) if text_like else []
    title = next(
        (str(item.get("value")) for item in refs if item.get("kind") == "title"),
        None,
    )
    hosts = hosts_from_references(refs)
    return {
        "url": sanitize_url(url),
        "final_url": sanitize_url(final_url),
        "final_host": final_host,
        "status": status,
        "expected_status": None,
        "content_type": content_type,
        "bytes": len(content),
        "elapsed_ms": None,
        "headers": _safe_headers(headers),
        "redirects": _redirect_hops(trace, url),
        "error": error,
        "fingerprint": _fingerprint(status, content_type, text),
        "title": title,
        "references": refs,
        "hosts": hosts,
        "text_sample": text[:3000],
        "attributed_to_target": bool(
            status is not None and final_host
            and (final_host == original_host or final_host.endswith("." + original_host))
        ),
    }


def _overview_homepage(host, overview):
    if not isinstance(overview, dict):
        return None
    http = overview.get("http") or {}
    body = http.get("body_snippet")
    if not body:
        return None
    final_url = (
        http.get("final_url") or http.get("tested_url") or "https://" + host + "/"
    )
    status = http.get("https_status")
    if status is None:
        status = http.get("http_status")
    content_type = http.get("content_type") or "text/html"
    refs = extract_references(
        body, base_url=final_url, content_type=content_type,
        source_url=final_url, max_refs=120,
    )
    requested_url = http.get("tested_url") or "https://" + host + "/"
    return {
        "url": sanitize_url(requested_url),
        "final_url": sanitize_url(final_url),
        "final_host": _host(final_url),
        "status": status,
        "expected_status": None,
        "content_type": content_type,
        "bytes": http.get("content_bytes") or len(str(body).encode("utf-8", errors="replace")),
        "elapsed_ms": http.get("response_time_ms"),
        "headers": _safe_headers(http.get("headers")),
        "redirects": [],
        "error": None,
        "fingerprint": _fingerprint(status, content_type, body),
        "title": http.get("page_title"),
        "references": refs,
        "hosts": hosts_from_references(refs),
        "text_sample": str(body)[:3000],
        "attributed_to_target": True,
        "reused_from_scan": True,
    }


class _EngineResponse:
    """The small response surface the miner reads from an engine record."""

    def __init__(self, result):
        self.status_code = result.status
        self.headers = dict(result.headers or {})
        self.content = bytes(result.body_sample or b"")
        self.text = self.content.decode("utf-8", "replace")
        self.url = result.final_url or result.url
        self.engine = result.engine
        self.engine_version = result.engine_version


async def _default_fetch(url, trace=None):
    """Fetch one resource through the shared engine manager.

    Wget2 is preferred for a single public resource; a redirecting resource is
    fetched by curl so every hop is validated and recorded.  If the engine
    manager cannot run, the existing pinned transport is the fallback.
    """
    try:
        from intelligence.http_engines import engine_manager
        from urllib.parse import urlsplit
        manager = engine_manager()
        # ``fetch_resource`` takes a host and a resource path separately.  Pass
        # the exact path and query, otherwise a resource such as
        # ``/prices.json`` would be requested as ``/prices.json/``.
        parts = urlsplit(url)
        resource = parts.path or "/"
        if parts.query:
            resource += "?" + parts.query
        result = await manager.fetch_resource(
            "%s://%s" % (parts.scheme, parts.netloc),
            resource=resource, follow_redirects=True,
            timeout=RESOURCE_TIMEOUT,
        )
        if result.reason == "engine_unavailable":
            raise RuntimeError("no engine available")
        if trace is not None:
            trace.extend([
                {
                    "url": hop.get("url"),
                    "status": hop.get("status"),
                    "location": hop.get("location"),
                }
                for hop in (result.redirects or [])
                if isinstance(hop, dict)
            ])
        chain = list(dict.fromkeys(
            list(result.requested_urls or [url]) + [result.final_url or url]
        ))
        return _EngineResponse(result), chain, (
            None if result.status is not None
            else (result.reason or "no_response")
        )
    except Exception:
        from security.ssrf import pinned_fetch
        return await pinned_fetch(
            url, timeout=RESOURCE_TIMEOUT, max_redirects=MAX_REDIRECTS,
            max_bytes=MAX_BYTES, trace=trace, dns_timeout=5,
        )


async def _fetch_one(url, fetch, expected_status=None, cancel_check=None):
    if cancel_check is not None and cancel_check():
        return None
    trace = []
    started = time.perf_counter()
    try:
        response, chain, error = await fetch(url, trace=trace)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        response, chain, error = None, [url], str(exc)[:160]
    if cancel_check is not None and cancel_check():
        return None
    resource = _resource_from_response(url, response, chain, error, trace)
    if response is not None and getattr(response, "engine", None):
        resource["engine"] = response.engine
        resource["engine_version"] = getattr(response, "engine_version", None)
    resource["expected_status"] = expected_status
    resource["elapsed_ms"] = int((time.perf_counter() - started) * 1000)
    if expected_status == 204 and resource.get("status") is not None:
        # A connectivity check must stay a 204.  A 200 from a portal is not
        # attributed to the original destination.
        resource["attributed_to_target"] = bool(
            int(resource["status"]) == 204
            and resource.get("attributed_to_target")
        )
    return resource


def _context_paths(host, homepage):
    """Order contextual probes; prices.json is elevated for network targets."""
    body = ((homepage or {}).get("text_sample") or "") + " " + str(host or "")
    network = any(word in body.lower() for word in NETWORK_HINTS)
    paths = list(CONTEXT_RESOURCES)
    if network:
        paths.sort(key=lambda item: 0 if item[0] == "/prices.json" else 1)
    if "connectivitycheck" in str(host or "").lower() or "gstatic" in str(host or "").lower():
        paths.insert(0, ("/generate_204", 204))
    return paths


def _tree_host(host, root):
    host = normalise_host(host)
    root = normalise_host(root)
    if not host or not root:
        return False
    return host == root or host.endswith("." + root)


async def mine_target(domain, overview=None, fetch=None, cancel_check=None,
                      max_resources=DEFAULT_MAX_RESOURCES):
    """Fetch and analyse a bounded response-resource set for one target.

    Returns real resource evidence, extracted host references, namespace and
    portal observations, and measured counts.  A failed resource is stored as
    a failed observation; it never rejects the target.
    """
    host = normalise_host(domain)
    observed_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    intel = {
        "target": host,
        "vantage": "production VPS",
        "observed_at": observed_at,
        "resources": [],
        "references": [],
        "hosts": [],
        "subdomain_hosts": [],
        "related_hosts": [],
        "host_evidence": {},
        "captive_portal": {
            "intercepted": False, "status": "NOT TESTED",
            "indicators": [], "embedded_hosts": [],
            "note": "No connectivity-check resource was fetched.",
        },
        "analytics": {},
        "errors": [],
        "notes": [],
    }
    if not host:
        intel["errors"].append("no target")
        return intel
    addresses = []
    if isinstance(overview, dict):
        dns = overview.get("dns") or {}
        for record in ("A", "AAAA"):
            addresses.extend((dns.get(record) or {}).get("values") or [])
        if overview.get("ip"):
            addresses.append(overview.get("ip"))
    if namespace.is_custom_namespace(host) and not addresses:
        intel["namespace"] = namespace.LOCAL
        intel["notes"].append(
            "Custom or local namespace with no public address. The VPS cannot "
            "verify it; no response request was attempted."
        )
        # The local name cannot be requested from this vantage, but the public
        # hotspot provider behind a .spot/.wifi namespace can.  This is a
        # separate public investigation, never a request to the local host.
        intel["provider_intel"] = await hotspot.investigate(
            host, cancel_check=cancel_check,
        )
        intel["analytics"] = {
            "resources_requested": 0, "resources_fetched": 0,
            "resources_ok": 0, "resources_failed": 0,
            "bytes_downloaded": 0, "unique_urls": 0, "unique_hosts": 0,
            "subdomain_hosts": 0, "related_hosts": 0,
            "captive_portal": False,
            "providers_reachable": (intel["provider_intel"] or {}).get("reachable", 0),
        }
        return intel

    fetch = fetch or _default_fetch
    homepage = _overview_homepage(host, overview)
    homepage_attempted = homepage is None
    if homepage is None:
        homepage = await _fetch_one("https://" + host + "/", fetch, cancel_check=cancel_check)
        if homepage is not None and homepage.get("status") is None and homepage.get("error"):
            # HTTPS can fail while the HTTP service is alive.  One fallback is
            # enough; this is the same target, not an extracted URL.
            fallback = await _fetch_one(
                "http://" + host + "/", fetch, cancel_check=cancel_check,
            )
            if fallback is not None and fallback.get("status") is not None:
                homepage = fallback
        if homepage is not None:
            homepage_attempted = False
    if cancel_check is not None and cancel_check():
        intel["errors"].append("cancelled before resource analysis")
        return intel

    base_url = (homepage or {}).get("final_url") or "https://" + host + "/"
    # Contextual paths belong to the submitted tree.  A redirect to an
    # unrelated public host is evidence, not permission to probe that host.
    final_base_host = _host(base_url)
    try:
        from discovery.subdomain_discovery.subdomain_discovery import registrable_domain
        base_root = registrable_domain(host)
    except Exception:
        base_root = host
    if final_base_host and not _tree_host(final_base_host, base_root):
        base_url = "https://" + host + "/"
    resources = [homepage] if homepage else []
    remaining = max(0, int(max_resources) - len(resources))
    paths = _context_paths(host, homepage)
    homepage_requested = 0 if (homepage or {}).get("reused_from_scan") else 1
    requested = homepage_requested + min(remaining, len(paths))
    tasks = []
    for path, expected in paths[:remaining]:
        url = urljoin(base_url, path)
        tasks.append(_fetch_one(
            url, fetch, expected_status=expected, cancel_check=cancel_check,
        ))
    if tasks:
        fetched = await asyncio.gather(*tasks, return_exceptions=True)
        for item in fetched:
            if isinstance(item, asyncio.CancelledError):
                raise item
            if isinstance(item, Exception):
                intel["errors"].append(str(item)[:160])
                continue
            if item is not None:
                resources.append(item)

    all_refs = []
    host_evidence = {}
    for resource in resources:
        if resource.get("status") is None and resource.get("error"):
            intel["errors"].append(
                "%s: %s" % (resource.get("url"), resource.get("error"))
            )
        for ref in resource.get("references") or []:
            host_ref = normalise_host(ref.get("host"))
            if not host_ref:
                continue
            all_refs.append(ref)
            host_evidence.setdefault(host_ref, []).append(ref)

    # Portal detection needs the bounded body sample.  It is removed before
    # the payload is stored or reported.
    portal = captive.detect_captive_portal(host, resources)
    intel["captive_portal"] = portal
    for resource in resources:
        resource.pop("text_sample", None)
    # Keep the portal evidence even when the page body is not retained.
    for resource in resources:
        if portal.get("final_url") and resource.get("final_url") == portal.get("final_url"):
            resource["portal_evidence"] = {
                "intercepted": True,
                "original_url": portal.get("original_url"),
                "final_url": portal.get("final_url"),
                "indicators": portal.get("indicators") or [],
            }
    hosts = hosts_from_references(all_refs)
    root = host
    try:
        from discovery.subdomain_discovery.subdomain_discovery import registrable_domain
        root = registrable_domain(host)
    except Exception:
        root = host
    subdomains = [
        name for name in hosts
        if name != root and _tree_host(name, root)
    ]
    related = [
        name for name in hosts
        if name != root and name not in subdomains
    ]
    namespace_value = namespace.namespace_for(host, addresses, None)
    if namespace_value == namespace.NOT_RESOLVED and any(
        item.get("status") is not None for item in resources
    ):
        # The target answered even though this call did not repeat its DNS
        # lookup; the namespace is public because a public request succeeded.
        namespace_value = namespace.PUBLIC
    intel.update({
        "resources": resources,
        "references": all_refs[:300],
        "hosts": hosts,
        "subdomain_hosts": subdomains,
        "related_hosts": related,
        "host_evidence": {
            name: evidence[:8] for name, evidence in host_evidence.items()
        },
        "namespace": namespace_value,
    })
    ok = [item for item in resources if item.get("status") is not None]
    failed_homepage = 1 if (homepage_attempted and homepage is None) else 0
    if hotspot.is_hotspot_target(host):
        intel["provider_intel"] = await hotspot.investigate(
            host, cancel_check=cancel_check,
        )
    provider = intel.get("provider_intel") or {}
    intel["analytics"] = {
        "resources_requested": requested,
        "resources_fetched": len(resources),
        "resources_ok": len(ok),
        "resources_failed": len(resources) - len(ok) + failed_homepage,
        "bytes_downloaded": sum(int(item.get("bytes") or 0) for item in resources),
        "unique_urls": len({item.get("url") for item in all_refs if item.get("url")}),
        "unique_hosts": len(hosts),
        "subdomain_hosts": len(subdomains),
        "related_hosts": len(related),
        "captive_portal": bool(portal.get("intercepted")),
        "providers_reachable": provider.get("reachable", 0),
    }
    return intel
