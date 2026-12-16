"""Adapt the shared engine evidence to the Host Scanner's HTTP shape.

The Host Scanner keeps its existing analysis, report composer and field names.
This module changes only the transport: a detailed request is made by curl
(pinned to the validated address, with every redirect hop revalidated) and its
measured result is mapped to the flat dictionary ``http_analyze`` already uses.
No value is invented: a missing response has ``status=None`` and a real reason.
"""
from __future__ import annotations

import time

from intelligence.http_engines import engine_manager as default_manager
from intelligence.http_engines.evidence import sanitize_url


def _text_from_body(result):
    body = result.body_sample or b""
    if isinstance(body, str):
        body = body.encode("utf-8", "replace")
    if not body:
        return ""
    content_type = str(result.content_type or "").lower()
    if not any(token in content_type for token in (
        "text", "json", "xml", "javascript", "html", "x-www-form-urlencoded",
    )):
        return ""
    return body[:20000].decode("utf-8", "replace")


def trace_from_result(result):
    """A hop trace for :mod:`intelligence.redirect_intel`.

    Every redirect hook keeps its measured status and destination, and the
    final response is the last entry with no ``location``.  The final status is
    never attributed to a redirect hop.
    """
    hops = [
        {
            "url": hop.get("url"),
            "status": hop.get("status"),
            "location": hop.get("location"),
        }
        for hop in (result.redirects or [])
        if isinstance(hop, dict)
    ]
    if result.status is not None:
        hops.append({
            "url": result.final_url or result.url,
            "status": result.status,
            "location": None,
        })
    return hops


def legacy_result(result, scheme):
    """The flat evidence dictionary ``http_analyze`` consumes."""
    total_ms = (result.timings or {}).get("total_ms")
    try:
        elapsed = int(total_ms) if total_ms is not None else None
    except (TypeError, ValueError):
        elapsed = None
    data = {
        "status": result.status,
        "final_url": result.final_url or result.url,
        "chain": list(dict.fromkeys(
            list(result.requested_urls or [result.url])
            + [result.final_url or result.url]
        )),
        "trace": trace_from_result(result),
        "headers": dict(result.headers or {}),
        "content_type": result.content_type,
        "content_length": (result.headers or {}).get("content-length"),
        "bytes": result.body_bytes,
        "elapsed": elapsed,
        "server": (result.headers or {}).get("server"),
        "text": _text_from_body(result),
        "error": (
            None if result.status is not None
            else f"{scheme}: {result.reason or 'no response'}"
                 + (f" ({result.error})" if result.error else "")
        ),
        "diagnostic_error": result.error,
        "scope_error": result.error if result.reason in (
            "dns_error", "dns_timeout", "blocked_ip", "blocked_destination",
            "port_not_allowed",
        ) else None,
        "failure": None if result.status is not None else (result.reason or "no_response"),
        "timings": dict(result.timings or {}),
        "http_version": result.http_version,
        "cookies": list((result.extra or {}).get("cookie_attributes") or []),
        "engine": result.engine,
        "engine_version": result.engine_version,
        "ip": result.ip,
        "observed_at": result.observed_at,
    }
    result.extra.setdefault("cookie_attributes", data["cookies"])
    return data


def engine_record(result, role, scheme=None):
    """One compact provenance row for the Host Intelligence Report."""
    return {
        "engine": result.engine,
        "version": result.engine_version,
        "role": role,
        "scheme": scheme,
        "status": result.status,
        "reason": result.reason,
        "ip": result.ip,
        "final_url": sanitize_url(result.final_url),
        "duration_ms": (result.timings or {}).get("total_ms"),
        "http_version": result.http_version,
        "peer_verified": (result.extra or {}).get("peer_verified", True),
        "observed_at": result.observed_at,
    }


async def fetch_scheme(scheme, host, path, *, timeout, max_redirects,
                       manager=None, cancel_check=None):
    """One detailed GET through curl, mapped to the Host Scanner shape."""
    manager = manager or default_manager()
    result = await manager.curl.probe(
        f"{scheme}://{host}{path}",
        timeout=timeout,
        follow_redirects=True,
        max_redirects=max_redirects,
        sample_bytes=262_144,
        cancel_check=cancel_check,
    )
    data = legacy_result(result, scheme)
    data["engine_record"] = engine_record(result, "detailed GET", scheme)
    return data


async def probe_method(url, method, *, timeout, manager=None, cancel_check=None):
    """An OPTIONS/HEAD corroboration with the same pinned transport."""
    manager = manager or default_manager()
    started = time.perf_counter()
    result = await manager.curl.probe(
        url, method=method, timeout=timeout, follow_redirects=False,
        sample_bytes=2048, cancel_check=cancel_check,
    )
    return {
        "status": result.status,
        "allowed": (result.headers or {}).get("allow"),
        "engine_record": engine_record(result, "%s probe" % str(method).upper()),
        "elapsed_ms": int((time.perf_counter() - started) * 1000),
    }


async def probe_api(url, *, timeout=20, manager=None, cancel_check=None):
    """HTTPie API diagnostics for a JSON/API endpoint, best effort."""
    manager = manager or default_manager()
    result = await manager.probe_api(url, timeout=timeout, cancel_check=cancel_check)
    return result, engine_record(result, "api inspection")
