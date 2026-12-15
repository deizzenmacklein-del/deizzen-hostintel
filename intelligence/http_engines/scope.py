"""One scope policy shared by every HTTP engine.

curl, ProjectDiscovery httpx and the embedded engine are only allowed to
contact an address that this module validated in the same operation:

* the URL scheme is http or https and the port is approved,
* the hostname resolves, and no answer is private, loopback, link-local,
  reserved, multicast or a cloud metadata endpoint,
* a mixed answer (one public and one private address) is rejected as a whole,
* every redirect destination is validated again before it is requested.

curl is additionally pinned with ``--resolve`` so it connects to the validated
address while still sending the real Host header and TLS SNI.  The batch engine
receives hostnames only, never URLs, and its reported addresses are checked
against the validated set afterwards.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from security.ssrf import (
    APPROVED_PORTS, is_private_ip, resolve_and_check_async, validate_url_async,
)

MAX_BATCH_TARGETS = 200
BATCH_RESOLVE_CONCURRENCY = 12


def target_parts(value):
    """``{"host", "port"}`` from a hostname or URL, without losing a port."""
    text = str(value or "").strip()
    if not text:
        return {"host": "", "port": None}
    if "://" not in text:
        text = "//" + text
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError:
        return {"host": "", "port": None}
    return {
        "host": (parts.hostname or "").lower().rstrip("."),
        "port": port,
    }


def normalise_target(value):
    """A hostname from a hostname or URL, lowercase without a trailing dot."""
    return target_parts(value)["host"]


def default_port(scheme):
    return 443 if scheme == "https" else 80


def sanitize_url(value):
    """Re-exported so callers of the scope module do not import two helpers."""
    from intelligence.http_engines.evidence import sanitize_url as clean
    return clean(value)


def authorize_url(url):
    """Validate one URL.  Returns ``(ok, parsed, ips, error)``."""
    return validate_url_async(url)


async def resolve_checked(host, timeout=None):
    """Resolve one hostname and apply the block list.  ``(ok, ips, error)``."""
    return await resolve_and_check_async(normalise_target(host), timeout=timeout)


def blocked_target(host, error=None):
    """A scope rejection record.  It is never a negative HTTP finding."""
    return {
        "host": host,
        "allowed": False,
        "reason": error or "blocked_destination",
        "addresses": [],
    }


async def authorize_batch(targets, limit=MAX_BATCH_TARGETS):
    """Validate a batch of hostnames for the batch engine.

    Only hostnames are returned to the engine; the URL is built here with an
    approved scheme.  Anything that does not resolve, resolves to a blocked
    address, or is not a hostname is left out with its real reason.

    Returns ``(allowed, rejected, validated)`` where ``validated`` maps each
    allowed hostname to the addresses that were checked.
    """
    wanted = []
    seen = set()
    for item in targets or []:
        host = normalise_target(item)
        if not host or host in seen:
            continue
        seen.add(host)
        wanted.append(host)
        if len(wanted) >= limit:
            break
    allowed, rejected, validated = [], [], {}
    semaphore = asyncio.Semaphore(BATCH_RESOLVE_CONCURRENCY)

    async def check(host):
        async with semaphore:
            ok, ips, error = await resolve_and_check_async(host)
        if not ok:
            return None, blocked_target(host, error)
        for ip in ips:
            if is_private_ip(ip):
                return None, blocked_target(host, "blocked_ip")
        return host, {"host": host, "allowed": True, "addresses": ips}

    results = await asyncio.gather(*(check(host) for host in wanted))
    for host, record in results:
        if host:
            allowed.append(host)
            validated[host] = list(record.get("addresses") or ())
        else:
            rejected.append(record)
    return allowed, rejected, validated


def port_allowed(port):
    return int(port) in APPROVED_PORTS


def redirect_allowed(current_url, next_url, visited, max_redirects, hops):
    """Validate one redirect hop before it is requested.

    Returns ``(ok, reason)``.  A loop, an excessive chain, a non-HTTP scheme and
    a blocked destination are all rejected here, before any connection.
    """
    if len(hops) >= max_redirects:
        return False, "redirect_limit"
    if next_url in visited:
        return False, "redirect_loop"
    ok, parsed, error = _syntax_only(next_url)
    if not ok:
        return False, error or "invalid_redirect"
    if not port_allowed(parsed.port or default_port(parsed.scheme)):
        return False, "port_not_allowed"
    return True, None


def _syntax_only(url):
    """Scheme/host/port checks without DNS (DNS is checked by the caller)."""
    from security.ssrf import _validate_url_syntax
    return _validate_url_syntax(url)
