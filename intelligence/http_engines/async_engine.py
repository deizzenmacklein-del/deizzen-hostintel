"""Priority-3 HTTP engine: the embedded asynchronous fallback.

aiohttp is used when it is installed, with a connector resolver that returns
only the addresses the scope gate validated, so the request cannot be moved by a
second DNS answer.  When aiohttp is absent the engine runs on the project's own
pinned transport instead.  Both backends produce the same evidence record.

The backend is reported, never guessed: a report says ``aiohttp`` or ``pinned``.
"""
from __future__ import annotations

import asyncio
import ipaddress
import socket
import ssl
import time

try:  # aiohttp is optional; the pinned transport is always available.
    import aiohttp
    from aiohttp.abc import AbstractResolver
except Exception:  # pragma: no cover - exercised only without aiohttp
    aiohttp = None
    AbstractResolver = object

from intelligence.http_engines import capabilities, scope
from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, PROFILE_EMBEDDED, REASON_BLOCKED, USER_AGENT, ProbeResult,
    body_digest, body_title, safe_headers, sanitize_url,
)

MAX_BYTES = 1_000_000
DEFAULT_TIMEOUT = 15


class AsyncEngine:
    """Application-level asynchronous HTTP probe over validated addresses."""

    name = ENGINE_ASYNC

    def __init__(self):
        self.backend, self.version = capabilities.async_backend()

    @property
    def available(self):
        return True

    async def probe(self, url, *, timeout=DEFAULT_TIMEOUT, follow_redirects=False,
                    max_redirects=5, method="GET", sample_bytes=65_536,
                    cancel_check=None):
        ok, parsed, ips, error = await scope.authorize_url(url)
        if not ok:
            return ProbeResult(
                self.name, scope.normalise_target(url), url,
                profile=PROFILE_EMBEDDED, engine_version=self.version,
                reason=REASON_BLOCKED, error=error,
            )
        hops = []
        visited = set()
        current = url
        result = None
        while True:
            if cancel_check is not None and cancel_check():
                raise asyncio.CancelledError()
            visited.add(current)
            if self.backend == "aiohttp":
                ok, parsed, ips, error = await scope.authorize_url(current)
                if not ok:
                    result = ProbeResult(
                        self.name, scope.normalise_target(current), current,
                        profile=PROFILE_EMBEDDED, engine_version=self.version,
                        reason=REASON_BLOCKED, error=error,
                    )
                    result.redirects = list(hops)
                    break
                result = await self._aiohttp_once(
                    current, parsed, ips, timeout=timeout,
                    method=method, sample_bytes=sample_bytes,
                )
            else:
                result = await self._pinned_once(
                    current, timeout=timeout, method=method,
                    sample_bytes=sample_bytes,
                )
            result.redirects = list(hops)
            location = (result.headers or {}).get("location")
            from urllib.parse import urljoin
            if not (follow_redirects and result.status in (301, 302, 303, 307, 308)
                    and location):
                break
            target = urljoin(current, location)
            allowed, redirect_error = scope.redirect_allowed(
                current, target, visited, max_redirects, hops,
            )
            if not allowed:
                result.reason = redirect_error
                result.error = "redirect to %s rejected (%s)" % (
                    sanitize_url(target), redirect_error,
                )
                break
            hops.append({"url": current, "status": result.status, "location": target})
            current = target
        result.requested_urls = sorted(visited)
        result.profile = PROFILE_EMBEDDED
        result.engine_version = self.version
        return result

    async def _aiohttp_once(self, url, parsed, ips, *, timeout, method,
                            sample_bytes):
        port = parsed.port or scope.default_port(parsed.scheme)
        resolver = _PinnedResolver(parsed.hostname, port, ips)
        connector = aiohttp.TCPConnector(
            resolver=resolver, limit=4, ttl_dns_cache=0, force_close=True,
        )
        started = time.perf_counter()
        timeout_obj = aiohttp.ClientTimeout(total=timeout, sock_connect=min(8, timeout))
        session = aiohttp.ClientSession(
            connector=connector, timeout=timeout_obj, trust_env=False,
        )
        try:
            ssl_context = (
                ssl.create_default_context() if parsed.scheme == "https" else None
            )
            async with session.request(
                str(method or "GET").upper(), url, allow_redirects=False,
                ssl=ssl_context,
                headers={"Accept": "*/*", "User-Agent": USER_AGENT},
            ) as response:
                body = await response.content.read(max(0, int(sample_bytes)))
                total_ms = int((time.perf_counter() - started) * 1000)
                ssl_object = None
                try:
                    ssl_object = response.connection.transport.get_extra_info("ssl_object")
                except Exception:
                    pass
                tls = {}
                if ssl_object is not None:
                    try:
                        tls["version"] = ssl_object.version()
                        cipher = ssl_object.cipher()
                        tls["cipher"] = cipher[0] if cipher else None
                    except Exception:
                        pass
                headers = safe_headers(dict(response.headers))
                return ProbeResult(
                    self.name, scope.normalise_target(url), url,
                    profile=PROFILE_EMBEDDED, engine_version=self.version,
                    final_url=str(response.url),
                    status=int(response.status),
                    headers=headers,
                    content_type=response.headers.get("content-type"),
                    body_bytes=len(body),
                    body_sample=body,
                    body_sha256=body_digest(body) if body else None,
                    title=body_title(body),
                    ip=ips[0] if ips else None,
                    http_version=_http_version(response),
                    timings={"total_ms": total_ms},
                    tls=tls,
                    truncated=len(body) >= sample_bytes,
                )
        except asyncio.CancelledError:
            raise
        except asyncio.TimeoutError:
            return ProbeResult(
                self.name, scope.normalise_target(url), url,
                profile=PROFILE_EMBEDDED, engine_version=self.version,
                reason="timeout", error="request timed out",
            )
        except Exception as error:
            return ProbeResult(
                self.name, scope.normalise_target(url), url,
                profile=PROFILE_EMBEDDED, engine_version=self.version,
                reason="connect_failed", error=str(error)[:200],
            )
        finally:
            await session.close()

    async def _pinned_once(self, url, *, timeout, method, sample_bytes):
        from security.ssrf import pinned_fetch
        trace = []
        timings = {}
        started = time.perf_counter()
        try:
            response, chain, error = await pinned_fetch(
                url, timeout=timeout, max_redirects=0, max_bytes=sample_bytes,
                method=method, trace=trace, timings=timings,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            return ProbeResult(
                self.name, scope.normalise_target(url), url,
                profile=PROFILE_EMBEDDED, engine_version=self.version,
                reason="connect_failed", error=str(exc)[:200],
            )
        if response is None:
            return ProbeResult(
                self.name, scope.normalise_target(url), url,
                profile=PROFILE_EMBEDDED, engine_version=self.version,
                reason=error or "no_response", error=error,
            )
        body = response.content or b""
        return ProbeResult(
            self.name, scope.normalise_target(url), url,
            profile=PROFILE_EMBEDDED, engine_version=self.version,
            final_url=(chain or [url])[-1],
            status=int(response.status_code),
            headers=safe_headers(dict(response.headers or {})),
            content_type=(response.headers or {}).get("content-type"),
            body_bytes=len(body),
            body_sample=body,
            body_sha256=body_digest(body) if body else None,
            title=body_title(body),
            timings={
                "ttfb_ms": round(float(timings.get("first_byte", 0)) * 1000, 1)
                if timings.get("first_byte") else None,
                "total_ms": int((time.perf_counter() - started) * 1000),
            },
            truncated=bool(getattr(response, "truncated", False)),
        )


def _http_version(response):
    version = getattr(response, "version", None)
    major = getattr(version, "major", None)
    minor = getattr(version, "minor", None)
    if major is None or minor is None:
        return None
    return "%d.%d" % (major, minor)


class _PinnedResolver(AbstractResolver):
    """aiohttp resolver that only returns pre-validated addresses.

    It never performs a DNS lookup of its own, so a second, hostile DNS answer
    cannot move the connection after the scope check.
    """

    def __init__(self, hostname, port, addresses):
        self.hostname = str(hostname or "").lower().rstrip(".")
        self.port = int(port)
        self.addresses = list(addresses or ())

    async def resolve(self, host, port=0, family=socket.AF_INET):
        if str(host or "").lower().rstrip(".") != self.hostname:
            raise OSError("host is outside the validated target")
        resolved = []
        for address in self.addresses:
            try:
                ip = ipaddress.ip_address(address)
            except ValueError:
                continue
            ip_family = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
            resolved.append({
                "hostname": host,
                "host": str(ip),
                "port": int(port or self.port),
                "family": ip_family,
                "proto": socket.IPPROTO_TCP,
                "flags": socket.AI_NUMERICHOST,
            })
        if not resolved:
            raise OSError("no validated address")
        return resolved

    async def close(self):
        return None
