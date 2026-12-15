"""Alternative asynchronous engine: a persistent Rust reqwest worker.

The worker is a small Rust binary (``workers/reqwest_worker``) that reads one
JSON request per line and writes one JSON response per line.  It is started
once and reused, so connection pools survive between requests.  It never
follows a redirect: this module validates every destination and sends a new,
pinned request, exactly like the curl adapter.

The worker receives the validated address with reqwest's ``resolve`` override,
so the TCP connection cannot be moved by a second DNS answer while the Host
header and TLS SNI stay the requested hostname.  If the worker is not installed
the engine is simply unavailable; no request is faked.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from urllib.parse import urljoin

from intelligence.http_engines import capabilities, process, scope
from intelligence.http_engines.evidence import (
    ENGINE_REQWEST, PROFILE_EMBEDDED, REASON_BLOCKED, ProbeResult, body_digest,
    body_title, safe_headers, sanitize_url,
)

DEFAULT_TIMEOUT = 15
MAX_REDIRECTS = 5
MAX_BYTES = 1_000_000


class ReqwestEngine:
    name = ENGINE_REQWEST

    def __init__(self, path=None):
        self.path = path or capabilities.reqwest_path()
        self.version = capabilities.reqwest_version()
        self._proc = None
        self._reader_task = None
        self._pending = {}
        self._lock = asyncio.Lock()

    @property
    def available(self):
        return bool(self.path)

    async def _start(self):
        if self._proc is not None and self._proc.returncode is None:
            return
        self._proc = await asyncio.create_subprocess_exec(
            self.path,
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=process.child_env(),
            # A worker line carries a bounded body sample, so the default
            # 64 KiB StreamReader limit is too small for a real page.
            limit=4_000_000,
        )
        self._reader_task = asyncio.create_task(self._read_loop())

    async def _read_loop(self):
        proc = self._proc
        if proc is None or proc.stdout is None:
            return
        try:
            while True:
                line = await proc.stdout.readline()
                if not line:
                    break
                try:
                    data = json.loads(line.decode("utf-8", "replace"))
                except ValueError:
                    continue
                request_id = str(data.get("id") or "")
                future = self._pending.pop(request_id, None)
                if future is not None and not future.done():
                    future.set_result(data)
        except Exception:
            pass
        for future in list(self._pending.values()):
            if not future.done():
                future.set_result({
                    "id": "", "status": None, "reason": "worker_stopped",
                    "error": "reqwest worker stopped",
                })
        self._pending.clear()

    async def _send(self, payload, *, timeout):
        async with self._lock:
            await self._start()
            proc = self._proc
            if proc is None or proc.stdin is None or proc.returncode is not None:
                return {
                    "id": payload["id"], "status": None,
                    "reason": "engine_unavailable",
                    "error": "reqwest worker is not running",
                }
            future = asyncio.get_running_loop().create_future()
            self._pending[payload["id"]] = future
            proc.stdin.write((json.dumps(payload, sort_keys=True) + "\n").encode())
            await proc.stdin.drain()
        try:
            return await asyncio.wait_for(future, timeout=max(3, timeout + 5))
        except asyncio.TimeoutError:
            self._pending.pop(payload["id"], None)
            return {
                "id": payload["id"], "status": None,
                "reason": "timeout", "error": "reqwest worker timed out",
            }
        except asyncio.CancelledError:
            self._pending.pop(payload["id"], None)
            raise

    async def probe(self, url, *, timeout=DEFAULT_TIMEOUT, follow_redirects=False,
                    max_redirects=MAX_REDIRECTS, method="GET", headers=None,
                    body=None, sample_bytes=262_144, cancel_check=None):
        if not self.available:
            from intelligence.http_engines.evidence import unavailable
            return unavailable(
                self.name, scope.normalise_target(url), url,
                detail="reqwest worker is not installed", profile=PROFILE_EMBEDDED,
            )
        hops = []
        visited = set()
        current = url
        result = None
        while True:
            if cancel_check is not None and cancel_check():
                raise asyncio.CancelledError()
            visited.add(current)
            ok, parsed, ips, error = await scope.authorize_url(current)
            if not ok:
                result = ProbeResult(
                    self.name, scope.normalise_target(current), current,
                    profile=PROFILE_EMBEDDED, engine_version=self.version,
                    reason=REASON_BLOCKED, error=error,
                )
                return result
            host = scope.normalise_target(current)
            data = await self._send({
                "id": uuid.uuid4().hex,
                "url": current,
                "method": str(method or "GET").upper(),
                "headers": dict(headers or {}),
                "body": body,
                "timeout_ms": int(max(1, timeout) * 1000),
                "connect_timeout_ms": int(min(8, max(1, timeout)) * 1000),
                "max_bytes": int(sample_bytes or MAX_BYTES),
                "resolve": {host: ips[0]} if ips else {},
            }, timeout=timeout)
            result = self._record(current, data)
            result.redirects = list(hops)
            result.requested_urls = sorted(visited)
            location = (result.headers or {}).get("location")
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
            hops.append({"url": current, "status": result.status,
                         "location": target})
            current = target
        result.profile = PROFILE_EMBEDDED
        result.engine_version = self.version
        return result

    def _record(self, url, data):
        status = data.get("status")
        try:
            status = int(status) if status is not None else None
        except (TypeError, ValueError):
            status = None
        body = data.get("body") or ""
        if isinstance(body, (bytes, bytearray)):
            body = bytes(body).decode("utf-8", "replace")
        headers = safe_headers(data.get("headers") or {})
        result = ProbeResult(
            self.name, scope.normalise_target(url), url,
            profile=PROFILE_EMBEDDED, engine_version=self.version,
            final_url=data.get("final_url") or url,
            status=status,
            reason=data.get("reason"),
            headers=headers,
            content_type=(data.get("headers") or {}).get("content-type"),
            body_bytes=data.get("body_bytes") or len(body),
            body_sample=body.encode("utf-8", "replace"),
            body_sha256=body_digest(body) if body else None,
            title=body_title(body),
            ip=data.get("peer_ip"),
            http_version=data.get("http_version"),
            timings={"total_ms": data.get("duration_ms")},
            truncated=bool(data.get("truncated")),
            error=data.get("error"),
            engine_command="reqwest-worker (persistent)",
        )
        result.extra["peer_verified"] = bool(data.get("peer_ip"))
        return result

    async def close(self):
        proc = self._proc
        self._proc = None
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                pass
            self._reader_task = None
