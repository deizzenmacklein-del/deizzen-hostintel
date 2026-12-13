"""Specialist API and session engine: HTTPie.

HTTPie is used for JSON/API diagnostics, not as a replacement for curl's
detailed redirect and TLS evidence.  The URL is validated by the shared scope
gate before the process starts and every redirect hop is validated again.
HTTPie cannot pin an address itself, so it is pointed at a short-lived loopback
CONNECT proxy that resolves through the same gate and connects to the validated
address.  The record reports the connected address and ``peer_verified`` only
when the proxy actually carried the request.

The process runs without a shell, with a private HOME so a user ``.netrc`` is
never read, and without inherited proxy variables.  Credentials are never
written to evidence or to the command string.
"""
from __future__ import annotations

import asyncio
import json
import os
import site
import tempfile
import time
from urllib.parse import urljoin

from intelligence.http_engines import capabilities, process, scope
from intelligence.http_engines.pinned_proxy import PinnedProxy
from intelligence.http_engines.evidence import (
    ENGINE_HTTPIE, PROFILE_API, REASON_BLOCKED, ProbeResult, body_digest,
    body_title, safe_headers, sanitize_url,
)

DEFAULT_TIMEOUT = 20
MAX_REDIRECTS = 5


def parse_response(text):
    """Status, headers and body from ``http --print=hb --pretty=none``.

    HTTPie prints one status line, the response headers, one blank line and the
    body.  A response with no status line is not guessed: it returns
    ``(None, {}, text)`` so the caller records a real failure.
    """
    text = str(text or "")
    lines = text.splitlines()
    status = None
    headers = {}
    body_start = None
    http_version = None
    for index, line in enumerate(lines):
        if not line.strip():
            body_start = index + 1
            break
        if line.upper().startswith("HTTP/"):
            parts = line.split()
            http_version = parts[0].split("/", 1)[-1] if len(parts) > 1 else None
            try:
                status = int(parts[1])
            except (IndexError, ValueError):
                status = None
            headers = {}
            continue
        if ":" in line:
            name, value = line.split(":", 1)
            name = name.strip().lower()
            value = value.strip()
            if name:
                headers[name] = (
                    headers[name] + ", " + value if name in headers else value
                )
    body = "\n".join(lines[body_start:]) if body_start is not None else ""
    return status, headers, body, http_version


class HTTPieEngine:
    """JSON/API investigation through the HTTPie CLI."""

    name = ENGINE_HTTPIE

    def __init__(self, path=None):
        self.path = path or capabilities.httpie_path()
        self.version = capabilities.httpie_version()

    @property
    def available(self):
        return bool(self.path)

    async def probe(self, url, *, method="GET", follow_redirects=False,
                    max_redirects=MAX_REDIRECTS, timeout=DEFAULT_TIMEOUT,
                    headers=None, body=None, json_body=None, auth=None,
                    sample_bytes=262_144, cancel_check=None,
                    session_dir=None):
        if not self.available:
            from intelligence.http_engines.evidence import unavailable
            return unavailable(
                self.name, scope.normalise_target(url), url,
                detail="HTTPie is not installed", profile=PROFILE_API,
            )
        if session_dir is None:
            session_dir = os.getenv("DEIZZEN_HTTPIE_SESSION_DIR") or None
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
                    profile=PROFILE_API, engine_version=self.version,
                    reason=REASON_BLOCKED, error=error,
                )
                result.extra["peer_verified"] = False
                return result
            result = await self._once(
                current, parsed=parsed, ips=ips, method=method,
                timeout=timeout, headers=headers, body=body,
                json_body=json_body, auth=auth, sample_bytes=sample_bytes,
                session_dir=session_dir,
            )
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
        result.profile = PROFILE_API
        result.engine_version = self.version
        return result

    async def inspect_api(self, url, *, method="GET", headers=None, json_body=None,
                          timeout=DEFAULT_TIMEOUT, cancel_check=None):
        return await self.probe(
            url, method=method, headers=headers, json_body=json_body,
            follow_redirects=False, timeout=timeout, cancel_check=cancel_check,
        )

    async def _once(self, url, *, parsed, ips, method, timeout, headers, body,
                    json_body, auth, sample_bytes, session_dir):
        workdir = tempfile.mkdtemp(prefix="deizzen-httpie-")
        # HOME is private so a user .netrc is never read.  The Python user
        # site is added explicitly so the pinned HTTPie package is still found
        # when the environment itself was installed with ``pip --user``.
        env = {
            "HOME": workdir,
            "HTTPIE_CONFIG_DIR": os.path.join(workdir, "config"),
            "PYTHONPATH": os.pathsep.join(
                item for item in (
                    site.getusersitepackages(),
                    os.environ.get("PYTHONPATH"),
                ) if item
            ),
        }
        try:
            proxy = await PinnedProxy.start()
        except Exception as error:
            return ProbeResult(
                self.name, scope.normalise_target(url), url, profile=PROFILE_API,
                engine_version=self.version, reason="engine_error",
                error="pinning proxy unavailable: %s" % str(error)[:160],
            )
        session_path = None
        if session_dir:
            try:
                os.makedirs(session_dir, mode=0o700, exist_ok=True)
                os.chmod(session_dir, 0o700)
                session_path = os.path.join(
                    session_dir, scope.normalise_target(url).replace(":", "_") + ".json",
                )
            except OSError:
                session_path = None
        args = [
            self.path, "--ignore-stdin", "--pretty=none", "--print=hb",
            "--timeout", str(max(1, int(timeout))), "--verify=yes",
            "--proxy=http:" + proxy.url, "--proxy=https:" + proxy.url,
            str(method or "GET").upper(), url,
        ]
        for name, value in (headers or {}).items():
            args.append("%s:%s" % (str(name)[:60], str(value)[:200]))
        if json_body is not None:
            # HTTPie parses request items until the first data option, so the
            # content-type item must precede --raw.
            args.append("Content-Type:application/json")
            args += ["--raw", json.dumps(json_body, sort_keys=True)[:20000]]
        elif body is not None:
            args += ["--raw", str(body)[:20000]]
        if auth:
            # The argv is visible to the same OS user; it is never placed in
            # evidence, logs or a report.
            args += ["--auth", "%s:%s" % (auth[0], auth[1])]
        if session_path:
            args += ["--session", session_path]
        started = time.perf_counter()
        try:
            stdout, stderr, code, timed_out = await process.run_process(
                args, timeout=max(3, int(timeout) + 5), env_extra=env,
            )
        finally:
            if session_path:
                try:
                    os.chmod(session_path, 0o600)
                except OSError:
                    pass
            process.cleanup(workdir)
            await proxy.close()
        text = stdout.decode("utf-8", "replace")
        stderr_text = stderr.decode("utf-8", "replace").strip()
        status, header_map, response_body, http_version = parse_response(text)
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        if timed_out:
            reason, error = "timeout", "HTTPie request timed out"
        elif status is None:
            reason = "connect_failed" if code else "no_response"
            error = (stderr_text or text).strip().splitlines()[-1][:200] if (stderr_text or text).strip() else "HTTPie returned no response"
        else:
            reason, error = None, None
        safe = safe_headers(header_map)
        result = ProbeResult(
            self.name, scope.normalise_target(url), url, profile=PROFILE_API,
            engine_version=self.version, final_url=url, status=status,
            reason=reason, headers=safe,
            content_type=header_map.get("content-type"),
            body_bytes=len(response_body.encode("utf-8", "replace")),
            body_sample=response_body.encode("utf-8", "replace")[:sample_bytes],
            body_sha256=body_digest(response_body) if response_body else None,
            title=body_title(response_body),
            http_version=http_version,
            timings={"total_ms": elapsed_ms, "wall_ms": elapsed_ms},
            truncated=len(response_body) > sample_bytes,
            error=error,
            engine_command="http --print=hb %s %s" % (
                str(method or "GET").upper(), sanitize_url(url),
            ),
        )
        observed = list(proxy.connected_addresses)
        result.extra["peer_verified"] = bool(observed)
        result.extra["resolved_addresses"] = list(ips or [])[:4]
        result.extra["connected_addresses"] = observed[:4]
        result.extra["proxy_pinned"] = bool(observed)
        result.extra["session"] = bool(session_path)
        if observed:
            result.ip = observed[-1]
        return result
