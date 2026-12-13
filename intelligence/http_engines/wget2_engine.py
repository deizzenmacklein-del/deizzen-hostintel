"""Resource retrieval engine: GNU Wget2.

Wget2 is used for bounded public resource collection (HTML, JSON, sitemap and
asset retrieval), not for redirect-chain diagnostics or TLS evidence.  Only one
request is made: redirects are not followed by Wget2, so every destination can
be validated by the shared scope gate before another request is made.  When a
caller needs a followed chain, the manager uses curl instead.

Wget2 cannot pin an address itself, so it uses the same short-lived loopback
proxy as HTTPie: the proxy resolves through the shared gate and connects to the
validated address.  The record reports the connected address and
``peer_verified`` only when the proxy actually carried the request.
"""
from __future__ import annotations

import asyncio
import os
import tempfile
import time

from intelligence.http_engines import capabilities, process, scope
from intelligence.http_engines.pinned_proxy import PinnedProxy
from intelligence.http_engines.evidence import (
    ENGINE_WGET2, PROFILE_RESOURCE, REASON_BLOCKED, ProbeResult, body_digest,
    body_title, safe_headers,
)

DEFAULT_TIMEOUT = 20
MAX_BYTES = 1_000_000


def parse_output(text):
    """Status, headers and final URL from one Wget2 ``-S`` run.

    Wget2 prints a ``# got header`` block, repeated ``name: value`` lines and a
    final ``HTTP response 200 [url]`` line.  Only real header lines are read;
    progress and banner lines never become headers.
    """
    status = None
    headers = {}
    final_url = None
    in_header = False
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if line.startswith("# got header"):
            in_header = True
            continue
        if line.startswith("HTTP response ") or line.startswith("HTTP ERROR response "):
            import re
            match = re.search(r"(?:HTTP(?: ERROR)? response)\s+(\d{3})", line)
            if match:
                status = int(match.group(1))
            if "[" in line and line.endswith("]"):
                final_url = line.rsplit("[", 1)[1][:-1]
            in_header = False
            continue
        if not in_header:
            continue
        if not line:
            in_header = False
            continue
        if line.startswith(":"):
            name, _, value = line.partition(":")
            name, value = name.strip(": ").lower(), value.strip()
            if not name and value.lower().startswith("status:"):
                try:
                    status = int(value.split(":", 1)[1].strip())
                except (IndexError, ValueError):
                    pass
                continue
        elif ":" in line:
            name, value = line.split(":", 1)
            name, value = name.strip().lower(), value.strip()
        else:
            continue
        if name in ("status", "http-status"):
            try:
                status = int(value)
            except ValueError:
                pass
            continue
        if name:
            headers[name] = (
                headers[name] + ", " + value if name in headers else value
            )
    return status, headers, final_url


class Wget2Engine:
    """Bounded public resource retrieval through GNU Wget2."""

    name = ENGINE_WGET2

    def __init__(self, path=None):
        self.path = path or capabilities.wget2_path()
        self.version = capabilities.wget2_version()

    @property
    def available(self):
        return bool(self.path)

    async def fetch(self, url, *, timeout=DEFAULT_TIMEOUT, max_bytes=MAX_BYTES,
                    sample_bytes=262_144, cancel_check=None,
                    accept_header=None):
        if not self.available:
            from intelligence.http_engines.evidence import unavailable
            return unavailable(
                self.name, scope.normalise_target(url), url,
                detail="GNU Wget2 is not installed", profile=PROFILE_RESOURCE,
            )
        if cancel_check is not None and cancel_check():
            raise asyncio.CancelledError()
        ok, _parsed, ips, error = await scope.authorize_url(url)
        if not ok:
            result = ProbeResult(
                self.name, scope.normalise_target(url), url,
                profile=PROFILE_RESOURCE, engine_version=self.version,
                reason=REASON_BLOCKED, error=error,
            )
            result.extra["peer_verified"] = False
            return result
        try:
            proxy = await PinnedProxy.start()
        except Exception as error:
            return ProbeResult(
                self.name, scope.normalise_target(url), url,
                profile=PROFILE_RESOURCE, engine_version=self.version,
                reason="engine_error",
                error="pinning proxy unavailable: %s" % str(error)[:160],
            )
        directory = tempfile.mkdtemp(prefix="deizzen-wget2-")
        body_path = os.path.join(directory, "body.bin")
        args = [
            self.path, "--no-config", "--progress=none", "--cookies=off",
            "--hsts=off", "--dns-cache=off", "--tries=1",
            "--http-proxy=" + proxy.url, "--https-proxy=" + proxy.url,
            "--timeout", str(max(1, int(timeout))),
            "--max-redirect=0",
            "--quota=%dm" % max(1, int(max_bytes // 1_000_000) or 1),
            "--save-content-on=200,204,301,302,303,307,308,400,401,403,404,405,410,429,500,502,503,504",
            "-S", "-O", body_path, url,
        ]
        if accept_header:
            args += ["--header=Accept: %s" % str(accept_header)[:120]]
        started = time.perf_counter()
        try:
            stdout, stderr, code, timed_out = await process.run_process(
                args, timeout=max(5, int(timeout) + 8),
            )
        except BaseException:
            process.cleanup(directory)
            await proxy.close()
            raise
        await proxy.close()
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        try:
            body = process.read_limited(body_path, sample_bytes)
            size = os.path.getsize(body_path) if os.path.exists(body_path) else len(body)
        finally:
            process.cleanup(directory)
        text = stdout.decode("utf-8", "replace")
        stderr_text = stderr.decode("utf-8", "replace")
        status, headers, final_url = parse_output(text + "\n" + stderr_text)
        if timed_out:
            reason, error = "timeout", "Wget2 request timed out"
        elif status is None:
            reason = "connect_failed" if code else "no_response"
            detail = (stderr_text or text).strip().splitlines()
            error = detail[-1][:200] if detail else "Wget2 returned no response"
        else:
            reason, error = None, None
        result = ProbeResult(
            self.name, scope.normalise_target(url), url, profile=PROFILE_RESOURCE,
            engine_version=self.version, final_url=final_url or url,
            status=status, reason=reason, headers=safe_headers(headers),
            content_type=headers.get("content-type"),
            body_bytes=size, body_sample=body,
            body_sha256=body_digest(body) if body else None,
            title=body_title(body),
            timings={"total_ms": elapsed_ms, "wall_ms": elapsed_ms},
            truncated=bool(size > len(body)),
            error=error,
            engine_command="wget2 -S -O <bounded> %s" % scope.sanitize_url(url),
        )
        observed = list(proxy.connected_addresses)
        result.extra["peer_verified"] = bool(observed)
        result.extra["resolved_addresses"] = list(ips or [])[:4]
        result.extra["connected_addresses"] = observed[:4]
        result.extra["proxy_pinned"] = bool(observed)
        if observed:
            result.ip = observed[-1]
        return result
