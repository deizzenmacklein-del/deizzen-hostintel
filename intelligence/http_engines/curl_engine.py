"""Priority-1 HTTP engine: curl / libcurl.

Every request is a single-hop ``curl`` process started without a shell.  The
connection target is pinned with ``--resolve host:port:IP`` so curl connects to
the address that the scope gate validated, while the real Host header and TLS
SNI are preserved.  Redirects are followed by this module, not by curl, so each
destination passes the same validation before it is requested.

Only ``http`` and ``https`` are permitted (``--proto =http,https``), the user's
``.curlrc`` is disabled (``-q``), the response size and time are bounded, and a
cancelled coroutine kills its process instead of leaving it running.
"""
from __future__ import annotations

import asyncio
import os
import ssl
import tempfile
import time
from urllib.parse import urljoin

from intelligence.http_engines import capabilities, process, scope
from intelligence.http_engines.evidence import (
    ENGINE_CURL, PROFILE_DETAIL, REASON_BLOCKED, REASON_CONNECT,
    REASON_TIMEOUT, USER_AGENT, ProbeResult, body_digest, body_title,
    safe_headers,
)

CURL_MARKER = "__DEIZZEN_CURL__"
WRITE_OUT = (
    CURL_MARKER
    + "%{http_code}\t%{remote_ip}\t%{time_namelookup}\t%{time_connect}\t"
      "%{time_appconnect}\t%{time_starttransfer}\t%{time_total}\t"
      "%{size_download}\t%{content_type}\t%{url_effective}\t"
      "%{num_redirects}\t%{http_version}\t%{ssl_verify_result}\t%{exitcode}"
)

MAX_BYTES = 1_000_000
SAMPLE_BYTES = 4096
DEFAULT_TIMEOUT = 15
DEFAULT_CONNECT_TIMEOUT = 8
MAX_REDIRECTS = 5

EXIT_REASONS = {
    1: "unsupported_protocol",
    3: "invalid_url",
    6: "dns_error",
    7: REASON_CONNECT,
    28: REASON_TIMEOUT,
    35: "tls_error",
    47: "redirect_limit",
    52: "empty_response",
    55: "send_failed",
    56: "receive_failed",
    60: "tls_verify_failed",
    63: "size_exceeded",
}


def _scope_failure_reason(error):
    """Map scope-gate diagnostics without weakening the scope decision."""
    detail = str(error or "").lower()
    if "dns_timeout" in detail or "timed out" in detail or "timeout" in detail:
        return "dns_timeout"
    if "dns_error" in detail or "nxdomain" in detail or "no address" in detail or "name or service" in detail:
        return "dns_error"
    if "port_not_allowed" in detail or "port not allowed" in detail:
        return "port_not_allowed"
    if "blocked_ip" in detail or "private" in detail or "loopback" in detail or "link-local" in detail:
        return "blocked_ip"
    return REASON_BLOCKED


def cookie_attributes(value):
    """Cookie attributes without the cookie value.

    A report needs the name, domain, expiry and flags, never the secret value.
    Repeated headers are separated before a new ``name=`` token; an Expires
    date also contains a comma, so a plain comma split would break it.
    """
    import re
    cookies = []
    for segment in re.split(r",\s*(?=[^;,]+=)", str(value or "")):
        parts = [part.strip() for part in segment.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0].strip()
        if not name:
            continue
        cookie = {
            "name": name, "secure": False, "httponly": False,
            "samesite": None, "path": None, "domain": None,
            "expires": None, "max_age": None,
        }
        for attribute in parts[1:]:
            low = attribute.lower()
            if low == "secure":
                cookie["secure"] = True
            elif low == "httponly":
                cookie["httponly"] = True
            elif "=" in attribute:
                key, attr_value = attribute.split("=", 1)
                key = key.strip().lower()
                if key in ("expires", "max-age", "path", "domain", "samesite"):
                    cookie["max_age" if key == "max-age" else key] = attr_value.strip()
        cookies.append(cookie)
    return cookies


def _reason_for(exit_code, stderr):
    if exit_code in EXIT_REASONS:
        return EXIT_REASONS[exit_code]
    text = (stderr or "").strip().splitlines()
    if text:
        return text[-1][:120]
    return "curl_exit_%s" % exit_code if exit_code else REASON_CONNECT


def parse_headers(text):
    """Status and headers from a ``curl -D`` header dump."""
    status = None
    headers = {}
    for line in str(text or "").splitlines():
        if line.startswith("HTTP/"):
            parts = line.split()
            try:
                code = int(parts[1])
            except (IndexError, ValueError):
                continue
            # A 1xx interim response is followed by the real one.
            if code >= 200:
                status = code
            headers = {}
            continue
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        name = name.strip().lower()
        value = value.strip()
        if not name:
            continue
        headers[name] = (
            headers[name] + ", " + value if name in headers else value
        )
    return status, headers


def parse_metrics(stdout):
    """The measured write-out fields, or ``None`` when curl did not emit them."""
    for line in str(stdout or "").splitlines():
        if not line.startswith(CURL_MARKER):
            continue
        fields = line[len(CURL_MARKER):].split("\t")
        if len(fields) < 14:
            return None
        keys = (
            "http_code", "remote_ip", "time_namelookup", "time_connect",
            "time_appconnect", "time_starttransfer", "time_total",
            "size_download", "content_type", "url_effective", "num_redirects",
            "http_version", "ssl_verify_result", "exitcode",
        )
        return dict(zip(keys, fields))
    return None


def _float(value, scale=1000.0):
    try:
        return round(float(value) * scale, 1)
    except (TypeError, ValueError):
        return None


class CurlEngine:
    """Single and multi-request curl execution with measured evidence."""

    name = ENGINE_CURL

    def __init__(self, path=None):
        self.path = path or capabilities.curl_path()
        self.version = capabilities.curl_version()

    @property
    def available(self):
        return bool(self.path)

    async def _run(self, args, timeout):
        """Run one curl process.  Cancellation kills it."""
        stdout, stderr, code, timed_out = await process.run_process(
            [self.path] + list(args), timeout=timeout,
        )
        return stdout, stderr, 28 if timed_out else code

    def _base_args(self, parsed, ip, timeout, connect_timeout,
                   max_filesize=MAX_BYTES, limit_rate=None, accept="*/*"):
        port = parsed.port or scope.default_port(parsed.scheme)
        host = parsed.hostname
        resolved = "%s:%d:%s" % (host, port, ip)
        if ":" in host and not host.startswith("["):
            resolved = "[%s]:%d:%s" % (host, port, ip)
        return [
            "-q", "-sS",
            "--proto", "=http,https",
            "--connect-timeout", str(int(connect_timeout)),
            "--max-time", str(int(timeout)),
            "--max-redirs", "0",
            "--max-filesize", str(int(max_filesize)),
            "--resolve", resolved,
            "-H", "User-Agent: " + USER_AGENT,
            "-H", "Accept: " + str(accept or "*/*")[:120],
        ] + (["--limit-rate", str(int(limit_rate))] if limit_rate else [])

    async def probe(self, url, *, profile=PROFILE_DETAIL, follow_redirects=False,
                    max_redirects=MAX_REDIRECTS, timeout=DEFAULT_TIMEOUT,
                    method="GET", compressed=False, http_version=None,
                    sample_bytes=SAMPLE_BYTES, accept=None, extra_headers=None,
                    byte_range=None, cancel_check=None, ip_override=None,
                    limit_rate=None, max_filesize=None):
        """Probe one URL and return a :class:`ProbeResult`.

        A scope rejection returns a distinct reason such as ``dns_error``,
        ``dns_timeout``, ``blocked_ip``, ``port_not_allowed`` or
        ``blocked_destination`` with no status: a refused request is not a
        negative HTTP finding.
        """
        started = time.perf_counter()
        if not self.available:
            from intelligence.http_engines.evidence import unavailable
            return unavailable(
                self.name, scope.normalise_target(url), url,
                detail="curl is not installed", profile=profile,
            )
        hops = []
        visited = set()
        current = url
        result = None
        while True:
            if cancel_check is not None and cancel_check():
                raise asyncio.CancelledError()
            visited.add(current)
            resolve_started = time.perf_counter()
            ok, parsed, ips, error = await scope.authorize_url(current)
            # The connection uses this resolution because the address is pinned
            # with --resolve, so this is the real DNS time of the hop.  curl's
            # own time_namelookup is near zero and is not reported.
            resolve_ms = round((time.perf_counter() - resolve_started) * 1000, 1)
            if not ok:
                if result is None:
                    result = ProbeResult(
                        self.name, scope.normalise_target(current), current,
                        profile=profile, engine_version=self.version,
                        reason=_scope_failure_reason(error), error=error,
                    )
                    result.timings = {"total_ms": int((time.perf_counter() - started) * 1000)}
                else:
                    result.reason = _scope_failure_reason(error)
                    result.error = "%s: %s" % (scope.sanitize_url(current), error)
                break
            connect_ip = ip_override if (ip_override and not hops) else ips[0]
            result = await self._request_once(
                current, parsed, connect_ip, profile=profile, timeout=timeout,
                method=method, compressed=compressed, http_version=http_version,
                sample_bytes=sample_bytes, accept=accept, extra_headers=extra_headers,
                byte_range=byte_range, limit_rate=limit_rate,
                max_filesize=max_filesize,
            )
            result.redirects = list(hops)
            result.timings["dns_ms"] = resolve_ms
            location = (result.headers or {}).get("location")
            if not (follow_redirects and result.status in (301, 302, 303, 307, 308)
                    and location):
                break
            target_url = urljoin(current, location)
            allowed, redirect_error = scope.redirect_allowed(
                current, target_url, visited, max_redirects, hops,
            )
            if not allowed:
                result.reason = redirect_error
                result.error = "redirect to %s rejected (%s)" % (
                    scope.sanitize_url(target_url), redirect_error,
                )
                break
            hops.append({
                "url": current,
                "status": result.status,
                "location": target_url,
            })
            current = target_url
        result.requested_urls = sorted(visited)
        if result.timings.get("total_ms") is None:
            result.timings["total_ms"] = int((time.perf_counter() - started) * 1000)
        result.timings["wall_ms"] = int((time.perf_counter() - started) * 1000)
        result.profile = profile
        result.engine_version = self.version
        return result

    async def _request_once(self, url, parsed, ip, *, profile, timeout, method,
                            compressed, http_version, sample_bytes, accept,
                            extra_headers, byte_range, limit_rate=None,
                            max_filesize=None):
        """One HTTP request to one validated address."""
        directory = tempfile.mkdtemp(prefix="deizzen-curl-")
        header_path = os.path.join(directory, "headers.txt")
        body_path = os.path.join(directory, "body.bin")
        args = self._base_args(
            parsed, ip, timeout, DEFAULT_CONNECT_TIMEOUT,
            max_filesize=max_filesize or MAX_BYTES, limit_rate=limit_rate,
            accept=accept,
        )
        args += ["-D", header_path, "-o", body_path, "-w", WRITE_OUT]
        for name, value in (extra_headers or {}).items():
            args += ["-H", "%s: %s" % (str(name)[:60], str(value)[:200])]
        if compressed:
            args.append("--compressed")
        if http_version == "1.1":
            args.append("--http1.1")
        elif http_version == "2":
            args.append("--http2")
        if byte_range:
            args += ["-H", "Range: bytes=%s" % str(byte_range)[:40]]
        if str(method).upper() == "HEAD":
            args.append("--head")
        elif str(method).upper() != "GET":
            args += ["-X", str(method).upper()[:10]]
        args.append(url)
        started = time.perf_counter()
        try:
            stdout, stderr, code = await self._run(args, timeout=max(2, timeout + 5))
        except asyncio.CancelledError:
            process.cleanup(directory)
            raise
        try:
            metrics = parse_metrics(stdout.decode("utf-8", "replace"))
            stderr_text = stderr.decode("utf-8", "replace").strip()
            header_text = _read_text(header_path)
            body = process.read_limited(body_path, sample_bytes)
            header_status, headers = parse_headers(header_text)
            status = header_status
            if metrics:
                try:
                    measured = int(metrics.get("http_code") or 0)
                except ValueError:
                    measured = 0
                if measured:
                    status = measured
            exit_code = int(code or 0)
            error = None
            if status is None:
                error = _reason_for(exit_code, stderr_text)
            timings = {
                "dns_ms": _float((metrics or {}).get("time_namelookup")),
                "connect_ms": _float((metrics or {}).get("time_connect")),
                "tls_ms": _float((metrics or {}).get("time_appconnect")),
                "ttfb_ms": _float((metrics or {}).get("time_starttransfer")),
                "total_ms": _float((metrics or {}).get("time_total")),
                "wall_ms": int((time.perf_counter() - started) * 1000),
            }
            result = ProbeResult(
                self.name, scope.normalise_target(url), url, profile=profile,
                engine_version=self.version,
                final_url=(metrics or {}).get("url_effective") or url,
                status=status,
                reason=None if status is not None else error,
                headers=safe_headers(headers),
                content_type=(metrics or {}).get("content_type") or None,
                body_bytes=int((metrics or {}).get("size_download") or len(body)),
                body_sample=body,
                body_sha256=body_digest(body) if body else None,
                title=body_title(body),
                ip=(metrics or {}).get("remote_ip") or ip,
                http_version=(metrics or {}).get("http_version") or None,
                timings=timings,
                truncated=bool(
                    sample_bytes > 0
                    and int((metrics or {}).get("size_download") or 0) > len(body)
                    and len(body) >= sample_bytes
                ),
                error=error,
                engine_command="curl %s %s" % (
                    " ".join(args[:6]), scope.sanitize_url(url),
                ),
            )
            cookies = cookie_attributes(headers.get("set-cookie"))
            if cookies:
                result.extra["cookie_attributes"] = cookies
            if (metrics or {}).get("ssl_verify_result") not in (None, "", "0"):
                result.tls["verify_result"] = int(metrics["ssl_verify_result"])
                result.tls["verification"] = "VERIFY FAILED"
            return result
        finally:
            process.cleanup(directory)

    async def probe_many(self, urls, *, follow_redirects=False, timeout=DEFAULT_TIMEOUT,
                         max_concurrency=5, cancel_check=None, method="GET",
                         compressed=False, http_version=None):
        """Probe several URLs with bounded concurrency, keeping input order."""
        semaphore = asyncio.Semaphore(max(1, int(max_concurrency)))

        async def one(url):
            async with semaphore:
                return await self.probe(
                    url, follow_redirects=follow_redirects, timeout=timeout,
                    method=method, compressed=compressed,
                    http_version=http_version, cancel_check=cancel_check,
                )

        return await asyncio.gather(*(one(url) for url in urls))

    async def tls_inspect(self, host, port=443, timeout=10):
        """Certificate and protocol facts over a validated, pinned connection."""
        ok, ips, error = await scope.resolve_checked(host)
        if not ok:
            return {"status": "UNABLE TO VERIFY", "error": error}
        ip = ips[0]
        facts = {
            "status": "UNABLE TO VERIFY",
            "address": ip,
            "tls_version": None,
            "cipher": None,
            "verification": None,
            "subject": None,
            "issuer": None,
            "not_before": None,
            "not_after": None,
            "san": [],
            "error": None,
        }
        verified_ok = await _tls_connect(facts, host, ip, port, timeout, verify=True)
        if not verified_ok:
            # Capture the presented certificate over an explicitly unverified
            # connection so the reason can be reported.  It is never trusted.
            await _tls_connect(facts, host, ip, port, timeout, verify=False)
            facts["status"] = "CERTIFICATE INVALID"
        elif facts.get("subject"):
            facts["status"] = "CERTIFICATE VALID"
        return facts

    async def fetch_resource(self, url, *, timeout=10, follow_redirects=True,
                             max_redirects=3, sample_bytes=SAMPLE_BYTES * 32):
        return await self.probe(
            url, timeout=timeout, follow_redirects=follow_redirects,
            max_redirects=max_redirects, sample_bytes=sample_bytes,
        )


def _read_text(path):
    try:
        with open(path, "r", encoding="iso-8859-1", errors="replace") as handle:
            return handle.read(200_000)
    except OSError:
        return ""


async def _tls_connect(facts, host, ip, port, timeout, verify):
    """One TLS handshake.  Returns True when the verified handshake succeeded."""
    ctx = None
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                ip, port, ssl=ctx, server_hostname=None if _is_ip(host) else host,
            ),
            timeout=timeout,
        )
        ssl_object = writer.get_extra_info("ssl_object")
        if ssl_object is not None:
            facts["tls_version"] = ssl_object.version()
            cipher = ssl_object.cipher()
            facts["cipher"] = cipher[0] if cipher else None
            if verify:
                facts["verification"] = "TLS VERIFIED"
            cert = ssl_object.getpeercert() or {}
            if cert:
                facts.update(_certificate_facts(cert))
                if verify:
                    facts["status"] = "CERTIFICATE VALID"
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
        return bool(verify)
    except ssl.SSLCertVerificationError as error:
        facts["error"] = str(error)[:300]
        facts["verification"] = "TLS UNVERIFIED"
        return False
    except asyncio.TimeoutError:
        facts["error"] = "tls handshake timed out"
        return False
    except Exception as error:
        facts["error"] = str(error)[:300]
        return False
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


def _certificate_facts(cert):
    issuer = [
        value for rdn in cert.get("issuer") or () for key, value in rdn
        if key in ("organizationName", "commonName")
    ]
    subject = [
        value for rdn in cert.get("subject") or () for key, value in rdn
        if key == "commonName"
    ]
    return {
        "subject": ", ".join(subject) or None,
        "issuer": ", ".join(issuer) or None,
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "san": [
            str(value) for key, value in (cert.get("subjectAltName") or ())
            if key == "DNS" and value
        ],
    }


def _is_ip(value):
    try:
        import ipaddress
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False
