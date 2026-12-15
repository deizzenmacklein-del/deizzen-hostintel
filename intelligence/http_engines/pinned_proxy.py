"""A loopback HTTP/CONNECT proxy that pins every connection.

HTTPie, GNU Wget2 and oha cannot be told which address to connect to.  Instead
of accepting a second, unchecked DNS answer, they are pointed at this proxy.
The proxy resolves the requested hostname through the shared scope gate and
connects to that validated address; the tool never resolves the target itself.
Plain HTTP requests are rewritten to origin-form, HTTPS uses CONNECT, and every
destination is checked again before a connection is opened.

The proxy binds to 127.0.0.1 only.  It is started for one tool invocation and
closed immediately afterwards, so it does not widen the service's exposure.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urlsplit

from intelligence.http_engines import scope

CONNECT_TIMEOUT = 10
IO_CHUNK = 65_536


class PinnedProxy:
    """One short-lived loopback proxy with a validated, pinned upstream."""

    def __init__(self, server):
        self._server = server
        self.port = server.sockets[0].getsockname()[1]
        self.connected_addresses = []

    @property
    def url(self):
        return "http://127.0.0.1:%d" % self.port

    @classmethod
    async def start(cls):
        proxy = cls.__new__(cls)
        proxy._server = None
        proxy.connected_addresses = []
        server = await asyncio.start_server(proxy._handle, "127.0.0.1", 0)
        proxy._server = server
        proxy.port = server.sockets[0].getsockname()[1]
        return proxy

    async def close(self):
        if self._server is not None:
            self._server.close()
            try:
                await self._server.wait_closed()
            except Exception:
                pass
            self._server = None

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        await self.close()

    async def _handle(self, reader, writer):
        try:
            await asyncio.wait_for(self._serve(reader, writer), timeout=180)
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _serve(self, reader, writer):
        first = await asyncio.wait_for(reader.readline(), timeout=CONNECT_TIMEOUT)
        if not first:
            return
        parts = first.decode("latin-1", "replace").strip().split()
        if len(parts) < 2:
            return
        method, target = parts[0].upper(), parts[1]
        headers = await _read_headers(reader)
        if method == "CONNECT":
            await self._tunnel(target, reader, writer)
        else:
            await self._forward(method, target, headers, reader, writer)

    async def _tunnel(self, target, reader, writer):
        host, port = _split_host_port(target)
        if not host:
            await _fail(writer, 400, "bad CONNECT target")
            return
        ok, _parsed, ips, error = await scope.authorize_url(
            "https://%s:%d/" % (_bracket(host), port)
        )
        if not ok:
            await _fail(writer, 403, error or "blocked destination")
            return
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(ips[0], port), timeout=CONNECT_TIMEOUT,
            )
        except Exception:
            await _fail(writer, 502, "upstream connection failed")
            return
        self.connected_addresses.append(ips[0])
        writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await writer.drain()
        await asyncio.gather(
            _pipe(reader, upstream_writer),
            _pipe(upstream_reader, writer),
            return_exceptions=True,
        )

    async def _forward(self, method, target, headers, reader, writer):
        url = target if "://" in target else "http://" + target
        try:
            parts = urlsplit(url)
            port = parts.port or 80
        except ValueError:
            await _fail(writer, 400, "bad proxy target")
            return
        if not parts.hostname:
            await _fail(writer, 400, "bad proxy target")
            return
        ok, parsed, ips, error = await scope.authorize_url(
            "http://%s:%d/" % (_bracket(parts.hostname), port)
        )
        if not ok:
            await _fail(writer, 403, error or "blocked destination")
            return
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(ips[0], port), timeout=CONNECT_TIMEOUT,
            )
        except Exception:
            await _fail(writer, 502, "upstream connection failed")
            return
        self.connected_addresses.append(ips[0])
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        lines = ["%s %s HTTP/1.1" % (method, path)]
        lowered = {name.lower(): value for name, value in headers}
        for name, value in headers:
            if name.lower() in ("proxy-connection", "proxy-authorization"):
                continue
            if name.lower() == "connection":
                continue
            lines.append("%s: %s" % (name, value))
        if "host" not in lowered:
            lines.append("Host: %s" % (parts.netloc or parts.hostname))
        lines.append("Connection: close")
        upstream_writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace"))
        length = _content_length(lowered)
        if length:
            body = await reader.readexactly(length)
            upstream_writer.write(body)
        await upstream_writer.drain()
        await _pipe(upstream_reader, writer, close_write=True)
        try:
            upstream_writer.close()
        except Exception:
            pass


def _split_host_port(target):
    try:
        if target.startswith("["):
            host, _, rest = target[1:].partition("]")
            port = int(rest.lstrip(":") or 443)
            return host, port
        host, _, port = target.rpartition(":")
        if not host:
            return target, 443
        return host, int(port or 443)
    except ValueError:
        return "", 443


def _bracket(host):
    return "[%s]" % host if ":" in str(host) else host


def _content_length(headers):
    try:
        return int(headers.get("content-length") or 0)
    except (TypeError, ValueError):
        return 0


async def _read_headers(reader):
    headers = []
    while True:
        line = await asyncio.wait_for(reader.readline(), timeout=CONNECT_TIMEOUT)
        if not line or line in (b"\r\n", b"\n"):
            break
        if b":" not in line:
            continue
        name, value = line.decode("latin-1", "replace").split(":", 1)
        headers.append((name.strip(), value.strip()))
    return headers


async def _pipe(source, destination, close_write=False):
    try:
        while True:
            chunk = await source.read(IO_CHUNK)
            if not chunk:
                break
            destination.write(chunk)
            await destination.drain()
    except Exception:
        pass
    finally:
        try:
            if close_write:
                destination.write_eof()
            else:
                destination.close()
        except Exception:
            pass


async def _fail(writer, status, message):
    body = str(message or "").encode("utf-8", "replace")[:200]
    writer.write(
        ("HTTP/1.1 %d Error\r\nContent-Length: %d\r\nConnection: close\r\n\r\n"
         % (status, len(body))).encode("latin-1")
        + body
    )
    try:
        await writer.drain()
    except Exception:
        pass
