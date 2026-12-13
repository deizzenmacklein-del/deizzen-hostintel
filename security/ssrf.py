"""SSRF protection helpers with connection-level IP pinning.

Every outbound connection is made to an IP that was validated in the same
operation.  The original hostname is used only for the Host header and for
TLS SNI / certificate verification.  Ordinary hostname resolution is never
used at connect time, so DNS rebinding cannot move the connection.

Proxy environment variables are not used: ``asyncio.open_connection`` does
not read HTTP(S)_PROXY, and this module never creates a connection pool.
"""
import asyncio
import ipaddress
import json
import re
import socket
import ssl
import time
import zlib
from urllib.parse import urljoin, urlparse

# Special-purpose networks that must never be reached.
BLOCKED_NETWORKS = [
    # IPv4
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),   # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # link-local + metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"), # TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # TEST-NET-3
    ipaddress.ip_network("224.0.0.0/4"),      # multicast
    ipaddress.ip_network("240.0.0.0/4"),      # reserved
    ipaddress.ip_network("255.255.255.255/32"),
    # IPv6
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("100::/64"),
    ipaddress.ip_network("2001:db8::/32"),    # documentation
    ipaddress.ip_network("fc00::/7"),         # unique local
    ipaddress.ip_network("fe80::/10"),        # link-local
    ipaddress.ip_network("ff00::/8"),         # multicast
    ipaddress.ip_network("2001::/32"),        # Teredo (treat as risky)
    ipaddress.ip_network("2001:2::/48"),      # benchmarking
    ipaddress.ip_network("2002::/16"),        # 6to4 (can wrap private IPv4)
    ipaddress.ip_network("3fff::/20"),        # documentation (RFC 9637)
]

CLOUD_METADATA_IPS = {"169.254.169.254", "fd00:ec2::254"}

APPROVED_PORTS = (80, 443, 8080, 8443)
DEFAULT_DNS_TIMEOUT = 10
MAX_HEADER_BYTES = 65536
MAX_URL_LENGTH = 4096
MAX_HOSTNAME_LENGTH = 253
DNS_CONCURRENCY = 20

# Per-event-loop DNS limit.  Keeps concurrent lookups bounded.
_dns_semaphores = {}


def _dns_semaphore():
    loop = asyncio.get_running_loop()
    key = id(loop)
    sem = _dns_semaphores.get(key)
    if sem is None:
        sem = asyncio.Semaphore(DNS_CONCURRENCY)
        _dns_semaphores[key] = sem
    return sem


def _is_blocked_address(addr):
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return True
    # IPv4-mapped IPv6
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return _is_blocked_address(str(ip.ipv4_mapped))
    if str(ip) in CLOUD_METADATA_IPS:
        return True
    for net in BLOCKED_NETWORKS:
        if ip in net:
            return True
    if ip.is_loopback or ip.is_private or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return True
    return False


def is_private_ip(ip_str):
    """Return True if the address is private or otherwise blocked."""
    return _is_blocked_address(ip_str)


def _check_ip_list(ips):
    """Validate a resolved IP list. Returns (ok, ips, error)."""
    if not ips:
        return False, [], "no_addresses"
    for ip in ips:
        if _is_blocked_address(ip):
            # Any blocked answer rejects the whole set (mixed answers).
            return False, ips, "blocked_or_private_ip"
    return True, ips, None


def _literal_ip(hostname):
    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        return None


def resolve_and_check(hostname):
    """Synchronous resolve + validate. Use only outside the event loop.

    Returns (ok, ips, error).
    """
    hostname = (hostname or "").strip()
    if not hostname:
        return False, [], "empty_hostname"
    if _literal_ip(hostname):
        if _is_blocked_address(hostname):
            return False, [hostname], "blocked_ip"
        return True, [hostname], None
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except Exception as e:
        return False, [], str(e)
    ips = []
    seen = set()
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return _check_ip_list(ips)


async def resolve_and_check_async(hostname, timeout=None):
    """Async resolve + validate. Never blocks the event loop.

    Uses the loop's bounded resolver executor, with an extra semaphore so a
    burst of lookups cannot exhaust it.  Returns (ok, ips, error).
    """
    hostname = (hostname or "").strip()
    if not hostname:
        return False, [], "empty_hostname"
    if _literal_ip(hostname):
        if _is_blocked_address(hostname):
            return False, [hostname], "blocked_ip"
        return True, [hostname], None
    loop = asyncio.get_running_loop()
    timeout = timeout or DEFAULT_DNS_TIMEOUT
    try:
        async with _dns_semaphore():
            infos = await asyncio.wait_for(
                loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM),
                timeout=timeout,
            )
    except asyncio.TimeoutError:
        return False, [], "dns_timeout"
    except asyncio.CancelledError:
        raise
    except Exception as e:
        return False, [], f"dns_error: {e}"
    ips = []
    seen = set()
    for info in infos:
        ip = info[4][0]
        if ip not in seen:
            seen.add(ip)
            ips.append(ip)
    return _check_ip_list(ips)


def _validate_url_syntax(url):
    """Check scheme, host, port and userinfo. No DNS. Returns (ok, parsed, error)."""
    if not url or not isinstance(url, str):
        return False, None, "empty_url"
    url = url.strip()
    if len(url) > MAX_URL_LENGTH:
        return False, None, "url_too_long"
    try:
        parsed = urlparse(url)
    except Exception as e:
        return False, None, str(e)
    if parsed.scheme not in ("http", "https"):
        return False, None, "unsupported_scheme"
    if not parsed.hostname:
        return False, None, "missing_host"
    # Reject control characters and header injection before any header is built.
    if any(c in url for c in "\r\n\t"):
        return False, None, "control_character"
    try:
        ascii_host = parsed.hostname.encode("idna").decode("ascii")
    except Exception:
        return False, None, "invalid_hostname"
    if len(ascii_host) > MAX_HOSTNAME_LENGTH:
        return False, None, "hostname_too_long"
    if not re.match(r"^[a-z0-9._:-]+$", ascii_host):
        return False, None, "invalid_hostname"
    try:
        port = parsed.port
    except ValueError:
        return False, None, "invalid_port"
    if port is None:
        port = 443 if parsed.scheme == "https" else 80
    if port not in APPROVED_PORTS:
        return False, None, "port_not_allowed"
    if parsed.username or parsed.password:
        return False, None, "userinfo_not_allowed"
    # Use the ASCII (IDNA) form for DNS, Host header and TLS SNI.
    netloc = ascii_host if ":" not in ascii_host else f"[{ascii_host}]"
    if parsed.port is not None:
        netloc = f"{netloc}:{parsed.port}"
    parsed = parsed._replace(netloc=netloc)
    return True, parsed, None


def validate_url(url):
    """Synchronous URL validation (resolves DNS). Returns (ok, parsed, error)."""
    ok, parsed, err = _validate_url_syntax(url)
    if not ok:
        return False, parsed, err
    ok, ips, err = resolve_and_check(parsed.hostname)
    if not ok:
        return False, parsed, err or "blocked_destination"
    return True, parsed, None


async def validate_url_async(url, dns_timeout=None):
    """Async URL validation. Returns (ok, parsed, ips, error)."""
    ok, parsed, err = _validate_url_syntax(url)
    if not ok:
        return False, parsed, [], err
    ok, ips, err = await resolve_and_check_async(parsed.hostname, timeout=dns_timeout)
    if not ok:
        return False, parsed, ips, err or "blocked_destination"
    return True, parsed, ips, None


def check_redirect_destination(url):
    """Validate a redirect destination URL. Returns (ok, error)."""
    ok, parsed, err = validate_url(url)
    if not ok:
        return False, err
    return True, None


def _default_port(parsed):
    return 443 if parsed.scheme == "https" else 80


def _host_header(parsed):
    host = parsed.hostname
    if ":" in host:  # IPv6 literal
        host = f"[{host}]"
    port = parsed.port
    if port is not None and port != _default_port(parsed):
        host = f"{host}:{port}"
    return host


def _request_path(parsed):
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    return path


class PinnedResponse:
    def __init__(self, status_code, headers, content, url, method="GET"):
        self.status_code = status_code
        self.headers = headers
        self.content = content if isinstance(content, (bytes, bytearray)) else (content or "").encode()
        self.url = url
        self.method = method
        self.truncated = False
        self.text = self.content.decode("utf-8", errors="replace")

    @property
    def status(self):
        return self.status_code

    def json(self):
        return json.loads(self.text)


def _decode_chunked(raw, max_bytes):
    """Decode a chunked transfer body, up to max_bytes."""
    out = bytearray()
    pos = 0
    while pos < len(raw) and len(out) < max_bytes:
        nl = raw.find(b"\r\n", pos)
        if nl == -1:
            break
        size_line = raw[pos:nl].split(b";", 1)[0].strip()
        try:
            size = int(size_line, 16)
        except ValueError:
            break
        pos = nl + 2
        if size == 0:
            break
        chunk = raw[pos:pos + size]
        out.extend(chunk)
        pos += size + 2
    return bytes(out[:max_bytes])


def _decompress(body, encoding, max_bytes):
    """Bounded decompression for gzip/deflate. Returns (body, truncated)."""
    encoding = (encoding or "").lower().strip()
    if not body or encoding not in ("gzip", "x-gzip", "deflate"):
        return body, False
    try:
        if encoding in ("gzip", "x-gzip"):
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
        else:
            d = zlib.decompressobj()
        out = d.decompress(body, max_bytes)
        truncated = bool(d.unconsumed_tail)
        return out, truncated
    except Exception:
        return body, False


async def _open_connection(ip, port, ssl=None, server_hostname=None):
    """Single indirection point for the pinned connection.

    Tests patch this to inspect the exact destination.  Production always
    goes to ``asyncio.open_connection`` with the validated IP.
    """
    return await asyncio.open_connection(
        ip, port, ssl=ssl, server_hostname=server_hostname
    )


async def _read_http_response(reader, max_bytes, max_header_bytes, method,
                              first_byte=None):
    """Parse one HTTP/1.1 response. Returns (status, headers, body, error)."""
    data = bytearray()
    while b"\r\n\r\n" not in data:
        chunk = await reader.read(4096)
        if not chunk:
            break
        if first_byte is not None and first_byte.get("at") is None:
            first_byte["at"] = time.perf_counter()
        data.extend(chunk)
        if len(data) > max_header_bytes:
            return None, None, b"", "headers_too_large", False
    if b"\r\n\r\n" not in data:
        return None, None, b"", "invalid_response", False
    header_bytes, _, rest = data.partition(b"\r\n\r\n")
    text = header_bytes.decode("latin-1", errors="replace")
    lines = text.split("\r\n")
    parts = lines[0].split(" ", 2)
    try:
        status_code = int(parts[1])
    except (IndexError, ValueError):
        return None, None, b"", "invalid_status_line", False
    headers = {}
    for ln in lines[1:]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            key = k.strip().lower()
            val = v.strip()
            if key in headers:
                headers[key] = headers[key] + ", " + val
            else:
                headers[key] = val
    if method == "HEAD" or status_code in (204, 304):
        return status_code, headers, b"", None, False

    body = bytearray(rest)
    cl = headers.get("content-length")
    too_large = False
    if cl and cl.isdigit():
        target = int(cl)
        if target > max_bytes:
            too_large = True
            target = max_bytes
        while len(body) < target:
            chunk = await reader.read(min(8192, target - len(body)))
            if not chunk:
                break
            body.extend(chunk)
    else:
        while len(body) < max_bytes:
            try:
                chunk = await asyncio.wait_for(reader.read(8192), timeout=1.0)
            except asyncio.TimeoutError:
                break
            if not chunk:
                break
            body.extend(chunk)
    if len(body) > max_bytes:
        body = body[:max_bytes]
    raw = bytes(body)
    if "chunked" in (headers.get("transfer-encoding") or "").lower():
        raw = _decode_chunked(raw, max_bytes)
    raw, dtrunc = _decompress(raw, headers.get("content-encoding"), max_bytes)
    return status_code, headers, raw, ("response_too_large" if too_large else None), (dtrunc or too_large)


async def _read_http_response_checked(reader, max_bytes, method, first_byte=None):
    return await _read_http_response(
        reader, max_bytes, MAX_HEADER_BYTES, method, first_byte=first_byte,
    )


async def pinned_fetch(url, timeout=15, max_redirects=5, max_bytes=1_000_000,
                       method="GET", dns_timeout=None, trace=None, timings=None):
    """Fetch a URL with DNS validation and connection-level IP pinning.

    Returns ``(response, redirect_chain, error)``.  The connection always goes
    to a validated IP.  There is no hostname fallback and no retry with a
    different address.  Redirects are validated and resolved again before
    their connection is opened.

    When ``trace`` is a list, one entry per response read is appended to it:
    ``{"url", "status", "location"}``.  This is the real hop evidence used by
    redirect intelligence; it never changes which connection is opened.

    When ``timings`` is a dict, the first response byte and the elapsed time to
    that byte are recorded for the first hop.  These are measurements, not
    estimates.
    """
    method = (method or "GET").upper()
    if method not in ("GET", "HEAD", "OPTIONS"):
        return None, [url], "method_not_allowed"
    ok, parsed, ips, err = await validate_url_async(url, dns_timeout=dns_timeout)
    if not ok:
        return None, [url], err
    chain = [url]
    current = url
    visited = {url}
    for _ in range(max_redirects + 1):
        hop_started = time.perf_counter()
        connect_ip = ips[0]
        port = parsed.port if parsed.port is not None else _default_port(parsed)
        ctx = None
        server_hostname = None
        if parsed.scheme == "https":
            ctx = ssl.create_default_context()  # CERT_REQUIRED + check_hostname
            server_hostname = parsed.hostname
        writer = None
        try:
            reader, writer = await asyncio.wait_for(
                _open_connection(
                    connect_ip, port, ssl=ctx, server_hostname=server_hostname
                ),
                timeout=timeout,
            )
        except asyncio.CancelledError:
            raise
        except Exception as e:
            return None, chain, f"connect_failed: {e}"
        connect_ms = int((time.perf_counter() - hop_started) * 1000)

        req = (
            f"{method} {_request_path(parsed)} HTTP/1.1\r\n"
            f"Host: {_host_header(parsed)}\r\n"
            f"User-Agent: DEIZZEN-HOSTINTEL\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n"
            f"\r\n"
        )
        try:
            request_started = time.perf_counter()
            first_byte = {}
            writer.write(req.encode("latin-1"))
            await writer.drain()
            status_code, headers, body, rerr, truncated = await asyncio.wait_for(
                _read_http_response_checked(
                    reader, max_bytes, method, first_byte=first_byte,
                ),
                timeout=timeout,
            )
            if timings is not None:
                if first_byte.get("at") is not None:
                    timings.setdefault(
                        "ttfb_ms", int((first_byte["at"] - request_started) * 1000)
                    )
        except asyncio.CancelledError:
            raise
        except Exception as e:
            return None, chain, f"read_failed: {e}"
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        if status_code is None:
            return None, chain, rerr or "invalid_response"
        if trace is not None:
            trace.append({
                "url": current,
                "status": status_code,
                "location": (headers or {}).get("location"),
                "connect_ms": connect_ms,
                "elapsed_ms": int((time.perf_counter() - hop_started) * 1000),
            })
        resp = PinnedResponse(status_code, headers or {}, body or b"", current, method=method)
        resp.truncated = bool(truncated)
        if rerr and rerr != "response_too_large":
            return None, chain, rerr

        if status_code in (301, 302, 303, 307, 308):
            loc = (headers or {}).get("location")
            if not loc:
                return resp, chain, None
            nxt = urljoin(current, loc)
            if nxt in visited:
                return None, chain, "redirect_loop"
            # RFC 9110: 303 asks the client to switch to GET.  HEAD stays HEAD.
            # 301/302/307/308 preserve the method for GET, HEAD and OPTIONS.
            if status_code == 303 and method != "HEAD":
                method = "GET"
            # Validate and resolve the next hop before any connection attempt.
            vok, nparsed, nips, verr = await validate_url_async(nxt, dns_timeout=dns_timeout)
            if not vok:
                return None, chain, verr or "blocked_redirect"
            visited.add(nxt)
            chain.append(nxt)
            current = nxt
            parsed = nparsed
            ips = nips
            continue
        return resp, chain, None
    return None, chain, "too_many_redirects"


async def safe_fetch(url, timeout=15, max_redirects=5, max_bytes=1_000_000):
    """Compatibility alias. Delegates to the pinned transport."""
    return await pinned_fetch(url, timeout=timeout, max_redirects=max_redirects, max_bytes=max_bytes)
