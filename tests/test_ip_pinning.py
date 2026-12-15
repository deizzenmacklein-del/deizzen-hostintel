"""Transport-level IP-pinning tests.

These are mocked-transport tests: the DNS resolver and ``_open_connection``
are replaced so the test can inspect the exact destination, TLS context and
request bytes.  A separate real-network check is described in the report.
"""
import ssl

import security.ssrf as ssrf

PUBLIC_A = "93.184.216.34"
PUBLIC_B = "93.184.216.35"
PUBLIC_V6 = "2606:4700:4700::1111"


class FakeReader:
    def __init__(self, data):
        self.buf = data

    async def read(self, n=-1):
        if n is None or n < 0:
            n = len(self.buf)
        chunk = self.buf[:n]
        self.buf = self.buf[n:]
        return chunk


class FakeWriter:
    def __init__(self):
        self.data = b""
        self.closed = False

    def write(self, data):
        self.data += data

    async def drain(self):
        pass

    def close(self):
        self.closed = True

    async def wait_closed(self):
        pass


def http_ok(body=b"ok", extra=""):
    return (
        b"HTTP/1.1 200 OK\r\nContent-Length: " + str(len(body)).encode()
        + b"\r\n" + extra.encode() + b"\r\n" + body
    )


def http_redirect(location):
    return (
        b"HTTP/1.1 302 Found\r\nLocation: " + location.encode()
        + b"\r\nContent-Length: 0\r\n\r\n"
    )


def install_dns(monkeypatch, mapping):
    calls = []

    async def fake_resolve(host, timeout=None):
        calls.append(host)
        ips = mapping(host) if callable(mapping) else mapping.get(host)
        if not ips:
            return False, [], "dns_error: not found"
        return ssrf._check_ip_list(list(ips))

    monkeypatch.setattr(ssrf, "resolve_and_check_async", fake_resolve)
    return calls


def install_transport(monkeypatch, responses, fail=False):
    conns = []
    queue = list(responses)

    async def fake_open(ip, port, ssl=None, server_hostname=None):
        writer = FakeWriter()
        conns.append({
            "ip": ip, "port": port, "ssl": ssl,
            "server_hostname": server_hostname, "writer": writer,
        })
        if fail:
            raise ConnectionRefusedError("refused")
        data = queue.pop(0) if queue else http_ok()
        return FakeReader(data), writer

    monkeypatch.setattr(ssrf, "_open_connection", fake_open)
    return conns


async def test_connection_uses_validated_ip_not_hostname(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok()])
    resp, chain, err = await ssrf.pinned_fetch("https://example.com/")
    assert err is None
    assert resp.status_code == 200
    assert len(conns) == 1
    assert conns[0]["ip"] == PUBLIC_A
    assert conns[0]["ip"] != "example.com"
    assert conns[0]["port"] == 443


async def test_changed_dns_answer_cannot_redirect_connection(monkeypatch):
    answers = iter([[PUBLIC_A], ["10.0.0.9"]])

    def mapping(host):
        return next(answers)

    calls = install_dns(monkeypatch, mapping)
    conns = install_transport(monkeypatch, [http_ok()])
    resp, _, err = await ssrf.pinned_fetch("https://rebind.example/")
    assert err is None
    assert len(calls) == 1          # one resolution for one hop
    assert len(conns) == 1
    assert conns[0]["ip"] == PUBLIC_A


async def test_private_resolution_rejected_before_connect(monkeypatch):
    install_dns(monkeypatch, {"evil.example": ["10.1.2.3"]})
    conns = install_transport(monkeypatch, [http_ok()])
    resp, _, err = await ssrf.pinned_fetch("https://evil.example/")
    assert resp is None
    assert err == "blocked_or_private_ip"
    assert conns == []


async def test_mixed_public_private_answers_rejected(monkeypatch):
    install_dns(monkeypatch, {"mixed.example": [PUBLIC_A, "192.168.0.5"]})
    conns = install_transport(monkeypatch, [http_ok()])
    resp, _, err = await ssrf.pinned_fetch("https://mixed.example/")
    assert resp is None
    assert err == "blocked_or_private_ip"
    assert conns == []


async def test_redirect_to_private_rejected_before_second_connect(monkeypatch):
    install_dns(monkeypatch, {"start.example": [PUBLIC_A], "internal.example": ["169.254.169.254"]})
    conns = install_transport(monkeypatch, [http_redirect("https://internal.example/meta")])
    resp, chain, err = await ssrf.pinned_fetch("https://start.example/")
    assert resp is None
    assert err == "blocked_or_private_ip"
    assert len(conns) == 1
    assert conns[0]["ip"] == PUBLIC_A


async def test_approved_public_redirect_works(monkeypatch):
    install_dns(monkeypatch, {"start.example": [PUBLIC_A], "final.example": [PUBLIC_B]})
    conns = install_transport(monkeypatch, [http_redirect("https://final.example/next"), http_ok()])
    resp, chain, err = await ssrf.pinned_fetch("https://start.example/")
    assert err is None
    assert resp.status_code == 200
    assert chain == ["https://start.example/", "https://final.example/next"]
    assert [c["ip"] for c in conns] == [PUBLIC_A, PUBLIC_B]


async def test_host_header_keeps_original_hostname(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok()])
    await ssrf.pinned_fetch("https://example.com/path?q=1")
    req = conns[0]["writer"].data.decode("latin-1")
    assert "Host: example.com\r\n" in req
    assert req.startswith("GET /path?q=1 HTTP/1.1\r\n")


async def test_host_header_keeps_non_default_port(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok()])
    await ssrf.pinned_fetch("https://example.com:8443/")
    req = conns[0]["writer"].data.decode("latin-1")
    assert "Host: example.com:8443\r\n" in req


async def test_tls_sni_and_verification_enabled(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok()])
    await ssrf.pinned_fetch("https://example.com/")
    ctx = conns[0]["ssl"]
    assert isinstance(ctx, ssl.SSLContext)
    assert ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.check_hostname is True
    assert conns[0]["server_hostname"] == "example.com"


async def test_no_tls_context_for_plain_http(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok()])
    await ssrf.pinned_fetch("http://example.com/")
    assert conns[0]["ssl"] is None
    assert conns[0]["port"] == 80


async def test_ipv4_pinning(monkeypatch):
    install_dns(monkeypatch, {"v4.example": ["1.1.1.1"]})
    conns = install_transport(monkeypatch, [http_ok()])
    await ssrf.pinned_fetch("http://v4.example/")
    assert conns[0]["ip"] == "1.1.1.1"


async def test_ipv6_pinning(monkeypatch):
    install_dns(monkeypatch, {"v6.example": [PUBLIC_V6]})
    conns = install_transport(monkeypatch, [http_ok()])
    resp, _, err = await ssrf.pinned_fetch("https://v6.example/")
    assert err is None
    assert resp.status_code == 200
    assert conns[0]["ip"] == PUBLIC_V6
    req = conns[0]["writer"].data.decode("latin-1")
    assert "Host: v6.example\r\n" in req


async def test_head_uses_pinned_transport(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [b"HTTP/1.1 200 OK\r\nAllow: GET, HEAD\r\nContent-Length: 5\r\n\r\n"])
    resp, _, err = await ssrf.pinned_fetch("https://example.com/", method="HEAD")
    assert err is None
    assert resp.status_code == 200
    assert conns[0]["ip"] == PUBLIC_A
    assert conns[0]["server_hostname"] == "example.com"
    assert conns[0]["writer"].data.startswith(b"HEAD / HTTP/1.1\r\n")


async def test_options_uses_pinned_transport(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok(extra="Allow: GET, OPTIONS\r\n")])
    resp, _, err = await ssrf.pinned_fetch("https://example.com/", method="OPTIONS")
    assert err is None
    assert conns[0]["ip"] == PUBLIC_A
    assert conns[0]["writer"].data.startswith(b"OPTIONS / HTTP/1.1\r\n")


async def test_no_unpinned_fallback_on_connection_failure(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok()], fail=True)
    resp, chain, err = await ssrf.pinned_fetch("https://example.com/")
    assert resp is None
    assert err.startswith("connect_failed:")
    assert len(conns) == 1
    assert conns[0]["ip"] == PUBLIC_A


async def test_two_fetches_do_not_share_connection(monkeypatch):
    install_dns(monkeypatch, {"a.example": [PUBLIC_A], "b.example": [PUBLIC_B]})
    conns = install_transport(monkeypatch, [http_ok(), http_ok()])
    await ssrf.pinned_fetch("https://a.example/")
    await ssrf.pinned_fetch("https://b.example/")
    assert [c["ip"] for c in conns] == [PUBLIC_A, PUBLIC_B]


async def test_response_size_limit(monkeypatch):
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    install_transport(monkeypatch, [http_ok(body=b"x" * 5000)])
    resp, _, err = await ssrf.pinned_fetch("https://example.com/", max_bytes=1000)
    assert resp is not None
    assert len(resp.content) == 1000
    assert err in (None, "response_too_large")


async def test_header_injection_host_rejected(monkeypatch):
    install_dns(monkeypatch, {})
    conns = install_transport(monkeypatch, [http_ok()])
    resp, _, err = await ssrf.pinned_fetch("https://exa mple.com/")
    assert resp is None
    assert err in ("control_character", "invalid_hostname")
    assert conns == []


async def test_non_ascii_host_is_idna_encoded(monkeypatch):
    install_dns(monkeypatch, {"xn--bcher-kva.example": [PUBLIC_A]})
    conns = install_transport(monkeypatch, [http_ok()])
    resp, _, err = await ssrf.pinned_fetch("https://bücher.example/")
    assert err is None
    assert conns[0]["server_hostname"] == "xn--bcher-kva.example"
    assert "Host: xn--bcher-kva.example\r\n" in conns[0]["writer"].data.decode("latin-1")


async def test_chunked_and_gzip_decoded(monkeypatch):
    import gzip
    body = gzip.compress(b"hello pinned world")
    chunked = b"%x\r\n" % len(body) + body + b"\r\n0\r\n\r\n"
    raw = (
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n"
        b"Content-Encoding: gzip\r\nContent-Type: text/plain\r\n\r\n" + chunked
    )
    install_dns(monkeypatch, {"example.com": [PUBLIC_A]})
    install_transport(monkeypatch, [raw])
    resp, _, err = await ssrf.pinned_fetch("https://example.com/")
    assert err is None
    assert resp.text == "hello pinned world"
