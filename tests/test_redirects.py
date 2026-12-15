"""Redirect semantics and SSRF tests for the pinned transport (mocked)."""
import security.ssrf as ssrf

PUBLIC_A = "93.184.216.34"
PUBLIC_B = "93.184.216.35"


class FakeReader:
    def __init__(self, data):
        self.buf = data

    async def read(self, n=-1):
        chunk = self.buf[:n]
        self.buf = self.buf[n:]
        return chunk


class FakeWriter:
    def __init__(self):
        self.data = b""

    def write(self, data):
        self.data += data

    async def drain(self):
        pass

    def close(self):
        pass

    async def wait_closed(self):
        pass


def response(status, location=None):
    text = f"HTTP/1.1 {status} X\r\nContent-Length: 0\r\n"
    if location:
        text += f"Location: {location}\r\n"
    return (text + "\r\n").encode()


def install(monkeypatch, mapping, responses):
    async def fake_resolve(host, timeout=None):
        ips = mapping.get(host)
        if not ips:
            return False, [], "dns_error: not found"
        return ssrf._check_ip_list(list(ips))

    conns = []
    queue = list(responses)

    async def fake_open(ip, port, ssl=None, server_hostname=None):
        writer = FakeWriter()
        conns.append({"ip": ip, "port": port, "host": server_hostname, "writer": writer})
        return FakeReader(queue.pop(0)), writer

    monkeypatch.setattr(ssrf, "resolve_and_check_async", fake_resolve)
    monkeypatch.setattr(ssrf, "_open_connection", fake_open)
    return conns


def method_of(conn):
    return conn["writer"].data.split(b" ", 1)[0].decode()


async def test_301_preserves_get(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
                    [response(301, "https://b.test/"), response(200)])
    _, chain, err = await ssrf.pinned_fetch("https://a.test/", method="GET")
    assert err is None
    assert [method_of(c) for c in conns] == ["GET", "GET"]
    assert chain == ["https://a.test/", "https://b.test/"]


async def test_302_preserves_get(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
                    [response(302, "https://b.test/"), response(200)])
    _, _, err = await ssrf.pinned_fetch("https://a.test/")
    assert err is None
    assert [method_of(c) for c in conns] == ["GET", "GET"]


async def test_303_switches_options_to_get(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
                    [response(303, "https://b.test/"), response(200)])
    _, _, err = await ssrf.pinned_fetch("https://a.test/", method="OPTIONS")
    assert err is None
    assert [method_of(c) for c in conns] == ["OPTIONS", "GET"]


async def test_303_keeps_head(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
                    [response(303, "https://b.test/"), response(200)])
    _, _, err = await ssrf.pinned_fetch("https://a.test/", method="HEAD")
    assert err is None
    assert [method_of(c) for c in conns] == ["HEAD", "HEAD"]


async def test_307_and_308_preserve_method(monkeypatch):
    for code in (307, 308):
        conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
                        [response(code, "https://b.test/"), response(200)])
        _, _, err = await ssrf.pinned_fetch("https://a.test/", method="OPTIONS")
        assert err is None
        assert [method_of(c) for c in conns] == ["OPTIONS", "OPTIONS"]


async def test_chain_across_hosts_and_method_switch(monkeypatch):
    conns = install(monkeypatch,
                    {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B], "c.test": [PUBLIC_A]},
                    [response(301, "https://b.test/"), response(303, "https://c.test/"), response(200)])
    resp, chain, err = await ssrf.pinned_fetch("https://a.test/", method="OPTIONS")
    assert err is None
    assert resp.status_code == 200
    assert [method_of(c) for c in conns] == ["OPTIONS", "OPTIONS", "GET"]
    assert [c["ip"] for c in conns] == [PUBLIC_A, PUBLIC_B, PUBLIC_A]
    assert len(chain) == 3


async def test_redirect_loop_detected(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
                    [response(302, "https://b.test/"), response(302, "https://a.test/")])
    resp, _, err = await ssrf.pinned_fetch("https://a.test/")
    assert resp is None
    assert err == "redirect_loop"
    assert len(conns) == 2


async def test_redirect_limit(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B], "c.test": [PUBLIC_A]},
                    [response(302, "https://b.test/"), response(302, "https://c.test/"), response(200)])
    resp, _, err = await ssrf.pinned_fetch("https://a.test/", max_redirects=1)
    assert resp is None
    assert err == "too_many_redirects"
    assert len(conns) == 2


async def test_redirect_to_private_blocked(monkeypatch):
    for target in ("10.0.0.5", "127.0.0.1", "169.254.169.254", "fe80::1", "::1"):
        conns = install(monkeypatch, {"a.test": [PUBLIC_A], "bad.test": [target]},
                        [response(302, "https://bad.test/")])
        resp, _, err = await ssrf.pinned_fetch("https://a.test/")
        assert resp is None
        assert err == "blocked_or_private_ip", target
        assert len(conns) == 1


async def test_redirect_to_disallowed_port_blocked(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
                    [response(302, "https://b.test:22/")])
    resp, _, err = await ssrf.pinned_fetch("https://a.test/")
    assert resp is None
    assert err == "port_not_allowed"
    assert len(conns) == 1


async def test_redirect_with_mixed_dns_blocked(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B, "192.168.1.9"]},
                    [response(302, "https://b.test/")])
    resp, _, err = await ssrf.pinned_fetch("https://a.test/")
    assert resp is None
    assert err == "blocked_or_private_ip"
    assert len(conns) == 1


async def test_redirect_with_userinfo_blocked(monkeypatch):
    conns = install(monkeypatch, {"a.test": [PUBLIC_A]},
                    [response(302, "https://user:pass@b.test/")])
    resp, _, err = await ssrf.pinned_fetch("https://a.test/")
    assert resp is None
    assert err == "userinfo_not_allowed"
    assert len(conns) == 1


async def test_trace_records_every_real_hop(monkeypatch):
    install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
            [response(301, "https://b.test/"), response(200)])
    trace = []
    resp, chain, err = await ssrf.pinned_fetch("https://a.test/", trace=trace)
    assert err is None
    assert resp.status_code == 200
    assert [hop["status"] for hop in trace] == [301, 200]
    assert {
        key: trace[0][key] for key in ("url", "status", "location")
    } == {
        "url": "https://a.test/", "status": 301, "location": "https://b.test/",
    }
    assert isinstance(trace[0]["elapsed_ms"], int)
    assert trace[1]["location"] is None


async def test_trace_keeps_the_responding_hop_of_a_loop(monkeypatch):
    install(monkeypatch, {"a.test": [PUBLIC_A], "b.test": [PUBLIC_B]},
            [response(301, "https://b.test/"), response(301, "https://a.test/")])
    trace = []
    resp, _, err = await ssrf.pinned_fetch("https://a.test/", trace=trace)
    assert resp is None
    assert err == "redirect_loop"
    assert [hop["status"] for hop in trace] == [301, 301]
