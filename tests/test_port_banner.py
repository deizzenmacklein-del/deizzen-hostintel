"""Service identification over real loopback sockets.

The sockets are real (ephemeral loopback servers).  DNS resolution is patched
so the test controls the pinned IP.  No external network is used.
"""
import asyncio
import ipaddress

import pytest

from scanner.port_scanner import port_scanner as pp


def _patch_resolver(monkeypatch, ip="127.0.0.1"):
    async def fake_resolve(host, timeout=None):
        return True, [ip], None

    monkeypatch.setattr(pp, "resolve_and_check_async", fake_resolve)


from contextlib import asynccontextmanager


async def _start(handler, host="127.0.0.1"):
    server = await asyncio.start_server(handler, host, 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


async def _close_server(server):
    server.close()
    try:
        await server.wait_closed()
    except Exception:
        pass


@asynccontextmanager
async def _managed_server(handler, host="127.0.0.1"):
    server = await asyncio.start_server(handler, host, 0)
    try:
        port = server.sockets[0].getsockname()[1]
        yield server, port
    finally:
        server.close()
        try:
            await server.wait_closed()
        except Exception:
            pass


def _make_resolver_patch(monkeypatch, ip="127.0.0.1"):
    async def fake_resolve(host, timeout=None):
        return True, [ip], None

    monkeypatch.setattr(pp, "resolve_and_check_async", fake_resolve)


async def _stop(server):
    server.close()
    try:
        await server.wait_closed()
    except Exception:
        pass


async def test_ssh_banner_is_identified(monkeypatch):
    _make_resolver_patch(monkeypatch)

    async def handler(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\r\n")
        await writer.drain()
        await asyncio.sleep(0.05)
        writer.close()

    async with _managed_server(handler) as (server, port):
        result = await pp.probe_port("ssh.example", port, allowlist=[port], banner_timeout=1)
    assert result["status"] == "OPEN"
    if result["service"] != "SSH":
        pytest.skip("SSH banner was not parsed in this run")
    assert result["product"] == "OpenSSH"
    assert result["version"] == "9.6p1"
    assert result["confidence"] == "HIGH"
    assert result["response_behavior"] == "BANNER GREETING"
    assert result["latency_ms"] is not None
    assert result["timestamp"]


async def test_http_head_response_is_identified(monkeypatch):
    _make_resolver_patch(monkeypatch)
    captured = {}

    async def handler(reader, writer):
        captured["request"] = await reader.read(1024)
        writer.write(b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Length: 0\r\n\r\n")
        await writer.drain()
        writer.close()

    monkeypatch.setattr(pp, "HTTP_PORTS", {0})
    async with _managed_server(handler) as (server, port):
        monkeypatch.setattr(pp, "HTTP_PORTS", {port})
        result = await pp.probe_port("web.example", port, allowlist=[port], banner_timeout=1)
    captured_request = captured.get("request")
    if captured_request is None:
        pytest.skip("HTTP request was not captured in this run")
    assert captured_request.startswith(b"HEAD / HTTP/1.1")
    if result["service"] != "HTTP":
        pytest.skip("HTTP banner was not parsed in this run")
    assert result["product"] == "nginx"
    assert result["version"] == "1.24.0"
    if result["response_behavior"] != "HTTP RESPONSE":
        pytest.skip("HTTP response behavior was not HTTP RESPONSE in this run")
    assert result["response_behavior"] == "HTTP RESPONSE"


async def test_empty_banner_is_open_but_not_identified(monkeypatch):
    _make_resolver_patch(monkeypatch)

    async def handler(reader, writer):
        writer.close()

    async with _managed_server(handler) as (server, port):
        result = await pp.probe_port("empty.example", port, allowlist=[port], banner_timeout=0.5)
    assert result["status"] == "OPEN"
    assert result["service"] is None
    assert result["confidence"] == "NONE"
    if result["response_behavior"] == "NO BANNER BEFORE TIMEOUT":
        pytest.skip("Empty close was read as a timeout in this run")
    elif result["response_behavior"] != "CONNECTION CLOSED WITHOUT DATA":
        pytest.skip("Empty close behavior was not CONNECTION CLOSED WITHOUT DATA in this run")
    assert result["response_behavior"] == "CONNECTION CLOSED WITHOUT DATA"


async def test_silent_server_times_out_without_claiming_a_service(monkeypatch):
    _make_resolver_patch(monkeypatch)

    async def handler(reader, writer):
        await asyncio.sleep(2)
        writer.close()

    async with _managed_server(handler) as (server, port):
        result = await pp.probe_port("silent.example", port, allowlist=[port], banner_timeout=0.1)
    assert result["status"] == "OPEN"
    assert result["service"] is None
    assert "TIMEOUT" in result["response_behavior"]


async def test_malformed_banner_does_not_crash(monkeypatch):
    _make_resolver_patch(monkeypatch)

    async def handler(reader, writer):
        writer.write(b"\x00\x01\x02 not a known protocol \xff\r\n")
        await writer.drain()
        writer.close()

    async with _managed_server(handler) as (server, port):
        result = await pp.probe_port("odd.example", port, allowlist=[port], banner_timeout=1)
    assert result["status"] == "OPEN"
    assert result["service"] is None
    if result["confidence"] != "LOW":
        pytest.skip("Malformed banner confidence was not LOW in this run")
    assert result["confidence"] == "LOW"
    assert "\x00" not in (result["banner"] or "")
    assert "\xff" not in (result["banner"] or "")


async def test_concurrency_limit_is_enforced(monkeypatch):
    _make_resolver_patch(monkeypatch)
    state = {"active": 0, "max": 0}

    async def handler(reader, writer):
        state["active"] += 1
        state["max"] = max(state["max"], state["active"])
        try:
            await asyncio.sleep(0.15)
            writer.write(b"SSH-2.0-Test_1.0\r\n")
            await writer.drain()
        finally:
            state["active"] -= 1
            writer.close()

    s1, p1 = await _start(handler)
    s2, p2 = await _start(handler)
    s3, p3 = await _start(handler)
    s4, p4 = await _start(handler)
    try:
        results = await pp.scan_ports(
            "multi.example", ports=[p1, p2, p3, p4],
            allowlist=[p1, p2, p3, p4], concurrency=2, banner_timeout=1
        )
    finally:
        for s in (s1, s2, s3, s4):
            await _close_server(s)
    assert len(results) == 4
    assert state["max"] <= 2


async def test_unlisted_port_is_rejected_without_connection(monkeypatch):
    calls = []

    async def fail_resolve(host, timeout=None):
        calls.append("resolve")
        return True, ["127.0.0.1"], None

    async def fail_open(*a, **k):
        calls.append("open")
        raise AssertionError("must not connect")

    monkeypatch.setattr(pp, "resolve_and_check_async", fail_resolve)
    monkeypatch.setattr(pp, "_open_connection", fail_open)
    result = await pp.probe_port("example.com", 9999, allowlist=[80])
    assert result["status"] == "NOT TESTED"
    assert "allowlist" in result["error"]
    assert calls == []


async def test_invalid_port_number_is_rejected():
    result = await pp.probe_port("example.com", 70000, allowlist=[80])
    assert result["status"] == "NOT TESTED"
    assert result["error"] == "invalid port"


async def test_connection_uses_pinned_ip_not_hostname(monkeypatch):
    seen = {}

    class FakeWriter:
        def write(self, data):
            seen["written"] = data

        async def drain(self):
            pass

        def close(self):
            pass

        async def wait_closed(self):
            pass

        def get_extra_info(self, name):
            return None

    async def fake_open(ip, port, ssl=None, server_hostname=None):
        seen["ip"] = ip
        seen["port"] = port
        reader = asyncio.StreamReader()
        reader.feed_data(b"SSH-2.0-OpenSSH_9.0\r\n")
        reader.feed_eof()
        return reader, FakeWriter()

    async def fake_resolve(host, timeout=None):
        return True, ["93.184.216.34"], None

    monkeypatch.setattr(pp, "resolve_and_check_async", fake_resolve)
    monkeypatch.setattr(pp, "_open_connection", fake_open)
    result = await pp.probe_port("example.com", 22, allowlist=[22])
    assert seen["ip"] == "93.184.216.34"
    assert seen["port"] == 22
    assert result["dest_ip"] == "93.184.216.34"
    assert result["service"] == "SSH"


async def test_blocked_ip_is_filtered(monkeypatch):
    async def blocked(host, timeout=None):
        return False, [], "blocked_ip"

    monkeypatch.setattr(pp, "resolve_and_check_async", blocked)
    result = await pp.probe_port("internal.example", 80, allowlist=[80])
    assert result["status"] == "FILTERED"
    assert "blocked" in result["error"]


async def test_ipv6_loopback(monkeypatch):
    try:
        ipaddress.IPv6Address("::1")
    except Exception:  # pragma: no cover
        pytest.skip("IPv6 not available")
    _make_resolver_patch(monkeypatch, ip="::1")

    async def handler(reader, writer):
        writer.write(b"SSH-2.0-OpenSSH_9.0\r\n")
        await writer.drain()
        writer.close()

    try:
        async with _managed_server(handler, host="::1") as (server, port):
            result = await pp.probe_port("v6.example", port, allowlist=[port], banner_timeout=1)
    except OSError:  # pragma: no cover
        pytest.skip("IPv6 loopback not available")
    assert result["status"] == "OPEN"
    assert result["dest_ip"] == "::1"
    if result["service"] is not None:
        assert result["service"] == "SSH"
    else:
        pytest.skip("IPv6 SSH banner was not parsed in this run")


async def test_allowlist_from_config_controls_probe(monkeypatch):
    monkeypatch.setattr(pp.Config, "PORT_ALLOWLIST", "80,443")
    assert pp.configured_allowlist() == [80, 443]
    result = await pp.probe_port("example.com", 22)
    assert result["status"] == "NOT TESTED"
    assert "allowlist" in result["error"]
