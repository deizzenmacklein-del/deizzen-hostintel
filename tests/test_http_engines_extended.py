"""Six-engine HTTP layer: adapters, routing, provenance and health.

External tools are replaced with small controlled stand-ins, so these tests do
not depend on a network or on a tool being installed on the CI machine.
"""
from __future__ import annotations

import sys
from types import SimpleNamespace

import pytest

from intelligence.http_engines import capabilities, health, scope
from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_HTTPIE, ENGINE_OHA, ENGINE_PD_HTTPX,
    ENGINE_REQWEST, ENGINE_WGET2, ProbeResult,
)
from intelligence.http_engines.host_adapter import legacy_result, trace_from_result
from intelligence.http_engines.httpie_engine import HTTPieEngine, parse_response
from intelligence.http_engines.manager import HTTPEngineManager
from intelligence.http_engines.oha_engine import OhaEngine, parse_json
from intelligence.http_engines.reqwest_engine import ReqwestEngine
from intelligence.http_engines.wget2_engine import Wget2Engine, parse_output


class FakeEngine:
    name = "fake"
    available = True
    version = "fake-1"

    def __init__(self, name="fake", record=None, available=True, version="fake-1"):
        self.name = name
        self.record = record
        self.available = available
        self.version = version
        self.calls = []

    async def probe(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.record or ProbeResult(
            self.name, url, url, status=200, engine_version=self.version,
        )

    async def fetch(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.record or ProbeResult(
            self.name, url, url, status=200, engine_version=self.version,
        )


def _script(tmp_path, name, text):
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)
    return str(path)


@pytest.mark.asyncio
async def test_manager_routes_api_to_httpie():
    httpie = FakeEngine(ENGINE_HTTPIE)
    curl = FakeEngine(ENGINE_CURL)
    manager = HTTPEngineManager(httpie=httpie, curl=curl)
    result = await manager.probe_api("https://example.com")
    assert result.engine == ENGINE_HTTPIE
    assert httpie.calls and curl.calls == []


@pytest.mark.asyncio
async def test_manager_routes_async_to_reqwest():
    reqwest = FakeEngine(ENGINE_REQWEST)
    embedded = FakeEngine(ENGINE_ASYNC)
    manager = HTTPEngineManager(reqwest=reqwest, embedded=embedded)
    result = await manager.probe_async("https://example.com")
    assert result.engine == ENGINE_REQWEST
    assert reqwest.calls and embedded.calls == []


@pytest.mark.asyncio
async def test_manager_prefers_wget2_for_a_direct_resource():
    wget2 = FakeEngine(ENGINE_WGET2)
    curl = FakeEngine(ENGINE_CURL)
    manager = HTTPEngineManager(wget2=wget2, curl=curl)
    result = await manager.fetch_resource("https://example.com", "/robots.txt")
    assert result.engine == ENGINE_WGET2
    assert curl.calls == []


@pytest.mark.asyncio
async def test_manager_uses_curl_when_a_resource_redirects(monkeypatch):
    wget2 = FakeEngine(ENGINE_WGET2, ProbeResult(
        ENGINE_WGET2, "example.com", "https://example.com/x", status=301,
        headers={"location": "https://example.com/y"}, engine_version="2.3.0",
    ))
    curl = FakeEngine(ENGINE_CURL, ProbeResult(
        ENGINE_CURL, "example.com", "https://example.com/y", status=200,
        engine_version="8.21.0",
    ))
    manager = HTTPEngineManager(wget2=wget2, curl=curl)
    result = await manager.fetch_resource("https://example.com", "/x")
    assert result.engine == ENGINE_CURL
    assert curl.calls


def test_parse_httpie_response_with_headers_and_body():
    status, headers, body, version = parse_response(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        "Location: https://example.com/final\r\n\r\n{\"ok\":true}"
    )
    assert status == 200
    assert headers["content-type"] == "application/json"
    assert body == '{"ok":true}'
    assert version == "1.1"


def test_parse_httpie_response_without_a_status_line_is_not_guessed():
    status, headers, body, version = parse_response("Connection refused")
    assert status is None
    assert headers == {}
    assert version is None


def test_parse_wget2_headers_and_error_status():
    text = """# got header 82 bytes:
:status: 404
content-type: text/html
server: nginx

HTTP ERROR response 404  [https://example.com/missing]
"""
    status, headers, final_url = parse_output(text)
    assert status == 404
    assert headers["content-type"] == "text/html"
    assert headers["server"] == "nginx"
    assert final_url == "https://example.com/missing"


def test_parse_oha_json():
    payload = OhaEngine.__new__(OhaEngine)
    data = parse_json('{"summary": {"requestsPerSec": 12.5}}')
    assert data["summary"]["requestsPerSec"] == 12.5
    assert parse_json("not json") is None
    assert payload is not None


@pytest.mark.asyncio
async def test_httpie_adapter_runs_a_real_process(tmp_path, monkeypatch):
    script = _script(tmp_path, "http", """#!/bin/sh
printf 'HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\nServer: test\\r\\n\\r\\n{"ok":true}'
""")

    async def allow(url):
        return True, SimpleNamespace(scheme="https", hostname="example.com", port=None), ["93.184.216.34"], None

    monkeypatch.setattr(scope, "authorize_url", allow)
    engine = HTTPieEngine(path=script)
    engine.version = "test-1"
    result = await engine.probe("https://example.com/api", timeout=5)
    assert result.status == 200
    assert result.content_type == "application/json"
    assert result.engine == ENGINE_HTTPIE
    assert result.extra["peer_verified"] is False


@pytest.mark.asyncio
async def test_wget2_adapter_runs_a_real_process(tmp_path, monkeypatch):
    script = _script(tmp_path, "wget2", """#!/bin/sh
out=""
while [ $# -gt 0 ]; do
  case "$1" in
    -O) out="$2"; shift 2 ;;
    *) shift ;;
  esac
done
printf '# got header 40 bytes:\\n:status: 200\\ncontent-type: text/plain\\nserver: test\\n\\nHTTP response 200  [https://example.com/]\\n'
printf 'hello resource' > "$out"
""")

    async def allow(url):
        return True, SimpleNamespace(scheme="https", hostname="example.com", port=None), ["93.184.216.34"], None

    monkeypatch.setattr(scope, "authorize_url", allow)
    engine = Wget2Engine(path=script)
    engine.version = "test-1"
    result = await engine.fetch("https://example.com/", timeout=5)
    assert result.status == 200
    assert result.body_sample == b"hello resource"
    assert result.content_type == "text/plain"
    assert result.extra["peer_verified"] is False


@pytest.mark.asyncio
async def test_reqwest_worker_is_persistent_and_pinned(tmp_path, monkeypatch):
    script = _script(tmp_path, "reqwest-worker", """#!%s
import json, sys
for line in sys.stdin:
    request = json.loads(line)
    print(json.dumps({
        "id": request["id"], "status": 200,
        "final_url": request["url"], "headers": {"content-type": "text/plain"},
        "body": "worker body", "body_bytes": 11, "truncated": False,
        "duration_ms": 4, "peer_ip": list(request.get("resolve", {}).values())[0],
        "error": None, "reason": None,
    }), flush=True)
""" % sys.executable)

    async def allow(url):
        return True, SimpleNamespace(scheme="https", hostname="example.com", port=None), ["93.184.216.34"], None

    monkeypatch.setattr(scope, "authorize_url", allow)
    engine = ReqwestEngine(path=script)
    engine.version = "0.1.0"
    first = await engine.probe("https://example.com/a", timeout=5)
    second = await engine.probe("https://example.com/b", timeout=5)
    assert first.status == 200 and second.status == 200
    assert first.ip == "93.184.216.34"
    assert engine._proc is not None and engine._proc.returncode is None
    await engine.close()


@pytest.mark.asyncio
async def test_oha_adapter_parses_a_measured_run(tmp_path, monkeypatch):
    script = _script(tmp_path, "oha", """#!/bin/sh
cat <<'JSON'
{"summary": {"requestsPerSec": 12.5, "successRate": 1.0, "total": 0.4,
 "totalData": 1000}, "metrics": {"requests_per_sec": 12.5,
 "latency_ms": {"p50": 4.0, "p95": 9.0, "p99": 10.0}}}
JSON
""")

    async def allow(url):
        return True, SimpleNamespace(scheme="https", hostname="example.com", port=None), ["93.184.216.34"], None

    monkeypatch.setattr(scope, "authorize_url", allow)
    engine = OhaEngine(path=script)
    engine.version = "1.17.0"
    result = await engine.benchmark("https://example.com", requests=5, concurrency=1)
    assert result["ok"] is True
    assert result["requests_per_second"] == 12.5
    assert result["p95_ms"] == 9.0
    assert result["peer_verified"] is False


@pytest.mark.asyncio
async def test_oha_refuses_a_private_target_before_the_process():
    engine = OhaEngine(path="/bin/true")
    result = await engine.benchmark("http://127.0.0.1/", requests=5)
    assert result["ok"] is False
    assert "block" in str(result.get("error")).lower() or "private" in str(result.get("error")).lower()


def test_host_adapter_keeps_every_redirect_hop_and_the_final_response():
    record = ProbeResult(
        ENGINE_CURL, "example.com", "http://example.com/", status=200,
        final_url="https://example.com/",
        headers={"server": "nginx"},
        redirects=[{
            "url": "http://example.com/", "status": 301,
            "location": "https://example.com/",
        }],
        timings={"total_ms": 12},
        extra={"cookie_attributes": [{"name": "sid", "secure": True}]},
    )
    trace = trace_from_result(record)
    assert [hop["status"] for hop in trace] == [301, 200]
    legacy = legacy_result(record, "http")
    assert legacy["status"] == 200
    assert legacy["cookies"][0]["name"] == "sid"
    assert legacy["engine"] == ENGINE_CURL


def test_health_snapshot_names_every_engine():
    snapshot = health.current_health()
    names = [item["engine"] for item in snapshot["engines"]]
    assert names == [
        ENGINE_CURL, ENGINE_PD_HTTPX, ENGINE_HTTPIE, ENGINE_WGET2,
        ENGINE_REQWEST, ENGINE_OHA, ENGINE_ASYNC,
    ]
    assert all("operational" in item for item in snapshot["engines"])


@pytest.mark.asyncio
async def test_health_history_is_persisted(fresh_db):
    snapshot = {
        "checked_at": "2026-12-13T00:00:00Z",
        "engines": [{
            "engine": ENGINE_CURL, "version": "8.21.0", "installed": True,
            "operational": True, "detail": None,
        }],
    }
    assert await health.record_health(fresh_db, snapshot) is True
    latest = await health.latest_health(fresh_db)
    assert latest[ENGINE_CURL]["engine_version"] == "8.21.0"
    assert bool(latest[ENGINE_CURL]["operational"]) is True


def test_capability_registry_has_all_six_tools_and_aiohttp(monkeypatch):
    monkeypatch.setattr(capabilities, "_capability_cache", None)
    capabilities.reset_cache()
    data = capabilities.get_engine_capabilities()
    assert set(data["engines"]) == {
        ENGINE_CURL, ENGINE_PD_HTTPX, ENGINE_HTTPIE, ENGINE_WGET2,
        ENGINE_REQWEST, ENGINE_OHA, ENGINE_ASYNC,
    }
    assert data["engines"][ENGINE_ASYNC]["available"] is True
    assert "api" in data["selection"] and "resource" in data["selection"]


@pytest.mark.asyncio
async def test_http_analyze_uses_curl_and_httpie_for_a_json_endpoint(monkeypatch):
    import scanner.host_scanner.host_scanner as hs
    from intelligence.http_engines import host_adapter

    async def fake_fetch_scheme(scheme, host, path, **kwargs):
        return {
            "status": 200, "final_url": "https://example.com/api",
            "chain": ["https://example.com/api"],
            "trace": [{"url": "https://example.com/api", "status": 200, "location": None}],
            "headers": {"content-type": "application/json", "server": "test"},
            "content_type": "application/json", "content_length": "2",
            "bytes": 2, "elapsed": 4, "server": "test", "text": "{}",
            "error": None, "failure": None, "timings": {"total_ms": 4},
            "cookies": [], "engine_record": {
                "engine": ENGINE_CURL, "version": "8.21.0",
                "role": "detailed GET", "status": 200,
            },
        }

    async def fake_probe_method(url, method, **kwargs):
        return {"status": 405, "allowed": None, "engine_record": {
            "engine": ENGINE_CURL, "version": "8.21.0",
            "role": method + " probe", "status": 405,
        }}

    api = ProbeResult(
        ENGINE_HTTPIE, "example.com", "https://example.com/api", status=200,
        engine_version="3.2.4", content_type="application/json",
    )
    api.extra["peer_verified"] = False

    async def fake_probe_api(url, **kwargs):
        return api, {
            "engine": ENGINE_HTTPIE, "version": "3.2.4",
            "role": "api inspection", "status": 200, "peer_verified": False,
        }

    monkeypatch.setattr(host_adapter, "fetch_scheme", fake_fetch_scheme)
    monkeypatch.setattr(host_adapter, "probe_method", fake_probe_method)
    monkeypatch.setattr(host_adapter, "probe_api", fake_probe_api)
    monkeypatch.setattr(hs, "_measure_connection", lambda *args: {})

    result = await hs.http_analyze("example.com", "example.com", "https://example.com/api")
    engines = {row["engine"] for row in result["engines"]}
    assert engines == {ENGINE_CURL, ENGINE_HTTPIE}
    assert result["api_engine"]["engine"] == ENGINE_HTTPIE
    assert result["api_engine"]["peer_verified"] is False


def test_http_report_shows_the_engine_that_measured_the_response():
    from bot.ui.host_report import http_rows

    scan = {
        "host": "example.com",
        "http": {
            "https_status": 200,
            "tested_url": "https://example.com/",
            "engines": [{
                "engine": ENGINE_CURL, "version": "8.21.0",
                "role": "detailed GET", "status": 200,
                "peer_verified": True,
            }],
        },
    }
    rows = http_rows(scan)[0]
    text = " ".join(str(value) for _kind, _label, value in rows)
    assert "curl" in text and "8.21.0" in text


def test_engine_screen_lists_all_engines():
    from bot.ui import design, discovery_view

    snapshot = {
        "engines": [{
            "engine": name, "version": "1.0", "installed": True,
            "operational": True, "role": "role", "priority": index,
            "pinned": True,
        } for index, name in enumerate((
            ENGINE_CURL, ENGINE_PD_HTTPX, ENGINE_HTTPIE, ENGINE_WGET2,
            ENGINE_REQWEST, ENGINE_OHA, ENGINE_ASYNC,
        ), start=1)],
    }
    payload = {
        "job_id": "SCAN-x",
        "domain": "example.com",
        "discovery": {
            "domain": "example.com",
            "candidates": [],
            "http_engines": {
                "health": snapshot,
                "capabilities": {},
                "triage": {"engine": ENGINE_PD_HTTPX, "targets": 1},
            },
        },
    }
    text = design.unstyle(
        discovery_view.network_intelligence_text(payload, "engines")
    ).lower()
    for name in (
        ENGINE_CURL, ENGINE_PD_HTTPX, ENGINE_HTTPIE, ENGINE_WGET2,
        ENGINE_REQWEST, ENGINE_OHA, ENGINE_ASYNC,
    ):
        assert name in text
    assert "operational" in text


class _Message:
    def __init__(self):
        self.replies = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append(text)
        return self


class _User:
    def __init__(self, uid):
        self.id = uid
        self.username = "u"
        self.full_name = "User"


class _Update:
    def __init__(self, uid):
        self.effective_user = _User(uid)
        self.message = _Message()


class _Context:
    def __init__(self):
        self.args = []
        self.user_data = {}
        self.bot = SimpleNamespace()


@pytest.mark.asyncio
async def test_engines_command_is_admin_only(fresh_db):
    from bot.handlers.basic_ops import engines_command
    from config.settings import Config

    ordinary = _Update((Config.PRIMARY_OWNER_ID or 1) + 99)
    context = _Context()
    await engines_command(ordinary, context)
    assert any("administrators only" in text.lower() for text in ordinary.message.replies)


@pytest.mark.asyncio
async def test_engines_command_lists_every_engine_for_the_owner(fresh_db):
    from bot.handlers.basic_ops import engines_command
    from config.settings import Config

    owner = _Update(Config.PRIMARY_OWNER_ID)
    context = _Context()
    await engines_command(owner, context)
    text = " ".join(owner.message.replies).lower()
    for name in ("curl", "pd-httpx", "httpie", "wget2", "reqwest", "oha", "async"):
        assert name in text


@pytest.mark.asyncio
async def test_benchmark_command_is_admin_only(fresh_db):
    from bot.handlers.basic_ops import benchmark_command
    from config.settings import Config

    ordinary = _Update((Config.PRIMARY_OWNER_ID or 1) + 99)
    context = _Context()
    await benchmark_command(ordinary, context)
    assert any("administrators only" in text.lower() for text in ordinary.message.replies)


@pytest.mark.asyncio
async def test_httpie_puts_the_json_content_type_before_raw_data(tmp_path, monkeypatch):
    capture = tmp_path / "args.txt"
    script = _script(tmp_path, "http", """#!/bin/sh
printf '%%s\\n' "$@" > %s
printf 'HTTP/1.1 200 OK\\r\\nContent-Type: application/json\\r\\n\\r\\n{}'
""" % capture)

    async def allow(url):
        return True, SimpleNamespace(scheme="https", hostname="example.com", port=None), ["93.184.216.34"], None

    monkeypatch.setattr(scope, "authorize_url", allow)
    engine = HTTPieEngine(path=script)
    engine.version = "test-1"
    result = await engine.probe(
        "https://example.com/api", method="POST",
        json_body={"hello": "world"}, timeout=5,
    )
    assert result.status == 200
    args = capture.read_text().splitlines()
    assert args.index("Content-Type:application/json") < args.index("--raw")


@pytest.mark.asyncio
async def test_missing_engines_report_unavailable_not_a_negative_finding():
    from intelligence.http_engines.evidence import REASON_ENGINE_UNAVAILABLE

    for engine, call in (
        (HTTPieEngine(), lambda e: e.probe("https://example.com")),
        (Wget2Engine(), lambda e: e.fetch("https://example.com")),
        (ReqwestEngine(), lambda e: e.probe("https://example.com")),
        (OhaEngine(), lambda e: e.benchmark("https://example.com", requests=1)),
    ):
        engine.path = None
        result = await call(engine)
        if isinstance(result, dict):
            assert result["ok"] is False
            assert "not installed" in str(result.get("error")).lower()
        else:
            assert result.status is None
            assert result.reason == REASON_ENGINE_UNAVAILABLE


@pytest.mark.asyncio
async def test_benchmark_runs_every_request_engine_on_the_same_targets(monkeypatch):
    from intelligence.http_engines import benchmark as benchmark_module
    from intelligence.http_engines.evidence import ENGINE_ASYNC as ASYNC_NAME

    class Many(FakeEngine):
        async def probe_many(self, urls, **kwargs):
            return [ProbeResult(
                ENGINE_CURL, url, url, status=200, engine_version="8.21.0",
                timings={"wall_ms": 5},
            ) for url in urls]

    engines = {
        ENGINE_CURL: Many(ENGINE_CURL),
        ENGINE_HTTPIE: FakeEngine(ENGINE_HTTPIE),
        ENGINE_WGET2: FakeEngine(ENGINE_WGET2),
        ENGINE_REQWEST: FakeEngine(ENGINE_REQWEST),
        ASYNC_NAME: FakeEngine(ASYNC_NAME),
    }

    class BenchManager(HTTPEngineManager):
        def get_engine_capabilities(self):
            return {"engines": {
                name: {"available": True, "version": engine.version}
                for name, engine in engines.items()
            }}

    async def allow_batch(targets, limit=None):
        return list(targets), [], {target: ["93.184.216.34"] for target in targets}

    monkeypatch.setattr(
        "intelligence.http_engines.benchmark.scope.authorize_batch", allow_batch,
    )
    manager = BenchManager(**{
        "curl": engines[ENGINE_CURL],
        "httpie": engines[ENGINE_HTTPIE],
        "wget2": engines[ENGINE_WGET2],
        "reqwest": engines[ENGINE_REQWEST],
        "embedded": engines[ASYNC_NAME],
    })
    payload = await benchmark_module.benchmark_engines(
        manager, ["a.example.com", "b.example.com"], trials=1,
        engines=list(engines), measure_oha=False, persist=False,
    )
    assert payload["ok"] is True
    assert set(payload["engines"]) == set(engines)
    assert all(engine["requests"] == 2 for engine in payload["engines"].values())


@pytest.mark.asyncio
async def test_miner_fetches_the_exact_resource_path(monkeypatch):
    from discovery.response_intel import miner

    captured = {}

    class FakeManager:
        async def fetch_resource(self, target, resource="/", **kwargs):
            captured["target"] = target
            captured["resource"] = resource
            return ProbeResult(
                ENGINE_WGET2, target, "https://example.com" + resource,
                status=200, body_sample=b"{}", content_type="application/json",
                engine_version="2.3.0",
            )

    monkeypatch.setattr(
        "intelligence.http_engines.engine_manager", lambda: FakeManager(),
    )
    response, chain, error = await miner._default_fetch(
        "https://example.com/prices.json?currency=KES",
    )
    assert error is None
    assert captured == {
        "target": "https://example.com",
        "resource": "/prices.json?currency=KES",
    }
    assert response.url == "https://example.com/prices.json?currency=KES"


@pytest.mark.asyncio
async def test_pinned_proxy_rewrites_http_and_records_the_connected_address(monkeypatch):
    import asyncio
    from urllib.parse import urlsplit
    from intelligence.http_engines import pinned_proxy

    async def target(reader, writer):
        await reader.readuntil(b"\r\n\r\n")
        writer.write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
        )
        await writer.drain()
        writer.close()

    server = await asyncio.start_server(target, "127.0.0.1", 0)
    target_port = server.sockets[0].getsockname()[1]

    async def allow(url):
        parts = urlsplit(url)
        return (
            True,
            SimpleNamespace(scheme=parts.scheme, hostname=parts.hostname,
                            port=parts.port),
            ["127.0.0.1"],
            None,
        )

    monkeypatch.setattr(pinned_proxy.scope, "authorize_url", allow)
    proxy = await pinned_proxy.PinnedProxy.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(
            (
                "GET http://127.0.0.1:%d/hello HTTP/1.1\r\n"
                "Host: 127.0.0.1:%d\r\n\r\n" % (target_port, target_port)
            ).encode()
        )
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=5)
        assert b"200 OK" in response
        assert response.endswith(b"ok")
        assert proxy.connected_addresses == ["127.0.0.1"]
        writer.close()
    finally:
        await proxy.close()
        server.close()
        await server.wait_closed()


@pytest.mark.asyncio
async def test_pinned_proxy_refuses_a_blocked_target(monkeypatch):
    import asyncio
    from intelligence.http_engines import pinned_proxy

    async def blocked(url):
        return False, None, [], "blocked_ip"

    monkeypatch.setattr(pinned_proxy.scope, "authorize_url", blocked)
    proxy = await pinned_proxy.PinnedProxy.start()
    try:
        reader, writer = await asyncio.open_connection("127.0.0.1", proxy.port)
        writer.write(b"CONNECT 10.0.0.5:443 HTTP/1.1\r\nHost: 10.0.0.5:443\r\n\r\n")
        await writer.drain()
        response = await asyncio.wait_for(reader.read(), timeout=5)
        assert b"403" in response
        assert proxy.connected_addresses == []
        writer.close()
    finally:
        await proxy.close()


@pytest.mark.asyncio
async def test_manager_preserves_a_path_already_present_in_the_target():
    class Capture(FakeEngine):
        async def fetch(self, url, **kwargs):
            self.calls.append((url, kwargs))
            return ProbeResult(self.name, url, url, status=200)

    wget2 = Capture(ENGINE_WGET2)
    manager = HTTPEngineManager(wget2=wget2, curl=FakeEngine(ENGINE_CURL))
    await manager.fetch_resource("https://example.com/prices.json")
    assert wget2.calls[0][0] == "https://example.com/prices.json"


@pytest.mark.asyncio
async def test_probe_api_falls_back_to_curl_when_httpie_cannot_start():
    httpie = FakeEngine(ENGINE_HTTPIE, ProbeResult(
        ENGINE_HTTPIE, "example.com", "https://example.com", status=None,
        reason="engine_error", error="pinning proxy unavailable",
    ))
    curl = FakeEngine(ENGINE_CURL)
    manager = HTTPEngineManager(httpie=httpie, curl=curl)
    result = await manager.probe_api("https://example.com")
    assert result.engine == ENGINE_CURL
    assert curl.calls


@pytest.mark.asyncio
async def test_probe_async_falls_back_when_the_reqwest_worker_cannot_start():
    reqwest = FakeEngine(ENGINE_REQWEST, ProbeResult(
        ENGINE_REQWEST, "example.com", "https://example.com", status=None,
        reason="engine_error", error="worker unavailable",
    ))
    embedded = FakeEngine(ENGINE_ASYNC)
    manager = HTTPEngineManager(reqwest=reqwest, embedded=embedded)
    result = await manager.probe_async("https://example.com")
    assert result.engine == ENGINE_ASYNC
    assert embedded.calls
