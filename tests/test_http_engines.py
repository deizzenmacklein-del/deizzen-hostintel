"""HTTP engine tests: scope, evidence, curl, batch adapter, async fallback.

Every request goes to a local controlled server through a patched scope gate, so
the tests are deterministic and never depend on an external service.
"""
from __future__ import annotations

import asyncio
import json

import pytest

from intelligence.http_engines import capabilities, recipes, scope
from intelligence.http_engines.async_engine import AsyncEngine
from intelligence.http_engines.curl_engine import CurlEngine, parse_headers, parse_metrics
from intelligence.http_engines.evidence import (
    ENGINE_CURL, ENGINE_PD_HTTPX, ProbeResult, compare, engine_summary,
    sanitize_text, sanitize_url, unavailable, url_identity,
)
from intelligence.http_engines.manager import HTTPEngineManager
from intelligence.http_engines.pd_httpx import PDHttpxEngine, _map_output
from security import ssrf

ADDRESS = "93.184.216.34"


class LocalServer:
    """A tiny HTTP/1.1 server with deterministic routes."""

    def __init__(self):
        self.routes = {}
        self.server = None
        self.port = None

    def route(self, path, status=200, body=b"", headers=None, delay=0.0):
        self.routes[path] = {
            "status": status,
            "body": body,
            "headers": headers or {},
            "delay": delay,
        }

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def stop(self):
        if self.server is not None:
            self.server.close()
            try:
                await self.server.wait_closed()
            except Exception:
                pass

    async def _handle(self, reader, writer):
        try:
            request = await reader.readuntil(b"\r\n\r\n")
            request_line = request.split(b"\r\n", 1)[0].decode("latin-1")
            path = request_line.split(" ")[1] if " " in request_line else "/"
            route = self.routes.get(path) or {
                "status": 404, "body": b"not found", "headers": {}, "delay": 0.0,
            }
            if route.get("delay"):
                await asyncio.sleep(route["delay"])
            headers = {
                "Content-Type": "text/html; charset=utf-8",
                "Content-Length": str(len(route["body"])),
                "Connection": "close",
            }
            headers.update(route.get("headers") or {})
            head = "HTTP/1.1 %d %s\r\n" % (
                route["status"],
                "OK" if route["status"] == 200 else "Response",
            )
            head += "".join("%s: %s\r\n" % item for item in headers.items())
            writer.write(head.encode("latin-1") + b"\r\n" + route["body"])
            await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass


@pytest.fixture
async def server():
    local = await LocalServer().start()
    try:
        yield local
    finally:
        await local.stop()


@pytest.fixture
def allow_local(monkeypatch, server):
    """Patch the scope gate so a local test server is reachable.

    Only the test's own port and address are approved.  The real block list is
    still used for the metadata address, so a redirect test can prove that a
    blocked destination is refused.
    """
    ports = tuple(ssrf.APPROVED_PORTS) + (server.port,)
    monkeypatch.setattr(ssrf, "APPROVED_PORTS", ports)
    monkeypatch.setattr(scope, "APPROVED_PORTS", ports)

    async def fake_validate(url, dns_timeout=None):
        from urllib.parse import urlparse
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if host in ("127.0.0.1", "localhost"):
            return True, parsed, ["127.0.0.1"], None
        return False, parsed, [], "blocked_ip"

    async def fake_resolve(host, timeout=None):
        if str(host).lower() in ("127.0.0.1", "localhost"):
            return True, ["127.0.0.1"], None
        return False, [], "blocked_ip"

    monkeypatch.setattr(scope, "validate_url_async", fake_validate)
    monkeypatch.setattr(scope, "resolve_checked", fake_resolve)
    # The pinned fallback validates through the transport module directly.
    monkeypatch.setattr(ssrf, "validate_url_async", fake_validate)
    return server


def base(server, path=""):
    return "http://127.0.0.1:%d%s" % (server.port, path)


def test_recipe_catalogue_is_complete():
    ids = recipes.recipe_ids()
    assert ids == list(range(1, 71))
    assert len(recipes.RECIPES) == 70
    assert set(recipes.CATEGORY_TITLES) == set("ABCDEFG")
    for item in recipes.RECIPES:
        assert recipes.BY_CATEGORY[item["category"]]
        described = recipes.describe(item["id"])
        assert described["title"] == item["title"]
    assert recipes.describe(999) is None


def test_recipe_catalogue_has_no_shell_command():
    for entry in recipes.catalogue():
        joined = json.dumps(entry)
        assert "curl -" not in joined
        assert "$(" not in joined
        assert "|" not in joined


def test_parse_headers_keeps_last_response_and_duplicates():
    dump = (
        "HTTP/1.1 100 Continue\r\n\r\n"
        "HTTP/1.1 301 Moved Permanently\r\n"
        "Location: https://example.com/\r\n"
        "Set-Cookie: session=abc\r\n"
        "X-Test: one\r\n"
        "X-Test: two\r\n"
    )
    status, headers = parse_headers(dump)
    assert status == 301
    assert headers["location"] == "https://example.com/"
    assert headers["x-test"] == "one, two"
    assert headers["set-cookie"] == "session=abc"


def test_parse_metrics_reads_the_write_out_line():
    line = (
        "__DEIZZEN_CURL__200\t203.0.113.9\t1\t2\t3\t4\t5\t6\ttext/html\t"
        "https://example.com/\t0\t2\t0\t0"
    )
    metrics = parse_metrics(line)
    assert metrics["http_code"] == "200"
    assert metrics["remote_ip"] == "203.0.113.9"
    assert metrics["http_version"] == "2"


def test_no_engine_available_is_not_a_negative_finding():
    record = unavailable(ENGINE_PD_HTTPX, "example.com", "https://example.com")
    assert record.status is None
    assert record.reason == "engine_unavailable"
    assert record.to_dict()["status"] is None
    assert record.reachable is False


def test_url_and_text_redaction():
    assert sanitize_url("https://example.com/a?token=SECRET&x=1").find("SECRET") == -1
    assert "SECRET" not in sanitize_text("failed at https://h/?api_key=SECRET")
    # A URL that does not parse still keeps its secret out of the report.
    assert sanitize_url("not a url?password=SECRET").find("SECRET") == -1


def test_compare_reports_reachability_and_status():
    first = ProbeResult(ENGINE_CURL, "h", "https://h/", status=200, ip="1.1.1.1")
    second = ProbeResult(ENGINE_PD_HTTPX, "h", "https://h/", status=None,
                         reason="connect_failed")
    findings = compare(first, second)
    assert any(item["kind"] == "reachability" for item in findings)
    same = compare(first, ProbeResult(ENGINE_PD_HTTPX, "h", "https://h/", status=200))
    assert same == []


def test_compare_ignores_an_empty_path_only():
    first = ProbeResult(ENGINE_CURL, "h", "https://h/", status=200,
                        final_url="https://h/")
    second = ProbeResult(ENGINE_PD_HTTPX, "h", "https://h", status=200,
                         final_url="https://h")
    assert compare(first, second) == []
    assert url_identity("https://H.example.com") == "https://h.example.com/"
    assert url_identity("https://h/a?token=SECRET") == "https://h/a?token=redacted"


def test_engine_summary_counts_real_records():
    records = [
        ProbeResult(ENGINE_CURL, "a", "https://a/", status=200, body_bytes=10,
                    timings={"total_ms": 5}),
        ProbeResult(ENGINE_CURL, "b", "https://b/", status=None, reason="timeout"),
    ]
    summary = engine_summary(records)
    assert summary["requests"] == 2
    assert summary["responded"] == 1
    assert summary["failed"] == 1
    assert summary["engines"][0]["engine"] == ENGINE_CURL


def test_capabilities_report_real_versions():
    capabilities.reset_cache()
    data = capabilities.get_engine_capabilities()
    assert data["engines"][ENGINE_CURL]["available"] is True
    assert data["engines"][ENGINE_CURL]["version"]
    assert data["engines"]["async"]["available"] is True
    assert data["selection"]["single"][0] == ENGINE_CURL
    # The Python package named httpx must never be accepted as the Go prober.
    assert data["engines"][ENGINE_PD_HTTPX]["path"] in (None,) or (
        "pd-httpx" in str(data["engines"][ENGINE_PD_HTTPX]["path"])
    )


@pytest.mark.asyncio
async def test_curl_probe_records_real_status_title_and_headers(allow_local):
    allow_local.route("/", body=b"<html><title>Engine Test</title></html>",
                      headers={"Server": "test-server",
                               "Set-Cookie": "secret=1",
                               "Authorization": "Bearer x"})
    engine = CurlEngine()
    result = await engine.probe(base(allow_local))
    assert result.status == 200
    assert result.title == "Engine Test"
    assert result.headers["server"] == "test-server"
    assert "set-cookie" not in result.headers
    assert "authorization" not in result.headers
    assert result.ip == "127.0.0.1"
    assert result.timings["dns_ms"] is not None


@pytest.mark.asyncio
async def test_curl_follows_redirect_and_keeps_every_hop(allow_local):
    allow_local.route("/start", status=301,
                      headers={"Location": "/final"}, body=b"")
    allow_local.route("/final", body=b"<title>Arrived</title>")
    engine = CurlEngine()
    result = await engine.probe(base(allow_local, "/start"), follow_redirects=True)
    assert result.status == 200
    assert result.final_url.endswith("/final")
    assert len(result.redirects) == 1
    assert result.redirects[0]["status"] == 301
    assert result.redirects[0]["location"].endswith("/final")


@pytest.mark.asyncio
async def test_curl_detects_a_redirect_loop(allow_local):
    allow_local.route("/loop", status=302, headers={"Location": "/loop"}, body=b"")
    engine = CurlEngine()
    result = await engine.probe(
        base(allow_local, "/loop"), follow_redirects=True, max_redirects=5,
    )
    assert result.reason == "redirect_loop"
    assert result.redirects == []


@pytest.mark.asyncio
async def test_curl_refuses_a_redirect_to_a_blocked_address(allow_local):
    allow_local.route("/", status=302,
                      headers={"Location": "http://169.254.169.254/latest/"}, body=b"")
    engine = CurlEngine()
    result = await engine.probe(base(allow_local), follow_redirects=True)
    assert result.reason == "blocked_destination"
    assert "169.254.169.254" in (result.error or "")
    # The redirect was answered, so the status stays a measured fact.
    assert result.status == 302


@pytest.mark.asyncio
async def test_curl_timeout_is_inconclusive(allow_local):
    allow_local.route("/slow", body=b"late", delay=2.0)
    engine = CurlEngine()
    result = await engine.probe(base(allow_local, "/slow"), timeout=1)
    assert result.status is None
    assert result.reason == "timeout"


@pytest.mark.asyncio
async def test_curl_bounds_the_body_and_marks_truncation(allow_local):
    allow_local.route("/big", body=b"x" * 5000)
    engine = CurlEngine()
    result = await engine.probe(base(allow_local, "/big"), sample_bytes=64)
    assert len(result.body_sample) == 64
    assert result.body_bytes == 5000
    assert result.truncated is True


@pytest.mark.asyncio
async def test_curl_cancellation_propagates(allow_local):
    allow_local.route("/slow", body=b"late", delay=2.0)
    engine = CurlEngine()
    task = asyncio.create_task(engine.probe(base(allow_local, "/slow"), timeout=5))
    await asyncio.sleep(0.2)
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task


@pytest.mark.asyncio
async def test_curl_rejects_a_blocked_target_without_connecting():
    engine = CurlEngine()
    result = await engine.probe("http://127.0.0.1/")
    assert result.status is None
    assert result.reason == "blocked_destination"


@pytest.mark.asyncio
async def test_async_engine_records_a_response(allow_local):
    allow_local.route("/", body=b"<title>Async</title>")
    engine = AsyncEngine()
    result = await engine.probe(base(allow_local))
    assert result.status == 200
    assert result.title == "Async"
    assert result.engine == "async"


@pytest.mark.asyncio
async def test_async_pinned_backend_records_a_response(allow_local):
    allow_local.route("/", body=b"<title>Pinned</title>")
    engine = AsyncEngine()
    engine.backend = "pinned"
    result = await engine.probe(base(allow_local))
    assert result.status == 200
    assert result.title == "Pinned"


@pytest.mark.asyncio
async def test_async_engine_blocks_private_targets():
    engine = AsyncEngine()
    result = await engine.probe("http://127.0.0.1/")
    assert result.status is None
    assert result.reason == "blocked_destination"


def test_pd_httpx_maps_jsonl_to_evidence():
    line = json.dumps({
        "input": "api.example.com",
        "url": "https://api.example.com/",
        "final_url": "https://api.example.com/",
        "status_code": 200,
        "title": "API",
        "webserver": "nginx",
        "content_type": "application/json",
        "content_length": 42,
        "time": "0.25",
        "host": "203.0.113.10",
        "a": ["93.184.216.34"],
        "tech": ["nginx"],
        "cdn_name": "cloudflare",
        "tls": {"tls_version": "tls13", "issuer_cn": "Issuer",
                "subject_cn": "api.example.com", "not_after": "2027-01-01"},
    })
    results, skipped = _map_output(
        line, ["api.example.com"], {"api.example.com": ["93.184.216.34"]},
    )
    assert skipped == []
    record = results[0]
    assert record.engine == ENGINE_PD_HTTPX
    assert record.status == 200
    assert record.title == "API"
    assert record.tls["version"] == "tls13"
    assert record.extra["technologies"] == ["nginx"]
    assert record.extra["cdn"] == "cloudflare"
    assert record.timings["total_ms"] == 250.0


def test_pd_httpx_rejects_out_of_scope_records():
    line = json.dumps({"input": "evil.example.net", "status_code": 200})
    results, skipped = _map_output(line, ["api.example.com"], {})
    assert results == []
    assert skipped[0]["reason"] == "out_of_scope"


def test_pd_httpx_rejects_a_blocked_address():
    line = json.dumps({
        "input": "api.example.com", "status_code": 200, "a": ["10.0.0.5"],
    })
    results, skipped = _map_output(line, ["api.example.com"], {})
    assert results == []
    assert skipped[0]["reason"] == "blocked_ip"


def test_pd_httpx_does_not_attribute_a_cross_host_redirect():
    line = json.dumps({
        "input": "api.example.com", "status_code": 200,
        "url": "https://api.example.com/",
        "final_url": "https://login.other.net/",
    })
    results, _skipped = _map_output(line, ["api.example.com"], {})
    assert results[0].extra["attributed_to_target"] is False
    assert results[0].extra["destination_host"] == "login.other.net"


@pytest.mark.asyncio
async def test_pd_httpx_reports_missing_installation():
    engine = PDHttpxEngine(path=None, version=None)
    engine.path = None
    results, rejected, meta = await engine.probe_batch(["example.com"])
    assert results == []
    assert meta["error"] == "ProjectDiscovery httpx is not installed"
    assert rejected == []


@pytest.mark.asyncio
async def test_pd_httpx_validates_scope_before_running():
    engine = PDHttpxEngine(path="/nonexistent/pd-httpx", version="test")
    results, rejected, meta = await engine.probe_batch(["127.0.0.1"])
    assert results == []
    assert meta["authorised"] == 0
    assert rejected and rejected[0]["reason"] == "blocked_ip"


def _fake_pd_binary(tmp_path, supported="-l -json -silent -timeout -nc -duc -no-interactsh -rl -threads"):
    """A stand-in binary that speaks the adapter's version/help/JSONL contract."""
    script = tmp_path / "pd-httpx"
    body = (
        "#!/bin/sh\n"
        "if [ \"$1\" = \"-h\" ]; then\n"
        "  echo 'Usage: httpx [flags]'\n"
        "  echo '" + supported + "'\n"
        "  exit 0\n"
        "fi\n"
        "if [ \"$1\" = \"-version\" ]; then\n"
        "  echo 'projectdiscovery httpx v9.9.9-test'\n"
        "  exit 0\n"
        "fi\n"
        "listing=\"\"\n"
        "while [ $# -gt 0 ]; do\n"
        "  case \"$1\" in -l) listing=\"$2\"; shift 2 ;; *) shift ;; esac\n"
        "done\n"
        "while IFS= read -r host; do\n"
        "  [ -n \"$host\" ] || continue\n"
        "  printf '{\"input\":\"%s\",\"url\":\"https://%s/\",\"status_code\":200,"
        "\"title\":\"Fake\",\"a\":[\"93.184.216.34\"]}\\n' \"$host\" \"$host\"\n"
        "done < \"$listing\"\n"
    )
    script.write_text(body, encoding="utf-8")
    script.chmod(0o755)
    return script


@pytest.mark.asyncio
async def test_pd_httpx_runs_a_real_batch_through_the_adapter(tmp_path, monkeypatch):
    script = _fake_pd_binary(tmp_path)

    async def allow(targets, limit=None):
        return [scope.normalise_target(targets[0])], [], {
            scope.normalise_target(targets[0]): [ADDRESS],
        }

    monkeypatch.setattr(scope, "authorize_batch", allow)
    engine = PDHttpxEngine(path=str(script), version="9.9.9-test")
    results, rejected, meta = await engine.probe_batch(["api.example.com"])
    assert results[0].status == 200
    assert results[0].title == "Fake"
    assert results[0].engine == ENGINE_PD_HTTPX
    assert meta["engine_version"] == "9.9.9-test"
    assert rejected == []


def test_pd_httpx_only_passes_supported_flags(tmp_path):
    script = _fake_pd_binary(tmp_path)
    engine = PDHttpxEngine(path=str(script), version="9.9.9-test")
    flags = {"-l", "-json", "-silent", "-timeout", "-nc", "-duc", "-rl", "-threads"}
    args = engine.command_args("/tmp/list", flags, timeout=7)
    assert "-duc" in args and "-no-interactsh" not in args
    assert args[args.index("-timeout") + 1] == "7"
    assert "-td" not in args


class FakeEngine:
    def __init__(self, name, available=True, record=None):
        self.name = name
        self.available = available
        self.version = "fake-1"
        self.record = record
        self.calls = 0

    async def probe(self, url, **kwargs):
        self.calls += 1
        return self.record or ProbeResult(
            self.name, url, url, status=200, engine_version=self.version,
        )


@pytest.mark.asyncio
async def test_manager_falls_back_when_the_primary_is_unavailable(monkeypatch):
    monkeypatch.setattr(
        capabilities, "select_engines", lambda task: [ENGINE_CURL, "async"],
    )
    manager = HTTPEngineManager(
        curl=FakeEngine(ENGINE_CURL, available=False),
        batch=FakeEngine(ENGINE_PD_HTTPX, available=False),
        embedded=FakeEngine("async"),
    )
    result = await manager.probe_single("example.com")
    assert result.engine == "async"
    assert result.status == 200


@pytest.mark.asyncio
async def test_manager_cross_check_keeps_both_records(monkeypatch):
    monkeypatch.setattr(
        capabilities, "select_engines", lambda task: [ENGINE_CURL, "async"],
    )
    manager = HTTPEngineManager(
        curl=FakeEngine(ENGINE_CURL, record=ProbeResult(
            ENGINE_CURL, "example.com", "https://example.com", status=200,
        )),
        embedded=FakeEngine("async", record=ProbeResult(
            "async", "example.com", "https://example.com", status=None,
            reason="timeout",
        )),
    )
    result = await manager.probe_single("example.com", cross_check=True)
    assert result.engine == ENGINE_CURL
    assert result.extra["cross_check"][0]["engine"] == "async"
    assert result.extra["disagreements"]


@pytest.mark.asyncio
async def test_recipe_unknown_id_is_rejected():
    result = await recipes.run_recipe(HTTPEngineManager(), "example.com", 999)
    assert result["ok"] is False
    assert result["error"] == "unknown recipe"


@pytest.mark.asyncio
async def test_recipe_2_probes_http(allow_local):
    allow_local.route("/", body=b"<title>Recipe</title>")
    manager = HTTPEngineManager()
    result = await recipes.run_recipe(
        manager, "127.0.0.1:%d" % allow_local.port, 2, scheme="http",
    )
    assert result["ok"] is True
    assert result["data"]["status"] == 200


@pytest.mark.asyncio
async def test_recipe_31_extracts_the_title(allow_local):
    allow_local.route("/", body=b"<html><title>Recipe Title</title></html>")
    manager = HTTPEngineManager()
    result = await recipes.run_recipe(
        manager, "127.0.0.1:%d" % allow_local.port, 31, scheme="http",
    )
    assert result["data"]["title"] == "Recipe Title"


@pytest.mark.asyncio
async def test_recipe_38_hashes_the_body(allow_local):
    allow_local.route("/", body=b"stable body")
    manager = HTTPEngineManager()
    result = await recipes.run_recipe(
        manager, "127.0.0.1:%d" % allow_local.port, 38, scheme="http",
    )
    assert result["data"]["sha256"]
    assert result["data"]["bytes"] == len(b"stable body")


@pytest.mark.asyncio
async def test_recipe_19_missing_resource_is_a_real_404(allow_local):
    manager = HTTPEngineManager()
    result = await recipes.run_recipe(
        manager, "127.0.0.1:%d" % allow_local.port, 19, scheme="http",
    )
    assert result["ok"] is True
    assert result["data"]["status"] == 404


@pytest.mark.asyncio
async def test_recipe_55_never_presents_a_direct_request_as_proxied(allow_local):
    manager = HTTPEngineManager()
    result = await recipes.run_recipe(
        manager, "127.0.0.1:%d" % allow_local.port, 55,
    )
    assert result["ok"] is False
    assert result["error"] == "proxy_testing_not_supported"


@pytest.mark.asyncio
async def test_recipe_30_extracts_urls_from_the_body(allow_local):
    body = (
        b'<html><a href="https://api.example.com/v1">api</a>'
        b'<script src="/app.js"></script></html>'
    )
    allow_local.route("/", body=body)
    manager = HTTPEngineManager()
    result = await recipes.run_recipe(
        manager, "127.0.0.1:%d" % allow_local.port, 30, scheme="http",
    )
    urls = result["data"]["urls"]
    assert any("api.example.com" in url for url in urls)
