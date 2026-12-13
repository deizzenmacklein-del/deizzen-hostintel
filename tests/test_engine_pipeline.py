"""Engine triage pipeline, benchmark maths and report wiring.

The engine stage must never promote a candidate on its own: the candidate
validator stays authoritative.  These tests prove the promotion, wildcard,
cross-host and cancellation paths directly.
"""
from __future__ import annotations

import asyncio

import pytest

from discovery.response_intel import engine_pipeline
from discovery.subdomain_discovery import subdomain_discovery as sd
from intelligence.http_engines import benchmark as benchmark_module
from intelligence.http_engines.evidence import (
    ENGINE_CURL, ENGINE_PD_HTTPX, ProbeResult,
)
from intelligence.http_engines.manager import HTTPEngineManager

ADDRESS = "93.184.216.34"
WILDCARD_ADDRESS = "93.184.216.35"


class FakeBatch:
    name = ENGINE_PD_HTTPX
    available = True
    version = "1.6.9"

    def __init__(self, results=None):
        self.results = results or []
        self.calls = []

    async def probe_batch(self, targets, **kwargs):
        self.calls.append(list(targets))
        meta = {
            "engine": ENGINE_PD_HTTPX, "engine_version": self.version,
            "requested": len(targets), "authorised": len(targets),
            "rejected": 0, "records": len(self.results),
        }
        return list(self.results), [], meta


class FakeCurl:
    name = ENGINE_CURL
    available = True
    version = "8.21.0"

    def __init__(self, records=None):
        self.records = records or {}
        self.calls = []

    async def probe(self, url, **kwargs):
        self.calls.append(url)
        for host, record in self.records.items():
            if host in url:
                return record
        return ProbeResult(
            ENGINE_CURL, url, url, status=None, reason="connect_failed",
            engine_version=self.version, timings={"total_ms": 5},
        )


class FakeManager:
    def __init__(self, batch=None, curl=None):
        self.batch = batch or FakeBatch()
        self.curl = curl or FakeCurl()

    async def probe_batch(self, targets, **kwargs):
        results, rejected, meta = await self.batch.probe_batch(targets, **kwargs)
        return {"results": results, "rejected": rejected, "meta": meta}

    def get_engine_capabilities(self):
        return {
            "engines": {
                ENGINE_CURL: {"available": True, "version": "8.21.0", "priority": 1},
                ENGINE_PD_HTTPX: {"available": True, "version": "1.6.9", "priority": 2},
                "async": {"available": True, "version": "aiohttp", "priority": 3},
            },
            "selection": {"single": [ENGINE_CURL, "async"], "batch": [ENGINE_PD_HTTPX]},
        }


def discovery_payload(status=sd.UNVERIFIED, **overrides):
    candidate = {
        "host": "alpha.example.com",
        "parent": "example.com",
        "kind": "discovered",
        "reason": "seen in certificate transparency",
        "status": status,
        "addresses": [ADDRESS],
        "http": {"responded": False},
        "confirmed": False,
        "wildcard": False,
        "source": "certificate transparency",
        "sources": ["certificate transparency"],
        "level": 1,
    }
    candidate.update(overrides)
    return {
        "domain": "example.com",
        "registrable_domain": "example.com",
        "candidates": [candidate],
        "wildcard_addresses": overrides.get("wildcard_addresses") or [],
        "job_id": "SCAN-test",
    }


def flat(scheme="https", status=200, server="nginx", content_type="text/html"):
    """The flat evidence shape the existing candidate validator understands."""
    return {
        "ok": True,
        "responded": True,
        "scheme": scheme,
        "status": status,
        "server": server,
        "content_type": content_type,
        "final_url": "%s://alpha.example.com/" % scheme,
        "attempts": [{
            "scheme": scheme, "status": status, "server": server,
            "content_type": content_type,
        }],
    }


@pytest.fixture(autouse=True)
def fixed_dns(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([ADDRESS], None),
    )


@pytest.mark.asyncio
async def test_stage_promotes_only_after_validation(monkeypatch):
    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "https://alpha.example.com/",
        status=200, engine_version="1.6.9", title="Alpha",
        extra={"addresses": [ADDRESS]},
    )])
    curl = FakeCurl({"alpha.example.com": ProbeResult(
        ENGINE_CURL, "alpha.example.com", "https://alpha.example.com/",
        status=200, engine_version="8.21.0", title="Alpha",
        timings={"total_ms": 12},
    )})
    result = discovery_payload()
    enriched = await engine_pipeline.augment_with_engines(
        result, probe=lambda host: _async_value(flat()), manager=FakeManager(batch, curl),
    )
    candidate = enriched["candidates"][0]
    assert candidate["status"] == sd.LIVE
    assert "alpha.example.com" in enriched["http_engines"]["verified"]
    assert [row["role"] for row in candidate["engines"]] == [
        "batch triage", "deep verification",
    ]
    assert enriched["network_evidence"]
    assert enriched["http_engines"]["requests"] >= 2
    # The derived lists are recomputed, so notifications and the dashboard see
    # the same confirmation as the candidate record.
    assert enriched["confirmed"] == ["alpha.example.com"]
    assert enriched["counts"]["verified"] == 1


@pytest.mark.asyncio
async def test_stage_rechecks_an_http_only_host():
    class HttpOnlyCurl(FakeCurl):
        async def probe(self, url, **kwargs):
            self.calls.append(url)
            if url.startswith("https://"):
                return ProbeResult(
                    ENGINE_CURL, url, url, status=None, reason="connect_failed",
                    engine_version=self.version,
                )
            return ProbeResult(
                ENGINE_CURL, url, url, status=200,
                engine_version=self.version, title="Plain HTTP",
            )

    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "http://alpha.example.com/",
        status=200, engine_version="1.6.9",
    )])
    enriched = await engine_pipeline.augment_with_engines(
        discovery_payload(), probe=lambda host: _async_value(flat(scheme="http")),
        manager=FakeManager(batch, HttpOnlyCurl()),
    )
    candidate = enriched["candidates"][0]
    assert candidate["status"] == sd.LIVE
    assert enriched["http_engines"]["verified"] == ["alpha.example.com"]
    # The deep record came from the HTTP scheme, not a fabricated HTTPS answer.
    roles = {row["role"]: row for row in candidate["engines"]}
    assert roles["deep verification"]["status"] == 200


@pytest.mark.asyncio
async def test_stage_keeps_the_classification_when_revalidation_fails():
    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "https://alpha.example.com/",
        status=200,
    )])
    curl = FakeCurl({"alpha.example.com": ProbeResult(
        ENGINE_CURL, "alpha.example.com", "https://alpha.example.com/", status=200,
    )})
    result = discovery_payload()
    enriched = await engine_pipeline.augment_with_engines(
        result, probe=lambda host: _async_value({
            "ok": False, "responded": False, "attempts": [],
        }),
        manager=FakeManager(batch, curl),
    )
    candidate = enriched["candidates"][0]
    assert candidate["status"] == sd.UNVERIFIED
    assert candidate["engine_note"]
    assert enriched["http_engines"]["verified"] == []


@pytest.mark.asyncio
async def test_stage_does_not_attribute_a_cross_host_answer():
    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "https://alpha.example.com/",
        status=200, extra={"attributed_to_target": False},
    )])
    curl = FakeCurl({"alpha.example.com": ProbeResult(
        ENGINE_CURL, "alpha.example.com", "https://alpha.example.com/", status=200,
    )})
    enriched = await engine_pipeline.augment_with_engines(
        discovery_payload(), probe=lambda host: _async_value(flat()),
        manager=FakeManager(batch, curl),
    )
    assert enriched["candidates"][0]["status"] == sd.UNVERIFIED
    assert enriched["http_engines"]["evidence_only"] == ["alpha.example.com"]


@pytest.mark.asyncio
async def test_stage_keeps_wildcard_defaults_unverified(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup",
        lambda host, types=("A", "AAAA"): ([WILDCARD_ADDRESS], None),
    )
    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "https://alpha.example.com/",
        status=200,
    )])
    curl = FakeCurl({"alpha.example.com": ProbeResult(
        ENGINE_CURL, "alpha.example.com", "https://alpha.example.com/", status=200,
    )})
    result = discovery_payload(
        addresses=[WILDCARD_ADDRESS], wildcard=True,
        wildcard_addresses=[WILDCARD_ADDRESS],
    )
    enriched = await engine_pipeline.augment_with_engines(
        result, probe=lambda host: _async_value(flat()),
        manager=FakeManager(batch, curl),
    )
    candidate = enriched["candidates"][0]
    assert candidate["status"] == sd.UNVERIFIED
    assert candidate["wildcard"] is True


@pytest.mark.asyncio
async def test_stage_promotes_a_distinct_wildcard_vhost(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup",
        lambda host, types=("A", "AAAA"): ([WILDCARD_ADDRESS], None),
    )

    async def probe(host):
        if "deizzen-wildcard-" in host:
            return {
                "ok": True, "responded": True, "scheme": "https", "status": 200,
                "server": "wildcard-default", "content_type": "text/html",
            }
        return flat(server="real-service")

    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "https://alpha.example.com/",
        status=200,
    )])
    curl = FakeCurl({"alpha.example.com": ProbeResult(
        ENGINE_CURL, "alpha.example.com", "https://alpha.example.com/", status=200,
    )})
    result = discovery_payload(
        addresses=[WILDCARD_ADDRESS], wildcard=True,
        wildcard_addresses=[WILDCARD_ADDRESS],
    )
    enriched = await engine_pipeline.augment_with_engines(
        result, probe=probe, manager=FakeManager(batch, curl),
    )
    assert enriched["candidates"][0]["status"] == sd.LIVE


@pytest.mark.asyncio
async def test_stage_stops_on_cancellation():
    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "https://alpha.example.com/",
        status=200,
    )])
    enriched = await engine_pipeline.augment_with_engines(
        discovery_payload(), probe=lambda host: _async_value(flat()),
        manager=FakeManager(batch),
        cancel_check=lambda: True,
    )
    assert enriched["http_engines"]["stage"] == "CANCELLED"
    assert enriched["cancelled"] is True
    assert enriched["candidates"][0]["status"] == sd.UNVERIFIED


@pytest.mark.asyncio
async def test_stage_records_engine_disagreement():
    batch = FakeBatch([ProbeResult(
        ENGINE_PD_HTTPX, "alpha.example.com", "https://alpha.example.com/",
        status=200, ip=ADDRESS,
    )])
    curl = FakeCurl({"alpha.example.com": ProbeResult(
        ENGINE_CURL, "alpha.example.com", "https://alpha.example.com/",
        status=None, reason="timeout",
    )})
    enriched = await engine_pipeline.augment_with_engines(
        discovery_payload(), probe=lambda host: _async_value(flat()),
        manager=FakeManager(batch, curl),
    )
    candidate = enriched["candidates"][0]
    assert candidate["engine_disagreements"]
    assert enriched["http_engines"]["disagreements"]
    assert candidate["status"] == sd.UNVERIFIED


@pytest.mark.asyncio
async def test_stage_reports_capabilities_even_without_targets():
    enriched = await engine_pipeline.augment_with_engines(
        {"domain": "example.com", "candidates": []}, manager=FakeManager(),
    )
    assert enriched["http_engines"]["capabilities"][ENGINE_CURL]["version"] == "8.21.0"
    assert enriched["http_engines"]["triage"]["targets"] == 0


async def _async_value(value):
    return value


def test_engine_section_renders_in_the_discovery_report():
    from bot.ui import discovery_view
    result = discovery_payload()
    result["http_engines"] = {
        "capabilities": {
            ENGINE_CURL: {"available": True, "version": "8.21.0", "priority": 1},
            ENGINE_PD_HTTPX: {"available": False, "version": None, "priority": 2},
        },
        "triage": {"targets": 3, "engine": ENGINE_CURL, "responded": 1},
        "verified": ["alpha.example.com"],
        "enriched": ["alpha.example.com"],
        "disagreements": [{"host": "alpha.example.com", "detail": "curl HTTP 200; async no response"}],
        "requests": 4,
        "duration_ms": 900,
        "stage": "COMPLETED",
    }
    payload = {"job_id": "SCAN-test", "domain": "example.com", "discovery": result}
    from bot.ui import design
    text = design.unstyle(discovery_view.network_intelligence_text(payload, "engines"))
    assert "INVESTIGATION ENGINES" in text
    assert "8.21.0" in text
    assert "alpha.example.com" in text
    assert "disagreement" in text.lower()
    report = design.unstyle(discovery_view.full_report(payload))
    assert "INVESTIGATION ENGINES" in report


def test_candidate_detail_shows_engine_provenance():
    from bot.ui import discovery_view
    result = discovery_payload(status=sd.LIVE)
    result["candidates"][0]["engines"] = [{
        "engine": ENGINE_CURL, "version": "8.21.0", "role": "detail",
        "status": 200, "ip": ADDRESS, "duration_ms": 12,
    }]
    payload = {"job_id": "SCAN-test", "discovery": result}
    from bot.ui import design
    text = design.unstyle(discovery_view.candidate_detail(payload, 1))
    assert "INVESTIGATION ENGINES" in text
    assert "8.21.0" in text


def test_percentile_and_comparison_math():
    values = [10, 20, 30, 40]
    assert benchmark_module._percentile(values, 0.5) == 25.0
    assert benchmark_module._percentile([], 0.5) is None
    change = benchmark_module._comparison(
        {"requests_per_second": 10.0, "elapsed_s": 10.0},
        {"requests_per_second": 15.0, "elapsed_s": 5.0},
    )
    assert change["throughput_change_pct"] == 50.0
    assert change["elapsed_reduction_pct"] == 50.0


def test_agreement_compares_the_same_targets():
    first = [
        ProbeResult(ENGINE_CURL, "a", "https://a/", status=200),
        ProbeResult(ENGINE_CURL, "b", "https://b/", status=404),
    ]
    second = [
        ProbeResult(ENGINE_PD_HTTPX, "a", "https://a/", status=200),
        ProbeResult(ENGINE_PD_HTTPX, "b", "https://b/", status=None),
    ]
    agreement = benchmark_module._agreement(first, second)
    assert agreement == {"compared": 2, "same_status": 1, "agreement": 0.5}


@pytest.mark.asyncio
async def test_benchmark_measures_both_engines(monkeypatch):
    calls = {"curl": 0, "batch": 0}

    class BenchCurl(FakeCurl):
        async def probe_many(self, urls, **kwargs):
            await asyncio.sleep(0.01)
            calls["curl"] += 1
            from intelligence.http_engines import scope
            return [ProbeResult(
                ENGINE_CURL, scope.normalise_target(url), url, status=200,
                engine_version="8.21.0", timings={"wall_ms": 40},
            ) for url in urls]

    class BenchBatch(FakeBatch):
        async def probe_batch(self, targets, **kwargs):
            await asyncio.sleep(0.01)
            calls["batch"] += 1
            return ([ProbeResult(
                ENGINE_PD_HTTPX, target, "https://" + target, status=200,
                engine_version="1.6.9", timings={"total_ms": 10},
            ) for target in targets], [], {"engine": ENGINE_PD_HTTPX, "records": len(targets)})

    async def allow_batch(targets, limit=None):
        return list(targets), [], {target: [ADDRESS] for target in targets}

    monkeypatch.setattr(
        "intelligence.http_engines.benchmark.scope.authorize_batch", allow_batch,
    )
    class BenchManager(HTTPEngineManager):
        def get_engine_capabilities(self):
            return {
                "engines": {
                    ENGINE_CURL: {"available": True, "version": "8.21.0"},
                    ENGINE_PD_HTTPX: {"available": True, "version": "1.6.9"},
                },
            }

        async def probe_batch(self, targets, **kwargs):
            results, _rejected, meta = await self.batch.probe_batch(targets, **kwargs)
            return {"results": results, "rejected": [], "meta": meta}

    manager = BenchManager(curl=BenchCurl(), batch=BenchBatch())
    payload = await benchmark_module.benchmark_engines(
        manager, ["a.example.com", "b.example.com"], trials=2, persist=False,
    )
    assert payload["ok"] is True
    assert set(payload["engines"]) == {ENGINE_CURL, ENGINE_PD_HTTPX}
    assert payload["engines"][ENGINE_CURL]["requests_per_second"] > 0
    assert payload["comparison"][ENGINE_PD_HTTPX]["throughput_change_pct"] is not None
    assert payload["agreement"][ENGINE_PD_HTTPX]["agreement"] == 1.0
    assert calls["curl"] == 2 and calls["batch"] == 2


@pytest.mark.asyncio
async def test_benchmark_history_is_persisted(fresh_db):
    payload = {
        "ok": True,
        "benchmark_id": "bench-test",
        "observed_at": "2026-12-13T00:00:00Z",
        "commit": "abc1234",
        "vantage": "test",
        "profile": "batch",
        "target_count": 2,
        "trials": 2,
        "engines": {
            ENGINE_CURL: {
                "engine": ENGINE_CURL, "engine_version": "8.21.0",
                "elapsed_s": 1.0, "requests": 2, "responses": 2, "failed": 0,
                "requests_per_second": 2.0, "p50_ms": 10, "p95_ms": 12,
                "p99_ms": 13, "bytes": 100,
            },
        },
    }
    from database.db import get_db
    db = await get_db()
    assert await benchmark_module.save_benchmark(payload, db=db) is True
    row = await db.fetchone(
        "SELECT engine, engine_version, commit_sha FROM http_engine_benchmarks "
        "WHERE benchmark_id=?", ("bench-test",),
    )
    assert row["engine"] == ENGINE_CURL
    assert row["engine_version"] == "8.21.0"
    assert row["commit_sha"] == "abc1234"
