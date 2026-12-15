"""Real HTTP engine benchmarks.

The benchmark runs the same authorized targets, with the same timeout, redirect
policy and concurrency, through each engine.  It reports measured values only:
wall clock, throughput, latency percentiles, bytes, result completeness and
agreement.  No fixed speed-up is claimed, and a faster engine that returns less
information is described as such.

Throughput and elapsed-time changes are reported separately because they are
not interchangeable.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import time

from intelligence.http_engines import scope
from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_HTTPIE, ENGINE_OHA, ENGINE_PD_HTTPX,
    ENGINE_REQWEST, ENGINE_WGET2, now_iso,
)

MAX_TARGETS = 20
DEFAULT_TRIALS = 2


def _percentile(values, fraction):
    values = sorted(value for value in values if value is not None)
    if not values:
        return None
    if len(values) == 1:
        return round(values[0], 1)
    position = (len(values) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(values) - 1)
    weight = position - lower
    return round(values[lower] * (1 - weight) + values[upper] * weight, 1)


def _latencies(results):
    values = []
    for item in results:
        timings = item.timings or {}
        value = timings.get("wall_ms") or timings.get("total_ms")
        if value is not None:
            values.append(float(value))
    return values


def _completeness(results):
    total = len(results) or 1
    return {
        "status": round(sum(1 for item in results if item.status is not None) / total, 3),
        "title": round(sum(1 for item in results if item.title) / total, 3),
        "tls": round(sum(1 for item in results if item.tls) / total, 3),
        "ip": round(sum(1 for item in results if item.ip) / total, 3),
    }


def _status_distribution(results):
    counts = {}
    for item in results:
        key = str(item.status) if item.status is not None else "no response"
        counts[key] = counts.get(key, 0) + 1
    return counts


async def _single(manager, name, host, timeout):
    from intelligence.http_engines.manager import url_for
    if name == ENGINE_ASYNC:
        return await manager.embedded.probe(url_for(host), timeout=timeout)
    if name == ENGINE_PD_HTTPX:
        return await manager.batch.probe_single(host, timeout=timeout)
    if name == ENGINE_HTTPIE:
        return await manager.httpie.probe(url_for(host), timeout=timeout)
    if name == ENGINE_WGET2:
        return await manager.wget2.fetch(url_for(host), timeout=timeout)
    if name == ENGINE_REQWEST:
        return await manager.reqwest.probe(url_for(host), timeout=timeout)
    return await manager.curl.probe(url_for(host), timeout=timeout,
                                    sample_bytes=65536)


async def _run_engine(manager, name, targets, *, trials, concurrency, timeout,
                      profile="batch"):
    """Measure one engine over the same targets, ``trials`` times."""
    runs = []
    all_results = []
    for trial in range(max(1, trials)):
        started = time.perf_counter()
        results = []
        if profile == "single":
            # Detailed, sequential investigation: one target at a time.
            for host in targets:
                results.append(await _single(manager, name, host, timeout))
            elapsed = time.perf_counter() - started
            runs.append({
                "trial": trial + 1, "elapsed_s": round(elapsed, 3),
                "requests": len(results),
                "responses": sum(1 for item in results if item.status is not None),
                "failed": sum(1 for item in results if item.status is None),
                "latencies": _latencies(results),
            })
            all_results = results
            continue
        if name == ENGINE_CURL:
            from intelligence.http_engines.manager import url_for
            results = await manager.curl.probe_many(
                [url_for(host) for host in targets],
                max_concurrency=concurrency, timeout=timeout,
            )
        elif name in (ENGINE_ASYNC, ENGINE_HTTPIE, ENGINE_REQWEST, ENGINE_WGET2):
            from intelligence.http_engines.manager import url_for
            semaphore = asyncio.Semaphore(max(1, int(concurrency)))
            engines = {
                ENGINE_ASYNC: manager.embedded,
                ENGINE_HTTPIE: manager.httpie,
                ENGINE_REQWEST: manager.reqwest,
                ENGINE_WGET2: manager.wget2,
            }
            engine = engines[name]

            async def one(host):
                async with semaphore:
                    if name == ENGINE_WGET2:
                        return await engine.fetch(url_for(host), timeout=timeout)
                    return await engine.probe(url_for(host), timeout=timeout)

            results = list(await asyncio.gather(*(one(host) for host in targets)))
        else:
            batch = await manager.probe_batch(
                targets, timeout=timeout, max_concurrency=concurrency,
            )
            results = batch["results"]
        elapsed = time.perf_counter() - started
        runs.append({
            "trial": trial + 1,
            "elapsed_s": round(elapsed, 3),
            "requests": len(results),
            "responses": sum(1 for item in results if item.status is not None),
            "failed": sum(1 for item in results if item.status is None),
            "latencies": _latencies(results),
        })
        all_results = results
    measured = [run for run in runs[1:]] or runs  # first run is the warm-up
    elapsed = min((run["elapsed_s"] for run in measured), default=0.0)
    responses = sum(run["responses"] for run in measured)
    requests = sum(run["requests"] for run in measured)
    latencies = [value for run in measured for value in run["latencies"]]
    version = {
        ENGINE_CURL: manager.curl.version,
        ENGINE_PD_HTTPX: manager.batch.version,
        ENGINE_HTTPIE: manager.httpie.version,
        ENGINE_WGET2: manager.wget2.version,
        ENGINE_REQWEST: manager.reqwest.version,
        ENGINE_ASYNC: manager.embedded.version,
    }.get(name)
    return {
        "engine": name,
        "engine_version": version,
        "trials": len(measured),
        "elapsed_s": round(elapsed, 3),
        "requests": requests,
        "responses": responses,
        "failed": sum(run["failed"] for run in measured),
        "requests_per_second": round(requests / elapsed, 2) if elapsed > 0 else None,
        "p50_ms": _percentile(latencies, 0.50),
        "p95_ms": _percentile(latencies, 0.95),
        "p99_ms": _percentile(latencies, 0.99),
        "bytes": sum(int(item.body_bytes or 0) for item in all_results),
        "status_distribution": _status_distribution(all_results),
        "completeness": _completeness(all_results),
        "results": all_results,
    }


def _comparison(curl, other):
    """Throughput and elapsed-time change against curl, both measured."""
    if not curl or not other:
        return {}
    changes = {}
    if curl.get("requests_per_second") and other.get("requests_per_second"):
        changes["throughput_change_pct"] = round(
            (other["requests_per_second"] / curl["requests_per_second"] - 1) * 100, 1
        )
    if curl.get("elapsed_s") and other.get("elapsed_s") is not None:
        changes["elapsed_reduction_pct"] = round(
            (curl["elapsed_s"] - other["elapsed_s"]) / curl["elapsed_s"] * 100, 1
        )
    return changes


def _agreement(primary, secondary):
    """How often two engines reported the same status for the same host."""
    if not primary or not secondary:
        return None
    targets = {item.target: item for item in primary}
    compared = 0
    same = 0
    for item in secondary:
        other = targets.get(item.target)
        if other is None:
            continue
        compared += 1
        if (item.status is None) == (other.status is None):
            if item.status is None or item.status == other.status:
                same += 1
    if not compared:
        return None
    return {"compared": compared, "same_status": same,
            "agreement": round(same / compared, 3)}


async def benchmark_engines(manager, targets, *, profile="batch", trials=DEFAULT_TRIALS,
                            concurrency=5, timeout=10, engines=None, vantage=None,
                            commit=None, persist=False, db=None,
                            measure_oha=False):
    """Run a measured engine comparison and optionally store its history."""
    allowed, rejected, _validated = await scope.authorize_batch(
        targets, limit=MAX_TARGETS,
    )
    if not allowed:
        return {
            "ok": False,
            "error": "no authorized target for a benchmark",
            "rejected": rejected,
            "observed_at": now_iso(),
        }
    capabilities_data = manager.get_engine_capabilities()
    names = engines or [
        name for name in (
            ENGINE_CURL, ENGINE_PD_HTTPX, ENGINE_HTTPIE, ENGINE_WGET2,
            ENGINE_REQWEST, ENGINE_ASYNC,
        )
        if capabilities_data["engines"].get(name, {}).get("available")
    ]
    runs = {}
    for name in names:
        runs[name] = await _run_engine(
            manager, name, allowed, trials=trials,
            concurrency=concurrency, timeout=timeout, profile=profile,
        )
    baseline = runs.get(ENGINE_CURL)
    oha_measurement = None
    if (profile == "batch" and (measure_oha or ENGINE_OHA in (engines or ()))
            and getattr(manager, "oha", None) is not None and manager.oha.available):
        # oha is a measurement tool, not a per-target prober.  It measures one
        # authorized target with the same timeout and a bounded request count.
        try:
            oha_measurement = await manager.benchmark_oha(
                allowed[0], requests=min(50, max(10, trials * 10)),
                concurrency=concurrency, timeout=timeout,
            )
        except Exception:
            oha_measurement = None
    payload = {
        "ok": True,
        "benchmark_id": "bench-" + hashlib.sha256(
            "|".join([now_iso(), ",".join(allowed), str(trials)]).encode()
        ).hexdigest()[:16],
        "observed_at": now_iso(),
        "profile": profile,
        "vantage": vantage or os.getenv("DEIZZEN_VANTAGE") or "unspecified",
        "commit": commit or os.getenv("DEIZZEN_COMMIT"),
        "targets": allowed,
        "target_count": len(allowed),
        "rejected": rejected,
        "timeout_s": timeout,
        "concurrency": concurrency,
        "trials": trials,
        "engines": {
            name: {key: value for key, value in run.items() if key != "results"}
            for name, run in runs.items()
        },
        "comparison": {
            name: _comparison(baseline, run)
            for name, run in runs.items() if name != ENGINE_CURL
        },
        "agreement": {
            name: _agreement(baseline["results"] if baseline else None, run["results"])
            for name, run in runs.items() if name != ENGINE_CURL
        },
        "oha": oha_measurement,
        "note": (
            "Measured on the same targets, timeout, redirect policy and "
            "concurrency. The first trial is a warm-up and is excluded."
        ),
    }
    if persist:
        await save_benchmark(payload, db=db)
    return payload


async def save_benchmark(payload, db=None):
    """Persist one benchmark run.  A storage failure never fails the run."""
    if not isinstance(payload, dict) or not payload.get("benchmark_id"):
        return False
    import json
    if db is None:
        try:
            from database.db import get_db
            db = await get_db()
        except Exception:
            return False
    rows = []
    for name, engine in (payload.get("engines") or {}).items():
        rows.append((
            payload["benchmark_id"], payload.get("commit"), name,
            engine.get("engine_version"), payload.get("vantage"),
            payload.get("profile"), payload.get("target_count"),
            payload.get("trials"), engine.get("elapsed_s"),
            engine.get("requests"), engine.get("responses"),
            engine.get("failed"), engine.get("requests_per_second"),
            engine.get("p50_ms"), engine.get("p95_ms"), engine.get("p99_ms"),
            engine.get("bytes"), json.dumps(engine, sort_keys=True)[:4000],
            payload.get("observed_at") or now_iso(),
        ))
    oha = payload.get("oha") or {}
    if oha:
        rows.append((
            payload["benchmark_id"], payload.get("commit"), ENGINE_OHA,
            oha.get("engine_version"), payload.get("vantage"), "performance",
            1, payload.get("trials"), oha.get("total_s"),
            oha.get("requests"), 1 if oha.get("ok") else 0,
            0 if oha.get("ok") else 1, oha.get("requests_per_second"),
            oha.get("p50_ms"), oha.get("p95_ms"), oha.get("p99_ms"),
            oha.get("bytes"), json.dumps(oha, sort_keys=True)[:4000],
            payload.get("observed_at") or now_iso(),
        ))
    try:
        await db.conn.executemany(
            "INSERT INTO http_engine_benchmarks "
            "(benchmark_id, commit_sha, engine, engine_version, vantage, profile, "
            "targets, trials, elapsed_s, requests, responses, failed, rps, "
            "p50_ms, p95_ms, p99_ms, bytes, detail, observed_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            rows,
        )
        await db.conn.commit()
        return True
    except Exception:
        return False


def summarize(payload):
    """A short, honest text summary of a benchmark payload."""
    if not isinstance(payload, dict) or not payload.get("ok"):
        return "Benchmark did not run: %s" % (
            payload.get("error") if isinstance(payload, dict) else "no result"
        )
    lines = [
        "Targets: %d" % payload.get("target_count", 0),
        "Trials: %d (first trial is a warm-up)" % payload.get("trials", 0),
        "Vantage: %s" % payload.get("vantage"),
    ]
    for name, engine in (payload.get("engines") or {}).items():
        lines.append(
            "%s %s: %s req/s, %s s, p50 %s ms, %s ok / %s failed"
            % (
                name, engine.get("engine_version") or "unknown",
                engine.get("requests_per_second"), engine.get("elapsed_s"),
                engine.get("p50_ms"), engine.get("responses"), engine.get("failed"),
            )
        )
    for name, change in (payload.get("comparison") or {}).items():
        parts = []
        if change.get("throughput_change_pct") is not None:
            parts.append("throughput %+.1f%%" % change["throughput_change_pct"])
        if change.get("elapsed_reduction_pct") is not None:
            parts.append("elapsed %+.1f%%" % -change["elapsed_reduction_pct"])
        if parts:
            lines.append("%s vs curl: %s" % (name, ", ".join(parts)))
    for name, agreement in (payload.get("agreement") or {}).items():
        if agreement:
            lines.append(
                "%s status agreement: %s of %s targets"
                % (name, agreement["same_status"], agreement["compared"])
            )
    oha = payload.get("oha") or {}
    if oha:
        if oha.get("ok"):
            lines.append(
                "oha %s: %s req/s, p50 %s ms, p95 %s ms, p99 %s ms"
                % (oha.get("engine_version") or "unknown",
                   oha.get("requests_per_second"), oha.get("p50_ms"),
                   oha.get("p95_ms"), oha.get("p99_ms"))
            )
        else:
            lines.append("oha: %s" % (oha.get("error") or "no measurement"))
    return "\n".join(lines)
