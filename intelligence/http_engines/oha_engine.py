"""Administrator performance measurement engine: oha.

oha is not a host-verification engine and is never exposed to ordinary users.
It runs a bounded number of requests against one already-authorized public
target, reports the measured requests/second and latency percentiles, and
refuses a larger workload than the configured limits.  It is pointed at the
same short-lived loopback proxy used by HTTPie and Wget2, so every request
connects to an address the shared scope gate validated.
"""
from __future__ import annotations

import json
import time

from intelligence.http_engines import capabilities, process, scope
from intelligence.http_engines.pinned_proxy import PinnedProxy
from intelligence.http_engines.evidence import ENGINE_OHA, now_iso

MAX_REQUESTS = 500
MAX_CONCURRENCY = 20
DEFAULT_REQUESTS = 50
DEFAULT_CONCURRENCY = 5
DEFAULT_TIMEOUT = 10


def parse_json(text):
    """The JSON document oha printed, or ``None`` when it is not JSON."""
    text = str(text or "").strip()
    if not text:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        start = text.find("{")
        end = text.rfind("}")
        if start < 0 or end <= start:
            return None
        try:
            data = json.loads(text[start:end + 1])
        except ValueError:
            return None
    return data if isinstance(data, dict) else None


class OhaEngine:
    name = ENGINE_OHA

    def __init__(self, path=None):
        self.path = path or capabilities.oha_path()
        self.version = capabilities.oha_version()

    @property
    def available(self):
        return bool(self.path)

    async def benchmark(self, url, *, requests=DEFAULT_REQUESTS,
                        concurrency=DEFAULT_CONCURRENCY,
                        timeout=DEFAULT_TIMEOUT, duration=None, rate=None,
                        method="GET", cancel_check=None):
        requests = max(1, min(MAX_REQUESTS, int(requests or DEFAULT_REQUESTS)))
        concurrency = max(1, min(MAX_CONCURRENCY, int(concurrency or DEFAULT_CONCURRENCY)))
        payload = {
            "ok": False,
            "engine": self.name,
            "engine_version": self.version,
            "observed_at": now_iso(),
            "requests": requests,
            "concurrency": concurrency,
            "timeout_s": timeout,
            "url": scope.sanitize_url(url),
        }
        if not self.available:
            payload["error"] = "oha is not installed"
            return payload
        ok, _parsed, ips, error = await scope.authorize_url(url)
        if not ok:
            payload["error"] = error or "blocked_destination"
            return payload
        if cancel_check is not None and cancel_check():
            payload["error"] = "cancelled"
            return payload
        try:
            proxy = await PinnedProxy.start()
        except Exception as error:
            payload["error"] = "pinning proxy unavailable: %s" % str(error)[:160]
            return payload
        args = [
            self.path, "--no-tui", "--output-format", "json",
            "-n", str(requests), "-c", str(concurrency),
            "-t", "%ds" % max(1, int(timeout)),
            "-x", proxy.url,
        ]
        if method and str(method).upper() != "GET":
            args += ["-m", str(method).upper()[:10]]
        if duration:
            args += ["-z", str(duration)[:12]]
        if rate:
            args += ["-q", str(int(rate))]
        args.append(url)
        started = time.perf_counter()
        try:
            stdout, stderr, code, timed_out = await process.run_process(
                args, timeout=max(30, int(timeout) * 4 + requests // 4),
            )
        finally:
            await proxy.close()
        elapsed_ms = int((time.perf_counter() - started) * 1000)
        payload["wall_ms"] = elapsed_ms
        payload["resolved_addresses"] = list(ips or [])[:4]
        observed = list(proxy.connected_addresses)
        payload["connected_addresses"] = observed[:4]
        payload["peer_verified"] = bool(observed)
        if timed_out:
            payload["error"] = "oha benchmark timed out"
            return payload
        data = parse_json(stdout.decode("utf-8", "replace"))
        if data is None:
            detail = stderr.decode("utf-8", "replace").strip().splitlines()
            payload["error"] = (detail[-1][:200] if detail else "oha returned no JSON") if code else "oha returned no JSON"
            return payload
        summary = data.get("summary") or {}
        metrics = data.get("metrics") or {}
        latency = metrics.get("latency_ms") or {}
        first_byte = data.get("firstBytePercentiles") or {}
        payload.update({
            "ok": bool(summary) or bool(metrics),
            "requests_per_second": summary.get("requestsPerSec") or metrics.get("requests_per_sec"),
            "success_rate": summary.get("successRate") or metrics.get("success_rate"),
            "total_s": summary.get("total"),
            "bytes": summary.get("totalData"),
            "p50_ms": latency.get("p50"),
            "p75_ms": (data.get("latencyPercentiles") or {}).get("p75"),
            "p90_ms": (data.get("latencyPercentiles") or {}).get("p90"),
            "p95_ms": latency.get("p95"),
            "p99_ms": latency.get("p99"),
            "first_byte_p50_ms": first_byte.get("p50"),
            "status": "MEASURED" if payload["ok"] else "NO MEASUREMENT",
        })
        return payload
