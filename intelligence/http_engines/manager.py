"""Central engine manager.

The manager owns engine selection, provenance and disagreement reporting.  It
never lets one engine overwrite another engine's contradictory result: both
records are kept, and the difference is reported as a finding.

Selection follows the documented priority order:

``single`` / ``redirects``  curl, then the embedded fallback
``resource``                Wget2, then curl
``api``                     HTTPie, then curl
``batch``                   ProjectDiscovery httpx, then reqwest, then curl
``async``                   reqwest, then the embedded async engine
``performance``             oha

A fallback is used only when the preferred engine is not installed or failed to
start.  A real connection failure is evidence and is returned as such.
"""
from __future__ import annotations

import asyncio

from intelligence.http_engines import capabilities, scope
from intelligence.http_engines.async_engine import AsyncEngine
from intelligence.http_engines.curl_engine import CurlEngine, DEFAULT_TIMEOUT
from intelligence.http_engines.evidence import (
    ENGINE_ASYNC, ENGINE_CURL, ENGINE_HTTPIE, ENGINE_OHA, ENGINE_PD_HTTPX,
    ENGINE_REQWEST, ENGINE_WGET2, REASON_ENGINE_UNAVAILABLE, compare,
    engine_summary, unavailable,
)
from intelligence.http_engines.httpie_engine import HTTPieEngine
from intelligence.http_engines.oha_engine import OhaEngine
from intelligence.http_engines.pd_httpx import PDHttpxEngine
from intelligence.http_engines.reqwest_engine import ReqwestEngine
from intelligence.http_engines.wget2_engine import Wget2Engine


def url_for(target, scheme="https"):
    """A URL for a hostname or an unchanged URL for a URL.

    An explicit non-default port is preserved so the approved ports 8080 and
    8443 remain addressable.
    """
    text = str(target or "").strip()
    if not text:
        return ""
    if "://" in text:
        return text
    if text.startswith("//"):
        return "https:" + text
    parts = scope.target_parts(text)
    if not parts["host"]:
        return ""
    if parts["port"]:
        return "%s://%s:%d" % (scheme, parts["host"], parts["port"])
    return "%s://%s" % (scheme, parts["host"])


class HTTPEngineManager:
    """The single entry point for HTTP investigation."""

    def __init__(self, curl=None, batch=None, embedded=None, httpie=None,
                 wget2=None, reqwest=None, oha=None):
        self._curl = curl
        self._batch = batch
        self._embedded = embedded
        self._httpie = httpie
        self._wget2 = wget2
        self._reqwest = reqwest
        self._oha = oha

    @property
    def curl(self):
        if self._curl is None:
            self._curl = CurlEngine()
        return self._curl

    @property
    def batch(self):
        if self._batch is None:
            self._batch = PDHttpxEngine()
        return self._batch

    @property
    def embedded(self):
        if self._embedded is None:
            self._embedded = AsyncEngine()
        return self._embedded

    @property
    def httpie(self):
        if self._httpie is None:
            self._httpie = HTTPieEngine()
        return self._httpie

    @property
    def wget2(self):
        if self._wget2 is None:
            self._wget2 = Wget2Engine()
        return self._wget2

    @property
    def reqwest(self):
        if self._reqwest is None:
            self._reqwest = ReqwestEngine()
        return self._reqwest

    @property
    def oha(self):
        if self._oha is None:
            self._oha = OhaEngine()
        return self._oha

    def engines(self):
        available = {}
        for name in (
            ENGINE_CURL, ENGINE_PD_HTTPX, ENGINE_HTTPIE, ENGINE_WGET2,
            ENGINE_REQWEST, ENGINE_OHA, ENGINE_ASYNC,
        ):
            engine = self._engine(name)
            available[name] = bool(engine and engine.available)
        return available

    def _engine(self, name):
        return {
            ENGINE_CURL: self.curl,
            ENGINE_PD_HTTPX: self.batch,
            ENGINE_HTTPIE: self.httpie,
            ENGINE_WGET2: self.wget2,
            ENGINE_REQWEST: self.reqwest,
            ENGINE_OHA: self.oha,
            ENGINE_ASYNC: self.embedded,
        }.get(name)

    def get_engine_capabilities(self):
        data = capabilities.get_engine_capabilities()
        data["manager"] = {"engines": self.engines()}
        return data

    async def probe_single(self, target, *, profile=None, follow_redirects=False,
                           timeout=DEFAULT_TIMEOUT, cross_check=False,
                           cancel_check=None, scheme="https"):
        """Probe one target with the preferred engine.

        ``cross_check`` runs the next engine as well and reports any measured
        disagreement on ``extra["disagreements"]``.
        """
        url = url_for(target, scheme=scheme)
        order = capabilities.select_engines("single") or [ENGINE_ASYNC]
        result = None
        used = []
        for name in order:
            engine = self._engine(name)
            if engine is None or not engine.available:
                continue
            used.append(name)
            result = await engine.probe(
                url, timeout=timeout, follow_redirects=follow_redirects,
                cancel_check=cancel_check,
            )
            if result.reason != REASON_ENGINE_UNAVAILABLE:
                break
        if result is None:
            result = unavailable(
                ENGINE_CURL, scope.normalise_target(url), url,
                detail="no HTTP engine is available",
            )
        if cross_check:
            secondary_name = next(
                (name for name in (ENGINE_ASYNC, ENGINE_CURL)
                 if name not in used and self._engine(name) is not None
                 and self._engine(name).available),
                None,
            )
            if secondary_name:
                secondary = await self._engine(secondary_name).probe(
                    url, timeout=timeout, follow_redirects=follow_redirects,
                    cancel_check=cancel_check,
                )
                disagreements = compare(result, secondary)
                result.extra["cross_check"] = [secondary.to_dict()]
                result.extra["disagreements"] = disagreements
        return result

    async def probe_batch(self, targets, *, timeout=10, max_concurrency=5,
                          cancel_check=None):
        """Probe many hostnames with the batch engine, falling back to curl.

        Returns ``{"results", "rejected", "meta"}``.  The batch engine never
        decides classification: callers keep their own validator.
        """
        targets = [item for item in (targets or []) if str(item or "").strip()]
        results, rejected, meta = [], [], {}
        order = capabilities.select_engines("batch") or [ENGINE_CURL]
        for name in order:
            if name == ENGINE_PD_HTTPX:
                if not self.batch.available:
                    continue
                results, rejected, meta = await self.batch.probe_batch(
                    targets, timeout=timeout, cancel_check=cancel_check,
                )
                meta.setdefault("engine_version", self.batch.version)
                # ``records`` is only set when the batch really ran; an empty
                # but successful batch must not trigger a second pass.
                if "records" in meta or results:
                    break
                continue
            if name in (ENGINE_REQWEST, ENGINE_CURL):
                engine = self.reqwest if name == ENGINE_REQWEST else self.curl
                if not engine.available:
                    continue
                # A local batch is a bounded fallback, not a high-throughput path.
                bounded = targets[:25]
                allowed, rejected_by_scope, _validated = await scope.authorize_batch(
                    bounded,
                )
                semaphore = asyncio.Semaphore(max(1, int(max_concurrency)))

                async def triage(host):
                    # A single-scheme engine does not probe both schemes on its
                    # own, so an HTTP-only host is still found by the fallback.
                    async with semaphore:
                        last = None
                        for scheme in ("http", "https"):
                            try:
                                last = await engine.probe(
                                    url_for(host, scheme), timeout=timeout,
                                    cancel_check=cancel_check,
                                )
                            except asyncio.CancelledError:
                                raise
                            except Exception as error:
                                last = unavailable(
                                    name, scope.normalise_target(host),
                                    url_for(host, scheme),
                                    reason="engine_error",
                                    detail=str(error)[:160],
                                )
                            if last.reachable:
                                break
                        return last

                results = list(await asyncio.gather(*(triage(host) for host in allowed)))
                rejected = list(rejected_by_scope)
                meta = {
                    "engine": name,
                    "engine_version": engine.version,
                    "requested": len(bounded),
                    "limit": 25,
                    "authorised": len(allowed),
                    "rejected": len(rejected),
                    "records": len(results),
                    "fallback": True,
                }
                break
        meta.setdefault("engine", None)
        meta.setdefault("engine_version", None)
        meta.setdefault("requested", len(targets))
        meta.setdefault("records", len(results))
        meta["disagreements"] = [
            finding for item in results
            for finding in (item.extra or {}).get("disagreements") or []
        ]
        return {"results": results, "rejected": rejected, "meta": meta}

    async def fetch_resource(self, target, resource="/", *, timeout=12,
                             follow_redirects=True, max_redirects=3,
                             cancel_check=None, prefer=None):
        """Retrieve one resource with the resource engine, then curl.

        Wget2 is used for a single resource and cannot follow a redirect
        safely, so a followed chain stays on curl.  A 3xx from Wget2 is
        returned as a real response; the caller can then inspect or follow it
        through curl.
        """
        url = url_for(target)
        base = url.rstrip("/")
        path = "/" + str(resource or "/").lstrip("/")
        # A URL that already carries a path is a complete target.  Appending
        # the default resource would turn /prices.json into /prices.json/.
        if resource in (None, "", "/") and "://" in str(target):
            full = url
        else:
            full = base + path
        if prefer == ENGINE_WGET2 or (
            prefer is None and self.wget2.available
        ):
            result = await self.wget2.fetch(
                full, timeout=timeout, cancel_check=cancel_check,
            )
            # Wget2 is a single-resource engine.  A redirect is a real result,
            # but a followed chain must use curl so every hop is validated.
            # A no-response Wget2 run also falls through to curl: an older
            # build that rejects an option must not make a resource disappear.
            if (result.reason != REASON_ENGINE_UNAVAILABLE
                    and result.status is not None
                    and not (follow_redirects
                             and result.status in (301, 302, 303, 307, 308))):
                return result
        if self.curl.available:
            return await self.curl.probe(
                full, timeout=timeout,
                follow_redirects=follow_redirects,
                max_redirects=max_redirects,
                sample_bytes=262_144, cancel_check=cancel_check,
            )
        if self.wget2.available:
            return await self.wget2.fetch(
                full, timeout=timeout, cancel_check=cancel_check,
            )
        return unavailable(
            ENGINE_WGET2, scope.normalise_target(full), full,
            detail="no resource engine is available", profile="resource",
        )

    async def probe_api(self, target, *, method="GET", headers=None,
                        json_body=None, timeout=20, cancel_check=None,
                        follow_redirects=False):
        """JSON/API investigation through HTTPie, falling back to curl.

        ``engine_error`` means the adapter could not start (for example, its
        pinning proxy failed), not that the target refused the request.  It is
        therefore a fallback condition, while a real connection failure stays
        evidence.
        """
        url = url_for(target)
        for name in (ENGINE_HTTPIE, ENGINE_CURL):
            if name == ENGINE_HTTPIE and self.httpie.available:
                result = await self.httpie.probe(
                    url, method=method, headers=headers, json_body=json_body,
                    timeout=timeout, cancel_check=cancel_check,
                    follow_redirects=follow_redirects,
                )
            elif name == ENGINE_CURL and self.curl.available:
                result = await self.curl.probe(
                    url, method=method, timeout=timeout,
                    follow_redirects=follow_redirects,
                    extra_headers=headers,
                    cancel_check=cancel_check,
                )
            else:
                continue
            if result.reason not in (REASON_ENGINE_UNAVAILABLE, "engine_error"):
                return result
        return unavailable(
            ENGINE_HTTPIE, scope.normalise_target(url), url,
            detail="HTTPie and curl are not available", profile="api",
        )

    async def probe_async(self, target, *, timeout=15, follow_redirects=False,
                          cancel_check=None):
        """Alternative asynchronous request: reqwest worker, then aiohttp."""
        url = url_for(target)
        if self.reqwest.available:
            result = await self.reqwest.probe(
                url, timeout=timeout, follow_redirects=follow_redirects,
                cancel_check=cancel_check,
            )
            if result.reason not in (REASON_ENGINE_UNAVAILABLE, "engine_error"):
                return result
        return await self.embedded.probe(
            url, timeout=timeout, follow_redirects=follow_redirects,
            cancel_check=cancel_check,
        )

    async def benchmark_oha(self, target, *, requests=50, concurrency=5,
                            timeout=10, cancel_check=None):
        return await self.oha.benchmark(
            url_for(target), requests=requests, concurrency=concurrency,
            timeout=timeout, cancel_check=cancel_check,
        )

    def health(self):
        from intelligence.http_engines import health
        return health.current_health()

    async def inspect_redirects(self, target, *, timeout=20, max_redirects=8,
                                cancel_check=None):
        """Follow a redirect chain, validating every hop before it is sent."""
        return await self.curl.probe(
            url_for(target), follow_redirects=True, max_redirects=max_redirects,
            timeout=timeout, cancel_check=cancel_check,
        )

    async def inspect_response(self, target, *, timeout=20, cancel_check=None):
        return await self.curl.probe(
            url_for(target), timeout=timeout, sample_bytes=262_144,
            cancel_check=cancel_check,
        )

    async def benchmark_engines(self, targets, *, profile="batch", trials=2,
                                concurrency=5, timeout=10, persist=False,
                                vantage=None, commit=None, db=None,
                                measure_oha=False):
        """Real measurements, never a hardcoded performance claim."""
        from intelligence.http_engines.benchmark import benchmark_engines
        return await benchmark_engines(
            self, targets, profile=profile, trials=trials,
            concurrency=concurrency, timeout=timeout, persist=persist,
            vantage=vantage, commit=commit, db=db,
            measure_oha=measure_oha,
        )

    def summarize(self, records):
        return engine_summary(records)


_manager = None


def engine_manager():
    global _manager
    if _manager is None:
        _manager = HTTPEngineManager()
    return _manager


def reset_engine_manager():
    global _manager
    _manager = None
    capabilities.reset_cache()
