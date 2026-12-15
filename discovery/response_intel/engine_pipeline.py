"""Wire the HTTP engines into a discovery result.

The existing candidate validator stays authoritative:

1. A batch triage probes candidates that resolved but had no confirmed HTTP
   response.
2. Every batch hit is checked again with curl, which keeps the per-hop redirect
   evidence and detects an answer that belongs to another host.
3. A hit is only promoted when the existing validator re-confirms it, so a
   wildcard default, a captive portal or a transient failure still cannot
   promote a name.
4. Confirmed and priority hosts get one bounded curl detail record as
   provenance.

The stage never invents a result: a record with no HTTP status stays a record
with no HTTP status.
"""
from __future__ import annotations

import json
import time

from discovery.response_intel import evidence as evidence_model
from discovery.subdomain_discovery import subdomain_discovery as sd
from intelligence.http_engines import engine_manager as default_manager
from intelligence.http_engines import health as engine_health
from intelligence.http_engines.evidence import ENGINE_CURL, sanitize_url

MAX_TRIAGE = 40
MAX_DEEP_VERIFY = 8
MAX_ENRICH = 4

UNCONFIRMED = {sd.UNVERIFIED}


def _candidate_map(result):
    return {
        sd.normalise_host(item.get("host")): item
        for item in result.get("candidates") or []
        if isinstance(item, dict) and item.get("host")
    }


def _engine_record(probe_result, role):
    """A compact provenance row: enough to trace a finding, not a log dump."""
    if probe_result is None:
        return None
    return {
        "engine": probe_result.engine,
        "version": probe_result.engine_version,
        "role": role,
        "status": probe_result.status,
        "reason": probe_result.reason,
        "ip": probe_result.ip,
        "final_url": sanitize_url(probe_result.final_url),
        "content_type": probe_result.content_type,
        "server": (probe_result.headers or {}).get("server"),
        "title": probe_result.title,
        "redirects": len(probe_result.redirects or []),
        "duration_ms": (probe_result.timings or {}).get("total_ms"),
        "peer_verified": (probe_result.extra or {}).get("peer_verified", True),
        "observed_at": probe_result.observed_at,
    }


def _attach(candidate, record):
    if not record:
        return
    rows = candidate.setdefault("engines", [])
    if len(rows) < 4:
        rows.append(record)


def _disagreements(batch, deep):
    from intelligence.http_engines.evidence import compare
    findings = compare(batch, deep) if batch and deep else []
    return findings[:3]


async def augment_with_engines(result, *, probe=None, manager=None,
                               cancel_check=None, emit=None, max_triage=MAX_TRIAGE,
                               max_deep=MAX_DEEP_VERIFY, max_enrich=MAX_ENRICH):
    """Add engine triage and provenance to a discovery result."""
    if not isinstance(result, dict):
        return result
    manager = manager or default_manager()
    started = time.perf_counter()
    capabilities = manager.get_engine_capabilities()
    candidates = _candidate_map(result)
    summary = {
        "capabilities": {
            name: {
                "available": item.get("available"),
                "version": item.get("version"),
                "priority": item.get("priority"),
            }
            for name, item in capabilities["engines"].items()
        },
        "stage": "COMPLETED",
        "triage": {"targets": 0, "engine": None, "responded": 0},
        "verified": [],
        "enriched": [],
        "api": [],
        "disagreements": [],
        "evidence_only": [],
        "requests": 0,
        "duration_ms": 0,
        "health": engine_health.current_health(),
    }
    targets = [
        host for host, candidate in candidates.items()
        if str(candidate.get("status") or "").upper() in UNCONFIRMED
        and candidate.get("addresses")
        and not candidate.get("local_namespace")
    ]
    targets.sort(key=lambda host: sd._candidate_sort_key(candidates[host]))
    targets = targets[:max(0, max_triage)]
    summary["triage"]["targets"] = len(targets)
    if not targets and not candidates:
        summary["duration_ms"] = int((time.perf_counter() - started) * 1000)
        result["http_engines"] = summary
        return result
    if targets:
        await _progress(emit, 20, "triaging candidates with the batch engine")
        batch = await manager.probe_batch(targets)
        summary["triage"]["engine"] = batch["meta"].get("engine")
        summary["triage"]["engine_version"] = batch["meta"].get("engine_version")
        summary["triage"]["rejected"] = len(batch.get("rejected") or [])
        if batch["meta"].get("error"):
            summary["triage"]["error"] = batch["meta"]["error"]
        summary["requests"] += len(batch.get("results") or [])
        summary["triage"]["responded"] = sum(
            1 for item in batch.get("results") or [] if item.reachable
        )
        hits = []
        for item in batch.get("results") or []:
            if not item.reachable:
                continue
            host = sd.normalise_host(item.target)
            if (item.extra or {}).get("attributed_to_target") is False:
                # The answer belongs to another host, so it proves nothing about
                # this candidate.  Keep it as evidence, never as a finding.
                if host in candidates:
                    candidates[host]["engine_note"] = (
                        "batch answer was served by another host"
                    )
                if host not in summary["evidence_only"]:
                    summary["evidence_only"].append(host)
                continue
            hits.append(item)
        await _progress(emit, 45, "confirming batch hits with curl")
        deep_rows = []
        for item in hits[:max(0, max_deep)]:
            if cancel_check is not None and cancel_check():
                summary["stage"] = "CANCELLED"
                break
            host = sd.normalise_host(item.target)
            candidate = candidates.get(host)
            if candidate is None:
                continue
            deep = await _deep_probe(manager, host)
            summary["requests"] += 1
            findings = _disagreements(item, deep)
            for finding in findings:
                finding["host"] = host
                summary["disagreements"].append(finding)
            if findings:
                candidate["engine_disagreements"] = findings
            _attach(candidate, _engine_record(item, "batch triage"))
            _attach(candidate, _engine_record(deep, "deep verification"))
            deep_rows.append((host, candidate, item, deep))
        await _progress(emit, 70, "re-validating confirmed candidates")
        # The wildcard default is probed once, so a wildcard-resolved name is
        # still only promoted when its response differs from that default.
        wildcard = [str(ip) for ip in (result.get("wildcard_addresses") or []) if ip]
        wildcard_state, wildcard_signature = sd.WILDCARD_UNKNOWN, None
        if wildcard and probe is not None and deep_rows:
            wildcard_state, wildcard_signature = await sd._wildcard_probe(
                result.get("domain"), probe, wildcard,
            )
        for host, candidate, item, deep in deep_rows:
            if cancel_check is not None and cancel_check():
                summary["stage"] = "CANCELLED"
                break
            if not deep.reachable:
                continue
            if (deep.extra or {}).get("attributed_to_target") is False:
                # A redirect to another host does not make this host live.
                candidate["engine_note"] = "deep check answered from another host"
                if host not in summary["evidence_only"]:
                    summary["evidence_only"].append(host)
                continue
            if probe is None:
                if host not in summary["evidence_only"]:
                    summary["evidence_only"].append(host)
                continue
            try:
                validated = await sd.validate_candidate(
                    host, probe, wildcard=wildcard,
                    wildcard_state=wildcard_state,
                    wildcard_signature=wildcard_signature,
                )
            except Exception:
                continue
            summary["requests"] += 1
            if str(validated.get("status") or "").upper() == sd.LIVE:
                candidate.update(validated)
                if host not in summary["verified"]:
                    summary["verified"].append(host)
            else:
                # The batch answer was not reproducible: keep the classification
                # and record that the batch engine alone did not prove it.
                candidate["engine_note"] = (
                    "batch response was not confirmed by the candidate validator"
                )
                if host not in summary["evidence_only"]:
                    summary["evidence_only"].append(host)
        # Recompute the derived lists (confirmed, priority, counts) so a newly
        # confirmed name is consistent everywhere the report reads them.
        result = sd._summarise(result)
    confirmed = [
        candidate for candidate in candidates.values()
        if str(candidate.get("status") or "").upper() == sd.LIVE
    ]
    confirmed.sort(key=lambda candidate: sd._candidate_sort_key(candidate))
    enrichment = [
        candidate for candidate in confirmed
        if not candidate.get("engines")
    ][:max(0, max_enrich)]
    if enrichment:
        await _progress(emit, 88, "collecting engine provenance")
    for candidate in enrichment:
        if cancel_check is not None and cancel_check():
            summary["stage"] = "CANCELLED"
            break
        host = sd.normalise_host(candidate.get("host"))
        record = await manager.curl.probe(
            "https://" + host, timeout=15, follow_redirects=True,
            max_redirects=5, sample_bytes=32768,
        )
        summary["requests"] += 1
        _attach(candidate, _engine_record(record, "detail"))
        if host not in summary["enriched"]:
            summary["enriched"].append(host)

    # A JSON/API endpoint is the one place HTTPie adds evidence the curl
    # record does not carry: a second engine's status and content type.
    api_candidates = [
        candidate for candidate in confirmed
        if _is_json_candidate(candidate)
    ][:2] if hasattr(manager, "probe_api") else []
    for candidate in api_candidates:
        if cancel_check is not None and cancel_check():
            summary["stage"] = "CANCELLED"
            break
        host = sd.normalise_host(candidate.get("host"))
        try:
            record = await manager.probe_api(
                "https://" + host, timeout=15,
            )
        except Exception:
            continue
        if record is None or record.reason == "engine_unavailable":
            continue
        summary["requests"] += 1
        _attach(candidate, _engine_record(record, "api inspection"))
        if host not in summary["api"]:
            summary["api"].append(host)
        candidate["api_engine"] = {
            "engine": record.engine,
            "version": record.engine_version,
            "status": record.status,
            "content_type": record.content_type,
            "peer_verified": (record.extra or {}).get("peer_verified", False),
        }
    observations = []
    for host in summary["verified"] + summary["enriched"]:
        observations.append(evidence_model.make_observation(
            "http_engine", host, summary["triage"].get("engine") or ENGINE_CURL,
            result.get("domain"), result.get("job_id"),
            detail=json.dumps({
                "engines": [
                    {"engine": row.get("engine"), "version": row.get("version"),
                     "role": row.get("role"), "status": row.get("status")}
                    for row in (candidates.get(host) or {}).get("engines") or []
                ],
            }, sort_keys=True)[:1200],
        ))
    if observations:
        result.setdefault("network_evidence", [])
        result["network_evidence"].extend(observations)
    summary["duration_ms"] = int((time.perf_counter() - started) * 1000)
    result["http_engines"] = summary
    if summary["stage"] == "CANCELLED":
        result["cancelled"] = True
    return result


def _is_json_candidate(candidate):
    http = (candidate or {}).get("http") or {}
    content_types = [http.get("content_type")]
    for attempt in http.get("attempts") or []:
        if isinstance(attempt, dict):
            content_types.append(attempt.get("content_type"))
    return any("json" in str(value or "").lower() for value in content_types)


async def _deep_probe(manager, host):
    """A curl detail record for a host, trying the scheme that answers.

    The batch engine probes both schemes, so the second check must not fail an
    HTTP-only host simply because HTTPS is unavailable.
    """
    last = None
    for scheme in ("https", "http"):
        last = await manager.curl.probe(
            "%s://%s" % (scheme, host), timeout=15, follow_redirects=True,
            max_redirects=5, sample_bytes=65536,
        )
        if last.reachable:
            return last
    return last


async def _progress(emit, percent, stage):
    if emit is None:
        return
    try:
        value = emit(percent, stage)
        if hasattr(value, "__await__"):
            await value
    except Exception:
        pass
