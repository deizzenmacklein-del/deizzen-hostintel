"""Wire response intelligence into an existing discovery result.

The standalone discovery engine still owns candidate generation and
classification.  This module adds evidence from the response resources,
validates genuinely new names through the same candidate validator, and
attaches namespace, confidence and relationship facts without changing the
Host Scanner contract.
"""
from __future__ import annotations

import asyncio

from discovery.response_intel import analytics, evidence, graph, miner, namespace
from discovery.response_intel.extractor import hosts_from_san, hosts_from_references, normalise_host
from discovery.subdomain_discovery import subdomain_discovery as sd


def _host(value):
    return normalise_host(value)


def _current_hosts(result):
    return {
        _host(item.get("host")): item
        for item in result.get("candidates") or []
        if isinstance(item, dict) and item.get("host")
    }


def _add_evidence(candidate, refs, source):
    if not refs:
        return
    stored = candidate.setdefault("evidence", [])
    seen = {
        (item.get("host"), item.get("source_url"), item.get("location"), item.get("kind"))
        for item in stored if isinstance(item, dict)
    }
    for ref in refs[:8]:
        key = (
            ref.get("host"), ref.get("source_url"), ref.get("location"), ref.get("kind"),
        )
        if key in seen:
            continue
        seen.add(key)
        stored.append(ref)
    candidate.setdefault("sources", [])
    if source not in candidate["sources"]:
        candidate["sources"].append(source)
    candidate["source"] = candidate.get("source") or source


def _final_host(candidate):
    for attempt in (candidate.get("http") or {}).get("attempts") or []:
        if not isinstance(attempt, dict):
            continue
        if attempt.get("final_url"):
            try:
                from urllib.parse import urlsplit
                host = (urlsplit(str(attempt["final_url"])).hostname or "").lower().rstrip(".")
            except ValueError:
                host = ""
            if host:
                return host
    return ""


def _observations(result, intel, scan_ref):
    rows = []
    domain = result.get("domain")
    for resource in intel.get("resources") or []:
        if not isinstance(resource, dict):
            continue
        rows.append(evidence.make_observation(
            "response_resource", resource.get("url"), "pinned HTTP request",
            domain, scan_ref,
            status=(
                evidence.STATUS_CONFIRMED if resource.get("status") is not None
                else evidence.STATUS_INCONCLUSIVE
            ),
            confidence=0.9 if resource.get("status") is not None else 0.2,
            detail="HTTP %s · %s bytes · %s" % (
                resource.get("status"), resource.get("bytes"),
                resource.get("content_type") or "unknown content type",
            ),
            location=resource.get("final_url"),
            observed_at=intel.get("observed_at"),
        ))
    for reference in intel.get("references") or []:
        if not isinstance(reference, dict) or not reference.get("host"):
            continue
        rows.append(evidence.make_observation(
            "host_reference", reference.get("host"), "response content",
            domain, scan_ref,
            status=evidence.STATUS_CONFIRMED,
            confidence=0.7,
            detail="%s · %s" % (
                reference.get("location") or "response content",
                reference.get("content_type") or "",
            ),
            location=reference.get("source_url"),
            observed_at=intel.get("observed_at"),
        ))
        if len(rows) >= 140:
            break
    portal = intel.get("captive_portal") or {}
    if portal.get("intercepted"):
        rows.append(evidence.make_observation(
            "captive_portal", portal.get("portal_host"), "redirect and content analysis",
            domain, scan_ref,
            status=evidence.STATUS_CONFIRMED,
            confidence=portal.get("confidence") or 0.8,
            detail="; ".join(portal.get("indicators") or [])[:300],
            location=portal.get("final_url"),
            observed_at=intel.get("observed_at"),
        ))
    provider = intel.get("provider_intel") or {}
    for item in provider.get("domains") or []:
        if not isinstance(item, dict) or not item.get("host"):
            continue
        detail = "%s · %s" % (
            item.get("relation") or "provider candidate",
            item.get("title") or "no page title",
        )
        rows.append(evidence.make_observation(
            "hotspot_provider", item.get("host"), "provider homepage",
            domain, scan_ref,
            status=(
                evidence.STATUS_CONFIRMED if item.get("reachable")
                else evidence.STATUS_INCONCLUSIVE
            ),
            confidence=0.6 if item.get("relation") == "REFERENCES TARGET" else 0.3,
            detail=detail[:300],
            location=item.get("final_url") or item.get("url"),
            observed_at=provider.get("observed_at") or intel.get("observed_at"),
        ))
    for candidate in result.get("candidates") or []:
        if not isinstance(candidate, dict) or not candidate.get("host"):
            continue
        rows.append(evidence.make_observation(
            "candidate_classification", candidate.get("host"), "discovery validation",
            domain, scan_ref,
            status=(
                evidence.STATUS_CONFIRMED
                if str(candidate.get("status") or "").upper() == "LIVE"
                else evidence.STATUS_INCONCLUSIVE
            ),
            confidence=(candidate.get("confidence") or 0) / 100.0,
            detail="%s · %s" % (
                candidate.get("status"), candidate.get("namespace") or "namespace not classified"
            ),
            observed_at=candidate.get("observed_at"),
        ))
        if len(rows) >= 220:
            break
    return rows


async def augment_discovery(result, overview=None, probe=None, cancel_check=None,
                            progress=None):
    """Add response-resource evidence, candidates, graph and analytics.

    The function is additive: existing candidates keep their status and
    provenance.  New names are validated with the same DNS/HTTP validator and
    wildcard rules as the rest of discovery.
    """
    if not isinstance(result, dict) or not result.get("domain"):
        return result
    if result.get("cancelled") or (cancel_check is not None and cancel_check()):
        return result

    async def emit(percent, stage):
        if progress is None:
            return
        try:
            value = progress(percent, stage)
            if asyncio.iscoroutine(value):
                await value
        except Exception:
            pass

    await emit(10, "mining response resources")
    intel = await miner.mine_target(
        result.get("domain"), overview=overview, cancel_check=cancel_check,
    )
    if cancel_check is not None and cancel_check():
        result["cancelled"] = True
        return result
    result["response_intel"] = intel
    result.setdefault("candidate_evidence", {})
    candidates = _current_hosts(result)
    root = sd.registrable_domain(result.get("domain"))
    special = {
        _host(item.get("host"))
        for item in sd.priority_candidates(result.get("domain"))
        if item.get("special")
    }

    host_evidence = intel.get("host_evidence") or {}
    portal_hosts = {
        _host(item) for item in (intel.get("captive_portal") or {}).get("embedded_hosts") or []
    }
    for host, refs in host_evidence.items():
        host = _host(host)
        if not host or host == _host(result.get("domain")):
            continue
        if host in candidates:
            source = sd.SOURCE_PORTAL if host in portal_hosts else sd.SOURCE_RESPONSE
            _add_evidence(candidates[host], refs, source)
            sd._merge_source(candidates[host], source, result.get("observed_at"))

    new_candidates = {}
    # Certificate SAN names are observations, not proof that the host is live;
    # they are validated below like any other candidate.
    san_hosts = hosts_from_san((overview or {}).get("cert_san"))
    for host in san_hosts:
        host = _host(host)
        if not host or host == _host(result.get("domain")) or host in special:
            continue
        if not sd._in_domain(host, root):
            continue
        record = candidates.get(host)
        if record is None:
            record = {
                "host": host, "parent": result.get("domain"), "kind": "certificate",
                "reason": "name present in the observed certificate",
                "source": sd.SOURCE_CERT_SAN,
                "sources": [sd.SOURCE_CERT_SAN],
                "level": sd.SOURCE_LEVELS[sd.SOURCE_CERT_SAN],
                "status": "UNVERIFIED", "addresses": [], "http": {"responded": False},
                "confirmed": False, "discovered_at": result.get("observed_at"),
            }
            candidates[host] = record
            new_candidates[host] = record
        else:
            _add_evidence(record, [], sd.SOURCE_CERT_SAN)
            sd._merge_source(record, sd.SOURCE_CERT_SAN, result.get("observed_at"))

    # New names from response content.  Rejected names and names outside the
    # target tree are not added.
    for host in intel.get("subdomain_hosts") or []:
        host = _host(host)
        if (
            not host or host == _host(result.get("domain")) or host in special
            or not sd._in_domain(host, root)
        ):
            continue
        refs = host_evidence.get(host) or []
        if host in candidates:
            _add_evidence(candidates[host], refs, sd.SOURCE_RESPONSE)
            sd._merge_source(candidates[host], sd.SOURCE_RESPONSE, result.get("observed_at"))
            continue
        record = {
            "host": host, "parent": result.get("domain"), "kind": "response",
            "reason": "referenced by response content",
            "source": sd.SOURCE_RESPONSE,
            "sources": [sd.SOURCE_RESPONSE],
            "level": sd.SOURCE_LEVELS[sd.SOURCE_RESPONSE],
            "status": "UNVERIFIED", "addresses": [], "http": {"responded": False},
            "confirmed": False, "discovered_at": result.get("observed_at"),
        }
        _add_evidence(record, refs, sd.SOURCE_RESPONSE)
        candidates[host] = record
        new_candidates[host] = record

    await emit(45, "validating response-discovered hosts")
    if new_candidates and probe is not None:
        wildcard = result.get("wildcard_addresses") or []
        validated, cancelled = await sd._validate_candidates(
            new_candidates, probe, wildcard, cancel_check=cancel_check,
            domain=result.get("domain"),
        )
        for item in validated:
            if item.get("host") in new_candidates:
                new_candidates[item["host"]].update(item)
        if cancelled:
            result["cancelled"] = True
    for candidate in candidates.values():
        namespace.apply_namespace(candidate)
        evidence.confidence_for_candidate(candidate)

    portal = intel.get("captive_portal") or {}
    portal_host = _host(portal.get("portal_host"))
    for candidate in candidates.values():
        if not portal.get("intercepted") or not portal_host:
            continue
        if _final_host(candidate) == portal_host:
            candidate["captive"] = True
            candidate["error"] = "captive portal response is not attributable to this host"
            if str(candidate.get("status") or "").upper() == "LIVE":
                candidate["status"] = "UNVERIFIED"
                candidate["confirmed"] = False
            evidence.confidence_for_candidate(candidate)

    result["candidates"] = sorted(
        candidates.values(), key=sd._candidate_sort_key,
    )
    graph_data = graph.build_relationships(
        result, overview=overview, response_intel=intel,
    )
    result["relationships"] = graph_data
    source_counts = result.setdefault("sources", {})
    source_counts["response content"] = len([
        host for host in intel.get("subdomain_hosts") or []
        if host in candidates
    ])
    source_counts["certificate SAN"] = len(san_hosts)
    result["analytics"] = analytics.discovery_analytics(result, intel)
    result["network_evidence"] = _observations(
        result, intel, result.get("job_id"),
    )
    await emit(80, "classifying network intelligence")
    return sd._summarise(result)
