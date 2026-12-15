"""Infrastructure relationship graph built from observed evidence.

The graph is intentionally a plain relational-style structure so it can be
stored and queried without a graph database.  Every edge carries its source,
supporting evidence, observation time, confidence and verification status.
Shared infrastructure is not ownership: an edge says two hosts used the same
address or certificate, not that the same organisation controls both.
"""
from __future__ import annotations

import hashlib
import time
from urllib.parse import urlsplit

from intelligence.redirect_intel.redirect_intel import sanitize_url

CONFIRMED = "CONFIRMED"
INFERRED = "INFERRED"
UNVERIFIED = "UNVERIFIED"

SHARED_ADDRESS_NOTE = (
    "A shared address is infrastructure co-location evidence, not proof of "
    "common ownership."
)
SHARED_CERTIFICATE_NOTE = (
    "A shared certificate is a naming relationship, not proof that two hosts "
    "provide the same service."
)


def _host(value):
    try:
        return (urlsplit(str(value or "")).hostname or "").lower().rstrip(".")
    except ValueError:
        return ""


def _normalise(value):
    return str(value or "").strip().lower().rstrip(".")


def _edge_id(source, relation, target):
    raw = "%s|%s|%s" % (source, relation, target)
    return "rel-" + hashlib.sha256(raw.encode()).hexdigest()[:18]


class GraphBuilder:
    def __init__(self, scan_ref=None, observed_at=None):
        self.scan_ref = scan_ref
        self.observed_at = observed_at or time.strftime(
            "%Y-%m-%dT%H:%M:%SZ", time.gmtime()
        )
        self.nodes = {}
        self.edges = {}
        self._seen = set()

    def node(self, value, kind):
        value = _normalise(value)
        if not value:
            return None
        key = (kind, value)
        if key not in self.nodes:
            self.nodes[key] = {
                "id": "%s:%s" % (kind, value),
                "kind": kind,
                "value": value,
            }
        return self.nodes[key]["id"]

    def edge(self, source, relation, target, evidence, confidence=0.8,
             status=CONFIRMED):
        source = _normalise(source)
        target = _normalise(target)
        if not source or not target or source == target:
            return None
        key = (source, relation, target)
        if key in self._seen:
            existing = self.edges.get(_edge_id(source, relation, target))
            if existing and evidence and evidence not in existing["evidence"]:
                existing["evidence"].append(evidence)
            return existing
        self._seen.add(key)
        record = {
            "id": _edge_id(source, relation, target),
            "source": source,
            "relation": relation,
            "target": target,
            "evidence": [evidence] if evidence else [],
            "confidence": round(float(confidence), 2),
            "status": status,
            "observed_at": self.observed_at,
            "scan_ref": self.scan_ref,
        }
        self.edges[record["id"]] = record
        return record

    def as_dict(self):
        edges = list(self.edges.values())[:300]
        return {
            "nodes": list(self.nodes.values()),
            "edges": edges,
            "summary": summarize_edges(edges),
            "observed_at": self.observed_at,
            "scan_ref": self.scan_ref,
        }


def _candidate_addresses(candidate):
    values = candidate.get("addresses") or []
    if isinstance(values, str):
        values = [values]
    return [str(item) for item in values if str(item).strip()]


def build_relationships(discovery, overview=None, response_intel=None):
    """Build relationship edges from a discovery result and its evidence."""
    discovery = discovery or {}
    overview = overview or {}
    response_intel = response_intel or discovery.get("response_intel") or {}
    domain = _normalise(discovery.get("domain") or (overview or {}).get("host"))
    builder = GraphBuilder(
        scan_ref=discovery.get("job_id") or (overview or {}).get("job_id"),
        observed_at=discovery.get("observed_at"),
    )
    builder.node(domain, "domain")

    candidates = [item for item in discovery.get("candidates") or [] if isinstance(item, dict)]
    addresses_by_host = {}
    for candidate in candidates:
        host = _normalise(candidate.get("host"))
        if not host:
            continue
        builder.node(host, "host")
        if host != domain:
            builder.edge(host, "subdomain_of", domain, "hostname tree", 1.0)
        for address in _candidate_addresses(candidate):
            builder.node(address, "ip")
            builder.edge(host, "resolves_to", address, "DNS answer", 0.9)
            addresses_by_host.setdefault(address, []).append(host)
        for source in candidate.get("sources") or []:
            builder.node(source, "source")
            builder.edge(host, "discovered_by", source, "candidate provenance", 0.8)
        for attempt in (candidate.get("http") or {}).get("attempts") or []:
            if not isinstance(attempt, dict):
                continue
            final_host = _host(attempt.get("final_url"))
            if final_host and final_host != host:
                builder.node(final_host, "host")
                builder.edge(
                    host, "redirects_to", final_host,
                    "HTTP %s redirect chain" % (attempt.get("status") or "response"),
                    0.9,
                )

    for address, hosts in addresses_by_host.items():
        # A large wildcard set can share one address.  Correlate a bounded
        # group rather than building a quadratic edge set.
        unique = sorted(set(hosts))[:12]
        for index, left in enumerate(unique):
            for right in unique[index + 1:]:
                builder.edge(
                    left, "shares_address", right,
                    "%s · %s" % (SHARED_ADDRESS_NOTE, address),
                    0.55, INFERRED,
                )

    dns = (overview or {}).get("dns") or {}
    for nameserver in ((dns.get("NS") or {}).get("values") or []):
        nameserver = _normalise(nameserver)
        builder.node(nameserver, "nameserver")
        builder.edge(domain, "delegates_to", nameserver, "NS record", 0.95)
    for cname in ((dns.get("CNAME") or {}).get("values") or []):
        target = _normalise(cname)
        builder.node(target, "host")
        builder.edge(domain, "cname_to", target, "CNAME record", 0.95)

    certificate = (overview or {}).get("cert_fingerprint")
    if certificate:
        builder.node(certificate, "certificate")
        builder.edge(domain, "presents_certificate", certificate, "TLS handshake", 1.0)
    for san_host in ((overview or {}).get("cert_san") or []):
        san_host = _normalise(san_host)
        if not san_host or "*" in san_host:
            continue
        builder.node(san_host, "host")
        builder.edge(
            domain, "certificate_names", san_host,
            "certificate SAN · %s" % SHARED_CERTIFICATE_NOTE,
            0.9,
        )

    ip_intel = (overview or {}).get("ip_intel") or {}
    for key in ("isp", "org", "asn"):
        value = _normalise(ip_intel.get(key))
        if not value:
            continue
        builder.node(value, "provider")
        builder.edge(
            domain, "hosted_by", value,
            "IP intelligence field %s" % key, 0.6, INFERRED,
        )

    for evidence in response_intel.get("references") or []:
        if not isinstance(evidence, dict):
            continue
        ref_host = _normalise(evidence.get("host"))
        if not ref_host:
            continue
        builder.node(ref_host, "host")
        builder.edge(
            domain, "references", ref_host,
            "%s · %s" % (
                evidence.get("location") or "response content",
                evidence.get("source_url") or "response resource",
            ),
            0.8,
        )

    portal = response_intel.get("captive_portal") or {}
    portal_host = _normalise(portal.get("portal_host"))
    if portal.get("intercepted") and portal_host:
        builder.node(portal_host, "host")
        builder.edge(
            domain, "intercepted_by", portal_host,
            "captive portal redirect · %s" % (portal.get("final_url") or "portal page"),
            0.9,
        )

    provider = response_intel.get("provider_intel") or {}
    for item in provider.get("domains") or []:
        if not isinstance(item, dict) or not item.get("host"):
            continue
        builder.node(item.get("host"), "provider")
        relation = str(item.get("relation") or "")
        if relation == "REFERENCES TARGET":
            builder.edge(
                domain, "provider_relationship", item.get("host"),
                "provider page referenced the target", 0.8, CONFIRMED,
            )
        elif item.get("reachable"):
            builder.edge(
                domain, "hotspot_provider_candidate", item.get("host"),
                "WISPMAN provider site answered; correlation not established",
                0.3, UNVERIFIED,
            )

    return builder.as_dict()


def summarize_edges(edges):
    counts = {}
    for edge in edges or []:
        counts[edge.get("relation")] = counts.get(edge.get("relation"), 0) + 1
    shared_addresses = [
        edge for edge in (edges or []) if edge.get("relation") == "shares_address"
    ]
    shared_certificates = [
        edge for edge in (edges or []) if edge.get("relation") == "certificate_names"
    ]
    return {
        "total": len(list(edges or [])),
        "by_relation": counts,
        "shared_address_links": len(shared_addresses),
        "certificate_name_links": len(shared_certificates),
        "note": (
            "Relationships are evidence, not ownership proof. Shared addresses "
            "and certificates are correlation signals only."
        ),
    }


def shared_addresses(graph):
    return [
        edge for edge in (graph or {}).get("edges") or []
        if edge.get("relation") == "shares_address"
    ]


def shared_certificates(graph):
    return [
        edge for edge in (graph or {}).get("edges") or []
        if edge.get("relation") == "certificate_names"
    ]
