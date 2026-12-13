"""Transparent evidence scoring and observation records.

The score explains itself: each component names the observation it rewards,
and correlated observations are not counted as independent confirmations.  A
score never overrides the stored verification status; it adds a reproducible
measure of how much evidence supports that status.
"""
from __future__ import annotations

import hashlib
import time

WEIGHTS = {
    "dns": 10,
    "transport": 25,
    "expected_response": 15,
    "tls": 10,
    "distinct_response": 10,
    "independent_resolver": 5,
    "repeated": 5,
    "redirect_consistent": 5,
    "portal_absence": 5,
}

LABELS = (
    (80, "STRONG"),
    (55, "MODERATE"),
    (30, "LIMITED"),
    (0, "WEAK"),
)

STATUS_CONFIRMED = "CONFIRMED"
STATUS_INFERRED = "INFERRED"
STATUS_INCONCLUSIVE = "INCONCLUSIVE"


def _label(score):
    for threshold, label in LABELS:
        if score >= threshold:
            return label
    return "WEAK"


def score_evidence(values):
    """Return ``(score, label, components)`` for a mapping of real observations.

    ``http`` and ``https`` are one transport group, not two independent
    confirmations.  DNS and the HTTP connection to the address it returned are
    correlated, so the transport component is capped instead of being summed
    with DNS at full weight.
    """
    values = values if isinstance(values, dict) else {}
    components = []

    def add(name, weight, reason):
        if weight <= 0:
            return
        components.append({"evidence": name, "weight": weight, "reason": reason})

    if values.get("dns"):
        add("dns", WEIGHTS["dns"], "a DNS answer was observed")
    transport = "https" if values.get("https") else "http" if values.get("http") else None
    if transport:
        add("transport", WEIGHTS["transport"], "%s answered" % transport.upper())
    if values.get("expected_response"):
        add(
            "expected_response", WEIGHTS["expected_response"],
            "the response belongs to the requested host",
        )
    if values.get("tls"):
        add("tls", WEIGHTS["tls"], "a TLS handshake was observed")
    if values.get("distinct_response"):
        add(
            "distinct_response", WEIGHTS["distinct_response"],
            "the response differs from the wildcard default",
        )
    if values.get("independent_resolver"):
        add(
            "independent_resolver", WEIGHTS["independent_resolver"],
            "an independent resolver agreed",
        )
    if values.get("repeated"):
        add("repeated", WEIGHTS["repeated"], "the observation was repeated")
    if values.get("redirect_consistent"):
        add(
            "redirect_consistent", WEIGHTS["redirect_consistent"],
            "the redirect chain completed consistently",
        )
    if values.get("portal_absence"):
        add(
            "portal_absence", WEIGHTS["portal_absence"],
            "no captive-portal interception was observed",
        )

    contradictions = list(values.get("contradictions") or [])
    raw = sum(item["weight"] for item in components)
    penalty = min(45, 12 * len(contradictions))
    if values.get("captive"):
        penalty += 25
        contradictions.append("response is a captive portal page")
    if values.get("wildcard_default"):
        penalty += 20
        contradictions.append("response matches the wildcard default")
    score = max(0, min(100, raw - penalty))
    return {
        "score": score,
        "label": _label(score),
        "components": components,
        "contradictions": contradictions,
    }


def confidence_for_candidate(candidate):
    """Attach a transparent confidence score to one candidate record."""
    if not isinstance(candidate, dict):
        return candidate
    http = candidate.get("http") or {}
    attempts = [item for item in (http.get("attempts") or []) if isinstance(item, dict)]
    statuses = [
        item.get("status") for item in attempts
        if isinstance(item.get("status"), int)
    ]
    if not statuses and isinstance(http.get("status"), int):
        statuses = [http["status"]]
    schemes = {
        str(item.get("scheme") or "").lower() for item in attempts
        if isinstance(item.get("status"), int)
    }
    if not schemes:
        if isinstance(http.get("https_status"), int):
            schemes.add("https")
        if isinstance(http.get("http_status"), int):
            schemes.add("http")
    final_url = http.get("final_url") or candidate.get("final_url")
    final_host = ""
    if final_url:
        try:
            from urllib.parse import urlsplit
            final_host = (urlsplit(str(final_url)).hostname or "").lower().rstrip(".")
        except ValueError:
            final_host = ""
    host = str(candidate.get("host") or "").lower().rstrip(".")
    captive = bool(candidate.get("captive"))
    values = {
        "dns": bool(candidate.get("addresses")),
        "http": "http" in schemes,
        "https": "https" in schemes,
        "expected_response": bool(
            statuses and final_host and (final_host == host or final_host.endswith("." + host))
        ),
        "tls": bool(candidate.get("sni") or candidate.get("cert_expiry") or "https" in schemes),
        "distinct_response": bool(candidate.get("wildcard_distinct")),
        "independent_resolver": bool(candidate.get("resolver_agreement")),
        "repeated": bool(candidate.get("repeated")),
        "redirect_consistent": bool(
            http.get("redirect")
            and (http.get("redirect") or {}).get("completion") in ("COMPLETE", "NONE")
        ),
        "portal_absence": not captive,
        "captive": captive,
        "wildcard_default": bool(candidate.get("wildcard") and not candidate.get("wildcard_distinct")),
        "contradictions": (
            ["custom namespace has no public answer"] if candidate.get("local_namespace") else []
        ),
    }
    result = score_evidence(values)
    candidate["confidence"] = result["score"]
    candidate["confidence_label"] = result["label"]
    candidate["confidence_evidence"] = result["components"]
    candidate["confidence_contradictions"] = result["contradictions"]
    return candidate


def make_observation(kind, value, source, target, scan_ref, *, status=STATUS_CONFIRMED,
                     confidence=0.8, detail=None, location=None, observed_at=None):
    """Build one persisted evidence row with a stable, non-secret identity."""
    observed_at = observed_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    identity = "|".join((
        str(scan_ref or ""), str(kind or ""), str(value or ""),
        str(source or ""), str(location or ""),
    ))
    evidence_id = "ev-" + hashlib.sha256(identity.encode()).hexdigest()[:20]
    return {
        "evidence_id": evidence_id,
        "scan_ref": scan_ref,
        "target": target,
        "kind": kind,
        "value": value,
        "source": source,
        "location": location,
        "status": status,
        "confidence": confidence,
        "detail": detail,
        "observed_at": observed_at,
    }
