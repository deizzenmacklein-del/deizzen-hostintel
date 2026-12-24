"""Standalone Subdomain Discovery presentation.

The dashboard and reports read the stored discovery payload, so every count,
hostname, source and status comes from the same validated candidate records as
the scanner.  Discovery owns discovery only: its views are compact, and the
full technical assessment is an explicit Host Scanner handoff.

Five classifications are kept separate: verified, qualified priority, working
with limited evidence, inconclusive and rejected / not-working.  A host that
answers but cannot be fully attributed is working, not rejected.  A timeout is
inconclusive, never evidence that a name does not exist.
"""
from __future__ import annotations

from bot.ui.emoji import get as _emoji_get
import re

from bot.ui import design
from discovery.verification import candidate_is_confirmed_nxdomain

G = design.GLYPH

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

VERIFIED = "verified"
PRIORITY = "priority"
UNVERIFIED = "unverified"
LIMITED = "limited"
REJECTED = "rejected"
INCONCLUSIVE = "inconclusive"

CATEGORY_TITLES = {
    VERIFIED: ("✅", "Verified Subdomains"),
    PRIORITY: ("⭐", "Qualified Priority"),
    UNVERIFIED: ("⚠️", "Unverified Subdomains"),
    LIMITED: ("🟦", "Working — Limited Evidence"),
    REJECTED: ("❌", "Rejected / Not Working"),
    INCONCLUSIVE: ("🟠", "Inconclusive"),
}

CATEGORY_FALLBACK = {
    "verified": "Verified working",
    "priority": "Qualified priority",
    "unverified": "Unverified",
    "limited": "Working — limited evidence",
    "rejected": "Rejected / not working",
    "inconclusive": "Inconclusive",
}


def safe_url(value):
    """A copyable URL without credentials or sensitive query values."""
    if not value:
        return None
    try:
        from intelligence.redirect_intel.redirect_intel import sanitize_url
        return sanitize_url(str(value))
    except Exception:
        return "invalid URL"


def safe_text(value):
    """Sanitise any URL embedded in a user-facing error or evidence line."""
    text = str(value or "")
    return _URL_RE.sub(lambda match: safe_url(match.group(0)) or "", text)


STATUS_MARKS = {
    "LIVE": G["verified"],
    "UNVERIFIED": G["warning"],
    "UNRESOLVED": G["failed"],
    "UNAVAILABLE": G["inconclusive"],
}

STATUS_WORDS = {
    "LIVE": "verified working",
    "UNVERIFIED": "no confirmed HTTP response",
    "UNRESOLVED": "rejected · no DNS record",
    "UNAVAILABLE": "inconclusive · DNS lookup failed",
}

CHECK_LABELS = {
    "submitted target": "submitted host",
    "priority rule": "priority rule",
    "candidate pattern": "candidate pattern",
    "certificate transparency": "certificate transparency",
    "dns": "DNS label",
    "page reference": "page reference",
    "response reference": "response content",
    "certificate SAN": "certificate SAN",
    "captive portal reference": "captive portal",
    "related infrastructure": "related infrastructure",
}


def _payload(payload):
    return payload if isinstance(payload, dict) else {}


def discovery_result(payload):
    value = _payload(payload).get("discovery")
    return value if isinstance(value, dict) else {}


def candidates(payload):
    rows = [item for item in discovery_result(payload).get("candidates") or []
            if isinstance(item, dict) and item.get("host")]
    return rows


def special_candidates(payload):
    """Priority-only hosts kept separate from ordinary discovered subdomains."""
    result = discovery_result(payload)
    records = result.get("special_candidate_records")
    rows = []
    if isinstance(records, list):
        for item in records:
            if isinstance(item, dict) and item.get("host"):
                rows.append(item)
        if rows:
            return rows
    for item in result.get("special_candidates") or []:
        if isinstance(item, dict) and item.get("host"):
            record = dict(item)
        elif item:
            record = {"host": str(item), "source": "discovery source"}
        else:
            continue
        record.setdefault("kind", "isp_ledger")
        record.setdefault("reason", "ISP Ledger service for a .com domain")
        record.setdefault("sources", [record.get("source") or "priority rule"])
        record.setdefault("status", "LIVE" if record.get("verified") else "UNVERIFIED")
        record.setdefault("priority", str(record.get("status") or "").upper() == "LIVE")
        record["special"] = True
        rows.append(record)
    return rows


def _attempts(candidate):
    evidence = (candidate or {}).get("http") or {}
    return [item for item in (evidence.get("attempts") or [])
            if isinstance(item, dict)]


def _has_http_response(candidate):
    """True only when a real response status or a recorded response exists."""
    evidence = (candidate or {}).get("http") or {}
    if evidence.get("responded") or isinstance(evidence.get("status"), int):
        return True
    return any(isinstance(item.get("status"), int) for item in _attempts(candidate))


def _last_http_status(candidate):
    statuses = [item.get("status") for item in _attempts(candidate)
                if isinstance(item.get("status"), int)]
    if statuses:
        return statuses[-1]
    value = ((candidate or {}).get("http") or {}).get("status")
    return value if isinstance(value, int) else None


def _status_text(code):
    if code is None:
        return None
    from http import HTTPStatus
    try:
        return f"{int(code)} {HTTPStatus(int(code)).phrase}"
    except Exception:
        return str(code)


def scheme_result(candidate, scheme):
    """The real result for one protocol, or an honest untested state."""
    scheme = str(scheme or "").lower()
    for item in reversed(_attempts(candidate)):
        if str(item.get("scheme") or "").lower() != scheme:
            continue
        status = item.get("status")
        if isinstance(status, int):
            return _status_text(status)
        if item.get("error"):
            return "Failed"
        if item.get("responded"):
            return "Responded"
        return "No response"
    evidence = (candidate or {}).get("http") or {}
    key = f"{scheme}_status"
    if isinstance(evidence.get(key), int):
        return _status_text(evidence.get(key))
    if str((candidate or {}).get("status") or "").upper() == "UNRESOLVED":
        return "Not tested"
    return "Not tested"


def host_type(candidate, payload=None):
    """Root domain, subdomain or a related service outside the target tree."""
    result = discovery_result(payload)
    root = str(result.get("registrable_domain") or "").strip(".").lower()
    if not root:
        domain = str(result.get("domain") or _payload(payload).get("domain") or "")
        try:
            from discovery.subdomain_discovery.subdomain_discovery import registrable_domain
            root = registrable_domain(domain)
        except Exception:
            root = domain.strip(".").lower()
    host = str((candidate or {}).get("host") or "").strip(".").lower()
    if not host:
        return "Unknown"
    if host == root:
        return "Root domain"
    if root and host.endswith("." + root):
        return "Subdomain"
    return "Related service"


def status_mark(value):
    """A mark for either a raw status or a full candidate record."""
    if isinstance(value, dict):
        return category_mark(value)
    return STATUS_MARKS.get(str(value or "").upper(), G["inconclusive"])


def status_word(status):
    return STATUS_WORDS.get(str(status or "").upper(), "status unknown")


def is_priority(candidate):
    """Explicit priority, or the same strict evidence rule for older payloads."""
    if not isinstance(candidate, dict):
        return False
    verified = str(candidate.get("status") or "").upper() == "LIVE"
    if candidate.get("captive") or candidate.get("local_namespace"):
        return False
    if "priority" in candidate:
        # Priority is an additional classification on top of verification; a
        # stale or malformed record can never make an unverified name priority.
        return bool(candidate.get("priority")) and verified
    return (
        verified
        and bool(candidate.get("addresses"))
        and _last_http_status(candidate) is not None
    )


def candidate_category(candidate):
    """The one primary category a candidate is counted under."""
    status = str((candidate or {}).get("status") or "UNVERIFIED").upper()
    if (candidate or {}).get("captive"):
        return INCONCLUSIVE
    if status == "LIVE":
        return PRIORITY if is_priority(candidate) else VERIFIED
    if status in ("UNRESOLVED", "REJECTED"):
        # Only a confirmed NXDOMAIN is a rejection.  Timeouts, SERVFAIL,
        # resolver errors and unfinished checks stay unverified/inconclusive.
        return REJECTED if candidate_is_confirmed_nxdomain(candidate) else INCONCLUSIVE
    if status == "UNVERIFIED" and _has_http_response(candidate):
        # The name demonstrably answers, but it is not attributable enough for
        # full verification.  That is working with limited evidence, not a
        # rejection and not an unknown.
        return LIMITED
    return INCONCLUSIVE


def category_mark(candidate):
    return {
        VERIFIED: "✅",
        PRIORITY: "⭐",
        LIMITED: "🟦",
        REJECTED: "❌",
        INCONCLUSIVE: "🟠",
    }.get(candidate_category(candidate), G["inconclusive"])


def candidate_reason(candidate):
    """One evidence-derived verification reason used by every view and export."""
    item = candidate if isinstance(candidate, dict) else {}
    category = candidate_category(item)
    evidence = item.get("priority_evidence") or {}
    reason = safe_text(evidence.get("reason")) if isinstance(evidence, dict) else ""
    if category == PRIORITY and reason:
        return reason
    statuses = []
    for attempt in _attempts(item):
        scheme = str(attempt.get("scheme") or "").upper()
        status = attempt.get("status")
        if scheme and isinstance(status, int):
            statuses.append("%s %s" % (scheme, _status_text(status)))
    if category in (VERIFIED, PRIORITY):
        if statuses:
            return "Verified by real HTTP/HTTPS response (%s)" % ", ".join(statuses)
        return "Verified by real HTTP/HTTPS response"
    if category == LIMITED:
        if statuses:
            return "HTTP response observed (%s); attribution evidence is incomplete" % ", ".join(statuses)
        return "HTTP response observed; attribution evidence is incomplete"
    error = safe_text(item.get("error")) if item.get("error") else ""
    if category == REJECTED:
        return "DNS negative answer: %s" % (error or "no DNS record")
    if error and category == INCONCLUSIVE:
        return error
    if reason:
        return reason
    if error:
        return error
    return status_word(item.get("status") or "UNVERIFIED")


def category_name(candidate):
    """The candidate's primary classification, for detail screens."""
    return CATEGORY_FALLBACK.get(candidate_category(candidate), "Inconclusive")


def candidate_label(candidate):
    category = candidate_category(candidate)
    if (candidate or {}).get("captive"):
        return "INTERCEPTED BY CAPTIVE PORTAL"
    namespace = str((candidate or {}).get("namespace") or "")
    if namespace == "LOCAL / NON-PUBLIC":
        return "LOCAL / NON-PUBLIC · not verified from VPS"
    if namespace == "PRIVATE NETWORK HOST":
        return "PRIVATE NETWORK HOST · not verified from VPS"
    if category == PRIORITY:
        return "QUALIFIED PRIORITY · verified"
    if category == VERIFIED:
        if (candidate or {}).get("wildcard_distinct"):
            return "VERIFIED · distinct from wildcard default"
        return "VERIFIED"
    if category == LIMITED:
        if (candidate or {}).get("wildcard"):
            return "WORKING — LIMITED EVIDENCE · wildcard default"
        return "WORKING — LIMITED EVIDENCE"
    if category == REJECTED:
        return "REJECTED · no DNS record"
    if "not tested: discovery cancelled" in str((candidate or {}).get("error") or "").lower():
        return "INCONCLUSIVE · check cancelled"
    return "INCONCLUSIVE · no confirmed response"


def candidate_block(number, candidate, payload=None):
    """Hostname first, then its real evidence on separate lines."""
    addresses = candidate.get("addresses") or []
    lines = [
        f"{number}. {G['host']} {candidate.get('host')}",
        design.bullet(f"{G['location']} Host Type: {host_type(candidate, payload)}"),
        design.bullet(f"{G['http']} HTTP: {scheme_result(candidate, 'http')}"),
        design.bullet(f"{G['tls']} HTTPS: {scheme_result(candidate, 'https')}"),
        design.bullet(
            f"{G['ip']} IP: "
            + (", ".join(str(value) for value in addresses) if addresses else "No record")
        ),
        design.bullet(f"{G['security']} Classification: {candidate_label(candidate)}"),
        design.bullet(f"📌 Reason: {candidate_reason(candidate)}"),
    ]
    if candidate.get("namespace"):
        lines.append(design.bullet(f"{G['network']} Namespace: {candidate.get('namespace')}"))
    return lines


def numbered_candidates(payload):
    """``[(number, candidate)]`` in display order, priority hosts first."""
    rows = candidates(payload)
    seen = {str(item.get("host") or "").lower() for item in rows}
    for item in special_candidates(payload):
        key = str(item.get("host") or "").lower()
        if key and key not in seen:
            seen.add(key)
            rows.append(item)
    ordered = sorted(
        rows,
        key=lambda item: (
            0 if str(item.get("kind") or "") in ("priority", "isp_ledger") else 1,
            0 if is_priority(item) else 1,
            str(item.get("host") or "").lower(),
        ),
    )
    return list(enumerate(ordered, start=1))


def category_rows(payload, category):
    """Numbered rows for one primary category, in stable display order."""
    rows = numbered_candidates(payload)
    if category == VERIFIED:
        return [
            (n, item) for n, item in rows
            if str(item.get("status") or "").upper() == "LIVE"
            and not item.get("captive")
            and not (item.get("wildcard") and not item.get("wildcard_distinct"))
        ]
    if category == PRIORITY:
        return [
            (n, item) for n, item in rows
            if is_priority(item)
            or str(item.get("kind") or "") in ("priority", "isp_ledger")
        ]
    if category == UNVERIFIED:
        # One selectable Unverified list includes working-with-limited-evidence
        # and inconclusive names.  Neither is a verified or rejected host.
        return [
            (n, item) for n, item in rows
            if candidate_category(item) in (LIMITED, INCONCLUSIVE)
        ]
    return [(n, item) for n, item in rows
            if candidate_category(item) == category]


def priority_candidates(payload):
    return [item for _n, item in numbered_candidates(payload)
            if str(item.get("kind") or "") in ("priority", "isp_ledger")]


def verified_candidates(payload):
    return [
        item for _number, item in numbered_candidates(payload)
        if str(item.get("status") or "").upper() == "LIVE"
        and not item.get("captive")
        and not (item.get("wildcard") and not item.get("wildcard_distinct"))
    ]


def _counts(payload):
    result = discovery_result(payload)
    rows = [item for _number, item in numbered_candidates(payload)]
    provider = _provider_intel(payload)
    verified = [
        item for item in rows
        if str(item.get("status") or "").upper() == "LIVE" and not item.get("captive")
    ]
    priority = [item for item in rows if is_priority(item)]
    limited = [item for item in rows if candidate_category(item) == LIMITED]
    rejected = [item for item in rows if candidate_category(item) == REJECTED]
    inconclusive = [item for item in rows if candidate_category(item) == INCONCLUSIVE]
    return {
        "candidates": len(rows),
        "priority_checks": len(priority_candidates(payload)),
        "priority": len(priority),
        "verified": len(verified),
        "unverified": len(limited) + len(inconclusive),
        "limited": len(limited),
        "rejected": len(rejected),
        "inconclusive": len(inconclusive),
        "rejected_records": len(result.get("rejected") or []),
        "resources": len((result.get("response_intel") or {}).get("resources") or []),
        "references": len((result.get("response_intel") or {}).get("references") or []),
        "relationships": len((result.get("relationships") or {}).get("edges") or []),
        "captive_portal": bool(
            ((result.get("response_intel") or {}).get("captive_portal") or {}).get("intercepted")
        ),
        "captive_status": (
            ((result.get("response_intel") or {}).get("captive_portal") or {}).get("status")
            or "NOT TESTED"
        ),
        "provider_domains": provider.get("tested", 0),
        "provider_reachable": provider.get("reachable", 0),
        "provider_status": provider.get("status") or None,
    }


def dashboard(payload):
    """The discovery dashboard: real counts and category navigation only.

    Candidate lists live in their own category views.  This page deliberately
    does not repeat the target overview or print a second candidate report.
    """
    payload = _payload(payload)
    result = discovery_result(payload)
    domain = result.get("domain") or _payload(payload).get("domain")
    job_id = _payload(payload).get("job_id")
    meta = f"TARGET {domain}"
    if job_id:
        meta += f" · SESSION {job_id}"
    lines = [
        design.BRAND,
        design.RULE,
        design.category(G["discovery"], "Subdomain Discovery"),
        design.note(meta),
        "",
    ]

    cancelled = (
        _payload(payload).get("status") == "CANCELLED" or result.get("cancelled")
    )
    counts = _counts(payload)
    lines.append(design.category((_emoji_get('ui.glyph_bar_chart_f63294', '📊')), "Discovery Dashboard"))
    lines.append(design.field(f"{G['host']} Root domain", domain))
    if job_id:
        lines.append(design.field(f"{G['reference']} Discovery reference", job_id))
    lines.append(design.field("Candidates", counts["candidates"]))
    lines.append(design.field((_emoji_get('ui.verified_working_584c8a', '⭐') + " Verified working"), counts["verified"]))
    lines.append(design.field((_emoji_get('ui.qualified_priority_1c7541', '🔥') + " Qualified priority"), counts["priority"]))
    lines.append(design.field((_emoji_get('ui.glyph_warning_b67de3', '⚠️') + " Unverified"), counts["unverified"]))
    lines.append(design.field((_emoji_get('ui.working_limited_evidence_49426d', '🟦') + " Working — limited evidence"), counts["limited"]))
    lines.append(design.field((_emoji_get('ui.inconclusive_d762da', '🟠') + " Inconclusive"), counts["inconclusive"]))
    lines.append(design.field(f"{G['failed']} Rejected / not working", counts["rejected"]))
    lines.append(design.field(f"{G['candidates']} Priority checks run", counts["priority_checks"]))
    lines.append(design.field(f"{G['warning']} Rejected records", counts["rejected_records"]))
    lines.append(design.field(f"{G['request']} Response resources", counts["resources"]))
    lines.append(design.field(f"{G['hop']} Extracted references", counts["references"]))
    lines.append(design.field(f"{G['redirect']} Infrastructure links", counts["relationships"]))
    lines.append(design.field(
        f"{G['security']} Captive portal",
        counts["captive_status"],
    ))
    if counts["provider_domains"]:
        lines.append(design.field(
            f"{G['provider']} Hotspot provider",
            f"WISPMAN · {counts['provider_reachable']}/{counts['provider_domains']} answered",
        ))
        if counts["provider_status"]:
            lines.append(design.field(
                f"{G['status']} Provider correlation",
                counts["provider_status"],
            ))
    lines.append(design.field(
        f"{G['status']} Discovery status",
        "CANCELLED · partial evidence" if cancelled else "COMPLETED",
    ))
    if result.get("response_intel_error"):
        lines.append(design.field(
            f"{G['warning']} Response intelligence",
            safe_text(result.get("response_intel_error"))[:200],
        ))
    if cancelled:
        lines.append(design.note(
            "Checks that did not finish are not verified results."
        ))
    lines.append("")
    lines.append(design.category("ℹ️", "Next Actions"))
    lines.append(design.note(
        "Verified and priority are classifications, not a full host assessment."
    ))
    lines.append(design.note(
        "A priority host has a real HTTP response; a wildcard default does not qualify."
    ))
    lines.append(design.note(
        "Verified, qualified priority and working hosts are selectable. "
        "Rejected names are evidence only and cannot be scanned."
    ))
    lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def image_dashboard(payload):
    """Image-origin discovery dashboard with the four required categories."""
    payload = _payload(payload)
    result = discovery_result(payload)
    domain = result.get("domain") or payload.get("domain") or "-"
    counts = _counts(payload)
    lines = [
        design.category("🔎", "SUBDOMAIN DISCOVERY"),
        "",
        design.field("Target", domain),
        "",
        design.category("📊", "Discovery Summary"),
        design.field("🔢 Total Checked", counts["candidates"]),
        design.field("✅ Verified", counts["verified"]),
        design.field("⭐ Priority", counts["priority"]),
        design.field("⚠️ Unverified", counts["unverified"]),
        design.field("❌ Rejected", counts["rejected"]),
        "",
        design.note(
            "Select a category to view its hosts. Priority hosts are also "
            "included in Verified."
        ),
    ]
    origin = payload.get("origin") if isinstance(payload.get("origin"), dict) else {}
    if origin.get("image_scan_id"):
        lines.append(design.field("Image scan", origin.get("image_scan_id")))
    lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def category_text(payload, category, page=1, per_page=8):
    """One primary category: numbered verified, priority, rejected or uncertain rows."""
    payload = _payload(payload)
    result = discovery_result(payload)
    emoji, title = CATEGORY_TITLES.get(category, CATEGORY_TITLES[VERIFIED])
    rows = category_rows(payload, category)
    total_pages = max(1, (len(rows) + per_page - 1) // per_page)
    try:
        page = int(page)
    except (TypeError, ValueError):
        page = 1
    page = min(max(1, page), total_pages)
    start = (page - 1) * per_page
    shown = rows[start:start + per_page]
    lines = [
        design.BRAND,
        design.RULE,
        design.category(G["discovery"], "Subdomain Discovery"),
        design.note(f"TARGET {result.get('domain') or _payload(payload).get('domain')}"),
        "",
        design.category(emoji, title),
        design.field("Total", len(rows)),
    ]
    if category == PRIORITY:
        lines.append(design.note(
            "Priority hosts are also verified; each hostname is counted once overall."
        ))
    if category == REJECTED:
        lines.append(design.note(
            "Rejected means a real DNS negative answer, not a timeout or a failed optional check."
        ))
        lines.append(design.note(
            "Rejected names are evidence only and cannot be selected as working hosts."
        ))
    if category == LIMITED:
        lines.append(design.note(
            "These hosts respond but cannot be attributed with enough evidence "
            "for full verification. They are not rejected."
        ))
    if category == INCONCLUSIVE:
        lines.append(design.note(
            "The system could not establish whether these names work. A timeout "
            "or failed optional check is not proof that a name does not exist."
        ))
    if category == UNVERIFIED:
        lines.append(design.note(
            "Unverified names have no confirmed verification. Each row shows "
            "the available evidence and why verification is incomplete."
        ))
    lines.append("")
    if not shown:
        lines.append(design.note("No candidates in this category."))
    for offset, (number, item) in enumerate(shown, start=start + 1):
        if lines and lines[-1] != "":
            lines.append("")
        lines.extend(candidate_block(offset, item, payload))
    lines.append("")
    if total_pages > 1:
        lines.append(design.field(f"{G['info']} Page", f"{page} of {total_pages}"))
        lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def _response_evidence_lines(candidate, limit=5):
    rows = [item for item in (candidate or {}).get("evidence") or [] if isinstance(item, dict)]
    if not rows:
        return []
    lines = ["", design.category(G["request"], "Response Evidence")]
    for item in rows[:limit]:
        source = safe_url(item.get("source_url")) or "response resource"
        location = item.get("location") or "content"
        kind = item.get("content_type") or item.get("kind") or "reference"
        lines.append(design.bullet(
            f"{kind} · {location} · {source}"
        ))
    if candidate.get("captive"):
        lines.append(design.warning(
            "The response was intercepted by a captive portal and is not "
            "attributed to this hostname."
        ))
    return lines


def _engine_lines(candidate, limit=3, include_empty=False):
    """Which HTTP engine measured this candidate, and where they disagreed."""
    rows = [item for item in (candidate or {}).get("engines") or []
            if isinstance(item, dict)]
    findings = [item for item in (candidate or {}).get("engine_disagreements") or []
                if isinstance(item, dict)]
    if not rows and not findings:
        if not include_empty:
            return []
        return [
            "", design.category(G["tech"], "Investigation Engines"),
            design.note("No engine comparison was recorded for this candidate."),
        ]
    lines = ["", design.category(G["tech"], "Investigation Engines")]
    for item in rows[:limit]:
        status = item.get("status")
        state = f"HTTP {status}" if status is not None else (
            item.get("reason") or "no response"
        )
        lines.append(design.bullet(
            f"{item.get('engine')} {item.get('version') or ''} · "
            f"{str(item.get('role') or '').replace('_', ' ')} · {state}"
        ))
        detail = []
        if item.get("ip"):
            detail.append(str(item.get("ip")))
        if item.get("server"):
            detail.append(str(item.get("server")))
        if item.get("title"):
            detail.append(safe_text(item.get("title"))[:80])
        if item.get("duration_ms") is not None:
            detail.append(f"{item.get('duration_ms')} ms")
        if detail:
            lines.append(design.note(" · ".join(detail)))
    for finding in findings[:2]:
        lines.append(design.warning(
            safe_text(finding.get("detail"))[:200]
        ))
    if (candidate or {}).get("engine_note"):
        lines.append(design.note(safe_text(candidate.get("engine_note"))))
    return lines


def _engines_enabled(payload):
    result = discovery_result(payload)
    data = result.get("http_engines")
    return data if isinstance(data, dict) else {}


def candidate_detail(payload, number):
    """One candidate's stored evidence, compact and without inventing checks.

    Opening this view never starts a scan.  The Host Scanner handoff is a
    separate, explicit button in the discovery handler.
    """
    rows = numbered_candidates(payload)
    matches = [(n, item) for n, item in rows if n == number]
    if not matches:
        return None
    _number, item = matches[0]
    http = item.get("http") or {}
    attempts = [a for a in (http.get("attempts") or []) if isinstance(a, dict)]
    lines = [
        design.BRAND,
        design.RULE,
        design.category(G["domain"], "Subdomain Result"),
        design.note(f"TARGET {item.get('host')}"),
        "",
        design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "Host"),
        design.field("Hostname", item.get("host")),
        design.field(f"{G['location']} Host type", host_type(item, payload)),
        design.field("Status", f"{category_mark(item)} {category_name(item)}"),
        design.field("Classification", candidate_label(item)),
        design.field("Priority", "YES" if is_priority(item) else "NO"),
        design.field(f"{G['http']} HTTP", scheme_result(item, "http")),
        design.field(f"{G['tls']} HTTPS", scheme_result(item, "https")),
        design.field(
            "Wildcard DNS",
            (
                "YES — distinct response" if item.get("wildcard_distinct")
                else "YES — response not attributable" if item.get("wildcard")
                else "NO"
            ),
        ),
        "",
        design.category((_emoji_get('ui.glyph_earth_globe_europe_africa_757ce7', '🌍')), "Network"),
    ]
    addresses = item.get("addresses") or []
    lines.append(design.field("IP", ", ".join(str(value) for value in addresses) or "No record"))
    if item.get("ptr"):
        lines.append(design.field((_emoji_get('ui.reverse_dns_e5fe6d', '🔄') + " Reverse DNS"), item.get("ptr")))
    if item.get("provider"):
        lines.append(design.field(f"{G['provider']} Provider", item.get("provider")))
    if item.get("asn"):
        lines.append(design.field(f"{G['job']} ASN", item.get("asn")))
    if item.get("org"):
        lines.append(design.field(f"{G['provider']} Organization", item.get("org")))
    if item.get("hosting"):
        lines.append(design.field(f"{G['provider']} Hosting", item.get("hosting")))
    if item.get("country"):
        lines.append(design.field(f"{G['location']} Country", item.get("country")))
    server = http.get("server") or item.get("server")
    if server:
        lines.append(design.field(f"{G['server']} Server", server))
    if item.get("error"):
        lines.append(design.field("Resolver result", safe_text(item.get("error")).upper()))
    lines.append("")
    lines.append(design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "HTTP / HTTPS"))
    if attempts:
        for attempt in attempts:
            scheme = str(attempt.get("scheme") or "http").upper()
            status_code = attempt.get("status")
            if status_code is not None:
                lines.append(design.field(
                    f"{scheme} status", f"{status_code} {_reason(status_code)}"
                ))
            if attempt.get("final_url"):
                lines.append(design.field(f"{G['destination']} {scheme} final URL",
                                          safe_url(attempt.get("final_url"))))
            if attempt.get("content_type"):
                lines.append(design.field(f"{G['info']} {scheme} content type",
                                          attempt.get("content_type")))
            if attempt.get("title"):
                lines.append(design.field(f"{G['info']} {scheme} page title",
                                          safe_text(attempt.get("title"))))
            if attempt.get("error"):
                lines.append(design.field(f"{G['failed']} {scheme} error",
                                          safe_text(attempt.get("error"))))
    elif http.get("responded"):
        lines.append(design.field("Response", "A response was observed"))
    else:
        lines.append(design.field("Response", "Not tested or no response"))
    if item.get("sni"):
        lines.append(design.field(f"{G['tls']} SNI", item.get("sni")))
    if item.get("cert_expiry"):
        lines.append(design.field(f"{G['expiry']} Certificate expiry", item.get("cert_expiry")))
    if item.get("redirect"):
        lines.append(design.field(
            f"{G['redirect']} Redirect", safe_url(item.get("redirect")),
        ))
    lines.append("")
    lines.append(design.category("ℹ️", "Discovery Provenance"))
    lines.append(design.field("Kind", CHECK_LABELS.get(str(item.get("kind")), item.get("kind"))))
    lines.append(design.field("Source", item.get("source")))
    lines.append(design.field("Sources", item.get("sources")))
    lines.append(design.field("Discovery level", item.get("level")))
    lines.append(design.field("Discovered at", item.get("discovered_at")))
    if item.get("priority_evidence"):
        lines.append(design.field("Priority evidence",
                                  item["priority_evidence"].get("reason")))
    if item.get("namespace"):
        lines.append(design.field(f"{G['network']} Namespace", item.get("namespace")))
    if item.get("namespace_note"):
        lines.append(design.note(item.get("namespace_note")))
    if item.get("confidence") is not None:
        lines.append(design.field(
            f"{G['coverage']} Evidence confidence",
            f"{item.get('confidence')}/100 · {item.get('confidence_label')}",
        ))
    lines.extend(_engine_lines(item))
    lines.extend(_response_evidence_lines(item))
    lines.append("")
    lines.append(design.note(
        "Reverse DNS, provider and country appear when they were already "
        "collected. Open Run Host Scanner for the full technical report."
    ))
    lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def candidate_full_report(payload, number):
    """One complete report for a selected discovered host.

    All available discovery evidence is placed in one report.  It uses the
    same canonical candidate record and classifier as the dashboard, category
    counts and exports, so values and conclusions never contradict each other.
    """
    rows = numbered_candidates(payload)
    matches = [(n, item) for n, item in rows if n == number]
    if not matches:
        return None
    _number, item = matches[0]
    result = discovery_result(payload)
    host = item.get("host")
    original = result.get("domain") or _payload(payload).get("domain") or "-"
    addresses = [str(value) for value in (item.get("addresses") or [])]
    ipv4 = [value for value in addresses if ":" not in value]
    ipv6 = [value for value in addresses if ":" in value]
    http = item.get("http") or {}
    attempts = [a for a in (http.get("attempts") or []) if isinstance(a, dict)]
    https_attempts = [a for a in attempts if str(a.get("scheme") or "").lower() == "https"]
    tls_default = "Not available from source" if (https_attempts or item.get("cert_expiry") or item.get("sni")) else "Not tested"
    server_seen = next((str(a.get("server")) for a in reversed(attempts) if a.get("server")), None)
    cdn_seen = item.get("cdn_proxy") or item.get("cdn") or item.get("proxy")
    if not cdn_seen and server_seen and "cloudflare" in server_seen.lower():
        cdn_seen = "Cloudflare (HTTP server/CDN indicator)"
    hosting = item.get("hosting") or item.get("provider")
    dns_block = item.get("dns") if isinstance(item.get("dns"), dict) else {}
    nameservers = item.get("nameservers")
    if not nameservers and dns_block:
        ns_value = dns_block.get("NS") or dns_block.get("ns")
        if isinstance(ns_value, dict):
            ns_value = ns_value.get("values") or ns_value.get("value")
        if isinstance(ns_value, (list, tuple, set)):
            nameservers = ", ".join(str(value) for value in ns_value if value)
        elif ns_value:
            nameservers = str(ns_value)
    lines = [
        design.BRAND,
        design.RULE,
        f"{G['discovery']} SUBDOMAIN HOST REPORT",
        "",
        design.field("Target", original),
        "",
        design.category(G["host"], "Host Identity"),
        design.field("Brand", original.split(".")[0] if "." in str(original) else original),
        design.field("Hostname", host),
        design.field("Host type", host_type(item, payload)),
        design.field("Original target", original),
        design.field("Parent/root domain", result.get("registrable_domain") or host_type(item, payload)),
        design.field("Discovery classification", candidate_label(item)),
        design.field("Priority classification", "YES" if is_priority(item) else "NO"),
        design.field("Verification status", f"{category_mark(item)} {category_name(item)}"),
        "",
        design.category(G["ip"], "IP and DNS"),
        design.field("IPv4 addresses", ", ".join(ipv4) or "Not resolved"),
        design.field("IPv6 addresses", ", ".join(ipv6) or "Not resolved"),
        design.field("Resolver result", safe_text(item.get("error")).upper() if item.get("error") else "No resolver error recorded"),
        design.field("Reverse DNS", item.get("ptr") or "Not available from source"),
    ]
    for record_type in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"):
        value = dns_block.get(record_type)
        if value:
            lines.append(design.field(f"DNS {record_type}", value))
    lines += [
        "",
        design.category(G["http"], "HTTP and HTTPS"),
        design.field("HTTP status", scheme_result(item, "http")),
        design.field("HTTPS status", scheme_result(item, "https")),
    ]
    if attempts:
        lines.append("")
        lines.append(design.category(G["redirect"], "HTTP Attempts"))
    for attempt in attempts:
        scheme = str(attempt.get("scheme") or "http").upper()
        status = attempt.get("status")
        if status is not None:
            lines.append(design.field(f"{scheme} response", f"{status} {_reason(status)}".strip()))
        if attempt.get("final_url"):
            lines.append(design.field(f"{G['destination']} {scheme} final URL", safe_url(attempt.get("final_url"))))
        if attempt.get("content_type"):
            lines.append(design.field(f"{G['info']} {scheme} content type", attempt.get("content_type")))
        if attempt.get("title"):
            lines.append(design.field(f"{G['info']} {scheme} page title", safe_text(attempt.get("title"))))
        if attempt.get("server"):
            lines.append(design.field(f"{G['server']} {scheme} server", attempt.get("server")))
        hops = [hop for hop in (attempt.get("redirects") or []) if isinstance(hop, dict)]
        redirect_hops = [
            hop for hop in hops
            if _int_status(hop.get("status")) in (301, 302, 303, 307, 308)
        ]
        if hops or redirect_hops:
            lines.append(design.field(
                f"{G['redirect']} {scheme} redirect count",
                str(len(redirect_hops)),
            ))
            for hop in hops:
                hop_status = _int_status(hop.get("status"))
                if hop_status in (301, 302, 303, 307, 308):
                    lines.append(design.bullet(
                        f"redirect hop {hop_status} -> "
                        f"{safe_url(hop.get('location')) or 'no destination'}"
                    ))
                else:
                    destination = safe_url(hop.get("url")) or safe_url(attempt.get("final_url")) or "response URL not recorded"
                    lines.append(design.bullet(
                        f"final response {hop.get('status') or '?'} {_reason(hop_status) if hop_status else ''}".strip()
                        + f" · {destination}"
                    ))
            if not redirect_hops:
                lines.append(design.note("No redirect occurred; the final response is not a redirect hop."))
        if attempt.get("error"):
            lines.append(design.field(f"{G['failed']} {scheme} error", safe_text(attempt.get("error"))))
        elapsed = attempt.get("elapsed_ms") or attempt.get("response_time_ms")
        if elapsed is not None:
            lines.append(design.field("Response time", f"{elapsed} ms"))
    lines += [
        "",
        design.category(G["provider"], "Hosting and Infrastructure"),
        design.field("Hosting provider", hosting or "Not available from source"),
        design.field("ASN", item.get("asn") or "Not available from source"),
        design.field("Organization", item.get("org") or "Not available from source"),
        design.field("Country", item.get("country") or "Not available from source"),
        design.field("CDN / proxy", cdn_seen or "Not detected"),
        design.field("Server / technology", item.get("server_tech") or item.get("server") or server_seen or http.get("server") or "Not available from source"),
        "",
        design.category(G["tls"], "TLS and WebSocket"),
        design.field("SNI", item.get("sni") or tls_default),
        design.field("Certificate subject", item.get("cert_subject") or tls_default),
        design.field("Certificate issuer", item.get("cert_issuer") or tls_default),
        design.field("Certificate SAN", item.get("cert_san") or tls_default),
        design.field("Certificate expiry", item.get("cert_expiry") or tls_default),
        design.field("WebSocket", item.get("websocket") or "Not tested"),
        "",
        design.category("🧾", "Registration and Discovery Evidence"),
        design.field("WHOIS / RDAP", item.get("whois") or item.get("rdap") or "Not recorded"),
        design.field("Registrar", item.get("registrar") or "Not recorded"),
        design.field("Nameservers", nameservers or "Not available from source"),
        design.field("Discovery kind", CHECK_LABELS.get(str(item.get("kind")), item.get("kind"))),
        design.field("Source", item.get("source")),
        design.field("Sources", item.get("sources")),
        design.field("Discovery level", item.get("level")),
        design.field("Discovered at", item.get("discovered_at") or "Not recorded"),
        design.field("Verification observed at", item.get("observed_at") or "Not recorded"),
        design.field("Verification reason", candidate_reason(item)),
        "",
        design.category("⭐", "Final Classification"),
        design.field("Category", category_name(item)),
        design.field("Classification label", candidate_label(item)),
        design.field("Verification status", f"{category_mark(item)} {category_name(item)}"),
        design.field(
            "Verification rule",
            "A candidate is verified only by a real HTTP/HTTPS response; DNS alone "
            "is not enough. A wildcard default stays unverified unless the distinct "
            "response rule is met.",
        ),
        design.field(
            "Ownership note",
            "A discovered hostname is not proof of ownership. Treat external or "
            "third-party infrastructure separately.",
        ),
    ]
    lines.extend(_engine_lines(item, include_empty=True))
    # Diagnostics: report actual errors and limits, never invent a finding.
    diagnostics = []
    raw_errors = item.get("errors") or []
    if isinstance(raw_errors, (list, tuple)):
        diagnostics.extend(safe_text(str(err))[:200] for err in raw_errors if str(err).strip())
    elif str(raw_errors).strip():
        diagnostics.append(safe_text(str(raw_errors))[:200])
    if item.get("error"):
        diagnostics.append(safe_text(str(item.get("error")))[:200])
    if item.get("engine_note"):
        diagnostics.append(safe_text(str(item.get("engine_note")))[:200])
    if item.get("response_intel_error"):
        diagnostics.append(safe_text(str(item.get("response_intel_error")))[:200])
    lines += ["", design.category("📝", "Diagnostics")]
    if diagnostics:
        for detail in list(dict.fromkeys(diagnostics))[:8]:
            lines.append(design.bullet(detail))
    else:
        lines.append(design.note("No diagnostic errors were recorded for this discovery probe."))
    lines.append(design.note(
        "This is a discovery verification probe. Run Host Scan for live port, "
        "header and service evidence on this host."
    ))
    lines.append("")
    lines.append("⚡ POWERED BY DEIZZEN 001")
    return "\n".join(lines)


def _int_status(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return None

def _reason(code):
    from http import HTTPStatus
    try:
        return HTTPStatus(int(code)).phrase
    except Exception:
        return ""


def _candidate_report_lines(item, payload=None):
    lines = [
        design.category(category_mark(item), item.get("host")),
        design.field("Hostname", item.get("host")),
        design.field("Host type", host_type(item, payload)),
        design.field("Status", f"{category_mark(item)} {category_name(item)}"),
        design.field("Classification", candidate_label(item)),
        design.field("Priority", "YES" if is_priority(item) else "NO"),
        design.field(f"{G['http']} HTTP", scheme_result(item, "http")),
        design.field(f"{G['tls']} HTTPS", scheme_result(item, "https")),
        design.field(
            "Wildcard DNS",
            (
                "YES — distinct response" if item.get("wildcard_distinct")
                else "YES — response not attributable" if item.get("wildcard")
                else "NO"
            ),
        ),
        design.field("Kind", CHECK_LABELS.get(str(item.get("kind")), item.get("kind"))),
        design.field("Source", item.get("source")),
        design.field("Sources", item.get("sources")),
        design.field("Discovery level", item.get("level")),
        design.field("Discovered at", item.get("discovered_at")),
    ]
    addresses = item.get("addresses") or []
    lines.append(design.field("Addresses", addresses or "No record"))
    if item.get("error"):
        lines.append(design.field("Resolver result", safe_text(item.get("error")).upper()))
    http = item.get("http") or {}
    attempts = [a for a in (http.get("attempts") or []) if isinstance(a, dict)]
    for attempt in attempts:
        scheme = str(attempt.get("scheme") or "http").upper()
        if attempt.get("status") is not None:
            lines.append(design.field(f"{scheme} status",
                                      f"{attempt.get('status')} {_reason(attempt.get('status'))}"))
        if attempt.get("final_url"):
            lines.append(design.field(f"{G['destination']} {scheme} final URL",
                                      safe_url(attempt.get("final_url"))))
        if attempt.get("error"):
            lines.append(design.field(f"{G['failed']} {scheme} error",
                                      safe_text(attempt.get("error"))))
    if item.get("priority_evidence"):
        lines.append(design.field("Priority evidence",
                                  item["priority_evidence"].get("reason")))
    if item.get("namespace"):
        lines.append(design.field(f"{G['network']} Namespace", item.get("namespace")))
    if item.get("namespace_note"):
        lines.append(design.note(item.get("namespace_note")))
    if item.get("confidence") is not None:
        lines.append(design.field(
            f"{G['coverage']} Evidence confidence",
            f"{item.get('confidence')}/100 · {item.get('confidence_label')}",
        ))
    lines.extend(_engine_lines(item))
    lines.extend(_response_evidence_lines(item))
    lines.append("")
    return lines


def _intel(payload):
    value = discovery_result(payload).get("response_intel")
    return value if isinstance(value, dict) else {}


def _provider_intel(payload):
    value = _intel(payload).get("provider_intel")
    return value if isinstance(value, dict) else {}


def _embedded_counts(intel, analytics=None):
    """Embedded-host counts from stored analytics, with a scan-row fallback."""
    analytics = analytics if isinstance(analytics, dict) else {}
    scans = [
        item for item in (intel or {}).get("embedded_host_scans") or []
        if isinstance(item, dict)
    ]
    total = analytics.get("embedded_hosts")
    if total is None:
        total = len(scans)
    checked = analytics.get("embedded_hosts_checked")
    if checked is None:
        checked = sum(1 for item in scans if item.get("probed"))
    local_only = analytics.get("embedded_hosts_local_only")
    if local_only is None:
        local_only = sum(
            1 for item in scans
            if item.get("state") in ("LOCAL_NAMESPACE", "PRIVATE_NETWORK_HOST")
        )
    return {
        "embedded_hosts": total,
        "embedded_hosts_checked": checked,
        "embedded_hosts_local_only": local_only,
    }


def _provider_mark(item):
    """A green mark only for a successful provider response."""
    status = (item or {}).get("status")
    if status is None:
        return G["failed"]
    try:
        return G["verified"] if 200 <= int(status) < 400 else G["warning"]
    except (TypeError, ValueError):
        return G["inconclusive"]


def _graph(payload):
    value = discovery_result(payload).get("relationships")
    return value if isinstance(value, dict) else {}


def _history(payload):
    value = discovery_result(payload).get("history")
    return value if isinstance(value, dict) else {}


def _confidence_lines(payload):
    rows = [item for item in candidates(payload) if item.get("confidence") is not None]
    if not rows:
        return []
    values = [int(item.get("confidence") or 0) for item in rows]
    average = round(sum(values) / len(values)) if values else 0
    return [design.field(
        f"{G['coverage']} Mean evidence confidence",
        f"{average}/100 across {len(values)} candidate(s)",
    )]


def network_intelligence_text(payload, section="overview"):
    """Network intelligence built from stored response evidence.

    Sections are separate so a user can inspect resources, relationships, the
    portal finding and historical changes without reading one huge message.
    """
    payload = _payload(payload)
    result = discovery_result(payload)
    intel = _intel(payload)
    graph = _graph(payload)
    history = _history(payload)
    domain = result.get("domain") or payload.get("domain")
    section = str(section or "overview")
    lines = [
        design.BRAND,
        design.RULE,
        design.category((_emoji_get('ui.glyph_brain_b06719', '🧠')), "Network Intelligence"),
        design.note(f"TARGET {domain}" + (f" · SESSION {payload.get('job_id')}" if payload.get("job_id") else "")),
        "",
    ]
    if section == "resources":
        resources = [item for item in intel.get("resources") or [] if isinstance(item, dict)]
        lines.append(design.category(G["request"], "Response Resources"))
        if not resources:
            lines.append(design.note("No response resource was fetched for this session."))
        for item in resources[:10]:
            status = item.get("status")
            headline = f"{safe_url(item.get('url'))} · HTTP {status if status is not None else 'NO RESPONSE'}"
            lines.append(design.bullet(headline))
            lines.append(design.bullet(
                f"{G['info']} {item.get('content_type') or 'unknown type'} · "
                f"{item.get('bytes') or 0} bytes · {len(item.get('references') or [])} references"
            ))
            if item.get("expected_status") is not None:
                lines.append(design.bullet(
                    f"{G['info']} Expected HTTP {item.get('expected_status')}"
                ))
            if item.get("attributed_to_target") is False:
                lines.append(design.bullet(
                    f"{G['warning']} Response is not attributed to the requested host"
                ))
            if item.get("error"):
                lines.append(design.bullet(f"{G['failed']} {safe_text(item.get('error'))}"))
        lines.append(design.note(
            "Only the target and its known contextual paths were requested. "
            "Extracted URLs are evidence, not automatic requests."
        ))
        lines.append("")
        lines.extend(design.footer())
        return "\n".join(lines)

    if section == "provider":
        provider = _provider_intel(payload)
        lines.append(design.category(G["provider"], "Hotspot Provider Intelligence"))
        if not provider:
            lines.append(design.note(
                "This target is not a local .spot or .wifi hotspot namespace, "
                "so no provider investigation was performed."
            ))
            lines.append("")
            lines.extend(design.footer())
            return "\n".join(lines)
        lines.append(design.field(f"{G['provider']} Provider",
                                  provider.get("provider") or "WISPMAN"))
        lines.append(design.field(f"{G['network']} Target namespace",
                                  provider.get("namespace") or "LOCAL / NON-PUBLIC"))
        lines.append(design.field(f"{G['status']} Correlation",
                                  provider.get("status") or "INCONCLUSIVE"))
        lines.append(design.field(
            f"{G['request']} Provider domains",
            f"{provider.get('reachable', 0)}/{provider.get('tested', 0)} answered",
        ))
        for item in provider.get("domains") or []:
            if not isinstance(item, dict) or not item.get("host"):
                continue
            mark = _provider_mark(item)
            detail = (
                f"HTTP {item.get('status')}" if item.get("status") is not None
                else "NO RESPONSE"
            )
            if item.get("title"):
                detail += f" · {item.get('title')}"
            if item.get("server"):
                detail += f" · {item.get('server')}"
            lines.append(design.field(f"{mark} Provider domain",
                                      f"{item.get('host')} · {detail}"))
            if item.get("final_url") and item.get("final_url") != item.get("url"):
                lines.append(design.bullet(
                    f"{G['destination']} {safe_url(item.get('final_url'))}"
                ))
            if item.get("relation"):
                lines.append(design.bullet(f"{G['evidence']} {item.get('relation')}"))
            if item.get("error"):
                lines.append(design.bullet(f"{G['failed']} {safe_text(item.get('error'))}"))
        lines.append(design.note(provider.get("note") or ""))
        lines.append(design.note(
            "Provider domains are public sites. The local hotspot name itself "
            "still requires an authorized local vantage to verify."
        ))
        lines.append(design.note(
            "Run Host Scanner on a provider domain for a full assessment."
        ))
        lines.append("")
        lines.extend(design.footer())
        return "\n".join(lines)

    if section == "engines":
        engines = _engines_enabled(payload)
        lines.append(design.category(G["tech"], "Investigation Engines"))
        snapshot = (engines.get("health") or {}).get("engines") or []
        capabilities = engines.get("capabilities") or {}
        for item in snapshot:
            name = item.get("engine")
            capability = capabilities.get(name) or {}
            state = (
                "OPERATIONAL" if item.get("operational")
                else "VERSION PROBE FAILED" if item.get("installed")
                else "NOT INSTALLED"
            )
            parts = [
                f"{item.get('version') or 'version unknown'}",
                state,
                f"role {str(item.get('role') or 'unknown').replace('_', ' ')}",
                f"priority {item.get('priority') or capability.get('priority')}",
            ]
            if item.get("pinned") is True:
                parts.append(
                    "pinned" + (f" ({item['pin_method']})" if item.get("pin_method") else " connection")
                )
            elif item.get("pinned") is False:
                parts.append("peer address not asserted")
            lines.append(design.field(name, " · ".join(parts)))
        if not snapshot:
            for name, item in capabilities.items():
                lines.append(design.field(
                    name,
                    f"{item.get('version') or 'version unknown'} · "
                    f"{'AVAILABLE' if item.get('available') else 'NOT INSTALLED'} "
                    f"· priority {item.get('priority')}",
                ))
        triage = engines.get("triage") or {}
        lines.append("")
        lines.append(design.category(G["request"], "This Session"))
        lines.append(design.field("Batch engine", triage.get("engine") or "not used"))
        lines.append(design.field("Triage targets", triage.get("targets", 0)))
        lines.append(design.field("Batch responses", triage.get("responded", 0)))
        lines.append(design.field("Confirmed by re-check", len(engines.get("verified") or [])))
        lines.append(design.field("Detail records", len(engines.get("enriched") or [])))
        lines.append(design.field("API inspections", len(engines.get("api") or [])))
        lines.append(design.field("Requests measured", engines.get("requests", 0)))
        lines.append(design.field("Measured duration", f"{engines.get('duration_ms', 0)} ms"))
        if triage.get("error"):
            lines.append(design.field(f"{G['warning']} Batch engine", triage["error"]))
        if engines.get("verified"):
            lines.append(design.bullet(
                f"{G['verified']} Confirmed: " + ", ".join(engines["verified"][:8])
            ))
        if engines.get("disagreements"):
            lines.append(design.category(G["security"], "Engine Disagreement"))
            for finding in engines["disagreements"][:5]:
                lines.append(design.bullet(
                    f"{finding.get('host') or finding.get('target') or ''} · "
                    f"{safe_text(finding.get('detail'))[:180]}"
                ))
        else:
            lines.append(design.note("No engine disagreement was recorded for this session."))
        lines.append(design.note(
            "Engines are chosen by role: curl for detailed requests, the batch "
            "engine for triage, HTTPie for JSON/API evidence, Wget2 for public "
            "resources, reqwest or aiohttp for asynchronous work and oha for "
            "administrator benchmarks. The candidate validator remains the only "
            "classifier."
        ))
        lines.append("")
        lines.extend(design.footer())
        return "\n".join(lines)

    if section == "relationships":
        edges = [item for item in graph.get("edges") or [] if isinstance(item, dict)]
        lines.append(design.category(G["redirect"], "Infrastructure Relationships"))
        lines.append(design.field("Links", len(edges)))
        if not edges:
            lines.append(design.note("No relationship edge was built from this session."))
        for edge in edges[:18]:
            relation = str(edge.get("relation") or "related").replace("_", " ")
            status = edge.get("status") or "CONFIRMED"
            lines.append(design.bullet(
                f"{edge.get('source')} → {relation} → {edge.get('target')} "
                f"({status}, {edge.get('confidence')})"
            ))
            for evidence_text in (edge.get("evidence") or [])[:1]:
                lines.append(design.note(safe_text(evidence_text)))
        lines.append(design.note(
            "A shared address or certificate is correlation evidence, not "
            "proof of common ownership."
        ))
        lines.append("")
        lines.extend(design.footer())
        return "\n".join(lines)

    if section == "portal":
        portal = intel.get("captive_portal") or {}
        lines.append(design.category(G["security"], "Captive Portal & Namespace"))
        lines.append(design.field("Status", portal.get("status") or "NOT TESTED"))
        if portal.get("original_url"):
            lines.append(design.field(f"{G['start']} Original", safe_url(portal.get("original_url"))))
        if portal.get("final_url"):
            lines.append(design.field(f"{G['destination']} Final", safe_url(portal.get("final_url"))))
        if portal.get("portal_host"):
            lines.append(design.field(f"{G['host']} Portal host", portal.get("portal_host")))
        if portal.get("status_code") is not None:
            lines.append(design.field(f"{G['status']} Response", portal.get("status_code")))
        if portal.get("expected_status") is not None:
            lines.append(design.field("Expected status", portal.get("expected_status")))
        if portal.get("indicators"):
            lines.append(design.category(G["evidence"], "Interception Evidence"))
            for item in portal.get("indicators"):
                lines.append(design.bullet(safe_text(item)))
        if portal.get("embedded_hosts"):
            lines.append(design.field(
                f"{G['host']} Embedded hosts",
                ", ".join(portal.get("embedded_hosts")[:12]),
            ))
        embedded_scans = intel.get("embedded_host_scans") or []
        if embedded_scans:
            checked = sum(1 for item in embedded_scans if item.get("probed"))
            lines.append(design.field("Embedded hosts checked", f"{checked}/{len(embedded_scans)}"))
            for item in embedded_scans[:15]:
                status = f" · HTTP {item.get('status')}" if item.get("status") is not None else ""
                provider = f" · {item.get('cloud_provider')}" if item.get("cloud_provider") else ""
                lines.append(design.bullet(
                    f"{item.get('host')} · {item.get('state')}{status}{provider}"
                ))
                if item.get("error"):
                    lines.append(design.note(safe_text(item.get("error"))))
        lines.append(design.note(portal.get("note") or "No portal conclusion was recorded."))
        local = [
            item for item in candidates(payload)
            if item.get("local_namespace")
        ]
        if local:
            lines.append(design.category(G["network"], "Local / Non-Public Names"))
            for item in local[:10]:
                lines.append(design.bullet(
                    f"{item.get('host')} · {item.get('namespace')} · {item.get('namespace_note')}"
                ))
        lines.append("")
        lines.extend(design.footer())
        return "\n".join(lines)

    if section == "history":
        lines.append(design.category(G["history"], "Historical Changes"))
        if not history:
            lines.append(design.note("No earlier completed discovery was available for comparison."))
        else:
            lines.append(design.field("Previous observation", history.get("old_observed_at")))
            lines.append(design.field("Current observation", history.get("new_observed_at")))
            for item in history.get("summary") or []:
                lines.append(design.bullet(item))
            if history.get("new_hosts"):
                lines.append(design.field("New hosts", ", ".join(history["new_hosts"][:12])))
            if history.get("removed_hosts"):
                lines.append(design.field("Removed hosts", ", ".join(history["removed_hosts"][:12])))
            for change in (history.get("status_changes") or [])[:8]:
                lines.append(design.bullet(
                    f"{change.get('host')}: {change.get('old')} → {change.get('new')}"
                ))
            lines.append(design.note(history.get("note") or ""))
        lines.append("")
        lines.extend(design.footer())
        return "\n".join(lines)

    analytics = result.get("analytics") or {}
    lines.append(design.category(G["request"], "Response Intelligence"))
    lines.append(design.field("Vantage", intel.get("vantage") or "production VPS"))
    lines.append(design.field("Observed at", intel.get("observed_at")))
    resource_count = len(intel.get("resources") or [])
    lines.append(design.field("Resources", analytics.get("resources_fetched", resource_count)))
    lines.append(design.field(
        "Resources answered",
        analytics.get("resources_ok", sum(
            1 for item in intel.get("resources") or []
            if isinstance(item, dict) and item.get("status") is not None
        )),
    ))
    lines.append(design.field("References", analytics.get("unique_references", 0)))
    lines.append(design.field("Unique hosts", analytics.get("unique_hosts", 0)))
    lines.append(design.field("Subdomain references", len(intel.get("subdomain_hosts") or [])))
    lines.append(design.field("Related infrastructure", len(intel.get("related_hosts") or [])))
    embedded_counts = _embedded_counts(intel, analytics)
    if embedded_counts["embedded_hosts"]:
        lines.append(design.field(
            "Embedded hosts checked",
            f"{embedded_counts['embedded_hosts_checked']}/{embedded_counts['embedded_hosts']}",
        ))
        lines.append(design.field(
            "Embedded hosts requiring local vantage",
            embedded_counts["embedded_hosts_local_only"],
        ))
    lines.append(design.field("Bytes downloaded", analytics.get("bytes_downloaded", 0)))
    lines.append("")
    lines.append(design.category(G["security"], "Interception"))
    portal = intel.get("captive_portal") or {}
    lines.append(design.field("Captive portal", portal.get("status") or "NOT TESTED"))
    lines.append(design.field("Infrastructure links", len(graph.get("edges") or [])))
    lines.extend(_confidence_lines(payload))
    lines.append("")
    lines.append(design.category(G["history"], "Comparison"))
    for item in (history.get("summary") or ["No earlier completed discovery."]):
        lines.append(design.bullet(item))
    lines.append("")
    lines.append(design.note(
        "This view reports observations. It does not claim that a referenced "
        "host is operational and does not assign ownership from shared "
        "infrastructure."
    ))
    lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def full_report(payload):
    """A complete, organized discovery report for preview and exports."""
    payload = _payload(payload)
    result = discovery_result(payload)
    domain = result.get("domain") or _payload(payload).get("domain")
    meta = f"TARGET {domain}"
    if payload.get("job_id"):
        meta += f" · SESSION {payload.get('job_id')}"
    lines = [
        design.BRAND,
        design.RULE,
        f"{G['discovery']} FULL SUBDOMAIN DISCOVERY REPORT",
        design.note(meta),
        "",
    ]
    counts = _counts(payload)
    lines.append(design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "1. Domain Summary"))
    if payload.get("status") == "CANCELLED" or result.get("cancelled"):
        lines.append(design.field(f"{G['cancel']} Discovery state", "CANCELLED · partial evidence"))
    lines.append(design.field("Target", domain))
    lines.append(design.field("Registrable domain", result.get("registrable_domain")))
    lines.append(design.field("Observed at", result.get("observed_at")))
    lines.append(design.field("Candidates", counts["candidates"]))
    lines.append(design.field((_emoji_get('ui.verified_working_584c8a', '⭐') + " Verified working"), counts["verified"]))
    lines.append(design.field((_emoji_get('ui.qualified_priority_1c7541', '🔥') + " Qualified priority"), counts["priority"]))
    lines.append(design.field((_emoji_get('ui.glyph_warning_b67de3', '⚠️') + " Unverified"), counts["unverified"]))
    lines.append(design.field((_emoji_get('ui.working_limited_evidence_49426d', '🟦') + " Working — limited evidence"), counts["limited"]))
    lines.append(design.field((_emoji_get('ui.inconclusive_d762da', '🟠') + " Inconclusive"), counts["inconclusive"]))
    lines.append(design.field((_emoji_get('ui.rejected_not_working_10d260', '❌') + " Rejected / not working"), counts["rejected"]))
    lines.append(design.field("Rejected records", counts["rejected_records"]))
    lines.append("")

    lines.append(design.category((_emoji_get('ui.glyph_direct_hit_ee3533', '🎯')), "2. Source Coverage"))
    for name, count in (result.get("sources") or {}).items():
        lines.append(design.field(name.title(), count))
    lines.append(design.note(
        "Private and unindexed names may not appear in any public source."
    ))
    lines.append("")

    lines.append(design.category((_emoji_get('ui.glyph_direct_hit_ee3533', '🎯')), "3. Required Priority Checks"))
    for item in priority_candidates(payload):
        lines.append(design.bullet(
            f"{category_mark(item)} {item.get('host')} — {candidate_label(item)}"
        ))
    if not priority_candidates(payload):
        lines.append(design.note("No priority rule applies to this target."))
    lines.append("")

    # Required priority checks are already listed above; do not repeat the
    # same hostnames in the qualified group.  Other discovered hosts that
    # qualify are still shown here.
    required_hosts = {
        item.get("host") for item in priority_candidates(payload)
    }
    groups = (
        ("4. Qualified Priority Hosts", [
            item for item in candidates(payload)
            if is_priority(item) and item.get("host") not in required_hosts
        ]),
        ("5. Verified Working Subdomains", [
            item for item in candidates(payload)
            if str(item.get("status") or "").upper() == "LIVE" and not is_priority(item)
        ]),
        ("6. Working — Limited Evidence", [
            item for item in candidates(payload)
            if candidate_category(item) == LIMITED
        ]),
        ("7. Inconclusive", [
            item for item in candidates(payload)
            if candidate_category(item) == INCONCLUSIVE
        ]),
        ("8. Rejected / Not Working", [
            item for item in candidates(payload)
            if candidate_category(item) == REJECTED
        ]),
        ("9. Rejected", result.get("rejected") or []),
    )
    for title, rows in groups:
        lines.append(design.category(G["discovery"], title))
        if not rows:
            if title.startswith("4.") and required_hosts:
                lines.append(design.note(
                    "Priority-rule hosts are listed with their status in section 3."
                ))
            else:
                lines.append(design.note("None recorded."))
        for item in rows:
            if title.startswith("9."):
                lines.append(design.bullet(
                    f"{item.get('host')} — {item.get('reason') or 'rejected'}"
                ))
                continue
            lines.append(design.bullet(
                f"{category_mark(item)} {item.get('host')} — {candidate_label(item)}"
            ))
        lines.append("")

    lines.append(design.category("ℹ️", "10. Candidate Evidence"))
    for item in candidates(payload):
        lines.extend(_candidate_report_lines(item, payload))

    intel = _intel(payload)
    graph = _graph(payload)
    history = _history(payload)
    next_section = 11

    if intel:
        lines.append(design.category(G["request"], f"{next_section}. Response Intelligence"))
        resources = [item for item in intel.get("resources") or [] if isinstance(item, dict)]
        lines.append(design.field("Vantage", intel.get("vantage") or "production VPS"))
        lines.append(design.field("Observed at", intel.get("observed_at")))
        lines.append(design.field("Resources examined", len(resources)))
        lines.append(design.field("References extracted", len(intel.get("references") or [])))
        embedded_counts = _embedded_counts(intel, result.get("analytics"))
        if embedded_counts["embedded_hosts"]:
            lines.append(design.field(
                "Embedded hosts checked",
                f"{embedded_counts['embedded_hosts_checked']}/{embedded_counts['embedded_hosts']}",
            ))
            lines.append(design.field(
                "Embedded hosts requiring local vantage",
                embedded_counts["embedded_hosts_local_only"],
            ))
        if intel.get("subdomain_hosts"):
            lines.append(design.field("Subdomain references", ", ".join(intel["subdomain_hosts"][:12])))
        if intel.get("related_hosts"):
            lines.append(design.field("Related infrastructure", ", ".join(intel["related_hosts"][:12])))
        if intel.get("errors"):
            lines.append(design.field(
                f"{G['warning']} Resource errors",
                "; ".join(safe_text(item) for item in intel["errors"][:4]),
            ))
        for resource in resources[:8]:
            status = resource.get("status")
            lines.append(design.bullet(
                f"{safe_url(resource.get('url'))} · "
                f"HTTP {status if status is not None else 'NO RESPONSE'} "
                f"· {len(resource.get('references') or [])} references"
            ))
            if resource.get("error"):
                lines.append(design.bullet(f"{G['failed']} {safe_text(resource.get('error'))}"))
        lines.append("")
        next_section += 1

    provider = intel.get("provider_intel") or {}
    if provider:
        lines.append(design.category(
            G["provider"], f"{next_section}. Hotspot Provider Intelligence",
        ))
        lines.append(design.field(f"{G['provider']} Provider",
                                  provider.get("provider") or "WISPMAN"))
        lines.append(design.field(f"{G['network']} Target namespace",
                                  provider.get("namespace") or "LOCAL / NON-PUBLIC"))
        lines.append(design.field(f"{G['status']} Correlation",
                                  provider.get("status") or "INCONCLUSIVE"))
        lines.append(design.field(
            f"{G['request']} Provider domains",
            f"{provider.get('reachable', 0)}/{provider.get('tested', 0)} answered",
        ))
        for item in provider.get("domains") or []:
            if not isinstance(item, dict) or not item.get("host"):
                continue
            mark = _provider_mark(item)
            detail = (
                f"HTTP {item.get('status')}" if item.get("status") is not None
                else "NO RESPONSE"
            )
            if item.get("title"):
                detail += f" · {item.get('title')}"
            if item.get("server"):
                detail += f" · {item.get('server')}"
            lines.append(design.bullet(f"{mark} {item.get('host')} — {detail}"))
            if item.get("relation"):
                lines.append(design.bullet(f"{G['evidence']} {item.get('relation')}"))
        lines.append(design.note(provider.get("note") or ""))
        lines.append("")
        next_section += 1

    portal = intel.get("captive_portal") or {}
    local_names = [item for item in candidates(payload) if item.get("local_namespace")]
    if portal or local_names:
        lines.append(design.category(G["security"], f"{next_section}. Captive Portal & Namespace"))
        if portal:
            lines.append(design.field("Status", portal.get("status") or "NOT TESTED"))
            if portal.get("original_url"):
                lines.append(design.field(f"{G['start']} Original", safe_url(portal.get("original_url"))))
            if portal.get("final_url"):
                lines.append(design.field(f"{G['destination']} Final", safe_url(portal.get("final_url"))))
            if portal.get("portal_host"):
                lines.append(design.field(f"{G['host']} Portal host", portal.get("portal_host")))
            for indicator in portal.get("indicators") or []:
                lines.append(design.bullet(safe_text(indicator)))
        for item in local_names[:10]:
            lines.append(design.bullet(
                f"{item.get('host')} · {item.get('namespace')} · {item.get('namespace_note')}"
            ))
        lines.append("")
        next_section += 1

    if graph.get("edges"):
        lines.append(design.category(G["redirect"], f"{next_section}. Infrastructure Relationships"))
        for edge in (graph.get("edges") or [])[:15]:
            lines.append(design.bullet(
                f"{edge.get('source')} → {str(edge.get('relation') or '').replace('_', ' ')} "
                f"→ {edge.get('target')} ({edge.get('status')}, {edge.get('confidence')})"
            ))
        lines.append(design.note(
            "Shared infrastructure is correlation evidence, not ownership proof."
        ))
        lines.append("")
        next_section += 1

    if history:
        lines.append(design.category(G["history"], f"{next_section}. Historical Changes"))
        for item in history.get("summary") or []:
            lines.append(design.bullet(item))
        if history.get("new_hosts"):
            lines.append(design.field("New hosts", ", ".join(history["new_hosts"][:12])))
        if history.get("removed_hosts"):
            lines.append(design.field("Removed hosts", ", ".join(history["removed_hosts"][:12])))
        lines.append(design.note(history.get("note") or ""))
        lines.append("")
        next_section += 1

    engines = _engines_enabled(payload)
    if engines:
        lines.append(design.category(G["tech"], f"{next_section}. Investigation Engines"))
        triage = engines.get("triage") or {}
        lines.append(design.field("Batch engine", triage.get("engine") or "not used"))
        for name, item in (engines.get("capabilities") or {}).items():
            lines.append(design.bullet(
                f"{name} {item.get('version') or 'version unknown'} · "
                f"{'available' if item.get('available') else 'not installed'}"
            ))
        lines.append(design.field("Triage targets", triage.get("targets", 0)))
        lines.append(design.field("Batch responses", triage.get("responded", 0)))
        lines.append(design.field("Confirmed by re-check", len(engines.get("verified") or [])))
        lines.append(design.field("Requests measured", engines.get("requests", 0)))
        for finding in (engines.get("disagreements") or [])[:4]:
            lines.append(design.bullet(
                f"{G['warning']} {safe_text(finding.get('detail'))[:180]}"
            ))
        lines.append(design.note(
            "Classification stays with the candidate validator; engines add "
            "evidence and disagreement, never a shortcut."
        ))
        lines.append("")
        next_section += 1

    handoffs = payload.get("handoffs") or []
    if handoffs:
        lines.append(design.category((_emoji_get('ui.glyph_microscope_a4b7cd', '🔬')), f"{next_section}. Host Scanner Handoffs"))
        for item in handoffs:
            lines.append(design.bullet(
                f"{item.get('host')} — host scan {item.get('job_id')} "
                f"(discovery {item.get('discovery_ref') or payload.get('job_id')})"
            ))
        lines.append(design.note(
            "The handoff starts the existing Host Scanner with a new reference; "
            "the discovery result is not replaced."
        ))
        lines.append("")
        next_section += 1

    special = result.get("special_candidates") or []
    if special:
        lines.append(design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), f"{next_section}. Investigation Evidence"))
        for item in special:
            lines.append(design.bullet(
                f"{item.get('host')} — {item.get('source') or 'discovery source'}"
            ))
        lines.append(design.note(
            "Special candidates are stored for investigation and are not ordinary subdomain results."
        ))
        lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def inspection_report(payload, batch, scans):
    """Combined, per-host report for one inspect-all batch.

    ``scans`` maps each host scan reference to its stored Host Scanner result.
    A host is never rendered with another host's evidence, and a cancelled or
    uninspected host is listed as such rather than as a failed scan.
    """
    from bot.ui.host_report import full_report_text

    payload = _payload(payload)
    result = discovery_result(payload)
    batch = batch or {}
    selected = list(batch.get("selected") or [])
    records = list(batch.get("results") or [])
    lines = [
        design.BRAND,
        design.RULE,
        f"{G['discovery']} SUBDOMAIN INSPECTION REPORT",
        design.note(f"TARGET {result.get('domain') or payload.get('domain') or '-'}"),
        "",
        design.category((_emoji_get('ui.glyph_bar_chart_f63294', '📊')), "Batch Summary"),
        design.field("Discovery session", payload.get("job_id")),
        design.field("Eligible verified hosts", batch.get("eligible")),
        design.field("Batch limit", batch.get("limit") or 20),
        design.field("Selected for this batch", len(selected)),
        design.field("Inspected", batch.get("inspected")),
        design.field("Failed", batch.get("failed", 0)),
        design.field("Not inspected or cancelled", batch.get("not_inspected")),
        design.field("Batch state", "CANCELLED" if batch.get("cancelled") else "COMPLETED"),
        design.field("Started at", batch.get("started_at")),
        design.field("Finished at", batch.get("finished_at")),
        "",
        design.category(f"{G['candidates']}", "Selected Hosts"),
    ]
    if selected:
        for index, host in enumerate(selected, start=1):
            lines.append(design.bullet(f"{index}. {host}"))
    else:
        lines.append(design.note("No hosts were selected."))
    lines.append("")

    for index, record in enumerate(records, start=1):
        host = record.get("host") or "-"
        state = str(record.get("state") or "").upper()
        lines.append(design.category(G["host"], f"HOST {index}: {host}"))
        lines.append(design.field("Host scan reference", record.get("job_id") or "-"))
        if state == "CANCELLED":
            lines.append(design.field(f"{G['cancel']} Inspection", "CANCELLED before completion"))
            lines.append("")
            continue
        if state == "NOT INSPECTED":
            lines.append(design.field(f"{G['inconclusive']} Inspection", "NOT INSPECTED"))
            lines.append("")
            continue
        if state == "FAILED":
            lines.append(design.field(f"{G['failed']} Inspection", "FAILED"))
            lines.append("")
            continue
        scan = scans.get(record.get("job_id"))
        if not scan:
            lines.append(design.field(f"{G['warning']} Inspection", "Report unavailable"))
            lines.append("")
            continue
        lines.append(design.note("Individual Host Scanner evidence follows."))
        lines.append(full_report_text(scan))
        lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)
