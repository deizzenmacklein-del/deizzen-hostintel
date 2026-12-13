"""Standalone Subdomain Discovery presentation.

The dashboard and reports read the stored discovery payload, so every count,
hostname, source and status comes from the same validated candidate records as
the scanner.  A required priority candidate is shown as a check, while the
``PRIORITY`` label is reserved for a host that resolved and returned a real
HTTP response.
"""
from __future__ import annotations

import re

from bot.ui import design

G = design.GLYPH

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)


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
    "UNVERIFIED": "DNS only, not verified",
    "UNRESOLVED": "no DNS record",
    "UNAVAILABLE": "lookup unavailable",
}

CHECK_LABELS = {
    "submitted target": "submitted host",
    "priority rule": "priority rule",
    "candidate pattern": "candidate pattern",
    "certificate transparency": "certificate transparency",
    "dns": "DNS label",
    "page reference": "page reference",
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


def status_mark(status):
    return STATUS_MARKS.get(str(status or "").upper(), G["inconclusive"])


def status_word(status):
    return STATUS_WORDS.get(str(status or "").upper(), "status unknown")


def _last_http_status(candidate):
    evidence = (candidate or {}).get("http") or {}
    attempts = [a for a in (evidence.get("attempts") or []) if isinstance(a, dict)]
    statuses = [a.get("status") for a in attempts if isinstance(a.get("status"), int)]
    if statuses:
        return statuses[-1]
    value = evidence.get("status")
    return value if isinstance(value, int) else None


def is_priority(candidate):
    """Explicit priority, or the same strict evidence rule for older payloads."""
    if not isinstance(candidate, dict):
        return False
    if "priority" in candidate:
        return bool(candidate.get("priority"))
    return (
        str(candidate.get("status") or "").upper() == "LIVE"
        and bool(candidate.get("addresses"))
        and _last_http_status(candidate) is not None
    )


def candidate_label(candidate):
    if (candidate or {}).get("wildcard"):
        return "wildcard DNS, not attributed"
    if "not tested: discovery cancelled" in str((candidate or {}).get("error") or "").lower():
        return "NOT TESTED · discovery cancelled"
    status = str((candidate or {}).get("status") or "UNVERIFIED").upper()
    return "PRIORITY" if is_priority(candidate) else status_word(status)


def candidate_line(number, candidate):
    status = str(candidate.get("status") or "UNVERIFIED").upper()
    mark = status_mark(status)
    return f"{number}. {mark} {candidate.get('host')} — {candidate_label(candidate)}"


def numbered_candidates(payload):
    """``[(number, candidate)]`` in display order, priority hosts first."""
    rows = candidates(payload)
    ordered = sorted(
        rows,
        key=lambda item: (
            0 if is_priority(item) else 1,
            0 if str(item.get("kind") or "") in ("priority", "isp_ledger") else 1,
            str(item.get("host") or "").lower(),
        ),
    )
    return list(enumerate(ordered, start=1))


def priority_candidates(payload):
    return [item for _n, item in numbered_candidates(payload)
            if str(item.get("kind") or "") in ("priority", "isp_ledger")]


def verified_candidates(payload):
    return [item for item in candidates(payload)
            if str(item.get("status") or "").upper() == "LIVE"
            and not item.get("wildcard")]


def _counts(payload):
    result = discovery_result(payload)
    counts = result.get("counts") or {}
    rows = candidates(payload)
    priority = [item for item in rows if is_priority(item)]
    verified = [item for item in rows if str(item.get("status") or "").upper() == "LIVE"]
    unverified = [item for item in rows if str(item.get("status") or "").upper() == "UNVERIFIED"]
    failed = [item for item in rows if str(item.get("status") or "").upper() in ("UNRESOLVED", "UNAVAILABLE")]
    return {
        "candidates": counts.get("candidates", len(rows)),
        "priority_checks": len(priority_candidates(payload)),
        "priority": counts.get("priority", len(priority)),
        "verified": counts.get("verified", len(verified)),
        "unverified": counts.get("unverified", len(unverified)),
        "failed": counts.get("failed", len(failed)),
        "rejected": counts.get("rejected", len(result.get("rejected") or [])),
    }


def _group_lines(title, emoji, rows, payload, limit=12):
    if not rows:
        return []
    numbers = {id(item): number for number, item in numbered_candidates(payload)}
    lines = [design.category(emoji, title)]
    for item in rows[:limit]:
        lines.append(design.bullet(candidate_line(numbers.get(id(item), 0), item)))
    if len(rows) > limit:
        lines.append(design.note(f"…and {len(rows) - limit} more in the full report"))
    return lines


def dashboard(payload, page=1, per_page=8):
    """The discovery dashboard: real counts, grouped candidates, next actions."""
    payload = _payload(payload)
    result = discovery_result(payload)
    domain = result.get("domain") or _payload(payload).get("domain")
    job_id = _payload(payload).get("job_id")
    meta = f"TARGET {domain}"
    if job_id:
        meta += f" · SESSION {job_id}"
    lines = [*design.signature("Subdomain Discovery", meta=meta), ""]

    if _payload(payload).get("status") == "CANCELLED" or result.get("cancelled"):
        lines.append(design.field(f"{G['cancel']} Discovery state", "CANCELLED · partial evidence"))
        lines.append(design.note("Checks that did not finish are not verified results."))
        lines.append("")

    counts = _counts(payload)
    lines.append(design.category("📊", "Discovery Dashboard"))
    lines.append(design.field("Candidates", counts["candidates"]))
    lines.append(design.field("Priority checks", counts["priority_checks"]))
    lines.append(design.field("Qualified priority", counts["priority"]))
    lines.append(design.field(f"{G['verified']} Verified working", counts["verified"]))
    lines.append(design.field(f"{G['warning']} DNS only", counts["unverified"]))
    lines.append(design.field(f"{G['failed']} Failed or unresolved", counts["failed"]))
    lines.append(design.field(f"{G['inconclusive']} Rejected records", counts["rejected"]))
    total_candidates = counts["candidates"]
    if total_candidates > per_page:
        pages = max(1, (total_candidates + per_page - 1) // per_page)
        lines.append(design.field(
            f"{G['info']} Candidate buttons", f"page {page} of {pages}"
        ))
    if counts["verified"]:
        lines.append(design.field(
            f"{G['info']} Inspect-all batch",
            f"first {min(20, counts['verified'])} of {counts['verified']} verified hosts (limit 20)",
        ))
        lines.append(design.note(
            "Hosts outside a batch remain individually selectable on the candidate pages."
        ))
    lines.append("")

    rows = candidates(payload)
    priority_rows = [item for item in rows if is_priority(item)]
    priority_checks = priority_candidates(payload)
    working = [item for item in rows
               if str(item.get("status") or "").upper() == "LIVE"
               and not is_priority(item)]
    unverified = [item for item in rows
                  if str(item.get("status") or "").upper() == "UNVERIFIED"]
    failed = [item for item in rows
              if str(item.get("status") or "").upper() in ("UNRESOLVED", "UNAVAILABLE")]

    if priority_checks:
        lines.append(design.category(f"{G['candidates']}", "Required Priority Checks"))
        numbers = {id(item): number for number, item in numbered_candidates(payload)}
        for item in priority_checks:
            mark = status_mark(item.get("status"))
            lines.append(design.bullet(
                f"{numbers.get(id(item), 0)}. {mark} {item.get('host')} — "
                f"{candidate_label(item)}"
            ))
        lines.append(design.note(
            "A priority label requires DNS plus a real HTTP response."
        ))
        lines.append("")

    lines.extend(_group_lines("Qualified Priority Hosts", G["verified"], priority_rows, payload))
    if priority_rows:
        lines.append("")
    lines.extend(_group_lines("Verified Working Subdomains", G["verified"], working, payload))
    if working:
        lines.append("")
    lines.extend(_group_lines("DNS Only / Unverified", G["warning"], unverified, payload))
    if unverified:
        lines.append("")
    lines.extend(_group_lines("Failed / Unresolved", G["failed"], failed, payload))
    if failed:
        lines.append("")

    rejected = result.get("rejected") or []
    if rejected:
        lines.append(design.category(f"{G['inconclusive']}", "Rejected"))
        for item in rejected[:6]:
            lines.append(design.bullet(f"{item.get('host')} — {item.get('reason')}"))
        if len(rejected) > 6:
            lines.append(design.note(f"…and {len(rejected) - 6} more"))
        lines.append("")

    if not rows:
        lines.append(design.note("No candidates were discovered. Try another hostname."))
        lines.append("")

    lines.append(design.category("ℹ️", "Next Actions"))
    lines.append(design.note("Open a numbered finding for its DNS and HTTP evidence."))
    lines.append(design.note("Inspect all verified hosts, or open the full report."))
    lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def candidate_detail(payload, number):
    """One candidate's stored evidence, without inventing unavailable checks."""
    rows = numbered_candidates(payload)
    matches = [(n, item) for n, item in rows if n == number]
    if not matches:
        return None
    _number, item = matches[0]
    status = str(item.get("status") or "UNVERIFIED").upper()
    lines = [
        *design.signature("Subdomain Finding", meta=f"TARGET {item.get('host')}"),
        "",
        design.category("🌐", "Host"),
        design.field("Hostname", item.get("host")),
        design.field("Status", f"{status_mark(status)} {status_word(status)}"),
        design.field("Priority", "YES" if is_priority(item) else "NO"),
        design.field("Wildcard DNS", "YES — response not attributed" if item.get("wildcard") else "NO"),
        design.field("Kind", CHECK_LABELS.get(str(item.get("kind")), item.get("kind"))),
        design.field("Source", item.get("source")),
        design.field("Sources", item.get("sources")),
        design.field("Discovery level", item.get("level")),
        design.field("Discovered at", item.get("discovered_at")),
        "",
        design.category("🧭", "DNS Evidence"),
    ]
    addresses = item.get("addresses") or []
    if addresses:
        lines.append(design.field("Addresses", addresses))
    else:
        lines.append(design.field("Addresses", "No record"))
    error = item.get("error")
    if error:
        lines.append(design.field("Resolver result", str(error).upper()))
    lines.append("")
    lines.append(design.category("🌐", "HTTP / HTTPS Evidence"))
    http = item.get("http") or {}
    attempts = [a for a in (http.get("attempts") or []) if isinstance(a, dict)]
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
            if attempt.get("error"):
                lines.append(design.field(f"{G['failed']} {scheme} error",
                                          safe_text(attempt.get("error"))))
    elif http.get("responded"):
        lines.append(design.field("Response", "A response was observed"))
    else:
        lines.append(design.field("Response", "Not tested or no response"))
    lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def _reason(code):
    from http import HTTPStatus
    try:
        return HTTPStatus(int(code)).phrase
    except Exception:
        return ""


def _candidate_report_lines(item):
    status = str(item.get("status") or "UNVERIFIED").upper()
    lines = [
        design.category(status_mark(status), item.get("host")),
        design.field("Hostname", item.get("host")),
        design.field("Status", f"{status_mark(status)} {status_word(status)}"),
        design.field("Priority", "YES" if is_priority(item) else "NO"),
        design.field("Wildcard DNS", "YES — response not attributed" if item.get("wildcard") else "NO"),
        design.field("Kind", CHECK_LABELS.get(str(item.get("kind")), item.get("kind"))),
        design.field("Source", item.get("source")),
        design.field("Sources", item.get("sources")),
        design.field("Discovery level", item.get("level")),
        design.field("Discovered at", item.get("discovered_at")),
    ]
    addresses = item.get("addresses") or []
    lines.append(design.field("Addresses", addresses or "No record"))
    if item.get("error"):
        lines.append(design.field("Resolver result", str(item.get("error")).upper()))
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
    lines.append("")
    return lines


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
    lines.append(design.category("🌐", "1. Domain Summary"))
    if payload.get("status") == "CANCELLED" or result.get("cancelled"):
        lines.append(design.field(f"{G['cancel']} Discovery state", "CANCELLED · partial evidence"))
    lines.append(design.field("Target", domain))
    lines.append(design.field("Registrable domain", result.get("registrable_domain")))
    lines.append(design.field("Observed at", result.get("observed_at")))
    lines.append(design.field("Candidates", counts["candidates"]))
    lines.append(design.field("Qualified priority", counts["priority"]))
    lines.append(design.field("Verified working", counts["verified"]))
    lines.append(design.field("Unverified", counts["unverified"]))
    lines.append(design.field("Failed or unresolved", counts["failed"]))
    lines.append(design.field("Rejected", counts["rejected"]))
    lines.append("")

    lines.append(design.category("🎯", "2. Source Coverage"))
    for name, count in (result.get("sources") or {}).items():
        lines.append(design.field(name.title(), count))
    lines.append(design.note(
        "Private and unindexed names may not appear in any public source."
    ))
    lines.append("")

    lines.append(design.category("🎯", "3. Required Priority Checks"))
    for item in priority_candidates(payload):
        lines.append(design.bullet(
            f"{status_mark(item.get('status'))} {item.get('host')} — "
            f"{candidate_label(item)}"
        ))
    if not priority_candidates(payload):
        lines.append(design.note("No priority rule applies to this target."))
    lines.append("")

    groups = (
        ("4. Qualified Priority Hosts", [item for item in candidates(payload) if is_priority(item)]),
        ("5. Verified Working Subdomains", [
            item for item in candidates(payload)
            if str(item.get("status") or "").upper() == "LIVE" and not is_priority(item)
        ]),
        ("6. DNS Only / Unverified", [
            item for item in candidates(payload)
            if str(item.get("status") or "").upper() == "UNVERIFIED"
        ]),
        ("7. Failed / Unresolved", [
            item for item in candidates(payload)
            if str(item.get("status") or "").upper() in ("UNRESOLVED", "UNAVAILABLE")
        ]),
        ("8. Rejected", result.get("rejected") or []),
    )
    for title, rows in groups:
        lines.append(design.category(G["discovery"], title))
        if not rows:
            lines.append(design.note("None recorded."))
        for item in rows:
            if title.startswith("8."):
                lines.append(design.bullet(
                    f"{item.get('host')} — {item.get('reason') or 'rejected'}"
                ))
                continue
            lines.append(design.bullet(
                f"{status_mark(item.get('status'))} {item.get('host')} — "
                f"{candidate_label(item)}"
            ))
        lines.append("")

    lines.append(design.category("ℹ️", "9. Candidate Evidence"))
    for item in candidates(payload):
        lines.extend(_candidate_report_lines(item))

    special = result.get("special_candidates") or []
    if special:
        lines.append(design.category("⚠️", "10. Investigation Evidence"))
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
        design.category("📊", "Batch Summary"),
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
