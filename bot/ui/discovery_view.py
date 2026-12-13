"""Standalone Subdomain Discovery presentation.

The dashboard and reports read the stored discovery payload, so every count,
hostname, source and status comes from the same validated candidate records as
the scanner.  Discovery owns discovery only: its views are compact, and the
full technical assessment is an explicit Host Scanner handoff.

Three primary categories are presented: verified subdomains, qualified
priority hosts and rejected / not-working names.  Inconclusive or unverifiable
names keep their own category and are never forced into either verdict.
"""
from __future__ import annotations

import re

from bot.ui import design

G = design.GLYPH

_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

VERIFIED = "verified"
PRIORITY = "priority"
REJECTED = "rejected"
INCONCLUSIVE = "inconclusive"

CATEGORY_TITLES = {
    VERIFIED: ("✅", "Verified Subdomains"),
    PRIORITY: ("🎯", "Qualified Priority"),
    REJECTED: ("❌", "Rejected / Not Working"),
    INCONCLUSIVE: ("❔", "Unverified / Inconclusive"),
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
    "UNVERIFIED": "unverified · DNS only",
    "UNRESOLVED": "not working · no DNS record",
    "UNAVAILABLE": "unable to verify · DNS lookup failed",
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
    verified = str(candidate.get("status") or "").upper() == "LIVE"
    if "priority" in candidate:
        # Priority is an additional classification on top of verification; a
        # stale or malformed record can never make an unverified name priority.
        return bool(candidate.get("priority")) and verified
    return (
        verified
        and bool(candidate.get("addresses"))
        and _last_http_status(candidate) is not None
    )


def candidate_label(candidate):
    if (candidate or {}).get("wildcard"):
        if (candidate or {}).get("wildcard_distinct"):
            return "verified working · distinct from wildcard default"
        return "wildcard default · not attributed"
    if "not tested: discovery cancelled" in str((candidate or {}).get("error") or "").lower():
        return "NOT TESTED · discovery cancelled"
    status = str((candidate or {}).get("status") or "UNVERIFIED").upper()
    if is_priority(candidate):
        return "PRIORITY · verified working"
    return status_word(status)


def candidate_category(candidate):
    """The one primary category a candidate is counted under."""
    status = str((candidate or {}).get("status") or "UNVERIFIED").upper()
    if status == "LIVE":
        return PRIORITY if is_priority(candidate) else VERIFIED
    if status == "UNRESOLVED":
        return REJECTED
    return INCONCLUSIVE


def category_name(candidate):
    """The candidate's primary classification, for detail screens."""
    category = candidate_category(candidate)
    return {
        VERIFIED: "Verified working",
        PRIORITY: "Qualified priority",
        REJECTED: "Rejected / not working",
        INCONCLUSIVE: "Unverified / inconclusive",
    }.get(category, "Unverified / inconclusive")


def candidate_line(number, candidate):
    status = str(candidate.get("status") or "UNVERIFIED").upper()
    mark = status_mark(status)
    return f"{number}. {mark} {candidate.get('host')} — {candidate_label(candidate)}"


def _http_status_text(candidate):
    status = _last_http_status(candidate)
    if status is None:
        return None
    from http import HTTPStatus
    try:
        return f"{status} {HTTPStatus(int(status)).phrase}"
    except Exception:
        return str(status)


def candidate_summary(candidate):
    """Compact evidence for a category list: status, IP and HTTP only."""
    bits = [candidate_label(candidate)]
    addresses = candidate.get("addresses") or []
    if addresses:
        bits.append(", ".join(str(value) for value in addresses[:2]))
    status = _http_status_text(candidate)
    if status:
        suffix = (
            " (wildcard default)"
            if candidate.get("wildcard") and not candidate.get("wildcard_distinct")
            else ""
        )
        bits.append("HTTP " + status + suffix)
    return " · ".join(bits)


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


def category_rows(payload, category):
    """Numbered rows for one primary category, in stable display order."""
    rows = numbered_candidates(payload)
    if category == VERIFIED:
        return [(n, item) for n, item in rows
                if str(item.get("status") or "").upper() == "LIVE"]
    if category == PRIORITY:
        return [(n, item) for n, item in rows if is_priority(item)]
    if category == REJECTED:
        return [(n, item) for n, item in rows
                if candidate_category(item) == REJECTED]
    return [(n, item) for n, item in rows
            if candidate_category(item) == INCONCLUSIVE]


def priority_candidates(payload):
    return [item for _n, item in numbered_candidates(payload)
            if str(item.get("kind") or "") in ("priority", "isp_ledger")]


def verified_candidates(payload):
    return [item for item in candidates(payload)
            if str(item.get("status") or "").upper() == "LIVE"
            and not (item.get("wildcard") and not item.get("wildcard_distinct"))]


def _counts(payload):
    result = discovery_result(payload)
    rows = candidates(payload)
    verified = [item for item in rows if str(item.get("status") or "").upper() == "LIVE"]
    priority = [item for item in rows if is_priority(item)]
    rejected = [item for item in rows if candidate_category(item) == REJECTED]
    inconclusive = [item for item in rows if candidate_category(item) == INCONCLUSIVE]
    return {
        "candidates": len(rows),
        "priority_checks": len(priority_candidates(payload)),
        "priority": len(priority),
        "verified": len(verified),
        "rejected": len(rejected),
        "inconclusive": len(inconclusive),
        "rejected_records": len(result.get("rejected") or []),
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
    lines.append(design.category("📊", "Discovery Dashboard"))
    lines.append(design.field(f"{G['host']} Root domain", domain))
    if job_id:
        lines.append(design.field(f"{G['reference']} Discovery reference", job_id))
    lines.append(design.field("Candidates", counts["candidates"]))
    lines.append(design.field(f"{G['verified']} Verified working", counts["verified"]))
    lines.append(design.field(f"{G['candidates']} Qualified priority", counts["priority"]))
    lines.append(design.field(f"{G['failed']} Rejected / not working", counts["rejected"]))
    lines.append(design.field(f"{G['inconclusive']} Unverified / inconclusive", counts["inconclusive"]))
    lines.append(design.field(f"{G['candidates']} Priority checks run", counts["priority_checks"]))
    lines.append(design.field(f"{G['warning']} Rejected records", counts["rejected_records"]))
    lines.append(design.field(
        f"{G['status']} Discovery status",
        "CANCELLED · partial evidence" if cancelled else "COMPLETED",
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
        "Verified and qualified priority hosts are selectable. Rejected names "
        "are listed as evidence and cannot be scanned."
    ))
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
    if category == INCONCLUSIVE:
        lines.append(design.note(
            "These names are unverified or inconclusive, not proven absent. "
            "Retry later or inspect them individually."
        ))
    lines.append("")
    if not shown:
        lines.append(design.note("No candidates in this category."))
    for number, item in shown:
        lines.append(design.bullet(
            f"{number}. {status_mark(item.get('status'))} {item.get('host')} — "
            f"{candidate_summary(item)}"
        ))
    lines.append("")
    if total_pages > 1:
        lines.append(design.field(f"{G['info']} Page", f"{page} of {total_pages}"))
        lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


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
    status = str(item.get("status") or "UNVERIFIED").upper()
    http = item.get("http") or {}
    attempts = [a for a in (http.get("attempts") or []) if isinstance(a, dict)]
    lines = [
        design.BRAND,
        design.RULE,
        design.category(G["domain"], "Subdomain Result"),
        design.note(f"TARGET {item.get('host')}"),
        "",
        design.category("🌐", "Host"),
        design.field("Hostname", item.get("host")),
        design.field("Status", f"{status_mark(status)} {status_word(status)}"),
        design.field("Classification", category_name(item)),
        design.field("Priority", "YES" if is_priority(item) else "NO"),
        design.field(
            "Wildcard DNS",
            (
                "YES — distinct response" if item.get("wildcard_distinct")
                else "YES — response not attributable" if item.get("wildcard")
                else "NO"
            ),
        ),
        "",
        design.category("🌍", "Network"),
    ]
    addresses = item.get("addresses") or []
    lines.append(design.field("IP", ", ".join(str(value) for value in addresses) or "No record"))
    if item.get("ptr"):
        lines.append(design.field("🔄 Reverse DNS", item.get("ptr")))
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
    lines.append(design.category("🌐", "HTTP / HTTPS"))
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
    lines.append("")
    lines.append(design.note(
        "Reverse DNS, provider and country appear when they were already "
        "collected. Open Run Host Scanner for the full technical report."
    ))
    lines.append("")
    lines.extend(design.footer())
    return "\n".join(lines)


def candidate_full_report(payload, number):
    """The full evidence report for one discovered hostname.

    This is still a discovery report: it explains how the name was found and
    verified, and never impersonates the Host Scanner's technical submenus.
    """
    rows = numbered_candidates(payload)
    matches = [(n, item) for n, item in rows if n == number]
    if not matches:
        return None
    _number, item = matches[0]
    host = item.get("host")
    lines = [
        design.BRAND,
        design.RULE,
        f"{G['discovery']} SUBDOMAIN FULL REPORT",
        design.note(f"TARGET {host}"),
        "",
    ]
    lines.extend(_candidate_report_lines(item))
    lines.append(design.category("ℹ️", "Classification"))
    lines.append(design.field("Category", category_name(item)))
    lines.append(design.field(
        "Verification rule",
        "A candidate is verified only by a real HTTP/HTTPS response; DNS alone "
        "is not enough. A wildcard default stays unverified.",
    ))
    if is_priority(item):
        lines.append(design.field(
            "Priority rule",
            "Verified and returned Host Scanner-level HTTP evidence.",
        ))
    elif str(item.get("status") or "").upper() == "LIVE":
        lines.append(design.field(
            "Priority rule",
            "Verified, but no separate priority evidence was recorded.",
        ))
    else:
        lines.append(design.field(
            "Priority rule",
            "Priority requires a verified live HTTP response.",
        ))
    attempts = ((item.get("http") or {}).get("attempts") or [])
    if attempts:
        lines.append("")
        lines.append(design.category(G["redirect"], "HTTP Attempts"))
        for attempt in attempts:
            scheme = str(attempt.get("scheme") or "http").upper()
            status = attempt.get("status")
            lines.append(design.bullet(
                f"{scheme} {status if status is not None else 'no status'} · "
                f"{safe_url(attempt.get('final_url')) or safe_url(attempt.get('url')) or 'no URL'}"
            ))
            for hop in attempt.get("redirects") or []:
                if not isinstance(hop, dict):
                    continue
                lines.append(design.bullet(
                    f"hop {hop.get('status') or '?'} -> "
                    f"{safe_url(hop.get('location')) or 'no destination'}"
                ))
    lines.append("")
    lines.append(design.note(
        "Run Host Scan for the full technical assessment of this hostname."
    ))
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
        design.field("Classification", category_name(item)),
        design.field("Priority", "YES" if is_priority(item) else "NO"),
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
    lines.append(design.field("Rejected / not working", counts["rejected"]))
    lines.append(design.field("Unverified / inconclusive", counts["inconclusive"]))
    lines.append(design.field("Rejected records", counts["rejected_records"]))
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
        ("6. Unverified / Inconclusive", [
            item for item in candidates(payload)
            if candidate_category(item) == INCONCLUSIVE
        ]),
        ("7. Rejected / Not Working", [
            item for item in candidates(payload)
            if candidate_category(item) == REJECTED
        ]),
        ("8. Rejected", result.get("rejected") or []),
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

    handoffs = payload.get("handoffs") or []
    if handoffs:
        lines.append(design.category("🔬", "10. Host Scanner Handoffs"))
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

    special = result.get("special_candidates") or []
    if special:
        lines.append(design.category("⚠️", "11. Investigation Evidence"))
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
