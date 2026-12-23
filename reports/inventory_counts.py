"""One counting contract shared by every report format.

Rows are grouped by their primary verification state:
``discovered = verified + unverified + rejected``.

Priority is an extra classification on a verified host only.  It is always a
subset of verified; a priority row that is not verified raises an error.
"""
from discovery.verification import candidate_is_confirmed_nxdomain


def count_inventory_records(records):
    """Count structured host/subdomain records and enforce reconciliation."""
    verified = 0
    unverified = 0
    rejected = 0
    priority = 0
    total = 0
    for record in records or []:
        total += 1
        state = str((record or {}).get("verification") or "UNVERIFIED").upper()
        if state == "VERIFIED":
            verified += 1
        elif state == "UNVERIFIED":
            unverified += 1
        elif state == "REJECTED":
            rejected += 1
        else:
            raise ValueError("Unknown verification state: %s" % state)
        if bool((record or {}).get("priority")):
            if state != "VERIFIED":
                raise ValueError("Priority record must be verified")
            priority += 1
    discovered = total
    if discovered != verified + unverified + rejected:
        raise ValueError("Discovered count does not reconcile with categories")
    if priority > verified:
        raise ValueError("Priority hosts must be a subset of verified hosts")
    return {
        "discovered": discovered,
        "verified": verified,
        "unverified": unverified,
        "rejected": rejected,
        "priority": priority,
        "priority_subset_of_verified": True,
    }


def host_scan_counts(scan):
    """Return reconciled host-scan counts from the structured inventory."""
    from reports.xlsx_report import _host_inventory_records

    records = _host_inventory_records(scan)
    return records["counts"]


def discovery_counts(payload):
    """Return reconciled discovery counts from the same candidate classifier."""
    from bot.ui import discovery_view as dv

    payload = payload or {}
    result = payload.get("discovery") if isinstance(payload.get("discovery"), dict) else {}
    rows = [item for _number, item in dv.numbered_candidates(payload)]
    seen = set()
    verified = priority = unverified = rejected = 0
    for item in rows:
        host = str(item.get("host") or "").strip().lower()
        if host and host in seen:
            continue
        if host:
            seen.add(host)
        category = dv.candidate_category(item)
        status = str(item.get("status") or "").upper()
        if status == "LIVE" and not item.get("captive") and not (
            item.get("wildcard") and not item.get("wildcard_distinct")
        ):
            verified += 1
            if dv.is_priority(item):
                priority += 1
        elif category == dv.REJECTED:
            rejected += 1
        else:
            unverified += 1

    # Rejected list entries that are not already candidates are still real
    # rejected records and must reconcile with the exported rows.
    for item in result.get("rejected") or []:
        if isinstance(item, dict):
            host = str(item.get("host") or "").strip().lower()
            if not host:
                continue
            if host in seen:
                continue
            seen.add(host)
            if candidate_is_confirmed_nxdomain(item) or str(item.get("reason") or "").strip():
                rejected += 1
            else:
                unverified += 1
    discovered = verified + unverified + rejected
    if discovered != len(seen):
        raise ValueError("Discovery discovered count does not reconcile")
    if priority > verified:
        raise ValueError("Priority hosts must be a subset of verified hosts")
    return {
        "discovered": discovered,
        "verified": verified,
        "unverified": unverified,
        "rejected": rejected,
        "priority": priority,
        "priority_subset_of_verified": True,
    }
