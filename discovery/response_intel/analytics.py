"""Historical comparison and measured analytics for discovery sessions.

Comparisons use stored evidence from two real observations.  They never
rewrite the earlier record and never present a missing field as a change.
"""
from __future__ import annotations


def _result(payload):
    if not isinstance(payload, dict):
        return {}
    value = payload.get("discovery")
    return value if isinstance(value, dict) else payload


def _host_map(result):
    rows = {}
    for item in (result or {}).get("candidates") or []:
        if not isinstance(item, dict):
            continue
        host = str(item.get("host") or "").lower().rstrip(".")
        if host:
            rows[host] = item
    return rows


def _addresses(item):
    values = (item or {}).get("addresses") or []
    return sorted(str(value) for value in values if str(value).strip())


def _status(item):
    return str((item or {}).get("status") or "").upper()


def compare_discoveries(previous, current):
    """Compare two discovery payloads or results and return real changes."""
    old = _result(previous)
    new = _result(current)
    old_hosts = _host_map(old)
    new_hosts = _host_map(new)
    added = sorted(set(new_hosts) - set(old_hosts))
    removed = sorted(set(old_hosts) - set(new_hosts))
    status_changes = []
    address_changes = []
    classification_changes = []
    for host in sorted(set(old_hosts) & set(new_hosts)):
        before, after = old_hosts[host], new_hosts[host]
        if _status(before) != _status(after):
            status_changes.append({
                "host": host, "old": _status(before), "new": _status(after),
            })
        old_addresses, new_addresses = _addresses(before), _addresses(after)
        if old_addresses != new_addresses:
            address_changes.append({
                "host": host,
                "added": sorted(set(new_addresses) - set(old_addresses)),
                "removed": sorted(set(old_addresses) - set(new_addresses)),
            })
        old_category = before.get("namespace")
        new_category = after.get("namespace")
        if old_category != new_category:
            classification_changes.append({
                "host": host, "old": old_category, "new": new_category,
            })
    old_portal = (old.get("response_intel") or {}).get("captive_portal") or {}
    new_portal = (new.get("response_intel") or {}).get("captive_portal") or {}
    portal_changed = bool(old_portal.get("intercepted")) != bool(new_portal.get("intercepted"))
    old_resources = {
        str(item.get("url")) for item in (old.get("response_intel") or {}).get("resources") or []
        if isinstance(item, dict) and item.get("url")
    }
    new_resources = {
        str(item.get("url")) for item in (new.get("response_intel") or {}).get("resources") or []
        if isinstance(item, dict) and item.get("url")
    }
    summary = []
    if added:
        summary.append("NEW HOSTS: %d" % len(added))
    if removed:
        summary.append("REMOVED HOSTS: %d" % len(removed))
    if status_changes:
        summary.append("STATUS CHANGES: %d" % len(status_changes))
    if address_changes:
        summary.append("ADDRESS CHANGES: %d" % len(address_changes))
    if portal_changed:
        summary.append("CAPTIVE PORTAL STATE CHANGED")
    if old_resources != new_resources:
        summary.append("RESPONSE RESOURCE SET CHANGED")
    if not summary:
        summary.append("UNCHANGED")
    return {
        "available": bool(old),
        "old_observed_at": old.get("observed_at") or (previous or {}).get("timestamp"),
        "new_observed_at": new.get("observed_at") or (current or {}).get("timestamp"),
        "new_hosts": added,
        "removed_hosts": removed,
        "status_changes": status_changes,
        "address_changes": address_changes,
        "namespace_changes": classification_changes,
        "captive_portal_changed": portal_changed,
        "new_resources": sorted(new_resources - old_resources),
        "removed_resources": sorted(old_resources - new_resources),
        "summary": summary,
        "note": "This compares stored observations; it does not replace the earlier record.",
    }


def discovery_analytics(discovery, response_intel=None):
    """Measured counts for one discovery session, not estimates."""
    discovery = discovery or {}
    intel = response_intel or discovery.get("response_intel") or {}
    resources = [item for item in intel.get("resources") or [] if isinstance(item, dict)]
    references = [item for item in intel.get("references") or [] if isinstance(item, dict)]
    candidates = [item for item in discovery.get("candidates") or [] if isinstance(item, dict)]
    intel_analytics = intel.get("analytics") or {}
    embedded_scans = [
        item for item in intel.get("embedded_host_scans") or [] if isinstance(item, dict)
    ]
    embedded_hosts = intel_analytics.get("embedded_hosts")
    if embedded_hosts is None:
        embedded_hosts = len(embedded_scans)
    embedded_checked = intel_analytics.get("embedded_hosts_checked")
    if embedded_checked is None:
        embedded_checked = sum(1 for item in embedded_scans if item.get("probed"))
    embedded_local_only = intel_analytics.get("embedded_hosts_local_only")
    if embedded_local_only is None:
        embedded_local_only = sum(
            1 for item in embedded_scans
            if item.get("state") in ("LOCAL_NAMESPACE", "PRIVATE_NETWORK_HOST")
        )
    namespaces = {}
    for item in candidates:
        key = item.get("namespace") or "NOT CLASSIFIED"
        namespaces[key] = namespaces.get(key, 0) + 1
    return {
        "resources_requested": intel_analytics.get("resources_requested", len(resources)),
        "resources_fetched": len(resources),
        "resources_ok": sum(1 for item in resources if item.get("status") is not None),
        "resources_failed": sum(1 for item in resources if item.get("status") is None),
        "bytes_downloaded": sum(int(item.get("bytes") or 0) for item in resources),
        "unique_references": len(references),
        "unique_hosts": len({item.get("host") for item in references if item.get("host")}),
        "embedded_hosts": embedded_hosts,
        "embedded_hosts_checked": embedded_checked,
        "embedded_hosts_local_only": embedded_local_only,
        "candidates": len(candidates),
        "verified": sum(1 for item in candidates if str(item.get("status") or "").upper() == "LIVE"),
        "limited": sum(
            1 for item in candidates
            if item.get("namespace") == "LOCAL / NON-PUBLIC"
            or (str(item.get("status") or "").upper() == "UNVERIFIED"
                and (item.get("http") or {}).get("responded"))
        ),
        "captive_portal": bool((intel.get("captive_portal") or {}).get("intercepted")),
        "namespaces": namespaces,
        "measured": True,
    }
