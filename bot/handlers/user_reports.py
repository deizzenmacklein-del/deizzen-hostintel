"""Report data for My Account.  The old My Reports screen was deleted.

Menu v3 draws All Reports, Last 7/30 Days, website target screens and scan
cards.  ``report_items`` stays as the shared data helper.
"""
from database.db import get_db


async def report_items(tg_id, query=None, kind=None, status=None):
    """All user scans in every status, newest first, with optional filters."""
    from bot.menu_v3 import user as u
    items = u._all_items(await u._scan_rows(tg_id), await u._image_rows(tg_id))
    query = str(query or "").strip().lower()
    kind = str(kind or "").strip().upper() or None
    status = str(status or "").strip().upper() or None
    filtered = []
    for item in items:
        if kind and item["kind"] != kind:
            continue
        if status and item["status"] != status:
            continue
        if query:
            haystack = " ".join(
                str(item.get(key) or "") for key in ("target", "job_id", "kind", "status")
            ).lower()
            if query not in haystack:
                continue
        filtered.append({
            "kind": item["kind"],
            "type": u._type_title(item["kind"])[1],
            "ref": item["job_id"],
            "target": item["target"],
            "status": item["status"],
            "created_at": item["created_at"],
            "open_cb": ("v3:acct:card:%s" % item["job_id"] if item["source"] == "scan"
                        else "image:open:%s" % item["job_id"]),
            "download_cb": "export:%s:menu" % item["job_id"],
            "source": item["source"],
        })
    return filtered
