"""Cache of recent scan results for interactive Telegram navigation.

Memory holds the hot copy.  On a miss, ``load_scan`` rebuilds the entry from
``scan_jobs.result_json`` so navigation survives a restart.
"""
_CACHE = {}
_MAX = 200


def store_scan(job_id, kind, result, report_text=None, summary=None, user_id=None,
               data_class=None):
    if len(_CACHE) >= _MAX:
        # evict oldest
        try:
            oldest = next(iter(_CACHE))
            del _CACHE[oldest]
        except Exception:
            pass
    _CACHE[job_id] = {
        "job_id": job_id,
        "kind": kind,
        "result": result,
        "report": report_text,
        "summary": summary,
        "user_id": user_id,
        "data_class": data_class or (result or {}).get("data_class"),
    }
    return job_id


def get_scan(job_id):
    return _CACHE.get(job_id)


def has_scan(job_id):
    return job_id in _CACHE


def list_scans():
    return list(_CACHE.keys())


def clear_cache():
    _CACHE.clear()


def is_owner(job_id, user_id):
    cached = _CACHE.get(job_id)
    if not cached:
        return False
    owner = cached.get("user_id")
    if owner is None:
        return True
    return owner == user_id


async def load_scan(job_id):
    """Return a cached scan, or rebuild it from persistent storage.

    Returns None when the job is unknown or has no stored result.  The caller
    must still enforce ownership with the returned ``user_id``.
    """
    cached = get_scan(job_id)
    if cached:
        return cached
    try:
        import json
        from database.db import get_db
        db = await get_db()
        row = await db.fetchone(
            "SELECT job_id, user_telegram_id, scan_type, target, result_json, result_summary "
            "FROM scan_jobs WHERE job_id=?",
            (job_id,),
        )
    except Exception:
        return None
    if not row or not row.get("result_json"):
        return None
    try:
        result = json.loads(row["result_json"])
    except Exception:
        return None
    if not isinstance(result, dict) or not result:
        return None
    kind = row.get("scan_type") or "HOST_SCAN"
    entry = store_scan(
        job_id,
        kind,
        result,
        report_text=None,
        summary=row.get("result_summary"),
        user_id=row.get("user_telegram_id"),
        data_class="CACHED INTELLIGENCE",
    )
    return get_scan(entry)
