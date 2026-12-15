"""Source health tracking."""
from datetime import datetime, timezone


_SOURCE_HEALTH = {}


def record_source(name, status, error=None):
    _SOURCE_HEALTH[name] = {
        "status": status,
        "error": error,
        "last_checked": datetime.now(timezone.utc).isoformat(),
    }


def get_source_health():
    return dict(_SOURCE_HEALTH)


def summarize_sources():
    out = {}
    for name, info in _SOURCE_HEALTH.items():
        out[name] = info.get("status")
    return out