"""System statistics derived only from persisted database records.

No temporary in-memory counter is a source of truth.  Each number is a COUNT
over the authoritative table, so a repeated /start or an extra OCR or child
stage cannot inflate it.
"""
from datetime import datetime, timedelta, timezone

from config.settings import Config
from database.db import get_db


async def _count(db, sql, params=()):
    row = await db.fetchone(sql, params)
    return int((row or {}).get("c") or 0)


async def system_statistics():
    """Return user, Image Scanner, Host Scanner and Discovery totals."""
    db = await get_db()
    days = max(1, int(getattr(Config, "ACTIVE_USER_DAYS", 30) or 30))
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
    users = {
        "total": await _count(db, "SELECT COUNT(*) c FROM users"),
        "approved": await _count(db, "SELECT COUNT(*) c FROM users WHERE state='APPROVED'"),
        "pending": await _count(db, "SELECT COUNT(*) c FROM users WHERE state='PENDING'"),
        "rejected": await _count(db, "SELECT COUNT(*) c FROM users WHERE state='REJECTED'"),
        "blocked": await _count(db, "SELECT COUNT(*) c FROM users WHERE state='BLOCKED'"),
        "suspended": await _count(db, "SELECT COUNT(*) c FROM users WHERE state='SUSPENDED'"),
        "active": await _count(
            db, "SELECT COUNT(*) c FROM users WHERE COALESCE(last_activity, updated_at) >= ?",
            (cutoff,),
        ),
        "new": await _count(db, "SELECT COUNT(*) c FROM users WHERE created_at >= ?", (cutoff,)),
    }
    image_scans = {
        "total": await _count(db, "SELECT COUNT(*) c FROM image_scans"),
        "completed": await _count(db, "SELECT COUNT(*) c FROM image_scans WHERE status='COMPLETED'"),
        "partial": await _count(db, "SELECT COUNT(*) c FROM image_scans WHERE status='PARTIAL'"),
        "failed": await _count(db, "SELECT COUNT(*) c FROM image_scans WHERE status='FAILED'"),
        "cancelled": await _count(db, "SELECT COUNT(*) c FROM image_scans WHERE status='CANCELLED'"),
        "interrupted": await _count(db, "SELECT COUNT(*) c FROM image_scans WHERE status='INTERRUPTED'"),
    }
    host_scans = {
        "total": await _count(db, "SELECT COUNT(*) c FROM scan_jobs WHERE scan_type='HOST_SCAN'"),
        "completed": await _count(db, "SELECT COUNT(*) c FROM scan_jobs WHERE scan_type='HOST_SCAN' AND status='COMPLETED'"),
        "failed": await _count(db, "SELECT COUNT(*) c FROM scan_jobs WHERE scan_type='HOST_SCAN' AND status='FAILED'"),
        "cancelled": await _count(db, "SELECT COUNT(*) c FROM scan_jobs WHERE scan_type='HOST_SCAN' AND status='CANCELLED'"),
    }
    discovery = {
        "total": await _count(db, "SELECT COUNT(*) c FROM scan_jobs WHERE scan_type='DISCOVERY'"),
        "completed": await _count(db, "SELECT COUNT(*) c FROM scan_jobs WHERE scan_type='DISCOVERY' AND status='COMPLETED'"),
        "verified_hosts": await _count(
            db, "SELECT COUNT(DISTINCT host) c FROM discovered_hosts WHERE resolved_ip IS NOT NULL AND resolved_ip != ''",
        ),
    }
    return {
        "users": users,
        "image_scans": image_scans,
        "host_scans": host_scans,
        "discovery": discovery,
    }
