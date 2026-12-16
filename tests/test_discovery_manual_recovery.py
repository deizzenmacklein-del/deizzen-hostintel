"""Manual stale recovery protects active Subdomain Discovery scans."""
import json

import pytest

from database.db import get_db, now_iso
from workers.foreground_jobs import register_foreground_job, unregister_foreground_job

OLD = "2020-01-01T00:00:00+00:00"


class FakeMessage:
    def __init__(self):
        self.message_id = 1
        self.replies = []
        self.edits = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_text(self, text=None, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self


class FakeUpdate:
    def __init__(self):
        self.effective_user = type("User", (), {"id": 1001})()
        self.effective_message = FakeMessage()
        self.message = self.effective_message


async def _scan(db, job_id, scan_type="HOST_SCAN", status="RUNNING", **extra):
    data = {
        "job_id": job_id, "user_telegram_id": 1001,
        "scan_type": scan_type, "target": "example.com",
        "status": status, "mode": "auto", "created_at": OLD,
        "started_at": OLD, "worker_id": None,
    }
    data.update(extra)
    await db.insert("scan_jobs", data)


@pytest.mark.asyncio
async def test_manual_stale_recovery_protects_discovery_active_and_background_scans():
    from bot.handlers import system_admin

    db = await get_db()
    await _scan(db, "SCAN-DISC-ACTIVE", scan_type="DISCOVERY")
    await _scan(db, "SCAN-STALE-HOST")
    await _scan(db, "SCAN-FG-ACTIVE")
    await _scan(db, "SCAN-BG-ACTIVE")
    register_foreground_job("SCAN-FG-ACTIVE")
    await db.insert("background_jobs", {
        "job_id": "BG-ACTIVE-LINK", "owner_telegram_id": 1001,
        "job_type": "scan_retry", "target": "example.com",
        "payload": json.dumps({"scan_job_id": "SCAN-BG-ACTIVE"}),
        "status": "PENDING", "priority": 5, "attempts": 0,
        "max_attempts": 3, "created_at": OLD,
    })
    try:
        q = FakeUpdate().effective_message
        await system_admin.maintenance_stale_confirm(q, 1001)
        text = q.edits[-1][0]
        rows = {
            row["job_id"]: row["status"]
            for row in await db.fetchall(
                "SELECT job_id, status FROM scan_jobs ORDER BY job_id"
            )
        }
        assert rows["SCAN-DISC-ACTIVE"] == "RUNNING"
        assert rows["SCAN-STALE-HOST"] == "INTERRUPTED"
        assert rows["SCAN-FG-ACTIVE"] == "RUNNING"
        assert rows["SCAN-BG-ACTIVE"] == "RUNNING"
        lowered = text.lower()
        assert "discovery scans protected" in lowered
        assert "active scans protected" in lowered
        assert "subdomain discovery scans were not interrupted" in lowered
        audit = await db.fetchone(
            "SELECT details FROM audit_logs WHERE action='stale_scans_interrupted' "
            "ORDER BY id DESC LIMIT 1",
        )
        assert "protected_discovery=1" in audit["details"]
        assert "skipped_active=2" in audit["details"]

        # Repeated manual recovery does not disturb any protected scan.
        q2 = FakeUpdate().effective_message
        await system_admin.maintenance_stale_confirm(q2, 1001)
        after = {
            row["job_id"]: row["status"]
            for row in await db.fetchall("SELECT job_id, status FROM scan_jobs")
        }
        assert after["SCAN-DISC-ACTIVE"] == "RUNNING"
        assert after["SCAN-FG-ACTIVE"] == "RUNNING"
        assert after["SCAN-BG-ACTIVE"] == "RUNNING"
        assert after["SCAN-STALE-HOST"] == "INTERRUPTED"
        audit2 = await db.fetchone(
            "SELECT details FROM audit_logs WHERE action='stale_scans_interrupted' "
            "ORDER BY id DESC LIMIT 1",
        )
        assert "interrupted=0" in audit2["details"]
    finally:
        unregister_foreground_job("SCAN-FG-ACTIVE")


@pytest.mark.asyncio
async def test_stale_inspection_lists_only_non_discovery_scans_and_explains_protection():
    from bot.handlers import system_admin

    db = await get_db()
    await _scan(db, "SCAN-DISC-LIST", scan_type="DISCOVERY")
    await _scan(db, "SCAN-HOST-LIST")
    q = FakeUpdate().effective_message
    await system_admin.maintenance_stale(q, 1001)
    text = q.edits[-1][0]
    assert "SCAN-HOST-LIST" in text
    assert "SCAN-DISC-LIST" not in text
    assert "protected discovery scans" in text.lower()
    assert "discovery scans follow their own session lifecycle" in text.lower()
