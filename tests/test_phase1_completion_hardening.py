"""Phase 1 completion hardening regression tests (audit issues A-K)."""
import asyncio
import io
import json
import zipfile
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from database.db import get_db, now_iso


class _User:
    def __init__(self, uid=1001, username="admin"):
        self.id = uid
        self.username = username
        self.full_name = username


class _Message:
    _next = 5000

    def __init__(self, uid=1001):
        _Message._next += 1
        self.message_id = _Message._next
        self.chat_id = uid
        self.from_user = _User(uid)
        self.replies = []
        self.edits = []
        self.documents = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((document, filename))
        return self


class _Query:
    def __init__(self, data="", uid=1001, message=None):
        self.data = data
        self.from_user = _User(uid)
        self.message = message or _Message(uid)
        self.answers = []

    async def answer(self, *args, **kwargs):
        self.answers.append((args, kwargs))
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.message.documents.append((document, filename))
        return self.message


class _Context:
    def __init__(self, bot=None):
        self.user_data = {}
        self.bot = bot
        self.args = []


class _Update:
    def __init__(self, data, uid=1001, context=None):
        self.callback_query = _Query(data, uid)
        self.effective_user = _User(uid)
        self.message = _Message(uid)
        self.effective_message = self.message
        self._context = context


class _TextUpdate:
    def __init__(self, text, uid=1001):
        self.effective_user = _User(uid)
        self.message = _Message(uid)
        self.message.text = text
        self.effective_message = self.message


class _Bot:
    def __init__(self, fail_recipients=None, fail_times=None):
        self.documents = []
        self.messages = []
        self.fail_recipients = set(fail_recipients or [])
        self.fail_times = dict(fail_times or {})

    async def send_document(self, **kwargs):
        chat_id = kwargs.get("chat_id")
        if self.fail_times.get(chat_id, 0) > 0:
            self.fail_times[chat_id] -= 1
            raise RuntimeError("Telegram delivery failed")
        if chat_id in self.fail_recipients:
            raise RuntimeError("Telegram delivery failed")
        self.documents.append(dict(kwargs))
        return SimpleNamespace(message_id=9000 + len(self.documents))

    async def send_message(self, **kwargs):
        self.messages.append(dict(kwargs))
        return SimpleNamespace(message_id=8000 + len(self.messages))


def _screen_text(q):
    from bot.ui import design
    from bot.ui.formatting import plain
    parts = list(q.message.replies) + list(q.message.edits)
    return "\n".join(design.unstyle(plain(part[0])) for part in parts)


def _screen_markup(q):
    parts = list(q.message.replies) + list(q.message.edits)
    return parts[-1][1] if parts else None


def _calls(markup):
    if markup is None:
        return []
    return [
        button.callback_data for row in markup.inline_keyboard
        for button in row if button.callback_data
    ]


def _all_button_labels(q):
    markup = _screen_markup(q)
    if markup is None:
        return []
    return [button.text for row in markup.inline_keyboard for button in row]


async def _approved(tg_id, username="user"):
    from security.auth import create_user, set_user_state
    await create_user(tg_id, username=username, display_name=username)
    await set_user_state(tg_id, "APPROVED", actor_id=1001, reason="test")


def _host_result(job_id, host="example.com"):
    return {
        "job_id": job_id, "host": host, "target": host,
        "status": "SUCCESS", "timestamp": now_iso(), "data_class": "LIVE RESULT",
        "dns": {"A": {"values": ["93.184.216.34"], "status": "OK"},
                "AAAA": {"values": [], "status": "OK"},
                "MX": {"values": [], "status": "OK"},
                "NS": {"values": ["ns1.example.com"], "status": "OK"}},
        "http": {"http_status": 200, "https_status": 200,
                 "final_url": "https://%s/" % host, "scheme": "https"},
        "ip": "93.184.216.34", "ip_intel": {"country": "US", "isp": "Example"},
        "server_tech": {"technologies": ["nginx"]},
        "cdn": {"provider": None}, "errors": [],
        "tls_version": "TLSv1.3", "certificate_status": "CERTIFICATE VALID",
        "cert_issuer": "Example CA", "cert_subject": "CN=%s" % host,
        "cert_not_after": "2027-01-01T00:00:00+00:00",
    }


async def _seed_scan(job_id, scan_type="HOST_SCAN", target="example.com",
                     status="COMPLETED", result=None, user_id=1001,
                     created_at=None, result_json=None, options=None, mode="auto"):
    db = await get_db()
    result = result if result is not None else _host_result(job_id, target)
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": user_id, "scan_type": scan_type,
        "target": target, "status": status, "mode": mode, "options": options,
        "created_at": created_at or now_iso(),
        "started_at": created_at or now_iso(),
        "finished_at": created_at or now_iso(),
        "result_summary": "seed",
        "result_json": result_json if result_json is not None else json.dumps(result),
    })
    return result


# ---- A. Source Registry Source Detail --------------------------------------

@pytest.mark.asyncio
async def test_source_detail_imports_tls_exact_association_and_empty_state():
    from bot.handlers import source_registry
    db = await get_db()
    await db.insert("registry_entries", {
        "registry_number": 1, "host": "https://example.com/path",
        "resolved_ip": "93.184.216.34", "http_status": 200,
        "server_tech": "nginx", "first_discovered": now_iso(),
        "last_verified": now_iso(), "verification_status": "VERIFIED",
        "source_ref": "SRC-000001", "target_type": "URL", "origin": "test",
    })
    await db.insert("registry_entries", {
        "registry_number": 2, "host": "sub.example.com",
        "first_discovered": now_iso(), "verification_status": "VERIFIED",
        "source_ref": "SRC-000002",
    })
    await db.insert("registry_entries", {
        "registry_number": 3, "host": "bare.test",
        "first_discovered": now_iso(), "verification_status": "UNVERIFIED",
        "source_ref": "SRC-000003",
    })
    await db.insert("import_records", {
        "import_id": "IMP-1", "user_telegram_id": 1001, "module": "hosts",
        "source_format": "txt", "filename": "targets.txt",
        "content_hash": "hash-1", "status": "COMPLETED", "total_rows": 1,
        "accepted_rows": 1, "created_at": now_iso(),
    })
    await db.insert("import_items", {
        "import_id": "IMP-1", "item_number": 1, "raw_value": "example.com",
        "normalized_value": "example.com", "validation_status": "VALID",
        "created_at": now_iso(),
    })
    await _seed_scan("SCAN-good", target="https://example.com/path", status="COMPLETED")
    await _seed_scan("SCAN-bad", target="evil-example.com", status="COMPLETED",
                     result=_host_result("SCAN-bad", "evil-example.com"))
    await db.insert("discovery_sessions", {
        "session_id": "DISC-1", "user_telegram_id": 1001, "target": "example.com",
        "status": "COMPLETED", "created_at": now_iso(),
    })
    await db.insert("discovered_hosts", {
        "session_id": "DISC-1", "host": "example.com", "resolved_ip": "93.184.216.34",
        "http_status": 200, "classification": "LIVE", "discovered_at": now_iso(),
    })
    await db.insert("report_records", {
        "report_id": "RPT-SRC-1", "report_type": "HOST_SCAN",
        "reference": "SCAN-good", "target": "example.com",
        "owner_telegram_id": 1001, "format": "pdf", "status": "READY",
        "created_at": now_iso(),
    })

    q = _Query()
    await source_registry.show_detail(q, 1001, 1)
    text = _screen_text(q)
    assert "SOURCE DETAIL" in text
    assert "IMP-1" in text and "hosts" in text and "targets.txt" in text
    assert "SCAN-good" in text
    assert "SCAN-bad" not in text, "unrelated hostname scan must not be associated"
    assert "CERTIFICATE VALID" in text and "Example CA" in text
    assert "Stored historical evidence" in text
    assert "not a fresh TLS verification" in text
    assert "sub.example.com" in text
    assert "RPT-SRC-1" in text
    assert "DISC-1" in text

    q2 = _Query()
    await source_registry.show_detail(q2, 1001, 3)
    empty_text = _screen_text(q2)
    assert "SOURCE DETAIL" in empty_text
    assert "No related scans found" in empty_text
    assert "No stored TLS findings" in empty_text
    assert "No associated subdomain records found" in empty_text


# ---- B. Scheduled report execution -----------------------------------------

@pytest.mark.asyncio
async def test_schedule_crud_validation_and_timezone_dst():
    from bot.handlers import reporting_ops
    from reports.scheduled_execution import compute_next_run
    await reporting_ops.ensure_template()
    sid = await reporting_ops.save_schedule(
        1001,
        "Daily Host | HOST_SCAN | scan:SCAN-sched | 8201 | DAILY | txt | UTC | 09:00 | overview,dns | compact",
    )
    db = await get_db()
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (sid,))
    assert row["report_type"] == "HOST_SCAN"
    assert row["format"] == "txt"
    assert row["time_of_day"] == "09:00"
    assert row["timezone"] == "UTC"
    assert json.loads(row["config_json"])["sections"] == ["overview", "dns"]
    assert row["next_run_at"]

    await reporting_ops.edit_schedule(
        1001, sid,
        "Daily Host 2 | HOST_SCAN | scan:SCAN-sched | 8201,8202 | WEEKLY | csv | UTC | 10:30 | overview | detailed",
    )
    row = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (sid,))
    assert row["name"] == "Daily Host 2"
    assert row["format"] == "csv"
    assert row["recipients"] == "8201,8202"
    assert row["time_of_day"] == "10:30"
    q = _Query()
    await reporting_ops.toggle_schedule(q, 1001, sid)
    assert (await db.fetchone("SELECT enabled FROM scheduled_reports WHERE schedule_id=?", (sid,)))["enabled"] == 0
    await reporting_ops.toggle_schedule(q, 1001, sid)
    assert (await db.fetchone("SELECT enabled FROM scheduled_reports WHERE schedule_id=?", (sid,)))["enabled"] == 1
    await db.insert("scheduled_report_runs", {
        "run_id": "SRUN-KEEP", "schedule_id": sid, "scheduled_for": "2026-01-01T00:00:00+00:00",
        "status": "COMPLETED", "attempt": 1, "started_at": now_iso(),
        "created_at": now_iso(), "updated_at": now_iso(),
    })
    q2 = _Query()
    assert await reporting_ops.delete_schedule(q2, 1001, sid) is True
    assert await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id=?", (sid,)) is None
    assert await db.fetchone("SELECT * FROM scheduled_report_runs WHERE run_id='SRUN-KEEP'") is not None

    with pytest.raises(ValueError):
        await reporting_ops.save_schedule(1001, "Bad | HOST_SCAN | scan:X | abc | DAILY | pdf | UTC | 09:00")
    with pytest.raises(ValueError):
        await reporting_ops.save_schedule(1001, "Bad | NOPE | all | 8201 | DAILY | pdf | UTC | 09:00")
    with pytest.raises(ValueError):
        await reporting_ops.save_schedule(1001, "Bad | HOST_SCAN | all | 8201 | DAILY | pdf | Bad/Zone | 09:00")

    # 2026-03-08 is the US daylight-saving transition day.
    daily = {"frequency": "DAILY", "time_of_day": "09:00", "timezone": "America/New_York"}
    nxt = compute_next_run(daily, after=datetime(2026, 3, 7, 15, 0, tzinfo=timezone.utc))
    assert nxt == datetime(2026, 3, 8, 13, 0, tzinfo=timezone.utc)
    assert nxt.astimezone(__import__("zoneinfo").ZoneInfo("America/New_York")).hour == 9
    after = datetime(2026, 3, 8, 14, 0, tzinfo=timezone.utc)
    nxt2 = compute_next_run(daily, after=after)
    assert nxt2 == datetime(2026, 3, 9, 13, 0, tzinfo=timezone.utc)


async def _insert_schedule(schedule_id, *, next_run, report_type="HOST_SCAN",
                           scope="scan:SCAN-sched", recipients="8201", fmt="txt",
                           max_attempts=3, timezone_name="UTC", frequency="DAILY",
                           config=None, enabled=1):
    db = await get_db()
    await db.insert("scheduled_reports", {
        "schedule_id": schedule_id, "name": schedule_id,
        "scope": scope, "recipients": recipients, "frequency": frequency,
        "next_run_at": next_run.isoformat(), "enabled": enabled,
        "created_by": 1001, "created_at": now_iso(), "updated_at": now_iso(),
        "report_type": report_type, "format": fmt, "template_id": "default",
        "timezone": timezone_name, "time_of_day": "09:00",
        "day_of_week": 1, "day_of_month": 1,
        "config_json": json.dumps(config or {"sections": ["overview"], "layout": "detailed"}),
        "max_attempts": max_attempts,
    })


@pytest.mark.asyncio
async def test_scheduled_report_success_delivery_and_duplicate_prevention():
    from reports.scheduled_execution import process_due_scheduled_reports
    await _approved(8201, "sched_user")
    await _seed_scan("SCAN-sched", target="example.com")
    now = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
    await _insert_schedule("SCH-OK", next_run=now - timedelta(minutes=5))
    bot = _Bot()
    results = await process_due_scheduled_reports(bot=bot, now=now)
    assert len(results) == 1 and results[0]["status"] == "COMPLETED", results
    assert len(bot.documents) == 1
    sent = bot.documents[0]
    assert sent["chat_id"] == 8201
    assert sent["filename"].endswith(".txt") and sent["document"]
    db = await get_db()
    run = await db.fetchone("SELECT * FROM scheduled_report_runs WHERE schedule_id='SCH-OK'")
    assert run["status"] == "COMPLETED"
    assert int(run["delivered_count"]) == 1 and int(run["failed_count"]) == 0
    sched = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id='SCH-OK'")
    assert sched["last_status"] == "COMPLETED"
    assert sched["last_report_id"] and sched["last_execution_ref"] == run["run_id"]
    assert datetime.fromisoformat(sched["next_run_at"]) > now
    delivery = await db.fetchone(
        "SELECT * FROM admin_messages WHERE recipient_telegram_id=8201 AND report_id=?",
        (sched["last_report_id"],),
    )
    assert delivery and delivery["status"] == "DELIVERED"
    assert delivery["message_type"] == "REPORT"
    report = await db.fetchone("SELECT * FROM report_records WHERE report_id=?", (sched["last_report_id"],))
    assert report["status"] == "READY" and report["report_type"] == "HOST_SCAN"

    # Sequential repeat after success must not send the same occurrence again.
    again = await process_due_scheduled_reports(bot=bot, now=now)
    assert again == []
    assert len(bot.documents) == 1

    # Concurrent ticks for a newly due occurrence send exactly once.
    await _insert_schedule("SCH-CONC", next_run=now - timedelta(minutes=1))
    bot2 = _Bot()
    outcomes = await asyncio.gather(
        process_due_scheduled_reports(bot=bot2, now=now),
        process_due_scheduled_reports(bot=bot2, now=now),
    )
    assert len(bot2.documents) == 1
    runs = await db.fetchall("SELECT * FROM scheduled_report_runs WHERE schedule_id='SCH-CONC'")
    assert len(runs) == 1 and runs[0]["status"] == "COMPLETED"


@pytest.mark.asyncio
async def test_scheduled_failure_retry_and_invalid_disabled_schedules():
    from reports.scheduled_execution import process_due_scheduled_reports
    await _approved(8201, "sched_user")
    await _seed_scan("SCAN-sched", target="example.com")
    now = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
    db = await get_db()

    # Delivery failure retries the same occurrence and succeeds on attempt 2.
    await _insert_schedule("SCH-RETRY", next_run=now - timedelta(minutes=1), max_attempts=2)
    bot = _Bot(fail_times={8201: 1})
    first = await process_due_scheduled_reports(bot=bot, now=now)
    assert first and first[0]["status"] == "RETRYING"
    run = await db.fetchone("SELECT * FROM scheduled_report_runs WHERE schedule_id='SCH-RETRY'")
    assert run["status"] == "RETRYING" and int(run["attempt"]) == 1
    sched = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id='SCH-RETRY'")
    assert sched["last_status"] == "RETRYING" and sched["retry_at"]
    failed_row = await db.fetchone(
        "SELECT * FROM admin_messages WHERE recipient_telegram_id=8201 AND status='FAILED'"
    )
    assert failed_row is not None
    # Before retry_at nothing runs.
    skipped = await process_due_scheduled_reports(bot=bot, now=now + timedelta(seconds=10))
    assert all(r.get("schedule_id") != "SCH-RETRY" for r in skipped)
    second = await process_due_scheduled_reports(bot=bot, now=now + timedelta(minutes=10))
    assert any(r["status"] == "COMPLETED" for r in second if r.get("schedule_id") == "SCH-RETRY")
    run = await db.fetchone("SELECT * FROM scheduled_report_runs WHERE schedule_id='SCH-RETRY'")
    assert run["status"] == "COMPLETED" and int(run["attempt"]) == 2
    assert len(bot.documents) == 1  # one failed attempt, one accepted delivery

    # Generation failure is recorded and never marked successful.
    await _insert_schedule("SCH-GENFAIL", next_run=now - timedelta(minutes=1),
                           scope="scan:SCAN-MISSING", max_attempts=1)
    bot2 = _Bot()
    res = await process_due_scheduled_reports(bot=bot2, now=now)
    outcome = next(r for r in res if r.get("schedule_id") == "SCH-GENFAIL")
    assert outcome["status"] == "FAILED"
    run = await db.fetchone("SELECT * FROM scheduled_report_runs WHERE schedule_id='SCH-GENFAIL'")
    assert run["status"] == "FAILED" and run["error"]
    assert await db.fetchone("SELECT * FROM report_records WHERE status='FAILED'") is not None
    sched = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id='SCH-GENFAIL'")
    assert sched["last_status"] == "FAILED" and sched["retry_at"] is None
    assert datetime.fromisoformat(sched["next_run_at"]) > now

    # Invalid timezone / disabled schedule never executes.
    await _insert_schedule("SCH-BADTZ", next_run=now - timedelta(minutes=1), timezone_name="Bad/Zone")
    await _insert_schedule("SCH-OFF", next_run=now - timedelta(minutes=1), enabled=0)
    bot3 = _Bot()
    res3 = await process_due_scheduled_reports(bot=bot3, now=now)
    assert any(r["status"] == "INVALID" for r in res3 if r.get("schedule_id") == "SCH-BADTZ")
    bad = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id='SCH-BADTZ'")
    assert bad["enabled"] == 0 and bad["last_status"] == "INVALID"
    assert all(r.get("schedule_id") != "SCH-OFF" for r in res3)
    assert bot3.documents == []


@pytest.mark.asyncio
async def test_scheduled_restart_recovery_and_overdue_policy():
    from reports.scheduled_execution import recover_scheduled_reports, process_due_scheduled_reports
    await _approved(8201, "sched_user")
    await _seed_scan("SCAN-sched", target="example.com")
    now = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
    db = await get_db()

    # A stale RUNNING claim is recovered into a retryable attempt.
    await _insert_schedule("SCH-STALE", next_run=now - timedelta(minutes=5), max_attempts=2)
    await db.update("scheduled_reports", {
        "claim_token": "OLD-CLAIM", "claimed_at": (now - timedelta(minutes=20)).isoformat(),
        "lock_expires_at": (now - timedelta(minutes=10)).isoformat(),
        "last_status": "RUNNING",
    }, "schedule_id='SCH-STALE'")
    await db.insert("scheduled_report_runs", {
        "run_id": "SRUN-STALE", "schedule_id": "SCH-STALE",
        "scheduled_for": (now - timedelta(minutes=5)).isoformat(),
        "status": "RUNNING", "attempt": 1, "started_at": now_iso(),
        "created_at": now_iso(), "updated_at": now_iso(),
    })
    recovered = await recover_scheduled_reports(now=now)
    assert recovered >= 1
    run = await db.fetchone("SELECT * FROM scheduled_report_runs WHERE run_id='SRUN-STALE'")
    assert run["status"] == "FAILED" and "retry" in (run["error"] or "").lower()
    bot = _Bot()
    res = await process_due_scheduled_reports(bot=bot, now=now)
    assert any(r["status"] == "COMPLETED" for r in res if r.get("schedule_id") == "SCH-STALE")
    run = await db.fetchone("SELECT * FROM scheduled_report_runs WHERE run_id='SRUN-STALE'")
    assert run["status"] == "COMPLETED" and int(run["attempt"]) == 2

    # An occurrence more than 24 hours old is skipped and next run recalculated.
    await _insert_schedule("SCH-OLD", next_run=now - timedelta(days=2))
    old_res = await process_due_scheduled_reports(bot=bot, now=now)
    outcome = next(r for r in old_res if r.get("schedule_id") == "SCH-OLD")
    assert outcome["status"] == "SKIPPED"
    old_run = await db.fetchone("SELECT * FROM scheduled_report_runs WHERE schedule_id='SCH-OLD'")
    assert old_run["status"] == "SKIPPED"
    old_sched = await db.fetchone("SELECT * FROM scheduled_reports WHERE schedule_id='SCH-OLD'")
    assert old_sched["last_status"] == "SKIPPED"
    assert datetime.fromisoformat(old_sched["next_run_at"]) > now


# ---- C. Stored-report multi-recipient broadcasts ---------------------------

async def _seed_archived_report(scan_id="SCAN-bcast"):
    from reports.generation import generate_and_record
    await _seed_scan(scan_id, target="example.com")
    result = await generate_and_record(
        1001, "HOST_SCAN", "txt", "scan:%s" % scan_id,
        {"sections": ["overview"], "layout": "detailed"},
    )
    assert result["ok"], result
    return result


@pytest.mark.asyncio
async def test_stored_report_broadcast_scopes_results_duplicate_and_retry():
    from bot.handlers import admin_messages, message_users
    for uid, state in ((8301, "APPROVED"), (8302, "APPROVED"), (8303, "BLOCKED"),
                       (8304, "SUSPENDED"), (8305, "REJECTED")):
        from security.auth import create_user, set_user_state
        await create_user(uid, username="u%s" % uid, display_name="U%s" % uid)
        await set_user_state(uid, state, actor_id=1001, reason="test")
    report = await _seed_archived_report()
    rid = report["report_id"]
    ctx = _Context(bot=_Bot())
    q = _Query(uid=1001)

    await message_users.report_picker(q, 1001)
    assert "admin:msg:report_pick:%s" % rid in _calls(_screen_markup(q))

    await message_users.select_broadcast_report(q, ctx, 1001, rid)
    assert ctx.user_data["admin_broadcast_report"]["report_id"] == rid
    await message_users.preview_broadcast_report(q, ctx, 1001, "all")
    preview = _screen_text(q).lower()
    assert "intended recipients: 2" in preview
    assert "excluded recipients: 3" in preview
    assert "admin:msg:report_send" in _calls(_screen_markup(q))
    first = await message_users.send_broadcast_report(q, ctx, 1001)
    assert first is None  # rendered the result screen
    result_text = _screen_text(q)
    assert "REPORT BROADCAST RESULT" in result_text
    assert len(ctx.bot.documents) == 2
    assert {doc["chat_id"] for doc in ctx.bot.documents} == {8301, 8302}
    assert all(doc["document"] and doc["filename"].endswith(".txt") for doc in ctx.bot.documents)
    db = await get_db()
    batch = await db.fetchone("SELECT * FROM admin_message_batches ORDER BY id DESC LIMIT 1")
    assert batch["message_type"] == "REPORT"
    assert batch["report_id"] == rid
    assert int(batch["delivered"]) == 2 and int(batch["failed"]) == 0
    rows = await db.fetchall("SELECT * FROM admin_messages WHERE broadcast_id=?", (batch["broadcast_id"],))
    assert len(rows) == 2 and all(r["status"] == "DELIVERED" for r in rows)
    assert all(r["report_id"] == rid for r in rows)

    # Repeated confirmation does not send again or create another batch.
    await message_users.send_broadcast_report(q, ctx, 1001)
    assert len(ctx.bot.documents) == 2
    assert int((await db.fetchone("SELECT COUNT(*) c FROM admin_message_batches"))["c"]) == 1

    # Selected users: one eligible and one blocked recipient.
    message_users._selected[1001] = {8301, 8303}
    q2 = _Query(uid=1001)
    ctx.bot.documents.clear()
    await message_users.select_broadcast_report(q2, ctx, 1001, rid)
    await message_users.preview_broadcast_report(q2, ctx, 1001, "selected")
    assert "intended recipients: 1" in _screen_text(q2).lower()
    assert "excluded recipients: 1" in _screen_text(q2).lower()
    await message_users.send_broadcast_report(q2, ctx, 1001)
    assert [doc["chat_id"] for doc in ctx.bot.documents] == [8301]

    # Single-user report delivery.
    q3 = _Query(uid=1001)
    ctx.bot.documents.clear()
    await message_users.select_broadcast_report(q3, ctx, 1001, rid)
    await message_users.preview_broadcast_report(q3, ctx, 1001, "user:8302")
    assert "intended recipients: 1" in _screen_text(q3).lower()
    await message_users.send_broadcast_report(q3, ctx, 1001)
    assert [doc["chat_id"] for doc in ctx.bot.documents] == [8302]

    # Telegram failure is recorded per recipient and can be retried safely.
    q4 = _Query(uid=1001)
    fail_bot = _Bot(fail_recipients={8302})
    ctx.bot = fail_bot
    await message_users.select_broadcast_report(q4, ctx, 1001, rid)
    await message_users.preview_broadcast_report(q4, ctx, 1001, "all")
    await message_users.send_broadcast_report(q4, ctx, 1001)
    batch2 = await db.fetchone("SELECT * FROM admin_message_batches ORDER BY id DESC LIMIT 1")
    assert int(batch2["delivered"]) == 1 and int(batch2["failed"]) == 1
    failed = await db.fetchone(
        "SELECT * FROM admin_messages WHERE broadcast_id=? AND recipient_telegram_id=8302",
        (batch2["broadcast_id"],),
    )
    assert failed["status"] == "FAILED" and failed["report_id"] == rid
    # A failed retry must not increase the batch failed count a second time.
    still_bad = await admin_messages.retry_delivery(_Bot(fail_recipients={8302}), failed["delivery_id"])
    assert still_bad["ok"] is False
    batch2a = await db.fetchone("SELECT * FROM admin_message_batches WHERE broadcast_id=?", (batch2["broadcast_id"],))
    assert int(batch2a["delivered"]) == 1 and int(batch2a["failed"]) == 1
    retry_bot = _Bot()
    retried = await admin_messages.retry_delivery(retry_bot, failed["delivery_id"])
    assert retried["ok"] is True
    assert len(retry_bot.documents) == 1
    updated = await db.fetchone("SELECT * FROM admin_messages WHERE delivery_id=?", (failed["delivery_id"],))
    assert updated["status"] == "DELIVERED" and int(updated["attempts"]) == 3
    batch2b = await db.fetchone("SELECT * FROM admin_message_batches WHERE broadcast_id=?", (batch2["broadcast_id"],))
    assert int(batch2b["delivered"]) == 2 and int(batch2b["failed"]) == 0

    # Concurrent duplicate confirmations send once (unique idempotency key).
    q5 = _Query(uid=1001)
    ctx.bot = _Bot()
    await message_users.select_broadcast_report(q5, ctx, 1001, rid)
    await message_users.preview_broadcast_report(q5, ctx, 1001, "all")
    await asyncio.gather(
        message_users.send_broadcast_report(q5, ctx, 1001),
        message_users.send_broadcast_report(q5, ctx, 1001),
    )
    assert len(ctx.bot.documents) == 2  # two recipients, one successful batch


@pytest.mark.asyncio
async def test_stored_report_broadcast_rejects_missing_foreign_and_unauthorised():
    from bot.handlers import message_users
    from bot.handlers.callbacks import callback_router
    db = await get_db()
    await _approved(8301, "normal_user")
    ctx = _Context(bot=_Bot())
    q = _Query(uid=1001)
    await message_users.select_broadcast_report(q, ctx, 1001, "RPT-MISSING")
    assert "admin_broadcast_report" not in ctx.user_data
    assert "not available" in _screen_text(q).lower()

    # A normal user's private report cannot be selected by an administrator.
    await db.insert("report_records", {
        "report_id": "RPT-PRIVATE", "report_type": "HOST_SCAN",
        "reference": "SCAN-private", "target": "private.example",
        "owner_telegram_id": 8301, "format": "pdf", "status": "READY",
        "created_at": now_iso(),
    })
    q2 = _Query(uid=1001)
    await message_users.select_broadcast_report(q2, ctx, 1001, "RPT-PRIVATE")
    assert "admin_broadcast_report" not in ctx.user_data
    assert "access denied" in _screen_text(q2).lower()

    # Non-administrator callback cannot open the stored-report broadcast.
    update = _Update("admin:msg:report", 8301)
    await callback_router(update, _Context())
    text = _screen_text(update.callback_query).lower()
    assert "permission" in text or "administrators only" in text


# ---- D. Guided report generation, templates and failure metrics ------------

@pytest.mark.asyncio
async def test_report_generation_wizard_preview_cancel_and_confirm():
    from bot.handlers import reporting_ops
    from bot.handlers.callbacks import callback_router
    from reports.generation import REPORT_TYPES
    await reporting_ops.ensure_template()
    await _seed_scan("SCAN-wiz", target="example.com")
    db = await get_db()
    ctx = _Context()

    update = _Update("admin:rep:generate", 1001)
    await callback_router(update, ctx)
    calls = _calls(_screen_markup(update.callback_query))
    for key in ("HOST_SCAN", "IMAGE_SCAN", "DISCOVERY", "WS_TEST", "CONSOLIDATED"):
        assert "admin:rep:wizard:type:%s" % key in calls

    update = _Update("admin:rep:wizard:type:HOST_SCAN", 1001)
    await callback_router(update, ctx)
    state = ctx.user_data["report_wizard"]
    assert state["report_type"] == "HOST_SCAN"
    assert state["scope"] is None
    assert "admin:rep:wizard:scope:0" in _calls(_screen_markup(update.callback_query))
    options = state["scope_options"]
    idx = next(i for i, (_label, value) in enumerate(options) if value == "scan:SCAN-wiz")

    update = _Update("admin:rep:wizard:scope:%d" % idx, 1001)
    await callback_router(update, ctx)
    assert ctx.user_data["report_wizard"]["scope"] == "scan:SCAN-wiz"
    assert "admin:rep:wizard:sec:dns" in _calls(_screen_markup(update.callback_query))

    # Toggle one section off, continue through layout and format to preview.
    update = _Update("admin:rep:wizard:sec:dns", 1001)
    await callback_router(update, ctx)
    assert "dns" not in ctx.user_data["report_wizard"]["sections"]
    update = _Update("admin:rep:wizard:sections_done", 1001)
    await callback_router(update, ctx)
    assert "admin:rep:wizard:layout:compact" in _calls(_screen_markup(update.callback_query))
    update = _Update("admin:rep:wizard:layout:compact", 1001)
    await callback_router(update, ctx)
    format_calls = _calls(_screen_markup(update.callback_query))
    assert "admin:rep:wizard:format:csv" in format_calls
    assert "admin:rep:wizard:format:xlsx" in format_calls
    # Admin Panel data exports never offer PDF or TXT.
    assert "admin:rep:wizard:format:pdf" not in format_calls
    assert "admin:rep:wizard:format:txt" not in format_calls
    update = _Update("admin:rep:wizard:format:csv", 1001)
    await callback_router(update, ctx)
    preview = _screen_text(update.callback_query)
    assert "REPORT PREVIEW" in preview
    assert "SCAN-wiz" in preview and "Compact" in preview and "CSV" in preview
    assert "admin:rep:wizard:confirm" in _calls(_screen_markup(update.callback_query))
    # Preview alone must not generate or store a report.
    assert int((await db.fetchone("SELECT COUNT(*) c FROM report_records"))["c"]) == 0

    update = _Update("admin:rep:wizard:confirm", 1001)
    await callback_router(update, ctx)
    assert "REPORT GENERATED" in _screen_text(update.callback_query)
    assert len(update.callback_query.message.documents) == 1
    doc, filename = update.callback_query.message.documents[0]
    assert filename.endswith(".csv") and b"REPORT GENERATION" not in doc
    text = doc.decode("utf-8-sig") if isinstance(doc, bytes) else str(doc)
    assert "SCAN-wiz" in text
    record = await db.fetchone("SELECT * FROM report_records ORDER BY id DESC LIMIT 1")
    assert record["status"] == "READY" and record["format"] == "csv"
    assert record["reference"] == "SCAN-wiz"
    assert await db.fetchone("SELECT * FROM export_records WHERE status='COMPLETED'") is not None

    # Cancel after preview creates no second report.
    ctx2 = _Context()
    before = int((await db.fetchone("SELECT COUNT(*) c FROM report_records"))["c"])
    update = _Update("admin:rep:generate", 1001)
    await callback_router(update, ctx2)
    await callback_router(_Update("admin:rep:wizard:type:HOST_SCAN", 1001), ctx2)
    idx = next(i for i, (_label, value) in enumerate(ctx2.user_data["report_wizard"]["scope_options"])
               if value == "scan:SCAN-wiz")
    await callback_router(_Update("admin:rep:wizard:scope:%d" % idx, 1001), ctx2)
    await callback_router(_Update("admin:rep:wizard:sections_done", 1001), ctx2)
    await callback_router(_Update("admin:rep:wizard:layout:detailed", 1001), ctx2)
    await callback_router(_Update("admin:rep:wizard:format:xlsx", 1001), ctx2)
    update = _Update("admin:rep:wizard:cancel", 1001)
    await callback_router(update, ctx2)
    assert int((await db.fetchone("SELECT COUNT(*) c FROM report_records"))["c"]) == before
    assert "report_wizard" not in ctx2.user_data or not ctx2.user_data.get("report_wizard")


@pytest.mark.asyncio
async def test_report_formats_layouts_template_and_failure_metrics():
    from bot.handlers import reporting_ops
    from reports import generation
    from bot.scan_cache import clear_cache
    clear_cache()
    await reporting_ops.ensure_template()
    await _seed_scan("SCAN-fmt", target="example.com")
    db = await get_db()

    compact = await generation.prepare_report(
        "HOST_SCAN", "scan:SCAN-fmt",
        {"format": "txt", "layout": "compact", "sections": ["overview", "dns"]},
    )
    detailed = await generation.prepare_report(
        "HOST_SCAN", "scan:SCAN-fmt",
        {"format": "txt", "layout": "detailed", "sections": ["overview", "dns"]},
    )
    assert compact["layout"] == "compact" and detailed["layout"] == "detailed"
    compact_text = generation._text_document(compact, None)
    detailed_text = generation._text_document(detailed, None)
    assert compact_text != detailed_text
    assert "Layout: Compact" in compact_text and "Layout: Detailed" in detailed_text
    assert "DNS & DOMAIN DETAILS" in detailed_text
    assert "TLS & CERTIFICATES" not in detailed_text  # unselected section excluded

    for fmt in ("pdf", "txt", "csv", "xlsx"):
        prep = await generation.prepare_report(
            "HOST_SCAN", "scan:SCAN-fmt",
            {"format": fmt, "layout": "detailed", "sections": ["overview", "dns"]},
        )
        doc, filename = await generation.build_document(prep, owner={"telegram_id": 1001, "username": "admin"})
        assert filename == "SCAN-fmt.%s" % fmt
        if fmt == "pdf":
            assert doc.startswith(b"%PDF")
        elif fmt == "txt":
            assert b"HOST SCAN REPORT" in doc or b"Host Scan Report" in doc
            assert b"DNS & DOMAIN DETAILS" in doc
        elif fmt == "csv":
            assert doc.startswith(b"\xef\xbb\xbf")
            assert b"DNS & DOMAIN DETAILS" in doc
        else:
            assert zipfile.is_zipfile(io.BytesIO(doc))
            with zipfile.ZipFile(io.BytesIO(doc)) as archive:
                names = archive.namelist()
                assert "xl/workbook.xml" in names
                sheet_text = archive.read(names[-1]).decode("utf-8")
                assert "sheet" in sheet_text.lower() or "worksheet" in sheet_text.lower()

    # Template sections, title, layout and footer influence generated content.
    row = await db.fetchone("SELECT * FROM report_templates WHERE template_id='default'")
    config = json.loads(row["config_json"])
    config.update({
        "title": "Custom Host Report", "layout": "compact", "tables": False,
        "branding": False, "footer": "CUSTOM FOOTER", "sections": ["overview"],
    })
    await db.update("report_templates", {"config_json": json.dumps(config)}, "template_id='default'")
    prepared = await generation.prepare_report("HOST_SCAN", "scan:SCAN-fmt", {"format": "txt"})
    assert prepared["sections"] == ["overview"]
    assert prepared["layout"] == "compact"
    custom_text = generation._text_document(prepared, None)
    assert "CUSTOM HOST REPORT" in custom_text
    assert "CUSTOM FOOTER" in custom_text
    assert "DNS & DOMAIN DETAILS" not in custom_text

    # Template toggles persist and invalid config falls back safely.
    q = _Query()
    await reporting_ops.toggle_template_option(q, 1001, "section:dns")
    row = await db.fetchone("SELECT config_json FROM report_templates WHERE template_id='default'")
    assert "dns" in json.loads(row["config_json"])["sections"]
    await db.update("report_templates", {"config_json": "{not-json"}, "template_id='default'")
    fallback = await generation.load_template_config("default")
    assert fallback["title"] == generation.DEFAULT_TEMPLATE_CONFIG["title"]

    # Failed generation is stored in report_records so metrics show it.
    failure = await generation.generate_and_record(1001, "HOST_SCAN", "txt", "scan:SCAN-NOPE", {})
    assert failure["ok"] is False
    failed = await db.fetchone("SELECT * FROM report_records WHERE report_id=?", (failure["report_id"],))
    assert failed["status"] == "FAILED" and failed["error"]
    assert await db.fetchone("SELECT * FROM export_records WHERE status='FAILED'") is not None
    assert await db.fetchone("SELECT * FROM operation_failures WHERE category='REPORT'") is not None
    metrics = await reporting_ops.metrics("all")
    assert metrics["report_failures"] == 1
    ok = await generation.generate_and_record(1001, "HOST_SCAN", "txt", "scan:SCAN-fmt",
                                               {"sections": ["overview"], "format": "txt"})
    assert ok["ok"] is True
    metrics = await reporting_ops.metrics("all")
    assert metrics["report_failures"] == 1  # success does not hide the real failure

    # Archived report can be loaded and re-exported.
    record = await db.fetchone("SELECT * FROM report_records WHERE report_id=?", (ok["report_id"],))
    loaded, filename, _rtype = await generation.load_report_file(record)
    assert loaded and filename.endswith(".txt")
    await db.update("report_records", {"storage_path": None}, "report_id=?", (ok["report_id"],))
    regenerated, filename2, _rtype = await generation.load_report_file(record)
    assert regenerated and filename2.endswith(".txt")
    q_export = _Query()
    doc, _fn = await reporting_ops.generate_export(q_export, 1001, "txt", "SCAN-fmt")
    assert doc and len(q_export.message.documents) == 1

    # Another real report type works without fiction.
    await _seed_scan(
        "SCAN-ws", scan_type="WS_TEST", target="wss://example.com/socket",
        result={"job_id": "SCAN-ws", "endpoint": "wss://example.com/socket",
                "scheme": "wss", "dns_ok": True, "tcp_ok": True, "tls_ok": True,
                "upgrade_ok": True, "handshake_ok": True, "status_code": 101,
                "timestamp": now_iso()},
    )
    ws = await generation.generate_and_record(
        1001, "WS_TEST", "pdf", "scan:SCAN-ws",
        {"sections": ["overview", "connection"], "layout": "compact", "format": "pdf"},
    )
    assert ws["ok"] and ws["doc"].startswith(b"%PDF")
    with pytest.raises(ValueError):
        await generation.prepare_report("NOT_A_TYPE", "all", {})
    with pytest.raises(ValueError):
        await generation.prepare_report("HOST_SCAN", "scan:SCAN-fmt", {"format": "docx"})


# ---- E. Real scan retry ----------------------------------------------------

@pytest.mark.asyncio
async def test_scan_retry_enqueues_once_and_worker_executes(monkeypatch):
    from workers import scan_retry
    from workers.scheduler import Scheduler
    from bot.handlers import operations_ops
    await _seed_scan("SCAN-failed", target="example.com", status="FAILED", result_json="{}")
    db = await get_db()

    async def fake_scan_host(target, mode="auto", options=None, job_id=None, **kwargs):
        return _host_result(job_id, target)

    monkeypatch.setattr("scanner.host_scanner.host_scanner.scan_host", fake_scan_host)
    queued, error = await scan_retry.enqueue_scan_retry("SCAN-failed", 1001)
    assert error is None and queued and not queued["existing"]
    new_id = queued["job_id"]
    again, error2 = await scan_retry.enqueue_scan_retry("SCAN-failed", 1001)
    assert error2 is None and again["existing"] is True and again["job_id"] == new_id
    bg_count = await db.fetchone("SELECT COUNT(*) c FROM background_jobs WHERE job_type='scan_retry'")
    assert int(bg_count["c"]) == 1

    bg = await db.fetchone("SELECT * FROM background_jobs WHERE job_id=?", (queued["background_job_id"],))
    assert bg["status"] == "PENDING"
    sched = Scheduler(bot=None)
    result = await sched._dispatch_job(bg)
    assert result == "COMPLETED"
    new_row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", (new_id,))
    assert new_row["status"] == "COMPLETED"
    assert new_row["retry_of"] == "SCAN-failed"
    assert new_row["worker_id"] == sched.worker_id
    assert json.loads(new_row["result_json"])["host"] == "example.com"
    original = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id='SCAN-failed'")
    assert original["status"] == "FAILED"

    # A completed scan cannot be retried, and permission denial creates nothing.
    bad, bad_error = await scan_retry.enqueue_scan_retry(new_id, 1001)
    assert bad is None and "Only failed" in bad_error
    q = _Query(uid=8301)
    await operations_ops.retry_scan_admin(q, 8301, "SCAN-failed")
    assert "permission" in _screen_text(q).lower()
    count = await db.fetchone("SELECT COUNT(*) c FROM scan_jobs WHERE retry_of='SCAN-failed'")
    assert int(count["c"]) == 1


# ---- F. Suspension expiry --------------------------------------------------

@pytest.mark.asyncio
async def test_suspension_expiry_access_audit_and_restrictions():
    from security.auth import (
        check_scan_access, create_user, expire_suspensions, extend_suspension,
        get_user, get_user_state, set_user_state,
    )
    db = await get_db()
    future = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()

    await create_user(8401, username="active_susp", display_name="Active")
    await set_user_state(8401, "SUSPENDED", actor_id=1001, reason="abuse", suspended_until=future)
    assert await get_user_state(8401) == "SUSPENDED"
    assert (await check_scan_access(8401))[0] is False
    ok, _msg = await extend_suspension(8401, (datetime.now(timezone.utc) + timedelta(days=4)).isoformat(), 1001)
    assert ok is True

    await create_user(8402, username="expired_susp", display_name="Expired")
    await set_user_state(8402, "SUSPENDED", actor_id=1001, reason="temporary", suspended_until=past)
    state = await get_user_state(8402)
    assert state == "APPROVED"
    assert (await check_scan_access(8402))[0] is True
    user = await get_user(8402)
    assert user["suspended_until"] is None
    history = await db.fetchall(
        "SELECT * FROM account_status_history WHERE user_telegram_id=8402 ORDER BY id"
    )
    assert any(h["previous_state"] == "SUSPENDED" and h["new_state"] == "APPROVED" for h in history)
    assert any("expired" in (h["reason"] or "").lower() for h in history)
    assert await db.fetchone(
        "SELECT * FROM audit_logs WHERE action='suspension_expired' AND target_id='8402'"
    ) is not None

    # Permanent suspension has no timestamp and stays suspended.
    await create_user(8403, username="perm_susp", display_name="Permanent")
    await set_user_state(8403, "SUSPENDED", actor_id=1001, reason="permanent", suspended_until=None)
    await expire_suspensions()
    assert await get_user_state(8403) == "SUSPENDED"
    assert (await check_scan_access(8403))[0] is False

    # Blocked/rejected users are not approved by an expired suspension field.
    for uid, state_name in ((8404, "BLOCKED"), (8405, "REJECTED")):
        await create_user(uid, username="u%s" % uid, display_name="U")
        await db.update("users", {"state": state_name, "suspended_until": past}, "telegram_id=?", (uid,))
    await expire_suspensions()
    assert await get_user_state(8404) == "BLOCKED"
    assert await get_user_state(8405) == "REJECTED"
    assert (await check_scan_access(8404))[0] is False
    assert (await check_scan_access(8405))[0] is False
    # Eliminating an expired SUSPENDED row via background pass is idempotent.
    assert await expire_suspensions() == 0


# ---- H. Emoji management consistency ---------------------------------------

@pytest.mark.asyncio
async def test_emoji_registry_controls_screens_and_duplicate_help_text():
    from bot.ui import emoji
    from bot.handlers import emoji_ops
    from bot.keyboards.user_kb import user_main_menu
    from bot.keyboards.admin_kb import admin_main_menu
    await emoji.ensure_defaults()
    await emoji.set_mapping("scanner.host", emoji_value="🚀", admin_id=1001)
    await emoji.set_mapping("admin.messages", emoji_value="📬", admin_id=1001)
    labels = [b.text for row in user_main_menu().inline_keyboard for b in row]
    assert any(label.startswith("🚀 Host Scanner") for label in labels)
    labels = [b.text for row in admin_main_menu().inline_keyboard for b in row]
    assert any(label.startswith("📬 Message Users") for label in labels)
    # Representative screens in other major admin modules use the same registry.
    from bot.handlers import message_users, users_access, reporting_ops, source_registry
    await emoji.set_mapping("admin.messages.all", emoji_value="🚀", admin_id=1001)
    await emoji.set_mapping("users.pending", emoji_value="🔔", admin_id=1001)
    await emoji.set_mapping("reports.generate", emoji_value="🧪", admin_id=1001)
    await emoji.set_mapping("sources.all", emoji_value="📬", admin_id=1001)
    await emoji.set_mapping("navigation.cancel", emoji_value="🚀", admin_id=1001)
    q_gen = _Query(uid=1001)
    await reporting_ops.show_generation(q_gen, 1001, {})
    assert any(label.startswith("🚀 Cancel") for label in _all_button_labels(q_gen))
    q_msg = _Query(uid=1001)
    await message_users.dashboard(q_msg, _Context(), 1001)
    assert any(label.startswith("🚀 Message All Eligible Users") for label in _all_button_labels(q_msg))
    q_users = _Query(uid=1001)
    await users_access.dashboard(q_users, 1001)
    assert any(label.startswith("🔔 Pending Requests") for label in _all_button_labels(q_users))
    q_rep = _Query(uid=1001)
    await reporting_ops.dashboard(q_rep, 1001, "all")
    assert any(label.startswith("🧪 Report Generation") for label in _all_button_labels(q_rep))
    q_src = _Query(uid=1001)
    await source_registry.dashboard(q_src, 1001)
    assert any(label.startswith("📬 All Sources") for label in _all_button_labels(q_src))
    assert len(emoji.CATEGORIES) == 23
    await emoji.restore_defaults(1001)
    labels = [b.text for row in user_main_menu().inline_keyboard for b in row]
    assert any(label.startswith("🌐 Host Scanner") for label in labels)

    q = _Query()
    await emoji_ops.show_add_prompt(q)
    text = _screen_text(q).lower()
    assert "cannot be duplicated" in text or "use edit" in text
    assert "duplicate keys update" not in text

    # Disabled mapping falls back safely and never crashes a menu.
    await emoji.set_mapping("scanner.host", active=False, admin_id=1001)
    labels = [b.text for row in user_main_menu().inline_keyboard for b in row]
    assert any(label.startswith("🌐 Host Scanner") for label in labels)
    # A missing mapping returns its safe fallback and never raises.
    assert emoji.get("missing.key.for.test", "📌") == "📌"
    await emoji.restore_defaults(1001)


@pytest.mark.asyncio
async def test_secondary_navigation_module_buttons_messages_duplicate_and_history():
    from bot.ui import emoji
    from bot.handlers import source_registry, users_access, start, emoji_ops
    from bot.keyboards.user_kb import user_main_menu
    await emoji.ensure_defaults()
    db = await get_db()

    # Secondary pagination and module-specific search buttons follow mappings.
    await emoji.set_mapping("navigation.next", emoji_value="🚀", admin_id=1001)
    await emoji.set_mapping("navigation.back", emoji_value="🧭", admin_id=1001)
    await emoji.set_mapping("sources.search", emoji_value="🔔", admin_id=1001)
    await emoji.set_mapping("users.search", emoji_value="🧪", admin_id=1001)
    await emoji.set_mapping("ui.deizzen_system_online_1ff06a", emoji_value="📡", admin_id=1001)
    for i in range(1, 11):
        await db.insert("registry_entries", {
            "registry_number": 9000 + i, "host": "host%d.example" % i,
            "first_discovered": now_iso(), "verification_status": "VERIFIED",
            "source_ref": "SRC-%06d" % (9000 + i), "target_type": "DOMAIN",
        })
    q_src = _Query(uid=1001)
    await source_registry.show_view(q_src, 1001, "all", 1)
    source_labels = _all_button_labels(q_src)
    assert any(label.startswith("🚀 Next") for label in source_labels)
    assert any(label.startswith("🔔 Search") for label in source_labels)
    assert any(label.startswith("🧭 Back") for label in source_labels)

    await _approved(8701, "list_user")
    q_users = _Query(uid=1001)
    await users_access.show_user_list(q_users, 1001, "APPROVED", 1)
    assert any(label.startswith("🧪 Search") for label in _all_button_labels(q_users))

    # Message labels use registry mappings too.
    class _SimpleUser:
        first_name = "Deizzen"
        full_name = "Deizzen"
    welcome = await start.welcome_text(_SimpleUser())
    assert "📡 DEIZZEN SYSTEM ONLINE" in welcome

    # Duplicate keys are still rejected and do not overwrite the existing row.
    before = await db.fetchone("SELECT emoji FROM emoji_mappings WHERE mapping_key='scanner.host'")
    upd = _TextUpdate("scanner.host | Scanner Tools | Host Scanner | 🚀 | duplicate", 1001)
    ctx = _Context()
    ctx.user_data["admin_emoji_mode"] = "add"
    await emoji_ops.handle_text(upd, ctx, upd.message.text)
    reply = " ".join(str(r[0] if isinstance(r, tuple) else r) for r in upd.message.replies).lower()
    assert "already exists" in reply
    after = await db.fetchone("SELECT emoji FROM emoji_mappings WHERE mapping_key='scanner.host'")
    assert before["emoji"] == after["emoji"]

    # Invalid stored values fall back safely and do not crash menus.
    await db.update("emoji_mappings", {"emoji": "not-an-emoji"}, "mapping_key='scanner.host'")
    await emoji.load_cache()
    labels = [b.text for row in user_main_menu().inline_keyboard for b in row]
    assert any(label.startswith("🌐 Host Scanner") for label in labels)

    # Editing a mapping records history, and defaults seeding preserves it.
    await emoji.restore_defaults(1001)
    await emoji.set_mapping("scanner.host", emoji_value="🚀", admin_id=1001)
    history_before = int((await db.fetchone(
        "SELECT COUNT(*) c FROM emoji_history WHERE mapping_key='scanner.host'"
    ))["c"]) if await db.fetchone("SELECT name FROM sqlite_master WHERE type='table' AND name='emoji_history'") else 0
    await emoji.ensure_defaults()
    assert emoji.get("scanner.host") == "🚀"
    if history_before:
        history_after = int((await db.fetchone(
            "SELECT COUNT(*) c FROM emoji_history WHERE mapping_key='scanner.host'"
        ))["c"])
        assert history_after >= history_before
    await emoji.restore_defaults(1001)


# ---- I. Legacy Compare Scans removed ---------------------------------------

@pytest.mark.asyncio
async def test_compare_scans_command_and_callback_are_disabled():
    from bot.handlers.user_ops import compare_command
    from bot.handlers.callbacks import callback_router
    from bot.keyboards.user_kb import full_user_menu
    calls = [b.callback_data for row in full_user_menu().inline_keyboard for b in row]
    assert "user:compare" not in calls
    update = _TextUpdate("/compare SCAN-a SCAN-b", 8301)
    await compare_command(update, _Context())
    text = update.message.replies[-1][0] if update.message.replies else ""
    assert "not available" in str(text).lower()
    cb = _Update("user:compare", 1001)
    await callback_router(cb, _Context())
    assert "not available" in _screen_text(cb.callback_query).lower()
    import main as app_main
    source = open("main.py", encoding="utf-8").read()
    assert 'CommandHandler("compare"' not in source


# ---- J. Invoice delivery tests ---------------------------------------------

class _InvoiceBot(_Bot):
    def __init__(self, fail=False):
        super().__init__()
        self.fail = fail

    async def send_document(self, **kwargs):
        if self.fail:
            raise RuntimeError("Telegram invoice delivery failed")
        self.documents.append(dict(kwargs))
        return SimpleNamespace(message_id=9100 + len(self.documents))


@pytest.mark.asyncio
async def test_invoice_send_to_customer_permissions_failures_and_audit():
    from billing import invoices as inv
    from bot.handlers import invoice_admin
    await _approved(8501, "invoice_customer")
    await _approved(8502, "other_customer")
    db = await get_db()
    draft = await inv.create_draft(8501, 1001, [{"description": "Host audit", "quantity": 1, "unit_price": 50}])
    issued = await inv.issue_invoice(draft["invoice_id"], 1001)
    invoice_id = issued["invoice_id"]

    # Unauthorized user is denied.
    q = _Query(uid=8501)
    await invoice_admin.send_to_customer(q, _Context(bot=_InvoiceBot()), 8501, invoice_id)
    assert "permission" in _screen_text(q).lower()

    # Missing invoice is reported.
    q = _Query(uid=1001)
    await invoice_admin.send_to_customer(q, _Context(bot=_InvoiceBot()), 1001, "INV-NOPE")
    assert "not found" in _screen_text(q).lower()

    # Successful delivery uses the real PDF and writes an audit record.
    bot = _InvoiceBot()
    q = _Query(uid=1001)
    await invoice_admin.send_to_customer(q, _Context(bot=bot), 1001, invoice_id)
    assert "DELIVERED" in _screen_text(q)
    assert len(bot.documents) == 1
    sent = bot.documents[0]
    assert sent["chat_id"] == 8501 and sent["filename"].startswith("invoice-")
    pdf = sent["document"].getvalue() if hasattr(sent["document"], "getvalue") else sent["document"]
    assert bytes(pdf).startswith(b"%PDF")
    audit = await db.fetchone(
        "SELECT * FROM audit_logs WHERE action='invoice_sent_to_customer' AND target_id=?",
        (invoice_id,),
    )
    assert audit is not None and "8501" in (audit.get("details") or "")

    # Telegram failure is shown and recorded, not treated as success.
    q_fail = _Query(uid=1001)
    await invoice_admin.send_to_customer(q_fail, _Context(bot=_InvoiceBot(fail=True)), 1001, invoice_id)
    assert "FAILED" in _screen_text(q_fail)
    fail_audit = await db.fetchone(
        "SELECT * FROM audit_logs WHERE action='invoice_send_failed' AND target_id=?",
        (invoice_id,),
    )
    assert fail_audit is not None

    # A retry is an explicit second send and succeeds.
    q_retry = _Query(uid=1001)
    retry_bot = _InvoiceBot()
    await invoice_admin.send_to_customer(q_retry, _Context(bot=retry_bot), 1001, invoice_id)
    assert "DELIVERED" in _screen_text(q_retry) and len(retry_bot.documents) == 1

    # Draft and cancelled invoices cannot be sent.
    draft2 = await inv.create_draft(8501, 1001, [{"description": "Draft item", "quantity": 1, "unit_price": 10}])
    q_draft = _Query(uid=1001)
    await invoice_admin.send_to_customer(q_draft, _Context(bot=_InvoiceBot()), 1001, draft2["invoice_id"])
    assert "issue the invoice" in _screen_text(q_draft).lower()


# ---- K. Database migrations ------------------------------------------------

@pytest.mark.asyncio
async def test_migrations_are_additive_repeatable_and_do_not_hide_real_errors(caplog):
    import database.db as dbmod
    db = await get_db()
    # Repeatable init_schema does not duplicate records or fail.
    await db.init_schema()
    await db.init_schema()
    versions = [r["version"] for r in await db.fetchall("SELECT version FROM schema_migrations ORDER BY version")]
    assert 1 in versions and 2 in versions
    columns = {r["name"] for r in await db.fetchall("PRAGMA table_info(users)")}
    assert "suspended_until" in columns
    columns = {r["name"] for r in await db.fetchall("PRAGMA table_info(scheduled_reports)")}
    assert {"report_type", "format", "timezone", "claim_token", "lock_expires_at"} <= columns
    columns = {r["name"] for r in await db.fetchall("PRAGMA table_info(scan_jobs)")}
    assert {"worker_id", "retry_of", "retry_count"} <= columns

    # Existing columns return quietly.
    await db._ensure_column("users", "suspended_until", "TEXT")
    # A genuine migration error is logged and raised, never swallowed.
    with pytest.raises(Exception):
        await db._ensure_column("table_that_does_not_exist", "new_column", "TEXT")
    assert any("Migration failed" in rec.message for rec in caplog.records)

    # Existing rows survive a new connection running init_schema again.
    await db.insert("users", {
        "telegram_id": 8601, "username": "preserve", "display_name": "Preserve",
        "state": "APPROVED", "created_at": now_iso(), "updated_at": now_iso(),
    })
    fresh = dbmod.Database(db.path)
    await fresh.connect()
    await fresh.init_schema()
    row = await fresh.fetchone("SELECT * FROM users WHERE telegram_id=8601")
    assert row is not None and row["state"] == "APPROVED"
    await fresh.close()


@pytest.mark.asyncio
async def test_scheduler_registers_scheduled_reports_loop_and_runs_due(monkeypatch):
    from workers.scheduler import Scheduler
    await _approved(8201, "sched_user")
    await _seed_scan("SCAN-sched", target="example.com")
    await _insert_schedule("SCH-SCHED", next_run=datetime.now(timezone.utc) - timedelta(minutes=1))
    bot = _Bot()
    sched = Scheduler(bot=bot)
    results = await sched.run_due_scheduled_reports()
    assert any(r["status"] == "COMPLETED" for r in results if r.get("schedule_id") == "SCH-SCHED")
    assert len(bot.documents) == 1

    async def quiet_loop():
        await asyncio.sleep(3600)
    for name in ("_monitoring_loop", "_backup_loop", "_daily_summary_loop",
                 "_job_worker_loop", "_notification_loop"):
        monkeypatch.setattr(sched, name, quiet_loop)
    await sched.start()
    names = {task.get_name() for task in sched.tasks}
    assert "scheduled_reports_loop" in names
    await sched.stop()
    assert sched.running is False


@pytest.mark.asyncio
async def test_suspended_admin_permissions_and_schedule_write_guards():
    from security.auth import (
        PERM_REPORTS, create_user, has_permission, set_user_state,
    )
    from bot.handlers import reporting_ops
    db = await get_db()
    await create_user(8801, username="rep_admin", display_name="Rep Admin")
    await set_user_state(8801, "APPROVED", actor_id=1001, reason="test")
    await db.insert("administrators", {
        "telegram_id": 8801, "is_primary_owner": 0, "is_backup_owner": 0,
        "role": "delegated", "permissions": PERM_REPORTS, "active": 1,
        "appointed_by": 1001, "appointed_at": now_iso(),
    })
    assert await has_permission(8801, PERM_REPORTS) is True
    sid = await reporting_ops.save_schedule(
        8801, "Allowed | HOST_SCAN | all | 8201 | DAILY | txt | UTC | 09:00 | overview | compact",
    )
    # A suspended administrator cannot keep using stale administrator rights.
    await set_user_state(8801, "SUSPENDED", actor_id=1001, reason="review",
                         suspended_until=(datetime.now(timezone.utc) + timedelta(days=1)).isoformat())
    assert await has_permission(8801, PERM_REPORTS) is False
    with pytest.raises(PermissionError):
        await reporting_ops.save_schedule(
            8801, "Denied | HOST_SCAN | all | 8201 | DAILY | txt | UTC | 09:00 | overview | compact",
        )
    with pytest.raises(PermissionError):
        await reporting_ops.edit_schedule(
            8801, sid, "Changed | HOST_SCAN | all | 8201 | DAILY | txt | UTC | 09:00 | overview | compact",
        )
    row = await db.fetchone("SELECT name FROM scheduled_reports WHERE schedule_id=?", (sid,))
    assert row["name"] == "Allowed"
    assert int((await db.fetchone("SELECT COUNT(*) c FROM scheduled_reports"))["c"]) == 1
    # Expired suspension restores the permission check through the normal state.
    await db.update("users", {"suspended_until": (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()},
                    "telegram_id=?", (8801,))
    assert await has_permission(8801, PERM_REPORTS) is True
    # Blocked and rejected accounts with an old administrator row stay denied.
    for state in ("BLOCKED", "REJECTED"):
        await db.update("users", {"state": state}, "telegram_id=?", (8801,))
        assert await has_permission(8801, PERM_REPORTS) is False
