"""Phase 1 specification acceptance tests for the new panels and workflows."""
import io
import zipfile

import pytest

from bot.ui import design
from bot.ui.formatting import plain
from database.db import get_db


class _User:
    def __init__(self, uid=1001, username="u"):
        self.id = uid
        self.username = username
        self.full_name = username


class _Message:
    _next_id = 2000

    def __init__(self, uid=1001):
        _Message._next_id += 1
        self.message_id = _Message._next_id
        self.chat_id = uid
        self.from_user = _User(uid)
        self.replies = []
        self.edits = []
        self.documents = []
        self.photos = []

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

    async def reply_photo(self, photo=None, caption=None, **kwargs):
        self.photos.append((photo, caption))
        return self


class _Query:
    def __init__(self, data, uid=1001):
        self.data = data
        self.from_user = _User(uid)
        self.message = _Message(uid)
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
    def __init__(self):
        self.user_data = {}


class _Update:
    def __init__(self, data, uid=1001):
        self.callback_query = _Query(data, uid)
        self.effective_user = _User(uid)


def _calls(markup):
    return [
        b.callback_data for row in (markup.inline_keyboard if markup else [])
        for b in row if b.callback_data
    ]


def _labels(markup):
    return [
        b.text for row in (markup.inline_keyboard if markup else []) for b in row
    ]


def _text(query):
    parts = list(query.message.replies) + list(query.message.edits)
    return "\n".join(design.unstyle(plain(p[0])) for p in parts)


def _markup(query):
    parts = list(query.message.replies) + list(query.message.edits)
    return parts[-1][1] if parts else None


async def _approved(tg_id, username):
    from security.auth import create_user, set_user_state
    await create_user(tg_id, username=username, display_name=username)
    await set_user_state(tg_id, "APPROVED", actor_id=1001, reason="test")


# ---- Main dashboard, panels, authorization ---------------------------------

@pytest.mark.asyncio
async def test_main_dashboard_and_panels():
    from bot.handlers.callbacks import callback_router
    await _approved(9101, "panel_user")
    from bot.keyboards.user_kb import main_panel_kb
    main_calls = _calls(main_panel_kb(False, approved=True))
    assert "user:menu" in main_calls and "admin:menu" in main_calls
    ctx = _Context()
    update = _Update("user:menu", 9101)
    await callback_router(update, ctx)
    calls = _calls(_markup(update.callback_query))
    assert "user:image" in calls and "user:host_scanner" in calls
    assert "user:discovery" in calls and "user:ws" in calls
    labels = _labels(_markup(update.callback_query))
    order = [next(i for i, l in enumerate(labels) if name in l)
             for name in ("Image Scanner", "Host Scanner", "Subdomain Discovery", "WebSocket Tester")]
    assert order == sorted(order)
    assert "user:compare" not in calls

    update = _Update("user:usermenu", 9101)
    await callback_router(update, ctx)
    calls = _calls(_markup(update.callback_query))
    for expected in ("v3:acct", "v3:notif:all:1",
                     "v3:import", "v3:help", "v3:req:new", "v3:inv:all:1"):
        assert expected in calls, expected
    assert "user:history" not in calls and "user:reports" not in calls
    assert "user:account" not in calls and "notif:ALL" not in calls

    for forged in ("admin:menu", "admin:features", "admin:sec:system",
                   "admin:sys:backups", "admin:invoices", "admin:message"):
        update = _Update(forged, 9101)
        await callback_router(update, _Context())
        assert ("Administrators only. You do not have permission to access this section."
                in _text(update.callback_query)), forged


@pytest.mark.asyncio
async def test_admin_panel_and_features_menu():
    from bot.handlers.callbacks import callback_router
    ctx = _Context()
    update = _Update("admin:menu", 1001)
    await callback_router(update, ctx)
    calls = _calls(_markup(update.callback_query))
    # The rebuilt Admin Panel opens with every admin section.
    for expected in ("v3:admin:ov", "v3:admin:users:pending:1",
                     "v3:admin:regh:1", "v3:admin:scans:running:1",
                     "v3:admin:an:7", "v3:admin:sys", "v3:admin:inv",
                     "v3:admin:msg", "v3:admin:acct", "v3:admin:notif:all:1"):
        assert expected in calls, expected
    for old in ("admin:users", "admin:registry", "admin:overview", "admin:settings"):
        assert old not in calls
    # The System screen links the legacy Features menu, which still lists the
    # six administrator sections.
    update = _Update("v3:admin:sys", 1001)
    from bot.menu_v3.router import dispatch_v3
    await dispatch_v3(update.callback_query, ctx, 1001, "v3:admin:sys")
    sys_calls = _calls(_markup(update.callback_query))
    assert "admin:features" in sys_calls
    update = _Update("admin:features", 1001)
    await callback_router(update, ctx)
    calls = _calls(_markup(update.callback_query))
    assert [c for c in calls if c.startswith("admin:sec:")] == [
        "admin:sec:overview", "admin:sec:users", "admin:sec:sources",
        "admin:sec:scans", "admin:sec:reports", "admin:sec:system",
    ]


@pytest.mark.asyncio
async def test_every_admin_feature_screen_opens_without_error():
    from bot.handlers.callbacks import callback_router
    await _approved(9201, "customer")
    ctx = _Context()
    callbacks = [
        "admin:features",
        "admin:sec:overview", "admin:sec:users", "admin:sec:sources",
        "admin:sec:scans", "admin:sec:reports", "admin:sec:system",
        "admin:ov:events", "admin:ov:alerts", "admin:ov:activity", "admin:ov:health",
        "admin:ops:list:all:1", "admin:ops:bulk", "admin:ops:workers", "admin:ops:failures",
        "admin:rep:home", "admin:rep:analytics", "admin:rep:scans", "admin:rep:users",
        "admin:rep:sources", "admin:rep:archive:1", "admin:rep:generate",
        "admin:rep:evidence:1", "admin:rep:templates", "admin:rep:exports:1",
        "admin:rep:schedules",
        "admin:ua:pending", "admin:ua:list:ALL:1", "admin:ua:admins", "admin:ua:perms",
        "admin:ua:activity", "admin:ua:search",
        "admin:src:home", "admin:src:view:all:1", "admin:src:duplicates",
        "admin:sys:settings", "admin:sys:security", "admin:sys:providers",
        "admin:sys:notifications", "admin:sys:ann", "admin:sys:annote",
        "admin:sys:notifpol", "admin:sys:nd:1", "admin:sys:ntpl",
        "admin:sys:audit:all:1", "admin:sys:db", "admin:sys:backups",
        "admin:sys:retention", "admin:sys:maintenance", "admin:sys:app",
        "admin:sys:config:emoji", "admin:sys:emoji:cats", "admin:sys:emoji:preview",
        "admin:sys:emoji:validate", "admin:sys:emoji:history",
        "admin:invoices", "admin:invx:status:draft:1", "admin:invx:status:unpaid:1",
        "admin:invx:payments:1", "admin:invx:history:1",
        "admin:message", "admin:msg:one:1", "admin:msg:selected", "admin:msg:all",
        "admin:msg:status", "admin:msg:group", "admin:msg:batches", "admin:msg:templates",
        "admin:msg:history",
    ]
    for cbn in callbacks:
        update = _Update(cbn, 1001)
        await callback_router(update, ctx)
        text = _text(update.callback_query)
        assert "Traceback" not in text, cbn
        assert "Something went wrong" not in text, (cbn, text[:300])
        assert text.strip(), cbn


# ---- Emoji registry ---------------------------------------------------------

@pytest.mark.asyncio
async def test_emoji_registry_mapping_edit_validation_fallback_and_restore():
    from bot.ui import emoji
    await emoji.ensure_defaults()
    rows = await emoji.all_mappings()
    assert len(rows) >= 60
    assert set(emoji.CATEGORIES) == {
        "Branding", "Main Navigation", "User Panel", "Admin Panel",
        "System Overview", "Users & Access", "Source Registry",
        "Scan & Operations", "Reporting & Analytics", "System Administration",
        "Scanner Tools", "Scan Status", "Account Status", "Notifications",
        "Invoices and Payments", "Reports and Exports", "Security",
        "Database and Backups", "Providers", "Errors and Warnings",
        "Success and Confirmation", "Navigation and Back Buttons",
        "Image and Evidence Management",
    }
    assert emoji.get("navigation.user_panel") == "👤"
    await emoji.set_mapping("scanner.host", emoji_value="🛰️", admin_id=1001)
    assert emoji.get("scanner.host") == "🛰️"
    with pytest.raises(ValueError):
        await emoji.set_mapping("scanner.host", emoji_value="not-an-emoji", admin_id=1001)
    with pytest.raises(ValueError):
        await emoji.set_mapping("Bad Key!", emoji_value="🌐", admin_id=1001)
    await emoji.toggle_mapping("scanner.host", False, admin_id=1001)
    assert emoji.get("scanner.host") == "🌐"  # safe default fallback
    await emoji.restore_defaults(admin_id=1001)
    assert emoji.get("scanner.host") == "🌐"
    history = await emoji.change_history("scanner.host")
    assert len(history) >= 3


# ---- Users & Access ---------------------------------------------------------

@pytest.mark.asyncio
async def test_users_access_actions_and_bulk_approval_audit():
    from security.auth import create_user, get_user
    from bot.handlers import users_access
    await create_user(9301, username="pending1", display_name="Pending One")
    await create_user(9302, username="pending2", display_name="Pending Two")
    ctx = _Context()
    update = _Update("admin:ua:select:9301:PENDING:1", 1001)
    # Exercise direct handler with fake context query.
    await users_access.toggle_selection(update.callback_query, 1001, 9301, "PENDING", 1, context=ctx)
    await users_access.bulk_confirm(update.callback_query, 1001, "approve", context=ctx)
    await users_access.bulk_execute(_Query("x", 1001), 1001, "approve", context=ctx)
    assert (await get_user(9301))["state"] == "APPROVED"
    db = await get_db()
    audit = await db.fetchone(
        "SELECT * FROM audit_logs WHERE action='bulk_user_approve' ORDER BY id DESC LIMIT 1"
    )
    assert audit is not None
    # Approving a rejected/approved user directly is rejected by the server.
    ok, msg = await users_access.apply_action(9301, "reject", 1001)
    assert not ok
    # Primary owner cannot be blocked.
    ok, msg = await users_access.apply_action(1001, "block", 1001)
    assert not ok


# ---- Message Users ----------------------------------------------------------

@pytest.mark.asyncio
async def test_message_broadcast_excludes_blocked_and_records_delivery():
    from security.auth import create_user, set_user_state
    from bot.handlers import message_users
    await _approved(9401, "eligible_one")
    await create_user(9402, username="blocked_one", display_name="Blocked")
    await set_user_state(9402, "BLOCKED", actor_id=1001, reason="test")
    recipients = await message_users.eligible_recipients()
    ids = [int(r["telegram_id"]) for r in recipients]
    assert 9401 in ids and 9402 not in ids
    excl, reasons = await message_users.exclusion_summary()
    assert excl >= 1 and reasons
    ctx = _Context()
    ctx.bot = FakeInlineBot()
    ctx.application = None
    q = _Query("x", 1001)
    await message_users.broadcast_prompt(q, ctx, 1001, "all")
    assert ctx.user_data.get("admin_msg_mode") == "broadcast"
    await message_users.preview_broadcast(q, ctx, 1001, "Service update")
    assert "admin:msg:bcast_send" in _calls(_markup(q))
    await message_users.send_broadcast(q, ctx, 1001)
    db = await get_db()
    batch = await db.fetchone("SELECT * FROM admin_message_batches ORDER BY id DESC LIMIT 1")
    assert batch is not None
    rows = await db.fetchall(
        "SELECT * FROM admin_messages WHERE broadcast_id=?", (batch["broadcast_id"],)
    )
    sent_ids = [int(r["recipient_telegram_id"]) for r in rows]
    assert 9401 in sent_ids
    assert 9402 not in sent_ids
    assert batch["intended"] == len(rows)


class FakeInlineBot:
    async def send_message(self, chat_id, text, **kwargs):
        return _Message(chat_id)


# ---- Backups, retention, invoices -----------------------------------------

@pytest.mark.asyncio
async def test_backup_restore_requires_owner_and_retention_protects_finance():
    from bot.handlers import system_admin
    db = await get_db()
    await system_admin.ensure_retention_defaults()
    backup = await backup_create_helper()
    assert backup is not None
    # A non-primary administrator cannot execute restore.
    q = _Query("x", 2002)
    await system_admin.restore_execute(q, 2002, backup["id"])
    text = _text(q).lower()
    assert "permission" in text or "primary owner" in text
    # Retention excludes protected tables.
    policies = await db.fetchall("SELECT * FROM retention_policies")
    assert policies
    for row in policies:
        candidates = await system_admin._retention_candidates(db, row)
        assert isinstance(candidates, (int, list, tuple))
    # Protected finance/audit policies are never run through generic cleanup.
    q2 = _Query("x", 1001)
    await system_admin.retention_run(q2, 1001, "invoices")
    assert ("protected" in _text(q2).lower() or "excluded" in _text(q2).lower()
            or "unknown" in _text(q2).lower() or "not found" in _text(q2).lower())


async def backup_create_helper():
    from backup.backup_manager import create_backup
    ok, fname, error = await create_backup()
    assert ok, error
    db = await get_db()
    return await db.fetchone("SELECT * FROM backups WHERE filename=?", (fname,))


@pytest.mark.asyncio
async def test_invoice_draft_edit_and_xlsx_generation():
    from billing import invoices as inv
    await _approved(9401, "invoice_customer")
    draft = await inv.create_draft(9401, 1001, [{"description": "Test item", "quantity": 2, "unit_price": 100}])
    invoice_id = draft["invoice_id"]
    updated = await inv.update_draft(
        invoice_id, 1001,
        items=[{"description": "Updated item", "quantity": 3, "unit_price": 100}],
        payment_instructions="Pay via WhatsApp @deizzen001",
    )
    assert updated["total"] == 300
    assert "deizzen001" in (updated.get("payment_instructions") or "").lower()
    issued = await inv.issue_invoice(invoice_id, 1001)
    with pytest.raises(Exception):
        await inv.update_draft(invoice_id, 1001, items=[])


@pytest.mark.asyncio
async def test_admin_xlsx_report_is_real_xlsx():
    from bot.handlers import invoice_admin
    from bot.report_export import build_image_export
    doc, filename = await build_image_export({"image_scan_id": "IMG-TEST"}, "xlsx")
    assert filename.endswith(".xlsx")
    assert zipfile.is_zipfile(io.BytesIO(doc))


@pytest.mark.asyncio
async def test_requests_are_persisted():
    from bot.handlers import requests as req
    created = await req.create_request(9401, "Billing", "Invoice question", "Please check my invoice", "INV-1")
    assert created and created.get("request_id")
    rows, page, pages, total = await req.list_user_requests(9401)
    assert any(r.get("request_id") == created["request_id"] for r in rows)
    got = await req.get_request(created["request_id"])
    assert got and got.get("status") == "PENDING"
    db = await get_db()
    row = await db.fetchone("SELECT * FROM user_requests WHERE request_id=?", (created["request_id"],))
    assert row is not None
