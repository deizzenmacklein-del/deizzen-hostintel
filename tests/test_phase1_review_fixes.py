"""Regression tests for gaps found during the Phase 1 review."""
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
    _next_id = 3000

    def __init__(self, uid=1001):
        _Message._next_id += 1
        self.message_id = _Message._next_id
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


class _Update:
    def __init__(self, data=None, uid=1001, text=None):
        self.callback_query = _Query(data, uid) if data is not None else None
        self.effective_user = _User(uid)
        self.message = _Message(uid)
        self.effective_message = self.message
        if text is not None:
            self.message.text = text


class _Context:
    def __init__(self, uid=None, bot=None):
        self.user_data = {}
        self.bot = bot


class _Sent:
    message_id = 777


class _Bot:
    def __init__(self):
        self.documents = []
        self.photos = []

    async def send_document(self, **kwargs):
        self.documents.append(kwargs)
        return _Sent()

    async def send_photo(self, **kwargs):
        self.photos.append(kwargs)
        return _Sent()


def _calls(markup):
    return [
        b.callback_data for row in (markup.inline_keyboard if markup else [])
        for b in row if b.callback_data
    ]


def _text(query):
    parts = list(query.message.replies) + list(query.message.edits)
    return "\n".join(design.unstyle(plain(p[0])) for p in parts)


def _markup(query):
    parts = list(query.message.replies) + list(query.message.edits)
    return parts[-1][1] if parts else None


async def _make_user(tg_id, username, state="APPROVED"):
    from security.auth import create_user, set_user_state
    await create_user(tg_id, username=username, display_name=username)
    if state != "PENDING":
        await set_user_state(tg_id, state, actor_id=1001, reason="test")


@pytest.mark.asyncio
async def test_users_access_reason_prompts_and_suspension_extension():
    from bot.handlers import users_access
    from bot.handlers.callbacks import callback_router
    from security.auth import get_user

    db = await get_db()
    await _make_user(9301, "reject_me", "PENDING")
    ctx = _Context()
    update = _Update("admin:ua:act:reject_reason:9301", 1001)
    await callback_router(update, ctx)
    assert ctx.user_data.get("admin_ua_mode") == "reject_reason:9301"

    text_update = _Update(uid=1001, text="Duplicate account")
    await users_access.handle_text(text_update, ctx, "Duplicate account")
    user = await get_user(9301)
    assert user["state"] == "REJECTED"
    assert user["rejected_reason"] == "Duplicate account"

    await _make_user(9302, "suspend_me", "APPROVED")
    update = _Update("admin:ua:act:suspend_reason:9302", 1001)
    await callback_router(update, ctx)
    assert ctx.user_data.get("admin_ua_mode") == "suspend_reason:9302"
    await users_access.handle_text(_Update(uid=1001), ctx, "Abuse report")
    user = await get_user(9302)
    assert user["state"] == "SUSPENDED"
    assert user["suspended_reason"] == "Abuse report"

    update = _Update("admin:ua:act:extend_suspension:9302", 1001)
    await callback_router(update, ctx)
    assert ctx.user_data.get("admin_ua_mode") == "extend_suspension:9302"
    await users_access.handle_text(_Update(uid=1001), ctx, "7")
    user = await get_user(9302)
    assert user["suspended_until"]
    audit = await db.fetchone(
        "SELECT * FROM audit_logs WHERE action='suspension_extended' AND target_id=?",
        ("9302",),
    )
    assert audit is not None


@pytest.mark.asyncio
async def test_administrator_add_and_permission_prompts():
    from bot.handlers import users_access
    from bot.handlers.callbacks import callback_router
    from security.auth import get_admin

    db = await get_db()
    await _make_user(9303, "new_admin", "APPROVED")
    ctx = _Context()
    update = _Update("admin:ua:admins:add", 1001)
    await callback_router(update, ctx)
    assert ctx.user_data.get("admin_ua_mode") == "add_admin"
    await users_access.handle_text(
        _Update(uid=1001), ctx, "9303 | user_management,reports_analytics | delegated",
    )
    admin = await get_admin(9303)
    assert admin and admin.get("active") == 1
    assert "user_management" in admin.get("permissions")

    update = _Update("admin:ua:admins:perms:9303", 1001)
    await callback_router(update, ctx)
    assert ctx.user_data.get("admin_ua_mode") == "admin_perms:9303"
    await users_access.handle_text(_Update(uid=1001), ctx, "audit_logs")
    admin = await get_admin(9303)
    assert admin.get("permissions") == "audit_logs"
    audit = await db.fetchone(
        "SELECT * FROM audit_logs WHERE action='admin_permissions_changed' AND target_id=?",
        ("9303",),
    )
    assert audit is not None


@pytest.mark.asyncio
async def test_emoji_add_rejects_duplicate_key():
    from bot.handlers import emoji_ops
    from bot.ui import emoji as registry

    ctx = _Context()
    ctx.user_data["admin_emoji_mode"] = "add"
    update = _Update(uid=1001)
    before = registry.get("scanner.host")
    await emoji_ops.handle_text(
        update, ctx,
        "scanner.host | Scanner Tools | Duplicate Host | 🚀 | should not overwrite",
    )
    replies = "\n".join(str(r[0]) for r in update.message.replies)
    assert "already exists" in replies
    assert registry.get("scanner.host") == before


@pytest.mark.asyncio
async def test_import_preview_does_not_store_until_confirmed():
    from bot.menu_v3 import flows
    from bot.menu_v3.router import dispatch_v3

    db = await get_db()
    await _make_user(9305, "import_user", "APPROVED")
    ctx = _Context()
    update = _Update(uid=9305)
    await flows.preview_import_text(
        update, ctx, 9305, "hosts.txt", b"example.com\nbad host\n",
    )
    preview_text, markup = update.message.replies[-1]
    assert "v3:import:confirm" in _calls(markup)
    assert "v3:import:cancel" in _calls(markup)
    shown = plain(preview_text).lower()
    assert "1 valid" in shown and "1 invalid" in shown
    row = await db.fetchone(
        "SELECT COUNT(*) c FROM import_records WHERE user_telegram_id=?", (9305,),
    )
    assert int(row["c"]) == 0
    assert "v3_import_pending" in ctx.user_data

    # Cancelling the preview stores nothing either.
    cancel = _Update("v3:import:cancel", 9305)
    await dispatch_v3(cancel.callback_query, ctx, 9305, "v3:import:cancel")
    row = await db.fetchone(
        "SELECT COUNT(*) c FROM import_records WHERE user_telegram_id=?", (9305,),
    )
    assert int(row["c"]) == 0
    assert "v3_import_pending" not in ctx.user_data

    # Confirming a fresh preview stores the import and all its items.
    again = _Update(uid=9305)
    await flows.preview_import_text(
        again, ctx, 9305, "hosts.txt", b"example.com\nbad host\n",
    )
    confirm = _Update("v3:import:confirm", 9305)
    await dispatch_v3(confirm.callback_query, ctx, 9305, "v3:import:confirm")
    row = await db.fetchone(
        "SELECT COUNT(*) c FROM import_records WHERE user_telegram_id=?", (9305,),
    )
    assert int(row["c"]) == 1
    row = await db.fetchone(
        "SELECT COUNT(*) c FROM import_items WHERE import_id IN "
        "(SELECT import_id FROM import_records WHERE user_telegram_id=?)", (9305,),
    )
    assert int(row["c"]) == 2
    assert "IMPORT COMPLETE" in _text(confirm.callback_query).upper()


@pytest.mark.asyncio
async def test_broadcast_attachment_preview_and_delivery():
    from bot.handlers import message_users
    from bot.handlers.callbacks import callback_router
    from database.db import now_iso

    db = await get_db()
    await _make_user(9306, "attach_admin", "APPROVED")

    class _Doc:
        file_id = "FILE-123"
        file_name = "notice.pdf"

    class _MediaMessage(_Message):
        document = _Doc()
        photo = None
        caption = "Service notice"

    bot = _Bot()
    ctx = _Context(bot=bot)
    ctx.user_data["admin_broadcast_scope"] = "all"
    ctx.user_data["admin_broadcast_media"] = "document"
    update = _Update(uid=1001)
    update.message = _MediaMessage(1001)
    update.effective_message = update.message
    done = await message_users.preview_broadcast_media(update, ctx, 1001)
    assert done is True
    assert ctx.user_data["admin_broadcast_media_payload"]["file_id"] == "FILE-123"
    preview_markup = update.message.replies[-1][1]
    assert "admin:msg:bcast_media_send" in _calls(preview_markup)

    send = _Update("admin:msg:bcast_media_send", 1001)
    await callback_router(send, ctx)
    assert bot.documents, "the document broadcast should call Telegram"
    batch = await db.fetchone(
        "SELECT * FROM admin_message_batches ORDER BY id DESC LIMIT 1"
    )
    assert batch["message_type"] == "DOCUMENT"
    assert int(batch["delivered"]) >= 1
