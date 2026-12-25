import pytest
from types import SimpleNamespace
from unittest.mock import AsyncMock

from bot.menu_v3.router import legacy_target
from bot.handlers import start as start_handler


class FakeMsg:
    def __init__(self):
        self.replies = []
        self.reply_markup = None

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self


class FakeUpdate:
    def __init__(self, uid=7001, name="New <User>", username="newu"):
        self.effective_user = SimpleNamespace(id=uid, full_name=name, username=username, first_name=name)
        self.effective_chat = SimpleNamespace(id=uid)
        self.message = FakeMsg()


class FakeQuery:
    def __init__(self, uid=11, data="v3:user:menu"):
        self.data = data
        self.from_user = SimpleNamespace(id=uid)
        self.message = FakeMsg()
        self.edited = []

    async def answer(self, *a, **k):
        return None

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edited.append({"text": text, "reply_markup": reply_markup})
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None):
        return self.message


@pytest.mark.asyncio
async def test_journey_registration_creates_pending_request(monkeypatch):
    upd = FakeUpdate()
    ctx = SimpleNamespace(user_data={})
    monkeypatch.setattr(start_handler, "is_lockdown_active", AsyncMock(return_value=False))
    monkeypatch.setattr(start_handler, "ensure_primary_owner_record", AsyncMock(return_value=None))
    monkeypatch.setattr(start_handler, "ensure_backup_owner_record", AsyncMock(return_value=None))
    monkeypatch.setattr(start_handler, "create_user", AsyncMock(return_value={"state": "PENDING"}))
    monkeypatch.setattr(start_handler, "notify_admins_new_registration", AsyncMock(return_value=None))
    monkeypatch.setattr(start_handler, "log_audit", AsyncMock(return_value=None))
    monkeypatch.setattr(start_handler, "is_primary_owner", lambda _uid: False)

    await start_handler.start_command(upd, ctx)

    assert upd.message.replies
    text = upd.message.replies[-1][0]
    assert "REQUEST RECEIVED" in text
    assert "Awaiting approval" in text
    assert "New &lt;User&gt;" in text  # HTML-escaped


@pytest.mark.asyncio
async def test_journey_admin_approval_updates_state(monkeypatch):
    from bot.menu_v3 import admin as admin_menu
    q = FakeQuery(uid=1, data="v3:admin:uact:approve:99")
    ctx = SimpleNamespace(user_data={})
    monkeypatch.setattr("security.auth.is_admin", AsyncMock(return_value=True))
    monkeypatch.setattr("security.auth.has_permission", AsyncMock(return_value=True))
    monkeypatch.setattr("security.auth.is_primary_owner", lambda _uid: False)
    fake_db = SimpleNamespace(fetchone=AsyncMock(return_value={"state": "PENDING"}))
    monkeypatch.setattr("bot.menu_v3.admin.get_db", AsyncMock(return_value=fake_db))
    monkeypatch.setattr("security.auth.update_last_activity", AsyncMock(return_value=None))
    captured = {}

    async def fake_set_state(tg_id, state, actor_id=None, reason=None):
        captured["tg_id"] = tg_id
        captured["state"] = state
        captured["actor_id"] = actor_id
        return None

    monkeypatch.setattr("security.auth.set_user_state", fake_set_state)
    monkeypatch.setattr(admin_menu, "screen_admin_user", AsyncMock(return_value=None))
    monkeypatch.setattr(admin_menu, "show", AsyncMock(return_value=None))

    await admin_menu.screen_admin_user_do(q, ctx, 1, "approve", "99")

    assert captured == {"tg_id": 99, "state": "APPROVED", "actor_id": 1}


@pytest.mark.asyncio
async def test_journey_tool_entry_routes_to_help_screen(monkeypatch):
    from bot.menu_v3 import router
    q = FakeQuery(uid=10, data="v3:help")
    ctx = SimpleNamespace(user_data={})
    seen = {}

    async def fake_help(q, context, tg_id):
        seen["tg_id"] = tg_id

    monkeypatch.setattr(router.u, "screen_help", fake_help)
    await router.dispatch_v3(q, ctx, 10, "v3:help")
    assert seen["tg_id"] == 10


def test_journey_image_scan_selection_defaults():
    from image_scanner.targets import extract_targets

    targets = extract_targets(["https://a.example.com/path https://b.example.com/path https://www.example.com"])
    selected = [t for t in targets if t.get("selected")]
    root_domains = {t.get("root_domain") for t in selected}
    # Only main public root domain selected by default.
    assert root_domains == {"example.com"}
    assert all(t.get("root_domain") == "example.com" for t in selected)


def test_old_menu_callbacks_map_to_new_screens():
    # Phase 4: old buttons in old chats must still open matching new screen.
    assert legacy_target("user:usermenu") == "v3:menu"
    assert legacy_target("admin:menu") == "v3:admin"
    assert legacy_target("user:account") == "v3:acct"
    assert legacy_target("user:reports") == "v3:acct:reports:1"
    assert legacy_target("user:notifications") == "v3:notif:all:1"
    assert legacy_target("user:help") == "v3:help"
    assert legacy_target("user:history") == "v3:acct:reports:1"
    assert legacy_target("user:invoices") == "v3:inv:all:1"
