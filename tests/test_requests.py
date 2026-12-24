"""The Send Request workflow and the administrator contact link."""
from types import SimpleNamespace

from bot.handlers import requests
from database.db import get_db, now_iso


async def _user(telegram_id, username=None, state="APPROVED"):
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id=?", (telegram_id,))
    await db.insert("users", {
        "telegram_id": telegram_id,
        "username": username,
        "display_name": "Test",
        "state": state,
        "created_at": now_iso(),
        "updated_at": now_iso(),
    })


async def _admin(telegram_id, active=1):
    db = await get_db()
    await db.execute("DELETE FROM administrators WHERE telegram_id=?", (telegram_id,))
    await db.insert("administrators", {
        "telegram_id": telegram_id,
        "permissions": "",
        "active": active,
    })


async def _clean():
    db = await get_db()
    await db.execute("DELETE FROM administrators")
    await db.execute("DELETE FROM users")


class FakeBot:
    def __init__(self, fail=False):
        self.sent = []
        self.fail = fail

    async def send_message(self, chat_id, text, **kwargs):
        if self.fail:
            raise RuntimeError("delivery failed")
        self.sent.append((chat_id, text))
        return SimpleNamespace(message_id=9000 + len(self.sent))


class FakeMessage:
    def __init__(self, text=""):
        self.text = text
        self.replies = []

    async def reply_text(self, text, **kwargs):
        self.replies.append(text)


class FakeUser:
    def __init__(self, telegram_id=5005, username="asker"):
        self.id = telegram_id
        self.username = username


class FakeUpdate:
    def __init__(self, text=""):
        self.effective_user = FakeUser()
        self.message = FakeMessage(text)


class FakeContext:
    def __init__(self, fail=False):
        self.bot = FakeBot(fail=fail)


def test_contact_link_is_a_telegram_profile():
    assert requests.contact_link("deizzen") == "https://t.me/deizzen"
    assert requests.contact_link("@deizzen") == "https://t.me/deizzen"
    assert requests.contact_link("") is None
    assert requests.contact_link(None) is None


def test_default_contact_username_is_deizzen(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "CONTACT_USERNAME", "@deizzen")
    assert requests.configured_contact_username() == "deizzen"
    assert requests.contact_link("deizzen") == "https://t.me/deizzen"


async def test_configured_contact_handle_owns_the_profile_link(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "CONTACT_USERNAME", "@deizzen")
    await _clean()
    await _user(1001, "owner_name")
    contact = await requests.resolve_admin_contact()
    assert contact == {"telegram_id": 1001, "username": "deizzen"}
    assert requests.contact_link(contact["username"]) == "https://t.me/deizzen"


async def test_primary_owner_username_wins_without_a_configured_handle(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "CONTACT_USERNAME", "")
    await _clean()
    await _user(1001, "owner_name")
    await _user(2002, "backup_name")
    contact = await requests.resolve_admin_contact()
    assert contact == {"telegram_id": 1001, "username": "owner_name"}


async def test_active_administrator_is_used_when_owner_has_no_username(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "CONTACT_USERNAME", "")
    await _clean()
    await _user(1001, None)
    await _user(3003, "delegated")
    await _admin(3003)
    contact = await requests.resolve_admin_contact()
    assert contact == {"telegram_id": 3003, "username": "delegated"}


async def test_contact_without_username_has_no_link(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "CONTACT_USERNAME", "")
    await _clean()
    await _user(1001, None)
    contact = await requests.resolve_admin_contact()
    assert contact["telegram_id"] == 1001
    assert requests.contact_link(contact["username"]) is None


class _NewMessage:
    def __init__(self):
        self.edits = []
        self.replies = []

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))
        return self

    async def edit_message_reply_markup(self, reply_markup=None):
        return True


class _NewQuery:
    def __init__(self, data="v3:req:send", uid=5005):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = _NewMessage()

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text, **kwargs):
        self.message.edits.append((text, kwargs))
        return self.message


class _NewContext:
    def __init__(self, bot=None):
        self.user_data = {}
        self.bot = bot or FakeBot()


async def _request_flow(uid=5005):
    return {
        "kind": "req", "step": "preview", "category": "GENERAL",
        "subject": "Add a scan target",
        "description": "Please add a new scan target for me.",
        "reference": None,
    }


async def test_request_reaches_the_administrator_and_the_user_is_told():
    from bot.menu_v3.router import dispatch_v3
    from bot.ui.formatting import plain
    from notifications.notification_queue import process_outbox

    await _clean()
    await _user(1001, "owner_name")
    await _user(5005, "asker")
    context = _NewContext()
    context.user_data["v3_flow"] = await _request_flow()
    q = _NewQuery("v3:req:send", 5005)
    await dispatch_v3(q, context, 5005, "v3:req:send")
    screen = plain(q.message.edits[-1][0])
    assert "✅" in screen and "Request sent" in screen
    assert "team was notified" in screen

    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM user_requests WHERE user_telegram_id=5005")
    assert row and row["description"] == "Please add a new scan target for me."
    admin_notif = await db.fetchone(
        "SELECT * FROM notifications WHERE owner_telegram_id=1001 "
        "AND event='request_received'")
    assert admin_notif and row["request_id"] in (admin_notif["subject"] or "")
    outbox = await db.fetchall(
        "SELECT * FROM notification_outbox WHERE owner_telegram_id=1001 "
        "AND event_type='MENU_ALERT'")
    assert len(outbox) == 1 and outbox[0]["status"] == "PENDING"

    await process_outbox(context.bot)
    admin_messages = [item for item in context.bot.sent if item[0] == 1001]
    assert len(admin_messages) == 1
    _chat_id, body = admin_messages[0]
    assert "5005" in body
    assert "@asker" in body
    assert "Please add a new scan target for me." in body
    delivered = await db.fetchone(
        "SELECT * FROM notification_outbox WHERE notification_id=?",
        (outbox[0]["notification_id"],))
    assert delivered["status"] == "DELIVERED"


async def test_failed_delivery_is_reported_honestly(monkeypatch):
    from bot.menu_v3.router import dispatch_v3
    from bot.ui.formatting import plain
    from notifications import notification_queue

    await _clean()
    await _user(1001, "owner_name")
    await _user(5005, "asker")

    async def failing_enqueue(*args, **kwargs):
        raise RuntimeError("delivery failed")

    monkeypatch.setattr(notification_queue, "enqueue_notification", failing_enqueue)
    context = _NewContext(FakeBot(fail=True))
    context.user_data["v3_flow"] = await _request_flow()
    q = _NewQuery("v3:req:send", 5005)
    await dispatch_v3(q, context, 5005, "v3:req:send")
    screen = plain(q.message.edits[-1][0])
    assert "⚠️" in screen
    assert "did not go through" in screen or "did not reach" in screen
    assert "saved" in screen.lower()
    assert context.bot.sent == []

    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM user_requests WHERE user_telegram_id=5005")
    assert row is not None
    outbox = await db.fetchall(
        "SELECT * FROM notification_outbox WHERE event_type='MENU_ALERT'")
    assert outbox == []
    notified = await db.fetchall(
        "SELECT * FROM notifications WHERE owner_telegram_id=1001 "
        "AND event='request_received'")
    assert notified, "the admin inbox still stores the failed alert"


async def test_user_panel_shows_the_admin_contact_link():
    from bot.handlers.start import panel_text
    text = panel_text(False, contact_link="https://t.me/owner_name")
    assert "Contact Admin" in text
    assert "https://t.me/owner_name" in text
    assert "<code>https://t.me/owner_name</code>" not in text
