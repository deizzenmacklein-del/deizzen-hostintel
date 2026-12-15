"""The Send Request workflow and the administrator contact link."""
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

    async def send_message(self, chat_id, text):
        if self.fail:
            raise RuntimeError("delivery failed")
        self.sent.append((chat_id, text))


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


async def test_request_reaches_the_administrator_and_the_user_is_told():
    await _clean()
    await _user(1001, "owner_name")
    update = FakeUpdate("Please add a new scan target for me.")
    context = FakeContext()
    state = await requests.receive_request(update, context)
    assert state == requests.ConversationHandler.END
    assert len(context.bot.sent) == 1
    chat_id, body = context.bot.sent[0]
    assert chat_id == 1001
    assert "5005" in body
    assert "@asker" in body
    assert "Please add a new scan target for me." in body
    assert "✅" in update.message.replies[0]
    assert "has your message" in update.message.replies[0]


async def test_failed_delivery_is_reported_honestly():
    await _clean()
    await _user(1001, "owner_name")
    update = FakeUpdate("Anything")
    context = FakeContext(fail=True)
    await requests.receive_request(update, context)
    assert context.bot.sent == []
    assert "⚠️" in update.message.replies[0]
    assert "did not reach" in update.message.replies[0]


async def test_user_panel_shows_the_admin_contact_link():
    from bot.handlers.start import panel_text
    text = panel_text(False, contact_link="https://t.me/owner_name")
    assert "Contact Admin" in text
    assert "https://t.me/owner_name" in text
    assert "<code>https://t.me/owner_name</code>" not in text
