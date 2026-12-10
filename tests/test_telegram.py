from unittest.mock import AsyncMock, MagicMock
from bot.handlers.start import start_command
from bot.handlers.callbacks import callback_router


class FakeUser:
    def __init__(self, uid, username="u", full_name="User"):
        self.id = uid
        self.username = username
        self.full_name = full_name


class FakeMessage:
    def __init__(self):
        self.replies = []
        self.message_id = 1
        self.chat_id = 1
    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append(text)
        return self
    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.replies.append(text)
        return self


class FakeUpdate:
    def __init__(self, uid):
        self.effective_user = FakeUser(uid)
        self.message = FakeMessage()


class FakeContext:
    def __init__(self):
        self.user_data = {}
        self.bot = MagicMock()
        self.bot.send_message = AsyncMock()


async def test_start_primary_owner():
    from config.settings import Config
    Config.PRIMARY_OWNER_ID = 1001
    upd = FakeUpdate(1001)
    ctx = FakeContext()
    await start_command(upd, ctx)
    assert any("Welcome" in r for r in upd.message.replies)


async def test_start_pending_user():
    upd = FakeUpdate(5005)
    ctx = FakeContext()
    await start_command(upd, ctx)
    assert any("pending approval" in r for r in upd.message.replies)


class FakeQuery:
    def __init__(self, data, uid):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = FakeMessage()
        self.edits = self.message.replies
    async def answer(self):
        pass
    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edits.append(text)


class FakeCallbackUpdate:
    def __init__(self, data, uid):
        self.callback_query = FakeQuery(data, uid)


async def test_callback_unauthorized_admin():
    upd = FakeCallbackUpdate("admin:menu", 9999)
    ctx = FakeContext()
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any("unauthorized" in design.unstyle(e).lower() for e in upd.callback_query.edits)
