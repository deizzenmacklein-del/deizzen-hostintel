from unittest.mock import MagicMock, AsyncMock
from config.settings import Config

Config.PRIMARY_OWNER_ID = 1001


async def test_callback_unauthorized_scan_access():
    from bot.scan_cache import store_scan
    from bot.handlers.callbacks import callback_router
    scan = {"host": "example.com", "status": "SUCCESS", "http": {}, "ip": "1.2.3.4", "ip_intel": {}, "dns": {}, "cdn": {}, "server_tech": {}, "coverage": {}, "errors": []}
    store_scan("JOBX", "HOST_SCAN", scan, report_text="r", summary="s", user_id=1001)

    class FakeUser:
        def __init__(self, uid): self.id = uid; self.username = "u"; self.full_name = "U"
    class FakeQuery:
        def __init__(self, data, uid):
            self.data = data; self.from_user = FakeUser(uid); self.edits = []
        async def answer(self): pass
        async def edit_message_text(self, text, reply_markup=None, **kwargs): self.edits.append(text)
    class FakeUpd:
        def __init__(self, data, uid): self.callback_query = FakeQuery(data, uid)

    ctx = MagicMock(); ctx.user_data = {}
    upd = FakeUpd("scanview:JOBX:dns", 9999)
    await callback_router(upd, ctx)
    from bot.ui import design
    assert any("unauthorized" in design.unstyle(e).lower() or "access denied" in design.unstyle(e).lower() for e in upd.callback_query.edits)


async def test_compare_command_requires_ownership(monkeypatch):
    from bot.handlers.commands import compare_command

    async def allow(uid):
        return True, None

    monkeypatch.setattr("bot.handlers.commands.check_user_access", allow)

    class FakeUser:
        def __init__(self, uid): self.id = uid; self.username = "u"; self.full_name = "U"
    class FakeMsg:
        def __init__(self): self.replies = []
        async def reply_text(self, text, reply_markup=None, **kwargs): self.replies.append(text)
    class FakeUpd:
        def __init__(self, uid):
            self.effective_user = FakeUser(uid)
            self.message = FakeMsg()
    class FakeCtx:
        def __init__(self, args): self.args = args; self.user_data = {}

    upd = FakeUpd(1001)
    ctx = FakeCtx(["NOPE1", "NOPE2"])
    await compare_command(upd, ctx)
    # Phase 1 removed Compare Scans from the user interface. The legacy
    # command must now refuse access and must not expose scan ownership data.
    replies = [str(r).lower() for r in upd.message.replies]
    assert replies and any("not available" in r for r in replies)
    assert not any("not found" in r or "not owned" in r for r in replies)
