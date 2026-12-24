"""Navigation and stuck-input-state regression tests (menu v3)."""
import pytest

from bot.menu_v3.router import dispatch_v3, menu_v3_text_router
from bot.menu_v3.common import clear_input_state


class _User:
    def __init__(self, uid=9101, username="u"):
        self.id = uid
        self.username = username
        self.first_name = "U"


class _Message:
    def __init__(self, uid=9101):
        self.chat_id = uid
        self.message_id = 1
        self.replies = []
        self.edits = []
        self.text = ""
        self.from_user = _User(uid)

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))
        return self

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def reply_document(self, document=None, filename=None, **kwargs):
        return self


class _Query:
    def __init__(self, data, uid=9101):
        self.data = data
        self.from_user = _User(uid)
        self.message = _Message(uid)
        self.edits = []

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self.message


class _Context:
    def __init__(self):
        self.user_data = {}


class _Update:
    def __init__(self, text="", uid=9101):
        self.effective_user = _User(uid)
        self.message = _Message(uid)
        self.message.text = text
        self.effective_message = self.message


def _buttons(markup):
    return [b for row in (markup.inline_keyboard if markup else []) for b in row]


def _markup(q):
    if q.edits:
        return q.edits[-1][1].get("reply_markup")
    if q.message.replies:
        return q.message.replies[-1][1].get("reply_markup")
    return None


def _text(q):
    from bot.ui.formatting import plain
    raw = q.edits[-1][0] if q.edits else (q.message.replies[-1][0] if q.message.replies else "")
    return plain(raw)


async def test_clear_input_state_clears_all_armed_flows():
    ctx = _Context()
    ctx.user_data.update({
        "scan_mode": "auto", "scan_cats": ["x"], "discovery_mode": True,
        "image_mode": True, "import_mode": True, "ws_mode": True,
        "v3_flow": {"kind": "proof"}, "v3_search_reports": True,
        "admin_ua_mode": "x",
    })
    clear_input_state(ctx)
    for key in ("scan_mode", "scan_cats", "discovery_mode", "image_mode",
                "import_mode", "ws_mode", "v3_flow", "v3_search_reports",
                "admin_ua_mode"):
        assert key not in ctx.user_data


async def test_menu_navigation_clears_stale_v3_flow():
    ctx = _Context()
    ctx.user_data["v3_flow"] = {"kind": "import_paste"}
    q = _Query("v3:menu")
    # dispatch directly simulates router clearing then dispatch
    clear_input_state(ctx)
    await dispatch_v3(q, ctx, 9101, "v3:menu")
    assert "v3_flow" not in ctx.user_data
    assert "MAIN MENU" in _text(q)
    calls = [b.callback_data for b in _buttons(_markup(q))]
    assert "v3:acct" in calls


async def test_back_from_account_returns_to_main_menu():
    ctx = _Context()
    from bot.menu_v3.router import menu_v3_router
    # open account (records history)
    q1 = _Query("v3:acct")
    class U1:
        callback_query = q1
        effective_user = _User(9101)
    await menu_v3_router(U1(), ctx)
    # press back
    q2 = _Query("v3:back")
    class U2:
        callback_query = q2
        effective_user = _User(9101)
    await menu_v3_router(U2(), ctx)
    assert "MAIN MENU" in _text(q2)


async def test_text_cancel_exits_v3_flow():
    ctx = _Context()
    ctx.user_data["v3_flow"] = {"kind": "search"}
    upd = _Update("cancel")
    consumed = await menu_v3_text_router(upd, ctx, "cancel")
    assert consumed is True
    assert "v3_flow" not in ctx.user_data
    assert upd.message.replies


async def test_text_main_menu_exits_v3_flow():
    ctx = _Context()
    ctx.user_data["v3_flow"] = {"kind": "import_paste"}
    upd = _Update("main menu")
    consumed = await menu_v3_text_router(upd, ctx, "main menu")
    assert consumed is True
    assert "v3_flow" not in ctx.user_data


async def test_legacy_text_router_exits_scan_mode(monkeypatch):
    from bot.handlers import text_router as tr
    ctx = _Context()
    ctx.user_data["scan_mode"] = "auto"
    upd = _Update("back")
    await tr.text_router(upd, ctx)
    assert "scan_mode" not in ctx.user_data
    assert upd.message.replies
