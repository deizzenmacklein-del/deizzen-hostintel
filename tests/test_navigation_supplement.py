"""Supplementary Phase 1 navigation acceptance tests.

Covers the shared navigation controls, multi-level Back stacks, state
preservation, panel separation, and navigation after errors/cancellations.
"""
import pytest

from bot.keyboards.user_kb import (
    BACK, BACK_SECTION, BACK_SUBMENU, MAIN_DASHBOARD,
)
from bot.ui import design
from bot.ui.formatting import plain
from database.db import get_db, now_iso

NAV_LABELS = {BACK, BACK_SUBMENU, BACK_SECTION, MAIN_DASHBOARD}


class _User:
    def __init__(self, uid):
        self.id = uid
        self.username = "navtest%s" % uid


class _Message:
    _next_id = 7000

    def __init__(self, uid):
        _Message._next_id += 1
        self.message_id = _Message._next_id
        self.chat_id = uid
        self.from_user = _User(uid)
        self.replies = []
        self.edits = []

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
        return self


class _Query:
    def __init__(self, data, uid=1001):
        self.data = data
        self.from_user = _User(uid)
        self.message = _Message(uid)

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        return True


class _Context:
    def __init__(self):
        self.user_data = {}


class _Update:
    def __init__(self, data, uid=1001):
        self.callback_query = _Query(data, uid)
        self.effective_user = _User(uid)


def _labels(markup):
    return [b.text for row in (markup.inline_keyboard if markup else []) for b in row]


def _calls(markup):
    return [b.callback_data for row in (markup.inline_keyboard if markup else [])
            for b in row if b.callback_data]


def _screen_markup(q):
    parts = list(q.message.replies) + list(q.message.edits)
    return parts[-1][1] if parts else None


def _screen_text(q):
    parts = list(q.message.replies) + list(q.message.edits)
    return "\n".join(design.unstyle(plain(item[0])) for item in parts)


async def _approved(uid, username):
    from security.auth import create_user, set_user_state
    await create_user(uid, username=username, display_name=username)
    await set_user_state(uid, "APPROVED", actor_id=1001, reason="test")


def test_all_navigation_labels_are_standard_and_emoji_prefixed():
    from bot.keyboards.user_kb import (
        back_to_user_menu, scan_mode_kb, scan_input_kb,
        custom_scan_categories_kb, full_user_menu,
    )
    from bot.keyboards.admin_kb import admin_full_menu, back_to_admin_menu
    from bot.keyboards.image_kb import image_menu_kb, image_upload_kb, image_cancelled_kb
    from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav
    from bot.menu_v3.user import import_menu_kb
    from bot.menu_v3.common import has_emoji
    from bot.handlers import discover_ops

    # Legacy scan, image and discovery keyboards keep their standard labels.
    markups = [
        back_to_user_menu(), scan_mode_kb(), scan_input_kb(),
        custom_scan_categories_kb(),
        admin_full_menu(), back_to_admin_menu(),
        image_menu_kb(), image_upload_kb(), image_cancelled_kb(),
        scan_result_menu("SCAN-nav", "HOST_SCAN"), section_nav("SCAN-nav", "dns"),
        discover_ops._dashboard_menu({"job_id": "SCAN-nav"}),
        discover_ops._category_menu({"job_id": "SCAN-nav"}, "verified", 1),
        discover_ops._detail_menu({"job_id": "SCAN-nav"}, 1, "verified", 1),
    ]
    for markup in markups:
        labels = _labels(markup)
        assert BACK in labels, labels
        assert MAIN_DASHBOARD in labels, labels
        for label in labels:
            if label.startswith(("↩️ Back", "🏠 Back")):
                assert label in NAV_LABELS, label
                assert not label[0].isalnum(), label

    # Rebuilt menu v3 screens use Back | Menu, two buttons per row and emoji.
    for markup in (full_user_menu(), import_menu_kb()):
        rows = markup.inline_keyboard
        assert rows[-2][0].text == "⬅️ Back"
        assert rows[-2][1].text == "🏠 Menu"
        assert "Main Dashboard" in rows[-1][0].text
        assert all(1 <= len(row) <= 2 for row in rows)
        for label in _labels(markup):
            assert has_emoji(label), label


@pytest.mark.asyncio
async def test_image_upload_back_returns_to_image_scanner_and_error_has_nav():
    from bot.handlers.callbacks import callback_router
    await _approved(9101, "img_nav")
    context = _Context()
    await callback_router(_Update("user:menu", 9101), context)
    await callback_router(_Update("user:image", 9101), context)
    upload = _Update("image:upload", 9101)
    await callback_router(upload, context)
    labels = _labels(_screen_markup(upload.callback_query))
    assert BACK in labels and BACK_SECTION in labels and MAIN_DASHBOARD in labels
    update = _Update("nav:back", 9101)
    await callback_router(update, context)
    calls = _calls(_screen_markup(update.callback_query))
    assert "image:upload" in calls and "image:results" in calls
    assert "image:settings" in calls
    assert "image:host_scanner" not in calls
    assert "user:menu" in calls

    # A missing image scan opens an error screen with Back, Section and Dashboard.
    update = _Update("image:open:IMG-missing", 9101)
    await callback_router(update, context)
    labels = _labels(_screen_markup(update.callback_query))
    assert BACK in labels and BACK_SECTION in labels and MAIN_DASHBOARD in labels
    assert "user:image" in _calls(_screen_markup(update.callback_query))


@pytest.mark.asyncio
async def test_custom_scan_selection_survives_back_to_host_scanner():
    from bot.handlers.callbacks import callback_router, custom_selections
    await _approved(9102, "custom_nav")
    custom_selections.pop(9102, None)
    context = _Context()
    await callback_router(_Update("user:host_scanner", 9102), context)
    await callback_router(_Update("scan:custom", 9102), context)
    await callback_router(_Update("scan:cat:dns", 9102), context)
    update = _Update("nav:back", 9102)
    await callback_router(update, context)
    assert "scan:custom" in _calls(_screen_markup(update.callback_query))
    assert "scan:auto" in _calls(_screen_markup(update.callback_query))
    await callback_router(_Update("scan:custom", 9102), context)
    assert "dns" in custom_selections.get(9102, set())
    custom_selections.pop(9102, None)


@pytest.mark.asyncio
async def test_admin_panel_deep_back_and_unauthorized_forged_callbacks_leave_no_stack():
    from bot.handlers.callbacks import callback_router
    await _approved(9103, "admin_nav_denied")
    context = _Context()
    await callback_router(_Update("user:menu", 9103), context)
    for forged in ("admin:menu", "admin:users", "admin:invoices", "admin:inv:list"):
        update = _Update(forged, 9103)
        await callback_router(update, context)
        assert "Administrators only. You do not have permission to access this section." in _screen_text(update.callback_query)
        assert context.user_data.get("nav_panel") != "admin"
        assert "admin" not in (context.user_data.get("nav_stacks") or {})
    update = _Update("nav:back", 9103)
    await callback_router(update, context)
    text = _screen_text(update.callback_query)
    assert "USER ACCESS" in text and "ADMIN CONTROL CENTER" not in text
    assert "admin:menu" not in _calls(_screen_markup(update.callback_query))

    # Authorized administrator walks several admin levels and returns step by step.
    admin_context = _Context()
    await callback_router(_Update("admin:menu", 1001), admin_context)
    await callback_router(_Update("admin:invoices", 1001), admin_context)
    update = _Update("admin:inv:list", 1001)
    await callback_router(update, admin_context)
    assert "ALL INVOICES" in _screen_text(update.callback_query).upper()
    update = _Update("nav:back", 1001)
    await callback_router(update, admin_context)
    assert "INVOICE MANAGEMENT" in _screen_text(update.callback_query).upper()
    update = _Update("nav:back", 1001)
    await callback_router(update, admin_context)
    assert "ADMIN CONTROL CENTER" in _screen_text(update.callback_query)
    assert "admin:invoices" in _calls(_screen_markup(update.callback_query))


@pytest.mark.asyncio
async def test_notifications_and_registry_screens_record_navigation():
    from bot.handlers.callbacks import _apply_navigation
    state = {}
    _apply_navigation("user:menu", state)
    _apply_navigation("notif:MENU", state)
    _apply_navigation("notif:SYSTEM", state)
    assert _apply_navigation("nav:back", state) == "notif:MENU"
    assert _apply_navigation("nav:back", state) == "user:menu"

    from bot.handlers.registry_views import registry_list_page, registry_host_page
    from registry.registry import add_or_update_host
    number, _ = await add_or_update_host("nav-registry.example", {"http_status": 200})
    q = _Query("admin:registry", 1001)
    await registry_list_page(q, 1)
    labels = _labels(_screen_markup(q))
    assert BACK in labels and MAIN_DASHBOARD in labels
    assert "admin:registry" not in _calls(_screen_markup(q))
    q2 = _Query("admin:registry:host:%s" % number, 1001)
    await registry_host_page(q2, number)
    labels = _labels(_screen_markup(q2))
    assert BACK in labels and BACK_SUBMENU in labels
    assert BACK_SECTION in labels and MAIN_DASHBOARD in labels


@pytest.mark.asyncio
async def test_admin_screens_with_buttons_and_prompts_include_navigation():
    from bot.handlers.callbacks import admin_users_list
    from bot.handlers.admin_messages import show_admin_search_prompt
    from bot.handlers.invoice_ops import show_admin_invoice_audit
    from bot.handlers.registry_views import registry_list_page

    await _approved(9104, "pending_nav_user")
    q = _Query("admin:users", 1001)
    await admin_users_list(q, 1001)
    labels = _labels(_screen_markup(q))
    assert BACK in labels and BACK_SECTION in labels and MAIN_DASHBOARD in labels

    q = _Query("admin:msg:search", 1001)
    await show_admin_search_prompt(q)
    labels = _labels(_screen_markup(q))
    assert BACK in labels and BACK_SUBMENU in labels
    assert BACK_SECTION in labels and MAIN_DASHBOARD in labels

    q = _Query("admin:inv:audit:INV-nav", 1001)
    await show_admin_invoice_audit(q, {
        "invoice_id": "INV-nav", "invoice_number": "INV-2026-0099",
        "status": "UNPAID", "events": [],
    })
    labels = _labels(_screen_markup(q))
    assert BACK in labels and BACK_SECTION in labels and MAIN_DASHBOARD in labels

    q = _Query("admin:registry", 1001)
    await registry_list_page(q, 1)
    labels = _labels(_screen_markup(q))
    assert BACK in labels and MAIN_DASHBOARD in labels


@pytest.mark.asyncio
async def test_running_scan_keyboard_does_not_offer_a_cancel_free_back_action():
    from bot.keyboards.user_kb import scan_running_kb
    calls = _calls(scan_running_kb("SCAN-running", "host"))
    assert calls == ["scan_cancel:SCAN-running:host"]
    assert BACK not in _labels(scan_running_kb("SCAN-running", "host"))


@pytest.mark.asyncio
async def test_failed_and_cancelled_scan_screens_carry_navigation():
    from bot.handlers.callbacks import _is_nav_recordable
    from bot.keyboards.user_kb import back_to_user_menu
    from bot.handlers.scan_run import _discovery_back_markup
    from bot.handlers.ws_ops import back_to_user_menu as ws_back
    assert back_to_user_menu().inline_keyboard
    assert ws_back is not None
    assert _is_nav_recordable("scan_cancel:SCAN-x:host")
    origin = {"back_callback": "dscan:SCAN-d:menu"}
    labels = _labels(_discovery_back_markup(origin))
    assert BACK in labels and BACK_SECTION in labels and MAIN_DASHBOARD in labels
    assert "dscan:SCAN-d:menu" in _calls(_discovery_back_markup(origin))
    labels = _labels(back_to_user_menu())
    assert BACK in labels and BACK_SECTION in labels and MAIN_DASHBOARD in labels
