"""Final audit: emoji coverage, 1-2 button rows, discovery and separation."""
import ast
from pathlib import Path

import pytest
from telegram import InlineKeyboardButton


class FakeUser:
    def __init__(self, uid=1001, username="owner"):
        self.id = uid
        self.username = username


class FakeMessage:
    def __init__(self):
        self.sent = []
        self.edits = []
        self.markup_edits = []
        self.documents = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.sent.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.markup_edits.append(reply_markup)
        return self

    async def reply_document(self, document=None, filename=None, reply_markup=None, **kwargs):
        self.documents.append((filename, document, reply_markup))
        return self


class FakeQuery:
    def __init__(self, data="", uid=1001):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = FakeMessage()
        self.answers = 0

    async def answer(self, *args, **kwargs):
        self.answers += 1
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.message.markup_edits.append(reply_markup)
        return self.message


class FakeUpdate:
    def __init__(self, data="", uid=1001):
        self.callback_query = FakeQuery(data, uid)


class FakeContext:
    def __init__(self):
        self.user_data = {}
        self.bot = None


def _rows(markup):
    if markup is None:
        return []
    if isinstance(markup, list):
        return [markup]
    return list(markup.inline_keyboard)


def _buttons(markup):
    return [button for row in _rows(markup) for button in row]


def _callbacks(markup):
    return [button.callback_data for button in _buttons(markup)]


def _labels(markup):
    return [button.text for button in _buttons(markup)]


def _visible(value):
    from bot.ui import design
    from bot.ui.formatting import plain
    return design.unstyle(plain(value))


def _has_leading_emoji(label):
    text = str(label or "").strip()
    return bool(text) and not text[0].isalnum() and text[0] not in "([{</"


def _candidate(host, status="LIVE", **extra):
    row = {
        "host": host,
        "status": status,
        "addresses": ["203.0.113.10"] if status in ("LIVE", "UNVERIFIED") else [],
        "source": "certificate transparency",
        "sources": ["certificate transparency"],
        "kind": "discovered",
        "priority": status == "LIVE" and host.startswith("app."),
        "level": 1,
        "discovered_at": "2026-12-17T09:00:00+00:00",
        "observed_at": "2026-12-17T09:00:05+00:00",
        "http": {"responded": status == "LIVE", "attempts": []},
    }
    if status == "LIVE":
        row["http"]["attempts"] = [{
            "scheme": "https", "status": 200, "url": "https://" + host,
            "final_url": "https://" + host + "/", "error": None,
        }]
    row.update(extra)
    return row


def _payload(origin=None):
    return {
        "job_id": "SCAN-hostdisc",
        "domain": "lipanet.top",
        "status": "COMPLETED",
        "origin": origin,
        "discovery": {
            "domain": "lipanet.top",
            "registrable_domain": "lipanet.top",
            "candidates": [
                _candidate("app.lipanet.top"),
                _candidate("www.lipanet.top"),
                _candidate("api.lipanet.top", status="UNVERIFIED"),
                _candidate("old.lipanet.top", status="UNRESOLVED"),
            ],
            "sources": {},
        },
    }


def _image_scan():
    return {
        "image_scan_id": "IMG-abc12345",
        "targets": [
            {"target_number": i, "normalized": "host%d.lipanet.top" % i,
             "root_domain": "lipanet.top", "classification": "PUBLIC NAME",
             "selected": i == 1}
            for i in range(1, 11)
        ],
        "links": [{
            "target": "host1.lipanet.top", "status": "COMPLETED",
            "kind": "DISCOVERY", "reference": "SCAN-hostdisc",
        }],
        "root_domains": ["lipanet.top"],
    }


def _keyboard_factories():
    from bot.handlers import discover_ops
    from bot.keyboards import admin_kb, image_kb, scan_nav_kb, user_kb

    scan = _image_scan()
    image_origin = {"image_scan_id": scan["image_scan_id"],
                    "back_callback": "image:open:IMG-abc12345"}
    host_payload = _payload({
        "origin": "host_scan", "host_scan_id": "SCAN-host",
        "back_callback": "scanview:SCAN-host:menu",
    })
    image_payload = _payload({
        "origin": "image", "image_scan_id": scan["image_scan_id"],
    })
    discovery = {"job_id": "SCAN-d", "back_callback": "dscan:SCAN-prev:menu"}
    menus = {
        "user_main": user_kb.user_main_menu(True),
        "user_main_ordinary": user_kb.user_main_menu(False),
        "user_full": user_kb.full_user_menu(),
        "user_panel": user_kb.main_panel_kb(admin=True, approved=True),
        "back_user": user_kb.back_to_user_menu(),
        "scan_mode": user_kb.scan_mode_kb(),
        "scan_input": user_kb.scan_input_kb(),
        "scan_running_host": user_kb.scan_running_kb("SCAN-x", "host"),
        "scan_running_discovery": user_kb.scan_running_kb("SCAN-x", "discovery"),
        "scan_categories": user_kb.custom_scan_categories_kb(),
        "image_report": user_kb.image_report_kb("SCAN-i", image_origin),
        "image_report_no_origin": user_kb.image_report_kb("SCAN-i"),
        "handoff": user_kb.handoff_report_kb("SCAN-i"),
        "admin_main": admin_kb.admin_main_menu(),
        "admin_features": admin_kb.admin_features_menu(),
        "admin_full": admin_kb.admin_full_menu(),
        "admin_section": admin_kb.feature_section_menu(
            "intelligence", [("🔍 Thing", "admin:thing")],
        ),
        "admin_submenu": admin_kb.submenu_kb(
            "admin:menu", [[InlineKeyboardButton("✅ A", callback_data="a")]],
        ),
        "back_admin": admin_kb.back_to_admin_menu(),
        "back_features": admin_kb.back_to_features(),
        "admin_export": admin_kb.admin_export_row("users"),
        "scan_result": scan_nav_kb.scan_result_menu("SCAN-x", "HOST_SCAN"),
        "scan_result_dead": scan_nav_kb.scan_result_menu(
            "SCAN-x", "HOST_SCAN", dead=True,
        ),
        "scan_result_image": scan_nav_kb.scan_result_menu(
            "SCAN-x", "HOST_SCAN", image=image_origin,
        ),
        "scan_result_discovery": scan_nav_kb.scan_result_menu(
            "SCAN-x", "HOST_SCAN", discovery=discovery,
        ),
        "scan_result_port": scan_nav_kb.scan_result_menu(
            "SCAN-x", "PORT_SCAN", cancellable=True,
        ),
        "scan_result_sni": scan_nav_kb.scan_result_menu("SCAN-x", "SNI_SCAN"),
        "scan_result_ws": scan_nav_kb.scan_result_menu("SCAN-x", "WS_TEST"),
        "section_host": scan_nav_kb.section_nav("SCAN-x", "related", 1, 3),
        "section_image": scan_nav_kb.section_nav(
            "SCAN-x", "related", 1, 3, image=image_origin,
        ),
        "image_menu": image_kb.image_menu_kb(True),
        "image_upload": image_kb.image_upload_kb(),
        "image_processing": image_kb.image_processing_kb(scan["image_scan_id"]),
        "image_result": image_kb.image_result_kb(scan),
        "image_targets_p1": image_kb.image_targets_kb(scan, 1),
        "image_targets_p2": image_kb.image_targets_kb(scan, 2),
        "image_target": image_kb.image_target_kb(scan, scan["targets"][0]),
        "image_roots": image_kb.image_roots_kb(scan, {"lipanet.top"}),
        "image_reports": image_kb.image_reports_kb(scan["image_scan_id"]),
        "image_results": image_kb.image_results_kb(scan),
        "image_history": image_kb.image_history_kb(
            [scan, dict(scan, image_scan_id="IMG-two")], 1, 2,
        ),
        "image_settings": image_kb.image_settings_kb({"top_region": True}),
        "discovery_start": discover_ops.discovery_start_markup(),
        "discovery_cancelled": discover_ops.discovery_cancelled_markup(),
        "dashboard_host": discover_ops._dashboard_menu(host_payload),
        "dashboard_image": discover_ops._dashboard_menu(image_payload),
        "detail_host": discover_ops._detail_menu(host_payload, 1, "verified", 1),
        "detail_image": discover_ops._detail_menu(image_payload, 1, "verified", 1),
        "format_host": discover_ops._format_menu(
            "SCAN-hostdisc", "discovery", "scanview:SCAN-host:menu",
        ),
        "format_image": discover_ops._format_menu(
            "SCAN-hostdisc", "discovery", "image:results:IMG-abc12345",
        ),
    }
    for category in ("verified", "priority", "unverified", "rejected"):
        menus["category_host_" + category] = discover_ops._category_menu(
            host_payload, category, 1,
        )
        menus["category_image_" + category] = discover_ops._category_menu(
            image_payload, category, 1,
        )
    return menus


def test_every_keyboard_factory_row_has_one_or_two_buttons_and_emoji_labels():
    failures = []
    for name, markup in _keyboard_factories().items():
        for index, row in enumerate(_rows(markup)):
            if not (1 <= len(row) <= 2):
                failures.append("%s row %d has %d buttons" % (name, index, len(row)))
        for label in _labels(markup):
            if not _has_leading_emoji(label):
                failures.append("%s label lacks emoji: %r" % (name, label))
    assert failures == []


def test_literal_inline_keyboard_lists_never_contain_three_buttons():
    button_names = {"InlineKeyboardButton", "KeyboardButton"}
    violations = []

    def count_buttons(node):
        count = 0
        for child in ast.walk(node):
            if isinstance(child, ast.Call):
                func = child.func
                name = getattr(func, "id", None) or getattr(func, "attr", None)
                if name in button_names:
                    count += 1
        return count

    for path in sorted(Path("bot").rglob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, (ast.List, ast.Tuple)):
                direct = count_buttons(node)
                # Ignore the outer keyboard list wrapping one row.
                if direct >= 3:
                    has_nested_rows = any(
                        isinstance(elt, (ast.List, ast.Tuple)) for elt in node.elts
                    )
                    if not has_nested_rows:
                        violations.append(
                            "%s:%d literal row has %d buttons"
                            % (path, getattr(node, "lineno", 0), direct)
                        )
    assert violations == []


def test_image_reports_have_no_host_scanner_controls_and_all_rows_are_small():
    from bot.keyboards import user_kb
    from bot.keyboards.scan_nav_kb import scan_result_menu

    origin = {"image_scan_id": "IMG-abc12345"}
    forbidden = (
        "scan_discover:", "user:host_scanner", ":rescan", ":related",
        ":dns", ":ip", ":tech", ":http", ":tls", ":security", ":ports",
        ":dnssec", ":cdn", ":perf", ":redirect", ":hotspot",
    )
    for markup in (
        user_kb.image_report_kb("SCAN-i", origin),
        scan_result_menu("SCAN-i", "HOST_SCAN", image=origin),
    ):
        calls = _callbacks(markup)
        assert all(1 <= len(row) <= 2 for row in _rows(markup))
        assert not any(part in value for value in calls for part in forbidden)
        assert "✅" not in " ".join(_labels(markup))  # keep this menu neutral
        allowed = {
            "image:targets:IMG-abc12345:1",
            "image:roots:IMG-abc12345",
            "export:SCAN-i:menu",
            "image:results:IMG-abc12345",
            "user:image",
            "user:menu",
        }
        assert set(calls).issubset(allowed | {"scanview:SCAN-i:full"})
    labels = " ".join(_labels(scan_result_menu("SCAN-i", "HOST_SCAN", image=origin)))
    for expected in ("Extracted Targets", "Discover Subdomains",
                     "View Full Report", "Download Report",
                     "Image Scan Results", "Back to Image Scanner",
                     "Main Dashboard"):
        assert expected in labels
    image_menu = scan_result_menu("SCAN-i", "HOST_SCAN", image=origin)
    assert all(_has_leading_emoji(label) for label in _labels(image_menu))
    assert "IP Technology" not in labels
    assert "Rescan" not in labels

    # Host Scanner itself keeps its technical controls and discovery action.
    host_calls = _callbacks(scan_result_menu("SCAN-h", "HOST_SCAN"))
    for expected in (
        "scanview:SCAN-h:dns", "scanview:SCAN-h:ip", "scanview:SCAN-h:tech",
        "scanview:SCAN-h:http", "scanview:SCAN-h:tls", "scan_discover:SCAN-h",
    ):
        assert expected in host_calls


def test_host_origin_discovery_menus_return_to_the_host_report():
    from bot.handlers import discover_ops

    payload = _payload({
        "origin": "host_scan", "host_scan_id": "SCAN-host",
        "back_callback": "scanview:SCAN-host:menu",
    })
    for markup in (
        discover_ops._dashboard_menu(payload),
        discover_ops._category_menu(payload, "verified", 1),
        discover_ops._detail_menu(payload, 1, "verified", 1),
        discover_ops._format_menu(
            payload["job_id"], "discovery", "scanview:SCAN-host:menu",
        ),
    ):
        calls = _callbacks(markup)
        assert "scanview:SCAN-host:menu" in calls
        labels = " ".join(_labels(markup))
        if "PDF" not in labels:  # format menus label their back row simply Back
            assert "Back to Host Report" in labels
        assert not any(value.startswith("image:") for value in calls)
        assert all(1 <= len(row) <= 2 for row in _rows(markup))
        assert all(_has_leading_emoji(label) for label in _labels(markup))


@pytest.mark.asyncio
async def test_host_scan_discovery_callback_derives_root_and_keeps_origin(monkeypatch):
    from bot.handlers import callbacks, discover_ops

    cached = {
        "kind": "HOST_SCAN", "user_id": 1001,
        "result": {"target": "https://app.lipanet.top:443/login",
                   "status": "COMPLETED"},
    }
    seen = []

    async def allowed(*args, **kwargs):
        return True

    async def allowed_scan(*args, **kwargs):
        return True, ""

    async def fake_discovery(update, context, target, job_id=None):
        seen.append((update.effective_user.id, target, job_id,
                     dict(context.user_data)))

    monkeypatch.setattr(callbacks, "user_actions_allowed", allowed)
    monkeypatch.setattr(callbacks, "check_scan_access", allowed_scan)
    monkeypatch.setattr(callbacks, "get_scan", lambda job_id: cached)
    monkeypatch.setattr(discover_ops, "run_discovery", fake_discovery)

    update = FakeUpdate("scan_discover:SCAN-host")
    context = FakeContext()
    await callbacks.callback_router(update, context)
    assert len(seen) == 1
    uid, target, job_id, user_data = seen[0]
    assert uid == 1001
    assert target == "lipanet.top"
    assert job_id.startswith("SCAN-")
    origin = user_data["discovery_origin:" + job_id]
    assert origin == {
        "origin": "host_scan", "host_scan_id": "SCAN-host",
        "back_callback": "scanview:SCAN-host:menu",
    }
    message_texts = [text for text, _ in (
        update.callback_query.message.sent + update.callback_query.message.edits
    )]
    assert any("lipanet.top" in _visible(text)
               and "SCAN-host" in _visible(text)
               for text in message_texts)
    assert any(_has_leading_emoji(_visible(text).splitlines()[0].strip())
               for text in message_texts if _visible(text).strip())


@pytest.mark.asyncio
async def test_image_scan_callback_cannot_start_host_discovery(monkeypatch):
    from bot.handlers import callbacks, discover_ops
    from bot.keyboards import user_kb

    origin = {"image_scan_id": "IMG-abc12345",
              "back_callback": "image:open:IMG-abc12345"}
    cached = {"kind": "HOST_SCAN", "user_id": 1001,
              "result": {"target": "www.lipanet.top", "image_origin": origin}}
    seen = []

    async def allowed(*args, **kwargs):
        return True

    async def allowed_scan(*args, **kwargs):
        return True, ""

    async def fake_discovery(*args, **kwargs):
        seen.append(args)

    monkeypatch.setattr(callbacks, "user_actions_allowed", allowed)
    monkeypatch.setattr(callbacks, "check_scan_access", allowed_scan)
    monkeypatch.setattr(callbacks, "get_scan", lambda job_id: cached)
    monkeypatch.setattr(discover_ops, "run_discovery", fake_discovery)

    update = FakeUpdate("scan_discover:SCAN-img")
    await callbacks.callback_router(update, FakeContext())
    assert seen == []
    markup = (update.callback_query.message.sent + update.callback_query.message.edits)[-1][1]
    assert set(_callbacks(markup)) == set(_callbacks(
        user_kb.image_report_kb("SCAN-img", origin)
    ))


@pytest.mark.asyncio
async def test_host_discovery_dashboard_category_and_detail_navigation(monkeypatch):
    from bot.handlers import discover_ops

    payload = _payload({
        "origin": "host_scan", "host_scan_id": "SCAN-host",
        "back_callback": "scanview:SCAN-host:menu",
    })
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}

    async def load_scan(job_id):
        return cached

    async def persist(*args, **kwargs):
        return None

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    monkeypatch.setattr(discover_ops, "_persist_discovery_payload", persist)

    for data in (
        "dscan:SCAN-hostdisc:menu",
        "dscan:SCAN-hostdisc:cat:verified:1",
        "dscan:SCAN-hostdisc:inspect:1:verified:1",
    ):
        q = FakeQuery(data)
        await discover_ops.handle_discovery_callback(q, None, 1001, data)
        outputs = q.message.sent + q.message.edits
        assert outputs
        text, markup = outputs[-1]
        assert "scanview:SCAN-host:menu" in _callbacks(markup)
        assert "Back to Host Report" in " ".join(_labels(markup))
        assert all(1 <= len(row) <= 2 for row in _rows(markup))
        assert _has_leading_emoji(_visible(text).splitlines()[0].strip())


def test_notification_delivery_adds_emoji_without_doubling_existing():
    from notifications.notification_queue import _emoji_text

    assert _emoji_text("Scan completed", "REPORT").startswith("📄 ")
    assert _emoji_text("Approval granted", "APPROVAL").startswith("✅ ")
    assert _emoji_text("⚠️ Existing warning", "REPORT") == "⚠️ Existing warning"
    assert _emoji_text("Plain alert").startswith("🔔 ")


@pytest.mark.asyncio
async def test_admin_settings_screen_is_emoji_structured(monkeypatch):
    from bot.handlers import callbacks

    async def allowed(*args, **kwargs):
        return True

    async def allowed_scan(*args, **kwargs):
        return True, ""

    monkeypatch.setattr(callbacks, "user_actions_allowed", allowed)
    monkeypatch.setattr(callbacks, "check_scan_access", allowed_scan)
    update = FakeUpdate("admin:settings")
    await callbacks.callback_router(update, FakeContext())
    outputs = update.callback_query.message.sent + update.callback_query.message.edits
    assert outputs
    text = _visible(outputs[-1][0])
    assert "SYSTEM SETTINGS" in text
    assert _has_leading_emoji(text.splitlines()[0].strip())
    assert "System settings (safe):" not in text
    assert any(line.strip().startswith(("🔹", "📌", "•")) or _has_leading_emoji(line.strip())
               for line in text.splitlines()[1:] if line.strip())
