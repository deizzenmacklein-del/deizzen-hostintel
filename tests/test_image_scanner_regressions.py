"""Regression tests for the Image Scanner stabilization work.

Covers the InlineKeyboardMarkup download crash, canonical menus, individual
target selection, batch continuation, Image Scanner report navigation,
emoji usage, history/report association, callback acknowledgement, isolation
and download failure handling.
"""
import pytest

from bot.ui import design
from bot.ui.formatting import plain
from image_scanner import store, view


def visible(value):
    return design.unstyle(plain(value))


def callbacks_in(markup):
    return [
        button.callback_data
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


def labels_in(markup):
    return [
        button.text
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


def message_texts(message):
    return [text for text, _markup in message.edits + message.replies]


def message_markup(message):
    for text, markup in reversed(message.edits + message.replies):
        if markup is not None:
            return markup
    return None


class FakeUser:
    def __init__(self, uid=1001, username="owner"):
        self.id = uid
        self.username = username


class FakeMessage:
    _next_id = 9000

    def __init__(self, uid=1001):
        FakeMessage._next_id += 1
        self.message_id = FakeMessage._next_id
        self.chat_id = 55
        self.from_user = FakeUser(uid)
        self.replies = []
        self.edits = []
        self.markups = []
        self.documents = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.markups.append(reply_markup)
        return self

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((filename, document))
        return self


class RaisingMessage(FakeMessage):
    async def reply_document(self, document=None, filename=None, **kwargs):
        raise RuntimeError("Telegram rejected the document")


class FakeQuery:
    def __init__(self, data="", uid=1001, message=None):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = message or FakeMessage(uid)
        self.answers = 0

    async def answer(self, *args, **kwargs):
        self.answers += 1
        return True

    async def edit_message_text(self, text=None, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.message.markups.append(reply_markup)
        return self.message

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.message.documents.append((filename, document))
        return self.message


class FakeContext:
    def __init__(self):
        self.user_data = {}


class FakeUpdate:
    def __init__(self, data, uid=1001, message=None):
        self.callback_query = FakeQuery(data, uid, message)


def _target(number, host, root="example.com", selected=True):
    return {
        "target_number": number,
        "original": host,
        "normalized": host,
        "host_type": "subdomain",
        "root_domain": root,
        "path": "",
        "confidence": 0.9,
        "validation": "VALID · PUBLIC NAME",
        "classification": "PUBLIC NAME",
        "selected": selected,
        "occurrences": [{"source": "image text", "line": host, "confidence": 0.9}],
    }


async def _stored_scan(uid=1001, hosts=None, status="COMPLETED", scan_id=None, **extra):
    hosts = hosts or ["www.example.com", "api.example.com", "203.0.113.5"]
    from image_scanner.targets import _domain_meta
    targets = [
        _target(
            index, host,
            root=None if host.replace(".", "").isdigit()
            else _domain_meta(host)["root_domain"],
        )
        for index, host in enumerate(hosts, start=1)
    ]
    if scan_id:
        from database.db import get_db, now_iso
        db = await get_db()
        await db.insert("image_scans", {
            "image_scan_id": scan_id,
            "user_telegram_id": uid,
            "filename": "shot.png",
            "mime_type": "image/png",
            "size_bytes": 10,
            "status": "RUNNING",
            "created_at": now_iso(),
            "cancel_flag": 0,
        })
    else:
        scan_id = await store.create_scan(uid, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, targets, {"targets": len(targets), "roots": 1, "ips": 1})
    await store.update_scan(scan_id, status=status, **extra)
    return scan_id, await store.load_scan(scan_id, uid)


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)


# --- 1. download crash ------------------------------------------------------

@pytest.mark.asyncio
async def test_callback_router_export_menu_has_no_inline_keyboard_shadowing():
    """The export handler runs without the UnboundLocalError shadowing bug."""
    from bot.handlers.callbacks import callback_router

    update = FakeUpdate("export:SCAN-ok:menu", 1001)
    await callback_router(update, FakeContext())
    assert update.callback_query.message.edits or update.callback_query.message.replies
    calls = callbacks_in(message_markup(update.callback_query.message))
    assert "export:SCAN-ok:pdf" in calls
    assert "export:SCAN-ok:csv" in calls
    assert "export:SCAN-ok:xlsx" in calls
    assert "export:SCAN-ok:txt" not in calls
    assert "export:SCAN-ok:menu" not in calls


def test_callback_router_has_no_shadowing_inline_keyboard_import():
    import pathlib
    source = (
        pathlib.Path(__file__).resolve().parents[1]
        / "bot" / "handlers" / "callbacks.py"
    ).read_text()
    assert "from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update" in source
    start = source.index("async def callback_router(")
    end = source.index("\nasync def handle_scan_cancel(", start)
    body = source[start:end]
    assert "import InlineKeyboardMarkup" not in body
    assert "as _IKM" not in body


@pytest.mark.asyncio
async def test_pdf_report_download_is_confirmed_after_delivery():
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan()
    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:export:%s:pdf" % scan_id)
    assert [name for name, _doc in q.message.documents] == ["%s.pdf" % scan_id]
    assert q.message.documents[0][1][:4] == b"%PDF"
    confirmations = [visible(text) for text, _ in q.message.replies]
    assert any("IMAGE REPORT DOWNLOAD SENT" in text for text in confirmations)
    assert any("✅" in text and "Telegram accepted the document" in text for text in confirmations)


@pytest.mark.asyncio
async def test_txt_export_is_removed_and_csv_download_is_confirmed_after_delivery():
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan()
    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:export:%s:csv" % scan_id)
    assert [name for name, _doc in q.message.documents] == ["%s.csv" % scan_id]
    body = q.message.documents[0][1].decode("utf-8-sig")
    assert scan_id in body and "DEIZZEN HOSTINTEL" in body
    assert any("IMAGE REPORT DOWNLOAD SENT" in visible(text) for text, _ in q.message.replies)

    # A legacy TXT callback never produces a TXT file.
    q2 = FakeQuery()
    await handle_image_callback(q2, FakeContext(), 1001, "image:export:%s:txt" % scan_id)
    assert q2.message.documents
    assert not any(name.endswith(".txt") for name, _doc in q2.message.documents)


@pytest.mark.asyncio
async def test_download_delivery_failure_never_claims_success():
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan()
    q = FakeQuery(message=RaisingMessage())
    await handle_image_callback(q, FakeContext(), 1001, "image:export:%s:pdf" % scan_id)
    shown = visible("\n".join(text for text, _ in q.message.edits + q.message.replies))
    assert "IMAGE REPORT DOWNLOAD FAILED" in shown
    assert "DOWNLOAD SENT" not in shown
    assert "❌" in shown


# --- 3. individual target selection ----------------------------------------

@pytest.mark.asyncio
async def test_individual_target_selection_and_counter():
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan()
    context = FakeContext()
    q = FakeQuery()
    await handle_image_callback(q, context, 1001, "image:toggle:%s:1:1" % scan_id)
    scan = await store.load_scan(scan_id, 1001)
    assert [item["selected"] for item in scan["targets"]] == [False, True, True]
    shown = visible(q.message.edits[-1][0])
    assert "SELECTED: 2 / 3" in shown
    calls = callbacks_in(q.message.edits[-1][1])
    assert "image:scanselected:%s" % scan_id in calls
    assert any("Scan Selected (2)" in label for label in labels_in(q.message.edits[-1][1]))


@pytest.mark.asyncio
async def test_multiple_target_selection_scans_only_selected_targets(monkeypatch):
    from bot.handlers import image_ops, scan_run

    scan_id, _scan = await _stored_scan(
        hosts=["www.example.com", "api.example.com", "203.0.113.5", "example.co.ke"],
    )
    await store.toggle_target(scan_id, 2)
    await store.toggle_target(scan_id, 4)
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append(target)
        return {"status": "SUCCESS", "job_id": job_id}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:scanselected:%s" % scan_id,
    )
    assert seen == ["www.example.com", "203.0.113.5"]


@pytest.mark.asyncio
async def test_scan_all_scans_every_target_and_keeps_selection(monkeypatch):
    from bot.handlers import image_ops, scan_run

    scan_id, _scan = await _stored_scan()
    await store.select_all(scan_id, False)
    await store.toggle_target(scan_id, 2)
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append(target)
        return {"status": "SUCCESS", "job_id": job_id}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:scanall:%s" % scan_id)
    assert seen == ["www.example.com", "api.example.com", "203.0.113.5"]
    scan = await store.load_scan(scan_id, 1001)
    assert [item["selected"] for item in scan["targets"]] == [False, True, False]


@pytest.mark.asyncio
async def test_clear_selection_then_scan_selected_scans_nothing(monkeypatch):
    from bot.handlers import image_ops, scan_run

    scan_id, _scan = await _stored_scan()
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append(target)
        return {"status": "SUCCESS", "job_id": job_id}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:clearselection:%s" % scan_id)
    scan = await store.load_scan(scan_id, 1001)
    assert not any(item["selected"] for item in scan["targets"])
    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:scanselected:%s" % scan_id)
    assert seen == []
    shown = visible("\n".join(text for text, _ in q.message.edits + q.message.replies))
    assert "Select at least one extracted target" in shown


@pytest.mark.asyncio
async def test_large_selection_is_scanned_in_batches_with_continuation(monkeypatch):
    from bot.handlers import image_ops, scan_run

    hosts = ["host%d.example.com" % index for index in range(1, 13)]
    scan_id, _scan = await _stored_scan(hosts=hosts)
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append(target)
        return {"status": "SUCCESS", "job_id": job_id}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    context = FakeContext()
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, context, 1001, "image:scanselected:%s" % scan_id,
    )
    assert len(seen) == 10
    calls = callbacks_in(q.message.edits[-1][1])
    assert "image:scanremaining:%s" % scan_id in calls
    assert any("Continue with 2 remaining" in label for label in labels_in(q.message.edits[-1][1]))

    q2 = FakeQuery()
    await image_ops.handle_image_callback(
        q2, context, 1001, "image:scanremaining:%s" % scan_id,
    )
    assert seen[10:] == ["host11.example.com", "host12.example.com"]
    scan = await store.load_scan(scan_id, 1001)
    assert len(scan["links"]) == 12


# --- 2/4/7. menus and post-report navigation --------------------------------

def test_canonical_image_menu_uses_two_columns_without_host_scanner_duplicates():
    from bot.keyboards.image_kb import image_menu_kb

    menu = image_menu_kb(has_scan=False)
    rows = menu.inline_keyboard
    assert [len(row) for row in rows] == [2, 2, 2, 1]
    assert callbacks_in(menu)[:4] == [
        "image:upload", "image:auto", "image:results", "image:settings",
    ]
    calls = callbacks_in(menu)
    assert "image:latest" not in calls
    assert "image:host_scanner" not in calls
    assert "image:discovery" not in calls
    assert "image:reports" not in calls
    assert "image:history" not in calls
    assert "user:menu" in calls

    with_scan = image_menu_kb(has_scan=True)
    assert [len(row) for row in with_scan.inline_keyboard] == [2, 2, 1, 2, 1]
    assert callbacks_in(with_scan)[:5] == [
        "image:upload", "image:auto", "image:latest", "image:results",
        "image:settings",
    ]


def test_results_menu_pairs_reports_history_and_navigation():
    from bot.keyboards.image_kb import image_results_kb

    scan = {"image_scan_id": "IMG-abc12345", "links": []}
    menu = image_results_kb(scan)
    assert [len(row) for row in menu.inline_keyboard] == [2, 2]
    calls = callbacks_in(menu)
    assert calls == [
        "image:reports:IMG-abc12345",
        "image:history",
        "user:image",
        "user:menu",
    ]


def test_post_image_scan_report_menu_has_only_image_controls():
    from bot.keyboards.scan_nav_kb import scan_result_menu

    origin = {"image_scan_id": "IMG-abc12345", "back_callback": "image:open:IMG-abc12345"}
    menu = scan_result_menu("SCAN-img", "HOST_SCAN", image=origin)
    assert [len(row) for row in menu.inline_keyboard] == [2, 2, 2, 1]
    calls = callbacks_in(menu)
    assert calls == [
        "image:targets:IMG-abc12345:1",
        "image:roots:IMG-abc12345",
        "scanview:SCAN-img:full",
        "export:SCAN-img:menu",
        "image:results:IMG-abc12345",
        "user:image",
        "user:menu",
    ]
    assert "scanview:SCAN-img:related" not in calls
    assert "scanview:SCAN-img:rescan" not in calls
    labels = labels_in(menu)
    for word in ("Extracted Targets", "Discover Subdomains", "View Full Report",
                 "Download Report", "Image Scan Results", "Back to Image Scanner",
                 "Main Dashboard"):
        assert any(word in label for label in labels)
    assert not any("Rescan" in label for label in labels)


def test_section_nav_keeps_image_context_and_never_adds_host_scanner():
    from bot.keyboards.scan_nav_kb import section_nav

    origin = {"image_scan_id": "IMG-abc12345", "back_callback": "image:open:IMG-abc12345"}
    menu = section_nav("SCAN-img", "related", 1, 2, image=origin)
    calls = callbacks_in(menu)
    assert "scanview:SCAN-img:full" in calls
    assert "user:image" in calls
    assert "user:menu" in calls
    assert not any(":dns" in value or ":security" in value for value in calls)
    assert "user:host_scanner" not in calls
    for markup in (
        __import__("bot.keyboards.image_kb", fromlist=["x"]).image_menu_kb(True),
    ):
        assert "user:host_scanner" not in callbacks_in(markup)


def test_two_column_layout_across_all_image_keyboards():
    from bot.keyboards import image_kb
    from bot.keyboards.scan_nav_kb import section_nav

    scan = {
        "image_scan_id": "IMG-abc12345",
        "targets": [
            {"target_number": 1, "normalized": "app.lipanet.top", "selected": True,
             "root_domain": "lipanet.top", "classification": "PUBLIC NAME"},
            {"target_number": 2, "normalized": "www.lipanet.top", "selected": False,
             "root_domain": "lipanet.top", "classification": "PUBLIC NAME"},
        ],
        "links": [],
    }
    targets = image_kb.image_targets_kb(scan, 1)
    rows = targets.inline_keyboard
    # Hostname toggles stay one per row; the actions below use two columns.
    assert [len(row) for row in rows[:2]] == [1, 1]
    assert [len(row) for row in rows[2:5]] == [2, 2, 1]
    assert callbacks_in(targets)[2:8] == [
        "image:scanselected:IMG-abc12345",
        "image:scanall:IMG-abc12345",
        "image:roots:IMG-abc12345",
        "image:clearselection:IMG-abc12345",
        "image:selectall:IMG-abc12345",
        "user:image",
    ]
    # One Download entry opens the format menu; no duplicate direct formats.
    assert [len(row) for row in image_kb.image_reports_kb("IMG-abc12345").inline_keyboard] == [2, 1, 2]
    assert [len(row) for row in image_kb.image_settings_kb({"top_region": True}).inline_keyboard] == [1, 2]
    assert [len(row) for row in image_kb.image_result_kb(scan).inline_keyboard] == [2, 2]
    assert [len(row) for row in image_kb.image_upload_kb().inline_keyboard] == [2, 1]
    assert [len(row) for row in image_kb.image_cancelled_kb().inline_keyboard] == [1, 2, 1]
    assert [len(row) for row in image_kb.image_target_kb(scan, scan["targets"][0]).inline_keyboard] == [2, 1, 1, 2]
    assert [len(row) for row in image_kb.image_roots_kb(scan, {"lipanet.top"}).inline_keyboard] == [1, 1, 1, 2]
    assert [len(row) for row in section_nav("SCAN-img", "related", 1, 2, image={"back_callback": "image:open:IMG-abc12345"}).inline_keyboard] == [1, 1, 1, 2]


def test_long_labels_use_full_width_rows_and_remain_readable():
    from bot.keyboards import image_kb

    scan = {
        "image_scan_id": "IMG-abc12345",
        "targets": [{"target_number": 1, "normalized": "app.lipanet.top", "selected": True}],
        "links": [],
    }
    history = image_kb.image_history_kb([{
        "image_scan_id": "IMG-abc12345",
        "root_domains": ["lipanet.top", "example.co.ke"],
    }], 1, 1)
    # A history entry is a long label, so it gets a full-width row.
    assert len(history.inline_keyboard[0]) == 1
    assert "Image Scan — (lipanet.top + 1 more)" in history.inline_keyboard[0][0].text
    # Long navigation labels get full-width rows where they are not paired.
    assert len(image_kb.image_reports_kb("IMG-abc12345").inline_keyboard[1]) == 1
    assert "Back to Scan Results" in image_kb.image_reports_kb("IMG-abc12345").inline_keyboard[1][0].text
    assert len(image_kb.image_targets_kb(scan, 1).inline_keyboard[0]) == 1
    for markup in (
        image_kb.image_menu_kb(True), image_kb.image_targets_kb(scan, 1),
        image_kb.image_reports_kb("IMG-abc12345"), image_kb.image_results_kb(scan),
        history, image_kb.image_settings_kb({"top_region": True}),
    ):
        for row in markup.inline_keyboard:
            assert 1 <= len(row) <= 2
            for button in row:
                assert button.text.strip()
                assert len(button.text) <= 60
            if len(row) == 2:
                # Paired labels stay short enough to read side by side.
                assert all(len(button.text) <= 30 for button in row), [b.text for b in row]


def test_no_duplicate_buttons_in_image_keyboards():
    from bot.keyboards import image_kb

    scan = {
        "image_scan_id": "IMG-abc12345",
        "targets": [
            {"target_number": 1, "normalized": "app.lipanet.top", "selected": True},
            {"target_number": 2, "normalized": "www.lipanet.top", "selected": False},
        ],
        "links": [],
    }
    markups = [
        image_kb.image_menu_kb(False), image_kb.image_menu_kb(True),
        image_kb.image_upload_kb(), image_kb.image_cancelled_kb(),
        image_kb.image_result_kb(scan), image_kb.image_targets_kb(scan, 1),
        image_kb.image_target_kb(scan, scan["targets"][0]),
        image_kb.image_roots_kb(scan, set()),
        image_kb.image_reports_kb("IMG-abc12345"),
        image_kb.image_results_kb(scan),
        image_kb.image_history_kb([], 1, 2),
        image_kb.image_settings_kb({"top_region": True}),
    ]
    for markup in markups:
        calls = callbacks_in(markup)
        labels = labels_in(markup)
        assert len(calls) == len(set(calls)), calls
        assert len(labels) == len(set(labels)), labels


@pytest.mark.asyncio
async def test_all_image_keyboard_callbacks_are_handled(monkeypatch):
    from bot.handlers import discover_ops, image_ops, scan_run
    from bot.keyboards import image_kb

    scan_id, scan = await _stored_scan()

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        return {"status": "SUCCESS", "job_id": job_id}

    async def fake_discovery(update, context, target, job_id=None):
        from database.db import get_db, now_iso
        await (await get_db()).insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 1001,
            "scan_type": "DISCOVERY", "target": target, "status": "COMPLETED",
            "created_at": now_iso(),
        })

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    monkeypatch.setattr(discover_ops, "run_discovery", fake_discovery)
    callbacks = []
    for markup in (
        image_kb.image_menu_kb(True), image_kb.image_result_kb(scan),
        image_kb.image_targets_kb(scan, 1), image_kb.image_target_kb(scan, scan["targets"][0]),
        image_kb.image_roots_kb(scan, {"example.com"}),
        image_kb.image_reports_kb(scan_id), image_kb.image_results_kb(scan),
        image_kb.image_history_kb([], 1, 1),
        image_kb.image_settings_kb({"top_region": True}),
    ):
        callbacks.extend(callbacks_in(markup))
    for data in dict.fromkeys(callbacks):
        if data in ("nav:back", "user:menu", "user:usermenu"):
            continue
        q = FakeQuery()
        await image_ops.handle_image_callback(q, FakeContext(), 1001, data)
        shown = visible("\n".join(message_texts(q.message)))
        assert "UNKNOWN IMAGE ACTION" not in shown, data


@pytest.mark.asyncio
async def test_completed_image_host_scan_shows_image_report_menu(monkeypatch):
    from bot.handlers import scan_run
    from bot.scan_cache import load_scan

    async def fake_scan(target, mode="auto", options=None, job_id=None,
                        progress=None):
        return {
            "target": target, "host": target,
            "timestamp": "2026-13-01T00:00:00Z", "status": "SUCCESS",
            "ip": "203.0.113.9",
            "dns": {"A": {"values": ["203.0.113.9"], "error": None}},
            "ip_intel": {}, "http": {"http_status": 200, "https_status": 200,
                                     "final_url": "https://www.example.com/",
                                     "errors": []},
            "coverage": {}, "errors": [],
        }

    monkeypatch.setattr(scan_run, "scan_host", fake_scan)
    origin = {"image_scan_id": "IMG-abc12345", "back_callback": "image:open:IMG-abc12345"}
    update = type("Update", (), {
        "effective_user": FakeUser(1001),
        "effective_message": FakeMessage(1001),
    })()
    update.message = update.effective_message
    await scan_run.run_single_scan(
        update, FakeContext(), "www.example.com", "auto", [],
        image_origin=origin,
    )
    messages = update.effective_message.replies
    assert any("HOST INTELLIGENCE REPORT" in visible(text) for text, _ in messages)
    calls = callbacks_in(messages[-1][1])
    assert len(calls) == 7
    assert calls[5] == "user:image"
    assert calls[6] == "user:menu"
    assert not any(":dns" in value or ":security" in value or ":ports" in value
                   for value in calls)
    assert not any(value.endswith(":rescan") or value.endswith(":related")
                   for value in calls)
    assert "user:host_scanner" not in calls
    job_id = calls[2].split(":")[1]
    cached = await load_scan(job_id)
    assert cached["result"]["image_origin"] == origin


@pytest.mark.asyncio
async def test_scanview_with_image_origin_keeps_context_and_rescan(monkeypatch):
    from bot.handlers import callbacks, scan_run
    from bot.scan_cache import clear_cache, store_scan

    clear_cache()
    origin = {"image_scan_id": "IMG-abc12345", "back_callback": "image:open:IMG-abc12345"}
    scan = {
        "host": "www.example.com", "target": "www.example.com",
        "status": "SUCCESS", "http": {}, "dns": {}, "ip_intel": {},
        "cdn": {}, "server_tech": {}, "errors": [],
        "image_origin": origin,
    }
    store_scan("SCAN-imgmenu", "HOST_SCAN", scan, report_text="r",
               summary="s", user_id=1001)

    update = FakeUpdate("scanview:SCAN-imgmenu:menu", 1001)
    await callbacks.callback_router(update, FakeContext())
    calls = callbacks_in((update.callback_query.message.edits
                          + update.callback_query.message.replies)[-1][1])
    assert calls == [
        "image:targets:IMG-abc12345:1",
        "image:roots:IMG-abc12345",
        "scanview:SCAN-imgmenu:full",
        "export:SCAN-imgmenu:menu",
        "image:results:IMG-abc12345",
        "user:image",
        "user:menu",
    ]
    assert "scanview:SCAN-imgmenu:related" not in calls
    assert "scanview:SCAN-imgmenu:rescan" not in calls

    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None,
                        discovery_origin=None, image_origin=None):
        seen.append((target, image_origin))

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    for blocked in ("scanview:SCAN-imgmenu:rescan", "scanview:SCAN-imgmenu:related",
                    "scanview:SCAN-imgmenu:dns", "scanview:SCAN-imgmenu:ip"):
        update = FakeUpdate(blocked, 1001)
        await callbacks.callback_router(update, FakeContext())
        last = (update.callback_query.message.edits
                + update.callback_query.message.replies)[-1]
        assert "Host Scanner section is not available" in last[0]
        blocked_calls = callbacks_in(last[1])
        assert "scanview:SCAN-imgmenu:rescan" not in blocked_calls
        assert "scanview:SCAN-imgmenu:related" not in blocked_calls
    assert seen == []


# --- 5/6. emoji and formatting ----------------------------------------------

@pytest.mark.asyncio
async def test_every_image_keyboard_button_has_a_leading_emoji_and_unique_callback():
    from bot import keyboards
    from bot.keyboards import image_kb

    scan_id, scan = await _stored_scan()
    markups = [
        image_kb.image_menu_kb(False), image_kb.image_menu_kb(True),
        image_kb.image_upload_kb(), image_kb.image_processing_kb(scan_id),
        image_kb.image_cancelled_kb(), image_kb.image_result_kb(scan),
        image_kb.image_targets_kb(scan, 1), image_kb.image_targets_kb(scan, 1) if False else None,
        image_kb.image_target_kb(scan, scan["targets"][0]),
        image_kb.image_roots_kb(scan, set()),
        image_kb.image_reports_kb(scan_id),
        image_kb.image_results_kb(scan),
        image_kb.image_history_kb([], 1, 2),
        image_kb.image_settings_kb({"top_region": True}),
    ]
    for markup in markups:
        if markup is None:
            continue
        for label in labels_in(markup):
            assert label.strip() and not label.strip()[0].isalnum(), label
        calls = callbacks_in(markup)
        assert len(calls) == len(set(calls)), calls


@pytest.mark.asyncio
async def test_all_image_text_screens_start_with_an_emoji():
    scan_id, scan = await _stored_scan()
    texts = [
        (view.menu_text(), "🖼️"),
        (view.upload_text(), "🖼️"),
        (view.auto_upload_text(), "⚡"),
        (view.result_text(scan), "✅"),
        (view.targets_text(scan), "🎯"),
        (view.target_detail_text(scan, scan["targets"][0]), "🎯"),
        (view.roots_text(scan), "🔍"),
        (view.results_text(scan), "📊"),
        (view.reports_text(scan), "📄"),
        (view.settings_text({"top_region": True}), "⚙️"),
        (view.cancelled_text(scan), "🛑"),
        (view.summary_report(scan), "🖼️"),
    ]
    for text, glyph in texts:
        assert text.startswith(glyph), (glyph, text[:40])
    rows, page, pages, total = await store.history(1001)
    assert view.history_text(rows, page, pages, total).startswith("🗂️")


@pytest.mark.asyncio
async def test_history_entries_show_domain_status_count_and_date():
    scan_id, _scan = await _stored_scan(
        hosts=["app.lipanet.top"], scan_id="IMG-hist000001",
        created_at="2026-12-16T10:00:00+00:00",
    )
    rows, page, pages, total = await store.history(1001)
    text = visible(view.history_text(rows, page, pages, total))
    assert "IMAGE SCAN HISTORY" in text
    assert "1. 📷 Image Scan — (lipanet.top)" in text
    assert "✅ COMPLETED · 1 target" in text
    assert "📅 16 December 2026" in text
    assert scan_id in text


@pytest.mark.asyncio
async def test_result_summary_explains_counts_and_zero_ip_without_claiming_status():
    scan_id, scan = await _stored_scan()
    scan["ip_count"] = 0
    text = visible(view.result_text(scan))
    for label in ("OCR EXTRACTION", "EXTRACTED HOSTNAMES", "ROOT DOMAINS",
                  "IP ADDRESSES EXTRACTED", "SELECTED TARGETS",
                  "SCANNED TARGETS", "SUCCESSFUL RESULTS",
                  "FAILED OR INCONCLUSIVE"):
        assert label in text
    assert "Zero IP addresses extracted" in text
    assert "no host scan or discovery has run yet" in text
    assert "online" not in text.lower()


# --- 8. history and report association --------------------------------------

@pytest.mark.asyncio
async def test_history_pagination_keyboard_and_page_2():
    for index in range(9):
        scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
        await store.update_scan(scan_id, status="COMPLETED")
    from bot.handlers.image_ops import handle_image_callback

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:history:page:2")
    assert "page 2/2" in visible(q.message.edits[-1][0])
    calls = callbacks_in(q.message.edits[-1][1])
    assert "image:history:page:1" in calls
    assert "image:results" in calls


@pytest.mark.asyncio
async def test_reports_and_downloads_match_the_requested_scan():
    from bot.handlers.image_ops import handle_image_callback

    scan_a, _ = await _stored_scan(hosts=["alpha.example.com"], scan_id="IMG-aaaa000001")
    scan_b, _ = await _stored_scan(hosts=["beta.example.org"], scan_id="IMG-bbbb000002")

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:reports:%s" % scan_b)
    shown = visible(q.message.edits[-1][0])
    assert "IMG-bbbb000002" in shown
    assert "IMG-aaaa000001" not in shown

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:export:%s:csv" % scan_a)
    filename, doc = q.message.documents[0]
    assert filename == "IMG-aaaa000001.csv"
    body = doc.decode("utf-8-sig")
    assert "alpha.example.com" in body
    assert "beta.example.org" not in body


# --- 7. callbacks, navigation, acknowledgement, isolation -------------------

@pytest.mark.asyncio
async def test_callback_router_acknowledges_image_callbacks_once():
    from bot.handlers.callbacks import callback_router

    scan_id, _scan = await _stored_scan()
    update = FakeUpdate("image:targets:%s:1" % scan_id, 1001)
    await callback_router(update, FakeContext())
    assert update.callback_query.answers == 1
    calls = callbacks_in(update.callback_query.message.edits[-1][1])
    assert f"image:toggle:{scan_id}:1:1" in calls
    assert "user:image" in calls and "user:menu" in calls


@pytest.mark.asyncio
async def test_back_to_image_scanner_and_main_dashboard_callbacks_work():
    from bot.handlers.callbacks import callback_router

    update = FakeUpdate("user:image", 1001)
    await callback_router(update, FakeContext())
    markup = message_markup(update.callback_query.message)
    calls = callbacks_in(markup)
    assert "user:menu" in calls
    assert any("Back to Main Dashboard" in label for label in labels_in(markup))

    scan_id, _scan = await _stored_scan()
    update = FakeUpdate("image:results:%s" % scan_id, 1001)
    await callback_router(update, FakeContext())
    markup = message_markup(update.callback_query.message)
    calls = callbacks_in(markup)
    assert "image:history" in calls
    assert "image:reports:%s" % scan_id in calls
    assert "user:image" in calls and "user:menu" in calls


@pytest.mark.asyncio
async def test_image_callbacks_are_owner_isolated():
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan(uid=1001)
    for data in (
        "image:open:%s" % scan_id,
        "image:toggle:%s:1:1" % scan_id,
        "image:export:%s:pdf" % scan_id,
        "image:reports:%s" % scan_id,
    ):
        q = FakeQuery(uid=2002)
        await handle_image_callback(q, FakeContext(), 2002, data)
        shown = visible("\n".join(message_texts(q.message)))
        assert "does not belong" in shown
        assert q.message.documents == []
    scan = await store.load_scan(scan_id, 1001)
    assert all(item["selected"] for item in scan["targets"])


@pytest.mark.asyncio
async def test_cancellation_and_missing_scan_recovery():
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan(status="PROCESSING")
    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:cancel:%s" % scan_id)
    scan = await store.load_scan(scan_id, 1001)
    assert scan["status"] == "CANCELLED"
    assert "CANCELLED" in visible(q.message.edits[-1][0])

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:open:IMG-missing")
    shown = visible("\n".join(message_texts(q.message)))
    assert "IMAGE SCAN NOT AVAILABLE" in shown
    calls = callbacks_in(message_markup(q.message))
    assert "user:image" in calls and "user:menu" in calls


@pytest.mark.asyncio
async def test_scan_selected_batch_isolation_between_users_contexts():
    from bot.handlers import image_ops, scan_run

    hosts = ["host%d.example.com" % index for index in range(1, 13)]
    scan_id, _scan = await _stored_scan(hosts=hosts)
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append(target)
        return {"status": "SUCCESS", "job_id": job_id}

    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    try:
        q = FakeQuery()
        await image_ops.handle_image_callback(
            q, FakeContext(), 1001, "image:scanselected:%s" % scan_id,
        )
        # Another user cannot consume the first user's pending queue.
        other = FakeQuery(uid=2002)
        await image_ops.handle_image_callback(
            other, FakeContext(), 2002, "image:scanremaining:%s" % scan_id,
        )
        assert len(seen) == 10
    finally:
        monkeypatch.undo()


# --- Review corrections: navigation, status, continuation, cancellation -----

def test_back_to_image_scanner_opens_main_menu_and_legacy_context_is_normalized():
    from bot.keyboards import image_kb, user_kb
    from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav

    scan = {"image_scan_id": "IMG-abc12345", "targets": [], "links": []}
    origin = {"image_scan_id": "IMG-abc12345", "back_callback": "image:open:IMG-abc12345"}
    for markup in (
        image_kb.image_result_kb(scan),
        scan_result_menu("SCAN-img", None, image=origin),
        section_nav("SCAN-img", "related", 1, 1, image=origin),
        user_kb.image_report_kb("SCAN-img", image_origin=origin),
    ):
        calls = callbacks_in(markup)
        assert "user:image" in calls
        assert "image:open:IMG-abc12345" not in calls
    # Opening a history entry still opens that scan result.
    history = image_kb.image_history_kb([{
        "image_scan_id": "IMG-abc12345", "root_domains": ["example.com"],
    }], 1, 1)
    assert "image:open:IMG-abc12345" in callbacks_in(history)


@pytest.mark.asyncio
async def test_result_text_does_not_claim_extraction_only_after_host_scan():
    scan_id, scan = await _stored_scan()
    await store.link_reference(scan_id, "HOST_SCAN", "SCAN-one", "www.example.com", "COMPLETED")
    scan = await store.load_scan(scan_id, 1001)
    text = visible(view.result_text(scan))
    assert "no host scan or discovery has run yet" not in text
    assert "SCANNED TARGETS: 1" in text
    assert "SUCCESSFUL RESULTS: 1" in text
    assert "TARGETS AWAITING SCANNING: 2" in text
    assert "REMAINING SELECTED TARGETS" not in text
    assert "DISCOVERY OPERATIONS: 0" in text


@pytest.mark.asyncio
async def test_result_text_distinguishes_discovery_only_and_hides_dns_instruction():
    scan_id, scan = await _stored_scan()
    await store.link_reference(scan_id, "DISCOVERY", "DSC-one", "example.com", "COMPLETED")
    scan = await store.load_scan(scan_id, 1001)
    text = visible(view.result_text(scan))
    assert "Discovery has run. Host scanning has not run yet." in text
    assert "no host scan or discovery has run yet" not in text
    assert "Zero IP addresses extracted" not in text


@pytest.mark.asyncio
async def test_automatic_scan_stores_pending_queues_and_continues_without_duplicates(monkeypatch):
    from bot.handlers import discover_ops, image_ops, scan_run
    from database.db import get_db, now_iso

    hosts = [
        "h1.one.com", "h2.two.com", "h3.three.com", "h4.four.com",
        "h5.one.com", "h6.two.com", "h7.three.com", "h8.four.com",
        "h9.one.com", "h10.two.com", "h11.three.com", "h12.four.com",
    ]
    scan_id, scan = await _stored_scan(hosts=hosts)
    seen_hosts, seen_roots = [], []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen_hosts.append(target)
        return {"status": "SUCCESS", "job_id": job_id}

    async def fake_discovery(update, context, target, job_id=None):
        seen_roots.append(target)
        await (await get_db()).insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 1001,
            "scan_type": "DISCOVERY", "target": target, "status": "COMPLETED",
            "created_at": now_iso(),
        })

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    monkeypatch.setattr(discover_ops, "run_discovery", fake_discovery)
    context = FakeContext()
    progress = FakeMessage(1001)
    update = type("AutoUpdate", (), {
        "effective_user": FakeUser(1001), "effective_message": progress,
    })()
    await image_ops._automatic_run(update, context, 1001, progress, scan)
    assert len(seen_hosts) == 10
    assert len(seen_roots) == 3
    assert context.user_data["image_pending_hosts:%s" % scan_id] == [11, 12]
    assert len(context.user_data["image_pending_roots:%s" % scan_id]) == 1
    calls = callbacks_in(progress.edits[-1][1])
    assert "image:autocontinue:%s" % scan_id in calls
    assert any("Continue with 3 remaining" in label for label in labels_in(progress.edits[-1][1]))

    q = FakeQuery()
    await image_ops.handle_image_callback(q, context, 1001, "image:autocontinue:%s" % scan_id)
    assert seen_hosts[10:] == ["h11.three.com", "h12.four.com"]
    assert len(seen_roots) == 4
    assert "image_pending_hosts:%s" % scan_id not in context.user_data
    assert "image_pending_roots:%s" % scan_id not in context.user_data


@pytest.mark.asyncio
async def test_child_cancellation_counts_skipped_items_and_preserves_queue(monkeypatch):
    from bot.handlers import image_ops, scan_run

    hosts = ["host%d.example.com" % index for index in range(1, 13)]
    scan_id, _scan = await _stored_scan(hosts=hosts)
    calls = {"count": 0}

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        calls["count"] += 1
        if calls["count"] == 1:
            return {"status": "CANCELLED", "job_id": job_id}
        return {"status": "SUCCESS", "job_id": job_id}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    context = FakeContext()
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, context, 1001, "image:scanselected:%s" % scan_id,
    )
    shown = visible(q.message.edits[-1][0])
    assert "CANCELLED: 1" in shown
    assert "UNPROCESSED: 9" in shown
    assert "REMAINING: 11" in shown
    assert "REMAINING: 0" not in shown
    assert context.user_data["image_pending_hosts:%s" % scan_id] == list(range(2, 13))
    assert "image:scanremaining:%s" % scan_id in callbacks_in(q.message.edits[-1][1])


@pytest.mark.asyncio
async def test_busy_scan_does_not_remove_pending_queue(monkeypatch):
    from bot.handlers import image_ops, scan_run

    scan_id, _scan = await _stored_scan(status="PROCESSING")
    context = FakeContext()
    context.user_data["image_pending_hosts:%s" % scan_id] = [1, 2]
    seen = []

    async def fake_scan(*args, **kwargs):
        seen.append(args)
        return {"status": "SUCCESS"}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(q, context, 1001, "image:scanremaining:%s" % scan_id)
    assert seen == []
    assert context.user_data["image_pending_hosts:%s" % scan_id] == [1, 2]
    assert "already running" in visible(q.message.edits[-1][0]).lower()


def test_pagination_uses_prev_next_row_and_full_width_page_indicator():
    from bot.keyboards import image_kb
    from bot.keyboards.scan_nav_kb import section_nav

    scan = {
        "image_scan_id": "IMG-abc12345",
        "targets": [
            {"target_number": i, "normalized": "host%d.example.com" % i, "selected": True}
            for i in range(1, 11)
        ],
        "links": [],
    }
    targets = image_kb.image_targets_kb(scan, 1).inline_keyboard
    nav_index = next(i for i, row in enumerate(targets) if any("Next" in b.text for b in row))
    assert len(targets[nav_index]) == 1
    assert len(targets[nav_index + 1]) == 1
    assert "Page 1 of 2" in targets[nav_index + 1][0].text
    targets_page2 = image_kb.image_targets_kb(scan, 2).inline_keyboard
    nav2 = next(i for i, row in enumerate(targets_page2) if any("Prev" in b.text for b in row))
    assert len(targets_page2[nav2]) == 1
    assert "Page 2 of 2" in targets_page2[nav2 + 1][0].text

    history = image_kb.image_history_kb([{
        "image_scan_id": "IMG-abc12345", "root_domains": ["example.com"],
    }], 1, 2).inline_keyboard
    nav_index = next(i for i, row in enumerate(history) if any("Next" in b.text for b in row))
    assert len(history[nav_index]) == 1
    assert len(history[nav_index + 1]) == 1
    assert "Page 1 of 2" in history[nav_index + 1][0].text

    section = section_nav("SCAN-img", "related", 1, 2, image={"back_callback": "user:image"}).inline_keyboard
    assert len(section[0]) == 1 and "Next" in section[0][0].text
    assert len(section[1]) == 1 and "Page 1 of 2" in section[1][0].text


@pytest.mark.asyncio
async def test_malformed_callbacks_are_rejected_without_affecting_active_scan():
    from bot.handlers.callbacks import _is_nav_recordable
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan(status="PROCESSING")
    assert _is_nav_recordable("image:cancel:%s" % scan_id) is False
    for data in (
        "image:cancel:not-a-ref",
        "image:cancel:IMG-missing",
        "image:toggle:%s:abc:xyz" % scan_id,
        "image:target:%s:abc" % scan_id,
        "image:roottoggle:%s:abc" % scan_id,
    ):
        q = FakeQuery()
        await handle_image_callback(q, FakeContext(), 1001, data)
        assert q.message.edits or q.message.replies
    scan = await store.load_scan(scan_id, 1001)
    assert scan["status"] == "PROCESSING"


@pytest.mark.asyncio
async def test_missing_user_data_and_missing_scan_export_are_safe(monkeypatch):
    from bot.handlers.image_ops import handle_image_callback

    scan_id, _scan = await _stored_scan()
    context = FakeContext()
    context.user_data = None
    q = FakeQuery()
    await handle_image_callback(q, context, 1001, "image:roots:%s" % scan_id)
    assert q.message.edits

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:export:IMG-missing:pdf")
    shown = visible("\n".join(message_texts(q.message)))
    assert "IMAGE SCAN NOT AVAILABLE" in shown
    assert q.message.documents == []


@pytest.mark.asyncio
async def test_export_failure_hides_internal_exception_details(monkeypatch):
    from bot.handlers.image_ops import handle_image_callback
    import bot.report_export as report_export

    scan_id, _scan = await _stored_scan()

    async def broken_export(*args, **kwargs):
        raise RuntimeError("secret /srv/internal/path failed")

    monkeypatch.setattr(report_export, "build_image_export", broken_export)
    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:export:%s:pdf" % scan_id)
    shown = visible("\n".join(message_texts(q.message)))
    assert "secret" not in shown
    assert "/srv/internal/path" not in shown
    assert "could not be created" in shown


@pytest.mark.asyncio
async def test_confirmation_failure_after_document_delivery_does_not_raise():
    from bot.handlers.image_ops import handle_image_callback

    class ConfirmFailMessage(FakeMessage):
        async def reply_text(self, text, reply_markup=None, **kwargs):
            raise RuntimeError("confirmation failed")

    scan_id, _scan = await _stored_scan()
    message = ConfirmFailMessage(1001)
    q = FakeQuery(message=message)
    await handle_image_callback(q, FakeContext(), 1001, "image:export:%s:csv" % scan_id)
    assert [name for name, _doc in message.documents] == ["%s.csv" % scan_id]
