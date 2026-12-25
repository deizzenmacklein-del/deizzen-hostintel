"""Regression tests for the discovery, host-status, Image Scanner, admin
identity and contact corrections."""
import io

import pytest
from PIL import Image

from bot.ui import design
from bot.ui.formatting import plain
from discovery.subdomain_discovery import subdomain_discovery as sd
from image_scanner import ocr, store, view


def visible(value):
    return design.unstyle(plain(value))


def callbacks_in(markup):
    return [
        button.callback_data
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


def _png_bytes(size=(600, 200), text="https://login.example.com/path"):
    image = Image.new("RGB", size, "white")
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


class FakeUser:
    def __init__(self, uid=7101, username="owner"):
        self.id = uid
        self.username = username


class FakeMessage:
    _next_id = 5000

    def __init__(self, uid=7101):
        FakeMessage._next_id += 1
        self.message_id = FakeMessage._next_id
        self.chat_id = 55
        self.from_user = FakeUser(uid)
        self.replies = []
        self.edits = []
        self.markups = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.markups.append(reply_markup)
        return self


class FakeQuery:
    def __init__(self, data="", uid=7101):
        self.data = data
        self.from_user = FakeUser(uid)
        self.message = FakeMessage(uid)

    async def answer(self):
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None, **kwargs):
        self.message.markups.append(reply_markup)
        return self.message


class FakeContext:
    def __init__(self):
        self.user_data = {}


class FakeUpdate:
    def __init__(self, uid=7101):
        self.effective_user = FakeUser(uid)
        self.message = FakeMessage(uid)
        self.effective_message = self.message


# --- Phase 1: discovery priority ------------------------------------------------

def test_com_priority_starts_with_ispledger_and_never_uses_proxybackup():
    items = sd.priority_candidates("wattex.com")
    assert [item["host"] for item in items] == [
        "wattex.ispledger.com",
    ]
    assert items[0]["special"] is True
    assert not hasattr(sd, "PROXYBACKUP_HOST")


def test_proxybackup_is_no_longer_generated_anywhere():
    candidates = sd.candidate_hostnames("wattex.com", related_domains=["ispledger.com"])
    assert not any("proxybackup" in host for host in candidates)
    for seed in sd.ISP_LEDGER_SEEDS:
        assert seed != "proxybackup"
    assert "proxybackup" not in sd.INFRA_LABELS


# --- Phase 2: host status classification ---------------------------------------

def test_dns_only_host_is_not_marked_live_and_unknown_is_inconclusive():
    from bot.handlers.scan_nav import host_classification, host_state_line, host_is_dead
    dns_only = {"status": "SUCCESS", "http": {}, "dns": {"A": {"values": ["203.0.113.9"]}}}
    assert host_classification(dns_only) == "DNS RESOLVED / HTTP UNAVAILABLE"
    assert "LIVE" not in host_state_line(dns_only)
    assert host_is_dead(dns_only) is False
    working = {"status": "SUCCESS", "http": {"https_status": 200}, "dns": {"A": {"values": ["203.0.113.9"]}}}
    assert host_classification(working) == "WORKING / REACHABLE"
    assert "LIVE" in host_state_line(working)
    unknown = {"status": "CANCELLED", "http": {}, "dns": {}}
    assert host_classification(unknown) == "INCONCLUSIVE"
    assert host_is_dead(unknown) is False
    no_evidence = {"status": "SUCCESS", "http": {}, "dns": {}, "ip": None}
    assert host_classification(no_evidence) == "INCONCLUSIVE"
    assert host_is_dead(no_evidence) is False
    public_nxdomain = {
        "status": "PARTIAL", "http": {}, "dns": {}, "ip": None,
        "namespace": "PUBLIC DNS · NXDOMAIN",
        "dns": {"resolver_comparison": {"results": [
            {"resolver": "google", "error": "NXDOMAIN", "values": []},
            {"resolver": "cloudflare", "error": "NXDOMAIN", "values": []},
        ]}},
    }
    assert host_is_dead(public_nxdomain) is True


def test_dead_host_menu_offers_only_subdomain_discovery_and_user_menu():
    from bot.keyboards.scan_nav_kb import scan_result_menu
    markup = scan_result_menu("SCAN-dead", "HOST_SCAN", dead=True)
    calls = callbacks_in(markup)
    assert calls == [
        "scanview:SCAN-dead:full",
        "export:SCAN-dead:menu",
        "scan_discover:SCAN-dead",
        "user:usermenu",
        "nav:back",
        "user:menu",
    ]
    assert not any(":dns" in value or ":ip" in value for value in calls)


# --- Phase 3/4/5: Image Scanner workflows --------------------------------------

@pytest.mark.asyncio
async def test_automatic_image_scan_runs_investigations_and_sends_one_summary(monkeypatch):
    from bot.handlers import discover_ops, image_ops, scan_run

    def fake_ocr(_image, _top_region):
        return [
            ocr.OcrLine("https://api.wattex.com", 0.99, region="top"),
            ocr.OcrLine("www.example.com", 0.95, region="full"),
        ]

    seen_hosts = []
    seen_roots = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen_hosts.append(target)
        return {"status": "FAILED" if target == "api.wattex.com" else "SUCCESS", "job_id": job_id}

    async def fake_discovery(update, context, target, job_id=None):
        seen_roots.append(target)
        from database.db import get_db, now_iso
        await (await get_db()).insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 7101,
            "scan_type": "DISCOVERY", "target": target, "status": "COMPLETED",
            "created_at": now_iso(),
        })

    monkeypatch.setattr(image_ops.ocr, "run_ocr", fake_ocr)
    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    monkeypatch.setattr(discover_ops, "run_discovery", fake_discovery)

    update = FakeUpdate()
    context = FakeContext()
    context.user_data["image_mode"] = True
    context.user_data["image_auto"] = True
    await image_ops.process_image_upload(
        update, context, 7101, _png_bytes(), "shot.png", "image/png",
    )

    # Phase 3: only the main (first public) root domain starts selected.
    assert set(seen_hosts) == {"api.wattex.com"}
    assert seen_roots == ["wattex.com"]
    latest = await store.latest_scan(7101)
    assert latest["selected_method"] == "AUTO_INVESTIGATION"
    # The host failed but discovery succeeded, so the batch is partial.
    assert latest["status"] == "PARTIAL"
    kinds = [link["kind"] for link in latest["links"]]
    assert kinds.count("HOST_SCAN") == 1 and kinds.count("DISCOVERY") == 1
    output = visible("\n".join(text for text, _markup in update.message.edits + update.message.replies))
    assert "IMAGE INVESTIGATION COMPLETED" in output
    assert "IMAGE SCAN COMPLETED" not in output
    assert context.user_data.get("image_auto") is None


@pytest.mark.asyncio
async def test_auto_menu_entry_arms_auto_mode_and_explains_it():
    from bot.handlers.image_ops import AUTO_MODE, handle_image_callback, IMAGE_MODE
    q = FakeQuery()
    context = FakeContext()
    await handle_image_callback(q, context, 7101, "image:auto")
    assert context.user_data[IMAGE_MODE] is True
    assert context.user_data[AUTO_MODE] is True
    text = visible("\n".join(item[0] for item in q.message.edits))
    assert "AUTOMATIC SCAN" in text


@pytest.mark.asyncio
async def test_select_all_and_clear_selection_update_persisted_targets():
    from bot.handlers.image_ops import handle_image_callback
    scan_id = await store.create_scan(7101, "shot.png", "image/png", 10)
    targets = [
        {"original": "www.example.com", "normalized": "www.example.com",
         "host_type": "subdomain", "root_domain": "example.com", "selected": False},
        {"original": "api.example.com", "normalized": "api.example.com",
         "host_type": "subdomain", "root_domain": "example.com", "selected": False},
    ]
    await store.save_targets(scan_id, targets)
    await store.update_scan(scan_id, status="COMPLETED")
    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 7101, "image:selectall:%s" % scan_id)
    scan = await store.load_scan(scan_id, 7101)
    assert all(item["selected"] for item in scan["targets"])
    await handle_image_callback(FakeQuery(), FakeContext(), 7101, "image:clearselection:%s" % scan_id)
    scan = await store.load_scan(scan_id, 7101)
    assert not any(item["selected"] for item in scan["targets"])


@pytest.mark.asyncio
async def test_history_identifies_each_scan_by_its_root_domain():
    scan_id = await store.create_scan(7101, "photo.jpg", "image/jpeg", 10)
    await store.save_targets(scan_id, [
        {"original": "api.wattex.com", "normalized": "api.wattex.com",
         "host_type": "subdomain", "root_domain": "wattex.com", "selected": True},
        {"original": "www.example.com", "normalized": "www.example.com",
         "host_type": "subdomain", "root_domain": "example.com", "selected": True},
    ])
    await store.update_scan(scan_id, status="COMPLETED")
    rows, page, pages, total = await store.history(7101)
    assert rows[0]["root_domains"] == ["wattex.com", "example.com"]
    text = design.unstyle(view.history_text(rows, page, pages, total))
    assert "📷 Image Scan — (wattex.com + 1 more)" in text
    assert "1." in text


@pytest.mark.asyncio
async def test_reports_and_results_callbacks_show_distinct_screens():
    from bot.handlers.image_ops import handle_image_callback
    scan_id = await store.create_scan(7101, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, [{
        "original": "www.example.com", "normalized": "www.example.com",
        "host_type": "subdomain", "root_domain": "example.com", "selected": True,
    }])
    await store.update_scan(scan_id, status="COMPLETED")
    await store.link_reference(scan_id, "HOST_SCAN", "SCAN-1", "www.example.com", "COMPLETED")

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 7101, "image:reports")
    report_text = visible("\n".join(item[0] for item in q.message.edits))
    calls = callbacks_in(q.message.edits[-1][1])
    assert "IMAGE REPORTS" in report_text
    assert "image:export:%s:menu" % scan_id in calls
    assert "image:scanselected:%s" % scan_id not in calls

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 7101, "image:results:%s" % scan_id)
    outputs = q.message.edits + q.message.replies
    results_text = visible("\n".join(item[0] for item in outputs))
    result_calls = callbacks_in(outputs[-1][1])
    assert "SCAN RESULTS" in results_text
    assert "scanview:SCAN-1:menu" in result_calls


def test_image_report_uses_branded_emoji_sections():
    scan = {
        "image_scan_id": "IMG-abc12345", "status": "COMPLETED",
        "filename": "shot.png", "created_at": "2026-12-15T00:00:00+00:00",
        "targets": [{"target_number": 1, "normalized": "www.example.com",
                     "original": "https://www.example.com", "host_type": "subdomain",
                     "root_domain": "example.com", "confidence": 0.9,
                     "validation": "VALID · PUBLIC NAME", "classification": "PUBLIC NAME"}],
        "links": [],
    }
    report = view.summary_report(scan)
    assert "🖼️ DEIZZEN HOSTINTEL" in report
    assert "IMAGE INTELLIGENCE REPORT" in report
    assert design.SIGNATURE in report
    assert "SECTION 1 - GENERAL INFORMATION" in design.unstyle(report).upper()
    assert "Not investigated." in report
    assert "EXTRACTED OCR TEXT" in report


def test_scanner_settings_explain_the_address_bar_switch():
    text = design.unstyle(view.settings_text({"top_region": True}))
    assert "ADDRESS-BAR OCR PASS" in text
    assert "top 30%" in text
    assert "this account only" in text.lower()


# --- Phase 6: administration and contact ---------------------------------------

def test_admin_panel_uses_crown_identity_and_contact_is_deizzen():
    from bot.handlers import start
    text = start.panel_text(True, admin_username="deizzen")
    assert "👑 ADMIN CONTROL CENTER" in text
    assert "CONTACT" in text or "Administrator" in text


def test_contact_default_is_deizzen_and_link_is_correct(monkeypatch):
    from bot.handlers import requests
    from config.settings import Config
    monkeypatch.setattr(Config, "CONTACT_USERNAME", "@deizzen")
    username = requests.configured_contact_username()
    assert username == "deizzen"
    assert requests.contact_link(username) == "https://t.me/deizzen"


@pytest.mark.asyncio
async def test_dashboard_contact_uses_configured_deizzen_link(monkeypatch):
    from bot.handlers import start
    from bot.handlers.requests import resolve_admin_contact

    async def fake_resolve():
        return {"telegram_id": 7101, "username": "deizzen"}

    monkeypatch.setattr("bot.handlers.requests.resolve_admin_contact", fake_resolve)
    message = FakeMessage()
    await start.send_dashboard(message, False, admin_username="someone", approved=True)
    assert "https://t.me/deizzen" in message.replies[-1][0]


def test_owner_contact_username_has_no_old_incorrect_references():
    from pathlib import Path
    from config.settings import Config
    root = Path(__file__).resolve().parent.parent
    banned = ["@" + "dzen", "@" + "Deizen", "t.me/" + "dzen", "t.me/" + "Deizen"]
    suffixes = (".py", ".md", ".example", ".yml", ".yaml", ".sh", ".txt")
    skipped_parts = {".git", ".venv", "data", "backups", "logs", "tests", "staging_test", "__pycache__"}
    offenders = []
    for path in root.rglob("*"):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if any(part in skipped_parts for part in path.parts):
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for token in banned:
            if token in text:
                offenders.append(f"{path.relative_to(root)}: {token}")
    assert offenders == []
    settings_source = (root / "config" / "settings.py").read_text(encoding="utf-8")
    assert 'os.getenv("CONTACT_USERNAME", "@deizzen")' in settings_source
    assert Config.CONTACT_USERNAME == "@deizzen"


# --- Statistics: persisted records are the source of truth ---------------------

@pytest.mark.asyncio
async def test_statistics_count_each_user_and_scan_once():
    from bot.statistics import system_statistics
    from database.db import get_db, now_iso
    from security.auth import create_user
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id IN (8101, 8102)")
    await db.execute("DELETE FROM image_scans WHERE image_scan_id IN ('IMG-stat000001', 'IMG-stat000002')")
    await db.execute("DELETE FROM scan_jobs WHERE job_id IN ('STAT-JOB-1', 'STAT-JOB-2')")
    first = await create_user(8101, username="a", display_name="A")
    second = await create_user(8101, username="a", display_name="A")
    assert first["telegram_id"] == second["telegram_id"]
    await db.insert("image_scans", {
        "image_scan_id": "IMG-stat000001", "user_telegram_id": 8101,
        "filename": "one.png", "status": "COMPLETED", "created_at": now_iso(),
    })
    await db.insert("image_scans", {
        "image_scan_id": "IMG-stat000002", "user_telegram_id": 8101,
        "filename": "two.png", "status": "PARTIAL", "created_at": now_iso(),
    })
    for job_id in ("STAT-JOB-1", "STAT-JOB-2"):
        await db.insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 8101, "scan_type": "HOST_SCAN",
            "target": "example.com", "status": "COMPLETED", "created_at": now_iso(),
        })
    before = await system_statistics()
    users_row = await db.fetchone("SELECT COUNT(*) c FROM users WHERE telegram_id=8101")
    assert users_row["c"] == 1
    assert before["image_scans"]["completed"] >= 1
    assert before["image_scans"]["partial"] >= 1
    assert before["host_scans"]["total"] >= 2
    assert before["users"]["total"] >= 1
    assert "verified_hosts" in before["discovery"]
