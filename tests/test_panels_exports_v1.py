"""Acceptance tests for panels, merged reports, notifications, registry,
migrations, canonical exports and PDF emoji display.
"""
import io
import re
import sqlite3
import zipfile

import pytest

from database.db import Database, get_db
from reports.host_table import HOST_TABLE_COLUMNS, build_host_table
from reports.csv_report import host_scan_csv
from reports.xlsx_report import host_scan_xlsx
from reports.pdf_report import _rich, _register_font, _supports, host_scan_pdf
from bot.keyboards import layout


SAMPLE_SCAN = {
    "target": "example.com", "host": "example.com", "status": "SUCCESS",
    "timestamp": "2026-12-10T00:00:00Z", "ip": "1.2.3.4",
    "http": {"http_status": 301, "https_status": 200, "server_header": "nginx"},
    "dns": {
        "A": {"values": ["1.2.3.4"]},
        "MX": {"values": ["10 mail.example.com"]},
        "NS": {"values": ["ns1.example.com", "ns2.example.com"]},
        "TXT": {"values": ["v=spf1 -all"]},
    },
    "tls": {"issuer": "Test CA", "not_after": "2027-01-01"},
    "ports": {"open": [{"port": 443, "status": "OPEN"}, {"port": 80, "status": "OPEN"}]},
    "subdomains": {"domain": "example.com", "candidates": [
        {"host": "www.example.com", "status": "LIVE", "addresses": ["1.2.3.4"],
         "dns": {"CNAME": {"values": ["example.com"]}}},
        {"host": "dead.example.com", "status": "REJECTED",
         "namespace": "PUBLIC DNS", "error": "NXDOMAIN"},
    ]},
}


def test_every_panel_keyboard_uses_two_buttons_per_row():
    from bot.keyboards.user_kb import (
        full_user_menu, user_main_menu, nav_rows, back_to_user_menu,
        scan_mode_kb, scan_input_kb, scan_running_kb,
        custom_scan_categories_kb, main_panel_kb, image_report_kb,
        handoff_report_kb,
    )
    from bot.keyboards.admin_kb import (
        admin_full_menu, admin_main_menu, admin_features_menu,
        back_to_admin_menu,
    )
    from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav
    from bot.keyboards.image_kb import image_menu_kb, image_upload_kb, image_reports_kb
    from bot.ui.notifications_view import category_buttons

    markups = [
        full_user_menu(), user_main_menu(), back_to_user_menu(), scan_mode_kb(),
        scan_input_kb(), scan_running_kb("JOB-1", "scanview:JOB-1"), custom_scan_categories_kb(),
        main_panel_kb(), image_report_kb("JOB-1"), handoff_report_kb("JOB-1"),
        admin_full_menu(), admin_main_menu(), admin_features_menu(),
        back_to_admin_menu(), scan_result_menu("SCAN-1", "HOST_SCAN"),
        section_nav("SCAN-1", "overview"), image_menu_kb(), image_upload_kb(),
        image_reports_kb("IMG-1"), category_buttons(), category_buttons(with_nav=True),
    ]
    for markup in markups:
        assert layout.is_two_per_row(markup), markup.inline_keyboard


def test_full_menu_moves_reports_into_account_and_removes_scan_history():
    from bot.keyboards.user_kb import full_user_menu
    from bot.keyboards.admin_kb import admin_full_menu
    for markup in (full_user_menu(), admin_full_menu()):
        calls = [b.callback_data for row in markup.inline_keyboard for b in row]
        assert "user:reports" not in calls and "user:history" not in calls
        assert "notif:ALL" in calls and "notif:MENU" not in calls
        assert "user:account" in calls


@pytest.mark.asyncio
async def test_merged_reports_lists_every_scan_type_and_status():
    from bot.handlers.user_reports import report_items, build_report_view
    db = await get_db()
    rows = [
        ("JOB-OK", "HOST_SCAN", "ok.example.com", "COMPLETED"),
        ("JOB-PART", "HOST_SCAN", "part.example.com", "PARTIAL"),
        ("JOB-FAIL", "DISCOVERY", "fail.example.com", "FAILED"),
        ("JOB-CANCEL", "PORT_SCAN", "cancel.example.com", "CANCELLED"),
        ("JOB-RUN", "SNI_SCAN", "run.example.com", "RUNNING"),
        ("JOB-OTHER", "HOST_SCAN", "other.example.com", "COMPLETED"),
    ]
    for job_id, kind, target, status in rows:
        await db.insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 4242, "scan_type": kind,
            "target": target, "status": status,
            "created_at": "2026-12-1%dT00:00:00Z" % len(job_id),
        })
    items = await report_items(4242)
    assert {i["ref"] for i in items} >= {r[0] for r in rows}
    assert {i["status"] for i in items} >= {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "RUNNING"}
    completed = next(i for i in items if i["ref"] == "JOB-OK")
    failed = next(i for i in items if i["ref"] == "JOB-FAIL")
    text, markup = build_report_view(items, page=1)
    buttons = [b for row in markup.inline_keyboard for b in row]
    assert layout.is_two_per_row(markup)
    assert any(b.callback_data == completed["open_cb"] for b in buttons)
    assert any(b.callback_data == completed["download_cb"] for b in buttons)
    assert any(b.callback_data == failed["open_cb"] for b in buttons)
    assert not any(b.callback_data == failed["download_cb"] for b in buttons)
    from bot.ui import design
    assert "MY REPORTS" in design.unstyle(text).upper()
    filtered = await report_items(4242, query="part.example", status="PARTIAL")
    assert [i["ref"] for i in filtered] == ["JOB-PART"]
    by_kind = await report_items(4242, kind="DISCOVERY")
    assert [i["ref"] for i in by_kind] == ["JOB-FAIL"]


def test_account_has_one_reports_button_and_help_has_no_tel_link():
    from pathlib import Path
    c = Path("bot/handlers/callbacks.py").read_text(encoding="utf-8")
    assert 'data == "notif:MENU"' not in c
    assert "tel:" not in c
    assert '"user:reports"' in c and '"user:history"' not in c.split("async def show_account")[1].split("async def show_help")[0]


@pytest.mark.asyncio
async def test_notification_policy_refs_and_discovery_job_dedupe():
    from notifications import centre
    db = await get_db()
    await db.execute("DELETE FROM notifications")
    await db.execute("DELETE FROM notification_policies")
    await db.conn.commit()
    await centre.add(7001, centre.SYSTEM, "with_ref", subject="s",
                     ref_type="scan", ref_id="JOB-REF")
    row = (await centre.list_for(7001))[0]
    assert row["ref_type"] == "scan" and row["ref_id"] == "JOB-REF"

    assert await centre.notify_discovery_completed(7001, "example.com", 1, 2, job_id="D1") is True
    assert await centre.notify_discovery_completed(7001, "example.com", 1, 2, job_id="D1") is False
    assert await centre.notify_discovery_completed(7001, "example.com", 1, 2, job_id="D2") is True
    rows = await centre.list_for(7001, centre.DISCOVERY_UPDATES)
    assert len(rows) == 2 and all(r["ref_type"] == "scan" for r in rows)

    await db.insert("notification_policies", {
        "policy_key": "scan_completion", "event_type": "scan_completed",
        "recipient_role": "USER", "enabled": 0,
        "updated_at": "2026-12-10T00:00:00Z",
    })
    assert await centre.notify_scan_lifecycle(7001, "SCAN-X", "HOST_SCAN", "example.com", "COMPLETED") is False
    assert await centre.list_for(7001) == [row] or len(await centre.list_for(7001)) == 3


@pytest.mark.asyncio
async def test_notification_duplicate_edit_is_suppressed(monkeypatch):
    from bot.handlers import notifications as handler

    class Message:
        async def edit_text(self, *args, **kwargs):
            raise RuntimeError("Message is not modified: fields are the same")

    class Bot:
        sent = []
        async def send_message(self, **kwargs):
            self.sent.append(kwargs)
            return "sent"

    bot = Bot()
    message = Message()
    result = await handler._show(bot, 1, "text", None, edit_message=message)
    assert result is message
    assert bot.sent == []


def test_canonical_host_table_columns_rows_and_exports():
    columns, rows = build_host_table(SAMPLE_SCAN, job_id="JOB-1")
    assert columns == HOST_TABLE_COLUMNS
    assert columns == [
        "No.", "Host", "Parent domain", "Record type", "IP addresses",
        "DNS status", "A/AAAA", "CNAME", "MX", "NS", "TXT", "HTTP", "HTTPS",
        "Server", "Technology", "CDN", "TLS issuer", "TLS expiry",
        "Open ports", "Subdomain count", "Classification", "Verification",
        "Last scan",
    ]
    assert len(columns) == 23 and len(rows) == 3
    assert [row[0] for row in rows] == [1, 2, 3]
    root = dict(zip(columns, rows[0]))
    assert root["Host"] == "example.com"
    assert root["Subdomain count"] == 2
    assert root["Open ports"] == "443; 80"
    assert root["NS"] == "ns1.example.com; ns2.example.com"
    child = dict(zip(columns, rows[1]))
    assert child["CNAME"] == "example.com"
    assert child["Subdomain count"] == "-"
    rejected = dict(zip(columns, rows[2]))
    assert rejected["Verification"] == "REJECTED"
    for value in root.values():
        assert value != "" and value is not None

    csv_data = host_scan_csv(SAMPLE_SCAN, job_id="JOB-1")
    assert csv_data.startswith(b"\xef\xbb\xbf")
    text = csv_data.decode("utf-8-sig")
    assert text.splitlines()[0] == ",".join(columns)
    assert len(text.strip().splitlines()) == 4
    formula = dict(SAMPLE_SCAN, host="=cmd|' /C calc'!A0",
                   subdomains={"domain": "example.com", "candidates": []})
    assert "'=cmd" in host_scan_csv(formula, job_id="JOB-F").decode("utf-8-sig")

    xlsx = host_scan_xlsx(SAMPLE_SCAN, job_id="JOB-1")
    archive = zipfile.ZipFile(io.BytesIO(xlsx))
    assert archive.testzip() is None
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = re.findall(r'<sheet name="([^"]+)"', workbook)
    assert names[0] == "Hosts"
    assert "Metadata" in names[-1]
    hosts = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "autoFilter" in hosts and 'state="frozen"' in hosts
    assert "wrapText" in archive.read("xl/styles.xml").decode("utf-8")
    assert "mergeCells" not in hosts
    header_cells = re.findall(r"<is><t[^>]*>([^<]*)</t></is>", hosts)
    assert header_cells[:23] == columns
    assert "Host Inventory" not in " ".join(names)
    metadata = archive.read("xl/worksheets/sheet%d.xml" % len(names)).decode("utf-8")
    assert "POWERED BY DEIZZEN 001" in metadata


def test_every_report_emoji_renders_in_pdf():
    _register_font()
    assert _supports("⚡")
    markup = _rich("🌐 Network 📤 Export ✅ Verified ◆ Diamond")
    assert 'name="NotoEmoji"' in markup
    assert "Network" in markup and "Export" in markup and "Verified" in markup
    for emoji in ("🌐", "📤", "✅", "◆"):
        assert _rich(emoji).count('name="NotoEmoji"') >= 1
    pdf = host_scan_pdf(SAMPLE_SCAN, job_id="JOB-PDF")
    assert pdf.startswith(b"%PDF") and b"NotoEmoji" in pdf and len(pdf) > 5000


@pytest.mark.asyncio
async def test_registry_normalises_hosts_links_scans_and_filters():
    from registry.registry import add_or_update_host, update_from_scan, get_registry_page, get_registry_entry
    db = await get_db()
    await db.execute("DELETE FROM registry_scan_links")
    await db.execute("DELETE FROM registry_entries")
    await db.conn.commit()
    first, new_one = await add_or_update_host("Example.COM.", {"resolved_ip": "1.2.3.4"})
    second, new_two = await add_or_update_host("example.com", {"resolved_ip": "1.2.3.5"})
    assert new_one is True and new_two is False and first == second
    scan = dict(SAMPLE_SCAN, scan_type="HOST_SCAN", classification="WORKING / REACHABLE")
    scan["http"] = {"http_status": 301, "https_status": 200, "server_header": "nginx"}
    await db.insert("scan_jobs", {"job_id": "JOB-LINK", "user_telegram_id": 1,
                                  "scan_type": "HOST_SCAN", "target": "example.com",
                                  "status": "COMPLETED", "created_at": "2026-12-10T00:00:00Z",
                                  "result_json": '{"dns":{"A":{"values":["1.2.3.4"]}}}'})
    number, _is_new, _reason = await update_from_scan(
        scan, source="host_scan", job_id="JOB-LINK",
    )
    assert number == first
    entry = await get_registry_entry(registry_number=number)
    assert entry["last_scan_id"] == "JOB-LINK" and entry["classification"]
    links = await db.fetchall("SELECT * FROM registry_scan_links WHERE registry_number=?", (number,))
    assert len(links) == 1 and links[0]["scan_job_id"] == "JOB-LINK"
    rows, total = await get_registry_page(page=1, query="example", sort="last_scan")
    assert total == 1 and rows[0]["host"] == "example.com"
    from bot.handlers.registry_views import get_registry_detail
    detail = await get_registry_detail(number)
    assert detail and detail["latest_scan"]["dns"]["A"]["values"] == ["1.2.3.4"]


@pytest.mark.asyncio
async def test_additive_migration_upgrades_old_schema_copy(tmp_path):
    old_path = tmp_path / "old.sqlite"
    conn = sqlite3.connect(old_path)
    conn.executescript("""
        CREATE TABLE registry_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            registry_number INTEGER UNIQUE NOT NULL,
            host TEXT UNIQUE NOT NULL,
            resolved_ip TEXT,
            http_status INTEGER,
            server_tech TEXT,
            os_indicator TEXT,
            cdn_proxy TEXT,
            working_subdomains TEXT,
            discovery_source TEXT,
            first_discovered TEXT NOT NULL,
            last_verified TEXT,
            monitoring_enabled INTEGER DEFAULT 0,
            monitoring_interval INTEGER,
            status TEXT DEFAULT 'ACTIVE',
            confidence TEXT DEFAULT 'UNKNOWN'
        );
        INSERT INTO registry_entries (registry_number, host, first_discovered)
        VALUES (1, 'old.example.com', '2026-01-01T00:00:00Z');
    """)
    conn.commit()
    conn.close()
    db = Database(str(old_path))
    await db.connect()
    try:
        await db.init_schema()
        await db.init_schema()  # repeatable
        cols = {row[1] for row in await (await db.conn.execute(
            "PRAGMA table_info(registry_entries)")).fetchall()}
        for new_col in ("last_scan_id", "last_scan_type", "last_scan_at",
                        "classification", "https_status", "subdomain_count"):
            assert new_col in cols
        tables = {row[0] for row in await (await db.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")).fetchall()}
        assert "registry_scan_links" in tables
        indexes = {row[0] for row in await (await db.conn.execute(
            "SELECT name FROM sqlite_master WHERE type='index'")).fetchall()}
        assert "idx_registry_scan_links_registry" in indexes
        assert "idx_scan_jobs_user_created" in indexes
        row = await (await db.conn.execute(
            "SELECT host, subdomain_count FROM registry_entries WHERE registry_number=1")).fetchone()
        assert row["host"] == "old.example.com"
        versions = [r[0] for r in await (await db.conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version")).fetchall()]
        assert 3 in versions
    finally:
        await db.close()
