"""Acceptance tests for panels, merged reports, notifications, registry,
migrations, canonical exports and PDF emoji display.
"""
import csv
import io
import json
import re
import sqlite3
import zipfile
from types import SimpleNamespace

import pytest

from database.db import Database, get_db, now_iso
from reports.host_table import HOST_TABLE_COLUMNS, build_host_table
from reports.csv_report import host_scan_csv
from reports.xlsx_report import host_scan_xlsx
from reports.pdf_report import _rich, _register_font, _supports, host_scan_pdf
from bot.keyboards import layout
from bot.ui import design
from bot.ui.formatting import plain


class _V3Message:
    def __init__(self, chat_id=5005):
        self.chat_id = chat_id
        self.edits = []
        self.replies = []
        self.documents = []

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_message_reply_markup(self, reply_markup=None):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((document, filename))
        return self


class _V3Query:
    def __init__(self, data="v3:menu", uid=5005):
        self.data = data
        self.from_user = SimpleNamespace(id=uid, username="tester")
        self.message = _V3Message(uid)

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None):
        return True


class _V3Context:
    def __init__(self):
        self.user_data = {}
        self.bot = None


def _v3_text(q):
    raw = (q.message.edits or q.message.replies)[-1][0]
    return design.unstyle(plain(raw))


def _v3_markup(q):
    parts = q.message.edits or q.message.replies
    return parts[-1][1] if parts else None


def _v3_calls(q):
    markup = _v3_markup(q)
    return [b.callback_data for row in (markup.inline_keyboard if markup else [])
            for b in row if b.callback_data]


def _v3_buttons(q):
    markup = _v3_markup(q)
    return [b for row in (markup.inline_keyboard if markup else []) for b in row]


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

    markups = [
        full_user_menu(), user_main_menu(), back_to_user_menu(), scan_mode_kb(),
        scan_input_kb(), scan_running_kb("JOB-1", "scanview:JOB-1"), custom_scan_categories_kb(),
        main_panel_kb(), image_report_kb("JOB-1"), handoff_report_kb("JOB-1"),
        admin_full_menu(), admin_main_menu(), admin_features_menu(),
        back_to_admin_menu(), scan_result_menu("SCAN-1", "HOST_SCAN"),
        section_nav("SCAN-1", "overview"), image_menu_kb(), image_upload_kb(),
        image_reports_kb("IMG-1"),
    ]
    for markup in markups:
        assert layout.is_two_per_row(markup), markup.inline_keyboard


def test_full_menu_moves_reports_into_account_and_removes_scan_history():
    from bot.keyboards.user_kb import full_user_menu
    from bot.keyboards.admin_kb import admin_full_menu
    user_calls = [b.callback_data for row in full_user_menu().inline_keyboard for b in row]
    for expected in ("v3:acct", "v3:notif:all:1", "v3:import", "v3:help",
                     "v3:req:new", "v3:inv:all:1"):
        assert expected in user_calls, expected
    assert "user:reports" not in user_calls and "user:history" not in user_calls
    assert "notif:ALL" not in user_calls and "notif:MENU" not in user_calls
    assert "user:account" not in user_calls

    admin_calls = [b.callback_data for row in admin_full_menu().inline_keyboard for b in row]
    assert "user:reports" not in admin_calls and "user:history" not in admin_calls
    assert "notif:ALL" in admin_calls or "v3:notif:all:1" in admin_calls
    assert "notif:MENU" not in admin_calls
    assert "user:account" in admin_calls or "v3:acct" in admin_calls


@pytest.mark.asyncio
async def test_merged_reports_lists_every_scan_type_and_status():
    from bot.handlers.user_reports import report_items
    from bot.menu_v3.router import dispatch_v3
    db = await get_db()
    rows = [
        ("JOB-OK", "HOST_SCAN", "ok.example", "COMPLETED"),
        ("JOB-PART", "HOST_SCAN", "part.example", "PARTIAL"),
        ("JOB-FAIL", "DISCOVERY", "fail.example", "FAILED"),
        ("JOB-CANCEL", "PORT_SCAN", "cancel.example", "CANCELLED"),
        ("JOB-RUN", "SNI_SCAN", "run.example", "RUNNING"),
        ("JOB-OTHER", "HOST_SCAN", "other.example", "COMPLETED"),
    ]
    for job_id, kind, target, status in rows:
        await db.insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 4242, "scan_type": kind,
            "target": target, "status": status,
            "created_at": now_iso(), "finished_at": now_iso(),
        })
    items = await report_items(4242)
    assert {i["ref"] for i in items} >= {r[0] for r in rows}
    assert {i["status"] for i in items} >= {"COMPLETED", "PARTIAL", "FAILED", "CANCELLED", "RUNNING"}
    filtered = await report_items(4242, query="part.example", status="PARTIAL")
    assert [i["ref"] for i in filtered] == ["JOB-PART"]
    by_kind = await report_items(4242, kind="DISCOVERY")
    assert [i["ref"] for i in by_kind] == ["JOB-FAIL"]

    # The new Last 7 Days screen merges every scan type and status, five per
    # page, newest first.
    q = _V3Query("v3:acct:days:7:1")
    await dispatch_v3(q, _V3Context(), 4242, "v3:acct:days:7:1")
    text = _v3_text(q)
    for label in ("HOST", "SUBS", "PORTS", "TLS"):
        assert label in text.upper(), label
    for status in ("✅", "❌", "🛑", "⏳"):
        assert status in text, status
    markup = _v3_markup(q)
    assert all(1 <= len(row) <= 2 for row in markup.inline_keyboard)
    assert markup.inline_keyboard[-2][0].text == "⬅️ Back"
    assert markup.inline_keyboard[-2][1].text == "📂 Menu"
    page_one = [b for b in _v3_buttons(q) if b.callback_data.startswith("v3:acct:card:")]
    assert len(page_one) == 5
    assert "Next ▶️" in [b.text for b in _v3_buttons(q)]
    q2 = _V3Query("v3:acct:days:7:2")
    await dispatch_v3(q2, _V3Context(), 4242, "v3:acct:days:7:2")
    page_two = [b for b in _v3_buttons(q2) if b.callback_data.startswith("v3:acct:card:")]
    assert len(page_two) == 1

    # A completed scan card exposes downloads; a failed scan card does not.
    q_ok = _V3Query("v3:acct:card:JOB-OK")
    await dispatch_v3(q_ok, _V3Context(), 4242, "v3:acct:card:JOB-OK")
    ok_calls = _v3_calls(q_ok)
    assert "export:JOB-OK:pdf" in ok_calls and "export:JOB-OK:xlsx" in ok_calls
    assert "export:JOB-OK:csv" in ok_calls
    q_fail = _V3Query("v3:acct:card:JOB-FAIL")
    await dispatch_v3(q_fail, _V3Context(), 4242, "v3:acct:card:JOB-FAIL")
    fail_calls = _v3_calls(q_fail)
    assert "v3:acct:again:JOB-FAIL" in fail_calls
    assert not any(c.startswith("export:JOB-FAIL") for c in fail_calls)


@pytest.mark.asyncio
async def test_account_has_one_reports_button_and_help_has_no_tel_link():
    from bot.menu_v3.router import dispatch_v3
    q = _V3Query("v3:acct")
    await dispatch_v3(q, _V3Context(), 5005, "v3:acct")
    calls = _v3_calls(q)
    assert calls.count("v3:acct:reports:1") == 1
    assert not any(c in ("user:reports", "user:history") for c in calls)

    for data in ("v3:help", "v3:help:phone", "v3:help:whatsapp",
                 "v3:help:telegram", "v3:help:commands", "v3:help:problems"):
        q_help = _V3Query(data)
        await dispatch_v3(q_help, _V3Context(), 5005, data)
        for button in _v3_buttons(q_help):
            url = str(getattr(button, "url", "") or "")
            assert not url.startswith("tel:"), data
    q_phone = _V3Query("v3:help:phone")
    await dispatch_v3(q_phone, _V3Context(), 5005, "v3:help:phone")
    assert "PHONE NUMBER" in _v3_text(q_phone)
    assert "text only" in _v3_text(q_phone)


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
    from bot.menu_v3 import user as u

    class Message:
        def __init__(self):
            self.edits = []
            self.replies = []

        async def edit_message_text(self, *args, **kwargs):
            raise RuntimeError("Message is not modified: fields are the same")

        async def edit_text(self, *args, **kwargs):
            raise RuntimeError("Message is not modified: fields are the same")

        async def reply_text(self, *args, **kwargs):
            self.replies.append((args, kwargs))
            return self

    class Query:
        data = "v3:notif:all:1"
        from_user = SimpleNamespace(id=5005, username="tester")

        def __init__(self):
            self.message = Message()

        async def answer(self, *args, **kwargs):
            return True

        async def edit_message_text(self, text, **kwargs):
            return await self.message.edit_message_text(text, **kwargs)

    q = Query()
    await u.screen_notifications(q, _V3Context(), 5005, "all", 1)
    assert q.message.replies == []
    assert q.message.edits == []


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
    assert rejected["Classification"] == "REJECTED"
    for value in root.values():
        assert value != "" and value is not None

    from reports.approved_export import COLUMNS, GROUPS
    csv_data = host_scan_csv(SAMPLE_SCAN, job_id="JOB-1")
    assert csv_data.startswith(b"\xef\xbb\xbf")
    text = csv_data.decode("utf-8-sig")
    assert text.splitlines()[0] == ",".join(COLUMNS)
    assert len(text.strip().splitlines()) == 2
    assert "api.example.com" not in text
    formula = dict(SAMPLE_SCAN, host="=cmd|' /C calc'!A0",
                   subdomains={"domain": "example.com", "candidates": []})
    assert "'=cmd" in host_scan_csv(formula, job_id="JOB-F").decode("utf-8-sig")

    xlsx = host_scan_xlsx(SAMPLE_SCAN, job_id="JOB-1")
    archive = zipfile.ZipFile(io.BytesIO(xlsx))
    assert archive.testzip() is None
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = re.findall(r'<sheet name="([^"]+)"', workbook)
    assert names == ["Host Scan"]
    hosts = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "autoFilter" in hosts and 'state="frozen"' in hosts
    assert "wrapText" in archive.read("xl/styles.xml").decode("utf-8")
    assert "mergeCells" in hosts
    header_cells = re.findall(r"<is><t[^>]*>([^<]*)</t></is>", hosts)
    assert header_cells[:len(GROUPS)] == [group[0] for group in GROUPS]
    assert header_cells[len(GROUPS):len(GROUPS) + len(COLUMNS)] == COLUMNS
    assert "DEIZZEN" not in hosts and "Metadata" not in " ".join(names)


def test_subdomain_rows_never_inherit_root_dns_records():
    scan = {
        "host": "root.example", "target": "root.example", "status": "SUCCESS",
        "dns": {
            "A": {"values": ["192.0.2.1"]},
            "CNAME": {"values": ["root-cname.example"]},
            "MX": {"values": ["10 mail.root.example"]},
            "NS": {"values": ["ns1.root.example"]},
            "TXT": {"values": ["root-txt"]},
        },
        "http": {"http_status": 200, "https_status": 200},
        "subdomains": {"domain": "root.example", "candidates": [
            {"host": "bare.example", "status": "UNVERIFIED"},
            {"host": "cname.example", "status": "LIVE",
             "dns": {"CNAME": {"values": ["target.example"]}}},
            {"host": "ip.example", "status": "UNVERIFIED",
             "addresses": ["192.0.2.55"]},
        ]},
    }
    columns, rows = build_host_table(scan)
    records = {row[1]: dict(zip(columns, row)) for row in rows}
    root = records["root.example"]
    assert root["A/AAAA"] == "192.0.2.1" and root["MX"] == "10 mail.root.example"
    assert root["NS"] == "ns1.root.example" and root["TXT"] == "root-txt"
    assert root["CNAME"] == "root-cname.example"
    bare = records["bare.example"]
    for column in ("IP addresses", "A/AAAA", "CNAME", "MX", "NS", "TXT",
                   "TLS issuer", "TLS expiry", "Open ports", "CDN"):
        assert bare[column] == "-", (column, bare[column])
    assert bare["Record type"] == "-" and bare["DNS status"] == "Not Resolved"
    cname = records["cname.example"]
    assert cname["CNAME"] == "target.example" and cname["Record type"] == "CNAME"
    for column in ("IP addresses", "A/AAAA", "MX", "NS", "TXT"):
        assert cname[column] == "-", (column, cname[column])
    ip_row = records["ip.example"]
    assert ip_row["IP addresses"] == "192.0.2.55" and ip_row["A/AAAA"] == "192.0.2.55"
    for column in ("CNAME", "MX", "NS", "TXT"):
        assert ip_row[column] == "-", (column, ip_row[column])
    from reports.approved_export import COLUMNS as APPROVED, verified_subdomain_rows
    from reports.xlsx_report import _host_inventory_records
    csv_rows = list(csv.DictReader(io.StringIO(
        host_scan_csv(scan).decode("utf-8-sig"))))
    assert len(csv_rows) == 1 and csv_rows[0]["Host"] == "root.example"
    candidates = {item.get("host"): item for item in
                  _host_inventory_records(scan)["rows"]}
    # The admin verified-subdomain file contains only verified live names.
    sub_rows = {dict(zip(APPROVED, row))["Host"]: dict(zip(APPROVED, row))
                for row in verified_subdomain_rows(scan)}
    assert "bare.example" not in sub_rows
    assert "cname.example" in sub_rows
    cname = sub_rows["cname.example"]
    assert cname["CNAME"] == "target.example"
    assert cname["MX"] == "-" and cname["Name servers"] == "-" and cname["TXT"] == "-"
    assert cname["A records"] == "-"


def test_acceptance_sample_fixes_www_http_and_nxdomain_classification(monkeypatch):
    from pathlib import Path
    from reports import pdf_report
    from reports.inventory_counts import host_scan_counts

    scan = json.loads(Path("acceptance_samples/scan_sample.json").read_text())
    columns, rows = build_host_table(scan)
    by_host = {row[1]: dict(zip(columns, row)) for row in rows}
    www = by_host["www.sample.example"]
    assert www["HTTP"] == "200 OK"
    assert www["HTTPS"] == "Not Tested"
    dead = by_host["dead.sample.example"]
    assert dead["Verification"] == "REJECTED"
    assert dead["Classification"] == "REJECTED"
    assert dead["MX"] == "-" and dead["NS"] == "-" and dead["TXT"] == "-"
    api = by_host["api.sample.example"]
    assert api["Verification"] == "UNVERIFIED"
    assert "INCONCLUSIVE" in api["Classification"].upper()
    assert "REJECT" not in api["Classification"].upper()
    counts = host_scan_counts(scan)
    assert counts == {
        "discovered": 4, "verified": 2, "unverified": 1,
        "rejected": 1, "priority": 0, "priority_subset_of_verified": True,
    }

    from reports.approved_export import COLUMNS as APPROVED, verified_subdomain_rows
    csv_rows = list(csv.DictReader(io.StringIO(
        host_scan_csv(scan, job_id="SCAN-ACCEPT-001").decode("utf-8-sig"))))
    csv_by_host = {row["Host"]: row for row in csv_rows}
    assert len(csv_rows) == 1 and "sample.example" in csv_by_host
    sub_rows = [dict(zip(APPROVED, row)) for row in verified_subdomain_rows(
        scan, job_id="SCAN-ACCEPT-001")]
    assert all(row["Host"] != "dead.sample.example" for row in sub_rows)
    www = next(row for row in sub_rows if row["Host"] == "www.sample.example")
    assert www["HTTP"] == "200 OK"

    xlsx = host_scan_xlsx(scan, job_id="SCAN-ACCEPT-001")
    archive = zipfile.ZipFile(io.BytesIO(xlsx))
    names = re.findall(r'<sheet name="([^"]+)"',
                       archive.read("xl/workbook.xml").decode("utf-8"))
    assert names == ["Host Scan"]
    hosts_xml = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert 'state="frozen"' in hosts_xml and "autoFilter" in hosts_xml
    assert "sample.example" in hosts_xml

    captured = []
    original = pdf_report._section

    def capture(title, section_rows, accent, styles):
        if "EXECUTIVE SUMMARY" in str(title):
            captured.extend(section_rows)
        return original(title, section_rows, accent, styles)

    monkeypatch.setattr(pdf_report, "_section", capture)
    assert host_scan_pdf(scan, job_id="SCAN-ACCEPT-001").startswith(b"%PDF")
    pdf = dict((row[0], row[1]) for row in captured)
    assert pdf["Total discovered hosts"] == 4
    assert pdf["Verified hosts"] == 2
    assert pdf["Unverified hosts"] == 1
    assert pdf["Rejected hosts"] == 1
    assert pdf["Priority is a subset of verified"] == "YES"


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
            submitted_by INTEGER,
            submitted_username TEXT,
            submission_source TEXT,
            submitted_at TEXT,
            first_discovered TEXT NOT NULL,
            last_verified TEXT,
            monitoring_enabled INTEGER DEFAULT 0,
            monitoring_interval INTEGER,
            status TEXT DEFAULT 'ACTIVE',
            confidence TEXT DEFAULT 'UNKNOWN'
        );
        CREATE TABLE registry_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            registry_number INTEGER NOT NULL,
            change_type TEXT NOT NULL,
            field_name TEXT,
            old_value TEXT,
            new_value TEXT,
            changed_at TEXT NOT NULL
        );
        CREATE TABLE source_aliases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alias TEXT UNIQUE NOT NULL,
            registry_number INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        INSERT INTO registry_entries
            (registry_number, host, resolved_ip, http_status, submitted_by,
             first_discovered, last_verified)
        VALUES (1, 'Dup.Example.com', '192.0.2.1', 200, 111,
                '2026-01-01T00:00:00Z', '2026-02-01T00:00:00Z');
        INSERT INTO registry_entries
            (registry_number, host, resolved_ip, http_status, server_tech,
             os_indicator, cdn_proxy, working_subdomains, submitted_by,
             first_discovered, last_verified, status)
        VALUES (2, 'dup.example.com', '192.0.2.99', 404, 'nginx',
                'Linux', 'Cloudflare', 'www', 222,
                '2025-12-01T00:00:00Z', '2026-03-01T00:00:00Z', 'ACTIVE');
        INSERT INTO registry_entries
            (registry_number, host, first_discovered)
        VALUES (3, 'DUP.EXAMPLE.COM', '2026-02-15T00:00:00Z');
        INSERT INTO registry_history
            (registry_number, change_type, field_name, old_value, new_value, changed_at)
        VALUES
            (2, 'CREATED', 'host', NULL, 'dup.example.com', '2025-12-01T00:00:00Z'),
            (2, 'UPDATED', 'resolved_ip', '192.0.2.2', '192.0.2.99', '2025-12-02T00:00:00Z'),
            (3, 'CREATED', 'host', NULL, 'DUP.EXAMPLE.COM', '2026-02-15T00:00:00Z');
        INSERT INTO source_aliases (alias, registry_number, created_at)
        VALUES ('old-alias.example', 2, '2025-12-01T00:00:00Z'),
               ('dup.example.com', 2, '2025-12-01T00:00:00Z');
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
        entries = await (await db.conn.execute(
            "SELECT * FROM registry_entries")).fetchall()
        assert len(entries) == 1
        row = entries[0]
        assert row["registry_number"] == 1
        assert row["host"] == "dup.example.com"
        assert row["resolved_ip"] == "192.0.2.1"
        assert row["http_status"] == 200
        assert row["server_tech"] == "nginx"
        assert row["os_indicator"] == "Linux"
        assert row["cdn_proxy"] == "Cloudflare"
        assert row["working_subdomains"] == "www"
        assert row["submitted_by"] == 111
        assert row["first_discovered"] == "2025-12-01T00:00:00Z"
        assert row["last_verified"] == "2026-03-01T00:00:00Z"
        history = await (await db.conn.execute(
            "SELECT * FROM registry_history ORDER BY id")).fetchall()
        assert all(entry["registry_number"] == 1 for entry in history)
        recorded = {(entry["change_type"], entry["field_name"]) for entry in history}
        assert ("CREATED", "host") in recorded
        assert ("UPDATED", "resolved_ip") in recorded
        assert ("MERGED", "registry_number") in recorded
        assert ("MERGED", "host") in recorded
        assert sum(1 for entry in history if entry["change_type"] == "MERGED") >= 4
        old_values = {entry["old_value"] for entry in history
                      if entry["change_type"] == "MERGED"}
        assert "2" in old_values and "3" in old_values
        aliases = await (await db.conn.execute(
            "SELECT alias, registry_number FROM source_aliases")).fetchall()
        assert all(alias["registry_number"] == 1 for alias in aliases)
        assert {alias["alias"] for alias in aliases} >= {
            "old-alias.example", "dup.example.com", "Dup.Example.com", "DUP.EXAMPLE.COM",
        }
        from registry.registry import audit_registry_consistency
        audit = await audit_registry_consistency()
        assert audit["duplicates"] == []
        assert audit["ok"] is True

        # Repeatable on a copy that already has v3 scan links: duplicate case
        # variants are merged again and their scan links are preserved.
        now = "2026-04-01T00:00:00Z"
        await db.execute(
            "INSERT INTO registry_entries (registry_number, host, first_discovered) "
            "VALUES (10, 'Link.Example.com', ?), (11, 'link.example.com', ?)",
            (now, now),
        )
        await db.execute(
            "INSERT INTO registry_scan_links "
            "(registry_number, scan_job_id, scan_type, target, created_at) "
            "VALUES (10, 'JOB-A', 'HOST_SCAN', 'link.example.com', ?), "
            "(11, 'JOB-B', 'HOST_SCAN', 'link.example.com', ?), "
            "(11, 'JOB-A', 'HOST_SCAN', 'link.example.com', ?)",
            (now, now, now),
        )
        await db.execute(
            "INSERT INTO registry_history "
            "(registry_number, change_type, field_name, old_value, new_value, changed_at) "
            "VALUES (11, 'CREATED', 'host', NULL, 'link.example.com', ?)", (now,),
        )
        await db.conn.commit()
        await db.init_schema()
        link_entries = await (await db.conn.execute(
            "SELECT registry_number, host FROM registry_entries "
            "WHERE lower(host)='link.example.com'")).fetchall()
        assert len(link_entries) == 1 and link_entries[0]["registry_number"] == 10
        links = await (await db.conn.execute(
            "SELECT registry_number, scan_job_id FROM registry_scan_links "
            "WHERE lower(target)='link.example.com' ORDER BY scan_job_id")).fetchall()
        assert [(link["registry_number"], link["scan_job_id"]) for link in links] == [
            (10, "JOB-A"), (10, "JOB-B"),
        ]
        link_history = await (await db.conn.execute(
            "SELECT registry_number FROM registry_history "
            "WHERE field_name='host' AND new_value='link.example.com'")).fetchall()
        assert link_history and all(item["registry_number"] == 10 for item in link_history)
        versions = [r[0] for r in await (await db.conn.execute(
            "SELECT version FROM schema_migrations ORDER BY version")).fetchall()]
        assert 3 in versions
    finally:
        await db.close()
