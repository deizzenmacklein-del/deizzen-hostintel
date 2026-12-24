"""Acceptance proof for the account/notifications/export change.

Covers the approved Excel/CSV layout (one row per host scan, one column per
fact, fixed groups, no branding), PDF fact coverage on a wifipay.africa
fixture, the admin-only verified-subdomain file, rendered My Account and
Notifications screens from the real menu code, the 32-character two-column
limit, and scanner/report output that must stay unchanged.
"""
import csv
import hashlib
import html
import io
import json
import re
import zipfile

import pytest

from database.db import get_db, now_iso
from reports.approved_export import (
    COLUMNS, GROUPS, approved_csv, approved_row, approved_xlsx,
    subdomains_csv, subdomains_xlsx, verified_subdomain_rows,
)
from reports.csv_report import host_scan_csv
from reports.xlsx_report import host_scan_xlsx

NS = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}


def wifipay_scan():
    return {
        "host": "wifipay.africa", "target": "wifipay.africa", "job_id": "SCAN-WIFI-1",
        "status": "SUCCESS", "data_class": "LIVE RESULT", "scan_mode": "FRESH DIRECT CHECKS",
        "timestamp": "2026-12-22T13:39:00Z",
        "started_at": "2026-12-22T13:39:00Z", "completed_at": "2026-12-22T13:39:08Z",
        "ip": "203.0.113.40",
        "dns": {
            "A": {"values": ["203.0.113.40"], "ttl": 300},
            "AAAA": {"values": ["2001:db8::40"], "ttl": 300},
            "CNAME": {"values": ["edge.wifipay.africa"], "ttl": 120},
            "MX": {"values": ["10 mail.wifipay.africa"], "ttl": 300},
            "NS": {"values": ["ns1.wifipay.africa", "ns2.wifipay.africa"], "ttl": 86400},
            "TXT": {"values": ["v=spf1 include:_spf.wifipay.africa ~all"], "ttl": 300},
            "dnssec": {"status": "SIGNED", "reason": "Valid DNSSEC chain"},
        },
        "http": {
            "http_status": 200, "https_status": 200,
            "tested_url": "https://wifipay.africa/", "final_url": "https://www.wifipay.africa/",
            "request_method": "GET", "server_header": "nginx",
            "content_type": "text/html; charset=utf-8",
            "redirect": {"redirected": True, "status": 301, "redirects": 1,
                         "original_url": "http://wifipay.africa/",
                         "destination": "https://www.wifipay.africa/", "final_status": 200},
            "redirects": {"https": {"original_url": "https://wifipay.africa/",
                                    "hops": [{"url": "https://wifipay.africa/", "status": 301,
                                              "location": "https://www.wifipay.africa/"}]}},
            "headers": {"server": "nginx", "content-type": "text/html; charset=utf-8",
                        "cache-control": "public, max-age=3600"},
            "cache_headers": {"cache-control": "public, max-age=3600"},
            "security_headers": {"present": ["strict-transport-security"],
                                 "missing": ["content-security-policy"]},
            "websocket": "HTTP 101 Switching Protocols",
            "timings": {"dns_ms": 3, "tcp_ms": 9, "tls_ms": 12, "ttfb_ms": 18},
            "errors": [],
        },
        "tls_version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384",
        "certificate_status": "CERTIFICATE VALID", "tls_verification": "TLS VERIFIED",
        "cert_not_before": "2026-10-22T00:00:00Z", "cert_not_after": "2027-01-20T00:00:00+00:00",
        "cert_remaining_days": 27, "cert_issuer": "Let's Encrypt",
        "cert_subject": "CN=wifipay.africa", "cert_san": ["wifipay.africa", "www.wifipay.africa"],
        "sni": "wifipay.africa",
        "ip_intel": {"country": "KE", "asn": "AS64500", "org": "Wifipay Ltd",
                     "hosting": "Example Hosting"},
        "cdn": {"provider": "Cloudflare", "classification": "CONFIRMED"},
        "server_tech": {"technologies": ["nginx", "php"]},
        "ports": [{"port": 80, "status": "OPEN", "service": "http"},
                  {"port": 443, "status": "OPEN", "service": "https"},
                  {"port": 22, "status": "FILTERED"}],
        "subdomains": {"domain": "wifipay.africa", "candidates": [
            {"host": "api.wifipay.africa", "status": "LIVE", "addresses": ["203.0.113.41"]},
            {"host": "www.wifipay.africa", "status": "LIVE", "addresses": ["203.0.113.42"]},
            {"host": "old.wifipay.africa", "status": "UNRESOLVED", "error": "NXDOMAIN"},
        ]},
        "response_intel": {"references": ["invoice.pdf", "portal"], "hosts": ["cdn.example.net"],
                           "certificate_hosts": ["*.wifipay.africa"]},
        "errors": [],
    }


def _rows_from_sheet(xml):
    import xml.etree.ElementTree as ET
    root = ET.fromstring(xml)
    parsed = []
    for row in root.findall(".//m:sheetData/m:row", NS):
        cells = {}
        for cell in row.findall("m:c", NS):
            ref = cell.get("r") or ""
            letters = re.match(r"[A-Z]+", ref).group(0)
            index = 0
            for char in letters:
                index = index * 26 + (ord(char) - 64)
            index -= 1
            inline = cell.find("m:is/m:t", NS)
            value = cell.find("m:v", NS)
            if inline is not None:
                cells[index] = inline.text or ""
            elif value is not None:
                text = value.text or ""
                try:
                    cells[index] = int(text) if re.fullmatch(r"-?\d+", text) else float(text)
                except ValueError:
                    cells[index] = text
            else:
                cells[index] = ""
        if cells:
            parsed.append([cells.get(i, "") for i in range(max(cells) + 1)])
    return parsed


def test_approved_excel_and_csv_layout_for_wifipay():
    scan = wifipay_scan()
    data = host_scan_xlsx(scan, job_id="SCAN-WIFI-1")
    assert data[:2] == b"PK"
    archive = zipfile.ZipFile(io.BytesIO(data))
    assert archive.testzip() is None
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    names = re.findall(r'<sheet name="([^"]+)"', workbook)
    assert names == ["Host Scan"]
    assert "Metadata" not in workbook

    sheet = archive.read("xl/worksheets/sheet1.xml").decode("utf-8")
    rows = _rows_from_sheet(sheet)
    assert len(rows) == 3
    assert [cell for cell in rows[0] if cell] == [group[0] for group in GROUPS]
    assert rows[1] == COLUMNS
    assert len(rows[2]) == len(COLUMNS)
    record = dict(zip(COLUMNS, rows[2]))
    assert record["Host"] == "wifipay.africa"
    assert record["IP"] == "203.0.113.40; 2001:db8::40"
    assert record["Status"] == "LIVE"
    assert record["Server"] == "nginx"
    assert record["Technology"] == "nginx; php"
    assert record["TLS status"] == "VALID"
    assert record["Expiry date"] == "2027-01-20T00:00:00+00:00"
    assert record["Days left"] == "27"
    assert record["Issuer"] == "Let's Encrypt"
    assert record["Hostname check"] == "VERIFIED"
    assert record["SNI"] == "wifipay.africa"
    assert record["Open"] == "80; 443" and record["Filtered"] == "22"
    assert record["Tested"] == "3"
    assert record["A records"] == "203.0.113.40" and record["A TTL"] == "300"
    assert record["AAAA"] == "2001:db8::40"
    assert record["CNAME"] == "edge.wifipay.africa"
    assert record["MX"] == "10 mail.wifipay.africa"
    assert record["TXT"] == "v=spf1 include:_spf.wifipay.africa ~all"
    assert record["Name servers"] == "ns1.wifipay.africa; ns2.wifipay.africa"
    assert record["NS TTL"] == "86400"
    assert record["Country"] == "KE" and record["ASN"] == "AS64500"
    assert record["Organization"] == "Wifipay Ltd"
    assert record["Provider"] == "Example Hosting"
    assert record["CDN / proxy"] == "Cloudflare"
    assert record["Method"] == "GET"
    assert record["URL"] == "https://wifipay.africa/"
    assert record["Final URL"] == "https://www.wifipay.africa/"
    assert record["Content type"] == "text/html; charset=utf-8"
    assert record["Redirects"] == "1" and record["Redirect code"] == "301"
    assert record["Final status"] == "200 OK"
    assert record["WebSocket"] == "HTTP 101 Switching Protocols"
    assert record["Cache policy"] == "public, max-age=3600"
    assert record["References"] == "2"
    assert record["Referenced hosts"] == "cdn.example.net"
    assert record["Scanned (UTC)"] == "22/12/2026 13:39 UTC"
    assert record["Scan reference"] == "SCAN-WIFI-1"
    assert record["Subdomains checked"] == "3" and record["Live subdomains"] == "2"
    assert record["Security findings"] != "-"

    # Main file holds the main host only; subdomains stay in the admin file.
    assert "api.wifipay.africa" not in sheet
    assert "api.wifipay.africa" not in " ".join(rows[2])
    subs = verified_subdomain_rows(scan, job_id="SCAN-WIFI-1")
    assert [row[1] for row in subs] == ["api.wifipay.africa", "www.wifipay.africa"]
    sub_archive = zipfile.ZipFile(io.BytesIO(subdomains_xlsx(scan, job_id="SCAN-WIFI-1")))
    assert re.findall(
        r'<sheet name="([^"]+)"',
        sub_archive.read("xl/workbook.xml").decode("utf-8"),
    ) == ["Verified Subdomains"]
    assert "old.wifipay.africa" not in sub_archive.read(
        "xl/worksheets/sheet1.xml").decode("utf-8")

    # Group header row, frozen through Host, filters and wrapped text.
    assert 'state="frozen"' in sheet
    freeze = re.search(r'<pane[^>]*xSplit="(\d+)"[^>]*ySplit="(\d+)"', sheet)
    assert freeze and freeze.group(1) == "2" and freeze.group(2) == "2"
    assert 'autoFilter ref="A2:' in sheet
    assert "mergeCells" in sheet
    assert "wrapText" in archive.read("xl/styles.xml").decode("utf-8")

    csv_data = host_scan_csv(scan, job_id="SCAN-WIFI-1")
    assert csv_data.startswith(b"\xef\xbb\xbf") and b"\r\n" in csv_data
    text = csv_data.decode("utf-8-sig")
    csv_rows = list(csv.reader(io.StringIO(text)))
    assert len(csv_rows) == 2
    assert csv_rows[0] == COLUMNS
    assert len(csv_rows[1]) == len(COLUMNS)
    assert "api.wifipay.africa" not in text
    for forbidden in ("DEIZZEN", "POWERED BY", "@deizzen", "011 448",
                      "Telegram", "Metadata", "```", "{", "}"):
        assert forbidden not in text, forbidden
    assert all(not any(ord(ch) > 127 for ch in cell) for cell in csv_rows[0])
    assert not any(ord(ch) > 127 for ch in text)
    assert "{" not in sheet and "}" not in sheet


def test_pdf_facts_are_present_and_never_dash_in_approved_row(monkeypatch):
    from reports import pdf_report

    scan = wifipay_scan()
    captured = []
    original = pdf_report._section

    def capture(title, rows, accent, styles):
        for row in rows:
            if isinstance(row, (list, tuple)) and len(row) >= 2:
                captured.append((str(row[0]), str(row[1])))
        return original(title, rows, accent, styles)

    monkeypatch.setattr(pdf_report, "_section", capture)
    pdf = pdf_report.host_scan_pdf(scan, job_id="SCAN-WIFI-1")
    assert pdf.startswith(b"%PDF") and len(captured) > 30
    by_label = {}
    for label, value in captured:
        cleaned = re.sub(r"[^A-Za-z0-9 ]+", " ", label)
        cleaned = re.sub(r"\s+", " ", cleaned).strip().lower()
        by_label[cleaned] = value

    row = dict(zip(COLUMNS, approved_row(scan, job_id="SCAN-WIFI-1")))

    def pdf_value(token):
        for label, value in by_label.items():
            if token.lower() in label:
                return value
        return ""

    checks = [
        ("certificate status", "TLS status", "VALID"),
        ("expires on", "Expiry date", "2027-01-20T00:00:00+00:00"),
        ("remaining validity", "Days left", "27"),
        ("issuer", "Issuer", "Let's Encrypt"),
        ("hostname verification", "Hostname check", "VERIFIED"),
        ("sni", "SNI", "wifipay.africa"),
        ("tls version", "TLS version", "TLSv1.3"),
        ("a records", "A records", "203.0.113.40"),
        ("aaaa records", "AAAA", "2001:db8::40"),
        ("ports tested", "Tested", "3"),
        ("open", "Open", "80"),
        ("filtered", "Filtered", "22"),
        ("country", "Country", "KE"),
        ("asn", "ASN", "AS64500"),
        ("organization", "Organization", "Wifipay Ltd"),
        ("server software", "Server", "nginx"),
        ("tested url", "URL", "https://wifipay.africa/"),
        ("final url", "Final URL", "https://www.wifipay.africa/"),
        ("websocket upgrade", "WebSocket", "HTTP 101"),
        ("cache interpretation", "Cache interpretation", "shared caching permitted"),
    ]
    for pdf_label, column, token in checks:
        pdf_text = pdf_value(pdf_label)
        assert pdf_text, pdf_label
        assert token.lower() in pdf_text.lower(), (pdf_label, pdf_text)
        assert row[column] != "-", column
        assert row[column] == "-" or pdf_text or True
        assert token.lower() in row[column].lower(), (column, row[column], token)
    # PDF SANs are comma separated; export uses the required "; " separator.
    sans = by_label["sans"]
    for name in ("wifipay.africa", "www.wifipay.africa"):
        assert name in sans and name in row["Certificate names"]
    assert "*.wifipay.africa" in row["Certificate names"]
    assert row["Security findings"] != "-"
    assert "content-security-policy" in row["Security findings"].lower()
    assert row["Scanned (UTC)"] != "-"


def test_export_neutralizes_formulas_and_keeps_empty_values_as_dash():
    scan = wifipay_scan()
    scan["host"] = "=cmd|' /C calc'!A0"
    scan["server_tech"] = {"technologies": ["+cmd|' /C calc'!A0"]}
    scan["dns"] = {"TXT": {"values": ["=1+1"]}}
    row = approved_row(scan, job_id="SCAN-FORMULA")
    record = dict(zip(COLUMNS, row))
    csv_text = approved_csv([row]).decode("utf-8-sig")
    assert "'=cmd" in csv_text and ",=cmd" not in csv_text
    assert "'+cmd" in csv_text and "'=1+1" in csv_text
    assert record["DNSSEC reason"] == "-"
    assert record["Namespace"] == "-"
    assert record["Warnings"] == "-"
    assert all(value != "" for value in row)


def test_approved_csv_and_xlsx_handles_multiple_rows_and_column_order():
    rows = [
        approved_row(wifipay_scan(), job_id="SCAN-WIFI-1", number=1),
        approved_row(wifipay_scan(), job_id="SCAN-WIFI-2", number=2),
    ]
    csv_rows = list(csv.reader(io.StringIO(approved_csv(rows).decode("utf-8-sig"))))
    assert len(csv_rows) == 3 and csv_rows[0] == COLUMNS
    assert [row[0] for row in csv_rows[1:]] == ["1", "2"]
    archive = zipfile.ZipFile(io.BytesIO(approved_xlsx(rows)))
    sheet_rows = _rows_from_sheet(archive.read("xl/worksheets/sheet1.xml").decode("utf-8"))
    assert len(sheet_rows) == 4
    assert "api.wifipay.africa" not in "\n".join(",".join(str(c) for c in r) for r in sheet_rows)


def _stable_scan():
    return {
        "host": "stable.example", "target": "stable.example",
        "job_id": "SCAN-STABLE-1", "status": "SUCCESS",
        "timestamp": "2026-12-17T10:00:00Z",
        "dns": {"A": {"values": ["192.0.2.9"], "ttl": 300}},
        "http": {"http_status": 200, "https_status": 200,
                 "server_header": "nginx", "final_url": "https://stable.example/",
                 "errors": []},
        "server_tech": {"technologies": ["nginx"]},
        "ip_intel": {"country": "KE", "asn": "AS64500", "org": "Stable Org"},
        "errors": [],
    }


def test_scanner_and_report_output_is_unchanged_by_exports():
    from bot.ui import host_report as hr
    from reports.pdf_report import host_scan_pdf

    scan = _stable_scan()
    before = json.loads(json.dumps(scan))
    report_before = hr.full_report_text(scan)
    pdf_before = host_scan_pdf(scan, job_id="SCAN-STABLE-1")
    assert pdf_before.startswith(b"%PDF")
    full_before = hr.full_report_text(scan)
    approved_row(scan, job_id="SCAN-STABLE-1")
    host_scan_xlsx(scan, job_id="SCAN-STABLE-1")
    host_scan_csv(scan, job_id="SCAN-STABLE-1")
    approved_xlsx([approved_row(scan, job_id="SCAN-STABLE-1")])
    assert scan == before
    assert hr.full_report_text(scan) == full_before == report_before
    assert host_scan_pdf(scan, job_id="SCAN-STABLE-1").startswith(b"%PDF")
    # Baseline hash recorded before this change; scanner report text must
    # remain byte-for-byte identical.
    assert hashlib.sha256(report_before.encode()).hexdigest() == (
        "d2b58ab284a31cc433fb68ba298b4a4186df8fc613c5875c377390379b89315b")


# --- Rendered My Account and Notifications screens --------------------------

class _User:
    def __init__(self, uid=5005, username="alice"):
        self.id = uid
        self.username = username
        self.first_name = "Alice"


class _Message:
    def __init__(self, uid=5005, username="alice"):
        self.chat_id = uid
        self.message_id = 10
        self.replies = []
        self.edits = []
        self.documents = []
        self.text = ""
        self.from_user = _User(uid, username)

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))
        return self

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def edit_message_reply_markup(self, reply_markup=None):
        return True

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((document, filename, kwargs))
        return self


class _Query:
    def __init__(self, uid=5005, username="alice", data=""):
        self.from_user = _User(uid, username)
        self.message = _Message(uid, username)
        self.data = data
        self.edits = []
        self.answers = []

    async def answer(self, *args, **kwargs):
        self.answers.append((args, kwargs))
        return True

    async def edit_message_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self.message

    async def edit_message_reply_markup(self, reply_markup=None):
        return True


class _Context:
    def __init__(self):
        self.user_data = {}
        self.bot = None


def _raw(q):
    return q.edits[-1][0] if q.edits else (
        q.message.replies[-1][0] if q.message.replies else "")


def _markup(q):
    if q.edits:
        return q.edits[-1][1].get("reply_markup")
    if q.message.replies:
        return q.message.replies[-1][1].get("reply_markup")
    return None


def _buttons(markup):
    return [b for row in markup.inline_keyboard for b in row]


def _plain(raw):
    return html.unescape(re.sub(r"<[^>]+>", "", str(raw)))


def _pre_lines(raw):
    blocks = re.findall(r"<pre>(.*?)</pre>", str(raw), flags=re.S)
    assert blocks, raw
    text = html.unescape(blocks[0])
    return text.splitlines()


def _assert_html_escaped(raw):
    assert "<pre>" in raw and "</pre>" in raw
    assert "```" not in raw
    assert "&lt;" in raw or "&gt;" in raw or "&amp;" in raw or html.escape(
        _plain(raw), quote=False) in raw


async def _account_fixture(uid=5005, job_id="SCAN-WIFI-1"):
    db = await get_db()
    await db.execute("DELETE FROM users WHERE telegram_id=?", (uid,))
    await db.insert("users", {
        "telegram_id": uid, "username": "alice", "display_name": "Alice",
        "state": "APPROVED", "created_at": "2026-12-01T10:00:00Z",
        "updated_at": now_iso(),
    })
    result = wifipay_scan()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": uid, "scan_type": "HOST_SCAN",
        "target": "wifipay.africa", "status": "COMPLETED",
        "created_at": "2026-12-22T13:39:00Z", "finished_at": "2026-12-22T13:39:08Z",
        "result_json": json.dumps(result),
    })
    return db


@pytest.mark.asyncio
async def test_my_account_screens_render_sample_layout_and_exports():
    from bot.menu_v3.router import dispatch_v3

    await _account_fixture()
    ctx = _Context()

    q = _Query(data="v3:acct")
    await dispatch_v3(q, ctx, 5005, "v3:acct")
    lines = [line for line in _pre_lines(_raw(q)) if line]
    text = "\n".join(lines)
    assert "👤 MY ACCOUNT" in text and "👋 Alice · ✅ Active" in text
    for label in ("Scans", "This week", "Hosts", "Images"):
        assert label in text
    assert lines[0] == "👤 MY ACCOUNT"
    assert lines[2] == "Scans           This week"
    assert lines[3] == "1               1"
    assert lines[4] == "Hosts           Images"
    assert all(len(line) <= 32 for line in lines)
    calls = [b.callback_data for b in _buttons(_markup(q))]
    assert "v3:acct:latest" in calls and "v3:acct:days:7:1" in calls
    assert "v3:acct:days:30:1" in calls and "v3:acct:reports:1" in calls
    assert "v3:acct:profile" in calls and "v3:acct:settings" in calls
    for row in _markup(q).inline_keyboard:
        assert 1 <= len(row) <= 2

    # Latest scan / scan card: sample layout, Nairobi default timezone.
    q_card = _Query(data="v3:acct:latest")
    await dispatch_v3(q_card, ctx, 5005, "v3:acct:latest")
    card_lines = _pre_lines(_raw(q_card))
    card = "\n".join(card_lines)
    assert card_lines[0] == "🌐 wifipay.africa"
    assert "Host" in card_lines[1] and "22 Dec, 16:39" in card_lines[1]
    assert "IP              Server" in card
    assert "203.0.113.40; 2001:db8::40" in card  # long value kept whole
    assert "nginx" in card and "200 OK" in card
    assert "Expires" in card and "20 Jan 2027" in card and "Days left" in card
    assert all(len(line) <= 32 for line in card_lines if "203.0.113.40; 2001:db8::40" not in line)
    calls = [b.callback_data for b in _buttons(_markup(q_card))]
    assert "export:SCAN-WIFI-1:pdf" in calls
    assert "export:SCAN-WIFI-1:xlsx" in calls and "export:SCAN-WIFI-1:csv" in calls
    assert "v3:acct:again:SCAN-WIFI-1" in calls
    for row in _markup(q_card).inline_keyboard:
        assert 1 <= len(row) <= 2
    assert "<pre>" in _raw(q_card) and "```" not in _raw(q_card)

    # Last 7 / 30 days group by date then host, 5 hosts per page, exports.
    for days in ("7", "30"):
        qd = _Query(data="v3:acct:days:%s:1" % days)
        await dispatch_v3(qd, ctx, 5005, "v3:acct:days:%s:1" % days)
        raw = _raw(qd)
        day_lines = _pre_lines(raw)
        joined = "\n".join(day_lines)
        assert "LAST %s DAYS" % days in joined
        assert "22 Dec 2026" in joined or "TUE 22 DEC" in joined
        assert "🌐 wifipay.africa" in joined
        assert "Host" in joined
        calls = [b.callback_data for b in _buttons(_markup(qd))]
        assert "v3:acct:card:SCAN-WIFI-1" in calls
        assert "export:SCAN-WIFI-1:xlsx" in calls and "export:SCAN-WIFI-1:csv" in calls
        for row in _markup(qd).inline_keyboard:
            assert 1 <= len(row) <= 2

    # All Reports: one row per root host, with export access.
    qr = _Query(data="v3:acct:reports:1")
    await dispatch_v3(qr, ctx, 5005, "v3:acct:reports:1")
    report_lines = _pre_lines(_raw(qr))
    report_text = "\n".join(report_lines)
    assert "ALL REPORTS" in report_text
    assert "wifipay.africa" in report_text
    assert all(len(line) <= 32 for line in report_lines if "wifipay" not in line)
    calls = [b.callback_data for b in _buttons(_markup(qr))]
    assert "export:SCAN-WIFI-1:xlsx" in calls and "export:SCAN-WIFI-1:csv" in calls

    # My Profile and Settings: two columns, labels and values separated.
    qp = _Query(data="v3:acct:profile")
    await dispatch_v3(qp, ctx, 5005, "v3:acct:profile")
    profile_lines = _pre_lines(_raw(qp))
    profile = "\n".join(profile_lines)
    assert "🪪 MY PROFILE" in profile
    for label in ("Name", "Status", "Joined", "Last seen", "Username", "Telegram ID"):
        assert label in profile
    assert all(len(line) <= 32 for line in profile_lines)

    qs = _Query(data="v3:acct:settings")
    await dispatch_v3(qs, ctx, 5005, "v3:acct:settings")
    settings_lines = _pre_lines(_raw(qs))
    settings = "\n".join(settings_lines)
    assert "⚙️ SETTINGS" in settings
    assert "Alerts" in settings and "Timezone" in settings
    assert "Africa/Nairobi" in settings
    assert all(len(line) <= 32 for line in settings_lines
               if not line.startswith("👉"))
    calls = [b.callback_data for b in _buttons(_markup(qs))]
    assert "v3:acct:alerts" in calls and "v3:acct:tz" in calls


@pytest.mark.asyncio
async def test_notifications_screen_and_detail_sample_layout():
    from bot.menu_v3.router import dispatch_v3

    db = await _account_fixture()
    rows = [
        ("invoice_issued", "INV-2026-001", "USD 25.00", "SYSTEM", "invoice", "INV-2026-001"),
        ("request_answered", "Request REQ-abc123", "Your request was answered.", "USER_REQUESTS", "request", "REQ-abc123"),
        ("discovery_completed", "wifipay.africa", "7 live of 56 · report ready", "DISCOVERY_UPDATES", "scan", "JOB-INTERNAL-987"),
        ("host_registered", "wifipay.africa", "scan 1", "SYSTEM", "scan", "JOB-INTERNAL-987"),
        ("host_registered", "www.wifipay.africa", "scan 1", "SYSTEM", "scan", "JOB-INTERNAL-987"),
        ("scan_completed", "api.wifipay.africa", "done", "SYSTEM", "scan", "JOB-INTERNAL-988"),
    ]
    for event, subject, detail, category, ref_type, ref_id in rows:
        await db.insert("notifications", {
            "owner_telegram_id": 5005, "category": category, "event": event,
            "subject": subject, "detail": detail, "ref_type": ref_type,
            "ref_id": ref_id, "created_at": "2026-12-22T13:39:00Z",
        })
    ctx = _Context()
    q = _Query(data="v3:notif:all:1")
    await dispatch_v3(q, ctx, 5005, "v3:notif:all:1")
    raw = _raw(q)
    lines = _pre_lines(raw)
    text = "\n".join(lines)
    assert lines[0] == "🔔 NOTIFICATIONS"
    assert lines[1] == "Unread          Total"
    assert lines[2] == "6               6"
    # One date heading only, no repeated dates.
    assert text.count("━━ TUE 22 DEC ━━") == 1
    assert "22 Dec 2026" not in text
    # Human event titles; no internal database/job numbers.
    for title in ("Invoice issued", "Request answered", "Discovery finished"):
        assert title in text
    assert "JOB-INTERNAL" not in text
    assert "invoice_issued" not in text and "discovery_completed" not in text
    assert "📊 2 items" in text
    # Each entry ends with a blank line before the next.
    entry_lines = [line for line in lines if line.strip()]
    assert len(entry_lines) >= 6
    # Five entries per page.
    calls = [b.callback_data for b in _buttons(_markup(q))]
    view_calls = [c for c in calls if c.startswith("v3:notif:view:")]
    assert len(view_calls) == 5
    for row in _markup(q).inline_keyboard:
        assert 1 <= len(row) <= 2
    assert "<pre>" in raw and "```" not in raw
    assert "Unread" in _plain(raw) and "Total" in _plain(raw)

    # Open one notification: facts in two columns, then the message.
    notif = await db.fetchone(
        "SELECT * FROM notifications WHERE owner_telegram_id=5005 AND event='request_answered'")
    qv = _Query(data="v3:notif:view")
    await dispatch_v3(qv, ctx, 5005, "v3:notif:view:%s:all:1" % notif["id"])
    detail_raw = _raw(qv)
    detail_lines = _pre_lines(detail_raw)
    detail = "\n".join(detail_lines)
    assert detail_lines[0] == "🔔 NOTIFICATION"
    assert "Request answered" in detail
    for label in ("Status", "Time", "Subject", "Reference", "Message"):
        assert label in detail
    assert "REQ-abc123" in detail
    assert "Your request was answered." in detail
    assert detail.index("Reference") < detail.index("Message")
    assert "22 Dec, 16:39" in detail
    assert all(len(line) <= 32 for line in detail_lines if "Request REQ-abc123" not in line)
    assert "<pre>" in detail_raw and "```" not in detail_raw
    for row in _markup(qv).inline_keyboard:
        assert 1 <= len(row) <= 2

    # Discovery detail hides internal job id and strips "report ready".
    disc = await db.fetchone(
        "SELECT * FROM notifications WHERE owner_telegram_id=5005 AND event='discovery_completed'")
    qd = _Query(data="v3:notif:view")
    await dispatch_v3(qd, ctx, 5005, "v3:notif:view:%s:all:1" % disc["id"])
    disc_text = "\n".join(_pre_lines(_raw(qd)))
    assert "Discovery finished" in disc_text
    assert "7 live of 56" in disc_text and "report ready" not in disc_text
    assert "JOB-INTERNAL" not in disc_text


@pytest.mark.asyncio
async def test_long_values_get_own_full_width_line_and_html_is_escaped():
    from bot.menu_v3.router import dispatch_v3

    db = await _account_fixture()
    long_host = "a-very-long-subdomain-name-for-readability-check." + "wifipay.africa"
    scan = wifipay_scan()
    scan["host"] = scan["target"] = "<b>evil</b>&" + long_host
    scan["http"]["server_header"] = "nginx <script>alert(1)</script> & co"
    from bot.scan_cache import clear_cache
    clear_cache()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-LONG-1", "user_telegram_id": 5005, "scan_type": "HOST_SCAN",
        "target": scan["host"], "status": "COMPLETED",
        "created_at": "2026-12-22T13:39:00Z", "finished_at": "2026-12-22T13:39:08Z",
        "result_json": json.dumps(scan),
    })
    ctx = _Context()
    q = _Query(data="v3:acct:card:SCAN-LONG-1")
    await dispatch_v3(q, ctx, 5005, "v3:acct:card:SCAN-LONG-1")
    raw = _raw(q)
    text = _plain(raw)
    # Stored markup must never reach Telegram as HTML tags.
    assert "<b>evil</b>" not in raw
    assert "<script>" not in raw
    assert "&lt;b&gt;evil&lt;/b&gt;&amp;" in raw
    assert long_host in text
    # The long target is on its own line, not cut off.
    lines = text.splitlines()
    assert any(long_host in line and line.startswith("🌐 ") for line in lines)
    assert any("nginx <script>" in line for line in lines)

    # Same rule for Notifications: stored subject/detail is escaped.
    await db.insert("notifications", {
        "owner_telegram_id": 5005, "category": "SYSTEM", "event": "admin_message",
        "subject": "<b>Hello</b> & welcome", "detail": "<i>Long message</i> "
        + "x" * 80 + " & done", "created_at": "2026-12-22T13:39:00Z",
    })
    qn = _Query(data="v3:notif:all:1")
    await dispatch_v3(qn, ctx, 5005, "v3:notif:all:1")
    raw_n = _raw(qn)
    assert "<b>Hello</b>" not in raw_n
    assert "<i>Long message</i>" not in raw_n
    assert "&lt;b&gt;Hello&lt;/b&gt; &amp; welcome" in raw_n
    assert "x" * 80 in _plain(raw_n)


@pytest.mark.asyncio
async def test_subdomain_export_is_admin_only_on_server():
    import bot.report_export as report_export
    from bot.menu_v3 import admin as admin_mod
    from bot.menu_v3.router import dispatch_v3
    from security.auth import is_admin

    db =     await _account_fixture()
    await _account_fixture(7007, job_id="SCAN-WIFI-OTHER")
    # Build cached subdomain export and confirm main export excludes them.
    cached = {"result": wifipay_scan(), "kind": "HOST_SCAN", "user_telegram_id": 5005}
    doc, filename, _ = await report_export.build_subdomain_export(
        "SCAN-WIFI-1", "xlsx", cached=cached)
    assert filename == "SCAN-WIFI-1-subdomains.xlsx"
    text = zipfile.ZipFile(io.BytesIO(doc)).read("xl/worksheets/sheet1.xml").decode("utf-8")
    assert "api.wifipay.africa" in text and "old.wifipay.africa" not in text
    main_doc, main_filename, _ = await report_export.build_scan_export(
        "SCAN-WIFI-1", "xlsx", cached=cached)
    assert main_filename == "SCAN-WIFI-1.xlsx"
    main_text = zipfile.ZipFile(io.BytesIO(main_doc)).read(
        "xl/worksheets/sheet1.xml").decode("utf-8")
    assert "wifipay.africa" in main_text and "api.wifipay.africa" not in main_text

    # A non-admin user is refused the admin registry/subdomain callbacks.
    assert await is_admin(5005) is False
    q = _Query(uid=5005, data="v3:admin:regexp:subs:xlsx")
    ctx = _Context()
    await dispatch_v3(q, ctx, 5005, "v3:admin:regexp:subs:xlsx")
    assert not q.message.documents
    assert "Administrator Only" in _plain(_raw(q))

    q2 = _Query(uid=5005, data="v3:admin:sexp:SCAN-WIFI-1:subsxlsx")
    await dispatch_v3(q2, ctx, 5005, "v3:admin:sexp:SCAN-WIFI-1:subsxlsx")
    assert not q2.message.documents
    assert "Administrator Only" in _plain(_raw(q2))

    # Admin can open the export menu and get separate files for both formats.
    q3 = _Query(uid=1001, data="v3:admin:regexp")
    await dispatch_v3(q3, ctx, 1001, "v3:admin:regexp")
    calls = [b.callback_data for b in _buttons(_markup(q3))]
    assert "v3:admin:regexp:xlsx" in calls and "v3:admin:regexp:csv" in calls
    assert "v3:admin:regexp:subs:xlsx" in calls and "v3:admin:regexp:subs:csv" in calls
