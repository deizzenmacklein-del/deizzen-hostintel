"""Regression tests for the discovery, reporting, navigation and export corrections."""
import asyncio
import io
import time
import zipfile

import pytest

from bot.ui import design, discovery_view
from bot.ui.formatting import plain
from discovery.subdomain_discovery import subdomain_discovery as sd


def _candidate(host, status="LIVE", **extra):
    row = {
        "host": host,
        "status": status,
        "addresses": (["203.0.113.10", "2001:db8::5"] if status == "LIVE" else []),
        "source": "candidate pattern",
        "sources": ["candidate pattern"],
        "kind": "discovered",
        "level": 1,
        "discovered_at": "2026-12-16T10:00:00+00:00",
        "observed_at": "2026-12-16T10:00:05+00:00",
        "http": {"responded": status == "LIVE", "attempts": []},
    }
    if status == "LIVE":
        row["http"]["attempts"] = [{
            "scheme": "https", "status": 200, "url": "https://" + host,
            "final_url": "https://" + host + "/", "error": None,
            "server": "nginx", "title": "Example",
            "redirects": [{"status": 301, "location": "https://" + host + "/"}],
            "elapsed_ms": 42,
        }]
    if status == "UNVERIFIED":
        row["error"] = "no confirmed HTTP response"
    if status == "UNRESOLVED":
        row["error"] = "nxdomain"
    row.update(extra)
    return row


def _payload():
    candidates = [
        _candidate("www.example.com", priority=False),
        _candidate("api.example.com", priority=True, kind="priority"),
        _candidate("limited.example.com", status="UNVERIFIED", priority=False,
                   http={"responded": True, "attempts": [
                       {"scheme": "https", "status": 403, "error": None},
                   ]}),
        _candidate("gone.example.com", status="UNRESOLVED", priority=False),
        _candidate("slow.example.com", status="UNAVAILABLE", priority=False,
                   error="timeout"),
    ]
    result = {
        "domain": "example.com",
        "registrable_domain": "example.com",
        "observed_at": "2026-12-16T10:00:00+00:00",
        "candidates": candidates,
        "confirmed": ["www.example.com", "api.example.com"],
        "priority": ["api.example.com"],
        "unverified": [],
        "unresolved": ["gone.example.com"],
        "unavailable": ["slow.example.com"],
        "rejected": [{"host": "*.example.com", "reason": "wildcard certificate entry"}],
        "sources": {"certificate transparency": 2},
        "special_candidates": [],
    }
    return {
        "job_id": "SCAN-corrections",
        "domain": "example.com",
        "status": "COMPLETED",
        "timestamp": "2026-12-16T10:00:00+00:00",
        "finished_at": "2026-12-16T10:01:00+00:00",
        "discovery": result,
    }


def _visible(value):
    return design.unstyle(str(value))


def _callbacks(markup):
    return [button.callback_data for row in markup.inline_keyboard for button in row]


# --- Discovery rules -------------------------------------------------------

def test_com_priority_and_wispmanc_and_co_ke_rules():
    assert [i["host"] for i in sd.priority_candidates("wattex.com")] == [
        "wattex.ispledger.com",
    ]
    assert "www.wattex.com" not in sd.candidate_hostnames("wattex.com")
    assert sd.isp_ledger_candidate("proxybackup.com") is None
    assert "proxybackup.ispledger.com" not in sd.candidate_hostnames(
        "proxybackup.com", related_domains=["ispledger.com"],
    )
    assert sd.isp_ledger_candidate("proxybackup.com") != "proxybackup.ispledger.com"

    co_ke = sd.candidate_hostnames("skytrix.co.ke")
    assert {"www.skytrix.co.ke", "login.skytrix.co.ke", "captive.skytrix.co.ke"} <= set(co_ke)
    assert [i["host"] for i in sd.priority_candidates("skytrix.co.ke")] == [
        "www.skytrix.co.ke", "login.skytrix.co.ke", "captive.skytrix.co.ke",
    ]

    spot = sd.priority_candidates("knet.spot")
    assert [i["host"] for i in spot] == [
        "knet.wispman.net", "knet.wispman.africa", "knet.wispman.co.ke",
    ]
    assert all(not i["special"] and i["kind"] == "spot_provider" for i in spot)


@pytest.mark.asyncio
async def test_discovery_sources_run_concurrently(monkeypatch):
    async def slow_crt(domain):
        await asyncio.sleep(0.15)
        return set()

    def slow_dns(domain, wordlist=None):
        time.sleep(0.15)
        return set()

    def slow_wildcard(domain):
        time.sleep(0.15)
        return []

    monkeypatch.setattr(sd, "crtsh_subdomains", slow_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", slow_dns)
    monkeypatch.setattr(sd, "wildcard_addresses", slow_wildcard)
    monkeypatch.setattr(sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "nxdomain"))
    started = time.monotonic()
    await sd.discover_subdomains(
        "example.co.ke", labels=[], include_related=False, probe=None,
    )
    elapsed = time.monotonic() - started
    # Sequential sources would take at least 0.45s just to sleep.
    assert elapsed < 0.42


# --- Categories, layout and download menus ---------------------------------

def test_four_categories_and_unverified_view():
    payload = _payload()
    counts = discovery_view._counts(payload)
    assert counts["verified"] == 2
    assert counts["priority"] == 1
    assert counts["unverified"] == 2
    assert counts["rejected"] == 1
    unverified_hosts = {item["host"] for _n, item in
                        discovery_view.category_rows(payload, discovery_view.UNVERIFIED)}
    assert unverified_hosts == {"limited.example.com", "slow.example.com"}
    text = _visible(discovery_view.category_text(payload, discovery_view.UNVERIFIED))
    assert "UNVERIFIED SUBDOMAINS" in text
    assert "limited.example.com" in text
    assert "slow.example.com" in text
    dashboard = _visible(discovery_view.dashboard(payload))
    assert "UNVERIFIED" in dashboard.upper()


def test_hostname_columns_and_no_truncation():
    from bot.handlers import discover_ops
    assert discover_ops.host_columns(["a.io"]) == 2
    assert discover_ops.host_columns(["www.example.com"]) == 2
    assert discover_ops.host_columns(["a-very-long-hostname-that-must-stay-readable.example.com"]) == 1
    long_host = "a-very-long-hostname-that-must-stay-readable.example.com"
    payload = _payload()
    payload["discovery"]["candidates"] = [_candidate(long_host)]
    markup = discover_ops._category_menu(payload, discovery_view.VERIFIED, 1)
    labels = [button.text for row in markup.inline_keyboard for button in row]
    assert any(long_host in label for label in labels)


def test_discovery_dashboard_uses_one_download_menu():
    from bot.handlers import discover_ops
    payload = _payload()
    calls = _callbacks(discover_ops._dashboard_menu(payload))
    assert "dscan:SCAN-corrections:download" in calls
    assert "dscan:SCAN-corrections:cat:unverified:1" in calls
    assert not any(value.startswith("dscan:SCAN-corrections:export:") for value in calls)
    cat_calls = _callbacks(discover_ops._category_menu(payload, discovery_view.VERIFIED, 1))
    assert "dscan:SCAN-corrections:catdl:verified:1" in cat_calls
    detail = discover_ops._detail_menu(payload, 1, "verified", 1)
    detail_calls = _callbacks(detail)
    assert "dscan:SCAN-corrections:inspectdl:1:verified:1" in detail_calls
    assert not any(":inspectexport:" in value for value in detail_calls)


def test_complete_host_report_contains_all_evidence():
    payload = _payload()
    payload["discovery"]["candidates"][0].update({
        "hosting": "Example Hosting", "asn": "AS64500", "country": "KE",
        "server_tech": "nginx", "cert_subject": "CN=www.example.com",
        "cert_issuer": "Example CA", "cert_expiry": "2027-01-01",
        "whois": "registered 2020-01-01", "registrar": "Example Registrar",
        "dns": {"A": ["203.0.113.10"], "MX": ["mail.example.com"]},
    })
    number = next(
        n for n, item in discovery_view.numbered_candidates(payload)
        if item.get("host") == "www.example.com"
    )
    text = _visible(discovery_view.candidate_full_report(payload, number))
    for expected in (
        "HOST IDENTITY", "IP AND DNS", "IPV4 ADDRESSES", "203.0.113.10",
        "IPV6 ADDRESSES", "2001:db8::5", "HTTP AND HTTPS", "200 OK",
        "REDIRECT COUNT", "301", "HOSTING AND INFRASTRUCTURE", "Example Hosting",
        "AS64500", "TLS AND WEBSOCKET", "Example CA",
        "REGISTRATION AND DISCOVERY EVIDENCE", "Example Registrar",
        "FINAL CLASSIFICATION",
    ):
        assert expected in text, expected


@pytest.mark.asyncio
async def test_category_download_contains_every_verified_host(monkeypatch):
    from bot.handlers import discover_ops
    from reports.xlsx_report import discovery_xlsx
    from bot.scan_cache import get_scan, load_scan
    payload = _payload()
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}
    sent = []

    class Msg:
        async def reply_document(self, document=None, filename=None, **kwargs):
            sent.append((document, filename))

    class Q:
        from_user = type("U", (), {"id": 1001})()
        message = Msg()

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    async def fake_load(job_id):
        return cached
    monkeypatch.setattr("bot.scan_cache.load_scan", fake_load)
    await discover_ops.handle_discovery_callback(
        Q(), None, 1001, "dscan:SCAN-corrections:catexport:verified:xlsx",
    )
    assert sent
    doc, filename = sent[-1]
    assert filename.endswith(".xlsx")
    archive = zipfile.ZipFile(io.BytesIO(doc))
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    for name in ("Overview", "Verified Hosts", "Priority Hosts",
                 "Unverified Hosts", "Rejected Hosts", "Metadata"):
        assert name in workbook
    verified_xml = archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
    assert "www.example.com" in verified_xml
    assert "api.example.com" in verified_xml
    # Rejected and unverified hosts are not part of the verified download.
    assert "gone.example.com" not in verified_xml
    rejected_xml = archive.read("xl/worksheets/sheet5.xml").decode("utf-8")
    assert "gone.example.com" not in rejected_xml
    full = zipfile.ZipFile(io.BytesIO(discovery_xlsx(payload)))
    full_rejected = full.read("xl/worksheets/sheet5.xml").decode("utf-8")
    assert "gone.example.com" in full_rejected
    assert "*.example.com" in full_rejected


# --- Excel / CSV / admin export standards ----------------------------------

def test_discovery_xlsx_columns_and_csv_status_column():
    from reports.xlsx_report import discovery_xlsx
    from reports.csv_report import discovery_csv, DISCOVERY_HEADERS
    payload = _payload()
    data = discovery_xlsx(payload)
    archive = zipfile.ZipFile(io.BytesIO(data))
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    assert "<sheet " in workbook
    all_xml = "\n".join(
        archive.read(name).decode("utf-8", "ignore")
        for name in archive.namelist() if name.startswith("xl/worksheets/")
    )
    assert "<autoFilter " in all_xml
    assert "state=\"frozen\"" in all_xml
    assert ">Host<" in all_xml
    assert "Discovered hostname" not in all_xml
    assert ">Status<" in all_xml and ">Reason<" in all_xml
    assert "DEIZZEN HOSTINTEL" in archive.read("xl/worksheets/sheet6.xml").decode("utf-8")
    assert "DEIZZEN HOSTINTEL" not in archive.read("xl/worksheets/sheet2.xml").decode("utf-8")
    csv_text = discovery_csv(payload).decode("utf-8-sig")
    header_line = csv_text.splitlines()[0] if csv_text else ""
    # CSV is one table with real headers and a report information section.
    assert "DEIZZEN HOSTINTEL" in csv_text
    assert "POWERED BY DEIZZEN 001" in csv_text
    assert any("Status" in header for header in DISCOVERY_HEADERS)
    assert not any("Discovered hostname" in header for header in DISCOVERY_HEADERS)
    assert "No." in DISCOVERY_HEADERS
    assert "Host" in DISCOVERY_HEADERS
    assert header_line.startswith("Section,")
    assert "No." in header_line and "Status" in header_line
    assert "Host" in header_line


@pytest.mark.asyncio
async def test_admin_exports_are_csv_and_xlsx_only_and_hide_secrets():
    from reports.admin_export import (
        ADMIN_FORMATS, build_admin_export, collect_admin_data,
    )
    from database.db import get_db
    db = await get_db()
    await db.insert("system_settings", {
        "key": "api_key", "value": "super-secret-value",
        "updated_at": "2026-12-16T00:00:00+00:00",
    })
    assert ADMIN_FORMATS == ("xlsx", "csv")
    for fmt in ("pdf", "txt"):
        with pytest.raises(ValueError):
            await build_admin_export("users", "all", fmt)
    doc, filename = await build_admin_export("users", "all", "xlsx")
    assert filename == "admin-users-all.xlsx"
    archive = zipfile.ZipFile(io.BytesIO(doc))
    workbook = archive.read("xl/workbook.xml").decode("utf-8")
    assert "Overview" in workbook and "Metadata" in workbook
    data, csv_name = await build_admin_export("users", "all", "csv")
    assert csv_name.endswith(".csv") and data.startswith(b"\xef\xbb\xbf")
    # No secret values are exported by any admin section.
    sheets = await collect_admin_data("system", "providers")
    for _title, _headers, rows in sheets:
        assert "api_key" not in _headers
        for row in rows:
            assert "super-secret-value" not in str(row)


@pytest.mark.asyncio
async def test_admin_export_route_rejects_pdf_and_checks_permission():
    from bot.handlers.admin_router import route_admin

    class Q:
        def __init__(self, uid):
            self.from_user = type("U", (), {"id": uid})()
            q = self
            self.message = type("M", (), {
                "reply_document": q._doc, "edit_text": q._edit,
                "reply_text": q._edit,
            })()
            self.docs = []
            self.edits = []

        async def answer(self, *args, **kwargs):
            return True

        async def edit_message_text(self, text=None, **kwargs):
            self.edits.append(text)
            return self.message

        async def edit_message_reply_markup(self, **kwargs):
            return self.message

        async def _doc(self, document=None, filename=None, **kwargs):
            self.docs.append(filename)

        async def _edit(self, text=None, **kwargs):
            self.edits.append(text)
            return self.message

    q = Q(1001)
    handled = await route_admin(q, None, 1001, "admin:export:users:all:pdf")
    assert handled is True
    assert not q.docs
    assert any("CSV" in str(text) or "Unsupported" in str(text) for text in q.edits)


# --- Emoji and host report restore checks ----------------------------------

def test_new_ui_labels_use_central_emoji_registry():
    from bot.ui.emoji import DEFAULT_MAPPINGS, get
    for key in ("reports.download", "discovery.verified", "discovery.priority",
                "discovery.unverified", "discovery.rejected", "admin.export"):
        assert key in DEFAULT_MAPPINGS
        assert get(key)
    label = get("reports.download") + " Download"
    assert not label[0].isalnum()


@pytest.mark.asyncio
async def test_com_special_candidate_is_verified_and_shown_as_priority(monkeypatch):
    async def fake_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup",
        lambda host, types=("A", "AAAA"): (
            ([], "nxdomain") if host.startswith("deizzen-wildcard-")
            else (["203.0.113.20"], None)
        ),
    )

    async def probe(host):
        return {
            "ok": True, "responded": True, "scheme": "https", "status": 200,
            "final_url": "https://" + host + "/", "attempts": [
                {"scheme": "https", "status": 200, "url": "https://" + host,
                 "error": None},
            ],
        }

    result = await sd.discover_subdomains(
        "wattex.com", labels=[], include_related=False,
    )
    result = await sd.probe_candidates(result, probe)
    special = result["special_candidate_records"][0]
    assert special["host"] == "wattex.ispledger.com"
    assert special["status"] == sd.LIVE
    assert special["priority"] is True
    payload = {"job_id": "SCAN-com", "discovery": result}
    assert discovery_view._counts(payload)["priority"] >= 1
    hosts = [item["host"] for _n, item in discovery_view.category_rows(
        payload, discovery_view.PRIORITY,
    )]
    assert "wattex.ispledger.com" in hosts


@pytest.mark.asyncio
async def test_probe_candidates_has_no_default_twenty_host_limit(monkeypatch):
    async def fake_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup",
        lambda host, types=("A", "AAAA"): (
            ([], "nxdomain") if host.startswith("deizzen-wildcard-")
            else (["203.0.113.30"], None)
        ),
    )
    labels = ["label%d" % i for i in range(25)]
    result = await sd.discover_subdomains(
        "example.co.ke", labels=labels, include_related=False,
    )
    probed = []

    async def probe(host):
        probed.append(host)
        return {"ok": True, "responded": True, "status": 200,
                "scheme": "https", "final_url": "https://" + host + "/",
                "attempts": [{"scheme": "https", "status": 200,
                              "url": "https://" + host, "error": None}]}

    result = await sd.probe_candidates(result, probe)
    assert len(probed) >= 25
    assert result["counts"]["verified"] >= 25


@pytest.mark.asyncio
async def test_wildcard_host_with_distinct_path_or_title_is_verified(monkeypatch):
    async def fake_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.40"], None),
    )

    async def probe(host):
        real = host == "login.wild.test"
        return {
            "ok": True, "responded": True, "status": 200, "scheme": "https",
            "final_url": "https://" + host + ("/htl" if real else "/"),
            "title": "Login Portal" if real else "Default Parked Page",
            "content_type": "text/html", "server": "nginx",
            "attempts": [{"scheme": "https", "status": 200,
                          "url": "https://" + host, "error": None}],
        }

    result = await sd.discover_subdomains(
        "wild.test", labels=["login"], include_related=False, probe=probe,
    )
    by_host = {item["host"]: item for item in result["candidates"]}
    assert by_host["login.wild.test"]["status"] == sd.LIVE
    assert by_host["login.wild.test"]["wildcard_distinct"] is True


def test_download_files_are_plain_and_pdf_keeps_emojis():
    from reports.branding import append_branding
    from reports.csv_report import host_scan_csv
    from reports.pdf_report import host_scan_pdf
    from reports.xlsx_report import host_scan_xlsx
    scan = {
        "host": "example.com", "target": "example.com", "status": "SUCCESS",
        "timestamp": "2026-12-17T10:00:00Z", "dns": {}, "http": {}, "errors": [],
    }
    assert "🌐" not in host_scan_csv(scan).decode("utf-8-sig")
    assert "✅" not in append_branding("📡 body ✅", report_type="Test")
    pdf = host_scan_pdf(scan)
    assert b"NotoEmoji" in pdf
    assert b"%PDF" in pdf[:8]
    workbook = host_scan_xlsx(scan)
    assert b"NotoEmoji" not in workbook


def test_host_report_shows_ipv4_ipv6_and_explicit_200_ok():
    from bot.ui.host_report import overview_text
    scan = {
        "host": "example.com", "status": "SUCCESS",
        "dns": {"A": {"values": ["203.0.113.5"]},
                "AAAA": {"values": ["2001:db8::5"]}},
        "http": {"http_status": 200, "https_status": 200,
                 "final_url": "https://example.com/", "errors": []},
        "ip_intel": {}, "coverage": {}, "errors": [],
    }
    text = _visible(overview_text(scan))
    assert "203.0.113.5" in text
    assert "2001:db8::5" in text
    assert "200 OK" in text
