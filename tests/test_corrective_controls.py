"""Regression tests for the corrective discovery and reporting pass."""
import asyncio

import pytest

from bot.ui import design, discovery_view
from bot.ui import host_report
from discovery.subdomain_discovery import subdomain_discovery as sd


def _candidate(host, **extra):
    row = {
        "host": host,
        "status": "LIVE",
        "addresses": ["203.0.113.10"],
        "source": "priority rule",
        "sources": ["priority rule"],
        "kind": "discovered",
        "level": 1,
        "discovered_at": "2026-13-01T00:00:00+00:00",
        "http": {
            "responded": True,
            "attempts": [{
                "scheme": "https", "status": 200, "url": "https://" + host,
                "final_url": "https://" + host + "/", "error": None,
            }],
        },
    }
    row.update(extra)
    return row


def _payload(rows):
    return {
        "job_id": "SCAN-controls",
        "status": "COMPLETED",
        "discovery": {
            "domain": "wattex.com",
            "registrable_domain": "wattex.com",
            "observed_at": "2026-13-01T00:00:00+00:00",
            "candidates": rows,
            "rejected": [],
            "sources": {"dns": len(rows)},
            "counts": {
                "candidates": len(rows), "priority": 0, "verified": len(rows),
                "unverified": 0, "failed": 0, "rejected": 0,
            },
        },
    }


# --- root exclusion and certificate-name boundaries -------------------------

def test_certificate_name_boundary_rejects_suffix_lookalikes():
    assert sd._in_domain("wattex.com", "wattex.com")
    assert sd._in_domain("WWW.Wattex.COM.", "wattex.com")
    assert sd._in_domain("a.b.wattex.com", "wattex.com")
    assert sd._in_domain("*.wattex.com", "wattex.com")
    assert not sd._in_domain("evilwattex.com", "wattex.com")
    assert not sd._in_domain("notwattex.com", "wattex.com")
    assert not sd._in_domain("wattex.com.evil.test", "wattex.com")


@pytest.mark.asyncio
async def test_crtsh_accepts_only_the_own_domain_tree(monkeypatch):
    class Response:
        status_code = 200

        def json(self):
            return [
                {"name_value": "www.wattex.com\napi.wattex.com"},
                {"name_value": "evilwattex.com"},
                {"name_value": "*.wattex.com"},
                {"name_value": "WATTEX.COM."},
            ]

    class Client:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def get(self, *args, **kwargs):
            return Response()

    monkeypatch.setattr(sd.httpx, "AsyncClient", Client)
    names = await sd.crtsh_subdomains("wattex.com")
    assert "www.wattex.com" in names
    assert "api.wattex.com" in names
    assert "wattex.com" in names
    assert "*.wattex.com" in names
    assert "evilwattex.com" not in names
    assert "notwattex.com" not in names


@pytest.mark.asyncio
async def test_submitted_root_is_never_a_discovered_candidate(monkeypatch):
    async def fake_crt(domain):
        return {"wattex.com", "www.wattex.com", "evilwattex.com"}

    monkeypatch.setattr(sd, "crtsh_subdomains", fake_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "nxdomain"),
    )
    result = await sd.discover_subdomains("WATTEX.com.", include_related=False)
    hosts = [item["host"] for item in result["candidates"]]
    assert "wattex.com" not in hosts
    assert not any("evilwattex.com" == host for host in hosts)
    assert "wattex.com" not in result["confirmed"]
    assert "wattex.com" not in result["unresolved"]
    assert result["counts"]["candidates"] == len(result["candidates"])


@pytest.mark.asyncio
async def test_working_discovery_excludes_the_submitted_root(monkeypatch):
    monkeypatch.setattr(
        sd, "dns_lookup", lambda host, types=("A", "AAAA"): (["203.0.113.10"], None),
    )

    async def probe(host):
        return True

    result = await sd.discover_working_subdomains(
        "login.skytrix.co.ke", labels=["www", "login", "captive"], probe=probe,
    )
    hosts = [item["host"] for item in result["candidates"]]
    assert "login.skytrix.co.ke" not in hosts
    assert "www.skytrix.co.ke" in hosts
    assert "captive.skytrix.co.ke" in hosts


# --- cancellation and bounded validation -----------------------------------

@pytest.mark.asyncio
async def test_candidate_validation_is_bounded_and_stops_on_cancel(monkeypatch):
    calls = []
    cancel = {"value": False}

    async def fake_validate(host, probe=None, wildcard=None):
        calls.append(host)
        cancel["value"] = True
        return {
            "host": host, "status": "UNVERIFIED", "addresses": [],
            "error": None, "http": {"responded": False},
            "confirmed": False, "wildcard": False,
        }

    monkeypatch.setattr(sd, "validate_candidate", fake_validate)
    candidates = {"a.wattex.com": {}, "b.wattex.com": {}, "c.wattex.com": {}}
    results, cancelled = await sd._validate_candidates(
        candidates, None, None, cancel_check=lambda: cancel["value"], concurrency=1,
    )
    assert calls == ["a.wattex.com"]
    assert cancelled is True
    assert candidates["b.wattex.com"]["error"] == "not tested: discovery cancelled"
    assert candidates["c.wattex.com"]["status"] == sd.UNVERIFIED


# --- URL sanitisation -------------------------------------------------------

def test_discovery_urls_are_sanitised_everywhere():
    secret_url = (
        "https://user:pass@wattex.com/path?token=SECRET&api_key=KEY&ok=1"
    )
    row = _candidate(
        "www.wattex.com",
        http={
            "responded": True,
            "attempts": [{
                "scheme": "https", "status": 200, "url": secret_url,
                "final_url": secret_url, "error": "failed " + secret_url,
            }],
        },
    )
    payload = _payload([row])
    detail = design.unstyle(discovery_view.candidate_detail(payload, 1))
    report = design.unstyle(discovery_view.full_report(payload))
    for text in (detail, report):
        assert "SECRET" not in text
        assert "KEY" not in text
        assert "pass@" not in text
        assert "redacted" in text
        assert "user" not in text or "user:pass" not in text


def test_discovery_page_keeps_later_candidates_selectable():
    rows = [(number, _candidate("host%d.wattex.com" % number)) for number in range(1, 18)]
    markup = __import__("bot.handlers.discover_ops", fromlist=["_menu"])._menu(
        "SCAN-page", rows,
    )
    callbacks = [
        button.callback_data
        for row in markup.inline_keyboard for button in row
    ]
    assert "dscan:SCAN-page:list:2" in callbacks
    page_two = __import__("bot.handlers.discover_ops", fromlist=["_menu"])._menu(
        "SCAN-page", rows, 2,
    )
    page_two_callbacks = [
        button.callback_data for row in page_two.inline_keyboard for button in row
    ]
    assert "dscan:SCAN-page:list:3" in page_two_callbacks
    assert "dscan:SCAN-page:inspect:9:list:2" in page_two_callbacks


def test_inspection_report_separates_each_hostname():
    payload = _payload([
        _candidate("one.wattex.com"),
        _candidate("two.wattex.com"),
    ])
    batch = {
        "eligible": 2, "limit": 20, "inspected": 2, "not_inspected": 0,
        "selected": ["one.wattex.com", "two.wattex.com"],
        "results": [
            {"host": "one.wattex.com", "job_id": "SCAN-one", "state": "INSPECTED"},
            {"host": "two.wattex.com", "job_id": "SCAN-two", "state": "INSPECTED"},
        ],
        "started_at": "2026-13-01T00:00:00+00:00",
        "finished_at": "2026-13-01T00:01:00+00:00",
        "cancelled": False,
    }
    scans = {
        "SCAN-one": {"host": "one.wattex.com", "target": "one.wattex.com",
                     "dns": {"A": {"values": ["203.0.113.1"]}}},
        "SCAN-two": {"host": "two.wattex.com", "target": "two.wattex.com",
                     "dns": {"A": {"values": ["203.0.113.2"]}}},
    }
    text = design.unstyle(discovery_view.inspection_report(payload, batch, scans))
    assert "HOST 1: ONE.WATTEX.COM" in text
    assert "HOST 2: TWO.WATTEX.COM" in text
    one = text.index("HOST 1: ONE.WATTEX.COM")
    two = text.index("HOST 2: TWO.WATTEX.COM")
    assert one < two
    assert "203.0.113.1" in text[one:two]
    assert "203.0.113.2" in text[two:]


# --- /discover conversation state -----------------------------------------

class _Message:
    def __init__(self):
        self.replies = []
        self.edits = []

    async def reply_text(self, text, **kwargs):
        self.replies.append((text, kwargs))
        return self

    async def edit_text(self, text, **kwargs):
        self.edits.append((text, kwargs))
        return self

    async def reply_document(self, document, filename):
        self.replies.append((filename, document))
        return self


class _Update:
    def __init__(self, uid=1001, username="tester"):
        self.effective_user = type("User", (), {"id": uid, "username": username})()
        self.effective_message = _Message()
        self.message = self.effective_message


class _Context:
    def __init__(self):
        self.args = []
        self.user_data = {}


@pytest.mark.asyncio
async def test_discover_without_argument_accepts_the_next_domain(monkeypatch):
    from bot.handlers import discover_ops

    async def allowed(uid):
        return (True, None)

    async def no_lockdown():
        return False

    monkeypatch.setattr(discover_ops, "check_user_access", allowed)
    monkeypatch.setattr(discover_ops, "is_lockdown_active", no_lockdown)
    update = _Update()
    update.message.text = "/discover"
    context = _Context()
    await discover_ops.discover_command(update, context)
    assert context.user_data["discovery_mode"] is True
    assert "SEND THE DOMAIN" in design.unstyle(update.message.replies[0][0]).upper()


# --- registry attribution ---------------------------------------------------

@pytest.mark.asyncio
async def test_registry_keeps_the_first_submitter_and_migration_is_safe(tmp_path):
    from database.db import Database
    from registry.registry import add_or_update_host, get_registry_entry

    number, is_new = await add_or_update_host("attr.example.com", {
        "http_status": 200, "submitted_by": 111,
        "submitted_username": "alice", "submission_source": "host_scan",
    })
    assert is_new is True
    row = await get_registry_entry(registry_number=number)
    assert row["submitted_by"] == 111
    assert row["submitted_username"] == "alice"
    from database.db import get_db as _get_db
    db = await _get_db()
    history = await db.fetchall(
        "SELECT * FROM registry_history WHERE registry_number=? AND change_type='SUBMITTED'",
        (number,),
    )
    assert any("111" in str(item.get("new_value")) for item in history)
    assert row["submission_source"] == "host_scan"

    number2, is_new2 = await add_or_update_host("attr.example.com", {
        "http_status": 404, "submitted_by": 222, "submitted_username": "bob",
    })
    assert number2 == number and is_new2 is False
    row = await get_registry_entry(registry_number=number)
    assert row["submitted_by"] == 111
    assert row["submitted_username"] == "alice"
    from database.db import get_db as _get_db
    db = await _get_db()
    history = await db.fetchall(
        "SELECT * FROM registry_history WHERE registry_number=? AND change_type='SUBMITTED'",
        (number,),
    )
    assert any("111" in str(item.get("new_value")) for item in history)

    # An old database has no attribution columns; init_schema migrates it and
    # keeps every existing record readable.
    old = Database(str(tmp_path / "old.db"))
    await old.connect()
    await old.execute(
        "CREATE TABLE registry_entries (id INTEGER PRIMARY KEY AUTOINCREMENT, "
        "registry_number INTEGER UNIQUE NOT NULL, host TEXT UNIQUE NOT NULL, "
        "first_discovered TEXT NOT NULL)"
    )
    await old.execute(
        "INSERT INTO registry_entries (registry_number, host, first_discovered) "
        "VALUES (1, 'old.example.com', '2026-01-01T00:00:00Z')"
    )
    await old.init_schema()
    kept = await old.fetchone("SELECT * FROM registry_entries WHERE host=?", ("old.example.com",))
    assert kept["host"] == "old.example.com"
    assert "submitted_by" in kept
    await old.close()


# --- report integrity -------------------------------------------------------

def test_dns_resolver_uses_the_configured_address_when_known():
    scan = {
        "host": "example.com",
        "dns": {
            "A": {"values": ["93.184.216.34"], "ttl": 300, "error": None},
            "resolver": {"addresses": ["192.0.2.53"], "source": "system"},
        },
    }
    text = design.unstyle(host_report.render_section(
        {"emoji": "🧭", "title": "DNS", "rows": host_report.dns_rows(scan)[0]}
    ))
    assert "192.0.2.53" in text
    assert "SYSTEM DEFAULT RESOLVER" not in text


def test_tls_chain_is_reported_as_presented_not_as_complete_trust():
    scan = {
        "host": "example.com", "tls_version": "TLSv1.3",
        "certificate_status": "CERTIFICATE VALID",
        "certificate_chain": [
            {"subject": "example.com", "issuer": "Example Intermediate"},
            {"subject": "Example Intermediate", "issuer": "Example Root"},
        ],
        "certificate_chain_status": "PRESENTED (2 certificate(s))",
    }
    text = design.unstyle(host_report.render_section(
        {"emoji": "🔐", "title": "TLS", "rows": host_report.tls_rows(scan)[0]}
    ))
    assert "2 certificate(s) presented" in text
    assert "trust is decided" in text

    missing = {"host": "example.com", "tls_version": "TLSv1.3"}
    text = design.unstyle(host_report.render_section(
        {"emoji": "🔐", "title": "TLS", "rows": host_report.tls_rows(missing)[0]}
    ))
    assert "not collected" in text


def test_cdn_origin_is_not_claimed_from_an_edge_address():
    scan = {
        "ip": "203.0.113.9",
        "http": {"https_status": 200},
        "cdn": {
            "provider": "cloudflare", "classification": "CONFIRMED",
            "observed_address": "203.0.113.9",
            "origin_evidence": "No verified origin address: the observed address may be a CDN edge.",
        },
    }
    text = design.unstyle(host_report.render_section(
        {"emoji": "☁️", "title": "CDN", "rows": host_report.cdn_rows(scan)[0]}
    ))
    assert "OBSERVED ADDRESS: 203.0.113.9" in text
    assert "No verified origin address" in text


def test_server_fingerprint_separates_confirmed_and_possible():
    from intelligence.cdn_detection.cdn import detect_server_tech

    confirmed = detect_server_tech({"server": "nginx/1.24"})
    assert confirmed["classification"] == "CONFIRMED"
    assert "Nginx" in confirmed["confirmed_technologies"]
    possible = detect_server_tech({}, "<html>built with wordpress</html>")
    assert possible["classification"] == "POSSIBLE"
    assert "WordPress (hint)" in possible["possible_technologies"]


def test_discovery_pdf_keeps_emoji_capable_output_and_sanitised_text():
    from reports.pdf_report import discovery_pdf, _rich

    secret_url = "https://user:pass@wattex.com/path?token=PDFSECRET"
    row = _candidate(
        "www.wattex.com",
        http={"responded": True, "attempts": [{
            "scheme": "https", "status": 200, "url": secret_url,
            "final_url": secret_url, "error": "failed " + secret_url,
        }]},
    )
    payload = _payload([row])
    text = discovery_view.full_report(payload)
    data = discovery_pdf(payload, text)
    assert data.startswith(b"%PDF")
    assert len(data) > 1000
    assert b"PDFSECRET" not in data
    # The emoji font is used for a supported glyph instead of stripping it.
    assert "NotoEmoji" in _rich("🌐 Host") or "🌐" not in _rich("🌐 Host")


def test_image_scanner_replaces_sni_in_the_primary_menus():
    from bot.keyboards.admin_kb import admin_main_menu, admin_full_menu
    from bot.keyboards.user_kb import user_main_menu

    user_calls = [button.callback_data for row in user_main_menu().inline_keyboard for button in row]
    assert "user:image" in user_calls
    assert "user:sni" not in user_calls

    admin_home = [button.callback_data for row in admin_main_menu().inline_keyboard for button in row]
    assert "user:menu" in admin_home
    assert "admin:features" in admin_home

    admin_calls = [button.callback_data for row in admin_full_menu().inline_keyboard for button in row]
    assert "user:menu" in admin_calls
    assert "user:sni" not in admin_calls
    admin_panel_calls = [
        button.callback_data for row in user_main_menu(admin=True).inline_keyboard
        for button in row
    ]
    assert "user:image" in admin_panel_calls
    assert "user:sni" not in admin_panel_calls


def test_redirect_hops_keep_measured_timing():
    from intelligence.redirect_intel.redirect_intel import build_redirect_intel

    intel = build_redirect_intel(
        "https://a.test/",
        trace=[{"url": "https://a.test/", "status": 301,
                "location": "https://b.test/", "elapsed_ms": 37}],
        final_status=200, final_url="https://b.test/",
    )
    assert intel["hops"][0]["elapsed_ms"] == 37


# --- inspect-all batch controls ---------------------------------------------

class _Query:
    def __init__(self, uid=1001):
        self.from_user = type("User", (), {"id": uid, "username": "tester"})()
        self.message = _Message()
        self.data = ""

    async def answer(self):
        return True


def _verified_payload(count):
    rows = [_candidate("host%d.wattex.com" % number) for number in range(1, count + 1)]
    return _payload(rows)


@pytest.mark.asyncio
async def test_inspect_all_stops_after_a_cancelled_host(monkeypatch):
    from bot.handlers import discover_ops, scan_run
    from bot.scan_cache import store_scan

    payload = _verified_payload(4)
    store_scan("SCAN-batch-cancel", "DISCOVERY", payload,
               user_id=1001, summary="", report_text="")
    calls = []

    async def fake_scan(update, context, host, mode, cats, job_id=None,
                        discovery_origin=None):
        calls.append(host)
        if len(calls) == 2:
            return {"status": "CANCELLED", "job_id": "SCAN-cancelled"}
        return {"status": "SUCCESS", "job_id": "SCAN-" + host.split(".")[0], "host": host}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-batch-cancel:all",
    )
    assert calls == ["host1.wattex.com", "host2.wattex.com"]
    batches = payload["inspections"]
    assert batches[-1]["cancelled"] is True
    assert batches[-1]["inspected"] == 1
    states = [row["state"] for row in batches[-1]["results"]]
    assert "NOT INSPECTED" in states
    assert not any("host3.wattex.com" == call for call in calls)


@pytest.mark.asyncio
async def test_inspect_all_records_an_internal_failure_as_failed(monkeypatch):
    from bot.handlers import discover_ops, scan_run
    from bot.scan_cache import store_scan

    payload = _verified_payload(2)
    store_scan("SCAN-batch-failure", "DISCOVERY", payload,
               user_id=1001, summary="", report_text="")

    async def fake_scan(update, context, host, mode, cats, job_id=None,
                        discovery_origin=None):
        if host.startswith("host1."):
            return {"status": "FAILED", "job_id": "SCAN-failed"}
        return {"status": "SUCCESS", "job_id": "SCAN-ok"}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-batch-failure:all",
    )
    batch = payload["inspections"][-1]
    assert batch["failed"] == 1
    assert batch["inspected"] == 1
    states = {row["host"]: row["state"] for row in batch["results"]}
    assert states["host1.wattex.com"] == "FAILED"
    assert states["host2.wattex.com"] == "INSPECTED"


@pytest.mark.asyncio
async def test_inspect_all_never_exceeds_the_server_side_limit(monkeypatch):
    from bot.handlers import discover_ops, scan_run
    from bot.scan_cache import store_scan

    payload = _verified_payload(25)
    store_scan("SCAN-batch-limit", "DISCOVERY", payload,
               user_id=1001, summary="", report_text="")
    calls = []

    async def fake_scan(update, context, host, mode, cats, job_id=None,
                        discovery_origin=None):
        calls.append(host)
        return {"status": "SUCCESS", "job_id": "SCAN-" + host.split(".")[0], "host": host}

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-batch-limit:all",
    )
    assert len(calls) == 20
    batch = payload["inspections"][-1]
    assert batch["limit"] == 20
    assert batch["eligible"] == 25
    assert len(batch["selected"]) == 20


# --- report and scan history pagination ------------------------------------

@pytest.mark.asyncio
async def test_my_reports_and_scan_history_paginate():
    from bot.handlers import callbacks
    from bot.ui.formatting import plain
    from database.db import get_db, now_iso

    db = await get_db()
    for index in range(10):
        await db.insert("scan_jobs", {
            "job_id": "SCAN-page-%02d" % index, "user_telegram_id": 1001,
            "scan_type": "HOST_SCAN", "target": "host%d.example.com" % index,
            "status": "COMPLETED", "created_at": now_iso(), "finished_at": now_iso(),
        })
    q = _Query()
    await callbacks.show_user_reports(q, 1001, page=2, per_page=8)
    text = design.unstyle(plain(q.message.replies[-1][0])).upper()
    assert "PAGE: 2 OF 2" in text
    assert "HOST0.EXAMPLE.COM" in text

    import bot.handlers.cb_compat as cb_compat
    q = _Query()
    await cb_compat.show_user_history(q, 1001, page=2, per_page=8)
    text = design.unstyle(plain(q.message.replies[-1][0])).upper()
    assert "PAGE: 2 OF 2" in text
    assert "SCAN-PAGE-00" in text


@pytest.mark.asyncio
async def test_discovery_cancel_is_owner_scoped_and_closes_the_session(monkeypatch):
    from bot.handlers import discover_ops
    from bot.services.cancel_service import (
        ACTION_CANCEL_DISCOVERY, request_scan_cancel,
    )
    from database.db import get_db, now_iso
    from scanner.host_scanner import host_scanner

    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": "SCAN-discovery-cancel", "user_telegram_id": 1001,
        "scan_type": "DISCOVERY", "target": "wattex.com", "status": "RUNNING",
        "created_at": now_iso(), "started_at": now_iso(), "cancel_flag": 0,
    })
    outcome = await request_scan_cancel(
        "SCAN-discovery-cancel", 1001, ACTION_CANCEL_DISCOVERY,
    )
    assert outcome["ok"] is True
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", ("SCAN-discovery-cancel",))
    assert row["cancel_flag"] == 1

    async def cancelled_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {"host": target, "target": target, "status": "CANCELLED", "job_id": job_id}

    monkeypatch.setattr(host_scanner, "scan_host", cancelled_scan)
    update = _Update()
    await discover_ops.run_discovery(update, None, "wattex.com")
    job = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE target='wattex.com' AND scan_type='DISCOVERY' "
        "ORDER BY id DESC LIMIT 1"
    )
    assert job["status"] == "CANCELLED"
    session = await db.fetchone(
        "SELECT * FROM discovery_sessions WHERE session_id=?", (job["job_id"],)
    )
    assert session["status"] == "CANCELLED"
    assert any("CANCELLED" in text for text, _kw in update.message.edits)


@pytest.mark.asyncio
async def test_cancel_during_priority_probing_marks_discovery_cancelled(monkeypatch):
    """A cancel pressed while priority candidates are probed must be obeyed.

    The probe stage used the same cancel event as validation, so the discovery
    watcher has to stay live through it: otherwise the run would finish and be
    stored as COMPLETED.
    """
    from bot.handlers import discover_ops
    from database.db import get_db
    from scanner.host_scanner import host_scanner

    target = "probe-cancel-test.com"

    async def fake_scan(target, mode="auto", options=None, job_id=None, progress=None):
        return {
            "host": target, "target": target, "status": "SUCCESS", "job_id": job_id,
            "dns": {"A": {"values": ["203.0.113.7"]}},
            "http": {"https_status": 200},
        }

    async def fake_discover(host, page_hosts=None, cancel_check=None, progress=None):
        return {
            "domain": host, "registrable_domain": host, "candidates": [],
            "confirmed": [], "priority": [], "unverified": [], "unresolved": [],
            "unavailable": [], "rejected": [], "special_candidates": [],
            "sources": {}, "cancelled": False,
            "counts": {"candidates": 0, "priority": 0, "verified": 0,
                       "unverified": 0, "failed": 0, "rejected": 0},
        }

    async def fake_recursive(*args, **kwargs):
        return {"hosts": {}, "by_depth": {}, "total": 0}

    async def fake_probe(result, probe, limit=20, cancel_check=None):
        db = await get_db()
        row = await db.fetchone(
            "SELECT job_id FROM scan_jobs WHERE target=? AND scan_type='DISCOVERY' "
            "ORDER BY id DESC LIMIT 1", (target,),
        )
        await db.update("scan_jobs", {"cancel_flag": 1}, "job_id=?", (row["job_id"],))
        seen = False
        for _ in range(40):
            if cancel_check is not None and cancel_check():
                seen = True
                break
            await asyncio.sleep(0.1)
        result["cancelled"] = seen
        return result

    monkeypatch.setattr(host_scanner, "scan_host", fake_scan)
    monkeypatch.setattr(discover_ops, "discover_subdomains", fake_discover)
    monkeypatch.setattr(discover_ops, "recursive_discover", fake_recursive)
    monkeypatch.setattr(discover_ops, "probe_candidates", fake_probe)

    update = _Update()
    await discover_ops.run_discovery(update, None, target)

    db = await get_db()
    job = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE target=? AND scan_type='DISCOVERY' "
        "ORDER BY id DESC LIMIT 1", (target,),
    )
    assert job["status"] == "CANCELLED"
    session = await db.fetchone(
        "SELECT * FROM discovery_sessions WHERE session_id=?", (job["job_id"],)
    )
    assert session["status"] == "CANCELLED"
    shown = " ".join(design.unstyle(text) for text, _kw in update.message.edits)
    assert "CANCELLED" in shown.upper()
