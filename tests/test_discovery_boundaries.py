"""Subdomain Discovery boundaries: classification, compact views and handoff."""
import pytest

from bot.handlers import discover_ops
from bot.ui import design, discovery_view
from bot.ui.host_report import discovery_overview_text
from discovery.subdomain_discovery import subdomain_discovery as sd


def _candidate(host, status="LIVE", **extra):
    row = {
        "host": host,
        "status": status,
        "addresses": ["203.0.113.10"] if status in ("LIVE", "UNVERIFIED") else [],
        "source": "candidate pattern",
        "sources": ["candidate pattern"],
        "kind": "discovered",
        "level": 1,
        "discovered_at": "2026-13-01T00:00:00+00:00",
        "http": {"responded": status == "LIVE", "attempts": []},
    }
    if status == "LIVE":
        row["http"]["attempts"] = [{
            "scheme": "https", "status": 200, "url": "https://" + host,
            "final_url": "https://" + host + "/", "error": None,
            "server": "nginx", "content_type": "text/html", "title": "Home",
        }]
    row.update(extra)
    return row


def _payload(candidates):
    return {
        "job_id": "SCAN-boundary",
        "domain": "wattex.com",
        "status": "COMPLETED",
        "discovery": {
            "domain": "wattex.com",
            "registrable_domain": "wattex.com",
            "candidates": candidates,
            "rejected": [],
            "sources": {},
        },
    }


def _lookup_all(host, types=("A", "AAAA")):
    return ["203.0.113.50"], None


class _Message:
    def __init__(self):
        self.sent = []

    async def reply_text(self, text, **kwargs):
        self.sent.append((text, kwargs))
        return self


class _Query:
    def __init__(self):
        self.from_user = type("User", (), {"id": 1001, "username": "tester"})()
        self.message = _Message()


@pytest.mark.asyncio
async def test_wildcard_default_is_not_verified_but_a_distinct_vhost_is(monkeypatch):
    async def no_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", no_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(sd, "dns_lookup", _lookup_all)

    async def wildcard_default(host):
        return {
            "ok": True, "responded": True, "scheme": "https", "status": 200,
            "server": "wildcard-default", "content_type": "text/html",
            "title": "Default site",
            "attempts": [{"scheme": "https", "status": 200,
                          "url": "https://" + host, "error": None}],
        }

    result = await sd.discover_subdomains(
        "wild.test", probe=wildcard_default, labels=["www"], include_related=False,
    )
    www = next(item for item in result["candidates"] if item["host"] == "www.wild.test")
    assert result["wildcard"] is True
    assert www["wildcard"] is True
    assert www["wildcard_distinct"] is False
    assert www["status"] == sd.UNVERIFIED
    assert www["priority"] is False

    async def distinct_vhost(host):
        if host.startswith("deizzen-wildcard-"):
            return {
                "ok": True, "responded": True, "scheme": "https", "status": 200,
                "server": "wildcard-default", "content_type": "text/html",
                "title": "Default site",
                "attempts": [{"scheme": "https", "status": 200,
                              "url": "https://" + host, "error": None}],
            }
        return {
            "ok": True, "responded": True, "scheme": "https", "status": 200,
            "server": "nginx", "content_type": "text/html", "title": "Wattex",
            "attempts": [{"scheme": "https", "status": 200,
                          "url": "https://" + host, "error": None}],
        }

    result = await sd.discover_subdomains(
        "wild.test", probe=distinct_vhost, labels=["www"], include_related=False,
    )
    www = next(item for item in result["candidates"] if item["host"] == "www.wild.test")
    assert www["wildcard"] is True
    assert www["wildcard_distinct"] is True
    assert www["status"] == sd.LIVE
    assert www["priority"] is True


@pytest.mark.asyncio
async def test_http_only_and_tls_failures_are_not_domain_inexistence(monkeypatch):
    async def no_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", no_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(sd, "dns_lookup", _lookup_all)

    async def http_only(host):
        if host.startswith("deizzen-wildcard-"):
            return {"ok": False, "responded": False, "attempts": []}
        return {
            "ok": True, "responded": True, "scheme": "http", "status": 200,
            "server": "nginx", "content_type": "text/html", "title": "Home",
            "attempts": [
                {"scheme": "https", "status": None, "url": "https://" + host,
                 "error": "connect_failed"},
                {"scheme": "http", "status": 200, "url": "http://" + host,
                 "final_url": "http://" + host + "/", "error": None},
            ],
        }

    result = await sd.discover_subdomains(
        "http.test", probe=http_only, labels=["www"], include_related=False,
    )
    www = next(item for item in result["candidates"] if item["host"] == "www.http.test")
    assert www["status"] == sd.LIVE
    assert www["priority"] is True


@pytest.mark.asyncio
async def test_dns_timeout_is_inconclusive_not_a_rejection(monkeypatch):
    async def no_crt(domain):
        return set()

    monkeypatch.setattr(sd, "crtsh_subdomains", no_crt)
    monkeypatch.setattr(sd, "dns_bruteforce_subdomains", lambda d, wordlist=None: set())
    monkeypatch.setattr(sd, "dns_lookup", lambda host, types=("A", "AAAA"): ([], "timeout"))

    result = await sd.discover_subdomains(
        "slow.test", labels=["www"], include_related=False,
    )
    www = next(item for item in result["candidates"] if item["host"] == "www.slow.test")
    assert www["status"] == sd.UNAVAILABLE
    assert discovery_view.candidate_category(www) == discovery_view.INCONCLUSIVE
    assert result["counts"]["failed"] == 0
    assert result["counts"]["inconclusive"] >= 1
    dashboard = design.unstyle(discovery_view.dashboard({
        "job_id": "SCAN-slow", "discovery": result,
    }))
    assert "REJECTED / NOT WORKING: 0" in dashboard
    assert "INCONCLUSIVE: " in dashboard


def test_start_message_has_generic_examples_and_no_command_instruction():
    rendered = design.unstyle(discover_ops.discovery_start_text())
    upper = rendered.upper()
    assert "SUBDOMAIN DISCOVERY" in upper
    assert "NO COMMAND IS NEEDED" not in upper
    assert "EXAMPLE.CO.KE" in upper
    assert "EXAMPLE.COM" in upper
    assert "LOGIN.SKYTRIX" not in upper
    assert "SEND THE DOMAIN" in upper


def test_compact_overview_has_only_discovery_context():
    scan = {
        "host": "wattex.com",
        "dns": {"A": {"values": ["203.0.113.10"]}},
        "reverse_dns": "host.wattex.com",
        "ip_intel": {"country": "KE", "isp": "Example ISP", "hosting": True},
        "server_tech": {"technologies": ["nginx"]},
        "http": {
            "https_status": 200, "http_status": 200,
            "server_header": "nginx", "errors": [],
            "cache_headers": {"cache-control": "public, max-age=60"},
        },
        "sni": "wattex.com",
        "cert_not_after": "2027-01-01T00:00:00+00:00",
        "certificate_status": "VALID",
    }
    text = design.unstyle(discovery_overview_text(scan))
    assert "SUBDOMAIN DISCOVERY OVERVIEW" in text
    assert "HOSTNAME: wattex.com" in text
    assert "IP ADDRESS: 203.0.113.10" in text
    assert "REVERSE DNS: host.wattex.com" in text
    assert "COUNTRY: KE" in text
    assert "SERVER / TECHNOLOGY: nginx" in text
    assert "HTTP STATUS:" in text
    assert "SNI: wattex.com" in text
    assert "CERTIFICATE EXPIRY:" in text
    # No Host Scanner report detail is repeated in the discovery overview.
    assert "HOST INTELLIGENCE REPORT" not in text
    assert "CACHE" not in text
    assert "DNSSEC" not in text
    assert "PORTS" not in text


@pytest.mark.asyncio
async def test_opening_a_candidate_does_not_start_the_host_scanner(monkeypatch):
    payload = _payload([_candidate("www.wattex.com")])
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}

    async def load_scan(job_id):
        return cached

    async def persist(*args, **kwargs):
        return None

    async def forbidden(*args, **kwargs):
        raise AssertionError("Host Scanner must not start on candidate selection")

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    monkeypatch.setattr(discover_ops, "_persist_discovery_payload", persist)
    monkeypatch.setattr(
        "bot.handlers.scan_run.run_single_scan", forbidden,
    )
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:inspect:1:verified:1",
    )
    text, kwargs = q.message.sent[-1]
    callbacks = [
        button.callback_data
        for row in kwargs["reply_markup"].inline_keyboard for button in row
    ]
    assert "SUBDOMAIN RESULT" in design.unstyle(text)
    assert "dscan:SCAN-boundary:scan:1" in callbacks
    assert "dscan:SCAN-boundary:cat:verified:1" in callbacks


def test_dashboard_keeps_three_primary_categories():
    payload = _payload([
        _candidate("www.wattex.com"),
        _candidate("api.wattex.com", status="UNRESOLVED"),
        _candidate("mail.wattex.com", status="UNVERIFIED"),
    ])
    markup = discover_ops._dashboard_menu(payload)
    callbacks = [
        button.callback_data
        for row in markup.inline_keyboard for button in row
    ]
    assert any(":cat:verified:" in value for value in callbacks)
    assert any(":cat:priority:" in value for value in callbacks)
    assert any(":cat:rejected:" in value for value in callbacks)
    assert any(":cat:inconclusive:" in value for value in callbacks)


@pytest.mark.asyncio
async def test_run_host_scanner_button_hands_off_the_selected_host(monkeypatch):
    payload = _payload([_candidate("www.wattex.com")])
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}
    calls = []

    async def load_scan(job_id):
        return cached

    async def fake_scan(update, context, target, mode, cats, job_id=None,
                        discovery_origin=None):
        calls.append((target, mode, list(cats), discovery_origin))
        return {"status": "SUCCESS", "job_id": "SCAN-host"}

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    monkeypatch.setattr("bot.handlers.scan_run.run_single_scan", fake_scan)
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:scan:1",
    )
    assert calls[0][0:3] == ("www.wattex.com", "custom", ["ports"])
    origin = calls[0][3]
    assert origin["discovery_ref"] == "SCAN-boundary"
    assert origin["host"] == "www.wattex.com"
    assert origin["back_callback"].startswith("dscan:SCAN-boundary:")
    assert len(q.message.sent) == 1
    assert "www.wattex.com" in design.unstyle(q.message.sent[0][0])
    assert payload["handoffs"] == [{
        "host": "www.wattex.com", "job_id": "SCAN-host",
        "discovery_ref": "SCAN-boundary",
        "at": payload["handoffs"][0]["at"],
    }]
    report = design.unstyle(discovery_view.full_report(payload))
    assert "HOST SCANNER HANDOFFS" in report
    assert "SCAN-host" in report


@pytest.mark.asyncio
async def test_failed_single_inspection_is_not_recorded_as_a_handoff(monkeypatch):
    payload = _payload([_candidate("www.wattex.com")])
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}

    async def load_scan(job_id):
        return cached

    async def failed_scan(*args, **kwargs):
        return {"status": "FAILED", "job_id": "SCAN-failed"}

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    monkeypatch.setattr("bot.handlers.scan_run.run_single_scan", failed_scan)
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:scan:1",
    )
    assert not payload.get("handoffs")


def test_redirected_candidate_reports_its_real_final_destination():
    item = _candidate("www.wattex.com", http={
        "responded": True,
        "attempts": [{
            "scheme": "https", "url": "https://www.wattex.com/",
            "status": 200,
            "final_url": "https://wattex.com/home?token=SECRET",
            "error": None, "server": "nginx",
        }],
    })
    detail = design.unstyle(discovery_view.candidate_detail(
        _payload([item]), 1,
    ))
    assert "HTTPS FINAL URL" in detail
    assert "https://wattex.com/home" in detail
    assert "SECRET" not in detail
    assert "redacted" in detail


@pytest.mark.asyncio
async def test_category_callback_opens_the_selected_list(monkeypatch):
    payload = _payload([
        _candidate("www.wattex.com"),
        _candidate("api.wattex.com", status="UNRESOLVED"),
    ])
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}

    async def load_scan(job_id):
        return cached

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:cat:rejected:1",
    )
    text, kwargs = q.message.sent[-1]
    assert "REJECTED / NOT WORKING" in design.unstyle(text)
    assert "api.wattex.com" in design.unstyle(text)
    callbacks = [
        button.callback_data
        for row in kwargs["reply_markup"].inline_keyboard for button in row
    ]
    # Rejected names are evidence, not selectable working hosts.
    assert not any(":inspect:2:rejected:1" in value for value in callbacks)
    assert not any(":scan:2" in value for value in callbacks)
    assert any(value.startswith("dscan:SCAN-boundary:menu") for value in callbacks)
    assert "user:menu" in callbacks


def test_candidate_actions_include_full_report_pdf_txt_and_two_navs():
    payload = _payload([
        _candidate("www.wattex.com", http={
            "responded": True,
            "attempts": [{
                "scheme": "https", "status": 200, "url": "https://www.wattex.com/",
                "final_url": "https://www.wattex.com/", "error": None,
                "server": "nginx", "content_type": "text/html", "title": "Wattex",
            }],
        }),
    ])
    markup = discover_ops._detail_menu(payload, 1, "verified", 1)
    labels = [button.text for row in markup.inline_keyboard for button in row]
    callbacks = [button.callback_data for row in markup.inline_keyboard for button in row]
    assert "🔍 Run Host Scan" in labels
    assert "📄 View Full Report" in labels
    assert "📕 PDF" in labels
    assert "📝 TXT" in labels
    assert "↩️ Back to Section" in labels
    assert "🏠 Back to Main Dashboard" in labels
    assert "dscan:SCAN-boundary:inspectfull:1" in callbacks
    assert "dscan:SCAN-boundary:inspectexport:1:pdf" in callbacks
    assert "dscan:SCAN-boundary:inspectexport:1:txt" in callbacks


@pytest.mark.asyncio
async def test_rejected_selection_cannot_launch_host_scanner(monkeypatch):
    payload = _payload([_candidate("old.wattex.com", status="UNRESOLVED")])
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}
    calls = []

    async def load_scan(job_id):
        return cached

    async def fake_scan(*args, **kwargs):
        calls.append((args, kwargs))
        return {"status": "SUCCESS", "job_id": "SCAN-should-not-run"}

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    monkeypatch.setattr("bot.handlers.scan_run.run_single_scan", fake_scan)
    q = _Query()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:scan:1:rejected:1",
    )
    assert calls == []
    text, kwargs = q.message.sent[-1]
    visible = design.unstyle(text)
    assert "REJECTED / NOT WORKING" in visible
    assert "old.wattex.com" in visible
    assert "cannot be opened as a working host or scanned" in visible
    callbacks = [
        button.callback_data
        for row in kwargs["reply_markup"].inline_keyboard for button in row
    ]
    assert not any(":scan:" in value for value in callbacks)
    assert any(value.startswith("dscan:SCAN-boundary:menu") for value in callbacks)
    assert "user:menu" in callbacks


def test_candidate_full_report_has_classification_and_http_attempts():
    payload = _payload([
        _candidate("www.wattex.com", http={
            "responded": True,
            "attempts": [{
                "scheme": "https", "status": 301,
                "url": "https://www.wattex.com/",
                "final_url": "https://wattex.com/home?token=SECRET",
                "error": None,
                "redirects": [{
                    "status": 301, "location": "https://wattex.com/home?token=SECRET",
                }],
            }],
        }),
    ])
    text = design.unstyle(discovery_view.candidate_full_report(payload, 1))
    assert "SUBDOMAIN FULL REPORT" in text
    assert "Qualified priority" in text
    assert "HTTP ATTEMPTS" in text
    assert "SECRET" not in text
    assert "redacted" in text


@pytest.mark.asyncio
async def test_menu_callbacks_replace_the_screen(monkeypatch):
    payload = _payload([_candidate("www.wattex.com")])
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}

    async def load_scan(job_id):
        return cached

    class EditQuery(_Query):
        def __init__(self):
            super().__init__()
            self.edits = []

        async def edit_message_text(self, text, **kwargs):
            self.edits.append((text, kwargs))

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    q = EditQuery()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:menu",
    )
    assert len(q.edits) == 1
    assert q.message.sent == []
    text, kwargs = q.edits[0]
    assert "SUBDOMAIN DISCOVERY" in design.unstyle(text)
    callbacks = [
        button.callback_data
        for row in kwargs["reply_markup"].inline_keyboard for button in row
    ]
    assert "user:menu" in callbacks


@pytest.mark.asyncio
async def test_candidate_full_report_and_txt_export_are_wired(monkeypatch):
    payload = _payload([_candidate("www.wattex.com")])
    cached = {"kind": "DISCOVERY", "user_id": 1001, "result": payload}

    async def load_scan(job_id):
        return cached

    class ExportMessage(_Message):
        def __init__(self):
            super().__init__()
            self.documents = []

        async def reply_document(self, document=None, filename=None, **kwargs):
            self.documents.append((document, filename))
            return self

    class ExportQuery(_Query):
        def __init__(self):
            super().__init__()
            self.message = ExportMessage()

    monkeypatch.setattr("bot.scan_cache.get_scan", lambda job_id: cached)
    monkeypatch.setattr("bot.scan_cache.load_scan", load_scan)
    q = ExportQuery()
    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:inspectfull:1",
    )
    text, kwargs = q.message.sent[-1]
    visible = design.unstyle(text)
    assert "SUBDOMAIN FULL REPORT" in visible
    assert "www.wattex.com" in visible
    callbacks = [
        button.callback_data
        for row in kwargs["reply_markup"].inline_keyboard for button in row
    ]
    assert "dscan:SCAN-boundary:inspectexport:1:pdf" in callbacks
    assert "dscan:SCAN-boundary:inspectexport:1:txt" in callbacks
    assert any(value.startswith("dscan:SCAN-boundary:inspect:1") for value in callbacks)
    assert "user:menu" in callbacks

    await discover_ops.handle_discovery_callback(
        q, None, 1001, "dscan:SCAN-boundary:inspectexport:1:txt",
    )
    assert q.message.documents
    document, filename = q.message.documents[-1]
    assert filename.endswith("-www.wattex.com.txt")
    assert document is not None


def test_scan_and_menu_keyboards_carry_the_two_navigation_options():
    from bot.keyboards.scan_nav_kb import scan_result_menu, section_nav
    from bot.keyboards.user_kb import back_to_user_menu

    labels = []
    for markup in (
        scan_result_menu("SCAN-nav", "HOST_SCAN"),
        section_nav("SCAN-nav", "dns"),
        back_to_user_menu(),
    ):
        labels.extend(
            button.text for row in markup.inline_keyboard for button in row
        )
    assert "↩️ Back to Section" in labels
    assert "🏠 Back to Main Dashboard" in labels
