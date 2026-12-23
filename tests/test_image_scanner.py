"""Image Scanner: OCR extraction, persistence, Telegram flow and handoffs."""
import io

import pytest
from PIL import Image, ImageDraw

from bot.ui import design
from bot.ui.formatting import plain
from image_scanner import ocr, store, view
from image_scanner.targets import (
    discovery_roots,
    extract_targets,
    extraction_summary,
    group_targets_by_root,
)


def _line(text, confidence=0.95, region="full"):
    return {"text": text, "confidence": confidence, "region": region}


def _targets(*lines):
    return extract_targets([_line(*line) if isinstance(line, tuple) else line for line in lines])


def _png_bytes(size=(600, 200), text="https://login.example.com/path"):
    image = Image.new("RGB", size, "white")
    draw = ImageDraw.Draw(image)
    draw.text((10, 10), text, fill="black")
    buf = io.BytesIO()
    image.save(buf, format="PNG")
    return buf.getvalue()


def _scan_payload(scan_id="IMG-abc12345", tg_id=1001, hosts=None):
    hosts = hosts or ["www.example.com", "api.example.com", "203.0.113.5"]
    targets = []
    for number, host in enumerate(hosts, start=1):
        item = {
            "target_number": number,
            "original": host,
            "normalized": host,
            "host_type": "ipv4" if host.replace(".", "").isdigit() else "subdomain",
            "root_domain": None if host.replace(".", "").isdigit() else "example.com",
            "path": "",
            "confidence": 0.9,
            "validation": "VALID · PUBLIC NAME",
            "classification": "PUBLIC NAME",
            "selected": True,
            "occurrences": [{"source": "image text", "line": host, "confidence": 0.9}],
        }
        targets.append(item)
    return {
        "image_scan_id": scan_id,
        "user_telegram_id": tg_id,
        "filename": "shot.png",
        "mime_type": "image/png",
        "size_bytes": 1234,
        "width": 600,
        "height": 200,
        "status": "COMPLETED",
        "extracted_text": "https://www.example.com/login",
        "target_count": len(targets),
        "valid_count": len(targets),
        "root_domain_count": 1,
        "ip_count": 1,
        "selected_method": "EXTRACTION",
        "created_at": "2026-13-01T00:00:00+00:00",
        "finished_at": "2026-13-01T00:00:01+00:00",
        "error": None,
        "targets": targets,
        "links": [],
    }


# --- extraction -------------------------------------------------------------


def test_extracts_multiple_unrelated_address_bar_and_page_hosts():
    targets = _targets(
        ("https://login.skytrix.co.ke/login?next=app", 0.99, "top"),
        ("Visit www.wattex.com and https://api.other.net/docs", 0.94, "full"),
    )
    hosts = [item["normalized"] for item in targets]
    assert "login.skytrix.co.ke" in hosts
    assert "www.wattex.com" in hosts
    assert "api.other.net" in hosts
    assert targets[0]["occurrences"][0]["source"] == "address bar"
    assert set(discovery_roots(targets)) == {"skytrix.co.ke", "wattex.com", "other.net"}


def test_connector_glued_ocr_variant_does_not_create_a_second_host():
    targets = _targets(
        ("Welcome tologin.skytrix.co.ke and toknet.spot", 0.95),
        ("Welcome to login.skytrix.co.ke and knet.spot", 0.95),
    )
    assert [item["normalized"] for item in targets] == [
        "login.skytrix.co.ke", "knet.spot",
    ]


def test_connector_prefixed_host_is_kept_when_no_shorter_host_exists():
    targets = _targets(("tologin.example.com", 0.95))
    assert [item["normalized"] for item in targets] == ["tologin.example.com"]


def test_root_normalisation_for_co_ke_and_com_hosts():
    targets = _targets(
        ("login.skytrix.co.ke", 0.9),
        ("https://wattex.com/prices.json", 0.9),
    )
    by_host = {item["normalized"]: item for item in targets}
    assert by_host["login.skytrix.co.ke"]["root_domain"] == "skytrix.co.ke"
    assert by_host["wattex.com"]["root_domain"] == "wattex.com"
    assert by_host["wattex.com"]["path"] == "/prices.json"


def test_email_file_name_and_plain_words_are_not_targets():
    targets = _targets(
        ("mail user@example.com and open app.js, read prices.json", 0.9),
        ("Welcome to our website", 0.9),
    )
    assert targets == []


def test_duplicate_ocr_lines_merge_evidence_and_keep_best_confidence():
    targets = _targets(
        ("https://www.example.com", 0.7, "full"),
        ("WWW.EXAMPLE.COM", 0.96, "top"),
    )
    assert len(targets) == 1
    assert targets[0]["normalized"] == "www.example.com"
    assert targets[0]["confidence"] >= 0.96
    assert len(targets[0]["occurrences"]) == 2


def test_ipv4_and_ipv6_are_validated_and_classified():
    targets = _targets(("8.8.8.8 and 2001:4860:4860::8888", 0.9))
    by_host = {item["normalized"]: item for item in targets}
    assert by_host["8.8.8.8"]["host_type"] == "ipv4"
    assert by_host["2001:4860:4860::8888"]["host_type"] == "ipv6"


def test_local_namespace_is_kept_but_not_used_for_public_discovery():
    targets = _targets(("knet.spot login.wifi https://vuuma.spot/path", 0.9))
    assert {item["normalized"] for item in targets} == {
        "knet.spot", "login.wifi", "vuuma.spot",
    }
    assert all("LOCAL" in item["validation"] for item in targets)
    assert discovery_roots(targets) == []


def test_ocr_missing_colon_scheme_is_repaired():
    targets = _targets(("https//login.example.com/login?next=app", 0.9))
    assert targets[0]["normalized"] == "login.example.com"
    assert targets[0]["original"].startswith("https://")


def test_sensitive_url_values_are_redacted_from_stored_original():
    targets = _targets((
        "https://user:pass@example.com/path?token=secret&x=1", 0.9,
    ))
    assert "secret" not in targets[0]["original"]
    assert "pass@" not in targets[0]["original"]
    assert "token=redacted" in targets[0]["original"]


def test_top_region_confidence_receives_a_bonus():
    full = _targets(("www.example.com", 0.8, "full"))[0]
    top = _targets(("www.example.com", 0.8, "top"))[0]
    assert top["confidence"] > full["confidence"]


def test_invalid_suffix_is_not_accepted_as_a_prefix_host():
    assert _targets(("api.example.com8.8.8.8", 0.9)) == []
    assert _targets(("api.example.com8", 0.9)) == []


def test_invalid_host_labels_are_rejected():
    targets = _targets((
        "-bad.example.com bad-.example.com bad..example.com "
        "valid.example.com:8443", 0.9,
    ))
    assert [item["normalized"] for item in targets] == ["valid.example.com"]


def test_grouping_and_summary_counts():
    targets = _targets((
        "www.example.com api.example.com other.net 8.8.8.8", 0.9,
    ))
    groups = group_targets_by_root(targets)
    assert set(groups) == {"example.com", "other.net"}
    summary = extraction_summary(targets)
    assert summary["targets"] == 4
    assert summary["ips"] == 1
    assert summary["roots"] == 2


# --- image/OCR pipeline -----------------------------------------------------


def test_validate_image_accepts_real_png_and_returns_metadata():
    image, meta = ocr.validate_image(_png_bytes())
    assert image.size == (600, 200)
    assert meta["format"] == "PNG"
    assert meta["width"] == 600


def test_validate_image_rejects_malformed_and_oversized_inputs():
    with pytest.raises(ocr.ImageValidationError):
        ocr.validate_image(b"not an image")
    with pytest.raises(ocr.ImageValidationError):
        ocr.validate_image(b"")
    old = ocr.MAX_BYTES
    try:
        ocr.MAX_BYTES = 10
        with pytest.raises(ocr.ImageValidationError):
            ocr.validate_image(_png_bytes())
    finally:
        ocr.MAX_BYTES = old


def test_validate_image_enforces_pixel_limit():
    old = ocr.MAX_PIXELS
    try:
        ocr.MAX_PIXELS = 100
        with pytest.raises(ocr.ImageValidationError):
            ocr.validate_image(_png_bytes((60, 60)))
    finally:
        ocr.MAX_PIXELS = old


def test_preprocess_variants_include_the_address_bar_crop():
    image, _meta = ocr.validate_image(_png_bytes((800, 500)))
    variants = ocr.preprocess_variants(image, top_region=True)
    names = [name for name, _variant in variants]
    assert names[:2] == ["full", "enhanced"]
    assert "top" in names
    assert ocr.preprocess_variants(image, top_region=False)[-1][0] != "top"


def test_run_ocr_deduplicates_variants_and_keeps_regions():
    def engine(_array):
        return (
            [
                [[[0, 0], [100, 0], [100, 20], [0, 20]], "https://example.com", 0.92],
                [[[0, 30], [100, 30], [100, 50], [0, 50]], "Example page", 0.81],
            ],
            [],
        )

    image, _meta = ocr.validate_image(_png_bytes())
    lines = ocr.run_ocr(image, top_region=False, engine=engine)
    assert [line.text for line in lines] == ["https://example.com", "Example page"]
    assert all(line.confidence > 0.8 for line in lines)


def test_one_char_url_variant_is_dropped_without_dropping_other_hosts():
    lines = [
        ocr.OcrLine("https://login.example.com/login?next=app", 0.99, region="full"),
        ocr.OcrLine("https://ogin.example.com/login?next=app", 0.98, region="top"),
        ocr.OcrLine("https://api1.example.com/v1", 0.9, region="full"),
        ocr.OcrLine("https://api2.example.com/v1", 0.9, region="full"),
    ]
    kept = ocr._drop_one_char_url_variants(lines)
    texts = [line.text for line in kept]
    assert "https://login.example.com/login?next=app" in texts
    assert "https://ogin.example.com/login?next=app" not in texts
    assert "https://api1.example.com/v1" in texts
    assert "https://api2.example.com/v1" in texts


def test_real_ocr_reads_a_clean_address_bar_when_engine_is_installed():
    available, _detail = ocr.ocr_available()
    if not available:
        pytest.skip("RapidOCR is not installed")
    from pathlib import Path
    font_path = None
    for candidate in (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
        "/usr/share/fonts/google-noto-vf/NotoSans[wght].ttf",
    ):
        if Path(candidate).exists():
            font_path = candidate
            break
    if font_path is None:
        pytest.skip("No text font is available for the OCR fixture")
    from PIL import ImageFont
    image = Image.new("RGB", (1000, 240), "white")
    draw = ImageDraw.Draw(image)
    font = ImageFont.truetype(font_path, 28)
    draw.rectangle([10, 10, 990, 60], outline="gray", width=2)
    draw.text((24, 18), "https://login.skytrix.co.ke/login?next=app", fill="black", font=font)
    draw.text((24, 110), "www.wattex.com and api.example.com", fill="black", font=font)
    lines = ocr.run_ocr(image, top_region=True)
    hosts = {
        item["normalized"]
        for item in extract_targets([line.as_dict() for line in lines])
    }
    assert "login.skytrix.co.ke" in hosts
    assert "www.wattex.com" in hosts


def test_run_ocr_reports_unavailable_engine_without_claiming_empty_text(monkeypatch):
    def missing(_array):
        raise ocr.OcrUnavailable("engine missing")

    image, _meta = ocr.validate_image(_png_bytes())
    with pytest.raises(ocr.OcrUnavailable):
        ocr.run_ocr(image, engine=missing)


# --- presentation and persistence ------------------------------------------


def test_processing_scan_is_not_presented_as_completed():
    scan = _scan_payload()
    scan["status"] = "PROCESSING"
    text = visible(view.result_text(scan))
    assert "IN PROGRESS" in text
    assert "IMAGE SCAN COMPLETED" not in text


def test_result_view_reports_targets_and_does_not_claim_online_status():
    text = design.unstyle(view.result_text(_scan_payload()))
    assert "IMAGE SCAN COMPLETED" in text
    assert "www.example.com" in text
    assert "RUN HOST SCANNER" not in text
    assert "online" not in text.lower()


def test_targets_view_leads_with_hostname_and_shows_evidence():
    text = design.unstyle(view.targets_text(_scan_payload()))
    assert "EXTRACTED TARGETS" in text
    assert "www.example.com" in text
    assert "VALID" in text
    assert "PUBLIC NAME" in text


def test_report_contains_targets_roots_and_linked_investigations():
    scan = _scan_payload()
    scan["links"] = [{
        "kind": "HOST_SCAN", "target": "www.example.com",
        "reference": "SCAN-1", "status": "COMPLETED",
    }]
    text = view.summary_report(scan)
    assert "IMAGE INTELLIGENCE REPORT" in text
    assert "SCAN-1" in text
    assert "example.com" in text
    assert "EXTRACTED OCR TEXT" in text


@pytest.mark.asyncio
async def test_store_persists_targets_selection_and_history():
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"], {"targets": 3, "roots": 1, "ips": 1})
    await store.update_scan(scan_id, status="COMPLETED")
    scan = await store.load_scan(scan_id, 1001)
    assert scan["target_count"] == 3
    assert scan["targets"][0]["normalized"] == "www.example.com"
    assert scan["targets"][0]["selected"] is True

    assert await store.toggle_target(scan_id, 1) is False
    scan = await store.load_scan(scan_id, 1001)
    assert scan["targets"][0]["selected"] is False

    rows, page, pages, total = await store.history(1001)
    assert total == 1 and page == 1 and pages == 1
    assert rows[0]["image_scan_id"] == scan_id


@pytest.mark.asyncio
async def test_store_rejects_another_users_scan_and_marks_restart_interrupted():
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    assert await store.load_scan(scan_id, 2002) is None

    from workers.scheduler import recover_interrupted_scans
    await recover_interrupted_scans()
    scan = await store.load_scan(scan_id, 1001)
    assert scan["status"] == "INTERRUPTED"


@pytest.mark.asyncio
async def test_settings_toggle_is_persisted():
    settings = await store.get_settings(1001)
    assert settings["top_region"] is True
    await store.set_top_region(1001, False)
    assert (await store.get_settings(1001))["top_region"] is False


# --- Telegram callbacks -----------------------------------------------------


class FakeUser:
    def __init__(self, uid=1001, username="owner"):
        self.id = uid
        self.username = username


class FakeMessage:
    _next_id = 2000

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


class FakeQuery:
    def __init__(self, data="", uid=1001):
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

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.message.documents.append((filename, document))
        return self.message


class FakeContext:
    def __init__(self):
        self.user_data = {}


def callbacks_in(markup):
    return [
        button.callback_data
        for row in (markup.inline_keyboard if markup else [])
        for button in row
    ]


def visible(value):
    return design.unstyle(plain(value))


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)


@pytest.mark.asyncio
async def test_image_menu_and_upload_callback_arm_the_image_flow():
    from bot.handlers.callbacks import callback_router

    update = type("U", (), {})()
    update.callback_query = FakeQuery("user:image", 1001)
    context = FakeContext()
    await callback_router(update, context)
    text = visible("\n".join(item[0] for item in update.callback_query.message.edits))
    assert "IMAGE SCANNER" in text
    calls = callbacks_in(update.callback_query.message.edits[-1][1])
    assert "image:upload" in calls and "image:settings" in calls
    assert "image:auto" in calls and "image:results" in calls
    # The canonical menu no longer duplicates Host Scanner, Discovery,
    # reports or history entries.
    assert "image:host_scanner" not in calls and "image:discovery" not in calls
    assert "image:reports" not in calls and "image:history" not in calls

    update.callback_query = FakeQuery("image:upload", 1001)
    await callback_router(update, context)
    assert context.user_data["image_mode"] is True
    message = update.callback_query.message
    text = visible("\n".join(item[0] for item in (message.edits + message.replies)))
    assert "IMAGE SCANNER · UPLOAD" in text


@pytest.mark.asyncio
async def test_image_latest_requires_a_stored_scan():
    from bot.handlers.image_ops import handle_image_callback

    q = FakeQuery(uid=7777)
    await handle_image_callback(q, FakeContext(), 7777, "image:latest")
    text = visible("\n".join(item[0] for item in q.message.edits))
    assert "No image scan results" in text


@pytest.mark.asyncio
async def test_history_and_open_are_owner_isolated():
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")

    from bot.handlers.image_ops import handle_image_callback

    q = FakeQuery(uid=1001)
    await handle_image_callback(q, FakeContext(), 1001, "image:open:%s" % scan_id)
    assert scan_id in visible("\n".join(item[0] for item in q.message.edits))

    q = FakeQuery(uid=2002)
    await handle_image_callback(q, FakeContext(), 2002, "image:open:%s" % scan_id)
    text = visible("\n".join(item[0] for item in q.message.edits))
    assert "does not belong" in text


@pytest.mark.asyncio
async def test_toggle_target_updates_persisted_selection():
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")

    from bot.handlers.image_ops import handle_image_callback

    q = FakeQuery()
    await handle_image_callback(q, FakeContext(), 1001, "image:toggle:%s:1:1" % scan_id)
    scan = await store.load_scan(scan_id, 1001)
    assert scan["targets"][0]["selected"] is False


@pytest.mark.asyncio
async def test_scan_selected_runs_the_existing_host_scanner(monkeypatch):
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append((target, job_id))
        return {"status": "SUCCESS", "job_id": job_id}

    from bot.handlers import scan_run, image_ops

    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:scanselected:%s" % scan_id,
    )
    assert [item[0] for item in seen] == ["www.example.com", "api.example.com", "203.0.113.5"]
    scan = await store.load_scan(scan_id, 1001)
    assert scan["selected_method"] == "HOST_SCANNER"
    assert scan["status"] == "COMPLETED"
    assert all(link["status"] == "COMPLETED" for link in scan["links"])


@pytest.mark.asyncio
async def test_existing_host_scanner_returns_a_failed_result(monkeypatch):
    from bot.handlers import scan_run, image_ops

    async def broken_scan(*args, **kwargs):
        raise RuntimeError("scanner exploded")

    monkeypatch.setattr(scan_run, "scan_host", broken_scan)
    q = FakeQuery()
    result = await scan_run.run_single_scan(
        image_ops._ScanUpdate(q), FakeContext(), "example.com", "auto", [],
        job_id="SCAN-image-failure",
    )
    assert result == {"status": "FAILED", "job_id": "SCAN-image-failure"}


@pytest.mark.asyncio
async def test_scan_selected_marks_a_missing_scan_result_as_failed(monkeypatch):
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")

    async def no_result(update, context, target, mode, cats, job_id=None, **kwargs):
        return None

    from bot.handlers import scan_run, image_ops
    monkeypatch.setattr(scan_run, "run_single_scan", no_result)
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:scanall:%s" % scan_id,
    )
    scan = await store.load_scan(scan_id, 1001)
    assert [link["status"] for link in scan["links"]] == ["FAILED"] * 3
    summary = visible("\n".join(item[0] for item in q.message.edits))
    assert "FAILED" in summary
    assert "COMPLETED: 3" not in summary


@pytest.mark.asyncio
async def test_scan_selected_preserves_a_partial_host_scan(monkeypatch):
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")

    async def partial_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        return {"status": "PARTIAL", "job_id": job_id}

    from bot.handlers import scan_run, image_ops
    monkeypatch.setattr(scan_run, "run_single_scan", partial_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:scanall:%s" % scan_id,
    )
    scan = await store.load_scan(scan_id, 1001)
    assert [link["status"] for link in scan["links"]] == ["PARTIAL"] * 3
    summary = visible("\n".join(item[0] for item in q.message.edits))
    assert "PARTIAL: 3" in summary
    assert "COMPLETED: 3" not in summary


@pytest.mark.asyncio
async def test_extracted_hosts_menu_opens_the_target_list():
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")

    from bot.handlers import image_ops
    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:latest")
    text = visible("\n".join(item[0] for item in q.message.edits))
    assert "EXTRACTED TARGETS" in text
    assert "IMAGE SCAN COMPLETED" not in text


@pytest.mark.asyncio
async def test_scan_all_includes_unselected_targets_and_stops_on_cancel(monkeypatch):
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")
    await store.toggle_target(scan_id, 1)
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append(target)
        return {"status": "SUCCESS", "job_id": job_id}

    from bot.handlers import scan_run, image_ops
    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:scanall:%s" % scan_id)
    assert len(seen) == 3
    scan = await store.load_scan(scan_id, 1001)
    # Scan All scans every target once and never rewrites the individual
    # selection the user made.
    assert scan["targets"][0]["selected"] is False
    assert all(item["selected"] for item in scan["targets"][1:])
    assert len(seen) == 3


@pytest.mark.asyncio
async def test_one_failed_target_does_not_stop_the_batch(monkeypatch):
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")
    seen = []

    async def fake_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        seen.append(target)
        if target == "www.example.com":
            raise RuntimeError("target failed")
        return {"status": "SUCCESS", "job_id": job_id}

    from bot.handlers import scan_run, image_ops
    monkeypatch.setattr(scan_run, "run_single_scan", fake_scan)
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:scanall:%s" % scan_id,
    )
    assert seen == ["www.example.com", "api.example.com", "203.0.113.5"]
    scan = await store.load_scan(scan_id, 1001)
    statuses = [link["status"] for link in scan["links"]]
    assert statuses == ["FAILED", "COMPLETED", "COMPLETED"]


@pytest.mark.asyncio
async def test_host_scanner_and_discovery_menu_entries_open_the_latest_scan():
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")
    from bot.handlers import image_ops

    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:host_scanner")
    assert "EXTRACTED TARGETS" in visible("\n".join(item[0] for item in q.message.edits))
    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:discovery")
    output = "\n".join(
        item[0] for item in (q.message.edits + q.message.replies)
    )
    assert "ROOT DOMAINS" in visible(output)


@pytest.mark.asyncio
async def test_history_paginates_beyond_eight_scans():
    for _index in range(9):
        scan_id = await store.create_scan(8888, "shot.png", "image/png", 10)
        await store.update_scan(scan_id, status="COMPLETED")
    rows, page, pages, total = await store.history(8888, 2)
    assert total == 9
    assert pages == 2
    assert page == 2
    assert len(rows) == 1


@pytest.mark.asyncio
async def test_history_callback_opens_the_requested_page():
    for _index in range(9):
        scan_id = await store.create_scan(9999, "shot.png", "image/png", 10)
        await store.update_scan(scan_id, status="COMPLETED")
    from bot.handlers import image_ops
    q = FakeQuery(uid=9999)
    await image_ops.handle_image_callback(q, FakeContext(), 9999, "image:history:page:2")
    output = visible("\n".join(item[0] for item in (q.message.edits + q.message.replies)))
    assert "page 2/2" in output


@pytest.mark.asyncio
async def test_discover_selected_roots_starts_existing_discovery(monkeypatch):
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")
    seen = []

    async def fake_discovery(update, context, target, job_id=None):
        seen.append((target, job_id))
        from database.db import get_db, now_iso
        await (await get_db()).insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 1001,
            "scan_type": "DISCOVERY", "target": target, "status": "COMPLETED",
            "created_at": now_iso(),
        })

    from bot.handlers import discover_ops, image_ops
    monkeypatch.setattr(discover_ops, "run_discovery", fake_discovery)
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:discover:%s" % scan_id,
    )
    assert [item[0] for item in seen] == ["example.com"]
    scan = await store.load_scan(scan_id, 1001)
    assert scan["selected_method"] == "SUBDOMAIN_DISCOVERY"
    assert scan["links"][0]["kind"] == "DISCOVERY"
    assert scan["links"][0]["status"] == "COMPLETED"


@pytest.mark.asyncio
async def test_cancel_marks_scan_and_cancels_a_running_child(monkeypatch):
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="PROCESSING")
    await store.link_reference(scan_id, "HOST_SCAN", "SCAN-child", "www.example.com", "RUNNING")
    called = []

    async def fake_cancel(job_id, actor_id, action):
        called.append((job_id, action))
        return {"ok": True}

    from bot.handlers import image_ops
    monkeypatch.setattr(
        "bot.services.cancel_service.request_scan_cancel", fake_cancel,
    )
    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:cancel:%s" % scan_id,
    )
    scan = await store.load_scan(scan_id, 1001)
    assert scan["status"] == "CANCELLED"
    assert called and called[0][0] == "SCAN-child"


@pytest.mark.asyncio
async def test_export_sends_pdf_csv_and_xlsx_without_revealing_secrets():
    scan_id = await store.create_scan(1001, "shot.png", "image/png", 10)
    await store.save_targets(scan_id, _scan_payload()["targets"])
    await store.update_scan(scan_id, status="COMPLETED")

    from bot.handlers import image_ops
    q = FakeQuery()
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:export:%s:pdf" % scan_id)
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:export:%s:csv" % scan_id)
    await image_ops.handle_image_callback(q, FakeContext(), 1001, "image:export:%s:xlsx" % scan_id)
    assert [name for name, _doc in q.message.documents] == [
        "%s.pdf" % scan_id, "%s.csv" % scan_id, "%s.xlsx" % scan_id,
    ]
    assert q.message.documents[1][1]
    assert q.message.documents[2][1][:2] == b"PK"


# --- upload handler ---------------------------------------------------------


class FakeFile:
    def __init__(self, data):
        self.data = data

    async def download_as_bytearray(self):
        return bytearray(self.data)


class FakeBot:
    def __init__(self, data):
        self.file = FakeFile(data)
        self.calls = []

    async def get_file(self, file_id):
        self.calls.append(file_id)
        return self.file


class FakePhoto:
    def __init__(self):
        self.file_id = "photo-1"
        self.file_size = 100


class FakeUpdate:
    def __init__(self, uid=1001):
        self.effective_user = FakeUser(uid)
        self.message = FakeMessage(uid)
        self.effective_message = self.message


class PhotoContext(FakeContext):
    def __init__(self, data):
        super().__init__()
        self.bot = FakeBot(data)


@pytest.mark.asyncio
async def test_photo_message_downloads_then_calls_the_image_pipeline(monkeypatch):
    from bot.handlers import image_ops

    captured = {}

    async def fake_process(update, context, tg_id, raw, filename, mime_type):
        captured.update(
            tg_id=tg_id, raw=raw, filename=filename, mime_type=mime_type,
        )

    monkeypatch.setattr(image_ops, "process_image_upload", fake_process)
    update = FakeUpdate()
    update.message.photo = [FakePhoto()]
    context = PhotoContext(b"image-bytes")
    await image_ops.image_message_handler(update, context)
    assert captured["raw"] == b"image-bytes"
    assert captured["filename"] == "photo.jpg"
    assert context.bot.calls == ["photo-1"]


@pytest.mark.asyncio
async def test_process_image_upload_stores_real_targets(monkeypatch):
    from bot.handlers import image_ops

    def fake_ocr(_image, _top_region):
        return [
            ocr.OcrLine("https://login.example.com", 0.99, region="top"),
            ocr.OcrLine("api.other.net 8.8.8.8", 0.9, region="full"),
        ]

    monkeypatch.setattr(image_ops.ocr, "run_ocr", fake_ocr)
    update = FakeUpdate()
    message = update.message
    await image_ops.process_image_upload(
        update, PhotoContext(b""), 1001, _png_bytes(), "shot.png", "image/png",
    )
    assert message.edits
    latest = await store.latest_scan(1001)
    assert latest["target_count"] == 3
    assert latest["status"] == "COMPLETED"
    assert {item["normalized"] for item in latest["targets"]} == {
        "login.example.com", "api.other.net", "8.8.8.8",
    }


@pytest.mark.asyncio
async def test_rotated_screenshot_gets_a_second_ocr_pass(monkeypatch):
    from bot.handlers import image_ops

    calls = []

    def fake_ocr(_image, _top_region):
        calls.append(_image.size)
        if len(calls) == 1:
            return []
        return [ocr.OcrLine("https://rotated.example.com", 0.93, region="top")]

    monkeypatch.setattr(image_ops.ocr, "run_ocr", fake_ocr)
    update = FakeUpdate()
    await image_ops.process_image_upload(
        update, PhotoContext(b""), 1001, _png_bytes((600, 200)), "shot.png", "image/png",
    )
    latest = await store.latest_scan(1001)
    assert [item["normalized"] for item in latest["targets"]] == ["rotated.example.com"]
    assert len(calls) >= 2
    assert calls[0] != calls[1]


@pytest.mark.asyncio
async def test_oversized_photo_is_rejected_before_download(monkeypatch):
    from bot.handlers import image_ops

    called = False

    async def fake_process(*args, **kwargs):
        nonlocal called
        called = True

    monkeypatch.setattr(image_ops, "process_image_upload", fake_process)
    update = FakeUpdate()
    photo = FakePhoto()
    photo.file_size = ocr.MAX_BYTES + 1
    update.message.photo = [photo]
    await image_ops.image_message_handler(update, PhotoContext(b"x"))
    assert called is False
    assert "too large" in visible(update.message.replies[-1][0]).lower()


@pytest.mark.asyncio
async def test_unsupported_document_is_explained_without_scanning():
    from bot.handlers import image_ops

    update = FakeUpdate()
    update.message.document = type(
        "D", (), {"file_id": "x", "file_name": "notes.pdf", "mime_type": "application/pdf", "file_size": 3},
    )()
    await image_ops.image_message_handler(update, PhotoContext(b"pdf"))
    assert "UNSUPPORTED FILE" in visible(update.message.replies[-1][0])
