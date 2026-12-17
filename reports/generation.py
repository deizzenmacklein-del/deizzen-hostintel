"""Guided report generation and archived-report loading.

Every format is built from the same resolved report data.  The selected
report type, scope, sections, layout and template are therefore reflected in
PDF, TXT, CSV and genuine XLSX output.
"""
import hashlib
import io
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from config.settings import Config
from database.db import get_db, now_iso

logger = logging.getLogger(__name__)

FORMATS = ("pdf", "txt", "csv", "xlsx")

DEFAULT_TEMPLATE_CONFIG = {
    "title": "DEIZZEN HOSTINTEL Report",
    "branding": True,
    "layout": "detailed",
    "sections": ["overview", "dns", "ip", "http", "tls", "ports", "security"],
    "tables": True,
    "evidence_images": False,
    "captions": True,
    "timestamps": True,
    "references": True,
    "footer": "⚡ POWERED BY DEIZZEN 001",
    "contact": "Telegram @deizzen · WhatsApp @deizzen001 · Phone 011 448 9522",
}

REPORT_TYPES = {
    "HOST_SCAN": {
        "label": "Host Scan Report",
        "sections": [
            ("overview", "Overview"), ("dns", "DNS"), ("dnssec", "DNSSEC"),
            ("ip", "IP & Hosting"), ("tech", "Server & Technology"),
            ("http", "HTTP / HTTPS"), ("tls", "TLS & Certificates"),
            ("ports", "Ports & Services"), ("security", "Security"),
            ("cdn", "CDN / Proxy"), ("perf", "Performance"),
            ("related", "Subdomain Discovery"), ("hotspot", "Provider Intelligence"),
            ("redirect", "Redirect Intelligence"), ("response", "Response Intelligence"),
            ("evidence", "Visual Evidence"),
        ],
    },
    "IMAGE_SCAN": {
        "label": "Image Scan Report",
        "sections": [
            ("overview", "Overview"), ("statistics", "Scan Statistics"),
            ("targets", "Extracted Targets"), ("urls", "URLs & Links"),
            ("ocr", "OCR Text"), ("links", "Linked Scans"),
        ],
    },
    "DISCOVERY": {
        "label": "Subdomain Discovery Report",
        "sections": [
            ("overview", "Overview"), ("candidates", "Candidates"),
            ("rejected", "Rejected Candidates"),
        ],
    },
    "WS_TEST": {
        "label": "WebSocket Test Report",
        "sections": [
            ("overview", "Overview"), ("connection", "Connection Checks"),
            ("handshake", "Handshake"), ("headers", "Headers"), ("error", "Errors"),
        ],
    },
    "SNI_SCAN": {
        "label": "TLS & SNI Report",
        "sections": [
            ("overview", "Overview"), ("certificate", "Certificate"),
            ("protocols", "Protocols"), ("websocket", "WebSocket"),
        ],
    },
    "PORT_SCAN": {
        "label": "Port & Service Report",
        "sections": [
            ("overview", "Overview"), ("open_ports", "Open Ports"),
            ("services", "Services"), ("tls", "TLS"),
        ],
    },
    "CONSOLIDATED": {
        "label": "Consolidated Report",
        "sections": [
            ("overview", "Overview"), ("scans", "Scans"),
            ("reports", "Reports"), ("failures", "Failures"),
            ("sources", "Sources"), ("users", "Users"),
        ],
    },
}

_SECTION_ALIASES = {"summary": "overview", "discovery": "related", "related": "related"}
_IMAGE_ALIASES = {"image": "IMAGE_SCAN", "IMAGE": "IMAGE_SCAN"}
_DATE_RANGES = {"today": 1, "7d": 7, "30d": 30}


def supported_sections(report_type):
    info = REPORT_TYPES.get(str(report_type or "").upper())
    return [key for key, _label in info["sections"]] if info else []


def section_labels(report_type):
    info = REPORT_TYPES.get(str(report_type or "").upper())
    return dict(info["sections"]) if info else {}


def normalize_report_type(report_type):
    key = str(report_type or "").upper()
    key = _IMAGE_ALIASES.get(report_type, _IMAGE_ALIASES.get(key, key))
    return key if key in REPORT_TYPES else ""


def parse_sections(raw, report_type):
    """Return the ordered valid section list selected by a caller."""
    allowed = supported_sections(report_type)
    if raw is None:
        return []
    if isinstance(raw, str):
        values = [part.strip() for part in raw.split(",") if part.strip()]
    else:
        values = [str(part).strip() for part in raw if str(part).strip()]
    cleaned = []
    for value in values:
        alias = _SECTION_ALIASES.get(value, value)
        if alias == "overview" and "overview" not in allowed:
            alias = "summary"
        if alias in allowed and alias not in cleaned:
            cleaned.append(alias)
    return cleaned


async def load_template_config(template_id="default"):
    db = await get_db()
    row = None
    if template_id:
        row = await db.fetchone(
            "SELECT * FROM report_templates WHERE template_id=?", (str(template_id),),
        )
    if not row:
        row = await db.fetchone(
            "SELECT * FROM report_templates WHERE active=1 ORDER BY id ASC LIMIT 1"
        )
    config = dict(DEFAULT_TEMPLATE_CONFIG)
    if row:
        try:
            loaded = json.loads(row.get("config_json") or "{}")
            if isinstance(loaded, dict):
                config.update(loaded)
        except Exception as exc:
            logger.warning("Invalid report template config ignored: %s", exc)
    if config.get("layout") not in ("compact", "detailed"):
        config["layout"] = "detailed"
    if config.get("footer") == DEFAULT_TEMPLATE_CONFIG["footer"]:
        try:
            from bot.ui import emoji as registry
            config["footer"] = registry.get("brand.signature", "⚡") + " POWERED BY DEIZZEN 001"
        except Exception:
            pass
    if not isinstance(config.get("sections"), list):
        config["sections"] = list(DEFAULT_TEMPLATE_CONFIG["sections"])
    return config


def _parse_date(value):
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        try:
            parsed = datetime.strptime(text[:10], "%Y-%m-%d")
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _plain_host(value):
    text = str(value or "").strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[1]
    if text.startswith("[") and "]" in text:
        text = text[1:text.index("]")]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip("[]").strip(".")


async def _owner_identity(owner_id):
    try:
        from bot.user_identity import get_user_identity
        return await get_user_identity(owner_id)
    except Exception:
        return {"telegram_id": owner_id}


def _flatten(value, prefix=""):
    rows = []
    if isinstance(value, dict):
        for key, item in value.items():
            label = "%s.%s" % (prefix, key) if prefix else str(key)
            if isinstance(item, (dict, list, tuple)):
                rows.extend(_flatten(item, label))
            else:
                rows.append((label, item))
    elif isinstance(value, (list, tuple)):
        if value and all(isinstance(item, dict) for item in value):
            for index, item in enumerate(value):
                rows.extend(_flatten(item, "%s[%d]" % (prefix, index)))
        else:
            rows.append((prefix or "Value", ", ".join(str(item) for item in value)))
    else:
        rows.append((prefix or "Value", value))
    return rows


def _format_value(value):
    if value is None:
        return "-"
    if isinstance(value, bool):
        return "YES" if value else "NO"
    if isinstance(value, (dict, list, tuple)):
        try:
            return json.dumps(value, ensure_ascii=False, default=str)
        except Exception:
            return str(value)
    return str(value)


def _generic_sections(result, section_keys, report_type):
    """Map a stored non-host scan result to requested sections."""
    bases = {
        "overview": ("job_id", "target", "host", "hostname", "endpoint", "status",
                     "timestamp", "started_at", "finished_at", "mode", "user_telegram_id",
                     "data_class", "reference", "image_scan_id", "filename"),
        "connection": ("dns_ok", "tcp_ok", "connect", "resolved_ips", "latency_ms",
                       "protocol", "handshake_ok", "upgrade_ok"),
        "handshake": ("upgrade_ok", "handshake_ok", "status_code", "protocol"),
        "headers": ("headers",),
        "error": ("error", "errors"),
        "certificate": ("certificate_status", "cert_issuer", "cert_subject",
                        "cert_not_before", "cert_not_after", "cert_san", "tls",
                        "tls_ok", "cert_trusted", "hostname_match"),
        "protocols": ("protocols_tested", "tls_version", "cipher_suite", "scheme"),
        "websocket": ("websocket_basic", "endpoint", "upgrade_ok", "handshake_ok"),
        "open_ports": ("ports", "open_ports"),
        "services": ("services", "ports"),
        "tls": ("tls", "tls_ok", "tls_version", "certificate_status", "cert_issuer"),
        "statistics": ("targets", "links", "extracted_text", "statistics"),
        "targets": ("targets",),
        "urls": ("urls", "links", "extracted"),
        "ocr": ("extracted_text", "ocr_text", "text"),
        "links": ("links", "image_scan_links"),
        "candidates": ("candidates", "candidate_count"),
        "rejected": ("rejected",),
    }
    selected = set()
    for key in section_keys:
        selected.update(bases.get(key, ()))
    sections = {}
    overflow = []
    for key, value in (result or {}).items():
        if key in selected:
            target_key = "overview"
            for section_key in section_keys:
                if key in bases.get(section_key, ()):
                    target_key = section_key
                    break
            rows = _flatten(value, key)
            if rows:
                sections.setdefault(target_key, []).extend(rows)
        elif not any(key in bases.get(section_key, ()) for section_key in section_keys):
            overflow.append((key, value))
    # Keep real data visible in the first section for unknown result fields.
    if overflow and section_keys:
        first = section_keys[0]
        for key, value in overflow:
            if key in ("raw", "html", "body", "content") and len(str(value)) > 4000:
                continue
            sections.setdefault(first, []).extend(_flatten(value, key))
    return sections


def _host_section_definitions(scan, layout):
    from bot.ui.host_report import section_definitions
    definitions = section_definitions(scan, full=(layout != "compact"))
    mapped = {}
    for definition in definitions:
        key = _SECTION_ALIASES.get(definition.get("key"), definition.get("key"))
        mapped[str(key)] = definition
    return mapped


async def _completed_scans(report_type):
    db = await get_db()
    scan_type = None if report_type == "CONSOLIDATED" else report_type
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs WHERE status IN ('COMPLETED','SUCCESS','PARTIAL') "
        "ORDER BY id DESC LIMIT 1000"
    )
    if scan_type:
        rows = [r for r in rows if str(r.get("scan_type") or "").upper() == scan_type]
    return rows


async def _completed_images():
    db = await get_db()
    return await db.fetchall(
        "SELECT * FROM image_scans WHERE status IN ('COMPLETED','PARTIAL') "
        "ORDER BY id DESC LIMIT 500"
    )


def _scope_filter(rows, scope, target_field="target", date_field="created_at"):
    scope = str(scope or "all").strip()
    lower = scope.lower()
    rows = list(rows)
    if lower.startswith("scan:") or lower.startswith("image:"):
        ref = scope.split(":", 1)[1]
        return [r for r in rows if str(r.get("job_id") or r.get("image_scan_id")) == ref]
    if lower.startswith("user:"):
        uid = scope.split(":", 1)[1]
        try:
            uid = int(uid)
        except ValueError:
            return []
        return [r for r in rows if int(r.get("user_telegram_id") or 0) == uid]
    if lower.startswith("source:"):
        host = _plain_host(scope.split(":", 1)[1])
        return [r for r in rows if _plain_host(r.get(target_field)) == host]
    if lower.startswith("range:"):
        key = lower.split(":", 1)[1]
        key = key if key in _DATE_RANGES else "all"
    elif lower in _DATE_RANGES:
        key = lower
    else:
        key = "all"
    if key != "all":
        cutoff = datetime.now(timezone.utc) - timedelta(days=_DATE_RANGES[key] - 1)
        kept = []
        for row in rows:
            parsed = _parse_date(row.get(date_field))
            if parsed and parsed >= cutoff:
                kept.append(row)
        rows = kept
    return rows


async def _load_scan_result(row):
    job_id = row.get("job_id")
    try:
        from bot.scan_cache import load_scan
        cached = await load_scan(job_id)
    except Exception:
        cached = None
    if cached and isinstance(cached.get("result"), dict):
        return cached["result"]
    raw = row.get("result_json")
    if raw:
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            pass
    return {
        "job_id": job_id, "host": row.get("target"), "target": row.get("target"),
        "status": row.get("status"), "scan_type": row.get("scan_type"),
        "timestamp": row.get("finished_at") or row.get("created_at"),
        "result_summary": row.get("result_summary"),
    }


def _table_rows(definitions, scan):
    rows = []
    for kind, label, value in definitions.get("rows") or []:
        if value in (None, "", [], {}):
            continue
        rows.append((kind or "field", label or "-", _format_value(value)))
    return rows


async def _resolve_image_report(rows, sections, layout):
    from image_scanner import store
    from image_scanner import view as image_view
    from reports.csv_report import image_scan_tables
    scan_ids = [r.get("image_scan_id") for r in rows]
    loaded = []
    for image_id in scan_ids[:20]:
        scan = await store.load_scan(image_id) if image_id else None
        if scan:
            loaded.append((image_id, scan))
    if not loaded:
        raise ValueError("No image scan data is available for the selected scope.")
    primary_id, primary = loaded[0]
    text_sections = []
    tables = []
    unavailable = []
    labels = section_labels("IMAGE_SCAN")
    raw_tables = image_scan_tables(primary)[0]
    table_map = {}
    for idx, (title, headers, data_rows) in enumerate(raw_tables):
        clean = title.replace("🖼️ ", "").replace("🔗 ", "").strip().lower()
        if "general" in clean or "information" in clean:
            table_map["overview"] = (title, headers, data_rows)
        elif "stat" in clean:
            table_map["statistics"] = (title, headers, data_rows)
        elif "target" in clean:
            table_map["targets"] = (title, headers, data_rows)
        elif "url" in clean or "link" in clean:
            table_map["urls"] = (title, headers, data_rows)
        elif "text" in clean or "ocr" in clean:
            table_map["ocr"] = (title, headers, data_rows)
        else:
            table_map.setdefault("links", (title, headers, data_rows))
    for key in sections:
        if key == "overview":
            rows_out = [
                ("Reference", primary_id), ("Status", primary.get("status") or "-"),
                ("Image", primary.get("filename") or "-"),
                ("Owner", primary.get("user_telegram_id") or "-"),
                ("Created", primary.get("created_at") or "-"),
            ]
            lines = ["Reference: %s" % primary_id, "Status: %s" % (primary.get("status") or "-"),
                     "Image: %s" % (primary.get("filename") or "-")]
            text_sections.append((labels[key], lines))
            tables.append(("Overview", ["Field", "Value"], rows_out))
            continue
        mapped = table_map.get(key)
        if not mapped:
            unavailable.append(key)
            continue
        title, headers, data_rows = mapped
        out_rows = [tuple(_format_value(cell) for cell in row) for row in data_rows]
        tables.append((title, headers, out_rows))
        lines = []
        for row in out_rows[:80 if layout == "detailed" else 30]:
            lines.append(" · ".join(value for value in row if value not in ("", "-")))
        text_sections.append((title, lines or ["No recorded data for this section."]))
    body_text = image_view.summary_report(primary)
    return {
        "reference": primary_id, "target": primary.get("filename") or primary_id,
        "owner_id": primary.get("user_telegram_id"), "primary_scan": primary,
        "text_sections": text_sections, "tables": tables,
        "unavailable": unavailable, "raw_text": body_text,
    }


async def _resolve_consolidated(rows, images, sections, layout):
    db = await get_db()
    all_scans = rows if rows else await _completed_scans("CONSOLIDATED")
    report_rows = await db.fetchall("SELECT * FROM report_records ORDER BY id DESC LIMIT 200")
    failures = await db.fetchall(
        "SELECT * FROM report_records WHERE status='FAILED' ORDER BY id DESC LIMIT 100"
    )
    sources = await db.fetchall("SELECT registry_number, host, verification_status FROM registry_entries ORDER BY registry_number DESC LIMIT 100")
    users = await db.fetchall("SELECT telegram_id, username, state FROM users ORDER BY id DESC LIMIT 100")
    counts = {
        "scans": len(all_scans), "reports": len(report_rows),
        "failures": len(failures), "sources": len(sources), "users": len(users),
    }
    labels = section_labels("CONSOLIDATED")
    text_sections = []
    tables = []
    unavailable = []
    if "overview" in sections:
        lines = ["Scans: %d" % counts["scans"], "Reports: %d" % counts["reports"],
                 "Failed reports: %d" % counts["failures"], "Sources: %d" % counts["sources"]]
        text_sections.append((labels["overview"], lines))
        tables.append(("Overview", ["Metric", "Value"], list(counts.items())))
    for key, source_rows, columns, getter in (
        ("scans", all_scans, ["Reference", "Type", "Target", "Status", "Created"],
         lambda r: (r.get("job_id"), r.get("scan_type"), r.get("target"), r.get("status"), r.get("created_at"))),
        ("reports", report_rows, ["Report", "Type", "Reference", "Format", "Status", "Created"],
         lambda r: (r.get("report_id"), r.get("report_type"), r.get("reference"),
                    r.get("format"), r.get("status"), r.get("created_at"))),
        ("failures", failures, ["Report", "Type", "Reference", "Error", "Created"],
         lambda r: (r.get("report_id"), r.get("report_type"), r.get("reference"),
                    r.get("error"), r.get("created_at"))),
        ("sources", sources, ["Number", "Host", "Verification"],
         lambda r: (r.get("registry_number"), r.get("host"), r.get("verification_status"))),
        ("users", users, ["Telegram ID", "Username", "State"],
         lambda r: (r.get("telegram_id"), r.get("username"), r.get("state"))),
    ):
        if key not in sections:
            continue
        data = [tuple("" if v is None else str(v) for v in getter(r))
                for r in source_rows[:80 if layout == "detailed" else 25]]
        if not data:
            unavailable.append(key)
            continue
        tables.append((labels[key], columns, data))
        lines = [" · ".join(v for v in row if v)[:220] for row in data]
        text_sections.append((labels[key], lines))
    return {
        "reference": "CONSOLIDATED", "target": "All available records",
        "owner_id": None, "primary_scan": None, "text_sections": text_sections,
        "tables": tables, "unavailable": unavailable, "raw_text": "",
    }


async def prepare_report(report_type, scope="all", config=None):
    """Resolve data and build a preview-ready report description."""
    config = dict(config or {})
    report_type = normalize_report_type(report_type)
    if not report_type:
        raise ValueError("Unsupported report type.")
    fmt = str(config.get("format") or "pdf").lower()
    if fmt not in FORMATS:
        raise ValueError("Unsupported output format. Use PDF, TXT, CSV or XLSX.")
    template_id = config.get("template_id") or "default"
    template = await load_template_config(template_id)
    allowed = supported_sections(report_type)
    selected = parse_sections(config.get("sections"), report_type)
    if not selected:
        selected = parse_sections(template.get("sections"), report_type)
    if not selected:
        selected = list(allowed)
    layout = str(config.get("layout") or template.get("layout") or "detailed").lower()
    if layout not in ("compact", "detailed"):
        layout = "detailed"
    scope = str(scope or "all").strip()
    rows = []
    images = []
    if report_type == "IMAGE_SCAN":
        images = _scope_filter(await _completed_images(), scope, "filename", "created_at")
        if not images:
            raise ValueError("No matching image scans exist for the selected scope.")
        resolved = await _resolve_image_report(images, selected, layout)
    elif report_type == "CONSOLIDATED":
        rows = _scope_filter(await _completed_scans("CONSOLIDATED"), scope)
        if not rows:
            raise ValueError("No matching scan records exist for the selected scope.")
        resolved = await _resolve_consolidated(rows, images, selected, layout)
    else:
        rows = _scope_filter(await _completed_scans(report_type), scope)
        if not rows:
            raise ValueError("No completed %s records match the selected scope." % REPORT_TYPES[report_type]["label"])
        loaded = []
        for row in rows[:20]:
            result = await _load_scan_result(row)
            loaded.append((row, result))
        primary_row, primary_result = loaded[0]
        reference = primary_row.get("job_id") or "scan"
        target = primary_row.get("target") or primary_result.get("host") or reference
        labels = section_labels(report_type)
        text_sections = []
        tables = []
        unavailable = []
        if report_type == "HOST_SCAN":
            for row, result in loaded:
                definitions = _host_section_definitions(result, layout)
                for key in selected:
                    definition = definitions.get({"overview": "summary"}.get(key, key))
                    if not definition or not definition.get("rows"):
                        if (row, key) not in [(loaded[0][0], k) for k in unavailable]:
                            if key not in unavailable:
                                unavailable.append(key)
                        continue
                    title = definition.get("title") or labels.get(key) or key
                    data_rows = _table_rows(definition, result)
                    if not data_rows:
                        if key not in unavailable:
                            unavailable.append(key)
                        continue
                    tables.append((("%s · %s" % (title, row.get("job_id"))) if len(loaded) > 1 else title,
                                   ["Type", "Field", "Value"], data_rows))
                    lines = []
                    for kind, label, value in data_rows[:120 if layout == "detailed" else 40]:
                        if layout == "compact" and kind == "note":
                            continue
                        lines.append("%s: %s" % (label, value))
                    if len(loaded) > 1:
                        lines.insert(0, "Scan %s · %s" % (row.get("job_id"), row.get("target") or "-"))
                    text_sections.append((("%s · %s" % (title, row.get("job_id"))) if len(loaded) > 1 else title, lines))
                if key == "evidence":
                    pass
        else:
            aggregate = {}
            for row, result in loaded:
                sections_data = _generic_sections(result, selected, report_type)
                for key, section_rows in sections_data.items():
                    mapped_rows = []
                    for index, (label, value) in enumerate(section_rows):
                        if value in (None, "", [], {}):
                            continue
                        mapped_rows.append(("field", label, _format_value(value)))
                    aggregate.setdefault(key, []).extend(mapped_rows)
            for key in selected:
                data_rows = aggregate.get(key) or []
                if not data_rows:
                    unavailable.append(key)
                    continue
                title = labels.get(key, key)
                tables.append((title, ["Type", "Field", "Value"], data_rows))
                lines = []
                for kind, label, value in data_rows[:120 if layout == "detailed" else 40]:
                    if layout == "compact" and kind == "note":
                        continue
                    lines.append("%s: %s" % (label, value))
                text_sections.append((title, lines))
        resolved = {
            "reference": reference, "target": target,
            "owner_id": primary_row.get("user_telegram_id"),
            "primary_scan": primary_result, "text_sections": text_sections,
            "tables": tables, "unavailable": unavailable,
            "raw_text": "",
        }
    if resolved.get("owner_id") is None and rows:
        resolved["owner_id"] = rows[0].get("user_telegram_id")
    # Template evidence image/caption option: list real stored evidence when
    # the option is enabled.  No image is fabricated when none is stored.
    if resolved.get("template", {}).get("evidence_images"):
        try:
            from bot import evidence as evidence_store
            ev_rows, _ep, _epages, _etotal = await evidence_store.list_evidence(
                page=1, query=resolved.get("reference"),
            )
            ev_rows = [r for r in (ev_rows or [])
                       if str(r.get("scan_reference") or "") == str(resolved.get("reference"))]
            if ev_rows:
                data_rows = [
                    ("field", "Evidence ID", str(r.get("evidence_id") or "")),
                    ("field", "Image", str(r.get("filename") or r.get("image_scan_id") or "")),
                    ("field", "Caption", str(r.get("caption") or "")),
                    ("field", "Storage", "AVAILABLE" if r.get("file_available") else "ORIGINAL NOT STORED"),
                ]
                resolved["tables"].append(("Visual Evidence", ["Type", "Field", "Value"], data_rows))
                resolved["text_sections"].append(("Visual Evidence", [
                    "%s: %s" % (label, value) for _kind, label, value in data_rows
                ]))
        except Exception as exc:
            logger.debug("evidence section skipped: %s", exc)
    resolved.update({
        "report_type": report_type,
        "label": REPORT_TYPES[report_type]["label"],
        "scope": scope,
        "sections": selected,
        "section_labels": [dict(REPORT_TYPES[report_type]["sections"]).get(k, k) for k in selected],
        "layout": layout,
        "format": fmt,
        "template_id": template_id,
        "template": template,
        "config": {
            **config, "format": fmt, "sections": selected, "layout": layout,
            "template_id": template_id, "scope": scope,
        },
    })
    return resolved


def _text_document(prepared, owner):
    template = prepared["template"]
    title = str(template.get("title") or "DEIZZEN HOSTINTEL Report")
    layout = prepared["layout"]
    lines = [title.upper(), "", "Report type: %s" % prepared["label"],
             "Scope: %s" % prepared["scope"], "Layout: %s" % layout.title(),
             "Sections: %s" % ", ".join(prepared["section_labels"])]
    if template.get("references", True):
        lines.append("Reference: %s" % prepared["reference"])
        lines.append("Target: %s" % prepared["target"])
    if template.get("timestamps", True):
        lines.append("Generated: %s" % now_iso())
    lines.append("Output format: %s" % prepared["format"].upper())
    if prepared.get("unavailable"):
        labels = section_labels(prepared["report_type"])
        lines.append("Unavailable sections: %s" % ", ".join(labels.get(k, k) for k in prepared["unavailable"]))
    for section_title, section_lines in prepared["text_sections"]:
        lines += ["", section_title.upper()]
        if not section_lines:
            lines.append("No recorded data for this section.")
        for row in section_lines:
            if layout == "compact":
                lines.append(row)
            elif template.get("tables", True):
                lines.append("- " + row)
            else:
                lines.append(row.replace(": ", " = ", 1))
    if template.get("captions", True):
        lines += ["", "Report layout: %s · Sections: %d" % (
            layout.title(), len(prepared["sections"]))]
    footer = str(template.get("footer") or "").strip()
    if footer:
        lines += ["", footer]
    contact = str(template.get("contact") or "").strip()
    if template.get("branding", True) and contact:
        lines.append(contact)
    return "\n".join(lines)


async def build_document(prepared, owner=None):
    """Return ``(bytes, filename)`` for a prepared report."""
    report_type = prepared["report_type"]
    fmt = prepared["format"]
    template = prepared["template"]
    title = str(template.get("title") or prepared["label"])
    if owner is None:
        owner = await _owner_identity(prepared.get("owner_id"))
    meta = []
    if template.get("references", True):
        meta += [("Reference", prepared["reference"]), ("Target", prepared["target"])]
    meta += [("Report type", prepared["label"]), ("Scope", prepared["scope"]),
             ("Layout", prepared["layout"].title()),
             ("Sections", ", ".join(prepared["section_labels"]))]
    if template.get("timestamps", True):
        meta.append(("Generated at", now_iso()))
    if template.get("footer"):
        meta.append(("Footer", template.get("footer")))
    if template.get("branding", True) and template.get("contact"):
        meta.append(("Contact", template.get("contact")))
    if prepared.get("unavailable"):
        labels = section_labels(report_type)
        meta.append(("Unavailable sections", ", ".join(labels.get(k, k) for k in prepared["unavailable"])))
    from reports.branding import append_branding, export_text
    text = export_text(_text_document(prepared, owner))
    if fmt == "txt":
        if template.get("branding", True):
            text = append_branding(text, owner=owner, report_type=title)
        doc = text.encode("utf-8")
    elif fmt == "pdf":
        from reports.pdf_report import text_report_pdf
        doc = text_report_pdf(
            title, text, target=prepared["target"], reference=prepared["reference"],
            owner=owner, scan_type=prepared["label"],
        )
    elif fmt == "csv":
        from reports.csv_report import branded_csv
        tables = list(prepared["tables"] or [])
        # Keep report identifiers and selected sections in the same clean
        # field/value data table.  Branding and contact details stay out of CSV.
        if tables and all(list(item[1]) == ["Type", "Field", "Value"] for item in tables):
            safe_meta = [
                ("meta", label, value) for label, value in meta
                if label not in ("Contact", "Footer")
            ]
            if safe_meta:
                tables.insert(0, ("REPORT METADATA", ["Type", "Field", "Value"], safe_meta))
        doc = branded_csv(
            tables or [("Report Data", ["Message"], [["No recorded data."]])],
            owner=owner if template.get("branding", True) else None,
            report_type=title, report_meta=meta,
        )
    else:
        from reports.xlsx_report import branded_xlsx
        sheets = []
        for title_row, headers, data_rows in prepared["tables"]:
            clean = re.sub(r"[^\w .-]", " ", str(title_row)).strip() or "Report Data"
            sheets.append((clean[:31], headers, data_rows))
        doc = branded_xlsx(
            sheets or [("Report Data", ["Message"], [["No recorded data."]])],
            owner=owner if template.get("branding", True) else None,
            report_type=title, report_meta=meta,
        )
    safe_ref = re.sub(r"[^A-Za-z0-9._-]", "_", str(prepared["reference"] or "report"))[:60]
    filename = "%s.%s" % (safe_ref, fmt)
    return doc, filename


def _store_report_file(report_id, filename, doc):
    base = Path(Config.DATABASE_PATH).parent / "report_files"
    base.mkdir(parents=True, exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", "%s-%s" % (report_id, filename))
    path = base / safe
    try:
        path.write_bytes(doc)
        return str(path)
    except Exception as exc:
        logger.warning("Report file retention failed: %s", exc)
        return None


async def generate_and_record(tg_id, report_type, fmt, scope="all", config=None,
                              owner_id=None, schedule_id=None):
    """Build a report, persist a READY record, and record FAILED on error."""
    db = await get_db()
    started = now_iso()
    report_id = "RPT-" + hashlib.sha1(
        ("%s:%s:%s" % (tg_id, now_iso(), report_id_seed())).encode("utf-8")
    ).hexdigest()[:12]
    prepared = None
    try:
        effective = dict(config or {})
        effective["format"] = str(fmt or effective.get("format") or "pdf").lower()
        prepared = await prepare_report(report_type, scope, effective)
        owner = await _owner_identity(owner_id if owner_id is not None else prepared.get("owner_id"))
        doc, filename = await build_document(prepared, owner=owner)
        storage_path = _store_report_file(report_id, filename, doc)
        await db.insert("report_records", {
            "report_id": report_id, "report_type": prepared["report_type"],
            "reference": prepared["reference"], "target": prepared["target"],
            "owner_telegram_id": tg_id, "format": effective["format"],
            "status": "READY", "filename": filename, "storage_path": storage_path,
            "config_json": json.dumps(prepared["config"]),
            "created_at": started, "generated_at": now_iso(),
        })
        await _record_export(tg_id, "SCHEDULED" if schedule_id else "REPORT",
                             effective["format"], prepared["reference"],
                             filename=filename, size=len(doc), started=started)
        try:
            from security.audit import log_audit
            await log_audit(tg_id, "report_generated", "report", report_id,
                            "%s %s · ref %s" % (prepared["label"], effective["format"], prepared["reference"]))
        except Exception:
            pass
        return {
            "ok": True, "report_id": report_id, "doc": doc, "filename": filename,
            "prepared": prepared, "report_type": prepared["report_type"],
            "format": effective["format"], "reference": prepared["reference"],
        }
    except Exception as exc:
        error = str(exc)[:500]
        try:
            await db.insert("report_records", {
                "report_id": report_id, "report_type": normalize_report_type(report_type) or str(report_type or "REPORT"),
                "reference": scope, "target": scope,
                "owner_telegram_id": tg_id, "format": str(fmt or "pdf").lower(),
                "status": "FAILED", "error": error, "created_at": started,
            })
        except Exception:
            logger.exception("Could not persist failed report record")
        try:
            await _record_export(tg_id, "SCHEDULED" if schedule_id else "REPORT",
                                 str(fmt or "pdf").lower(), scope,
                                 status="FAILED", error=error, started=started)
        except Exception:
            pass
        try:
            from bot.operations import record_failure
            await record_failure("REPORT", "Report generation failed: %s" % error,
                                 "report", report_id, tg_id, diagnostic=error)
        except Exception:
            pass
        return {"ok": False, "report_id": report_id, "error": error}


def report_id_seed():
    import uuid
    return uuid.uuid4().hex


async def _record_export(tg_id, export_type, fmt, ref, status="COMPLETED",
                         filename=None, size=None, error=None, started=None):
    db = await get_db()
    export_id = "EXP-" + hashlib.sha1(
        ("%s:%s:%s" % (tg_id, now_iso(), report_id_seed())).encode("utf-8")
    ).hexdigest()[:12]
    await db.insert("export_records", {
        "export_id": export_id, "export_type": export_type, "format": fmt,
        "requested_by": tg_id, "source_reference": ref, "status": status,
        "filename": filename, "file_size": size, "error": error,
        "created_at": started or now_iso(), "finished_at": now_iso(),
    })
    return export_id


async def load_report_file(report_row):
    """Return ``(bytes, filename, report_type)`` for an archived report.

    A safely retained file is preferred.  When no file was retained, the
    report is regenerated from its valid archive reference and saved config.
    """
    if not report_row or str(report_row.get("status") or "").upper() != "READY":
        return None, None, None
    filename = report_row.get("filename") or "report.pdf"
    storage_path = report_row.get("storage_path")
    if storage_path:
        try:
            path = Path(storage_path)
            if path.is_file():
                data = path.read_bytes()
                if data:
                    return data, filename, report_row.get("report_type")
        except Exception as exc:
            logger.warning("Stored report file could not be read: %s", exc)
    config = {}
    raw = report_row.get("config_json")
    if raw:
        try:
            loaded = json.loads(raw)
            if isinstance(loaded, dict):
                config = loaded
        except Exception:
            config = {}
    fmt = str(report_row.get("format") or config.get("format") or "pdf").lower()
    if fmt not in FORMATS:
        return None, None, None
    config["format"] = fmt
    scope = config.get("scope")
    if not scope:
        reference = str(report_row.get("reference") or "all")
        if ":" in reference:
            scope = reference
        elif reference.startswith("IMG-") or str(report_row.get("report_type") or "").upper() == "IMAGE_SCAN":
            scope = "image:%s" % reference
        elif reference.startswith("SCAN-"):
            scope = "scan:%s" % reference
        else:
            scope = reference
    try:
        prepared = await prepare_report(
            report_row.get("report_type"), scope, config,
        )
        owner = await _owner_identity(report_row.get("owner_telegram_id"))
        doc, built_filename = await build_document(prepared, owner=owner)
        return doc, filename or built_filename, prepared["report_type"]
    except Exception as exc:
        logger.warning("Archived report regeneration failed: %s", exc)
        return None, None, None
