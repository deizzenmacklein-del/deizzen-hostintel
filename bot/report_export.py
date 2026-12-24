"""Build downloadable report files with shared branding and owner identity."""
import logging

from bot.scan_cache import load_scan
from bot.user_identity import get_user_identity
from bot.ui import design
from reports.csv_report import (
    discovery_candidate_csv,
    discovery_csv,
    discovery_inspection_csv,
    host_scan_csv,
    image_scan_csv,
)
from reports.xlsx_report import (
    discovery_candidate_xlsx,
    discovery_inspection_xlsx,
    discovery_xlsx,
    host_scan_xlsx,
    image_scan_xlsx,
)
from reports.approved_export import subdomains_csv, subdomains_xlsx

logger = logging.getLogger(__name__)


def _report_title(kind):
    return {
        "HOST_SCAN": "Host Intelligence Report",
        "SNI_SCAN": "TLS & SNI Report",
        "WS_TEST": "WebSocket Report",
        "PORT_SCAN": "Port & Service Report",
        "DISCOVERY": "Subdomain Discovery Report",
        "IMAGE_SCAN": "Image Scanner Report",
    }.get(str(kind or "").upper(), "Scan Report")


def _scan_text(scan_result, kind, cached):
    from bot.handlers.scan_nav import section_pages
    if kind == "DISCOVERY":
        from bot.ui.discovery_view import full_report
        return full_report(scan_result)
    return "\n".join(section_pages(scan_result, "full", cached))


def _strip_own_signature(text):
    body = str(text or "").rstrip()
    if body.endswith(design.SIGNATURE):
        body = body[:-len(design.SIGNATURE)].rstrip()
    return body


def _build_pdf(scan_result, kind, job_id, owner, text):
    from reports.pdf_report import (
        discovery_pdf, host_scan_pdf, text_report_pdf,
    )
    if kind == "HOST_SCAN":
        try:
            return host_scan_pdf(
                scan_result, job_id=job_id, owner=owner,
                scan_type="Host Scanner",
            )
        except TypeError:
            return host_scan_pdf(scan_result, job_id=job_id)
        except Exception as e:
            logger.error("host pdf build failed: %s", e)
    if kind == "DISCOVERY":
        try:
            return discovery_pdf(scan_result, text, owner=owner)
        except TypeError:
            return discovery_pdf(scan_result, text)
        except Exception as e:
            logger.error("discovery pdf build failed: %s", e)
    target = (
        scan_result.get("host") or scan_result.get("target")
        or scan_result.get("hostname") or scan_result.get("endpoint") or "-"
    )
    try:
        return text_report_pdf(
            _report_title(kind), _strip_own_signature(text),
            target=target, reference=job_id, owner=owner,
            scan_type=_report_title(kind),
        )
    except TypeError:
        return text_report_pdf(
            _report_title(kind), _strip_own_signature(text),
            target=target, reference=job_id,
        )


async def build_scan_export(job_id, fmt, owner=None, cached=None):
    """Return ``(document_bytes, filename, report_text)`` for a stored scan.

    Supported download formats are PDF, CSV and Excel (.xlsx).
    """
    fmt = str(fmt or "pdf").lower()
    if fmt not in ("pdf", "csv", "xlsx"):
        fmt = "pdf"
    cached = cached or await load_scan(job_id)
    if not cached or not isinstance(cached.get("result"), dict):
        return None
    scan_result = cached["result"]
    if not scan_result.get("job_id"):
        scan_result = {**scan_result, "job_id": job_id}
    kind = str(cached.get("kind") or "HOST_SCAN").upper()
    if owner is None:
        owner = await get_user_identity(cached.get("user_id"))
    text = _scan_text(scan_result, kind, cached)
    if fmt == "pdf":
        doc = _build_pdf(scan_result, kind, job_id, owner, text)
    elif fmt == "csv":
        if kind == "DISCOVERY":
            doc = discovery_csv(scan_result, owner=owner)
        else:
            doc = host_scan_csv(
                scan_result, job_id=job_id, owner=owner, scan_type=kind,
            )
    elif fmt == "xlsx":
        if kind == "DISCOVERY":
            doc = discovery_xlsx(scan_result, owner=owner)
        else:
            doc = host_scan_xlsx(
                scan_result, job_id=job_id, owner=owner, scan_type=kind,
            )
    else:
        doc = _build_pdf(scan_result, kind, job_id, owner, text)
    return doc, "%s.%s" % (job_id, fmt), text


async def build_subdomain_export(job_id, fmt, cached=None):
    """Admin-only approved file with verified live subdomains for one scan."""
    fmt = str(fmt or "xlsx").lower()
    cached = cached or await load_scan(job_id)
    if not cached or not isinstance(cached.get("result"), dict):
        return None
    scan_result = cached["result"]
    if not scan_result.get("job_id"):
        scan_result = {**scan_result, "job_id": job_id}
    if fmt == "csv":
        doc = subdomains_csv(scan_result, job_id=job_id)
        filename = "%s-subdomains.csv" % job_id
    else:
        doc = subdomains_xlsx(scan_result, job_id=job_id)
        filename = "%s-subdomains.xlsx" % job_id
    return doc, filename, ""


async def build_discovery_export(payload, fmt, owner=None, text=None,
                                 candidate_number=None, batch=None, scans=None):
    """Build a discovery PDF, CSV or Excel document with the owner identity."""
    fmt = str(fmt or "pdf").lower()
    if fmt not in ("pdf", "csv", "xlsx"):
        fmt = "pdf"
    payload = payload if isinstance(payload, dict) else {}
    job_id = payload.get("job_id") or "discovery"
    if owner is None:
        owner = {"telegram_id": None}
    if candidate_number is not None:
        from bot.ui.discovery_view import candidate_full_report
        text = text or candidate_full_report(payload, candidate_number)
        filename = "%s-candidate-%s.%s" % (job_id, candidate_number, fmt)
    elif batch is not None:
        from bot.ui.discovery_view import inspection_report
        text = text or inspection_report(payload, batch, scans or {})
        filename = "%s-inspection.%s" % (job_id, fmt)
    else:
        from bot.ui.discovery_view import full_report
        text = text or full_report(payload)
        filename = "%s.%s" % (job_id, fmt)
    if fmt == "csv":
        if candidate_number is not None:
            doc = discovery_candidate_csv(payload, candidate_number, owner=owner)
        elif batch is not None:
            doc = discovery_inspection_csv(
                payload, batch, scans or {}, owner=owner,
            )
        else:
            doc = discovery_csv(payload, owner=owner)
    elif fmt == "xlsx":
        if candidate_number is not None:
            doc = discovery_candidate_xlsx(payload, candidate_number, owner=owner)
        elif batch is not None:
            doc = discovery_inspection_xlsx(
                payload, batch, scans or {}, owner=owner,
            )
        else:
            doc = discovery_xlsx(payload, owner=owner)
    elif fmt == "pdf":
        from reports.pdf_report import discovery_pdf
        try:
            doc = discovery_pdf(payload, text, owner=owner)
        except TypeError:
            doc = discovery_pdf(payload, text)
    else:
        from reports.pdf_report import discovery_pdf
        doc = discovery_pdf(payload, text, owner=owner)
    return doc, filename


async def build_image_export(scan, fmt, owner=None):
    """Build an Image Scanner PDF, CSV or Excel document."""
    fmt = str(fmt or "pdf").lower()
    if fmt not in ("pdf", "csv", "xlsx"):
        fmt = "pdf"
    from image_scanner import view
    scan = scan or {}
    if owner is None:
        owner = await get_user_identity(scan.get("user_telegram_id"))
    text = view.summary_report(scan)
    scan_id = scan.get("image_scan_id") or "image"
    if fmt == "csv":
        doc = image_scan_csv(scan, owner=owner)
    elif fmt == "xlsx":
        doc = image_scan_xlsx(scan, owner=owner)
    elif fmt == "pdf":
        from reports.pdf_report import text_report_pdf
        try:
            doc = text_report_pdf(
                "IMAGE INTELLIGENCE REPORT", _strip_own_signature(text),
                target=scan.get("filename") or "image", reference=scan_id,
                owner=owner, scan_type="Image Scanner",
            )
        except TypeError:
            doc = text_report_pdf(
                "IMAGE INTELLIGENCE REPORT", _strip_own_signature(text),
                target=scan.get("filename") or "image", reference=scan_id,
            )
    else:
        from reports.pdf_report import text_report_pdf
        doc = text_report_pdf(
            "IMAGE INTELLIGENCE REPORT", _strip_own_signature(text),
            target=scan.get("filename") or "image", reference=scan_id,
            owner=owner, scan_type="Image Scanner",
        )
    return doc, "%s.%s" % (scan_id, fmt)
