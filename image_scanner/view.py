"""Telegram presentation for the Image Scanner.

Every value on these screens comes from the stored OCR result.  The module
never invents a host, a confidence score or a scan status, and it keeps the
image scan separate from the Host Scanner and Subdomain Discovery reports.
"""
from bot.ui import design
from image_scanner.targets import discovery_roots, group_targets_by_root
from image_scanner.ocr import MAX_BYTES, MAX_PIXELS, ocr_available

IMAGE_GLYPH = "🖼️"
TARGET_GLYPH = "🎯"


def menu_text():
    available, detail = ocr_available()
    lines = [
        design.category(IMAGE_GLYPH, "Image Scanner"), "",
        design.note("Extract hosts and URLs from a screenshot, then investigate them."),
        design.field("OCR engine", detail),
        design.field("Engine status", "READY" if available else "UNAVAILABLE"),
        design.field("Accepted", "PNG · JPEG · WEBP · BMP · GIF · TIFF"),
        design.field("Image limit", "%d MP · %d MB" % (MAX_PIXELS // 1_000_000, MAX_BYTES // (1024 * 1024))),
        "",
        design.note("Send a screenshot directly, or choose Upload Image first."),
        design.note("Address-bar text gets a dedicated OCR pass."),
    ]
    return "\n".join(lines)


def upload_text():
    return "\n".join([
        design.category(IMAGE_GLYPH, "Image Scanner · Upload"), "",
        design.note("Send one image containing a website address, hostname or IP."),
        design.note("Browser address bars, tabs, terminals and login pages all work."),
        design.field("Example", "a screenshot with several website addresses"),
        "",
        design.note("OCR starts automatically after the image is received."),
    ])


def processing_text(scan_id, filename, percent, stage):
    return "\n".join([
        design.category(IMAGE_GLYPH, "Image Scanner · Processing"), "",
        design.field("Scan reference", scan_id),
        design.field("Image", filename or "image"),
        f"{design.progress_bar(percent)}  {percent}%",
        design.note("Current activity: %s" % stage),
    ])


def cancelled_text(scan):
    return "\n".join([
        design.category(design.GLYPH["cancel"], "Image Scan Cancelled"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Image", scan.get("filename") or "image"),
        design.field("Status", "CANCELLED"),
        "",
        "The image scan stopped. No completed report was generated.",
        "You can upload another image or return to the dashboard.",
    ])


def _confidence(value):
    try:
        return "%d%%" % round(float(value) * 100)
    except (TypeError, ValueError):
        return design.UNKNOWN


def _target_short(item):
    number = item.get("target_number")
    host = item.get("normalized") or "-"
    kind = item.get("host_type") or "hostname"
    return "%s. %s · %s · %s" % (number, host, kind, _confidence(item.get("confidence")))


def result_text(scan):
    targets = scan.get("targets") or []
    roots = discovery_roots(targets)
    status = str(scan.get("status") or "COMPLETED").upper()
    if status == "CANCELLED":
        emoji, title = design.GLYPH["cancel"], "Image Scan Cancelled"
    elif status == "FAILED":
        emoji, title = design.GLYPH["bad"], "Image Scan Failed"
    elif status == "INTERRUPTED":
        emoji, title = design.GLYPH["warning"], "Image Scan Interrupted"
    elif status in ("PROCESSING", "RUNNING"):
        emoji, title = design.GLYPH["scan"], "Image Scan In Progress"
    elif status == "NO_TARGETS":
        emoji, title = design.GLYPH["warning"], "Image Scan Found No Targets"
    else:
        emoji, title = design.GLYPH["done"], "Image Scan Completed"
    lines = [
        design.category(emoji, title), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Image", scan.get("filename") or "image"),
        design.field("Status", status),
        design.field("Targets", len(targets)),
        design.field("Root domains", len(roots)),
        design.field("IP addresses", scan.get("ip_count") or 0),
        design.field("OCR characters", len(scan.get("extracted_text") or "")),
    ]
    if status == "CANCELLED":
        lines.append(design.note(
            "Partial evidence only; the extraction did not complete."
        ))
    elif status in ("PROCESSING", "RUNNING"):
        lines.append(design.note(
            "An investigation is still running; results may be incomplete."
        ))
    lines += ["", design.category(TARGET_GLYPH, "Extracted Targets")]
    if not targets:
        lines += [
            design.warning("No hostname, URL or IP address was readable."),
            design.note("Try a sharper screenshot with the address bar visible."),
        ]
    else:
        for item in targets[:12]:
            lines.append(design.bullet(_target_short(item)))
        if len(targets) > 12:
            lines.append(design.note(
                "Showing 12 of %d targets. Open Extracted Hosts for the full list." % len(targets)
            ))
        selected = [item for item in targets if item.get("selected")]
        lines += [
            "",
            design.field("Selected for scanning", len(selected)),
            design.note("Choose Scan Selected Hosts, Scan All Hosts, or Discover Subdomains."),
            design.note("One batch inspects up to 10 hosts; discovery handles 3 roots."),
        ]
    return "\n".join(lines)


def targets_text(scan, page=1, per_page=8):
    targets = scan.get("targets") or []
    total = max(1, (len(targets) + per_page - 1) // per_page)
    page = min(max(1, int(page or 1)), total)
    start = (page - 1) * per_page
    shown = targets[start:start + per_page]
    lines = [
        design.category(TARGET_GLYPH, "Extracted Hosts"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Targets", "%d · page %d/%d" % (len(targets), page, total)),
        "",
    ]
    if not shown:
        lines.append(design.warning("No targets were extracted from this image."))
    for item in shown:
        selected = "☑️" if item.get("selected") else "⬜"
        lines += [
            design.bullet("%s %s" % (selected, _target_short(item))),
            design.note(
                "  %s · %s · %s" % (
                    item.get("original") or "-",
                    item.get("validation") or "UNVERIFIED",
                    item.get("classification") or "-",
                )
            ),
        ]
    return "\n".join(lines)


def target_detail_text(scan, item):
    occurrences = item.get("occurrences") or []
    lines = [
        design.category(TARGET_GLYPH, "Image Target"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Hostname", item.get("normalized")),
        design.field("Original", item.get("original")),
        design.field("Host type", item.get("host_type")),
        design.field("Root domain", item.get("root_domain")),
        design.field("Path", item.get("path") or "-"),
        design.field("OCR confidence", _confidence(item.get("confidence"))),
        design.field("Validation", item.get("validation")),
        design.field("Classification", item.get("classification")),
        design.field("Selected", "YES" if item.get("selected") else "NO"),
        design.field("OCR evidence", "%d line(s)" % len(occurrences)),
    ]
    for occurrence in occurrences[:3]:
        lines.append(design.note(
            "%s · %s confidence" % (
                occurrence.get("source") or "image text",
                _confidence(occurrence.get("confidence")),
            )
        ))
    lines += [
        "",
        design.note("A validated hostname is not proof that the service is online."),
        design.note("Run Host Scanner for live DNS, HTTP, TLS, ports and redirect evidence."),
    ]
    return "\n".join(lines)


def roots_text(scan):
    targets = scan.get("targets") or []
    grouped = group_targets_by_root(targets)
    roots = discovery_roots(targets)
    lines = [
        design.category(design.GLYPH["discovery"], "Image · Root Domains"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Eligible roots", len(roots)),
        "",
    ]
    if not roots:
        lines += [
            design.warning("No public root domain is available for discovery."),
            design.note("IP addresses and local hotspot names use Host Scanner only."),
        ]
    else:
        for index, root in enumerate(roots, start=1):
            hosts = grouped.get(root) or []
            lines.append(design.bullet("%d. %s · %d host(s)" % (index, root, len(hosts))))
        lines += [
            "",
            design.note("Discovery starts a separate Subdomain Discovery session per root."),
            design.note("Batch limit: 3 roots per action."),
        ]
    return "\n".join(lines)


def history_text(rows, page, pages, total):
    lines = [
        design.category(design.GLYPH["history"], "Image Scan History"), "",
        design.field("Scans", "%d · page %d/%d" % (total, page, pages)),
        "",
    ]
    if not rows:
        lines.append(design.note("No image scans yet. Send a screenshot to start one."))
    for row in rows:
        lines.append(design.bullet(
            "%s · %s · %s · %s" % (
                row.get("image_scan_id"), row.get("filename") or "image",
                row.get("status") or "UNKNOWN", row.get("created_at") or "-",
            )
        ))
        lines.append(design.note("  %s target(s)" % (row.get("target_count") or 0)))
    return "\n".join(lines)


def settings_text(settings):
    available, detail = ocr_available()
    return "\n".join([
        design.category("⚙️", "Image Scanner Settings"), "",
        design.field("OCR engine", detail),
        design.field("Engine status", "READY" if available else "UNAVAILABLE"),
        design.field("Address-bar pass", "ON" if settings.get("top_region") else "OFF"),
        design.field("Image limit", "%d MP · %d MB" % (MAX_PIXELS // 1_000_000, MAX_BYTES // (1024 * 1024))),
        "",
        design.note("The address-bar pass OCRs the top of the image at a larger size."),
        design.note("Turning it off can speed up full-page screenshots."),
    ])


def summary_report(scan):
    """A complete, copyable image intelligence report for TXT and PDF."""
    targets = scan.get("targets") or []
    links = scan.get("links") or []
    grouped = group_targets_by_root(targets)
    public_roots = set(discovery_roots(targets))
    grouped = {root: hosts for root, hosts in grouped.items() if root in public_roots}
    text = scan.get("extracted_text") or ""
    lines = [
        "DEIZZEN HOSTINTEL - IMAGE INTELLIGENCE REPORT",
        "",
        "IMAGE SCAN",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Status", scan.get("status")),
        design.field("Image", scan.get("filename") or "image"),
        design.field("MIME type", scan.get("mime_type") or "-"),
        design.field("Image size", "%s x %s" % (scan.get("width") or "-", scan.get("height") or "-")),
        design.field("File size", "%s bytes" % (scan.get("size_bytes") or 0)),
        design.field("Submitted", scan.get("created_at")),
        design.field("Completed", scan.get("finished_at") or "-"),
        design.field("Extracted characters", len(text)),
        design.field("Targets", len(targets)),
        design.field("Root domains", len(discovery_roots(targets))),
        design.field("Selected method", scan.get("selected_method") or "-"),
        "",
        "EXTRACTED TARGETS",
    ]
    if not targets:
        lines.append("- No host, URL or IP address was extracted.")
    for item in targets:
        lines += [
            "%s. %s" % (item.get("target_number"), item.get("normalized")),
            "   Original: %s" % (item.get("original") or "-"),
            "   Type: %s | Root: %s | Path: %s" % (
                item.get("host_type") or "-", item.get("root_domain") or "-",
                item.get("path") or "-",
            ),
            "   Confidence: %s | Validation: %s | Classification: %s" % (
                _confidence(item.get("confidence")), item.get("validation") or "-",
                item.get("classification") or "-",
            ),
        ]
    lines += ["", "ROOT DOMAIN GROUPS"]
    if not grouped:
        lines.append("- No public root domain groups.")
    for root, hosts in grouped.items():
        lines.append("- %s: %s" % (root, ", ".join(str(h.get("normalized")) for h in hosts)))
    lines += ["", "LINKED INVESTIGATIONS"]
    if not links:
        lines.append("- No Host Scanner or Subdomain Discovery run was started.")
    for link in links:
        lines.append(
            "- %s | %s | %s | %s" % (
                link.get("kind"), link.get("target") or "-",
                link.get("reference"), link.get("status"),
            )
        )
    text_label = "EXTRACTED OCR TEXT"
    if len(text) > 6000:
        text_label += " (FIRST 6000 CHARACTERS)"
    lines += ["", text_label, text[:6000] or "-"]
    lines += ["", design.SIGNATURE]
    return "\n".join(lines)
