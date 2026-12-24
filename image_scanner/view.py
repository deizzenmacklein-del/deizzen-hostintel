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


def auto_upload_text():
    return "\n".join([
        design.category("⚡", "Image Scanner · Automatic Scan"), "",
        design.note("Send one image. OCR extracts the targets, then the bot investigates them."),
        design.note("Selected hosts run through Host Scanner (up to 10 per batch)."),
        design.note("Root domains come only from those selected hosts (up to 3 per batch)."),
        design.note("You receive one consolidated investigation summary."),
        "",
        design.note("Nothing is assumed alive: each host needs real evidence."),
    ])


def processing_text(scan_id, filename, percent, stage):
    return "\n".join([
        design.category(IMAGE_GLYPH, "Image Scanner · Processing"), "",
        design.field("Scan reference", scan_id),
        design.field("Image", filename or "image"),
        f"{design.progress_bar(percent)}  {percent}%",
        design.field("Current activity", stage),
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
    links = scan.get("links") or []
    selected = [item for item in targets if item.get("selected")]
    scanned = [link for link in links if link.get("kind") == "HOST_SCAN"]
    discovered = [link for link in links if link.get("kind") == "DISCOVERY"]
    host_completed = len([link for link in scanned if str(link.get("status")).upper() == "COMPLETED"])
    host_failed = len([link for link in scanned if str(link.get("status")).upper() in ("FAILED", "ERROR", "CANCELLED", "INTERRUPTED")])
    host_partial = len([link for link in scanned if str(link.get("status")).upper() == "PARTIAL"])
    host_waiting = len([link for link in scanned if str(link.get("status")).upper() in ("RUNNING", "PENDING")])
    host_scanned = host_completed + host_failed + host_partial
    discovery_completed = len([link for link in discovered if str(link.get("status")).upper() == "COMPLETED"])
    discovery_failed = len([link for link in discovered if str(link.get("status")).upper() in ("FAILED", "ERROR", "CANCELLED", "INTERRUPTED")])
    discovery_partial = len([link for link in discovered if str(link.get("status")).upper() == "PARTIAL"])
    discovery_waiting = len([link for link in discovered if str(link.get("status")).upper() in ("RUNNING", "PENDING")])
    hostnames = len([item for item in targets if item.get("host_type") in (
        "hostname", "subdomain", "root domain",
    )])
    lines = [
        design.category(emoji, title), "",
        design.category("🧾", "Extraction Summary"),
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Image", scan.get("filename") or "image"),
        design.status_field("Status", status),
        design.field("OCR extraction", "COMPLETED" if scan.get("extracted_text") else "NO TEXT"),
        design.field("OCR characters", len(scan.get("extracted_text") or "")),
        design.field("Extracted hostnames", hostnames),
        design.field("Root domains", len(roots)),
        design.field("IP addresses", scan.get("ip_count") or 0),
        "",
        design.category("🎯", "Target Selection"),
        design.field("Selected targets", len(selected)),
        design.field("Remaining targets", max(0, len(targets) - len(selected))),
        design.field("Total targets", len(targets)),
        "",
        design.category("🖥️", "Host Scan Progress"),
        design.field("Scans run", len(scanned)),
        design.field("Scanned", host_scanned),
        design.field("Successful", host_completed),
        design.field("Failed", host_failed + host_partial),
        design.field("Waiting", host_waiting),
        "",
        design.category("🔎", "Discovery Progress"),
        design.field("Discovery runs", len(discovered)),
        design.field("Completed", discovery_completed),
        design.field("Failed", discovery_failed + discovery_partial),
        design.field("Waiting", discovery_waiting),
        design.field("Linked", len(links)),
    ]
    if not scan.get("ip_count") and not scanned and not discovered:
        lines.append(design.note(
            "Zero IP addresses extracted. Host resolution is not part of OCR; "
            "select targets and run a host scan to resolve them."
        ))
    if not scanned and not discovered:
        if status in ("PROCESSING", "RUNNING"):
            lines.append(design.note(
                "An investigation is still running; results may be incomplete."
            ))
        else:
            lines.append(design.note(
                "Extraction only: no host scan or discovery has run yet."
            ))
    elif discovered and not scanned:
        lines.append(design.note(
            "Discovery has run. Host scanning has not run yet."
        ))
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
        lines += [
            "",
            design.field("Selected for scanning", "%d / %d" % (len(selected), len(targets))),
            design.note("Open Extracted Targets to select the hosts you want to investigate."),
            design.note("Choose Scan Selected, Scan All, or Discover Subdomains."),
            design.note("One batch inspects up to 10 hosts; discovery handles 3 roots."),
        ]
    return "\n".join(lines)


def targets_text(scan, page=1, per_page=8):
    targets = scan.get("targets") or []
    total = max(1, (len(targets) + per_page - 1) // per_page)
    page = min(max(1, int(page or 1)), total)
    start = (page - 1) * per_page
    shown = targets[start:start + per_page]
    roots = discovery_roots(targets)
    grouped = group_targets_by_root(targets)
    hostnames = len([t for t in targets if t.get("host_type") in ("hostname", "subdomain", "root domain")])
    urls = len([t for t in targets if t.get("path") or str(t.get("original") or "").lower().startswith(("http://", "https://"))])
    ipv4 = len([t for t in targets if t.get("host_type") == "ipv4"])
    ipv6 = len([t for t in targets if t.get("host_type") == "ipv6"])
    selected = len([t for t in targets if t.get("selected")])
    lines = [
        design.category(TARGET_GLYPH, "Extracted Targets"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Image", scan.get("filename") or "image"),
        design.field("Total targets", len(targets)),
        design.field("Root domains", len(roots)),
        design.field("Hostnames", hostnames),
        design.field("URLs", urls),
        design.field("IPv4", ipv4),
        design.field("IPv6", ipv6),
        design.field("Selected", "%d / %d" % (selected, len(targets))),
        design.field("Page", "%d/%d" % (page, total)),
        "",
    ]
    if not shown:
        lines.append(design.warning("No targets were extracted from this image."))
    for item in shown:
        selected_mark = "☑️" if item.get("selected") else "⬜"
        lines += [
            design.bullet("%s %s" % (selected_mark, _target_short(item))),
            design.note(
                "  %s · %s · %s" % (
                    item.get("original") or "-",
                    item.get("validation") or "UNVERIFIED",
                    item.get("classification") or "-",
                )
            ),
        ]
    if roots:
        lines += ["", design.category("🌐", "Root-domain groups")]
        for root in roots:
            hosts = grouped.get(root) or []
            lines.append(design.bullet(
                "%s: %s" % (root, ", ".join(str(h.get("normalized")) for h in hosts))
            ))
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


def _history_title(row):
    roots = list(row.get("root_domains") or [])
    if not roots:
        return "Image Scan — (no public domain)"
    if len(roots) == 1:
        return "Image Scan — (%s)" % roots[0]
    return "Image Scan — (%s + %d more)" % (roots[0], len(roots) - 1)


def _friendly_date(value):
    raw = str(value or "").strip()
    if not raw:
        return design.UNKNOWN
    months = (
        "January", "February", "March", "April", "May", "June",
        "July", "August", "September", "October", "November", "December",
    )
    try:
        from datetime import datetime
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return "%d %s %d" % (parsed.day, months[parsed.month - 1], parsed.year)
    except (ValueError, TypeError):
        return raw[:10]


def _status_line(status):
    key = str(status or "UNKNOWN").upper()
    glyph = {
        "COMPLETED": "✅", "PARTIAL": "⚠️", "FAILED": "❌",
        "CANCELLED": "⛔", "INTERRUPTED": "⚠️", "NO_TARGETS": "⚠️",
        "RUNNING": "⏳", "PROCESSING": "⏳",
    }.get(key, "ℹ️")
    return glyph, key


def history_text(rows, page, pages, total):
    lines = [
        design.category("🗂️", "Image Scan History"), "",
        design.field("Scans", "%d · page %d/%d" % (total, page, pages)),
        "",
    ]
    if not rows:
        lines.append(design.note("No image scans yet. Send a screenshot to start one."))
    for index, row in enumerate(rows, start=1):
        glyph, status = _status_line(row.get("status"))
        count = int(row.get("target_count") or 0)
        targets_word = "target" if count == 1 else "targets"
        lines.append("%d. 📷 %s" % (index, _history_title(row)))
        lines.append("   %s %s · %d %s" % (glyph, status, count, targets_word))
        lines.append("   📅 %s" % _friendly_date(row.get("created_at")))
        lines.append(design.note("   Ref: %s" % row.get("image_scan_id")))
        lines.append("")
    return "\n".join(lines).rstrip()


def results_text(scan):
    links = scan.get("links") or []
    targets = scan.get("targets") or []
    lines = [
        design.category("📊", "Scan Results"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Image", scan.get("filename") or "image"),
        design.status_field("Status", scan.get("status")),
        design.field("Extracted targets", len(targets)),
        design.field("Root domains", len(discovery_roots(targets))),
        "",
        design.category("🖼️", "Image Extraction"),
        design.bullet("%d target(s) extracted · %d root domain(s)" % (
            len(targets), len(discovery_roots(targets)),
        )),
    ]
    kinds = (("HOST_SCAN", "🖥️ Host Scanner"), ("DISCOVERY", "🌐 Subdomain Discovery"))
    for kind, title in kinds:
        rows = [link for link in links if link.get("kind") == kind]
        lines += ["", design.category("🔗", title)]
        if not rows:
            lines.append(design.note("Not investigated."))
            continue
        for link in rows:
            lines.append(design.bullet(
                "%s · %s · %s" % (
                    link.get("target") or "-", link.get("reference"), link.get("status"),
                )
            ))
    lines.append("")
    lines.append(design.note("Open an investigation reference below for its full report."))
    lines.append(design.note("Image Reports and Image Scan History are in the menu below."))
    return "\n".join(lines)


def reports_text(scan):
    return "\n".join([
        design.category("📄", "Image Reports"), "",
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Image", scan.get("filename") or "image"),
        design.status_field("Status", scan.get("status")),
        design.field("Linked investigations", len(scan.get("links") or [])),
        "",
        design.note("The report contains extraction evidence and linked investigation references."),
        design.note("Choose PDF, CSV or Excel XLSX to download this scan's report."),
    ])


def settings_text(settings):
    available, detail = ocr_available()
    return "\n".join([
        design.category("⚙️", "Image Scanner Settings"), "",
        design.field("OCR engine", detail),
        design.field("Engine status", "READY" if available else "UNAVAILABLE"),
        design.field("Address-bar OCR pass", "ON" if settings.get("top_region") else "OFF"),
        design.field("Image limit", "%d MP · %d MB" % (MAX_PIXELS // 1_000_000, MAX_BYTES // (1024 * 1024))),
        "",
        design.category("🔤", "Address-bar OCR pass"),
        design.bullet("ON: an additional OCR pass reads the top 30% of the image at a larger size, so browser address bars are read even when page text is small."),
        design.bullet("OFF: that separate pass is skipped; OCR still runs on the full image."),
        design.note("Scope: this account only. The next image scan uses the saved value."),
    ])


def summary_report(scan):
    """A complete, copyable image intelligence report for the PDF view."""
    targets = scan.get("targets") or []
    links = scan.get("links") or []
    grouped = group_targets_by_root(targets)
    public_roots = set(discovery_roots(targets))
    grouped = {root: hosts for root, hosts in grouped.items() if root in public_roots}
    text = scan.get("extracted_text") or ""
    root_domains = discovery_roots(targets)
    hostnames = len([t for t in targets if t.get("host_type") in ("hostname", "subdomain", "root domain")])
    urls = len([t for t in targets if t.get("path") or str(t.get("original") or "").lower().startswith(("http://", "https://"))])
    ipv4 = len([t for t in targets if t.get("host_type") == "ipv4"])
    ipv6 = len([t for t in targets if t.get("host_type") == "ipv6"])
    lines = [
        "🖼️ DEIZZEN HOSTINTEL",
        "🖼️ IMAGE INTELLIGENCE REPORT",
        design.SIGNATURE,
        design.RULE,
        "",
        design.category("🧾", "Section 1 - General Information"),
        design.field("Scan reference", scan.get("image_scan_id")),
        design.field("Scan date", scan.get("created_at") or "Data unavailable"),
        design.field("Completed", scan.get("finished_at") or "Not completed"),
        design.field("Scan owner", scan.get("user_telegram_id") or "Data unavailable"),
        design.field("Overall status", scan.get("status")),
        design.field("Image", scan.get("filename") or "image"),
        design.field("MIME type", scan.get("mime_type") or "-"),
        design.field("Image size", "%s x %s" % (scan.get("width") or "-", scan.get("height") or "-")),
        design.field("File size", "%s bytes" % (scan.get("size_bytes") or 0)),
        "",
        design.category("📊", "Section 2 - Scan Statistics"),
        design.field("Total extracted targets", len(targets)),
        design.field("Total root domains", len(root_domains)),
        design.field("Hostnames", hostnames),
        design.field("URLs", urls),
        design.field("IPv4 addresses", ipv4),
        design.field("IPv6 addresses", ipv6),
        design.field("Investigated hosts", len([l for l in links if l.get("kind") == "HOST_SCAN"])),
        design.field("Discovery operations", len([l for l in links if l.get("kind") == "DISCOVERY"])),
        design.field("Extracted characters", len(text)),
        "",
        design.category("🎯", "Section 3 - Extracted Intelligence"),
        design.category("🌐", "Extracted domains and URLs"),
    ]
    if not targets:
        lines.append("- ❔ No host, URL or IP address was extracted.")
    for item in targets:
        lines += [
            "🎯 %s. %s" % (item.get("target_number"), item.get("normalized")),
            "   🔤 Original: %s" % (item.get("original") or "-"),
            "   🧩 Type: %s | 🌐 Root: %s | 🗺️ Path: %s" % (
                item.get("host_type") or "-", item.get("root_domain") or "-",
                item.get("path") or "-",
            ),
            "   📊 Confidence: %s | ✅ Validation: %s | 🏷️ Classification: %s" % (
                _confidence(item.get("confidence")), item.get("validation") or "-",
                item.get("classification") or "-",
            ),
        ]
    lines += ["", design.category("🏷️", "Root-domain classification")]
    if not grouped:
        lines.append("- ❔ No public root domain groups.")
    for root, hosts in grouped.items():
        lines.append("- 🌐 %s: %s" % (root, ", ".join(str(h.get("normalized")) for h in hosts)))
    lines += ["", design.category("🖥️", "Section 4 - Host Investigation")]
    host_links = [l for l in links if l.get("kind") == "HOST_SCAN"]
    if not host_links:
        lines.append("- ❔ Not investigated.")
    for link in host_links:
        lines.append("- 🖥️ %s | 🆔 Reference: %s | 📋 Status: %s" % (
            link.get("target") or "-", link.get("reference"), link.get("status"),
        ))
    lines += ["", design.category("🔎", "Section 5 - Subdomain Discovery")]
    discovery_links = [l for l in links if l.get("kind") == "DISCOVERY"]
    if not discovery_links:
        lines.append("- ❔ Not investigated.")
    for link in discovery_links:
        lines.append("- 🔎 Root domain: %s | 🆔 Reference: %s | 📋 Status: %s" % (
            link.get("target") or "-", link.get("reference"), link.get("status"),
        ))
    lines += [
        "",
        design.category("🏢", "Section 6 - Provider Intelligence"),
        "- ℹ️ Provider relationships are reported inside each linked investigation; unverified candidates are not provider findings.",
        "",
        design.category("⚠️", "Section 7 - Failed and Partial Investigations"),
    ]
    problem = [l for l in links if str(l.get("status")).upper() in ("FAILED", "PARTIAL", "CANCELLED", "INTERRUPTED")]
    if not problem:
        lines.append("- ✅ None recorded.")
    for link in problem:
        lines.append("- ⚠️ %s | 🎯 %s | 🆔 %s | 📋 %s" % (
            link.get("kind"), link.get("target") or "-",
            link.get("reference"), link.get("status"),
        ))
    lines += ["", design.category("🏁", "Section 8 - Final Summary"),
        design.field("Overall result", scan.get("status")),
        design.field("Extracted targets", len(targets)),
        design.field("Completed host investigations", len([l for l in host_links if l.get("status") == "COMPLETED"])),
        design.field("Outstanding investigations", len([l for l in links if str(l.get("status")).upper() in ("RUNNING", "PENDING", "PARTIAL", "INTERRUPTED")])),
        design.note("Recommended next action: open a linked investigation report for its evidence, or run Host Scanner on selected targets."),
    ]
    text_label = "📝 EXTRACTED OCR TEXT"
    if len(text) > 6000:
        text_label += " (FIRST 6000 CHARACTERS)"
    lines += ["", text_label, text[:6000] or "-"]
    lines += ["", design.SIGNATURE]
    return "\n".join(lines)
