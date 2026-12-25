"""Running a host scan."""
from bot.ui.emoji import get as _emoji_get
import logging
import time
from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes
from database.db import get_db, now_iso
from bot.ui import design
from bot.ui.formatting import render, render_pages
from scanner.host_scanner.host_scanner import scan_host, format_host_report
from bot.scan_cache import store_scan
from bot.handlers.scan_nav import (
    exec_summary, scan_completion_summary, host_state_line, host_is_dead,
)
from bot.keyboards.scan_nav_kb import scan_result_menu
from bot.keyboards.user_kb import back_to_user_menu, scan_running_kb
from bot.ui.subdomain_view import isp_ledger_alert
from registry.registry import update_from_scan
from bot.handlers.scan_ref import new_scan_ref
from workers.foreground_jobs import register_foreground_job, unregister_foreground_job

logger = logging.getLogger(__name__)


async def _notify_scan(tg_id, job_id, scan_type, target, status):
    try:
        from notifications.centre import notify_scan_lifecycle
        await notify_scan_lifecycle(tg_id, job_id, scan_type, target, status)
    except Exception as e:
        logger.debug("scan lifecycle notification skipped: %s", e)


def _job_id():
    return new_scan_ref()


async def _send_isp_ledger_alert(update, tg_id, scan):
    """One separate alert for a verified ISP Ledger finding.

    The notification centre row is the duplicate guard: the same verified
    finding is never alerted twice, while the evidence stays in the scan and
    the centre for investigation.
    """
    finding = scan.get("isp_ledger") or {}
    text = isp_ledger_alert(finding)
    if not text:
        return
    is_new = True
    try:
        from notifications.centre import DISCOVERY_UPDATES, add
        is_new = await add(
            tg_id, DISCOVERY_UPDATES, "isp_ledger_finding",
            subject=finding.get("host"),
            detail="HTTP %s via %s" % (
                finding.get("http_status"), finding.get("verified_via"),
            ),
            dedupe_key="isp_ledger:%s" % str(finding.get("host") or "").lower(),
        )
    except Exception as e:
        logger.error("ISP Ledger notification failed: %s", e)
    if not is_new:
        return
    try:
        message = getattr(update, "effective_message", None) or getattr(update, "message", None)
        await message.reply_text(render(text), parse_mode="HTML")
    except Exception as e:
        logger.error("ISP Ledger alert send failed: %s", e)


def scan_options(mode, cats):
    """Map the chosen mode to the live checks that should run.

    Automatic and bulk scans run the comprehensive set.  A custom scan runs
    only the categories the user selected, so one category never silently
    forces every other category to run.
    """
    selected = set(cats or [])
    if mode in ("auto", "bulk") or (mode != "custom" and not selected):
        return {
            "dns": True, "http": True, "ip": True, "server": True,
            "ports": True, "subdomains": True,
        }
    if mode == "custom" and not selected:
        return {
            "dns": False, "http": False, "ip": False, "server": False,
            "ports": False, "subdomains": False,
        }
    return {
        "dns": "dns" in selected,
        "http": "http" in selected,
        "ip": "ip" in selected,
        "server": "server" in selected,
        "ports": "ports" in selected,
        "subdomains": "subdomains" in selected,
    }


def _discovery_back_markup(origin):
    """Failure/cancel navigation for a Discovery-originated scan."""
    from bot.keyboards.user_kb import (
        BACK_SECTION, MAIN_DASHBOARD, back_row,
    )
    rows = [
        back_row(),
        [InlineKeyboardButton(
            BACK_SECTION,
            callback_data=(origin or {}).get("back_callback") or "user:usermenu",
        )],
        [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
    ]
    return InlineKeyboardMarkup(rows)


def _image_back_markup(origin):
    """Failure/cancel navigation for an Image Scanner-originated scan."""
    back = (origin or {}).get("back_callback") or "user:image"
    if str(back).startswith("image:open:"):
        back = "user:image"
    return InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('navigation.back', '↩️') + " Back to Image Scanner"),
            callback_data=back,
        )],
        [InlineKeyboardButton(
            (_emoji_get('navigation.dashboard', '🏠') + " Back to Main Dashboard"),
            callback_data="user:menu",
        )],
    ])


async def run_single_scan(update, context, target, mode, cats, job_id=None,
                          discovery_origin=None, image_origin=None):
    tg_id = update.effective_user.id
    message = getattr(update, "effective_message", None) or update.message
    job_id = job_id or _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id,
        "user_telegram_id": tg_id,
        "scan_type": "HOST_SCAN",
        "target": target,
        "status": "RUNNING",
        "mode": mode,
        "options": ",".join(cats),
        "created_at": now_iso(),
        "started_at": now_iso(),
        "cancel_flag": 0,
        "cancelled_at": None,
        "cancelled_by": None,
        "cancel_reason": None,
    })
    register_foreground_job(job_id)
    state = {"percent": 0, "stage": "starting direct checks", "last": 0.0}

    def _progress_text():
        return "\n".join([
            design.category(design.GLYPH["scan"], "Host Scanner"), "",
            design.field("Target", target),
            f"{design.progress_bar(state['percent'])}  {state['percent']}%",
            design.note(f"{_emoji_get('ui.current_activity_64afa9', '🔎')} Current activity: {state['stage']}"),
        ])

    async def report(percent, stage):
        """Edit one message with real stage progress; never invent a stage."""
        state["percent"] = max(state["percent"], int(percent))
        state["stage"] = stage
        now = time.monotonic()
        if state["last"] and now - state["last"] < 1.2:
            return
        state["last"] = now
        try:
            await msg.edit_text(
                render(_progress_text()),
                parse_mode="HTML",
                reply_markup=scan_running_kb(job_id, "host"),
            )
        except Exception as e:
            logger.debug("progress update skipped: %s", e)

    msg = await message.reply_text(
        render(_progress_text()),
        parse_mode="HTML",
        reply_markup=scan_running_kb(job_id, "host"),
    )
    try:
        scan = await scan_host(
            target, mode=mode, options=scan_options(mode, cats),
            job_id=job_id, progress=report,
        )
        if str(scan.get("status") or "").upper() == "ERROR":
            # A rejected target or a blocked private address is not a
            # completed report.  Store the failed state and do not create a
            # host result row, registry entry or completion notice.
            error_text = "; ".join(
                str(item) for item in (scan.get("errors") or [])
                if str(item).strip()
            ) or "The target could not be scanned."
            await db.update(
                "scan_jobs",
                {"status": "FAILED", "finished_at": now_iso(), "error": error_text[:500]},
                "job_id=?", (job_id,),
            )
            await _notify_scan(tg_id, job_id, "HOST_SCAN", target, "FAILED")
            try:
                await msg.edit_text(
                    render("\n".join([
                        design.category(design.GLYPH["bad"], "Scan Failed"), "",
                        design.field("Target", target),
                        design.field("Scan ID", job_id),
                        design.warning(error_text[:300]),
                        "",
                        design.note("No report was stored for this scan."),
                    ])),
                    parse_mode="HTML",
                    reply_markup=(
                        _discovery_back_markup(discovery_origin)
                        if discovery_origin else (
                            _image_back_markup(image_origin)
                            if image_origin else back_to_user_menu()
                        )
                    ),
                )
            except Exception as e:
                logger.error("failed-scan message update failed: %s", e)
            return scan
        if scan.get("status") == "CANCELLED":
            await db.update(
                "scan_jobs",
                {"status": "CANCELLED", "finished_at": now_iso()},
                "job_id=?",
                (job_id,),
            )
            await _notify_scan(tg_id, job_id, "HOST_SCAN", target, "CANCELLED")
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["cancel"], "Scan Cancelled"), "",
                    design.field("Scan ID", job_id),
                    design.note("The scan stopped and its reference is closed."),
                ])),
                parse_mode="HTML",
                reply_markup=(
                    _discovery_back_markup(discovery_origin)
                    if discovery_origin else (
                        _image_back_markup(image_origin)
                        if image_origin else back_to_user_menu()
                    )
                ),
            )
            return {"status": "CANCELLED", "job_id": job_id}
        if discovery_origin:
            # Persisted with the scan so Rescan and Full Report keep the
            # Discovery parent after a restart.
            scan["discovery_origin"] = dict(discovery_origin)
        if image_origin and not discovery_origin:
            # Persisted so the host report, Rescan and Full Report keep the
            # Image Scanner context after a restart.
            scan["image_origin"] = dict(image_origin)
        report = format_host_report(scan)
        http = scan.get("http") or {}
        ipi = scan.get("ip_intel") or {}
        dns = scan.get("dns") or {}
        await db.insert("host_scan_results", {
            "job_id": job_id,
            "target": target,
            "dns_a": str(dns.get("A", {}).get("values")),
            "dns_aaaa": str(dns.get("AAAA", {}).get("values")),
            "dns_mx": str(dns.get("MX", {}).get("values")),
            "dns_ns": str(dns.get("NS", {}).get("values")),
            "dns_txt": str(dns.get("TXT", {}).get("values")),
            "dns_cname": str(dns.get("CNAME", {}).get("values")),
            "http_status": http.get("http_status"),
            "https_status": http.get("https_status"),
            "final_url": http.get("final_url"),
            "redirect_chain": str(http.get("redirect_chain")),
            "content_type": http.get("content_type"),
            "response_time_ms": http.get("response_time_ms"),
            "server_header": http.get("server_header"),
            "ip_address": scan.get("ip"),
            "ipv6_address": ", ".join(
                str(value) for value in (dns.get("AAAA", {}).get("values") or [])
            ) or scan.get("ipv6"),
            "country": ipi.get("country"),
            "isp": ipi.get("isp"),
            "asn": ipi.get("asn"),
            "org": ipi.get("org"),
            "hosting_provider": ipi.get("hosting"),
            "reverse_dns": ipi.get("reverse_dns"),
            "server_tech": str((scan.get("server_tech") or {}).get("technologies")),
            "os_indicator": scan.get("os_indicator"),
            "cdn_proxy": str((scan.get("cdn") or {}).get("provider")),
            "tls_info": str(scan.get("tls") or {
                key: scan.get(key) for key in (
                    "tls_version", "cert_subject", "cert_issuer", "cert_san",
                    "cert_not_before", "cert_not_after", "sni",
                ) if scan.get(key) is not None
            }),
            "errors": str(scan.get("errors", []) + (http.get("errors") or [])),
            "scanned_at": now_iso(),
        })
        final_status = "PARTIAL" if str(scan.get("status") or "").upper().startswith("PARTIAL") else "COMPLETED"
        await db.update("scan_jobs", {"status": final_status, "finished_at": now_iso(), "result_summary": report[:500]}, "job_id=?", (job_id,))
        await _notify_scan(tg_id, job_id, "HOST_SCAN", target, final_status)
        # Real-time registry update: any qualifying live observation, not only
        # HTTP 200.  A 403 or a DNS answer is still a real host.
        registry_note = ""
        try:
            number, is_new, reason = await update_from_scan(
                scan, source="host_scan", submitted_by=tg_id,
                submitted_username=getattr(update.effective_user, "username", None),
                job_id=job_id,
            )
            if number is not None:
                registry_note = (
                    f"\nRegistry: {'NEW' if is_new else 'UPDATED'} host #{number} ({reason})"
                )
            else:
                registry_note = f"\nRegistry: not registered ({reason})"
        except Exception as e:
            logger.error("registry update failed: %s", e)
        store_scan(job_id, "HOST_SCAN", scan, report, summary=exec_summary(scan), user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(scan)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        # Progress message is closed, the report is sent as new messages.
        try:
            done = [
                design.category(design.GLYPH["done"], "Scan Complete"), "",
                design.field("Status", host_state_line(scan)),
            ]
            await msg.edit_text(render("\n".join(done)), parse_mode="HTML")
        except Exception as e:
            logger.error("progress message update failed: %s", e)
        if discovery_origin or image_origin:
            # A Discovery or Image Scanner handoff shows the host report and
            # its six agreed actions only.  It never presents the general
            # Host Scanner section menu.
            summary = exec_summary(scan)
            pages = render_pages(summary)
            for i, page in enumerate(pages):
                last = i == len(pages) - 1
                await message.reply_text(
                    page,
                    parse_mode="HTML",
                    reply_markup=(
                        scan_result_menu(
                            job_id, discovery=discovery_origin,
                            image=image_origin,
                        )
                        if last else None
                    ),
                    disable_web_page_preview=True,
                )
        else:
            try:
                await message.reply_text(scan_completion_summary(scan))
            except Exception as e:
                logger.error("completion summary send failed: %s", e)
            summary = exec_summary(scan)
            if registry_note:
                summary += f"\n{design.note(registry_note.strip())}"
            pages = render_pages(summary)
            for i, page in enumerate(pages):
                last = i == len(pages) - 1
                await message.reply_text(
                    page,
                    parse_mode="HTML",
                    reply_markup=(
                        scan_result_menu(
                            job_id, provider=bool(scan.get("provider_intel")),
                            dead=host_is_dead(scan),
                        )
                        if last else None
                    ),
                )
        await _send_isp_ledger_alert(update, tg_id, scan)
        return scan
    except Exception as e:
        logger.exception("scan failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await _notify_scan(tg_id, job_id, "HOST_SCAN", target, "FAILED")
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Scan Failed"), "",
                design.field("Scan ID", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
            reply_markup=(
                _discovery_back_markup(discovery_origin)
                if discovery_origin else (
                    _image_back_markup(image_origin)
                    if image_origin else back_to_user_menu()
                )
            ),
        )
        return {"status": "FAILED", "job_id": job_id}
    finally:
        unregister_foreground_job(job_id)
