"""Standalone Subdomain Discovery.

The tool starts with a domain, not a command.  A submitted domain is scanned
for a real technical overview, then passed through certificate transparency,
DNS and page-reference discovery.  The result is stored as one discovery
session so the dashboard, individual inspections and exports all read the same
validated evidence.
"""
import asyncio
import logging
from urllib.parse import urlparse

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from bot.middleware.auth_middleware import check_user_access, rate_limit_check
from security.auth import check_scan_access, is_admin
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso
from config.settings import Config
from bot.ui import design
from bot.ui.formatting import render, render_pages
from bot.ui.replies import denied
from bot.ui.host_report import overview_text
from bot.ui import discovery_view
from bot.scan_cache import store_scan
from bot.handlers.scan_ref import new_scan_ref
from discovery.recursive_discovery.recursive_discovery import recursive_discover
from discovery.subdomain_discovery.subdomain_discovery import (
    discover_subdomains,
    normalise_host,
    probe_candidates,
    registrable_domain,
)
from discovery.page_extractor.page_extractor import extract_hosts_from_text
from notifications.centre import notify_discovery_completed

logger = logging.getLogger(__name__)


def _job_id():
    return new_scan_ref()


def _clean_target(value):
    """Return a hostname for a domain-first submission, or None."""
    text = str(value or "").strip()
    if not text:
        return None
    if any(char.isspace() for char in text):
        return None
    parsed = urlparse(text if "://" in text else "//" + text)
    host = normalise_host(parsed.hostname or text)
    if not host or "." not in host:
        return None
    # A literal IP address has no subdomain space.  The Host Scanner handles it.
    try:
        import ipaddress
        ipaddress.ip_address(host.strip("[]"))
        return None
    except ValueError:
        pass
    return host


def _start_url(host):
    return "https://" + host


def _page_hosts(scan):
    """Hostnames referenced by the page the scanner already fetched."""
    http = (scan or {}).get("http") or {}
    body = http.get("body_snippet")
    if not body:
        return []
    try:
        hosts, _urls = extract_hosts_from_text(body, http.get("final_url") or "")
        return sorted(hosts)
    except Exception:
        return []


def _source_counts(result):
    return result.get("sources") or {}


def _menu(job_id, rows):
    """Discovery dashboard buttons, with numbered candidate selection."""
    buttons = []
    numbered = [(n, item) for n, item in rows if n <= 20]
    for i in range(0, len(numbered), 2):
        pair = []
        for number, item in numbered[i:i + 2]:
            host = str(item.get("host") or "")
            pair.append(InlineKeyboardButton(
                f"{number}. {host[:28]}", callback_data=f"dscan:{job_id}:inspect:{number}"
            ))
        buttons.append(pair)
    has_verified = any(
        str(item.get("status") or "").upper() == "LIVE" and not item.get("wildcard")
        for _number, item in rows
    )
    if has_verified:
        buttons.append([InlineKeyboardButton(
            "🔎 Inspect All Verified", callback_data=f"dscan:{job_id}:all"
        )])
    buttons.append([
        InlineKeyboardButton("📄 Report Preview", callback_data=f"dscan:{job_id}:preview"),
        InlineKeyboardButton("📥 PDF", callback_data=f"dscan:{job_id}:export:pdf"),
    ])
    buttons.append([
        InlineKeyboardButton("📝 TXT", callback_data=f"dscan:{job_id}:export:txt"),
        InlineKeyboardButton("🔄 New Discovery", callback_data="user:discovery"),
    ])
    buttons.append([InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")])
    return InlineKeyboardMarkup(buttons)


def discovery_start_text():
    lines = [
        design.category(design.GLYPH["discovery"], "Subdomain Discovery"), "",
        design.field("Step", "1 of 1"),
        design.field("Target", "domain or hostname"),
        "",
        design.note("Send the domain as your next message. No command is needed."),
        design.note("Example: login.skytrix.co.ke"),
        design.note("URLs are normalised to their hostname."),
    ]
    return render("\n".join(lines))


def discovery_start_markup():
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")]
    ])


async def discover_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args or []
    text = update.effective_message.text or ""
    if args:
        target = " ".join(args)
    else:
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    if not target:
        await update.effective_message.reply_text(
            discovery_start_text(), parse_mode="HTML",
            reply_markup=discovery_start_markup(),
        )
        return
    await run_discovery(update, context, target)


async def run_discovery(update: Update, context: ContextTypes.DEFAULT_TYPE, target):
    """Run one standalone discovery session and show its overview + dashboard."""
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_scan_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    if not await rate_limit_check(tg_id, "discovery"):
        await denied(update, "Discovery rate limit exceeded. Try again later.",
                     title="Rate Limit")
        return
    host = _clean_target(target)
    message = update.effective_message
    if not host:
        await message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["warning"], "Invalid Discovery Target"), "",
                design.field("Input", str(target)[:120]),
                design.warning("Enter a domain or hostname, not an IP address or a path."),
            ])),
            parse_mode="HTML",
            reply_markup=discovery_start_markup(),
        )
        return
    job_id = _job_id()
    db = await get_db()
    await db.insert("discovery_sessions", {
        "session_id": job_id, "user_telegram_id": tg_id, "target": target,
        "depth": Config.DISCOVERY_DEPTH, "status": "RUNNING", "created_at": now_iso(),
    })
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "DISCOVERY",
        "target": target, "status": "RUNNING", "mode": "discovery",
        "created_at": now_iso(), "started_at": now_iso(), "cancel_flag": 0,
    })
    running = [
        design.category(design.GLYPH["scan"], "Discovery Running"), "",
        design.field("Domain", host),
        design.field("Session", job_id),
        design.note("DNS, HTTP/TLS, certificate transparency and page references are checked."),
    ]
    msg = await message.reply_text(render("\n".join(running)), parse_mode="HTML")
    try:
        from scanner.host_scanner.host_scanner import scan_host
        from scanner.host_scanner.host_scanner import _probe_subdomain

        overview = await scan_host(
            host, mode="custom",
            options={
                "dns": True, "http": True, "ip": True, "server": True,
                "ports": False, "subdomains": False,
            },
            job_id=job_id,
        )
        overview["job_id"] = job_id
        page_hosts = _page_hosts(overview)
        discovery, recursive = await asyncio.gather(
            discover_subdomains(host, page_hosts=page_hosts),
            recursive_discover(
                _start_url(host), max_depth=Config.DISCOVERY_DEPTH, max_hosts=50,
            ),
            return_exceptions=True,
        )
        if isinstance(discovery, Exception):
            raise discovery
        if isinstance(recursive, Exception):
            logger.warning("recursive discovery failed: %s", recursive)
            recursive = {"hosts": {}, "by_depth": {}, "total": 0}
        discovery = await probe_candidates(
            discovery, _probe_subdomain,
            limit=min(20, len(discovery.get("candidates") or [])),
        )
        payload = {
            "job_id": job_id,
            "domain": host,
            "registrable_domain": registrable_domain(host),
            "target": target,
            "timestamp": now_iso(),
            "status": "COMPLETED",
            "overview": overview,
            "discovery": discovery,
            "recursive": {
                "total": recursive.get("total", 0),
                "by_depth": recursive.get("by_depth") or {},
            },
            "source_counts": _source_counts(discovery),
            "rejected": discovery.get("rejected") or [],
        }
        # Preserve discovery history and feed verified names into the shared
        # Host Registry.  The special ISP Ledger candidate stays investigation
        # evidence and is never inserted as an ordinary discovered host.
        from registry.registry import add_or_update_host
        from notifications.centre import notify_host_registered
        for item in discovery.get("candidates") or []:
            attempts = ((item.get("http") or {}).get("attempts") or [])
            status_code = next(
                (a.get("status") for a in reversed(attempts)
                 if isinstance(a, dict) and isinstance(a.get("status"), int)),
                None,
            )
            source = ", ".join(item.get("sources") or [item.get("source") or "discovery"])
            try:
                await db.insert("discovered_hosts", {
                    "session_id": job_id,
                    "host": item.get("host"),
                    "resolved_ip": (item.get("addresses") or [None])[0],
                    "http_status": status_code,
                    "classification": item.get("status"),
                    "source": source,
                    "depth": item.get("level", 0),
                    "discovered_at": item.get("discovered_at") or now_iso(),
                })
            except Exception as e:
                logger.error("discovered host store failed: %s", e)
        for item in discovery.get("candidates") or []:
            if str(item.get("status") or "").upper() != "LIVE":
                continue
            attempts = ((item.get("http") or {}).get("attempts") or [])
            status_code = next(
                (a.get("status") for a in reversed(attempts)
                 if isinstance(a, dict) and isinstance(a.get("status"), int)),
                None,
            )
            try:
                number, is_new = await add_or_update_host(item.get("host"), {
                    "resolved_ip": (item.get("addresses") or [None])[0],
                    "http_status": status_code,
                    "discovery_source": "subdomain discovery",
                    "confidence": "VERIFIED",
                })
                if is_new:
                    await notify_host_registered(tg_id, item.get("host"), number)
            except Exception as e:
                logger.error("registry update failed for %s: %s", item.get("host"), e)

        report_text = discovery_view.full_report(payload)
        store_scan(job_id, "DISCOVERY", payload, report_text=report_text,
                   summary=discovery_view.dashboard(payload), user_id=tg_id)
        try:
            import json as _json
            await db.update(
                "scan_jobs",
                {"result_json": _json.dumps(payload)},
                "job_id=?", (job_id,),
            )
        except Exception:
            pass
        finished_at = now_iso()
        await db.update(
            "discovery_sessions",
            {"status": "COMPLETED", "finished_at": finished_at,
             "total_discovered": len(discovery.get("candidates") or [])},
            "session_id=?", (job_id,),
        )
        await db.update(
            "scan_jobs",
            {"status": "COMPLETED", "finished_at": finished_at,
             "result_summary": discovery_view.dashboard(payload)[:500]},
            "job_id=?", (job_id,),
        )
        try:
            await notify_discovery_completed(
                tg_id, host, len(discovery.get("confirmed") or []),
                len(discovery.get("candidates") or []),
            )
        except Exception:
            pass
        # The mandated special ISP Ledger check is part of the initial host
        # overview, so a verified finding still produces its separate alert.
        try:
            from bot.handlers.scan_run import _send_isp_ledger_alert
            await _send_isp_ledger_alert(update, tg_id, overview)
        except Exception as e:
            logger.error("ISP Ledger alert check failed: %s", e)

        # The initial technical overview is sent before the dashboard.  It is
        # the same Host Scanner evidence the full report later uses.
        overview_pages = render_pages(overview_text(overview))
        try:
            await msg.edit_text(overview_pages[0], parse_mode="HTML",
                                disable_web_page_preview=True)
        except Exception:
            await message.reply_text(overview_pages[0], parse_mode="HTML",
                                     disable_web_page_preview=True)
        for page in overview_pages[1:]:
            await message.reply_text(page, parse_mode="HTML")

        rows = discovery_view.numbered_candidates(payload)
        dashboard_text = discovery_view.dashboard(payload)
        dashboard_pages = render_pages(dashboard_text)
        for index, page in enumerate(dashboard_pages):
            last = index == len(dashboard_pages) - 1
            await message.reply_text(
                page, parse_mode="HTML",
                reply_markup=_menu(job_id, rows) if last else None,
                disable_web_page_preview=True,
            )
    except asyncio.CancelledError:
        raise
    except Exception as e:
        logger.exception("discovery failed")
        await db.update(
            "discovery_sessions",
            {"status": "FAILED", "finished_at": now_iso()},
            "session_id=?", (job_id,),
        )
        await db.update(
            "scan_jobs",
            {"status": "FAILED", "finished_at": now_iso(), "error": str(e)[:500]},
            "job_id=?", (job_id,),
        )
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Discovery Failed"), "",
                design.field("Session", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
            reply_markup=discovery_start_markup(),
        )


async def _reply(q, text, markup=None):
    pages = render_pages(text)
    for index, page in enumerate(pages):
        last = index == len(pages) - 1
        await q.message.reply_text(
            page, parse_mode="HTML",
            reply_markup=markup if last else None,
            disable_web_page_preview=True,
        )


def _back_markup(job_id):
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("⬅️ Back to Discovery", callback_data=f"dscan:{job_id}:menu")],
        [InlineKeyboardButton("⬅️ Back to Dashboard", callback_data="user:menu")],
    ])


async def handle_discovery_callback(q, context, tg_id, data):
    """Navigate a stored discovery session without losing its evidence."""
    from bot.scan_cache import get_scan, load_scan
    from security.auth import is_admin

    parts = (data or "").split(":")
    job_id = parts[1] if len(parts) > 1 else ""
    action = parts[2] if len(parts) > 2 else "menu"
    arg = parts[3] if len(parts) > 3 else ""
    if not job_id or not job_id.startswith("SCAN-"):
        await _reply(q, render("\n".join([
            design.category(design.GLYPH["bad"], "Discovery Not Found"), "",
            design.warning("The discovery reference is invalid."),
        ])), _back_markup("invalid"))
        return
    cached = get_scan(job_id) or await load_scan(job_id)
    if not cached or cached.get("kind") != "DISCOVERY":
        await _reply(q, render("\n".join([
            design.category(design.GLYPH["bad"], "Discovery Not Found"), "",
            design.warning("The session expired or does not exist. Start a new discovery."),
        ])), discovery_start_markup())
        return
    owner = cached.get("user_id")
    if owner is None:
        if not await is_admin(tg_id):
            await _reply(q, render("\n".join([
                design.category(design.GLYPH["denied"], "Unauthorized"), "",
                design.warning("This discovery session belongs to another user."),
            ])), _back_markup(job_id))
            return
    elif owner != tg_id and not await is_admin(tg_id):
        await _reply(q, render("\n".join([
            design.category(design.GLYPH["denied"], "Unauthorized"), "",
            design.warning("This discovery session belongs to another user."),
        ])), _back_markup(job_id))
        return

    payload = cached.get("result") or {}
    rows = discovery_view.numbered_candidates(payload)

    if action == "menu":
        dashboard = discovery_view.dashboard(payload)
        pages = render_pages(dashboard)
        for index, page in enumerate(pages):
            last = index == len(pages) - 1
            await q.message.reply_text(
                page, parse_mode="HTML",
                reply_markup=_menu(job_id, rows) if last else None,
                disable_web_page_preview=True,
            )
        return

    if action in ("inspect", "scan"):
        try:
            number = int(arg)
        except (TypeError, ValueError):
            number = 0
        match = next((item for n, item in rows if n == number), None)
        if match is None:
            await _reply(q, render("\n".join([
                design.category(design.GLYPH["warning"], "Finding Not Found"), "",
                design.warning("That numbered candidate is no longer available."),
            ])), _back_markup(job_id))
            return
        if action == "inspect":
            detail = discovery_view.candidate_detail(payload, number)
            markup = InlineKeyboardMarkup([
                [InlineKeyboardButton(
                    "🔬 Run Host Scanner",
                    callback_data=f"dscan:{job_id}:scan:{number}",
                )],
                [InlineKeyboardButton(
                    "⬅️ Back to Discovery", callback_data=f"dscan:{job_id}:menu",
                )],
            ])
            await _reply(q, detail or "No evidence was recorded for this candidate.", markup)
            return
        from bot.handlers.scan_run import run_single_scan
        host = str(match.get("host") or "")
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["scan"], "Inspecting Candidate"), "",
                design.field("Hostname", host),
                design.note("Running the shared Host Scanner against this hostname."),
            ])),
            parse_mode="HTML",
        )
        await run_single_scan(
            type("DiscoveryUpdate", (), {
                "effective_user": q.from_user,
                "effective_message": q.message,
            })(),
            context, host, "custom", ["ports"],
        )
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["discovery"], "Discovery Session"),
                "",
                design.note("The inspection above is stored in scan history."),
            ])),
            parse_mode="HTML",
            reply_markup=_back_markup(job_id),
        )
        return

    if action == "all":
        verified = discovery_view.verified_candidates(payload)
        if not verified:
            await _reply(q, render("\n".join([
                design.category(design.GLYPH["warning"], "No Verified Hosts"), "",
                design.note("No candidate answered on HTTP or HTTPS, so there is nothing to inspect."),
            ])), _back_markup(job_id))
            return
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["scan"], "Inspecting Verified Subdomains"),
                "",
                design.field("Hosts", len(verified)),
                design.note("Each hostname gets its own separated Host Scanner evidence."),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.scan_run import run_single_scan
        # A bounded pass avoids unbounded VPS work on very large result sets.
        # Remaining hosts stay in the full report rather than being silently
        # presented as inspected.
        for item in verified[:20]:
            await run_single_scan(
                type("DiscoveryUpdate", (), {
                    "effective_user": q.from_user,
                    "effective_message": q.message,
                })(),
                context, str(item.get("host")), "custom", ["ports"],
            )
            await asyncio.sleep(0)
        await q.message.reply_text(
            render("\n".join([
                design.category(design.GLYPH["discovery"], "Discovery Session"),
                "",
                design.note(
                    "Inspected %d of %d verified hosts; remaining hosts are listed in the full report."
                    % (min(len(verified), 20), len(verified))
                ),
            ])),
            parse_mode="HTML",
            reply_markup=_back_markup(job_id),
        )
        return

    if action == "preview":
        text = discovery_view.full_report(payload)
        markup = InlineKeyboardMarkup([
            [
                InlineKeyboardButton("📥 PDF", callback_data=f"dscan:{job_id}:export:pdf"),
                InlineKeyboardButton("📝 TXT", callback_data=f"dscan:{job_id}:export:txt"),
            ],
            [InlineKeyboardButton("⬅️ Back to Discovery", callback_data=f"dscan:{job_id}:menu")],
        ])
        await _reply(q, text, markup)
        return

    if action == "export":
        from reports.reports import text_to_pdf, txt_bytes
        text = discovery_view.full_report(payload)
        fmt = arg if arg in ("pdf", "txt") else "txt"
        if fmt == "pdf":
            doc = text_to_pdf("DEIZZEN HOSTINTEL - SUBDOMAIN DISCOVERY", text)
        else:
            doc = txt_bytes(text)
        await q.message.reply_document(document=doc, filename=f"{job_id}.{fmt}")
        return

    await _reply(q, render("\n".join([
        design.category(design.GLYPH["warning"], "Unknown Discovery Action"), "",
        design.warning("That action is not available."),
    ])), _back_markup(job_id))
