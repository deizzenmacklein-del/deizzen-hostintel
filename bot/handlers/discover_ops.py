"""Discovery command."""
import logging
from telegram import Update
from telegram.ext import ContextTypes
from bot.middleware.auth_middleware import check_user_access
from security.auth import is_admin
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso
from config.settings import Config
from bot.ui import design
from bot.ui.formatting import render, render_pages
from bot.ui.replies import denied, usage
from bot.ui.subdomain_view import subdomain_section
from discovery.recursive_discovery.recursive_discovery import recursive_discover
from discovery.subdomain_discovery.subdomain_discovery import discover_subdomains, probe_candidates
from discovery.classification.classification import classify_host
from registry.registry import add_or_update_host
from notifications.centre import notify_host_registered, notify_discovery_completed
from bot.handlers.scan_ref import new_scan_ref

logger = logging.getLogger(__name__)


def _job_id():
    return new_scan_ref()


async def discover_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args
    if args:
        target = " ".join(args)
    else:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    if not target:
        await usage(update, "/discover <target>")
        return
    domain = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    job_id = _job_id()
    db = await get_db()
    await db.insert("discovery_sessions", {
        "session_id": job_id, "user_telegram_id": tg_id, "target": target,
        "depth": Config.DISCOVERY_DEPTH, "status": "RUNNING", "created_at": now_iso(),
    })
    running = [
        design.category("🧭", "Discovery Running"), "",
        design.field("Domain", domain),
        design.field("Session", job_id),
        design.note("Subdomain sources and recursive links are checked."),
    ]
    msg = await update.message.reply_text(render("\n".join(running)), parse_mode="HTML")
    try:
        subs = await discover_subdomains(domain)

        async def _probe(host):
            """True when a candidate answers on HTTP or HTTPS."""
            from security.ssrf import pinned_fetch
            for scheme in ("https", "http"):
                try:
                    r, _, ferr = await pinned_fetch(
                        f"{scheme}://{host}",
                        timeout=Config.CONN_TIMEOUT,
                        max_redirects=3,
                    )
                    if r is not None and not ferr:
                        return True
                except Exception:
                    continue
            return False

        # Candidates are unverified until a probe confirms them.  The probe
        # limit keeps the existing scan limits.
        await probe_candidates(subs, _probe, limit=20)
        start_url = target if "://" in target else f"https://{domain}"
        rec = await recursive_discover(start_url, max_depth=Config.DISCOVERY_DEPTH)
        lines = design.signature(
            "Discovery Report",
            meta=f"TARGET {target} · SESSION {job_id}",
        )
        lines.append("")
        lines.append(design.category("🧭", "Discovery Summary"))
        lines.append(design.field("Domain", domain))
        lines.append(design.field("Subdomains found", len(subs["confirmed"])))
        lines.append(design.field("Candidates checked", len(subs["candidates"])))
        lines.append(design.field("Recursive hosts", rec["total"]))
        lines.append("")
        if rec["by_depth"]:
            lines.append(design.category("📡", "Depth Distribution"))
            for depth, hosts in rec["by_depth"].items():
                lines.append(design.bullet(f"Depth {depth}: {len(hosts)} hosts"))
            lines.append("")
        section = subdomain_section(subs, limit=5)
        if section:
            lines.extend(section)
            lines.append("")
        from security.ssrf import pinned_fetch
        checked = 0
        registered = 0
        special = {
            row.get("host") for row in (subs.get("special_candidates") or [])
            if isinstance(row, dict)
        }
        for h in list(rec["hosts"].keys())[:30] + subs["all"][:30]:
            if checked >= 40:
                break
            # The special priority candidate is investigation evidence, not an
            # ordinary discovery result, so it is never registered here.
            if h in special:
                continue
            checked += 1
            status = None
            for scheme in ("https", "http"):
                try:
                    r, _, ferr = await pinned_fetch(
                        f"{scheme}://{h}",
                        timeout=Config.CONN_TIMEOUT,
                        max_redirects=3,
                    )
                    if r is not None and not ferr:
                        status = r.status_code
                        break
                except Exception:
                    continue
            cls = classify_host(h, domain)
            if status is not None:
                num, is_new = await add_or_update_host(h, {
                    "http_status": status,
                    "discovery_source": "discovery",
                    "confidence": "VERIFIED",
                })
                registered += 1
                if is_new:
                    # The centre holds the event; the chat stays clean.
                    try:
                        await notify_host_registered(tg_id, h, num)
                    except Exception:
                        pass
            await db.insert("discovered_hosts", {
                "session_id": job_id, "host": h, "http_status": status,
                "classification": cls, "source": "discovery", "depth": rec["hosts"].get(h, 0),
                "discovered_at": now_iso(),
            })
        await db.update("discovery_sessions", {"status": "COMPLETED", "finished_at": now_iso(), "total_discovered": checked}, "session_id=?", (job_id,))
        try:
            await notify_discovery_completed(tg_id, domain, len(subs["confirmed"]), len(subs["candidates"]))
        except Exception:
            pass
        lines.append(design.category("✅", "Coverage"))
        lines.append(design.field("Hosts HTTP-checked", checked))
        lines.append(design.field("Registered hosts", registered))
        lines.append("")
        lines.extend(design.footer())
        pages = render_pages("\n".join(lines))
        await msg.edit_text(pages[0], parse_mode="HTML")
        for page in pages[1:]:
            await update.message.reply_text(page, parse_mode="HTML")
    except Exception as e:
        logger.exception("discovery failed")
        await db.update("discovery_sessions", {"status": "FAILED", "finished_at": now_iso()}, "session_id=?", (job_id,))
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Discovery Failed"), "",
                design.field("Session", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
        )
