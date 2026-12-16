"""Fetch and compare commands."""
import logging
from bot.middleware.auth_middleware import check_user_access
from bot.ui import design
from bot.ui.formatting import render, render_pages
from bot.ui.replies import denied, failed, usage
from bot.keyboards.user_kb import back_to_user_menu
from config.settings import Config
from database.db import get_db
from intelligence.realtime import DATA_HISTORICAL
from intelligence.url_intelligence.url_extractor import extract_urls
from security.auth import is_admin
from security.lockdown import is_lockdown_active
from telegram import Update
from telegram.ext import ContextTypes


logger = logging.getLogger(__name__)


async def fetch_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args
    url = " ".join(args) if args else ""
    if not url:
        text = update.message.text or ""
        parts = text.split(None, 1)
        url = parts[1].strip() if len(parts) > 1 else ""
    if not url:
        await usage(update, "/fetch <url>")
        return
    from security.ssrf import pinned_fetch
    await update.message.reply_text(
        render("\n".join([
            design.category("🔗", "Fetch Running"), "",
            design.field("URL", url),
            design.note("SSRF protections are active."),
        ])),
        parse_mode="HTML",
    )
    try:
        r, chain, err = await pinned_fetch(url, timeout=Config.RESP_TIMEOUT, max_redirects=Config.MAX_REDIRECTS)
        if err:
            await failed(update, "Fetch Blocked or Failed", err)
            return
        text_content = r.text[:20000] if (r.headers.get("content-type", "").startswith("text") or "html" in r.headers.get("content-type", "")) else ""
        extracted = extract_urls(text_content, base_url=str(r.url))
        lines = design.signature("Fetch Report", meta=f"URL {url}")
        lines.append("")
        lines.append(design.category("📡", "Response Intelligence"))
        lines.append(design.field("Final URL", r.url))
        lines.append(design.field("HTTP status", r.status_code))
        lines.append(design.field("Content type", r.headers.get("content-type")))
        lines.append(design.field("Size", f"{len(r.content)} bytes"))
        lines.append(design.field("Redirects", max(0, len(chain) - 1)))
        for c in chain[1:]:
            lines.append(design.bullet(c))
        lines.append("")
        lines.append(design.category("🌐", "Extracted Hostnames"))
        for h in extracted.get("unique_hosts", [])[:40]:
            lines.append(design.bullet(h))
        lines.append("")
        lines.append(design.category("📜", "Coverage"))
        lines.append(design.field("HTTPS URLs", len(extracted.get("absolute_https", []))))
        lines.append(design.field("HTTP URLs", len(extracted.get("absolute_http", []))))
        lines.extend(design.footer())
        pages = render_pages("\n".join(lines))
        for index, page in enumerate(pages):
            last = index == len(pages) - 1
            await update.message.reply_text(
                page, parse_mode="HTML",
                reply_markup=back_to_user_menu() if last else None,
            )
    except Exception as e:
        await failed(update, "Fetch Failed", e)

async def compare_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args or []
    if len(args) < 2:
        await update.message.reply_text(
            "Usage: /compare <scan_ref_1> <scan_ref_2>",
            reply_markup=back_to_user_menu(),
        )
        return
    j1, j2 = args[0], args[1]
    db = await get_db()
    r1 = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=? AND user_telegram_id=?", (j1, tg_id))
    r2 = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=? AND user_telegram_id=?", (j2, tg_id))
    if not r1 or not r2:
        await denied(update, "One or both scans were not found for this account.", title="Scan Not Found")
        return
    import json as _json
    try:
        a = _json.loads(r1.get("result_json") or "{}")
        b = _json.loads(r2.get("result_json") or "{}")
    except Exception as e:
        await failed(update, "Comparison Failed", e)
        return
    if not a or not b:
        await denied(update, "Scan data is missing or incomplete.", title="Comparison Unavailable")
        return
    # determine comparison type
    if r1.get("scan_type") == "SNI_SCAN" or r2.get("scan_type") == "SNI_SCAN":
        from intelligence.historical_comparison import compare_sni_scans
        diff = compare_sni_scans(a, b)
        lines = ["SNI COMPARISON", f"{j1} vs {j2}", f"Data class: {DATA_HISTORICAL}", ""]
        for k, v in diff.items():
            lines.append(f"{k}: {v}")
    else:
        from intelligence.historical_comparison import compare_host_scans
        diff = compare_host_scans(a, b)
        lines = ["HOST SCAN COMPARISON", f"{j1} vs {j2}", f"Data class: {DATA_HISTORICAL}", ""]
        # summarize NEW/CHANGED/REMOVED/UNCHANGED
        lines.append("Summary:")
        for s in diff.get("summary", []):
            lines.append(f"  - {s}")
        lines.append("")
        lines.append(f"IP changed: {diff.get('ip_changed')}")
        if diff.get("ip_changes"):
            lines.append(f"  {diff.get('ip_changes')}")
        lines.append(f"DNS changed: {bool(diff.get('dns_changes'))}")
        if diff.get("dns_changes"):
            lines.append(f"  {diff.get('dns_changes')}")
        lines.append(f"HTTP status changed: {diff.get('http_status_changed')}")
        lines.append(f"Redirect changed: {diff.get('redirect_changed')}")
        lines.append(f"Server changed: {diff.get('server_changed')}")
        lines.append(f"CDN changed: {diff.get('cdn_changed')}")
        lines.append(f"Tech changed: {diff.get('tech_changed')}")
        lines.append(f"DNSSEC changed: {diff.get('dnssec_changed')}")
        if diff.get("dnssec_changed"):
            lines.append(f"  {diff.get('dnssec')}")
        port_changes = diff.get("port_changes") or {}
        if port_changes:
            lines.append(f"Ports opened: {port_changes.get('opened')}")
            lines.append(f"Ports closed: {port_changes.get('closed')}")
            lines.append(f"Services changed: {port_changes.get('services_changed')}")
    body = "\n".join(design.signature("Scan Comparison", meta=f"{j1} vs {j2}")) + "\n\n" + "\n".join(lines)
    pages = render_pages(body)
    for index, page in enumerate(pages):
        last = index == len(pages) - 1
        await update.message.reply_text(
            page, parse_mode="HTML",
            reply_markup=back_to_user_menu() if last else None,
        )
