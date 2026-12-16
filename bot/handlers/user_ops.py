"""Fetch and compare commands."""
from bot.ui.emoji import get as _emoji_get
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
            design.category((_emoji_get('ui.glyph_link_symbol_02dcd8', '🔗')), "Fetch Running"), "",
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
        lines.append(design.category((_emoji_get('ui.glyph_satellite_antenna_dd0270', '📡')), "Response Intelligence"))
        lines.append(design.field("Final URL", r.url))
        lines.append(design.field("HTTP status", r.status_code))
        lines.append(design.field("Content type", r.headers.get("content-type")))
        lines.append(design.field("Size", f"{len(r.content)} bytes"))
        lines.append(design.field("Redirects", max(0, len(chain) - 1)))
        for c in chain[1:]:
            lines.append(design.bullet(c))
        lines.append("")
        lines.append(design.category((_emoji_get('ui.glyph_globe_with_meridians_c21061', '🌐')), "Extracted Hostnames"))
        for h in extracted.get("unique_hosts", [])[:40]:
            lines.append(design.bullet(h))
        lines.append("")
        lines.append(design.category((_emoji_get('ui.glyph_scroll_ab67c3', '📜')), "Coverage"))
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
    """Legacy Compare Scans entry point.

    Compare Scans is not part of the Phase 1 user interface.  The command is
    deliberately disabled so old messages or bookmarks cannot reopen it.
    """
    await denied(
        update,
        "Compare Scans is not available in the Phase 1 user interface.",
        title="Feature Not Available",
    )
