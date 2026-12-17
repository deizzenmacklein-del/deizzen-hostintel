"""Small user commands."""
from bot.ui.emoji import get as _emoji_get
import logging
from bot.middleware.auth_middleware import check_user_access
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.replies import denied, reply
from bot.keyboards.user_kb import back_to_user_menu
from bot.keyboards.admin_kb import back_to_admin_menu
from database.db import get_db
from telegram import Update
from telegram.ext import ContextTypes


logger = logging.getLogger(__name__)


async def history_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    db = await get_db()
    rows = await db.fetchall("SELECT job_id, scan_type, target, status, created_at FROM scan_jobs WHERE user_telegram_id=? ORDER BY id DESC LIMIT 20", (tg_id,))
    if not rows:
        await reply(update, "Scan History", [design.note("No scans yet.")],
                    emoji=design.GLYPH["history"], markup=back_to_user_menu())
        return
    lines = design.signature("Scan History")
    lines.append("")
    for r in rows:
        glyph, _ = design.status_word(r["status"])
        lines.append(f"{glyph} {r['job_id']} · {r['scan_type']}")
        lines.append(f"{r['target']} · {r['status']} · {str(r['created_at'])[:16]}")
        lines.append("")
    await update.message.reply_text(
        render("\n".join(lines)), parse_mode="HTML", reply_markup=back_to_user_menu(),
    )

async def account_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    from security.auth import get_user
    u = await get_user(tg_id)
    if not u:
        await reply(update, "My Account", [design.note("No account found.")],
                    emoji=design.GLYPH["user"], markup=back_to_user_menu())
        return
    lines = design.signature("My Account")
    lines.append("")
    lines.append(design.field("Telegram ID", u["telegram_id"]))
    lines.append(design.field("Username", u["username"]))
    lines.append(design.field("State", u["state"]))
    lines.append(design.field("Registered", u["created_at"]))
    lines.append(design.field("Last activity", u["last_activity"]))
    await update.message.reply_text(
        render("\n".join(lines)), parse_mode="HTML", reply_markup=back_to_user_menu(),
    )

async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    lines = design.signature("Help and Commands")
    lines.append("")
    for tool, cmd in (
        ("Host scanner", "/scan <target>"),
        ("Ports and services", "/ports <host> [ports]"),
        ("Image Scanner", "/image · or send a screenshot"),
        ("WebSocket test", "/ws <endpoint>"),
        ("Subdomain discovery", "/discover <domain>"),
        ("Scan history", "/history"),
        ("Account", "/account"),
        ("Daily report preview", "/previewdaily (owner)"),
        ("Investigation engines", "/engines (admin)"),
        ("HTTP benchmark", "/benchmark <target> [requests] (admin)"),
    ):
        lines.append(design.field(tool, cmd))
    lines.append("")
    lines.append(design.note("Every tool is also a button on the dashboard."))
    await update.message.reply_text(
        render("\n".join(lines)), parse_mode="HTML", reply_markup=back_to_user_menu(),
    )


async def engines_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Administrator view of every HTTP engine and its last health check."""
    tg_id = update.effective_user.id
    from security.auth import is_admin
    if not await is_admin(tg_id):
        await denied(update, "This section is available to administrators only.")
        return
    from intelligence.http_engines import health
    db = await get_db()
    snapshot = health.current_health()
    await health.record_health(db, snapshot)
    history = await health.latest_health(db)
    snapshot = health.merge_health(snapshot, history)
    lines = design.signature("HTTP Investigation Engines")
    lines.append("")
    for item in snapshot.get("engines") or []:
        state = (
            "OPERATIONAL" if item.get("operational")
            else "VERSION PROBE FAILED" if item.get("installed")
            else "NOT INSTALLED"
        )
        lines.append(design.field(
            f"{design.GLYPH['tech']} {item.get('engine')}",
            f"{item.get('version') or 'version unknown'} · {state} · "
            f"priority {item.get('priority')}",
        ))
        if item.get("role"):
            lines.append(design.bullet(f"{_emoji_get('ui.status_312cf8', '🏷️')} Role: {item.get('role')}"))
        if item.get("pinned") is True:
            lines.append(design.bullet(
                f"{_emoji_get('ui.network_intelligence_0e44d2', '🧠')} Connection address: pinned"
                + (f" ({item['pin_method']})" if item.get("pin_method") else "")
            ))
        elif item.get("pinned") is False:
            lines.append(design.bullet(f"{_emoji_get('ui.network_intelligence_0e44d2', '🧠')} Connection address: not asserted by this tool"))
        if item.get("last_checked_at"):
            lines.append(design.bullet(
                f"{_emoji_get('ui.time_6b1d8e', '🕒')} Last check: {item.get('last_checked_at')} · "
                f"{'operational' if item.get('last_operational') else 'failed'}"
            ))
        if item.get("capabilities"):
            lines.append(design.bullet(
                f"{_emoji_get('ui.status_312cf8', '🏷️')} Capabilities: " + ", ".join(item["capabilities"][:4])
            ))
        lines.append("")
    try:
        rows = await db.fetchall(
            "SELECT engine, engine_version, rps, p50_ms, p95_ms, "
            "observed_at FROM http_engine_benchmarks ORDER BY id DESC LIMIT 8"
        )
    except Exception:
        rows = []
    if rows:
        lines.append(design.category(design.GLYPH["performance"], "Recent Benchmarks"))
        for row in rows:
            lines.append(design.field(
                f"{row.get('engine')} {row.get('engine_version') or ''}",
                f"{row.get('rps')} req/s · "
                f"p50 {row.get('p50_ms')} ms · p95 {row.get('p95_ms')} ms · "
                f"{row.get('observed_at')}",
            ))
        lines.append("")
    lines.append(design.note(
        "Installed is not the same as operational. A tool is operational only "
        "after its own version probe ran. A benchmark is a measurement, not a "
        "verification of every host scan."
    ))
    await update.message.reply_text(
        render("\n".join(lines)), parse_mode="HTML", reply_markup=back_to_admin_menu(),
    )


async def benchmark_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Administrator-only, bounded oha measurement of one authorized target."""
    tg_id = update.effective_user.id
    from security.auth import is_admin
    if not await is_admin(tg_id):
        await denied(update, "This section is available to administrators only.")
        return
    args = list(getattr(context, "args", None) or [])
    if not args:
        await reply(
            update, "HTTP Benchmark",
            [design.note("Usage: /benchmark <host-or-url> [requests] [concurrency]")],
            emoji=design.GLYPH["performance"],
        )
        return
    target = args[0]
    try:
        requests = int(args[1]) if len(args) > 1 else 50
        concurrency = int(args[2]) if len(args) > 2 else 5
    except (TypeError, ValueError):
        await denied(update, "Requests and concurrency must be whole numbers.")
        return
    from intelligence.http_engines import engine_manager, health
    manager = engine_manager()
    result = await manager.benchmark_oha(
        target, requests=requests, concurrency=concurrency,
    )
    db = await get_db()
    await health.record_health(db)
    lines = design.signature("HTTP Benchmark")
    lines.append("")
    lines.append(design.field("Target", result.get("url") or target))
    lines.append(design.field("Engine", f"{result.get('engine')} {result.get('engine_version') or ''}"))
    lines.append(design.field("Requests", result.get("requests")))
    lines.append(design.field("Concurrency", result.get("concurrency")))
    if not result.get("ok"):
        lines.append(design.field(
            design.GLYPH["failed"] + " Result",
            result.get("error") or "no measurement",
        ))
    else:
        lines.append(design.field("Requests per second", result.get("requests_per_second")))
        lines.append(design.field("Success rate", result.get("success_rate")))
        lines.append(design.field("P50 latency", f"{result.get('p50_ms')} ms"))
        lines.append(design.field("P95 latency", f"{result.get('p95_ms')} ms"))
        lines.append(design.field("P99 latency", f"{result.get('p99_ms')} ms"))
        lines.append(design.field("Total downloaded", f"{result.get('bytes') or 0} bytes"))
    lines.append(design.note(
        "oha requests are routed through a short-lived loopback proxy that "
        "validates and pins the destination through the shared scope gate. "
        "Only administrators can start a benchmark."
    ))
    await update.message.reply_text(
        render("\n".join(lines)), parse_mode="HTML", reply_markup=back_to_admin_menu(),
    )
