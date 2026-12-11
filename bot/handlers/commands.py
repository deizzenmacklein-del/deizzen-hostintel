"""Command handlers for scans and features."""
import logging
import time
import uuid
from telegram import Update
from telegram.ext import ContextTypes
from bot.middleware.auth_middleware import check_user_access, rate_limit_check
from security.auth import is_admin, has_permission
from security.lockdown import is_lockdown_active
from database.db import get_db, now_iso, gen_id
from scanner.host_scanner.host_scanner import scan_host, format_host_report
from scanner.sni_analyzer.sni_analyzer import analyze_sni, format_sni_report
from scanner.websocket_tester.websocket_tester import test_websocket, format_ws_report
from discovery.recursive_discovery.recursive_discovery import recursive_discover
from discovery.subdomain_discovery.subdomain_discovery import discover_subdomains
from discovery.classification.classification import classify_host
from registry.registry import add_or_update_host, update_from_scan
from config.settings import Config
from bot.scan_cache import store_scan
from bot.handlers.scan_nav import exec_summary, scan_completion_summary, host_state_line
from bot.keyboards.scan_nav_kb import scan_result_menu
from bot.keyboards.user_kb import back_to_user_menu, scan_running_kb
from bot.ui import design
from bot.ui.formatting import esc, render, render_pages
from bot.ui.replies import reply, denied, usage, done, failed
from scanner.port_scanner.port_scanner import scan_ports
from intelligence.url_intelligence.url_extractor import extract_urls
from intelligence.realtime import DATA_HISTORICAL, assess_freshness

logger = logging.getLogger(__name__)


def _job_id():
    return "JOB-" + uuid.uuid4().hex[:10]


async def scan_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    args = context.args
    text = update.message.text or ""
    targets = []
    if args:
        targets = args
    else:
        lines = text.split("\n")
        for ln in lines[1:]:
            ln = ln.strip()
            if ln:
                targets.append(ln)
    if not targets:
        await usage(update, "/scan <target>")
        return
    await scan_targets(update, context, targets)


async def scan_targets(update, context, targets):
    """Run a scan for one or more targets. Guarded by access, lockdown and rate limit."""
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    if not await rate_limit_check(tg_id, "scan"):
        await denied(update, "Rate limit exceeded. Try again later.", title="Rate Limit")
        return
    mode = context.user_data.get("scan_mode", "auto")
    cats = context.user_data.get("scan_cats", [])
    bulk = len(targets) > 1 or mode == "bulk"
    if bulk:
        await run_bulk_scan(update, context, targets, mode, cats)
    else:
        await run_single_scan(update, context, targets[0], mode, cats)


async def run_single_scan(update, context, target, mode, cats):
    tg_id = update.effective_user.id
    job_id = _job_id()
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
    state = {"percent": 0, "stage": "starting direct checks", "last": 0.0}

    def _progress_text():
        return "\n".join([
            design.category(design.GLYPH["scan"], "Latest Scanner Analysis"), "",
            design.field("Target", target),
            f"{design.progress_bar(state['percent'])}  {state['percent']}%",
            design.note(f"🔎 Current activity: {state['stage']}"),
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

    msg = await update.message.reply_text(
        render(_progress_text()),
        parse_mode="HTML",
        reply_markup=scan_running_kb(job_id, "host"),
    )
    try:
        scan = await scan_host(target, job_id=job_id, progress=report)
        if scan.get("status") == "CANCELLED":
            await db.update(
                "scan_jobs",
                {"status": "CANCELLED", "finished_at": now_iso()},
                "job_id=?",
                (job_id,),
            )
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["cancel"], "Scan Cancelled"), "",
                    design.field("Job", job_id),
                    design.note("The scan stopped and its job is closed."),
                ])),
                parse_mode="HTML",
                reply_markup=back_to_user_menu(),
            )
            return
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
            "country": ipi.get("country"),
            "isp": ipi.get("isp"),
            "asn": ipi.get("asn"),
            "org": ipi.get("org"),
            "hosting_provider": ipi.get("hosting"),
            "reverse_dns": ipi.get("reverse_dns"),
            "server_tech": str((scan.get("server_tech") or {}).get("technologies")),
            "os_indicator": scan.get("os_indicator"),
            "cdn_proxy": str((scan.get("cdn") or {}).get("provider")),
            "errors": str(scan.get("errors", []) + (http.get("errors") or [])),
            "scanned_at": now_iso(),
        })
        await db.update("scan_jobs", {"status": "COMPLETED", "finished_at": now_iso(), "result_summary": report[:500]}, "job_id=?", (job_id,))
        # Real-time registry update: any qualifying live observation, not only
        # HTTP 200.  A 403 or a DNS answer is still a real host.
        registry_note = ""
        try:
            number, is_new, reason = await update_from_scan(scan, source="host_scan")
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
        try:
            await update.message.reply_text(scan_completion_summary(scan))
        except Exception as e:
            logger.error("completion summary send failed: %s", e)
        summary = exec_summary(scan)
        if registry_note:
            summary += f"\n{design.note(registry_note.strip())}"
        pages = render_pages(summary)
        for i, page in enumerate(pages):
            last = i == len(pages) - 1
            await update.message.reply_text(
                page,
                parse_mode="HTML",
                reply_markup=scan_result_menu(job_id) if last else None,
            )
    except Exception as e:
        logger.exception("scan failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Scan Failed"), "",
                design.field("Job", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
        )


async def run_bulk_scan(update, context, targets, mode, cats):
    tg_id = update.effective_user.id
    await update.message.reply_text(
        render("\n".join([
            design.category("📦", "Bulk Scan"), "",
            design.field("Targets", len(targets)),
            design.note("Each target is scanned in turn."),
        ])),
        parse_mode="HTML",
    )
    for t in targets:
        await run_single_scan(update, context, t, mode, cats)


async def sni_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args
    if not args:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    else:
        target = " ".join(args)
    if not target:
        await usage(update, "/sni <hostname> [dest_ip]")
        return
    parts = target.split()
    hostname = parts[0]
    dest_ip = parts[1] if len(parts) > 1 else None
    if ":" in hostname and not hostname.startswith("http"):
        h, _, ip = hostname.partition(":")
        if ip and all(c.isdigit() or c == "." for c in ip):
            hostname = h
            dest_ip = ip
    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "SNI_SCAN",
        "target": target, "status": "RUNNING", "mode": "auto", "created_at": now_iso(), "started_at": now_iso(),
    })
    running = [
        design.category("🛰️", "SNI Analysis Running"), "",
        design.field("Hostname", hostname),
        design.field("Destination IP", dest_ip or "resolved automatically"),
        design.field("Job", job_id),
    ]
    msg = await update.message.reply_text(render("\n".join(running)), parse_mode="HTML")
    try:
        from diagnostics.executor import run_diagnostic
        r = await run_diagnostic(analyze_sni, hostname, dest_ip=dest_ip)
        report = format_sni_report(r)
        await db.insert("sni_results", {
            "job_id": job_id, "hostname": hostname, "dest_ip": r.get("dest_ip"),
            "tls_version": r.get("tls_version"), "cipher_suite": r.get("cipher_suite"),
            "cert_subject": r.get("cert_subject"), "cert_issuer": r.get("cert_issuer"),
            "cert_not_before": r.get("cert_not_before"), "cert_not_after": r.get("cert_not_after"),
            "cert_san": str(r.get("cert_san")), "cert_trusted": 1 if r.get("trusted") else 0,
            "hostname_match": 1 if r.get("hostname_match") else 0,
            "handshake_latency_ms": r.get("latency_ms"),
            "protocols_tested": str(r.get("protocols_tested")),
            "websocket_basic": str(r.get("websocket_basic")),
            "scanned_at": now_iso(),
        })
        await db.update("scan_jobs", {"status": "COMPLETED", "finished_at": now_iso(), "result_summary": report[:500]}, "job_id=?", (job_id,))
        store_scan(job_id, "SNI_SCAN", r, report, summary=None, user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(r)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["done"], "Analysis Complete"), "",
                design.field("Hostname", hostname),
                design.field("Job", job_id),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.scan_nav import summary_for
        pages = render_pages(summary_for("SNI_SCAN", r))
        for i, page in enumerate(pages):
            last = i == len(pages) - 1
            await update.message.reply_text(
                page, parse_mode="HTML",
                reply_markup=scan_result_menu(job_id, "SNI_SCAN") if last else None,
            )
    except Exception as e:
        logger.exception("sni failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "SNI Analysis Failed"), "",
                design.field("Job", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
        )


async def ws_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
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
        endpoint = " ".join(args)
    else:
        text = update.message.text or ""
        parts = text.split(None, 1)
        endpoint = parts[1].strip() if len(parts) > 1 else ""
    if not endpoint:
        await usage(update, "/ws <endpoint>")
        return
    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "WS_TEST",
        "target": endpoint, "status": "RUNNING", "mode": "auto", "created_at": now_iso(), "started_at": now_iso(),
    })
    running = [
        design.category("🌐", "WebSocket Test Running"), "",
        design.field("Endpoint", endpoint),
        design.field("Job", job_id),
    ]
    msg = await update.message.reply_text(render("\n".join(running)), parse_mode="HTML")
    try:
        r = await test_websocket(endpoint)
        report = format_ws_report(r)
        await db.insert("websocket_results", {
            "job_id": job_id, "endpoint": endpoint, "protocol": r.get("scheme"),
            "dns_ok": 1 if r.get("dns_ok") else 0,
            "tcp_ok": 1 if r.get("tcp_ok") else 0,
            "tls_ok": 1 if r.get("tls_ok") else 0,
            "upgrade_ok": 1 if r.get("upgrade_ok") else 0,
            "handshake_ok": 1 if r.get("handshake_ok") else 0,
            "status_code": r.get("status_code"),
            "headers": str(r.get("headers")),
            "latency_ms": r.get("latency_ms"),
            "error": r.get("error"),
            "scanned_at": now_iso(),
        })
        await db.update("scan_jobs", {"status": "COMPLETED", "finished_at": now_iso(), "result_summary": report[:500]}, "job_id=?", (job_id,))
        store_scan(job_id, "WS_TEST", r, report, summary=None, user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(r)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["done"], "Test Complete"), "",
                design.field("Endpoint", endpoint),
                design.field("Job", job_id),
            ])),
            parse_mode="HTML",
        )
        from bot.handlers.scan_nav import summary_for
        pages = render_pages(summary_for("WS_TEST", r))
        for i, page in enumerate(pages):
            last = i == len(pages) - 1
            await update.message.reply_text(
                page, parse_mode="HTML",
                reply_markup=scan_result_menu(job_id, "WS_TEST") if last else None,
            )
    except Exception as e:
        logger.exception("ws failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "WebSocket Test Failed"), "",
                design.field("Job", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
        )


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
        start_url = target if "://" in target else f"https://{domain}"
        rec = await recursive_discover(start_url, max_depth=Config.DISCOVERY_DEPTH)
        lines = design.signature(
            "Discovery Report",
            meta=f"TARGET {target} · SESSION {job_id}",
        )
        lines.append("")
        lines.append(design.category("🧭", "Discovery Summary"))
        lines.append(design.field("Domain", domain))
        lines.append(design.field("Subdomains found", len(subs["all"])))
        lines.append(design.field("Recursive hosts", rec["total"]))
        lines.append("")
        if rec["by_depth"]:
            lines.append(design.category("📡", "Depth Distribution"))
            for depth, hosts in rec["by_depth"].items():
                lines.append(design.bullet(f"Depth {depth}: {len(hosts)} hosts"))
            lines.append("")
        if subs["all"]:
            lines.append(design.category("🌍", "Subdomains"))
            for s in subs["all"][:40]:
                lines.append(design.bullet(s))
            lines.append("")
        from security.ssrf import pinned_fetch
        checked = 0
        registered = 0
        for h in list(rec["hosts"].keys())[:30] + subs["all"][:30]:
            if checked >= 40:
                break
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
                    try:
                        await context.bot.send_message(chat_id=tg_id, text=f"New host registered: {h} (#{num})")
                    except Exception:
                        pass
            await db.insert("discovered_hosts", {
                "session_id": job_id, "host": h, "http_status": status,
                "classification": cls, "source": "discovery", "depth": rec["hosts"].get(h, 0),
                "discovered_at": now_iso(),
            })
        await db.update("discovery_sessions", {"status": "COMPLETED", "finished_at": now_iso(), "total_discovered": checked}, "session_id=?", (job_id,))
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


async def history_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    db = await get_db()
    rows = await db.fetchall("SELECT job_id, scan_type, target, status, created_at FROM scan_jobs WHERE user_telegram_id=? ORDER BY id DESC LIMIT 20", (tg_id,))
    if not rows:
        await reply(update, "Scan History", [design.note("No scans yet.")], emoji=design.GLYPH["history"])
        return
    lines = design.signature("Scan History")
    lines.append("")
    for r in rows:
        glyph, _ = design.status_word(r["status"])
        lines.append(f"{glyph} {r['job_id']} · {r['scan_type']}")
        lines.append(f"{r['target']} · {r['status']} · {str(r['created_at'])[:16]}")
        lines.append("")
    await update.message.reply_text(render("\n".join(lines)), parse_mode="HTML")


async def account_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    from security.auth import get_user
    u = await get_user(tg_id)
    if not u:
        await reply(update, "My Account", [design.note("No account found.")], emoji=design.GLYPH["user"])
        return
    lines = design.signature("My Account")
    lines.append("")
    lines.append(design.field("Telegram ID", u["telegram_id"]))
    lines.append(design.field("Username", u["username"]))
    lines.append(design.field("State", u["state"]))
    lines.append(design.field("Registered", u["created_at"]))
    lines.append(design.field("Last activity", u["last_activity"]))
    await update.message.reply_text(render("\n".join(lines)), parse_mode="HTML")


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    lines = design.signature("Help and Commands")
    lines.append("")
    for tool, cmd in (
        ("Host scanner", "/scan <target>"),
        ("Ports and services", "/ports <host> [ports]"),
        ("SNI analysis", "/sni <target> [dest_ip]"),
        ("WebSocket test", "/ws <endpoint>"),
        ("Host discovery", "/discover <target>"),
        ("Scan history", "/history"),
        ("Account", "/account"),
    ):
        lines.append(design.field(tool, cmd))
    lines.append("")
    lines.append(design.note("Every tool is also a button on the dashboard."))
    await update.message.reply_text(render("\n".join(lines)), parse_mode="HTML")


async def admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    from bot.keyboards.admin_kb import admin_main_menu
    await update.message.reply_text(
        "⚡ DEIZZEN CONTROL CENTER\n" + design.RULE + "\n" + design.OWNER_LINE + "\n" + design.DEV_LINE + "\n" + design.SIGNATURE,
        reply_markup=admin_main_menu(),
    )


async def approve_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/approve <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    from security.auth import set_user_state
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="approved by admin")
    await done(update, "User Approved", [design.field("Telegram ID", target)])
    try:
        await context.bot.send_message(chat_id=target, text="Your registration has been approved. Use /start to access the dashboard.")
    except Exception:
        pass


async def reject_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/reject <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "rejected"
    from security.auth import set_user_state
    await set_user_state(target, "REJECTED", actor_id=tg_id, reason=reason)
    await done(update, "User Rejected", [design.field("Telegram ID", target), design.field("Reason", reason)])
    try:
        await context.bot.send_message(chat_id=target, text=f"Your registration was rejected. Contact admin.")
    except Exception:
        pass


async def block_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/block <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "blocked"
    from security.auth import set_user_state
    await set_user_state(target, "BLOCKED", actor_id=tg_id, reason=reason)
    await done(update, "User Blocked", [design.field("Telegram ID", target), design.field("Reason", reason)])


async def suspend_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/suspend <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "suspended"
    from security.auth import set_user_state
    await set_user_state(target, "SUSPENDED", actor_id=tg_id, reason=reason)
    await done(update, "User Suspended", [design.field("Telegram ID", target), design.field("Reason", reason)])


async def restore_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "user_management"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/restore <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await denied(update, "The primary owner cannot be modified.", title="Protected Account")
        return
    from security.auth import set_user_state
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="restored")
    await done(update, "User Restored", [design.field("Telegram ID", target)])


async def backup_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    from backup.backup_manager import create_backup
    ok, fname, err = await create_backup()
    if ok:
        await done(update, "Backup Created", [design.field("File", fname)])
    else:
        await failed(update, "Backup Failed", err)


async def appoint_admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/appoint_admin <telegram_id> <permissions>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    perms = context.args[1].split(",") if len(context.args) > 1 else []
    perms = [p.strip() for p in perms if p.strip()]
    from security.auth import appoint_admin
    ok, msg = await appoint_admin(target, perms, tg_id)
    await reply(update, "Administrator Appointed", [design.note(msg)], emoji=design.GLYPH["user"])


async def remove_admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    if not context.args:
        await usage(update, "/remove_admin <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await usage(update, "A numeric Telegram ID is required.")
        return
    from security.auth import remove_admin
    ok, msg = await remove_admin(target, tg_id)
    await reply(update, "Administrator Removed", [design.note(msg)], emoji=design.GLYPH["user"])


async def lockdown_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    reason = " ".join(context.args) if context.args else "manual lockdown"
    from security.lockdown import activate_lockdown
    ok, msg = await activate_lockdown(tg_id, reason=reason, auto=False)
    await reply(update, "Emergency Lockdown", [design.note(msg)], emoji=design.GLYPH["security"])


async def unlock_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await denied(update, "Administrator access is required.", title="Unauthorized")
        return
    if not await has_permission(tg_id, "system_operations"):
        await denied(update, "This account lacks the required permission.", title="Insufficient Permissions")
        return
    from security.lockdown import release_lockdown
    ok, msg = await release_lockdown(tg_id)
    await reply(update, "Lockdown Released", [design.note(msg)], emoji=design.GLYPH["security"])


async def recover_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not context.args:
        await usage(update, "/recover <recovery_code>")
        return
    code = " ".join(context.args)
    from security.recovery import perform_recovery
    from telegram import Bot
    bot = update.get_bot()
    ok, msg = await perform_recovery(tg_id, code, bot=bot)
    await reply(update, "Recovery", [design.note(msg)], emoji=design.GLYPH["security"])


async def ports_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await denied(update, "System is in emergency lockdown.", title="Emergency Lockdown")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await denied(update, f"Access not allowed: {reason}")
        return
    args = context.args
    target = " ".join(args) if args else ""
    if not target:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    if not target:
        await usage(update, "/ports <host> [ports]")
        return
    host = target
    ports = None
    if " " in target:
        host, ports_str = target.split(None, 1)
        try:
            ports = [int(p.strip()) for p in ports_str.split(",") if p.strip()]
        except ValueError:
            ports = None
    if "://" in host:
        from urllib.parse import urlparse
        parsed_target = urlparse(host)
        host = parsed_target.hostname or host
    else:
        host = host.split("/")[0]
    if not host or any(ord(ch) < 32 or ch == " " for ch in host):
        await denied(update, "Use a hostname or IP address.", title="Invalid Target")
        return
    if ports is not None and any(p < 1 or p > 65535 for p in ports):
        await denied(update, "Use a port number from 1 to 65535.", title="Invalid Port")
        return

    from scanner.port_scanner.port_scanner import (
        configured_allowlist, format_port_report, summarize_port_results,
    )
    allowlist = configured_allowlist()
    rejected = [p for p in (ports or []) if p not in allowlist]
    if rejected:
        await reply(
            update, "Ports Not Allowed",
            [design.warning(f"Not in the allowlist and not probed: {rejected}")],
            emoji=design.GLYPH["warning"],
        )

    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "PORT_SCAN",
        "target": host, "status": "RUNNING", "mode": "allowlist",
        "created_at": now_iso(), "started_at": now_iso(),
        "cancel_flag": 0, "cancelled_at": None, "cancelled_by": None, "cancel_reason": None,
    })
    running = [
        design.category(design.GLYPH["ports"], "Port Scan Running"), "",
        design.field("Target", host),
        design.field("Job", job_id),
        design.note("Allowlisted ports only. Tap Cancel to stop this scan."),
    ]
    msg = await update.message.reply_text(
        render("\n".join(running)),
        parse_mode="HTML",
        reply_markup=scan_running_kb(job_id, "port"),
    )
    try:
        results = await scan_ports(host, ports=ports)
        if results and results[0].get("error") == "scan cancelled":
            await db.update(
                "scan_jobs",
                {"status": "CANCELLED", "finished_at": now_iso()},
                "job_id=?",
                (job_id,),
            )
            await msg.edit_text(
                render("\n".join([
                    design.category(design.GLYPH["cancel"], "Scan Cancelled"), "",
                    design.field("Job", job_id),
                    design.note("The scan stopped and its job is closed."),
                ])),
                parse_mode="HTML",
                reply_markup=back_to_user_menu(),
            )
            return
        started_at = now_iso()
        scan = {
            "host": host,
            "target": host,
            "timestamp": started_at,
            "started_at": started_at,
            "completed_at": now_iso(),
            "data_class": "LIVE RESULT",
            "scan_mode": "FRESH DIRECT CHECKS",
            "ports": results,
            "allowlist": allowlist,
            "summary": summarize_port_results(results),
        }
        scan["freshness"] = assess_freshness(scan)
        scan["dns_state"] = {
            "state": "PORT EVIDENCE ONLY",
            "detail": "this job tested allowlisted ports; it did not run DNS or HTTP analysis",
            "application_state": (
                f"OPEN ALLOWLISTED PORT(S): {scan['summary']['open_ports']}"
                if scan["summary"]["open_ports"] else "NO OPEN ALLOWLISTED PORT"
            ),
        }
        report = format_port_report(host, results, allowlist)
        summary = exec_summary(scan)
        await db.update("scan_jobs", {
            "status": "COMPLETED", "finished_at": now_iso(),
            "result_summary": report[:500],
        }, "job_id=?", (job_id,))
        store_scan(job_id, "PORT_SCAN", scan, report, summary=summary, user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(scan)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        pages = render_pages(summary)
        await msg.edit_text(pages[0], parse_mode="HTML")
        for i, page in enumerate(pages):
            if i == 0:
                continue
            await update.message.reply_text(
                page, parse_mode="HTML",
                reply_markup=scan_result_menu(job_id, "PORT_SCAN") if i == len(pages) - 1 else None,
            )
        if len(pages) == 1:
            await msg.edit_text(pages[0], parse_mode="HTML", reply_markup=scan_result_menu(job_id, "PORT_SCAN"))
        # Real-time registry update from port evidence too.
        try:
            await update_from_scan(scan, source="port_scan")
        except Exception as e:
            logger.error("registry port update failed: %s", e)
    except Exception as e:
        logger.exception("ports failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)[:300]}, "job_id=?", (job_id,))
        await msg.edit_text(
            render("\n".join([
                design.category(design.GLYPH["bad"], "Port Diagnostics Failed"), "",
                design.field("Job", job_id),
                design.warning(str(e)[:300]),
            ])),
            parse_mode="HTML",
        )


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
        for page in render_pages("\n".join(lines)):
            await update.message.reply_text(page, parse_mode="HTML")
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
        await update.message.reply_text("Usage: /compare <job_id_1> <job_id_2>")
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
    for page in render_pages(body):
        await update.message.reply_text(page, parse_mode="HTML")
