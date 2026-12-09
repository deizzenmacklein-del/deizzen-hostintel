"""Command handlers for scans and features."""
import logging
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
from registry.registry import add_or_update_host
from reports.reports import text_to_pdf, txt_bytes
from config.settings import Config
from bot.scan_cache import store_scan
from bot.handlers.scan_nav import exec_summary
from bot.keyboards.scan_nav_kb import scan_result_menu
from scanner.port_scanner.port_scanner import scan_ports
from intelligence.url_intelligence.url_extractor import extract_urls

logger = logging.getLogger(__name__)


def _job_id():
    return "JOB-" + uuid.uuid4().hex[:10]


async def scan_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await update.message.reply_text("System is in emergency lockdown.")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
        return
    if not await rate_limit_check(tg_id, "scan"):
        await update.message.reply_text("Rate limit exceeded. Try later.")
        return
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
        await update.message.reply_text("Usage: /scan <target>  (or multiple lines)")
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
    })
    msg = await update.message.reply_text(f"Scanning {target}... (job {job_id})")
    try:
        scan = await scan_host(target)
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
        http_status = http.get("https_status") or http.get("http_status")
        if http_status == 200:
            host = scan.get("host")
            await add_or_update_host(host, {
                "resolved_ip": scan.get("ip"),
                "http_status": http_status,
                "server_tech": str((scan.get("server_tech") or {}).get("technologies")),
                "os_indicator": scan.get("os_indicator"),
                "cdn_proxy": str((scan.get("cdn") or {}).get("provider")),
                "discovery_source": "host_scan",
                "confidence": "VERIFIED",
            })
        store_scan(job_id, "HOST_SCAN", scan, report, summary=exec_summary(scan), user_id=tg_id)
        try:
            import json as _json
            await db.update("scan_jobs", {"result_json": _json.dumps(scan)}, "job_id=?", (job_id,))
        except Exception as e:
            logger.error("result_json store failed: %s", e)
        await msg.edit_text(exec_summary(scan), reply_markup=scan_result_menu(job_id))
        try:
            pdf = text_to_pdf("Host Scan Report", report)
            await update.message.reply_document(document=pdf, filename=f"{job_id}.pdf")
            await update.message.reply_document(document=txt_bytes(report), filename=f"{job_id}.txt")
        except Exception as e:
            logger.error("file send failed: %s", e)
    except Exception as e:
        logger.exception("scan failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await msg.edit_text(f"Scan failed: {e}")


async def run_bulk_scan(update, context, targets, mode, cats):
    tg_id = update.effective_user.id
    await update.message.reply_text(f"Bulk scanning {len(targets)} targets...")
    for t in targets:
        await run_single_scan(update, context, t, mode, cats)


async def sni_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await update.message.reply_text("System is in emergency lockdown.")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
        return
    args = context.args
    if not args:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    else:
        target = " ".join(args)
    if not target:
        await update.message.reply_text("Usage: /sni <hostname> [dest_ip]")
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
    msg = await update.message.reply_text(f"Analyzing SNI for {hostname}... (job {job_id})")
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
        await msg.edit_text(report[:4000])
        try:
            pdf = text_to_pdf("SNI Analysis Report", report)
            await update.message.reply_document(document=pdf, filename=f"{job_id}.pdf")
            await update.message.reply_document(document=txt_bytes(report), filename=f"{job_id}.txt")
        except Exception as e:
            logger.error("file send failed: %s", e)
    except Exception as e:
        logger.exception("sni failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await msg.edit_text(f"SNI analysis failed: {e}")


async def ws_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await update.message.reply_text("System is in emergency lockdown.")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
        return
    args = context.args
    if args:
        endpoint = " ".join(args)
    else:
        text = update.message.text or ""
        parts = text.split(None, 1)
        endpoint = parts[1].strip() if len(parts) > 1 else ""
    if not endpoint:
        await update.message.reply_text("Usage: /ws <endpoint>")
        return
    job_id = _job_id()
    db = await get_db()
    await db.insert("scan_jobs", {
        "job_id": job_id, "user_telegram_id": tg_id, "scan_type": "WS_TEST",
        "target": endpoint, "status": "RUNNING", "mode": "auto", "created_at": now_iso(), "started_at": now_iso(),
    })
    msg = await update.message.reply_text(f"Testing WebSocket {endpoint}... (job {job_id})")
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
        await msg.edit_text(report[:4000])
        try:
            pdf = text_to_pdf("WebSocket Test Report", report)
            await update.message.reply_document(document=pdf, filename=f"{job_id}.pdf")
            await update.message.reply_document(document=txt_bytes(report), filename=f"{job_id}.txt")
        except Exception as e:
            logger.error("file send failed: %s", e)
    except Exception as e:
        logger.exception("ws failed")
        await db.update("scan_jobs", {"status": "FAILED", "finished_at": now_iso(), "error": str(e)}, "job_id=?", (job_id,))
        await msg.edit_text(f"WebSocket test failed: {e}")


async def discover_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await update.message.reply_text("System is in emergency lockdown.")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
        return
    args = context.args
    if args:
        target = " ".join(args)
    else:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    if not target:
        await update.message.reply_text("Usage: /discover <target>")
        return
    domain = target.replace("https://", "").replace("http://", "").split("/")[0].split(":")[0]
    job_id = _job_id()
    db = await get_db()
    await db.insert("discovery_sessions", {
        "session_id": job_id, "user_telegram_id": tg_id, "target": target,
        "depth": Config.DISCOVERY_DEPTH, "status": "RUNNING", "created_at": now_iso(),
    })
    msg = await update.message.reply_text(f"Discovering hosts for {domain}... (session {job_id})")
    try:
        subs = await discover_subdomains(domain)
        start_url = target if "://" in target else f"https://{domain}"
        rec = await recursive_discover(start_url, max_depth=Config.DISCOVERY_DEPTH)
        lines = []
        lines.append("=== DISCOVERY REPORT ===")
        lines.append(f"Target: {target}")
        lines.append(f"Domain: {domain}")
        lines.append("")
        lines.append(f"Subdomains found (crt.sh+dns): {len(subs['all'])}")
        for s in subs["all"][:50]:
            lines.append(f"  - {s}")
        lines.append("")
        lines.append(f"Recursive discovery total hosts: {rec['total']}")
        for depth, hosts in rec["by_depth"].items():
            lines.append(f"  Depth {depth}: {len(hosts)} hosts")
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
            if status == 200:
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
        lines.append(f"Hosts HTTP-checked: {checked}")
        lines.append(f"Registered (HTTP 200): {registered}")
        report = "\n".join(lines)
        await msg.edit_text(report[:4000])
        try:
            pdf = text_to_pdf("Discovery Report", report)
            await update.message.reply_document(document=pdf, filename=f"{job_id}.pdf")
            await update.message.reply_document(document=txt_bytes(report), filename=f"{job_id}.txt")
        except Exception as e:
            logger.error("file send failed: %s", e)
    except Exception as e:
        logger.exception("discovery failed")
        await db.update("discovery_sessions", {"status": "FAILED", "finished_at": now_iso()}, "session_id=?", (job_id,))
        await msg.edit_text(f"Discovery failed: {e}")


async def history_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
        return
    db = await get_db()
    rows = await db.fetchall("SELECT job_id, scan_type, target, status, created_at FROM scan_jobs WHERE user_telegram_id=? ORDER BY id DESC LIMIT 20", (tg_id,))
    if not rows:
        await update.message.reply_text("No history.")
        return
    lines = ["Your scan history:"]
    for r in rows:
        lines.append(f"- {r['job_id']} | {r['scan_type']} | {r['target']} | {r['status']} | {r['created_at'][:16]}")
    await update.message.reply_text("\n".join(lines))


async def account_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    from security.auth import get_user
    u = await get_user(tg_id)
    if not u:
        await update.message.reply_text("No account found. Use /start")
        return
    text = (
        f"Telegram ID: {u['telegram_id']}\n"
        f"Username: {u['username']}\n"
        f"State: {u['state']}\n"
        f"Registered: {u['created_at']}\n"
        f"Last activity: {u['last_activity']}\n"
    )
    await update.message.reply_text(text)


async def help_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    text = (
        "Commands:\n"
        "/start - start bot\n"
        "/scan <target> - run host scan\n"
        "/sni <target> [dest_ip] - SNI analysis\n"
        "/ws <endpoint> - WebSocket test\n"
        "/discover <target> - host discovery\n"
        "/history - scan history\n"
        "/account - account info\n"
        "/help - this help\n"
    )
    await update.message.reply_text(text)


async def admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    from bot.keyboards.admin_kb import admin_main_menu
    await update.message.reply_text("Admin menu:", reply_markup=admin_main_menu())


async def approve_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "user_management"):
        await update.message.reply_text("Insufficient permissions.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /approve <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Invalid ID.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await update.message.reply_text("Cannot modify primary owner.")
        return
    from security.auth import set_user_state
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="approved by admin")
    await update.message.reply_text(f"User {target} approved.")
    try:
        await context.bot.send_message(chat_id=target, text="Your registration has been approved. Use /start to access the dashboard.")
    except Exception:
        pass


async def reject_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "user_management"):
        await update.message.reply_text("Insufficient permissions.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /reject <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Invalid ID.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await update.message.reply_text("Cannot modify primary owner.")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "rejected"
    from security.auth import set_user_state
    await set_user_state(target, "REJECTED", actor_id=tg_id, reason=reason)
    await update.message.reply_text(f"User {target} rejected.")
    try:
        await context.bot.send_message(chat_id=target, text=f"Your registration was rejected. Contact admin.")
    except Exception:
        pass


async def block_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "user_management"):
        await update.message.reply_text("Insufficient permissions.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /block <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Invalid ID.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await update.message.reply_text("Cannot modify primary owner.")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "blocked"
    from security.auth import set_user_state
    await set_user_state(target, "BLOCKED", actor_id=tg_id, reason=reason)
    await update.message.reply_text(f"User {target} blocked.")


async def suspend_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "user_management"):
        await update.message.reply_text("Insufficient permissions.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /suspend <telegram_id> [reason]")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Invalid ID.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await update.message.reply_text("Cannot modify primary owner.")
        return
    reason = " ".join(context.args[1:]) if len(context.args) > 1 else "suspended"
    from security.auth import set_user_state
    await set_user_state(target, "SUSPENDED", actor_id=tg_id, reason=reason)
    await update.message.reply_text(f"User {target} suspended.")


async def restore_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "user_management"):
        await update.message.reply_text("Insufficient permissions.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /restore <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Invalid ID.")
        return
    if target == Config.PRIMARY_OWNER_ID:
        await update.message.reply_text("Cannot modify primary owner.")
        return
    from security.auth import set_user_state
    await set_user_state(target, "APPROVED", actor_id=tg_id, reason="restored")
    await update.message.reply_text(f"User {target} restored.")


async def backup_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "system_operations"):
        await update.message.reply_text("Insufficient permissions.")
        return
    from backup.backup_manager import create_backup
    ok, fname, err = await create_backup()
    if ok:
        await update.message.reply_text(f"Backup created: {fname}")
    else:
        await update.message.reply_text(f"Backup failed: {err}")


async def appoint_admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "system_operations"):
        await update.message.reply_text("Insufficient permissions.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /appoint_admin <telegram_id> <perms comma-separated>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Invalid ID.")
        return
    perms = context.args[1].split(",") if len(context.args) > 1 else []
    perms = [p.strip() for p in perms if p.strip()]
    from security.auth import appoint_admin
    ok, msg = await appoint_admin(target, perms, tg_id)
    await update.message.reply_text(msg)


async def remove_admin_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "system_operations"):
        await update.message.reply_text("Insufficient permissions.")
        return
    if not context.args:
        await update.message.reply_text("Usage: /remove_admin <telegram_id>")
        return
    try:
        target = int(context.args[0])
    except ValueError:
        await update.message.reply_text("Invalid ID.")
        return
    from security.auth import remove_admin
    ok, msg = await remove_admin(target, tg_id)
    await update.message.reply_text(msg)


async def lockdown_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "system_operations"):
        await update.message.reply_text("Insufficient permissions.")
        return
    reason = " ".join(context.args) if context.args else "manual lockdown"
    from security.lockdown import activate_lockdown
    ok, msg = await activate_lockdown(tg_id, reason=reason, auto=False)
    await update.message.reply_text(msg)


async def unlock_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.message.reply_text("Unauthorized.")
        return
    if not await has_permission(tg_id, "system_operations"):
        await update.message.reply_text("Insufficient permissions.")
        return
    from security.lockdown import release_lockdown
    ok, msg = await release_lockdown(tg_id)
    await update.message.reply_text(msg)


async def recover_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not context.args:
        await update.message.reply_text("Usage: /recover <recovery_code>")
        return
    code = " ".join(context.args)
    from security.recovery import perform_recovery
    from telegram import Bot
    bot = update.get_bot()
    ok, msg = await perform_recovery(tg_id, code, bot=bot)
    await update.message.reply_text(msg)


async def ports_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await update.message.reply_text("System is in emergency lockdown.")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
        return
    args = context.args
    target = " ".join(args) if args else ""
    if not target:
        text = update.message.text or ""
        parts = text.split(None, 1)
        target = parts[1].strip() if len(parts) > 1 else ""
    if not target:
        await update.message.reply_text("Usage: /ports <host> [ports comma-separated]")
        return
    # optional ports
    ports = None
    host = target
    if " " in target:
        host, ports_str = target.split(None, 1)
        try:
            ports = [int(p.strip()) for p in ports_str.split(",") if p.strip()]
        except ValueError:
            ports = None
    await update.message.reply_text(f"Scanning ports for {host}...")
    try:
        results = await scan_ports(host, ports=ports)
        lines = [f"Port scan: {host}", ""]
        for r in results:
            lines.append(f"{r['port']}/{r.get('service') or '?'}: {r['status']} {r.get('latency_ms') or ''} {r.get('error') or ''}".strip())
        await update.message.reply_text("\n".join(lines))
    except Exception as e:
        await update.message.reply_text(f"Port scan failed: {e}")


async def fetch_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if await is_lockdown_active() and not await is_admin(tg_id):
        await update.message.reply_text("System is in emergency lockdown.")
        return
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
        return
    args = context.args
    url = " ".join(args) if args else ""
    if not url:
        text = update.message.text or ""
        parts = text.split(None, 1)
        url = parts[1].strip() if len(parts) > 1 else ""
    if not url:
        await update.message.reply_text("Usage: /fetch <url>")
        return
    from security.ssrf import pinned_fetch
    await update.message.reply_text(f"Fetching {url}...")
    try:
        r, chain, err = await pinned_fetch(url, timeout=Config.RESP_TIMEOUT, max_redirects=Config.MAX_REDIRECTS)
        if err:
            await update.message.reply_text(f"Fetch blocked/failed: {err}")
            return
        text_content = r.text[:20000] if (r.headers.get("content-type", "").startswith("text") or "html" in r.headers.get("content-type", "")) else ""
        extracted = extract_urls(text_content, base_url=str(r.url))
        lines = []
        lines.append("⚡ CURL-STYLE FETCH")
        lines.append(f"URL: {url}")
        lines.append(f"Final URL: {r.url}")
        lines.append(f"Status: {r.status_code}")
        lines.append(f"Content-Type: {r.headers.get('content-type')}")
        lines.append(f"Size: {len(r.content)} bytes")
        lines.append("")
        lines.append(f"Redirects: {len(chain)-1}")
        for c in chain[1:]:
            lines.append(f"  -> {c}")
        lines.append("")
        lines.append("Extracted hostnames:")
        for h in extracted.get("unique_hosts", [])[:50]:
            lines.append(f"  - {h}")
        lines.append("")
        lines.append(f"Absolute HTTPS URLs: {len(extracted.get('absolute_https', []))}")
        lines.append(f"Absolute HTTP URLs: {len(extracted.get('absolute_http', []))}")
        lines.append("⚡ POWERED BY DEIZZEN 001")
        await update.message.reply_text("\n".join(lines)[:4000])
    except Exception as e:
        await update.message.reply_text(f"Fetch failed: {e}")


async def compare_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    allowed, reason = await check_user_access(tg_id)
    if not allowed:
        await update.message.reply_text(f"Access not allowed: {reason}")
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
        await update.message.reply_text("One or both scans not found or not owned by you.")
        return
    import json as _json
    try:
        a = _json.loads(r1.get("result_json") or "{}")
        b = _json.loads(r2.get("result_json") or "{}")
    except Exception as e:
        await update.message.reply_text(f"Could not parse scan data: {e}")
        return
    if not a or not b:
        await update.message.reply_text("Scan data missing or incomplete. Cannot compare.")
        return
    # determine comparison type
    if r1.get("scan_type") == "SNI_SCAN" or r2.get("scan_type") == "SNI_SCAN":
        from intelligence.historical_comparison import compare_sni_scans
        diff = compare_sni_scans(a, b)
        lines = ["SNI COMPARISON", f"{j1} vs {j2}", ""]
        for k, v in diff.items():
            lines.append(f"{k}: {v}")
    else:
        from intelligence.historical_comparison import compare_host_scans
        diff = compare_host_scans(a, b)
        lines = ["HOST SCAN COMPARISON", f"{j1} vs {j2}", ""]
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
    await update.message.reply_text("\n".join(lines)[:4000])
