"""Real worker execution for administrator scan retries."""
import json
import logging
import uuid

from database.db import get_db, now_iso

logger = logging.getLogger(__name__)

RETRYABLE_STATUSES = ("FAILED", "ERROR", "INTERRUPTED", "CANCELLED")


class ScanRetryNotExecuted(RuntimeError):
    """Raised when a queued retry cannot execute because its scan state changed."""

    def __init__(self, message, scan_status=None):
        super().__init__(message)
        self.scan_status = str(scan_status or "").upper()


async def enqueue_scan_retry(original_job_id, actor_id):
    """Create one new scan and enqueue it on the real background worker."""
    db = await get_db()
    original = await db.fetchone(
        "SELECT * FROM scan_jobs WHERE job_id=?", (original_job_id,),
    )
    if not original:
        return None, "Scan not found."
    status = str(original.get("status") or "").upper()
    if status not in RETRYABLE_STATUSES:
        return None, "Only failed, interrupted or cancelled scans can be retried."
    scan_type = str(original.get("scan_type") or "").upper()
    if scan_type not in ("HOST_SCAN", "DISCOVERY", "WS_TEST", "SNI_SCAN", "PORT_SCAN"):
        return None, "This scan type cannot be retried by the worker."
    # Serialize the duplicate check and creation on one transaction.
    await db.conn.execute("BEGIN IMMEDIATE")
    try:
        existing = await db.fetchone(
            "SELECT job_id, status FROM scan_jobs WHERE retry_of=? "
            "AND status IN ('PENDING','RUNNING','STARTED','COMPLETED','SUCCESS','PARTIAL') "
            "ORDER BY id DESC LIMIT 1",
            (original_job_id,),
        )
        if existing:
            await db.conn.commit()
            return {
                "job_id": existing.get("job_id"),
                "background_job_id": None,
                "existing": True,
                "status": existing.get("status"),
            }, None
        from bot.handlers.scan_ref import new_scan_ref
        new_id = new_scan_ref()
        now = now_iso()
        await db.conn.execute(
            "INSERT INTO scan_jobs (job_id, user_telegram_id, scan_type, target, status, "
            "mode, options, created_at, retry_of, retry_count) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (new_id, original.get("user_telegram_id"), scan_type, original.get("target"),
             "PENDING", original.get("mode") or "auto", original.get("options"),
             now, original_job_id,
             int(original.get("retry_count") or 0) + 1),
        )
        bg_id = "BG-" + uuid.uuid4().hex[:12]
        payload = {
            "scan_job_id": new_id, "original_job_id": original_job_id,
            "scan_type": scan_type, "target": original.get("target"),
            "mode": original.get("mode") or "auto",
            "options": original.get("options"),
            "user_telegram_id": original.get("user_telegram_id"),
            "actor_id": actor_id,
        }
        await db.conn.execute(
            "INSERT INTO background_jobs (job_id, owner_telegram_id, job_type, target, "
            "payload, status, priority, attempts, max_attempts, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (bg_id, actor_id, "scan_retry", original.get("target"),
             json.dumps(payload), "PENDING", 3, 0, 3, now),
        )
        await db.conn.commit()
        return {
            "job_id": new_id, "background_job_id": bg_id,
            "existing": False, "status": "PENDING",
        }, None
    except Exception as exc:
        try:
            await db.conn.rollback()
        except Exception:
            pass
        logger.exception("scan retry enqueue failed: %s", exc)
        return None, "The retry could not be queued."


def _options_from_row(mode, raw_options):
    from bot.handlers.scan_run import scan_options
    if isinstance(raw_options, dict):
        return raw_options
    cats = [part.strip() for part in str(raw_options or "").split(",") if part.strip()]
    return scan_options(mode, cats)


async def execute_scan_retry(payload, worker_id, bot=None):
    """Execute one queued retry through the real scanner modules."""
    db = await get_db()
    job_id = payload.get("scan_job_id")
    scan_type = str(payload.get("scan_type") or "").upper()
    target = payload.get("target")
    user_id = payload.get("user_telegram_id")
    row = await db.fetchone("SELECT * FROM scan_jobs WHERE job_id=?", (job_id,))
    if not row:
        raise RuntimeError("Queued retry scan record is missing.")
    current_status = str(row.get("status") or "").upper()
    if current_status not in ("PENDING", "RUNNING", "STARTED"):
        raise ScanRetryNotExecuted(
            "Queued retry was not executed because the linked scan is %s."
            % (current_status or "UNKNOWN"),
            scan_status=current_status,
        )
    await db.update("scan_jobs", {
        "status": "RUNNING", "started_at": now_iso(), "worker_id": worker_id,
    }, "job_id=?", (job_id,))
    try:
        if scan_type == "HOST_SCAN":
            await _run_host(job_id, row, payload, worker_id)
        elif scan_type == "WS_TEST":
            await _run_ws(job_id, target, user_id)
        elif scan_type == "SNI_SCAN":
            await _run_sni(job_id, target, user_id)
        elif scan_type == "PORT_SCAN":
            await _run_ports(job_id, target, user_id)
        elif scan_type == "DISCOVERY":
            return await _run_discovery(job_id, row, target, user_id)
        else:
            raise ValueError("Unsupported retry scan type: %s" % scan_type)
        fresh = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id=?", (job_id,))
        return (fresh or {}).get("status") or "COMPLETED"
    except Exception as exc:
        logger.exception("retry scan %s failed: %s", job_id, exc)
        await db.update("scan_jobs", {
            "status": "FAILED", "finished_at": now_iso(),
            "error": str(exc)[:500], "worker_id": worker_id,
        }, "job_id=?", (job_id,))
        await _notify(user_id, job_id, scan_type, target, "FAILED")
        return "FAILED"


async def _notify(user_id, job_id, scan_type, target, status):
    if not user_id:
        return
    try:
        from notifications.centre import notify_scan_lifecycle
        await notify_scan_lifecycle(user_id, job_id, scan_type, target, status)
    except Exception:
        pass


async def _run_host(job_id, row, payload, worker_id):
    from scanner.host_scanner.host_scanner import scan_host, format_host_report
    from bot.scan_cache import store_scan
    from bot.handlers.scan_nav import exec_summary
    from registry.registry import update_from_scan
    db = await get_db()
    mode = payload.get("mode") or row.get("mode") or "auto"
    options = _options_from_row(mode, payload.get("options") or row.get("options"))
    scan = await scan_host(target=payload.get("target"), mode=mode, options=options, job_id=job_id)
    status = str(scan.get("status") or "").upper()
    if status == "ERROR":
        error_text = "; ".join(str(x) for x in (scan.get("errors") or []) if str(x).strip()) or "Scan failed."
        await db.update("scan_jobs", {
            "status": "FAILED", "finished_at": now_iso(),
            "error": error_text[:500], "worker_id": worker_id,
        }, "job_id=?", (job_id,))
        await _notify(row.get("user_telegram_id"), job_id, "HOST_SCAN", payload.get("target"), "FAILED")
        return
    if status == "CANCELLED":
        await db.update("scan_jobs", {
            "status": "CANCELLED", "finished_at": now_iso(), "worker_id": worker_id,
        }, "job_id=?", (job_id,))
        await _notify(row.get("user_telegram_id"), job_id, "HOST_SCAN", payload.get("target"), "CANCELLED")
        return
    report = format_host_report(scan)
    http = scan.get("http") or {}
    dns = scan.get("dns") or {}
    ipi = scan.get("ip_intel") or {}
    await db.insert("host_scan_results", {
        "job_id": job_id, "target": payload.get("target"),
        "dns_a": str(dns.get("A", {}).get("values")),
        "dns_aaaa": str(dns.get("AAAA", {}).get("values")),
        "dns_mx": str(dns.get("MX", {}).get("values")),
        "dns_ns": str(dns.get("NS", {}).get("values")),
        "dns_txt": str(dns.get("TXT", {}).get("values")),
        "dns_cname": str(dns.get("CNAME", {}).get("values")),
        "http_status": http.get("http_status"), "https_status": http.get("https_status"),
        "final_url": http.get("final_url"), "redirect_chain": str(http.get("redirect_chain")),
        "content_type": http.get("content_type"), "response_time_ms": http.get("response_time_ms"),
        "server_header": http.get("server_header"), "ip_address": scan.get("ip"),
        "country": ipi.get("country"), "isp": ipi.get("isp"), "asn": ipi.get("asn"),
        "org": ipi.get("org"), "hosting_provider": ipi.get("hosting"),
        "reverse_dns": ipi.get("reverse_dns"),
        "server_tech": str((scan.get("server_tech") or {}).get("technologies")),
        "os_indicator": scan.get("os_indicator"),
        "cdn_proxy": str((scan.get("cdn") or {}).get("provider")),
        "errors": str(scan.get("errors", []) + (http.get("errors") or [])),
        "scanned_at": now_iso(),
    })
    await db.update("scan_jobs", {
        "status": "COMPLETED", "finished_at": now_iso(),
        "result_summary": report[:500], "worker_id": worker_id,
        "result_json": json.dumps(scan),
    }, "job_id=?", (job_id,))
    store_scan(job_id, "HOST_SCAN", scan, report, summary=exec_summary(scan),
               user_id=row.get("user_telegram_id"))
    try:
        await update_from_scan(scan, source="host_scan_retry", submitted_by=row.get("user_telegram_id"))
    except Exception as exc:
        logger.error("retry registry update failed: %s", exc)
    await _notify(row.get("user_telegram_id"), job_id, "HOST_SCAN", payload.get("target"), "COMPLETED")


async def _run_ws(job_id, target, user_id):
    from scanner.websocket_tester.websocket_tester import test_websocket, format_ws_report
    from bot.scan_cache import store_scan
    db = await get_db()
    result = await test_websocket(target)
    report = format_ws_report(result)
    await db.insert("websocket_results", {
        "job_id": job_id, "endpoint": target, "protocol": result.get("scheme"),
        "dns_ok": 1 if result.get("dns_ok") else 0,
        "tcp_ok": 1 if result.get("tcp_ok") else 0,
        "tls_ok": 1 if result.get("tls_ok") else 0,
        "upgrade_ok": 1 if result.get("upgrade_ok") else 0,
        "handshake_ok": 1 if result.get("handshake_ok") else 0,
        "status_code": result.get("status_code"), "headers": str(result.get("headers")),
        "latency_ms": result.get("latency_ms"), "error": result.get("error"),
        "scanned_at": now_iso(),
    })
    await db.update("scan_jobs", {
        "status": "COMPLETED", "finished_at": now_iso(),
        "result_summary": report[:500], "result_json": json.dumps(result),
    }, "job_id=?", (job_id,))
    store_scan(job_id, "WS_TEST", result, report, user_id=user_id)
    await _notify(user_id, job_id, "WS_TEST", target, "COMPLETED")


async def _run_sni(job_id, target, user_id):
    from scanner.sni_analyzer.sni_analyzer import analyze_sni, format_sni_report
    from bot.scan_cache import store_scan
    db = await get_db()
    parts = str(target or "").split()
    hostname = parts[0]
    dest_ip = parts[1] if len(parts) > 1 else None
    result = await analyze_sni(hostname, dest_ip=dest_ip)
    report = format_sni_report(result)
    await db.insert("sni_results", {
        "job_id": job_id, "hostname": hostname, "dest_ip": result.get("dest_ip"),
        "tls_version": result.get("tls_version"), "cipher_suite": result.get("cipher_suite"),
        "cert_subject": result.get("cert_subject"), "cert_issuer": result.get("cert_issuer"),
        "cert_not_before": result.get("cert_not_before"), "cert_not_after": result.get("cert_not_after"),
        "cert_san": str(result.get("cert_san")),
        "cert_trusted": 1 if result.get("trusted") else 0,
        "hostname_match": 1 if result.get("hostname_match") else 0,
        "handshake_latency_ms": result.get("latency_ms"),
        "protocols_tested": str(result.get("protocols_tested")),
        "websocket_basic": str(result.get("websocket_basic")), "scanned_at": now_iso(),
    })
    await db.update("scan_jobs", {
        "status": "COMPLETED", "finished_at": now_iso(),
        "result_summary": report[:500], "result_json": json.dumps(result),
    }, "job_id=?", (job_id,))
    store_scan(job_id, "SNI_SCAN", result, report, user_id=user_id)
    await _notify(user_id, job_id, "SNI_SCAN", target, "COMPLETED")


async def _run_ports(job_id, target, user_id):
    from scanner.port_scanner.port_scanner import scan_ports, configured_allowlist, format_port_report, summarize_port_results
    from bot.scan_cache import store_scan
    from bot.handlers.scan_nav import exec_summary
    db = await get_db()
    allowlist = configured_allowlist()
    results = await scan_ports(target, ports=allowlist)
    started_at = now_iso()
    scan = {
        "host": target, "target": target, "timestamp": started_at,
        "started_at": started_at, "completed_at": now_iso(),
        "status": "SUCCESS", "ports": results, "allowlist": allowlist,
        "summary": summarize_port_results(results),
    }
    report = format_port_report(target, results, allowlist)
    await db.update("scan_jobs", {
        "status": "COMPLETED", "finished_at": now_iso(),
        "result_summary": report[:500], "result_json": json.dumps(scan),
    }, "job_id=?", (job_id,))
    store_scan(job_id, "PORT_SCAN", scan, report, summary=exec_summary(scan), user_id=user_id)
    await _notify(user_id, job_id, "PORT_SCAN", target, "COMPLETED")


class _FakeUser:
    def __init__(self, uid):
        self.id = uid
        self.username = None
        self.full_name = ""


class _FakeMessage:
    def __init__(self, uid):
        self.message_id = 1
        self.chat_id = uid
        self.from_user = _FakeUser(uid)

    async def reply_text(self, *args, **kwargs):
        return self

    async def edit_text(self, *args, **kwargs):
        return self


class _FakeUpdate:
    def __init__(self, uid):
        self.effective_user = _FakeUser(uid)
        self.effective_message = _FakeMessage(uid)
        self.message = self.effective_message


async def _run_discovery(job_id, row, target, user_id):
    from bot.handlers.discover_ops import run_discovery
    db = await get_db()
    # run_discovery creates its own scan_jobs row with this distinct id.  Remove
    # the placeholder PENDING row first, then restore the retry link.
    await db.execute(
        "DELETE FROM scan_jobs WHERE job_id=? AND status='PENDING'", (job_id,),
    )
    try:
        result = await run_discovery(
            _FakeUpdate(user_id),
            type("_Ctx", (), {"user_data": {}, "bot": None, "args": []})(),
            target, job_id=job_id,
        )
        linked = await db.fetchone("SELECT job_id FROM scan_jobs WHERE job_id=?", (job_id,))
        if linked:
            await db.update("scan_jobs", {"retry_of": row.get("retry_of"),
                                          "retry_count": row.get("retry_count")},
                            "job_id=?", (job_id,))
        fresh = await db.fetchone("SELECT status FROM scan_jobs WHERE job_id=?", (job_id,))
        return (fresh or {}).get("status") or (result or {}).get("status") or "COMPLETED"
    except Exception as exc:
        await db.insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": user_id,
            "scan_type": row.get("scan_type"), "target": target,
            "status": "FAILED", "mode": row.get("mode"),
            "options": row.get("options"), "created_at": row.get("created_at") or now_iso(),
            "finished_at": now_iso(), "error": str(exc)[:500],
            "retry_of": row.get("retry_of"), "retry_count": row.get("retry_count"),
        })
        await _notify(user_id, job_id, "DISCOVERY", target, "FAILED")
        return "FAILED"
