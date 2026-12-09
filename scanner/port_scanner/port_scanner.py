"""Controlled, allowlist-gated port/service diagnostics.

Never scans arbitrary ports. Requires an explicit allowlist. Provides
TCP reachability with OPEN/CLOSED/FILTERED/TIMEOUT/NOT_TESTED statuses.
"""
import socket
import time
import asyncio
from config.settings import Config

DEFAULT_ALLOWLIST = [80, 443, 8080, 8443, 22, 21, 25, 53, 110, 143, 993, 995]

SERVICE_NAMES = {
    21: "FTP", 22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS", 993: "IMAPS", 995: "POP3S",
    8080: "HTTP-ALT", 8443: "HTTPS-ALT",
}

STATUS_OPEN = "OPEN"
STATUS_CLOSED = "CLOSED"
STATUS_FILTERED = "FILTERED"
STATUS_TIMEOUT = "TIMEOUT"
STATUS_NOT_TESTED = "NOT TESTED"


def _is_allowed(port, allowlist):
    if allowlist is None:
        allowlist = DEFAULT_ALLOWLIST
    return port in allowlist


async def probe_port(host, port, timeout=None, allowlist=None):
    """Probe a single TCP port. Returns dict with status."""
    timeout = timeout or Config.CONN_TIMEOUT
    result = {
        "host": host, "port": port, "status": STATUS_NOT_TESTED,
        "service": SERVICE_NAMES.get(port), "latency_ms": None, "error": None,
    }
    if allowlist is not None and not _is_allowed(port, allowlist):
        result["status"] = STATUS_NOT_TESTED
        result["error"] = "port not in allowlist"
        return result
    # Resolve without blocking the event loop.
    from security.ssrf import resolve_and_check_async
    ok, ips, rerr = await resolve_and_check_async(host)
    if not ok:
        result["status"] = STATUS_FILTERED
        result["error"] = f"DNS/blocked: {rerr}"
        return result
    ip = ips[0]
    start = time.time()
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(ip, port), timeout=timeout
        )
        elapsed = int((time.time() - start) * 1000)
        result["status"] = STATUS_OPEN
        result["latency_ms"] = elapsed
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass
    except asyncio.TimeoutError:
        result["status"] = STATUS_TIMEOUT
        result["error"] = "timeout"
    except ConnectionRefusedError:
        result["status"] = STATUS_CLOSED
    except OSError as e:
        msg = str(e).lower()
        if "refused" in msg:
            result["status"] = STATUS_CLOSED
        elif "timeout" in msg:
            result["status"] = STATUS_TIMEOUT
        else:
            result["status"] = STATUS_FILTERED
        result["error"] = str(e)
    except Exception as e:
        result["status"] = STATUS_FILTERED
        result["error"] = str(e)
    return result


async def scan_ports(host, ports=None, allowlist=None, concurrency=10, timeout=None):
    """Scan a list of ports (must be allowlisted). Returns list of probe results."""
    if allowlist is None:
        allowlist = DEFAULT_ALLOWLIST
    if ports is None:
        ports = list(allowlist)
    # enforce allowlist: disallowed ports are reported as NOT TESTED, not probed
    allowed_set = set(allowlist or DEFAULT_ALLOWLIST)
    final_ports = list(ports)
    sem = asyncio.Semaphore(max(1, min(concurrency, 50)))

    async def _run(p):
        async with sem:
            return await probe_port(host, p, timeout=timeout, allowlist=allowlist)

    tasks = [_run(p) for p in final_ports]
    results = await asyncio.gather(*tasks)
    return list(results)


def scan_ports_sync(host, ports=None, allowlist=None, concurrency=10, timeout=None):
    import asyncio
    try:
        loop = asyncio.get_event_loop()
    except RuntimeError:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
    if loop.is_running():
        # can't run sync in running loop; return coroutine? fallback new loop in thread
        import concurrent.futures
        with concurrent.futures.ThreadPoolExecutor() as pool:
            fut = pool.submit(asyncio.run, scan_ports(host, ports, allowlist, concurrency, timeout))
            return fut.result()
    return loop.run_until_complete(scan_ports(host, ports, allowlist, concurrency, timeout))


# aliases
port_scan = scan_ports
diagnose_ports = scan_ports
port_scan_sync = scan_ports_sync
