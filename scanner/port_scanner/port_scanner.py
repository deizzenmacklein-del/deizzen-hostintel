"""Controlled, allowlist-gated port and service diagnostics.

The feature never scans arbitrary ports and never expands the allowlist.  A
port can only be probed when it is in the configured allowlist (or in an
explicit allowlist passed by an administrator or a test).

Identification is read-only:
* TCP connection to the validated IP (SSRF pinning, no hostname fallback),
* a short read of the server greeting, or one HTTP HEAD request,
* TLS certificate verification for TLS ports.

No authentication, no credentials, no protocol commands, no exploitation.
An open port is never reported as a vulnerable service.
"""
import asyncio
import ipaddress
import ssl
import time
from datetime import datetime, timezone

from config.settings import Config
from security.ssrf import resolve_and_check_async
from scanner.port_scanner.service_id import (
    CONFIDENCE_NONE,
    HTTP_PORTS,
    TLS_PORTS,
    identify_service,
    identification_text,
    sanitize_banner,
)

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
STATUS_ERROR = "ERROR"
STATUS_NOT_TESTED = "NOT TESTED"

MAX_BANNER_BYTES = 2048
MAX_BANNER_REPORT_CHARS = 200
MAX_CONCURRENCY_HARD_CAP = 50


def configured_allowlist():
    """Ports from Config.PORT_ALLOWLIST.  No automatic expansion, ever."""
    raw = getattr(Config, "PORT_ALLOWLIST", "") or ""
    if isinstance(raw, (list, tuple, set)):
        values = list(raw)
    else:
        values = str(raw).split(",")
    ports = []
    for part in values:
        text = str(part).strip()
        if text.isdigit():
            number = int(text)
            if 1 <= number <= 65535:
                ports.append(number)
    if not ports:
        return list(DEFAULT_ALLOWLIST)
    return sorted(set(ports))


def _is_allowed(port, allowlist):
    if allowlist is None:
        allowlist = configured_allowlist()
    return port in allowlist


async def _open_connection(ip, port, ssl=None, server_hostname=None):
    """Single connection point.  Always called with the validated IP."""
    return await asyncio.open_connection(
        ip, port, ssl=ssl, server_hostname=server_hostname
    )


def _is_ip_literal(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _tls_context(host):
    """Verified TLS context.  Server hostname is the original host, not the IP."""
    ctx = ssl.create_default_context()
    if _is_ip_literal(host):
        ctx.check_hostname = False  # IP targets: chain only, hostname N/A
        return ctx, None
    return ctx, host


def _tls_trust(writer, host):
    """Report TLS trust separately from TCP reachability."""
    info = {
        "handshake": "OK",
        "verified": False,
        "trust": "TLS NOT VERIFIED",
        "tls_version": None,
        "cipher": None,
        "cert_subject": None,
        "cert_issuer": None,
        "cert_not_after": None,
        "error": None,
    }
    try:
        ssl_obj = writer.get_extra_info("ssl_object")
    except Exception:
        ssl_obj = None
    if ssl_obj is None:
        info["handshake"] = "UNKNOWN"
        info["error"] = "TLS object not available"
        return info
    try:
        info["verified"] = bool(ssl_obj.getpeercert())
        info["trust"] = (
            "TLS VERIFIED (CERTIFICATE CHAIN ONLY, IP TARGET)" if _is_ip_literal(host)
            else "TLS VERIFIED (CERTIFICATE AND HOSTNAME)"
        ) if info["verified"] else "TLS NOT VERIFIED"
    except Exception as e:
        info["error"] = str(e)[:150]
    try:
        info["tls_version"] = ssl_obj.version()
        cipher = ssl_obj.cipher()
        info["cipher"] = cipher[0] if cipher else None
    except Exception:
        pass
    try:
        cert = ssl_obj.getpeercert() or {}
        subject = dict(item[0] for item in cert.get("subject", ()))
        issuer = dict(item[0] for item in cert.get("issuer", ()))
        info["cert_subject"] = sanitize_banner(subject.get("commonName"), 120) or None
        info["cert_issuer"] = sanitize_banner(
            issuer.get("commonName") or issuer.get("organizationName"), 120
        ) or None
        info["cert_not_after"] = sanitize_banner(cert.get("notAfter"), 80) or None
    except Exception:
        pass
    return info


async def _read_banner(reader, timeout, limit=MAX_BANNER_BYTES, stop_at_line=True):
    """Read a bounded greeting with one total deadline.

    A server that drips one byte at a time cannot extend the read beyond
    ``timeout`` seconds in total.
    """
    data = bytearray()
    timed_out = False
    closed = False
    deadline = time.monotonic() + max(0.01, float(timeout or 0.01))
    try:
        while len(data) < limit:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            try:
                chunk = await asyncio.wait_for(reader.read(1024), timeout=remaining)
            except asyncio.TimeoutError:
                timed_out = True
                break
            if not chunk:
                closed = True
                break
            data.extend(chunk)
            if stop_at_line and b"\n" in data:
                break
    except asyncio.CancelledError:
        raise
    except Exception:
        closed = True
    return bytes(data[:limit]), timed_out, closed


def _http_request(host):
    """One safe HEAD request.  No path discovery, no methods that change state."""
    safe_host = host if all(c.isalnum() or c in ".:-[]" for c in host) else ""
    if not safe_host:
        return None
    return (
        "HEAD / HTTP/1.1\r\n"
        f"Host: {safe_host}\r\n"
        "User-Agent: DEIZZEN-HOSTINTEL\r\n"
        "Accept: */*\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("latin-1")


def _now():
    return datetime.now(timezone.utc).isoformat()


async def probe_port(host, port, timeout=None, allowlist=None, banner=True,
                     banner_timeout=None):
    """Probe one allowlisted TCP port and identify the service when possible."""
    timeout = timeout or getattr(Config, "PORT_SCAN_TIMEOUT", Config.CONN_TIMEOUT) or 4
    banner_timeout = banner_timeout or getattr(Config, "PORT_BANNER_TIMEOUT", 3) or 3
    result = {
        "host": host,
        "port": port,
        "transport": "TCP",
        "status": STATUS_NOT_TESTED,
        "service": None,
        "port_hint": SERVICE_NAMES.get(port),
        "product": None,
        "version": None,
        "protocol": None,
        "banner": None,
        "evidence": [],
        "confidence": CONFIDENCE_NONE,
        "response_behavior": "NOT TESTED",
        "latency_ms": None,
        "dest_ip": None,
        "tls": None,
        "timestamp": _now(),
        "error": None,
    }
    host = (host or "").strip()
    if (
        not host
        or any(ord(ch) < 32 or ch == " " for ch in host)
        or len(host) > 253
    ):
        result["error"] = "invalid host"
        result["response_behavior"] = "REJECTED BY INPUT VALIDATION"
        return result
    try:
        port_number = int(port)
    except (TypeError, ValueError):
        result["error"] = "invalid port"
        return result
    result["port"] = port_number
    if not 1 <= port_number <= 65535:
        result["error"] = "invalid port"
        return result
    if not _is_allowed(port_number, allowlist):
        result["error"] = "port not in allowlist"
        result["response_behavior"] = "REJECTED BY ALLOWLIST"
        return result

    ok, ips, rerr = await resolve_and_check_async(host)
    if not ok:
        result["status"] = STATUS_FILTERED
        result["error"] = f"DNS/blocked: {rerr}"
        result["response_behavior"] = "NOT RESOLVED OR BLOCKED"
        return result
    ip = ips[0]
    result["dest_ip"] = ip

    ctx = None
    server_hostname = None
    if port_number in TLS_PORTS:
        ctx, server_hostname = _tls_context(host)

    start = time.time()
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            _open_connection(ip, port_number, ssl=ctx, server_hostname=server_hostname),
            timeout=timeout,
        )
    except asyncio.TimeoutError:
        result["status"] = STATUS_TIMEOUT
        result["error"] = "timeout"
        result["response_behavior"] = "CONNECT TIMEOUT"
        return result
    except ssl.SSLCertVerificationError as e:
        result["status"] = STATUS_OPEN  # TCP worked; trust failed
        result["error"] = f"TLS certificate verification failed: {e}"
        result["response_behavior"] = "TLS HANDSHAKE FAILED (CERTIFICATE VERIFICATION)"
        result["tls"] = {
            "handshake": "FAILED",
            "verified": False,
            "trust": "TLS NOT VERIFIED",
            "error": str(e)[:200],
        }
        return result
    except (ConnectionRefusedError, ssl.SSLError, OSError) as e:
        msg = str(e).lower()
        if isinstance(e, ConnectionRefusedError) or "refused" in msg:
            result["status"] = STATUS_CLOSED
            result["error"] = "connection refused"
            result["response_behavior"] = "CONNECTION REFUSED"
        elif isinstance(e, ssl.SSLError):
            result["status"] = STATUS_OPEN
            result["error"] = f"TLS handshake failed: {e}"
            result["response_behavior"] = "TLS HANDSHAKE FAILED"
            result["tls"] = {"handshake": "FAILED", "verified": False,
                             "trust": "TLS NOT VERIFIED", "error": str(e)[:200]}
        elif "timeout" in msg:
            result["status"] = STATUS_TIMEOUT
            result["error"] = "timeout"
            result["response_behavior"] = "CONNECT TIMEOUT"
        else:
            result["status"] = STATUS_ERROR
            result["error"] = str(e)[:200]
            result["response_behavior"] = "CONNECTION ERROR"
        return result
    except asyncio.CancelledError:
        raise
    except Exception as e:
        result["status"] = STATUS_ERROR
        result["error"] = str(e)[:200]
        result["response_behavior"] = "CONNECTION ERROR"
        return result

    result["latency_ms"] = int((time.time() - start) * 1000)
    result["status"] = STATUS_OPEN
    if ctx is not None:
        result["tls"] = _tls_trust(writer, host)

    raw = b""
    behavior = "NO RESPONSE"
    try:
        if banner:
            if port_number in HTTP_PORTS:
                request = _http_request(host)
                if request:
                    writer.write(request)
                    await writer.drain()
                raw, timed_out, closed = await _read_banner(
                    reader, banner_timeout, stop_at_line=False
                )
                if raw:
                    behavior = "HTTP RESPONSE"
                elif timed_out:
                    behavior = "NO HTTP RESPONSE BEFORE TIMEOUT"
                else:
                    behavior = "CONNECTION CLOSED WITHOUT DATA"
            else:
                raw, timed_out, closed = await _read_banner(reader, banner_timeout)
                if raw:
                    behavior = "BANNER GREETING"
                elif timed_out:
                    behavior = "NO BANNER BEFORE TIMEOUT"
                else:
                    behavior = "CONNECTION CLOSED WITHOUT DATA"
    except asyncio.CancelledError:
        raise
    except Exception as e:
        behavior = "READ ERROR"
        result["error"] = (result["error"] + "; " if result["error"] else "") + str(e)[:120]
    finally:
        try:
            writer.close()
            await writer.wait_closed()
        except Exception:
            pass

    identified = identify_service(port_number, raw, tls=result.get("tls"))
    result.update({
        "service": identified["service"],
        "product": identified["product"],
        "version": identified["version"],
        "protocol": identified["protocol"],
        "confidence": identified["confidence"],
        "evidence": identified["evidence"],
        "banner": sanitize_banner(identified.get("banner"), MAX_BANNER_REPORT_CHARS) or None,
        "response_behavior": behavior,
    })
    if identified.get("tls") and not result.get("tls"):
        result["tls"] = identified["tls"]
    return result


async def scan_ports(host, ports=None, allowlist=None, concurrency=None, timeout=None,
                     banner=True, banner_timeout=None, cancel_check=None):
    """Probe allowlisted ports only.  Unlisted ports are reported, never probed.

    When ``cancel_check`` is a callable returning True, probing stops as soon as
    possible and each unfinished port is reported with an error indicating the
    scan was cancelled.
    """
    allowlist = allowlist if allowlist is not None else configured_allowlist()
    if ports is None:
        ports = list(allowlist)
    limit = getattr(Config, "PORT_MAX_CONCURRENCY", 8) or 8
    try:
        requested = int(concurrency if concurrency is not None else limit)
    except (TypeError, ValueError):
        requested = limit
    concurrency = max(1, min(requested, MAX_CONCURRENCY_HARD_CAP))
    sem = asyncio.Semaphore(concurrency)

    cancelled = False

    def _cancel_requested():
        nonlocal cancelled
        if cancel_check is not None:
            try:
                if cancel_check():
                    cancelled = True
            except Exception:
                cancelled = True
        return cancelled

    def _cancelled_result(port):
        return {
            "host": host,
            "port": port,
            "transport": "TCP",
            "status": STATUS_NOT_TESTED,
            "service": None,
            "error": "scan cancelled",
        }

    seen = set()
    targets = []
    for port in ports:
        try:
            number = int(port)
        except (TypeError, ValueError):
            number = port
        if number in seen:
            continue
        seen.add(number)
        targets.append(number)

    async def _run(port):
        async with sem:
            if _cancel_requested():
                return _cancelled_result(port)
            probe_task = asyncio.ensure_future(probe_port(
                host, port, timeout=timeout, allowlist=allowlist, banner=banner,
                banner_timeout=banner_timeout,
            ))
            done, _ = await asyncio.wait(
                [probe_task], return_when=asyncio.FIRST_COMPLETED
            )
            if _cancel_requested():
                if not probe_task.done():
                    probe_task.cancel()
                    try:
                        await probe_task
                    except (asyncio.CancelledError, Exception):
                        pass
                return _cancelled_result(port)
            if probe_task.done() and probe_task.cancelled():
                return _cancelled_result(port)
            try:
                result = probe_task.result()
            except Exception as e:
                result = {
                    "host": host,
                    "port": port,
                    "transport": "TCP",
                    "status": "ERROR",
                    "service": None,
                    "error": str(e)[:200],
                }
            if _cancel_requested():
                return _cancelled_result(port)
            return result

    tasks = [asyncio.ensure_future(_run(port)) for port in targets]
    results = []
    for fut in asyncio.as_completed(tasks):
        try:
            result = await fut
            results.append(result)
        except asyncio.CancelledError:
            break

    return results


def scan_ports_sync(host, ports=None, allowlist=None, concurrency=None, timeout=None,
                    banner=True, banner_timeout=None):
    import asyncio as _asyncio

    async def _main():
        return await scan_ports(
            host, ports, allowlist, concurrency, timeout, banner, banner_timeout
        )

    try:
        loop = _asyncio.get_event_loop()
    except RuntimeError:
        loop = _asyncio.new_event_loop()
        _asyncio.set_event_loop(loop)
    if loop.is_running():
        import concurrent.futures

        with concurrent.futures.ThreadPoolExecutor() as pool:
            return pool.submit(_asyncio.run, _main()).result()
    return loop.run_until_complete(_main())


def summarize_port_results(results):
    """Small counters for Telegram summaries and comparisons."""
    results = results or []
    open_ports = [r["port"] for r in results if r.get("status") == STATUS_OPEN]
    identified = [r for r in results if r.get("service")]
    return {
        "tested": len(results),
        "open": len(open_ports),
        "open_ports": open_ports,
        "identified": len(identified),
        "services": [
            {"port": r["port"], "service": r.get("service"),
             "product": r.get("product"), "version": r.get("version"),
             "confidence": r.get("confidence")}
            for r in identified
        ],
        "not_identified_open": [
            r["port"] for r in results
            if r.get("status") == STATUS_OPEN and not r.get("service")
        ],
        "untested": len([r for r in results if r.get("status") == STATUS_NOT_TESTED]),
        "untested_ports": [
            r["port"] for r in results if r.get("status") == STATUS_NOT_TESTED
        ],
    }


def format_port_lines(results, indent="  "):
    """Compact, honest per-port lines."""
    lines = []
    for r in results or []:
        label = identification_text(r)
        latency = f"{r.get('latency_ms')} ms" if r.get("latency_ms") is not None else "n/a"
        line = f"{indent}{r.get('port')}/TCP {r.get('status')} | {label} | latency {latency}"
        lines.append(line)
        if r.get("banner"):
            lines.append(f"{indent}    banner: {r.get('banner')}")
        behavior = r.get("response_behavior")
        if behavior:
            lines.append(f"{indent}    response: {behavior}")
        if r.get("tls"):
            tls = r["tls"]
            lines.append(
                f"{indent}    TLS: {tls.get('trust')} version={tls.get('tls_version')} "
                f"issuer={tls.get('cert_issuer')}"
            )
            if tls.get("error"):
                lines.append(f"{indent}    TLS error: {tls.get('error')}")
        if r.get("error") and r.get("status") != STATUS_OPEN:
            lines.append(f"{indent}    reason: {r.get('error')}")
    return lines


def format_port_evidence(result, indent="  "):
    """Detailed evidence for one port.  Shows only facts that were observed."""
    r = result or {}
    lines = [
        f"{indent}Port: {r.get('port')}/{r.get('transport') or 'TCP'}",
        f"{indent}Status: {r.get('status')}",
        f"{indent}Port hint (not identification): {r.get('port_hint')}",
        f"{indent}Identified service: {identification_text(r)}",
    ]
    if r.get("protocol"):
        lines.append(f"{indent}Protocol: {r.get('protocol')}")
    if r.get("product") or r.get("version"):
        lines.append(
            f"{indent}Disclosed product/version: {r.get('product')} {r.get('version') or ''}".rstrip()
        )
    if r.get("banner"):
        lines.append(f"{indent}Banner (sanitized): {r.get('banner')}")
    evidence = r.get("evidence") or []
    if evidence:
        lines.append(f"{indent}Evidence used:")
        for item in evidence[:6]:
            lines.append(f"{indent}  - {item}")
    if r.get("response_behavior"):
        lines.append(f"{indent}Response behavior: {r.get('response_behavior')}")
    tls = r.get("tls") or {}
    if tls:
        lines.append(
            f"{indent}TLS: {tls.get('trust')} handshake={tls.get('handshake')} "
            f"version={tls.get('tls_version')} cipher={tls.get('cipher')}"
        )
        lines.append(
            f"{indent}  certificate issuer: {tls.get('cert_issuer')} "
            f"subject: {tls.get('cert_subject')} expires: {tls.get('cert_not_after')}"
        )
        if tls.get("error"):
            lines.append(f"{indent}  TLS error: {tls.get('error')}")
    latency = r.get("latency_ms")
    lines.append(f"{indent}Latency: {latency} ms" if latency is not None else f"{indent}Latency: not measured")
    lines.append(f"{indent}Observed at: {r.get('timestamp')}")
    lines.append(f"{indent}Destination IP: {r.get('dest_ip')}")
    if r.get("error"):
        lines.append(f"{indent}Failure reason: {r.get('error')}")
    return lines


def format_port_evidence_all(results, indent="  "):
    lines = []
    for result in results or []:
        lines.extend(format_port_evidence(result, indent=indent))
        lines.append("")
    return lines


def format_port_report(host, results, allowlist=None):
    """Full TXT report for /ports and exported documents."""
    allowlist = allowlist if allowlist is not None else configured_allowlist()
    results = results or []
    summary = summarize_port_results(results)
    lines = [
        "⚡ POWERED BY DEIZZEN 001",
        "",
        "=== PORT & SERVICE IDENTIFICATION REPORT ===",
        f"Target: {host}",
        f"Timestamp: {_now()}",
        f"Allowlist: {sorted(allowlist)}",
        "Policy: allowlisted ports only; read-only identification; no exploitation.",
        "",
        f"Ports tested: {summary['tested']}  Open: {summary['open']}  Identified: {summary['identified']}",
        f"Open ports: {summary['open_ports']}",
        f"Open but not identified: {summary['not_identified_open']}",
    ]
    if summary["untested"]:
        lines.append(f"Not tested (cancelled): {summary['untested_ports']}")
    lines += [
        "",
    ]
    lines.extend(format_port_lines(results, indent=""))
    lines.append("")
    lines.append("--- DETAILED EVIDENCE ---")
    lines.extend(format_port_evidence_all(results, indent=""))
    lines.append("Note: an open port is not proof of a vulnerable service.")
    lines.append("⚡ POWERED BY DEIZZEN 001")
    return "\n".join(lines)


# aliases
port_scan = scan_ports
diagnose_ports = scan_ports
port_scan_sync = scan_ports_sync
