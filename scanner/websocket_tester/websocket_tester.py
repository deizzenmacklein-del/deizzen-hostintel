"""Advanced WebSocket tester."""
import asyncio
import socket
import ssl
import time
from urllib.parse import urlparse
from config.settings import Config
from intelligence.dns.dns_intel import resolve_records


def parse_endpoint(endpoint):
    endpoint = endpoint.strip()
    if "://" not in endpoint:
        # try wss then ws
        endpoint = "wss://" + endpoint
    parsed = urlparse(endpoint)
    scheme = parsed.scheme or "wss"
    host = parsed.hostname
    port = parsed.port
    if port is None:
        port = 443 if scheme in ("wss", "https") else 80
    path = parsed.path or "/"
    return scheme, host, port, path


def _test_websocket_sync(endpoint):
    scheme, host, port, path = parse_endpoint(endpoint)
    result = {
        "endpoint": endpoint,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "timestamp": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "dns_ok": False,
        "tcp_ok": False,
        "tls_ok": False if scheme == "wss" else None,
        "tls_verified": None,
        "upgrade_ok": False,
        "handshake_ok": False,
        "status_code": None,
        "headers": {},
        "latency_ms": None,
        "error": None,
        "status": "FAILED",
    }
    # DNS
    try:
        ips = resolve_records(host, "A")[0]
        if not ips:
            aaaa = resolve_records(host, "AAAA")[0]
            ips = aaaa
        if ips:
            result["dns_ok"] = True
            ip = ips[0]
        else:
            result["error"] = "DNS resolution failed"
            result["status"] = "DNS ERROR"
            return result
    except Exception as e:
        result["error"] = f"DNS: {e}"
        result["status"] = "DNS ERROR"
        return result

    # SSRF check
    from security.ssrf import is_private_ip
    if is_private_ip(ip):
        result["error"] = "private/blocked IP"
        result["status"] = "ERROR"
        return result

    # TCP
    try:
        start = time.time()
        sock = socket.create_connection((ip, port), timeout=Config.CONN_TIMEOUT)
        result["tcp_ok"] = True
    except Exception as e:
        result["error"] = f"TCP: {e}"
        result["status"] = "FAILED"
        return result

    # TLS if wss: verify the certificate first.  If the target has a broken or
    # self-signed certificate, retry once unverified and report that clearly,
    # so the upgrade diagnostic still works without hiding the trust result.
    if scheme == "wss":
        try:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
            result["tls_ok"] = True
            result["tls_verified"] = True
        except ssl.SSLCertVerificationError as verify_err:
            try:
                sock.close()
            except Exception:
                pass
            try:
                sock = socket.create_connection((ip, port), timeout=Config.CONN_TIMEOUT)
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=host)
                result["tls_ok"] = True
                result["tls_verified"] = False
                result["tls_verify_error"] = str(verify_err)
            except Exception as e:
                result["error"] = f"TLS: {e}"
                result["status"] = "TLS ERROR"
                try:
                    sock.close()
                except Exception:
                    pass
                return result
        except Exception as e:
            result["error"] = f"TLS: {e}"
            result["status"] = "TLS ERROR"
            try:
                sock.close()
            except Exception:
                pass
            return result

    # HTTP Upgrade
    try:
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Origin: https://{host}\r\n"
            f"\r\n"
        )
        sock.sendall(req.encode())
        sock.settimeout(Config.RESP_TIMEOUT)
        data = b""
        deadline = time.time() + Config.RESP_TIMEOUT
        while b"\r\n\r\n" not in data and time.time() < deadline:
            try:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
            except socket.timeout:
                break
        text = data.decode("utf-8", errors="replace")
        lines = text.split("\r\n")
        status_line = lines[0] if lines else ""
        parts = status_line.split(" ", 2)
        if len(parts) >= 2:
            try:
                result["status_code"] = int(parts[1])
            except Exception:
                pass
        # headers
        hdr = {}
        for ln in lines[1:]:
            if ":" in ln:
                k, v = ln.split(":", 1)
                hdr[k.strip()] = v.strip()
            elif ln == "":
                break
        result["headers"] = hdr
        elapsed = int((time.time() - start) * 1000)
        result["latency_ms"] = elapsed
        if result["status_code"] == 101:
            result["upgrade_ok"] = True
            result["handshake_ok"] = True
            result["status"] = "SUCCESS"
        else:
            result["upgrade_ok"] = False
            result["handshake_ok"] = False
            result["status"] = "HTTP UPGRADE FAILED"
    except Exception as e:
        result["error"] = f"Upgrade: {e}"
        result["status"] = "FAILED"
    finally:
        try:
            sock.close()
        except Exception:
            pass
    return result


def format_ws_report(r):
    lines = []
    lines.append("=== WEBSOCKET TEST REPORT ===")
    lines.append(f"Endpoint: {r.get('endpoint')}")
    lines.append(f"Host: {r.get('host')} Port: {r.get('port')} Path: {r.get('path')}")
    lines.append(f"Scheme: {r.get('scheme')}")
    lines.append(f"Timestamp: {r.get('timestamp')}")
    lines.append("")
    lines.append(f"DNS OK: {r.get('dns_ok')}")
    lines.append(f"TCP OK: {r.get('tcp_ok')}")
    lines.append(f"TLS OK: {r.get('tls_ok')}")
    lines.append(f"TLS certificate verified: {r.get('tls_verified')}")
    if r.get("tls_verify_error"):
        lines.append(f"TLS verify note: {r.get('tls_verify_error')}")
    lines.append(f"Upgrade OK: {r.get('upgrade_ok')}")
    lines.append(f"Handshake OK: {r.get('handshake_ok')}")
    lines.append(f"Status code: {r.get('status_code')}")
    lines.append(f"Latency ms: {r.get('latency_ms')}")
    lines.append(f"Final status: {r.get('status')}")
    lines.append("")
    lines.append("Headers:")
    for k, v in (r.get("headers") or {}).items():
        lines.append(f"  {k}: {v}")
    if r.get("error"):
        lines.append(f"Error: {r.get('error')}")
    return "\n".join(lines)


async def test_websocket(endpoint):
    from diagnostics.executor import run_diagnostic
    return await run_diagnostic(_test_websocket_sync, endpoint)
