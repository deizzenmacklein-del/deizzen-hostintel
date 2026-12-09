"""SNI / TLS analysis engine."""
import ssl
import socket
import time
from datetime import datetime
from config.settings import Config


TLS_VERSIONS = [
    ("SSLv3", ssl.PROTOCOL_SSLv23, False),
    ("TLS1.0", None, False),
    ("TLS1.1", None, False),
    ("TLS1.2", ssl.PROTOCOL_TLS_CLIENT, True),
    ("TLS1.3", ssl.PROTOCOL_TLS_CLIENT, True),
]


def _make_context(min_ver=None, max_ver=None, verify=True):
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    if min_ver is not None:
        try:
            ctx.minimum_version = min_ver
        except Exception:
            pass
    if max_ver is not None:
        try:
            ctx.maximum_version = max_ver
        except Exception:
            pass
    return ctx


def test_tls_version(host, port, version_name):
    """Test if a TLS version is supported. Returns dict."""
    result = {"version": version_name, "supported": False, "error": None}
    # Map version name to ssl version constants
    ver_map = {
        "TLS1.0": ssl.TLSVersion.TLSv1,
        "TLS1.1": ssl.TLSVersion.TLSv1_1,
        "TLS1.2": ssl.TLSVersion.TLSv1_2,
        "TLS1.3": ssl.TLSVersion.TLSv1_3,
    }
    if version_name == "SSLv3":
        result["error"] = "not_available_runtime"
        result["label"] = "unavailable"
        return result
    if version_name not in ver_map:
        result["error"] = "unknown_version"
        return result
    v = ver_map[version_name]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = v
        ctx.maximum_version = v
    except (ValueError, AttributeError) as e:
        result["error"] = f"runtime_unsupported: {e}"
        result["label"] = "unavailable"
        return result
    try:
        with socket.create_connection((host, port), timeout=Config.CONN_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["supported"] = True
                result["negotiated"] = ssock.version()
    except ssl.SSLError as e:
        result["supported"] = False
        result["error"] = str(e)
    except Exception as e:
        result["supported"] = False
        result["error"] = str(e)
    # label deprecated
    if version_name in ("TLS1.0", "TLS1.1", "SSLv3"):
        result["label"] = "deprecated/insecure"
    else:
        result["label"] = "secure"
    return result


def analyze_sni(hostname, dest_ip=None, port=443):
    """Full SNI/TLS analysis."""
    result = {
        "hostname": hostname,
        "dest_ip": dest_ip,
        "port": port,
        "timestamp": datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "errors": [],
    }
    target_host = dest_ip if dest_ip else hostname
    # DNS resolve if no dest_ip
    if not dest_ip:
        try:
            dest_ip = socket.gethostbyname(hostname)
        except Exception as e:
            result["errors"].append(f"DNS: {e}")
            dest_ip = None
    result["dest_ip"] = dest_ip

    if not dest_ip:
        result["status"] = "DNS_ERROR"
        return result

    # SSRF check
    from security.ssrf import is_private_ip
    if is_private_ip(dest_ip):
        result["errors"].append("private/blocked IP")
        result["status"] = "ERROR"
        return result

    # TLS handshake + cert (strict)
    strict_info = {}
    try:
        ctx = ssl.create_default_context()
        start = time.time()
        with socket.create_connection((dest_ip, port), timeout=Config.CONN_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                elapsed = int((time.time() - start) * 1000)
                cert = ssock.getpeercert()
                strict_info = {
                    "handshake_success": True,
                    "tls_version": ssock.version(),
                    "cipher": ssock.cipher(),
                    "latency_ms": elapsed,
                    "cert": cert,
                    "trusted": True,
                    "hostname_match": True,
                }
    except ssl.SSLCertVerificationError as e:
        strict_info = {"handshake_success": False, "error": str(e), "trusted": False}
        # try diagnostic (no verify)
        try:
            ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx2.check_hostname = False
            ctx2.verify_mode = ssl.CERT_NONE
            start = time.time()
            with socket.create_connection((dest_ip, port), timeout=Config.CONN_TIMEOUT) as sock:
                with ctx2.wrap_socket(sock, server_hostname=hostname) as ssock:
                    elapsed = int((time.time() - start) * 1000)
                    cert = ssock.getpeercert(binary_form=True)
                    # parse cert with ssl
                    parsed = ssl._ssl._test_decode_cert if hasattr(ssl._ssl, "_test_decode_cert") else None
                    cert_dict = ssock.getpeercert()
                    strict_info.update({
                        "handshake_success": True,
                        "tls_version": ssock.version(),
                        "cipher": ssock.cipher(),
                        "latency_ms": elapsed,
                        "cert": cert_dict,
                        "trusted": False,
                    })
        except Exception as e2:
            strict_info["diag_error"] = str(e2)
    except Exception as e:
        strict_info = {"handshake_success": False, "error": str(e), "trusted": False}

    result["strict"] = strict_info

    # Certificate details
    cert = strict_info.get("cert") if isinstance(strict_info.get("cert"), dict) else None
    if cert:
        result["cert_subject"] = str(cert.get("subject"))
        result["cert_issuer"] = str(cert.get("issuer"))
        result["cert_not_before"] = cert.get("notBefore")
        result["cert_not_after"] = cert.get("notAfter")
        sans = []
        for t, v in cert.get("subjectAltName", []):
            sans.append(v)
        result["cert_san"] = sans
        # hostname match check
        result["hostname_match"] = strict_info.get("hostname_match", False) or hostname in sans or any(
            s == hostname or (s.startswith("*.") and hostname.endswith(s[1:])) for s in sans
        )
    else:
        result["cert_subject"] = None
        result["cert_issuer"] = None
        result["cert_not_before"] = None
        result["cert_not_after"] = None
        result["cert_san"] = []
        result["hostname_match"] = strict_info.get("hostname_match", False)

    result["tls_version"] = strict_info.get("tls_version")
    result["cipher_suite"] = str(strict_info.get("cipher"))
    result["trusted"] = strict_info.get("trusted", False)
    result["handshake_success"] = strict_info.get("handshake_success", False)
    result["latency_ms"] = strict_info.get("latency_ms")

    # TLS version testing
    versions_result = []
    for vn in ["SSLv3", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]:
        try:
            vr = test_tls_version(target_host, port, vn)
            versions_result.append(vr)
        except Exception as e:
            versions_result.append({"version": vn, "supported": False, "error": str(e)})
    result["protocols_tested"] = versions_result

    # SNI vs Host comparison (if dest_ip differs)
    result["sni_host_mismatch"] = bool(dest_ip and dest_ip != hostname and dest_ip != socket.gethostbyname(hostname) if _safe_resolve(hostname) else False)

    # Basic WebSocket check
    ws = basic_websocket_check(hostname, dest_ip, port)
    result["websocket_basic"] = ws

    # status
    if result["handshake_success"]:
        result["status"] = "SUCCESS"
    else:
        result["status"] = "FAILED"

    return result


def _safe_resolve(h):
    try:
        return socket.gethostbyname(h)
    except Exception:
        return None


def basic_websocket_check(hostname, dest_ip, port):
    """Basic WebSocket upgrade check."""
    import httpx
    target = dest_ip or hostname
    scheme = "wss" if port == 443 else "ws"
    url = f"{scheme}://{hostname}"
    if port not in (80, 443):
        url = f"{scheme}://{hostname}:{port}"
    result = {"available": False, "status": None, "error": None}
    try:
        # Use httpx with upgrade headers
        headers = {
            "Upgrade": "websocket",
            "Connection": "Upgrade",
            "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
            "Sec-WebSocket-Version": "13",
            "Host": hostname,
        }
        with socket.create_connection((target, port), timeout=Config.CONN_TIMEOUT) as sock:
            if port == 443 or scheme == "wss":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock, server_hostname=hostname)
            req = f"GET / HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
            sock.sendall(req.encode())
            sock.settimeout(Config.RESP_TIMEOUT)
            data = b""
            while True:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                    if b"\r\n\r\n" in data:
                        break
                except socket.timeout:
                    break
            text = data.decode("utf-8", errors="replace")
            result["raw"] = text[:500]
            if "101" in text.split("\r\n")[0]:
                result["available"] = True
                result["status"] = 101
            else:
                # parse status
                first = text.split("\r\n")[0]
                parts = first.split(" ", 2)
                if len(parts) >= 2:
                    try:
                        result["status"] = int(parts[1])
                    except Exception:
                        pass
    except Exception as e:
        result["error"] = str(e)
    return result


def format_sni_report(r):
    lines = []
    lines.append("=== SNI ANALYSIS REPORT ===")
    lines.append(f"Hostname: {r.get('hostname')}")
    lines.append(f"Destination IP: {r.get('dest_ip')}")
    lines.append(f"Port: {r.get('port')}")
    lines.append(f"Timestamp: {r.get('timestamp')}")
    lines.append("")
    lines.append("--- TLS Handshake ---")
    lines.append(f"Success: {r.get('handshake_success')}")
    lines.append(f"TLS version: {r.get('tls_version')}")
    lines.append(f"Cipher: {r.get('cipher_suite')}")
    lines.append(f"Trusted: {r.get('trusted')}")
    lines.append(f"Hostname match: {r.get('hostname_match')}")
    lines.append(f"Latency ms: {r.get('latency_ms')}")
    lines.append("")
    lines.append("--- Certificate ---")
    lines.append(f"Subject: {r.get('cert_subject')}")
    lines.append(f"Issuer: {r.get('cert_issuer')}")
    lines.append(f"Not before: {r.get('cert_not_before')}")
    lines.append(f"Not after: {r.get('cert_not_after')}")
    lines.append(f"SANs: {r.get('cert_san')}")
    lines.append("")
    lines.append("--- TLS Versions Tested ---")
    for v in (r.get("protocols_tested") or []):
        lines.append(f"{v.get('version')}: supported={v.get('supported')} label={v.get('label')} err={v.get('error')}")
    lines.append("")
    lines.append("--- WebSocket Basic ---")
    ws = r.get("websocket_basic") or {}
    lines.append(f"Available: {ws.get('available')} status={ws.get('status')} error={ws.get('error')}")
    lines.append("")
    lines.append("--- Errors ---")
    for e in r.get("errors", []):
        lines.append(f"- {e}")
    return "\n".join(lines)
