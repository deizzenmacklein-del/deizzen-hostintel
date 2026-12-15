"""SNI / TLS analysis engine."""
import ssl
import socket
import time
import hashlib
from datetime import datetime, timezone
from config.settings import Config
from intelligence.dns.dns_intel import resolve_records


def _now():
    return datetime.now(timezone.utc).isoformat()


TLS_VERSIONS = ["SSLv3", "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"]


def test_tls_version(host, port, version_name, connect_host=None):
    """Test if a TLS version is supported. Returns dict.

    host is used for SNI; connect_host (if given) is the IP to connect to.
    """
    if connect_host is None:
        connect_host = host
    result = {"version": version_name, "supported": False, "error": None, "label": None}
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
        result["label"] = "unknown"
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
    # Legacy versions may be disabled at runtime
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    except Exception:
        pass
    try:
        with socket.create_connection((connect_host, port), timeout=Config.CONN_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                result["supported"] = True
                result["negotiated"] = ssock.version()
    except ssl.SSLError as e:
        result["supported"] = False
        result["error"] = str(e)
    except Exception as e:
        result["supported"] = False
        result["error"] = str(e)
    if version_name in ("TLS1.0", "TLS1.1", "SSLv3"):
        result["label"] = "deprecated/insecure"
    else:
        result["label"] = "secure"
    return result


def _parse_cert_binary(der_bytes):
    info = {}
    if not der_bytes:
        return info
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        cert = x509.load_der_x509_certificate(der_bytes)
        info["subject"] = cert.subject.rfc4514_string()
        info["issuer"] = cert.issuer.rfc4514_string()
        info["serial_number"] = format(cert.serial_number, "x")
        info["not_before"] = cert.not_valid_before_utc.isoformat() if hasattr(cert, "not_valid_before_utc") else cert.not_valid_before.isoformat()
        info["not_after"] = cert.not_valid_after_utc.isoformat() if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.isoformat()
        info["signature_algorithm"] = cert.signature_algorithm_oid._name
        pk = cert.public_key()
        info["public_key_algorithm"] = pk.__class__.__name__
        try:
            info["key_size"] = pk.key_size
        except Exception:
            info["key_size"] = None
        sans = []
        try:
            ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            for n in ext.value:
                sans.append(n.value)
        except Exception:
            pass
        info["san"] = sans
        info["fingerprint_sha256"] = cert.fingerprint(hashes.SHA256()).hex()
        # self-signed check
        info["self_signed"] = cert.subject == cert.issuer
        # remaining validity days
        try:
            now = datetime.now(timezone.utc)
            delta = cert.not_valid_after_utc - now if hasattr(cert, "not_valid_after_utc") else cert.not_valid_after.replace(tzinfo=timezone.utc) - now
            info["remaining_days"] = delta.days
            info["expired"] = delta.total_seconds() < 0
        except Exception:
            info["remaining_days"] = None
            info["expired"] = None
    except Exception as e:
        info["parse_error"] = str(e)
    return info


def _handshake(host, ip, port, server_hostname, verify=True, alpn=None):
    """Perform a TLS handshake. Returns dict with details."""
    res = {
        "ip": ip, "port": port, "server_hostname": server_hostname,
        "handshake_success": False, "trusted": False, "hostname_match": False,
        "hostname_verified": False, "certificate_trusted": False,
        "diagnostic_unverified": (not verify), "diagnostic_connection": (not verify),
        "tls_version": None, "cipher": None, "alpn": None, "latency_ms": None,
        "cert": None, "cert_info": {}, "error": None, "binary_cert": None,
    }
    try:
        ctx = ssl.create_default_context() if verify else ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if alpn:
            try:
                ctx.set_alpn_protocols(alpn)
            except Exception:
                pass
        start = time.time()
        with socket.create_connection((ip, port), timeout=Config.CONN_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=server_hostname) as ssock:
                elapsed = int((time.time() - start) * 1000)
                res["handshake_success"] = True
                res["tls_version"] = ssock.version()
                res["cipher"] = ssock.cipher()
                res["alpn"] = ssock.selected_alpn_protocol()
                res["latency_ms"] = elapsed
                # Trust is only true when verified connection succeeds.
                if verify:
                    res["trusted"] = True
                    res["certificate_trusted"] = True
                    res["hostname_verified"] = True
                else:
                    res["trusted"] = False
                    res["certificate_trusted"] = False
                    res["hostname_verified"] = False
                    res["diagnostic_unverified"] = True
                    res["diagnostic_connection"] = True
                cert = ssock.getpeercert()
                res["cert"] = cert
                der = ssock.getpeercert(binary_form=True)
                res["binary_cert"] = der
                info = _parse_cert_binary(der)
                res["cert_info"] = info
                # hostname match
                sans = info.get("san", [])
                if cert:
                    try:
                        for t, v in cert.get("subjectAltName", []):
                            if v not in sans:
                                sans.append(v)
                    except Exception:
                        pass
                match = False
                if server_hostname:
                    if server_hostname in sans:
                        match = True
                    for s in sans:
                        if isinstance(s, str) and s.startswith("*.") and server_hostname.endswith(s[1:]):
                            match = True
                    # also subject CN
                    if cert:
                        try:
                            for rdn in cert.get("subject", ()):
                                for k, v in rdn:
                                    if k == "commonName" and v == server_hostname:
                                        match = True
                        except Exception:
                            pass
                res["hostname_match"] = match
    except ssl.SSLCertVerificationError as e:
        res["error"] = str(e)
        res["trusted"] = False
        res["certificate_trusted"] = False
        res["hostname_verified"] = False
        res["cert_verification_error"] = str(e)
        # diagnostic without verify
        try:
            dres = _handshake(host, ip, port, server_hostname, verify=False, alpn=alpn)
            # merge diagnostic
            res["diag"] = dres
            res["handshake_success"] = dres.get("handshake_success", False)
            res["tls_version"] = dres.get("tls_version")
            res["cipher"] = dres.get("cipher")
            res["alpn"] = dres.get("alpn")
            res["latency_ms"] = dres.get("latency_ms")
            res["cert"] = dres.get("cert")
            res["cert_info"] = dres.get("cert_info", {})
            res["binary_cert"] = dres.get("binary_cert")
            res["hostname_match"] = dres.get("hostname_match", False)
            res["diagnostic_unverified"] = True
            res["diagnostic_connection"] = True
        except Exception as e2:
            res["diag_error"] = str(e2)
    except Exception as e:
        res["error"] = str(e)
    return res


def _resolve_ips(hostname):
    ips = []
    try:
        import dns.resolver
        r = dns.resolver.Resolver()
        r.timeout = Config.CONN_TIMEOUT
        r.lifetime = Config.RESP_TIMEOUT
        for rtype in ("A", "AAAA"):
            try:
                ans = r.resolve(hostname, rtype)
                for a in ans:
                    ips.append(str(a))
            except Exception:
                pass
    except Exception:
        pass
    if not ips:
        try:
            ips = [socket.gethostbyname(hostname)]
        except Exception:
            pass
    # dedupe
    seen = set()
    out = []
    for ip in ips:
        if ip not in seen:
            seen.add(ip)
            out.append(ip)
    return out


def analyze_sni(hostname, dest_ip=None, port=443):
    """Full SNI/TLS analysis. Sync."""
    result = {
        "hostname": hostname,
        "dest_ip": dest_ip,
        "port": port,
        "timestamp": _now(),
        "errors": [],
        "status": "FAILED",
    }
    from security.ssrf import is_private_ip

    # Resolve IPs
    resolved_ips = _resolve_ips(hostname)
    result["resolved_ips"] = resolved_ips

    # Determine target IP(s)
    if dest_ip:
        target_ips = [dest_ip]
    else:
        target_ips = resolved_ips[:] if resolved_ips else []
    if not target_ips:
        try:
            target_ips = [socket.gethostbyname(hostname)]
        except Exception as e:
            result["errors"].append(f"DNS: {e}")
            result["status"] = "DNS_ERROR"
            return result

    # SSRF check
    for ip in target_ips:
        if is_private_ip(ip):
            result["errors"].append(f"private/blocked IP: {ip}")
            result["status"] = "ERROR"
            return result

    result["dest_ip"] = target_ips[0]

    # Main handshake: standard SNI to first target IP
    main = _handshake(hostname, target_ips[0], port, hostname, verify=True, alpn=["h2", "http/1.1"])
    result["strict"] = main
    result["handshake_success"] = main.get("handshake_success", False)
    result["tls_version"] = main.get("tls_version")
    result["cipher_suite"] = str(main.get("cipher"))
    result["trusted"] = main.get("trusted", False)
    result["hostname_match"] = main.get("hostname_match", False)
    result["latency_ms"] = main.get("latency_ms")
    result["alpn"] = main.get("alpn")

    # Keep trust, handshake and reachability as separate labels.
    hs = bool(result.get("handshake_success"))
    trusted = bool(result.get("trusted"))
    matched = bool(result.get("hostname_match"))
    expired = bool((main.get("cert_info") or {}).get("expired"))
    self_signed = bool((main.get("cert_info") or {}).get("self_signed"))
    if not hs:
        trust_status = "HANDSHAKE FAILED"
    elif expired:
        trust_status = "CERTIFICATE INVALID (EXPIRED)"
    elif not trusted and self_signed:
        trust_status = "CERTIFICATE INVALID (SELF-SIGNED)"
    elif not trusted:
        trust_status = "TLS UNVERIFIED"
    elif not matched:
        trust_status = "CERTIFICATE HOSTNAME MISMATCH"
    else:
        trust_status = "TLS VERIFIED"
    result["trust_status"] = trust_status
    result["handshake_status"] = "HANDSHAKE OK" if hs else "HANDSHAKE FAILED"
    result["tls_verification"] = "TLS VERIFIED" if (trusted and matched) else "TLS UNVERIFIED"
    result["certificate_status"] = (
        "CERTIFICATE VALID" if (trusted and not expired)
        else ("CERTIFICATE INVALID" if hs else "UNKNOWN")
    )
    if main.get("error"):
        result["certificate_error"] = main.get("error")

    ci = main.get("cert_info") or {}
    result["cert_subject"] = ci.get("subject")
    result["cert_issuer"] = ci.get("issuer")
    result["cert_serial"] = ci.get("serial_number")
    result["cert_fingerprint_sha256"] = ci.get("fingerprint_sha256")
    result["cert_signature_algorithm"] = ci.get("signature_algorithm")
    result["cert_public_key_algorithm"] = ci.get("public_key_algorithm")
    result["cert_key_size"] = ci.get("key_size")
    result["cert_not_before"] = ci.get("not_before")
    result["cert_not_after"] = ci.get("not_after")
    result["cert_remaining_days"] = ci.get("remaining_days")
    result["cert_expired"] = ci.get("expired")
    result["cert_self_signed"] = ci.get("self_signed")
    result["cert_san"] = ci.get("san", [])
    if main.get("cert") and not result["cert_san"]:
        try:
            sans = []
            for t, v in (main["cert"].get("subjectAltName") or []):
                sans.append(v)
            result["cert_san"] = sans
        except Exception:
            pass

    # hostname match fallback
    if not result["hostname_match"]:
        sans = result["cert_san"] or []
        if hostname in sans:
            result["hostname_match"] = True
        for s in sans:
            if isinstance(s, str) and s.startswith("*.") and hostname.endswith(s[1:]):
                result["hostname_match"] = True

    # TLS version testing
    versions_result = []
    for vn in TLS_VERSIONS:
        try:
            vr = test_tls_version(hostname, port, vn, connect_host=target_ips[0])
            versions_result.append(vr)
        except Exception as e:
            versions_result.append({"version": vn, "supported": False, "error": str(e)})
    result["protocols_tested"] = versions_result

    # Multiple endpoint comparison
    endpoint_results = []
    for ip in target_ips[:5]:
        hr = _handshake(hostname, ip, port, hostname, verify=True, alpn=["h2", "http/1.1"])
        endpoint_results.append({
            "ip": ip,
            "handshake_success": hr.get("handshake_success"),
            "tls_version": hr.get("tls_version"),
            "trusted": hr.get("trusted"),
            "hostname_match": hr.get("hostname_match"),
            "cert_fingerprint": (hr.get("cert_info") or {}).get("fingerprint_sha256"),
            "error": hr.get("error"),
        })
    result["endpoint_comparison"] = endpoint_results

    # Controlled comparison: custom dest_ip with original SNI (if dest_ip provided)
    controlled = []
    # 1 standard
    controlled.append({"test": "standard_hostname_standard_sni", "result": {
        "handshake_success": main.get("handshake_success"),
        "tls_version": main.get("tls_version"),
        "hostname_match": main.get("hostname_match"),
    }})
    # 2 if dest_ip provided and differs: connect to dest_ip with original SNI (already main if dest_ip first). Add HTTP Host comparison.
    # HTTP Host header comparison over TLS
    http_host_result = None
    try:
        # send a minimal HTTP/1.1 request with Host header over TLS to first IP
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target_ips[0], port), timeout=Config.CONN_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                req = f"GET / HTTP/1.1\r\nHost: {hostname}\r\nConnection: close\r\nUser-Agent: DEIZZEN-HOSTINTEL\r\n\r\n"
                ssock.sendall(req.encode())
                ssock.settimeout(Config.RESP_TIMEOUT)
                data = b""
                while True:
                    try:
                        chunk = ssock.recv(4096)
                        if not chunk:
                            break
                        data += chunk
                        if len(data) > 8192:
                            break
                    except socket.timeout:
                        break
                text = data.decode("utf-8", errors="replace")
                first = text.split("\r\n", 1)[0] if text else ""
                http_host_result = {"status_line": first, "bytes": len(data)}
    except Exception as e:
        http_host_result = {"error": str(e)}
    controlled.append({"test": "http_host_header_comparison", "result": http_host_result})

    # 3 SNI value mismatch test: handshake with SNI=hostname but connect to IP; already main. Add a variant with SNI omitted? (empty SNI) best-effort
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((target_ips[0], port), timeout=Config.CONN_TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=None) as ssock:
                controlled.append({"test": "no_sni_handshake", "result": {
                    "handshake_success": True,
                    "tls_version": ssock.version(),
                    "cert_subject": str(ssock.getpeercert().get("subject")),
                }})
    except Exception as e:
        controlled.append({"test": "no_sni_handshake", "result": {"handshake_success": False, "error": str(e)}})

    result["controlled_comparisons"] = controlled

    # WebSocket basic
    ws = basic_websocket_check(hostname, target_ips[0], port)
    result["websocket_basic"] = ws

    # SNI vs resolved IP consistency
    try:
        resolved = socket.gethostbyname(hostname)
        result["sni_host_mismatch"] = bool(dest_ip and dest_ip != resolved)
    except Exception:
        result["sni_host_mismatch"] = None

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
    target = dest_ip or hostname
    scheme = "wss" if port == 443 else "ws"
    result = {"available": False, "status": None, "error": None, "raw": None}
    try:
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
            req = "GET / HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items()) + "\r\n"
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
            first = text.split("\r\n", 1)[0] if text else ""
            parts = first.split(" ", 2)
            if len(parts) >= 2:
                try:
                    result["status"] = int(parts[1])
                except Exception:
                    pass
            if result["status"] == 101:
                result["available"] = True
    except Exception as e:
        result["error"] = str(e)
    return result


def format_sni_report(r):
    lines = []
    lines.append("⚡ POWERED BY DEIZZEN 001")
    lines.append("")
    lines.append("=== SNI INTELLIGENCE REPORT ===")
    lines.append(f"Hostname: {r.get('hostname')}")
    lines.append(f"Destination IP: {r.get('dest_ip')}")
    lines.append(f"Resolved IPs: {r.get('resolved_ips')}")
    lines.append(f"Port: {r.get('port')}")
    lines.append(f"Timestamp: {r.get('timestamp')}")
    lines.append("")
    lines.append("--- PART 1: EXECUTIVE SUMMARY ---")
    lines.append(f"Status: {r.get('status')}")
    lines.append(f"Handshake success: {r.get('handshake_success')}")
    lines.append(f"TLS version: {r.get('tls_version')}")
    lines.append(f"Cipher: {r.get('cipher_suite')}")
    lines.append(f"Trusted: {r.get('trusted')}")
    lines.append(f"Hostname match: {r.get('hostname_match')}")
    lines.append(f"Trust status: {r.get('trust_status') or 'UNKNOWN'}")
    lines.append(f"Handshake status: {r.get('handshake_status') or 'UNKNOWN'}")
    lines.append(f"TLS verification: {r.get('tls_verification') or 'UNKNOWN'}")
    lines.append(f"Certificate status: {r.get('certificate_status') or 'UNKNOWN'}")
    if r.get("certificate_error"):
        lines.append(f"Certificate error: {r.get('certificate_error')}")
    lines.append(f"ALPN: {r.get('alpn')}")
    lines.append(f"Latency ms: {r.get('latency_ms')}")
    lines.append("")
    lines.append("--- TLS HANDSHAKE ---")
    strict = r.get("strict") or {}
    lines.append(f"Success: {strict.get('handshake_success')}")
    lines.append(f"Trusted: {strict.get('trusted')}")
    lines.append(f"Hostname match: {strict.get('hostname_match')}")
    lines.append(f"ALPN: {strict.get('alpn')}")
    lines.append("")
    lines.append("--- CERTIFICATE ---")
    lines.append(f"Subject: {r.get('cert_subject')}")
    lines.append(f"Issuer: {r.get('cert_issuer')}")
    lines.append(f"Serial: {r.get('cert_serial')}")
    lines.append(f"Fingerprint SHA256: {r.get('cert_fingerprint_sha256')}")
    lines.append(f"Signature algorithm: {r.get('cert_signature_algorithm')}")
    lines.append(f"Public key: {r.get('cert_public_key_algorithm')} {r.get('cert_key_size')}")
    lines.append(f"Not before: {r.get('cert_not_before')}")
    lines.append(f"Not after: {r.get('cert_not_after')}")
    lines.append(f"Remaining days: {r.get('cert_remaining_days')}")
    lines.append(f"Expired: {r.get('cert_expired')}")
    lines.append(f"Certificate trusted: {r.get('trusted')}")
    lines.append(f"Hostname verified: {r.get('hostname_match')}")
    strict = r.get("strict") or {}
    lines.append(f"Diagnostic unverified connection: {strict.get('diagnostic_unverified') or strict.get('diagnostic_connection')}")
    lines.append("Note: handshake success is not the same as secure configuration.")
    lines.append(f"Self-signed: {r.get('cert_self_signed')}")
    lines.append(f"SANs: {r.get('cert_san')}")
    lines.append("")
    lines.append("--- TLS VERSIONS TESTED ---")
    for v in (r.get("protocols_tested") or []):
        lines.append(f"{v.get('version')}: supported={v.get('supported')} label={v.get('label')} err={v.get('error')}")
    lines.append("")
    lines.append("--- ENDPOINT COMPARISON ---")
    for e in (r.get("endpoint_comparison") or []):
        lines.append(str(e))
    lines.append("")
    lines.append("--- CONTROLLED COMPARISONS ---")
    for c in (r.get("controlled_comparisons") or []):
        lines.append(f"{c.get('test')}: {c.get('result')}")
    lines.append("")
    lines.append("--- WEBSOCKET BASIC ---")
    ws = r.get("websocket_basic") or {}
    lines.append(f"Available: {ws.get('available')} status={ws.get('status')} error={ws.get('error')}")
    lines.append("")
    lines.append("--- ERRORS ---")
    for e in r.get("errors", []):
        lines.append(f"- {e}")
    lines.append("")
    lines.append("⚡ POWERED BY DEIZZEN 001")
    return "\n".join(lines)