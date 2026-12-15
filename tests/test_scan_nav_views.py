"""Section views for SNI and WebSocket scan entries."""
from bot.handlers.scan_nav import exec_summary, section_text, scan_completion_summary, _scan_alive


def test_sni_summary_uses_tls_labels():
    scan = {
        "hostname": "example.com", "dest_ip": "93.184.216.34",
        "trust_status": "TLS VERIFIED", "handshake_status": "HANDSHAKE OK",
        "certificate_status": "CERTIFICATE VALID", "tls_version": "TLSv1.3",
        "cert_issuer": "Test CA", "cert_not_after": "2027-01-01",
        "cert_remaining_days": 100, "handshake_success": True,
    }
    text = exec_summary(scan)
    assert "TRUST: TLS VERIFIED" in text
    assert "example.com" in text
    assert "POWERED BY DEIZZEN" in text


def test_sni_tls_section_shows_certificate():
    scan = {
        "handshake_success": True, "hostname": "example.com", "dest_ip": "1.2.3.4",
        "trust_status": "TLS VERIFIED", "handshake_status": "HANDSHAKE OK",
        "tls_verification": "TLS VERIFIED", "certificate_status": "CERTIFICATE VALID",
        "cert_subject": "CN=example.com", "cert_issuer": "CA", "cert_not_after": "2027-01-01",
        "cert_remaining_days": 50, "cert_san": ["example.com"], "alpn": "h2",
        "cipher_suite": "TLS_AES_128_GCM_SHA256", "tls_version": "TLSv1.3",
    }
    text = section_text(scan, "tls")
    assert "TLS VERIFIED" in text
    assert "CN=example.com" in text
    assert "TLS_AES_128_GCM_SHA256" in text


def test_sni_certificate_error_is_shown():
    scan = {"handshake_success": False, "hostname": "bad.example", "trust_status": "HANDSHAKE FAILED",
            "certificate_error": "certificate has expired"}
    text = section_text(scan, "tls")
    assert "certificate has expired" in text


def test_ws_summary():
    scan = {"endpoint": "wss://example.com/socket", "handshake_ok": True, "status": "SUCCESS",
            "tls_ok": True, "tls_verified": True, "status_code": 101, "latency_ms": 40}
    text = exec_summary(scan)
    assert "wss://example.com/socket" in text
    assert "101" in text


def test_scan_alive_not_fabricated_from_status():
    scan = {"host": "dead.example", "status": "SUCCESS", "http": {}, "dns": {}, "ip": None}
    assert _scan_alive(scan) is False


def test_scan_completion_summary_dead_host():
    scan = {"host": "dead.example", "status": "SUCCESS", "http": {}, "dns": {}, "ip": None}
    text = scan_completion_summary(scan)
    assert "SCAN COMPLETED SUCCESSFULLY" not in text
    assert "SUCCESSFULLY" not in text
    assert "Save it as PDF or TXT" in text
    assert "Status: 🔴 DEAD / NON-RESOLVING" in text
    assert "IP: —" in text
    assert "HTTP: —" in text


def test_scan_completion_summary_is_clean():
    scan = {
        "host": "example.com", "status": "SUCCESS", "job_id": "JOB-1234567890",
        "http": {"https_status": 200, "final_url": "https://example.com/",
                 "server_header": "nginx"},
        "dns": {"A": {"values": ["93.184.216.34"]}},
    }
    text = scan_completion_summary(scan)
    assert "Status: 🟢 LIVE" in text
    assert "93.184.216.34" in text
    assert "example.com" in text
    assert "nginx" in text
    # Target, job id, login and scheduling lines are gone.
    assert "JOB-1234567890" not in text
    assert "Target" not in text
    assert "Job" not in text
    assert "Scheduled" not in text
    assert "Login" not in text
