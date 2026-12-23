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


def test_scan_completion_summary_without_dns_or_http_evidence_is_inconclusive():
    scan = {"host": "dead.example", "status": "SUCCESS", "http": {}, "dns": {}, "ip": None}
    text = scan_completion_summary(scan)
    assert "SCAN COMPLETED SUCCESSFULLY" not in text
    assert "SUCCESSFULLY" not in text
    assert "Save it as PDF, CSV or Excel" in text
    assert "Status: ⚪ INCONCLUSIVE" in text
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


def test_local_namespace_nxdomain_is_inconclusive_not_dead():
    from bot.handlers.scan_nav import host_classification, host_is_dead
    for host in ("knet.spot", "login.wifi"):
        scan = {
            "host": host, "status": "PARTIAL", "http": {}, "dns": {},
            "namespace": "LOCAL / NON-PUBLIC",
            "dns_state": {"state": "DNS_NOT_CONFIGURED", "flags": {}},
        }
        assert host_classification(scan) == "INCONCLUSIVE"
        assert host_is_dead(scan) is False


def test_dns_timeout_servfail_disagreement_and_skipped_checks_are_not_dead():
    from bot.handlers.scan_nav import host_classification, host_is_dead
    scans = [
        {"status": "PARTIAL", "dns": {}, "http": {},
         "dns_state": {"state": "DNS_LOOKUP_FAILED", "flags": {"lookup_failed": True}}},
        {"status": "PARTIAL", "dns": {}, "http": {},
         "dns_state": {"state": "DNS_PROPAGATION", "flags": {"dns_disagreement": True}}},
        {"status": "SUCCESS", "dns": {}, "http": {}},
    ]
    for scan in scans:
        assert host_classification(scan) == "INCONCLUSIVE"
        assert host_is_dead(scan) is False


def test_http_error_is_reachable_but_not_reported_as_live():
    from bot.handlers.scan_nav import host_classification, host_state_line
    for code in (403, 404, 500, 503):
        scan = {"status": "SUCCESS", "http": {"https_status": code}, "dns": {}}
        assert host_classification(scan) == "WORKING / REACHABLE"
        assert "HTTP_ERROR" in host_state_line(scan)
        assert str(code) in host_state_line(scan)


def test_open_port_evidence_is_not_mislabelled_as_http_application_working():
    from bot.handlers.scan_nav import host_classification, host_state_line
    scan = {
        "status": "SUCCESS", "http": {}, "dns": {},
        "dns_state": {"state": "DNS_AVAILABLE", "flags": {"application_responding": True}},
    }
    assert host_classification(scan) == "DNS RESOLVED / HTTP UNAVAILABLE"
    assert "LIVE" not in host_state_line(scan)


def test_valid_redirect_is_reachable_but_labelled_redirected():
    from bot.handlers.scan_nav import host_classification, host_state_line
    scan = {
        "status": "SUCCESS", "dns": {},
        "http": {"https_status": 200, "redirects": {"https": {"redirected": True}}},
    }
    assert host_classification(scan) == "WORKING / REACHABLE"
    assert "REDIRECTED" in host_state_line(scan)
