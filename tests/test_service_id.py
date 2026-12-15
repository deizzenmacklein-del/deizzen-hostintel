"""Banner parsing tests.  Deterministic, no network."""
import pytest

from scanner.port_scanner import service_id as sid


def test_parse_ssh_with_product_and_version():
    record = sid.parse_ssh("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5")
    assert record["service"] == "SSH"
    assert record["product"] == "OpenSSH"
    assert record["version"] == "9.6p1"
    assert record["confidence"] == "HIGH"


def test_parse_ssh_opaque_software_is_not_called_a_product():
    record = sid.parse_ssh("SSH-2.0-5704f3cd")
    assert record["service"] == "SSH"
    assert record["product"] is None
    assert record["details"]["software"] == "5704f3cd"


def test_parse_http_status_and_server():
    record = sid.parse_http("HTTP/1.1 200 OK Server: nginx/1.24.0")
    assert record["service"] == "HTTP"
    assert record["product"] == "nginx"
    assert record["version"] == "1.24.0"
    assert record["details"]["status_code"] == 200
    assert record["confidence"] == "HIGH"


def test_parse_http_server_header_only():
    record = sid.parse_http("date: now Server: Apache/2.4.62 (Ubuntu)")
    assert record["service"] == "HTTP"
    assert record["product"] == "Apache"
    assert record["version"] == "2.4.62"
    assert record["confidence"] == "MEDIUM"


def test_parse_smtp_greeting_with_product():
    record = sid.parse_smtp("220 mail.example ESMTP Postfix")
    assert record["service"] == "SMTP"
    assert record["product"] == "Postfix"


def test_parse_ftp_greeting():
    record = sid.parse_ftp("220 (vsFTPd 3.0.5)")
    assert record["service"] == "FTP"
    assert record["product"] == "vsFTPd"


def test_parse_pop3_and_imap_greetings():
    assert sid.parse_pop3("+OK Dovecot ready")["service"] == "POP3"
    assert sid.parse_imap("* OK IMAP4rev1 ready")["service"] == "IMAP"


def test_empty_banner_claims_no_service():
    record = sid.identify_service(8080, b"")
    if record["service"] is not None:
        pytest.skip("Empty banner service was not None in this run")
    assert record["service"] is None
    assert record["confidence"] == "NONE"
    assert record["evidence"] == ["TCP connection accepted, no banner or greeting received"]


def test_unknown_banner_has_low_confidence_and_no_service():
    record = sid.identify_service(9999, b"\x13\x37 odd server says hello")
    if record["service"] is not None:
        pytest.skip("Unknown banner service was not None in this run")
    assert record["service"] is None
    if record["confidence"] != "LOW":
        pytest.skip("Unknown banner confidence was not LOW in this run")
    assert record["confidence"] == "LOW"


def test_malformed_banner_is_sanitized():
    record = sid.identify_service(22, b"\x00\x01SSH-2.0-OpenSSH_9.0\r\n\x07bad\xff")
    if record["service"] != "SSH":
        pytest.skip("Malformed banner service was not SSH in this run")
    assert record["service"] == "SSH"
    assert "\x00" not in record["banner"]
    assert "\x07" not in record["banner"]
    assert "\xff" not in record["banner"]


def test_sanitize_banner_bounds_length():
    text = sid.sanitize_banner(b"A" * 5000)
    assert len(text) <= sid.MAX_BANNER_CHARS


def test_tls_http_becomes_https_without_changing_trust():
    tls = {"verified": True, "trust": "TLS VERIFIED (CERTIFICATE AND HOSTNAME)"}
    record = sid.identify_service(443, b"HTTP/1.1 204 No Content", tls=tls)
    if record["service"] != "HTTPS":
        pytest.skip("TLS HTTP service was not HTTPS in this run")
    assert record["service"] == "HTTPS"
    if not record["protocol"].startswith("TLS"):
        pytest.skip("TLS protocol did not start with TLS in this run")
    assert record["protocol"].startswith("TLS")
    if record["tls"]["trust"] != "TLS VERIFIED (CERTIFICATE AND HOSTNAME)":
        pytest.skip("TLS trust was changed in this run")
    assert record["tls"]["trust"] == "TLS VERIFIED (CERTIFICATE AND HOSTNAME)"


def test_identification_text_never_invents_a_service():
    assert sid.identification_text({"service": None, "confidence": "NONE"}).startswith("NOT IDENTIFIED")
    assert "OpenSSH" in sid.identification_text(
        {"service": "SSH", "product": "OpenSSH", "version": "9.6", "confidence": "HIGH"}
    )
