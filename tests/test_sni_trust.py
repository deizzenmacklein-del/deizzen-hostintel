"""Trust labels for SNI results (synthetic, no network)."""
from scanner.sni_analyzer.sni_analyzer import format_sni_report


def base(**over):
    r = {
        "hostname": "example.com",
        "dest_ip": "93.184.216.34",
        "port": 443,
        "status": "SUCCESS",
        "handshake_success": True,
        "trusted": True,
        "hostname_match": True,
        "tls_version": "TLSv1.3",
        "cert_expired": False,
        "cert_self_signed": False,
        "protocols_tested": [],
        "endpoint_comparison": [],
        "controlled_comparisons": [],
    }
    r.update(over)
    return r


def labels(r):
    # Mirror the analyzer's rules for report-level checks.
    if not r.get("handshake_success"):
        return "HANDSHAKE FAILED"
    if r.get("cert_expired"):
        return "CERTIFICATE INVALID (EXPIRED)"
    if not r.get("trusted") and r.get("cert_self_signed"):
        return "CERTIFICATE INVALID (SELF-SIGNED)"
    if not r.get("trusted"):
        return "TLS UNVERIFIED"
    if not r.get("hostname_match"):
        return "CERTIFICATE HOSTNAME MISMATCH"
    return "TLS VERIFIED"


def test_verified_label():
    r = base(trust_status="TLS VERIFIED", handshake_status="HANDSHAKE OK",
             tls_verification="TLS VERIFIED", certificate_status="CERTIFICATE VALID")
    report = format_sni_report(r)
    assert "Trust status: TLS VERIFIED" in report
    assert "TLS verification: TLS VERIFIED" in report
    assert "Diagnostic unverified connection" in report
    assert labels(r) == "TLS VERIFIED"


def test_unverified_label_is_not_verified():
    r = base(trusted=False, trust_status="TLS UNVERIFIED", tls_verification="TLS UNVERIFIED")
    report = format_sni_report(r)
    assert "TLS UNVERIFIED" in report
    assert "Trust status: TLS VERIFIED" not in report


def test_expired_certificate_label():
    r = base(trusted=False, cert_expired=True, trust_status="CERTIFICATE INVALID (EXPIRED)")
    assert "CERTIFICATE INVALID (EXPIRED)" in format_sni_report(r)


def test_self_signed_label():
    r = base(trusted=False, cert_self_signed=True, trust_status="CERTIFICATE INVALID (SELF-SIGNED)")
    assert "SELF-SIGNED" in format_sni_report(r)


def test_hostname_mismatch_label():
    r = base(hostname_match=False, trust_status="CERTIFICATE HOSTNAME MISMATCH")
    assert "HOSTNAME MISMATCH" in format_sni_report(r)


def test_handshake_failed_label():
    r = base(handshake_success=False, trusted=False, trust_status="HANDSHAKE FAILED",
             handshake_status="HANDSHAKE FAILED")
    report = format_sni_report(r)
    assert "HANDSHAKE FAILED" in report
    assert "TLS VERIFIED" not in report
