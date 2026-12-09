"""Detailed port evidence and honest error states."""
import asyncio

import scanner.port_scanner.port_scanner as pp


def _record(**extra):
    record = {
        "port": 443,
        "transport": "TCP",
        "status": "OPEN",
        "service": "HTTPS",
        "product": "nginx",
        "version": "1.24.0",
        "protocol": "TLS (HTTPS)",
        "port_hint": "HTTPS",
        "confidence": "HIGH",
        "banner": "HTTP/1.1 200 OK",
        "evidence": ["HTTP status line: HTTP/1.1 200"],
        "response_behavior": "HTTP RESPONSE",
        "latency_ms": 22,
        "dest_ip": "93.184.216.34",
        "tls": {
            "trust": "TLS VERIFIED (CERTIFICATE AND HOSTNAME)",
            "handshake": "OK",
            "tls_version": "TLSv1.3",
            "cipher": "TLS_AES_128_GCM_SHA256",
            "cert_issuer": "Test CA",
            "cert_subject": "example.com",
            "cert_not_after": "Jan  1 00:00:00 2027 GMT",
            "error": None,
        },
        "timestamp": "2026-12-09T00:00:00+00:00",
        "error": None,
    }
    record.update(extra)
    return record


def test_detailed_evidence_contains_every_required_fact():
    text = "\n".join(pp.format_port_evidence(_record()))
    assert "Port: 443/TCP" in text
    assert "Status: OPEN" in text
    assert "Identified service: HTTPS / nginx 1.24.0" in text
    assert "Protocol: TLS (HTTPS)" in text
    assert "Evidence used:" in text
    assert "TLS VERIFIED" in text
    assert "Latency: 22 ms" in text
    assert "Observed at: 2026-12-09T00:00:00+00:00" in text
    assert "Destination IP: 93.184.216.34" in text
    assert "Port hint (not identification): HTTPS" in text


def test_open_but_unidentified_is_not_called_a_service():
    text = "\n".join(pp.format_port_evidence(_record(
        service=None, product=None, version=None, protocol="HTTPS",
        confidence="NONE", evidence=[], banner=None,
    )))
    assert "NOT IDENTIFIED (confidence NONE)" in text
    assert "HTTPS /" not in text


def test_timeout_and_error_keep_their_reason():
    timeout = "\n".join(pp.format_port_evidence(_record(
        status="TIMEOUT", service=None, confidence="NONE", error="timeout",
        latency_ms=None, tls=None,
    )))
    assert "Status: TIMEOUT" in timeout
    assert "Failure reason: timeout" in timeout
    error = "\n".join(pp.format_port_evidence(_record(
        status="ERROR", service=None, confidence="NONE",
        error="connection reset", tls=None,
    )))
    assert "Status: ERROR" in error
    assert "Failure reason: connection reset" in error


async def test_unexpected_connection_error_is_error_not_a_service(monkeypatch):
    async def fake_resolve(host, timeout=None):
        return True, ["93.184.216.34"], None

    async def fake_open(*args, **kwargs):
        raise OSError("unexpected failure")

    monkeypatch.setattr(pp, "resolve_and_check_async", fake_resolve)
    monkeypatch.setattr(pp, "_open_connection", fake_open)
    result = await pp.probe_port("example.com", 22, allowlist=[22])
    assert result["status"] == "ERROR"
    assert result["service"] is None
    assert result["transport"] == "TCP"


async def test_scan_results_include_transport_and_timestamp(monkeypatch):
    async def fake_resolve(host, timeout=None):
        return True, ["93.184.216.34"], None

    async def fake_open(*args, **kwargs):
        raise ConnectionRefusedError()

    monkeypatch.setattr(pp, "resolve_and_check_async", fake_resolve)
    monkeypatch.setattr(pp, "_open_connection", fake_open)
    results = await pp.scan_ports("example.com", ports=[22], allowlist=[22])
    assert results[0]["status"] == "CLOSED"
    assert results[0]["transport"] == "TCP"
    assert results[0]["timestamp"]
