import socket
from unittest.mock import patch
from scanner.sni_analyzer.sni_analyzer import analyze_sni, test_tls_version as run_tls_test


def test_tls_version_runtime_unsupported(monkeypatch):
    vr = run_tls_test("example.com", 443, "SSLv3")
    assert vr["supported"] is False


async def test_analyze_sni_dns_error(monkeypatch):
    monkeypatch.setattr(socket, "gethostbyname", lambda h: (_ for _ in ()).throw(socket.gaierror("boom")))
    r = analyze_sni("nope.invalid")
    assert r["status"] == "DNS_ERROR"


async def test_analyze_sni_ssrf(monkeypatch):
    monkeypatch.setattr(socket, "gethostbyname", lambda h: "127.0.0.1")
    r = analyze_sni("localhost")
    assert r["status"] == "ERROR"
