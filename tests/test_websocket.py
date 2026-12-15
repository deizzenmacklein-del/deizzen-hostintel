from scanner.websocket_tester.websocket_tester import parse_endpoint, test_websocket as run_ws_test


def test_parse_endpoint_defaults():
    scheme, host, port, path = parse_endpoint("example.com")
    assert scheme == "wss"
    assert host == "example.com"
    assert port == 443
    assert path == "/"


async def test_websocket_dns_failure(monkeypatch):
    import scanner.websocket_tester.websocket_tester as ws
    monkeypatch.setattr("intelligence.dns.dns_intel.resolve_records", lambda h, t: ([], None))
    r = await run_ws_test("bad.invalid")
    assert r["status"] in ("DNS ERROR", "DNS_ERROR", "FAILED")
