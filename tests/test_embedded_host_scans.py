import pytest

from discovery.response_intel.extractor import extract_references, is_hostname
from discovery.response_intel.miner import _scan_embedded_hosts


class Response:
    def __init__(self, status, url, headers=None, body=""):
        self.status_code = status
        self.url = url
        self.headers = headers or {}
        self.content = body.encode()
        self.text = body


@pytest.mark.asyncio
async def test_embedded_hosts_are_checked_independently_and_http_errors_are_reachable():
    async def resolver(host):
        return True, ["8.8.8.8"], None

    async def fetch(url, trace=None):
        if url == "https://assets.example.net/":
            return Response(404, url, {"server": "cloudflare", "cf-ray": "abc"}), [url], None
        return Response(200, url), [url], None

    rows = await _scan_embedded_hosts(
        ["assets.example.net", "assets.example.net"], fetch,
        resolver=resolver,
    )
    assert len(rows) == 1
    assert rows[0]["state"] == "HTTP_ERROR_REACHABLE"
    assert rows[0]["status"] == 404
    assert rows[0]["cloud_provider"] == "cloudflare"
    assert rows[0]["cloud_classification"] == "CONFIRMED"


@pytest.mark.asyncio
async def test_embedded_local_namespace_is_preserved_without_remote_probe():
    called = []

    async def resolver(host):
        called.append(host)
        return False, [], "nxdomain"

    async def fetch(url, trace=None):
        raise AssertionError("local namespace must not be fetched from the VPS")

    rows = await _scan_embedded_hosts(["login.wifi", "knet.spot"], fetch, resolver=resolver)
    assert [row["state"] for row in rows] == ["LOCAL_NAMESPACE", "LOCAL_NAMESPACE"]
    assert called == ["login.wifi", "knet.spot"]


@pytest.mark.asyncio
async def test_redirect_off_target_is_not_attributed_to_original_embedded_host():
    async def resolver(host):
        return True, ["1.1.1.1"], None

    async def fetch(url, trace=None):
        final = "https://captive.example.net/login"
        if trace is not None:
            trace.append({"url": url, "status": 302, "location": final})
        return Response(200, final, {"server": "nginx"}), [url, final], None

    rows = await _scan_embedded_hosts(["connectivity.example.org"], fetch, resolver=resolver)
    assert rows[0]["state"] == "REDIRECTED_OFF_TARGET"
    assert rows[0]["attributed_to_target"] is False
    assert rows[0]["final_host"] == "captive.example.net"


@pytest.mark.asyncio
async def test_embedded_private_dns_answer_is_classified_without_http_request():
    async def resolver(host):
        return False, ["10.50.0.1"], "blocked_or_private_ip"

    async def fetch(url, trace=None):
        raise AssertionError("private destination must not be fetched from VPS")

    rows = await _scan_embedded_hosts(["router.example.net"], fetch, resolver=resolver)
    assert rows[0]["state"] == "PRIVATE_NETWORK_HOST"
    assert rows[0]["addresses"] == ["10.50.0.1"]
    assert rows[0]["probed"] is False


@pytest.mark.asyncio
async def test_embedded_host_limit_zero_checks_nothing():
    async def resolver(host):
        raise AssertionError("limit zero must not resolve a host")

    async def fetch(url, trace=None):
        raise AssertionError("limit zero must not fetch a host")

    rows = await _scan_embedded_hosts(
        ["assets.example.net"], fetch, resolver=resolver, limit=0,
    )
    assert rows == []


@pytest.mark.asyncio
async def test_embedded_redirect_loop_with_3xx_status_is_not_a_normal_response():
    async def resolver(host):
        return True, ["1.1.1.1"], None

    async def fetch(url, trace=None):
        # curl keeps the 3xx status when it rejects a redirect loop.
        return (
            Response(302, url, {"location": "https://loop.example.org/"}),
            [url],
            "redirect to https://loop.example.org/ rejected (redirect_loop)",
        )

    rows = await _scan_embedded_hosts(
        ["loop.example.org"], fetch, resolver=resolver,
    )
    assert rows[0]["state"] == "REDIRECT_LOOP"
    assert rows[0]["attributed_to_target"] is False
    assert rows[0]["status"] == 302


def test_punycode_tld_reference_is_extracted():
    assert is_hostname("service.xn--p1ai") is True
    refs = extract_references(
        "Visit service.xn--p1ai and style.css", base_url="https://example.com/",
        content_type="text/plain", source_url="https://example.com/robots.txt",
    )
    hosts = {item["host"] for item in refs}
    assert "service.xn--p1ai" in hosts
    assert "style.css" not in hosts
