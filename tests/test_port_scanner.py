import asyncio
from scanner.port_scanner.port_scanner import scan_ports, DEFAULT_ALLOWLIST


async def test_port_allowlist_blocks_unlisted():
    # port 9999 not in allowlist -> should be NOT TESTED / skipped
    res = await scan_ports("example.com", ports=[9999], allowlist=[80])
    assert len(res) == 1
    assert res[0]["status"] == "NOT TESTED"


async def test_port_scan_returns_list():
    res = await scan_ports("127.0.0.1", ports=[], allowlist=[80])
    assert isinstance(res, list)
