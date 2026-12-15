"""Cooperative cancellation of port probes."""
import asyncio
from database.db import now_iso


async def test_port_scan_cooperative_cancel_stops_pending_probes():
    from scanner.port_scanner.port_scanner import scan_ports

    class _FakeTransport(asyncio.Transport):
        def close(self):
            pass

        def is_closing(self):
            return False

    async def slow_resolve(host, timeout=None):
        await asyncio.sleep(0.25)
        return (True, ["93.184.216.34"], None)

    async def slow_open(ip, port, ssl=None, server_hostname=None):
        await asyncio.sleep(0.5)
        reader = asyncio.StreamReader()
        loop = asyncio.get_running_loop()
        transport = _FakeTransport()
        writer = asyncio.StreamWriter(transport, None, None, loop=loop)
        return reader, writer

    async def slow_read(reader, timeout, limit=2048, stop_at_line=True):
        await asyncio.sleep(0.5)
        return b"SSH-2.0-OpenSSH_8.9\r\n", False, False

    import scanner.port_scanner.port_scanner as psp
    import scanner.port_scanner.service_id as sid
    _orig_resolve = psp.resolve_and_check_async
    _orig_open = psp._open_connection
    _orig_identify_service = sid.identify_service
    psp.resolve_and_check_async = slow_resolve
    psp._open_connection = slow_open
    sid._read_banner = slow_read
    sid.identify_service = lambda port, banner=None, tls=None: {
        "service": "SSH",
        "product": "OpenSSH",
        "version": "8.9",
        "protocol": "SSH",
        "confidence": "HIGH",
        "evidence": ["SSH identification string"],
        "banner": banner.decode("utf-8", "replace") if isinstance(banner, bytes) else None,
        "details": {},
    }

    cancelled = asyncio.Event()

    def cancel_check():
        return cancelled.is_set()

    task = asyncio.ensure_future(
        scan_ports("example.com", ports=[22, 25], allowlist=[22, 25], cancel_check=cancel_check)
    )
    await asyncio.sleep(0.05)
    cancelled.set()
    done, _ = await asyncio.wait_for(
        asyncio.wait([task], return_when=asyncio.FIRST_COMPLETED), timeout=5
    )
    assert len(done) == 1
    ports = task.result()
    assert any(p.get("error") == "scan cancelled" for p in ports)
    cancelled = [p for p in ports if p.get("error") == "scan cancelled"]
    assert cancelled and all(p.get("status") == "NOT TESTED" for p in cancelled)
    assert all(p.get("status") != "CLOSED" for p in cancelled)

    # Restore monkeypatched functions to avoid test pollution.
    psp.resolve_and_check_async = _orig_resolve
    psp._open_connection = _orig_open
    # Remove the test-injected attribute if it was not originally present.
    if hasattr(sid, "_read_banner") and sid._read_banner is slow_read:
        delattr(sid, "_read_banner")
    sid.identify_service = _orig_identify_service


async def test_port_scan_cancel_before_the_first_probe():
    from scanner.port_scanner.port_scanner import scan_ports

    results = await scan_ports(
        "example.com", ports=[22, 25], allowlist=[22, 25],
        cancel_check=lambda: True,
    )
    assert results
    assert all(row["status"] == "NOT TESTED" for row in results)
    assert all(row["error"] == "scan cancelled" for row in results)
