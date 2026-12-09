from registry.registry import add_or_update_host, get_registry_page, toggle_monitoring, search_registry


async def test_sequential_numbering():
    n1, new1 = await add_or_update_host("a.example.com", {"http_status": 200, "confidence": "VERIFIED"})
    n2, new2 = await add_or_update_host("b.example.com", {"http_status": 200, "confidence": "VERIFIED"})
    assert new1 and new2
    assert n2 == n1 + 1


async def test_update_existing():
    n1, _ = await add_or_update_host("c.example.com", {"http_status": 200})
    n2, new = await add_or_update_host("c.example.com", {"http_status": 200})
    assert new is False
    assert n2 == n1


async def test_search_and_page():
    await add_or_update_host("searchme.example.com", {"http_status": 200})
    rows = await search_registry("searchme")
    assert len(rows) >= 1
    page, total = await get_registry_page(page=1, per_page=5)
    assert total >= 1
