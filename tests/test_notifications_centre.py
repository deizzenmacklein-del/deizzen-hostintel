"""Tests for the Notifications Centre."""
from pathlib import Path

import pytest

from bot.ui import design
from bot.ui.notifications_view import centre_lines, category_lines, category_buttons
from notifications import centre

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(autouse=True)
async def clean_centre():
    """The centre starts empty in every test."""
    from database.db import get_db
    db = await get_db()
    await db.execute("DELETE FROM notifications")
    await db.conn.commit()
    yield


async def test_categories_are_stored_separately():
    await centre.add(1001, centre.REGISTERED_HOSTS, "host_registered", subject="a.example.com")
    await centre.add(1001, centre.DISCOVERY_UPDATES, "discovery_completed", subject="a.example.com", detail="2 live of 5 checked")
    await centre.add(1001, centre.USER_REQUESTS, "request_received", subject="Request sent")
    await centre.add(1001, centre.SYSTEM, "system", subject="Backup complete")

    hosts = await centre.list_for(1001, centre.REGISTERED_HOSTS)
    assert [row["subject"] for row in hosts] == ["a.example.com"]
    discovery = await centre.list_for(1001, centre.DISCOVERY_UPDATES)
    assert discovery[0]["detail"] == "2 live of 5 checked"
    assert len(await centre.list_for(1001)) == 4


async def test_the_same_event_is_stored_once():
    assert await centre.notify_host_registered(1001, "b.example.com", 7) is True
    assert await centre.notify_host_registered(1001, "B.example.com", 7) is False
    rows = await centre.list_for(1001, centre.REGISTERED_HOSTS)
    assert len(rows) == 1


async def test_another_owner_never_sees_the_event():
    await centre.notify_host_registered(1001, "c.example.com", 1)
    assert await centre.list_for(2002) == []


async def test_unread_counts_and_mark_read():
    await centre.notify_host_registered(1001, "d.example.com", 1)
    await centre.notify_user_request(1001, "Request sent", "please add a host")
    counts = await centre.unread_counts(1001)
    assert counts[centre.REGISTERED_HOSTS] == 1
    assert counts[centre.USER_REQUESTS] == 1
    assert counts[centre.SYSTEM] == 0
    assert await centre.total_unread(1001) == 2
    await centre.mark_read(1001, centre.REGISTERED_HOSTS)
    counts = await centre.unread_counts(1001)
    assert counts[centre.REGISTERED_HOSTS] == 0
    assert await centre.total_unread(1001) == 1
    await centre.mark_read(1001)
    assert await centre.total_unread(1001) == 0


async def test_unknown_category_is_refused():
    with pytest.raises(ValueError):
        await centre.add(1001, "NOT_A_CATEGORY", "system")


async def test_centre_page_lists_every_category_with_a_glyph():
    await centre.notify_host_registered(1001, "e.example.com", 3)
    counts = await centre.unread_counts(1001)
    lines = centre_lines(counts)
    text = "\n".join(lines)
    assert "NOTIFICATIONS CENTRE" in design.unstyle(text)
    for category in centre.CATEGORY_ORDER:
        glyph, title = centre.CATEGORIES[category]
        assert "%s %s" % (glyph, title) in text
    buttons = [button for row in category_buttons().inline_keyboard for button in row]
    assert len(buttons) == len(centre.CATEGORY_ORDER) + 1
    assert any(button.callback_data == "notif:ALL" for button in buttons)
    rows = category_buttons().inline_keyboard
    assert all(len(row) == 2 for row in rows[:-1])
    assert 1 <= len(rows[-1]) <= 2


async def test_category_page_shows_host_detail_time_and_status():
    await centre.notify_host_registered(1001, "f.example.com", 12)
    rows = await centre.list_for(1001, centre.REGISTERED_HOSTS)
    text = "\n".join(category_lines(centre.REGISTERED_HOSTS, rows, unread=1))
    plain = design.unstyle(text)
    assert "REGISTERED HOSTS" in plain
    assert "f.example.com" in text
    assert "#12" in text
    assert "NEW" in text
    assert "UNREAD: 1" in text


async def test_empty_category_page_is_honest():
    text = "\n".join(category_lines(centre.SYSTEM, []))
    assert "No events in this category." in text


def test_host_acknowledgement_leaves_the_main_page():
    commands = (ROOT / "bot" / "handlers" / "commands.py").read_text(encoding="utf-8")
    assert "New host registered" not in commands
    assert "notify_host_registered" in commands
    assert "notify_discovery_completed" in commands


def test_the_centre_is_reachable_from_both_panels():
    for name in ("user_kb.py", "admin_kb.py"):
        text = (ROOT / "bot" / "keyboards" / name).read_text(encoding="utf-8")
        assert 'callback_data="notif:ALL"' in text
    main = (ROOT / "main.py").read_text(encoding="utf-8")
    assert 'CommandHandler("notifications"' in main
    assert 'pattern=r"^notif:"' in main


def test_requests_stay_a_separate_category():
    requests = (ROOT / "bot" / "handlers" / "requests.py").read_text(encoding="utf-8")
    assert "notify_user_request" in requests
    assert centre.USER_REQUESTS != centre.REGISTERED_HOSTS
    assert centre.USER_REQUESTS != centre.DISCOVERY_UPDATES
