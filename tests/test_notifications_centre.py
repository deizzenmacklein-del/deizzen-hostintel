"""Tests for the Notifications Centre."""
from pathlib import Path

import pytest

from bot.ui import design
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


def test_host_acknowledgement_leaves_the_main_page():
    commands = (ROOT / "bot" / "handlers" / "commands.py").read_text(encoding="utf-8")
    assert "New host registered" not in commands
    assert "notify_host_registered" in commands
    assert "notify_discovery_completed" in commands


def test_the_centre_is_reachable_from_both_panels():
    user_kb = (ROOT / "bot" / "keyboards" / "user_kb.py").read_text(encoding="utf-8")
    admin_kb = (ROOT / "bot" / "keyboards" / "admin_kb.py").read_text(encoding="utf-8")
    assert 'callback_data="v3:notif:all:1"' in user_kb
    menu = (ROOT / "bot" / "menu_v3" / "admin.py").read_text(encoding="utf-8")
    assert "v3:admin:notif" in menu
    main = (ROOT / "main.py").read_text(encoding="utf-8")
    assert 'CommandHandler("notifications"' in main
    assert 'pattern=r"^v3:"' in main


def test_requests_stay_a_separate_category():
    requests = (ROOT / "bot" / "handlers" / "requests.py").read_text(encoding="utf-8")
    assert "notify_user_request" in requests
    assert centre.USER_REQUESTS != centre.REGISTERED_HOSTS
    assert centre.USER_REQUESTS != centre.DISCOVERY_UPDATES
