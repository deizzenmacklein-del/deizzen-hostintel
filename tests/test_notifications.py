import pytest
from unittest.mock import AsyncMock, MagicMock
from config.settings import Config

Config.PRIMARY_OWNER_ID = 1001


async def test_enqueue_and_deliver(fresh_db):
    from notifications.notification_queue import enqueue_notification, process_outbox, recover_pending
    nid = await enqueue_notification(1001, "TEST", {"target": "example.com", "text": "hello"})
    assert nid
    bot = MagicMock()
    bot.send_message = AsyncMock()
    await process_outbox(bot)
    bot.send_message.assert_awaited()
    from database.db import get_db
    db = await get_db()
    row = await db.fetchone("SELECT status FROM notification_outbox WHERE notification_id=?", (nid,))
    assert row["status"] == "DELIVERED"


async def test_retry_on_failure(fresh_db):
    from notifications.notification_queue import enqueue_notification, process_outbox
    nid = await enqueue_notification(1001, "TEST2", {"target": "example2.com", "text": "hi"})
    bot = MagicMock()
    bot.send_message = AsyncMock(side_effect=Exception("boom"))
    await process_outbox(bot)
    from database.db import get_db
    db = await get_db()
    row = await db.fetchone("SELECT status, attempts FROM notification_outbox WHERE notification_id=?", (nid,))
    assert row["status"] in ("RETRYING", "FAILED")
    assert row["attempts"] >= 1


async def test_dedup(fresh_db):
    from notifications.notification_queue import enqueue_notification
    n1 = await enqueue_notification(1001, "DUP", {"target": "dup.com", "text": "x"})
    n2 = await enqueue_notification(1001, "DUP", {"target": "dup.com", "text": "x"})
    assert n1 == n2
