from database.db import get_db


async def test_db_init():
    db = await get_db()
    row = await db.fetchone("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
    assert row is not None


async def test_user_insert_and_state():
    db = await get_db()
    await db.insert("users", {
        "telegram_id": 5, "username": "u", "display_name": "U",
        "state": "PENDING", "created_at": "now", "updated_at": "now",
    })
    row = await db.fetchone("SELECT * FROM users WHERE telegram_id=5")
    assert row["state"] == "PENDING"


async def test_transaction_rollback():
    db = await get_db()
    try:
        await db.conn.execute("INSERT INTO users (telegram_id, state, created_at, updated_at) VALUES (?,?,?,?)", (999, "PENDING", "now", "now"))
        await db.conn.execute("INSERT INTO users (telegram_id, state, created_at, updated_at) VALUES (?,?,?,?)", (999, "PENDING", "now", "now"))
        await db.conn.commit()
    except Exception:
        await db.conn.rollback()
    row = await db.fetchone("SELECT * FROM users WHERE telegram_id=999")
    assert row is None
