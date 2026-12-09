import asyncio
import os
import tempfile
import pytest

# Configure before importing app modules.
_tmpdir = tempfile.mkdtemp()
os.environ.setdefault("TELEGRAM_BOT_TOKEN", "123456:TESTTOKEN")
os.environ.setdefault("PRIMARY_OWNER_ID", "1001")
os.environ.setdefault("BACKUP_OWNER_ID", "2002")
os.environ.setdefault("DATABASE_PATH", os.path.join(_tmpdir, "test.db"))
os.environ.setdefault("RECOVERY_KEY_FILE", os.path.join(_tmpdir, "recovery.key"))
os.environ.setdefault("TIMEZONE", "UTC")
os.environ.setdefault("RECOVERY_CODE", "")


@pytest.fixture(autouse=True)
async def fresh_db():
    # Reset DB singleton between tests.
    import database.db as dbmod
    dbmod._db_instance = None
    db = await dbmod.get_db()
    yield db
    try:
        await db.close()
    except Exception:
        pass
    dbmod._db_instance = None


@pytest.fixture(autouse=True)
async def reset_recovery_state():
    # Recovery-state reuse checks need a clean starting point when a test
    # requires a code that has not already been used by another test.
    import database.db as dbmod
    db = await dbmod.get_db()
    try:
        await db.execute("DELETE FROM recovery_state WHERE id=1")
    except Exception:
        pass
