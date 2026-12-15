import os
import tempfile
import pytest

# Configure before importing app modules.  Always override ambient values so a
# test run never touches a real database, recovery key or owner account.
_tmpdir = tempfile.mkdtemp()
os.environ["TELEGRAM_BOT_TOKEN"] = "123456:TESTTOKEN"
os.environ["PRIMARY_OWNER_ID"] = "1001"
os.environ["BACKUP_OWNER_ID"] = "2002"
os.environ["DATABASE_PATH"] = os.path.join(_tmpdir, "test.db")
os.environ["RECOVERY_KEY_FILE"] = os.path.join(_tmpdir, "recovery.key")
os.environ["TIMEZONE"] = "UTC"


@pytest.fixture(autouse=True)
def fresh_screens():
    # Navigation state is per Telegram chat in production; tests must not
    # inherit the previous test's current screen.
    from bot.ui import screens
    screens.reset()
    yield
    screens.reset()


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
