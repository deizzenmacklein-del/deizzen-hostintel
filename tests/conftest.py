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
    # Every test gets its own database file.  This prevents fixed user IDs or
    # earlier approvals from leaking into another test, regardless of order.
    import database.db as dbmod
    from config.settings import Config

    old_path = dbmod.DB_PATH
    old_config_path = Config.DATABASE_PATH
    old_env_path = os.environ.get("DATABASE_PATH")
    handle, path = tempfile.mkstemp(prefix="hostintel-test-", suffix=".db")
    os.close(handle)
    dbmod.DB_PATH = path
    Config.DATABASE_PATH = path
    os.environ["DATABASE_PATH"] = path
    dbmod._db_instance = None
    db = await dbmod.get_db()
    try:
        yield db
    finally:
        try:
            await db.close()
        except Exception:
            pass
        dbmod._db_instance = None
        dbmod.DB_PATH = old_path
        Config.DATABASE_PATH = old_config_path
        if old_env_path is None:
            os.environ.pop("DATABASE_PATH", None)
        else:
            os.environ["DATABASE_PATH"] = old_env_path
        for suffix in ("", "-wal", "-shm", "-journal"):
            try:
                os.remove(path + suffix)
            except FileNotFoundError:
                pass
