import socket
from security.ssrf import is_private_ip, resolve_and_check
from security.rate_limiter import check_rate_limit, reset
from security.lockdown import activate_lockdown, release_lockdown, is_lockdown_active
from security.recovery import verify_recovery_code, perform_recovery, get_or_create_recovery_key


def test_ssrf_private():
    assert is_private_ip("127.0.0.1") is True
    assert is_private_ip("8.8.8.8") is False


def test_rate_limit():
    reset("k")
    assert check_rate_limit("k", 2) is True
    assert check_rate_limit("k", 2) is True
    assert check_rate_limit("k", 2) is False


async def test_lockdown_flow():
    ok, msg = await activate_lockdown(1001, reason="test")
    assert ok is True
    assert await is_lockdown_active() is True
    ok, msg = await release_lockdown(1001)
    assert ok is True
    assert await is_lockdown_active() is False


async def test_lockdown_non_owner_denied():
    ok, msg = await activate_lockdown(9999, reason="test")
    assert ok is False


def test_recovery_code_verify():
    import os
    os.environ["RECOVERY_CODE"] = "secret-code"
    # reload config? Config already loaded at import; set attribute
    from config.settings import Config
    Config.RECOVERY_CODE = "secret-code"
    assert verify_recovery_code("secret-code") is True
    assert verify_recovery_code("wrong") is False


async def test_recovery_invalid_code():
    from config.settings import Config
    Config.RECOVERY_CODE = "secret-code"
    from security.auth import ensure_backup_owner_record
    await ensure_backup_owner_record()
    ok, msg = await perform_recovery(2002, "wrong")
    assert ok is False


async def test_recovery_success():
    from config.settings import Config
    Config.RECOVERY_CODE = "secret-code"
    from security.auth import ensure_backup_owner_record
    await ensure_backup_owner_record()
    ok, msg = await perform_recovery(2002, "secret-code")
    assert ok is True
    from security.recovery import recovery_code_replacement_required
    assert await recovery_code_replacement_required() is True


async def test_recovery_key_separate():
    key = get_or_create_recovery_key()
    assert isinstance(key, (bytes, bytearray))
    assert len(key) > 0
