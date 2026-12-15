from security.auth import create_user, set_user_state, is_admin, has_permission, appoint_admin, remove_admin


async def test_create_user():
    u = await create_user(10, username="a", display_name="A")
    assert u["telegram_id"] == 10
    assert u["state"] == "PENDING"


async def test_approval():
    await create_user(11)
    await set_user_state(11, "APPROVED", actor_id=1001)
    from security.auth import get_user_state
    assert await get_user_state(11) == "APPROVED"


async def test_delegated_admin_cannot_self_promote():
    ok, msg = await appoint_admin(2002, ["user_management"], actor_id=2002)
    assert ok is False


async def test_owner_appoint_and_remove():
    ok, msg = await appoint_admin(3003, ["user_management"], actor_id=1001)
    assert ok is True
    assert await has_permission(3003, "user_management") is True
    ok, msg = await remove_admin(3003, actor_id=1001)
    assert ok is True
    assert await has_permission(3003, "user_management") is False


async def test_delegated_cannot_modify_primary_owner():
    await appoint_admin(3004, ["system_operations"], actor_id=1001)
    ok, msg = await remove_admin(1001, actor_id=3004)
    assert ok is False
