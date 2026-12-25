from bot.menu_v3.router import legacy_target


def test_old_menu_callbacks_map_to_new_screens():
    # Phase 4: old buttons in old chats must still open matching new screen.
    assert legacy_target("user:usermenu") == "v3:menu"
    assert legacy_target("admin:menu") == "v3:admin"
    assert legacy_target("user:account") == "v3:acct"
    assert legacy_target("user:reports") == "v3:acct:reports:1"
    assert legacy_target("user:notifications") == "v3:notif:all:1"
    assert legacy_target("user:help") == "v3:help"
    assert legacy_target("user:history") == "v3:acct:reports:1"
    assert legacy_target("user:invoices") == "v3:inv:all:1"
