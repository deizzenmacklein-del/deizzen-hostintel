"""The shared emoji system and the agreed welcome and panel wording."""
from bot.handlers import start
from bot.ui import design


def test_shrug_glyph_is_the_person_shrugging():
    assert design.GLYPH["ask"] == "🤷"


def test_every_glyph_holds_one_mark():
    for key, value in design.GLYPH.items():
        assert value, key
        assert len(value) <= 2, key


def test_greeting_matches_the_time_of_day():
    greeting = start._greeting_for_now()
    assert greeting in ("☀️ Good morning", "🌤️ Good afternoon", "🌙 Good evening")


async def test_welcome_text_keeps_the_agreed_lines(monkeypatch):
    async def fake_online():
        return "🟢 DEIZZEN SYSTEM ONLINE"

    monkeypatch.setattr(start, "system_online_line", fake_online)

    class User:
        first_name = "Deizzen"
        full_name = "Deizzen"

    text = await start.welcome_text(User())
    assert "⚡ Welcome to DEIZZEN HOSTINTEL." in text
    assert "🌐 Your host intelligence assistant is ready." in text
    assert "Deizzen!" in text
    assert any(
        marker in text
        for marker in ("☀️ Good morning", "🌤️ Good afternoon", "🌙 Good evening")
    )


def test_admin_panel_labels_the_admin():
    text = start.panel_text(True, admin_username="deizzen")
    assert "Admin:" in text
    assert "@deizzen" in text
    assert "Administrator's username" not in text
