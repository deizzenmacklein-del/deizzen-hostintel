"""The shared emoji system and the agreed welcome and panel wording."""
from pathlib import Path

from bot.handlers import start
from bot.ui import design


def test_scanner_prompts_do_not_use_a_questioning_glyph():
    root = Path(__file__).resolve().parents[1]
    for relative in ("bot/handlers/callbacks.py", "bot/handlers/text_router.py"):
        text = (root / relative).read_text(encoding="utf-8")
        assert "🤷" not in text, relative
        assert "What would you like to scan" not in text, relative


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
    assert "Great to have you on DEIZZEN HOSTINTEL." in text
    assert "Here’s what I can do:" in text
    assert "🖼️ Read hosts and domains from images" in text
    assert "Deizzen!" in text
    assert any(
        marker in text
        for marker in ("☀️ Good morning", "🌤️ Good afternoon", "🌙 Good evening")
    )
    assert "🟢 System online" in text
    assert "👑 Built by Deizzen · Team Deizzen" in text
    assert "@deizzen" in text
    assert "https://t.me/deizzen" in text


def test_admin_panel_labels_the_admin():
    text = start.panel_text(True, admin_username="deizzen")
    assert "Admin:" in text
    assert "@deizzen" in text
    assert "Administrator's username" not in text


def test_no_page_shows_the_old_placeholder():
    for title in (
        "Reports and Analytics", "Invalid Cancel Request", "Report Not Available",
        "Insufficient Permissions", "Select scan categories", "Command Format",
    ):
        for mark in (None, "", "◆"):
            line = design.category(mark, title)
            assert "◆" not in line, title
            assert line.split(" ")[0], title


def test_known_titles_carry_their_own_mark():
    assert design.category(None, "Reports and Analytics").startswith("📈")
    assert design.category("◆", "Report Not Available").startswith("📄")
    assert design.category(None, "Insufficient Permissions").startswith("⛔")
    assert design.category(None, "Invalid Cancel Request").startswith("⚠️")
    assert design.category(None, "Select scan categories").startswith("🎛️")
