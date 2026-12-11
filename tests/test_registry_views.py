"""Registry views: the host list buttons and the host history page."""
from bot.handlers import registry_views
from registry.registry import add_or_update_host


class FakeMessage:
    def __init__(self, store):
        self.store = store

    async def reply_text(self, text, reply_markup=None, parse_mode=None,
                         disable_web_page_preview=None):
        self.store.append((text, reply_markup))


class FakeQuery:
    def __init__(self):
        self.sent = []
        self.message = FakeMessage(self.sent)

    async def answer(self):
        return True


async def test_host_page_shows_record_and_history():
    number, _ = await add_or_update_host(
        "view.example.com", {"http_status": 200, "server_tech": "nginx"}
    )
    q = FakeQuery()
    await registry_views.registry_host_page(q, number)
    text = q.sent[0][0]
    assert "view.example.com" in text
    assert "CREATED" in text
    assert "nginx" in text


async def test_host_page_reports_unknown_number():
    q = FakeQuery()
    await registry_views.registry_host_page(q, 999999)
    assert "999999" in q.sent[0][0]


async def test_list_page_has_one_button_per_host():
    await add_or_update_host("list.example.com", {"http_status": 200})
    q = FakeQuery()
    await registry_views.registry_list_page(q, 1)
    text, keyboard = q.sent[0]
    # The page heading uses the display face, so check the note and the buttons.
    assert "hosts." in text
    buttons = [button for row in keyboard.inline_keyboard for button in row]
    assert any(b.callback_data.startswith("admin:registry:host:") for b in buttons)
    assert any(b.callback_data == "admin:registry" for b in buttons) is False
