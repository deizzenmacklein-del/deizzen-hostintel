"""Image Scanner workflow: extract multiple targets, reuse the session and hand off."""
import pytest

from bot.handlers import image_ops
from bot.services import cancel_service
from database.db import get_db, now_iso
from image_scanner import store
from image_scanner.targets import discovery_roots, extract_targets


class FakeUser:
    def __init__(self, uid=1001):
        self.id = uid
        self.username = "owner"


class FakeMessage:
    def __init__(self, uid=1001):
        self.message_id = 1
        self.chat_id = uid
        self.edits = []
        self.replies = []
        self.documents = []

    async def reply_text(self, text, reply_markup=None, **kwargs):
        self.replies.append((text, reply_markup))
        return self

    async def edit_text(self, text, reply_markup=None, **kwargs):
        self.edits.append((text, reply_markup))
        return self

    async def reply_document(self, document=None, filename=None, **kwargs):
        self.documents.append((filename, document))
        return self


class FakeQuery:
    def __init__(self, uid=1001):
        self.from_user = FakeUser(uid)
        self.message = FakeMessage(uid)

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text=None, reply_markup=None, **kwargs):
        self.message.edits.append((text, reply_markup))
        return self.message

    async def edit_message_reply_markup(self, **kwargs):
        return self.message


class FakeContext:
    def __init__(self):
        self.user_data = {}


def _visible(text):
    from bot.ui import design
    from bot.ui.formatting import plain
    return design.unstyle(plain(text))


@pytest.fixture(autouse=True)
def owner(monkeypatch):
    from config.settings import Config
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)


@pytest.mark.asyncio
async def test_image_scan_preserves_multiple_targets_and_hands_off_without_duplicates(monkeypatch):
    lines = [
        "https://login.skytrix.co.ke/login?next=app",
        "api.other.net 8.8.8.8",
    ]
    targets = extract_targets([
        {"text": line, "confidence": 0.96, "region": "top"} for line in lines
    ])
    # Keep the test focused on the hand-off; select every extracted target.
    for target in targets:
        target["selected"] = True
    assert {t["normalized"] for t in targets} == {
        "login.skytrix.co.ke", "api.other.net", "8.8.8.8",
    }
    assert set(discovery_roots(targets)) == {"skytrix.co.ke", "other.net"}

    scan_id = await store.create_scan(1001, "multi.png", "image/png", 123)
    await store.save_targets(scan_id, targets, {"targets": 3, "roots": 2, "ips": 1})
    await store.update_scan(scan_id, status="COMPLETED")
    original_targets = (await store.load_scan(scan_id, 1001))["targets"]
    assert len(original_targets) == 3

    host_calls = []
    discovery_calls = []

    async def fake_host_scan(update, context, target, mode, cats, job_id=None, **kwargs):
        host_calls.append((target, job_id))
        db = await get_db()
        await db.insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 1001,
            "scan_type": "HOST_SCAN", "target": target, "status": "COMPLETED",
            "created_at": now_iso(), "finished_at": now_iso(),
        })
        return {"status": "SUCCESS", "job_id": job_id}

    async def fake_discovery(update, context, target, job_id=None):
        discovery_calls.append((target, job_id))
        db = await get_db()
        await db.insert("scan_jobs", {
            "job_id": job_id, "user_telegram_id": 1001,
            "scan_type": "DISCOVERY", "target": target, "status": "COMPLETED",
            "created_at": now_iso(), "finished_at": now_iso(),
        })
        return {"status": "COMPLETED", "job_id": job_id}

    from bot.handlers import discover_ops, scan_run
    monkeypatch.setattr(scan_run, "run_single_scan", fake_host_scan)
    monkeypatch.setattr(discover_ops, "run_discovery", fake_discovery)

    q = FakeQuery()
    await image_ops.handle_image_callback(
        q, FakeContext(), 1001, "image:scanselected:%s" % scan_id,
    )
    assert [item[0] for item in host_calls] == [
        "login.skytrix.co.ke", "api.other.net", "8.8.8.8",
    ]
    assert len({job_id for _target, job_id in host_calls}) == 3
    scan = await store.load_scan(scan_id, 1001)
    assert scan["status"] == "COMPLETED"
    assert [t["normalized"] for t in scan["targets"]] == [
        "login.skytrix.co.ke", "api.other.net", "8.8.8.8",
    ]
    assert len(scan["links"]) == 3
    assert all(link["kind"] == "HOST_SCAN" for link in scan["links"])
    assert all(link["status"] == "COMPLETED" for link in scan["links"])

    q2 = FakeQuery()
    await image_ops.handle_image_callback(
        q2, FakeContext(), 1001, "image:discover:%s" % scan_id,
    )
    assert {item[0] for item in discovery_calls} == {"skytrix.co.ke", "other.net"}
    assert len(discovery_calls) == 2
    scan = await store.load_scan(scan_id, 1001)
    discovery_links = [link for link in scan["links"] if link["kind"] == "DISCOVERY"]
    assert len(discovery_links) == 2
    assert all(link["image_scan_id"] == scan_id for link in scan["links"])
    # The original extracted targets and their selection are still intact.
    assert len(scan["targets"]) == 3
    assert all(t["selected"] for t in scan["targets"])

    # The latest view reuses the stored session and does not start a new scan.
    q3 = FakeQuery()
    await image_ops.handle_image_callback(q3, FakeContext(), 1001, "image:latest")
    output = _visible("\n".join(item[0] for item in q3.message.edits))
    assert "login.skytrix.co.ke" in output
    assert "api.other.net" in output
    assert len(scan["links"]) == 5
    assert len(host_calls) == 3 and len(discovery_calls) == 2
