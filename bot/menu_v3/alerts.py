"""Telegram alerts for events that need a direct message to the user."""
import logging

from database.db import get_db
from notifications import centre

logger = logging.getLogger(__name__)


async def _alert_enabled(tg_id):
    try:
        from bot.menu_v3.user import alerts_enabled
        return await alerts_enabled(tg_id)
    except Exception:
        return True


async def alert_user(tg_id, event, subject, detail, text, dedupe_key=None,
                     ref_type=None, ref_id=None, category=centre.SYSTEM):
    """Store the event in the centre and queue one Telegram alert."""
    if not tg_id:
        return False
    stored = False
    try:
        stored = await centre.add(
            tg_id, category, event, subject=subject, detail=detail,
            dedupe_key=dedupe_key, ref_type=ref_type, ref_id=ref_id,
        )
    except Exception as exc:
        logger.debug("alert store skipped: %s", exc)
    if not await _alert_enabled(tg_id):
        return stored
    try:
        from notifications.notification_queue import enqueue_notification
        await enqueue_notification(
            tg_id, "MENU_ALERT",
            {"text": text, "target": str(tg_id)},
            notification_id=dedupe_key,
        )
    except Exception as exc:
        logger.debug("alert delivery queue skipped: %s", exc)
    return stored


async def admin_ids():
    db = await get_db()
    rows = await db.fetchall("SELECT telegram_id FROM administrators WHERE active=1")
    ids = {row["telegram_id"] for row in rows if row.get("telegram_id")}
    try:
        from config.settings import Config
        if getattr(Config, "PRIMARY_OWNER_ID", 0):
            ids.add(Config.PRIMARY_OWNER_ID)
    except Exception:
        pass
    return sorted(ids)


async def alert_admins(event, subject, detail, text, dedupe_key=None,
                       ref_type=None, ref_id=None):
    """Store the event for every active administrator and queue an alert."""
    for admin_id in await admin_ids():
        try:
            await centre.add(
                admin_id, centre.USER_REQUESTS if ref_type == "request" else centre.SYSTEM,
                event, subject=subject, detail=detail,
                dedupe_key=(("%s:%s" % (dedupe_key, admin_id)) if dedupe_key else None),
                ref_type=ref_type, ref_id=ref_id,
            )
        except Exception:
            pass
        try:
            from notifications.notification_queue import enqueue_notification
            await enqueue_notification(
                admin_id, "MENU_ALERT",
                {"text": text, "target": str(admin_id)},
                notification_id=(("%s:%s" % (dedupe_key, admin_id)) if dedupe_key else None),
            )
        except Exception:
            pass
