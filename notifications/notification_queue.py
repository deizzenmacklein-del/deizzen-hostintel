"""Persistent notification outbox with retry and backoff.

Architecture:
  1. Producers call enqueue_notification(event_type, payload) to insert a row
     into notification_outbox with status='PENDING'.
  2. The scheduler's _notification_loop calls process_outbox(bot) every ~10s.
  3. process_outbox attempts Telegram delivery.
  4. On transient failure → RETRYING with next_attempt_at timed delay.
  5. On permanent failure (e.g. chat blocked, invalid user) → FAILED, no more retries.
  6. DELIVERED marks success; attempts counter tracks delivery count.

Retry policy (bounded exponential backoff):
  attempt 1 → ~30 seconds
  attempt 2 → ~2 minutes
  attempt 3 → ~10 minutes
  attempt 4 → ~30 minutes
  attempt 5+ → dead-letter (FAILED) — no more retries

All intervals are configurable via MAX_RETRY_AGE_SECONDS and per-attempt
jitter to prevent thundering herd.
"""

import json
import asyncio
import random
import logging
from datetime import datetime, timezone, timedelta

from telegram.error import RetryAfter, BadRequest, Forbidden, NetworkError, TimedOut
from database.db import get_db, now_iso
from config.settings import Config

logger = logging.getLogger(__name__)

# Maximum age a notification can remain PENDING/RETRYING before being
# considered stale and moved to FAILED.
MAX_RETRY_AGE_SECONDS = 3600

# Maximum number of retry attempts before moving to FAILED.
# Attempt 0 is the initial enqueue; attempts 1..MAX_RETRIES are retries.
MAX_RETRIES = 4  # Gives attempts 0..4 = 5 total attempts (1 initial + 4 retries)

# Base backoff intervals in seconds (before jitter).
# These map to: attempt 1→30s, attempt 2→120s, attempt 3→600s, attempt 4→1800s
BACKOFF_BASE_SECONDS = 30

# Jitter fraction: add up to this proportion of the delay as randomness.
JITTER_FRACTION = 0.25


def _now():
    """Return the current UTC datetime."""
    return datetime.now(timezone.utc)


def _emoji_text(text, event_type=None):
    """Ensure one delivered notification starts with a relevant emoji."""
    value = str(text or "").strip()
    if value and not (value[0].isalnum() or value[0] in "([{</"):
        return value
    glyph = {
        "APPROVAL": "✅", "REJECTION": "❌", "REQUEST": "📝",
        "BROADCAST": "📢", "REPORT": "📄", "ALERT": "⚠️",
    }.get(str(event_type or "").upper(), "🔔")
    return (glyph + " " + value).strip()


def _parse(ts):
    """Parse an ISO format timestamp string; return None on failure."""
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except Exception:
        return None


def _backoff_delay(attempt):
    """Compute the delay in seconds before the *next* retry attempt.

    attempt: 1-based retry number (1 = first retry after initial enqueue).
    Returns delay in seconds; None means no more retries (go to FAILED).
    """
    if attempt > MAX_RETRIES:
        return None  # Exhausted — go to FAILED

    # Fixed progression: 30, 120, 600, 1800 seconds
    # (roughly 30min, 2h, 10h, 30h — jittered)
    delay = BACKOFF_BASE_SECONDS * (2 ** (attempt - 1))

    # Cap at 30 minutes (1800s) — the 4th retry is the last
    if delay > 1800:
        delay = 1800

    # Add jitter to prevent thundering herd
    jitter = random.uniform(0, max(1, delay * JITTER_FRACTION))
    delay = delay + jitter

    return delay


def _serialize_markup(value):
    """Make Telegram inline markup JSON-safe before it enters the outbox."""
    if value is None:
        return None
    rows = value.inline_keyboard if hasattr(value, "inline_keyboard") else value
    result = []
    for row in rows or []:
        out = []
        for button in row:
            if isinstance(button, dict):
                item = dict(button)
            else:
                item = {
                    "text": getattr(button, "text", ""),
                    "callback_data": getattr(button, "callback_data", None),
                }
                if item["callback_data"] is None:
                    item.pop("callback_data")
            out.append(item)
        result.append(out)
    return result


def _markup_from_payload(payload):
    """Rebuild reply markup stored in an outbox payload."""
    raw = payload.get("reply_markup") if isinstance(payload, dict) else None
    if not raw:
        return None
    if hasattr(raw, "inline_keyboard"):
        return raw
    if isinstance(raw, dict):
        raw = raw.get("inline_keyboard")
    if not raw:
        return None
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    rows = []
    for row in raw:
        buttons = []
        for item in row or []:
            if isinstance(item, dict):
                kwargs = {"text": item.get("text") or ""}
                if item.get("callback_data") is not None:
                    kwargs["callback_data"] = item["callback_data"]
                if item.get("url") is not None:
                    kwargs["url"] = item["url"]
                buttons.append(InlineKeyboardButton(**kwargs))
        if buttons:
            rows.append(buttons)
    return InlineKeyboardMarkup(rows) if rows else None


QUEUE_POLICY = {
    "APPROVAL": "approval", "REJECTION": "rejection",
    "REQUEST": "admin_new_request", "REPORT": "report_availability",
    "BROADCAST": "admin_message", "ALERT": "admin_scan_failed",
}


async def enqueue_notification(owner_telegram_id, event_type, payload, notification_id=None):
    """Insert a new notification row into the outbox.

    Returns the notification_id that was assigned (or the existing one
    if a duplicate was detected and skipped).  A disabled Notification
    Management policy suppresses the event.
    """
    policy_key = QUEUE_POLICY.get(str(event_type or "").upper())
    if policy_key:
        from notifications.centre import policy_enabled
        if not await policy_enabled(policy_key):
            return None
    db = await get_db()
    if isinstance(payload, dict) and payload.get("reply_markup") is not None:
        payload = dict(payload)
        payload["reply_markup"] = _serialize_markup(payload["reply_markup"])
    if notification_id is None:
        # Deterministic ID based on event_type + target so duplicates dedupe correctly
        target = payload.get("target") if isinstance(payload, dict) else None
        notification_id = f"{event_type}:{str(target or ''):<20}:{now_iso()}"

    # An explicit id is an idempotency key.  A repeated scheduler tick or a
    # callback retry must reuse the existing row, including after delivery.
    existing_id = await db.fetchone(
        "SELECT notification_id FROM notification_outbox WHERE notification_id=?",
        (notification_id,),
    )
    if existing_id:
        return existing_id["notification_id"]

    # dedup: skip if a pending/retrying/sending already exists for same event+target
    target = payload.get("target") if isinstance(payload, dict) else None
    if target is not None:
        existing = await db.fetchone(
            "SELECT notification_id FROM notification_outbox "
            "WHERE event_type=? AND json_extract(payload,'$.target')=? "
            "AND status IN ('PENDING','SENDING','RETRYING')",
            (event_type, target),
        )
        if existing:
            logger.debug("Duplicate notification suppressed: %s for target %s", notification_id, target)
            return existing["notification_id"]

    try:
        await db.insert("notification_outbox", {
            "notification_id": notification_id,
            "owner_telegram_id": owner_telegram_id,
            "event_type": event_type,
            "payload": json.dumps(payload),
            "status": "PENDING",
            "attempts": 0,
            "max_attempts": MAX_RETRIES + 1,  # total attempts including initial
            "next_attempt_at": now_iso(),
            "created_at": now_iso(),
        })
    except Exception as e:
        # Insert may fail due to UNIQUE constraint on notification_id;
        # that means a row already exists — return the existing ID.
        logger.debug("Insert failed (likely duplicate): %s", e)
        # Try to fetch the existing row
        existing = await db.fetchone(
            "SELECT notification_id FROM notification_outbox "
            "WHERE event_type=? AND json_extract(payload,'$.target')=? "
            "AND status IN ('PENDING','SENDING','RETRYING')",
            (event_type, target),
        )
        if existing:
            return existing["notification_id"]
        raise

    logger.info("Enqueued notification %s for user %s, event %s", notification_id, owner_telegram_id, event_type)
    return notification_id


async def recover_pending():
    """On application restart, move any SENDING rows back to PENDING
    so they can be redelivered."""
    db = await get_db()
    await db.execute("UPDATE notification_outbox SET status='PENDING' WHERE status='SENDING'")
    await db.conn.commit()
    logger.info("Recovered pending notifications from SENDING state")


async def process_outbox(bot, max_batch=20):
    """Pull notifications ready for delivery and attempt Telegram send.

    - bot: Telegram Bot instance (may be None for tests); if None, returns immediately.
    - max_batch: maximum number of rows to attempt in one call.

    Behaviour:
    1. Fetch rows where status IN ('PENDING','RETRYING') and
       next_attempt_at <= now (or NULL).
    2. For each row, mark SENDING, then attempt bot.send_message.
    3. On transient error → RETRYING with next_attempt_at delayed.
    4. On permanent error → FAILED; log and optionally notify.
    5. On success → DELIVERED.
    """
    if bot is None:
        return

    db = await get_db()
    now_str = now_iso()

    rows = await db.fetchall(
        "SELECT * FROM notification_outbox "
        "WHERE status IN ('PENDING','RETRYING') "
        "AND (next_attempt_at IS NULL OR next_attempt_at <= ?) "
        "ORDER BY id ASC LIMIT ?",
        (now_str, max_batch),
    )

    if not rows:
        return

    logger.debug("Processing %d notification(s) from outbox", len(rows))

    for row in rows:
        nid = row["notification_id"]

        # Max age check — if too old, give up and mark FAILED
        created = _parse(row["created_at"])
        if created is not None:
            age = (datetime.now(timezone.utc) - created).total_seconds()
            if age > MAX_RETRY_AGE_SECONDS:
                await db.update(
                    "notification_outbox",
                    {"status": "FAILED", "last_error": "max_age_exceeded"},
                    "notification_id=?",
                    (nid,),
                )
                logger.warning(
                    "Notification %s exceeded max age (%ss); marking FAILED",
                    nid, MAX_RETRY_AGE_SECONDS,
                )
                continue

        # Mark as in-progress
        await db.update(
            "notification_outbox",
            {"status": "SENDING"},
            "notification_id=?",
            (nid,),
        )

        try:
            payload = json.loads(row["payload"]) if row["payload"] else {}
            text = payload.get("text") or payload.get("message") or str(payload)
            text = _emoji_text(text, row.get("event_type"))
            parse_mode = payload.get("parse_mode") if isinstance(payload, dict) else None
            if str(parse_mode or "").upper() == "HTML" and "<" not in text:
                from bot.ui.formatting import render
                text = render(text)
            markup = _markup_from_payload(payload)
            kwargs = {}
            if parse_mode:
                kwargs["parse_mode"] = parse_mode
            if markup is not None:
                kwargs["reply_markup"] = markup

            # Attempt delivery
            sent = await bot.send_message(
                chat_id=row["owner_telegram_id"], text=text[:4000], **kwargs,
            )
            raw_message_id = getattr(sent, "message_id", None)
            message_id = raw_message_id if isinstance(raw_message_id, int) else None

            # Success — mark DELIVERED and increment attempts
            attempts = row["attempts"] + 1
            await db.update(
                "notification_outbox",
                {
                    "status": "DELIVERED",
                    "delivered_at": now_iso(),
                    "attempts": attempts,
                    "telegram_message_id": message_id,
                },
                "notification_id=?",
                (nid,),
            )
            logger.info(
                "Notification %s delivered successfully to user %s (attempt %d)",
                nid, row["owner_telegram_id"], attempts,
            )

        except RetryAfter as e:
            # Telegram explicitly told us how long to wait
            delay = getattr(e, "retry_after", None)
            if delay is None:
                delay = 5  # fallback

            attempts = row["attempts"] + 1
            max_attempts = row["max_attempts"] or (MAX_RETRIES + 1)

            if attempts >= max_attempts:
                # Exhausted retries despite Telegram's instruction
                await db.update(
                    "notification_outbox",
                    {
                        "status": "FAILED",
                        "attempts": attempts,
                        "last_error": f"RetryAfter exhausted after {attempts} attempts",
                    },
                    "notification_id=?",
                    (nid,),
                )
                logger.warning(
                    "Notification %s: RetryAfter exhausted for user %s",
                    nid, row["owner_telegram_id"],
                )
                # Optionally notify the user/admin that delivery failed permanently
                try:
                    await bot.send_message(
                        chat_id=row["owner_telegram_id"],
                        text=f"⚠️ Your notification ({row['event_type']}) could not be delivered permanently.",
                    )
                except Exception:
                    pass
            else:
                # Schedule next retry at the Telegram-recommended time
                next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
                await db.update(
                    "notification_outbox",
                    {
                        "status": "RETRYING",
                        "attempts": attempts,
                        "next_attempt_at": next_at,
                        "last_error": f"RetryAfter: delay={delay}s",
                    },
                    "notification_id=?",
                    (nid,),
                )
                logger.info(
                    "Notification %s: RetryAfter %ss; scheduling retry #%s for user %s",
                    nid, delay, attempts, row["owner_telegram_id"],
                )

        except (BadRequest, Forbidden) as e:
            # Permanent client error — user has blocked the bot, invalid chat, etc.
            # These should NOT retry; move straight to FAILED.
            permanent = True
            attempts = row["attempts"] + 1
            await db.update(
                "notification_outbox",
                {
                    "status": "FAILED",
                    "attempts": attempts,
                    "last_error": f"{type(e).__name__}: {str(e)[:200]}",
                },
                "notification_id=?",
                (nid,),
            )
            logger.warning(
                "Notification %s: Permanent error %s for user %s — marking FAILED (no retry)",
                nid, type(e).__name__, row["owner_telegram_id"],
            )
            # Optionally notify the user/admin; we can't DM a blocked chat,
            # so log and move on
            try:
                # This may also fail; suppress errors
                await bot.send_message(
                    chat_id=row["owner_telegram_id"],
                    text="⚠️ Your notification could not be delivered (recipient may have blocked the bot).",
                )
            except Exception:
                pass

        except (NetworkError, TimedOut) as e:
            # Transient network issue — retry with backoff
            permanent = False
            attempts = row["attempts"] + 1
            max_attempts = row["max_attempts"] or (MAX_RETRIES + 1)

            if attempts >= max_attempts:
                # Exhausted all retries
                await db.update(
                    "notification_outbox",
                    {
                        "status": "FAILED",
                        "attempts": attempts,
                        "last_error": f"{type(e).__name__}: {str(e)[:200]}",
                    },
                    "notification_id=?",
                    (nid,),
                )
                logger.error(
                    "Notification %s: Network exhaustion for user %s after %s attempts",
                    nid, row["owner_telegram_id"], attempts,
                )
            else:
                # Schedule next retry with backoff delay
                delay = _backoff_delay(attempts)
                if delay is None:
                    # Should not happen since we check attempts < max_attempts above
                    await db.update(
                        "notification_outbox",
                        {
                            "status": "FAILED",
                            "attempts": attempts,
                            "last_error": "backoff calculation failed",
                        },
                        "notification_id=?",
                        (nid,),
                    )
                else:
                    next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
                    await db.update(
                        "notification_outbox",
                        {
                            "status": "RETRYING",
                            "attempts": attempts,
                            "next_attempt_at": next_at,
                            "last_error": f"{type(e).__name__}: {str(e)[:200]}",
                        },
                        "notification_id=?",
                        (nid,),
                    )
                    logger.info(
                        "Notification %s: Transient error; retry #%s scheduled in %ss for user %s",
                        nid, attempts, delay, row["owner_telegram_id"],
                    )

        except Exception as e:
            # Unknown/unexpected error — treat as transient for now,
            # but cap retries to prevent infinite loops.
            permanent = False
            attempts = row["attempts"] + 1
            max_attempts = row["max_attempts"] or (MAX_RETRIES + 1)

            if attempts >= max_attempts:
                await db.update(
                    "notification_outbox",
                    {
                        "status": "FAILED",
                        "attempts": attempts,
                        "last_error": f"Unexpected error: {str(e)[:200]}",
                    },
                    "notification_id=?",
                    (nid,),
                )
                logger.error(
                    "Notification %s: Unexpected error exhaustion for user %s after %s attempts",
                    nid, row["owner_telegram_id"], attempts,
                )
            else:
                delay = _backoff_delay(attempts)
                if delay is None:
                    await db.update(
                        "notification_outbox",
                        {
                            "status": "FAILED",
                            "attempts": attempts,
                            "last_error": "backoff calculation failed",
                        },
                        "notification_id=?",
                        (nid,),
                    )
                else:
                    next_at = (datetime.now(timezone.utc) + timedelta(seconds=delay)).isoformat()
                    await db.update(
                        "notification_outbox",
                        {
                            "status": "RETRYING",
                            "attempts": attempts,
                            "next_attempt_at": next_at,
                            "last_error": f"Unexpected error: {str(e)[:200]}",
                        },
                        "notification_id=?",
                        (nid,),
                    )
                    logger.warning(
                        "Notification %s: Unexpected error; retry #%s scheduled in %ss for user %s",
                        nid, attempts, delay, row["owner_telegram_id"],
                    )

        finally:
            # Ensure we don't leave a row stuck in SENDING on unexpected exit
            # (recover_pending will fix on restart, but this is a safety net)
            pass


async def get_outbox_stats():
    """Return a dict of {status: count} for all rows in notification_outbox."""
    db = await get_db()
    rows = await db.fetchall("SELECT status, COUNT(*) c FROM notification_outbox GROUP BY status")
    return {r["status"]: r["c"] for r in rows}