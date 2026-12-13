"""Per-chat screen state for Telegram navigation.

Telegram keeps every inline keyboard alive until it is removed or the message
is replaced.  Without a small registry, tapping a keyboard on an older message
would edit that old message: the new screen would appear high up in the chat
and the current screen would stay visible.  The registry remembers which
message currently owns the user's navigation and whether that message is a
replaceable menu or a report that must be kept.

The state is deliberately in memory: it is navigation state, not scan data.
Discovery sessions and scan results are persisted separately and survive a
restart.
"""
_STATE = {}
_MAX = 500


def _key(query):
    user = getattr(query, "from_user", None)
    message = getattr(query, "message", None)
    user_id = getattr(user, "id", None)
    chat_id = getattr(message, "chat_id", None)
    if user_id is None:
        return None
    return (user_id, chat_id)


def message_id(value):
    message = getattr(value, "message", value)
    return getattr(message, "message_id", None)


def current(query):
    """The remembered screen for this Telegram user and chat."""
    key = _key(query)
    if key is None:
        return None
    return _STATE.get(key)


def remember(query, message=None, kind="screen"):
    """Remember the message that now owns navigation for this chat."""
    key = _key(query)
    if key is None:
        return
    target = message if message is not None else getattr(query, "message", None)
    msg_id = message_id(target)
    if msg_id is None:
        return
    if len(_STATE) >= _MAX and key not in _STATE:
        try:
            del _STATE[next(iter(_STATE))]
        except Exception:
            pass
    _STATE[key] = {"message_id": msg_id, "kind": kind}


def is_stale(query):
    """True when this callback came from a message that no longer owns the screen."""
    state = current(query)
    msg_id = message_id(query)
    if state is None or msg_id is None:
        return False
    return state.get("message_id") != msg_id


def is_report(query):
    state = current(query)
    return bool(state and state.get("kind") == "report")


def keeps_report(query):
    """True when the tapped message must not be overwritten by navigation."""
    state = current(query)
    msg_id = message_id(query)
    if state is None or msg_id is None:
        return False
    return state.get("message_id") == msg_id and state.get("kind") == "report"


def reset():
    """Clear navigation state (used by tests and process restarts)."""
    _STATE.clear()
