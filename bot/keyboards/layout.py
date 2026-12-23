"""One shared inline-keyboard layout helper.

Every panel uses two buttons per row.  When the total is odd, only the final
row has one button.  Content buttons come first and navigation controls last.
"""
from telegram import InlineKeyboardButton, InlineKeyboardMarkup


def chunk_buttons(buttons, per_row=2):
    """Chunk a flat button list into rows, normally two buttons each."""
    width = max(1, int(per_row or 2))
    items = list(buttons or [])
    return [items[index:index + width] for index in range(0, len(items), width)]


def flatten_rows(rows):
    """Flatten nested rows or a flat button list into one button list."""
    flat = []
    for item in rows or []:
        if isinstance(item, (list, tuple)):
            flat.extend(flatten_rows(item))
        elif item is not None:
            flat.append(item)
    return flat


def chunk_rows(rows, per_row=2):
    """Return rows each with ``per_row`` buttons (final row may be shorter)."""
    return chunk_buttons(flatten_rows(rows), per_row)


def make_keyboard(rows_or_buttons=(), navigation=(), per_row=2):
    """Build an InlineKeyboardMarkup with two buttons per row.

    ``rows_or_buttons`` are the content controls.  ``navigation`` controls are
    appended after them.  Flattening and re-chunking keeps button order and
    makes a single-button row possible only at the very end.
    """
    buttons = flatten_rows(rows_or_buttons) + flatten_rows(navigation)
    return InlineKeyboardMarkup(chunk_buttons(buttons, per_row))


def is_two_per_row(markup):
    """True when every row has 1-2 buttons and a short row is only last."""
    rows = getattr(markup, "inline_keyboard", markup) or []
    if not rows:
        return True
    for index, row in enumerate(rows):
        if not (1 <= len(row) <= 2):
            return False
        if len(row) == 1 and index != len(rows) - 1:
            return False
    return True


def pair_rows(rows):
    """Compatibility name used by older callers."""
    return chunk_rows(rows)


def buttons_row(*buttons):
    """Return a list of buttons for callers that build rows by hand."""
    return [button for button in buttons if button is not None]


__all__ = [
    "InlineKeyboardButton", "InlineKeyboardMarkup", "chunk_buttons",
    "flatten_rows", "chunk_rows", "pair_rows", "make_keyboard",
    "is_two_per_row", "buttons_row",
]
