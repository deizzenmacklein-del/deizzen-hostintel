"""Shared Telegram HTML typography for DEIZZEN HOSTINTEL.

``bot.ui.design`` composes messages with a small line grammar.  This module
converts that grammar, and the plain-text reports produced by the scanner
modules, into a four-level Telegram hierarchy:

    LEVEL 1  signature / display headings  -> display face or bold
    LEVEL 2  information categories        -> bold with a marker
    LEVEL 3  field labels                  -> bold
    LEVEL 4  field values                  -> monospace when technical
    LEVEL 5  supporting notes              -> italic

All dynamic text is HTML-escaped.  Decorative typography is applied only to
headings, never to hostnames, IP addresses, URLs or other copyable values.
"""
import html
import re

from bot.ui import design

MAX_MESSAGE = 3900
PAGE_BUDGET = 3200

RULE_CHARS = set("━─-=_▬▬ ")
HEADING_NOISE = set(
    "🔍🛰️🌐🧭📊📡🌍🖥️🔐🔏🛡️☁️⚡🧠📟📍🏢🔌📜🧾⏳🤝🔎❔🕒🧪🟢🔴🟡⚪⚖️📄📝🗂️👤❓📈🗄️"
    "👑💾⚙️🦊🎛️📦🚀🔗👉👇🎯🆔🛑🔄✅⛔🖼️🔤"
)

LABEL_RE = re.compile(
    r"^(?P<lead>[^\w]*)\s*(?P<label>[A-Z][A-Za-z0-9 /&._+\-#()]{2,40}):\s*(?P<value>.*)$"
)
PART_RE = re.compile(r"^(?:-{2,}\s*)?PART\s+(\d+)\s*[:\-]\s*(.+?)(?:\s*-{2,})?$", re.I)
PAIR_SPLIT_RE = re.compile(r"\s{2,}(?=[A-Z][A-Za-z0-9 /&._+\-#()]{2,40}:\s)")
TAG_RE = re.compile(r"<[^>]+>")
EVIDENCE_RE = re.compile(r"\[(" + "|".join(design.CONFIDENCE_WORDS) + r")\]")


def esc(value):
    if value is None:
        return ""
    return html.escape(str(value), quote=False)


def bold(value):
    return f"<b>{esc(value)}</b>"


def code(value):
    return f"<code>{esc(value)}</code>"


def pre(value):
    return f"<pre>{esc(value)}</pre>"


def label_value(label, value, lead=""):
    """A bold label with a compact monospace value on the same line."""
    label = str(label).strip().rstrip(":")
    text = "" if value is None else str(value).strip()
    if text.lower() in ("", "none", "null", "n/a"):
        text = design.UNKNOWN
    head = f"{lead.strip()} " if lead and lead.strip() else ""
    if len(text) <= 160 and "\n" not in text:
        return f"{head}<b>{esc(label)}:</b> {code(text)}"
    return f"{head}<b>{esc(label)}:</b> {esc(text)}"


def _pairs(value):
    """Split ``200  HTTPS: 200`` style groups into label/value pairs."""
    parts = PAIR_SPLIT_RE.split(value or "")
    if len(parts) <= 1:
        return None
    out = []
    for part in parts:
        match = LABEL_RE.match(part.strip())
        if match and match.group("value"):
            out.append((match.group("label").strip(), match.group("value").strip()))
        elif out and part.strip():
            label, first = out[-1]
            out[-1] = (label, f"{first}, {part.strip()}")
    return out or None


def _render_value(value):
    pairs = _pairs(value)
    if pairs:
        return " · ".join(f"<b>{esc(l)}:</b> {code(v)}" for l, v in pairs)
    return code(value)


def _is_heading(line):
    stripped = line.strip()
    if not stripped or len(stripped) > 64 or ":" in stripped:
        return False
    letters = [c for c in stripped if c.isalpha()]
    if len(letters) < 3:
        return False
    return all(not c.islower() for c in letters)


def _clean_heading(line):
    """``=== TITLE ===`` / ``--- PART 1: X ---`` become readable headings."""
    stripped = line.strip()
    part = PART_RE.match(stripped)
    if part:
        title = part.group(2).strip().title()
        return f"{design.display('PART ' + part.group(1))} · {esc(title)}"
    if stripped.startswith("===") and stripped.endswith("==="):
        title = stripped.strip("= ").strip()
        if title:
            return bold(title)
    return None


def _evidence_tags(text):
    return EVIDENCE_RE.sub(lambda m: f"<b>[{m.group(1)}]</b>", text)


def render_line(line):
    """Render one plain-text line into HTML with hierarchy."""
    if not line.strip():
        return ""
    stripped = line.strip()

    cleaned = _clean_heading(stripped)
    if cleaned:
        return cleaned

    if set(stripped) <= RULE_CHARS and len(stripped) >= 5:
        return esc(stripped)

    # Display headings already carry their weight; do not stack <b> on them.
    if design.is_display(stripped):
        return esc(stripped)

    if stripped.startswith(design.NOTE_PREFIX):
        body = stripped[len(design.NOTE_PREFIX):].strip()
        return f"<i>{_evidence_tags(esc(body))}</i>"

    if stripped.startswith("- ") or stripped.startswith("• "):
        body = stripped[2:].strip()
        body = _evidence_tags(esc(body))
        return f"  • {body}"

    from bot.ui import emoji as registry
    marks = (
        registry.get("messages.warning", "⚠️"),
        registry.get("security.denied", "⛔"),
        registry.get("ui.glyph_octagonal_sign_ba30bc", "🛑"),
    )
    if any(mark and stripped.startswith(mark) for mark in marks):
        return f"<b>{_evidence_tags(esc(stripped))}</b>"

    if _is_heading(stripped):
        return f"<b>{esc(stripped)}</b>"

    match = LABEL_RE.match(stripped)
    if match:
        lead = match.group("lead")
        label = match.group("label").strip()
        value = match.group("value").strip()
        if value:
            return label_value(label, value, lead=lead)
        return f"{lead}<b>{esc(label)}</b>"
    return esc(stripped)


def render(text, title=None):
    """Turn a plain report into Telegram HTML."""
    lines = []
    if title:
        lines.extend(design.signature(title))
        lines.append("")
    for raw in (text or "").split("\n"):
        lines.append(render_line(raw))
    out = "\n".join(lines).strip()
    return out or "<i>No data.</i>"


def _split_pages(text, budget):
    """Split on line boundaries; a label never leaves its value."""
    pages, buffer, size = [], [], 0
    for line in (text or "").split("\n"):
        add = len(line) + 1
        if buffer and size + add > budget:
            pages.append("\n".join(buffer))
            buffer, size = [], 0
        buffer.append(line)
        size += add
    if buffer:
        pages.append("\n".join(buffer))
    return pages or [""]


def render_pages(text, page_size=PAGE_BUDGET, title=None):
    """Render a report as HTML pages that fit one Telegram message each.

    Pages split only between lines, so a field label never leaves its value,
    and HTML is never cut in the middle of a tag.
    """
    chunks = _split_pages(text, page_size)
    bodies = []
    index = 0
    while index < len(chunks):
        chunk = chunks[index]
        head = title if index == 0 else None
        body = render(chunk, title=head)
        # Reserve room for the part marker added below.
        if len(body) > MAX_MESSAGE - 48 and "\n" in chunk:
            lines = chunk.split("\n")
            middle = max(1, len(lines) // 2)
            chunks[index:index + 1] = [
                "\n".join(lines[:middle]),
                "\n".join(lines[middle:]),
            ]
            continue
        if len(body) > MAX_MESSAGE - 48:
            body = render(chunk[: max(200, page_size // 4)], title=head)
        bodies.append(body)
        index += 1
    total = len(bodies)
    out = []
    for index, body in enumerate(bodies, start=1):
        if total > 1:
            marker = design.page_marker(index, total)
            head = f"<i>{esc(design.unstyle(marker.lstrip(design.NOTE_PREFIX)))}</i>\n\n"
            body = head + body
        out.append(body)
    return out


def plain(markup):
    """Strip HTML tags and entities, for files and plain-text output."""
    return html.unescape(TAG_RE.sub("", markup or ""))


def clean(value, limit=200):
    text = " ".join(str(value or "").split())
    return text[:limit]
