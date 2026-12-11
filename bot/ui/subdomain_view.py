"""Subdomain Discovery section for reports and messages.

The section shows only names that were actually checked, each with its status,
so a candidate is never read as a confirmed host.
"""
from bot.ui import design

HOST_GLYPHS = (
    ("www.", "\U0001f30d"),
    ("login.", "\U0001f510"),
    ("captive.", "\U0001f510"),
    ("admin.", "\U0001f510"),
    ("portal.", "\U0001f510"),
    ("proxybackup.", "\U0001f3e2"),
    ("proxy.", "\U0001f3e2"),
    ("backup.", "\U0001f3e2"),
    ("origin.", "\U0001f3e2"),
)

DEFAULT_HOST_GLYPH = "\U0001f5a5\ufe0f"

STATUS_GLYPHS = {
    "LIVE": "\U0001f7e2",
    "UNVERIFIED": "\U0001f7e1",
    "UNRESOLVED": "\u26aa",
    "UNAVAILABLE": "\U0001f534",
}


def host_glyph(host):
    """A contextual mark for one hostname, chosen by its first label."""
    name = str(host or "").lower()
    for prefix, glyph in HOST_GLYPHS:
        if name.startswith(prefix):
            return glyph
    return DEFAULT_HOST_GLYPH


def _rows(result):
    """Normalise a discovery result into ``[(host, status)]``."""
    if result is None:
        return []
    if isinstance(result, dict) and result.get("candidates"):
        return [(c.get("host"), c.get("status") or "UNVERIFIED") for c in result["candidates"]]
    hosts = []
    if isinstance(result, dict):
        hosts = result.get("all") or []
    elif isinstance(result, (list, tuple, set)):
        hosts = result
    return [(str(h), "UNVERIFIED") for h in hosts]


def subdomain_section(result, limit=6, title="Subdomain Discovery"):
    """Return the report lines for the Subdomain Discovery section.

    Names are shown in status order (live first).  The count line appears only
    when real results exist.
    """
    rows = [(h, s) for h, s in _rows(result) if h]
    if not rows:
        return []
    rows = [(h, s) for h, s in rows if h]
    seen = set()
    ordered = []
    for host, status in rows:
        key = host.lower()
        if key in seen:
            continue
        seen.add(key)
        ordered.append((host, str(status).upper()))
    order = {"LIVE": 0, "UNVERIFIED": 1, "UNRESOLVED": 2, "UNAVAILABLE": 3}
    ordered.sort(key=lambda row: (order.get(row[1], 4), row[0]))

    lines = [design.category("\U0001f310", title)]
    for host, status in ordered[:limit]:
        lines.append("- %s %s \u2014 %s" % (host_glyph(host), host, status if status in STATUS_GLYPHS else "UNVERIFIED"))
    live = sum(1 for _h, s in ordered if s == "LIVE")
    hidden = len(ordered) - min(len(ordered), limit)
    note = "%d checked \u00b7 %d live" % (len(ordered), live)
    if hidden > 0:
        note += " \u00b7 %d more in the discovery report" % hidden
    lines.append(design.note(note))
    return lines
