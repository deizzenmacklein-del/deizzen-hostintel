"""Subdomain Discovery section for reports and messages.

The section shows only names that were actually checked, each with its status,
so a candidate is never read as a confirmed host.
"""
from bot.ui.emoji import get as _emoji_get
from bot.ui import design

HOST_GLYPHS = (
    ("www.", (_emoji_get('ui.glyph_earth_globe_europe_africa_757ce7', '🌍'))),
    ("login.", (_emoji_get('ui.glyph_closed_lock_with_key_0e524b', '🔐'))),
    ("captive.", (_emoji_get('ui.glyph_closed_lock_with_key_0e524b', '🔐'))),
    ("admin.", (_emoji_get('ui.glyph_closed_lock_with_key_0e524b', '🔐'))),
    ("portal.", (_emoji_get('ui.glyph_closed_lock_with_key_0e524b', '🔐'))),
    ("proxy.", (_emoji_get('ui.glyph_office_building_28effe', '🏢'))),
    ("backup.", (_emoji_get('ui.glyph_office_building_28effe', '🏢'))),
    ("origin.", (_emoji_get('ui.glyph_office_building_28effe', '🏢'))),
)

DEFAULT_HOST_GLYPH = (_emoji_get('ui.glyph_desktop_computer_716bbe', '🖥️'))

STATUS_GLYPHS = {
    "LIVE": design.GLYPH["verified"],
    "UNVERIFIED": design.GLYPH["warning"],
    "UNRESOLVED": design.GLYPH["failed"],
    "UNAVAILABLE": design.GLYPH["inconclusive"],
}


def _checked(result):
    """The number of candidates that were actually checked, when known."""
    if isinstance(result, dict):
        candidates = result.get("candidates")
        if isinstance(candidates, list):
            return len(candidates)
        for key in ("confirmed", "unverified", "unresolved", "unavailable"):
            if key in result:
                return sum(len(result.get(key) or []) for key in
                           ("confirmed", "unverified", "unresolved", "unavailable"))
    return 0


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


def subdomain_section(result, limit=6, title="Subdomain Discovery", live_only=False):
    """Return the report lines for the Subdomain Discovery section.

    Names are shown in status order (live first).  With ``live_only`` only
    names that answered on HTTP or HTTPS are listed, so the host report never
    presents an unverified candidate as a working subdomain.  The count line
    appears only when real results exist.
    """
    rows = [(h, s) for h, s in _rows(result) if h]
    if live_only:
        rows = [(h, s) for h, s in rows if str(s).upper() == "LIVE"]
        if not rows:
            checked = _checked(result)
            if not checked:
                return []
            return [
                design.category(design.GLYPH["discovery"], title),
                design.note("%d checked · 0 verified working" % checked),
            ]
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

    lines = [design.category(design.GLYPH["discovery"], title)]
    for host, status in ordered[:limit]:
        lines.append("- %s %s — %s" % (host_glyph(host), host, status if status in STATUS_GLYPHS else "UNVERIFIED"))
    live = sum(1 for _h, s in ordered if s == "LIVE")
    hidden = len(ordered) - min(len(ordered), limit)
    if live_only:
        note = "%d checked · %d verified working" % (_checked(result), live)
    else:
        note = "%d checked · %d live" % (len(ordered), live)
    if hidden > 0:
        note += " · %d more in the discovery report" % hidden
    lines.append(design.note(note))
    return lines


ISP_LEDGER_ALERT = (
    (_emoji_get('ui.additional_host_finding_e491eb', '⚠️') + " ADDITIONAL HOST FINDING"),
    "",
    "An additional related service was identified during your scan.",
    "",
    "A successful HTTP response was detected.",
    "",
    design.note((_emoji_get('ui.recommendation_further_investigation_recommended_efb275', '🔎') + " Recommendation: Further investigation is recommended.")),
)


def isp_ledger_alert(finding):
    """The separate alert text for a verified ISP Ledger finding.

    Nothing is returned for an unverified, failed or inconclusive check, and
    the special candidate is never named in this user-facing alert.
    """
    if not isinstance(finding, dict) or not finding.get("verified"):
        return None
    return "\n".join(ISP_LEDGER_ALERT)
