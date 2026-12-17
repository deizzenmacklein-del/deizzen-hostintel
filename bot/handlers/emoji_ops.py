"""Emoji Management under System Administration -> General Configuration."""
from bot.ui.emoji import get as _emoji_get
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot.keyboards.admin_kb import submenu_kb
from bot.ui import design, emoji as emoji_registry
from bot.ui.formatting import render
from security.audit import log_audit
from security.auth import PERM_SYSTEM_SETTINGS, has_permission, is_primary_owner

logger = logging.getLogger(__name__)


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def _allowed(tg_id):
    return (is_primary_owner(tg_id)
            or await has_permission(tg_id, PERM_SYSTEM_SETTINGS)
            or await has_permission(tg_id, "system_operations"))


async def _deny(q):
    await _screen(q, "\n".join([
        design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
        design.warning("Only an authorized administrator may change emoji mappings."),
    ]), submenu_kb("admin:sys:config:emoji", []))


def _nav(rows):
    return submenu_kb("admin:sys:config", rows)


async def dashboard(q, tg_id):
    stats = await emoji_registry.stats()
    lines = [
        design.admin_signature("Emoji Management")[0], design.ADMIN_RULE,
        design.display("EMOJI MANAGEMENT"), "",
        design.field("Total mappings", stats["total"]),
        design.field("Active mappings", stats["active"]),
        design.field("Disabled mappings", stats["disabled"]),
        design.field("Missing mappings", stats["missing"]),
        design.field("Duplicate / conflicting", stats["conflicts"]),
        design.field("Last update", str(stats["last_updated"] or "-")[:19]),
        "",
        design.note("One central registry controls emoji across menus, status messages, reports, invoices and notifications."),
        design.note("A missing, disabled or invalid mapping always uses a safe default."),
    ]
    if stats["missing_keys"]:
        lines += ["", design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Missing Default Keys")]
        lines += [design.bullet(k) for k in stats["missing_keys"][:12]]
    rows = [
        [InlineKeyboardButton("%s All Mappings" % emoji_registry.get("user.history", (_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️'))), callback_data="admin:sys:emoji:list:1")],
        [InlineKeyboardButton((_emoji_get('ui.categories_c76f1d', '🗂️') + " Categories"), callback_data="admin:sys:emoji:cats")],
        [InlineKeyboardButton((_emoji_get('ui.search_f8298a', '🔍') + " Search"), callback_data="admin:sys:emoji:search")],
        [InlineKeyboardButton((_emoji_get('ui.add_mapping_c75c97', '➕') + " Add Mapping"), callback_data="admin:sys:emoji:add")],
        [InlineKeyboardButton((_emoji_get('ui.preview_interface_33cb72', '👁️') + " Preview Interface"), callback_data="admin:sys:emoji:preview")],
        [InlineKeyboardButton((_emoji_get('ui.validate_mappings_9cf968', '✅') + " Validate Mappings"), callback_data="admin:sys:emoji:validate")],
        [InlineKeyboardButton((_emoji_get('ui.change_history_47754d', '📜') + " Change History"), callback_data="admin:sys:emoji:history")],
        [InlineKeyboardButton((_emoji_get("navigation.restore", "↺") + " Restore Default Mappings"), callback_data="admin:sys:emoji:restore")],
    ]
    await _screen(q, "\n".join(lines), _nav(rows))


async def list_mappings(q, tg_id, page=1, query=None, category=None, status=None):
    rows = await emoji_registry.search_mappings(query=query, category=category, status=status)
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 8
    pages = max(1, (len(rows) + per_page - 1) // per_page)
    page = min(page, pages)
    shown = rows[(page - 1) * per_page:page * per_page]
    lines = [
        design.admin_signature("Emoji Mappings")[0], design.ADMIN_RULE,
        design.display("EMOJI MAPPINGS"), "",
        design.field("Mappings", "%d · page %d/%d" % (len(rows), page, pages)),
    ]
    if category:
        lines.append(design.field("Category", category))
    if status:
        lines.append(design.field("State", status))
    if query:
        lines.append(design.field("Search", query))
    lines.append("")
    kb = []
    for row in shown:
        mark = row["emoji"] if row.get("active") else (_emoji_get('ui.glyph_white_large_square_5495b3', '⬜'))
        lines.append(design.bullet("%s %s · %s/%s · %s" % (
            mark, row["key"], row.get("category"), row.get("label"),
            "ACTIVE" if row.get("active") else "DISABLED",
        )))
        if row.get("description"):
            lines.append(design.note("  " + row.get("description")))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (mark, row["key"][:28], str(row.get("label"))[:18]),
            callback_data="admin:sys:emoji:view:%s" % row["key"],
        )])
    if not shown:
        lines.append(design.note("No emoji mapping matches this view."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:sys:emoji:list:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:sys:emoji:list:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.categories_c76f1d', '🗂️') + " Categories"), callback_data="admin:sys:emoji:cats"),
        InlineKeyboardButton((_emoji_get('ui.search_f8298a', '🔍') + " Search"), callback_data="admin:sys:emoji:search"),
    ])
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.add_364889', '➕') + " Add"), callback_data="admin:sys:emoji:add"),
    ])
    await _screen(q, "\n".join(lines), _nav(kb))


async def categories(q, tg_id):
    rows = await emoji_registry.all_mappings()
    counts = {}
    for row in rows:
        counts[row["category"]] = counts.get(row["category"], 0) + 1
    lines = [
        design.admin_signature("Emoji Categories")[0], design.ADMIN_RULE,
        design.display("EMOJI CATEGORIES"), "",
    ]
    kb = []
    for category in emoji_registry.CATEGORIES:
        lines.append(design.bullet("%s · %d mappings" % (category, counts.get(category, 0))))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️') + " %s") % category, callback_data="admin:sys:emoji:cat:%s" % category,
        )])
    await _screen(q, "\n".join(lines), _nav(kb))


async def show_category(q, tg_id, category):
    if category not in emoji_registry.CATEGORIES:
        await categories(q, tg_id)
        return
    await list_mappings(q, tg_id, 1, category=category)


async def search_prompt(q):
    lines = [
        design.admin_signature("Search Emoji Mappings")[0], design.ADMIN_RULE,
        design.display("SEARCH EMOJI MAPPINGS"), "",
        design.note("Send a mapping key, label, emoji or category to search."),
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), _nav([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:sys:config:emoji",
    )]]))


async def show_add_prompt(q):
    lines = [
        design.admin_signature("Add Emoji Mapping")[0], design.ADMIN_RULE,
        design.display("ADD EMOJI MAPPING"), "",
        design.field("Format", "key | category | label | emoji | description"),
        design.note(("Example: status.review | Scan Status | Review | " + _emoji_get('ui.under_review_308a6d', '🔍') + " | Under review")),
        design.note("Use a stable lowercase key. Existing keys cannot be duplicated here; open the mapping and use Edit to change it."),
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), _nav([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:sys:config:emoji",
    )]]))


async def show_mapping(q, tg_id, key):
    rows = await emoji_registry.search_mappings()
    row = next((r for r in rows if r["key"] == key), None)
    if not row:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Mapping Not Found"), "",
            design.warning("No emoji mapping has that key."),
        ]), _nav([[InlineKeyboardButton((_emoji_get('ui.all_mappings_f1faaf', '📚') + " All Mappings"), callback_data="admin:sys:emoji:list:1")]]))
        return
    lines = [
        design.admin_signature("Emoji Mapping")[0], design.ADMIN_RULE,
        design.display("EMOJI MAPPING"), "",
        design.field("Mapping ID", row.get("mapping_id") or "-"),
        design.field("Unique key", row["key"]),
        design.field("Category", row["category"]),
        design.field("Label", row["label"]),
        design.field("Emoji", row["emoji"]),
        design.field("Description", row.get("description") or "-"),
        design.field("State", "ACTIVE" if row.get("active") else "DISABLED"),
        design.field("Last updated by", row.get("updated_by") or "-"),
        design.field("Last updated", str(row.get("updated_at") or "-")[:19]),
    ]
    kb = [
        [
            InlineKeyboardButton((_emoji_get('ui.edit_emoji_e85b46', '✏️') + " Edit Emoji"), callback_data="admin:sys:emoji:edit:%s" % key),
            InlineKeyboardButton((_emoji_get('ui.edit_label_b16293', '🏷️') + " Edit Label"), callback_data="admin:sys:emoji:editlabel:%s" % key),
        ],
        [InlineKeyboardButton((_emoji_get('ui.edit_description_effeda', '📝') + " Edit Description"), callback_data="admin:sys:emoji:editdesc:%s" % key)],
        [
            InlineKeyboardButton(
                (_emoji_get('ui.disable_e80658', '🟢') + " Disable") if row.get("active") else (_emoji_get('ui.enable_1833aa', '⚪') + " Enable"),
                callback_data="admin:sys:emoji:toggle:%s" % key,
            ),
            InlineKeyboardButton((_emoji_get('ui.mapping_history_b3b206', '📜') + " Mapping History"), callback_data="admin:sys:emoji:keyhistory:%s" % key),
        ],
    ]
    await _screen(q, "\n".join(lines), _nav(kb))


async def preview(q, tg_id):
    sections = emoji_registry.preview_lines()
    lines = [
        design.admin_signature("Emoji Preview")[0], design.ADMIN_RULE,
        design.display("EMOJI PREVIEW"), "",
        design.note("This preview reads the live mapping registry."),
        "",
    ]
    titles = {
        "main_dashboard": "Main Dashboard", "user_panel": "User Panel",
        "admin_panel": "Admin Panel", "features_menu": "Features Menu",
        "scanner_results": "Scanner Results", "notifications": "Notifications",
        "reports": "Reports", "invoices": "Invoice Screens",
    }
    for key, title in titles.items():
        lines.append(design.category((_emoji_get('ui.glyph_eye_19afd5', '👁️')), title))
        lines += [design.bullet(item) for item in sections.get(key, [])]
        lines.append("")
    await _screen(q, "\n".join(lines), _nav([[InlineKeyboardButton(
        (_emoji_get('ui.emoji_management_f75ae0', '🔙') + " Emoji Management"), callback_data="admin:sys:config:emoji",
    )]]))


async def validate(q, tg_id):
    rows = await emoji_registry.all_mappings()
    invalid = []
    keys = set()
    duplicates = []
    for row in rows:
        if row["key"] in keys:
            duplicates.append(row["key"])
        keys.add(row["key"])
        if not emoji_registry.valid_emoji(row.get("emoji")):
            invalid.append("%s: %r" % (row["key"], row.get("emoji")))
    missing = [k for k in emoji_registry.DEFAULT_MAPPINGS if k not in keys]
    lines = [
        design.admin_signature("Validate Emoji Mappings")[0], design.ADMIN_RULE,
        design.display("VALIDATE EMOJI MAPPINGS"), "",
        design.field("Mappings checked", len(rows)),
        design.field("Invalid emoji values", len(invalid)),
        design.field("Duplicate keys", len(duplicates)),
        design.field("Missing default mappings", len(missing)),
        design.field("Fallback status", "ACTIVE — missing or disabled mappings use safe defaults"),
        "",
    ]
    for item in invalid[:20]:
        lines.append(design.warning("Invalid: " + item))
    for item in duplicates[:20]:
        lines.append(design.warning("Duplicate key: " + item))
    for item in missing[:20]:
        lines.append(design.note("Missing (fallback in use): " + item))
    if not invalid and not duplicates and not missing:
        lines.append(design.note("All mappings are valid and complete."))
    await _screen(q, "\n".join(lines), _nav([[InlineKeyboardButton(
        (_emoji_get('ui.emoji_management_f75ae0', '🔙') + " Emoji Management"), callback_data="admin:sys:config:emoji",
    )]]))


async def history(q, tg_id, key=None):
    rows = await emoji_registry.change_history(key=key, limit=50)
    lines = [
        design.admin_signature("Emoji Change History")[0], design.ADMIN_RULE,
        design.display("EMOJI CHANGE HISTORY"), "",
    ]
    if key:
        lines.append(design.field("Mapping", key))
    if not rows:
        lines.append(design.note("No emoji changes have been recorded."))
    for row in rows:
        lines.append(design.bullet("%s · %s · admin %s · %s → %s · %s" % (
            str(row.get("changed_at") or "")[:19], row.get("mapping_key"),
            row.get("admin_telegram_id") or "-", row.get("previous_value") or "-",
            row.get("new_value") or "-", row.get("result") or "OK",
        )))
    await _screen(q, "\n".join(lines), _nav([
        [InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data="admin:sys:emoji:history")],
        [InlineKeyboardButton((_emoji_get('ui.emoji_management_f75ae0', '🔙') + " Emoji Management"), callback_data="admin:sys:config:emoji")],
    ]))


async def toggle(q, tg_id, key):
    if not await _allowed(tg_id):
        await _deny(q)
        return
    rows = await emoji_registry.all_mappings()
    row = next((r for r in rows if r["key"] == key), None)
    if not row:
        await show_mapping(q, tg_id, key)
        return
    try:
        await emoji_registry.toggle_mapping(key, not row["active"], admin_id=tg_id)
    except ValueError as e:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "Mapping Not Updated"), "",
            design.warning(str(e)),
        ]), _nav([[InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Mapping'), callback_data="admin:sys:emoji:view:%s" % key)]]))
        return
    await show_mapping(q, tg_id, key)


async def restore(q, tg_id):
    if not await _allowed(tg_id):
        await _deny(q)
        return
    count = await emoji_registry.restore_defaults(admin_id=tg_id)
    await log_audit(tg_id, "emoji_defaults_restored", "emoji", "all", "restored=%d" % count)
    await dashboard(q, tg_id)


async def edit_prompt(q, key, field):
    labels = {"emoji": "Emoji", "label": "Label", "description": "Description"}
    await _screen(q, "\n".join([
        design.admin_signature("Edit %s" % labels[field])[0], design.ADMIN_RULE,
        design.display("EDIT %s" % labels[field].upper()), "",
        design.field("Mapping", key),
        design.note("Send the new %s as your next message." % labels[field].lower()),
        design.note("Send /cancel to stop."),
    ]), _nav([[InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:sys:emoji:view:%s" % key)]]))


async def handle_text(update, context, text):
    data = getattr(context, "user_data", None) or {}
    mode = data.get("admin_emoji_mode")
    if not mode:
        return False
    tg_id = update.effective_user.id
    data.pop("admin_emoji_mode", None)
    if not await _allowed(tg_id):
        await update.message.reply_text((_emoji_get('security.denied', '⛔') + " Only an authorized administrator may change emoji mappings."))
        return True
    q = type("EmojiTextQuery", (), {
        "from_user": update.effective_user,
        "message": update.effective_message,
        "data": "",
    })()
    try:
        if mode == "search":
            await list_mappings(q, tg_id, 1, query=text.strip())
            return True
        if mode == "add":
            parts = [p.strip() for p in text.split("|")]
            if len(parts) < 4:
                raise ValueError("Send: key | category | label | emoji | description")
            key, category, label, mark = parts[0], parts[1], parts[2], parts[3]
            description = parts[4] if len(parts) > 4 else ""
            existing = await emoji_registry.search_mappings(query=key)
            if any(str(r.get("key")) == key for r in existing):
                raise ValueError(
                    "Mapping key already exists. Open the mapping to edit its value."
                )
            await emoji_registry.set_mapping(
                key, emoji_value=mark, label=label, description=description,
                category=category, admin_id=tg_id,
            )
            await show_mapping(q, tg_id, key)
            return True
        action, key = mode.split(":", 1)
        if action == "emoji":
            await emoji_registry.set_mapping(key, emoji_value=text.strip(), admin_id=tg_id)
        elif action == "label":
            await emoji_registry.set_mapping(key, label=text.strip(), admin_id=tg_id)
        elif action == "description":
            await emoji_registry.set_mapping(key, description=text.strip(), admin_id=tg_id)
        else:
            return True
        await show_mapping(q, tg_id, key)
        return True
    except ValueError as e:
        await update.message.reply_text((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " ") + str(e))
        await dashboard(q, tg_id)
        return True
