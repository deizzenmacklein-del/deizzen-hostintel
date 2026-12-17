"""Telegram screens and conversations for invoices and payment proofs.

User actions are ownership-checked against the invoice customer.  Every
administrator action is checked server-side for administrator status and the
invoice permission.  A submitted payment proof stays PENDING until an
administrator approves it.
"""
from bot.ui.emoji import get as _emoji_get
import logging
from datetime import datetime

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import (
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    ConversationHandler,
    MessageHandler,
    filters,
)

from billing import invoices as inv
from bot.ui import design
from bot.ui.formatting import render
from bot.keyboards.user_kb import (
    BACK_SECTION, MAIN_DASHBOARD, back_row, nav_row, nav_rows,
)
from bot.keyboards.admin_kb import back_to_admin_menu
from database.db import get_db, now_iso
from security.auth import has_permission, is_admin

logger = logging.getLogger(__name__)

INVOICE_PERMISSION = "reports_analytics"

# Conversation states
WAIT_ITEMS = 10
WAIT_DISCOUNT = 11
WAIT_TAX = 12
WAIT_CURRENCY = 13
WAIT_ISSUE_DATE = 14
WAIT_DUE_DATE = 15
WAIT_PAYMENT = 16
WAIT_PROOF_AMOUNT = 20
WAIT_PROOF_EVIDENCE = 21

CREATE_KEY = "invoice_create"
PAY_KEY = "invoice_pay"
PROOF_KEY = "invoice_proof"


def _amt(value):
    try:
        return "%.2f" % float(value or 0)
    except (TypeError, ValueError):
        return "0.00"


def status_glyph(status):
    return {
        inv.DRAFT: (_emoji_get('ui.glyph_memo_edc472', '📝')),
        inv.UNPAID: (_emoji_get('ui.glyph_large_yellow_circle_59425b', '🟡')),
        inv.PARTIALLY_PAID: (_emoji_get('ui.glyph_large_orange_circle_0cb1b6', '🟠')),
        inv.PAID: (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')),
        inv.OVERDUE: (_emoji_get('ui.glyph_large_red_circle_78d34f', '🔴')),
        inv.CANCELLED: (_emoji_get('ui.glyph_octagonal_sign_dfcd6a', '🛑')),
    }.get(str(status or "").upper(), (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪')))


def status_label(status):
    return inv.STATUS_LABELS.get(str(status or "").upper(), str(status or "-"))


def _user_nav(parent="user:usermenu"):
    if parent == "user:invoices" or str(parent).startswith("user:invoices:"):
        return InlineKeyboardMarkup([
            back_row(),
            [
                InlineKeyboardButton(("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")), callback_data=parent),
                InlineKeyboardButton(BACK_SECTION, callback_data="user:usermenu"),
            ],
            [InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")],
        ])
    return InlineKeyboardMarkup(nav_rows(parent, BACK_SECTION,
                                         dashboard="user:menu", include_back=True))


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def _message(update, text, markup=None):
    await update.effective_message.reply_text(
        render(text), parse_mode="HTML", reply_markup=markup,
    )


# --- User screens ------------------------------------------------------------

async def show_user_invoices(q, tg_id, page=1, history=False):
    rows, page, pages, total = await inv.list_user_invoices(tg_id, page=page)
    title = "Invoice History" if history else "My Invoices"
    lines = [
        design.category((_emoji_get('ui.glyph_receipt_633592', '🧾')), title), "",
        design.field("Invoices", "%d · page %d/%d" % (total, page, pages)),
        design.note("Only invoices issued to your account are shown."),
        "",
    ]
    buttons = []
    for row in rows:
        lines.append(design.bullet("%s %s · %s · total %s %s · balance %s %s" % (
            status_glyph(row.get("status")), row.get("invoice_number") or row.get("invoice_id"),
            status_label(row.get("status")), row.get("currency") or "",
            _amt(row.get("total")), row.get("currency") or "",
            _amt(row.get("balance")),
        )))
        buttons.append([InlineKeyboardButton(
            "%s %s · %s" % (
                status_glyph(row.get("status")),
                row.get("invoice_number") or row.get("invoice_id"),
                status_label(row.get("status")),
            ),
            callback_data="invoice:view:%s" % row.get("invoice_id"),
        )])
    if not rows:
        lines.append(design.note("No invoices have been issued to your account yet."))
    if pages > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="user:invoices:page:%d" % (page - 1),
            ))
        if page < pages:
            nav.append(InlineKeyboardButton(
                ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="user:invoices:page:%d" % (page + 1),
            ))
        if nav:
            buttons.append(nav)
    buttons.append([
        InlineKeyboardButton((_emoji_get('ui.my_invoices_3acb84', '🧾') + " My Invoices"), callback_data="user:invoices"),
        InlineKeyboardButton((_emoji_get('ui.invoice_history_d76925', '📜') + " Invoice History"), callback_data="user:invoices:history"),
    ])
    buttons.extend(nav_rows("user:usermenu", BACK_SECTION, include_back=True))
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup(buttons))


def _user_invoice_markup(invoice):
    invoice_id = invoice.get("invoice_id")
    rows = [[
        InlineKeyboardButton((_emoji_get('ui.pdf_661174', '📕') + " PDF"), callback_data="invoice:pdf:%s" % invoice_id),
        InlineKeyboardButton((_emoji_get('ui.payment_info_5523dd', '💳') + " Payment Info"), callback_data="invoice:payinfo:%s" % invoice_id),
    ]]
    if (invoice.get("status") not in (inv.CANCELLED, inv.DRAFT)
            and float(invoice.get("balance") or 0) > 0.004):
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.submit_payment_proof_abd54b', '📤') + " Submit Payment Proof"), callback_data="invoice:proof:%s" % invoice_id,
        )])
    rows.append([InlineKeyboardButton(
        (_emoji_get('ui.payment_history_798936', '📜') + " Payment History"), callback_data="invoice:payments:%s" % invoice_id,
    )])
    rows.append(back_row())
    rows.append([
        InlineKeyboardButton(("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")), callback_data="user:invoices"),
        InlineKeyboardButton(("%s Back to Section" % _emoji_get("navigation.back_section", "↩️")), callback_data="user:usermenu"),
    ])
    rows.append([InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu")])
    return InlineKeyboardMarkup(rows)


async def show_invoice_view(q, invoice, admin=False):
    lines = inv.invoice_text(invoice).splitlines()
    if admin:
        lines.insert(1, "%s Administrator view · %s" % (
            _emoji_get('ui.glyph_crown_798373', '👑'), status_label(invoice.get("status")),
        ))
    else:
        lines.insert(1, "%s Status: %s" % (
            _emoji_get('status.approved', '✅'), status_label(invoice.get("status")),
        ))
    if admin:
        invoice_id = invoice.get("invoice_id")
        status = str(invoice.get("status") or "").upper()
        rows = []
        if status == inv.DRAFT:
            rows.append([InlineKeyboardButton(
                (_emoji_get('ui.issue_invoice_27e12f', '✅') + " Issue Invoice"), callback_data="admin:inv:issue:%s" % invoice_id,
            )])
        rows.append([
            InlineKeyboardButton((_emoji_get('ui.pdf_661174', '📕') + " PDF"), callback_data="admin:inv:pdf:%s" % invoice_id),
            InlineKeyboardButton((_emoji_get('ui.audit_trail_a3130e', '📜') + " Audit Trail"), callback_data="admin:inv:audit:%s" % invoice_id),
        ])
        if status != inv.CANCELLED and status != inv.DRAFT:
            rows.append([InlineKeyboardButton(
                (_emoji_get('ui.send_customer_f1bd28', '📤') + " Send to Customer"), callback_data="admin:invx:send:%s" % invoice_id,
            )])
        if status != inv.CANCELLED and status != inv.DRAFT and float(invoice.get("balance") or 0) > 0.004:
            rows.append([InlineKeyboardButton(
                (_emoji_get('ui.record_payment_2024aa', '💳') + " Record Payment"), callback_data="admin:inv:pay:%s" % invoice_id,
            )])
        if status not in (inv.CANCELLED, inv.PAID):
            rows.append([InlineKeyboardButton(
                (_emoji_get('ui.cancel_invoice_e23661', '🛑') + " Cancel Invoice"), callback_data="admin:inv:cancel:%s" % invoice_id,
            )])
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.all_invoices_3fba19', '📋') + " All Invoices"), callback_data="admin:inv:list",
        )])
        rows.extend(back_to_admin_menu().inline_keyboard)
        await _screen(q, "\n".join(lines), InlineKeyboardMarkup(rows))
        return
    await _screen(q, "\n".join(lines), _user_invoice_markup(invoice))


async def show_invoice_payinfo(q, invoice):
    db = await get_db()
    row = await db.fetchone(
        "SELECT value FROM system_settings WHERE key='payment_instructions'",
    )
    configured = str((row or {}).get("value") or "").strip()
    lines = [
        design.category((_emoji_get('ui.glyph_credit_card_43bd53', '💳')), "Payment Information"), "",
        design.field("Invoice", invoice.get("invoice_number") or invoice.get("invoice_id")),
        design.field("Status", status_label(invoice.get("status"))),
        design.field("Amount due", "%s %s" % (
            invoice.get("currency") or "", _amt(invoice.get("balance")),
        )),
        design.field("Payment reference", invoice.get("invoice_number") or invoice.get("invoice_id")),
        "",
    ]
    if configured:
        lines += [design.category((_emoji_get('ui.glyph_bank_ff4835', '🏦')), "Configured Payment Details"), configured, ""]
    else:
        lines += [
            design.warning(
                "No payment instructions have been configured by the administrator."
            ),
            design.note("Contact the administrator before sending any payment."),
            "",
        ]
    lines.append(design.note(
        "Submitting payment proof does not mark the invoice as paid. "
        "An administrator must verify it."
    ))
    rows = []
    if (invoice.get("status") not in (inv.CANCELLED, inv.DRAFT)
            and float(invoice.get("balance") or 0) > 0.004):
        rows.append([InlineKeyboardButton(
            (_emoji_get('ui.submit_payment_proof_abd54b', '📤') + " Submit Payment Proof"),
            callback_data="invoice:proof:%s" % invoice.get("invoice_id"),
        )])
    rows.append([
        InlineKeyboardButton((_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="invoice:view:%s" % invoice.get("invoice_id")),
        InlineKeyboardButton(("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")), callback_data="user:invoices"),
    ])
    rows.append(back_row())
    rows.append([
        InlineKeyboardButton(BACK_SECTION, callback_data="user:usermenu"),
        InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu"),
    ])
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup(rows))


async def show_invoice_payments(q, invoice):
    lines = [
        design.category((_emoji_get('ui.glyph_scroll_ab67c3', '📜')), "Payment History"), "",
        design.field("Invoice", invoice.get("invoice_number") or invoice.get("invoice_id")),
        design.field("Total", "%s %s" % (invoice.get("currency") or "", _amt(invoice.get("total")))),
        design.field("Amount paid", "%s %s" % (invoice.get("currency") or "", _amt(invoice.get("amount_paid")))),
        design.field("Outstanding balance", "%s %s" % (invoice.get("currency") or "", _amt(invoice.get("balance")))),
        "",
    ]
    payments = invoice.get("payments") or []
    if not payments:
        lines.append(design.note("No payments or payment proofs recorded yet."))
    for payment in payments:
        lines.append(design.bullet("%s · %s · %s %s · ref %s" % (
            payment.get("payment_id"), payment.get("status"),
            invoice.get("currency") or "", _amt(payment.get("amount")),
            payment.get("reference") or "-",
        )))
        lines.append(design.note("  %s%s" % (
            str(payment.get("created_at") or "")[:19],
            (" · review: " + str(payment.get("review_note"))) if payment.get("review_note") else "",
        )))
    markup = InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="invoice:view:%s" % invoice.get("invoice_id"),
        )],
        [InlineKeyboardButton(
            ("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")), callback_data="invoice:view:%s" % invoice.get("invoice_id"),
        )],
        back_row(),
        [
            InlineKeyboardButton(BACK_SECTION, callback_data="user:usermenu"),
            InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu"),
        ],
    ])
    await _screen(q, "\n".join(lines), markup)


# --- Admin screens -----------------------------------------------------------

async def show_admin_invoices(q):
    summary = await inv.invoice_summary()
    counts = summary["counts"]
    lines = [
        design.admin_signature("Invoice Management")[0],
        design.ADMIN_RULE,
        design.display("INVOICE MANAGEMENT"),
        "",
        design.field("Draft", counts.get(inv.DRAFT, 0)),
        design.field("Unpaid", counts.get(inv.UNPAID, 0)),
        design.field("Partially paid", counts.get(inv.PARTIALLY_PAID, 0)),
        design.field("Overdue", counts.get(inv.OVERDUE, 0)),
        design.field("Paid", counts.get(inv.PAID, 0)),
        design.field("Cancelled", counts.get(inv.CANCELLED, 0)),
        design.field("Outstanding", _amt(summary["outstanding"])),
        design.field("Payment proofs awaiting review", summary["pending_proofs"]),
        "",
        design.note("Create drafts, issue them, record payments and review proofs."),
    ]
    markup = InlineKeyboardMarkup([
        [
            InlineKeyboardButton((_emoji_get('ui.all_invoices_3fba19', '📋') + " All Invoices"), callback_data="admin:inv:list"),
            InlineKeyboardButton((_emoji_get('ui.create_invoice_11129c', '➕') + " Create Invoice"), callback_data="admin:inv:new"),
        ],
        [
            InlineKeyboardButton(
                (_emoji_get('ui.payment_proofs_3e7d62', '💳') + " Payment Proofs (%d)") % summary["pending_proofs"],
                callback_data="admin:inv:proofs",
            ),
            InlineKeyboardButton((_emoji_get('ui.customers_ec05b2', '👥') + " Customers"), callback_data="admin:inv:new"),
        ],
    ] + list(back_to_admin_menu().inline_keyboard))
    await _screen(q, "\n".join(lines), markup)


async def show_admin_invoice_list(q, page=1):
    rows, page, pages, total = await inv.all_invoices(page=page)
    lines = [
        design.admin_signature("All Invoices")[0],
        design.ADMIN_RULE,
        design.display("ALL INVOICES"),
        "",
        design.field("Invoices", "%d · page %d/%d" % (total, page, pages)),
        "",
    ]
    buttons = []
    for row in rows:
        customer = row.get("customer_telegram_id")
        lines.append(design.bullet("%s %s · %s · customer %s · total %s %s · balance %s" % (
            status_glyph(row.get("status")),
            row.get("invoice_number") or row.get("invoice_id"),
            status_label(row.get("status")), customer,
            row.get("currency") or "", _amt(row.get("total")), _amt(row.get("balance")),
        )))
        buttons.append([InlineKeyboardButton(
            "%s %s · %s · %s" % (
                status_glyph(row.get("status")),
                row.get("invoice_number") or row.get("invoice_id"),
                status_label(row.get("status")), customer,
            ),
            callback_data="admin:inv:view:%s" % row.get("invoice_id"),
        )])
    if not rows:
        lines.append(design.note("No invoices yet."))
    if pages > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:inv:list:page:%d" % (page - 1),
            ))
        if page < pages:
            nav.append(InlineKeyboardButton(
                ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:inv:list:page:%d" % (page + 1),
            ))
        if nav:
            buttons.append(nav)
    buttons.append([
        InlineKeyboardButton((_emoji_get('ui.create_invoice_11129c', '➕') + " Create Invoice"), callback_data="admin:inv:new"),
        InlineKeyboardButton((_emoji_get('ui.invoice_management_189b49', '🧾') + " Invoice Management"), callback_data="admin:invoices"),
    ])
    buttons.extend(back_to_admin_menu().inline_keyboard)
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup(buttons))


async def show_admin_customer_picker(q, page=1, per_page=10):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    count = await db.fetchone("SELECT COUNT(*) c FROM users")
    total = int((count or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT telegram_id, username, display_name, state FROM users "
        "ORDER BY id DESC LIMIT ? OFFSET ?",
        (per_page, (page - 1) * per_page),
    )
    lines = [
        design.admin_signature("Select Customer")[0],
        design.ADMIN_RULE,
        design.display("SELECT CUSTOMER"),
        "",
        design.field("Registered users", "%d · page %d/%d" % (total, page, pages)),
        design.note("Tap a registered customer to start a draft invoice."),
        "",
    ]
    buttons = []
    for row in rows:
        username = str(row.get("username") or "").strip().lstrip("@")
        name = str(row.get("display_name") or "").strip()
        label = ("@" + username) if username else (name or "ID %s" % row.get("telegram_id"))
        lines.append(design.bullet((_emoji_get('ui.label_99d467', '👤') + " %s · %s · %s") % (
            label, row.get("telegram_id"), row.get("state"),
        )))
        buttons.append([InlineKeyboardButton(
            (_emoji_get('ui.label_3ac90a', '👤') + " %s · %s") % (label[:28], row.get("telegram_id")),
            callback_data="admin:inv:newfor:%s" % row.get("telegram_id"),
        )])
    if not rows:
        lines.append(design.note("No registered users yet."))
    if pages > 1:
        nav = []
        if page > 1:
            nav.append(InlineKeyboardButton(
                ("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:inv:new:page:%d" % (page - 1),
            ))
        if page < pages:
            nav.append(InlineKeyboardButton(
                ("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:inv:new:page:%d" % (page + 1),
            ))
        if nav:
            buttons.append(nav)
    buttons.extend(back_to_admin_menu().inline_keyboard)
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup(buttons))


async def show_admin_proofs(q):
    rows = await inv.pending_proofs()
    lines = [
        design.admin_signature("Payment Proofs")[0],
        design.ADMIN_RULE,
        design.display("PAYMENT PROOFS"),
        "",
        design.field("Awaiting review", len(rows)),
        design.note("Approving records the payment. Rejecting keeps the invoice unchanged."),
        "",
    ]
    buttons = []
    for row in rows:
        lines.append(design.bullet((_emoji_get('ui.invoice_customer_1fa032', '📤') + " %s · invoice %s · customer %s · %s %s") % (
            row.get("payment_id"), row.get("invoice_number") or row.get("invoice_id"),
            row.get("customer_telegram_id"), row.get("currency") or "",
            _amt(row.get("amount")),
        )))
        lines.append(design.note("  ref: %s · %s%s" % (
            row.get("reference") or "-", str(row.get("created_at") or "")[:19],
            (" · proof file attached" if row.get("proof_file_id") else ""),
        )))
        if row.get("proof_text") or row.get("note"):
            lines.append(design.note("  proof: " + str(
                row.get("proof_text") or row.get("note")
            )[:160]))
        buttons.append([
            InlineKeyboardButton(
                (_emoji_get('status.approved', '✅') + " Approve %s") % row.get("payment_id"),
                callback_data="admin:inv:proof:approve:%s" % row.get("payment_id"),
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.reject_9ca17c', '❌') + " Reject %s") % row.get("payment_id"),
                callback_data="admin:inv:proof:reject:%s" % row.get("payment_id"),
            ),
        ])
    if not rows:
        lines.append(design.note("No payment proofs are awaiting review."))
    buttons.append([InlineKeyboardButton(
        (_emoji_get('ui.invoice_management_189b49', '🧾') + " Invoice Management"), callback_data="admin:invoices",
    )])
    buttons.extend(back_to_admin_menu().inline_keyboard)
    await _screen(q, "\n".join(lines), InlineKeyboardMarkup(buttons))


async def show_admin_invoice_audit(q, invoice):
    norm = await inv.load_invoice(invoice.get("invoice_id")) or invoice
    lines = [
        design.admin_signature("Invoice Audit Trail")[0],
        design.ADMIN_RULE,
        design.display("INVOICE AUDIT TRAIL"),
        "",
        design.field("Invoice", invoice.get("invoice_number") or invoice.get("invoice_id")),
        design.field("Status", status_label(norm.get("status"))),
        "",
    ]
    events = norm.get("events") or []
    if not events:
        lines.append(design.note("No audit events recorded."))
    for event in events:
        lines.append(design.bullet((_emoji_get('ui.actor_bad669', '🗂️') + " %s · actor %s · %s") % (
            event.get("event_type"), event.get("actor_telegram_id") or "-",
            str(event.get("created_at") or "")[:19],
        )))
        if event.get("detail"):
            lines.append(design.note("  " + str(event.get("detail"))[:240]))
    buttons = InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="admin:inv:view:%s" % invoice.get("invoice_id"),
        )],
        *[list(row) for row in back_to_admin_menu().inline_keyboard],
    ])
    await _screen(q, "\n".join(lines), buttons)


# --- Admin invoice create / payment conversations ---------------------------

def _cancel_markup(callback="admin:inv:cancelinput"):
    return InlineKeyboardMarkup([[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data=callback),
    ]])


async def _create_entry(update, context):
    q = update.callback_query
    tg_id = q.from_user.id
    if not (await is_admin(tg_id) and await has_permission(tg_id, INVOICE_PERMISSION)):
        try:
            await q.answer("Invoice permission required.", show_alert=True)
        except Exception:
            pass
        return ConversationHandler.END
    try:
        await q.answer()
    except Exception:
        pass
    try:
        customer_id = int(str(q.data).rsplit(":", 1)[-1])
    except (TypeError, ValueError):
        return ConversationHandler.END
    db = await get_db()
    customer = await db.fetchone(
        "SELECT telegram_id, username, display_name FROM users WHERE telegram_id=?",
        (customer_id,),
    )
    if not customer:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_no_entry_78b2b3', '⛔')), "Customer Not Found"), "",
            design.warning("No registered customer with that Telegram ID."),
        ]), back_to_admin_menu())
        return ConversationHandler.END
    context.user_data[CREATE_KEY] = {
        "customer_id": customer_id,
        "customer": customer,
    }
    label = ("@" + str(customer.get("username")).lstrip("@")) if customer.get("username") else str(customer_id)
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_heavy_plus_sign_e2a5b9', '➕')), "Create Invoice · Line Items"), "",
        design.field("Customer", "%s (ID %s)" % (label, customer_id)),
        design.field("Format", "description | quantity | unit price"),
        design.note("Send one line per item. Example: Host scan report | 1 | 50"),
        design.note("Send at least one line. Send /cancel to stop."),
    ]), _cancel_markup())
    return WAIT_ITEMS


def _parse_items(text):
    items = []
    for index, raw in enumerate(str(text or "").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = [part.strip() for part in line.split("|")]
        if len(parts) < 3:
            raise inv.InvoiceError(
                "Line %d must use: description | quantity | unit price" % index,
            )
        description = parts[0]
        try:
            quantity = float(parts[1])
            unit_price = float(parts[2])
        except ValueError:
            raise inv.InvoiceError(
                "Line %d quantity and unit price must be numbers." % index,
            )
        items.append({
            "description": description, "quantity": quantity,
            "unit_price": unit_price,
        })
    if not items:
        raise inv.InvoiceError("Send at least one line item.")
    return items


def _parse_discount(text):
    raw = str(text or "").strip().lower()
    if raw in ("", "0", "none", "no discount", "no"):
        return None, 0.0
    if raw.endswith("%"):
        return "PERCENT", float(raw[:-1].strip())
    if raw.endswith("percent"):
        return "PERCENT", float(raw[:-7].strip())
    return "FIXED", float(raw)


async def _receive_items(update, context):
    state = context.user_data.get(CREATE_KEY)
    if not state:
        return ConversationHandler.END
    try:
        state["items"] = _parse_items(update.message.text)
    except inv.InvoiceError as e:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Line Items"), "",
            design.warning(str(e)),
            design.note("Send the lines again or /cancel."),
        ]), _cancel_markup())
        return WAIT_ITEMS
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_label_29f3d9', '🏷️')), "Invoice · Discount"), "",
        design.field("Line items", len(state["items"])),
        design.note("Send a discount such as 0, 10% or 500. Send 0 for no discount."),
    ]), _cancel_markup())
    return WAIT_DISCOUNT


async def _receive_discount(update, context):
    state = context.user_data.get(CREATE_KEY)
    if not state:
        return ConversationHandler.END
    try:
        dtype, value = _parse_discount(update.message.text)
        # Validate against the subtotal right away.
        inv.calculate_totals(state["items"], dtype, value, 0)
    except (ValueError, inv.InvoiceError) as e:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Discount"), "",
            design.warning(str(e) if str(e) else "Enter 0, 10% or 500."),
        ]), _cancel_markup())
        return WAIT_DISCOUNT
    state["discount_type"] = dtype
    state["discount_value"] = value
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_abacus_f11312', '🧮')), "Invoice · Tax"), "",
        design.note("Send the tax rate as a percent, for example 16 or 0."),
    ]), _cancel_markup())
    return WAIT_TAX


async def _receive_tax(update, context):
    state = context.user_data.get(CREATE_KEY)
    if not state:
        return ConversationHandler.END
    try:
        tax = float(str(update.message.text or "").strip())
        if tax < 0 or tax > 100:
            raise ValueError
    except ValueError:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Tax Rate"), "",
            design.warning("Enter a tax percent between 0 and 100."),
        ]), _cancel_markup())
        return WAIT_TAX
    state["tax_rate"] = tax
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_currency_exchange_48b2ae', '💱')), "Invoice · Currency"), "",
        design.note("Send the currency code, for example USD or KES."),
    ]), _cancel_markup())
    return WAIT_CURRENCY


async def _receive_currency(update, context):
    state = context.user_data.get(CREATE_KEY)
    if not state:
        return ConversationHandler.END
    code = str(update.message.text or "").strip().upper()
    if not code.isalpha() or not (3 <= len(code) <= 6):
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Currency"), "",
            design.warning("Enter a short alphabetic currency code, such as USD."),
        ]), _cancel_markup())
        return WAIT_CURRENCY
    state["currency"] = code
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_calendar_200ef7', '📅')), "Invoice · Issue Date"), "",
        design.note("Send the issue date as YYYY-MM-DD."),
    ]), _cancel_markup())
    return WAIT_ISSUE_DATE


def _valid_date(text):
    try:
        datetime.strptime(str(text or "").strip(), "%Y-%m-%d")
        return str(text).strip()
    except ValueError:
        return None


async def _receive_issue_date(update, context):
    state = context.user_data.get(CREATE_KEY)
    if not state:
        return ConversationHandler.END
    value = _valid_date(update.message.text)
    if not value:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Date"), "",
            design.warning("Use the format YYYY-MM-DD."),
        ]), _cancel_markup())
        return WAIT_ISSUE_DATE
    state["issue_date"] = value
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_calendar_200ef7', '📅')), "Invoice · Due Date"), "",
        design.note("Send the due date as YYYY-MM-DD."),
    ]), _cancel_markup())
    return WAIT_DUE_DATE


async def _receive_due_date(update, context):
    state = context.user_data.get(CREATE_KEY)
    if not state:
        return ConversationHandler.END
    value = _valid_date(update.message.text)
    if not value:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Date"), "",
            design.warning("Use the format YYYY-MM-DD."),
        ]), _cancel_markup())
        return WAIT_DUE_DATE
    try:
        invoice = await inv.create_draft(
            state["customer_id"], update.effective_user.id, state["items"],
            currency=state["currency"], issue_date=state["issue_date"],
            due_date=value, discount_type=state.get("discount_type"),
            discount_value=state.get("discount_value", 0),
            tax_rate=state.get("tax_rate", 0),
        )
    except inv.InvoiceError as e:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invoice Not Created"), "",
            design.warning(str(e)),
        ]), _cancel_markup())
        return WAIT_DUE_DATE
    context.user_data.pop(CREATE_KEY, None)
    lines = [
        design.category((_emoji_get('ui.glyph_memo_edc472', '📝')), "Draft Invoice Preview"), "",
        inv.invoice_text(invoice),
        "",
        design.note("Issue the invoice to assign its unique number and notify the customer."),
    ]
    markup = InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.issue_invoice_27e12f', '✅') + " Issue Invoice"), callback_data="admin:inv:issue:%s" % invoice["invoice_id"],
        )],
        [
            InlineKeyboardButton(
                (_emoji_get('ui.pdf_preview_3e8e9b', '📕') + " PDF Preview"), callback_data="admin:inv:pdf:%s" % invoice["invoice_id"],
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.view_draft_9fc426', '🧾') + " View Draft"), callback_data="admin:inv:view:%s" % invoice["invoice_id"],
            ),
        ],
        *[list(row) for row in back_to_admin_menu().inline_keyboard],
    ])
    await _message(update, "\n".join(lines), markup)
    return ConversationHandler.END


async def _pay_entry(update, context):
    q = update.callback_query
    tg_id = q.from_user.id
    if not (await is_admin(tg_id) and await has_permission(tg_id, INVOICE_PERMISSION)):
        try:
            await q.answer("Invoice permission required.", show_alert=True)
        except Exception:
            pass
        return ConversationHandler.END
    try:
        await q.answer()
    except Exception:
        pass
    invoice_id = str(q.data).rsplit(":", 1)[-1]
    invoice = await inv.load_invoice(invoice_id)
    if not invoice:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_no_entry_78b2b3', '⛔')), "Invoice Not Found"), "",
            design.warning("No invoice has that reference."),
        ]), back_to_admin_menu())
        return ConversationHandler.END
    context.user_data[PAY_KEY] = invoice_id
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_credit_card_43bd53', '💳')), "Record Payment"), "",
        design.field("Invoice", invoice.get("invoice_number") or invoice_id),
        design.field("Outstanding balance", "%s %s" % (
            invoice.get("currency") or "", _amt(invoice.get("balance")),
        )),
        design.note("Send: amount | method | reference"),
        design.note("Example: 500 | bank transfer | TXN-001"),
        design.note("Send /cancel to stop."),
    ]), _cancel_markup())
    return WAIT_PAYMENT


async def _receive_payment(update, context):
    invoice_id = context.user_data.get(PAY_KEY)
    if not invoice_id:
        return ConversationHandler.END
    parts = [part.strip() for part in str(update.message.text or "").split("|")]
    if not parts or not parts[0]:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Payment"), "",
            design.warning("Send: amount | method | reference"),
        ]), _cancel_markup())
        return WAIT_PAYMENT
    try:
        amount = float(parts[0])
        method = parts[1] if len(parts) > 1 and parts[1] else None
        reference = parts[2] if len(parts) > 2 and parts[2] else None
        note = parts[3] if len(parts) > 3 and parts[3] else None
        invoice = await inv.record_payment(
            invoice_id, amount, update.effective_user.id,
            method=method, reference=reference, note=note,
        )
    except inv.InvoiceError as e:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Payment Not Recorded"), "",
            design.warning(str(e)),
            design.note("Send the payment again or /cancel."),
        ]), _cancel_markup())
        return WAIT_PAYMENT
    context.user_data.pop(PAY_KEY, None)
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')), "Payment Recorded"), "",
        design.field("Invoice", invoice.get("invoice_number") or invoice_id),
        design.field("Status", status_label(invoice.get("status"))),
        design.field("Amount paid", "%s %s" % (
            invoice.get("currency") or "", _amt(invoice.get("amount_paid")),
        )),
        design.field("Balance", "%s %s" % (
            invoice.get("currency") or "", _amt(invoice.get("balance")),
        )),
    ]), InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="admin:inv:view:%s" % invoice_id,
        )],
        *[list(row) for row in back_to_admin_menu().inline_keyboard],
    ]))
    return ConversationHandler.END


async def _cancel_input(update, context):
    q = getattr(update, "callback_query", None)
    context.user_data.pop(CREATE_KEY, None)
    context.user_data.pop(PAY_KEY, None)
    context.user_data.pop(PROOF_KEY, None)
    text = "\n".join([
        design.category((_emoji_get('ui.glyph_octagonal_sign_dfcd6a', '🛑')), "Invoice Action Cancelled"), "",
        design.note("Nothing was saved."),
    ])
    if q is not None:
        try:
            await q.answer()
        except Exception:
            pass
        await _screen(q, text, back_to_admin_menu())
    else:
        await update.message.reply_text(
            render(text), parse_mode="HTML", reply_markup=back_to_admin_menu(),
        )
    return ConversationHandler.END


admin_invoice_conversation = ConversationHandler(
    entry_points=[
        CallbackQueryHandler(_create_entry, pattern=r"^admin:inv:newfor:\d+$"),
        CallbackQueryHandler(_pay_entry, pattern=r"^admin:inv:pay:INV-[A-Za-z0-9]+$"),
    ],
    states={
        WAIT_ITEMS: [MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_items)],
        WAIT_DISCOUNT: [MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_discount)],
        WAIT_TAX: [MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_tax)],
        WAIT_CURRENCY: [MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_currency)],
        WAIT_ISSUE_DATE: [MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_issue_date)],
        WAIT_DUE_DATE: [MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_due_date)],
        WAIT_PAYMENT: [MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_payment)],
    },
    fallbacks=[
        CommandHandler("cancel", _cancel_input),
        CallbackQueryHandler(_cancel_input, pattern=r"^admin:inv:cancelinput$"),
    ],
)

# --- Payment proof conversation ---------------------------------------------

async def _proof_entry(update, context):
    q = update.callback_query
    tg_id = q.from_user.id
    try:
        await q.answer()
    except Exception:
        pass
    invoice_id = str(q.data).rsplit(":", 1)[-1]
    invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
    if not invoice:
        await _screen(q, "\n".join([
            design.category((_emoji_get('ui.glyph_no_entry_78b2b3', '⛔')), "Invoice Not Available"), "",
            design.warning("That invoice does not belong to this account."),
        ]), _user_nav("user:invoices"))
        return ConversationHandler.END
    if (str(invoice.get("status") or "").upper() in (inv.CANCELLED, inv.DRAFT)
            or float(invoice.get("balance") or 0) <= 0.004):
        await _screen(q, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Payment Proof Not Applicable"), "",
            design.warning("This invoice is not open for payment."),
        ]), _user_invoice_markup(invoice))
        return ConversationHandler.END
    context.user_data[PROOF_KEY] = {"invoice_id": invoice_id, "user_id": tg_id}
    await _screen(q, "\n".join([
        design.category((_emoji_get('ui.glyph_outbox_tray_c96c4f', '📤')), "Submit Payment Proof · Amount"), "",
        design.field("Invoice", invoice.get("invoice_number") or invoice_id),
        design.field("Outstanding balance", "%s %s" % (
            invoice.get("currency") or "", _amt(invoice.get("balance")),
        )),
        design.note("Send the amount you paid as your next message."),
        design.note("Send /cancel to stop."),
    ]), InlineKeyboardMarkup([[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="invoice:proof:cancel"),
    ]]))
    return WAIT_PROOF_AMOUNT


async def _receive_proof_amount(update, context):
    state = context.user_data.get(PROOF_KEY)
    if not state:
        return ConversationHandler.END
    try:
        amount = float(str(update.message.text or "").strip())
        invoice = await inv.get_invoice_for_user(state["invoice_id"], update.effective_user.id)
        if not invoice:
            raise inv.InvoiceError("Invoice not found.")
        inv._check_payable(invoice, amount)
    except (ValueError, inv.InvoiceError) as e:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Invalid Amount"), "",
            design.warning(str(e) if str(e) else "Enter a valid amount."),
        ]), InlineKeyboardMarkup([[
            InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="invoice:proof:cancel"),
        ]]))
        return WAIT_PROOF_AMOUNT
    state["amount"] = amount
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Submit Payment Proof · Evidence"), "",
        design.field("Amount", _amt(amount)),
        design.note("Send a transaction reference or note, or send a photo/document of the proof."),
        design.note("Send /skip to submit without evidence. Send /cancel to stop."),
    ]), InlineKeyboardMarkup([[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="invoice:proof:cancel"),
    ]]))
    return WAIT_PROOF_EVIDENCE


async def _finish_proof(update, context, reference=None, note=None,
                        proof_text=None, proof_file_id=None):
    state = context.user_data.get(PROOF_KEY)
    if not state:
        return ConversationHandler.END
    try:
        invoice = await inv.submit_payment_proof(
            state["invoice_id"], update.effective_user.id, state["amount"],
            reference=reference, note=note, proof_text=proof_text,
            proof_file_id=proof_file_id,
        )
    except inv.InvoiceError as e:
        await _message(update, "\n".join([
            design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Payment Proof Not Submitted"), "",
            design.warning(str(e)),
        ]), _user_nav("user:invoices"))
        context.user_data.pop(PROOF_KEY, None)
        return ConversationHandler.END
    context.user_data.pop(PROOF_KEY, None)
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_outbox_tray_c96c4f', '📤')), "Payment Proof Submitted"), "",
        design.field("Invoice", invoice.get("invoice_number") or invoice.get("invoice_id")),
        design.field("Amount submitted", _amt(state["amount"])),
        design.field("Status", "Pending administrator review"),
        "",
        design.warning("Your invoice is not marked paid yet."),
        design.note("An administrator must verify the payment proof."),
    ]), InlineKeyboardMarkup([
        [InlineKeyboardButton(
            (_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="invoice:view:%s" % invoice.get("invoice_id"),
        )],
        [
            InlineKeyboardButton(("%s Back" % _emoji_get("navigation.back", "↩️")), callback_data="invoice:view:%s" % invoice.get("invoice_id")),
            InlineKeyboardButton(("%s Back to Submenu" % _emoji_get("navigation.back_submenu", "↩️")), callback_data="user:invoices"),
        ],
        [
            InlineKeyboardButton(BACK_SECTION, callback_data="user:usermenu"),
            InlineKeyboardButton(MAIN_DASHBOARD, callback_data="user:menu"),
        ],
    ]))
    return ConversationHandler.END


async def _receive_proof_text(update, context):
    text = str(update.message.text or "").strip()
    return await _finish_proof(
        update, context, reference=text[:200], note=text[:500], proof_text=text[:1000],
    )


async def _receive_proof_evidence(update, context):
    message = update.effective_message
    document = getattr(message, "document", None)
    photo = (getattr(message, "photo", None) or [None])[-1]
    caption = str(getattr(message, "caption", None) or "").strip()
    if document is not None:
        return await _finish_proof(
            update, context, reference=(caption[:200] or (getattr(document, "file_name", None) or "")[:200]),
            note=caption[:500], proof_text=caption[:1000],
            proof_file_id=getattr(document, "file_id", None),
        )
    if photo is not None:
        return await _finish_proof(
            update, context, reference=caption[:200] or "photo proof",
            note=caption[:500], proof_text=caption[:1000],
            proof_file_id=getattr(photo, "file_id", None),
        )
    await _message(update, "\n".join([
        design.category((_emoji_get('ui.glyph_paperclip_99ccc3', '📎')), "Submit Payment Proof · Evidence"), "",
        design.warning("Send a text reference, photo or document."),
    ]))
    return WAIT_PROOF_EVIDENCE


async def _skip_proof_evidence(update, context):
    return await _finish_proof(update, context)


async def _cancel_proof(update, context):
    state = context.user_data.pop(PROOF_KEY, None)
    q = getattr(update, "callback_query", None)
    text = "\n".join([
        design.category((_emoji_get('ui.glyph_octagonal_sign_dfcd6a', '🛑')), "Payment Proof Cancelled"), "",
        design.note("Nothing was submitted."),
    ])
    if q is not None:
        try:
            await q.answer()
        except Exception:
            pass
        await _screen(q, text, _user_nav("user:invoices"))
    else:
        await update.message.reply_text(
            render(text), parse_mode="HTML", reply_markup=_user_nav("user:invoices"),
        )
    return ConversationHandler.END


invoice_proof_conversation = ConversationHandler(
    entry_points=[
        CallbackQueryHandler(_proof_entry, pattern=r"^invoice:proof:INV-[A-Za-z0-9]+$"),
    ],
    states={
        WAIT_PROOF_AMOUNT: [
            MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_proof_amount),
        ],
        WAIT_PROOF_EVIDENCE: [
            MessageHandler(filters.TEXT & ~filters.COMMAND, _receive_proof_text),
            MessageHandler(filters.Document.ALL | filters.PHOTO, _receive_proof_evidence),
            CommandHandler("skip", _skip_proof_evidence),
        ],
    },
    fallbacks=[
        CommandHandler("cancel", _cancel_proof),
        CallbackQueryHandler(_cancel_proof, pattern=r"^invoice:proof:cancel$"),
    ],
)

# --- Callback router for invoice screens ------------------------------------

async def _admin_denied(q, message="Invoice permission required."):
    from bot.handlers.callbacks import page_message
    await page_message(
        q, "Insufficient Permissions", [design.warning(message)],
        markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
    )


async def handle_invoice_callback(q, context, tg_id, data):
    from bot.handlers.callbacks import page_message
    parts = str(data or "").split(":")
    action = parts[1] if len(parts) > 1 else ""

    if action == "view":
        invoice_id = parts[2] if len(parts) > 2 else ""
        invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Available",
                [design.warning("That invoice does not belong to this account.")],
                markup=_user_nav("user:invoices"), emoji=design.GLYPH["denied"],
            )
            return
        await show_invoice_view(q, invoice)
        return

    if action == "pdf":
        invoice_id = parts[2] if len(parts) > 2 else ""
        invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Available",
                [design.warning("That invoice does not belong to this account.")],
                markup=_user_nav("user:invoices"), emoji=design.GLYPH["denied"],
            )
            return
        doc = await inv.build_invoice_pdf(invoice)
        filename = "%s.pdf" % (invoice.get("invoice_number") or invoice_id)
        await q.message.reply_document(document=doc, filename=filename)
        return

    if action == "payinfo":
        invoice_id = parts[2] if len(parts) > 2 else ""
        invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Available",
                [design.warning("That invoice does not belong to this account.")],
                markup=_user_nav("user:invoices"), emoji=design.GLYPH["denied"],
            )
            return
        await show_invoice_payinfo(q, invoice)
        return

    if action == "payments":
        invoice_id = parts[2] if len(parts) > 2 else ""
        invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Available",
                [design.warning("That invoice does not belong to this account.")],
                markup=_user_nav("user:invoices"), emoji=design.GLYPH["denied"],
            )
            return
        await show_invoice_payments(q, invoice)
        return

    if action == "history":
        invoice_id = parts[2] if len(parts) > 2 else ""
        invoice = await inv.get_invoice_for_user(invoice_id, tg_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Available",
                [design.warning("That invoice does not belong to this account.")],
                markup=_user_nav("user:invoices"), emoji=design.GLYPH["denied"],
            )
            return
        await show_invoice_payments(q, invoice)
        return

    # --- Administrator actions ---
    if not await is_admin(tg_id):
        await _admin_denied(q, (_emoji_get('ui.this_section_available_administrators_only_8a123e', '🔒') + " This section is available to administrators only."))
        return
    if not await has_permission(tg_id, INVOICE_PERMISSION):
        await _admin_denied(q)
        return

    # admin:invoices / admin:inv:...
    sub = parts[2] if str(data).startswith("admin:inv:") and len(parts) > 2 else None
    if data == "admin:invoices":
        await show_admin_invoices(q)
        return
    if sub == "list":
        page = 1
        if len(parts) > 3 and parts[3].isdigit():
            page = int(parts[3])
        elif len(parts) > 4 and parts[3] == "page" and parts[4].isdigit():
            page = int(parts[4])
        await show_admin_invoice_list(q, page)
        return
    if sub == "new":
        page = 1
        if len(parts) > 4 and parts[3] == "page" and parts[4].isdigit():
            page = int(parts[4])
        await show_admin_customer_picker(q, page)
        return
    if sub == "proofs":
        await show_admin_proofs(q)
        return
    if sub == "view":
        invoice_id = parts[3] if len(parts) > 3 else ""
        invoice = await inv.load_invoice(invoice_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Found", [design.warning("No invoice has that reference.")],
                markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
            )
            return
        await show_invoice_view(q, invoice, admin=True)
        return
    if sub == "audit":
        invoice_id = parts[3] if len(parts) > 3 else ""
        invoice = await inv.load_invoice(invoice_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Found", [design.warning("No invoice has that reference.")],
                markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
            )
            return
        await show_admin_invoice_audit(q, invoice)
        return
    if sub == "issue":
        invoice_id = parts[3] if len(parts) > 3 else ""
        try:
            invoice = await inv.issue_invoice(invoice_id, tg_id)
        except inv.InvoiceError as e:
            await page_message(
                q, "Invoice Not Issued", [design.warning(str(e))],
                markup=back_to_admin_menu(), emoji=design.GLYPH["warning"],
            )
            return
        await show_invoice_view(q, invoice, admin=True)
        return
    if sub == "cancel":
        invoice_id = parts[3] if len(parts) > 3 else ""
        try:
            invoice = await inv.cancel_invoice(
                invoice_id, tg_id, reason="cancelled by administrator",
            )
        except inv.InvoiceError as e:
            await page_message(
                q, "Invoice Not Cancelled", [design.warning(str(e))],
                markup=back_to_admin_menu(), emoji=design.GLYPH["warning"],
            )
            return
        await show_invoice_view(q, invoice, admin=True)
        return
    if sub == "pdf":
        invoice_id = parts[3] if len(parts) > 3 else ""
        invoice = await inv.load_invoice(invoice_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Found", [design.warning("No invoice has that reference.")],
                markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
            )
            return
        doc = await inv.build_invoice_pdf(invoice)
        filename = "%s.pdf" % (invoice.get("invoice_number") or invoice_id)
        await q.message.reply_document(document=doc, filename=filename)
        return
    if sub == "proof":
        decision = parts[3] if len(parts) > 3 else ""
        payment_id = parts[4] if len(parts) > 4 else ""
        if decision not in ("approve", "reject"):
            await page_message(
                q, "Invalid Action", [design.warning("Unknown payment proof action.")],
                markup=back_to_admin_menu(), emoji=design.GLYPH["warning"],
            )
            return
        try:
            await inv.review_payment_proof(
                payment_id, tg_id, decision == "approve",
                note="approved by administrator" if decision == "approve" else "rejected by administrator",
            )
        except inv.InvoiceError as e:
            await page_message(
                q, "Review Not Applied", [design.warning(str(e))],
                markup=back_to_admin_menu(), emoji=design.GLYPH["warning"],
            )
            return
        await show_admin_proofs(q)
        return
    if sub == "newfor":
        # Handled by the conversation entry point; this is a safe fallback.
        await show_admin_customer_picker(q)
        return
    if sub == "pay":
        invoice_id = parts[3] if len(parts) > 3 else ""
        invoice = await inv.load_invoice(invoice_id)
        if not invoice:
            await page_message(
                q, "Invoice Not Found", [design.warning("No invoice has that reference.")],
                markup=back_to_admin_menu(), emoji=design.GLYPH["denied"],
            )
            return
        await page_message(
            q, "Payment Form Not Active",
            [design.note(
                "Open the invoice and tap Record Payment again to start a new payment entry."
            )],
            markup=InlineKeyboardMarkup([
                [InlineKeyboardButton(
                    (_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="admin:inv:view:%s" % invoice_id,
                )],
                *[list(row) for row in back_to_admin_menu().inline_keyboard],
            ]),
            emoji=design.GLYPH["warning"],
        )
        return
    await page_message(
        q, "Unknown Invoice Action", [design.warning("That invoice action is not available.")],
        markup=back_to_admin_menu(), emoji=design.GLYPH["warning"],
    )


# --- Payment information command (administrator supplied) -------------------

async def set_payment_info_command(update: Update, context: ContextTypes.DEFAULT_TYPE):
    tg_id = update.effective_user.id
    if not await is_admin(tg_id):
        await update.effective_message.reply_text(
            (_emoji_get('security.denied', '⛔') + " ADMINISTRATORS ONLY — You are not authorized to access this panel."),
        )
        return
    text = " ".join(context.args or []).strip()
    if not text:
        from config.settings import Config
        await update.effective_message.reply_text(
            (_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " Usage: /setpaymentinfo <configured payment details>. "
             "This text appears in user payment information. No credentials are invented."),
        )
        return
    db = await get_db()
    existing = await db.fetchone(
        "SELECT key FROM system_settings WHERE key='payment_instructions'",
    )
    if existing:
        await db.execute(
            "UPDATE system_settings SET value=?, updated_at=? WHERE key='payment_instructions'",
            (text[:1000], now_iso()),
        )
    else:
        await db.insert("system_settings", {
            "key": "payment_instructions", "value": text[:1000],
            "updated_at": now_iso(),
        })
    await update.effective_message.reply_text(
        (_emoji_get('ui.payment_instructions_saved_administrator_s_2fcb50', '✅') + " Payment instructions saved from the administrator's input."),
    )
