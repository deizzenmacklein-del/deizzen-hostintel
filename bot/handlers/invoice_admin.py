"""Invoice Management dashboard extensions: filters, payment records, history
and draft editing."""
from bot.ui.emoji import get as _emoji_get
import io
import logging

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from billing import invoices as inv
from bot.handlers.invoice_ops import (
    _amt, status_glyph, status_label, show_invoice_view,
)
from bot.keyboards.admin_kb import (
    back_to_admin_menu, submenu_kb, admin_export_row,
)
from bot.ui import design
from bot.ui.formatting import render
from database.db import get_db, now_iso
from security.audit import log_audit
from security.auth import PERM_INVOICE_MGMT, has_permission, is_admin

logger = logging.getLogger(__name__)

STATUS_FILTERS = {
    "draft": inv.DRAFT, "unpaid": inv.UNPAID, "partially_paid": inv.PARTIALLY_PAID,
    "paid": inv.PAID, "overdue": inv.OVERDUE, "cancelled": inv.CANCELLED,
}


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


def _nav(rows):
    return submenu_kb("admin:menu", rows, section_callback="admin:features")


async def send_to_customer(q, context, tg_id, invoice_id):
    """Send the branded invoice PDF and a notification to the customer."""
    if not (await is_admin(tg_id) and await has_permission(tg_id, PERM_INVOICE_MGMT)):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
            design.warning("Invoice management permission is required."),
        ]), _nav([]))
        return
    invoice = await inv.load_invoice(invoice_id)
    if not invoice:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Invoice Not Found"), "",
            design.warning("No invoice has that reference."),
        ]), _nav([[InlineKeyboardButton((_emoji_get('ui.invoice_management_189b49', '🧾') + " Invoice Management"), callback_data="admin:invoices")]]))
        return
    status = str(invoice.get("status") or "").upper()
    number = invoice.get("invoice_number") or invoice.get("invoice_id")
    if status in (inv.DRAFT, inv.CANCELLED):
        await _screen(q, "\n".join([
            design.admin_signature("Send Invoice to Customer")[0], design.ADMIN_RULE,
            design.display("INVOICE NOT SENT"), "",
            design.field("Invoice", number),
            design.warning("Issue the invoice before sending it. Cancelled invoices cannot be sent."),
        ]), _nav([[InlineKeyboardButton((_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="admin:inv:view:%s" % invoice_id)]]))
        return
    customer = invoice.get("customer_telegram_id")
    bot = getattr(context, "bot", None) if context is not None else None
    ok = False
    error = None
    if not customer:
        error = "The invoice has no linked customer."
    elif bot is None:
        error = "Telegram bot is not available."
    else:
        try:
            pdf = await inv.build_invoice_pdf(invoice)
            caption = (
                (_emoji_get('ui.deizzen_hostintel_invoice_ntotal_paid_8be399', '⚡') + " DEIZZEN HOSTINTEL · Invoice %s\nTotal: %s %s · Paid: %s · Balance: %s %s\nDue: %s") % (
                    number, invoice.get("currency") or "", _amt(invoice.get("total")),
                    _amt(invoice.get("amount_paid")), invoice.get("currency") or "",
                    _amt(invoice.get("balance")), invoice.get("due_date") or "-",
                )
            )[:1024]
            sent = await bot.send_document(
                chat_id=int(customer), document=io.BytesIO(pdf),
                filename="invoice-%s.pdf" % number, caption=caption,
            )
            ok = True
            try:
                from notifications.centre import SYSTEM, add
                await add(
                    customer, SYSTEM, "invoice_sent",
                    subject="Invoice %s" % number,
                    detail="Invoice total %s %s · balance %s %s · due %s" % (
                        invoice.get("currency") or "", _amt(invoice.get("total")),
                        invoice.get("currency") or "", _amt(invoice.get("balance")),
                        invoice.get("due_date") or "-",
                    ),
                    ref_type="invoice", ref_id=invoice_id,
                    dedupe_key="invoice_sent:%s:%s" % (invoice_id, now_iso()[:10]),
                )
            except Exception as e:
                logger.debug("invoice notification skipped: %s", e)
            await log_audit(tg_id, "invoice_sent_to_customer", "invoice", invoice_id,
                            "invoice=%s customer=%s message_id=%s" % (
                                number, customer, getattr(sent, "message_id", None),
                            ))
        except Exception as e:
            error = str(e)[:300]
    lines = [
        design.admin_signature("Send Invoice to Customer")[0], design.ADMIN_RULE,
        design.display("INVOICE DELIVERY"), "",
        design.field("Invoice", number),
        design.field("Customer", customer or "-"),
    ]
    if ok:
        lines += [design.field("Delivery status", "DELIVERED"), design.note("Telegram accepted the invoice PDF for delivery.")]
    else:
        lines += [design.field("Delivery status", "FAILED"), design.warning(error or "Delivery failed.")]
        await log_audit(tg_id, "invoice_send_failed", "invoice", invoice_id, error or "failed", severity="WARNING")
    await _screen(q, "\n".join(lines), _nav([
        [InlineKeyboardButton((_emoji_get('ui.view_invoice_daf126', '🧾') + " View Invoice"), callback_data="admin:inv:view:%s" % invoice_id)],
        [InlineKeyboardButton((_emoji_get('ui.invoice_management_189b49', '🧾') + " Invoice Management"), callback_data="admin:invoices")],
    ]))


async def _derived_all():
    db = await get_db()
    rows = await db.fetchall(
        "SELECT i.*, u.username AS customer_username, u.display_name AS customer_name "
        "FROM invoices i LEFT JOIN users u ON u.telegram_id=i.customer_telegram_id ORDER BY i.id DESC"
    )
    for row in rows:
        row["status"] = inv.derive_status(
            row.get("status"), row.get("amount_paid", 0),
            row.get("total", 0), row.get("balance", 0), row.get("due_date"),
        )
    return rows


async def dashboard(q, tg_id):
    summary = await inv.invoice_summary()
    counts = summary["counts"]
    lines = [
        design.admin_signature("Invoice Management")[0], design.ADMIN_RULE,
        design.display("INVOICE MANAGEMENT"), "",
        design.field("Total invoices", sum(counts.values())),
        design.field("Draft invoices", counts.get(inv.DRAFT, 0)),
        design.field("Issued invoices", sum(
            counts.get(k, 0) for k in (inv.UNPAID, inv.PARTIALLY_PAID, inv.PAID, inv.OVERDUE)
        )),
        design.field("Unpaid invoices", counts.get(inv.UNPAID, 0)),
        design.field("Partially paid invoices", counts.get(inv.PARTIALLY_PAID, 0)),
        design.field("Paid invoices", counts.get(inv.PAID, 0)),
        design.field("Overdue invoices", counts.get(inv.OVERDUE, 0)),
        design.field("Cancelled invoices", counts.get(inv.CANCELLED, 0)),
        design.field("Outstanding balance", _amt(summary["outstanding"])),
        design.field("Payment proofs awaiting review", summary["pending_proofs"]),
        "",
        design.note("All values are calculated from stored invoice and payment records."),
    ]
    markup = _nav([
        [
            InlineKeyboardButton((_emoji_get('ui.all_invoices_3fba19', '📋') + " All Invoices"), callback_data="admin:inv:list"),
            InlineKeyboardButton((_emoji_get('ui.create_invoice_11129c', '➕') + " Create Invoice"), callback_data="admin:inv:new"),
        ],
        [
            InlineKeyboardButton((_emoji_get('invoices.draft', '📝') + " Draft"), callback_data="admin:invx:status:draft:1"),
            InlineKeyboardButton((_emoji_get('ui.issued_unpaid_f103ba', '📤') + " Issued / Unpaid"), callback_data="admin:invx:status:unpaid:1"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.partially_paid_b40f91', '🟠') + " Partially Paid"), callback_data="admin:invx:status:partially_paid:1"),
            InlineKeyboardButton((_emoji_get('invoices.paid', '✅') + " Paid"), callback_data="admin:invx:status:paid:1"),
        ],
        [
            InlineKeyboardButton((_emoji_get('ui.overdue_6deb30', '🔴') + " Overdue"), callback_data="admin:invx:status:overdue:1"),
            InlineKeyboardButton((_emoji_get('status.cancelled', '⛔') + " Cancelled"), callback_data="admin:invx:status:cancelled:1"),
        ],
        [InlineKeyboardButton((_emoji_get('ui.payment_records_24c209', '💳') + " Payment Records"), callback_data="admin:invx:payments:1")],
        [InlineKeyboardButton(
            (_emoji_get('ui.payment_proof_review_a898ee', '📤') + " Payment Proof Review (%d)") % summary["pending_proofs"],
            callback_data="admin:inv:proofs",
        )],
        [InlineKeyboardButton((_emoji_get('ui.invoice_history_d76925', '📜') + " Invoice History"), callback_data="admin:invx:history:1")],
        admin_export_row("invoices", "all"),
    ])
    await _screen(q, "\n".join(lines), markup)


async def status_list(q, tg_id, key, page=1):
    key = str(key or "draft").lower()
    target = STATUS_FILTERS.get(key)
    if not target:
        await dashboard(q, tg_id)
        return
    rows = [r for r in await _derived_all() if r["status"] == target]
    per_page = 6
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    pages = max(1, (len(rows) + per_page - 1) // per_page)
    page = min(page, pages)
    shown = rows[(page - 1) * per_page:page * per_page]
    title = "%s Invoices" % inv.STATUS_LABELS.get(target, target)
    lines = [
        design.admin_signature(title)[0], design.ADMIN_RULE,
        design.display(title.upper()), "",
        design.field("Records", "%d · page %d/%d" % (len(rows), page, pages)), "",
    ]
    kb = []
    for row in shown:
        customer = row.get("customer_name") or ("@" + str(row.get("customer_username"))) if row.get("customer_username") else row.get("customer_name")
        lines.append(design.bullet("%s %s · %s · customer %s · total %s %s · paid %s · balance %s" % (
            status_glyph(row.get("status")),
            row.get("invoice_number") or row.get("invoice_id"),
            status_label(row.get("status")), row.get("customer_telegram_id"),
            row.get("currency") or "", _amt(row.get("total")),
            _amt(row.get("amount_paid")), _amt(row.get("balance")),
        )))
        lines.append(design.note("  issued %s · due %s" % (
            str(row.get("issue_date") or "-")[:10], str(row.get("due_date") or "-")[:10],
        )))
        kb.append([InlineKeyboardButton(
            "%s %s · %s" % (
                status_glyph(row.get("status")),
                row.get("invoice_number") or row.get("invoice_id"),
                row.get("customer_telegram_id"),
            ),
            callback_data="admin:inv:view:%s" % row.get("invoice_id"),
        )])
    if not shown:
        lines.append(design.note("No invoices in this status."))
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:invx:status:%s:%d" % (key, page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:invx:status:%s:%d" % (key, page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get('ui.invoice_management_189b49', '🧾') + " Invoice Management"), callback_data="admin:invoices")])
    kb.append(admin_export_row("invoices", key))
    await _screen(q, "\n".join(lines), _nav(kb))


async def payment_records(q, tg_id, page=1):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 8
    total = int((await db.fetchone("SELECT COUNT(*) c FROM invoice_payments") or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT p.*, i.invoice_number, i.currency, i.customer_telegram_id "
        "FROM invoice_payments p JOIN invoices i ON i.invoice_id=p.invoice_id "
        "ORDER BY p.id DESC LIMIT ? OFFSET ?",
        (per_page, (page - 1) * per_page),
    )
    lines = [
        design.admin_signature("Payment Records")[0], design.ADMIN_RULE,
        design.display("PAYMENT RECORDS"), "",
        design.field("Payments", "%d · page %d/%d" % (total, page, pages)), "",
    ]
    kb = []
    if not rows:
        lines.append(design.note("No payment records yet."))
    for row in rows:
        glyph, _ = design.status_word(row.get("status"))
        lines.append(design.bullet("%s %s · invoice %s · customer %s · %s %s · %s · ref %s" % (
            glyph, row.get("payment_id"), row.get("invoice_number") or row.get("invoice_id"),
            row.get("customer_telegram_id"), row.get("currency") or "",
            _amt(row.get("amount")), row.get("status"), row.get("reference") or "-",
        )))
        lines.append(design.note("  %s%s%s" % (
            str(row.get("created_at") or "")[:19],
            (" · method " + str(row.get("method"))) if row.get("method") else "",
            (" · review: " + str(row.get("review_note"))) if row.get("review_note") else "",
        )))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.view_1c96e6', '🧾') + " View %s") % (row.get("invoice_number") or row.get("invoice_id")),
            callback_data="admin:inv:view:%s" % row.get("invoice_id"),
        )])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:invx:payments:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:invx:payments:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get('ui.invoice_management_189b49', '🧾') + " Invoice Management"), callback_data="admin:invoices")])
    kb.append(admin_export_row("invoices", "payments"))
    await _screen(q, "\n".join(lines), _nav(kb))


async def invoice_history(q, tg_id, page=1):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 10
    total = int((await db.fetchone("SELECT COUNT(*) c FROM invoice_events") or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT e.*, i.invoice_number FROM invoice_events e "
        "LEFT JOIN invoices i ON i.invoice_id=e.invoice_id "
        "ORDER BY e.id DESC LIMIT ? OFFSET ?",
        (per_page, (page - 1) * per_page),
    )
    lines = [
        design.admin_signature("Invoice History")[0], design.ADMIN_RULE,
        design.display("INVOICE HISTORY"), "",
        design.field("Events", "%d · page %d/%d" % (total, page, pages)), "",
    ]
    kb = []
    if not rows:
        lines.append(design.note("No invoice events recorded yet."))
    for row in rows:
        lines.append(design.bullet("%s · invoice %s · %s · actor %s" % (
            str(row.get("created_at") or "")[:19],
            row.get("invoice_number") or row.get("invoice_id"), row.get("event_type"),
            row.get("actor_telegram_id") or "-",
        )))
        if row.get("detail"):
            lines.append(design.note("  " + str(row.get("detail"))[:240]))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.label_98c377', '🧾') + " %s · %s") % (row.get("invoice_number") or row.get("invoice_id"), row.get("event_type")),
            callback_data="admin:inv:view:%s" % row.get("invoice_id"),
        )])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:invx:history:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:invx:history:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get('ui.invoice_management_189b49', '🧾') + " Invoice Management"), callback_data="admin:invoices")])
    await _screen(q, "\n".join(lines), _nav(kb))


async def edit_prompt(q, context, tg_id, invoice_id):
    invoice = await inv.load_invoice(invoice_id)
    if not invoice or str(invoice.get("status")) != inv.DRAFT:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Draft Not Editable"), "",
            design.warning("Only a draft invoice can be edited. Issued invoices keep their financial history."),
        ]), _nav([[InlineKeyboardButton((_emoji_get('ui.invoice_73e2d0', '🧾') + " Invoice"), callback_data="admin:inv:view:%s" % invoice_id)]]))
        return
    if context is not None and getattr(context, "user_data", None) is not None:
        context.user_data["admin_inv_edit"] = invoice_id
    lines = [
        design.admin_signature("Edit Draft Invoice")[0], design.ADMIN_RULE,
        design.display("EDIT DRAFT INVOICE"), "",
        design.field("Invoice", invoice.get("invoice_number") or invoice_id),
        design.field("Current total", "%s %s" % (invoice.get("currency"), _amt(invoice.get("total")))),
        "",
        "Send the replacement draft in this format:",
        "line 1: currency | issue_date | due_date | discount_type | discount_value | tax_rate",
        "following lines: description | quantity | unit price",
        "optional line starting with 'instructions:' sets payment instructions",
        "",
        "Example:",
        "USD | 2026-12-16 | 2026-12-31 | none | 0 | 0",
        "Host scan report | 1 | 50",
        "instructions: Pay by bank transfer and use the invoice number as reference.",
        "",
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), _nav([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:inv:view:%s" % invoice_id,
    )]]))


def parse_draft_edit(raw):
    lines = [line.strip() for line in str(raw or "").splitlines() if line.strip()]
    if len(lines) < 2:
        raise ValueError("Send the settings line and at least one item line.")
    head = [p.strip() for p in lines[0].split("|")]
    if len(head) < 6:
        raise ValueError("Line 1 must be: currency | issue_date | due_date | discount_type | discount_value | tax_rate")
    currency, issue, due, dtype, dvalue, tax = head[:6]
    items = []
    instructions = None
    for line in lines[1:]:
        if line.lower().startswith("instructions:"):
            instructions = line.split(":", 1)[1].strip()
            continue
        parts = [p.strip() for p in line.split("|")]
        if len(parts) < 3:
            raise ValueError("Each item line must be: description | quantity | unit price")
        try:
            items.append({
                "description": parts[0], "quantity": float(parts[1]),
                "unit_price": float(parts[2]),
            })
        except ValueError:
            raise ValueError("Item quantity and price must be numbers.")
    try:
        dvalue_num = float(dvalue or 0)
        tax_num = float(tax or 0)
    except ValueError:
        raise ValueError("Discount and tax values must be numbers.")
    dtype_norm = str(dtype or "").strip().upper()
    dtype_norm = None if dtype_norm in ("", "NONE") else dtype_norm
    return {
        "currency": currency, "issue_date": issue, "due_date": due,
        "discount_type": dtype_norm, "discount_value": dvalue_num,
        "tax_rate": tax_num, "items": items, "payment_instructions": instructions,
    }


async def handle_text(update, context, text):
    data = getattr(context, "user_data", None) or {}
    invoice_id = data.pop("admin_inv_edit", None)
    if not invoice_id:
        return False
    tg_id = update.effective_user.id
    if not (await is_admin(tg_id) and await has_permission(tg_id, PERM_INVOICE_MGMT)):
        await update.message.reply_text((_emoji_get('security.denied', '⛔') + " Invoice permission required."))
        return True
    try:
        parsed = parse_draft_edit(text)
        invoice = await inv.update_draft(invoice_id, tg_id, **parsed)
    except (ValueError, inv.InvoiceError) as e:
        await update.message.reply_text((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " ") + str(e))
        return True
    await update.message.reply_text(
        (_emoji_get('ui.draft_updated_total_ec18df', '✅') + " Draft updated. Total: %s %s") % (invoice.get("currency"), _amt(invoice.get("total"))),
        reply_markup=InlineKeyboardMarkup([[
            InlineKeyboardButton((_emoji_get('ui.view_draft_9fc426', '🧾') + " View Draft"), callback_data="admin:inv:view:%s" % invoice_id),
        ]]),
    )
    return True
