"""Invoice and payment service for DEIZZEN HOSTINTEL.

All amounts are calculated in one place.  The invoice row keeps the totals,
line items are stored separately, and every payment (recorded or submitted as
proof) is kept as a history row.  A payment proof never changes the amount
paid until an administrator approves it.
"""
import logging
import uuid
from datetime import date, datetime, timezone

from database.db import get_db, now_iso
from reports.branding import append_branding, owner_label
from bot.user_identity import get_user_identity

logger = logging.getLogger(__name__)

DRAFT = "DRAFT"
UNPAID = "UNPAID"
PARTIALLY_PAID = "PARTIALLY_PAID"
PAID = "PAID"
OVERDUE = "OVERDUE"
CANCELLED = "CANCELLED"

PAYMENT_STATUSES = ("RECORDED", "PENDING_REVIEW", "APPROVED", "REJECTED")
PENDING_REVIEW = "PENDING_REVIEW"
APPROVED = "APPROVED"
REJECTED = "REJECTED"
RECORDED = "RECORDED"

STATUS_LABELS = {
    DRAFT: "Draft",
    UNPAID: "Unpaid",
    PARTIALLY_PAID: "Partially Paid",
    PAID: "Paid",
    OVERDUE: "Overdue",
    CANCELLED: "Cancelled",
}


class InvoiceError(ValueError):
    """A user or administrator action cannot be applied to the invoice."""


def _money(value):
    try:
        return round(float(value or 0) + 1e-9, 2)
    except (TypeError, ValueError):
        raise InvoiceError("Amount must be a number.")


def _today():
    return datetime.now(timezone.utc).date()


def _parse_date(value, label):
    text = str(value or "").strip()
    try:
        parsed = datetime.strptime(text, "%Y-%m-%d").date()
    except ValueError:
        raise InvoiceError("%s must use YYYY-MM-DD." % label)
    return parsed.isoformat()


def _clean_items(items):
    """Validate line items and return normalised dicts."""
    cleaned = []
    if not isinstance(items, (list, tuple)) or not items:
        raise InvoiceError("Add at least one line item.")
    for index, item in enumerate(items, start=1):
        if not isinstance(item, dict):
            raise InvoiceError("Line %d is not valid." % index)
        description = str(item.get("description") or "").strip()
        if not description:
            raise InvoiceError("Line %d needs a description." % index)
        try:
            quantity = float(item.get("quantity"))
        except (TypeError, ValueError):
            raise InvoiceError("Line %d quantity must be a number." % index)
        try:
            unit_price = float(item.get("unit_price"))
        except (TypeError, ValueError):
            raise InvoiceError("Line %d unit price must be a number." % index)
        if quantity <= 0:
            raise InvoiceError("Line %d quantity must be greater than zero." % index)
        if unit_price < 0:
            raise InvoiceError("Line %d unit price cannot be negative." % index)
        cleaned.append({
            "line_number": index,
            "description": description[:400],
            "quantity": round(quantity, 4),
            "unit_price": _money(unit_price),
            "line_total": _money(quantity * unit_price),
        })
    return cleaned


def calculate_totals(items, discount_type=None, discount_value=0,
                     tax_rate=0, amount_paid=0):
    """Pure invoice calculation used by the service and by tests."""
    cleaned = _clean_items(items)
    subtotal = _money(sum(row["line_total"] for row in cleaned))
    dtype = str(discount_type or "").strip().upper() or None
    dvalue = _money(discount_value)
    if dvalue < 0:
        raise InvoiceError("Discount cannot be negative.")
    if dtype and dtype not in ("PERCENT", "FIXED"):
        raise InvoiceError("Discount type must be percent or fixed.")
    if dvalue and not dtype:
        raise InvoiceError("Choose a discount type for the discount value.")
    if dtype == "PERCENT":
        if dvalue > 100:
            raise InvoiceError("Discount percent cannot exceed 100.")
        discount_amount = _money(subtotal * dvalue / 100.0)
    elif dtype == "FIXED":
        if dvalue > subtotal:
            raise InvoiceError("Discount cannot exceed the subtotal.")
        discount_amount = dvalue
    else:
        discount_amount = 0.0
    try:
        tax = float(tax_rate or 0)
    except (TypeError, ValueError):
        raise InvoiceError("Tax rate must be a number.")
    if tax < 0 or tax > 100:
        raise InvoiceError("Tax rate must be between 0 and 100.")
    taxable = _money(subtotal - discount_amount)
    tax_amount = _money(taxable * tax / 100.0)
    total = _money(taxable + tax_amount)
    paid = _money(amount_paid)
    balance = _money(max(0.0, total - paid))
    return {
        "items": cleaned,
        "subtotal": subtotal,
        "discount_type": dtype,
        "discount_value": dvalue,
        "discount_amount": discount_amount,
        "tax_rate": round(tax, 4),
        "tax_amount": tax_amount,
        "total": total,
        "amount_paid": paid,
        "balance": balance,
    }


def derive_status(stored_status, amount_paid, total, balance, due_date,
                  today=None):
    """The payable status shown to users and administrators."""
    status = str(stored_status or "").upper()
    if status in (DRAFT, CANCELLED):
        return status
    if _money(balance) <= 0.004:
        return PAID
    if _money(amount_paid) > 0.004:
        return PARTIALLY_PAID
    today_text = (today or _today()).isoformat()
    if due_date and str(due_date)[:10] < today_text:
        return OVERDUE
    return UNPAID


def _new_invoice_id():
    return "INV-" + uuid.uuid4().hex[:10]


def _new_payment_id():
    return "PAY-" + uuid.uuid4().hex[:10]


async def _event(invoice_id, event_type, actor_id=None, detail=None):
    db = await get_db()
    await db.insert("invoice_events", {
        "invoice_id": invoice_id,
        "event_type": event_type,
        "actor_telegram_id": actor_id,
        "detail": (str(detail)[:1000] if detail else None),
        "created_at": now_iso(),
    })


async def _notify_user(tg_id, event, subject, detail, dedupe_key=None):
    if not tg_id:
        return
    try:
        from notifications.centre import SYSTEM, add
        await add(
            tg_id, SYSTEM, event, subject=subject, detail=detail,
            dedupe_key=dedupe_key,
        )
    except Exception as e:
        logger.debug("invoice notification skipped: %s", e)


async def create_draft(customer_telegram_id, created_by, items, currency="USD",
                       issue_date=None, due_date=None, discount_type=None,
                       discount_value=0, tax_rate=0, notes=None):
    """Create a DRAFT invoice.  The invoice number is assigned at issue time."""
    db = await get_db()
    customer = await db.fetchone(
        "SELECT telegram_id, username, display_name FROM users WHERE telegram_id=?",
        (customer_telegram_id,),
    )
    if not customer:
        raise InvoiceError("Select a registered customer.")
    currency_code = str(currency or "").strip().upper()
    if not currency_code or not currency_code.isalpha() or not (3 <= len(currency_code) <= 6):
        raise InvoiceError("Currency must be a short alphabetic code, such as USD.")
    issue = _parse_date(issue_date, "Issue date") if issue_date else _today().isoformat()
    if due_date:
        due = _parse_date(due_date, "Due date")
    else:
        from datetime import date as _date, timedelta as _td
        due = (_date.fromisoformat(issue) + _td(days=7)).isoformat()
    if due < issue:
        raise InvoiceError("Due date cannot be before the issue date.")
    totals = calculate_totals(
        items, discount_type=discount_type, discount_value=discount_value,
        tax_rate=tax_rate, amount_paid=0,
    )
    invoice_id = _new_invoice_id()
    now = now_iso()
    try:
        await db.conn.execute("BEGIN")
        await db.conn.execute(
            "INSERT INTO invoices (invoice_id, invoice_number, "
            "customer_telegram_id, created_by, status, currency, issue_date, "
            "due_date, subtotal, discount_type, discount_value, discount_amount, "
            "tax_rate, tax_amount, total, amount_paid, balance, notes, "
            "created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                invoice_id, None, int(customer_telegram_id), created_by, DRAFT,
                currency_code, issue, due, totals["subtotal"],
                totals["discount_type"], totals["discount_value"],
                totals["discount_amount"], totals["tax_rate"],
                totals["tax_amount"], totals["total"], 0.0, totals["total"],
                (str(notes)[:1000] if notes else None), now, now,
            ),
        )
        await db.conn.executemany(
            "INSERT INTO invoice_items (invoice_id, line_number, description, "
            "quantity, unit_price, line_total) VALUES (?,?,?,?,?,?)",
            [
                (
                    invoice_id, row["line_number"], row["description"],
                    row["quantity"], row["unit_price"], row["line_total"],
                )
                for row in totals["items"]
            ],
        )
        await db.conn.execute(
            "INSERT INTO invoice_events (invoice_id, event_type, "
            "actor_telegram_id, detail, created_at) VALUES (?,?,?,?,?)",
            (invoice_id, "draft_created", created_by,
             "Draft invoice created for Telegram ID %s" % customer_telegram_id,
             now),
        )
        await db.conn.commit()
    except Exception:
        try:
            await db.conn.rollback()
        except Exception:
            pass
        raise
    return await load_invoice(invoice_id)


async def _next_invoice_number(db, year):
    prefix = "INV-%s-" % year
    rows = await db.fetchall(
        "SELECT invoice_number FROM invoices WHERE invoice_number LIKE ?",
        (prefix + "%",),
    )
    highest = 0
    for row in rows:
        number = str(row.get("invoice_number") or "")
        tail = number[len(prefix):]
        if tail.isdigit():
            highest = max(highest, int(tail))
    return "%s%04d" % (prefix, highest + 1)


async def issue_invoice(invoice_id, actor_id):
    """Issue a draft: assign a unique invoice number and make it payable."""
    db = await get_db()
    invoice = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    if not invoice:
        raise InvoiceError("Invoice not found.")
    if str(invoice.get("status") or "").upper() != DRAFT:
        raise InvoiceError("Only a draft invoice can be issued.")
    year = str(invoice.get("issue_date") or _today().isoformat())[:4]
    now = now_iso()
    number = None
    for _attempt in range(6):
        number = await _next_invoice_number(db, year)
        status = derive_status(
            UNPAID, invoice.get("amount_paid", 0), invoice.get("total", 0),
            invoice.get("balance", 0), invoice.get("due_date"),
        )
        try:
            cur = await db.conn.execute(
                "UPDATE invoices SET invoice_number=?, status=?, issued_at=?, "
                "updated_at=? WHERE invoice_id=? AND status=?",
                (number, status, now, now, invoice_id, DRAFT),
            )
            await db.conn.commit()
        except Exception:
            try:
                await db.conn.rollback()
            except Exception:
                pass
            continue
        if cur.rowcount:
            await _event(invoice_id, "issued", actor_id,
                        "Invoice issued as %s" % number)
            await _notify_user(
                invoice["customer_telegram_id"], "invoice_issued",
                number, "New invoice issued · total %s %s · due %s" % (
                    invoice.get("currency") or "", _money(invoice.get("total")),
                    invoice.get("due_date") or "-",
                ),
                dedupe_key="invoice_issued:%s" % invoice_id,
            )
            return await load_invoice(invoice_id)
        raise InvoiceError("Invoice was already issued.")
    raise InvoiceError("Could not assign a unique invoice number. Try again.")


async def cancel_invoice(invoice_id, actor_id, reason=None):
    db = await get_db()
    invoice = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    if not invoice:
        raise InvoiceError("Invoice not found.")
    status = str(invoice.get("status") or "").upper()
    if status == CANCELLED:
        raise InvoiceError("This invoice is already cancelled.")
    if status == PAID:
        raise InvoiceError("A fully paid invoice cannot be cancelled.")
    now = now_iso()
    detail = str(reason or "cancelled by administrator")[:500]
    await db.update(
        "invoices",
        {
            "status": CANCELLED, "cancelled_at": now,
            "cancelled_by": actor_id, "cancel_reason": detail,
            "updated_at": now,
        },
        "invoice_id=?", (invoice_id,),
    )
    await _event(invoice_id, "cancelled", actor_id, detail)
    if invoice.get("issued_at"):
        await _notify_user(
            invoice["customer_telegram_id"], "invoice_cancelled",
            invoice.get("invoice_number") or invoice_id,
            "Invoice cancelled · %s" % detail,
            dedupe_key="invoice_cancelled:%s" % invoice_id,
        )
    return await load_invoice(invoice_id)


async def _refresh_invoice(invoice_id):
    """Recompute amount paid and balance from recorded/approved payments."""
    db = await get_db()
    invoice = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    if not invoice:
        raise InvoiceError("Invoice not found.")
    rows = await db.fetchall(
        "SELECT amount FROM invoice_payments WHERE invoice_id=? "
        "AND status IN ('RECORDED','APPROVED')", (invoice_id,),
    )
    paid = _money(sum(float(row.get("amount") or 0) for row in rows))
    total = _money(invoice.get("total"))
    balance = _money(max(0.0, total - paid))
    status = derive_status(
        invoice.get("status"), paid, total, balance, invoice.get("due_date"),
    )
    await db.update(
        "invoices",
        {
            "amount_paid": paid, "balance": balance, "status": status,
            "updated_at": now_iso(),
        },
        "invoice_id=?", (invoice_id,),
    )
    return await load_invoice(invoice_id)


def _check_payable(invoice, amount):
    status = str(invoice.get("status") or "").upper()
    if status == CANCELLED:
        raise InvoiceError("This invoice is cancelled.")
    if status == DRAFT:
        raise InvoiceError("Issue the invoice before recording a payment.")
    value = _money(amount)
    if value <= 0:
        raise InvoiceError("Payment amount must be greater than zero.")
    balance = _money(invoice.get("balance"))
    if value > balance + 0.004:
        raise InvoiceError(
            "Payment exceeds the outstanding balance of %s." % balance,
        )
    return value


async def record_payment(invoice_id, amount, actor_id, method=None,
                         reference=None, note=None):
    """Record a payment an administrator has actually received."""
    db = await get_db()
    invoice = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    if not invoice:
        raise InvoiceError("Invoice not found.")
    value = _check_payable(invoice, amount)
    payment_id = _new_payment_id()
    await db.insert("invoice_payments", {
        "payment_id": payment_id, "invoice_id": invoice_id, "amount": value,
        "method": (str(method)[:120] if method else None),
        "reference": (str(reference)[:200] if reference else None),
        "note": (str(note)[:500] if note else None),
        "status": RECORDED, "submitted_by": actor_id, "created_at": now_iso(),
    })
    await _event(invoice_id, "payment_recorded", actor_id,
                 "Payment %s recorded · amount %s" % (payment_id, value))
    updated = await _refresh_invoice(invoice_id)
    await _notify_user(
        invoice["customer_telegram_id"], "payment_recorded",
        updated.get("invoice_number") or invoice_id,
        "Payment recorded · amount %s · balance %s" % (value, updated.get("balance")),
        dedupe_key="payment_recorded:%s" % payment_id,
    )
    return updated


async def submit_payment_proof(invoice_id, user_id, amount, reference=None,
                               note=None, proof_text=None, proof_file_id=None):
    """Submit evidence for review.  This never marks the invoice as paid."""
    db = await get_db()
    invoice = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    if not invoice or int(invoice.get("customer_telegram_id") or 0) != int(user_id):
        raise InvoiceError("Invoice not found.")
    if not invoice.get("issued_at"):
        raise InvoiceError("This invoice is not issued yet.")
    value = _check_payable(invoice, amount)
    payment_id = _new_payment_id()
    await db.insert("invoice_payments", {
        "payment_id": payment_id, "invoice_id": invoice_id, "amount": value,
        "reference": (str(reference)[:200] if reference else None),
        "note": (str(note)[:500] if note else None),
        "proof_text": (str(proof_text)[:1000] if proof_text else None),
        "proof_file_id": (str(proof_file_id)[:300] if proof_file_id else None),
        "status": PENDING_REVIEW, "submitted_by": user_id,
        "created_at": now_iso(),
    })
    await _event(invoice_id, "proof_submitted", user_id,
                 "Payment proof %s submitted for %s" % (payment_id, value))
    await _notify_user(
        user_id, "payment_proof_submitted",
        invoice.get("invoice_number") or invoice_id,
        "Payment proof %s submitted · amount %s · awaiting administrator review" % (
            payment_id, value,
        ),
        dedupe_key="proof_submitted:%s" % payment_id,
    )
    if invoice.get("created_by"):
        await _notify_user(
            invoice["created_by"], "payment_proof_submitted",
            invoice.get("invoice_number") or invoice_id,
            "Payment proof %s from Telegram ID %s · amount %s · review required" % (
                payment_id, user_id, value,
            ),
            dedupe_key="proof_admin:%s" % payment_id,
        )
    try:
        from bot.menu_v3.alerts import alert_user, alert_admins
        await alert_user(
            user_id, "payment_proof_submitted",
            invoice.get("invoice_number") or invoice_id,
            "Payment proof received · amount %s · under review" % value,
            "\u23f3 PAYMENT PROOF UNDER REVIEW\n\U0001f9fe %s\n\U0001f4b5 Amount: %s\n\n\u2139\ufe0f The invoice is not marked paid until an administrator approves it." % (
                invoice.get("invoice_number") or invoice_id, value),
            dedupe_key="proof_review_alert:%s" % payment_id,
            ref_type="invoice", ref_id=invoice_id,
        )
        await alert_admins(
            "payment_proof_submitted", "Payment proof waiting review",
            "%s · amount %s" % (invoice.get("invoice_number") or invoice_id, value),
            "\u23f3 NEW PAYMENT PROOF\n\U0001f9fe %s\n\U0001f4b5 Amount: %s\n\U0001f194 User: %s\n\n\U0001f449 Open Admin Panel \u2192 Invoices \u2192 Proofs." % (
                invoice.get("invoice_number") or invoice_id, value, user_id),
            dedupe_key="proof_admin_alert:%s" % payment_id,
            ref_type="invoice", ref_id=invoice_id,
        )
    except Exception:
        logger.debug("payment proof alert skipped")
    return await load_invoice(invoice_id)


async def review_payment_proof(payment_id, actor_id, approve, note=None):
    """Approve (records the payment) or reject one submitted proof."""
    db = await get_db()
    payment = await db.fetchone(
        "SELECT * FROM invoice_payments WHERE payment_id=?", (payment_id,),
    )
    if not payment:
        raise InvoiceError("Payment proof not found.")
    if str(payment.get("status") or "").upper() != PENDING_REVIEW:
        raise InvoiceError("This payment proof is already reviewed.")
    invoice_id = payment["invoice_id"]
    invoice = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    if not invoice:
        raise InvoiceError("Invoice not found.")
    now = now_iso()
    review_note = (str(note)[:500] if note else None)
    if approve:
        if str(invoice.get("status") or "").upper() == CANCELLED:
            raise InvoiceError("A cancelled invoice cannot accept payments.")
        await db.update(
            "invoice_payments",
            {
                "status": APPROVED, "reviewed_by": actor_id,
                "reviewed_at": now, "review_note": review_note,
            },
            "payment_id=?", (payment_id,),
        )
        await _event(invoice_id, "payment_approved", actor_id,
                     "Payment proof %s approved · amount %s" % (
                         payment_id, payment.get("amount"),
                     ))
        updated = await _refresh_invoice(invoice_id)
        await _notify_user(
            payment.get("submitted_by") or invoice.get("customer_telegram_id"),
            "payment_proof_approved",
            updated.get("invoice_number") or invoice_id,
            "Payment proof approved · amount %s · balance %s" % (
                payment.get("amount"), updated.get("balance"),
            ),
            dedupe_key="proof_approved:%s" % payment_id,
        )
        if updated.get("status") == PAID:
            await _notify_user(
                invoice.get("customer_telegram_id"), "invoice_paid",
                updated.get("invoice_number") or invoice_id,
                "Invoice fully paid · total %s" % updated.get("total"),
                dedupe_key="invoice_paid:%s" % invoice_id,
            )
        try:
            from bot.menu_v3.alerts import alert_user
            await alert_user(
                payment.get("submitted_by") or invoice.get("customer_telegram_id"),
                "payment_proof_approved",
                updated.get("invoice_number") or invoice_id,
                "Payment proof approved · amount %s" % payment.get("amount"),
                "\u2705 PAYMENT APPROVED\n\U0001f9fe %s\n\U0001f4b5 Amount: %s\n\u2705 Balance: %s\n\n\U0001f449 Open My Invoices to view it." % (
                    updated.get("invoice_number") or invoice_id,
                    payment.get("amount"), updated.get("balance")),
                dedupe_key="proof_approved_alert:%s" % payment_id,
                ref_type="invoice", ref_id=invoice_id,
            )
        except Exception:
            logger.debug("payment approval alert skipped")
        return updated
    await db.update(
        "invoice_payments",
        {
            "status": REJECTED, "reviewed_by": actor_id,
            "reviewed_at": now, "review_note": review_note,
        },
        "payment_id=?", (payment_id,),
    )
    await _event(invoice_id, "payment_rejected", actor_id,
                 "Payment proof %s rejected%s" % (
                     payment_id, (": " + review_note) if review_note else "",
                 ))
    await _notify_user(
        payment.get("submitted_by") or invoice.get("customer_telegram_id"),
        "payment_proof_rejected",
        invoice.get("invoice_number") or invoice_id,
        "Payment proof %s rejected%s" % (
            payment_id, (" · " + review_note) if review_note else "",
        ),
        dedupe_key="proof_rejected:%s" % payment_id,
    )
    try:
        from bot.menu_v3.alerts import alert_user
        await alert_user(
            payment.get("submitted_by") or invoice.get("customer_telegram_id"),
            "payment_proof_rejected",
            invoice.get("invoice_number") or invoice_id,
            "Payment proof rejected%s" % ((" · " + review_note) if review_note else ""),
            "\u274c PAYMENT PROOF REJECTED\n\U0001f9fe %s\n\U0001f4dd Reason: %s\n\n\U0001f449 Open My Invoices and send a new proof." % (
                invoice.get("invoice_number") or invoice_id,
                review_note or "No reason given"),
            dedupe_key="proof_rejected_alert:%s" % payment_id,
            ref_type="invoice", ref_id=invoice_id,
        )
    except Exception:
        logger.debug("payment rejection alert skipped")
    return await load_invoice(invoice_id)


async def update_draft(invoice_id, actor_id, items=None, currency=None,
                       issue_date=None, due_date=None, discount_type=None,
                       discount_value=None, tax_rate=None, notes=None,
                       payment_instructions=None):
    """Edit a draft invoice in place.  Issued invoices are never rewritten."""
    db = await get_db()
    invoice = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    if not invoice:
        raise InvoiceError("Invoice not found.")
    if str(invoice.get("status") or "").upper() != DRAFT:
        raise InvoiceError("Only a draft invoice can be edited. Issued invoices keep their financial history.")
    current_items = await db.fetchall(
        "SELECT description, quantity, unit_price FROM invoice_items WHERE invoice_id=? ORDER BY line_number",
        (invoice_id,),
    )
    use_items = items if items is not None else current_items
    currency_code = str(currency if currency is not None else invoice.get("currency") or "").strip().upper()
    if not currency_code or not currency_code.isalpha() or not (3 <= len(currency_code) <= 6):
        raise InvoiceError("Currency must be a short alphabetic code, such as USD.")
    issue = _parse_date(issue_date if issue_date is not None else invoice.get("issue_date"), "Issue date")
    due = _parse_date(due_date if due_date is not None else invoice.get("due_date"), "Due date")
    if due < issue:
        raise InvoiceError("Due date cannot be before the issue date.")
    dtype = invoice.get("discount_type") if discount_type is None else discount_type
    dvalue = invoice.get("discount_value") if discount_value is None else discount_value
    tax = invoice.get("tax_rate") if tax_rate is None else tax_rate
    totals = calculate_totals(
        use_items, discount_type=dtype, discount_value=dvalue,
        tax_rate=tax, amount_paid=0,
    )
    old_total = invoice.get("total")
    now = now_iso()
    instructions = invoice.get("payment_instructions") if payment_instructions is None else (str(payment_instructions)[:1000] or None)
    await db.conn.execute("BEGIN")
    try:
        await db.conn.execute(
            "UPDATE invoices SET currency=?, issue_date=?, due_date=?, subtotal=?, "
            "discount_type=?, discount_value=?, discount_amount=?, tax_rate=?, "
            "tax_amount=?, total=?, balance=?, notes=?, payment_instructions=?, updated_at=? "
            "WHERE invoice_id=? AND status=?",
            (
                currency_code, issue, due, totals["subtotal"], totals["discount_type"],
                totals["discount_value"], totals["discount_amount"], totals["tax_rate"],
                totals["tax_amount"], totals["total"], totals["total"],
                (str(notes)[:1000] if notes is not None else invoice.get("notes")), instructions,
                now, invoice_id, DRAFT,
            ),
        )
        await db.conn.execute("DELETE FROM invoice_items WHERE invoice_id=?", (invoice_id,))
        await db.conn.executemany(
            "INSERT INTO invoice_items (invoice_id, line_number, description, "
            "quantity, unit_price, line_total) VALUES (?,?,?,?,?,?)",
            [
                (invoice_id, row["line_number"], row["description"], row["quantity"],
                 row["unit_price"], row["line_total"])
                for row in totals["items"]
            ],
        )
        await db.conn.execute(
            "INSERT INTO invoice_events (invoice_id, event_type, actor_telegram_id, detail, created_at) "
            "VALUES (?,?,?,?,?)",
            (invoice_id, "draft_updated", actor_id,
             "Draft updated · previous total %s · new total %s" % (old_total, totals["total"]), now),
        )
        await db.conn.commit()
    except Exception:
        try:
            await db.conn.rollback()
        except Exception:
            pass
        raise
    from security.audit import log_audit
    await log_audit(actor_id, "invoice_draft_updated", "invoice", invoice_id,
                    "total %s -> %s" % (old_total, totals["total"]),
                    previous_value=str(old_total), new_value=str(totals["total"]))
    return await load_invoice(invoice_id)


async def _hydrate(row):
    if not row:
        return None
    db = await get_db()
    invoice = dict(row)
    if not invoice.get("payment_instructions"):
        try:
            setting = await db.fetchone(
                "SELECT value FROM system_settings WHERE key='payment_instructions'"
            )
            invoice["payment_instructions"] = (setting or {}).get("value")
        except Exception:
            pass
    invoice["status"] = derive_status(
        invoice.get("status"), invoice.get("amount_paid", 0),
        invoice.get("total", 0), invoice.get("balance", 0),
        invoice.get("due_date"),
    )
    invoice["items"] = await db.fetchall(
        "SELECT * FROM invoice_items WHERE invoice_id=? ORDER BY line_number",
        (invoice["invoice_id"],),
    )
    invoice["payments"] = await db.fetchall(
        "SELECT * FROM invoice_payments WHERE invoice_id=? ORDER BY id",
        (invoice["invoice_id"],),
    )
    invoice["events"] = await db.fetchall(
        "SELECT * FROM invoice_events WHERE invoice_id=? ORDER BY id",
        (invoice["invoice_id"],),
    )
    invoice["customer"] = await get_user_identity(invoice.get("customer_telegram_id"))
    return invoice


async def load_invoice(invoice_id):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=?", (invoice_id,),
    )
    return await _hydrate(row)


async def get_invoice_for_user(invoice_id, user_id):
    """Ownership-checked load for a user; drafts are not visible to users."""
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM invoices WHERE invoice_id=? AND customer_telegram_id=?",
        (invoice_id, user_id),
    )
    if not row or not row.get("issued_at"):
        return None
    return await _hydrate(row)


async def list_user_invoices(user_id, page=1, per_page=8, history=False):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    where = "customer_telegram_id=? AND issued_at IS NOT NULL"
    count = await db.fetchone(
        "SELECT COUNT(*) c FROM invoices WHERE " + where, (user_id,),
    )
    total = int((count or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    order = "ORDER BY issued_at DESC, id DESC"
    rows = await db.fetchall(
        "SELECT * FROM invoices WHERE " + where + " " + order +
        " LIMIT ? OFFSET ?",
        (user_id, per_page, (page - 1) * per_page),
    )
    for row in rows:
        row["status"] = derive_status(
            row.get("status"), row.get("amount_paid", 0),
            row.get("total", 0), row.get("balance", 0), row.get("due_date"),
        )
    return rows, page, pages, total


async def all_invoices(page=1, per_page=10, status=None):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    params = []
    where = ""
    if status:
        where = " WHERE status=?"
        params.append(str(status).upper())
    count = await db.fetchone(
        "SELECT COUNT(*) c FROM invoices" + where, tuple(params),
    )
    total = int((count or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM invoices" + where + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    for row in rows:
        row["status"] = derive_status(
            row.get("status"), row.get("amount_paid", 0),
            row.get("total", 0), row.get("balance", 0), row.get("due_date"),
        )
    return rows, page, pages, total


async def pending_proofs():
    db = await get_db()
    return await db.fetchall(
        "SELECT p.*, i.invoice_number, i.currency, i.customer_telegram_id "
        "FROM invoice_payments p JOIN invoices i ON i.invoice_id=p.invoice_id "
        "WHERE p.status=? ORDER BY p.id ASC", (PENDING_REVIEW,),
    )


async def invoice_summary():
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM invoices")
    counts = {UNPAID: 0, PARTIALLY_PAID: 0, PAID: 0, OVERDUE: 0, CANCELLED: 0, DRAFT: 0}
    outstanding = 0.0
    for row in rows:
        status = derive_status(
            row.get("status"), row.get("amount_paid", 0),
            row.get("total", 0), row.get("balance", 0), row.get("due_date"),
        )
        counts[status] = counts.get(status, 0) + 1
        if status not in (PAID, CANCELLED, DRAFT):
            outstanding += float(row.get("balance") or 0)
    proofs = await db.fetchone(
        "SELECT COUNT(*) c FROM invoice_payments WHERE status=?",
        (PENDING_REVIEW,),
    )
    return {
        "counts": counts, "outstanding": round(outstanding, 2),
        "pending_proofs": int((proofs or {}).get("c") or 0),
    }


def invoice_text(invoice):
    """Plain-text invoice body used in PDF, TXT and Telegram views."""
    invoice = invoice or {}
    customer = invoice.get("customer") or {}
    currency = invoice.get("currency") or ""
    status = STATUS_LABELS.get(invoice.get("status"), invoice.get("status") or "-")
    lines = [
        "🧾 DEIZZEN HOSTINTEL INVOICE",
        "━━━━━━━━━━━━━━━━━━━━━━━━",
        "🆔 Invoice number: %s" % (invoice.get("invoice_number") or "Not issued"),
        "🔖 Invoice reference: %s" % (invoice.get("invoice_id") or "-"),
        "📊 Status: %s" % status,
        "👤 Customer: %s" % owner_label(customer),
        "📅 Issue date: %s" % (invoice.get("issue_date") or "-"),
        "📅 Due date: %s" % (invoice.get("due_date") or "-"),
        "💱 Currency: %s" % currency,
        "",
        "📋 LINE ITEMS",
    ]
    for item in invoice.get("items") or []:
        lines.append(
            "%d. %s | Qty %s | Unit price %s %s | Line total %s %s" % (
                item.get("line_number") or 0, item.get("description") or "-",
                item.get("quantity"), currency, _money(item.get("unit_price")),
                currency, _money(item.get("line_total")),
            )
        )
    lines += [
        "",
        "💵 TOTALS",
        "💰 Subtotal: %s %s" % (currency, _money(invoice.get("subtotal"))),
        "🏷️ Discount%s: %s %s" % (
            (" (%s%%" % invoice.get("discount_value")) if invoice.get("discount_type") == "PERCENT"
             else (" (%s)" % invoice.get("discount_value")) if invoice.get("discount_type") == "FIXED" else "",
            currency, _money(invoice.get("discount_amount")),
        ),
        "🧾 Tax (%s%%): %s %s" % (
            invoice.get("tax_rate") or 0, currency, _money(invoice.get("tax_amount")),
        ),
        "💰 Total: %s %s" % (currency, _money(invoice.get("total"))),
        "✅ Amount paid: %s %s" % (currency, _money(invoice.get("amount_paid"))),
        "⏳ Outstanding balance: %s %s" % (currency, _money(invoice.get("balance"))),
    ]
    if invoice.get("notes"):
        lines += ["", "📝 Notes", str(invoice.get("notes"))]
    payments = invoice.get("payments") or []
    if payments:
        lines += ["", "💳 PAYMENT HISTORY"]
        for payment in payments:
            lines.append(
                "%s | %s | %s %s | reference %s | %s" % (
                    payment.get("payment_id"), payment.get("status"),
                    currency, _money(payment.get("amount")),
                    payment.get("reference") or "-",
                    str(payment.get("created_at") or "")[:19],
                )
            )
    if invoice.get("status") != CANCELLED:
        lines += ["", "💳 Payment information"]
        if invoice.get("payment_instructions"):
            lines.append(str(invoice.get("payment_instructions")))
        lines += [
            "Use the invoice number as the payment reference.",
            "No payment credentials are shown unless the administrator configures them.",
        ]
    return "\n".join(lines)


def invoice_txt(invoice, owner=None):
    """Branded plain-text invoice."""
    return append_branding(
        invoice_text(invoice), owner=owner or invoice.get("customer"),
        report_type="Invoice",
    )


async def build_invoice_pdf(invoice):
    """Generate the branded invoice PDF bytes."""
    from reports.pdf_report import text_report_pdf
    owner = invoice.get("customer") or await get_user_identity(
        invoice.get("customer_telegram_id"),
    )
    number = invoice.get("invoice_number") or invoice.get("invoice_id") or "draft"
    text = invoice_text(invoice)
    # PDF adds its own report information and footer branding.
    return text_report_pdf(
        "INVOICE %s" % number, text,
        target=str(owner_label(owner)),
        reference=number,
        owner=owner,
        scan_type="Invoice",
    )
