"""Text and document input for menu v3 flows.

Conversation state lives in ``context.user_data["v3_flow"]``.  Flows:
- req: new user request (category → subject → description → reference → preview)
- import_paste / import_upload: preview, then confirm or cancel
- proof: payment proof (amount → evidence)
- tz: change timezone
- search: search my reports
- adm_req_reply: administrator reply to a request
- adm_payment_info: administrator sets payment instructions
"""
import logging

from telegram import Update
from telegram.ext import ContextTypes

from bot.menu_v3.common import (
    render, keyboard, btn, encode, decode, PER_PAGE, paginate,
)
from bot.menu_v3 import user as u
from database.db import get_db, now_iso

logger = logging.getLogger(__name__)


async def _reply_screen(update, text, markup):
    await update.message.reply_text(
        render(text), parse_mode="HTML", reply_markup=markup,
        disable_web_page_preview=True,
    )


async def _clear_flow(context):
    user_data = getattr(context, "user_data", None)
    if user_data is not None:
        user_data.pop("v3_flow", None)


def _flow(context):
    user_data = getattr(context, "user_data", None)
    if user_data is None:
        return None
    flow = user_data.get("v3_flow")
    return flow if isinstance(flow, dict) else None


# --- Request flow -----------------------------------------------------------

async def _request_after_description(update, context, flow):
    if flow.get("reference"):
        return await _request_preview(update, context, flow)
    flow["step"] = "reference"
    context.user_data["v3_flow"] = flow
    lines = [
        "✉️ NEW REQUEST",
        "",
        "4️⃣ Reference (optional)",
        "👉 Type a scan or invoice reference, or tap ⏭️ Skip.",
    ]
    await _reply_screen(update, "\n".join(lines), keyboard([
        btn("⏭️ Skip", "v3:req:skipref"),
        btn("❌ Cancel", "v3:req:cancel"),
    ]))
    return True


async def _request_preview(update, context, flow):
    flow["step"] = "preview"
    context.user_data["v3_flow"] = flow
    lines = [
        "✉️ REQUEST PREVIEW",
        "",
        "1️⃣ Category: %s %s" % (u._request_icon(flow.get("category")), flow.get("category")),
        "2️⃣ Subject: %s" % flow.get("subject"),
        "3️⃣ Description: %s" % flow.get("description"),
        "4️⃣ Reference: %s" % (flow.get("reference") or "-"),
        "",
        "👉 Press ✅ Send to submit, ✏️ Edit to change it, or ❌ Cancel.",
    ]
    await _reply_screen(update, "\n".join(lines), keyboard([
        btn("✅ Send", "v3:req:send"),
        btn("✏️ Edit", "v3:req:edit"),
        btn("❌ Cancel", "v3:req:cancel"),
    ]))
    return True


async def submit_request_from_flow(context, tg_id, flow):
    """Persist the request from the flow and alert the team.  Returns the row."""
    from bot.handlers.requests import create_request
    from bot.menu_v3.alerts import alert_user, alert_admins
    row = await create_request(
        tg_id, flow.get("category") or "GENERAL",
        flow.get("subject") or "", flow.get("description") or "",
        reference=flow.get("reference") or None,
    )
    request_id = (row or {}).get("request_id")
    username = ""
    try:
        from security.auth import get_user
        user_row = await get_user(tg_id) or {}
        username = str(user_row.get("username") or "").strip().lstrip("@")
    except Exception:
        username = ""
    who = ("@%s" % username) if username else str(tg_id)
    alerts = await alert_admins(
        "request_received", "New request %s" % request_id,
        "%s · %s" % (flow.get("category"), str(flow.get("subject"))[:80]),
        "🎫 NEW REQUEST\n🆔 %s\n🛠️ %s\n📝 %s\n📄 %s\n👤 %s\n🆔 User: %s\n\n👉 Open Admin Panel → Messages → Request Inbox." % (
            request_id, flow.get("category"), flow.get("subject"),
            str(flow.get("description") or "")[:500], who, tg_id),
        dedupe_key="v3_admin_request:%s" % request_id,
        ref_type="request", ref_id=request_id,
    )
    await alert_user(
        tg_id, "request_received", "Request %s received" % request_id,
        "%s · %s" % (flow.get("category"), str(flow.get("subject"))[:80]),
        "✅ REQUEST SENT\n🎫 %s\n🛠️ %s\n📝 %s\n\n👉 The team will reply in this chat." % (
            request_id, flow.get("category"), flow.get("subject")),
        dedupe_key="v3_request_submitted:%s" % request_id,
        ref_type="request", ref_id=request_id, category=u.centre.USER_REQUESTS,
    )
    if isinstance(row, dict):
        row["_admin_alerts"] = alerts
    return row


# --- Payment proof ----------------------------------------------------------

async def _submit_payment_proof(update, context, tg_id, flow, reference=None,
                                proof_file_id=None):
    invoice_id = flow.get("invoice_id")
    amount = flow.get("amount")
    from bot.menu_v3.alerts import alert_admins
    try:
        payment = await u.inv.submit_payment_proof(
            invoice_id, tg_id, float(amount),
            reference=reference, proof_file_id=proof_file_id,
        )
    except Exception as exc:
        await _clear_flow(context)
        lines = [
            "⚠️ PROOF NOT SUBMITTED",
            "",
            "❗ %s" % str(exc)[:300],
            "👉 Open the invoice and try again, or press ❓ Ask About This.",
        ]
        await _reply_screen(update, "\n".join(lines), keyboard(
            [btn("🧾 My Invoices", "v3:inv:all:1")],
        ))
        return True
    await _clear_flow(context)
    invoice = await u.inv.get_invoice_for_user(invoice_id, tg_id)
    await alert_admins(
        "payment_proof_submitted", "Payment proof waiting review",
        "%s · %s %s" % (invoice_id, (invoice or {}).get("currency") or "",
                        "%.2f" % float(amount or 0)),
        "⏳ NEW PAYMENT PROOF\n🧾 Invoice: %s\n💵 Amount: %s %.2f\n🆔 User: %s\n\n👉 Open Admin Panel → Invoices → Proofs." % (
            invoice_id, (invoice or {}).get("currency") or "", float(amount or 0), tg_id),
        dedupe_key="v3_proof:%s" % (payment or {}).get("payment_id", invoice_id),
        ref_type="invoice", ref_id=invoice_id,
    )
    lines = [
        "⏳ PAYMENT PROOF UNDER REVIEW",
        "",
        "🧾 Invoice: %s" % ((invoice or {}).get("invoice_number") or invoice_id),
        "💵 Amount: %s %.2f" % ((invoice or {}).get("currency") or "", float(amount or 0)),
        "📤 Proof: %s" % ("screenshot received" if proof_file_id else (reference or "submitted")),
        "",
        "ℹ️ The invoice is not marked paid until an administrator approves the proof.",
        "👉 You will get a Telegram alert when it is approved or rejected.",
    ]
    await _reply_screen(update, "\n".join(lines), keyboard(
        [btn("🧾 Back to Invoice", "v3:inv:view:%s" % invoice_id)],
    ))
    return True


# --- Import -----------------------------------------------------------------

async def preview_import_text(update, context, tg_id, filename, raw):
    from bot import importing
    try:
        preview = await importing.preview_import(tg_id, "hosts", filename, raw)
    except importing.ImportValidationError as exc:
        await _clear_flow(context)
        lines = [
            "⚠️ IMPORT FAILED",
            "",
            "❗ %s" % str(exc),
            "👉 Fix the list and try again, or open ℹ️ Format Help.",
        ]
        await _reply_screen(update, "\n".join(lines), keyboard(
            [btn("📥 Import", "v3:import"), btn("ℹ️ Format Help", "v3:import:help")],
        ))
        return True
    except Exception:
        logger.exception("v3 import preview failed")
        await _clear_flow(context)
        lines = [
            "⚠️ IMPORT FAILED",
            "",
            "❗ The import preview could not be prepared.",
            "👉 Nothing was stored. Try again.",
        ]
        await _reply_screen(update, "\n".join(lines), keyboard(
            [btn("📥 Import", "v3:import")],
        ))
        return True
    context.user_data["v3_import_pending"] = {
        "module_key": "hosts", "filename": filename, "raw": raw,
    }
    await _clear_flow(context)
    lines = [
        "📥 IMPORT PREVIEW",
        "",
        "✅ %d valid · 🔁 %d duplicates · ❌ %d invalid" % (
            preview.get("accepted_rows", 0), preview.get("duplicate_rows", 0),
            preview.get("rejected_rows", 0)),
        "📄 Source: %s" % (preview.get("filename") or "pasted text"),
        "",
    ]
    invalid = [i for i in preview.get("items") or []
               if i.get("validation_status") == "REJECTED"]
    if invalid:
        lines.append("❌ Invalid lines:")
        for item in invalid[:10]:
            lines.append("- %s — %s" % (item.get("raw_value") or "-",
                                        item.get("validation_message") or "invalid"))
        if len(invalid) > 10:
            lines.append("  … and %d more invalid lines." % (len(invalid) - 10))
        lines.append("")
    lines.append("👉 Press ✅ Import to store it, or ❌ Cancel to stop.")
    await _reply_screen(update, "\n".join(lines), keyboard([
        btn("✅ Import", "v3:import:confirm"),
        btn("❌ Cancel", "v3:import:cancel"),
    ]))
    return True


# --- Main entry points ------------------------------------------------------

async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE, text):
    """Handle one text message for an armed menu v3 flow.  True when consumed."""
    flow = _flow(context)
    if not flow:
        return False
    text = str(text or "").strip()
    tg_id = update.effective_user.id
    kind = flow.get("kind")

    if kind == "req":
        if not text:
            return True
        step = flow.get("step")
        if step == "subject":
            flow["subject"] = text[:160]
            flow["step"] = "description"
            context.user_data["v3_flow"] = flow
            lines = [
                "✉️ NEW REQUEST",
                "",
                "1️⃣ Category: %s %s" % (u._request_icon(flow.get("category")), flow.get("category")),
                "2️⃣ Subject: %s" % flow.get("subject"),
                "3️⃣ Description",
                "",
                "👉 Type the full description as your next message.",
            ]
            await _reply_screen(update, "\n".join(lines), keyboard([
                btn("❌ Cancel", "v3:req:cancel"),
            ]))
            return True
        if step == "description":
            flow["description"] = text[:3500]
            return await _request_after_description(update, context, flow)
        if step == "reference":
            flow["reference"] = text[:120]
            return await _request_preview(update, context, flow)
        return True

    if kind == "import_paste":
        return await preview_import_text(
            update, context, tg_id, "pasted text", text.encode("utf-8"))

    if kind == "proof":
        if not text:
            return True
        step = flow.get("step")
        if step == "amount":
            try:
                amount = float(text.replace(",", "").strip())
                if amount <= 0:
                    raise ValueError
            except ValueError:
                await _reply_screen(update, "\n".join([
                    "⚠️ INVALID AMOUNT", "",
                    "❗ Type a positive number, such as 25.00.",
                    "👉 👉 Try again or cancel below.",
                ]), keyboard([btn("❌ Cancel", "v3:inv:view:%s" % flow.get("invoice_id"))]))
                return True
            flow["amount"] = amount
            flow["step"] = "evidence"
            context.user_data["v3_flow"] = flow
            invoice = await u.inv.get_invoice_for_user(flow.get("invoice_id"), tg_id)
            lines = [
                "📤 SEND PAYMENT PROOF",
                "",
                "🧾 Invoice: %s" % ((invoice or {}).get("invoice_number") or flow.get("invoice_id")),
                "💵 Amount: %s" % ("%.2f" % amount),
                "3️⃣ Evidence",
                "",
                "👉 Send a screenshot or document, or type the payment reference.",
            ]
            await _reply_screen(update, "\n".join(lines), keyboard([
                btn("❌ Cancel", "v3:inv:view:%s" % flow.get("invoice_id")),
            ]))
            return True
        if step == "evidence":
            return await _submit_payment_proof(update, context, tg_id, flow,
                                               reference=text[:200])
        return True

    if kind == "tz":
        from zoneinfo import ZoneInfo
        try:
            ZoneInfo(text)
        except Exception:
            await _reply_screen(update, "\n".join([
                "⚠️ INVALID TIMEZONE", "",
                "❗ %s is not a valid timezone name." % text[:60],
                "👉 Use a name such as UTC, Europe/Nairobi or America/New_York.",
            ]), keyboard([btn("❌ Cancel", "v3:acct:settings")]))
            return True
        db = await get_db()
        settings = await u.get_user_settings(tg_id)
        if settings.get("_exists"):
            await db.execute(
                "UPDATE user_settings SET timezone=?, updated_at=? WHERE user_telegram_id=?",
                (text, now_iso(), tg_id),
            )
        else:
            await db.insert("user_settings", {
                "user_telegram_id": tg_id, "alerts_enabled": 1,
                "timezone": text, "updated_at": now_iso(),
            })
        await _clear_flow(context)
        await _reply_screen(update, "\n".join([
            "✅ TIMEZONE SAVED", "",
            "🌍 Timezone: %s" % text,
            "👉 Open Settings to change another option.",
        ]), keyboard([btn("⚙️ Settings", "v3:acct:settings")]))
        return True

    if kind == "search":
        await _clear_flow(context)
        token = encode(text[:120])
        items = u._all_items(await u._scan_rows(tg_id), await u._image_rows(tg_id))
        query = text.lower()
        matches = [
            item for item in items
            if query in " ".join(str(item.get(k) or "") for k in
                                 ("target", "job_id", "kind", "status")).lower()
        ]
        shown, page, pages, total = paginate(matches, 1)
        lines = ["🔎 SEARCH RESULTS", "🔤 Query: %s" % u.safe_text(text[:120]),
                 "📊 %d matches" % total, ""]
        buttons = []
        if not shown:
            lines += ["📭 No reports match this search.",
                      "👉 Try another search or open All Reports."]
            buttons += [btn("🔎 Search Again", "v3:acct:search"),
                        btn("🗂️ All Reports", "v3:acct:reports:1")]
        for item in shown:
            lines.append("- %s · %s · %s" % (
                u._type_title(item["kind"])[1], item["target"],
                u._status_mark(item["status"])))
            cb = ("v3:acct:card:%s" % item["job_id"] if item["source"] == "scan"
                  else "image:open:%s" % item["job_id"])
            buttons.append(btn("📄 %s" % str(item["target"])[:26], cb))
        pager = u.pager_row("v3:acct:search:%s" % token, page, pages)
        await _reply_screen(update, "\n".join(lines),
                            keyboard(buttons, pager=pager))
        return True

    if kind == "adm_req_reply":
        request_id = flow.get("request_id")
        status = flow.get("status") or "RESOLVED"
        from bot.handlers.requests import respond_request
        from bot.menu_v3.alerts import alert_user
        try:
            row = await respond_request(request_id, tg_id, text, status=status)
        except Exception as exc:
            await _clear_flow(context)
            await _reply_screen(update, "\n".join([
                "⚠️ REPLY NOT SENT", "",
                "❗ %s" % str(exc)[:200],
                "👉 Open the request and try again.",
            ]), keyboard([btn("🎫 Request Inbox", "v3:admin:reqinbox:open:1")]))
            return True
        await _clear_flow(context)
        await alert_user(
            (row or {}).get("user_telegram_id"), "request_answered",
            "Request %s %s" % (request_id, status.title()),
            str(text)[:200],
            "✉️ REQUEST UPDATE\n🎫 %s\n🟢 %s\n💬 %s\n\n👉 Open Send Request to read the reply." % (
                request_id, status.title(), str(text)[:300]),
            dedupe_key="v3_req_reply:%s:%s" % (request_id, now_iso()),
            ref_type="request", ref_id=request_id,
            category=u.centre.USER_REQUESTS,
        )
        lines = [
            "✅ REPLY SENT", "",
            "🎫 %s · 🟢 %s" % (request_id, status.title()),
            "💬 %s" % text[:300],
        ]
        await _reply_screen(update, "\n".join(lines), keyboard([
            btn("🎫 Request Inbox", "v3:admin:reqinbox:open:1"),
            btn("📄 Open Request", "v3:admin:req:%s" % request_id),
        ]))
        return True

    if kind == "adm_payment_info":
        db = await get_db()
        value = text[:2000]
        existing = await db.fetchone(
            "SELECT key FROM system_settings WHERE key='payment_instructions'")
        if existing:
            await db.execute(
                "UPDATE system_settings SET value=?, updated_at=? WHERE key='payment_instructions'",
                (value, now_iso()),
            )
        else:
            await db.insert("system_settings", {
                "key": "payment_instructions", "value": value, "updated_at": now_iso(),
            })
        await _clear_flow(context)
        lines = [
            "✅ PAYMENT INSTRUCTIONS SAVED", "",
            "💳 Users now see these instructions under How to Pay.",
            "📝 %s" % value[:400],
        ]
        await _reply_screen(update, "\n".join(lines), keyboard([
            btn("⚙️ System", "v3:admin:sys"),
        ], menu="v3:admin"))
        return True

    return False


async def handle_document(update: Update, context: ContextTypes.DEFAULT_TYPE):
    """Handle a document or photo while an import or proof flow is armed."""
    flow = _flow(context)
    if not flow:
        return False
    kind = flow.get("kind")
    message = update.effective_message
    tg_id = update.effective_user.id
    if kind == "import_upload":
        document = getattr(message, "document", None)
        if document is None:
            await _reply_screen(update, "\n".join([
                "⚠️ FILE NOT RECEIVED", "",
                "❗ Send a .txt or .csv file as a document.",
                "👉 Or paste the list with 📋 Paste List.",
            ]), keyboard([btn("📋 Paste List", "v3:import:paste"),
                          btn("❌ Cancel", "v3:import")]))
            return True
        from bot import importing
        if int(getattr(document, "file_size", 0) or 0) > importing.MAX_FILE_BYTES:
            await _clear_flow(context)
            await _reply_screen(update, "\n".join([
                "⚠️ FILE TOO LARGE", "",
                "❗ Maximum file size is %d KB." % (importing.MAX_FILE_BYTES // 1024),
                "👉 Split the file and upload it again.",
            ]), keyboard([btn("📥 Import", "v3:import")]))
            return True
        try:
            telegram_file = await context.bot.get_file(document.file_id)
            raw = bytes(await telegram_file.download_as_bytearray())
        except Exception:
            logger.exception("v3 import download failed")
            await _clear_flow(context)
            await _reply_screen(update, "\n".join([
                "⚠️ DOWNLOAD FAILED", "",
                "❗ The file could not be downloaded from Telegram.",
                "👉 Upload the file again.",
            ]), keyboard([btn("📥 Import", "v3:import")]))
            return True
        return await preview_import_text(
            update, context, tg_id,
            getattr(document, "file_name", None) or "import.txt", raw)
    if kind == "proof" and flow.get("step") == "evidence":
        document = getattr(message, "document", None)
        photos = getattr(message, "photo", None) or []
        proof_file_id = None
        if document is not None:
            proof_file_id = document.file_id
        elif photos:
            proof_file_id = photos[-1].file_id
        if not proof_file_id:
            return False
        return await _submit_payment_proof(update, context, tg_id, flow,
                                           proof_file_id=proof_file_id)
    return False
