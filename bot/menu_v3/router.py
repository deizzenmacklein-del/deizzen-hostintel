"""Callback and input router for the rebuilt menu system (menu v3)."""
import logging

from bot.menu_v3.common import answer, error_page, show, btn, keyboard, clear_input_state
from bot.menu_v3 import user as u
from bot.menu_v3 import admin as a
from bot.menu_v3 import flows

logger = logging.getLogger(__name__)


def _stack(context):
    user_data = getattr(context, "user_data", None)
    if user_data is None:
        return None
    stack = user_data.get("v3_nav")
    if not isinstance(stack, list):
        stack = []
        user_data["v3_nav"] = stack
    return stack


def _record(context, data):
    stack = _stack(context)
    if stack is None or not data or data == "v3:back":
        return
    if not stack or stack[-1] != data:
        stack.append(data)
        del stack[:-30]


def _pop_target(context, data="v3:back"):
    """Go one screen back in the menu v3 history."""
    stack = _stack(context)
    default = "v3:menu"
    if isinstance(stack, list) and stack and str(stack[-1]).startswith("v3:admin"):
        default = "v3:admin"
    elif str(data or "").startswith("v3:admin"):
        default = "v3:admin"
    if stack is None or not stack:
        return default
    if stack and stack[-1] == data:
        stack.pop()
    elif stack:
        popped = stack.pop()
        if not stack:
            return "v3:admin" if str(popped).startswith("v3:admin") else "v3:menu"
    if stack:
        return stack[-1]
    return default


_FLOW_ACTIONS = {
    "v3:req:send", "v3:req:edit", "v3:req:cancel", "v3:import:confirm",
    "v3:import:cancel",
}


def _keeps_flow(data):
    data = str(data or "")
    if data in _FLOW_ACTIONS:
        return True
    if data.startswith("v3:req:skipref"):
        return True
    return False


async def menu_v3_router(update, context, chat_id=None):
    q = update.callback_query
    await answer(q)
    data = str(q.data or "")
    tg_id = q.from_user.id
    if not _keeps_flow(data):
        clear_input_state(context)
    if data == "v3:back":
        target = _pop_target(context)
        await dispatch_v3(q, context, tg_id, target)
        return
    _record(context, data)
    await dispatch_v3(q, context, tg_id, data)


async def dispatch_v3(q, context, tg_id, data):
    parts = data.split(":")
    action = parts[1] if len(parts) > 1 else "menu"
    try:
        if action == "menu":
            await u.screen_user_menu(q, context, tg_id)
            return
        if action == "back":
            target = _pop_target(context)
            if target != data:
                await dispatch_v3(q, context, tg_id, target)
            else:
                await u.screen_user_menu(q, context, tg_id)
            return

        # --- User screens ---
        if action == "acct":
            sub = parts[2] if len(parts) > 2 else ""
            if sub == "":
                await u.screen_account(q, context, tg_id)
            elif sub == "latest":
                await u.screen_latest_scan(q, context, tg_id)
            elif sub == "days":
                await u.screen_days(q, context, tg_id, parts[3] if len(parts) > 3 else 7,
                                    parts[4] if len(parts) > 4 else 1)
            elif sub == "reports":
                await u.screen_reports(q, context, tg_id, parts[3] if len(parts) > 3 else 1)
            elif sub == "images":
                await u.screen_images(q, context, tg_id, parts[3] if len(parts) > 3 else 1)
            elif sub == "search":
                token = parts[3] if len(parts) > 3 else ""
                page = parts[4] if len(parts) > 4 else 1
                await u.screen_search(q, context, tg_id, token, page)
            elif sub == "t":
                await u.screen_target(q, context, tg_id, parts[3] if len(parts) > 3 else "")
            elif sub == "type":
                await u.screen_type_scans(
                    q, context, tg_id, parts[3] if len(parts) > 3 else "",
                    parts[4] if len(parts) > 4 else "HOST_SCAN",
                    parts[5] if len(parts) > 5 else 1)
            elif sub == "card":
                await u.screen_scan_card(q, context, tg_id, parts[3] if len(parts) > 3 else "")
            elif sub == "again":
                await u.screen_scan_again(q, context, tg_id, parts[3] if len(parts) > 3 else "")
            elif sub == "profile":
                await u.screen_profile(q, context, tg_id)
            elif sub == "settings":
                await u.screen_settings(q, context, tg_id)
            elif sub == "alerts":
                await u.toggle_alerts(q, context, tg_id)
            elif sub == "tz":
                user_data = getattr(context, "user_data", None)
                if user_data is not None:
                    user_data["v3_flow"] = {"kind": "tz"}
                await show(q, "\n".join([
                    "🌍 TIMEZONE",
                    "",
                    "👉 Send a timezone name such as UTC, Africa/Nairobi or America/New_York.",
                ]), keyboard([btn("❌ Cancel", "v3:acct:settings")], back="v3:acct:settings"))
            else:
                await u.screen_account(q, context, tg_id)
            return

        if action == "notif":
            sub = parts[2] if len(parts) > 2 else "all"
            if sub == "view":
                notif_id = int(parts[3]) if len(parts) > 3 else 0
                mode = parts[4] if len(parts) > 4 else "all"
                page = parts[5] if len(parts) > 5 else 1
                admin_ctx = len(parts) > 6 and parts[6] == "a"
                await u.screen_notification_detail(q, context, tg_id, notif_id, mode,
                                                   page, admin_ctx)
                return
            if sub == "dismiss":
                notif_id = int(parts[3]) if len(parts) > 3 else 0
                mode = parts[4] if len(parts) > 4 else "all"
                page = parts[5] if len(parts) > 5 else 1
                admin_ctx = len(parts) > 6 and parts[6] == "a"
                await u.dismiss_notification(q, context, tg_id, notif_id, mode, page,
                                             admin_ctx)
                return
            if sub == "readall":
                await u.mark_all_read(q, context, tg_id, "all", 1)
                return
            page = parts[3] if len(parts) > 3 else 1
            await u.screen_notifications(q, context, tg_id, sub, page)
            return

        if action == "import":
            sub = parts[2] if len(parts) > 2 else ""
            if sub == "":
                await u.screen_import(q, context, tg_id)
            elif sub == "upload":
                await u.screen_import_upload(q, context, tg_id)
            elif sub == "paste":
                await u.screen_import_paste(q, context, tg_id)
            elif sub == "help":
                await u.screen_import_help(q, context, tg_id)
            elif sub == "past":
                await u.screen_import_past(q, context, tg_id, parts[3] if len(parts) > 3 else 1)
            elif sub == "rec":
                await u.screen_import_record(q, context, tg_id,
                                             parts[3] if len(parts) > 3 else "")
            elif sub == "scan":
                await u.scan_imported(q, context, tg_id, parts[3] if len(parts) > 3 else "")
            elif sub == "cancel":
                user_data = getattr(context, "user_data", None)
                if user_data is not None:
                    user_data.pop("v3_import_pending", None)
                    user_data.pop("v3_flow", None)
                await u.screen_import(q, context, tg_id)
            elif sub == "confirm":
                await confirm_import(q, context, tg_id)
            else:
                await u.screen_import(q, context, tg_id)
            return

        if action == "help":
            sub = parts[2] if len(parts) > 2 else ""
            if sub == "":
                await u.screen_help(q, context, tg_id)
            elif sub == "commands":
                await u.screen_help_commands(q, context, tg_id)
            elif sub == "scan":
                await u.screen_help_scan(q, context, tg_id)
            elif sub == "problems":
                await u.screen_help_problems(q, context, tg_id)
            elif sub == "problem":
                await u.screen_help_problem(q, context, tg_id, parts[3] if len(parts) > 3 else "")
            elif sub in ("whatsapp", "telegram", "phone"):
                await u.screen_help_contact(q, context, tg_id, sub)
            elif sub == "report":
                await u.start_request_flow(q, context, tg_id, category="TECHNICAL")
            else:
                await u.screen_help(q, context, tg_id)
            return

        if action == "req":
            await handle_request_callback(q, context, tg_id, data)
            return

        if action == "inv":
            await handle_invoice_callback(q, context, tg_id, data)
            return

        if action == "admin":
            await handle_admin_callback(q, context, tg_id, data)
            return
    except Exception:
        logger.exception("menu v3 callback failed: %s", data)
        text, markup = error_page(
            "Action Failed", "The action did not complete.",
            "Open the main menu and try again.",
        )
        try:
            await show(q, text, markup)
        except Exception:
            pass
        return
    await u.screen_user_menu(q, context, tg_id)


async def confirm_import(q, context, tg_id):
    from bot import importing
    user_data = getattr(context, "user_data", None) or {}
    pending = user_data.get("v3_import_pending")
    if not pending:
        text, markup = error_page(
            "No Import Pending", "There is no preview waiting for confirmation.",
            "Upload a file or paste a list first.",
            back="v3:import",
        )
        await show(q, text, markup)
        return
    user_data.pop("v3_import_pending", None)
    try:
        record = await importing.run_import(
            tg_id, pending.get("module_key") or "hosts",
            pending.get("filename") or "import.txt", pending.get("raw") or b"",
        )
    except Exception as exc:
        text, markup = error_page(
            "Import Failed", str(exc)[:300],
            "Check the list or open Format Help, then try again.",
            back="v3:import",
        )
        await show(q, text, markup)
        return
    await u.screen_import_result(q, context, tg_id, record)


async def handle_request_callback(q, context, tg_id, data):
    parts = data.split(":")
    sub = parts[2] if len(parts) > 2 else "open"
    if sub in ("new", "edit", "skipref", "send", "cat", "cancel"):
        from bot.menu_v3.alerts import alert_admins
        from bot.menu_v3 import flows as _flows
        if sub == "new":
            await u.start_request_flow(q, context, tg_id)
            return
        if sub == "cat":
            category = parts[3] if len(parts) > 3 else "GENERAL"
            await u.start_request_flow(q, context, tg_id, category=category)
            return
        if sub == "cancel":
            await u.cancel_request_flow(q, context, tg_id)
            return
        if sub == "edit":
            flow = (getattr(context, "user_data", None) or {}).get("v3_flow") or {}
            await u.start_request_flow(q, context, tg_id,
                                       category=flow.get("category") or "GENERAL",
                                       reference=flow.get("reference"))
            return
        if sub == "skipref":
            flow = (getattr(context, "user_data", None) or {}).get("v3_flow") or {}
            flow["reference"] = None
            flow["step"] = "preview"
            (context.user_data or {})["v3_flow"] = flow
            await u.screen_request_preview(q, context, tg_id, flow)
            return
        if sub == "send":
            flow = (getattr(context, "user_data", None) or {}).get("v3_flow") or {}
            if not flow.get("description"):
                text, markup = error_page(
                    "Request Incomplete", "The request has no description yet.",
                    "Press ✏️ Edit or start a new request.",
                    menu="v3:menu",
                )
                await show(q, text, markup)
                return
            try:
                row = await _flows.submit_request_from_flow(context, tg_id, flow)
            except Exception as exc:
                text, markup = error_page(
                    "Request Not Sent", str(exc)[:200],
                    "Try again in a minute.",
                    menu="v3:menu",
                )
                await show(q, text, markup)
                return
            (getattr(context, "user_data", None) or {}).pop("v3_flow", None)
            lines = u._request_card(row)
            lines += ["", "✅ Request sent and saved."]
            alerts = row.get("_admin_alerts") or {}
            queued = int(alerts.get("queued") or 0)
            stored = int(alerts.get("stored") or 0)
            if queued > 0:
                lines.append("📣 The team was notified. You will get a reply in this chat.")
            elif stored > 0:
                lines.append("⚠️ The team alert did not go through live.")
                lines.append("👉 The request is saved in the request inbox. Open it below to check the status.")
            else:
                lines.append("⚠️ The team alert did not reach an administrator.")
                lines.append("👉 The request is saved. Open it below or use Help & Contact.")
            await show(q, "\n".join(lines), keyboard([
                btn("📄 Open Request", "v3:req:view:%s" % row.get("request_id")),
                btn("🎫 My Requests", "v3:req:open:1"),
            ]))
            return
    if sub == "view":
        await u.screen_request_detail(q, context, tg_id, parts[3] if len(parts) > 3 else "")
        return
    mode = sub if sub in ("open", "resolved", "all") else "open"
    await u.screen_requests(q, context, tg_id, mode, parts[3] if len(parts) > 3 else 1)


async def handle_invoice_callback(q, context, tg_id, data):
    parts = data.split(":")
    sub = parts[2] if len(parts) > 2 else "all"
    if sub in ("unpaid", "paid", "overdue", "all"):
        await u.screen_invoices(q, context, tg_id, sub, parts[3] if len(parts) > 3 else 1)
        return
    if sub == "view":
        await u.screen_invoice_detail(q, context, tg_id, parts[3] if len(parts) > 3 else "",
                                      parts[4] if len(parts) > 4 else 1,
                                      parts[5] if len(parts) > 5 else "all")
        return
    if sub == "pdf":
        await u.send_invoice_pdf(q, context, tg_id, parts[3] if len(parts) > 3 else "")
        return
    if sub == "howto":
        await u.screen_invoice_howto(q, context, tg_id, parts[3] if len(parts) > 3 else "")
        return
    if sub == "ask":
        invoice_id = parts[3] if len(parts) > 3 else ""
        invoice = await u.inv.get_invoice_for_user(invoice_id, tg_id)
        if not invoice:
            text, markup = error_page(
                "Invoice Not Found", "That invoice does not belong to this account.",
                "Open My Invoices and choose one of your own invoices.",
            )
            await show(q, text, markup)
            return
        await u.start_request_flow(
            q, context, tg_id, category="INVOICE",
            reference=invoice.get("invoice_number") or invoice.get("invoice_id"))
        return
    if sub == "proof":
        invoice_id = parts[3] if len(parts) > 3 else ""
        invoice = await u.inv.get_invoice_for_user(invoice_id, tg_id)
        if not invoice:
            text, markup = error_page(
                "Invoice Not Found", "That invoice does not belong to this account.",
                "Open My Invoices and choose one of your own invoices.",
            )
            await show(q, text, markup)
            return
        balance = float(invoice.get("balance") or 0)
        if balance <= 0.004:
            text, markup = error_page(
                "No Balance Due", "This invoice has no outstanding balance.",
                "Open the invoice to view its payments.",
                back="v3:inv:view:%s" % invoice_id,
            )
            await show(q, text, markup)
            return
        user_data = getattr(context, "user_data", None)
        if user_data is not None:
            user_data["v3_flow"] = {
                "kind": "proof", "step": "amount", "invoice_id": invoice_id,
            }
        lines = [
            "📤 SEND PAYMENT PROOF",
            "",
            "🧾 Invoice: %s" % (invoice.get("invoice_number") or invoice_id),
            "💵 Balance due: %s %.2f" % (invoice.get("currency") or "", balance),
            "",
            "1️⃣ Amount",
            "👉 Type the amount you paid, for example %.2f." % balance,
            "ℹ️ Proof stays under review until an administrator approves it.",
        ]
        await show(q, "\n".join(lines), keyboard(
            [btn("❌ Cancel", "v3:inv:view:%s" % invoice_id)],
            back="v3:inv:view:%s" % invoice_id,
        ))
        return
    await u.screen_invoices(q, context, tg_id, "all", 1)


async def handle_admin_callback(q, context, tg_id, data):
    parts = data.split(":")
    sub = parts[2] if len(parts) > 2 else ""
    if sub == "":
        await a.screen_admin_menu(q, context, tg_id)
        return
    if sub == "ov":
        await a.screen_admin_overview(q, context, tg_id)
        return
    if sub == "acct":
        await a.screen_admin_account(q, context, tg_id)
        return
    if sub == "notif":
        action = parts[3] if len(parts) > 3 else "all"
        if action == "readall":
            await u.mark_all_read(q, context, tg_id, "all", 1, True)
            return
        if action in ("view", "dismiss"):
            try:
                notif_id = int(parts[4]) if len(parts) > 4 else 0
            except (TypeError, ValueError):
                notif_id = 0
            mode = parts[5] if len(parts) > 5 else "all"
            page = parts[6] if len(parts) > 6 else 1
            if action == "view":
                await u.screen_notification_detail(
                    q, context, tg_id, notif_id, mode, page, True)
            else:
                await u.dismiss_notification(
                    q, context, tg_id, notif_id, mode, page, True)
            return
        await a.screen_admin_notifications(
            q, context, tg_id, action,
            parts[4] if len(parts) > 4 else 1)
        return
    if sub == "users":
        await a.screen_admin_users(
            q, context, tg_id, parts[3] if len(parts) > 3 else "pending",
            parts[4] if len(parts) > 4 else 1)
        return
    if sub == "usearch":
        if not await a._allowed(q, tg_id, "user_management", "request_approval"):
            return
        user_data = getattr(context, "user_data", None)
        if user_data is not None:
            user_data["v3_flow"] = {"kind": "adm_user_search"}
        await show(q, "\n".join([
            "🔎 SEARCH USERS",
            "",
            "👉 Send a name, username or Telegram ID as your next message.",
        ]), keyboard([btn("❌ Cancel", "v3:admin:users:pending:1")], menu="v3:admin"))
        return
    if sub == "user":
        await a.screen_admin_user(q, context, tg_id, parts[3] if len(parts) > 3 else 0)
        return
    if sub == "uact":
        await a.screen_admin_user_activity(q, context, tg_id, parts[3] if len(parts) > 3 else 0)
        return
    if sub == "uconf":
        await a.screen_admin_user_confirm(
            q, context, tg_id, parts[3] if len(parts) > 3 else "",
            parts[4] if len(parts) > 4 else 0)
        return
    if sub == "udoa":
        await a.screen_admin_user_do(
            q, context, tg_id, parts[3] if len(parts) > 3 else "",
            parts[4] if len(parts) > 4 else 0)
        return
    if sub == "regh":
        await a.screen_registry(q, context, tg_id, parts[3] if len(parts) > 3 else 1)
        return
    if sub == "reg":
        await a.screen_registry_root(q, context, tg_id, parts[3] if len(parts) > 3 else "",
                                     parts[4] if len(parts) > 4 else 1)
        return
    if sub == "regf":
        if len(parts) > 3:
            await a.screen_registry(q, context, tg_id, 1, parts[3])
        else:
            await a.screen_registry_filter(q, context, tg_id)
        return
    if sub == "regsearch":
        if not await a._allowed(q, tg_id, "source_management", "scan_management"):
            return
        user_data = getattr(context, "user_data", None)
        if user_data is not None:
            user_data["v3_flow"] = {"kind": "adm_reg_search"}
        await show(q, "\n".join([
            "🔎 SEARCH HOST REGISTRY",
            "",
            "👉 Send a host or domain to search as your next message.",
        ]), keyboard([btn("❌ Cancel", "v3:admin:regh:1")], menu="v3:admin"))
        return
    if sub == "regexp":
        rest = parts[3:]
        if rest and rest[0] == "subs":
            fmt = "subs:%s" % (rest[1] if len(rest) > 1 else "xlsx")
        else:
            fmt = rest[0] if rest else "menu"
        await a.send_registry_export(q, context, tg_id, fmt)
        return
    if sub == "sexp":
        job_id = parts[3] if len(parts) > 3 else ""
        fmt = parts[4] if len(parts) > 4 else "xlsx"
        await a.send_scan_export(q, context, tg_id, job_id, fmt)
        return
    if sub == "host":
        await a.screen_host_detail(q, context, tg_id, parts[3] if len(parts) > 3 else 0)
        return
    if sub == "scans":
        await a.screen_admin_scans(
            q, context, tg_id, parts[3] if len(parts) > 3 else "running",
            parts[4] if len(parts) > 4 else 1)
        return
    if sub == "an":
        await a.screen_admin_analytics(q, context, tg_id, parts[3] if len(parts) > 3 else 7)
        return
    if sub == "anexp":
        await a.send_analytics_export(q, context, tg_id, parts[3] if len(parts) > 3 else 7)
        return
    if sub == "sys":
        if len(parts) > 3 and parts[3] == "pay":
            if len(parts) > 4 and parts[4] == "edit":
                await a.start_payment_edit(q, context, tg_id)
            else:
                await a.screen_payment_instructions(q, context, tg_id)
            return
        await a.screen_system(q, context, tg_id)
        return
    if sub == "inv":
        await a.screen_admin_invoices(q, context, tg_id)
        return
    if sub == "msg":
        await a.screen_admin_messages(q, context, tg_id)
        return
    if sub == "reqinbox":
        await a.screen_request_inbox(
            q, context, tg_id, parts[3] if len(parts) > 3 else "open",
            parts[4] if len(parts) > 4 else 1)
        return
    if sub == "req":
        if len(parts) > 3 and parts[3] == "reply" and len(parts) > 4:
            await a.start_request_reply(
                q, context, tg_id, parts[4], parts[5] if len(parts) > 5 else "RESOLVED")
        else:
            await a.screen_admin_request(q, context, tg_id,
                                         parts[3] if len(parts) > 3 else "")
        return
    await a.screen_admin_menu(q, context, tg_id)


# --- Legacy callbacks from old messages ------------------------------------

LEGACY_NOTIF_CATEGORY = {
    "USER_REQUESTS": "requests",
    "DISCOVERY_UPDATES": "scans",
    "REGISTERED_HOSTS": "scans",
    "SYSTEM": "all",
}


def legacy_target(data):
    """Map an old callback to the matching new screen callback, or None."""
    data = str(data or "")
    if data == "user:usermenu":
        return "v3:menu"
    if data in ("admin:full", "admin:menu"):
        return "v3:admin"
    if data == "user:account":
        return "v3:acct"
    if data == "user:help":
        return "v3:help"
    if data == "user:notifications":
        return "v3:notif:all:1"
    if data in ("user:invoices", "user:invoices:history"):
        return "v3:inv:all:1"
    if data.startswith("user:invoices:page:"):
        return "v3:inv:all:%s" % (data.rsplit(":", 1)[-1] or "1")
    if data.startswith("invoice:"):
        parts = data.split(":")
        kind = parts[1] if len(parts) > 1 else ""
        invoice_id = parts[2] if len(parts) > 2 else ""
        return {
            "view": "v3:inv:view:%s" % invoice_id,
            "payinfo": "v3:inv:howto:%s" % invoice_id,
            "pdf": "v3:inv:pdf:%s" % invoice_id,
            "proof": "v3:inv:proof:%s" % invoice_id,
            "payments": "v3:inv:view:%s" % invoice_id,
        }.get(kind)
    if data in ("user:history", "user:reports", "user:reports:export",
                "user:history:export"):
        return "v3:acct:reports:1"
    if data.startswith("user:history:page:"):
        return "v3:acct:reports:%s" % (data.rsplit(":", 1)[-1] or "1")
    if data == "user:reports:search":
        return "v3:acct:search"
    if data.startswith("user:reports:page:"):
        return "v3:acct:reports:%s" % data.split(":")[3] if len(data.split(":")) > 3 else "v3:acct:reports:1"
    if data.startswith("user:reports"):
        return "v3:acct:reports:1"
    if data.startswith("import:"):
        parts = data.split(":")
        action = parts[1] if len(parts) > 1 else "menu"
        if action == "history":
            return "v3:import:past:%s" % (parts[2] if len(parts) > 2 else "1")
        if action == "view":
            return "v3:import:rec:%s" % (parts[2] if len(parts) > 2 else "")
        if action in ("scan", "discover"):
            return "v3:import:scan:%s" % (parts[2] if len(parts) > 2 else "")
        return "v3:import"
    if data == "request:send":
        return "v3:req:new"
    if data.startswith("request:view:"):
        return "v3:req:view:%s" % data.split(":", 2)[2]
    if data.startswith("request:mine"):
        page = data.rsplit(":", 1)[-1] if data.count(":") >= 2 else "1"
        if not str(page).isdigit():
            page = "1"
        return "v3:req:all:%s" % page
    if data.startswith("notif:"):
        payload = data.split(":", 1)[1]
        parts = payload.split(":")
        head = parts[0]
        if head in ("MENU", "ALL"):
            return "v3:notif:all:1"
        if head == "readall":
            return "v3:notif:readall"
        if head in ("view", "read"):
            return "v3:notif:view:%s:all:1" % (parts[1] if len(parts) > 1 else "0")
        if head == "p":
            category = parts[1] if len(parts) > 1 else "ALL"
            mode = LEGACY_NOTIF_CATEGORY.get(category, "all")
            page = parts[2] if len(parts) > 2 else "1"
            if len(parts) > 3 and parts[3] == "1":
                mode = "unread"
            return "v3:notif:%s:%s" % (mode, page)
        return "v3:notif:%s:1" % LEGACY_NOTIF_CATEGORY.get(head, "all")
    return None


async def handle_legacy_callback(q, context, tg_id, data):
    """Open the matching new screen for a button in an old message."""
    target = legacy_target(data)
    if not target:
        return False
    await answer(q)
    if target.startswith("v3:admin") and not await _is_admin(tg_id):
        text, markup = error_page(
            "Administrator Only",
            "Administrators only. You do not have permission to access this section.",
            "Open the main menu and use your user tools.", menu="v3:menu",
        )
        await show(q, text, markup)
        return True
    _record(context, target)
    await dispatch_v3(q, context, tg_id, target)
    return True


async def _is_admin(tg_id):
    try:
        from security.auth import is_admin
        return await is_admin(tg_id)
    except Exception:
        return False


# --- Text / document input --------------------------------------------------

async def menu_v3_text_router(update, context, text):
    """Handle menu v3 text flows.  True when the message was consumed."""
    from telegram import InlineKeyboardButton, InlineKeyboardMarkup
    user_data = getattr(context, "user_data", None) or {}
    stripped = str(text or "").strip()
    if stripped.lower() in {"back", "⬅️ back", "main menu", "🏠 main menu",
                            "menu", "cancel", "/cancel", "/start", "home"}:
        clear_input_state(context)
        await update.message.reply_text(
            "🏠 MAIN MENU",
            reply_markup=InlineKeyboardMarkup(
                [[InlineKeyboardButton("🏠 Main Menu", callback_data="v3:menu")]]),
            parse_mode="HTML",
        )
        return True
    flow = user_data.get("v3_flow")
    if isinstance(flow, dict):
        kind = flow.get("kind")
        tg_id = update.effective_user.id
        if kind == "adm_user_search":
            user_data.pop("v3_flow", None)
            body, markup = await a.screen_admin_user_search_results(update, tg_id, text)
            await update.message.reply_text(
                flows.render(body), parse_mode="HTML", reply_markup=markup,
                disable_web_page_preview=True,
            )
            return True
        if kind == "adm_reg_search":
            user_data.pop("v3_flow", None)
            body, markup = await _registry_search_screen(tg_id, text)
            await update.message.reply_text(
                flows.render(body), parse_mode="HTML", reply_markup=markup,
                disable_web_page_preview=True,
            )
            return True
        if await flows.handle_text(update, context, text):
            return True
    if user_data.get("v3_search_reports"):
        user_data.pop("v3_search_reports", None)
    return False


async def _registry_search_screen(tg_id, query):
    rows = await a._registry_rows("all")
    ql = str(query or "").lower()
    matches = [r for r in rows if ql in str(r.get("host") or "").lower()]
    lines = [
        "🔎 REGISTRY SEARCH",
        "",
        "🔤 Query: %s · 📊 %d hosts" % (a.safe_text(query), len(matches)),
        "",
    ]
    buttons = [
        btn("🔎 Search Again", "v3:admin:regsearch"),
        btn("🗄️ Host Registry", "v3:admin:regh:1"),
    ]
    if not matches:
        lines += ["📭 No registry hosts match this search.", "👉 Try another host or open Host Registry."]
    for row in matches[:20]:
        lines.append("- 🖥️ %s · 🆔 #%s" % (row.get("host"), row.get("registry_number")))
        buttons.append(btn("🖥️ %s" % str(row.get("host"))[:32],
                           "v3:admin:host:%s" % row.get("registry_number")))
    return "\n".join(lines), keyboard(buttons, menu="v3:admin")


async def menu_v3_document_router(update, context):
    return await flows.handle_document(update, context)


class _MessageQuery:
    """A callback-query stand-in that sends a new message instead of editing."""

    def __init__(self, message, user, ctx, callback="v3:menu"):
        self.message = message
        self.from_user = user
        self.context = ctx
        self.data = callback

    async def answer(self, *args, **kwargs):
        return True

    async def edit_message_text(self, text, reply_markup=None, **kwargs):
        return await self.message.reply_text(
            text, reply_markup=reply_markup,
            parse_mode=kwargs.get("parse_mode", "HTML"),
            disable_web_page_preview=True,
        )

    async def edit_message_reply_markup(self, reply_markup=None):
        return True


async def open_screen(message, context, tg_id, callback):
    """Open a menu v3 screen as a fresh message (used by commands)."""
    user = getattr(message, "from_user", None)
    if user is None:
        class _User:
            id = tg_id
        user = _User()
    query = _MessageQuery(message, user, context, callback)
    await dispatch_v3(query, context, tg_id, callback)
