"""Server-side router for the Phase 1 Admin Panel feature callbacks."""
import logging

from bot.handlers import (
    emoji_ops, message_users, operations_ops, reporting_ops, system_admin,
    users_access, source_registry, invoice_admin, admin_messages,
)
from bot.keyboards.admin_kb import admin_features_menu, back_to_admin_menu, back_to_features
from bot.ui import design
from bot.ui.formatting import render
from bot.ui.presentation import admin_export_message
from security.audit import log_audit
from security.auth import (
    PERM_ADMIN_MGMT, PERM_AUDIT_LOGS, PERM_BACKUPS_RECOVERY,
    PERM_INVOICE_MGMT, PERM_MESSAGE_BROADCAST, PERM_NOTIFICATIONS,
    PERM_PROVIDER_CONFIG, PERM_REPORTS, PERM_REQUEST_APPROVAL,
    PERM_SCAN_CANCEL, PERM_SCAN_MGMT, PERM_SOURCE_MGMT, PERM_SYSTEM,
    PERM_SYSTEM_SETTINGS, PERM_USER_MGMT, has_permission, is_admin,
    is_primary_owner,
)

logger = logging.getLogger(__name__)


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def _denied(q, message="This account lacks the required permission."):
    await _screen(q, "\n".join([
        design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
        design.warning(message),
    ]), back_to_admin_menu())


async def _allow(q, tg_id, *perms):
    if is_primary_owner(tg_id):
        return True
    if not await is_admin(tg_id):
        await _denied(q, "Administrators only.")
        return False
    for perm in perms:
        if await has_permission(tg_id, perm):
            return True
    await _denied(q)
    return False


async def _decode_filter(q, token):
    """Decode an optional callback search token without silent fallback."""
    from reports.admin_export import AdminExportError, decode_admin_query
    try:
        return decode_admin_query(token), True
    except AdminExportError as exc:
        await _screen(q, "\n".join([
            design.category(design.GLYPH["bad"], "Filter Not Available"), "",
            design.warning(str(exc)[:300]),
        ]), back_to_admin_menu())
        return None, False


def _int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


async def route_admin(q, context, tg_id, data):
    """Handle one Phase 1 admin callback.  Return True when handled."""
    if not str(data or "").startswith("admin:"):
        return False
    ud = context.user_data if context is not None and getattr(context, "user_data", None) is not None else {}

    # ---- Shared Admin Panel data exports: CSV and Excel XLSX only ----
    if data.startswith("admin:export:"):
        parts = data.split(":")
        section = parts[2] if len(parts) > 2 else ""
        view = parts[3] if len(parts) > 3 else "overview"
        fmt = parts[4] if len(parts) > 4 else "xlsx"
        range_key = parts[5] if len(parts) > 5 and parts[5] else "all"
        query_token = parts[6] if len(parts) > 6 else None
        from reports.admin_export import export_permissions
        required = export_permissions(section, view)
        if not required:
            try:
                await log_audit(
                    tg_id, "admin_export_denied", "export",
                    "%s/%s" % (section, view),
                    "section=%s view=%s format=%s reason=unsupported_or_view_denied"
                    % (section, view, fmt), severity="WARNING",
                )
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            await _denied(q, "Unsupported administrative export section or view.")
            return True
        if not await _allow(q, tg_id, *required):
            try:
                await log_audit(
                    tg_id, "admin_export_denied", "export",
                    "%s/%s" % (section, view),
                    "section=%s view=%s format=%s reason=permission_denied"
                    % (section, view, fmt), severity="WARNING",
                )
            except Exception as e:
                logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
            return True
        if fmt not in ("xlsx", "csv"):
            await _screen(q, "\n".join([
                design.category(design.GLYPH["warning"], "Unsupported Export Format"), "",
                design.warning("Admin Panel exports support only Excel XLSX and CSV."),
            ]), back_to_admin_menu())
            return True
        from reports.admin_export import (
            AdminExportError, build_admin_export, decode_admin_query,
            export_permissions,
        )
        from bot.user_identity import get_user_identity
        query = None
        try:
            query = decode_admin_query(query_token)
            owner = await get_user_identity(tg_id)
            doc, filename, export_meta = await build_admin_export(
                section, view, fmt, owner=owner, range_key=range_key,
                query=query, return_meta=True,
            )
        except AdminExportError as exc:
            await _screen(q, "\n".join([
                design.category(design.GLYPH["bad"], "Export Not Available"), "",
                design.warning(str(exc)[:300]),
            ]), back_to_admin_menu())
            return True
        except Exception:
            logger.exception("Admin export failed for %s/%s", section, view)
            await _screen(q, "\n".join([
                design.category(design.GLYPH["bad"], "Export Not Available"), "",
                design.warning("The export could not be prepared. Try again later."),
            ]), back_to_admin_menu())
            return True
        try:
            await log_audit(
                tg_id, "admin_export_generated", "export", filename,
                "section=%s view=%s format=%s range=%s query_len=%d"
                % (section, view, fmt, range_key, len(query or "")),
            )
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        from bot.ui.delivery import send_document_with_controls
        try:
            await send_document_with_controls(
                q.message, doc, filename,
                controls=back_to_admin_menu(),
                info_text=admin_export_message(export_meta),
            )
        except Exception:
            logger.exception("Admin export delivery failed for %s/%s", section, view)
            await _screen(q, "\n".join([
                design.category(design.GLYPH["bad"], "Export Delivery Failed"), "",
                design.field("Section", section),
                design.field("Format", fmt.upper()),
                design.warning("Telegram did not accept the export file."),
                design.note("Try again later, or choose another format."),
            ]), back_to_admin_menu())
            return True
        return True

    # ---- Features menu & six sections ----
    if data == "admin:features":
        lines = [
            design.admin_signature("Features")[0], design.ADMIN_RULE,
            design.display("FEATURES"), "",
            design.note("Six administrative sections grouped under Features."),
        ]
        await _screen(q, "\n".join(lines), admin_features_menu())
        return True

    if data.startswith("admin:sec:"):
        section = data.split(":", 2)[2]
        if section == "overview":
            await operations_ops.overview_dashboard(q, tg_id)
            return True
        if section == "users":
            if not await _allow(q, tg_id, PERM_USER_MGMT, PERM_REQUEST_APPROVAL, PERM_ADMIN_MGMT):
                return True
            await users_access.dashboard(q, tg_id)
            return True
        if section == "sources":
            if not await _allow(q, tg_id, PERM_SOURCE_MGMT, PERM_SCAN_MGMT):
                return True
            await source_registry.dashboard(q, tg_id)
            return True
        if section == "scans":
            if not await _allow(q, tg_id, PERM_SCAN_MGMT):
                return True
            await operations_ops.scans_dashboard(q, tg_id)
            return True
        if section == "reports":
            if not await _allow(q, tg_id, PERM_REPORTS):
                return True
            await reporting_ops.dashboard(q, tg_id)
            return True
        if section == "system":
            if not await _allow(q, tg_id, PERM_SYSTEM, PERM_SYSTEM_SETTINGS):
                return True
            await system_admin.dashboard(q, tg_id)
            return True
        await operations_ops.overview_dashboard(q, tg_id)
        return True

    # ---- System Overview ----
    if data.startswith("admin:ov:"):
        if not await _allow(q, tg_id, PERM_SYSTEM, PERM_SYSTEM_SETTINGS):
            return True
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        if action == "alerts":
            if len(parts) > 3 and parts[3] == "resolve":
                await operations_ops.resolve_alerts(q, tg_id)
            else:
                await operations_ops.overview_alerts(q)
        elif action == "events":
            await operations_ops.overview_events(q)
        elif action == "activity":
            await operations_ops.overview_activity(q)
        elif action == "health":
            await operations_ops.overview_health(q)
        else:
            await operations_ops.overview_dashboard(q, tg_id)
        return True

    # ---- Scan & Operations ----
    if data.startswith("admin:ops:"):
        if not await _allow(q, tg_id, PERM_SCAN_MGMT, PERM_SCAN_CANCEL):
            return True
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        if action == "list":
            await operations_ops.show_scan_list(q, tg_id, parts[3] if len(parts) > 3 else "all",
                                                 _int(parts[4], 1) if len(parts) > 4 else 1)
        elif action == "detail":
            await operations_ops.show_scan_detail(q, tg_id, parts[3] if len(parts) > 3 else "")
        elif action == "cancel":
            await operations_ops.cancel_scan_admin(q, tg_id, parts[3] if len(parts) > 3 else "")
        elif action == "retry":
            await operations_ops.retry_scan_admin(q, tg_id, parts[3] if len(parts) > 3 else "")
        elif action == "bulk":
            if len(parts) > 3:
                await operations_ops.show_bulk_detail(q, tg_id, parts[3])
            else:
                await operations_ops.show_bulk_operations(q, tg_id)
        elif action == "workers":
            await operations_ops.show_workers(q, tg_id)
        elif action == "failures":
            await operations_ops.show_failures(q, tg_id)
        else:
            await operations_ops.scans_dashboard(q, tg_id)
        return True

    # ---- Reporting & Analytics ----
    if data.startswith("admin:rep:"):
        if not await _allow(q, tg_id, PERM_REPORTS):
            return True
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        arg = parts[3] if len(parts) > 3 else ""
        if action == "home":
            await reporting_ops.dashboard(q, tg_id, arg or "all")
        elif action == "analytics":
            await reporting_ops.analytics(q, tg_id, arg or "all")
        elif action == "scans":
            await reporting_ops.scan_statistics(q, tg_id, arg or "all")
        elif action == "users":
            await reporting_ops.user_analytics(q, tg_id, arg or "all")
        elif action == "sources":
            await reporting_ops.source_analytics(q, tg_id, arg or "all")
        elif action == "archive":
            await reporting_ops.report_archive(q, tg_id, _int(arg, 1))
        elif action == "generate":
            await reporting_ops.show_generation(q, tg_id, ud)
        elif action == "wizard":
            await reporting_ops.handle_wizard_callback(q, tg_id, ud, parts)
        elif action == "gen":
            fmt = parts[3] if len(parts) > 3 else "pdf"
            ref = parts[4] if len(parts) > 4 else ""
            await reporting_ops.prefill_generation(q, tg_id, ud, "HOST_SCAN", "scan:%s" % ref, fmt)
        elif action == "genimg":
            fmt = parts[3] if len(parts) > 3 else "pdf"
            ref = parts[4] if len(parts) > 4 else ""
            await reporting_ops.prefill_generation(q, tg_id, ud, "IMAGE_SCAN", "image:%s" % ref, fmt)
        elif action == "reexport":
            fmt = parts[3] if len(parts) > 3 else "pdf"
            ref = parts[4] if len(parts) > 4 else ""
            image = str(ref).startswith("IMG-")
            await reporting_ops.generate_export(q, tg_id, fmt, ref, image=image)
        elif action == "evidence":
            query_token = parts[4] if len(parts) > 4 else None
            raw_query, ok = await _decode_filter(q, query_token)
            if not ok:
                return True
            ev_query, ev_category = reporting_ops.parse_evidence_filter(raw_query)
            await reporting_ops.evidence_gallery(
                q, tg_id, _int(arg, 1), query=ev_query, category=ev_category,
            )
        elif action == "evsearch":
            ud["admin_rep_mode"] = "evidence_search"
            await _screen(q, "\n".join([
                design.admin_signature("Search Evidence")[0], design.ADMIN_RULE,
                design.display("SEARCH EVIDENCE"), "",
                design.note("Send a target, filename, evidence ID or image reference."),
            ]))
        elif action == "ev":
            await reporting_ops.evidence_detail(q, tg_id, arg)
        elif action == "evimg":
            await reporting_ops.send_evidence_image(q, tg_id, arg)
        elif action == "templates":
            await reporting_ops.show_templates(q, tg_id)
        elif action == "tpl":
            if len(parts) > 3 and parts[3] == "toggle":
                await reporting_ops.toggle_template_option(q, tg_id, ":".join(parts[4:]))
            else:
                await reporting_ops.show_templates(q, tg_id)
        elif action == "exports":
            await reporting_ops.show_exports(q, tg_id, _int(arg, 1))
        elif action == "schedules":
            await reporting_ops.show_schedules(q, tg_id)
        elif action == "schedule":
            sub = parts[3] if len(parts) > 3 else ""
            schedule_id = parts[4] if len(parts) > 4 else ""
            if sub == "add":
                ud["admin_rep_mode"] = "schedule_add"
                await reporting_ops.schedule_add_prompt(q)
            elif sub == "toggle":
                await reporting_ops.toggle_schedule(q, tg_id, schedule_id)
            elif sub == "edit":
                ud["admin_rep_mode"] = "schedule_edit:%s" % schedule_id
                await reporting_ops.edit_schedule_prompt(q, tg_id, schedule_id)
            elif sub == "delete":
                await reporting_ops.schedule_delete_confirm(q, tg_id, schedule_id)
            elif sub == "delete_confirm":
                await reporting_ops.delete_schedule(q, tg_id, schedule_id)
            else:
                await reporting_ops.show_schedules(q, tg_id)
        else:
            await reporting_ops.dashboard(q, tg_id)
        return True

    # ---- System Administration ----
    if data.startswith("admin:sys:"):
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        sub = parts[3] if len(parts) > 3 else ""
        arg = parts[4] if len(parts) > 4 else ""

        if action == "config" and sub == "emoji":
            if not await _allow(q, tg_id, PERM_SYSTEM_SETTINGS, PERM_SYSTEM):
                return True
            await emoji_ops.dashboard(q, tg_id)
            return True
        if action == "emoji":
            if not await _allow(q, tg_id, PERM_SYSTEM_SETTINGS, PERM_SYSTEM):
                return True
            if sub == "list":
                await emoji_ops.list_mappings(q, tg_id, _int(arg, 1) if arg else 1)
            elif sub == "cats":
                await emoji_ops.categories(q, tg_id)
            elif sub == "cat":
                await emoji_ops.show_category(q, tg_id, ":".join(parts[4:]))
            elif sub == "search":
                ud["admin_emoji_mode"] = "search"
                await emoji_ops.search_prompt(q)
            elif sub == "add":
                ud["admin_emoji_mode"] = "add"
                await emoji_ops.show_add_prompt(q)
            elif sub == "preview":
                await emoji_ops.preview(q, tg_id)
            elif sub == "validate":
                await emoji_ops.validate(q, tg_id)
            elif sub == "history":
                await emoji_ops.history(q, tg_id)
            elif sub == "keyhistory":
                await emoji_ops.history(q, tg_id, ":".join(parts[4:]))
            elif sub == "restore":
                await emoji_ops.restore(q, tg_id)
            elif sub == "view":
                await emoji_ops.show_mapping(q, tg_id, ":".join(parts[4:]))
            elif sub == "toggle":
                await emoji_ops.toggle(q, tg_id, ":".join(parts[4:]))
            elif sub == "edit":
                key = ":".join(parts[4:])
                ud["admin_emoji_mode"] = "emoji:" + key
                await emoji_ops.edit_prompt(q, key, "emoji")
            elif sub == "editlabel":
                key = ":".join(parts[4:])
                ud["admin_emoji_mode"] = "label:" + key
                await emoji_ops.edit_prompt(q, key, "label")
            elif sub == "editdesc":
                key = ":".join(parts[4:])
                ud["admin_emoji_mode"] = "description:" + key
                await emoji_ops.edit_prompt(q, key, "description")
            else:
                await emoji_ops.dashboard(q, tg_id)
            return True

        if action == "settings":
            if not await _allow(q, tg_id, PERM_SYSTEM_SETTINGS, PERM_SYSTEM):
                return True
            await system_admin.general_config(q, tg_id)
            return True
        # Every System Administration action checks its own permission here,
        # before any screen builder runs.
        from security.auth import PERM_DATABASE_OPS
        if action in ("security", "app"):
            if not await _allow(q, tg_id, PERM_SYSTEM_SETTINGS, PERM_SYSTEM):
                return True
        if action in ("providers", "prov"):
            if not await _allow(q, tg_id, PERM_PROVIDER_CONFIG, PERM_SYSTEM):
                return True
        elif action in ("notifications", "ann", "annote", "notifpol", "nd", "ntpl"):
            if not await _allow(q, tg_id, PERM_NOTIFICATIONS, PERM_SYSTEM):
                return True
        elif action == "db":
            if not await _allow(q, tg_id, PERM_DATABASE_OPS, PERM_SYSTEM):
                return True
        elif action == "backups":
            if not await _allow(q, tg_id, PERM_BACKUPS_RECOVERY, PERM_SYSTEM):
                return True
        elif action == "retention":
            if not await _allow(q, tg_id, PERM_DATABASE_OPS, PERM_SYSTEM_SETTINGS, PERM_SYSTEM):
                return True
        elif action in ("maintenance", "maint"):
            if not await _allow(q, tg_id, PERM_DATABASE_OPS, PERM_SYSTEM):
                return True
        if action == "setedit":
            if not await _allow(q, tg_id, PERM_SYSTEM_SETTINGS, PERM_SYSTEM):
                return True
            key = sub
            ud["admin_sys_mode"] = "setting:" + key
            await system_admin.setting_prompt(q, key)
            return True
        if action == "security":
            await system_admin.security_policies(q, tg_id)
            return True
        if action == "providers":
            await system_admin.providers_screen(q, tg_id)
            return True
        if action == "prov":
            if sub == "view":
                await system_admin.provider_detail(q, tg_id, arg)
            elif sub == "toggle":
                await system_admin.toggle_provider(q, tg_id, arg)
            elif sub == "test":
                await system_admin.test_provider(q, tg_id, arg)
            else:
                await system_admin.providers_screen(q, tg_id)
            return True
        if action == "notifications":
            await system_admin.notifications_screen(q, tg_id)
            return True
        if action == "ann":
            if sub == "add":
                ud["admin_sys_mode"] = "announcement"
                await system_admin.announcement_prompt(q)
            elif sub == "toggle":
                await system_admin.toggle_announcement(q, tg_id, ":".join(parts[4:]))
            elif sub == "send":
                await system_admin.send_announcement(q, context, tg_id, ":".join(parts[4:]))
            else:
                await system_admin.announcements(q, tg_id)
            return True
        if action == "annote":
            await system_admin.admin_notifications(q, tg_id)
            return True
        if action == "notifpol":
            if sub == "toggle":
                await system_admin.toggle_policy(q, tg_id, ":".join(parts[4:]))
            else:
                await system_admin.user_policies(q, tg_id)
            return True
        if action == "nd":
            if sub == "retry":
                await system_admin.retry_delivery(q, context, tg_id, ":".join(parts[4:]))
            else:
                await system_admin.delivery_history(q, tg_id, _int(sub, 1) if sub else 1)
            return True
        if action == "ntpl":
            if sub == "toggle":
                await system_admin.toggle_template(q, tg_id, ":".join(parts[4:]))
            else:
                await system_admin.notification_templates(q, tg_id)
            return True
        if action == "audit":
            if not await _allow(q, tg_id, PERM_AUDIT_LOGS, PERM_SYSTEM):
                return True
            if sub == "search":
                filter_key = arg or "all"
                range_key = parts[5] if len(parts) > 5 else "all"
                ud["admin_sys_mode"] = "audit:%s:%s" % (filter_key, range_key)
                await _screen(q, "\n".join([
                    design.admin_signature("Search Audit Logs")[0], design.ADMIN_RULE,
                    design.display("SEARCH AUDIT LOGS"), "",
                    design.note("Send an actor ID, action, target or detail keyword."),
                ]))
            else:
                page = _int(parts[4], 1) if len(parts) > 4 else 1
                range_key = parts[5] if len(parts) > 5 else "all"
                query_token = parts[6] if len(parts) > 6 else None
                query, ok = await _decode_filter(q, query_token)
                if not ok:
                    return True
                await system_admin.audit_logs(
                    q, tg_id, sub or "all", page, query=query, range_key=range_key,
                )
            return True
        if action == "db":
            await system_admin.database_screen(q, tg_id)
            return True
        if action == "backups":
            if sub == "create":
                await system_admin.create_backup_and_show(q, tg_id)
            elif sub == "verify":
                await system_admin.verify_backup_action(q, tg_id, arg)
            elif sub == "download":
                await system_admin.download_backup(q, tg_id, arg)
            elif sub == "restore":
                if arg == "confirm":
                    await system_admin.restore_execute(q, tg_id, ":".join(parts[5:]))
                else:
                    await system_admin.restore_confirm(q, tg_id, sub if False else arg)
            else:
                await system_admin.backups_screen(q, tg_id)
            return True
        if action == "retention":
            if sub == "preview":
                await system_admin.retention_preview(q, tg_id, arg)
            elif sub == "run":
                await system_admin.retention_run(q, tg_id, arg)
            else:
                await system_admin.retention_screen(q, tg_id)
            return True
        if action == "maintenance":
            await system_admin.maintenance_screen(q, tg_id)
            return True
        if action == "maint":
            if sub == "stale":
                if arg == "confirm":
                    await system_admin.maintenance_stale_confirm(q, tg_id)
                else:
                    await system_admin.maintenance_stale(q, tg_id)
            elif sub == "queue":
                await system_admin.maintenance_queue(q, tg_id)
            elif sub == "storage":
                await system_admin.maintenance_storage(q, tg_id)
            elif sub == "workers":
                if arg == "confirm":
                    await system_admin.maintenance_workers_confirm(q, tg_id)
                else:
                    await system_admin.maintenance_workers(q, tg_id)
            else:
                await system_admin.maintenance_screen(q, tg_id)
            return True
        if action == "app":
            await system_admin.app_screen(q, tg_id)
            return True
        # Any other admin:sys -> dashboard
        await system_admin.dashboard(q, tg_id)
        return True

    # ---- Users & Access ----
    if data.startswith("admin:ua:"):
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        if action in ("admins", "perms"):
            if not await _allow(q, tg_id, PERM_ADMIN_MGMT, PERM_USER_MGMT):
                return True
        elif not await _allow(q, tg_id, PERM_USER_MGMT, PERM_REQUEST_APPROVAL):
            return True
        if action == "pending":
            await users_access.show_pending(q, tg_id, _int(parts[3], 1) if len(parts) > 3 else 1, context=context)
        elif action == "list":
            await users_access.show_user_list(q, tg_id, parts[3] if len(parts) > 3 else "ALL",
                                              _int(parts[4], 1) if len(parts) > 4 else 1, context=context)
        elif action == "user":
            await users_access.show_user_profile(q, tg_id, _int(parts[3], 0), context=context)
        elif action == "search":
            ud["admin_ua_mode"] = "search"
            await users_access.show_search_prompt(q)
        elif action == "searchpage":
            page = _int(parts[3], 1)
            ud["admin_ua_page"] = page
            await users_access.show_search_results(q, tg_id, ud.get("admin_ua_query") or "", page, context=context)
        elif action == "select":
            await users_access.toggle_selection(q, tg_id, _int(parts[3], 0),
                                                parts[4] if len(parts) > 4 else "PENDING",
                                                _int(parts[5], 1) if len(parts) > 5 else 1, context=context)
        elif action == "selectpage":
            await users_access.select_page(q, tg_id, parts[3] if len(parts) > 3 else "PENDING",
                                           _int(parts[4], 1) if len(parts) > 4 else 1, context=context)
        elif action == "selectall":
            await users_access.select_all_matching(q, tg_id, parts[3] if len(parts) > 3 else "PENDING", context=context)
        elif action == "clear":
            await users_access.clear_selection(q, tg_id, context=context)
        elif action == "bulk":
            decision = parts[3] if len(parts) > 3 else ""
            if decision in ("approve", "reject"):
                if decision == "approve":
                    if not await _allow(q, tg_id, PERM_REQUEST_APPROVAL, PERM_USER_MGMT):
                        return True
                await users_access.bulk_confirm(q, tg_id, decision, context=context)
            elif decision == "confirm":
                await users_access.bulk_execute(q, tg_id, parts[4] if len(parts) > 4 else "", context=context)
            else:
                status = _sel_scope(context, tg_id)
                await users_access.show_user_list(q, tg_id, status, 1, context=context)
        elif action == "act":
            action_name = parts[3] if len(parts) > 3 else ""
            target = _int(parts[4], 0) if len(parts) > 4 else 0
            if action_name in ("reject_reason", "block_reason",
                               "suspend_reason", "extend_suspension"):
                await users_access.prompt_action(q, context, tg_id, action_name, target)
            else:
                await users_access.perform_individual(q, tg_id, action_name, target)
        elif action == "activity":
            await users_access.show_activity(q, tg_id, _int(parts[3], 0) if len(parts) > 3 else None)
        elif action == "admins":
            if len(parts) > 3 and parts[3] == "add":
                await users_access.prompt_admin_add(q, context, tg_id)
            elif len(parts) > 3 and parts[3] == "perms":
                await users_access.prompt_admin_perms(q, context, tg_id, _int(parts[4], 0))
            elif len(parts) > 3 and parts[3] == "role":
                await users_access.change_role(q, tg_id, _int(parts[4], 0), parts[5] if len(parts) > 5 else "delegated")
            elif len(parts) > 3 and parts[3] == "revoke":
                await users_access.revoke_admin(q, tg_id, _int(parts[4], 0))
            elif len(parts) > 3 and parts[3] == "history":
                await system_admin.audit_logs(q, tg_id, "admin", 1)
            else:
                await users_access.show_admins(q, tg_id)
        elif action == "perms":
            await users_access.show_permissions(q, tg_id)
        else:
            await users_access.dashboard(q, tg_id)
        return True

    # ---- Source Registry ----
    if data.startswith("admin:src:"):
        if not await _allow(q, tg_id, PERM_SOURCE_MGMT, PERM_SCAN_MGMT):
            return True
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        if action == "home":
            await source_registry.dashboard(q, tg_id)
        elif action == "view":
            query_token = parts[5] if len(parts) > 5 else None
            query, ok = await _decode_filter(q, query_token)
            if not ok:
                return True
            await source_registry.show_view(
                q, tg_id, parts[3] if len(parts) > 3 else "all",
                _int(parts[4], 1) if len(parts) > 4 else 1,
                context=context, query=query,
            )
        elif action == "sort":
            view = parts[3] if len(parts) > 3 else "all"
            sort = parts[4] if len(parts) > 4 else "newest"
            query_token = parts[5] if len(parts) > 5 else None
            query, ok = await _decode_filter(q, query_token)
            if not ok:
                return True
            ud["admin_src_sort"] = sort
            await source_registry.show_view(
                q, tg_id, view, 1, context=context, query=query, sort=sort,
            )
        elif action == "detail":
            await source_registry.show_detail(q, tg_id, _int(parts[3], 0))
        elif action == "search":
            ud["admin_src_mode"] = True
            await source_registry.search_prompt(q)
        elif action == "duplicates":
            await source_registry.show_duplicates(q, tg_id, _int(parts[3], 0) if len(parts) > 3 else None)
        elif action == "merge":
            await source_registry.merge_duplicate(q, tg_id, _int(parts[3], 0), _int(parts[4], 0))
        elif action == "dismiss":
            await source_registry.dismiss_duplicate(q, tg_id, ":".join(parts[3:]))
        elif action == "verify":
            await source_registry.reverify_source(q, tg_id, _int(parts[3], 0))
        else:
            await source_registry.dashboard(q, tg_id)
        return True

    # ---- Invoice management (new callbacks + main dashboard) ----
    if data == "admin:invoices":
        if not await _allow(q, tg_id, PERM_INVOICE_MGMT):
            return True
        await invoice_admin.dashboard(q, tg_id)
        return True
    if data.startswith("admin:invx:"):
        if not await _allow(q, tg_id, PERM_INVOICE_MGMT):
            return True
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        if action == "status":
            await invoice_admin.status_list(q, tg_id, parts[3] if len(parts) > 3 else "draft",
                                            _int(parts[4], 1) if len(parts) > 4 else 1)
        elif action == "payments":
            await invoice_admin.payment_records(q, tg_id, _int(parts[3], 1) if len(parts) > 3 else 1)
        elif action == "history":
            await invoice_admin.invoice_history(q, tg_id, _int(parts[3], 1) if len(parts) > 3 else 1)
        elif action == "edit":
            await invoice_admin.edit_prompt(q, context, tg_id, parts[3] if len(parts) > 3 else "")
        elif action == "send":
            await invoice_admin.send_to_customer(q, context, tg_id, parts[3] if len(parts) > 3 else "")
        else:
            await invoice_admin.dashboard(q, tg_id)
        return True

    # ---- Message Users ----
    if data == "admin:message":
        if not await _allow(q, tg_id, PERM_MESSAGE_BROADCAST, PERM_USER_MGMT):
            return True
        await message_users.dashboard(q, context, tg_id)
        return True
    if data.startswith("admin:msg:"):
        parts = data.split(":")
        action = parts[2] if len(parts) > 2 else ""
        # Existing single-recipient callbacks stay with admin_messages.
        if action in ("compose", "document", "reports", "sendreport", "retry", "search",
                      "cancel"):
            return False
        if action == "history":
            if not await _allow(q, tg_id, PERM_MESSAGE_BROADCAST, PERM_USER_MGMT):
                return True
            if len(parts) > 3 and parts[3] == "failed":
                await admin_messages.show_admin_delivery_history(q, 1, status="FAILED")
            elif len(parts) > 3 and parts[3] == "page":
                await admin_messages.show_admin_delivery_history(q, _int(parts[4], 1))
            else:
                await admin_messages.show_admin_delivery_history(q, 1)
            return True
        if not await _allow(q, tg_id, PERM_MESSAGE_BROADCAST, PERM_USER_MGMT):
            return True
        if action == "one":
            await message_users.picker(q, tg_id, _int(parts[3], 1) if len(parts) > 3 else 1)
        elif action == "user":
            await admin_messages.show_admin_user_message_menu(q, tg_id, _int(parts[3], 0))
        elif action == "selected":
            await message_users.selected_overview(q, tg_id)
        elif action == "selsearch":
            ud["admin_msg_mode"] = "select_search"
            await message_users.select_search_prompt(q)
        elif action == "seltoggle":
            await message_users.select_toggle(q, tg_id, _int(parts[3], 0))
        elif action == "selrem":
            from bot.handlers.message_users import _selected
            _selected.setdefault(tg_id, set()).discard(_int(parts[3], 0))
            await message_users.selected_overview(q, tg_id)
        elif action == "selclear":
            from bot.handlers.message_users import _selected
            _selected.pop(tg_id, None)
            await message_users.selected_overview(q, tg_id)
        elif action == "selsend":
            await message_users.broadcast_prompt(q, context, tg_id, "selected")
        elif action == "all":
            await message_users.all_eligible_confirm(q, tg_id)
        elif action == "status":
            if len(parts) > 3:
                await message_users.status_confirm(q, tg_id, parts[3])
            else:
                await message_users.status_menu(q, tg_id)
        elif action == "group":
            if len(parts) > 3:
                await message_users.group_confirm(q, tg_id, parts[3])
            else:
                await message_users.group_screen(q, tg_id)
        elif action == "bcast":
            scope = ":".join(parts[3:]) or "all"
            ud["admin_msg_mode"] = "broadcast"
            await message_users.broadcast_prompt(q, context, tg_id, scope)
        elif action == "bcast_send":
            await message_users.send_broadcast(q, context, tg_id)
        elif action == "bcast_media_send":
            await message_users.send_broadcast_media(q, context, tg_id)
        elif action == "report":
            await message_users.report_picker(q, tg_id)
        elif action == "report_pick":
            await message_users.select_broadcast_report(q, context, tg_id, parts[3] if len(parts) > 3 else "")
        elif action == "report_scope_menu":
            await message_users.report_scope_menu(q, context, tg_id)
        elif action == "report_scope":
            await message_users.preview_broadcast_report(q, context, tg_id, ":".join(parts[3:]))
        elif action == "report_send":
            await message_users.send_broadcast_report(q, context, tg_id)
        elif action == "batches":
            await message_users.batches_screen(q, tg_id)
        elif action == "batch":
            await message_users.batch_detail(q, tg_id, parts[3] if len(parts) > 3 else "")
        elif action == "templates":
            await message_users.templates_screen(q, tg_id)
        elif action == "tpl":
            sub = parts[3] if len(parts) > 3 else ""
            if sub == "add":
                ud["admin_msg_mode"] = "template_add"
                await message_users.template_add_prompt(q)
            elif sub == "toggle":
                await message_users.template_toggle(q, tg_id, parts[4] if len(parts) > 4 else "")
            elif sub == "use":
                await message_users.template_use(q, context, tg_id, parts[4] if len(parts) > 4 else "")
            else:
                await message_users.templates_screen(q, tg_id)
        else:
            await message_users.dashboard(q, context, tg_id)
        return True

    return False


def _sel_scope(context, tg_id):
    try:
        sel = users_access._sel(context, tg_id)
        scope = sel.get("scope") or "PENDING|"
        return scope.split("|", 1)[0] or "PENDING"
    except Exception:
        return "PENDING"
