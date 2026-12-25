"""Admin Features 06 — System Administration (except Emoji Management, which
lives in bot.handlers.emoji_ops)."""
from bot.ui.emoji import get as _emoji_get
import json
import logging
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from bot import app_info
from bot.keyboards.admin_kb import (
    feature_section_menu, submenu_kb, admin_export_items, admin_export_row,
)
from bot.operations import new_id
from bot.ui import design
from bot.ui.formatting import render
from database.db import get_db, now_iso
from security.audit import log_audit
from security.auth import (
    PERM_AUDIT_LOGS, PERM_BACKUPS_RECOVERY, PERM_DATABASE_OPS,
    PERM_NOTIFICATIONS, PERM_PROVIDER_CONFIG, PERM_SYSTEM_SETTINGS,
    has_permission, is_admin, is_primary_owner,
)

logger = logging.getLogger(__name__)

PROVIDERS = [
    ("ipinfo", "IPinfo", "IPINFO_TOKEN"),
    ("abuseipdb", "AbuseIPDB", "ABUSEIPDB_KEY"),
    ("shodan", "Shodan", "SHODAN_KEY"),
    ("virustotal", "VirusTotal", "VIRUSTOTAL_KEY"),
    ("securitytrails", "SecurityTrails", "SECURITYTRAILS_KEY"),
]

SETTING_DEFS = {
    "app_name": ("Application name", "str", "DEIZZEN HOSTINTEL"),
    "branding_signature": ("Brand signature", "str", (_emoji_get('ui.powered_deizen_001_a1b45e', '⚡') + " POWERED BY DEIZEN 001")),
    "timezone": ("Timezone", "timezone", "UTC"),
    "registration_enabled": ("Registration enabled", "bool", "true"),
    "scanner_default_mode": ("Scanner default mode", "choice:auto,custom", "auto"),
    "scanner_default_timeout": ("Scanner default timeout (s)", "int:1:120", "15"),
    "scan_concurrency": ("Scanner concurrency", "int:1:50", "5"),
    "report_default_format": ("Report default format", "choice:pdf,csv,xlsx", "pdf"),
    "report_default_layout": ("Report default layout", "choice:compact,detailed", "detailed"),
    "bulk_max_hosts": ("Bulk scan host limit", "int:1:500", "50"),
    "support_telegram": ("Support Telegram", "str", "@deizzen"),
    "support_phone": ("Support phone", "str", "011 448 9522"),
    "payment_instructions": ("Payment instructions", "text", ""),
}

NOTIFICATION_POLICIES = [
    ("registration_received", "Registration received", "USER"),
    ("approval", "Approval", "USER"),
    ("rejection", "Rejection", "USER"),
    ("blocking", "Blocking", "USER"),
    ("suspension", "Suspension", "USER"),
    ("scan_completion", "Scan completion", "USER"),
    ("discovery_completion", "Discovery completion", "USER"),
    ("report_availability", "Report availability", "USER"),
    ("invoice_issued", "Invoice issued", "USER"),
    ("payment_status", "Payment status changes", "USER"),
    ("admin_message", "Administrative messages", "USER"),
    ("admin_new_registration", "New registration requests", "ADMIN"),
    ("admin_pending_approval", "Pending approvals", "ADMIN"),
    ("admin_scan_failed", "Failed scans", "ADMIN"),
    ("admin_report_failed", "Failed reports", "ADMIN"),
    ("admin_import_failed", "Failed imports", "ADMIN"),
    ("admin_new_request", "New user requests", "ADMIN"),
    ("admin_payment_proof", "Payment proof submissions", "ADMIN"),
    ("admin_invoice_event", "Invoice events", "ADMIN"),
    ("admin_provider_failure", "Provider failures", "ADMIN"),
    ("admin_backup_failure", "Backup failures", "ADMIN"),
    ("admin_security_event", "Security events", "ADMIN"),
]

NOTIFICATION_TEMPLATES = {
    "registration_received": ("Registration Received", "USER",
                              "Hello {username}, your registration for {app} was received and is pending review."),
    "approval": ("Access Approved", "USER",
                 "Hello {username}, your access to {app} has been approved."),
    "rejection": ("Access Rejected", "USER",
                  "Hello {username}, your access request for {app} was rejected. Reason: {reason}"),
    "blocking": ("Account Blocked", "USER",
                 "Hello {username}, your {app} account has been blocked."),
    "suspension": ("Account Suspended", "USER",
                   "Hello {username}, your {app} account has been suspended. Reason: {reason}"),
    "scan_completion": ("Scan Complete", "USER",
                        "Your {scan_type} scan for {target} is complete. Reference: {reference}"),
    "discovery_completion": ("Discovery Complete", "USER",
                             "Subdomain discovery for {target} is complete. Reference: {reference}"),
    "report_availability": ("Report Available", "USER",
                            "Your report {reference} is available in {app}."),
    "invoice_issued": ("Invoice Issued", "USER",
                       "Invoice {reference} has been issued. Amount due: {amount}"),
    "payment_status": ("Payment Updated", "USER",
                       "Payment status for invoice {reference} is now {status}."),
    "admin_message": ("Administrator Message", "USER", "{message}"),
    "system_announcement": ("System Announcement", "USER", "{title}\n\n{message}"),
}

PLACEHOLDERS = {"username", "app", "reason", "scan_type", "target", "reference",
                "amount", "status", "message", "title"}
PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


async def _screen(q, text, markup=None):
    from bot.handlers.callbacks import replace_screen
    await replace_screen(q, render(text), markup=markup)


async def _one(db, sql, params=()):
    row = await db.fetchone(sql, params)
    return int((row or {}).get("c") or 0)


async def _permitted(tg_id, perm):
    return await is_admin(tg_id) and await has_permission(tg_id, perm)


def _settings_nav(rows):
    return submenu_kb("admin:sys:settings", rows)


# --- Dashboard ---------------------------------------------------------------

async def dashboard(q, tg_id):
    db = await get_db()
    db_info = await app_info.database_info()
    backups = await _one(db, "SELECT COUNT(*) c FROM backups")
    verified = await _one(db, "SELECT COUNT(*) c FROM backups WHERE verified=1")
    policies = await _one(db, "SELECT COUNT(*) c FROM notification_policies WHERE enabled=1")
    active_ann = await _one(db, "SELECT COUNT(*) c FROM system_announcements WHERE active=1")
    emoji_row = await db.fetchone("SELECT COUNT(*) c FROM emoji_mappings")
    emoji_count = int((emoji_row or {}).get("c") or 0)
    providers_enabled = await _one(db, "SELECT COUNT(*) c FROM provider_config WHERE enabled=1")
    lock = await db.fetchone("SELECT * FROM lockdown_state WHERE id=1")
    failed_ops = await _one(db, "SELECT COUNT(*) c FROM operation_failures WHERE status='OPEN'")
    try:
        from bot.ui import emoji as emoji_registry
        await emoji_registry.ensure_defaults()
        stats = await emoji_registry.stats()
        emoji_count = stats["total"]
        emoji_missing = stats["missing"]
        emoji_conflicts = stats["conflicts"]
    except Exception:
        emoji_missing = emoji_conflicts = 0
    lines = [
        design.admin_signature("System Administration")[0], design.ADMIN_RULE,
        design.display("SYSTEM ADMINISTRATION"), "",
        design.field("Application configuration", "AVAILABLE"),
        design.field("Security status", "LOCKDOWN ACTIVE" if (lock or {}).get("active") else "NORMAL"),
        design.field("Provider status", "%d enabled" % providers_enabled),
        design.field("Notification status", "%d policies active · %d announcements active" % (policies, active_ann)),
        design.field("Database status", db_info["status"]),
        design.field("Schema version", db_info.get("schema_version") or "-"),
        design.field("Backup status", "%d backups · %d verified" % (backups, verified)),
        design.field("Retention policies", await _one(db, "SELECT COUNT(*) c FROM retention_policies")),
        design.field("Open operation failures", failed_ops),
        design.field("Emoji mappings", "%d · %d missing · %d conflicts" % (
            emoji_count, emoji_missing, emoji_conflicts,
        )),
        design.field("Maintenance status", "ATTENTION NEEDED" if failed_ops or emoji_missing else "NORMAL"),
    ]
    markup = feature_section_menu("system", [
        ((_emoji_get('ui.general_configuration_157ae6', '⚙️') + " General Configuration"), "admin:sys:settings"),
        ((_emoji_get('ui.security_access_policies_25e373', '🔐') + " Security & Access Policies"), "admin:sys:security"),
        ((_emoji_get('ui.provider_integrations_ad8c4a', '🔗') + " Provider Integrations"), "admin:sys:providers"),
        ((_emoji_get('notifications.center', '🔔') + " Notification Management"), "admin:sys:notifications"),
        ((_emoji_get('ui.audit_logs_cf5fd5', '📜') + " Audit Logs"), "admin:sys:audit:all:1"),
        ((_emoji_get('ui.database_management_41e940', '🗄️') + " Database Management"), "admin:sys:db"),
        ((_emoji_get('ui.backup_recovery_fad7ad', '💾') + " Backup & Recovery"), "admin:sys:backups"),
        ((_emoji_get('ui.data_retention_b14a7f', '🧹') + " Data Retention"), "admin:sys:retention"),
        ((_emoji_get('ui.maintenance_recovery_de50e1', '🛠️') + " Maintenance & Recovery"), "admin:sys:maintenance"),
        ("ℹ️ Application Information", "admin:sys:app"),
        *admin_export_items("system", "config"),
    ])
    await _screen(q, "\n".join(lines), markup)


# --- General Configuration ---------------------------------------------------

async def get_setting(key, default=None):
    db = await get_db()
    row = await db.fetchone("SELECT value FROM system_settings WHERE key=?", (key,))
    if row and row.get("value") is not None:
        return row.get("value")
    if default is not None:
        return default
    definition = SETTING_DEFS.get(key)
    return definition[2] if definition else None


def _validate_setting(key, value):
    definition = SETTING_DEFS.get(key)
    if not definition:
        raise ValueError("Unknown setting.")
    _, kind, _ = definition
    value = str(value or "").strip()
    if kind == "str":
        if not value or len(value) > 200:
            raise ValueError("Enter 1 to 200 characters.")
    elif kind == "text":
        if len(value) > 2000:
            raise ValueError("Keep this under 2000 characters.")
    elif kind == "bool":
        lowered = value.lower()
        if lowered in ("true", "1", "yes", "on", "enabled"):
            value = "true"
        elif lowered in ("false", "0", "no", "off", "disabled"):
            value = "false"
        else:
            raise ValueError("Use true or false.")
    elif kind == "timezone":
        try:
            ZoneInfo(value)
        except Exception:
            raise ValueError("Unknown timezone. Example: UTC, Africa/Nairobi.")
    elif kind.startswith("choice:"):
        allowed = kind.split(":", 1)[1].split(",")
        if value not in allowed:
            raise ValueError("Allowed values: " + ", ".join(allowed))
    elif kind.startswith("int:"):
        _, low, high = kind.split(":")
        try:
            number = int(value)
        except ValueError:
            raise ValueError("Enter a whole number.")
        if not (int(low) <= number <= int(high)):
            raise ValueError("Enter a number between %s and %s." % (low, high))
        value = str(number)
    return value


async def _set_setting(tg_id, key, value):
    definition = SETTING_DEFS[key]
    value = _validate_setting(key, value)
    db = await get_db()
    old = await get_setting(key)
    now = now_iso()
    existing = await db.fetchone("SELECT key FROM system_settings WHERE key=?", (key,))
    if existing:
        await db.update("system_settings", {"value": value, "updated_at": now}, "key=?", (key,))
    else:
        await db.insert("system_settings", {"key": key, "value": value, "updated_at": now})
    await log_audit(tg_id, "setting_changed", "setting", key,
                    "previous=%s new=%s" % (old, "<redacted>" if key == "payment_instructions" else value))
    return value


async def general_config(q, tg_id):
    lines = [
        design.admin_signature("General Configuration")[0], design.ADMIN_RULE,
        design.display("GENERAL CONFIGURATION"), "",
        design.note("Settings are validated before saving. Sensitive values are never shown."),
        "",
    ]
    kb = []
    for key, (label, kind, default) in SETTING_DEFS.items():
        value = await get_setting(key)
        shown = value if value not in (None, "") else default
        if key == "payment_instructions" and shown:
            shown = "%d characters configured" % len(str(shown))
        lines.append(design.field(label, shown or "-"))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.glyph_pencil_def78f', '✏️') + " %s") % label, callback_data="admin:sys:setedit:%s" % key,
        )])
    kb.append([InlineKeyboardButton(
        (_emoji_get('ui.emoji_management_3abe78', '😀') + " Emoji Management"), callback_data="admin:sys:config:emoji",
    )])
    await _screen(q, "\n".join(lines), _settings_nav(kb))


async def setting_prompt(q, key):
    definition = SETTING_DEFS.get(key)
    if not definition:
        await general_config(q, q.from_user.id)
        return
    label, kind, default = definition
    lines = [
        design.admin_signature("Edit %s" % label)[0], design.ADMIN_RULE,
        design.display("EDIT SETTING"), "",
        design.field("Setting", label),
        design.field("Key", key),
        design.field("Current", await get_setting(key) or default or "-"),
        design.field("Rule", kind),
        design.note("Send the new value as your next message. Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), _settings_nav([[InlineKeyboardButton(
        ("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:sys:settings",
    )]]))


async def security_policies(q, tg_id):
    db = await get_db()
    lock = await db.fetchone("SELECT * FROM lockdown_state WHERE id=1") or {}
    owner = await db.fetchone("SELECT * FROM administrators WHERE is_primary_owner=1")
    admins = await _one(db, "SELECT COUNT(*) c FROM administrators WHERE active=1")
    from config.settings import Config
    lines = [
        design.admin_signature("Security & Access Policies")[0], design.ADMIN_RULE,
        design.display("SECURITY & ACCESS POLICIES"), "",
        design.field("Primary owner protection", "ENFORCED"),
        design.field("Primary owner account", "configured" if owner else "database owner row missing"),
        design.field("Backup owner", "configured" if Config.BACKUP_OWNER_ID else "not configured"),
        design.field("Active administrators", admins),
        design.field("Callback authorization", "ENFORCED ON SERVER for every admin callback"),
        design.field("Least-privilege permissions", "ENFORCED"),
        design.field("Emergency lockdown", "ACTIVE" if lock.get("active") else "INACTIVE"),
        design.field("Rate limit (scans per minute)", Config.SCANS_PER_MINUTE),
        design.field("Emergency auto-lock threshold", Config.EMERGENCY_THRESHOLD),
        design.field("Secret management", "Secrets stay in environment variables and are never shown in Telegram, logs or reports."),
        design.field("Bot token configured", "yes" if Config.TELEGRAM_BOT_TOKEN else "no"),
        design.field("Webhook secret configured", "yes" if Config.WEBHOOK_SECRET_TOKEN else "no"),
        "",
        design.note("Administrator and permission changes require the primary owner."),
    ]
    events = await db.fetchall(
        "SELECT timestamp, actor_telegram_id, action, target_id FROM audit_logs "
        "WHERE action LIKE '%admin%' OR action LIKE '%security%' OR action LIKE '%lockdown%' "
        "OR action LIKE '%permission%' ORDER BY id DESC LIMIT 10"
    )
    if events:
        lines += ["", design.category((_emoji_get('ui.glyph_shield_6e1910', '🛡️')), "Recent Security Actions")]
        for row in events:
            lines.append(design.bullet("%s · %s · actor %s · %s" % (
                str(row.get("timestamp") or "")[:19], row.get("action"),
                row.get("actor_telegram_id") or "-", row.get("target_id") or "",
            )))
    else:
        lines += ["", design.note("No security actions recorded yet.")]
    await _screen(q, "\n".join(lines), feature_section_menu("system", [
        *admin_export_items("system", "security"),
        ((_emoji_get('ui.audit_logs_cf5fd5', '📜') + " Audit Logs"), "admin:sys:audit:security:1"),
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:sys:security"),
    ]))


# --- Providers ---------------------------------------------------------------

def _provider_env_attr(env_name):
    from config.settings import Config
    return bool(getattr(Config, env_name, ""))


async def ensure_providers():
    db = await get_db()
    for name, label, env in PROVIDERS:
        row = await db.fetchone("SELECT provider_name FROM provider_config WHERE provider_name=?", (name,))
        if not row:
            await db.insert("provider_config", {
                "provider_name": name, "category": "INTELLIGENCE",
                "enabled": 1, "api_key": None, "base_url": None,
                "health_status": "UNKNOWN", "last_checked": None,
                "error_count": 0, "rate_limit_info": None,
            })


async def providers_screen(q, tg_id):
    await ensure_providers()
    db = await get_db()
    lines = [
        design.admin_signature("Provider Integrations")[0], design.ADMIN_RULE,
        design.display("PROVIDER INTEGRATIONS"), "",
        design.note("API credentials are stored only in environment variables. Secrets are never displayed."),
        "",
    ]
    kb = []
    for name, label, env in PROVIDERS:
        row = await db.fetchone("SELECT * FROM provider_config WHERE provider_name=?", (name,)) or {}
        has_key = _provider_env_attr(env) or bool(row.get("api_key"))
        enabled = bool(row.get("enabled"))
        last = await db.fetchone(
            "SELECT status, error, created_at FROM provider_requests WHERE provider_name=? ORDER BY id DESC LIMIT 1",
            (name,),
        ) or {}
        health = row.get("health_status") or "UNKNOWN"
        glyph = (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')) if has_key and enabled and health not in ("ERROR", "FAILED") else (_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')) if has_key else (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪'))
        lines.append(design.bullet("%s %s · %s · credentials %s · enabled %s · health %s" % (
            glyph, label, name, "CONFIGURED" if has_key else "MISSING",
            "yes" if enabled else "no", health,
        )))
        lines.append(design.note("  env var %s · last %s%s" % (
            env, str(last.get("created_at") or row.get("last_checked") or "-")[:19],
            (" · " + str(last.get("error"))[:80]) if last.get("error") else "",
        )))
        kb.append((
            "%s %s · %s" % (glyph, label, "CONFIGURED" if has_key else "MISSING KEY"),
            "admin:sys:prov:view:%s" % name,
        ))
    await _screen(q, "\n".join(lines), feature_section_menu("system", kb))


async def provider_detail(q, tg_id, name):
    if name not in [p[0] for p in PROVIDERS]:
        await providers_screen(q, tg_id)
        return
    await ensure_providers()
    label, env = next((p[1], p[2]) for p in PROVIDERS if p[0] == name)
    db = await get_db()
    row = await db.fetchone("SELECT * FROM provider_config WHERE provider_name=?", (name,)) or {}
    requests = await db.fetchall(
        "SELECT * FROM provider_requests WHERE provider_name=? ORDER BY id DESC LIMIT 8", (name,),
    )
    has_key = _provider_env_attr(env) or bool(row.get("api_key"))
    lines = [
        design.admin_signature("Provider Detail")[0], design.ADMIN_RULE,
        design.display("PROVIDER DETAIL"), "",
        design.field("Provider", label),
        design.field("Identifier", name),
        design.field("Enabled", design.flag(row.get("enabled"))),
        design.field("Configuration status", "CONFIGURED" if has_key else "MISSING CREDENTIALS"),
        design.field("Credential source", "environment variable %s" % env),
        design.field("Connection health", row.get("health_status") or "UNKNOWN"),
        design.field("Last successful request", str(row.get("last_success") or "-")[:19]),
        design.field("Last failure", str(row.get("last_failure") or "-")[:19]),
        design.field("Last error", row.get("last_error") or "-"),
        design.field("Last latency", ("%s ms" % row.get("last_latency_ms")) if row.get("last_latency_ms") is not None else "-"),
        design.field("Error count", row.get("error_count") or 0),
        "",
        design.note("Credentials are configured only through secure environment variables (%s). They cannot be entered in Telegram chat." % env),
        "",
        design.category((_emoji_get('ui.glyph_scroll_ab67c3', '📜')), "Provider Request History"),
    ]
    if not requests:
        lines.append(design.note("No provider requests recorded."))
    for req in requests:
        lines.append(design.bullet("%s · %s · target %s · %s%s" % (
            str(req.get("created_at") or "")[:19], req.get("status"), req.get("target") or "-",
            ("HTTP %s" % req.get("response_code")) if req.get("response_code") else "",
            (" · " + str(req.get("error"))[:100]) if req.get("error") else "",
        )))
    kb = [[
        InlineKeyboardButton((_emoji_get('ui.test_connection_203e38', '🔌') + " Test Connection"), callback_data="admin:sys:prov:test:%s" % name),
        InlineKeyboardButton(
            (_emoji_get('ui.disable_491938', '⏸️') + " Disable") if row.get("enabled") else "▶️ Enable",
            callback_data="admin:sys:prov:toggle:%s" % name,
        ),
    ]]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:providers", kb))


async def toggle_provider(q, tg_id, name):
    if not await _permitted(tg_id, PERM_PROVIDER_CONFIG):
        await _denied(q, "Provider configuration permission required.")
        return
    await ensure_providers()
    db = await get_db()
    row = await db.fetchone("SELECT * FROM provider_config WHERE provider_name=?", (name,))
    if row:
        new = 0 if row.get("enabled") else 1
        await db.update("provider_config", {"enabled": new}, "provider_name=?", (name,))
        await log_audit(tg_id, "provider_toggled", "provider", name, "enabled=%d" % new)
    await provider_detail(q, tg_id, name)


async def test_provider(q, tg_id, name):
    if not await _permitted(tg_id, PERM_PROVIDER_CONFIG):
        await _denied(q, "Provider configuration permission required.")
        return
    await ensure_providers()
    entry = next((p for p in PROVIDERS if p[0] == name), None)
    if not entry:
        await providers_screen(q, tg_id)
        return
    _, label, env = entry
    db = await get_db()
    row = await db.fetchone("SELECT * FROM provider_config WHERE provider_name=?", (name,)) or {}
    request_id = new_id("PRV")
    now = now_iso()
    has_key = _provider_env_attr(env) or bool(row.get("api_key"))
    if not has_key:
        status, error, code, latency = "UNAVAILABLE", "API key missing (%s)" % env, None, None
    else:
        import time
        import httpx
        endpoints = {
            "ipinfo": "https://ipinfo.io/8.8.8.8",
            "abuseipdb": "https://api.abuseipdb.com/api/v2/check",
            "shodan": "https://api.shodan.io/api-info",
            "virustotal": "https://www.virustotal.com/api/v3/domains/example.com",
            "securitytrails": "https://api.securitytrails.com/v1/domain/example.com",
        }
        started = time.monotonic()
        headers = {}
        params = {}
        from config.settings import Config
        if name == "ipinfo":
            params = {"token": Config.IPINFO_TOKEN}
        elif name == "abuseipdb":
            headers = {"Key": Config.ABUSEIPDB_KEY, "Accept": "application/json"}
        elif name == "shodan":
            params = {"key": Config.SHODAN_KEY}
        elif name == "virustotal":
            headers = {"x-apikey": Config.VIRUSTOTAL_KEY}
        elif name == "securitytrails":
            headers = {"APIKEY": Config.SECURITYTRAILS_KEY}
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                response = await client.get(endpoints[name], headers=headers, params=params)
            latency = int((time.monotonic() - started) * 1000)
            code = response.status_code
            if 200 <= code < 300:
                status, error = "OPERATIONAL", None
            elif code in (401, 403):
                status, error = "AUTH FAILED", "HTTP %d" % code
            else:
                status, error = "ERROR", "HTTP %d" % code
        except Exception as e:
            latency = int((time.monotonic() - started) * 1000)
            status, error = "ERROR", str(e)[:200]
    await db.insert("provider_requests", {
        "request_id": request_id, "provider_name": name, "target": "connection-test",
        "status": status, "response_code": code, "error": error,
        "latency_ms": latency, "created_at": now,
    })
    update = {
        "health_status": status, "last_checked": now,
        "last_latency_ms": latency, "last_error": error,
    }
    if status == "OPERATIONAL":
        update["last_success"] = now
    else:
        update["last_failure"] = now
        update["error_count"] = int(row.get("error_count") or 0) + 1
    await db.update("provider_config", update, "provider_name=?", (name,))
    await log_audit(tg_id, "provider_tested", "provider", name, status)
    if status != "OPERATIONAL":
        try:
            from bot.operations import record_failure
            await record_failure("PROVIDER", "Provider %s connection test failed: %s" % (name, error),
                                 "provider", name, tg_id, diagnostic=error)
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    lines = [
        design.admin_signature("Provider Connection Test")[0], design.ADMIN_RULE,
        design.display("PROVIDER CONNECTION TEST"), "",
        design.field("Provider", label),
        design.field("Result", status),
        design.field("HTTP status", code or "-"),
        design.field("Latency", ("%s ms" % latency) if latency is not None else "-"),
        design.field("Error", error or "-"),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:providers", [
        [InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Provider Detail'), callback_data="admin:sys:prov:view:%s" % name)],
    ]))


# --- Notification Management -------------------------------------------------

async def ensure_notification_defaults():
    db = await get_db()
    now = now_iso()
    for key, event_type, role in NOTIFICATION_POLICIES:
        row = await db.fetchone("SELECT policy_key FROM notification_policies WHERE policy_key=?", (key,))
        if not row:
            await db.insert("notification_policies", {
                "policy_key": key, "event_type": event_type, "enabled": 1,
                "recipient_role": role, "updated_at": now,
            })
    for key, (name, category, body) in NOTIFICATION_TEMPLATES.items():
        row = await db.fetchone("SELECT template_id FROM notification_templates WHERE template_id=?", (key,))
        if not row:
            await db.insert("notification_templates", {
                "template_id": key, "name": name, "category": category,
                "body": body, "active": 1, "created_at": now, "updated_at": now,
            })


async def notifications_screen(q, tg_id):
    await ensure_notification_defaults()
    db = await get_db()
    policies = await _one(db, "SELECT COUNT(*) c FROM notification_policies WHERE enabled=1")
    announcements = await _one(db, "SELECT COUNT(*) c FROM system_announcements WHERE active=1")
    deliveries = await _one(db, "SELECT COUNT(*) c FROM notification_deliveries")
    failed = await _one(db, "SELECT COUNT(*) c FROM notification_deliveries WHERE status='FAILED'")
    templates = await _one(db, "SELECT COUNT(*) c FROM notification_templates WHERE active=1")
    lines = [
        design.admin_signature("Notification Management")[0], design.ADMIN_RULE,
        design.display("NOTIFICATION MANAGEMENT"), "",
        design.field("Active user policies", policies),
        design.field("Active announcements", announcements),
        design.field("Delivery records", deliveries),
        design.field("Failed deliveries", failed),
        design.field("Active templates", templates),
        "",
        design.note("System-wide announcements, private administrator notices and automatic event notifications are kept distinct."),
    ]
    markup = feature_section_menu("system", [
        ((_emoji_get('ui.system_announcements_a1e2dd', '📣') + " System Announcements"), "admin:sys:ann"),
        ((_emoji_get('ui.administrator_notifications_252955', '🛡️') + " Administrator Notifications"), "admin:sys:annote"),
        ((_emoji_get('ui.user_notification_policies_4fedd6', '👥') + " User Notification Policies"), "admin:sys:notifpol"),
        ((_emoji_get('ui.delivery_history_0ecb63', '📬') + " Delivery History"), "admin:sys:nd:1"),
        ((_emoji_get('ui.notification_templates_7bcf71', '📝') + " Notification Templates"), "admin:sys:ntpl"),
    ])
    await _screen(q, "\n".join(lines), markup)


async def announcements(q, tg_id):
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM system_announcements ORDER BY id DESC LIMIT 30")
    lines = [
        design.admin_signature("System Announcements")[0], design.ADMIN_RULE,
        design.display("SYSTEM ANNOUNCEMENTS"), "",
        design.note("Announcements are system-wide notices for eligible users."), "",
    ]
    kb = [[InlineKeyboardButton((_emoji_get('ui.new_announcement_402e9b', '➕') + " New Announcement"), callback_data="admin:sys:ann:add")]]
    if not rows:
        lines.append(design.note("No announcements have been created."))
    for row in rows:
        lines.append(design.bullet("%s %s · %s · %s · %s" % (
            (_emoji_get('ui.glyph_cheering_megaphone_2058e1', '📣')) if row.get("active") else (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪')), row.get("announcement_id"),
            row.get("severity"), "ACTIVE" if row.get("active") else "INACTIVE",
            str(row.get("created_at") or "")[:19],
        )))
        lines.append(design.note("  %s: %s" % (row.get("title"), row.get("message"))))
        kb.append([
            InlineKeyboardButton(
                (_emoji_get('ui.deactivate_70707d', '⏸️') + " Deactivate") if row.get("active") else "▶️ Activate",
                callback_data="admin:sys:ann:toggle:%s" % row.get("announcement_id"),
            ),
            InlineKeyboardButton(
                (_emoji_get('ui.send_users_a736c0', '📨') + " Send to Users"), callback_data="admin:sys:ann:send:%s" % row.get("announcement_id"),
            ),
        ])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", kb))


async def announcement_prompt(q):
    lines = [
        design.admin_signature("New System Announcement")[0], design.ADMIN_RULE,
        design.display("NEW ANNOUNCEMENT"), "",
        design.field("Format", "title | message | severity"),
        design.note("Severity: INFO, WARNING or CRITICAL."),
        design.note("Example: Maintenance tonight | Scans pause at 22:00 UTC for 10 minutes. | WARNING"),
        design.note("Send /cancel to stop."),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", [[
        InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:sys:ann"),
    ]]))


async def save_announcement(tg_id, raw):
    parts = [p.strip() for p in str(raw or "").split("|", 2)]
    if len(parts) < 2 or not parts[0] or not parts[1]:
        raise ValueError("Send: title | message | severity")
    severity = (parts[2].upper() if len(parts) > 2 and parts[2] else "INFO")
    if severity not in ("INFO", "WARNING", "CRITICAL"):
        raise ValueError("Severity must be INFO, WARNING or CRITICAL.")
    announcement_id = new_id("ANN")
    db = await get_db()
    await db.insert("system_announcements", {
        "announcement_id": announcement_id, "title": parts[0][:160],
        "message": parts[1][:3000], "severity": severity, "active": 1,
        "created_by": tg_id, "created_at": now_iso(),
    })
    await log_audit(tg_id, "announcement_created", "announcement", announcement_id,
                    "%s · %s" % (parts[0], severity))
    # In-app notifications for eligible (APPROVED) users, deduped per announcement.
    try:
        from notifications.centre import add
        users = await db.fetchall("SELECT telegram_id FROM users WHERE state='APPROVED'")
        for user in users:
            await add(
                user["telegram_id"], "SYSTEM", "system",
                subject=parts[0], detail=parts[1][:240],
                dedupe_key="announcement:%s" % announcement_id,
            )
    except Exception as e:
        logger.warning("announcement notification storage failed: %s", e)
    return announcement_id


async def toggle_announcement(q, tg_id, announcement_id):
    if not await _permitted(tg_id, PERM_NOTIFICATIONS):
        await _denied(q, "Notification permission required.")
        return
    db = await get_db()
    row = await db.fetchone("SELECT * FROM system_announcements WHERE announcement_id=?", (announcement_id,))
    if row:
        await db.update("system_announcements", {"active": 0 if row.get("active") else 1},
                        "announcement_id=?", (announcement_id,))
        await log_audit(tg_id, "announcement_toggled", "announcement", announcement_id,
                        "active=%d" % (0 if row.get("active") else 1))
    await announcements(q, tg_id)


async def send_announcement(q, context, tg_id, announcement_id):
    if not await _permitted(tg_id, PERM_NOTIFICATIONS):
        await _denied(q, "Notification permission required.")
        return
    db = await get_db()
    row = await db.fetchone("SELECT * FROM system_announcements WHERE announcement_id=?", (announcement_id,))
    if not row:
        await announcements(q, tg_id)
        return
    users = await db.fetchall("SELECT telegram_id FROM users WHERE state='APPROVED'")
    bot = getattr(context, "bot", None)
    delivered = failed = 0
    for user in users:
        recipient = user["telegram_id"]
        delivery_id = new_id("NDL")
        now = now_iso()
        text = (_emoji_get('ui.n_n_n_n_powered_247317', '📣') + " %s\n\n%s\n\n" + _emoji_get('ui.powered_deizzen_001_30ab6b', '⚡') + " POWERED BY DEIZZEN 001") % (row.get("title"), row.get("message"))
        if bot is None:
            await db.insert("notification_deliveries", {
                "delivery_id": delivery_id, "notification_ref": announcement_id,
                "category": "ANNOUNCEMENT", "recipient_telegram_id": recipient,
                "message_text": text[:3500], "status": "FAILED", "attempts": 1,
                "error": "Telegram bot is not available.", "event_ref": announcement_id,
                "created_at": now, "last_attempt_at": now,
            })
            failed += 1
            continue
        try:
            sent = await bot.send_message(chat_id=recipient, text=text[:4096])
            await db.insert("notification_deliveries", {
                "delivery_id": delivery_id, "notification_ref": announcement_id,
                "category": "ANNOUNCEMENT", "recipient_telegram_id": recipient,
                "message_text": text[:3500], "status": "DELIVERED", "attempts": 1,
                "telegram_message_id": getattr(sent, "message_id", None),
                "event_ref": announcement_id, "created_at": now,
                "delivered_at": now_iso(), "last_attempt_at": now,
            })
            delivered += 1
        except Exception as e:
            await db.insert("notification_deliveries", {
                "delivery_id": delivery_id, "notification_ref": announcement_id,
                "category": "ANNOUNCEMENT", "recipient_telegram_id": recipient,
                "message_text": text[:3500], "status": "FAILED", "attempts": 1,
                "error": str(e)[:300], "event_ref": announcement_id,
                "created_at": now, "last_attempt_at": now,
            })
            failed += 1
    await log_audit(tg_id, "announcement_sent", "announcement", announcement_id,
                    "delivered=%d failed=%d" % (delivered, failed))
    lines = [
        design.admin_signature("Announcement Delivery")[0], design.ADMIN_RULE,
        design.display("ANNOUNCEMENT DELIVERY"), "",
        design.field("Announcement", row.get("title")),
        design.field("Eligible recipients", len(users)),
        design.field("Delivered", delivered),
        design.field("Failed", failed),
        "",
        design.note("DELIVERED means Telegram accepted the message. It does not mean the user read it."),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", [
        [InlineKeyboardButton((_emoji_get('ui.delivery_history_0ecb63', '📬') + " Delivery History"), callback_data="admin:sys:nd:1")],
    ]))


async def admin_notifications(q, tg_id):
    await ensure_notification_defaults()
    db = await get_db()
    policies = await db.fetchall(
        "SELECT * FROM notification_policies WHERE recipient_role='ADMIN' ORDER BY id"
    )
    failed_ops = await db.fetchall(
        "SELECT * FROM operation_failures WHERE status='OPEN' ORDER BY id DESC LIMIT 10"
    )
    lines = [
        design.admin_signature("Administrator Notifications")[0], design.ADMIN_RULE,
        design.display("ADMINISTRATOR NOTIFICATIONS"), "",
        design.note("Private alerts for authorized administrators. These are separate from user policies and public announcements."),
        "",
        design.category((_emoji_get('ui.glyph_clipboard_acb0f4', '📋')), "Configured Admin Alerts"),
    ]
    kb = []
    for row in policies:
        lines.append(design.bullet("%s %s · %s" % (
            (_emoji_get('ui.glyph_large_green_circle_5bbab2', '🟢')) if row.get("enabled") else (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪')), row.get("event_type"), row.get("policy_key"),
        )))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.disable_e80658', '🟢') + " Disable") if row.get("enabled") else (_emoji_get('ui.enable_1833aa', '⚪') + " Enable"),
            callback_data="admin:sys:notifpol:toggle:%s" % row.get("policy_key"),
        )])
    lines += ["", design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Unresolved Operational Events")]
    if not failed_ops:
        lines.append(design.note("No open operational failures."))
    for row in failed_ops:
        lines.append(design.bullet("%s · %s · %s" % (
            row.get("category"), str(row.get("created_at") or "")[:19], row.get("message"),
        )))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", kb[:6]))


async def user_policies(q, tg_id):
    await ensure_notification_defaults()
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM notification_policies WHERE recipient_role='USER' ORDER BY id"
    )
    lines = [
        design.admin_signature("User Notification Policies")[0], design.ADMIN_RULE,
        design.display("USER NOTIFICATION POLICIES"), "",
        design.note("Automatic notifications connected to real application events. Duplicate events are prevented by event keys."),
        "",
    ]
    kb = []
    for row in rows:
        lines.append(design.bullet("%s %s · %s" % (
            (_emoji_get('ui.glyph_large_green_circle_5bbab2', '🟢')) if row.get("enabled") else (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪')), row.get("event_type"), row.get("policy_key"),
        )))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.disable_e80658', '🟢') + " Disable") if row.get("enabled") else (_emoji_get('ui.enable_1833aa', '⚪') + " Enable"),
            callback_data="admin:sys:notifpol:toggle:%s" % row.get("policy_key"),
        )])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", kb))


async def toggle_policy(q, tg_id, key):
    if not await _permitted(tg_id, PERM_NOTIFICATIONS):
        await _denied(q, "Notification permission required.")
        return
    db = await get_db()
    row = await db.fetchone("SELECT * FROM notification_policies WHERE policy_key=?", (key,))
    if row:
        new = 0 if row.get("enabled") else 1
        await db.update("notification_policies", {
            "enabled": new, "updated_by": tg_id, "updated_at": now_iso(),
        }, "policy_key=?", (key,))
        await log_audit(tg_id, "notification_policy_toggled", "policy", key, "enabled=%d" % new)
        if row.get("recipient_role") == "ADMIN":
            await admin_notifications(q, tg_id)
            return
    await user_policies(q, tg_id)


async def delivery_history(q, tg_id, page=1):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 8
    total = await _one(db, "SELECT COUNT(*) c FROM notification_deliveries")
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM notification_deliveries ORDER BY id DESC LIMIT ? OFFSET ?",
        (per_page, (page - 1) * per_page),
    )
    lines = [
        design.admin_signature("Notification Delivery History")[0], design.ADMIN_RULE,
        design.display("DELIVERY HISTORY"), "",
        design.field("Deliveries", "%d · page %d/%d" % (total, page, pages)), "",
    ]
    kb = []
    if not rows:
        lines.append(design.note("No delivery records yet."))
    for row in rows:
        glyph, _ = design.status_word(row.get("status"))
        lines.append(design.bullet("%s %s · %s · recipient %s · attempts %s · %s" % (
            glyph, row.get("delivery_id"), row.get("category") or "-",
            row.get("recipient_telegram_id"), row.get("attempts"),
            str(row.get("created_at") or "")[:19],
        )))
        lines.append(design.note("  ref %s · %s%s" % (
            row.get("notification_ref") or row.get("event_ref") or "-",
            "Telegram msg %s" % row.get("telegram_message_id") if row.get("telegram_message_id") else "not delivered",
            (" · error: " + str(row.get("error"))[:120]) if row.get("error") else "",
        )))
        if str(row.get("status") or "").upper() == "FAILED":
            kb.append([InlineKeyboardButton(
                (_emoji_get('ui.retry_0ce9f5', '🔁') + " Retry %s") % row.get("delivery_id"),
                callback_data="admin:sys:nd:retry:%s" % row.get("delivery_id"),
            )])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data="admin:sys:nd:%d" % (page - 1)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data="admin:sys:nd:%d" % (page + 1)))
    if nav:
        kb.append(nav)
    kb.append([InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data="admin:sys:nd:%d" % page)])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", kb))


async def retry_delivery(q, context, tg_id, delivery_id):
    if not await _permitted(tg_id, PERM_NOTIFICATIONS):
        await _denied(q, "Notification permission required.")
        return
    db = await get_db()
    row = await db.fetchone("SELECT * FROM notification_deliveries WHERE delivery_id=?", (delivery_id,))
    if not row:
        await delivery_history(q, tg_id, 1)
        return
    if str(row.get("status") or "").upper() == "DELIVERED":
        await _screen(q, "\n".join([
            design.category(design.GLYPH["warning"], "Already Delivered"), "",
            design.note("Successful deliveries are not retried, so the user does not receive duplicate messages."),
        ]), submenu_kb("admin:sys:notifications", [
            [InlineKeyboardButton((_emoji_get('ui.delivery_history_0ecb63', '📬') + " Delivery History"), callback_data="admin:sys:nd:1")],
        ]))
        return
    bot = getattr(context, "bot", None)
    now = now_iso()
    attempts = int(row.get("attempts") or 0) + 1
    if bot is None:
        await db.update("notification_deliveries", {
            "attempts": attempts, "last_attempt_at": now,
            "error": "Telegram bot is not available.",
        }, "delivery_id=?", (delivery_id,))
        await log_audit(tg_id, "notification_retry_failed", "delivery", delivery_id,
                        "Telegram bot is not available", severity="WARNING")
        await delivery_history(q, tg_id, 1)
        return
    try:
        retry_text = str(row.get("message_text") or "").strip()
        if retry_text and (retry_text[0].isalnum() or retry_text[0] in "([{</"):
            retry_text = "🔔 " + retry_text
        sent = await bot.send_message(
            chat_id=row["recipient_telegram_id"],
            text=retry_text[:4096],
        )
        await db.update("notification_deliveries", {
            "status": "DELIVERED", "attempts": attempts,
            "telegram_message_id": getattr(sent, "message_id", None),
            "delivered_at": now, "last_attempt_at": now, "error": None,
        }, "delivery_id=?", (delivery_id,))
        await log_audit(tg_id, "notification_retried", "delivery", delivery_id, "DELIVERED")
    except Exception as e:
        await db.update("notification_deliveries", {
            "attempts": attempts, "last_attempt_at": now, "error": str(e)[:300],
        }, "delivery_id=?", (delivery_id,))
        await log_audit(tg_id, "notification_retry_failed", "delivery", delivery_id,
                        str(e)[:200], severity="WARNING")
    await delivery_history(q, tg_id, 1)


async def notification_templates(q, tg_id):
    await ensure_notification_defaults()
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM notification_templates ORDER BY id")
    lines = [
        design.admin_signature("Notification Templates")[0], design.ADMIN_RULE,
        design.display("NOTIFICATION TEMPLATES"), "",
        design.note("Placeholders are validated before template changes are accepted."),
        "",
    ]
    kb = []
    for row in rows:
        lines.append(design.bullet("%s %s · %s · %s" % (
            (_emoji_get('ui.glyph_large_green_circle_5bbab2', '🟢')) if row.get("active") else (_emoji_get('ui.glyph_medium_white_circle_ab075e', '⚪')), row.get("template_id"),
            row.get("category"), row.get("name"),
        )))
        lines.append(design.note("  " + str(row.get("body"))[:240]))
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.disable_e80658', '🟢') + " Disable") if row.get("active") else (_emoji_get('ui.enable_1833aa', '⚪') + " Enable"),
            callback_data="admin:sys:ntpl:toggle:%s" % row.get("template_id"),
        )])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:notifications", kb))


async def toggle_template(q, tg_id, template_id):
    if not await _permitted(tg_id, PERM_NOTIFICATIONS):
        await _denied(q, "Notification permission required.")
        return
    db = await get_db()
    row = await db.fetchone("SELECT * FROM notification_templates WHERE template_id=?", (template_id,))
    if row:
        await db.update("notification_templates", {
            "active": 0 if row.get("active") else 1, "updated_by": tg_id,
            "updated_at": now_iso(),
        }, "template_id=?", (template_id,))
        await log_audit(tg_id, "notification_template_toggled", "template", template_id,
                        "active=%d" % (0 if row.get("active") else 1))
    await notification_templates(q, tg_id)


# --- Audit Logs --------------------------------------------------------------

AUDIT_FILTERS = {
    "all": None,
    "users": "%user%",
    "admin": "%admin%",
    "security": "%security%",
    "scan": "%scan%",
    "invoice": "%invoice%",
    "backup": "%backup%",
    "settings": "%setting%",
}


async def audit_logs(q, tg_id, filter_key="all", page=1, query=None, range_key="all"):
    if filter_key not in AUDIT_FILTERS:
        filter_key = "all"
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    per_page = 10
    where = []
    params = []
    if query:
        like = "%" + str(query).lower() + "%"
        where.append("(LOWER(COALESCE(action,'')) LIKE ? OR LOWER(COALESCE(target_id,'')) LIKE ? "
                     "OR LOWER(COALESCE(details,'')) LIKE ? OR CAST(actor_telegram_id AS TEXT) LIKE ?)")
        params += [like, like, like, like]
    if filter_key != "all":
        like = AUDIT_FILTERS[filter_key]
        where.append("(LOWER(COALESCE(action,'')) LIKE ? OR LOWER(COALESCE(target_type,'')) LIKE ?)")
        params += [like, like]
    if range_key == "7d":
        where.append("timestamp >= ?")
        params.append((datetime.now(timezone.utc) - timedelta(days=7)).date().isoformat())
    elif range_key == "30d":
        where.append("timestamp >= ?")
        params.append((datetime.now(timezone.utc) - timedelta(days=30)).date().isoformat())
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = await _one(db, "SELECT COUNT(*) c FROM audit_logs" + clause, tuple(params))
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM audit_logs" + clause + " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    lines = [
        design.admin_signature("Audit Logs")[0], design.ADMIN_RULE,
        design.display("AUDIT LOGS"), "",
        design.field("Filter", filter_key.title()),
        design.field("Date range", range_key),
        design.field("Records", "%d · page %d/%d" % (total, page, pages)),
        design.note("Audit history is append-only from the interface and cannot be edited or deleted here."),
        "",
    ]
    if query:
        lines.append(design.field("Search", query))
    kb = []
    for row in rows:
        lines.append(design.bullet("%s · %s · actor %s · target %s %s" % (
            str(row.get("timestamp") or "")[:19], row.get("action"),
            row.get("actor_telegram_id") or "-", row.get("target_type") or "-",
            row.get("target_id") or "-",
        )))
        lines.append(design.note("  %s%s" % (
            row.get("details") or "",
            (" · severity " + str(row.get("severity"))) if row.get("severity") and row.get("severity") != "INFO" else "",
        )))
    if not rows:
        lines.append(design.note("No audit records match this view."))
    from reports.admin_export import encode_admin_query
    query_token = encode_admin_query(query) if query else None

    def _audit_cb(cb_filter, cb_page, cb_range):
        callback = "admin:sys:audit:%s:%d:%s" % (cb_filter, cb_page, cb_range)
        if query_token:
            callback += ":%s" % query_token
        return callback

    filter_buttons = []
    for key in ("all", "users", "admin", "security", "scan", "invoice", "backup", "settings"):
        filter_buttons.append(InlineKeyboardButton(
            ((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅') + " ") if key == filter_key else "") + key.title(),
            callback_data=_audit_cb(key, 1, range_key),
        ))
    for index in range(0, len(filter_buttons), 2):
        kb.append(filter_buttons[index:index + 2])
    kb.append([
        InlineKeyboardButton(((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅') + " ") if range_key == "all" else "") + "All time", callback_data=_audit_cb(filter_key, 1, "all")),
        InlineKeyboardButton(((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅') + " ") if range_key == "7d" else "") + "7 days", callback_data=_audit_cb(filter_key, 1, "7d")),
    ])
    kb.append([
        InlineKeyboardButton(((_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅') + " ") if range_key == "30d" else "") + "30 days", callback_data=_audit_cb(filter_key, 1, "30d")),
    ])
    nav = []
    if page > 1:
        nav.append(InlineKeyboardButton(("%s Prev" % _emoji_get("navigation.previous", '⬅️')), callback_data=_audit_cb(filter_key, page - 1, range_key)))
    if page < pages:
        nav.append(InlineKeyboardButton(("%s Next" % _emoji_get("navigation.next", '➡️')), callback_data=_audit_cb(filter_key, page + 1, range_key)))
    if nav:
        kb.append(nav)
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.search_f8298a', '🔍') + " Search"), callback_data="admin:sys:audit:search:%s:%s" % (filter_key, range_key)),
        InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data=_audit_cb(filter_key, page, range_key)),
    ])
    export_view = "events" if filter_key == "all" else filter_key
    kb.append(admin_export_row(
        "audit", export_view, query=query, range_key=range_key or "all",
    ))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:security", kb))


# --- Database Management -----------------------------------------------------

async def database_screen(q, tg_id):
    info = await app_info.database_info()
    lines = [
        design.admin_signature("Database Management")[0], design.ADMIN_RULE,
        design.display("DATABASE MANAGEMENT"), "",
        design.field("Connection status", info["status"]),
        design.field("Engine", info["engine"]),
        design.field("Database size", ("%.2f MB" % (info["size_bytes"] / (1024 * 1024))) if info.get("size_bytes") else "UNAVAILABLE"),
        design.field("Schema version", info.get("schema_version") or "-"),
        design.field("Integrity check", info["integrity"]),
        design.field("Tables", len(info["tables"])),
        "",
        design.category((_emoji_get('ui.glyph_card_index_dividers_e82c39', '🗂️')), "Table Record Counts"),
    ]
    for table in info["tables"]:
        lines.append(design.bullet("%s · %s" % (
            table["name"], table["rows"] if table.get("rows") is not None else "unreadable",
        )))
    lines += ["", design.category((_emoji_get('ui.glyph_brick_2a8f7e', '🧱')), "Migration History")]
    if not info["migrations"]:
        lines.append(design.note("No migration records found."))
    for row in info["migrations"]:
        lines.append(design.bullet("v%s · %s · %s" % (
            row.get("version"), row.get("name"), str(row.get("applied_at") or "")[:19],
        )))
    lines += ["", design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Recent Database Errors")]
    if not info["recent_errors"]:
        lines.append(design.note("No recent database errors recorded."))
    for row in info["recent_errors"]:
        lines.append(design.warning("%s · %s" % (
            str(row.get("created_at") or "")[:19], row.get("message"),
        )))
    lines += ["", design.note("Destructive database reset and deletion controls are intentionally not provided.")]
    await _screen(q, "\n".join(lines), feature_section_menu("system", [
        ((_emoji_get('ui.backup_recovery_fad7ad', '💾') + " Backup & Recovery"), "admin:sys:backups"),
        ((_emoji_get('ui.maintenance_recovery_de50e1', '🛠️') + " Maintenance & Recovery"), "admin:sys:maintenance"),
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:sys:db"),
        ((_emoji_get('ui.database_management_41e940', '🗄️') + " Database Management"), "admin:sys:db"),
    ]))


# --- Backups -----------------------------------------------------------------

async def backups_screen(q, tg_id):
    from backup import backup_manager
    rows = await backup_manager.list_backups(30)
    lines = [
        design.admin_signature("Backup & Recovery")[0], design.ADMIN_RULE,
        design.display("BACKUP & RECOVERY"), "",
        design.note("A backup is reported successful only when the file was written and verified."),
        "",
    ]
    kb = [[InlineKeyboardButton((_emoji_get('ui.create_backup_36cdba', '➕') + " Create Backup"), callback_data="admin:sys:backups:create")]]
    if not rows:
        lines.append(design.note("No backups have been created yet."))
    for row in rows:
        verified = bool(row.get("verified"))
        lines.append(design.bullet("%s %s · %s · %s · %s · %s · verified %s" % (
            (_emoji_get('ui.glyph_white_heavy_check_mark_1cee94', '✅')) if verified else (_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), row.get("reference") or ("BK-%s" % row.get("id")),
            row.get("backup_type") or "MANUAL", row.get("status") or "UNKNOWN",
            str(row.get("created_at") or "")[:19],
            ("%.1f KB" % (row.get("size_bytes", 0) / 1024)) if row.get("size_bytes") else "-",
            design.flag(verified),
        )))
        lines.append(design.note("  file %s · storage %s · sha256 %s" % (
            row.get("filename"), "AVAILABLE" if row.get("file_available") else "MISSING",
            str(row.get("checksum") or "-")[:16],
        )))
        actions = [InlineKeyboardButton(
            (_emoji_get('ui.verify_6b87d9', '🔍') + " Verify"), callback_data="admin:sys:backups:verify:%s" % row.get("id"),
        )]
        if row.get("file_available"):
            actions.append(InlineKeyboardButton(
                (_emoji_get('ui.download_108f02', '📥') + " Download"), callback_data="admin:sys:backups:download:%s" % row.get("id"),
            ))
        if verified and row.get("file_available"):
            actions.append(InlineKeyboardButton(
                (_emoji_get('ui.restore_7a1dd7', '♻️') + " Restore"), callback_data="admin:sys:backups:restore:%s" % row.get("id"),
            ))
        kb.append(actions)
    kb.append(admin_export_row("system", "backup"))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", kb))


async def create_backup_and_show(q, tg_id):
    if not (is_primary_owner(tg_id) or await _permitted(tg_id, PERM_BACKUPS_RECOVERY)):
        await _denied(q, "Backup permission required (primary owner or backups permission).")
        return
    from backup import backup_manager
    ok, filename, error = await backup_manager.create_backup()
    if not ok:
        try:
            from bot.operations import record_failure
            await record_failure("BACKUP", "Backup creation failed: %s" % error, "backup", None, tg_id, diagnostic=error)
        except Exception as e:
            logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
        await log_audit(tg_id, "backup_failed", "backup", None, str(error), severity="ERROR")
        await _screen(q, "\n".join([
            design.category(design.GLYPH["bad"], "Backup Failed"), "",
            design.warning(str(error)[:300]),
            design.note("No backup was reported as successful."),
        ]), submenu_kb("admin:sys:maintenance", [
            [InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Backups'), callback_data="admin:sys:backups")],
        ]))
        return
    await log_audit(tg_id, "backup_created", "backup", filename, "verified backup")
    await backups_screen(q, tg_id)


async def verify_backup_action(q, tg_id, backup_id):
    if not (is_primary_owner(tg_id) or await _permitted(tg_id, PERM_BACKUPS_RECOVERY)):
        await _denied(q, "Backup permission required.")
        return
    from backup import backup_manager
    ok, detail = await backup_manager.verify_backup_record(backup_id)
    await log_audit(tg_id, "backup_verified", "backup", str(backup_id),
                    "ok" if ok else str(detail), severity="INFO" if ok else "WARNING")
    await _screen(q, "\n".join([
        design.category(design.GLYPH["ok"] if ok else design.GLYPH["bad"],
                        "Backup Verified" if ok else "Backup Verification Failed"), "",
        design.field("Backup ID", backup_id),
        design.field("Verification", "OK" if ok else "FAILED"),
        design.field("Detail", detail),
    ]), submenu_kb("admin:sys:maintenance", [
        [InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Backups'), callback_data="admin:sys:backups")],
    ]))


async def download_backup(q, tg_id, backup_id):
    if not (is_primary_owner(tg_id) or await _permitted(tg_id, PERM_BACKUPS_RECOVERY)):
        await _denied(q, "Backup permission required.")
        return
    from backup import backup_manager
    row = await backup_manager.get_backup(backup_id)
    if not row or not row.get("file_available"):
        await backups_screen(q, tg_id)
        return
    with open(row["path"], "rb") as handle:
        data = handle.read()
    await log_audit(tg_id, "backup_downloaded", "backup", str(backup_id), row.get("filename"))
    await q.message.reply_document(document=data, filename=row.get("filename") or "backup.db")
    await backups_screen(q, tg_id)


async def restore_confirm(q, tg_id, backup_id):
    if not (is_primary_owner(tg_id) or await _permitted(tg_id, PERM_BACKUPS_RECOVERY)):
        await _denied(q, "Backup permission required.")
        return
    from backup import backup_manager
    row = await backup_manager.get_backup(backup_id)
    if not row or not row.get("verified") or not row.get("file_available"):
        await backups_screen(q, tg_id)
        return
    lines = [
        design.admin_signature("Confirm Restore")[0], design.ADMIN_RULE,
        design.display("CONFIRM BACKUP RESTORE"), "",
        design.field("Backup", row.get("reference") or row.get("filename")),
        design.field("Created", str(row.get("created_at") or "")[:19]),
        design.warning("Restoring replaces the live database with this backup."),
        design.note("A safety backup of the current database will be created first."),
        design.note("This action requires high-level authorization and is logged."),
    ]
    kb = [
        [InlineKeyboardButton(
            (_emoji_get('ui.confirm_restore_5d8dd9', '✅') + " Confirm Restore"), callback_data="admin:sys:backups:restore:confirm:%s" % backup_id,
        )],
        [InlineKeyboardButton(("%s Cancel" % _emoji_get("navigation.cancel", '❌')), callback_data="admin:sys:backups")],
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", kb))


async def restore_execute(q, tg_id, backup_id):
    if not is_primary_owner(tg_id):
        await _denied(q, "Only the primary owner can restore a backup.")
        return
    if not (await _permitted(tg_id, PERM_BACKUPS_RECOVERY)):
        await _denied(q, "Backup permission required.")
        return
    from backup import backup_manager
    ok, message = await backup_manager.restore_backup(backup_id, tg_id, confirm=True)
    if ok:
        await log_audit(tg_id, "backup_restore_completed", "backup", str(backup_id), message)
    else:
        await log_audit(tg_id, "backup_restore_failed", "backup", str(backup_id), message, severity="ERROR")
    await _screen(q, "\n".join([
        design.category(design.GLYPH["ok"] if ok else design.GLYPH["bad"],
                        "Restore Completed" if ok else "Restore Not Completed"), "",
        design.field("Backup ID", backup_id),
        design.warning(message[:300]),
    ]), submenu_kb("admin:sys:maintenance", [
        [InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Backups'), callback_data="admin:sys:backups")],
    ]))


# --- Data Retention ----------------------------------------------------------

RETENTION_DEFAULTS = [
    ("scan_records", "scan_jobs", 30, 0),
    ("scan_results", "host_scan_results", 30, 0),
    ("reports", "report_records", 30, 0),
    ("images", "image_scans", 30, 0),
    ("evidence_files", "evidence_records", 30, 0),
    ("imports", "import_records", 30, 0),
    ("notifications", "notifications", 90, 0),
    ("messages", "notification_deliveries", 90, 0),
    ("audit_logs", "audit_logs", None, 1),
    ("invoices", "invoices", None, 1),
    ("payment_records", "invoice_payments", None, 1),
    ("backups", "backups", 30, 0),
]


async def ensure_retention_defaults():
    db = await get_db()
    for key, table, days, protected in RETENTION_DEFAULTS:
        row = await db.fetchone("SELECT policy_key FROM retention_policies WHERE policy_key=?", (key,))
        if not row:
            await db.insert("retention_policies", {
                "policy_key": key, "table_name": table, "retention_days": days,
                "protected": protected, "enabled": 1, "updated_at": now_iso(),
            })


async def retention_screen(q, tg_id):
    await ensure_retention_defaults()
    db = await get_db()
    rows = await db.fetchall("SELECT * FROM retention_policies ORDER BY id")
    lines = [
        design.admin_signature("Data Retention")[0], design.ADMIN_RULE,
        design.display("DATA RETENTION"), "",
        design.note("Financial records and audit history are protected and never removed by cleanup."),
        "",
    ]
    kb = []
    for row in rows:
        lines.append(design.bullet("%s %s · table %s · retention %s days · protected %s" % (
            (_emoji_get('ui.glyph_lock_9a5903', '🔒')) if row.get("protected") else (_emoji_get('ui.glyph_large_green_circle_5bbab2', '🟢')), row.get("policy_key"),
            row.get("table_name"), row.get("retention_days") if row.get("retention_days") else "KEEP",
            design.flag(row.get("protected")),
        )))
        if not row.get("protected"):
            kb.append([InlineKeyboardButton(
                (_emoji_get('ui.preview_cleanup_31a4e1', '🧹') + " Preview cleanup · %s") % row.get("policy_key"),
                callback_data="admin:sys:retention:preview:%s" % row.get("policy_key"),
            )])
    kb.append([
        InlineKeyboardButton((_emoji_get('ui.preview_all_eligible_cleanup_e7df51', '🧹') + " Preview All Eligible Cleanup"), callback_data="admin:sys:retention:preview:all"),
        InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data="admin:sys:retention"),
    ])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", kb))


async def _retention_candidates(db, policy):
    if policy.get("protected"):
        return []
    days = policy.get("retention_days")
    table = policy.get("table_name")
    if not days or not table:
        return []
    cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).isoformat()
    try:
        rows = await db.fetchall(
            'SELECT * FROM "%s" WHERE created_at < ?' % table.replace('"', '""'), (cutoff,),
        )
    except Exception:
        return []
    return rows


async def retention_preview(q, tg_id, key):
    await ensure_retention_defaults()
    db = await get_db()
    if key == "all":
        policies = await db.fetchall("SELECT * FROM retention_policies WHERE protected=0 AND enabled=1")
    else:
        row = await db.fetchone("SELECT * FROM retention_policies WHERE policy_key=?", (key,))
        policies = [row] if row else []
    lines = [
        design.admin_signature("Retention Cleanup Preview")[0], design.ADMIN_RULE,
        design.display("RETENTION CLEANUP PREVIEW"), "",
        design.note("Preview uses actual stored records. Protected financial and audit policies are never included."),
        "",
    ]
    kb = []
    total = 0
    for policy in policies:
        candidates = await _retention_candidates(db, policy)
        total += len(candidates)
        lines.append(design.bullet("%s · table %s · older than %s days · affected records %d" % (
            policy.get("policy_key"), policy.get("table_name"),
            policy.get("retention_days"), len(candidates),
        )))
        if candidates:
            kb.append([InlineKeyboardButton(
                (_emoji_get('ui.clean_2d12cf', '🧹') + " Clean %s (%d)") % (policy.get("policy_key"), len(candidates)),
                callback_data="admin:sys:retention:run:%s" % policy.get("policy_key"),
            )])
    lines += ["", design.field("Total affected records", total)]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", kb + [[
        InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Data Retention'), callback_data="admin:sys:retention"),
    ]]))


async def retention_run(q, tg_id, key):
    if not (is_primary_owner(tg_id) or await _permitted(tg_id, PERM_DATABASE_OPS)):
        await _denied(q, "Database operations permission required.")
        return
    await ensure_retention_defaults()
    db = await get_db()
    policy = await db.fetchone("SELECT * FROM retention_policies WHERE policy_key=?", (key,))
    if not policy:
        await retention_screen(q, tg_id)
        return
    if policy.get("protected") or not policy.get("retention_days") or not policy.get("table_name"):
        await _screen(q, "\n".join([
            design.category(design.GLYPH["denied"], "Protected Policy"), "",
            design.warning("Protected financial, audit and keep-forever policies cannot be cleaned."),
        ]), submenu_kb("admin:sys:maintenance", [[
            InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Data Retention'), callback_data="admin:sys:retention"),
        ]]))
        return
    table = policy["table_name"]
    if table == "evidence_records":
        from bot import evidence as evidence_store
        removed = await evidence_store.cleanup_evidence(policy["retention_days"])
    else:
        if table == "backups":
            rows = await _retention_candidates(db, policy)
            removed = 0
            import os
            for row in rows:
                path = row.get("path")
                try:
                    if path and os.path.exists(path):
                        os.remove(path)
                except Exception as e:
                    logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
                await db.delete("backups", "id=?", (row.get("id"),))
                removed += 1
        else:
            candidates = await _retention_candidates(db, policy)
            removed = len(candidates)
            for row in candidates:
                await db.delete(table, "id=?", (row.get("id"),))
    await log_audit(tg_id, "retention_cleanup", "retention", key,
                    "table=%s removed=%d days=%s" % (table, removed, policy["retention_days"]),
                    severity="WARNING")
    await _screen(q, "\n".join([
        design.category(design.GLYPH["ok"], "Retention Cleanup Complete"), "",
        design.field("Policy", key),
        design.field("Table", table),
        design.field("Records removed", removed),
        design.note("Financial records and audit history were not touched."),
    ]), submenu_kb("admin:sys:maintenance", [[
        InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Data Retention'), callback_data="admin:sys:retention"),
    ]]))


# --- Maintenance & Recovery --------------------------------------------------

async def maintenance_screen(q, tg_id):
    db = await get_db()
    stale_cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    stale = await _one(
        db, "SELECT COUNT(*) c FROM scan_jobs WHERE status IN ('RUNNING','STARTED') AND COALESCE(started_at, created_at) < ?",
        (stale_cutoff,),
    )
    running = await _one(db, "SELECT COUNT(*) c FROM scan_jobs WHERE status IN ('RUNNING','STARTED')")
    queued = await _one(db, "SELECT COUNT(*) c FROM background_jobs WHERE status IN ('PENDING','QUEUED')")
    failed_bg = await _one(db, "SELECT COUNT(*) c FROM background_jobs WHERE status='FAILED'")
    open_failures = await _one(db, "SELECT COUNT(*) c FROM operation_failures WHERE status='OPEN'")
    workers = await _one(db, "SELECT COUNT(*) c FROM workers")
    active_workers = await _one(db, "SELECT COUNT(*) c FROM workers WHERE status IN ('ONLINE','RUNNING','ACTIVE')")
    health = await app_info.service_health()
    unhealthy = [h for h in health if h["status"] not in ("OPERATIONAL",)]
    lines = [
        design.admin_signature("Maintenance & Recovery")[0], design.ADMIN_RULE,
        design.display("MAINTENANCE & RECOVERY"), "",
        design.field("Running scans", running),
        design.field("Stale running scans (over 1 hour)", stale),
        design.field("Queued background jobs", queued),
        design.field("Failed background jobs", failed_bg),
        design.field("Workers", "%d registered · %d active" % (workers, active_workers)),
        design.field("Open operation failures", open_failures),
        design.field("Unhealthy services", len(unhealthy)),
        "",
    ]
    for item in health:
        lines.append(design.bullet("%s %s: %s" % (
            design.status_word(item["status"])[0], item["name"], item["status"],
        )))
    lines += ["", design.note("Recovery actions are explicit, permission-checked and logged. Navigating away never stops an active scan.")]
    kb = [
        [InlineKeyboardButton((_emoji_get('ui.inspect_stale_scans_1a78e2', '🔎') + " Inspect Stale Scans"), callback_data="admin:sys:maint:stale")],
        [InlineKeyboardButton((_emoji_get('ui.queue_job_diagnostics_832876', '🩺') + " Queue & Job Diagnostics"), callback_data="admin:sys:maint:queue")],
        [InlineKeyboardButton((_emoji_get('ui.storage_check_39b608', '💽') + " Storage Check"), callback_data="admin:sys:maint:storage")],
        [InlineKeyboardButton((_emoji_get('ui.failed_operations_1da5fe', '🛠️') + " Failed Operations"), callback_data="admin:ops:failures")],
        [InlineKeyboardButton((_emoji_get('ui.worker_recovery_558a13', '👷') + " Worker Recovery"), callback_data="admin:sys:maint:workers")],
        [InlineKeyboardButton((_emoji_get('ui.database_diagnostics_f12e32', '🗄️') + " Database Diagnostics"), callback_data="admin:sys:db")],
        admin_export_row("system", "maintenance"),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", kb))


async def maintenance_stale(q, tg_id):
    db = await get_db()
    stale_cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    rows = await db.fetchall(
        "SELECT * FROM scan_jobs WHERE status IN ('RUNNING','STARTED') "
        "AND scan_type != 'DISCOVERY' "
        "AND COALESCE(started_at, created_at) < ? ORDER BY id DESC LIMIT 30",
        (stale_cutoff,),
    )
    discovery_row = await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE status IN ('RUNNING','STARTED') "
        "AND scan_type = 'DISCOVERY' AND COALESCE(started_at, created_at) < ?",
        (stale_cutoff,),
    )
    protected_discovery = int((discovery_row or {}).get("c") or 0)
    lines = [
        design.admin_signature("Stale Scans")[0], design.ADMIN_RULE,
        design.display("STALE SCAN INSPECTION"), "",
        design.field("Stale scans", len(rows)),
        design.field("Protected Discovery scans", protected_discovery),
        design.note("A scan is listed here when it is still marked running more than one hour after it started."),
        design.note("Subdomain Discovery scans follow their own session lifecycle and are not listed or changed here."),
        "",
    ]
    for row in rows:
        lines.append(design.bullet("%s · %s · %s · user %s · started %s" % (
            row.get("job_id"), row.get("scan_type"), row.get("target"),
            row.get("user_telegram_id"), str(row.get("started_at") or row.get("created_at") or "")[:19],
        )))
    kb = []
    if rows:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.mark_stale_scans_interrupted_confirm_373ac4', '🛠️') + " Mark Stale Scans Interrupted (confirm)"),
            callback_data="admin:sys:maint:stale:confirm",
        )])
    kb.append([InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Maintenance'), callback_data="admin:sys:maintenance")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", kb))


async def maintenance_stale_confirm(q, tg_id):
    if not (is_primary_owner(tg_id) or await _permitted(tg_id, PERM_DATABASE_OPS) or await _permitted(tg_id, "system_operations")):
        await _denied(q, "System operations permission required.")
        return
    from workers.foreground_jobs import active_foreground_jobs
    db = await get_db()
    stale_cutoff = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
    all_rows = await db.fetchall(
        "SELECT job_id, cancel_flag FROM scan_jobs WHERE status IN ('RUNNING','STARTED') "
        "AND scan_type != 'DISCOVERY' AND COALESCE(started_at, created_at) < ?",
        (stale_cutoff,),
    )
    discovery_row = await db.fetchone(
        "SELECT COUNT(*) c FROM scan_jobs WHERE status IN ('RUNNING','STARTED') "
        "AND scan_type = 'DISCOVERY' AND COALESCE(started_at, created_at) < ?",
        (stale_cutoff,),
    )
    protected_discovery = int((discovery_row or {}).get("c") or 0)
    active = active_foreground_jobs()
    import json as _json
    background = await db.fetchall(
        "SELECT payload FROM background_jobs WHERE status IN "
        "('PENDING','QUEUED','RUNNING','STARTED','PAUSED','RETRYING')"
    )
    for bg in background:
        try:
            payload = _json.loads(bg.get("payload") or "{}")
        except Exception:
            payload = {}
        if isinstance(payload, dict) and payload.get("scan_job_id"):
            active.add(str(payload["scan_job_id"]))
    skipped_active = sum(1 for row in all_rows if str(row.get("job_id")) in active)
    rows = [row for row in all_rows if str(row.get("job_id")) not in active]
    now = now_iso()
    interrupted = 0
    cancelled = 0
    for row in rows:
        if row.get("cancel_flag"):
            await db.update("scan_jobs", {
                "status": "CANCELLED", "finished_at": now,
                "error": "Cancellation preserved by administrator recovery; partial results kept.",
            }, "job_id=?", (row["job_id"],))
            cancelled += 1
        else:
            await db.update("scan_jobs", {
                "status": "INTERRUPTED", "finished_at": now,
                "error": "Marked interrupted by administrator recovery: no progress for over one hour.",
            }, "job_id=?", (row["job_id"],))
            interrupted += 1
    await log_audit(tg_id, "stale_scans_interrupted", "scan_job", "bulk",
                    "interrupted=%d cancelled=%d skipped_active=%d protected_discovery=%d" % (
                        interrupted, cancelled, skipped_active, protected_discovery,
                    ), severity="WARNING")
    await _screen(q, "\n".join([
        design.category(design.GLYPH["ok"], "Stale Scans Recovered"), "",
        design.field("Scans marked INTERRUPTED", interrupted),
        design.field("Scans marked CANCELLED", cancelled),
        design.field("Active scans protected", skipped_active),
        design.field("Discovery scans protected", protected_discovery),
        design.note("Active scans and Subdomain Discovery scans were not interrupted. The action was logged in Audit Logs."),
    ]), submenu_kb("admin:sys:maintenance", [[
        InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Maintenance'), callback_data="admin:sys:maintenance"),
    ]]))


async def maintenance_queue(q, tg_id):
    db = await get_db()
    rows = await db.fetchall(
        "SELECT status, COUNT(*) c FROM background_jobs GROUP BY status ORDER BY status"
    )
    lines = [
        design.admin_signature("Queue Diagnostics")[0], design.ADMIN_RULE,
        design.display("QUEUE & JOB DIAGNOSTICS"), "",
    ]
    if not rows:
        lines.append(design.note("No background job records found."))
    for row in rows:
        lines.append(design.bullet("%s: %s" % (row["status"], row["c"])))
    failed = await db.fetchall(
        "SELECT job_id, owner_telegram_id, job_type, target, error, finished_at FROM background_jobs "
        "WHERE status='FAILED' ORDER BY id DESC LIMIT 10"
    )
    if failed:
        lines += ["", design.category((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️')), "Recent Failed Jobs")]
        for row in failed:
            lines.append(design.bullet("%s · %s · %s · %s" % (
                row["job_id"], row["job_type"], row.get("target"), str(row.get("error") or "")[:120],
            )))
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", [
        [InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data="admin:sys:maint:queue")],
    ]))


async def maintenance_storage(q, tg_id):
    from bot import evidence as evidence_store
    metrics = app_info.system_metrics()
    stats = await evidence_store.evidence_stats()
    from config.settings import Config
    import os
    db_size = None
    try:
        db_size = os.path.getsize(Config.DATABASE_PATH)
    except Exception as e:
        logging.getLogger(__name__).debug('ignored handler error in %s: %s', __name__, type(e).__name__)
    backup_dir = Config.BACKUP_DIR
    backup_count = len(os.listdir(backup_dir)) if os.path.isdir(backup_dir) else 0
    lines = [
        design.admin_signature("Storage Check")[0], design.ADMIN_RULE,
        design.display("STORAGE CHECK"), "",
        design.field("Storage status", "AVAILABLE" if metrics["disk_total"] else "UNAVAILABLE"),
        design.field("Total storage", app_info._bytes(metrics["disk_total"])),
        design.field("Used storage", "%s (%s%%)" % (
            app_info._bytes(metrics["disk_used"]), metrics["disk_percent"],
        )),
        design.field("Available storage", app_info._bytes(metrics["disk_free"])),
        design.field("Database size", app_info._bytes(db_size)),
        design.field("Evidence files stored", stats["stored"]),
        design.field("Evidence metadata only", stats["metadata_only"]),
        design.field("Evidence stored bytes", app_info._bytes(stats["bytes"])),
        design.field("Backup directory files", backup_count),
    ]
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", [
        [InlineKeyboardButton((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), callback_data="admin:sys:maint:storage")],
    ]))


async def maintenance_workers(q, tg_id):
    db = await get_db()
    workers = await db.fetchall("SELECT * FROM workers ORDER BY id DESC LIMIT 20")
    now = datetime.now(timezone.utc)
    lines = [
        design.admin_signature("Worker Recovery")[0], design.ADMIN_RULE,
        design.display("WORKER RECOVERY"), "",
    ]
    if not workers:
        lines.append(design.note("No worker heartbeats recorded."))
    stale_ids = []
    for row in workers:
        stale = False
        try:
            hb = datetime.fromisoformat(str(row.get("last_heartbeat") or "").replace("Z", "+00:00"))
            stale = (now - hb).total_seconds() > 300
        except Exception:
            stale = True
        if stale and str(row.get("status")).upper() not in ("OFFLINE", "STOPPED"):
            stale_ids.append(row["worker_id"])
        lines.append(design.bullet("%s · %s · %s · heartbeat %s%s" % (
            row.get("worker_id"), row.get("name") or "-", row.get("status"),
            str(row.get("last_heartbeat") or "-")[:19], " · STALE" if stale else "",
        )))
    kb = []
    if stale_ids:
        kb.append([InlineKeyboardButton(
            (_emoji_get('ui.mark_stale_workers_offline_confirm_591552', '🛠️') + " Mark Stale Workers OFFLINE (confirm)"),
            callback_data="admin:sys:maint:workers:confirm",
        )])
    kb.append([InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Maintenance'), callback_data="admin:sys:maintenance")])
    await _screen(q, "\n".join(lines), submenu_kb("admin:sys:maintenance", kb))


async def maintenance_workers_confirm(q, tg_id):
    if not (is_primary_owner(tg_id) or await _permitted(tg_id, "system_operations")):
        await _denied(q, "System operations permission required.")
        return
    db = await get_db()
    workers = await db.fetchall("SELECT * FROM workers")
    now = datetime.now(timezone.utc)
    changed = 0
    for row in workers:
        try:
            hb = datetime.fromisoformat(str(row.get("last_heartbeat") or "").replace("Z", "+00:00"))
            stale = (now - hb).total_seconds() > 300
        except Exception:
            stale = True
        if stale and str(row.get("status")).upper() not in ("OFFLINE", "STOPPED"):
            await db.update("workers", {
                "status": "OFFLINE", "active_tasks": 0,
                "detail": "marked offline by administrator recovery",
                "updated_at": now_iso(),
            }, "worker_id=?", (row["worker_id"],))
            changed += 1
    await log_audit(tg_id, "workers_marked_offline", "worker", "stale",
                    "count=%d" % changed, severity="WARNING")
    await _screen(q, "\n".join([
        design.category(design.GLYPH["ok"], "Worker Recovery Complete"), "",
        design.field("Workers marked OFFLINE", changed),
        design.note("The action was logged in Audit Logs."),
    ]), submenu_kb("admin:sys:maintenance", [[
        InlineKeyboardButton((_emoji_get("navigation.back", "↩️") + ' Worker Recovery'), callback_data="admin:sys:maint:workers"),
    ]]))


# --- Application Information ------------------------------------------------

async def app_screen(q, tg_id):
    rt = app_info.runtime_info()
    git = app_info.git_info()
    db_info = await app_info.database_info()
    lines = [
        design.admin_signature("Application Information")[0], design.ADMIN_RULE,
        design.display("APPLICATION INFORMATION"), "",
        design.field("Application name", rt["app_name"]),
        design.field("Version", rt["version"]),
        design.field("Git commit", git["commit"]),
        design.field("Git branch", git["branch"]),
        design.field("Deployment mode", rt["environment"]),
        design.field("Runtime", "Python " + rt["python"]),
        design.field("Database engine", db_info["engine"]),
        design.field("Database schema version", db_info.get("schema_version") or "-"),
        design.field("Hostname", rt["hostname"]),
        design.field("Timezone", rt["timezone"]),
        "",
        design.category((_emoji_get('ui.glyph_jigsaw_puzzle_piece_0aa4d6', '🧩')), "Installed Components"),
        design.bullet("Telegram bot (python-telegram-bot)"),
        design.bullet("Host Scanner: DNS, IP, HTTP, TLS/SNI, redirects, ports, WebSocket"),
        design.bullet("Subdomain Discovery"),
        design.bullet("Image Scanner + evidence storage"),
        design.bullet("Reports: PDF, CSV, XLSX"),
        design.bullet("Invoices and payment proofs"),
        design.bullet("Notifications and admin messaging"),
        design.bullet("Central emoji registry"),
        "",
        design.note("No environment variables or secrets are shown on this screen."),
    ]
    await _screen(q, "\n".join(lines), feature_section_menu("system", [
        ((_emoji_get("navigation.refresh_small", "↻") + ' Refresh'), "admin:sys:app"),
        ((_emoji_get('ui.database_management_41e940', '🗄️') + " Database Management"), "admin:sys:db"),
    ]))


# --- Denied helper -----------------------------------------------------------

async def _denied(q, message):
    await _screen(q, "\n".join([
        design.category(design.GLYPH["denied"], "Insufficient Permissions"), "",
        design.warning(message),
    ]), feature_section_menu("system", []))


# --- Text prompts ------------------------------------------------------------

async def handle_text(update, context, text):
    data = getattr(context, "user_data", None) or {}
    mode = data.get("admin_sys_mode")
    if not mode:
        return False
    tg_id = update.effective_user.id
    data.pop("admin_sys_mode", None)
    q = type("SysTextQuery", (), {
        "from_user": update.effective_user,
        "message": update.effective_message,
        "data": "",
    })()
    if mode.startswith("setting:"):
        key = mode.split(":", 1)[1]
        if not await _permitted(tg_id, PERM_SYSTEM_SETTINGS):
            await update.message.reply_text((_emoji_get('security.denied', '⛔') + " System settings permission required."))
            return True
        try:
            value = await _set_setting(tg_id, key, text.strip())
        except ValueError as e:
            await update.message.reply_text((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " ") + str(e))
            await setting_prompt(q, key)
            return True
        await update.message.reply_text((_emoji_get('ui.setting_saved_e8ed0f', '✅') + " Setting saved: %s") % SETTING_DEFS[key][0])
        await general_config(q, tg_id)
        return True
    if mode == "announcement":
        if not await _permitted(tg_id, PERM_NOTIFICATIONS):
            await update.message.reply_text((_emoji_get('security.denied', '⛔') + " Notification permission required."))
            return True
        try:
            aid = await save_announcement(tg_id, text.strip())
        except ValueError as e:
            await update.message.reply_text((_emoji_get('ui.glyph_warning_sign_76e163', '⚠️') + " ") + str(e))
            await announcement_prompt(q)
            return True
        await update.message.reply_text((_emoji_get('ui.announcement_saved_49da39', '✅') + " Announcement saved: %s") % aid)
        await announcements(q, tg_id)
        return True
    if mode.startswith("audit:"):
        if not await _permitted(tg_id, PERM_AUDIT_LOGS):
            await update.message.reply_text((_emoji_get('security.denied', '⛔') + " Audit log permission required."))
            return True
        parts = mode.split(":")
        filter_key = parts[1] if len(parts) > 1 else "all"
        range_key = parts[2] if len(parts) > 2 else "all"
        await audit_logs(q, tg_id, filter_key, 1, query=text.strip(), range_key=range_key)
        return True
    return False
