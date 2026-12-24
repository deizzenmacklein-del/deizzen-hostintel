"""DEIZZEN HOSTINTEL - Main entry point."""
import logging
import os
from telegram import Update
from telegram.ext import (
    Application, CommandHandler, CallbackQueryHandler, MessageHandler, filters
)
from config.settings import Config
from database.db import get_db
from security.auth import ensure_primary_owner_record, ensure_backup_owner_record

logging.basicConfig(
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    level=getattr(logging, Config.LOG_LEVEL, logging.INFO),
)
logger = logging.getLogger(__name__)

# Telegram polling logs every HTTP call at INFO. Keep warnings and errors only,
# so the service log stays readable. Application logs are not affected.
logging.getLogger("httpx").setLevel(logging.WARNING)
logging.getLogger("httpcore").setLevel(logging.WARNING)


async def post_init(app):
    db = await get_db()
    await ensure_primary_owner_record()
    await ensure_backup_owner_record()
    # Load the central emoji registry and its safe defaults.
    try:
        from bot.ui import emoji as emoji_registry
        await emoji_registry.ensure_defaults()
        await emoji_registry.load_cache()
    except Exception as e:
        logger.warning("emoji registry initialization skipped: %s", e)
    try:
        from bot.handlers.system_admin import ensure_notification_defaults, ensure_retention_defaults, ensure_providers
        from bot.handlers.reporting_ops import ensure_template
        from bot.handlers.message_users import ensure_templates
        await ensure_notification_defaults()
        await ensure_retention_defaults()
        await ensure_providers()
        await ensure_template()
        await ensure_templates()
    except Exception as e:
        logger.warning("admin defaults initialization skipped: %s", e)
    from workers.scheduler import start_scheduler
    await start_scheduler(bot=app.bot)
    logger.info("Database initialized. Primary owner: %s", Config.PRIMARY_OWNER_ID)


async def on_error(update, context):
    logger.exception("Handler error: %s", context.error)
    try:
        if update is not None and update.effective_message is not None:
            from bot.ui import design
            from bot.ui.formatting import render
            lines = [
                design.category(design.GLYPH["bad"], "Action Failed"), "",
                design.warning(str(context.error)[:300]),
                "",
                design.note("The action did not complete. Try again from the dashboard."),
            ]
            await update.effective_message.reply_text(
                render("\n".join(lines)), parse_mode="HTML",
            )
    except Exception:
        logger.exception("Could not report the handler error to the user")


async def post_shutdown(app):
    from workers.scheduler import stop_scheduler
    await stop_scheduler()
    logger.info("Scheduler stopped")


def main():
    errors = Config.validate()
    if errors:
        for e in errors:
            logger.error("Config error: %s", e)
        raise SystemExit("Missing required configuration. See .env.example")

    # Concurrent updates: the Cancel button must be handled while a scan runs.
    app = (
        Application.builder()
        .token(Config.TELEGRAM_BOT_TOKEN)
        .concurrent_updates(4)
        .post_init(post_init)
        .post_shutdown(post_shutdown)
        .build()
    )

    # imports handlers
    from bot.handlers.start import start_command, cancel_command
    from bot.handlers.callbacks import callback_router
    from bot.handlers.notifications import notifications_command
    from bot.handlers.daily_ops import previewdaily_command
    from bot.handlers.registry_views import registry_router
    from bot.handlers.admin_messages import admin_message_conversation
    from bot.handlers.invoice_ops import (
        admin_invoice_conversation,
        set_payment_info_command,
    )
    from bot.handlers.text_router import text_router
    from bot.handlers.import_ops import import_command, import_message_handler
    from bot.menu_v3.router import (
        menu_v3_router, menu_v3_document_router, handle_legacy_callback,
    )
    from bot.handlers.image_ops import image_command, image_message_handler
    from bot.handlers.commands import (
        scan_command, sni_command, ws_command, discover_command,
        history_command, account_command, help_command, admin_command,
        ports_command, fetch_command, engines_command, benchmark_command,
        approve_command, reject_command, block_command, suspend_command,
        restore_command, backup_command, appoint_admin_command,
        remove_admin_command, lockdown_command, unlock_command,
        recover_command,
    )

    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("cancel", cancel_command))
    app.add_handler(CommandHandler("scan", scan_command))
    app.add_handler(CommandHandler("ports", ports_command))
    app.add_handler(CommandHandler("fetch", fetch_command))
    app.add_handler(CommandHandler("sni", sni_command))
    app.add_handler(CommandHandler("ws", ws_command))
    app.add_handler(CommandHandler("discover", discover_command))
    app.add_handler(CommandHandler("image", image_command))
    app.add_handler(CommandHandler("import", import_command))
    app.add_handler(CommandHandler("history", history_command))
    app.add_handler(CommandHandler("reports", history_command))
    app.add_handler(CommandHandler("notifications", notifications_command))
    app.add_handler(CommandHandler("previewdaily", previewdaily_command))
    app.add_handler(CommandHandler("account", account_command))
    app.add_handler(CommandHandler("help", help_command))
    app.add_handler(CommandHandler("engines", engines_command))
    app.add_handler(CommandHandler("benchmark", benchmark_command))
    app.add_handler(CommandHandler("admin", admin_command))
    app.add_handler(CommandHandler("approve", approve_command))
    app.add_handler(CommandHandler("reject", reject_command))
    app.add_handler(CommandHandler("block", block_command))
    app.add_handler(CommandHandler("suspend", suspend_command))
    app.add_handler(CommandHandler("restore", restore_command))
    app.add_handler(CommandHandler("backup", backup_command))
    app.add_handler(CommandHandler("appoint_admin", appoint_admin_command))
    app.add_handler(CommandHandler("remove_admin", remove_admin_command))
    app.add_handler(CommandHandler("lockdown", lockdown_command))
    app.add_handler(CommandHandler("unlock", unlock_command))
    app.add_handler(CommandHandler("recover", recover_command))
    # Invoice conversations run before the general callback router so their
    # state handlers own the reply while a form is active.
    app.add_handler(admin_invoice_conversation)
    app.add_handler(CommandHandler("setpaymentinfo", set_payment_info_command))
    # Administrator-to-user message/document delivery conversation runs before
    # the general callback router so its state handlers own the reply.
    app.add_handler(admin_message_conversation)
    # Menu v3 owns the new user and admin screens.  Old callbacks in old
    # messages are mapped to the matching new screen at the top of
    # callback_router.
    app.add_handler(CallbackQueryHandler(menu_v3_router, pattern=r"^v3:"))
    app.add_handler(CallbackQueryHandler(registry_router, pattern=r"^admin:registry"))
    app.add_handler(CallbackQueryHandler(callback_router))
    # Menu v3 input flows (import upload, payment proof) run before the legacy
    # import document handler and the image handler.
    app.add_handler(MessageHandler(
        filters.Document.ALL | filters.PHOTO, menu_v3_document_router,
    ), group=-2)
    # Import files are handled while an import prompt is armed; the handler
    # returns for all other documents.  It runs before the image handler.
    app.add_handler(MessageHandler(
        filters.Document.TEXT | filters.Document.FileExtension("csv"),
        import_message_handler,
    ), group=-1)
    # Image Scanner: a photo or image document is OCRed without requiring a
    # command.  It is registered before the text router so an image is never
    # mistaken for a scan target.
    app.add_handler(MessageHandler(
        filters.PHOTO | filters.Document.IMAGE, image_message_handler,
    ))
    # Plain text: a typed host becomes a scan target after a scan mode is chosen.
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, text_router))
    app.add_error_handler(on_error)

    os.makedirs(Config.LOG_DIR, exist_ok=True)
    os.makedirs(os.path.dirname(Config.DATABASE_PATH), exist_ok=True)
    os.makedirs(Config.BACKUP_DIR, exist_ok=True)

    if Config.DEPLOYMENT_MODE == "webhook" and Config.WEBHOOK_URL:
        logger.info("Starting webhook mode")
        app.run_webhook(
            listen="0.0.0.0",
            port=Config.WEBHOOK_PORT,
            url_path="",
            webhook_url=Config.WEBHOOK_URL,
            secret_token=Config.WEBHOOK_SECRET_TOKEN or None,
        )
    else:
        logger.info("Starting polling mode")
        app.run_polling(allowed_updates=Update.ALL_TYPES)


if __name__ == "__main__":
    main()
