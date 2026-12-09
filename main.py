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


async def post_init(app):
    db = await get_db()
    await ensure_primary_owner_record()
    await ensure_backup_owner_record()
    from workers.scheduler import start_scheduler
    await start_scheduler(bot=app.bot)
    logger.info("Database initialized. Primary owner: %s", Config.PRIMARY_OWNER_ID)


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

    app = Application.builder().token(Config.TELEGRAM_BOT_TOKEN).post_init(post_init).post_shutdown(post_shutdown).build()

    # imports handlers
    from bot.handlers.start import start_command
    from bot.handlers.callbacks import callback_router
    from bot.handlers.commands import (
        scan_command, sni_command, ws_command, discover_command,
        history_command, compare_command, account_command, help_command, admin_command,
        ports_command, fetch_command,
        approve_command, reject_command, block_command, suspend_command,
        restore_command, backup_command, appoint_admin_command,
        remove_admin_command, lockdown_command, unlock_command,
        recover_command,
    )

    app.add_handler(CommandHandler("start", start_command))
    app.add_handler(CommandHandler("scan", scan_command))
    app.add_handler(CommandHandler("ports", ports_command))
    app.add_handler(CommandHandler("fetch", fetch_command))
    app.add_handler(CommandHandler("sni", sni_command))
    app.add_handler(CommandHandler("ws", ws_command))
    app.add_handler(CommandHandler("discover", discover_command))
    app.add_handler(CommandHandler("history", history_command))
    app.add_handler(CommandHandler("compare", compare_command))
    app.add_handler(CommandHandler("account", account_command))
    app.add_handler(CommandHandler("help", help_command))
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
    app.add_handler(CallbackQueryHandler(callback_router))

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
