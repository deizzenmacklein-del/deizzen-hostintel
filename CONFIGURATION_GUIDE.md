# Configuration Guide

Copy .env.example to .env and fill values. Never commit .env.

Required:
- TELEGRAM_BOT_TOKEN: from @BotFather
- PRIMARY_OWNER_ID: your Telegram numeric ID

Optional:
- BACKUP_OWNER_ID: backup owner Telegram ID
- CONTACT_USERNAME: admin contact (default @deizzen; link https://t.me/deizzen)
- DEPLOYMENT_MODE: polling or webhook
- WEBHOOK_URL, WEBHOOK_PORT: for webhook mode
- DATABASE_PATH: SQLite file path
- CONN_TIMEOUT, RESP_TIMEOUT, MAX_REDIRECTS, DISCOVERY_DEPTH, MAX_CONCURRENCY, QUEUE_CAPACITY
- SCAN_RETENTION_DAYS, AUDIT_RETENTION_DAYS, REGISTRY_RETENTION_DAYS
- BACKUP_INTERVAL_HOURS, BACKUP_RETENTION_DAYS, BACKUP_DIR
- SCANS_PER_MINUTE, BULK_MAX_HOSTS
- MONITORING_DEFAULT_INTERVAL, ACTIVE_USER_DAYS
- RECOVERY_CODE: encrypted recovery code (owner-managed)
- Provider API keys: IPINFO_TOKEN, ABUSEIPDB_KEY, SHODAN_KEY, VIRUSTOTAL_KEY, SECURITYTRAILS_KEY
- LOG_LEVEL, LOG_DIR

Validation runs at startup; missing required settings stop the app safely.
