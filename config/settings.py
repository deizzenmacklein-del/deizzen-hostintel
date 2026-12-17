"""DEIZZEN HOSTINTEL - Configuration System.

Loads and validates environment configuration from .env.
"""
import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_PATH = BASE_DIR / ".env"

load_dotenv(ENV_PATH)


def _int(name, default=0):
    v = os.getenv(name, "")
    if v == "":
        return default
    try:
        return int(v)
    except ValueError:
        return default


def _float(name, default=0.0):
    v = os.getenv(name, "")
    if v == "":
        return default
    try:
        return float(v)
    except ValueError:
        return default


def _bool(name, default=False):
    v = os.getenv(name, "").strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return default


class Config:
    # Telegram
    TELEGRAM_BOT_TOKEN: str = os.getenv("TELEGRAM_BOT_TOKEN", "")
    PRIMARY_OWNER_ID: int = _int("PRIMARY_OWNER_ID", 0)
    BACKUP_OWNER_ID: int = _int("BACKUP_OWNER_ID", 0)
    # One configuration source for the administrator's Telegram profile link.
    CONTACT_USERNAME: str = os.getenv("CONTACT_USERNAME", "@deizzen")
    CONTACT_PHONE: str = os.getenv("CONTACT_PHONE", "011 448 9522")
    CONTACT_WHATSAPP: str = os.getenv("CONTACT_WHATSAPP", "011 44895 22")
    CONTACT_WHATSAPP_USERNAME: str = os.getenv("CONTACT_WHATSAPP_USERNAME", "@deizzen001")

    # Deployment
    DEPLOYMENT_MODE: str = os.getenv("DEPLOYMENT_MODE", "polling")  # polling or webhook
    WEBHOOK_URL: str = os.getenv("WEBHOOK_URL", "")
    WEBHOOK_PORT: int = _int("WEBHOOK_PORT", 8443)
    WEBHOOK_SECRET_TOKEN: str = os.getenv("WEBHOOK_SECRET_TOKEN", "")
    # Validation forbids the bot token in the webhook path.  Webhooks authenticate
    # with the X-Telegram-Bot-Api-Secret-Token header instead.

    # Database
    DATABASE_PATH: str = os.getenv("DATABASE_PATH", "data/hostintel.db")
    DATABASE_URL: str = os.getenv("DATABASE_URL", "")

    # Timezone
    TIMEZONE: str = os.getenv("TIMEZONE", "UTC")

    # Scanning defaults
    CONN_TIMEOUT: int = _int("CONN_TIMEOUT", 10)
    RESP_TIMEOUT: int = _int("RESP_TIMEOUT", 15)
    MAX_REDIRECTS: int = _int("MAX_REDIRECTS", 5)
    DISCOVERY_DEPTH: int = _int("DISCOVERY_DEPTH", 2)
    MAX_CONCURRENCY: int = _int("MAX_CONCURRENCY", 5)
    # Subdomain discovery has a wider candidate set.  These limits keep all
    # candidates checked without letting one slow resolver or host hold up
    # the full discovery scan.
    DISCOVERY_CONCURRENCY: int = _int("DISCOVERY_CONCURRENCY", 10)
    DISCOVERY_DNS_TIMEOUT: int = _int("DISCOVERY_DNS_TIMEOUT", 4)
    DISCOVERY_PROBE_TIMEOUT: int = _int("DISCOVERY_PROBE_TIMEOUT", 6)
    DISCOVERY_SOURCE_TIMEOUT: int = _int("DISCOVERY_SOURCE_TIMEOUT", 6)
    QUEUE_CAPACITY: int = _int("QUEUE_CAPACITY", 100)

    # Retention
    SCAN_RETENTION_DAYS: int = _int("SCAN_RETENTION_DAYS", 30)
    AUDIT_RETENTION_DAYS: int = _int("AUDIT_RETENTION_DAYS", 30)
    REGISTRY_RETENTION_DAYS: int = _int("REGISTRY_RETENTION_DAYS", 30)

    # Backup
    BACKUP_INTERVAL_HOURS: int = _int("BACKUP_INTERVAL_HOURS", 12)
    BACKUP_RETENTION_DAYS: int = _int("BACKUP_RETENTION_DAYS", 30)
    BACKUP_DIR: str = os.getenv("BACKUP_DIR", "backups")

    # Private image evidence storage (Phase 1)
    EVIDENCE_DIR: str = os.getenv("EVIDENCE_DIR", "data/evidence")

    # Controlled port diagnostics.  Only these ports can ever be probed.
    PORT_ALLOWLIST: str = os.getenv(
        "PORT_ALLOWLIST", "80,443,8080,8443,22,21,25,53,110,143,993,995"
    )
    PORT_SCAN_TIMEOUT: int = _int("PORT_SCAN_TIMEOUT", 4)
    PORT_BANNER_TIMEOUT: int = _int("PORT_BANNER_TIMEOUT", 3)
    PORT_MAX_CONCURRENCY: int = _int("PORT_MAX_CONCURRENCY", 8)

    # DNSSEC query bounds
    DNSSEC_QUERY_TIMEOUT: int = _int("DNSSEC_QUERY_TIMEOUT", 3)
    DNSSEC_QUERY_LIFETIME: int = _int("DNSSEC_QUERY_LIFETIME", 5)
    DNSSEC_MAX_QUERIES: int = _int("DNSSEC_MAX_QUERIES", 40)
    DNSSEC_MAX_CHAIN_DEPTH: int = _int("DNSSEC_MAX_CHAIN_DEPTH", 5)
    DNSSEC_TOTAL_TIMEOUT: int = _int("DNSSEC_TOTAL_TIMEOUT", 12)
    DNSSEC_MAX_RECORDS: int = _int("DNSSEC_MAX_RECORDS", 8)

    # Real-time registration lookup (RDAP)
    RDAP_TIMEOUT: int = _int("RDAP_TIMEOUT", 6)

    # Rate limits
    SCANS_PER_MINUTE: int = _int("SCANS_PER_MINUTE", 10)
    BULK_MAX_HOSTS: int = _int("BULK_MAX_HOSTS", 50)

    # Monitoring
    MONITORING_DEFAULT_INTERVAL: int = _int("MONITORING_DEFAULT_INTERVAL", 3600)
    ACTIVE_USER_DAYS: int = _int("ACTIVE_USER_DAYS", 30)
    DAILY_SUMMARY_TIME: str = os.getenv("DAILY_SUMMARY_TIME", "09:00")

    # Security
    RECOVERY_CODE: str = os.getenv("RECOVERY_CODE", "")
    EMERGENCY_THRESHOLD: int = _int("EMERGENCY_THRESHOLD", 5)

    # Provider API keys (optional)
    IPINFO_TOKEN: str = os.getenv("IPINFO_TOKEN", "")
    ABUSEIPDB_KEY: str = os.getenv("ABUSEIPDB_KEY", "")
    SHODAN_KEY: str = os.getenv("SHODAN_KEY", "")
    VIRUSTOTAL_KEY: str = os.getenv("VIRUSTOTAL_KEY", "")
    SECURITYTRAILS_KEY: str = os.getenv("SECURITYTRAILS_KEY", "")

    # Logging
    LOG_LEVEL: str = os.getenv("LOG_LEVEL", "INFO")
    LOG_DIR: str = os.getenv("LOG_DIR", "logs")

    @classmethod
    def validate(cls):
        errors = []
        if not cls.TELEGRAM_BOT_TOKEN:
            errors.append("TELEGRAM_BOT_TOKEN is required")
        if not cls.PRIMARY_OWNER_ID:
            errors.append("PRIMARY_OWNER_ID is required")
        if cls.DEPLOYMENT_MODE == "webhook" and cls.WEBHOOK_URL:
            if not cls.WEBHOOK_SECRET_TOKEN:
                errors.append("WEBHOOK_SECRET_TOKEN is required for webhook mode")
            token = cls.TELEGRAM_BOT_TOKEN
            if token and ("/" + token) in cls.WEBHOOK_URL:
                errors.append("TELEGRAM_BOT_TOKEN must not appear in WEBHOOK_URL")
        return errors

    @classmethod
    def to_dict_safe(cls):
        """Return config without secrets."""
        return {
            "PRIMARY_OWNER_ID": cls.PRIMARY_OWNER_ID,
            "BACKUP_OWNER_ID": cls.BACKUP_OWNER_ID,
            "DEPLOYMENT_MODE": cls.DEPLOYMENT_MODE,
            "TIMEZONE": cls.TIMEZONE,
            "CONN_TIMEOUT": cls.CONN_TIMEOUT,
            "RESP_TIMEOUT": cls.RESP_TIMEOUT,
            "MAX_REDIRECTS": cls.MAX_REDIRECTS,
            "DISCOVERY_DEPTH": cls.DISCOVERY_DEPTH,
            "MAX_CONCURRENCY": cls.MAX_CONCURRENCY,
            "DISCOVERY_CONCURRENCY": cls.DISCOVERY_CONCURRENCY,
            "DISCOVERY_DNS_TIMEOUT": cls.DISCOVERY_DNS_TIMEOUT,
            "DISCOVERY_PROBE_TIMEOUT": cls.DISCOVERY_PROBE_TIMEOUT,
            "DISCOVERY_SOURCE_TIMEOUT": cls.DISCOVERY_SOURCE_TIMEOUT,
            "QUEUE_CAPACITY": cls.QUEUE_CAPACITY,
            "SCAN_RETENTION_DAYS": cls.SCAN_RETENTION_DAYS,
            "AUDIT_RETENTION_DAYS": cls.AUDIT_RETENTION_DAYS,
            "BACKUP_INTERVAL_HOURS": cls.BACKUP_INTERVAL_HOURS,
            "BACKUP_RETENTION_DAYS": cls.BACKUP_RETENTION_DAYS,
            "SCANS_PER_MINUTE": cls.SCANS_PER_MINUTE,
            "BULK_MAX_HOSTS": cls.BULK_MAX_HOSTS,
            "MONITORING_DEFAULT_INTERVAL": cls.MONITORING_DEFAULT_INTERVAL,
            "ACTIVE_USER_DAYS": cls.ACTIVE_USER_DAYS,
            "LOG_LEVEL": cls.LOG_LEVEL,
            "WEBHOOK_URL": cls.WEBHOOK_URL if cls.WEBHOOK_URL else "",
            "WEBHOOK_PORT": cls.WEBHOOK_PORT,
        }
