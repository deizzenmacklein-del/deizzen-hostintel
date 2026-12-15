"""Webhook configuration and token-exposure tests."""
from config.settings import Config


def test_webhook_fails_without_secret_token(monkeypatch):
    monkeypatch.setattr(Config, "DEPLOYMENT_MODE", "webhook")
    monkeypatch.setattr(Config, "WEBHOOK_URL", "https://example.com/abc")
    monkeypatch.setattr(Config, "WEBHOOK_SECRET_TOKEN", "")
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "123456:TOKEN")
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)
    errs = Config.validate()
    assert any("WEBHOOK_SECRET_TOKEN is required" in e for e in errs)


def test_webhook_rejects_bot_token_in_url(monkeypatch):
    monkeypatch.setattr(Config, "DEPLOYMENT_MODE", "webhook")
    monkeypatch.setattr(Config, "WEBHOOK_URL", "https://example.com/123456:TOKEN")
    monkeypatch.setattr(Config, "WEBHOOK_SECRET_TOKEN", "s3cr3t")
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "123456:TOKEN")
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)
    errs = Config.validate()
    assert any("TELEGRAM_BOT_TOKEN must not appear in WEBHOOK_URL" in e for e in errs)


def test_webhook_allows_secure_setup(monkeypatch):
    monkeypatch.setattr(Config, "DEPLOYMENT_MODE", "webhook")
    monkeypatch.setattr(Config, "WEBHOOK_URL", "https://example.com/abc")
    monkeypatch.setattr(Config, "WEBHOOK_SECRET_TOKEN", "s3cr3t")
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "123456:TOKEN")
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)
    errs = Config.validate()
    assert errs == []


def test_webhook_validates_polling_without_secret_token(monkeypatch):
    monkeypatch.setattr(Config, "DEPLOYMENT_MODE", "polling")
    monkeypatch.setattr(Config, "WEBHOOK_URL", "https://example.com/abc")
    monkeypatch.setattr(Config, "WEBHOOK_SECRET_TOKEN", "")
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "123456:TOKEN")
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1001)
    errs = Config.validate()
    assert errs == []


def test_config_does_not_expose_token_in_safe_dict(monkeypatch):
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "123456:TOKEN")
    monkeypatch.setattr(Config, "WEBHOOK_SECRET_TOKEN", "s3cr3t")
    safe = Config.to_dict_safe()
    assert "TELEGRAM_BOT_TOKEN" not in safe
    assert "WEBHOOK_SECRET_TOKEN" not in safe
