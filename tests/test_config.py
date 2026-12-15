import os
from config.settings import Config


def test_missing_token(monkeypatch):
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "")
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1)
    assert "TELEGRAM_BOT_TOKEN is required" in Config.validate()


def test_missing_owner(monkeypatch):
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "token")
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 0)
    assert "PRIMARY_OWNER_ID is required" in Config.validate()


def test_valid_config(monkeypatch):
    monkeypatch.setattr(Config, "TELEGRAM_BOT_TOKEN", "token")
    monkeypatch.setattr(Config, "PRIMARY_OWNER_ID", 1)
    assert Config.validate() == []


def test_safe_config_redacts_secrets():
    d = Config.to_dict_safe()
    assert "TELEGRAM_BOT_TOKEN" not in d
    assert "RECOVERY_CODE" not in d
