"""Regression tests for the pre-deployment backup gate, token diagnostics,
rollback artifact identification, and smoke-test reporting."""
from __future__ import annotations

import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
SCRIPTS = REPO / "scripts"


def load_script(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS / filename)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


DEPLOY = load_script("predeploy_backup_under_test", "predeploy_backup.py")
GITHUB_CHECK = load_script("github_permissions_check_under_test", "github_permissions_check.py")
SMOKE = load_script("live_smoke_under_test", "live_smoke.py")
SHA = "a" * 40


@pytest.fixture(autouse=True)
def clean_backup_env(monkeypatch):
    for key in (
        "DATABASE_PATH",
        "BACKUP_DIR",
        "PREDEPLOY_BACKUP_KEEP",
        "PREDEPLOY_BACKUP_RETENTION_DAYS",
    ):
        monkeypatch.delenv(key, raising=False)


def make_app(tmp_path: Path, db_value: str = "data/hostintel.db", create_db: bool = True) -> Path:
    app = tmp_path / "app"
    (app / "data").mkdir(parents=True)
    (app / "backups").mkdir(parents=True)
    (app / ".env").write_text(
        f"DATABASE_PATH={db_value}\nBACKUP_DIR=backups\n",
        encoding="utf-8",
    )
    if create_db:
        db_path = app / db_value if not Path(db_value).is_absolute() else Path(db_value)
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path)
        conn.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, value TEXT)")
        conn.execute("INSERT INTO items(value) VALUES ('safe-test')")
        conn.commit()
        conn.close()
    return app


def install_helper(app: Path, content: str | None = None) -> Path:
    helper = app / "predeploy_backup.py"
    helper.write_text(content or (SCRIPTS / "predeploy_backup.py").read_text(encoding="utf-8"), encoding="utf-8")
    helper.chmod(0o755)
    return helper


def deploy_env(app: Path, helper: Path | None = None) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("DATABASE_PATH", "BACKUP_DIR", "PREDEPLOY_BACKUP_KEEP", "PREDEPLOY_BACKUP_RETENTION_DAYS"):
        env.pop(key, None)
    env["APP_DIR"] = str(app)
    env["PREDEPLOY_BACKUP_SCRIPT"] = str(helper or app / "predeploy_backup.py")
    env["PREDEPLOY_PYTHON"] = sys.executable
    env["HEALTH_WAIT"] = "0"
    return env


def make_git_release(app: Path) -> tuple[str, Path]:
    release = app / "releases" / "release-source"
    release.mkdir(parents=True)
    subprocess.run(["git", "init", "-q"], cwd=release, check=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=release, check=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=release, check=True)
    (release / "README.md").write_text("release\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=release, check=True)
    subprocess.run(["git", "commit", "-q", "-m", "test release"], cwd=release, check=True)
    sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=release, text=True).strip()
    final_release = app / "releases" / sha
    release.rename(final_release)
    return sha, final_release


def fake_sudo_dir(tmp_path: Path) -> Path:
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir()
    sudo = bin_dir / "sudo"
    sudo.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    sudo.chmod(0o755)
    return bin_dir


# ---------------------------------------------------------------------------
# Backup gate success and failure
# ---------------------------------------------------------------------------

def test_backup_success_records_metadata_checksum_and_retention(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    predeploy_dir = app / "backups" / "predeploy"
    predeploy_dir.mkdir(parents=True)
    manual_backup = app / "backups" / "backup_manual.db"
    manual_backup.write_bytes(b"manual-existing-backup")
    monkeypatch.setenv("PREDEPLOY_BACKUP_KEEP", "2")
    monkeypatch.setenv("PREDEPLOY_BACKUP_RETENTION_DAYS", "30")
    now = datetime(2026, 12, 16, 12, 0, tzinfo=timezone.utc)

    old = DEPLOY.create_predeploy_backup(
        app, SHA, previous_release="/opt/deizzen-hostintel/releases/old",
        now=now - timedelta(days=40),
    )
    mid = DEPLOY.create_predeploy_backup(
        app, SHA, previous_release="/opt/deizzen-hostintel/releases/old",
        now=now - timedelta(days=20),
    )
    latest = DEPLOY.create_predeploy_backup(
        app, SHA, previous_release="/opt/deizzen-hostintel/releases/previous",
        now=now,
    )

    assert old["backup_path"] != mid["backup_path"] != latest["backup_path"]
    assert not Path(old["backup_path"]).exists()
    assert not Path(old["backup_path"] + ".json").exists()
    assert manual_backup.exists()
    assert Path(mid["backup_path"]).exists()
    assert Path(latest["backup_path"]).exists()
    assert latest["size_bytes"] > 0
    assert latest["sha256"] == DEPLOY.sha256_file(Path(latest["backup_path"]))
    assert latest["integrity_check"] == "ok"
    assert latest["previous_release"] == "/opt/deizzen-hostintel/releases/previous"
    record = json.loads((predeploy_dir / "latest.json").read_text(encoding="utf-8"))
    assert record["commit_sha"] == SHA
    assert record["created_at"].endswith("Z")
    assert record["backup_path"] == latest["backup_path"]
    assert record["size_bytes"] == latest["size_bytes"]
    assert record["sha256"] == latest["sha256"]
    verified = DEPLOY.verify_latest_backup(app, expected_commit_sha=SHA)
    assert verified["sha256"] == latest["sha256"]


def test_backup_failure_missing_database_blocks_deploy_before_any_change(tmp_path):
    app = make_app(tmp_path, create_db=False)
    install_helper(app)
    result = subprocess.run(
        ["bash", str(SCRIPTS / "deploy.sh"), SHA],
        env=deploy_env(app), capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert "pre-deployment database backup failed" in result.stderr
    assert not (app / "releases").exists()
    assert not (app / "current").exists()
    assert not (app / "previous-release").exists()


def test_missing_backup_gate_script_blocks_deploy(tmp_path):
    app = make_app(tmp_path)
    result = subprocess.run(
        ["bash", str(SCRIPTS / "deploy.sh"), SHA],
        env=deploy_env(app, helper=app / "missing.py"),
        capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert "backup gate script is missing" in result.stderr
    assert not (app / "releases").exists()
    assert not (app / "current").exists()


def test_nonzero_backup_gate_blocks_deploy(tmp_path):
    app = make_app(tmp_path)
    helper = install_helper(app, "#!/usr/bin/env python3\nimport sys\nprint('integrity failed', file=sys.stderr)\nsys.exit(1)\n")
    result = subprocess.run(
        ["bash", str(SCRIPTS / "deploy.sh"), SHA],
        env=deploy_env(app, helper=helper), capture_output=True, text=True, timeout=30,
    )
    assert result.returncode != 0
    assert "pre-deployment database backup failed" in result.stderr
    assert not (app / "releases").exists()
    assert not (app / "current").exists()


def test_integrity_check_failure_cleans_partial_backup(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    monkeypatch.setattr(DEPLOY, "check_integrity", lambda _path: False)
    with pytest.raises(DEPLOY.BackupError, match="integrity check"):
        DEPLOY.create_predeploy_backup(app, SHA)
    predeploy_dir = app / "backups" / "predeploy"
    assert not list(predeploy_dir.glob("predeploy_*.db"))
    assert not (predeploy_dir / "latest.json").exists()


def test_corrupt_source_database_fails_integrity_or_backup(tmp_path, monkeypatch):
    app = make_app(tmp_path)
    (app / "data" / "hostintel.db").write_bytes(b"not a sqlite database")
    with pytest.raises((DEPLOY.BackupError, sqlite3.Error)):
        DEPLOY.create_predeploy_backup(app, SHA)
    predeploy_dir = app / "backups" / "predeploy"
    assert not list(predeploy_dir.glob("predeploy_*.db"))
    assert not (predeploy_dir / "latest.json").exists()


# ---------------------------------------------------------------------------
# Verify and rollback artifact identification
# ---------------------------------------------------------------------------

def test_verify_deploy_requires_backup_matching_commit(tmp_path):
    app = make_app(tmp_path)
    helper = install_helper(app)
    sha, release = make_git_release(app)
    DEPLOY.create_predeploy_backup(app, sha, previous_release="/opt/deizzen-hostintel/releases/old")
    os.symlink(release, app / "current")
    env = deploy_env(app, helper)
    env["PATH"] = f"{fake_sudo_dir(tmp_path)}:{env.get('PATH', '')}"

    result = subprocess.run(
        ["bash", str(SCRIPTS / "verify_deploy.sh"), sha],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "predeploy_backup_verified=yes" in result.stdout
    assert f"predeploy_backup_commit={sha}" in result.stdout
    assert "predeploy_previous_release=/opt/deizzen-hostintel/releases/old" in result.stdout

    # A changed backup file must fail verification.
    backup_path = Path(DEPLOY.read_latest_backup(app)["backup_path"])
    backup_path.write_bytes(backup_path.read_bytes() + b"tampered")
    failed = subprocess.run(
        ["bash", str(SCRIPTS / "verify_deploy.sh"), sha],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert failed.returncode != 0
    assert "backup verification failed" in failed.stderr


def test_rollback_identifies_previous_release_and_backup(tmp_path):
    app = make_app(tmp_path)
    helper = install_helper(app)
    previous = app / "releases" / "previous"
    current = app / "releases" / "current"
    previous.mkdir(parents=True)
    current.mkdir(parents=True)
    os.symlink(current, app / "current")
    (app / "previous-release").write_text(str(previous) + "\n", encoding="utf-8")
    metadata = DEPLOY.create_predeploy_backup(app, SHA, previous_release=str(previous))
    env = deploy_env(app, helper)
    env["PATH"] = f"{fake_sudo_dir(tmp_path)}:{env.get('PATH', '')}"
    result = subprocess.run(
        ["bash", str(SCRIPTS / "rollback.sh")],
        env=env, capture_output=True, text=True, timeout=30,
    )
    assert result.returncode == 0, result.stderr
    assert "Pre-deployment backup metadata" in result.stdout
    assert f"predeploy_backup_path={metadata['backup_path']}" in result.stdout
    assert f"predeploy_previous_release={previous}" in result.stdout
    assert f"Rolling back from '{current}' to '{previous}'" in result.stdout
    assert "Rollback succeeded" in result.stdout


# ---------------------------------------------------------------------------
# Deployment workflow contains mandatory ordering
# ---------------------------------------------------------------------------

def test_workflow_installs_backup_helper_before_deploy_script():
    text = (REPO / ".github" / "workflows" / "deploy.yml").read_text(encoding="utf-8")
    assert "scripts/predeploy_backup.py" in text
    assert text.index("scripts/predeploy_backup.py") < text.index('bash "$APP_DIR/deploy.sh"')
    assert "Pre-deployment backup" in text
    assert "pre-deployment backup" in text.lower()


def test_deploy_script_runs_backup_gate_before_release_creation():
    text = (SCRIPTS / "deploy.sh").read_text(encoding="utf-8")
    assert text.index("pre-deployment backup gate") < text.index("mkdir -p \"$RELEASES_DIR\"")
    assert text.index("pre-deployment backup gate") < text.index("git clone")


# ---------------------------------------------------------------------------
# GitHub token and permission handling
# ---------------------------------------------------------------------------

def test_github_token_classification_and_required_permissions():
    assert GITHUB_CHECK.classify_token("github_pat_example") == "fine-grained personal access token"
    assert GITHUB_CHECK.classify_token("ghp_example") == "classic personal access token"
    assert GITHUB_CHECK.classify_token("") == "unknown credential type"
    rows = {row["permission"]: row["access"] for row in GITHUB_CHECK.permission_rows("fine-grained personal access token")}
    assert rows["Pull requests"] == "Read and write"
    assert rows["Issues"] == "Read and write"
    assert rows["Workflows"] == "Read and write"
    assert rows["Actions"] == "Read"
    assert "Contents" in rows and "Metadata" in rows


def test_github_403_explains_missing_permission():
    message = GITHUB_CHECK.explain_http_error(
        "create or update pull request", 403, "Resource not accessible by personal access token"
    )
    assert "HTTP 403" in message
    assert "Pull requests: Read and write" in message
    assert "lacks permission" in message


def test_github_check_reports_read_access_failures():
    def fake_api(repo, token, path):
        if path == "":
            return 200, {"full_name": repo}
        if path.startswith("/commits/"):
            return 200, {"sha": SHA}
        return 403, {"message": "Resource not accessible by personal access token"}

    report = GITHUB_CHECK.check_access("owner/repo", "main", "github_pat_secret", fake_api)
    assert report["token_type"] == "fine-grained personal access token"
    failed = [c for c in report["checks"] if not c["ok"]]
    assert len(failed) == 1
    assert "Actions: Read" in failed[0]["detail"]
    text = GITHUB_CHECK.format_report(report, "owner/repo", "main")
    assert "github_pat_secret" not in text
    assert "[not displayed]" in text


def test_github_http_error_redacts_token(monkeypatch):
    token = "github_pat_verysecret"
    body = json.dumps({"message": f"Bad credentials for {token}"}).encode()

    class Response:
        status = 200

        def read(self):
            return b"{}"

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

    def fail(*args, **kwargs):
        raise __import__("urllib.error", fromlist=["HTTPError"]).HTTPError(
            "https://api.github.com/x", 403, "Forbidden", {}, __import__("io").BytesIO(body)
        )

    status, data = GITHUB_CHECK._api_get("owner/repo", token, "", urlopen=fail)
    assert status == 403
    assert token not in data["message"]
    assert "[REDACTED]" in data["message"]


# ---------------------------------------------------------------------------
# Smoke-test reporting
# ---------------------------------------------------------------------------

def test_smoke_report_blocks_unverified_checks():
    env = {"TELEGRAM_BOT_TOKEN": "secret-token", "PRIMARY_OWNER_ID": "1001", "BACKUP_OWNER_ID": "2002"}
    result = {
        "id": 123,
        "is_bot": True,
        "first_name": "Deizzen Hostinel",
        "username": "deizzen_hostintel_bot",
    }
    report = SMOKE.build_report(env, result, None, network_checked=True)
    by_number = {item["number"]: item for item in report["items"]}
    assert by_number[1]["status"] == "PASS"
    assert by_number[2]["status"] == "PASS"
    for number in range(3, 15):
        assert by_number[number]["status"] == "BLOCKED"
    assert report["overall"] == "INCOMPLETE"
    assert report["live_smoke_complete"] is False
    assert "secret-token" not in SMOKE.format_report(report)


def test_smoke_report_redacts_token_on_getme_failure():
    token = "secret-token-value"
    env = {"TELEGRAM_BOT_TOKEN": token, "PRIMARY_OWNER_ID": "1001", "BACKUP_OWNER_ID": "2000"}
    report = SMOKE.build_report(env, None, f"HTTP 401 for {token}", network_checked=True)
    by_number = {item["number"]: item for item in report["items"]}
    assert by_number[1]["status"] == "FAIL"
    assert token not in by_number[1]["evidence"]
    assert "[REDACTED]" in by_number[1]["evidence"]
    assert by_number[2]["status"] == "BLOCKED"
    assert report["overall"] == "INCOMPLETE"


def test_smoke_report_config_validation_and_no_network():
    ok, note = SMOKE._owner_config_ok({"PRIMARY_OWNER_ID": "1001", "BACKUP_OWNER_ID": "2002"})
    assert ok is True and "numeric" in note
    bad, note = SMOKE._owner_config_ok({"PRIMARY_OWNER_ID": "1001", "BACKUP_OWNER_ID": "abc"})
    assert bad is False and "BACKUP_OWNER_ID" in note
    report = SMOKE.build_report({"TELEGRAM_BOT_TOKEN": "x"}, network_checked=False)
    assert all(item["status"] == "BLOCKED" for item in report["items"][:2])
    assert report["overall"] == "INCOMPLETE"
