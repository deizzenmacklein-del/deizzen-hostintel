#!/usr/bin/env python3
"""Mandatory pre-deployment SQLite backup gate for DEIZZEN HOSTINTEL.

Reads DATABASE_PATH and BACKUP_DIR from the persistent production .env file
(process environment overrides, matching config/settings.py), makes a
consistent SQLite backup with the SQLite online backup API, verifies the copy,
records metadata, and applies a documented retention policy to pre-deployment
backups only.

The script never prints secrets from .env and never overwrites an existing
backup file.  Any failure exits non-zero so scripts/deploy.sh stops before it
changes the application release or restarts the service.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sqlite3
import sys
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

DEFAULT_APP_DIR = "/opt/deizzen-hostintel"
DEFAULT_KEEP = 10
DEFAULT_RETENTION_DAYS = 30
PENDING_NAME = ".pending-predeploy-backup"
BACKUP_PATTERN = re.compile(r"^predeploy_\d{8}T\d{12}Z_[0-9a-f]{12}(?:-\d+)?\.db$")


class BackupError(RuntimeError):
    """A backup gate failure with a safe, actionable message."""


def parse_env_file(path: Path) -> dict[str, str]:
    """Parse simple KEY=VALUE lines without executing or printing values."""
    values: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0].rstrip()
        values[key] = value
    return values


def _resolve_path(app_dir: Path, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = app_dir / path
    return path.resolve(strict=False)


def _positive_int(value: str | None, default: int, name: str) -> int:
    if value is None or str(value).strip() == "":
        return default
    try:
        number = int(str(value).strip())
    except ValueError:
        raise BackupError(f"{name} must be a positive integer") from None
    if number < 1:
        raise BackupError(f"{name} must be a positive integer")
    return number


def load_config(app_dir: Path, environ: dict[str, str] | None = None) -> dict:
    environ = os.environ if environ is None else environ
    env_file = app_dir / ".env"
    if not env_file.is_file():
        raise BackupError(f"production .env file not found: {env_file}")
    if not os.access(env_file, os.R_OK):
        raise BackupError(f"production .env file is not readable: {env_file}")
    try:
        values = parse_env_file(env_file)
    except OSError as exc:
        raise BackupError(f"could not read production .env: {exc}") from None
    for key in (
        "DATABASE_PATH",
        "BACKUP_DIR",
        "PREDEPLOY_BACKUP_KEEP",
        "PREDEPLOY_BACKUP_RETENTION_DAYS",
    ):
        if environ.get(key, "") != "":
            values[key] = environ[key]
    db_value = (values.get("DATABASE_PATH") or "data/hostintel.db").strip()
    if not db_value:
        raise BackupError("DATABASE_PATH is empty in production configuration")
    backup_value = (values.get("BACKUP_DIR") or "backups").strip()
    if not backup_value:
        raise BackupError("BACKUP_DIR is empty in production configuration")
    db_path = _resolve_path(app_dir, db_value)
    backup_root = _resolve_path(app_dir, backup_value)
    keep = _positive_int(values.get("PREDEPLOY_BACKUP_KEEP"), DEFAULT_KEEP, "PREDEPLOY_BACKUP_KEEP")
    retention_days = _positive_int(
        values.get("PREDEPLOY_BACKUP_RETENTION_DAYS"),
        DEFAULT_RETENTION_DAYS,
        "PREDEPLOY_BACKUP_RETENTION_DAYS",
    )
    return {
        "env_file": str(env_file),
        "database_path": db_path,
        "backup_root": backup_root,
        "predeploy_dir": backup_root / "predeploy",
        "keep": keep,
        "retention_days": retention_days,
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check_integrity(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size <= 0:
        return False
    uri = "file:" + urllib.parse.quote(str(path.resolve())) + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=30)
        try:
            rows = conn.execute("PRAGMA integrity_check").fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return False
    return rows == [("ok",)]


def _write_json_atomic(path: Path, payload: dict) -> None:
    tmp = path.with_name(path.name + ".tmp")
    data = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _unique_backup_path(directory: Path, stamp: str, commit_sha: str) -> Path:
    base = f"predeploy_{stamp}_{commit_sha[:12]}"
    candidate = directory / f"{base}.db"
    counter = 1
    while candidate.exists() or candidate.with_name(candidate.name + ".json").exists():
        counter += 1
        candidate = directory / f"{base}-{counter}.db"
    return candidate


def _backup_created_at(path: Path) -> datetime:
    sidecar = path.with_name(path.name + ".json")
    try:
        raw = json.loads(sidecar.read_text(encoding="utf-8")).get("created_at")
        if raw:
            return datetime.fromisoformat(str(raw).replace("Z", "+00:00")).astimezone(timezone.utc)
    except (OSError, ValueError, TypeError):
        pass
    try:
        stamp = path.name.split("_", 2)[1].rstrip("Z")
        return datetime.strptime(stamp, "%Y%m%dT%H%M%S%f").replace(tzinfo=timezone.utc)
    except (IndexError, ValueError):
        return datetime.fromtimestamp(path.stat().st_mtime, tz=timezone.utc)


def apply_retention(predeploy_dir: Path, keep: int, retention_days: int, now: datetime | None = None) -> list[str]:
    """Delete only old predeploy_*.db files; never touch other backups."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=retention_days)
    backups = [p for p in predeploy_dir.iterdir() if p.is_file() and BACKUP_PATTERN.match(p.name)]
    backups.sort(key=lambda p: (_backup_created_at(p), p.name), reverse=True)
    protected = set(backups[:keep])
    removed: list[str] = []
    for path in backups:
        if path in protected:
            continue
        created = _backup_created_at(path)
        if created >= cutoff:
            continue
        sidecar = path.with_name(path.name + ".json")
        try:
            path.unlink()
            if sidecar.exists():
                sidecar.unlink()
            removed.append(path.name)
        except OSError:
            pass
    return removed


def create_predeploy_backup(
    app_dir: Path,
    commit_sha: str,
    previous_release: str | None = None,
    now: datetime | None = None,
    integrity_check=None,
) -> dict:
    now = now or datetime.now(timezone.utc)
    if integrity_check is None:
        integrity_check = check_integrity
    if not re.fullmatch(r"[0-9a-f]{40}", commit_sha or ""):
        raise BackupError("invalid commit SHA")
    spec = load_config(app_dir)
    db_path: Path = spec["database_path"]
    predeploy_dir: Path = spec["predeploy_dir"]
    if not db_path.exists():
        raise BackupError(f"production database does not exist: {db_path}")
    if not db_path.is_file():
        raise BackupError(f"production database path is not a file: {db_path}")
    if not os.access(db_path, os.R_OK):
        raise BackupError(f"production database is not readable: {db_path}")
    if db_path.stat().st_size <= 0:
        raise BackupError(f"production database is empty: {db_path}")
    try:
        predeploy_dir.mkdir(parents=True, exist_ok=True, mode=0o770)
    except OSError as exc:
        raise BackupError(f"cannot create pre-deployment backup directory {predeploy_dir}: {exc}") from None
    if not os.access(predeploy_dir, os.W_OK):
        raise BackupError(f"pre-deployment backup directory is not writable: {predeploy_dir}")

    stamp = now.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    final_path = _unique_backup_path(predeploy_dir, stamp, commit_sha)
    try:
        fd = os.open(final_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
        os.close(fd)
    except FileExistsError:
        raise BackupError(f"refusing to overwrite existing backup: {final_path}") from None
    except OSError as exc:
        raise BackupError(f"cannot create backup file {final_path}: {exc}") from None

    created_files = [final_path]
    try:
        source_uri = "file:" + urllib.parse.quote(str(db_path.resolve())) + "?mode=ro"
        source = sqlite3.connect(source_uri, uri=True, timeout=30)
        target = sqlite3.connect(str(final_path), timeout=30)
        try:
            source.execute("PRAGMA busy_timeout=30000")
            source.backup(target)
        finally:
            target.close()
            source.close()

        if not final_path.is_file() or final_path.stat().st_size <= 0:
            raise BackupError("backup file is missing or empty after copy")
        try:
            with final_path.open("rb") as handle:
                if not handle.read(1):
                    raise BackupError("backup file is not readable")
        except OSError as exc:
            raise BackupError(f"backup file is not readable: {exc}") from None
        if not integrity_check(final_path):
            raise BackupError("backup failed SQLite integrity check")

        size = final_path.stat().st_size
        checksum = sha256_file(final_path)
        created_at = now.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
        metadata = {
            "schema_version": 1,
            "commit_sha": commit_sha,
            "created_at": created_at,
            "database_path": str(db_path),
            "backup_path": str(final_path),
            "backup_filename": final_path.name,
            "size_bytes": size,
            "sha256": checksum,
            "integrity_check": "ok",
            "previous_release": previous_release or None,
            "_keep": spec["keep"],
            "_retention_days": spec["retention_days"],
        }
        sidecar = final_path.with_name(final_path.name + ".json")
        created_files.append(sidecar)
        _write_json_atomic(sidecar, {k: v for k, v in metadata.items() if not k.startswith("_")})
        latest_path = predeploy_dir / "latest.json"
        _write_json_atomic(latest_path, {k: v for k, v in metadata.items() if not k.startswith("_")})
        metadata["removed_old_backups"] = apply_retention(
            predeploy_dir, spec["keep"], spec["retention_days"], now=now
        )
        metadata["latest_record"] = str(latest_path)
        return metadata
    except Exception:
        for path in created_files:
            try:
                path.unlink()
            except OSError:
                pass
        raise


def read_latest_backup(app_dir: Path) -> dict:
    spec = load_config(app_dir)
    latest = spec["predeploy_dir"] / "latest.json"
    if not latest.is_file():
        raise BackupError(f"no pre-deployment backup record found: {latest}")
    try:
        metadata = json.loads(latest.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise BackupError(f"cannot read pre-deployment backup record: {exc}") from None
    required = ("commit_sha", "created_at", "backup_path", "size_bytes", "sha256")
    missing = [key for key in required if key not in metadata]
    if missing:
        raise BackupError("backup record is missing fields: " + ", ".join(missing))
    return metadata


def verify_latest_backup(app_dir: Path, expected_commit_sha: str | None = None) -> dict:
    metadata = read_latest_backup(app_dir)
    if expected_commit_sha and metadata.get("commit_sha") != expected_commit_sha:
        raise BackupError(
            "latest pre-deployment backup belongs to commit "
            f"{metadata.get('commit_sha')}, expected {expected_commit_sha}"
        )
    path = Path(str(metadata["backup_path"]))
    if not path.is_file():
        raise BackupError(f"pre-deployment backup file is missing: {path}")
    if path.stat().st_size <= 0:
        raise BackupError(f"pre-deployment backup file is empty: {path}")
    if path.stat().st_size != metadata.get("size_bytes"):
        raise BackupError("pre-deployment backup size does not match its record")
    if sha256_file(path) != metadata.get("sha256"):
        raise BackupError("pre-deployment backup checksum does not match its record")
    if not check_integrity(path):
        raise BackupError("pre-deployment backup failed SQLite integrity check")
    return metadata


def _format_lines(metadata: dict) -> list[str]:
    return [
        f"predeploy_backup_path={metadata.get('backup_path')}",
        f"predeploy_backup_timestamp={metadata.get('created_at')}",
        f"predeploy_backup_size={metadata.get('size_bytes')}",
        f"predeploy_backup_sha256={metadata.get('sha256')}",
        f"predeploy_backup_commit={metadata.get('commit_sha')}",
        f"predeploy_previous_release={metadata.get('previous_release') or 'none'}",
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pre-deployment backup gate")
    parser.add_argument("--app-dir", default=DEFAULT_APP_DIR)
    parser.add_argument("--commit-sha")
    parser.add_argument("--previous-release", default=None)
    parser.add_argument("--verify-latest", action="store_true")
    parser.add_argument("--show-latest", action="store_true")
    parser.add_argument("--expected-commit-sha", default=None)
    args = parser.parse_args(argv)
    app_dir = Path(args.app_dir)
    try:
        if args.show_latest:
            metadata = read_latest_backup(app_dir)
            for line in _format_lines(metadata):
                print(line)
            return 0
        if args.verify_latest:
            metadata = verify_latest_backup(app_dir, args.expected_commit_sha)
            for line in _format_lines(metadata):
                print(line)
            print("predeploy_backup_verified=yes")
            return 0
        if not args.commit_sha:
            raise BackupError("--commit-sha is required")
        metadata = create_predeploy_backup(
            app_dir, args.commit_sha, previous_release=args.previous_release
        )
        for line in _format_lines(metadata):
            print(line)
        removed = metadata.get("removed_old_backups") or []
        if removed:
            print("predeploy_retention_removed=" + ",".join(removed))
        print("predeploy_backup_verified=yes")
        return 0
    except (BackupError, sqlite3.Error, OSError) as exc:
        print(f"ERROR: pre-deployment backup gate failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
