#!/usr/bin/env python3
"""Safe live Telegram smoke-check reporter for DEIZZEN HOSTINTEL.

Only calls the read-only Telegram getMe endpoint.  It never calls getUpdates,
never sends messages and never prints the bot token.  Checks that need a live
Telegram user account or VPS access are reported as BLOCKED, never as passed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

EXPECTED_USERNAME = "deizzen_hostintel_bot"
CHECKLIST = [
    (1, "Telegram Bot API getMe authentication"),
    (2, "Bot identity matches DEIZZEN HOSTINTEL"),
    (3, "/start works from a live user account"),
    (4, "Primary owner is recognized"),
    (5, "Backup owner is recognized"),
    (6, "User Panel loads"),
    (7, "Authorized Admin Panel access works"),
    (8, "Unauthorized access is denied"),
    (9, "Production database connectivity works"),
    (10, "Worker starts and processes a safe test job"),
    (11, "Scheduler starts exactly once"),
    (12, "A safe scheduled test job executes"),
    (13, "Application restart does not cause duplicate polling"),
    (14, "Production logs contain no exposed credentials"),
]


def redact(text: str, token: str) -> str:
    if token:
        text = text.replace(token, "[REDACTED]")
    return text


def fetch_get_me(token: str, urlopen=urllib.request.urlopen) -> tuple[dict | None, str | None]:
    if not token:
        return None, "TELEGRAM_BOT_TOKEN is not set"
    url = f"https://api.telegram.org/bot{token}/getMe"
    try:
        with urlopen(url, timeout=20) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read().decode("utf-8", "replace")
        except OSError:
            body = ""
        return None, redact(f"HTTP {exc.code}: {body[:300]}", token)
    except Exception as exc:  # noqa: BLE001 - report a safe error, never the URL
        return None, redact(f"{type(exc).__name__}: {exc}", token)
    result = payload.get("result") if isinstance(payload, dict) else None
    if not isinstance(payload, dict) or payload.get("ok") is not True or not isinstance(result, dict):
        return None, "Telegram API did not return ok=true getMe result"
    return result, None


def _owner_config_ok(env: dict[str, str]) -> tuple[bool, str]:
    problems = []
    for name in ("PRIMARY_OWNER_ID", "BACKUP_OWNER_ID"):
        raw = str(env.get(name, "")).strip()
        if not raw:
            problems.append(f"{name} is not set")
        else:
            try:
                if int(raw) <= 0:
                    problems.append(f"{name} is not a positive numeric ID")
            except ValueError:
                problems.append(f"{name} is not numeric")
    primary = str(env.get("PRIMARY_OWNER_ID", "")).strip()
    backup = str(env.get("BACKUP_OWNER_ID", "")).strip()
    if primary and backup and primary == backup:
        problems.append("PRIMARY_OWNER_ID and BACKUP_OWNER_ID are the same")
    return (not problems), "; ".join(problems) if problems else "numeric owner IDs configured"


def build_report(
    env: dict[str, str],
    get_me_result: dict | None = None,
    get_me_error: str | None = None,
    network_checked: bool = True,
) -> dict:
    token = str(env.get("TELEGRAM_BOT_TOKEN", ""))
    items: list[dict] = []

    def add(number: int, status: str, evidence: str) -> None:
        name = next(label for n, label in CHECKLIST if n == number)
        items.append({"number": number, "name": name, "status": status, "evidence": evidence})

    if not network_checked:
        add(1, "BLOCKED", "network check not run")
        add(2, "BLOCKED", "network check not run")
    elif get_me_error:
        add(1, "FAIL", redact(get_me_error, token))
        add(2, "BLOCKED", "getMe did not return a bot identity")
    elif isinstance(get_me_result, dict):
        bot_id = get_me_result.get("id")
        username = str(get_me_result.get("username") or "")
        is_bot = bool(get_me_result.get("is_bot"))
        if is_bot and bot_id:
            add(1, "PASS", f"getMe ok; bot_id={bot_id}; is_bot=true")
        else:
            add(1, "FAIL", "getMe response is not a bot identity")
        if username.lower() == EXPECTED_USERNAME:
            add(2, "PASS", f"username=@{username}; display_name={get_me_result.get('first_name', '')}")
        else:
            add(2, "FAIL", f"unexpected username=@{username or 'missing'}")
    else:
        add(1, "FAIL", "getMe was not checked")
        add(2, "BLOCKED", "getMe was not checked")

    config_ok, config_note = _owner_config_ok(env)
    owner_note = ("configured numeric owner IDs; live recognition needs Telegram login" if config_ok else config_note)
    blocked_3 = "requires a designated Telegram test account to send /start; not run automatically"
    add(3, "BLOCKED", blocked_3)
    add(4, "BLOCKED", owner_note)
    add(5, "BLOCKED", owner_note)
    add(6, "BLOCKED", "requires live user interaction with the deployed bot")
    add(7, "BLOCKED", "requires live primary-owner Telegram session")
    add(8, "BLOCKED", "requires live unauthorized account test; automated tests cover local authorization logic")
    add(9, "BLOCKED", "no VPS access from this runner; production database was not opened")
    add(10, "BLOCKED", "no VPS worker access or safe live test job from this runner")
    add(11, "BLOCKED", "production scheduler process count not observable from this runner")
    add(12, "BLOCKED", "no safe scheduled test job was created on production")
    add(13, "BLOCKED", "requires controlled service restart and single-poller checks on the VPS")
    add(14, "BLOCKED", "production journal was not read from this runner")

    complete = all(item["status"] == "PASS" for item in items)
    return {
        "overall": "PASS" if complete else "INCOMPLETE",
        "live_smoke_complete": complete,
        "items": items,
    }


def format_report(report: dict) -> str:
    lines = [f"Live smoke test: {report['overall']}", ""]
    for item in report["items"]:
        lines.append(f"[{item['status']}] {item['number']}. {item['name']} — {item['evidence']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Safe live Telegram smoke-check reporter")
    parser.add_argument("--no-network", action="store_true", help="Do not call Telegram getMe")
    parser.add_argument("--json", dest="json_path", default=None, help="Write the report JSON to this path")
    args = parser.parse_args(argv)
    env = dict(os.environ)
    token = env.get("TELEGRAM_BOT_TOKEN", "")
    result = None
    error = None
    checked = not args.no_network
    if checked:
        result, error = fetch_get_me(token)
    report = build_report(env, result, error, network_checked=checked)
    print(format_report(report))
    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as handle:
            json.dump(report, handle, indent=2)
            handle.write("\n")
    return 0 if report["overall"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
