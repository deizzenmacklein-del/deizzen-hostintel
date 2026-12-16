#!/usr/bin/env python3
"""Diagnose GitHub token type and check read-only repository access.

Never prints, logs or stores the token value.  Write operations are not probed
because they could change repository state.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request

REQUIRED_PERMISSIONS = [
    ("Metadata", "Read", "mandatory repository access"),
    ("Contents", "Read and write", "push branches and commits"),
    ("Workflows", "Read and write", "push changes under .github/workflows/"),
    ("Pull requests", "Read and write", "create and update pull requests"),
    ("Issues", "Read and write", "apply labels to pull requests"),
    ("Actions", "Read", "read workflow runs, jobs and logs"),
    ("Deployments", "Read", "read production deployment history"),
]
OPERATION_PERMISSIONS = {
    "read repository metadata": "Metadata: Read",
    "read production branch": "Contents: Read",
    "read workflow status": "Actions: Read",
    "create or update pull request": "Pull requests: Read and write",
    "apply pull request label": "Pull requests / Issues: Read and write",
    "dispatch workflow": "Actions: Read and write",
}
SYSTEM_PREFIXES = (
    ("github_pat_", "fine-grained personal access token"),
    ("ghp_", "classic personal access token"),
    ("gho_", "GitHub OAuth access token"),
    ("ghu_", "GitHub App user access token"),
    ("ghs_", "GitHub App installation access token"),
)


def classify_token(token: str) -> str:
    for prefix, label in SYSTEM_PREFIXES:
        if token.startswith(prefix):
            return label
    return "unknown credential type"


def permission_rows(token_type: str) -> list[dict]:
    rows = [
        {"permission": name, "access": access, "reason": reason}
        for name, access, reason in REQUIRED_PERMISSIONS
    ]
    if "classic" in token_type:
        rows.append({
            "permission": "Classic OAuth scopes",
            "access": "repo, workflow",
            "reason": "workflow scope is required to push workflow file changes",
        })
    return rows


def explain_http_error(operation: str, status: int, message: str) -> str:
    if status == 403:
        needed = OPERATION_PERMISSIONS.get(operation, "the repository permission for this operation")
        return (
            f"{operation} returned HTTP 403 ({message}). The token is authenticated "
            f"but lacks permission. Add {needed} to the token or repository access."
        )
    if status == 404:
        return f"{operation} returned HTTP 404 ({message}). Check repository access and permission."
    if status == 401:
        return f"{operation} returned HTTP 401 ({message}). The token is invalid or expired."
    return f"{operation} returned HTTP {status} ({message})."


def _api_get(repo: str, token: str, path: str, urlopen=urllib.request.urlopen) -> tuple[int, object]:
    url = f"https://api.github.com/repos/{repo}{path}"
    request = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "deizzen-hostintel-permission-check",
    })
    try:
        with urlopen(request, timeout=20) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        message = "request failed"
        try:
            body = exc.read().decode("utf-8", "replace")
            parsed = json.loads(body)
            if isinstance(parsed, dict) and parsed.get("message"):
                message = str(parsed["message"])
        except (OSError, ValueError):
            pass
        return exc.code, {"message": str(message).replace(token, "[REDACTED]")}
    except Exception as exc:  # noqa: BLE001
        return 0, {"message": f"{type(exc).__name__}: {exc}".replace(token, "[REDACTED]")}


def check_access(repo: str, branch: str, token: str, api_get=_api_get) -> dict:
    checks = []
    for label, path in (
        ("read repository metadata", ""),
        ("read production branch", f"/commits/{branch}"),
        ("read workflow status", "/actions/runs?per_page=1"),
    ):
        status, data = api_get(repo, token, path)
        ok = status == 200
        if ok:
            detail = "HTTP 200"
        else:
            message = data.get("message", "") if isinstance(data, dict) else ""
            detail = explain_http_error(label, status, message)
        checks.append({"operation": label, "ok": ok, "status": status, "detail": detail})
    return {
        "token_type": classify_token(token),
        "checks": checks,
        "required_permissions": permission_rows(classify_token(token)),
    }


def format_report(report: dict, repo: str, branch: str) -> str:
    lines = [
        f"GitHub repository: {repo}",
        f"Production branch: {branch}",
        f"Token type: {report['token_type']}",
        "Token value: [not displayed]",
        "",
        "Read-only checks:",
    ]
    for check in report["checks"]:
        state = "PASS" if check["ok"] else "FAIL"
        lines.append(f"[{state}] {check['operation']}: {check['detail']}")
    lines.append("")
    lines.append("Minimum recommended permissions:")
    for row in report["required_permissions"]:
        lines.append(f"- {row['permission']}: {row['access']} ({row['reason']})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check GitHub token type and read-only access")
    parser.add_argument("--repo", default="deizzenmacklein-del/deizzen-hostintel")
    parser.add_argument("--branch", default="freebuff/aca499fa7a22c75412d6f4cf")
    args = parser.parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
    if not token:
        print("ERROR: GH_TOKEN (or GITHUB_TOKEN) is not set", file=sys.stderr)
        return 2
    report = check_access(args.repo, args.branch, token)
    print(format_report(report, args.repo, args.branch))
    return 0 if all(c["ok"] for c in report["checks"]) else 1


if __name__ == "__main__":
    raise SystemExit(main())
