#!/usr/bin/env python3
"""Inspect authenticated GitHub Actions evidence for DEIZZEN HOSTINTEL.

This is a read-only helper for development and deployment diagnosis.  It reads
the credential from GH_TOKEN (or GITHUB_TOKEN), never prints it, and never
stores it in the repository.  Downloaded logs and artifacts go to a temporary
directory unless an output directory is supplied.

Examples:
    python scripts/actions_evidence.py list
    python scripts/actions_evidence.py show 49028297930
    python scripts/actions_evidence.py show 49028297930 --logs --artifacts
    python scripts/actions_evidence.py deployments
    python scripts/actions_evidence.py verify 49028297930
"""
from __future__ import annotations

import argparse
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

DEFAULT_REPO = "deizzenmacklein-del/deizzen-hostintel"
DEFAULT_BRANCH = "freebuff/aca499fa7a22c75412d6f4cf"
REPO_ROOT = Path(__file__).resolve().parent.parent
FAILURE_LOG_LINES = 80


class ApiError(RuntimeError):
    """A GitHub API or archive error safe to show to the user."""

    def __init__(self, status: int | None, message: str) -> None:
        self.status = status
        self.message = message
        prefix = f"GitHub API error ({status})" if status else "GitHub error"
        super().__init__(f"{prefix}: {message}")


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Keep the bearer token on api.github.com, not on archive storage hosts."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        redirected = super().redirect_request(req, fp, code, msg, headers, newurl)
        if redirected is not None:
            old_host = urllib.parse.urlsplit(req.full_url).netloc
            new_host = urllib.parse.urlsplit(newurl).netloc
            if old_host != new_host:
                redirected.remove_header("Authorization")
        return redirected


class GitHubAPI:
    """Small authenticated GitHub REST client using only the standard library."""

    def __init__(self, repo: str, token: str, api_url: str | None = None) -> None:
        self.repo = repo
        self.token = token
        self.api_url = (api_url or "https://api.github.com").rstrip("/")
        self._opener = urllib.request.build_opener(_SafeRedirectHandler())

    def _redact(self, text: str) -> str:
        if self.token:
            return text.replace(self.token, "[REDACTED]")
        return text

    def _open(self, path: str, params: dict[str, Any] | None = None):
        url = f"{self.api_url}{path}"
        if params:
            query = urllib.parse.urlencode({k: v for k, v in params.items() if v is not None})
            if query:
                url = f"{url}?{query}"
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "deizzen-hostintel-actions-evidence",
            },
        )
        try:
            return self._opener.open(request, timeout=30)
        except urllib.error.HTTPError as error:
            message = "request failed"
            try:
                body = error.read().decode("utf-8", "replace")
                parsed = json.loads(body)
                if isinstance(parsed, dict) and parsed.get("message"):
                    message = str(parsed["message"])
                elif body:
                    message = body[:300]
            except (OSError, ValueError):
                pass
            raise ApiError(error.code, self._redact(message)) from None
        except urllib.error.URLError as error:
            raise ApiError(None, self._redact(f"network error: {error.reason}")) from None

    def get_json(self, path: str, params: dict[str, Any] | None = None) -> Any:
        with self._open(path, params) as response:
            body = response.read()
        try:
            return json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise ApiError(None, f"invalid JSON response for {path}") from None

    def get_bytes(self, path: str, params: dict[str, Any] | None = None) -> bytes:
        with self._open(path, params) as response:
            return response.read()


def _outcome(item: dict[str, Any]) -> str:
    return str(item.get("conclusion") or item.get("status") or "unknown")


def _positive_int(value: str) -> int:
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _latest_run(api: GitHubAPI) -> dict[str, Any]:
    data = api.get_json(f"/repos/{api.repo}/actions/runs", {"per_page": 1})
    runs = data.get("workflow_runs") or []
    if not runs:
        raise ApiError(None, "no workflow runs found")
    return runs[0]


def _get_run(api: GitHubAPI, run_id: int | None) -> dict[str, Any]:
    if run_id is None:
        return _latest_run(api)
    return api.get_json(f"/repos/{api.repo}/actions/runs/{run_id}")


def _get_jobs(api: GitHubAPI, run_id: int) -> list[dict[str, Any]]:
    data = api.get_json(f"/repos/{api.repo}/actions/runs/{run_id}/jobs", {"per_page": 100})
    return data.get("jobs") or []


def _get_artifacts(api: GitHubAPI, run_id: int) -> dict[str, Any]:
    return api.get_json(f"/repos/{api.repo}/actions/runs/{run_id}/artifacts", {"per_page": 100})


def _failed_steps(jobs: list[dict[str, Any]]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    failed = []
    for job in jobs:
        for step in job.get("steps") or []:
            if step.get("conclusion") == "failure":
                failed.append((job, step))
    return failed


def _safe_extract(blob: bytes, target: Path, forbidden: bytes | None = None) -> int:
    """Extract a zip without writing outside target or persisting a credential."""
    target = target.resolve()
    written = 0
    try:
        archive = zipfile.ZipFile(io.BytesIO(blob))
    except zipfile.BadZipFile:
        raise ApiError(None, "downloaded file is not a valid zip archive") from None
    with archive:
        for info in archive.infolist():
            name = info.filename.replace("\\", "/")
            path = Path(name)
            if not name or path.is_absolute() or ".." in path.parts:
                raise ApiError(None, f"refusing unsafe archive path: {name}")
            destination = (target / path).resolve()
            if destination != target and target not in destination.parents:
                raise ApiError(None, f"refusing archive path outside target: {name}")
            if stat.S_ISLNK(info.external_attr >> 16):
                raise ApiError(None, f"refusing symlink in archive: {name}")
            if info.is_dir():
                destination.mkdir(parents=True, exist_ok=True)
                continue
            data = archive.read(info)
            if forbidden and forbidden in data:
                raise ApiError(None, f"refusing to write {name}: credential found in archive")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            written += 1
    return written


def _output_dir(value: str | None, prefix: str) -> Path:
    if value:
        directory = Path(value).expanduser()
    else:
        directory = Path(tempfile.mkdtemp(prefix=prefix))
    directory.mkdir(parents=True, exist_ok=True)
    return directory.resolve()


def _print_artifacts(artifacts: dict[str, Any]) -> None:
    items = artifacts.get("artifacts") or []
    print(f"Artifacts: {artifacts.get('total_count', len(items))}")
    for artifact in items:
        print(
            f"  {artifact.get('id')} {artifact.get('name')} "
            f"({artifact.get('size_in_bytes', 0)} bytes, expired={artifact.get('expired')})"
        )


def _download_artifacts(
    api: GitHubAPI, artifacts: dict[str, Any], destination: Path
) -> None:
    items = artifacts.get("artifacts") or []
    if not items:
        print("No artifacts to download.")
        return
    for artifact in items:
        name = artifact.get("name")
        if artifact.get("expired"):
            print(f"Skipping expired artifact: {name}")
            continue
        try:
            raw = api.get_bytes(f"/repos/{api.repo}/actions/artifacts/{artifact['id']}/zip")
            safe_name = re.sub(
                r"[^A-Za-z0-9._-]+", "_", str(artifact.get("name", ""))
            ).strip("._")
            target = destination / (safe_name or f"artifact-{artifact['id']}")
            count = _safe_extract(raw, target, api.token.encode("utf-8"))
        except ApiError as error:
            print(f"Failed to download artifact {name}: {error}", file=sys.stderr)
            continue
        print(f"Extracted {count} file(s) from {name} to {target}")


def _download_logs(
    api: GitHubAPI, run: dict[str, Any], destination: Path, jobs: list[dict[str, Any]]
) -> None:
    raw = api.get_bytes(f"/repos/{api.repo}/actions/runs/{run['id']}/logs")
    count = _safe_extract(raw, destination, api.token.encode("utf-8"))
    print(f"Logs: {count} file(s) extracted to {destination}")
    failed = _failed_steps(jobs)
    if not failed:
        print("No failed steps; no failure log excerpt.")
        return
    for job, step in failed:
        matches = [
            path
            for path in destination.rglob("*.txt")
            if job.get("name", "") in str(path) and step.get("name", "") in path.name
        ]
        print(f"--- failure: {job.get('name')} / {step.get('name')} ---")
        if not matches:
            # GitHub omits per-step files for some failed jobs.  The job-level
            # log (0_<job>.txt) still contains the failing step output.
            matches = [
                path
                for path in destination.rglob("*.txt")
                if path.name.startswith("0_") and job.get("name", "") in path.name
            ]
        if not matches:
            print(f"Log file not found; inspect {destination}")
            continue
        lines = matches[0].read_text(encoding="utf-8", errors="replace").splitlines()
        print("\n".join(lines[-FAILURE_LOG_LINES:]))


def cmd_list(api: GitHubAPI, args: argparse.Namespace) -> int:
    params: dict[str, Any] = {"per_page": args.limit}
    if args.branch:
        params["branch"] = args.branch
    if args.workflow:
        workflow = urllib.parse.quote(args.workflow, safe="")
        path = f"/repos/{api.repo}/actions/workflows/{workflow}/runs"
    else:
        path = f"/repos/{api.repo}/actions/runs"
    data = api.get_json(path, params)
    runs = data.get("workflow_runs") or []
    if not runs:
        print("No workflow runs matched.")
        return 0
    print("ID\tWORKFLOW\tEVENT\tSTATUS\tSHA\tBRANCH\tCREATED")
    for run in runs:
        print(
            f"{run.get('id')}\t{run.get('name')}\t{run.get('event')}\t{_outcome(run)}\t"
            f"{str(run.get('head_sha', ''))[:7]}\t{run.get('head_branch')}\t{run.get('created_at')}"
        )
    return 0


def cmd_show(api: GitHubAPI, args: argparse.Namespace) -> int:
    run = _get_run(api, args.run_id)
    jobs = _get_jobs(api, run["id"])
    artifacts = _get_artifacts(api, run["id"])

    print(f"Run {run.get('id')}: {run.get('name')}")
    print(f"URL: {run.get('html_url')}")
    print(
        f"Event: {run.get('event')}, branch {run.get('head_branch')}, "
        f"attempt {run.get('run_attempt')}"
    )
    print(f"Status: {_outcome(run)}")
    print(f"Commit: {run.get('head_sha')}")
    print(f"Created: {run.get('created_at')}  Updated: {run.get('updated_at')}")
    print("Jobs:")
    for job in jobs:
        print(f"  [{_outcome(job)}] {job.get('name')} (id {job.get('id')})")
        if args.steps:
            for step in job.get("steps") or []:
                print(f"    [{_outcome(step)}] {step.get('number')} {step.get('name')}")
    failed = _failed_steps(jobs)
    if failed:
        print("Failed steps:")
        for job, step in failed:
            print(f"  {job.get('name')} / {step.get('name')}")
    else:
        print("Failed steps: none")

    _print_artifacts(artifacts)
    if args.artifacts is not None:
        destination = _output_dir(args.artifacts, f"actions-{run['id']}-artifacts-")
        _download_artifacts(api, artifacts, destination)
    if args.logs is not None:
        destination = _output_dir(args.logs, f"actions-{run['id']}-logs-")
        _download_logs(api, run, destination, jobs)
    return 0


def fetch_deployments(
    api: GitHubAPI, environment: str, limit: int
) -> list[dict[str, Any]]:
    deployments = api.get_json(
        f"/repos/{api.repo}/deployments",
        {"environment": environment, "per_page": limit},
    )
    result = []
    for deployment in deployments or []:
        statuses = api.get_json(
            f"/repos/{api.repo}/deployments/{deployment['id']}/statuses",
            {"per_page": 1},
        )
        result.append({**deployment, "latest_status": (statuses or [None])[0]})
    return result


def _print_deployments(deployments: list[dict[str, Any]], environment: str) -> None:
    if not deployments:
        print(f"No {environment} deployments found.")
        return
    print(f"{environment} deployments:")
    print("ID\tCOMMIT\tSTATUS\tCREATED\tREF")
    for deployment in deployments:
        status = deployment.get("latest_status") or {}
        print(
            f"{deployment.get('id')}\t{str(deployment.get('sha', ''))[:7]}\t"
            f"{status.get('state', 'unknown')}\t{deployment.get('created_at')}\t"
            f"{deployment.get('ref')}"
        )


def cmd_deployments(api: GitHubAPI, args: argparse.Namespace) -> int:
    deployments = fetch_deployments(api, args.environment, args.limit)
    _print_deployments(deployments, args.environment)
    branch = api.get_json(f"/repos/{api.repo}/commits/{args.branch}")
    print(f"Production branch head: {branch.get('sha')}")
    if deployments:
        print(f"Latest deployment commit: {deployments[0].get('sha')}")
    return 0


def _local_git_state() -> tuple[str | None, bool]:
    try:
        head = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
        status = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "status", "--porcelain"],
            capture_output=True,
            text=True,
            check=True,
            timeout=10,
        ).stdout.strip()
        return head or None, bool(status)
    except (OSError, subprocess.SubprocessError):
        return None, False


def cmd_verify(api: GitHubAPI, args: argparse.Namespace) -> int:
    run = _get_run(api, args.run_id)
    deployments = fetch_deployments(api, "production", 1)
    deployment = deployments[0] if deployments else None
    branch = api.get_json(f"/repos/{api.repo}/commits/{args.branch}")
    production_sha = branch.get("sha")
    deployment_status = (deployment or {}).get("latest_status") or {}
    deployment_sha = (deployment or {}).get("sha")
    local_sha, local_dirty = _local_git_state()

    def match(left: str | None, right: str | None) -> str:
        if not left or not right:
            return "MISSING"
        return "MATCH" if left == right else "MISMATCH"

    print(f"Run {run.get('id')}: {_outcome(run)}")
    print(f"Run commit:               {run.get('head_sha')}")
    print(
        f"Production branch head:   {production_sha}  "
        f"{match(run.get('head_sha'), production_sha)}"
    )
    print(
        f"Latest deployment commit: {deployment_sha}  "
        f"{match(run.get('head_sha'), deployment_sha)}"
    )
    print(f"Latest deployment status: {deployment_status.get('state', 'unknown')}")
    print(f"Local HEAD:               {local_sha or 'unavailable'}")
    print(f"Local uncommitted changes: {'yes' if local_dirty else 'no'}")

    ok = (
        run.get("conclusion") == "success"
        and run.get("head_sha") == production_sha
        and run.get("head_sha") == deployment_sha
        and deployment_status.get("state") == "success"
    )
    print(f"Verified: {'yes' if ok else 'no'}")
    return 0 if ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Inspect authenticated GitHub Actions evidence (read-only).",
    )
    parser.add_argument(
        "--repo",
        default=os.environ.get("GITHUB_REPOSITORY") or DEFAULT_REPO,
        help=f"GitHub repository (default: {DEFAULT_REPO})",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    list_parser = subparsers.add_parser("list", help="List recent workflow runs")
    list_parser.add_argument("--limit", type=_positive_int, default=10)
    list_parser.add_argument("--branch", help="Only show runs for this branch")
    list_parser.add_argument("--workflow", help="Workflow file name or ID")
    list_parser.set_defaults(func=cmd_list)

    show_parser = subparsers.add_parser(
        "show", help="Show a run, its jobs/steps, failures and artifacts"
    )
    show_parser.add_argument("run_id", nargs="?", type=int, help="Run ID (default: latest)")
    show_parser.add_argument(
        "--steps", action="store_true", help="Print every job step, not just the job summary"
    )
    show_parser.add_argument(
        "--logs",
        nargs="?",
        const="",
        metavar="DIR",
        help="Download logs (default: a temporary directory) and print failure excerpts",
    )
    show_parser.add_argument(
        "--artifacts",
        nargs="?",
        const="",
        metavar="DIR",
        help="Download artifacts (default: a temporary directory)",
    )
    show_parser.set_defaults(func=cmd_show)

    deployments_parser = subparsers.add_parser(
        "deployments", help="Show production deployment history"
    )
    deployments_parser.add_argument("--limit", type=_positive_int, default=5)
    deployments_parser.add_argument("--environment", default="production")
    deployments_parser.add_argument(
        "--branch",
        default=os.environ.get("PRODUCTION_BRANCH") or DEFAULT_BRANCH,
    )
    deployments_parser.set_defaults(func=cmd_deployments)

    verify_parser = subparsers.add_parser(
        "verify",
        help="Compare a run, the production branch, the latest deployment and local HEAD",
    )
    verify_parser.add_argument("run_id", nargs="?", type=int, help="Run ID (default: latest)")
    verify_parser.add_argument(
        "--branch",
        default=os.environ.get("PRODUCTION_BRANCH") or DEFAULT_BRANCH,
    )
    verify_parser.set_defaults(func=cmd_verify)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
    if not token:
        print(
            "ERROR: GH_TOKEN (or GITHUB_TOKEN) is not set; an authenticated "
            "GitHub token is required. Do not put the token on the command line.",
            file=sys.stderr,
        )
        return 2
    api = GitHubAPI(args.repo, token, os.environ.get("GITHUB_API_URL"))
    try:
        return args.func(api, args)
    except ApiError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
