import argparse
import importlib.util
import io
import json
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "actions_evidence.py"
SPEC = importlib.util.spec_from_file_location("actions_evidence", SCRIPT)
assert SPEC and SPEC.loader
actions = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(actions)

RUN_SHA = "a" * 40
RUN = {
    "id": 123,
    "name": "Deploy DEIZZEN HOSTINTEL",
    "html_url": "https://github.com/owner/repo/actions/runs/123",
    "event": "push",
    "head_branch": "main",
    "run_attempt": 1,
    "status": "completed",
    "conclusion": "success",
    "head_sha": RUN_SHA,
    "created_at": "2026-01-01T00:00:00Z",
    "updated_at": "2026-01-01T00:01:00Z",
}
JOBS = [
    {
        "id": 1,
        "name": "Syntax check and tests",
        "status": "completed",
        "conclusion": "success",
        "steps": [
            {
                "number": 1,
                "name": "Run tests",
                "status": "completed",
                "conclusion": "success",
            }
        ],
    },
    {
        "id": 2,
        "name": "Deploy",
        "status": "completed",
        "conclusion": "failure",
        "steps": [
            {
                "number": 1,
                "name": "Deploy over SSH",
                "status": "completed",
                "conclusion": "failure",
            }
        ],
    },
]


class FakeAPI:
    def __init__(self, responses, blobs=None):
        self.repo = "owner/repo"
        self.token = "test-token"
        self.responses = responses
        self.blobs = blobs or {}

    def get_json(self, path, params=None):
        try:
            return self.responses[path]
        except KeyError:
            raise AssertionError(f"unexpected path: {path}") from None

    def get_bytes(self, path, params=None):
        try:
            value = self.blobs[path]
        except KeyError:
            raise AssertionError(f"unexpected blob path: {path}") from None
        if isinstance(value, Exception):
            raise value
        return value


def namespace(**overrides):
    values = {
        "run_id": None,
        "steps": False,
        "logs": None,
        "artifacts": None,
        "limit": 5,
        "environment": "production",
        "branch": "main",
    }
    values.update(overrides)
    return argparse.Namespace(**values)


def make_zip(files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def run_responses():
    return {
        "/repos/owner/repo/actions/runs/123": RUN,
        "/repos/owner/repo/actions/runs/123/jobs": {"jobs": JOBS},
        "/repos/owner/repo/actions/runs/123/artifacts": {
            "total_count": 0,
            "artifacts": [],
        },
    }


def test_show_reports_failed_steps(capsys):
    api = FakeAPI(run_responses())
    assert actions.cmd_show(api, namespace(run_id=123, steps=True)) == 0
    output = capsys.readouterr().out
    assert "Run 123: Deploy DEIZZEN HOSTINTEL" in output
    assert "Status: success" in output
    assert "[failure] Deploy (id 2)" in output
    assert "Failed steps:" in output
    assert "Deploy / Deploy over SSH" in output
    assert "Artifacts: 0" in output


def test_show_downloads_logs_and_prints_failure_excerpt(tmp_path, capsys):
    log_zip = make_zip(
        {
            "Deploy/1_Deploy over SSH.txt": "setup\nroot cause: missing secret\n",
        }
    )
    api = FakeAPI(
        run_responses(),
        {"/repos/owner/repo/actions/runs/123/logs": log_zip},
    )
    assert actions.cmd_show(api, namespace(run_id=123, logs=str(tmp_path))) == 0
    output = capsys.readouterr().out
    assert "root cause: missing secret" in output
    assert (tmp_path / "Deploy" / "1_Deploy over SSH.txt").exists()


def test_show_downloads_artifacts(tmp_path, capsys):
    responses = run_responses()
    responses["/repos/owner/repo/actions/runs/123/artifacts"] = {
        "total_count": 1,
        "artifacts": [
            {"id": 7, "name": "test-report", "size_in_bytes": 10, "expired": False}
        ],
    }
    api = FakeAPI(
        responses,
        {"/repos/owner/repo/actions/artifacts/7/zip": make_zip({"report.txt": "ok"})},
    )
    assert actions.cmd_show(api, namespace(run_id=123, artifacts=str(tmp_path))) == 0
    assert (tmp_path / "test-report" / "report.txt").read_text() == "ok"
    assert "Extracted 1 file(s)" in capsys.readouterr().out


def test_show_skips_expired_artifact_and_downloads_the_rest(tmp_path, capsys):
    responses = run_responses()
    responses["/repos/owner/repo/actions/runs/123/artifacts"] = {
        "total_count": 2,
        "artifacts": [
            {"id": 8, "name": "old-report", "size_in_bytes": 5, "expired": True},
            {"id": 7, "name": "test-report", "size_in_bytes": 10, "expired": False},
        ],
    }
    api = FakeAPI(
        responses,
        {"/repos/owner/repo/actions/artifacts/7/zip": make_zip({"report.txt": "ok"})},
    )
    assert actions.cmd_show(api, namespace(run_id=123, artifacts=str(tmp_path))) == 0
    output = capsys.readouterr().out
    assert "Skipping expired artifact: old-report" in output
    assert (tmp_path / "test-report" / "report.txt").read_text() == "ok"


def test_show_continues_after_an_artifact_download_fails(tmp_path, capsys):
    responses = run_responses()
    responses["/repos/owner/repo/actions/runs/123/artifacts"] = {
        "total_count": 2,
        "artifacts": [
            {"id": 8, "name": "broken-report", "size_in_bytes": 5, "expired": False},
            {"id": 7, "name": "test-report", "size_in_bytes": 10, "expired": False},
        ],
    }
    api = FakeAPI(
        responses,
        {
            "/repos/owner/repo/actions/artifacts/8/zip": actions.ApiError(410, "Gone"),
            "/repos/owner/repo/actions/artifacts/7/zip": make_zip({"report.txt": "ok"}),
        },
    )
    assert actions.cmd_show(api, namespace(run_id=123, artifacts=str(tmp_path))) == 0
    captured = capsys.readouterr()
    assert "Failed to download artifact broken-report" in captured.err
    assert (tmp_path / "test-report" / "report.txt").read_text() == "ok"


def test_verify_passes_when_records_match(capsys):
    responses = {
        "/repos/owner/repo/actions/runs/123": RUN,
        "/repos/owner/repo/deployments": [
            {"id": 9, "sha": RUN_SHA, "ref": "main", "created_at": "2026-01-01T00:02:00Z"}
        ],
        "/repos/owner/repo/deployments/9/statuses": [{"state": "success"}],
        "/repos/owner/repo/commits/main": {"sha": RUN_SHA},
    }
    api = FakeAPI(responses)
    assert actions.cmd_verify(api, namespace(run_id=123)) == 0
    output = capsys.readouterr().out
    assert "MATCH" in output
    assert "Verified: yes" in output


def test_verify_fails_when_production_head_differs(capsys):
    responses = {
        "/repos/owner/repo/actions/runs/123": RUN,
        "/repos/owner/repo/deployments": [
            {"id": 9, "sha": RUN_SHA, "ref": "main", "created_at": "2026-01-01T00:02:00Z"}
        ],
        "/repos/owner/repo/deployments/9/statuses": [{"state": "success"}],
        "/repos/owner/repo/commits/main": {"sha": "b" * 40},
    }
    api = FakeAPI(responses)
    assert actions.cmd_verify(api, namespace(run_id=123)) == 1
    output = capsys.readouterr().out
    assert "MISMATCH" in output
    assert "Verified: no" in output


def test_main_requires_an_environment_token(monkeypatch, capsys):
    monkeypatch.delenv("GH_TOKEN", raising=False)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert actions.main(["list"]) == 2
    error = capsys.readouterr().err
    assert "GH_TOKEN" in error
    assert "not set" in error


def test_api_error_redacts_the_token(monkeypatch):
    token = "ghp_realtokenvalue"
    body = json.dumps({"message": f"Bad credentials for {token}"}).encode()

    def fail(*args, **kwargs):
        raise urllib.error.HTTPError(
            "https://api.github.com/user", 401, "Unauthorized", {}, io.BytesIO(body)
        )

    api = actions.GitHubAPI("owner/repo", token)
    monkeypatch.setattr(api._opener, "open", fail)
    with pytest.raises(actions.ApiError) as error:
        api.get_json("/user")
    assert token not in str(error.value)
    assert "[REDACTED]" in str(error.value)


def test_cross_host_redirect_strips_the_token():
    request = urllib.request.Request(
        "https://api.github.com/repos/owner/repo/actions/runs/123/logs",
        headers={"Authorization": "Bearer test-token"},
    )
    redirected = actions._SafeRedirectHandler().redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://objects.githubusercontent.com/signed-download",
    )
    assert redirected is not None
    assert redirected.get_header("Authorization") is None


def test_same_host_redirect_keeps_the_token():
    request = urllib.request.Request(
        "https://api.github.com/repos/owner/repo/actions/runs/123/logs",
        headers={"Authorization": "Bearer test-token"},
    )
    redirected = actions._SafeRedirectHandler().redirect_request(
        request,
        None,
        302,
        "Found",
        {},
        "https://api.github.com/repos/owner/repo/actions/runs/123/logs?page=2",
    )
    assert redirected is not None
    assert redirected.get_header("Authorization") == "Bearer test-token"


def test_safe_extract_rejects_path_traversal(tmp_path):
    archive = make_zip({"../escape.txt": "nope"})
    with pytest.raises(actions.ApiError):
        actions._safe_extract(archive, tmp_path)
    assert not (tmp_path.parent / "escape.txt").exists()


def test_safe_extract_refuses_to_write_the_credential(tmp_path):
    archive = make_zip({"logs/run.txt": "leaked test-token"})
    with pytest.raises(actions.ApiError):
        actions._safe_extract(archive, tmp_path / "out", b"test-token")
    assert not (tmp_path / "out" / "logs" / "run.txt").exists()
