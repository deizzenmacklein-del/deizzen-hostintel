"""Tests that the user-facing product speaks scan terminology, not jobs."""
import re
from pathlib import Path

import pytest

from bot.handlers.commands import _job_id
from bot.ui import design

ROOT = Path(__file__).resolve().parents[1]
USER_FACING_TREES = [ROOT / "bot" / "handlers", ROOT / "bot" / "ui", ROOT / "bot" / "keyboards", ROOT / "reports"]

# Phrases that must not reach a user any more.
BANNED = [
    "job is closed",
    "scan jobs",
    "job ids",
    "tap a job",
    "job reference",
    'field("job"',
    "job details",
    "job history",
    "job status",
    "job queue",
    "job progress",
    "job result",
]


def _sources():
    for tree in USER_FACING_TREES:
        for path in tree.rglob("*.py"):
            yield path, path.read_text(encoding="utf-8")


def test_scan_references_use_the_scan_prefix():
    reference = _job_id()
    assert reference.startswith("SCAN-")
    assert "JOB" not in reference


def test_no_job_wording_survives_in_user_facing_code():
    offenders = []
    for path, text in _sources():
        low = text.lower()
        for phrase in BANNED:
            if phrase in low:
                offenders.append("%s: %s" % (path.name, phrase))
    assert offenders == []


def test_scan_screens_use_the_new_labels():
    text = (ROOT / "bot" / "handlers" / "callbacks.py").read_text(encoding="utf-8")
    assert 'design.field("Scan ID"' in text
    assert "My Scan History" in text
    assert "tap a scan to reopen it" in text
    # The scan, tool and admin commands are split across several modules.
    handlers = " ".join(
        f.read_text(encoding="utf-8")
        for f in sorted((ROOT / "bot" / "handlers").glob("*.py"))
    )
    assert handlers.count('design.field("Scan ID", job_id)') >= 10
    assert '"Scan Cancelled"' in handlers
    assert '"Scan Completed"' in handlers or "SCAN COMPLETE" in handlers.upper()


def test_internal_identifiers_are_unchanged():
    """Renaming must not touch storage or API contracts."""
    db_sources = " ".join(
        f.read_text(encoding="utf-8")
        for f in sorted((ROOT / "bot" / "handlers").glob("*.py"))
    )
    assert "scan_jobs" in db_sources
    assert "job_id=?" in db_sources
    workers = (ROOT / "workers" / "scheduler.py").read_text(encoding="utf-8")
    assert "background_jobs" in workers
    assert "_JOB_HANDLERS" in workers


def test_every_category_heading_carries_a_glyph():
    """A category heading never starts with a bare word or a placeholder."""
    pattern = re.compile(r"category\(\s*([^,]+),\s*[\"']([A-Z][A-Z /&]+)[\"']")
    bad = []
    for path, text in _sources():
        for match in pattern.finditer(text):
            first = match.group(1).strip()
            if first in ("\"\"", "''") or first in ("design.PLACEHOLDER", "None"):
                bad.append("%s: %s" % (path.name, match.group(2)))
    assert bad == []


def test_subdomain_heading_uses_a_contextual_glyph():
    from bot.ui.subdomain_view import subdomain_section
    lines = subdomain_section({"candidates": [{"host": "www.example.com", "status": "LIVE"}]})
    assert lines[0].startswith("🌐")
    assert "SUBDOMAIN DISCOVERY" in design.unstyle(lines[0])
