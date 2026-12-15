#!/usr/bin/env python3
"""Generate the Depot CI workflow for DEIZZEN HOSTINTEL.

Depot CI runs the copies found in .depot/workflows/. The copy here holds the
test job only, taken from the test job in .github/workflows/deploy.yml, so the
SSH deploy job cannot run twice. The GitHub Actions file stays unchanged.

Regenerate the workflow file after a change:

    python scripts/depot_ci_workflow.py

Pass --check to verify that the file on disk is current:

    python scripts/depot_ci_workflow.py --check
"""
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
TARGET = REPO_ROOT / ".depot" / "workflows" / "test.yml"

WORKFLOW = """\
name: Test DEIZZEN HOSTINTEL

on:
  push:
    branches:
      - freebuff/aca499fa7a22c75412d6f4cf

jobs:
  test:
    name: Syntax check
    # Depot CI: test job copied from .github/workflows/deploy.yml (which stays unchanged).
    # Runner label mapped from ubuntu-latest to the Depot CI sandbox label.
    runs-on: depot-ubuntu-24.04
    steps:
      - name: Check out code
        uses: actions/checkout@v4

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Compile Python sources
        run: python -m compileall -q bot config main.py reports tests image_scanner
"""


def render() -> str:
    return WORKFLOW


def main(argv: list[str]) -> int:
    expected = render()
    if "--check" in argv:
        if TARGET.exists() and TARGET.read_text(encoding="utf-8") == expected:
            print(f"up to date: {TARGET}")
            return 0
        print(f"out of date: {TARGET}", file=sys.stderr)
        return 1
    TARGET.parent.mkdir(parents=True, exist_ok=True)
    TARGET.write_text(expected, encoding="utf-8")
    print(f"wrote {TARGET}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
