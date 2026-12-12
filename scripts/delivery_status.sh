#!/usr/bin/env bash
# Report the delivery state of DEIZZEN HOSTINTEL using the GitHub CLI.
# Usage: delivery_status.sh [branch]
# Requires `gh auth login` (or GH_TOKEN) with read access to the repository.

set -euo pipefail

REPO="${REPO:-deizzenmacklein-del/deizzen-hostintel}"
BRANCH="${1:-${PRODUCTION_BRANCH:-freebuff/aca499fa7a22c75412d6f4cf}}"

if ! command -v gh >/dev/null 2>&1; then
    echo "ERROR: the GitHub CLI (gh) is required" >&2
    exit 1
fi

COMMIT_SHA="$(gh api "repos/$REPO/commits/$BRANCH" --jq .sha)"
MERGE_STATUS="$(gh api "repos/$REPO/commits/$COMMIT_SHA/pulls" \
    --jq 'if length == 0 then "direct push (no pull request)" else .[0] | "pull request #\(.number), merged at \(.merged_at)" end' \
    2>/dev/null || echo "not available")"
LATEST_RUN="$(gh run list --repo "$REPO" --workflow deploy.yml --branch "$BRANCH" --limit 1 \
    --json databaseId,headSha,status,conclusion,createdAt,url \
    --jq '.[0] | if . == null then "none" else "run \(.databaseId): \(.status)/\(.conclusion // "pending") at \(.createdAt) \(.url)" end' \
    2>/dev/null || echo "not available")"

echo "Repository: $REPO"
echo "Production branch: $BRANCH"
echo "Head commit: $COMMIT_SHA"
echo "Merge status: $MERGE_STATUS"
echo "Latest deployment run: $LATEST_RUN"
echo "Checked at (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)"
