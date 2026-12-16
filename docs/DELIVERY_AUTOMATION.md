# Automated Delivery and Deployment

This document describes how an authorized change goes from the coding agent to
the production VPS without manual Git commands or manually starting a workflow.

## Delivery flow

1. **Implementation and push.** Buildful commits the verified change to a task
   branch, pushes it, and opens or updates a pull request into the production
   branch. No repository token is stored for this step; the platform performs
   the push under the owner's authorization.
2. **Owner authorization.** The owner reviews the pull request and applies the
   `deploy` label. Applying that label is the explicit authorization to merge
   that exact commit and deploy it. No other label, comment or workflow input
   starts a new delivery; manual workflow dispatch is only for redeploying the
   current production branch.
3. **Verify, merge and dispatch.** `.github/workflows/authorize-delivery.yml`
   runs the full test suite on the pull request's exact head commit. When the
   tests pass, it merges the pull request into the production branch and
   dispatches the deployment workflow. A commit-pinned merge check prevents a
   pull request that changed during the test run from being merged.
4. **Test, deploy and verify.** `.github/workflows/deploy.yml` runs the tests
   again on the merged commit, deploys over SSH with `scripts/deploy.sh`, and
   verifies the live release with `scripts/verify_deploy.sh`.
5. **Report.** The workflow run summary records the commit, branch, merge
   status, test result, VPS deployment result, live health check and UTC
   timestamp. A summary of the same delivery state is available from
   `scripts/delivery_status.sh`.

The production branch is `freebuff/aca499fa7a22c75412d6f4cf` (the repository's
default branch). The existing GitHub secrets `DEPLOY_HOST`, `DEPLOY_PORT`,
`DEPLOY_USER` and `DEPLOY_SSH_KEY`, and the existing `production` GitHub
Environment, are reused unchanged.

## Authorization rules

The `deploy` label starts a delivery only when all of these are true:

- the label name is exactly `deploy`;
- the label was applied by the repository owner (`github.repository_owner`);
- the pull request targets the production branch;
- the pull request comes from this repository, not a fork;
- the pull request is open and not a draft;
- the pull request has no merge conflict (GitHub does not start
  `pull_request` workflows for a conflicting pull request, so the label would
  do nothing).

Production uses squash merges, so the squash commit is not an ancestor of the
task branch. When a later task commit changes lines the squashed work also
changed (for example both append to `database/schema.py` or
`requirements.txt`), GitHub reports `mergeable_state: dirty`. Check that the
pull request is mergeable before applying the label; if it is not, merge the
production branch into the task branch first.

The workflow tests the exact authorized head SHA. The merge step re-checks the
state, base branch and head SHA immediately before merging, and
`gh pr merge --match-head-commit` pins the merge to that commit. If the pull
request changes after authorization, the merge is refused instead of shipping
untested code.

Branch protection is never bypassed: the workflow does not use `--admin` or
force-push. If a required review, required check or merge conflict blocks the
merge, the job fails, the pull request stays open, and a comment explains why.
To authorize a new commit after a failed attempt, remove the `deploy` label and
apply it again.

The `production` GitHub Environment can additionally require reviewers in
repository settings. That is a second, optional approval gate and is not needed
for the normal flow. With no reviewers configured, the label is the single
authorization step.

## Automatic push

Repository automation cannot push an agent's working tree by itself, and the
workflow intentionally does not hold a personal access token or SSH key for
pushing. Automatic committing and pushing is performed by the coding-agent
platform after a task is authorized. Each task either updates the existing pull
request branch or opens a new pull request; the repository workflow then handles
the merge and deployment after the `deploy` label is applied.

For manual development, push a branch and open a pull request as usual, then
apply the label.

## Automatic deployment

`deploy.yml` triggers on:

- a push to the production branch; and
- `workflow_dispatch`, for a manual redeploy or recovery run from the production
  branch.

The test job runs compilation and `pytest` before the deploy job. A failing test
stops the pipeline and the deploy job does not start. A manual merge or a direct
push to the production branch is itself a write-level owner action and also
triggers this push-based deployment. Deployments are serialized by the
`hostintel-production-deploy` concurrency group: a newer run waits for the
active run instead of cancelling a deployment halfway through.

The merged commit is deployed from GitHub Actions over SSH using
`scripts/deploy.sh`. The VPS keeps releases under
`/opt/deizzen-hostintel/releases`, switches the `current` symlink atomically,
reuses the persistent `.env`, data, backups and logs, installs dependencies, and
restarts `deizzen-hostintel.service`.

Because a merge made with the built-in `GITHUB_TOKEN` does not create another
workflow run, `authorize-delivery.yml` explicitly dispatches `deploy.yml` after
a successful merge. The dispatch is the only reason the merge workflow needs
`actions: write`.

## Pre-deployment backup gate

Before any release checkout, dependency install, symlink switch or service
restart, `scripts/deploy.sh` runs `scripts/predeploy_backup.py` with the target
commit and current release path. The gate:

1. reads the real `DATABASE_PATH` and `BACKUP_DIR` from
   `/opt/deizzen-hostintel/.env` and resolves relative paths under that app dir;
2. makes a consistent SQLite online backup under `backups/predeploy/` without
   overwriting any existing file;
3. runs `PRAGMA integrity_check` and confirms the backup is readable and non-empty;
4. records UTC timestamp, location, size, SHA-256 checksum, commit SHA and
   previous release in `backups/predeploy/latest.json`;
5. keeps all pre-deployment backups younger than 30 days and always keeps the
   newest 10, touching only `predeploy_*.db` files and sidecars.

A backup or integrity failure stops the deployment before application changes.
The workflow installs the helper before invoking `scripts/deploy.sh`.
`scripts/verify_deploy.sh` verifies the backup record matches the deployed
commit and checksum, and `scripts/rollback.sh` prints the backup location and
previous release before switching back. The deploy account needs read access to
`.env` and the database plus write access to `backups/predeploy`; see
`DEPLOYMENT_GUIDE.md` and `scripts/vps_one_time_setup.sh`.

## Health checks and rollback

Deployment health is gated twice:

1. `scripts/deploy.sh` captures the current error-level journal entries,
   restarts the service, waits, checks that it is active, and compares the
   journal again. Only errors that appeared after the restart fail the check.
   The check fails closed if the journal cannot be read. If it fails, the script
   switches the `current` symlink back to the previous release and restarts the
   service.
2. `scripts/verify_deploy.sh` independently checks that:
   - the `current` symlink resolves to the release directory for the requested
     commit;
   - the release checkout's `git HEAD` equals the requested commit;
   - the service is still active after an additional wait.

The journal command uses the existing read-only `journalctl` rule installed by
`scripts/vps_one_time_setup.sh`. Before/after comparison avoids dynamic journal
arguments and does not widen that rule.

If post-deploy verification fails, the workflow runs `scripts/rollback.sh`. That
script captures a fresh journal baseline, switches back to the release recorded
in `/opt/deizzen-hostintel/previous-release`, restarts the service, compares
errors against the baseline, and only then removes the rollback marker. If the
journal cannot be read, it still restores the previous release and checks the
service state, but reports that journal verification was unavailable. If the
rollback also fails, the workflow fails with an explicit message that manual
attention is required; it does not retry in a loop or deploy a different commit
silently.

The workflow never deletes commits or force-pushes. A failed delivery leaves the
branch and pull request intact.

## Failure behavior

| Failure | Result |
| --- | --- |
| Tests fail before merge | Pull request is not merged, a comment is posted, production is unchanged. |
| Merge blocked by protection/conflict | Pull request stays open, a comment is posted, no deployment is started. |
| Deployment dispatch fails | Pull request is merged but not deployed; a comment gives the manual dispatch command. |
| Pre-deployment backup fails | Deployment stops before any application or database change; job fails with a clear error. |
| Deploy script fails | Its internal rollback restores the previous release; job fails with a clear error. |
| Post-deploy verification fails | `rollback.sh` restores the recorded previous release; job fails with a clear error. |
| Rollback fails | Job fails and explicitly states that production needs manual attention. |

## Checking delivery state

With an authenticated GitHub CLI:

```bash
./scripts/delivery_status.sh
```

The script reports the production branch head commit, the associated merged pull
request, and the latest deployment workflow run. The authoritative deployment
record remains the GitHub Actions run summary and the VPS journal
(`journalctl -u deizzen-hostintel`).

## Inspecting workflow evidence

`scripts/actions_evidence.py` is the read-only helper for diagnosing Actions
runs, failed steps and deployment state:

```bash
python scripts/actions_evidence.py list --limit 10
python scripts/actions_evidence.py show 49028297930 --steps
python scripts/actions_evidence.py show 49028297930 --logs --artifacts
python scripts/actions_evidence.py deployments
python scripts/actions_evidence.py verify 49028297930
```

`show` prints the run, jobs, steps, failed steps and artifacts. `--logs`
downloads the run logs and prints the tail of each failed step (or the job log
when GitHub omits per-step files); `--artifacts` downloads any uploaded
artifacts. Both use a temporary directory unless a directory is supplied. Do
not commit downloaded logs or artifacts. Expired artifacts are skipped and a
failed artifact download is reported without blocking the remaining downloads. `verify` compares the run commit, the
production branch head and the latest production deployment, and exits non-zero
when those delivery records disagree. It also reports the local checkout HEAD
and whether that checkout is dirty, without treating a feature branch that has
not been merged as a delivery failure. `deployments` shows the production
deployment history and current branch head.

The helper reads `GH_TOKEN` or `GITHUB_TOKEN` from the environment and never
prints or stores the credential. It fails before making a request when no token
is present. The token is injected through the coding platform's encrypted
environment settings; it must never be committed, written to `.env`, or passed
on the command line. Required permissions are Actions: read (runs, logs,
artifacts), Contents: read (commits), Deployments: read (history) and Metadata:
read (mandatory). Re-running a workflow (`gh run rerun RUN_ID`) additionally
requires Actions: write; only do that after diagnosing the failure, because
re-running `deploy.yml` performs a production deployment.

Manual redeploy of the current production branch:

```bash
gh workflow run deploy.yml --ref freebuff/aca499fa7a22c75412d6f4cf
```

## One-time configuration

No new repository secret is required: the merge workflow uses the built-in
`GITHUB_TOKEN`, and deployment reuses the existing VPS secrets.

Check these repository settings once:

- **Authorization label:** create a label named `deploy` (for example with
  `gh label create deploy --description "Authorize production delivery"`). It is
  the only label the workflow accepts.
- **Actions permissions:** the merge workflow requests `contents: write`,
  `pull-requests: write` and `actions: write`. If the repository restricts
  `GITHUB_TOKEN` to read-only, allow read/write workflow permissions under
  Settings → Actions → General → Workflow permissions, otherwise the merge
  workflow will fail with a permission error.
- **Production environment (optional):** add required reviewers under
  Settings → Environments → production for a second manual approval gate.
- **Branch protection (optional):** if rules are added to the production branch,
  the merge workflow respects them. Required status checks should include the
  test workflow; the merge is refused when a check is missing or failing.
- **VPS journal access:** the deploy account needs the read-only `journalctl`
  rule installed by `scripts/vps_one_time_setup.sh`. If deployment verification
  reports that it cannot read the journal, re-run that script as root. The
  deploy stops before switching releases rather than reporting a false health
  pass.

On a freshly provisioned VPS, run `scripts/vps_one_time_setup.sh` as root. It
grants the deploy account service restart/is-active and a read-only
`journalctl` rule for the service. Deployment verification reuses that same
rule, so no sudoers change is required on an existing VPS.
