# GitHub token permissions

The `GH_TOKEN` supplied to this runner is a fine-grained personal access token
(prefix type `github_pat_`, 93 characters). The token value is never printed,
logged or committed.

## Observed behavior

- Read repository metadata, production branch, workflow run status and Actions
  logs work with the current token.
- Creating a pull request failed with HTTP 403
  (`Resource not accessible by personal access token`). Applying labels with
  the same token is expected to fail for the same reason.
- Pushing branches and the production fast-forward update worked because
  `Contents` write is granted.

The repository role is admin/push, but fine-grained tokens need explicit
repository permission scopes in addition to repository access.

## Minimum permissions for repository `deizzenmacklein-del/deizzen-hostintel`

| Permission | Access | Use |
| --- | --- | --- |
| Metadata | Read | Mandatory repository access |
| Contents | Read and write | Push branches and commits |
| Workflows | Read and write | Push changes under `.github/workflows/` |
| Pull requests | Read and write | Create and update pull requests |
| Issues | Read and write | Apply the `deploy` label to pull requests |
| Actions | Read | Read workflow runs, jobs and logs |
| Deployments | Read | Read production deployment history |

`Actions: Read and write` is needed only if the token itself must dispatch or
re-run workflows. The repository's own workflows use the built-in `GITHUB_TOKEN`
for merge and dispatch, so the runner token does not need that unless used for
manual recovery.

Do not grant `Administration` write or other broad permissions.

## How to update safely

Update the Freebuff secret named `GH_TOKEN` in **Settings → Project settings →
Secrets**. Do not paste the token into chat, source files, `.env`, a command
line or a commit. Do not silently replace the credential from the agent.

Validate without changing repository state:

```bash
python3 scripts/github_permissions_check.py
```

The check prints the token type, read-only endpoint statuses and required
permissions. It never prints the token.
