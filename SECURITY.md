# Security

- Approval-based registration; states: PENDING, APPROVED, REJECTED, SUSPENDED, BLOCKED, REVOKED.
- Server-side authorization on every protected action.
- Telegram numeric ID as identity; usernames not trusted.
- Owner + delegated admins with permission groups; no self-promotion.
- SSRF protection: private/loopback/link-local blocked, metadata endpoint blocked.
- Rate limiting per user.
- Audit logs for administrative actions.
- Secrets never logged or exposed.
- Recovery code stored separately (env), never in bot messages.

## Stabilization Updates

- Delegated administrator permissions are enforced in handlers and callbacks.
- Emergency lockdown can be activated and released by the primary owner.
- Backup-owner recovery requires a valid recovery code and replaces the code after use.
- Recovery encryption key is stored separately from the database.
