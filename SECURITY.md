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
