# Recovery Security

This document records how recovery ownership transfer is protected and what the operator must configure.

## Purpose

Recovery ownership transfer lets a registered backup owner take over primary ownership in an emergency. The transfer depends on two things:

- a recovery code
- a fernet key used to encrypt recovery material

Both must be configured securely before recovery is operationally usable.

## What the current implementation already enforces

- `RECOVERY_CODE` is read from an environment variable and defaults to empty.
- `verify_recovery_code()` rejects the comparison when the expected code is empty or the supplied code is empty.
- Code comparison uses HMAC, not direct string equality.
- Recovery material is encrypted with a fernet key.
- The fernet key is read from `RECOVERY_KEY_FILE` or defaults to `data/recovery.key`.
- If the key file does not exist, the application creates it and sets restrictive file permissions when possible.
- The recovery path records failed attempts in `recovery_events` and emits an audit event for a failed takeover.
- The recovery path prevents reuse of a recovery code after a successful takeover, by checking `recovery_code_used_at`.

## What the operator must configure

- Set a non-empty `RECOVERY_CODE`. Recovery is not operationally protected when it is empty.
- Provide a secure `RECOVERY_KEY_FILE` path, or ensure the default key path is acceptable.
- Protect the key file with restrictive filesystem permissions, ideally readable only by the bot process owner.
- Protect backups that may contain recovery material.
- Store the recovery code and the fernet key separately from source control, ordinary logs, chat, and GitHub.
- Test recovery procedures in staging before relying on them in production.

## What remains unverified

- End-to-end recovery takeover in a real bot run.
- That backup storage, key storage, and permission handling match the intended environment policy.
- That the recovery code rotation and key rotation procedures work as intended in practice.

## Security risks

- An empty recovery code makes recovery verification ineffective.
- A lost recovery code or lost key can prevent recovery.
- A leaked recovery code or leaked key can allow unauthorized recovery takeover.
- A key file with weak permissions can expose recovery material.
- Backups that include recovery material must receive the same protection as the live key file.

## Boundary rules

- Do not place recovery codes or key contents in Telegram messages, ordinary chat, GitHub, or logs.
- Do not reuse production recovery credentials in staging.
- Use separate staging recovery credentials when testing recovery behavior.
