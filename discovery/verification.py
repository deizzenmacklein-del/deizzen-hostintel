"""Shared verification rules for DNS rejection and interrupted scans.

A host or candidate is rejected only when DNS gives a confirmed NXDOMAIN
answer.  Timeouts, SERVFAIL, resolver errors and skipped checks are
inconclusive/unverified evidence, never proof that a name does not exist.
"""

INTERRUPTED_SCAN_STATUSES = {
    "CANCELLED", "CANCELED", "INTERRUPTED", "ERROR", "FAILED", "TIMEOUT",
}


def is_confirmed_nxdomain(error=None, namespace=None, reason=None):
    """True only for an explicit NXDOMAIN answer from a public resolver."""
    for value in (error, reason):
        text = str(value or "").strip().lower()
        if text in (
            "nxdomain",
            "dns negative answer",
            "dns negative answer: nxdomain",
            "dns negative answer - nxdomain",
        ):
            return True
        if text.endswith(": nxdomain"):
            return True
    label = str(namespace or "").strip().upper()
    return "NXDOMAIN" in label and "PUBLIC" in label


def candidate_is_confirmed_nxdomain(candidate):
    """Reject a discovery candidate only on its own confirmed NXDOMAIN.

    New records carry the DNS error explicitly.  Older records may only have
    ``status=UNRESOLVED`` with no error field; that status was written by the
    DNS classifier only for a confirmed NXDOMAIN answer.  Any explicit
    timeout, SERVFAIL or other error is never treated as confirmed.
    """
    if not isinstance(candidate, dict):
        return False
    error = candidate.get("error")
    if not error and not candidate.get("reason") and not candidate.get("namespace"):
        if str(candidate.get("status") or "").strip().upper() == "UNRESOLVED":
            return True
    return is_confirmed_nxdomain(
        error=error,
        namespace=candidate.get("namespace"),
        reason=candidate.get("reason"),
    )


def is_interrupted_scan_status(status):
    return str(status or "").strip().upper() in INTERRUPTED_SCAN_STATUSES
