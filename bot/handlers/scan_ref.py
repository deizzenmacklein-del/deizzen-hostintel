"""Scan references: one short, stable id per scan."""
import uuid


def new_scan_ref():
    """Return a new scan reference such as SCAN-1a2b3c4d5e."""
    return "SCAN-" + uuid.uuid4().hex[:10]
