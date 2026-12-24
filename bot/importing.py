"""Universal import service for user data files and pasted lists.

One parser and validator serves every module.  Host Scanner and Subdomain
Discovery declare what an accepted value means; this module handles decoding,
CSV/text parsing, validation, duplicate control, persistence and reuse.
"""
import csv
import hashlib
import io
import ipaddress
import json
import uuid

from database.db import get_db, now_iso
from intelligence.realtime import validate_target
from discovery.subdomain_discovery.subdomain_discovery import normalise_host

MAX_FILE_BYTES = 1_000_000
MAX_ITEMS = 500
MAX_FIELD_LENGTH = 2048

MODULE_HOSTS = "HOST_SCAN"
MODULE_DISCOVERY = "DISCOVERY"

MODULE_INFO = {
    "hosts": {
        "module": MODULE_HOSTS,
        "title": "Host Scanner",
        "description": "Hostnames, URLs and IP addresses for Host Scanner.",
        "accept": ".txt or .csv, or paste one target per line",
    },
    "discovery": {
        "module": MODULE_DISCOVERY,
        "title": "Subdomain Discovery",
        "description": "Public domain names for Subdomain Discovery.",
        "accept": ".txt or .csv, or paste one domain per line",
    },
}

HEADER_NAMES = {
    "host", "hostname", "hosts", "target", "targets", "url", "domain",
    "domains", "name", "value",
}


class ImportValidationError(ValueError):
    """The submitted file or text cannot be imported safely."""


def key_for_module(module):
    value = str(module or "").strip().upper()
    if value in (MODULE_HOSTS, "HOSTS", "HOST"):
        return "hosts"
    if value in (MODULE_DISCOVERY, "DISCOVERY", "DOMAINS", "DOMAIN"):
        return "discovery"
    return ""


def module_definition(key):
    return MODULE_INFO.get(str(key or "").strip().lower())


def valid_import_id(value):
    text = str(value or "")
    return text.startswith("IMP-") and 6 <= len(text) <= 28 and text[4:].isalnum()


def _new_import_id():
    return "IMP-" + uuid.uuid4().hex[:12]


def _decode(raw):
    if not raw:
        raise ImportValidationError("The import is empty.")
    if len(raw) > MAX_FILE_BYTES:
        raise ImportValidationError(
            "The file is too large. Maximum is %d KB." % (MAX_FILE_BYTES // 1024)
        )
    if b"\x00" in raw:
        raise ImportValidationError("The file is not readable text.")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            return raw.decode("cp1252")
        except UnicodeDecodeError:
            raise ImportValidationError("Use UTF-8 or plain text for this import.")


def _rows_from_text(text):
    """Parse CSV or one-value-per-line text, respecting an optional header."""
    lines = [line for line in str(text or "").splitlines() if line.strip()]
    rows = []
    header_index = None
    for line_no, line in enumerate(lines):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            parsed = next(csv.reader(io.StringIO(stripped)))
        except csv.Error:
            parsed = [stripped]
        if header_index is None and rows == [] and len(parsed) == 1:
            if parsed[0].strip().lower() in HEADER_NAMES:
                header_index = 0
                continue
        if header_index is None and len(parsed) > 1:
            first = [cell.strip().lower() for cell in parsed]
            if any(cell in HEADER_NAMES for cell in first):
                for index, cell in enumerate(first):
                    if cell in HEADER_NAMES:
                        header_index = index
                        break
                continue
            header_index = 0
        value = ""
        if header_index is not None and len(parsed) > header_index:
            value = parsed[header_index].strip()
        else:
            value = next((cell.strip() for cell in parsed if cell.strip()), "")
        if value:
            rows.append(value)
    return rows


def doubled_scheme(value):
    """True for malformed values such as https://a.comhttps://a.com."""
    text = str(value or "").strip()
    if text.count("://") > 1:
        return True
    return "http://" in text[7:] or "https://" in text[8:]


def _validate_host(raw):
    value = str(raw or "").strip()
    if len(value) > MAX_FIELD_LENGTH:
        return None, "Value is too long."
    if doubled_scheme(value):
        return None, "Doubled scheme: use one https:// or http:// prefix."
    ok, host, error = validate_target(value)
    if not ok:
        return None, error or "Invalid target."
    return host, None


def _validate_domain(raw):
    """Accept domains and IP addresses in the Discovery import.

    An IP address has no subdomain space, but it is a valid target.  The
    import stores it as VALID and the Discovery action routes it to the
    shared IP/host intelligence scanner with a clear explanation.
    """
    value = str(raw or "").strip()
    if len(value) > MAX_FIELD_LENGTH:
        return None, "Value is too long."
    if doubled_scheme(value):
        return None, "Doubled scheme: use one https:// or http:// prefix."
    try:
        ok, host, error = validate_target(value)
    except Exception:
        ok, host, error = False, None, "invalid target"
    if not ok:
        return None, error or "Invalid domain."
    try:
        return str(ipaddress.ip_address(host.strip("[]"))), None
    except ValueError:
        pass
    host = normalise_host(host)
    if not host or "." not in host or " " in host:
        return None, "Enter a domain name or IP address."
    return host, None


async def preview_import(tg_id, module_key, filename, raw):
    """Validate an import and return a preview without storing anything."""
    key = key_for_module(module_key)
    definition = module_definition(key)
    if not definition:
        raise ImportValidationError("This import type is not supported.")
    module = definition["module"]
    text = _decode(raw)
    values = _rows_from_text(text)
    if not values:
        raise ImportValidationError("No usable values were found in the import.")
    if len(values) > MAX_ITEMS:
        raise ImportValidationError(
            "The import has %d rows. Maximum is %d." % (len(values), MAX_ITEMS)
        )
    content_hash = hashlib.sha256(raw).hexdigest()
    db = await get_db()
    existing = await db.fetchone(
        "SELECT import_id FROM import_records WHERE user_telegram_id=? AND module=? "
        "AND content_hash=?", (tg_id, module, content_hash),
    )
    validate = _validate_host if module == MODULE_HOSTS else _validate_domain
    seen = set()
    items = []
    accepted = rejected = duplicates = 0
    now = now_iso()
    for number, raw_value in enumerate(values, start=1):
        normalized, error = validate(raw_value)
        duplicate = False
        if error is None and normalized.lower() in seen:
            duplicate = True
            duplicates += 1
            status = "DUPLICATE"
            message = "Duplicate value already appears in this import."
        elif error is not None:
            rejected += 1
            status = "REJECTED"
            message = error
            normalized = None
        else:
            accepted += 1
            seen.add(normalized.lower())
            status = "VALID"
            message = "Accepted"
            try:
                ipaddress.ip_address(str(normalized).strip("[]"))
                if module == MODULE_DISCOVERY:
                    message = (
                        "Accepted IP address. Routed to the IP/host intelligence "
                        "scanner; DNS subdomain enumeration is not applicable."
                    )
                else:
                    message = "Accepted IP address for Host Scanner."
            except ValueError:
                pass
        items.append({
            "item_number": number,
            "raw_value": str(raw_value)[:MAX_FIELD_LENGTH],
            "normalized_value": normalized,
            "validation_status": status,
            "validation_message": message,
            "duplicate": 1 if duplicate else 0,
            "created_at": now,
        })
    return {
        "key": key, "module": module, "filename": filename,
        "total_rows": len(items), "accepted_rows": accepted,
        "rejected_rows": rejected, "duplicate_rows": duplicates,
        "items": items, "reused": bool(existing),
        "existing_import_id": (existing or {}).get("import_id"),
    }


async def run_import(tg_id, module_key, filename, raw):
    """Validate and persist one imported file or pasted list.

    Returns a dictionary with the import record and every item result.  A
    repeated submission of the same content for the same user and module
    returns the existing record and does not create duplicate rows.
    """
    key = key_for_module(module_key)
    definition = module_definition(key)
    if not definition:
        raise ImportValidationError("This import type is not supported.")
    module = definition["module"]
    text = _decode(raw)
    values = _rows_from_text(text)
    if not values:
        raise ImportValidationError("No usable values were found in the import.")
    if len(values) > MAX_ITEMS:
        raise ImportValidationError(
            "The import has %d rows. Maximum is %d." % (len(values), MAX_ITEMS)
        )
    content_hash = hashlib.sha256(raw).hexdigest()
    db = await get_db()
    existing = await db.fetchone(
        "SELECT * FROM import_records WHERE user_telegram_id=? AND module=? "
        "AND content_hash=?",
        (tg_id, module, content_hash),
    )
    if existing:
        items = await load_items(existing["import_id"])
        existing["items"] = items
        existing["reused"] = True
        return existing

    validate = _validate_host if module == MODULE_HOSTS else _validate_domain
    seen = set()
    items = []
    accepted = rejected = duplicates = 0
    now = now_iso()
    for number, raw_value in enumerate(values, start=1):
        normalized, error = validate(raw_value)
        duplicate = False
        if error is None and normalized.lower() in seen:
            duplicate = True
            duplicates += 1
            status = "DUPLICATE"
            message = "Duplicate value already appears in this import."
        elif error is not None:
            rejected += 1
            status = "REJECTED"
            message = error
            normalized = None
        else:
            accepted += 1
            seen.add(normalized.lower())
            status = "VALID"
            message = "Accepted"
            try:
                ipaddress.ip_address(str(normalized).strip("[]"))
                if module == MODULE_DISCOVERY:
                    message = (
                        "Accepted IP address. Routed to the IP/host intelligence "
                        "scanner; DNS subdomain enumeration is not applicable."
                    )
                else:
                    message = "Accepted IP address for Host Scanner."
            except ValueError:
                pass
        items.append({
            "item_number": number,
            "raw_value": str(raw_value)[:MAX_FIELD_LENGTH],
            "normalized_value": normalized,
            "validation_status": status,
            "validation_message": message,
            "duplicate": 1 if duplicate else 0,
            "created_at": now,
        })

    import_id = _new_import_id()
    fmt = "CSV" if str(filename or "").lower().endswith(".csv") else "TEXT"
    try:
        await db.conn.execute("BEGIN")
        await db.conn.execute(
            "INSERT INTO import_records (import_id, user_telegram_id, module, "
            "source_format, filename, content_hash, status, total_rows, "
            "accepted_rows, rejected_rows, duplicate_rows, created_at, "
            "finished_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                import_id, tg_id, module, fmt,
                str(filename or "pasted text")[:180], content_hash,
                "COMPLETED", len(items), accepted, rejected, duplicates,
                now, now_iso(),
            ),
        )
        await db.conn.executemany(
            "INSERT INTO import_items (import_id, item_number, raw_value, "
            "normalized_value, validation_status, validation_message, "
            "duplicate, created_at) VALUES (?,?,?,?,?,?,?,?)",
            [
                (
                    import_id, item["item_number"], item["raw_value"],
                    item["normalized_value"], item["validation_status"],
                    item["validation_message"], item["duplicate"],
                    item["created_at"],
                )
                for item in items
            ],
        )
        await db.conn.commit()
    except Exception:
        try:
            await db.conn.rollback()
        except Exception:
            pass
        # A concurrent identical submission or Telegram retry may have won
        # the unique constraint after the first lookup.  Reuse that record.
        existing = await db.fetchone(
            "SELECT * FROM import_records WHERE user_telegram_id=? AND module=? "
            "AND content_hash=?", (tg_id, module, content_hash),
        )
        if existing:
            existing["items"] = await load_items(existing["import_id"])
            existing["reused"] = True
            return existing
        raise
    record = await load_record(import_id, tg_id)
    record["reused"] = False
    return record


async def load_items(import_id):
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM import_items WHERE import_id=? ORDER BY item_number",
        (import_id,),
    )
    for row in rows:
        row["duplicate"] = bool(row.get("duplicate"))
    return rows


async def load_record(import_id, tg_id=None):
    if not valid_import_id(import_id):
        return None
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM import_records WHERE import_id=?", (import_id,),
    )
    if not row:
        return None
    if tg_id is not None and int(row.get("user_telegram_id") or 0) != int(tg_id):
        return None
    row["items"] = await load_items(import_id)
    return row


async def accepted_targets(import_id, tg_id):
    record = await load_record(import_id, tg_id)
    if not record:
        return [], None
    targets = [
        item["normalized_value"] for item in record.get("items") or []
        if item.get("validation_status") == "VALID" and item.get("normalized_value")
    ]
    return targets, record


async def mark_used(import_id, tg_id):
    db = await get_db()
    await db.update(
        "import_records", {"used_at": now_iso()},
        "import_id=? AND user_telegram_id=?", (import_id, tg_id),
    )


async def latest_for(tg_id, module=None, limit=5):
    db = await get_db()
    if module:
        return await db.fetchall(
            "SELECT * FROM import_records WHERE user_telegram_id=? AND module=? "
            "ORDER BY id DESC LIMIT ?", (tg_id, module, limit),
        )
    return await db.fetchall(
        "SELECT * FROM import_records WHERE user_telegram_id=? "
        "ORDER BY id DESC LIMIT ?", (tg_id, limit),
    )


async def history(tg_id, page=1, per_page=8):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    count = await db.fetchone(
        "SELECT COUNT(*) c FROM import_records WHERE user_telegram_id=?", (tg_id,),
    )
    total = int((count or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM import_records WHERE user_telegram_id=? "
        "ORDER BY id DESC LIMIT ? OFFSET ?",
        (tg_id, per_page, (page - 1) * per_page),
    )
    return rows, page, pages, total
