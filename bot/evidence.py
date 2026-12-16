"""Secure image evidence storage and gallery queries.

Original image bytes are stored only when they are actually received.  If an
evidence record has no stored file, the interface says so; it never claims an
original image is available.
"""
import json
import os
import re
import uuid
from pathlib import Path

from config.settings import Config
from database.db import get_db, now_iso

MAX_EVIDENCE_BYTES = 8 * 1024 * 1024
ALLOWED_MIME = {"image/png", "image/jpeg", "image/jpg", "image/webp", "image/gif"}
_SAFE_EXT = {"image/png": ".png", "image/jpeg": ".jpg", "image/jpg": ".jpg",
             "image/webp": ".webp", "image/gif": ".gif"}


def evidence_dir():
    path = Path(getattr(Config, "EVIDENCE_DIR", "data/evidence"))
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except Exception:
        pass
    return path


def new_evidence_id():
    return "EVD-" + uuid.uuid4().hex[:12]


def valid_image_mime(mime_type, filename=""):
    mime = str(mime_type or "").split(";")[0].strip().lower()
    if mime in ALLOWED_MIME:
        return mime
    ext = Path(str(filename or "")).suffix.lower()
    if ext in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
        return "image/jpeg" if ext in (".jpg", ".jpeg") else "image/" + ext[1:]
    return None


def safe_name(filename):
    base = os.path.basename(str(filename or "image"))
    base = re.sub(r"[^A-Za-z0-9._-]", "_", base)[:120]
    return base or "image"


def storage_available(path):
    if not path:
        return False
    p = Path(path)
    return p.exists() and p.is_file()


async def save_evidence(owner_telegram_id, raw_bytes, filename, mime_type,
                        image_scan_id=None, scan_reference=None, target=None,
                        category="IMAGE", caption=None, metadata=None,
                        processing_status="COMPLETED"):
    """Store one image evidence record with permissions and size checks."""
    if not raw_bytes:
        raise ValueError("The image is empty.")
    if len(raw_bytes) > MAX_EVIDENCE_BYTES:
        raise ValueError("The image is larger than the storage limit of %d MB." % (
            MAX_EVIDENCE_BYTES // (1024 * 1024)
        ))
    mime = valid_image_mime(mime_type, filename)
    if not mime:
        raise ValueError("Unsupported image type. Use PNG, JPEG, WebP or GIF.")
    evidence_id = new_evidence_id()
    ext = _SAFE_EXT.get(mime, Path(safe_name(filename)).suffix or ".img")
    dest = evidence_dir() / ("%s%s" % (evidence_id, ext))
    try:
        with open(dest, "wb") as handle:
            handle.write(raw_bytes)
        try:
            os.chmod(dest, 0o600)
        except Exception:
            pass
    except Exception as e:
        raise ValueError("Could not store the image evidence: %s" % e)
    record = {
        "evidence_id": evidence_id,
        "image_scan_id": image_scan_id,
        "scan_reference": scan_reference or image_scan_id,
        "owner_telegram_id": owner_telegram_id,
        "target": target,
        "category": str(category or "IMAGE").upper()[:60],
        "filename": safe_name(filename),
        "mime_type": mime,
        "size_bytes": len(raw_bytes),
        "storage_path": str(dest),
        "processing_status": str(processing_status or "COMPLETED").upper()[:40],
        "caption": (str(caption)[:500] if caption else None),
        "metadata_json": json.dumps(metadata or {}, default=str)[:4000],
        "created_at": now_iso(),
        "updated_at": now_iso(),
    }
    db = await get_db()
    await db.insert("evidence_records", record)
    return await get_evidence(evidence_id)


async def record_metadata_only(owner_telegram_id, image_scan_id, filename=None,
                               mime_type=None, size_bytes=None, target=None,
                               category="IMAGE", processing_status="COMPLETED",
                               metadata=None, caption=None):
    """Record evidence when the original binary was not stored."""
    db = await get_db()
    existing = await db.fetchone(
        "SELECT evidence_id FROM evidence_records WHERE image_scan_id=? AND owner_telegram_id=?",
        (image_scan_id, owner_telegram_id),
    )
    if existing:
        return await get_evidence(existing["evidence_id"])
    evidence_id = new_evidence_id()
    now = now_iso()
    row = {
        "evidence_id": evidence_id,
        "image_scan_id": image_scan_id,
        "scan_reference": image_scan_id,
        "owner_telegram_id": owner_telegram_id,
        "target": target,
        "category": str(category or "IMAGE").upper()[:60],
        "filename": safe_name(filename) if filename else None,
        "mime_type": str(mime_type or "")[:100] or None,
        "size_bytes": int(size_bytes or 0) or None,
        "storage_path": None,
        "processing_status": str(processing_status or "COMPLETED").upper()[:40],
        "caption": (str(caption)[:500] if caption else None),
        "metadata_json": json.dumps(metadata or {}, default=str)[:4000],
        "created_at": now,
        "updated_at": now,
    }
    await db.insert("evidence_records", row)
    return await get_evidence(evidence_id)


async def update_for_image_scan(image_scan_id, **fields):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM evidence_records WHERE image_scan_id=? ORDER BY id DESC LIMIT 1",
        (image_scan_id,),
    )
    if not row:
        return None
    data = {"updated_at": now_iso()}
    if fields.get("target") is not None:
        data["target"] = str(fields["target"])[:500]
    if fields.get("processing_status") is not None:
        data["processing_status"] = str(fields["processing_status"])[:40]
    if fields.get("caption") is not None:
        data["caption"] = str(fields["caption"])[:500]
    if fields.get("metadata") is not None:
        data["metadata_json"] = json.dumps(fields["metadata"], default=str)[:4000]
    await db.update("evidence_records", data, "evidence_id=?", (row["evidence_id"],))
    return await get_evidence(row["evidence_id"])


async def get_evidence(evidence_id, owner_telegram_id=None):
    db = await get_db()
    row = await db.fetchone(
        "SELECT * FROM evidence_records WHERE evidence_id=?", (evidence_id,),
    )
    if not row:
        return None
    if owner_telegram_id is not None and int(row.get("owner_telegram_id") or 0) != int(owner_telegram_id):
        return None
    return row


async def list_evidence(page=1, per_page=10, category=None, query=None,
                        owner_telegram_id=None):
    db = await get_db()
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    where = []
    params = []
    if category:
        where.append("category=?")
        params.append(str(category).upper())
    if owner_telegram_id is not None:
        where.append("owner_telegram_id=?")
        params.append(owner_telegram_id)
    if query:
        like = "%" + str(query).lower() + "%"
        where.append(
            "(LOWER(COALESCE(target,'')) LIKE ? OR LOWER(COALESCE(filename,'')) LIKE ? "
            "OR LOWER(COALESCE(evidence_id,'')) LIKE ? OR LOWER(COALESCE(image_scan_id,'')) LIKE ?)"
        )
        params += [like, like, like, like]
    clause = (" WHERE " + " AND ".join(where)) if where else ""
    total = int((await db.fetchone(
        "SELECT COUNT(*) c FROM evidence_records" + clause, tuple(params),
    ) or {}).get("c") or 0)
    pages = max(1, (total + per_page - 1) // per_page)
    page = min(page, pages)
    rows = await db.fetchall(
        "SELECT * FROM evidence_records" + clause +
        " ORDER BY id DESC LIMIT ? OFFSET ?",
        tuple(params) + (per_page, (page - 1) * per_page),
    )
    for row in rows:
        row["file_available"] = storage_available(row.get("storage_path"))
    return rows, page, pages, total


async def evidence_stats():
    db = await get_db()
    row = await db.fetchone(
        "SELECT COUNT(*) total, "
        "SUM(CASE WHEN storage_path IS NOT NULL THEN 1 ELSE 0 END) stored, "
        "SUM(COALESCE(size_bytes,0)) bytes FROM evidence_records"
    ) or {}
    rows = await db.fetchall("SELECT * FROM evidence_records")
    stored = sum(1 for r in rows if storage_available(r.get("storage_path")))
    return {
        "total": int(row.get("total") or 0),
        "stored": stored,
        "metadata_only": int(row.get("total") or 0) - stored,
        "bytes": int(row.get("bytes") or 0),
    }


async def cleanup_evidence(retention_days):
    """Remove old evidence files and rows.  Financial/audit rows are untouched."""
    if not retention_days or int(retention_days) < 1:
        return 0
    from datetime import datetime, timedelta, timezone
    cutoff = (datetime.now(timezone.utc) - timedelta(days=int(retention_days))).isoformat()
    db = await get_db()
    rows = await db.fetchall(
        "SELECT * FROM evidence_records WHERE created_at < ?", (cutoff,),
    )
    removed = 0
    for row in rows:
        path = row.get("storage_path")
        if path:
            try:
                if os.path.exists(path):
                    os.remove(path)
            except Exception:
                pass
        await db.delete("evidence_records", "evidence_id=?", (row["evidence_id"],))
        removed += 1
    return removed
