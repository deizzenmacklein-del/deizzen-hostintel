"""Domain-independent hostname extraction from OCR text.

The scanner is not configured for one domain or one suffix.  It parses real
URLs, hostnames and IP addresses with the standard library, validates every
label, removes file-looking false positives and keeps the OCR evidence for
each target.  A hostname is never treated as online until Host Scanner has
actually checked it.
"""
import ipaddress
import re
from urllib.parse import urlsplit

from discovery.subdomain_discovery.subdomain_discovery import (
    normalise_host,
    registrable_domain,
)
from intelligence.redirect_intel.redirect_intel import sanitize_url

# Common file suffixes look like TLDs to a naive regex.  These are rejected
# unless the extracted value came from an explicit URL with a scheme.
# ``.sh``, ``.py``, ``.rs`` and ``.zip`` are real TLDs, so they are not in
# this list: a screenshot of one of those valid domains must not be rejected
# as a file name.
FILE_SUFFIXES = {
    "json", "html", "htm", "js", "mjs", "css", "png", "jpg", "jpeg", "gif",
    "webp", "svg", "ico", "bmp", "tif", "tiff", "pdf", "txt", "csv", "xml",
    "php", "asp", "aspx", "jsp", "gz", "tar", "apk", "exe", "msi",
    "doc", "docx", "xls", "xlsx", "ppt", "pptx", "mp3", "mp4", "avi",
    "woff", "woff2", "ttf", "otf", "map", "yml", "yaml", "toml", "ini",
    "log",
}

# Names that only work inside a hotspot, router or private namespace.  They
# are valid targets, but not public web hosts, and public DNS cannot prove
# them nonexistent.
LOCAL_SUFFIXES = (
    ".spot", ".wifi", ".local", ".internal", ".lan", ".home", ".home.arpa",
    ".localhost", ".test", ".invalid", ".localdomain",
)

URL_RE = re.compile(
    r"(?i)(?:https?://|www\.)[^\s<>\"'`]+"
)
HOST_RE = re.compile(
    r"(?<![@\w.-])"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59}))"
    r"(?::(\d{1,5}))?"
    r"(?![\w@-]|\.[A-Za-z0-9])"
)
IPV4_RE = re.compile(r"(?<![\w.])((?:\d{1,3}\.){3}\d{1,3})(?![\w.])")
TOKEN_SPLIT_RE = re.compile(r"[\s,;<>\"'`]+")
TRAILING = ".,;:!?)]}>\"'`"

# OCR can drop the space between two hostnames and return one run such as
# ``www.wattex.comandapi.example.com``.  A split is accepted only when the
# text after a known TLD is a known host label, optionally preceded by a
# connector word.  Ordinary words such as ``company`` are therefore kept.
COMMON_TLDS = {
    "com", "net", "org", "edu", "gov", "mil", "int", "info", "biz", "io",
    "co", "me", "tv", "xyz", "online", "site", "app", "dev", "cloud", "tech",
    "africa", "ke", "uk", "us", "au", "in", "za", "ng", "tz", "ug", "de",
    "fr", "nl", "es", "it", "ca", "ch", "se", "no", "fi", "dk", "ru", "br",
    "mx", "ar", "cl", "sg", "my", "id", "ph", "th", "vn", "jp", "cn", "kr",
    "hk", "tw", "spot", "wifi", "local", "network", "systems", "services",
}
KNOWN_HOST_LABELS = {
    "www", "api", "mail", "login", "app", "admin", "backend", "portal", "cdn",
    "static", "dev", "staging", "test", "shop", "blog", "vpn", "gateway",
    "captive", "register", "demo", "support", "docs", "status", "auth",
    "dashboard", "proxy", "hotspot", "billing",
}
CONNECTOR_WORDS = ("and", "or", "to", "via", "at", "on", "with", "the")


def _repair_ocr_scheme(text):
    """Repair the common OCR loss of a colon in ``https://``."""
    out = str(text or "")
    out = re.sub(r"(?i)\bhttps?\s*/\s*/", lambda m: m.group(0).split(":")[0].split("/")[0].lower() + "://", out)
    out = re.sub(r"(?i)\bhttps?:(?!//)", lambda m: m.group(0) + "//", out)
    return out


def _is_local(host):
    value = str(host or "").lower().rstrip(".")
    return any(value == suffix[1:] or value.endswith(suffix) for suffix in LOCAL_SUFFIXES)


def _valid_label(label):
    if not label or len(label) > 63:
        return False
    if label[0] == "-" or label[-1] == "-":
        return False
    return all(char.isalnum() or char == "-" for char in label)


def _valid_hostname(host, from_url=False):
    value = str(host or "").strip().lower().rstrip(".")
    if not value or len(value) > 253 or "_" in value or ".." in value:
        return False
    labels = value.split(".")
    if len(labels) < 2 or not all(_valid_label(label) for label in labels):
        return False
    tld = labels[-1]
    if not tld.startswith("xn--") and not tld.isalpha():
        return False
    if not from_url and tld in FILE_SUFFIXES:
        return False
    return True


def _ip_meta(value):
    try:
        address = ipaddress.ip_address(str(value).strip("[]"))
    except ValueError:
        return None
    if address.version == 4:
        host_type = "ipv4"
    else:
        host_type = "ipv6"
    if address.is_loopback:
        space = "LOOPBACK"
    elif address.is_private:
        space = "PRIVATE IP"
    elif address.is_link_local:
        space = "LINK-LOCAL IP"
    elif address.is_global:
        space = "PUBLIC IP"
    else:
        space = "NON-PUBLIC IP"
    return {
        "normalized": str(address),
        "host_type": host_type,
        "root_domain": None,
        "validation": "VALID · " + space,
        "classification": space,
        "is_ip": True,
    }


def _domain_meta(host):
    value = normalise_host(host)
    root = registrable_domain(value)
    if value == root:
        host_type = "root domain"
    elif value.endswith("." + root):
        host_type = "subdomain"
    else:
        host_type = "hostname"
    local = _is_local(value) or _is_local(root)
    if local:
        validation = "VALID · LOCAL NAMESPACE"
        classification = "LOCAL / NON-PUBLIC"
    else:
        validation = "VALID · PUBLIC NAME"
        classification = "PUBLIC NAME"
    return {
        "normalized": value,
        "host_type": host_type,
        "root_domain": root if root and "." in root else None,
        "validation": validation,
        "classification": classification,
        "is_ip": False,
    }


def _split_concatenated_host(host):
    """Split a run that OCR joined at a TLD boundary, conservatively."""
    labels = str(host or "").split(".")
    if len(labels) < 4:
        return [host]
    parts = []
    current = []
    for label in labels:
        split = None
        if current:
            lowered = label.lower()
            for tld in sorted(COMMON_TLDS, key=len, reverse=True):
                if not lowered.startswith(tld) or len(lowered) <= len(tld):
                    continue
                remainder = lowered[len(tld):]
                candidate = remainder
                for connector in CONNECTOR_WORDS:
                    if remainder.startswith(connector):
                        after = remainder[len(connector):]
                        if after in KNOWN_HOST_LABELS:
                            candidate = after
                            break
                if candidate in KNOWN_HOST_LABELS:
                    split = candidate
                    break
        if split:
            parts.append(".".join(current + [tld]))
            current = [split]
        else:
            current.append(label)
    if current:
        parts.append(".".join(current))
    return parts or [host]


def _target_from_value(raw, text, confidence, region, source_text, box=None):
    value = str(raw or "").strip().strip(TRAILING)
    if not value:
        return None
    path = ""
    original = value
    if "://" in value or value.lower().startswith("www."):
        candidate = value
        if candidate.lower().startswith("www."):
            candidate = "http://" + candidate
        try:
            parts = urlsplit(candidate)
            host = parts.hostname
        except ValueError:
            return None
        if not host:
            return None
        host = host.strip("[]").rstrip(".")
        ip = _ip_meta(host)
        from_url = True
        if ip is None and not _valid_hostname(host, from_url=from_url):
            return None
        safe = sanitize_url(candidate) or value
        safe_parts = urlsplit(safe)
        path = safe_parts.path or ""
        if safe_parts.query:
            path += "?" + safe_parts.query
        original = safe
    else:
        # A bare IPv6 literal contains colons and must not be split as a port.
        ip = _ip_meta(value)
        if ip is not None:
            host = value
        else:
            host = value.split(":")[0].rstrip(".")
            ip = None
            if not _valid_hostname(host):
                return None
    meta = ip or _domain_meta(host)
    try:
        score = float(confidence)
    except (TypeError, ValueError):
        score = 0.5
    if region == "top":
        score = min(1.0, score + 0.05)
    if ip is not None:
        score = min(1.0, score + 0.02)
    occurrence = {
        "source": "address bar" if region == "top" else "image text",
        "region": region,
        "line": str(source_text or text or "")[:240],
        "box": box or [],
        "confidence": round(max(0.0, min(1.0, score)), 3),
    }
    return {
        "original": original,
        "normalized": meta["normalized"],
        "host_type": meta["host_type"],
        "root_domain": meta["root_domain"],
        "path": path,
        "confidence": round(max(0.0, min(1.0, score)), 3),
        "validation": meta["validation"],
        "classification": meta["classification"],
        "occurrences": [occurrence],
    }


def _line_parts(line, index):
    if isinstance(line, dict):
        text = str(line.get("text") or "")
        try:
            confidence = float(line.get("confidence", 0.6))
        except (TypeError, ValueError):
            confidence = 0.6
        region = str(line.get("region") or "full")
        box = line.get("box")
    else:
        text = str(line or "")
        confidence = 0.6
        region = "full"
        box = None
    return text, confidence, region, box, index


def _add(targets, entry):
    """Add one entry, merging a duplicate without losing its evidence."""
    if entry is None:
        return
    key = entry["normalized"]
    existing = targets.get(key)
    if existing is None:
        targets[key] = entry
        return
    if entry["confidence"] > existing["confidence"]:
        existing["confidence"] = entry["confidence"]
        existing["validation"] = entry["validation"]
        existing["classification"] = entry["classification"]
    if not existing.get("path") and entry.get("path"):
        existing["path"] = entry["path"]
    if entry.get("original") and len(entry["original"]) > len(existing.get("original") or ""):
        existing["original"] = entry["original"]
    seen = {
        (item.get("source"), item.get("line"))
        for item in existing.get("occurrences") or []
    }
    for item in entry.get("occurrences") or []:
        marker = (item.get("source"), item.get("line"))
        if marker not in seen and len(existing["occurrences"]) < 12:
            existing["occurrences"].append(item)
            seen.add(marker)


def _drop_connector_prefix_variants(targets):
    """Drop an OCR-joined connector variant when the real host is present.

    OCR often loses the space before a host (``Welcome tologin.example.com``)
    and produces both ``tologin.example.com`` and ``login.example.com``.  Only
    the shorter host is kept when the longer first label is a connector word
    plus another extracted host label.  A genuinely different host is never
    removed unless its shorter form was also extracted from the same image.
    """
    names = set(targets)
    for host in list(targets):
        first, separator, rest = host.partition(".")
        if not separator or not rest:
            continue
        for connector in CONNECTOR_WORDS:
            if len(first) <= len(connector) or not first.startswith(connector):
                continue
            shorter = first[len(connector):]
            if shorter and (shorter + "." + rest) in names:
                targets.pop(host, None)
                break


def extract_targets(lines, max_targets=50, min_confidence=0.2):
    """Extract every distinct hostname, URL and IP from OCR lines.

    ``lines`` may be :class:`OcrLine` objects, dicts with ``text`` and
    ``confidence`` fields, or plain strings.  The return order is reading
    order: the first browser address bar appears before page text.
    """
    targets = {}
    for index, line in enumerate(lines or []):
        text, confidence, region, box, _index = _line_parts(line, index)
        if confidence < min_confidence:
            continue
        repaired = _repair_ocr_scheme(text)
        # Explicit URLs first: they preserve a real path and query.
        for match in URL_RE.finditer(repaired):
            raw = match.group(0).strip(TRAILING)
            if raw.lower().startswith("www."):
                # A bare ``www.`` host is handled by the hostname pass, which
                # can also split OCR-joined runs.  Only a path needs the URL
                # pass to preserve it.
                if "/" not in raw[4:]:
                    continue
                raw = "http://" + raw
            _add(targets, _target_from_value(raw, text, confidence, region, text, box))
        # Bare hostnames and IPv4 literals in the same line.
        for match in HOST_RE.finditer(repaired):
            raw = match.group(1)
            if match.group(2):
                raw += ":" + match.group(2)
                candidates = [raw]
            else:
                candidates = _split_concatenated_host(raw)
            for candidate in candidates:
                _add(targets, _target_from_value(candidate, text, confidence, region, text, box))
        for match in IPV4_RE.finditer(repaired):
            raw = match.group(1)
            if _ip_meta(raw) is not None:
                _add(targets, _target_from_value(raw, text, confidence, region, text, box))
        # Bare IPv6 literals: only tokens that validate as an address.
        for token in TOKEN_SPLIT_RE.split(repaired):
            candidate = token.strip().strip(TRAILING).strip("[]")
            if candidate.count(":") < 2 or "/" in candidate:
                continue
            if _ip_meta(candidate) is None:
                continue
            _add(targets, _target_from_value(candidate, text, confidence, region, text, box))
        if len(targets) >= max_targets:
            break

    _drop_connector_prefix_variants(targets)
    result = list(targets.values())[:max_targets]
    # Select only the main (first public) root domain by default.
    main_root = None
    for item in result:
        root = item.get("root_domain")
        if not root or item.get("host_type") in ("ipv4", "ipv6"):
            continue
        if "LOCAL" in str(item.get("classification") or ""):
            continue
        main_root = root
        break
    for number, item in enumerate(result, start=1):
        item["target_number"] = number
        if main_root:
            item["selected"] = (item.get("root_domain") == main_root)
        else:
            # No public root domain (IPs/local only): select the first target.
            item["selected"] = (number == 1)
    return result


def extraction_summary(targets):
    """Counts used by the dashboard and report."""
    roots = discovery_roots(targets)
    return {
        "targets": len(targets or []),
        "valid": len([item for item in targets or [] if item.get("validation", "").startswith("VALID")]),
        "roots": len(roots),
        "ips": len([item for item in targets or [] if item.get("host_type") in ("ipv4", "ipv6")]),
        "local": len([item for item in targets or [] if "LOCAL" in str(item.get("classification") or "")]),
    }


def group_targets_by_root(targets):
    """Group non-IP targets by their registrable root domain."""
    grouped = {}
    for item in targets or []:
        root = item.get("root_domain")
        if not root or item.get("host_type") in ("ipv4", "ipv6"):
            continue
        grouped.setdefault(root, []).append(item)
    return grouped


def discovery_roots(targets):
    """Public root domains eligible for the existing Subdomain Discovery."""
    roots = []
    for item in targets or []:
        if item.get("host_type") in ("ipv4", "ipv6"):
            continue
        if "LOCAL" in str(item.get("classification") or ""):
            continue
        root = item.get("root_domain")
        if not root or root in roots:
            continue
        roots.append(root)
    return roots
