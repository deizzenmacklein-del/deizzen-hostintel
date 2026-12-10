"""Safe, read-only service identification from a short banner or greeting.

The parsers never send credentials, never authenticate and never send protocol
commands.  HTTP uses a single HEAD request.  Every other protocol only reads the
greeting that the server sends first.

Identification is evidence based:
* HIGH   - a protocol banner or HTTP response identifies the service,
* MEDIUM - a clear protocol response exists but the product is not named,
* LOW    - data arrived but could not be parsed,
* NONE   - only the TCP port is open.  No service is claimed.
"""
import re

MAX_BANNER_CHARS = 512

CONFIDENCE_HIGH = "HIGH"
CONFIDENCE_MEDIUM = "MEDIUM"
CONFIDENCE_LOW = "LOW"
CONFIDENCE_NONE = "NONE"

CLEARTEXT_PROTOCOLS = {
    21: "FTP",
    22: "SSH",
    25: "SMTP",
    53: "DNS over TCP",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    993: "IMAPS",
    995: "POP3S",
    8080: "HTTP",
    8443: "HTTPS",
}

TLS_PORTS = {443, 8443, 993, 995}
HTTP_PORTS = {80, 443, 8080, 8443}

SSH_RE = re.compile(
    r"^SSH-(?P<proto>\d+\.\d+)-(?P<software>[A-Za-z0-9._+\-]+)(?:\s+(?P<comment>.*))?$"
)
HTTP_STATUS_RE = re.compile(
    r"^HTTP/(?P<version>\d(?:\.\d)?)\s+(?P<code>\d{3})(?:\s+(?P<reason>[^ ]*))?"
)
HTTP_SERVER_RE = re.compile(r"(?:^|[\s;])server:\s*(?P<server>[^\r\n]+)", re.IGNORECASE)
SMTP_RE = re.compile(r"^220[\s\-](?P<greeting>.*)$")
FTP_RE = re.compile(r"^220[\s\-](?P<greeting>.*)$")
POP3_RE = re.compile(r"^\+OK(?P<greeting>.*)$", re.IGNORECASE)
IMAP_RE = re.compile(r"^\*\s+(?P<state>OK|PREAUTH)(?P<greeting>.*)$", re.IGNORECASE)

SMTP_PRODUCTS = (
    ("postfix", "Postfix"),
    ("exim", "Exim"),
    ("sendmail", "Sendmail"),
    ("microsoft", "Microsoft SMTP"),
    ("mailgun", "Mailgun"),
    ("amazonses", "Amazon SES"),
    ("haraka", "Haraka"),
)
FTP_PRODUCTS = (
    ("vsftpd", "vsFTPd"),
    ("proftpd", "ProFTPD"),
    ("pure-ftpd", "Pure-FTPd"),
    ("filezilla", "FileZilla Server"),
)
SSH_PRODUCTS = (
    ("openssh", "OpenSSH"),
    ("dropbear", "Dropbear"),
    ("libssh", "libssh"),
)


def sanitize_banner(raw, limit=MAX_BANNER_CHARS):
    """Return one printable line.  Control bytes are removed, not echoed."""
    if not raw:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        text = bytes(raw).decode("utf-8", errors="replace")
    else:
        text = str(raw)
    cleaned = []
    for ch in text:
        code = ord(ch)
        if code in (9, 10, 13):
            cleaned.append(" ")
        elif 32 <= code < 127:
            cleaned.append(ch)
        else:
            cleaned.append(" ")
    joined = " ".join("".join(cleaned).split())
    return joined[:limit]


def _strip_control_bytes_before_decoding(raw: bytes) -> bytes:
    """Remove C0/C1 control bytes before banner decoding so malformed banners
    are sanitized at the byte level, not only after decoding."""
    if not raw:
        return b""
    return bytes(b for b in raw if b >= 0x20 or b in (0x09, 0x0A, 0x0D))


def _split_product(value):
    """Split 'nginx/1.24.0' into ('nginx', '1.24.0', raw)."""
    raw = (value or "").strip()
    if not raw:
        return None, None, None
    token = raw.split()[0]
    if "/" in token:
        name, _, version = token.partition("/")
        name, version = name.strip(), version.strip()
        if name and version:
            return name, version, raw
        if name:
            return name, None, raw
    return token, None, raw


def _match_product(text, table):
    low = (text or "").lower()
    for needle, name in table:
        if needle in low:
            return name
    return None


def parse_ssh(text):
    match = SSH_RE.match((text or "").strip())
    if not match:
        return None
    software = match.group("software")
    product, version = None, None
    known = _match_product(software, SSH_PRODUCTS)
    if known:
        product = known
        if "_" in software:
            version = software.partition("_")[2] or None
    elif "_" in software:
        head, _, tail = software.partition("_")
        product, version = head, tail or None
    comment = (match.group("comment") or "").strip() or None
    return {
        "service": "SSH",
        "product": product,
        "version": version,
        "protocol": f"SSH {match.group('proto')}",
        "confidence": CONFIDENCE_HIGH,
        "evidence": [f"SSH identification string: {software}"],
        "details": {"comment": comment, "software": software},
    }


def parse_http(text):
    raw = text or ""
    status = HTTP_STATUS_RE.search(raw)
    server_match = HTTP_SERVER_RE.search(raw)
    server_value = (server_match.group("server").strip() if server_match else None)
    if not status and not server_value:
        return None
    product, version, server_raw = _split_product(server_value)
    evidence = []
    confidence = CONFIDENCE_MEDIUM
    details = {}
    if status:
        confidence = CONFIDENCE_HIGH
        details["http_version"] = status.group("version")
        details["status_code"] = int(status.group("code"))
        evidence.append(
            f"HTTP status line: HTTP/{status.group('version')} {status.group('code')}"
        )
    if server_raw:
        server_raw = server_raw[:160]
        evidence.append(f"Server header: {server_raw}")
        details["server_header"] = server_raw
        if status:
            confidence = CONFIDENCE_HIGH
    return {
        "service": "HTTP",
        "product": product,
        "version": version,
        "protocol": f"HTTP/{details.get('http_version')}" if details.get("http_version") else "HTTP",
        "confidence": confidence,
        "evidence": evidence or ["HTTP response header received"],
        "details": details,
    }


def parse_smtp(text):
    match = SMTP_RE.match((text or "").strip())
    if not match:
        return None
    greeting = match.group("greeting").strip()
    product = _match_product(greeting, SMTP_PRODUCTS)
    return {
        "service": "SMTP",
        "product": product,
        "version": None,
        "protocol": "SMTP",
        "confidence": CONFIDENCE_HIGH if product else CONFIDENCE_MEDIUM,
        "evidence": [f"SMTP greeting: 220 {greeting[:120]}"],
        "details": {"greeting": greeting[:160]},
    }


def parse_ftp(text):
    match = FTP_RE.match((text or "").strip())
    if not match:
        return None
    greeting = match.group("greeting").strip()
    product = _match_product(greeting, FTP_PRODUCTS)
    return {
        "service": "FTP",
        "product": product,
        "version": None,
        "protocol": "FTP",
        "confidence": CONFIDENCE_HIGH if product else CONFIDENCE_MEDIUM,
        "evidence": [f"FTP greeting: 220 {greeting[:120]}"],
        "details": {"greeting": greeting[:160]},
    }


def parse_pop3(text):
    match = POP3_RE.match((text or "").strip())
    if not match:
        return None
    greeting = match.group("greeting").strip()
    return {
        "service": "POP3",
        "product": None,
        "version": None,
        "protocol": "POP3",
        "confidence": CONFIDENCE_MEDIUM,
        "evidence": [f"POP3 greeting: +OK {greeting[:120]}"],
        "details": {"greeting": greeting[:160]},
    }


def parse_imap(text):
    match = IMAP_RE.match((text or "").strip())
    if not match:
        return None
    greeting = match.group("greeting").strip()
    return {
        "service": "IMAP",
        "product": None,
        "version": None,
        "protocol": "IMAP",
        "confidence": CONFIDENCE_MEDIUM,
        "evidence": [f"IMAP greeting: * {match.group('state')} {greeting[:120]}"],
        "details": {"greeting": greeting[:160]},
    }


PARSERS = (parse_ssh, parse_http, parse_smtp, parse_ftp, parse_pop3, parse_imap)


def identify_service(port, banner=None, tls=None):
    """Identify a service from a banner.  Never guesses from the port alone."""
    if isinstance(banner, (bytes, bytearray)):
        banner = _strip_control_bytes_before_decoding(banner)
    text = sanitize_banner(banner)
    import sys as _dbg_sys
    print("DBG identify_service banner=", repr(banner), "text=", repr(text), file=_dbg_sys.stderr, flush=True)
    result = {
        "service": None,
        "product": None,
        "version": None,
        "protocol": CLEARTEXT_PROTOCOLS.get(port),
        "confidence": CONFIDENCE_NONE,
        "evidence": [],
        "banner": text,
        "details": {},
    }
    parsed = None
    if text:
        for parser in PARSERS:
            parsed = parser(text)
            if parsed:
                break
    if parsed:
        result.update(parsed)
    elif text:
        result["confidence"] = CONFIDENCE_LOW
        result["evidence"] = ["data received, but no known protocol banner was found"]

    if tls:
        if result.get("service") == "HTTP":
            result["service"] = "HTTPS"
        inner = result.get("service") or CLEARTEXT_PROTOCOLS.get(port)
        result["protocol"] = f"TLS ({inner})" if inner else "TLS"
        result["tls"] = tls
        if tls.get("verified") is True and result["confidence"] in (CONFIDENCE_LOW, CONFIDENCE_NONE):
            result["confidence"] = CONFIDENCE_MEDIUM
    if not text and not tls:
        result["evidence"] = ["TCP connection accepted, no banner or greeting received"]
    return result


def identification_text(record):
    """One line for reports: service, product and confidence."""
    record = record or {}
    service = record.get("service")
    if not service:
        return f"NOT IDENTIFIED (confidence {record.get('confidence') or CONFIDENCE_NONE})"
    label = service
    product = record.get("product")
    version = record.get("version")
    if product and version:
        label = f"{service} / {product} {version}"
    elif product:
        label = f"{service} / {product}"
    return f"{label} (confidence {record.get('confidence')})"
