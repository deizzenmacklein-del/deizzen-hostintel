# DEIZZEN HOSTINTEL

Host Intelligence, SNI Analysis, Network Diagnostics, Discovery and Infrastructure Monitoring Platform.

Interface: Telegram Bot. Deployment: Linux VPS. Standalone project, independent of DEIZZEN VELTRIX.

## Features

- User registration with approval workflow
- Host Scanner (DNS, HTTP/HTTPS, IP/hosting, server identification)
- SNI Analyzer (TLS, certificates, protocol testing, basic WebSocket; available by command, not a primary menu entry)
- Image Scanner (OCR screenshot → validated hosts → Host Scanner or Subdomain Discovery)
- WebSocket Tester (WS/WSS handshake)
- Host Discovery & Network Intelligence (page extraction, subdomain discovery via crt.sh + DNS, recursive discovery, classification)
- Automatic Host Intelligence Registry (horizontal table, sequential numbering, exports)
- Continuous monitoring with outage/recovery detection and scheduled jobs
- Multi-source intelligence (DNS, ip-api, RDAP, crt.sh)
- Reports (TXT, PDF, CSV)
- Backup & recovery
- Security: SSRF protection, rate limiting, audit logs, role-based admin

## Technology

Python 3.11+, python-telegram-bot 21.7, httpx, dnspython, reportlab, aiosqlite, cryptography, RapidOCR/ONNX Runtime.

## Installation

1. Create virtualenv: `python3 -m venv .venv && .venv/bin/pip install -r requirements.txt && .venv/bin/pip install --no-deps -r requirements-ocr.txt`
2. Copy `.env.example` to `.env` and fill values.
3. Run: `.venv/bin/python main.py`

## Configuration

See CONFIGURATION_GUIDE.md. Required: TELEGRAM_BOT_TOKEN, PRIMARY_OWNER_ID.

## Testing

Run automated tests:
```
.venv/bin/python -m pytest -q
```

Run scanners manually:
```
.venv/bin/python -c "import asyncio; from scanner.host_scanner.host_scanner import scan_host, format_host_report; import asyncio; print(format_host_report(asyncio.run(scan_host('example.com'))))"
```

## Deployment

See DEPLOYMENT_GUIDE.md. Production deploys automatically from authorized pull
requests; see `docs/DELIVERY_AUTOMATION.md`. Create systemd service
`deizzen-hostintel.service`.

## Security

See SECURITY.md.

## Documentation

ARCHITECTURE.md, IMPLEMENTATION_CHECKLIST.md, REVIEW_REPORT.md, TEST_REPORT.md, CONFIGURATION_GUIDE.md, DEPLOYMENT_GUIDE.md, docs/DELIVERY_AUTOMATION.md, docs/IMAGE_SCANNER.md, PROVIDERS.md, SECURITY.md.
