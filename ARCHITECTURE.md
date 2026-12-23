# Architecture

## Modules

- config/: settings loaded from .env
- database/: schema, connection, helpers
- security/: auth, audit, rate limiter, SSRF protection
- bot/: Telegram handlers, keyboards, middleware
- scanner/: host scanner, SNI analyzer, WebSocket tester
- discovery/: page extractor, subdomain discovery, recursive discovery, classification
- image_scanner/: OCR, hostname extraction, image scan persistence and views
- intelligence/: DNS, IP intel, CDN detection
- registry/: automatic host registry
- monitoring/: continuous monitoring, outage detection
- reports/: PDF/CSV/XLSX generation with one shared report model
- notifications/, backup/, workers/, administration/

## Data flow

Telegram update -> handler -> authorization check -> business logic -> database -> response.

Long-running scans run inline within command handlers (acceptable for current scope; background worker stage planned).

## Database

SQLite via aiosqlite. Schema in database/schema.py. Migration to PostgreSQL possible by swapping connection layer.

## Security model

- Approval-based registration
- Server-side authorization for every protected action
- Telegram numeric ID as identity
- Owner + delegated admin permission groups
- SSRF protection, rate limiting, audit logs

## Stabilization Updates

- Background scheduler is started with the application.
- Persistent background jobs are stored in SQLite.
- Lockdown and recovery state are persisted.
