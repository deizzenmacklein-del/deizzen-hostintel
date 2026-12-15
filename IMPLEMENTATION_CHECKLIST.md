# Implementation Checklist

Status legend: DONE / PARTIAL / NOT IMPLEMENTED.

- Project structure: DONE
- Config system: DONE
- Database schema: DONE
- Telegram bot foundation: DONE
- Registration/approval: DONE
- Owner identification: DONE
- User dashboard: DONE (menu)
- Admin dashboard: DONE (menu)
- Backend authorization: DONE
- Audit logging: DONE (basic)
- Rate limiting: DONE (basic)
- SSRF protection: DONE
- Host Scanner: DONE (real DNS, HTTP/HTTPS, TLS/SNI, CDN, ports 80/443/22 and verified subdomains; timings, cookies, metadata; priority `.co.ke`/`.com` candidates and verified ISP Ledger finding)
- Host Scanner submenus: DONE (consistent emoji vocabulary across overview, DNS, DNSSEC, IP, server/technology, HTTP, TLS, ports, security, CDN, performance, discovery and redirect views; a passive response-reference section is added when a body was fetched)
- Host Intelligence Report: DONE (bold heading, DNSSEC reason, TLS certificate validity/expiry, ASN/country formatting, honest unavailable states, concise redirect intelligence)
- Full Host Intelligence Report: DONE (13 organized core sections shared with the Telegram submenus and PDF export, plus an optional passive response-reference section when a body was fetched; no raw placeholders or duplicated detail)
- Redirect intelligence: DONE (HTTP/HTTPS hop trace, 301/302/303/307/308, loops, limits, failures, sanitised destinations)
- SNI Analyzer: DONE (real TLS; expanded cert parsing, ALPN, endpoints, controlled comparisons; moved out of the primary menu in favour of Image Scanner)
- Image Scanner: DONE (photo/document upload, RapidOCR with address-bar and rotation passes, domain-independent hostname/IP extraction, target selection, Host Scanner and Subdomain Discovery handoffs, persisted history and PDF/TXT exports; see docs/IMAGE_SCANNER.md)
- WebSocket Tester: DONE (real handshake)
- Subdomain Discovery: DONE (domain-first entry, compact target overview, certificate transparency/DNS/page/response-resource sources, wildcard-aware validation that distinguishes a real vhost from the wildcard default, root exclusion, verified/priority/working-limited-evidence/inconclusive/rejected categories, candidate pagination, progress/cancellation, compact candidate evidence with full report/PDF/TXT, explicit six-action Host Scanner handoff that only verified/priority/limited/inconclusive names can reach, with Back to Discovery Session restoring the parent context, rejected-host selection blocked again on the server, bounded all-verified inspection with a combined report, recursive discovery; response evidence, `.spot`/local namespace handling, captive-portal detection, infrastructure relationships and historical comparison are exposed through the Network Intelligence view; see docs/SUBDOMAIN_DISCOVERY.md and docs/RESPONSE_INTELLIGENCE.md)
- Telegram screens: DONE (menu and discovery navigation replace the previous screen instead of stacking keyboards; submenu/detail views carry Back to Section and Back to Main Dashboard)
- Host Registry attribution: DONE (submitting Telegram ID, username, source and timestamp preserved on the first submission; migration keeps existing records)
- Multi-source intelligence: PARTIAL (DNS, ip-api, RDAP, crt.sh, optional paid providers; adapter framework present)
- Registry: DONE (core)
- Monitoring: DONE (cycle and scheduler wired)
- Reports: DONE (TXT/PDF/CSV)
- Backup: DONE (manual and automatic)
- Recovery takeover: DONE (backup owner + recovery code)
- Emergency lockdown: DONE
- Daily summaries: DONE
- Provider health dashboard: PARTIAL (source health module + key status)
- Delegated admin permission enforcement in all handlers: DONE
- Bulk scan concurrency/queue: PARTIAL
- HTTP engines: DONE (curl is the detailed Host Scanner engine; ProjectDiscovery httpx is batch triage; HTTPie is the JSON/API engine; GNU Wget2 is the resource engine; the persistent Rust reqwest worker and aiohttp are asynchronous engines; oha is administrator-only performance measurement. One scope gate, one evidence shape, measured benchmarks, recorded conflicts and health checks; see docs/HTTP_ENGINES.md)
- Tests: DONE (pytest suite)
