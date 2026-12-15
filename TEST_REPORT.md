# Test Report

| ID | Feature | Scenario | Expected | Actual | Status |
|----|---------|----------|----------|--------|--------|
| T1 | Import | main imports | OK | OK | PASS |
| T2 | DB | schema init | OK | OK | PASS |
| T3 | Host Scanner | example.com | 200, Cloudflare | 200, Cloudflare | PASS |
| T4 | SNI | example.com | TLS 1.3, trusted | TLS 1.3, trusted | PASS |
| T5 | WebSocket | echo.websocket.org | 101 | 101 | PASS |
| T6 | Discovery | example.com subdomains | list | 1 found | PASS |
| T7 | Compile | all modules | OK | OK | PASS |

External services not tested: paid providers (require keys).
