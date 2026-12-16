# DEIZZEN HOSTINTEL — Classification Fix Report

This report describes the classification changes that are present in the current source code. It replaces the earlier validation notes that were written before the focused tests and the full test suite could run.

## Host classification rules (current code)

The shared classifier is in `bot/handlers/scan_nav.py` (`host_status`, `host_classification`, `host_state_line`). It is used by the scan completion summary, report status lines and menus.

`host_status(scan)` applies this order:

1. A scan status of `CANCELLED`, `ERROR`, `FAILED` or `LOOKUP FAILED` returns `UNKNOWN` (shown as `INCONCLUSIVE`).
2. A real HTTP status in `http_status` or `https_status` returns `REACHABLE`. HTTP 4xx and 5xx responses are reachable evidence, not dead-host evidence.
3. An A or AAAA DNS answer, or a stored `ip`, returns `RESOLVES`.
4. A DNS state that contains `AVAILABLE` or `RESOLVES` returns `RESOLVES`.
5. A confirmed public NXDOMAIN returns `UNREACHABLE` (shown as `DEAD / NON-RESOLVING`).
6. Every other case returns `UNKNOWN` (shown as `INCONCLUSIVE`).

The old `application_responding` shortcut was removed. Open-port or DNS-state evidence no longer makes a host `REACHABLE`. If the DNS state is `DNS_AVAILABLE`, such a scan can still display `DNS RESOLVED / HTTP UNAVAILABLE`, but it is not shown as `LIVE` without an HTTP status.

### DEAD versus INCONCLUSIVE

`DEAD / NON-RESOLVING` is now a narrow, evidence-gated result. `_confirmed_public_nxdomain(scan)` must return true. That requires all of these:

- `scan["namespace"]` is exactly `PUBLIC DNS · NXDOMAIN`.
- The DNS result has no A or AAAA values.
- `scan["ip"]` is empty and the DNS CNAME values are empty.
- `dns["resolver_comparison"]["results"]` has an entry for `google` with error `NXDOMAIN` and an entry for `cloudflare` with error `NXDOMAIN`.

If the resolver comparison is missing, incomplete, timed out, failed, or reported disagreement, the result stays `INCONCLUSIVE`. If Google and Cloudflare do not both report `NXDOMAIN`, the result stays `INCONCLUSIVE`. Local/custom namespaces (`.spot`, `.wifi`, `.local`, `.lan`, and similar), private network hosts, captive-portal interception, `DNS INCONCLUSIVE`, `NOT RESOLVED`, lookup failures, DNS propagation/disagreement, cancelled scans and scans that skipped the needed checks also stay `INCONCLUSIVE`.

### Independent DNS resolver confirmation

`intelligence/dns/dns_intel.py` stores `resolver_comparison` in the DNS result. It runs an A-record lookup with the system/default resolver, Google Public DNS (`8.8.8.8`) and Cloudflare (`1.1.1.1`). Each comparison check has a 2-second timeout. A resolver error is recorded as an error, not as a disagreement. The DEAD gate accepts only an explicit `NXDOMAIN` error from both public resolvers in that comparison. The gate does not claim that both resolvers returned an empty successful answer; it requires the NXDOMAIN errors themselves.

### Status line labels

`host_state_line(scan)` adds these labels for `WORKING / REACHABLE` hosts:

- `HTTP_ERROR · REACHABLE (<status>)` when the selected HTTP status is 400 or higher. The status is selected from `https_status`, then `http_status`. This label is checked before the redirect label.
- `REDIRECTED · REACHABLE` when redirect evidence exists in `http_to_https_redirect`, `redirect_chain`, or `redirects["http"|"https"]["redirected"]`.
- `LIVE` otherwise.

`HTTP_ERROR_REACHABLE` (with underscores) is a separate embedded-host result state in `discovery/response_intel/miner.py`; it is not the same string as the report status line above.

## Diagnostic error reasons

`intelligence/http_engines/curl_engine.py` maps a scope-gate rejection to a distinct reason with `_scope_failure_reason`:

- `dns_timeout` for timeout details;
- `dns_error` for DNS, NXDOMAIN, no-address or name-resolution details;
- `port_not_allowed` for disallowed ports;
- `blocked_ip` for blocked/private/loopback/link-local addresses;
- `blocked_destination` as the fallback for other scope rejections.

The scope decision itself is unchanged: a rejected request still returns no HTTP status and is not a negative HTTP finding. If a redirect is rejected after a real 3xx response, the 3xx status can remain in the result; the reason and error text record the rejection.

`intelligence/http_engines/host_adapter.py` keeps the existing flat HTTP dictionary and adds `diagnostic_error` (the original engine error text) and `scope_error` (set when the reason is `dns_error`, `dns_timeout`, `blocked_ip`, `blocked_destination` or `port_not_allowed`). Its `error` string also includes the original detail. `http_analyze` appends that error string to `http.errors`. In `bot/ui/host_report.py`, engine rows now show the reason together with a measured status (`HTTP <status> · <reason>`), or the reason alone when there is no status. The report does not print the full raw diagnostic field separately; the detail remains in the adapter dictionary and the HTTP error string.

Redirect rejection reasons such as `redirect_loop` or `redirect_limit` are kept on the engine record reason and error text. `scope_error` is not set for those reasons.

## Country-code suffix support

`intelligence/realtime.py` (`registrable_domain`, used for RDAP/domain targets) now recognizes these additional country-code suffixes in `_MULTI_SUFFIXES`:

`.co.ke`, `.or.ke`, `.ne.ke`, `.go.ke`, `.ac.ke`, `.sc.ke`, `.me.ke`, `.co.in`, `.com.ng`, `.co.tz`, `.co.ug`.

This remains a heuristic helper, not a full public suffix list replacement.

## Punycode-style TLD extraction

The earlier update document claimed punycode-style TLD acceptance, but that change was missing from the received diff. It is now implemented in `discovery/response_intel/extractor.py`: the bare-hostname regular expression (`HOST_RE`) accepts an alphabetic TLD or an `xn--` label that ends in an alphanumeric character. `is_hostname` still checks label length, characters, hyphens and file suffixes. A regression test extracts `service.xn--p1ai` and rejects `style.css`. Full URLs with punycode hosts are also parsed through the normal URL path.

## Embedded host scanning and UI

See `docs/EMBEDDED_HOST_INTELLIGENCE_UPDATE.md` for the full description. The main additions are:

- `discovery/response_intel/miner.py`: bounded, deduplicated embedded-host checks (`DEFAULT_MAX_EMBEDDED_HOSTS = 20`, `EMBEDDED_HOST_CONCURRENCY = 5`), HTTPS with HTTP fallback, result states, SSRF-safe resolution, CDN header evidence and analytics counts.
- `scanner/host_scanner/host_scanner.py`: Host Scanner runs the same bounded check on page references, uses a cancellation watcher, and stores `embedded_host_scans` and `captive_portal` in `response_intel`.
- `bot/ui/host_report.py` and `bot/ui/discovery_view.py`: show the embedded check count and sample results.
- `bot/ui/host_report.py`: engine rows keep the failure reason beside the HTTP status.

## Diagnostic utility

`scripts/diagnose_host_network.py` is a read-only DNS/HTTP diagnostic tool. See `docs/NETWORK_DIAGNOSTICS.md` for usage and limits.

## Validation performed

Commands were run with `.venv/bin/python` from the repository root:

- Complete test suite: `pytest -q tests`
  - **954 passed, 1 skipped, 4 warnings in 275.49s**; exit code 0.
  - Skipped: `tests/test_image_scanner.py:288` — no text font is available for the OCR fixture in this environment.
  - Warnings: 4 pre-existing `PTBUserWarning` entries from Telegram `ConversationHandler` setup in `bot/handlers/invoice_ops.py`, `bot/handlers/admin_messages.py` and `bot/handlers/requests.py`.
- Focused regression tests: `pytest -q` on `tests/test_embedded_host_scans.py`, `tests/test_scan_nav_views.py`, `tests/test_directive_upgrades.py`, `tests/test_response_intel.py`, `tests/test_hotspot_provider.py`, `tests/test_host_scanner.py`, `tests/test_realtime.py`, `tests/test_redirect_intel.py`, `tests/test_discovery_reporting_corrections.py`, `tests/test_discovery_boundaries.py`, `tests/test_http_engines.py`
  - **188 passed, 4 warnings in 48.14s**; exit code 0.
- Compilation: `python -m compileall -q` on all source packages — exit code 0.
- No lint or static-analysis configuration is present in the repository. The CI workflow runs `compileall` and `pytest`; it does not configure another linter.

During the first complete-suite run, two tests in `tests/test_http_engines.py` failed because they still expected the old generic `blocked_destination` reason for private/blocked addresses. The new code deliberately returns `blocked_ip`. No other code requires the generic reason for those cases; the two assertions and the `CurlEngine.probe` docstring were updated to the new contract. The final complete-suite run passed.

## Not verified

- No live VPS or Android/Termux network comparison was run in this workspace.
- The diagnostic script was compile-checked and its CLI help was checked in the earlier patch step, but it was not run against live `.spot` or `.wifi` hosts.
- No deployment, DNS change, firewall change or service change was performed.

## Safety boundary

The changes are local source changes only. The diagnostic script only observes explicitly supplied hostnames. It does not edit resolver, firewall, service or application configuration, and it prints proxy environment-variable names only, never their values.
