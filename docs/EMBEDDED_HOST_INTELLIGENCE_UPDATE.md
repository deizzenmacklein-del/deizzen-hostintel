# Embedded Host Intelligence Update

## Scope

This update extends the existing response-reference extraction with a bounded embedded-host checking stage. It is additive: the existing DNS, HTTP/HTTPS, TLS, RDAP, port, subdomain, WISPMAN/provider and response-intelligence stages remain in place.

## Implementation locations

- `discovery/response_intel/miner.py`: reference extraction input, `_scan_embedded_hosts`, result states, CDN evidence, limits and analytics.
- `discovery/response_intel/extractor.py`: URL and bare-hostname extraction, including punycode-style final labels.
- `scanner/host_scanner/host_scanner.py`: the Host Scanner runs the bounded embedded check for references found in the fetched body, with a cancellation watcher, and stores `embedded_host_scans` and `captive_portal` in `response_intel`.
- `discovery/response_intel/integration.py`: Discovery stores the miner output (including `embedded_host_scans`) in `response_intel`.
- `bot/ui/host_report.py`: Host Report shows the check count and sample embedded results in the response section and overview.
- `bot/ui/discovery_view.py`: the Discovery portal/network-intelligence section shows the check count and sample results.

## What the scanner checks

The stage extracts hostnames from HTML, JavaScript, CSS, JSON, XML and plain-text references. Extraction is passive: the scanner never executes scripts, submits forms or follows discovered URLs during extraction.

After extraction, the scanner:

- removes the target host itself;
- removes duplicate hostnames while keeping the first order;
- checks at most **20 unique hosts** per call (`DEFAULT_MAX_EMBEDDED_HOSTS = 20`); the Host Scanner passes `limit=20` explicitly;
- runs at most **5 checks at a time** (`EMBEDDED_HOST_CONCURRENCY = 5`);
- checks one hop only. It does not crawl every page on every discovered host.

The Host Scanner checks references found in the single fetched response body. The Discovery response miner checks references found across its fetched homepage and contextual resources (for example `/prices.json`, `/robots.txt`, `/sitemap.xml`, `/manifest.json` and `/.well-known/security.txt`).

## Embedded-host result states

Each row in `embedded_host_scans` contains `host`, `state`, `probed`, and, when available, `addresses`, `status`, `final_url`, `final_host`, `redirected`, `redirects`, `error`, `server`, `cloud_provider`, `cloud_classification`, `cloud_evidence`, `attributed_to_target` and `note`.

| State | Meaning |
| --- | --- |
| `HTTP_REACHABLE` | A final HTTP response below 400 was received and the final host is the original host. |
| `HTTP_ERROR_REACHABLE` | A final HTTP 4xx or 5xx response was received. This proves HTTP reachability, not application health. |
| `REDIRECTED_OFF_TARGET` | The final response host differs from the checked hostname. The final page is not attributed to the original host. |
| `REDIRECT_LOOP` | A redirect loop was rejected. This is true even when the engine keeps the last 3xx status, because the rejection reason is preserved. |
| `HTTP_UNAVAILABLE` | No HTTP response was attributed to the host, and it was not a redirect loop or off-target redirect. |
| `LOCAL_NAMESPACE` | The name uses a custom/local namespace (`.spot`, `.wifi`, `.local`, `.lan`, and similar) and did not resolve from the VPS. No remote probe was made. |
| `PRIVATE_NETWORK_HOST` | The host is a private literal address or DNS returned a private/blocked address. No remote probe was made. |
| `DNS_UNRESOLVED` | DNS failed for a non-custom name. |
| `CHECK_ERROR` | An unexpected exception occurred for this host. The error text is kept. |
| `CANCELLED` | The cancellation check stopped this host before or between probes. |
| `NOT_CHECKED` | A custom/injected fetch adapter was used without a resolver in tests or external callers. Production calls do not use this path. |

`attributed_to_target` is true only when a final status is present, the host was not redirected off target, and the result was not a redirect loop. The response status is never attributed to a different redirect destination.

## HTTP errors and redirect attribution

- HTTP 4xx and 5xx responses are `HTTP_ERROR_REACHABLE`, not dead hosts.
- Redirects to a different hostname are `REDIRECTED_OFF_TARGET`. The redirect hops are retained (URLs sanitized) and the original host is not credited with the final page.
- Redirect loops are a distinct `REDIRECT_LOOP` outcome. In the default transport, curl can return the last 3xx status together with the reason `redirect_loop`; the miner now keeps that reason and classifies the row as `REDIRECT_LOOP` instead of `HTTP_REACHABLE`.
- HTTPS is tried first; if it gives no status, one HTTP attempt is made for the same host. The attempted URLs stay on the checked hostname.
- The `HTTP_ERROR_REACHABLE` state is separate from the report status line `HTTP_ERROR · REACHABLE (<code>)` described in `CLASSIFICATION_FIX_REPORT.md`.

## CDN identification

CDN evidence comes from the response headers kept for the embedded result (for example `cf-ray`, `cf-cache-status`, `x-amz-cf-id`, `x-amz-cf-pop`, `server`, `via`, `x-cache`). `detect_cdn` returns `provider`, `classification` and `evidence`. Strong headers such as `cf-ray`, `x-amz-cf-id` and `x-azure-ref` produce `CONFIRMED`; weaker header signals produce `POSSIBLE`. This stage does not claim official Cloudflare CIDR confirmation or ASN ownership. Header evidence is distinct from an IP-range/ASN match.

## Captive-portal evidence

- The Host Scanner builds a single portal resource from the scan HTTP result and calls `detect_captive_portal`, then stores the result as `response_intel["captive_portal"]`.
- For `generate_204` connectivity-check URLs, the Host Scanner records `expected_status = 204`, so an unexpected 200 or other status is recorded as a mismatch. For other targets the expected status is not assumed.
- In the Discovery miner, connectivity-check hosts (`connectivitycheck` or `gstatic` in the hostname) include `/generate_204` with expected status 204 in their context paths. The portal detector records a mismatch when the response is not 204.
- Portal detection also uses redirects to a different host, custom/private final hosts, portal-like URLs and portal/login wording. A portal response is not attributed to the original destination.

## SSRF protections and DNS rebinding

- Private literal hosts are classified as `PRIVATE_NETWORK_HOST` before any DNS or HTTP action.
- Public candidates are resolved with `security.ssrf.resolve_and_check_async` (default 10-second DNS timeout). This rejects private, loopback, link-local, reserved, multicast, metadata and mixed public/private answer sets. If DNS returns any blocked/private address, the row is `PRIVATE_NETWORK_HOST` and no HTTP probe runs.
- The HTTP probe goes through the existing HTTP engine scope gate (`_default_fetch` → `engine_manager().fetch_resource`), or the existing `security.ssrf.pinned_fetch` fallback. Both paths validate the URL and destination again and connect to a validated IP with connection-level pinning. There is no unvalidated hostname connection fallback.
- Redirect hops are validated again before each connection; a redirect to a blocked or private destination is not fetched.
- Tests or external callers can inject a fetch function and resolver. The production Host Scanner and Discovery miner do not inject a fetch function, so they use the shared pinned transport. When an injected fetch is used without a resolver, hosts are marked `NOT_CHECKED` instead of being probed without a DNS safety check.

## Cancellation and resource limits

- `_scan_embedded_hosts` accepts a cooperative `cancel_check`. It checks before each host starts and again before the HTTP probe. Rows stopped this way become `CANCELLED`.
- The Host Scanner runs a watcher that polls the scan-cancel state every 0.4 seconds when a database and job id are present. It sets the scan cancellation event, cancels and awaits the watcher in a `finally` block, and marks the scan `CANCELLED` when the job was cancelled during embedded checks.
- Cancellation is cooperative for in-flight network work: an already-running request is not force-killed by the cancel flag. It ends at its normal timeout. Each check is bounded by the fetch timeout (8 seconds), DNS timeout (10 seconds by default), at most 3 redirects on the pinned fallback, 512,000 bytes on the pinned fallback, and 5 concurrent checks.
- A failed embedded-host stage does not discard the rest of the scan or discovery result. In the miner, the error is added to `intel["errors"]` and `embedded_host_scans` is set to an empty list. The Host Scanner records the error in the scan errors.

## Country-code suffix and punycode support

- `intelligence/realtime.py` adds `.co.ke`, `.or.ke`, `.ne.ke`, `.go.ke`, `.ac.ke`, `.sc.ke`, `.me.ke`, `.co.in`, `.com.ng`, `.co.tz` and `.co.ug` to `_MULTI_SUFFIXES` for the target registrable-domain helper.
- `discovery/response_intel/extractor.py` now accepts valid `xn--` final labels in the bare-hostname extraction expression. This was missing from the earlier implementation even though the earlier document mentioned it.

## UI and analytics

- `bot/ui/host_report.py` shows `Embedded hosts checked: <checked>/<total>` and sample rows in the response section (up to 8 rows) and overview (up to 5). Rows show host, state, HTTP status when present, and CDN provider/classification when present.
- `bot/ui/discovery_view.py` shows the same count and up to 15 sample rows in the portal/network-intelligence section, including an error note when present.
- The miner's `analytics` contains `embedded_hosts_checked`, `embedded_hosts_local_only` and `embedded_hosts`. Discovery `discovery_analytics` exposes the same three fields, and the Discovery overview and full report show the checked/total count and the local-vantage count when embedded hosts are present. Stored results without the miner analytics keys derive the counts from `embedded_host_scans` rows.
- The Host Scanner `coverage` contains `embedded_host_checks` with `COMPLETED`, `PARTIALLY COMPLETED` or `NO HOST REFERENCES`.

## Limits and unimplemented features

- Only up to 20 unique embedded hosts are checked per call; there is no recursive crawl.
- The remote VPS cannot see a phone's or subscriber's local network. Local and private destinations are reported as local evidence; they are not probed from the VPS.
- There is no local Android/LAN agent in this code. Inspecting `login.wifi` or a `10.x.x.x` portal page from the handset's network needs an authorized scanner on that network or a future local agent.
- The scanner does not execute JavaScript or submit login forms.
- Cloud detection here is header-based; it does not perform Cloudflare CIDR or ASN ownership verification.
- The DNS timeout during the prefetch resolution is the resolver's own timeout; the separate probe timeout bounds the HTTP request.

## Validation performed

- Full suite: **954 passed, 1 skipped, 4 warnings in 275.49s** (`pytest -q tests`, exit 0). The skipped test is `tests/test_image_scanner.py:288` because no text font is available for the OCR fixture.
- Focused regression set: **188 passed, 4 warnings in 48.14s** (exit 0).
- Follow-up Discovery analytics coverage: `pytest -q tests/test_response_intel.py` — **24 passed in 6.08s** (exit 0).
- `compileall`: exit 0.
- Added tests for: independent check and HTTP 404 reachability, local namespace without remote probe, off-target redirect attribution, private DNS answer withholding, `limit=0`, redirect loop with a 3xx status, punycode TLD extraction, and Discovery embedded-host analytics counts in the overview and full report.
- No live VPS or Android network validation was performed in this workspace. The earlier claim that automated tests could not run is out of date: the environment dependencies are available now and the tests above ran.
