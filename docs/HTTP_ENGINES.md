# HTTP investigation engines

DEIZZEN HOSTINTEL probes HTTP with six external systems and one embedded client
behind a single manager. They share one scope policy and one evidence shape, so
a report can state which engine measured a fact and where two engines disagree.

| Priority | Engine | Used for | Code |
|---|---|---|---|
| 1 | curl / libcurl | detailed Host Scanner request, headers, body, redirect chain, TLS facts | `intelligence/http_engines/curl_engine.py` |
| 2 | ProjectDiscovery httpx (Go) | batch candidate triage, status/title/IP/TLS/technology | `intelligence/http_engines/pd_httpx.py` |
| 3 | HTTPie | JSON/API and session diagnostics | `intelligence/http_engines/httpie_engine.py` |
| 4 | GNU Wget2 | bounded public resource retrieval | `intelligence/http_engines/wget2_engine.py` |
| 5 | Rust reqwest | alternative asynchronous requests, persistent worker | `intelligence/http_engines/reqwest_engine.py` |
| 6 | oha | administrator-only performance measurement | `intelligence/http_engines/oha_engine.py` |
| fallback | embedded async client (aiohttp, else the pinned transport) | application-native asynchronous requests and custom parsing | `intelligence/http_engines/async_engine.py` |

The Python package named `httpx` is never used as the batch engine. The
ProjectDiscovery binary is accepted only from `/opt/deizzen-hostintel/bin/pd-httpx`,
from `DEIZZEN_PD_HTTPX_BIN`, or from a PATH entry whose `-version` output really
identifies ProjectDiscovery.

## Selection

`intelligence/http_engines/capabilities.py` detects every engine and its exact
version, then builds the order for each task:

```
single        -> curl, embedded
resource      -> wget2, curl
api           -> httpie, curl
redirects     -> curl, embedded
batch         -> ProjectDiscovery httpx, reqwest, curl
async         -> reqwest, embedded
performance   -> oha
embedded      -> embedded
```

A fallback is used only when the preferred engine is not installed or could not
start. A real connection failure is evidence and is returned as such. A missing
engine produces a record with `status = None` and `reason = engine_unavailable`;
it is never a negative HTTP finding.

Not every scan uses every engine. The router chooses by role: curl for a
detailed Host Scan, ProjectDiscovery httpx for candidate triage, HTTPie when a
response is JSON/API-shaped, Wget2 for a public resource, reqwest or aiohttp for
an asynchronous workload, and oha only when an administrator requests a
benchmark.

## Host Scanner integration

`scanner/host_scanner/host_scanner.py` performs its HTTP and HTTPS GET requests
through `intelligence/http_engines/host_adapter.py`, which calls curl with the
validated address pinned by `--resolve`. Each redirect hop is validated again
before it is requested. The measured result keeps the fields the existing
analysis uses: status, final URL, redirect trace, headers, content type, body
sample, cookies (attributes only), timings, server and HTTP version.

The Host Scanner records one provenance row per request in
`scan["http"]["engines"]` and the report shows the engine, version, role and
outcome in the HTTP/HTTPS submenu. OPTIONS and HEAD use the same pinned
transport. When the final response is JSON or the path is an API endpoint,
HTTPie is used for one additional API diagnostic; it is recorded as
corroboration and never replaces the curl response.

## Subdomain Discovery integration

`discovery/response_intel/engine_pipeline.py` adds one stage to a discovery run:

1. batch-triage candidates that resolved but had no confirmed HTTP response;
2. re-check every batch hit with curl, keeping per-hop redirect evidence;
3. promote a name only when the existing candidate validator re-confirms it,
   including the wildcard-default comparison;
4. attach a bounded detail record to confirmed hosts;
5. use HTTPie for one API inspection when the confirmed response is JSON.

`discovery/response_intel/miner.py` fetches the homepage and contextual
resources through the manager. Wget2 handles a direct public resource; a
redirecting resource is fetched by curl so every hop is revalidated. The
candidate validator remains the only classifier.

## Scope policy

`intelligence/http_engines/scope.py` is the only gate, and every engine goes
through it:

- scheme is `http` or `https`, port is one of 80/443/8080/8443;
- the hostname resolves and no answer is private, loopback, link-local,
  reserved, multicast or a cloud metadata address;
- a mixed answer (public plus private) rejects the whole name;
- every redirect destination is validated again before it is requested;
- redirect loops and the hop limit are refused before a connection is opened.

Pin behaviour is reported honestly:

- curl runs without a shell from a minimal environment (no proxy or credential
  variables, `-q` disables `.curlrc`, `--proto =http,https`) and pins the
  connection with `--resolve host:port:IP`, so the real Host header and TLS SNI
  are preserved while the address is the one that was validated.
- the reqwest worker pins with reqwest's `resolve` override; the reported peer
  address is the validated address.
- the embedded aiohttp backend installs a resolver that returns only the
  validated addresses.
- ProjectDiscovery httpx receives hostnames, never URLs or ports. Its reported
  addresses are rejected if any is blocked, and an answer whose final
  destination is a different host is marked `attributed_to_target: false`.
- HTTPie, Wget2 and oha cannot pin an address inside their own process. They
  are started with a short-lived loopback HTTP/CONNECT proxy that resolves the
  target through the shared gate and connects to the validated address. The
  proxy is the only route they use; its connected address is recorded and the
  record says `peer_verified: true` only when the proxy actually carried the
  request. A proxy that cannot start makes the adapter fail closed instead of
  falling back to a direct connection.

## Evidence

`intelligence/http_engines/evidence.py` defines one record for all engines:
engine and version, profile, target, URL and final URL, HTTP status, reason when
there is no status, safe response headers, content type, size, body digest and
bounded sample, title, address, HTTP version, timings, redirect hops, TLS facts
and observation time. Cookies, authorization headers and credential-looking
query values are never stored; URLs are sanitised.

`compare()` keeps both engines' records and reports the difference instead of
picking a winner. Disagreements cover reachability, status, address and final
destination.

## curl recipe library

`intelligence/http_engines/recipes.py` is the reusable investigation library.
The 70 recipes are named operations over the engine primitives, not shell
strings: no recipe accepts a command line, and every hostname and path goes
through the scope gate.

| Category | Recipes | Examples |
|---|---|---|
| A: basic availability | 1–10 | HTTPS/HTTP response, headers, metrics, protocol, body preview |
| B: redirects | 11–18 | follow, do not follow, per-hop headers, strict limit, `prices.json` redirects |
| C: hotspot/ISP resources | 19–30 | `prices.json`, robots, sitemap, manifest, security.txt, OpenID, API, homepage URLs |
| D: response mining | 31–40 | title, canonical, scripts, iframes, API paths, hosts, SHA-256, body |
| E: TLS/SNI | 41–48 | certificate, verification, version, chain note, dates, SAN, HTTP/2 |
| F: DNS and address | 49–55 | IPv4/IPv6, DoH, pinned request, per-address comparison, proxy |
| G: performance | 56–70 | retry, rate limit, size limit, bulk, repeated timings, range, compression, HEAD/GET, OPTIONS, reuse, diagnostics |

## Installation

Install the binaries at the approved path. Every script keeps the previous
binary for rollback and verifies the tool's own version before activating it.

```bash
# curl is provided by the base system
curl --version

# ProjectDiscovery httpx: official release asset + published checksum
PD_HTTPX_URL="https://github.com/projectdiscovery/httpx/releases/download/v1.13.1/httpx_1.13.1_linux_amd64.zip" \
PD_HTTPX_SHA256="04c90929d8b20afec1ba859036beb86277cefa91e48adeff770137c9b37a9866" \
PD_HTTPX_VERSION="1.13.1" \
bash scripts/install_pd_httpx.sh

# GNU Wget2: official tarball + the checksum you recorded for that release
WGET2_URL="https://ftp.gnu.org/gnu/wget/wget2-2.3.0.tar.gz" \
WGET2_SHA256="<sha256 of that tarball>" \
WGET2_VERSION="2.3.0" \
bash scripts/install_wget2.sh

# oha: official release asset + the checksum you recorded for that asset
OHA_URL="https://github.com/hatoo/oha/releases/download/v1.17.0/oha-linux-amd64" \
OHA_SHA256="<sha256 of that asset>" \
OHA_VERSION="1.17.0" \
bash scripts/install_oha.sh

# Rust reqwest worker: reproducible build from this repository
bash scripts/install_reqwest_worker.sh

# HTTPie is a Python dependency, pinned in requirements.txt
python -m pip install -r requirements.txt
```

Check what is actually operational, not just present:

```bash
python scripts/http_engines.py capabilities
```

The administrator commands `/engines` and `/benchmark <target> [requests]` show
the same health snapshot and start a bounded oha measurement. Ordinary users
never see the benchmark action.

## Benchmarking

`HTTPEngineManager.benchmark_engines()` runs the same targets, timeout, redirect
policy and concurrency through each available request engine, excludes the first
(warm-up) trial, and measures wall clock, requests/second, p50/p95/p99 latency,
bytes, status distribution and result completeness. oha measures the first
authorized target separately because it is a load generator, not a per-target
prober. Throughput change and elapsed-time change are reported separately.
History is stored in `http_engine_benchmarks`.

No fixed speed-up is claimed anywhere. Measured on 2026-12-13 from this sandbox,
three public targets, two trials, concurrency 3, timeout 10 s, all engines
installed:

```
curl 8.21.0:       115.38 req/s, 3 ok / 0 failed, p50 24.0 ms
ProjectDiscovery httpx 1.13.1: 2.77 req/s, 3 ok / 0 failed
HTTPie 3.2.4:        8.85 req/s, 3 ok / 0 failed, p50 251.0 ms
GNU Wget2 2.3.0:    30.93 req/s, 3 ok / 0 failed, p50 79.0 ms
reqwest 0.1.0:     115.38 req/s, 3 ok / 0 failed, p50 21.0 ms
aiohttp 3.10.11:    56.60 req/s, 3 ok / 0 failed, p50 31.0 ms
oha 1.17.0:        185.87 req/s, p50 7.99 ms, p95 60.41 ms, p99 60.41 ms
```

These numbers are specific to the vantage, target set and profile shown. A
faster engine that returns fewer facts is not automatically better for a Host
Scanner: curl remains the detailed engine and the batch engine remains triage.

## Engine screen and reports

The Network Intelligence "Engines" screen and the administrator `/engines`
command show every engine, version, priority, role, pinned/not-pinned state and
the last recorded health check. The Host Scanner HTTP submenu shows the engine
that measured the response. Discovery reports show batch triage, deep curl
verification, API inspections and any measured disagreement.

## Known limits

- HTTPie, Wget2 and oha rely on the loopback proxy for pinning; the proxy is
  started for one invocation, binds to 127.0.0.1 and is closed immediately
  afterwards. A request the proxy did not carry is not reported as verified.
- The reqwest worker uses native root certificates. A host whose chain only
  validates through a non-system root is a real failure, not a silent bypass.
- ProjectDiscovery httpx resolves names itself; the scope gate validates them
  before the run and its answers are checked afterwards, which leaves the same
  narrow DNS window as any external prober.
- HTTPie session files are only persistent when
  `DEIZZEN_HTTPIE_SESSION_DIR` is configured; the default is ephemeral and the
  directory is private.
- `prices.json` and other resources are evidence, not permission to crawl.
  Extracted URLs are never fetched automatically.
