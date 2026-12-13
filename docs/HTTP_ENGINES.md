# HTTP investigation engines

DEIZZEN HOSTINTEL probes HTTP with three engines behind one manager. The engines
share one scope policy and one evidence shape, so a report can state which engine
measured a fact and where two engines disagree.

| Priority | Engine | Used for | Code |
|---|---|---|---|
| 1 | curl / libcurl | detailed request, headers, body, redirect chain, resource retrieval, TLS facts | `intelligence/http_engines/curl_engine.py` |
| 2 | ProjectDiscovery httpx (Go) | batch availability, status, title, IP/CNAME, TLS metadata, technology and CDN fingerprints | `intelligence/http_engines/pd_httpx.py` |
| 3 | embedded async client (aiohttp, else the pinned transport) | application fallback and custom parsing | `intelligence/http_engines/async_engine.py` |

The Python package named `httpx` is never used as the batch engine. The
ProjectDiscovery binary is accepted only from `/opt/deizzen-hostintel/bin/pd-httpx`,
from `DEIZZEN_PD_HTTPX_BIN`, or from a PATH entry whose `-version` output really
identifies ProjectDiscovery.

## Selection

`intelligence/http_engines/capabilities.py` detects each engine and its exact
version, then builds the selection order:

```
single / resource / redirects  -> curl, then embedded
batch                          -> ProjectDiscovery httpx, then curl
embedded                       -> embedded
```

A fallback is used only when the preferred engine is not installed or could not
start. A real connection failure is evidence and is returned as such. A missing
engine produces a record with `status = None` and
`reason = engine_unavailable`; it is never a negative HTTP finding.

## Scope policy

`intelligence/http_engines/scope.py` is the only gate, and every engine goes
through it:

- scheme is `http` or `https`, port is one of 80/443/8080/8443;
- the hostname resolves and no answer is private, loopback, link-local,
  reserved, multicast or a cloud metadata address;
- a mixed answer (public plus private) rejects the whole name;
- every redirect destination is validated again before it is requested;
- redirect loops and the hop limit are refused before a connection is opened.

`curl` runs without a shell from a minimal environment (no proxy or credential
variables, `-q` disables `.curlrc`, `--proto =http,https`) and pins the
connection with `--resolve host:port:IP`, so the real Host header and TLS SNI
are preserved while the address is the one that was validated.

The batch engine receives hostnames only, never URLs or ports. Its reported
addresses are rejected if any is blocked, and a response whose final destination
is a different host is marked `attributed_to_target: false`.

The aiohttp backend installs a resolver that returns only the validated
addresses, so a second DNS answer cannot move the connection.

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

Recipes report honestly when they cannot run:

- recipe 55 refuses proxy testing: a proxy resolves the target itself, which
  would bypass the pinned scope check, so a direct request is never presented as
  a proxied one;
- recipe 53 asks Cloudflare over DNS-over-HTTPS and reports the resolver used;
- recipe 69 measures two requests in one curl process, so reuse is observed, not
  assumed;
- recipe 70 removes cookies, authorization headers and credential query values
  from the diagnostic text.

## ProjectDiscovery httpx

Install the pinned release at `/opt/deizzen-hostintel/bin/pd-httpx` (or set
`DEIZZEN_PD_HTTPX_BIN`) and verify it:

```bash
/opt/deizzen-hostintel/bin/pd-httpx -version
python scripts/http_engines.py capabilities
```

`scripts/install_pd_httpx.sh` installs a pinned release without guessing a
version: it requires the official asset URL and its SHA-256, refuses a checksum
mismatch, verifies `-version` before activating the binary, and keeps
`pd-httpx.previous` for a one-command rollback.

```bash
PD_HTTPX_URL="<official release asset URL>" \
PD_HTTPX_SHA256="<sha256 of that asset>" \
bash scripts/install_pd_httpx.sh
```

The adapter checks `-h` for the flags this version advertises and only passes
the supported ones (`-json -silent -timeout -nc -duc -no-interactsh -retries
-rl -threads -max-redirs -follow-redirects -title -server -td -cdn -ip -cname
-tls-grab -content-type`). `-duc` disables the update check. Output is JSONL;
malformed lines are ignored rather than stored as findings. The installed
version is recorded on every result. Rollback is a matter of restoring the
previous binary at the same path.

If the binary is absent, the batch stage falls back to a bounded curl batch
(25 targets, concurrency 5) and says so in the report.

## Benchmarking

`HTTPEngineManager.benchmark_engines()` runs the same targets, timeout, redirect
policy and concurrency through each available engine, excludes the first
(warm-up) trial, and measures wall clock, requests/second, p50/p95/p99 latency,
bytes, status distribution and result completeness. Throughput change and
elapsed-time change are reported separately. History is stored in
`http_engine_benchmarks` with commit, engine version, vantage, profile, target
count and timestamp.

No fixed speed-up is claimed anywhere. Measured on 2026-12-13, ten public
targets, three trials, concurrency 5, timeout 10 s:

```
curl 8.21.0:      51.02 req/s, 0.392 s, p50 44.0 ms, p95 352.1 ms, 20 ok / 0 failed
aiohttp 3.10.11:  42.64 req/s, 0.469 s, p50 62.0 ms, p95 352.2 ms, 20 ok / 0 failed
async vs curl: throughput -16.4%, elapsed +19.6%
async status agreement: 10 of 10 targets
```

curl was faster here on a ten-host batch. ProjectDiscovery httpx was not
installed in that environment, so no curl-versus-batch measurement exists yet;
run `python scripts/http_engines.py benchmark <targets>` on the VPS after
installing it to record one.

## Discovery integration

`discovery/response_intel/engine_pipeline.py` adds one stage to a discovery run:

1. batch-triage candidates that resolved but had no confirmed HTTP response;
2. re-check every batch hit with curl, keeping per-hop redirect evidence;
3. promote a name only when the existing candidate validator re-confirms it,
   including the wildcard-default comparison;
4. attach a bounded detail record to confirmed hosts.

The stage records counts, engine versions, disagreements and evidence-only
findings. It never classifies on its own, and cancellation stops it between
hosts.

## Reports and CLI

The discovery Full Report and the Network Intelligence "Engines" screen show the
engines and versions, triage counts, requests, measured duration and any
disagreement. Candidate and Host Scanner views can show which engine produced a
given record.

```bash
python scripts/http_engines.py capabilities
python scripts/http_engines.py recipes --category C
python scripts/http_engines.py recipe 19 example.com
python scripts/http_engines.py probe example.com --redirects --cross-check
python scripts/http_engines.py benchmark example.com github.com --trials 2
```

## Known limits

- ProjectDiscovery httpx is not installed in the current deployment environment;
  the adapter and its mapping are covered by tests, not by a live batch run.
- The batch engine resolves names itself; the scope gate validates them before
  the run and its answers are checked afterwards, which leaves the same narrow
  DNS window as any external prober.
- Benchmark numbers are specific to the vantage and target set shown; they are
  not a general claim.
- `prices.json` and other resources are evidence, not permission to crawl.
  Extracted URLs are never fetched automatically.
