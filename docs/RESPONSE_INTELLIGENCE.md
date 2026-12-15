# Response Intelligence and Deep Discovery

This layer turns a real HTTP response into evidence instead of a single
hostname list.  It is additive to Subdomain Discovery and the Host Scanner;
it does not replace either workflow and it never executes downloaded content.

## Flow

1. The target homepage body already collected by the Host Scanner is reused.
2. A bounded resource set is requested through the pinned transport:
   `/prices.json`, `/robots.txt`, `/sitemap.xml`, `/manifest.json` and
   `/.well-known/security.txt`.  For a connectivity-check host,
   `/generate_204` is added with an expected `204` status.
3. HTML, JavaScript, CSS, JSON and XML are parsed statically.  Every reference
   keeps the source resource, document type and extraction location (for
   example `a[href]`, `script[src]` or `$.services[0].endpoint`).
4. Only references inside the submitted domain tree become new discovery
   candidates.  External references stay in the evidence and relationship
   graph as related infrastructure.
5. New names pass through the existing DNS/HTTP validator, including wildcard
   handling.  Rejected names are never reintroduced by a reference.
6. The result stores resource evidence, extracted hosts, namespace
   classification, captive-portal evidence, relationship edges and a measured
   analytics block.

## Rules

- `HTTP 200` alone is not verification.  A captive portal or a wildcard
  default can return 200 for a destination that did not answer.
- `.spot`, `.wifi`, `.local`, `.lan`, `.internal`, `.home` and `.corp` are
  local or non-public namespaces.  A public NXDOMAIN does not make them
  rejected; they stay inconclusive and are labelled `LOCAL / NON-PUBLIC`.
- A private address is a real observation but is not verified from the VPS.
- `/prices.json` is not required to exist.  A 404 is evidence that the target
  answered, not a reason to reject the target.
- A shared address, certificate or provider is correlation evidence.  It is
  never presented as proof of common ownership.
- Sensitive query values and URL credentials are removed before evidence is
  stored in a report.  The original target is not rewritten.
- Extracted URLs are never fetched automatically, and requests still go
  through `security/ssrf.py` with DNS validation, redirect validation, size
  limits and timeouts.

## Hotspot provider intelligence

A `.spot` or `.wifi` name is a local hotspot namespace.  The production VPS
cannot resolve or route to it, so the Host Scanner reports it as
`LOCAL / NON-PUBLIC` instead of `NXDOMAIN · the domain does not exist`.  The
scan and the discovery overview still check the public WISPMAN provider sites
`wispman.africa`, `wispman.net` and `wispman.co.ke` with real HTTP requests and
record the status, title, server and redirects.

A provider page answering is not proof that the submitted hotspot name belongs
to that provider.  Correlation requires the full target host or a distinctive
target label; generic portal words such as `login`, `portal` or `wifi` do not
count.  Otherwise the report says
`PROVIDERS REACHABLE · CORRELATION UNCONFIRMED`.  The local name still needs an
authorized local vantage to verify.  Provider evidence is shown in the Host
Scanner report, the ``Hotspot Provider`` submenu and the discovery dashboard
and Network Intelligence view.

## Discovery views

The dashboard adds a **Network Intelligence** view with separate screens for
resources, relationships, the captive-portal observation and historical
changes.  The discovery Full Report adds the same evidence after the candidate
section.  The Host Scanner Full Report adds a response-reference section when
the scan fetched a body.

## Tests

`tests/test_response_intel.py` covers HTML/JS/CSS/JSON provenance, redaction,
nested JSON paths, wildcard SAN filtering, `.spot` and private namespace
handling, captive-portal 200 attribution, evidence scoring without double
counting, shared-address graph edges, historical comparison, integration with
discovery, the special-candidate portal guard, and report rendering.

Live checks use the real pinned transport; automated tests use deterministic
fixtures and never depend on an external service.
