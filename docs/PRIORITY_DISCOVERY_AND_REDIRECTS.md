# Priority Discovery & Redirect Intelligence

This document covers two additions to the Host Scanner. Both use live
observations only: nothing is inferred from a status code alone and a failed
check is never reported as a negative finding.

## 1. Priority subdomain candidates

`discovery/subdomain_discovery/subdomain_discovery.py` generates an ordered
priority list for every scanned host:

| Target | Priority candidates (in order) |
| --- | --- |
| `.co.ke` | `www.<root>`, `login.<root>`, `captive.<root>` |
| `.com` | `www.<root>`, `<brand>.ispledger.com` (special), `proxybackup.ispledger.com` |

`<root>` is the registrable domain, so `login.skytrix.co.ke` yields
`www.skytrix.co.ke`, `login.skytrix.co.ke` is skipped because it is the
submitted target, and `captive.skytrix.co.ke` is still checked. A candidate is
never built from the full submitted hostname. The full label list still runs after the priority
names, and duplicates are removed.

The scanner checks the special `<brand>.ispledger.com` candidate for every
`.com` target, even when wider subdomain discovery is disabled. The check runs
concurrently with the other lookups and is time-bounded.

## 2. ISP Ledger investigation finding

`verify_special_candidate()` performs the actual verification:

1. DNS resolution (no request is made when the name has no record).
2. HTTPS, then HTTP if HTTPS did not end at 200.
3. Redirects are followed through the pinned transport, so every hop keeps
   the normal SSRF checks. TLS is verified with the original hostname as SNI.

The candidate is verified only when a final `200 OK` is observed. A DNS answer,
a TCP connection, or a `3xx` response is not enough.

A verified finding:

- is **not** listed as an ordinary subdomain result;
- produces the separate `⚠️ ADDITIONAL HOST FINDING` alert in Telegram;
- is stored in the scan result (`isp_ledger`), the detailed Subdomains view,
  the Full Report and the notifications centre (`🔎 isp_ledger_finding`);
- is recorded once: the notifications-centre dedupe key suppresses repeated
  alerts for the same finding.

Unverified, failed or timed-out checks produce no alert. Their reason stays in
the scan evidence.

## 3. Redirect intelligence

`security/ssrf.pinned_fetch(..., trace=...)` records one entry per response it
reads. `intelligence/redirect_intel/redirect_intel.py` turns that trace into:

- original URL, first redirect status and destination;
- redirect count, intermediate destinations and every hop with its status;
- final URL and final status;
- completion state: `COMPLETE`, `NONE`, `LOOP`, `LIMIT REACHED`, `FAILED`,
  `NO DESTINATION` or `NOT TESTED`;
- raw hop evidence for reproducibility.

Supported redirect codes are 301, 302, 303, 307 and 308. Hop limits and
request timeouts come from `Config.MAX_REDIRECTS` and `Config.RESP_TIMEOUT`.

The summary report shows a short `🔀 Redirect Intelligence` block (or
`🔀 Redirect: None detected`). A failed check is shown as a failure, never as
"none detected". The detailed HTTP view and the Full Report keep the per-hop
evidence for both schemes.

User-facing redirect URLs are sanitised: userinfo is removed and sensitive
query values (tokens, sessions, keys, signatures, …) are replaced with
`redacted`. Raw URLs remain in the internal evidence only.

## Verification

`tests/test_priority_discovery.py` and `tests/test_redirect_intel.py` cover
candidate generation, `.co.ke`/`.com` ordering, arbitrary `.com` targets,
successful and unsuccessful special verification, alert text, duplicate-alert
suppression, all redirect outcomes and the report presentation.
`tests/test_redirects.py` checks the transport trace itself.
