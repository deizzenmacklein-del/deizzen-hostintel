# Subdomain Discovery

Subdomain Discovery finds, validates and organizes subdomains for one
submitted root domain. It does not replace the Host Scanner: the full technical
assessment is an explicit handoff.

## Flow

1. The user opens Subdomain Discovery and sends a domain or URL.
2. The input is normalised to a lowercase hostname; IP literals are rejected.
3. One lightweight target overview is shown: hostname, IP, reverse DNS,
   provider, country, server/technology, HTTP status, SNI and certificate
   expiry, and redirect behaviour. Fields without real evidence are omitted.
4. Discovery collects certificate transparency, DNS-label, page-reference and
   response-resource candidates, validates them, and stores the result as one
   discovery session.  The response layer is described in
   `docs/RESPONSE_INTELLIGENCE.md`.
5. The dashboard shows counts only. Candidate lists live in five category
   views: verified, qualified priority, working with limited evidence,
   inconclusive, and rejected / not working.  A **Network Intelligence** view
   exposes response resources, infrastructure relationships, captive-portal
   evidence, local namespaces and historical changes without mixing them into
   the candidate lists.
6. Selecting a verified, priority, limited-evidence or inconclusive candidate
   opens one compact discovery screen. It never starts a scan automatically.
   The screen offers **Run Host Scan**, **View Full Report**, PDF and CSV, plus
   the two navigation options: **Back to Section** and **Back to Main
   Dashboard**.
7. **Run Host Scan** performs the explicit handoff to the existing Host
   Scanner with a new scan reference and the selected hostname. The completed
   host report offers only six actions: Rescan, Full Report, PDF, CSV, Excel, Back to
   Discovery Session and Back to Main Dashboard. The normal Host Scanner
   section menu is deliberately absent. The discovery reference, category,
   candidate and page are stored with the scan, so Back to Discovery Session
   restores the previous discovery context after navigation or a restart.
8. Rejected names are evidence only. They are listed in their category but
   have no selection button, and a stale or manipulated callback is rejected
   again on the server before any scan can start.
9. Cancel Scan stops the discovery, stores `CANCELLED`, removes the cancel
   button and shows one clean end screen with **Try Another Domain** and
   **Back to Main Dashboard**. No discovery dashboard or DNS report is sent
   from a cancelled run, and a repeated cancel does not send a second message.

## Acceptance rules

A candidate is validated with its own DNS answer and an HTTPS probe followed by
an HTTP probe. Redirects are followed by the pinned transport, so every hop
keeps the normal SSRF checks. A wildcard DNS answer is probed with the same
transport on a random label: the candidate is attributable only when its
stable response facts (scheme, status, content type or server) differ from the
wildcard default. A title or body that merely echoes the requested hostname is
not used as proof.

| Status | Meaning | Category |
| --- | --- | --- |
| `LIVE` | DNS resolved and a real HTTP or HTTPS response was observed. | Verified (and qualified priority when the priority rule is met) |
| `UNVERIFIED` with an HTTP response | The host answered, but the response was the wildcard default or was not attributable enough for full verification. | Working — limited evidence |
| `UNVERIFIED` without a response | DNS resolved but no HTTP/HTTPS response was confirmed, or the check did not finish. | Inconclusive |
| `UNRESOLVED` | A real DNS negative answer (`NXDOMAIN`). | Rejected / not working |
| `UNAVAILABLE` | The DNS lookup failed, timed out or returned `SERVFAIL`. This is not proof that the name does not exist. | Inconclusive |

A candidate is **priority** only when it is `LIVE`, has a real address, and its
HTTP evidence contains a real response status. DNS resolution or a generated
candidate rule is never enough. A wildcard answer only qualifies when the
response is distinct from the wildcard default. Priority hosts are also
verified hosts; each hostname is counted once in the overall candidate count.

The submitted root is the discovery target, not one of its own candidates. It
is excluded after normalisation, including uppercase and trailing-dot forms.
Legitimate subdomains are preserved, including multi-level names.

## Registry

Only `LIVE` candidates are eligible for the shared Host Registry. Rejected,
unverified and inconclusive candidates keep their discovery evidence but are
never registered as verified working hosts.

## Why discovery and Host Scanner used to disagree

Three defects produced the same hostname being rejected by discovery while the
Host Scanner could scan it:

1. Any candidate that resolved to a wildcard address was forced to
   `UNVERIFIED`, even when its HTTP response showed a real virtual host.
2. Discovery used a 5-second HTTP probe, shorter than the Host Scanner's
   request timeout, so a slower but reachable host failed discovery only.
3. A DNS timeout or resolver failure was grouped with `NXDOMAIN` as a failure,
   presenting an inconclusive check as a rejected name.

Discovery now compares a wildcard answer with the wildcard default, uses the
shared request timeout (bounded to 10 seconds), and keeps `UNAVAILABLE`
separate from `UNRESOLVED` throughout the dashboard, category views and
reports.

## Tests

`tests/test_discovery_boundaries.py` covers wildcard-default versus distinct
vhosts, HTTP-only hosts, TLS failures that are not domain inexistence, DNS
timeouts as inconclusive, compact overview boundaries, the no-auto-scan
candidate view and the explicit Host Scanner handoff.
`tests/test_discovery_navigation_handoff.py` covers the two role panels,
discovery cancellation, hostname-first candidate lists, the six-action handoff,
Back to Discovery Session, Rescan, stale callbacks and report retention.
`tests/test_subdomain_dashboard.py`, `tests/test_priority_discovery.py`,
`tests/test_related_discovery.py`, `tests/test_corrective_controls.py` and
`tests/test_response_intel.py` cover provenance, priority rules, root
exclusion, response mining, namespaces, portal attribution and the wider
discovery workflow.

## Navigation and message lifecycle

Screens replace the message that owns the current screen. A callback from an
older message, or from a completed report, is not allowed to rewrite that
message: the new screen is sent at the current interaction point and the old
keyboard is removed. Reports stay readable, and each Telegram user/chat has an
independent navigation state.
