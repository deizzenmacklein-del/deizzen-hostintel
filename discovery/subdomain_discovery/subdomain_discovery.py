"""Hostname discovery: certificate transparency, DNS, and related patterns.

Three sources feed one candidate list:

``crtsh``
    Names that appear in public certificates for the domain.
``dns_bruteforce``
    Conventional labels tried directly against the domain's DNS.
``related``
    Hostnames built from infrastructure patterns: the registrable domain, its
    ``www`` host, and infrastructure labels applied to related domains that were
    seen in the same certificates, in reverse DNS, or on the submitted page.

A generated candidate is never a finding.  Every candidate is validated and
carries one of four statuses:

``LIVE``         the name resolves and answers on HTTP(S)
``UNVERIFIED``   the name resolves but no response was confirmed
``UNRESOLVED``   the name has no DNS record
``UNAVAILABLE``  the DNS lookup failed (timeout, servfail, no resolver)
"""
import asyncio

import httpx
import dns.resolver
from config.settings import Config

# Suffixes that take two labels before the registrable domain starts.
MULTI_LABEL_SUFFIXES = {
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "sc.ke",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "co.za", "com.br", "com.mx",
    "co.in", "com.sg", "com.tr", "com.ng", "co.tz", "co.ug",
}

# Conventional labels tried against the submitted domain.
DEFAULT_LABELS = [
    "www", "mail", "ftp", "api", "dev", "staging", "test", "admin", "blog",
    "shop", "app", "cdn", "static", "portal",
]

# Infrastructure labels tried against related domains.  These name the services
# that commonly share a certificate or an address with a submitted host.
INFRA_LABELS = [
    "www", "proxybackup", "proxy", "backup", "captive", "portal", "login",
    "vpn", "gateway", "origin", "edge", "mirror", "intranet", "admin",
]

LIVE = "LIVE"
UNVERIFIED = "UNVERIFIED"
UNRESOLVED = "UNRESOLVED"
UNAVAILABLE = "UNAVAILABLE"

STATUSES = (LIVE, UNVERIFIED, UNRESOLVED, UNAVAILABLE)

# Priority candidates.  A ``.co.ke`` target checks its captive portal and its
# www host first; every ``.com`` target checks its own ISP Ledger service and
# the shared ISP Ledger backup host, whatever the domain is associated with.
ISP_LEDGER_DOMAIN = "ispledger.com"
PROXYBACKUP_HOST = "proxybackup." + ISP_LEDGER_DOMAIN
CO_KE_SUFFIX = "co.ke"

# Kinds that are always tested before the wider label list.
PRIORITY_KINDS = ("priority", "isp_ledger")


def normalise_host(host):
    """Lowercase a host and strip scheme, path, port and trailing dot."""
    text = str(host or "").strip().lower()
    for prefix in ("https://", "http://"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    text = text.split("/")[0].split(":")[0].strip()
    return text.rstrip(".")


def registrable_domain(host):
    """Return the registrable part of a host: ``login.example.co.ke`` -> ``example.co.ke``."""
    labels = [label for label in normalise_host(host).split(".") if label]
    if len(labels) < 2:
        return ".".join(labels)
    last_two = ".".join(labels[-2:])
    if last_two in MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def brand_label(host):
    """Return the label that identifies the organisation: ``acme`` for ``acme.com``."""
    root = registrable_domain(host)
    labels = root.split(".") if root else []
    return labels[0] if labels else ""


def isp_ledger_candidate(host):
    """The special ``<brand>.ispledger.com`` candidate for a ``.com`` target.

    Every ``.com`` target gets this candidate, independently of any known
    association.  ISP Ledger's own names are not turned into a nested
    ``ispledger.ispledger.com`` host.
    """
    domain = normalise_host(host)
    root = registrable_domain(domain)
    if not root.endswith(".com"):
        return None
    if root == ISP_LEDGER_DOMAIN or root.endswith("." + ISP_LEDGER_DOMAIN):
        return None
    brand = brand_label(root)
    if not brand:
        return None
    return "%s.%s" % (brand, ISP_LEDGER_DOMAIN)


def priority_candidates(host):
    """Ordered priority candidates for one submitted host.

    ``.co.ke`` targets check ``www`` and ``captive`` on the registrable root
    domain.  Every ``.com`` target checks ``www``, its own ISP Ledger service
    host and the shared ISP Ledger backup host.  The ISP Ledger service host is
    marked ``special``: it is verified separately and never listed as an
    ordinary subdomain result.
    """
    domain = normalise_host(host)
    root = registrable_domain(domain)
    candidates = []
    seen = set()

    def add(candidate, kind, reason, special=False):
        candidate = normalise_host(candidate)
        if not candidate or "." not in candidate or candidate == domain:
            return
        if candidate in seen:
            return
        seen.add(candidate)
        candidates.append({
            "host": candidate, "kind": kind, "reason": reason, "special": special,
            "order": len(candidates),
        })

    if not root or "." not in root:
        return candidates
    if root.endswith("." + CO_KE_SUFFIX):
        add("www." + root, "priority", "priority host for a .co.ke domain")
        add("captive." + root, "priority", "priority captive portal host for a .co.ke domain")
    if root.endswith(".com"):
        add("www." + root, "priority", "priority host for a .com domain")
        special = isp_ledger_candidate(domain)
        if special:
            add(special, "isp_ledger", "ISP Ledger service for a .com domain", special=True)
        if root != ISP_LEDGER_DOMAIN:
            add(PROXYBACKUP_HOST, "priority", "ISP Ledger backup host for a .com domain")
    return candidates


def _candidate_sort_key(candidate):
    """Status first, then priority candidates in their priority order."""
    status = candidate.get("status", UNRESOLVED)
    rank = STATUSES.index(status) if status in STATUSES else len(STATUSES)
    priority = 0 if candidate.get("kind") in PRIORITY_KINDS else 1
    order = candidate.get("order", 0) if priority == 0 else 0
    return (rank, priority, order, candidate.get("host") or "")


def _add(candidates, host, parent, kind, reason, order=0):
    """Add one candidate, keeping the first record for a host."""
    host = normalise_host(host)
    if not host or "." not in host or "*" in host:
        return
    if host in candidates:
        return
    candidates[host] = {
        "host": host, "parent": normalise_host(parent), "kind": kind,
        "reason": reason, "order": order,
    }


def candidate_hostnames(domain, related_domains=(), labels=None, infra_labels=None):
    """Build validated-later candidate hostnames for one submitted host.

    ``related_domains`` are domains seen next to the submitted host, for example
    in the same certificate or in reverse DNS.  They are hints only: a candidate
    built from them still has to resolve before it becomes a finding.
    """
    domain = normalise_host(domain)
    labels = list(labels if labels is not None else DEFAULT_LABELS)
    infra_labels = list(infra_labels if infra_labels is not None else INFRA_LABELS)
    # Service labels such as captive or proxybackup are tried on the submitted
    # domain's own registrable domain as well, never on unrelated domains.
    home_labels = labels + [label for label in infra_labels if label not in labels]
    candidates = {}
    if not domain:
        return candidates

    root = registrable_domain(domain)
    related = []
    for hint in related_domains or []:
        hint_root = registrable_domain(hint)
        if hint_root and hint_root != root and hint_root not in related:
            related.append(hint_root)

    if domain == root:
        _add(candidates, root, domain, "root", "submitted host")
    else:
        _add(candidates, domain, domain, "submitted", "submitted host")

    _add(candidates, "www." + root, domain, "conventional", "www host of the registrable domain")
    for label in home_labels:
        _add(candidates, label + "." + root, domain, "conventional", "conventional label '%s'" % label)

    brand = brand_label(domain)
    for hint_root in related:
        _add(candidates, hint_root, domain, "related", "related domain")
        _add(candidates, "www." + hint_root, domain, "related", "www host of a related domain")
        if brand:
            _add(candidates, brand + "." + hint_root, domain, "related", "brand '%s' on a related domain" % brand)
        for label in infra_labels:
            _add(
                candidates, label + "." + hint_root, domain, "related",
                "infrastructure label '%s' on a related domain" % label,
            )
    return candidates


def dns_lookup(host, types=("A", "AAAA")):
    """Return ``(addresses, error)`` for one host.  Blocking; run in a thread."""
    addresses = []
    error = None
    resolver = dns.resolver.Resolver()
    resolver.timeout = Config.CONN_TIMEOUT
    resolver.lifetime = Config.CONN_TIMEOUT
    for record in types:
        try:
            answers = resolver.resolve(host, record)
            for answer in answers:
                value = str(getattr(answer, "address", answer))
                if value not in addresses:
                    addresses.append(value)
        except dns.resolver.NXDOMAIN:
            error = "nxdomain"
        except dns.resolver.NoAnswer:
            continue
        except Exception as exc:  # timeout, servfail, no nameservers
            error = type(exc).__name__.lower()
    return addresses, error


def classify_host(host, addresses=None, error=None, responded=None):
    """Map what was seen for one host to one of the four statuses."""
    if addresses:
        return LIVE if responded else UNVERIFIED
    if error == "nxdomain":
        return UNRESOLVED
    return UNAVAILABLE


async def validate_candidate(host, probe=None):
    """Validate one candidate.  ``probe`` is an optional async callable.

    A probe may return a bool or a dict of HTTP evidence.  The evidence is
    kept with the candidate so the discovery view can show the real DNS,
    HTTP/HTTPS and final status instead of a bare status word.
    """
    addresses, error = await asyncio.to_thread(dns_lookup, host)
    responded = None
    http_evidence = None
    if addresses and probe is not None:
        try:
            result = await probe(host)
        except Exception:
            result = None
        if isinstance(result, dict):
            http_evidence = result
            responded = bool(result.get("ok"))
        else:
            responded = bool(result)
            http_evidence = {"responded": responded}
    if http_evidence is None:
        http_evidence = {"responded": False}
    status = classify_host(host, addresses, error, responded)
    return {
        "host": host,
        "status": status,
        "addresses": addresses,
        "error": error,
        "http": http_evidence,
        "confirmed": status == LIVE,
    }


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


async def verify_special_candidate(host, fetch=None, timeout=None):
    """DNS and HTTP(S) verification for one special ISP Ledger candidate.

    The candidate counts as verified only when its DNS name resolves and a
    final HTTP 200 response is observed on HTTPS or HTTP.  A DNS answer or a
    TCP connection alone is never enough.  Redirects are followed by the
    pinned transport, which also keeps its SSRF checks on every hop.
    """
    host = normalise_host(host)
    timeout = Config.CONN_TIMEOUT if timeout is None else timeout
    evidence = {
        "host": host,
        "dns": [],
        "dns_error": None,
        "attempts": [],
        "verified": False,
        "verified_via": None,
        "http_status": None,
        "final_url": None,
        "redirects": [],
        "reason": None,
        "observed_at": _now(),
    }
    addresses, error = await asyncio.to_thread(dns_lookup, host)
    evidence["dns"] = addresses
    evidence["dns_error"] = error
    if not addresses:
        if error in (None, "nxdomain"):
            evidence["reason"] = "no DNS record"
        else:
            evidence["reason"] = "DNS lookup failed (%s)" % error
        return evidence
    if fetch is None:
        from security.ssrf import pinned_fetch
        fetch = pinned_fetch
    for scheme in ("https", "http"):
        url = "%s://%s" % (scheme, host)
        trace = []
        try:
            response, chain, fetch_error = await fetch(
                url, timeout=timeout, max_redirects=3, trace=trace,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            response, chain, fetch_error = None, [url], str(exc)[:160]
        attempt = {
            "scheme": scheme,
            "url": url,
            "status": getattr(response, "status_code", None),
            "final_url": (chain or [url])[-1],
            "redirects": [dict(hop) for hop in trace],
            "error": fetch_error,
        }
        evidence["attempts"].append(attempt)
        if attempt["status"] == 200:
            evidence.update({
                "verified": True,
                "verified_via": scheme,
                "http_status": 200,
                "final_url": attempt["final_url"],
                "redirects": attempt["redirects"],
                "reason": None,
            })
            break
    if not evidence["verified"]:
        errors = [a.get("error") for a in evidence["attempts"] if a.get("error")]
        statuses = [a.get("status") for a in evidence["attempts"] if a.get("status") is not None]
        if errors:
            evidence["reason"] = "request failed: %s" % errors[-1]
        elif statuses:
            evidence["reason"] = "final HTTP status %s" % ", ".join(str(s) for s in statuses)
        else:
            evidence["reason"] = "no HTTP response"
    return evidence


def dedupe_hosts(hosts):
    """Deduplicate hostnames, case-insensitively, keeping the first spelling."""
    seen = {}
    for host in hosts or []:
        key = normalise_host(host)
        if not key or key in seen:
            continue
        seen[key] = str(host).strip()
    return [seen[key] for key in seen]


async def crtsh_subdomains(domain):
    """Query crt.sh for subdomains."""
    results = set()
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get("https://crt.sh/?q=%25." + domain + "&output=json")
            if r.status_code == 200:
                try:
                    data = r.json()
                except Exception:
                    return results
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for line in name_value.split("\n"):
                        line = normalise_host(line)
                        if line and "*" not in line:
                            if line.endswith(domain.lower()):
                                results.add(line)
    except Exception:
        pass
    return results


def dns_bruteforce_subdomains(domain, wordlist=None):
    """Simple DNS-based subdomain check with a small wordlist."""
    if wordlist is None:
        wordlist = list(DEFAULT_LABELS) + ["ns1", "ns2", "webmail"]
    found = set()
    resolver = dns.resolver.Resolver()
    resolver.timeout = Config.CONN_TIMEOUT
    for w in wordlist:
        candidate = w + "." + domain
        try:
            resolver.resolve(candidate, "A")
            found.add(candidate)
        except Exception:
            pass
    return found


async def related_domain_hints(domain, certificate_names=()):
    """Best-effort related domains for one host.

    Hints come from names in certificates that mention the submitted brand.  They
    are hints only and never a finding on their own.
    """
    brand = brand_label(domain)
    if not brand:
        return []
    home = registrable_domain(domain)
    found = []
    for name in certificate_names or []:
        root = registrable_domain(name)
        if root and root != home and root not in found:
            found.append(root)
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get("https://crt.sh/?q=%25" + brand + "%25&output=json")
            if r.status_code == 200:
                for entry in r.json():
                    for line in str(entry.get("name_value", "")).split("\n"):
                        root = registrable_domain(line)
                        if root and root != home and root not in found:
                            found.append(root)
    except Exception:
        pass
    return found


async def discover_subdomains(domain, related_domains=None, labels=None, probe=None, include_related=True):
    """Discover related hostnames for one submitted host.

    Returns a dict that keeps the original keys (``crtsh``, ``dns_bruteforce``,
    ``all``) for existing callers, plus the validated candidate detail.
    """
    domain = normalise_host(domain)
    crt = await crtsh_subdomains(domain)
    # The resolver loop is blocking; keep it off the event loop.
    dnsbf = await asyncio.to_thread(dns_bruteforce_subdomains, domain)
    all_subs = crt | dnsbf
    # remove wildcard and domain itself
    all_subs = {normalise_host(s) for s in all_subs if not normalise_host(s).startswith("*")}
    all_subs = {s for s in all_subs if s and s != domain}

    hints = list(related_domains or [])
    if include_related and not hints:
        hints = await related_domain_hints(domain, certificate_names=tuple(crt))

    candidates = candidate_hostnames(domain, related_domains=hints, labels=labels)
    # Names already proven by certificate or DNS are candidates too, so every
    # host in the result carries a status.
    for host in sorted(all_subs):
        candidates.setdefault(host, {"host": host, "parent": domain, "kind": "discovered", "reason": "existing source"})
    priority = priority_candidates(domain)
    for item in priority:
        if item["special"]:
            continue
        record = candidates.get(item["host"])
        if record is None:
            candidates[item["host"]] = {
                "host": item["host"], "parent": domain,
                "kind": item["kind"], "reason": item["reason"],
                "order": item.get("order", 0),
            }
            continue
        # A name seen in a source is still a priority candidate.
        record["kind"] = item["kind"]
        record["reason"] = item["reason"]
        record["order"] = item.get("order", 0)
    # The special ISP Ledger candidate is never an ordinary discovery result.
    # It is kept as evidence only when a real source named it.
    special_evidence = []
    for item in priority:
        if not item["special"]:
            continue
        record = candidates.pop(item["host"], None)
        if record is not None:
            special_evidence.append({"host": item["host"], "source": "discovery source"})

    results = await asyncio.gather(*(validate_candidate(h["host"], probe) for h in candidates.values()))
    for result in results:
        candidates[result["host"]].update(result)

    ordered = sorted(candidates.values(), key=_candidate_sort_key)
    return {
        "domain": domain,
        "registrable_domain": registrable_domain(domain),
        "related_domains": hints,
        "crtsh": sorted(crt),
        "dns_bruteforce": sorted(dnsbf),
        "all": sorted(all_subs),
        "candidates": ordered,
        "special_candidates": special_evidence,
        "confirmed": [c["host"] for c in ordered if c["status"] == LIVE],
        "unverified": [c["host"] for c in ordered if c["status"] == UNVERIFIED],
        "unresolved": [c["host"] for c in ordered if c["status"] == UNRESOLVED],
        "unavailable": [c["host"] for c in ordered if c["status"] == UNAVAILABLE],
    }


async def discover_working_subdomains(domain, labels=None, probe=None):
    """Validate a small, conventional label set for one submitted host.

    The host scanner uses this instead of the wider discovery command: it
    checks a bounded set of conventional names and returns every candidate
    with its real status.  Only names that answered on HTTP or HTTPS are
    ``LIVE``; a DNS answer alone stays ``UNVERIFIED``.
    """
    domain = normalise_host(domain)
    result = {
        "domain": domain,
        "candidates": [],
        "special_candidates": [],
        "confirmed": [],
        "unverified": [],
        "unresolved": [],
        "unavailable": [],
    }
    if not domain or "." not in domain:
        return result
    priority = priority_candidates(domain)
    result["special_candidates"] = [item["host"] for item in priority if item["special"]]
    candidates = {}
    for item in priority:
        if item["special"]:
            continue
        _add(candidates, item["host"], domain, item["kind"], item["reason"], item.get("order", 0))
    for host, record in candidate_hostnames(
        domain,
        labels=labels if labels is not None else DEFAULT_LABELS,
        infra_labels=[],
    ).items():
        candidates.setdefault(host, record)
    # The submitted host itself is the scan target, not a discovery finding.
    candidates.pop(domain, None)
    if not candidates:
        return result
    results = await asyncio.gather(*(
        validate_candidate(candidate["host"], probe)
        for candidate in candidates.values()
    ))
    for candidate in candidates.values():
        candidate.setdefault("status", UNVERIFIED)
    for item in results:
        candidates[item["host"]].update(item)
    result["candidates"] = sorted(candidates.values(), key=_candidate_sort_key)
    return _summarise(result)


def _summarise(result):
    """Recompute the status lists of a discovery result after an update."""
    ordered = sorted(result["candidates"], key=_candidate_sort_key)
    result["candidates"] = ordered
    result["confirmed"] = [c["host"] for c in ordered if c["status"] == LIVE]
    result["unverified"] = [c["host"] for c in ordered if c["status"] == UNVERIFIED]
    result["unresolved"] = [c["host"] for c in ordered if c["status"] == UNRESOLVED]
    result["unavailable"] = [c["host"] for c in ordered if c["status"] == UNAVAILABLE]
    return result


async def probe_candidates(result, probe, limit=20):
    """Probe resolving candidates and promote the ones that answer to LIVE.

    The limit keeps the existing scan limits: names beyond it stay UNVERIFIED
    rather than being reported as live.
    """
    probed = 0
    for candidate in result.get("candidates", []):
        if probed >= limit:
            break
        if candidate.get("status") != UNVERIFIED or not candidate.get("addresses"):
            continue
        probed += 1
        try:
            responded = bool(await probe(candidate["host"]))
        except Exception:
            responded = False
        if responded:
            candidate["status"] = LIVE
            candidate["confirmed"] = True
    return _summarise(result)
