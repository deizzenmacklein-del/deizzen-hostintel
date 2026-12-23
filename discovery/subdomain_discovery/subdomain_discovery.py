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
import logging
import uuid
from concurrent.futures import ThreadPoolExecutor

import httpx
import dns.resolver
from config.settings import Config

logger = logging.getLogger(__name__)

# Suffixes that take two labels before the registrable domain starts.
MULTI_LABEL_SUFFIXES = {
    "co.ke", "or.ke", "ne.ke", "go.ke", "ac.ke", "sc.ke",
    "co.uk", "org.uk", "ac.uk", "gov.uk",
    "com.au", "net.au", "org.au", "co.za", "com.br", "com.mx",
    "co.in", "com.sg", "com.tr", "com.ng", "co.tz", "co.ug",
}

# Conventional labels tried against the submitted domain.  The set covers the
# service names that usually answer for a real organisation: web, mail, login,
# captive portal, remote access, hosting control and applications.
DEFAULT_LABELS = [
    "www", "login", "captive", "portal", "mail", "webmail", "smtp", "imap", "pop",
    "api", "app", "admin", "dashboard", "cpanel", "whm", "vpn", "remote", "gateway",
    "proxy", "cdn", "static", "assets", "media", "img", "files", "download",
    "dev", "staging", "test", "beta", "demo", "blog", "shop", "store", "support",
    "help", "docs", "status", "monitoring", "git", "auth", "sso", "accounts",
    "billing", "payments", "secure", "m", "mobile", "ftp", "ns1", "ns2",
]

# Infrastructure labels tried against related domains.  These name the services
# that commonly share a certificate or an address with a submitted host.
INFRA_LABELS = [
    "www", "proxy", "backup", "captive", "portal", "login", "mail", "api",
    "vpn", "remote", "gateway", "origin", "edge", "mirror", "intranet", "admin",
]

LIVE = "LIVE"
UNVERIFIED = "UNVERIFIED"
UNRESOLVED = "UNRESOLVED"
UNAVAILABLE = "UNAVAILABLE"

STATUSES = (LIVE, UNVERIFIED, UNRESOLVED, UNAVAILABLE)

# Candidate provenance.  Every candidate keeps the source that produced it and
# the discovery level it was found at; display code never has to guess.
SOURCE_SUBMITTED = "submitted target"
SOURCE_PRIORITY = "priority rule"
SOURCE_CERTIFICATE = "certificate transparency"
SOURCE_DNS = "dns"
SOURCE_PAGE = "page reference"
SOURCE_PATTERN = "candidate pattern"
SOURCE_RELATED = "related infrastructure"
SOURCE_RESPONSE = "response reference"
SOURCE_CERT_SAN = "certificate SAN"
SOURCE_PORTAL = "captive portal reference"

SOURCE_LEVELS = {
    SOURCE_SUBMITTED: 1,
    SOURCE_PRIORITY: 1,
    SOURCE_PATTERN: 1,
    SOURCE_CERTIFICATE: 2,
    SOURCE_DNS: 2,
    SOURCE_RELATED: 2,
    SOURCE_CERT_SAN: 2,
    SOURCE_PAGE: 3,
    SOURCE_RESPONSE: 3,
    SOURCE_PORTAL: 3,
}

# Priority candidates.  A ``.co.ke`` target checks its www, login and captive
# hosts first; every ``.com`` target checks its own ISP Ledger service first,
# whatever the domain is associated with.  A ``.spot`` hotspot target checks
# its first-label hosts on the known WISPMAN provider domains.
ISP_LEDGER_DOMAIN = "ispledger.com"
CO_KE_SUFFIX = "co.ke"
SPOT_SUFFIX = ".spot"
WISPMAN_DOMAINS = ("wispman.net", "wispman.africa", "wispman.co.ke")

# Hosts that must never be generated as candidates.
PROHIBITED_HOSTS = {"proxybackup.ispledger.com"}

# ISP Ledger service names used as discovery seeds when the submitted target is
# the provider itself.  They are candidates, never guaranteed services.
ISP_LEDGER_SEEDS = (
    "register", "networkdesign", "whatsapp", "vpn", "sms", "blog",
    "referrals", "demo", "ispregister", "register4",
)

# Kinds that are always tested before the wider label list.
PRIORITY_KINDS = ("priority", "isp_ledger")


def _discovery_concurrency(override=None):
    """Bounded worker count for discovery DNS, validation and probing."""
    raw = override
    if raw is None:
        raw = getattr(Config, "DISCOVERY_CONCURRENCY", 10)
    try:
        limit = int(raw)
    except (TypeError, ValueError):
        limit = 10
    return max(1, min(limit, 20))


def _discovery_dns_timeout():
    """Per-query DNS timeout for discovery, capped separately from scans."""
    try:
        base = float(getattr(Config, "CONN_TIMEOUT", 10) or 10)
    except (TypeError, ValueError):
        base = 10.0
    try:
        cap = float(getattr(Config, "DISCOVERY_DNS_TIMEOUT", 4) or 4)
    except (TypeError, ValueError):
        cap = 4.0
    return max(1.0, min(base, cap))


def _discovery_source_timeout():
    """Network timeout for external discovery sources such as crt.sh."""
    try:
        base = float(getattr(Config, "RESP_TIMEOUT", 15) or 15)
    except (TypeError, ValueError):
        base = 15.0
    try:
        cap = float(getattr(Config, "DISCOVERY_SOURCE_TIMEOUT", 6) or 6)
    except (TypeError, ValueError):
        cap = 6.0
    return max(2.0, min(base, cap))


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
    candidate = "%s.%s" % (brand, ISP_LEDGER_DOMAIN)
    if candidate in PROHIBITED_HOSTS:
        return None
    return candidate


def priority_candidates(host):
    """Ordered priority candidates for one submitted host.

    ``.co.ke`` targets check ``www``, ``login`` and ``captive`` on the
    registrable root domain.  Every ``.com`` target checks its own ISP Ledger
    service host first, then ``www``.  The ISP Ledger service host is marked
    ``special``: it is verified separately and never listed as an ordinary
    subdomain result.
    """
    domain = normalise_host(host)
    root = registrable_domain(domain)
    candidates = []
    seen = set()

    def add(candidate, kind, reason, special=False):
        candidate = normalise_host(candidate)
        if not candidate or "." not in candidate or candidate == domain:
            return
        if candidate in PROHIBITED_HOSTS or candidate in seen:
            return
        seen.add(candidate)
        candidates.append({
            "host": candidate, "kind": kind, "reason": reason, "special": special,
            "order": len(candidates), "source": SOURCE_PRIORITY,
            "sources": [SOURCE_PRIORITY], "level": SOURCE_LEVELS[SOURCE_PRIORITY],
        })

    if not root or "." not in root:
        return candidates
    if root.endswith("." + CO_KE_SUFFIX):
        add("www." + root, "priority", "priority host for a .co.ke domain")
        # The established .co.ke candidate set includes the login host.  It is
        # skipped automatically when the submitted target is already that host.
        add("login." + root, "priority", "priority login host for a .co.ke domain")
        add("captive." + root, "priority", "priority captive portal host for a .co.ke domain")
    if domain.endswith(SPOT_SUFFIX):
        # A .spot hotspot target is checked through its first label on the
        # known WISPMAN provider domains.  These are candidates to verify, not
        # guaranteed working hosts.
        label = brand_label(domain)
        if label:
            for provider in WISPMAN_DOMAINS:
                add(
                    "%s.%s" % (label, provider), "spot_provider",
                    "WISPMAN provider candidate for a .spot target",
                )
    if root.endswith(".com"):
        special = isp_ledger_candidate(domain)
        if special:
            add(special, "isp_ledger", "ISP Ledger service for a .com domain", special=True)
        # The .com discovery rule does not generate www.<submitted-target>.
    return candidates


def _candidate_sort_key(candidate):
    """Status first, then priority candidates in their priority order."""
    status = candidate.get("status", UNRESOLVED)
    rank = STATUSES.index(status) if status in STATUSES else len(STATUSES)
    priority = 0 if candidate.get("kind") in PRIORITY_KINDS else 1
    order = candidate.get("order", 0) if priority == 0 else 0
    return (rank, priority, order, candidate.get("host") or "")


def _add(candidates, host, parent, kind, reason, order=0,
         source=SOURCE_PATTERN, level=None):
    """Add one candidate, keeping the first record for a host."""
    host = normalise_host(host)
    if not host or "." not in host or "*" in host or host in PROHIBITED_HOSTS:
        return
    if host in candidates:
        return
    level = SOURCE_LEVELS.get(source, 1) if level is None else level
    candidates[host] = {
        "host": host, "parent": normalise_host(parent), "kind": kind,
        "reason": reason, "order": order, "source": source,
        "sources": [source], "level": level,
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
    # Service labels such as captive or backup are tried on the submitted
    # domain's own registrable domain as well, never on unrelated domains.
    home_labels = labels + [label for label in infra_labels if label not in labels]
    candidates = {}
    if not domain:
        return candidates

    root = registrable_domain(domain)
    if root.endswith(".com"):
        # The .com discovery rule does not generate www.<submitted-target>.
        # Real sources may still report it and that evidence is kept.
        home_labels = [label for label in home_labels if label != "www"]
    related = []
    for hint in related_domains or []:
        hint_root = registrable_domain(hint)
        if hint_root and hint_root != root and hint_root not in related:
            related.append(hint_root)

    # The submitted target is the subject of the discovery, not one of its own
    # findings.  It is deliberately absent from the candidate map.
    if not root.endswith(".com"):
        _add(candidates, "www." + root, domain, "conventional",
             "www host of the registrable domain")
    for label in home_labels:
        _add(candidates, label + "." + root, domain, "conventional",
             "conventional label '%s'" % label)

    brand = brand_label(domain)
    for hint_root in related:
        _add(candidates, hint_root, domain, "related", "related domain",
             source=SOURCE_RELATED)
        _add(candidates, "www." + hint_root, domain, "related",
             "www host of a related domain", source=SOURCE_RELATED)
        if brand:
            _add(candidates, brand + "." + hint_root, domain, "related",
                 "brand '%s' on a related domain" % brand, source=SOURCE_RELATED)
        for label in infra_labels:
            _add(
                candidates, label + "." + hint_root, domain, "related",
                "infrastructure label '%s' on a related domain" % label,
                source=SOURCE_RELATED,
            )
    # The submitted host is the discovery target.  A label list that includes
    # its own first label must not turn it into one of its own candidates.
    candidates.pop(domain, None)
    return candidates


def dns_lookup(host, types=("A", "AAAA")):
    """Return ``(addresses, error)`` for one host.  Blocking; run in a thread."""
    addresses = []
    error = None
    resolver = dns.resolver.Resolver()
    timeout = _discovery_dns_timeout()
    resolver.timeout = timeout
    resolver.lifetime = timeout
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


def wildcard_probe_host(domain):
    """A random label used to detect a DNS wildcard on the target domain."""
    root = registrable_domain(domain)
    return "deizzen-wildcard-%s.%s" % (uuid.uuid4().hex[:12], root)


def wildcard_addresses(domain):
    """Addresses returned for a random label, or an empty list."""
    label = wildcard_probe_host(domain)
    addresses, _error = dns_lookup(label)
    return addresses or []


def classify_host(host, addresses=None, error=None, responded=None):
    """Map what was seen for one host to one of the four statuses."""
    from discovery.verification import is_confirmed_nxdomain

    if addresses:
        return LIVE if responded else UNVERIFIED
    if is_confirmed_nxdomain(error=error):
        return UNRESOLVED
    return UNAVAILABLE


WILDCARD_RESPONSE = "response"
WILDCARD_NO_RESPONSE = "no response"
WILDCARD_UNKNOWN = "unknown"


def _response_signature(evidence):
    """The HTTP facts that distinguish a real vhost from a wildcard default.

    ``None`` means the evidence has no usable signature (a bare success flag or
    a response without any identifying field), so it can never be used to
    attribute a wildcard answer to a real host.
    """
    if not isinstance(evidence, dict) or not evidence.get("responded"):
        return None
    # Only stable transport-level facts are compared.  A title or body can
    # legitimately echo the requested hostname on a wildcard default page, so
    # those cannot prove that a candidate is a distinct real service.
    final_url = evidence.get("final_url")
    path = ""
    if final_url:
        try:
            from urllib.parse import urlsplit
            parts_url = urlsplit(str(final_url))
            path = parts_url.path.rstrip("/") or "/"
            if parts_url.query:
                path += "?" + parts_url.query
        except Exception:
            path = str(final_url)
    parts = (
        evidence.get("scheme"),
        evidence.get("status"),
        evidence.get("content_type"),
        evidence.get("server"),
        path,
        str(evidence.get("title") or "").strip().lower(),
    )
    if all(part in (None, "") for part in parts):
        return None
    return tuple(str(part) if part is not None else None for part in parts)


async def _wildcard_probe(domain, probe, wildcard):
    """One HTTP probe of a random label, used to attribute wildcard answers.

    The random name receives exactly the same probe as a candidate.  Its
    response is the wildcard default: a candidate that answers differently is
    a real virtual host, while an identical answer is not attributable.
    """
    if not wildcard or probe is None or not domain:
        return WILDCARD_UNKNOWN, None
    host = wildcard_probe_host(domain)
    try:
        evidence = await probe(host)
    except Exception:
        return WILDCARD_NO_RESPONSE, None
    if not isinstance(evidence, dict):
        return WILDCARD_UNKNOWN, None
    signature = _response_signature(evidence)
    if signature is None:
        return WILDCARD_NO_RESPONSE, None
    return WILDCARD_RESPONSE, signature


def _wildcard_outcome(evidence, state, signature):
    """True when a wildcard-resolved host returned a distinct real service."""
    candidate = _response_signature(evidence)
    if candidate is None:
        return False
    if state == WILDCARD_NO_RESPONSE:
        return True
    if state == WILDCARD_RESPONSE and signature is not None:
        return candidate != signature
    return False


async def validate_candidate(host, probe=None, wildcard=None,
                             wildcard_state=WILDCARD_UNKNOWN,
                             wildcard_signature=None):
    """Validate one candidate.  ``probe`` is an optional async callable.

    A probe may return a bool or a dict of HTTP evidence.  The evidence is
    kept with the candidate so the discovery view can show the real DNS,
    HTTP/HTTPS and final status instead of a bare status word.  A wildcard
    answer is only accepted when the host answered differently from the
    wildcard default; DNS alone is never enough to promote a candidate.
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
            responded = bool(result.get("ok") or result.get("responded"))
            if result.get("status") is not None:
                responded = True
        else:
            responded = bool(result)
            http_evidence = {"responded": responded}
    if http_evidence is None:
        http_evidence = {"responded": False}
    wildcard_match = bool(
        wildcard and addresses and (set(addresses) & set(wildcard))
    )
    status = classify_host(host, addresses, error, responded)
    wildcard_distinct = False
    if wildcard_match:
        # A wildcard answer means the name is not uniquely attributable unless
        # its HTTP response differs from the wildcard default.
        wildcard_distinct = _wildcard_outcome(
            http_evidence, wildcard_state, wildcard_signature
        )
        status = LIVE if wildcard_distinct else UNVERIFIED
    record = {
        "host": host,
        "status": status,
        "addresses": addresses,
        "error": error or (
            None if wildcard_distinct else
            ("wildcard DNS" if wildcard_match else None)
        ),
        "http": http_evidence,
        "confirmed": status == LIVE,
        "wildcard": wildcard_match,
        "wildcard_distinct": wildcard_distinct,
        "observed_at": _now(),
    }
    # A custom namespace such as .spot or .wifi must not be rejected because a
    # public resolver returned NXDOMAIN.  The classification stays honest and
    # the name remains available for an authorized local vantage check.
    from discovery.response_intel.namespace import apply_namespace
    return apply_namespace(record)


def _now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _merge_source(record, source, observed_at=None):
    """Keep every discovery source and the first observed time for a host."""
    sources = record.setdefault("sources", [])
    if source and source not in sources:
        sources.append(source)
    if source and not record.get("source"):
        record["source"] = source
    if observed_at and not record.get("discovered_at"):
        record["discovered_at"] = observed_at
    level = SOURCE_LEVELS.get(source, 1)
    current = record.get("level")
    record["level"] = min(current, level) if isinstance(current, int) else level


def _http_status(candidate):
    """The last real HTTP status recorded for a candidate, when there is one."""
    evidence = candidate.get("http") or {}
    attempts = evidence.get("attempts") or []
    statuses = [
        attempt.get("status") for attempt in attempts
        if isinstance(attempt, dict) and isinstance(attempt.get("status"), int)
    ]
    if statuses:
        return statuses[-1]
    value = evidence.get("status")
    return value if isinstance(value, int) else None


def qualifies_as_priority(candidate):
    """True only when a candidate demonstrates Host Scanner-level evidence.

    A DNS record or a generated candidate rule is never enough.  The name must
    have resolved and returned a real HTTP response, so the same host entered
    into Host Scanner can produce useful technical information.
    """
    if str((candidate or {}).get("status") or "").upper() != LIVE:
        return False
    if (candidate or {}).get("wildcard") and not (candidate or {}).get("wildcard_distinct"):
        return False
    if (candidate or {}).get("captive"):
        return False
    if not (candidate or {}).get("addresses"):
        return False
    from discovery.response_intel.namespace import addresses_are_private
    if addresses_are_private((candidate or {}).get("addresses")):
        return False
    return _http_status(candidate) is not None


def _qualify(candidate):
    candidate["priority"] = qualifies_as_priority(candidate)
    evidence = candidate.get("http") or {}
    candidate["priority_evidence"] = {
        "dns": bool(candidate.get("addresses")),
        "http_status": _http_status(candidate),
        "scheme": evidence.get("scheme"),
        "final_url": evidence.get("final_url"),
        "reason": (
            "resolved and returned a real HTTP response"
            if candidate["priority"] else
            "not enough live HTTP evidence for priority"
        ),
    }
    return candidate


def _special_portal_like(final_url, body):
    """True when a 200 is a portal interception, not the service's own page."""
    from urllib.parse import urlsplit, parse_qsl
    from discovery.response_intel import namespace
    try:
        parts = urlsplit(str(final_url or ""))
    except ValueError:
        return False
    final_host = (parts.hostname or "").lower().rstrip(".")
    if not final_host:
        return False
    if namespace.is_custom_namespace(final_host) or namespace.is_private_address(final_host):
        return True
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    portal_query = any(
        key.lower() in ("dst", "destination", "redirect", "redirect_uri", "continue", "url")
        and str(value).lower().startswith(("http://", "https://", "//"))
        for key, value in query.items()
    )
    text = str(body or "").lower()
    portal_page = (
        ("<form" in text and ("password" in text or "sign in" in text))
        or "captive portal" in text
        or "hotspot login" in text
    )
    return bool(portal_query and portal_page)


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
            "final_url": (
                str(getattr(response, "url", "") or "") or (chain or [url])[-1]
            ),
            "redirects": [dict(hop) for hop in trace],
            "error": fetch_error,
        }
        evidence["attempts"].append(attempt)
        if attempt["status"] == 200:
            body = getattr(response, "text", "") if response is not None else ""
            if _special_portal_like(attempt["final_url"], body):
                evidence["reason"] = (
                    "final response looks like a captive portal or login "
                    "interception, not the requested service"
                )
                evidence["portal_intercepted"] = True
                break
            evidence.update({
                "verified": True,
                "verified_via": scheme,
                "http_status": 200,
                "final_url": attempt["final_url"],
                "redirects": attempt["redirects"],
                "portal_intercepted": False,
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


def _in_domain(name, domain):
    """True for the domain itself or a real subdomain, never a suffix lookalike.

    ``evil-example.com`` must not pass for ``example.com``.  A wildcard prefix
    is allowed here so the caller can report it as a rejected certificate entry.
    """
    name = normalise_host(name)
    domain = normalise_host(domain)
    if not name or not domain:
        return False
    if name.startswith("*."):
        name = name[2:]
    return name == domain or name.endswith("." + domain)


async def crtsh_subdomains(domain):
    """Query crt.sh for names in the submitted domain's own tree."""
    domain = normalise_host(domain)
    results = set()
    try:
        async with httpx.AsyncClient(timeout=_discovery_source_timeout()) as c:
            r = await c.get("https://crt.sh/?q=%25." + domain + "&output=json")
            if r.status_code == 200:
                try:
                    data = r.json()
                except Exception:
                    return results
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for line in str(name_value).split("\n"):
                        line = normalise_host(line)
                        if line and _in_domain(line, domain):
                            results.add(line)
    except Exception:
        pass
    return results


def dns_bruteforce_subdomains(domain, wordlist=None):
    """Simple DNS-based subdomain check with a small wordlist.

    Lookups run in a bounded thread pool so one slow label cannot serialise
    the whole wordlist.  Each worker uses its own resolver.
    """
    if wordlist is None:
        wordlist = list(DEFAULT_LABELS) + ["ns1", "ns2", "webmail"]
    found = set()

    def check(label):
        resolver = dns.resolver.Resolver()
        timeout = _discovery_dns_timeout()
        resolver.timeout = timeout
        resolver.lifetime = timeout
        candidate = label + "." + domain
        try:
            resolver.resolve(candidate, "A")
            return candidate
        except Exception:
            return None

    workers = max(1, min(_discovery_concurrency(), len(wordlist) or 1))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for result in pool.map(check, wordlist):
            if result:
                found.add(result)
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
        async with httpx.AsyncClient(timeout=_discovery_source_timeout()) as c:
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


async def _emit_progress(progress, percent, stage):
    """Report a real discovery stage without letting display failure stop it."""
    if progress is None:
        return
    try:
        value = progress(percent, stage)
        if asyncio.iscoroutine(value):
            await value
    except Exception:
        pass


async def _validate_candidates(candidates, probe, wildcard, cancel_check=None,
                               concurrency=None, domain=None):
    """Validate candidates in bounded batches and stop cleanly when asked.

    A cancellation leaves unfinished names as ``UNVERIFIED`` with an explicit
    reason; it never turns them into a failed DNS result or a live finding.
    """
    hosts = list(candidates)
    if not hosts:
        return [], False
    limit = _discovery_concurrency(concurrency)
    wildcard_state, wildcard_signature = await _wildcard_probe(
        domain or hosts[0], probe, wildcard,
    )
    extra = {}
    if wildcard_state != WILDCARD_UNKNOWN or wildcard_signature is not None:
        extra = {
            "wildcard_state": wildcard_state,
            "wildcard_signature": wildcard_signature,
        }
    results = []
    cancelled = False
    for index in range(0, len(hosts), limit):
        if cancel_check is not None and cancel_check():
            cancelled = True
            break
        batch = hosts[index:index + limit]
        results.extend(await asyncio.gather(*(
            validate_candidate(host, probe, wildcard=wildcard, **extra)
            for host in batch
        )))
    if len(results) < len(hosts):
        cancelled = True
        for host in hosts[len(results):]:
            candidates[host].update({
                "status": UNVERIFIED,
                "addresses": candidates[host].get("addresses") or [],
                "error": "not tested: discovery cancelled",
                "http": {"responded": False},
                "confirmed": False,
                "wildcard": False,
                "observed_at": _now(),
            })
    return results, cancelled


async def discover_subdomains(domain, related_domains=None, labels=None, probe=None,
                              include_related=True, page_hosts=None,
                              cancel_check=None, progress=None, concurrency=None):
    """Discover related hostnames for one submitted host.

    Sources are certificate transparency, DNS labels and hostnames referenced
    by the submitted page.  A source only proposes a candidate; every name is
    validated separately.  Each record keeps its sources, discovery level and
    first observation time, while the display deduplicates hostnames.

    Returns a dict that keeps the original keys (``crtsh``, ``dns_bruteforce``,
    ``all``) for existing callers, plus the validated candidate detail.
    """
    domain = normalise_host(domain)
    observed_at = _now()
    root = registrable_domain(domain)
    await _emit_progress(progress, 20, "collecting discovery candidates")
    # Sources are independent and network-bound: run them together and keep
    # blocking DNS lookups off the event loop.
    gathered = await asyncio.gather(
        crtsh_subdomains(domain),
        asyncio.to_thread(dns_bruteforce_subdomains, domain),
        asyncio.to_thread(wildcard_addresses, domain),
        return_exceptions=True,
    )
    source_names = ("certificate transparency", "dns brute force", "wildcard probe")
    source_errors = []
    cleaned_sources = []
    for name, value in zip(source_names, gathered):
        if isinstance(value, BaseException):
            if isinstance(value, asyncio.CancelledError):
                raise value
            source_errors.append({"source": name, "error": str(value)[:200]})
            logger.warning("discovery source %s failed: %s", name, value)
            cleaned_sources.append(None)
        else:
            cleaned_sources.append(value)
    raw_crt = set(cleaned_sources[0] or ())
    dnsbf = set(cleaned_sources[1] or ())
    wildcard = list(cleaned_sources[2] or [])
    page = {
        normalise_host(host) for host in (page_hosts or [])
        if normalise_host(host) and _in_domain(normalise_host(host), root)
    }
    rejected = []
    for name in sorted(raw_crt):
        if "*" in str(name):
            rejected.append({
                "host": normalise_host(str(name).replace("*", "wildcard")),
                "reason": "wildcard certificate entry",
            })
    all_subs = set(raw_crt) | set(dnsbf) | page
    # Remove wildcard and the submitted target itself.
    all_subs = {normalise_host(s) for s in all_subs if not normalise_host(s).startswith("*")}
    all_subs = {s for s in all_subs if s and s != domain}

    hints = list(related_domains or [])
    if include_related and not hints:
        hints = await related_domain_hints(domain, certificate_names=tuple(raw_crt))

    candidates = candidate_hostnames(domain, related_domains=hints, labels=labels)
    # A stale caller or source can still propose the target; it is not a finding.
    candidates.pop(domain, None)
    source_sets = (
        (SOURCE_CERTIFICATE, raw_crt),
        (SOURCE_DNS, dnsbf),
        (SOURCE_PAGE, page),
    )
    # Names already proven by a source are candidates too, so every host in
    # the result carries its status and provenance.
    for source, names in source_sets:
        for host in sorted(names):
            host = normalise_host(host)
            if not host or host == domain or host.startswith("*"):
                continue
            if not _in_domain(host, root):
                continue
            record = candidates.setdefault(host, {
                "host": host, "parent": domain, "kind": "discovered",
                "reason": "seen in %s" % source,
            })
            _merge_source(record, source, observed_at)
    priority = priority_candidates(domain)
    for item in priority:
        if item["special"] or item["host"] == domain:
            continue
        record = candidates.get(item["host"])
        if record is None:
            record = {
                "host": item["host"], "parent": domain,
                "kind": item["kind"], "reason": item["reason"],
                "order": item.get("order", 0),
                "source": item.get("source", SOURCE_PRIORITY),
                "sources": list(item.get("sources") or [SOURCE_PRIORITY]),
                "level": item.get("level", SOURCE_LEVELS[SOURCE_PRIORITY]),
            }
            candidates[item["host"]] = record
        _merge_source(record, SOURCE_PRIORITY, observed_at)
        # A name seen in a source is still a priority candidate.
        record["kind"] = item["kind"]
        record["reason"] = item["reason"]
        record["order"] = item.get("order", 0)
    # When the provider itself is the target, its service names are ordinary
    # subdomain candidates.  They are checked independently like every other
    # name and never assumed to be live.
    if root == ISP_LEDGER_DOMAIN:
        for seed in ISP_LEDGER_SEEDS:
            host = seed + "." + ISP_LEDGER_DOMAIN
            if host == domain or host in candidates:
                continue
            candidates[host] = {
                "host": host, "parent": domain, "kind": "isp_ledger_seed",
                "reason": "ISP Ledger service seed", "source": SOURCE_PATTERN,
                "sources": [SOURCE_PATTERN], "level": SOURCE_LEVELS[SOURCE_PATTERN],
                "order": len(candidates),
            }
    # The special ISP Ledger candidate is never an ordinary discovery result.
    # It is tracked in its own priority record so the .com rule is really
    # checked, counted and shown without mixing it into ordinary subdomains.
    special_evidence = []
    special_records = []
    for item in priority:
        if not item["special"]:
            continue
        record = candidates.pop(item["host"], None)
        if record is not None:
            special_evidence.append({"host": item["host"], "source": "discovery source"})
        special_records.append({
            "host": item["host"], "parent": domain,
            "kind": item.get("kind", "isp_ledger"),
            "reason": item.get("reason"),
            "order": item.get("order", 0),
            "source": item.get("source", SOURCE_PRIORITY),
            "sources": list(item.get("sources") or [SOURCE_PRIORITY]),
            "level": item.get("level", SOURCE_LEVELS[SOURCE_PRIORITY]),
            "special": True, "priority": False,
            "status": UNVERIFIED, "addresses": [], "error": None,
            "http": {"responded": False},
            "confirmed": False, "wildcard": False,
            "discovered_at": observed_at,
        })

    await _emit_progress(progress, 45, "checking DNS and HTTP(S)")
    results, cancelled = await _validate_candidates(
        candidates, probe, wildcard, cancel_check=cancel_check,
        concurrency=concurrency, domain=domain,
    )
    for item in results:
        candidate = candidates[item["host"]]
        candidate.update(item)
        if not candidate.get("sources"):
            _merge_source(candidate, SOURCE_PATTERN, observed_at)
    await _emit_progress(progress, 75, "classifying candidates")

    result = {
        "domain": domain,
        "registrable_domain": root,
        "observed_at": observed_at,
        "related_domains": hints,
        "crtsh": sorted(raw_crt),
        "dns_bruteforce": sorted(dnsbf),
        "page_references": sorted(page),
        "all": sorted(all_subs),
        "candidates": list(candidates.values()),
        "special_candidates": special_evidence,
        "special_candidate_records": special_records,
        "rejected": rejected,
        "source_errors": source_errors,
        "wildcard": bool(wildcard),
        "wildcard_addresses": wildcard,
        "cancelled": cancelled,
        "sources": {
            "certificate transparency": len(raw_crt),
            "dns": len(dnsbf),
            "page reference": len(page),
        },
    }
    return _summarise(result)


async def discover_working_subdomains(domain, labels=None, probe=None):
    """Validate a small, conventional label set for one submitted host.

    The host scanner uses this instead of the wider discovery command: it
    checks a bounded set of conventional names and returns every candidate
    with its real status.  Only names that answered on HTTP or HTTPS are
    ``LIVE``; a DNS answer alone stays ``UNVERIFIED``.
    """
    domain = normalise_host(domain)
    observed_at = _now()
    result = {
        "domain": domain,
        "registrable_domain": registrable_domain(domain),
        "observed_at": observed_at,
        "candidates": [],
        "special_candidates": [],
        "confirmed": [],
        "unverified": [],
        "unresolved": [],
        "unavailable": [],
        "rejected": [],
        "sources": {},
    }
    if not domain or "." not in domain:
        return result
    wildcard = await asyncio.to_thread(wildcard_addresses, domain)
    result["wildcard"] = bool(wildcard)
    result["wildcard_addresses"] = wildcard
    wildcard_state, wildcard_signature = await _wildcard_probe(domain, probe, wildcard)
    priority = priority_candidates(domain)
    result["special_candidates"] = [item["host"] for item in priority if item["special"]]
    candidates = {}
    for item in priority:
        if item["special"]:
            continue
        _add(candidates, item["host"], domain, item["kind"], item["reason"],
             item.get("order", 0), source=item.get("source", SOURCE_PRIORITY))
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
    for candidate in candidates.values():
        _merge_source(candidate, candidate.get("source") or SOURCE_PATTERN, observed_at)
    extra = {}
    if wildcard_state != WILDCARD_UNKNOWN or wildcard_signature is not None:
        extra = {
            "wildcard_state": wildcard_state,
            "wildcard_signature": wildcard_signature,
        }
    hosts = list(candidates)
    limit = _discovery_concurrency()
    results = []
    for index in range(0, len(hosts), limit):
        batch = hosts[index:index + limit]
        results.extend(await asyncio.gather(*(
            validate_candidate(host, probe, wildcard=wildcard, **extra)
            for host in batch
        )))
    for candidate in candidates.values():
        candidate.setdefault("status", UNVERIFIED)
    for item in results:
        candidates[item["host"]].update(item)
    result["candidates"] = sorted(candidates.values(), key=_candidate_sort_key)
    return _summarise(result)


def _summarise(result):
    """Recompute the status, priority and source lists after an update."""
    submitted = normalise_host(result.get("domain"))
    ordered = [
        candidate for candidate in (result.get("candidates") or [])
        if isinstance(candidate, dict)
        and normalise_host(candidate.get("host")) != submitted
    ]
    ordered = sorted(ordered, key=_candidate_sort_key)
    for candidate in ordered:
        _qualify(candidate)
    special_rows = [
        record for record in (result.get("special_candidate_records") or [])
        if isinstance(record, dict) and record.get("host")
    ]
    for record in special_rows:
        _qualify(record)
    result["special_candidate_records"] = special_rows
    result["candidates"] = ordered
    result["confirmed"] = [c["host"] for c in ordered if c["status"] == LIVE]
    result["priority"] = [c["host"] for c in ordered if c.get("priority")]
    result["unverified"] = [c["host"] for c in ordered if c["status"] == UNVERIFIED]
    result["unresolved"] = [c["host"] for c in ordered if c["status"] == UNRESOLVED]
    result["unavailable"] = [c["host"] for c in ordered if c["status"] == UNAVAILABLE]
    result.setdefault("rejected", [])
    result["counts"] = {
        "candidates": len(ordered),
        "priority": len(result["priority"]),
        "verified": len(result["confirmed"]),
        "unverified": len(result["unverified"]),
        # Only a real DNS negative answer is a rejection.  A resolver failure
        # or timeout is inconclusive, never proof that a name does not exist.
        "failed": len(result["unresolved"]),
        "inconclusive": len(result["unavailable"]),
        "rejected": len(result["rejected"]),
    }
    return result


async def probe_candidates(result, probe, limit=None, cancel_check=None):
    """Probe resolving candidates and promote the ones that answer to LIVE.

    By default every resolving candidate is tested; a caller can still pass a
    numeric limit.  A wildcard name is probed too, but is promoted only when
    its response differs from the wildcard default.  Special .com priority
    records are verified here as well.  A cancellation stops the batch and
    leaves the untested names unverified.
    """
    wildcard = result.get("wildcard_addresses") or []
    candidates = [
        candidate for candidate in (result.get("candidates") or [])
        if isinstance(candidate, dict)
    ]
    specials = [
        record for record in (result.get("special_candidate_records") or [])
        if isinstance(record, dict) and record.get("host")
    ]
    if not candidates and not specials:
        return _summarise(result)
    wildcard_state, wildcard_signature = await _wildcard_probe(
        result.get("domain"), probe, wildcard,
    )
    targets = []
    for candidate in candidates:
        if candidate.get("status") == UNVERIFIED and candidate.get("addresses"):
            targets.append((candidate, True))
    for record in specials:
        if record.get("status") != LIVE:
            targets.append((record, False))
    if limit is not None:
        try:
            targets = targets[:max(0, int(limit))]
        except (TypeError, ValueError):
            pass
    cancelled = False
    limit_workers = _discovery_concurrency()

    async def check(item):
        candidate, use_wildcard = item
        if cancel_check is not None and cancel_check():
            return None
        if not candidate.get("addresses"):
            addresses, error = await asyncio.to_thread(dns_lookup, candidate["host"])
            candidate["addresses"] = addresses
            if error:
                candidate["error"] = error
            if not addresses:
                candidate["status"] = classify_host(candidate["host"], addresses, error, False)
                return candidate
        try:
            evidence = await probe(candidate["host"])
        except Exception:
            evidence = None
        if isinstance(evidence, dict):
            candidate["http"] = evidence
            responded = bool(evidence.get("ok") or evidence.get("responded"))
            if evidence.get("status") is not None:
                responded = True
        else:
            responded = bool(evidence)
            candidate["http"] = {"responded": responded}
        if not responded:
            return candidate
        if use_wildcard and candidate.get("wildcard"):
            distinct = _wildcard_outcome(
                candidate["http"], wildcard_state, wildcard_signature,
            )
            candidate["wildcard_distinct"] = distinct
            if not distinct:
                return candidate
            candidate["error"] = None
        elif use_wildcard and candidate.get("wildcard"):
            return candidate
        candidate["status"] = LIVE
        candidate["confirmed"] = True
        if use_wildcard:
            candidate["error"] = None
        return candidate

    for index in range(0, len(targets), limit_workers):
        if cancel_check is not None and cancel_check():
            cancelled = True
            break
        batch = targets[index:index + limit_workers]
        outcomes = await asyncio.gather(*(check(item) for item in batch))
        if any(outcome is None for outcome in outcomes):
            cancelled = True
            break
    if cancelled:
        result["cancelled"] = True
    return _summarise(result)
