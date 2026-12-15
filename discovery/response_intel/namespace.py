"""Namespace classification for public, private and local-only hostnames.

A public resolver returning NXDOMAIN is not proof that a name used by a
hotspot, a private gateway or a custom network namespace does not exist.  The
classifications here keep those observations separate so a ``.spot`` or
``.wifi`` name is never reported as a rejected public host merely because the
production VPS cannot resolve it.
"""
import ipaddress

PUBLIC = "PUBLICLY RESOLVABLE"
LOCAL = "LOCAL / NON-PUBLIC"
PRIVATE = "PRIVATE NETWORK HOST"
INTERCEPTED = "INTERCEPTED BY CAPTIVE PORTAL"
DNS_INCONCLUSIVE = "DNS INCONCLUSIVE"
PUBLIC_NXDOMAIN = "PUBLIC DNS · NXDOMAIN"
NOT_RESOLVED = "NOT RESOLVED"

# Suffixes used by hotspot portals, home routers and private deployments.  They
# are not public DNS namespaces; a public VPS cannot prove they do not exist.
CUSTOM_SUFFIXES = (
    ".spot", ".wifi", ".local", ".lan", ".internal", ".home", ".corp",
    ".localdomain", ".localhost",
)

PORTAL_WORDS = (
    "login", "signin", "sign-in", "captive", "portal", "hotspot", "wifi",
    "wi-fi", "connect", "authenticate", "gateway",
)


def normalise(host):
    text = str(host or "").strip().lower()
    if "://" in text:
        from urllib.parse import urlsplit
        try:
            text = urlsplit(text).hostname or ""
        except Exception:
            text = ""
    text = text.split("/")[0].split(":")[0].strip("[]")
    return text.rstrip(".")


def is_custom_namespace(host):
    """True for a name that belongs to a local, private or reserved namespace."""
    host = normalise(host)
    if not host or "." not in host:
        return False
    return any(host.endswith(suffix) for suffix in CUSTOM_SUFFIXES)


PRIVATE_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def is_private_address(address):
    """True only for RFC 1918, loopback and link-local ranges.

    Documentation ranges such as 203.0.113.0/24 are deliberately not treated
    as private: they are used by controlled fixtures and are not routable.
    """
    try:
        value = ipaddress.ip_address(str(address).strip("[]"))
    except ValueError:
        return False
    return any(value in network for network in PRIVATE_NETWORKS)


def addresses_are_private(addresses):
    values = [str(item) for item in (addresses or []) if str(item).strip()]
    return bool(values) and all(is_private_address(item) for item in values)


def portal_like_url(url):
    """True when a URL path or host reads like a login or portal endpoint."""
    text = str(url or "").lower()
    return any(word in text for word in PORTAL_WORDS)


def namespace_for(host, addresses=None, error=None):
    """Classify the namespace from actual observations, never from a suffix alone."""
    host = normalise(host)
    addresses = [str(item) for item in (addresses or []) if str(item).strip()]
    error = str(error or "").lower()
    if is_custom_namespace(host):
        return LOCAL
    if addresses and addresses_are_private(addresses):
        return PRIVATE
    if error in ("timeout", "lifetime", "servfail", "no nameservers", "no_resolver"):
        return DNS_INCONCLUSIVE
    if error == "nxdomain":
        return PUBLIC_NXDOMAIN
    if addresses:
        return PUBLIC
    return NOT_RESOLVED


def namespace_note(host, namespace, error=None):
    """A short, honest explanation for the classification."""
    host = normalise(host)
    if namespace == LOCAL:
        return (
            "Custom or local namespace; public DNS cannot confirm it. "
            "It is not verified from the production VPS."
        )
    if namespace == PRIVATE:
        return (
            "The observed address is private. It is reachable only from an "
            "authorized local network vantage, not from the production VPS."
        )
    if namespace == DNS_INCONCLUSIVE:
        return "The DNS check did not complete; this is not proof that the name does not exist."
    if namespace == PUBLIC_NXDOMAIN:
        return "A public resolver returned NXDOMAIN for this name."
    if namespace == NOT_RESOLVED:
        return "No address was observed and no DNS error was recorded."
    return "The name resolved through public DNS."


def apply_namespace(candidate):
    """Attach namespace facts and stop a local NXDOMAIN looking rejected.

    A custom-namespace NXDOMAIN is downgraded to ``UNVERIFIED`` with an
    explicit reason.  That keeps it in the inconclusive category and out of the
    registry while preserving the observation for an authorized local check.
    """
    if not isinstance(candidate, dict):
        return candidate
    host = normalise(candidate.get("host"))
    addresses = candidate.get("addresses") or []
    error = candidate.get("error")
    namespace = namespace_for(host, addresses, error)
    candidate["namespace"] = namespace
    candidate["namespace_note"] = namespace_note(host, namespace, error)
    candidate["local_namespace"] = namespace in (LOCAL, PRIVATE)
    if namespace == LOCAL and str(candidate.get("status") or "").upper() == "UNRESOLVED":
        candidate["status"] = "UNVERIFIED"
        candidate["confirmed"] = False
        candidate["error"] = (
            "custom namespace: public DNS NXDOMAIN is not proof of nonexistence"
        )
    if namespace in (LOCAL, PRIVATE) and str(candidate.get("status") or "").upper() == "LIVE":
        # A local or private address is a real observation, but the production
        # VPS cannot reach it.  Do not promote it to a verified public host.
        candidate["status"] = "UNVERIFIED"
        candidate["confirmed"] = False
        candidate["error"] = (
            "private network address; not verified from the VPS"
            if namespace == PRIVATE else
            "local namespace; not verified from the VPS"
        )
    return candidate
