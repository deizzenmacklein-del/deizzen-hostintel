"""Host classification helpers."""


THIRD_PARTY_KEYWORDS = ["google", "facebook", "twitter", "cloudflare", "amazonaws", "akamai", "fastly", "azure", "vercel", "netlify"]
INFRA_KEYWORDS = ["cdn", "edge", "origin", "lb", "gateway", "proxy", "node"]


def classify_host(host, target_domain):
    host = host.lower()
    target = target_domain.lower().lstrip("www.")
    if host == target or host.endswith("." + target):
        return "OWN SUBDOMAIN"
    for tp in THIRD_PARTY_KEYWORDS:
        if tp in host:
            return "THIRD-PARTY SERVICE"
    # related infrastructure: shares a parent-ish token but not owned
    for kw in INFRA_KEYWORDS:
        if kw in host:
            return "RELATED INFRASTRUCTURE"
    return "EXTERNAL HOST"


def classify_host_extended(host, target_domain, resolved_ip=None, source=None, verified=False):
    base = classify_host(host, target_domain)
    if not verified and base == "EXTERNAL HOST":
        return "UNVERIFIED"
    return base
