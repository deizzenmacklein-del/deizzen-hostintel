"""Host classification helpers."""


def classify_host(host, target_domain):
    host = host.lower()
    target = target_domain.lower().lstrip("www.")
    if host == target or host.endswith("." + target):
        return "OWN SUBDOMAIN"
    # known third-party services
    third_party = ["google", "facebook", "twitter", "cloudflare", "amazonaws", "akamai", "fastly"]
    for tp in third_party:
        if tp in host:
            return "THIRD-PARTY SERVICE"
    return "EXTERNAL HOST"
