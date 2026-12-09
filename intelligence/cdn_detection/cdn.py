"""CDN / proxy detection helpers."""
CDN_INDICATORS = {
    "cloudflare": ["cf-ray", "cf-cache-status", "cloudflare"],
    "akamai": ["akamai", "x-akamai"],
    "fastly": ["fastly", "x-served-by"],
    "aws cloudfront": ["cloudfront", "x-amz-cf"],
    "azure cdn": ["azure", "x-azure"],
    "google": ["gws", "google"],
}


def detect_cdn(headers, server_header=None, ip_info=None):
    result = {"classification": "UNKNOWN", "provider": None, "evidence": []}
    h = {k.lower(): v for k, v in (headers or {}).items()}
    text = " ".join(f"{k}:{v}" for k, v in h.items()).lower()
    if server_header:
        text += " " + str(server_header).lower()
    for name, keys in CDN_INDICATORS.items():
        for k in keys:
            if k in text:
                result["classification"] = "POSSIBLE"
                result["provider"] = name
                result["evidence"].append(k)
                break
        if result["provider"]:
            break
    # upgrade to CONFIRMED if strong header
    if "cf-ray" in h:
        result["classification"] = "CONFIRMED"
        result["provider"] = "cloudflare"
    if "x-amz-cf-id" in h:
        result["classification"] = "CONFIRMED"
        result["provider"] = "aws cloudfront"
    if not result["provider"]:
        result["classification"] = "NOT DETECTED"
    return result


def detect_server_tech(headers, body_snippet=None):
    h = {k.lower(): v for k, v in (headers or {}).items()}
    server = h.get("server", "")
    tech = []
    s = server.lower()
    if "nginx" in s:
        tech.append("Nginx")
    if "apache" in s:
        tech.append("Apache")
    if "iis" in s or "microsoft" in s:
        tech.append("Microsoft IIS")
    if "kestrel" in s:
        tech.append("Kestrel")
    if "cloudflare" in s:
        tech.append("Cloudflare")
    # X-Powered-By
    powered = h.get("x-powered-by", "")
    if powered:
        tech.append(powered)
    classification = "CONFIRMED" if tech else "UNKNOWN"
    return {"technologies": tech, "server_header": server, "classification": classification}
