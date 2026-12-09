"""CDN / proxy detection helpers."""
CDN_INDICATORS = {
    "cloudflare": ["cf-ray", "cf-cache-status", "cloudflare", "cf-request-id"],
    "akamai": ["akamai", "x-akamai", "akamai-grn"],
    "fastly": ["fastly", "x-served-by", "fastly-ff"],
    "aws cloudfront": ["cloudfront", "x-amz-cf", "x-amz-cf-id", "x-amz-cf-pop"],
    "azure cdn": ["azure", "x-azure", "x-azure-ref"],
    "google": ["gws", "google", "x-goog"],
    "vercel": ["vercel", "x-vercel"],
    "netlify": ["netlify", "x-nf-"],
    "sucuri": ["sucuri", "x-sucuri"],
    "incapsula": ["incapsula", "x-iinfo", "incap_ses"],
}

SERVER_TECH_PATTERNS = [
    ("Nginx", ["nginx"]),
    ("Apache", ["apache"]),
    ("Microsoft IIS", ["iis", "microsoft-iis"]),
    ("LiteSpeed", ["litespeed"]),
    ("Caddy", ["caddy"]),
    ("Kestrel", ["kestrel"]),
    ("Cloudflare", ["cloudflare"]),
    ("OpenResty", ["openresty"]),
    ("Tomcat", ["tomcat", "coyote"]),
    ("Jetty", ["jetty"]),
    ("Gunicorn", ["gunicorn"]),
    ("Uvicorn", ["uvicorn"]),
    ("Node.js", ["node"]),
]


def detect_cdn(headers, server_header=None, ip_info=None):
    result = {"classification": "NOT DETECTED", "provider": None, "evidence": [],
              "origin_uncertainty": "unknown"}
    h = {k.lower(): v for k, v in (headers or {}).items()}
    text = " ".join(f"{k}:{v}" for k, v in h.items()).lower()
    if server_header:
        text += " " + str(server_header).lower()
    for name, keys in CDN_INDICATORS.items():
        for k in keys:
            if k in text:
                if result["provider"] is None:
                    result["classification"] = "POSSIBLE"
                    result["provider"] = name
                result["evidence"].append(k)
        if result["provider"] and result["classification"] == "POSSIBLE":
            pass
    # strong confirmations
    strong = {
        "cf-ray": ("cloudflare", "CONFIRMED"),
        "x-amz-cf-id": ("aws cloudfront", "CONFIRMED"),
        "x-azure-ref": ("azure cdn", "CONFIRMED"),
    }
    for hdr, (prov, cls) in strong.items():
        if hdr in h:
            result["classification"] = cls
            result["provider"] = prov
            if hdr not in result["evidence"]:
                result["evidence"].append(hdr)
    if result["provider"]:
        result["origin_uncertainty"] = "edge_ip_may_not_be_origin"
    else:
        result["classification"] = "NOT DETECTED"
        result["origin_uncertainty"] = "no_cdn_detected"
    # ip-based hints
    if ip_info and isinstance(ip_info, dict):
        isp = (ip_info.get("isp") or "").lower()
        org = (ip_info.get("org") or "").lower()
        for key in ("cloudflare", "akamai", "fastly", "amazon", "google", "microsoft"):
            if key in isp or key in org:
                if not result["provider"]:
                    result["provider"] = key
                    result["classification"] = "POSSIBLE"
                    result["evidence"].append(f"ip:{key}")
    return result


def detect_server_tech(headers, body_snippet=None):
    h = {k.lower(): v for k, v in (headers or {}).items()}
    server = h.get("server", "")
    tech = []
    evidence = []
    s = server.lower()
    for name, keys in SERVER_TECH_PATTERNS:
        for k in keys:
            if k in s:
                tech.append(name)
                evidence.append(f"server:{k}")
                break
    powered = h.get("x-powered-by", "")
    if powered:
        tech.append(powered)
        evidence.append(f"x-powered-by:{powered}")
    # framework hints from headers
    if h.get("x-aspnet-version"):
        tech.append(f"ASP.NET {h.get('x-aspnet-version')}")
        evidence.append("x-aspnet-version")
    if h.get("x-drupal-cache") or "drupal" in (h.get("x-generator") or "").lower():
        tech.append("Drupal")
        evidence.append("drupal")
    if "wordpress" in (h.get("link") or "").lower() or "wp-" in (body_snippet or "").lower():
        tech.append("WordPress (hint)")
        evidence.append("wordpress-hint")
    # body-based (limited)
    body = (body_snippet or "").lower()
    if "react" in body:
        evidence.append("react-hint")
    classification = "CONFIRMED" if tech else "UNKNOWN"
    confidence = "HIGH" if tech else "LOW"
    return {"technologies": tech, "server_header": server, "classification": classification,
            "confidence": confidence, "evidence": evidence}