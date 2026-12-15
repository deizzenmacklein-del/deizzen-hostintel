"""Optional external provider intelligence.

Each adapter returns a dict with:
  - provider: name
  - available: bool (key present)
  - status: COMPLETED / UNAVAILABLE / PROVIDER ERROR
  - data: provider data or None
  - error: error string if any
"""
import httpx
from config.settings import Config
try:
    from intelligence.source_health.health import record_source
except Exception:
    def record_source(*a, **k):
        pass


def _key_status():
    return {
        "ipinfo": bool(Config.IPINFO_TOKEN),
        "abuseipdb": bool(Config.ABUSEIPDB_KEY),
        "shodan": bool(Config.SHODAN_KEY),
        "virustotal": bool(Config.VIRUSTOTAL_KEY),
        "securitytrails": bool(Config.SECURITYTRAILS_KEY),
    }


async def ipinfo_lookup(ip):
    res = {"provider": "ipinfo", "available": bool(Config.IPINFO_TOKEN), "status": "UNAVAILABLE", "data": None, "error": None}
    if not Config.IPINFO_TOKEN:
        res["error"] = "API key missing (IPINFO_TOKEN)"
        return res
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"https://ipinfo.io/{ip}?token={Config.IPINFO_TOKEN}")
            if r.status_code == 200:
                res["status"] = "COMPLETED"
                res["data"] = r.json()
            else:
                res["status"] = "PROVIDER ERROR"
                res["error"] = f"HTTP {r.status_code}"
    except Exception as e:
        res["status"] = "PROVIDER ERROR"
        res["error"] = str(e)
    return res


async def abuseipdb_lookup(ip):
    res = {"provider": "abuseipdb", "available": bool(Config.ABUSEIPDB_KEY), "status": "UNAVAILABLE", "data": None, "error": None}
    if not Config.ABUSEIPDB_KEY:
        res["error"] = "API key missing (ABUSEIPDB_KEY)"
        return res
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get("https://api.abuseipdb.com/api/v2/check", params={"ipAddress": ip, "maxAgeInDays": 90},
                            headers={"Key": Config.ABUSEIPDB_KEY, "Accept": "application/json"})
            if r.status_code == 200:
                res["status"] = "COMPLETED"
                res["data"] = r.json()
            else:
                res["status"] = "PROVIDER ERROR"
                res["error"] = f"HTTP {r.status_code}"
    except Exception as e:
        res["status"] = "PROVIDER ERROR"
        res["error"] = str(e)
    return res


async def shodan_lookup(ip):
    res = {"provider": "shodan", "available": bool(Config.SHODAN_KEY), "status": "UNAVAILABLE", "data": None, "error": None}
    if not Config.SHODAN_KEY:
        res["error"] = "API key missing (SHODAN_KEY)"
        return res
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"https://api.shodan.io/shodan/host/{ip}", params={"key": Config.SHODAN_KEY})
            if r.status_code == 200:
                res["status"] = "COMPLETED"
                res["data"] = r.json()
            else:
                res["status"] = "PROVIDER ERROR"
                res["error"] = f"HTTP {r.status_code}"
    except Exception as e:
        res["status"] = "PROVIDER ERROR"
        res["error"] = str(e)
    return res


async def virustotal_lookup(domain_or_ip):
    res = {"provider": "virustotal", "available": bool(Config.VIRUSTOTAL_KEY), "status": "UNAVAILABLE", "data": None, "error": None}
    if not Config.VIRUSTOTAL_KEY:
        res["error"] = "API key missing (VIRUSTOTAL_KEY)"
        return res
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"https://www.virustotal.com/api/v3/domains/{domain_or_ip}",
                            headers={"x-apikey": Config.VIRUSTOTAL_KEY})
            if r.status_code == 200:
                res["status"] = "COMPLETED"
                res["data"] = r.json()
            else:
                res["status"] = "PROVIDER ERROR"
                res["error"] = f"HTTP {r.status_code}"
    except Exception as e:
        res["status"] = "PROVIDER ERROR"
        res["error"] = str(e)
    return res


async def securitytrails_lookup(domain):
    res = {"provider": "securitytrails", "available": bool(Config.SECURITYTRAILS_KEY), "status": "UNAVAILABLE", "data": None, "error": None}
    if not Config.SECURITYTRAILS_KEY:
        res["error"] = "API key missing (SECURITYTRAILS_KEY)"
        return res
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
                            headers={"APIKEY": Config.SECURITYTRAILS_KEY})
            if r.status_code == 200:
                res["status"] = "COMPLETED"
                res["data"] = r.json()
            else:
                res["status"] = "PROVIDER ERROR"
                res["error"] = f"HTTP {r.status_code}"
    except Exception as e:
        res["status"] = "PROVIDER ERROR"
        res["error"] = str(e)
    return res


async def provider_intel_bundle(target_host, ip):
    """Run all available providers (best-effort).

    Each result gets its own observation time.  A provider answer that
    contradicts the direct address observation is marked as a conflict; the
    direct observation stays primary.
    """
    from datetime import datetime, timezone
    bundle = {}
    bundle["ipinfo"] = await ipinfo_lookup(ip) if ip else {"provider": "ipinfo", "status": "NOT APPLICABLE"}
    bundle["abuseipdb"] = await abuseipdb_lookup(ip) if ip else {"provider": "abuseipdb", "status": "NOT APPLICABLE"}
    bundle["shodan"] = await shodan_lookup(ip) if ip else {"provider": "shodan", "status": "NOT APPLICABLE"}
    bundle["virustotal"] = await virustotal_lookup(target_host)
    bundle["securitytrails"] = await securitytrails_lookup(target_host)
    for name, res in bundle.items():
        if not isinstance(res, dict):
            continue
        res.setdefault("observed_at", datetime.now(timezone.utc).isoformat())
        res.setdefault("stale", False)
        data = res.get("data") or {}
        reported_ip = None
        if isinstance(data, dict):
            reported_ip = data.get("ip") or (data.get("data") or {}).get("ipAddress")
        res["conflict"] = bool(ip and reported_ip and reported_ip != ip)
        if res["conflict"]:
            res["conflict_detail"] = f"provider reported {reported_ip}, direct observation {ip}"
        try:
            record_source(name, (res or {}).get("status", "UNKNOWN"), (res or {}).get("error"))
        except Exception:
            pass
    return bundle


def key_status():
    return _key_status()