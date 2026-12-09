"""IP intelligence using free public sources (ip-api.com, RDAP)."""
import httpx
import socket
from config.settings import Config


async def ip_lookup_basic(ip):
    """Basic IP info via ip-api.com (free, no key)."""
    result = {"ip": ip, "country": None, "isp": None, "org": None, "asn": None,
              "hosting": None, "reverse_dns": None, "city": None, "region": None}
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,hosting,reverse,query")
            if r.status_code == 200:
                d = r.json()
                if d.get("status") == "success":
                    result["country"] = d.get("country")
                    result["region"] = d.get("regionName")
                    result["city"] = d.get("city")
                    result["isp"] = d.get("isp")
                    result["org"] = d.get("org")
                    result["asn"] = d.get("as")
                    result["hosting"] = d.get("hosting")
                    result["reverse_dns"] = d.get("reverse")
    except Exception as e:
        result["error"] = str(e)
    # reverse dns via socket if missing
    if not result["reverse_dns"]:
        try:
            result["reverse_dns"] = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass
    return result


async def rdap_lookup(ip):
    """RDAP lookup for network ownership."""
    result = {}
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"https://rdap.org/ip/{ip}")
            if r.status_code == 200:
                d = r.json()
                result["name"] = d.get("name")
                result["handle"] = d.get("handle")
                result["type"] = d.get("type")
                entities = d.get("entities", [])
                for e in entities:
                    roles = e.get("roles", [])
                    vcard = e.get("vcardArray", [])
                    if vcard and len(vcard) > 1:
                        for item in vcard[1]:
                            if item and item[0] == "fn":
                                result.setdefault("org_name", item[3])
                result["startAddress"] = d.get("startAddress")
                result["endAddress"] = d.get("endAddress")
                result["parentHandle"] = d.get("parentHandle")
    except Exception as e:
        result["error"] = str(e)
    return result
