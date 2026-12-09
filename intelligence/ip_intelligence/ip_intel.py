"""IP intelligence using free public sources (ip-api.com, RDAP).

Provides IP geolocation, network ownership, ASN, RDAP prefix/abuse
contact, reverse DNS and public/private classification.
"""
import httpx
import socket
import ipaddress
from config.settings import Config


def classify_ip(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return {"valid": False, "version": None, "public": None}
    version = addr.version
    # private check (RFC1918, loopback, link-local, etc.)
    private = addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved or addr.is_multicast
    # cloud metadata
    if str(addr) == "169.254.169.254":
        private = True
    return {"valid": True, "version": version, "public": not private, "private": private}


async def ip_lookup_basic(ip):
    """IP info via ip-api.com (free, no key)."""
    result = {
        "ip": ip, "country": None, "region": None, "city": None,
        "isp": None, "org": None, "asn": None, "hosting": None,
        "reverse_dns": None, "lat": None, "lon": None, "timezone": None,
        "mobile": None, "proxy": None, "classification": classify_ip(ip),
    }
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"http://ip-api.com/json/{ip}?fields=status,country,regionName,city,isp,org,as,hosting,reverse,query,lat,lon,timezone,mobile,proxy")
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
                    result["lat"] = d.get("lat")
                    result["lon"] = d.get("lon")
                    result["timezone"] = d.get("timezone")
                    result["mobile"] = d.get("mobile")
                    result["proxy"] = d.get("proxy")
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
    """RDAP lookup for network ownership, prefix and abuse contact."""
    result = {}
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"https://rdap.org/ip/{ip}")
            if r.status_code == 200:
                d = r.json()
                result["name"] = d.get("name")
                result["handle"] = d.get("handle")
                result["type"] = d.get("type")
                result["startAddress"] = d.get("startAddress")
                result["endAddress"] = d.get("endAddress")
                result["parentHandle"] = d.get("parentHandle")
                result["cidr"] = None
                # cidr0 / cidr
                cidrs = d.get("cidr0_cidrs") or d.get("cidrs") or []
                if cidrs:
                    try:
                        result["cidr"] = cidrs[0].get("v4prefix") or cidrs[0].get("v6prefix")
                    except Exception:
                        pass
                entities = d.get("entities", [])
                for e in entities:
                    roles = e.get("roles", []) or []
                    vcard = e.get("vcardArray", [])
                    name_val = None
                    if vcard and len(vcard) > 1:
                        for item in vcard[1]:
                            if item and item[0] == "fn":
                                name_val = item[3]
                    if name_val:
                        if "registrant" in roles or "administrative" in roles:
                            result.setdefault("org_name", name_val)
                        if "abuse" in roles or "technical" in roles:
                            result.setdefault("abuse_contact", name_val)
                    # remarks / abuse email
                # abuse contact from remarks
                for rm in d.get("remarks", []) or []:
                    title = (rm.get("title") or "").lower()
                    desc = rm.get("description") or []
                    if "abuse" in title:
                        result.setdefault("abuse_info", desc)
    except Exception as e:
        result["error"] = str(e)
    return result