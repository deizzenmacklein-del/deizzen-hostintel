"""Subdomain discovery via crt.sh and DNS."""
import httpx
import dns.resolver
from config.settings import Config


async def crtsh_subdomains(domain):
    """Query crt.sh for subdomains."""
    results = set()
    try:
        async with httpx.AsyncClient(timeout=Config.RESP_TIMEOUT) as c:
            r = await c.get(f"https://crt.sh/?q=%25.{domain}&output=json")
            if r.status_code == 200:
                try:
                    data = r.json()
                except Exception:
                    return results
                for entry in data:
                    name_value = entry.get("name_value", "")
                    for line in name_value.split("\n"):
                        line = line.strip().lower()
                        if line and "*" not in line:
                            if line.endswith(domain.lower()):
                                results.add(line)
    except Exception:
        pass
    return results


def dns_bruteforce_subdomains(domain, wordlist=None):
    """Simple DNS-based subdomain check with a small wordlist."""
    if wordlist is None:
        wordlist = ["www", "mail", "ftp", "api", "dev", "staging", "test", "admin", "blog", "shop", "app", "cdn", "static", "portal"]
    found = set()
    resolver = dns.resolver.Resolver()
    resolver.timeout = Config.CONN_TIMEOUT
    for w in wordlist:
        candidate = f"{w}.{domain}"
        try:
            resolver.resolve(candidate, "A")
            found.add(candidate)
        except Exception:
            pass
    return found


async def discover_subdomains(domain):
    import asyncio
    crt = await crtsh_subdomains(domain)
    # The resolver loop is blocking; keep it off the event loop.
    dnsbf = await asyncio.to_thread(dns_bruteforce_subdomains, domain)
    all_subs = crt | dnsbf
    # remove wildcard and domain itself
    all_subs = {s for s in all_subs if s != domain and not s.startswith("*")}
    return {"crtsh": sorted(crt), "dns_bruteforce": sorted(dnsbf), "all": sorted(all_subs)}
