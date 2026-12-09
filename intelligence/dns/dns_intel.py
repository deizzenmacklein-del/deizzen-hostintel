"""DNS intelligence utilities.

Provides comprehensive DNS record collection for a hostname, including
A, AAAA, CNAME, MX, NS, TXT, SOA, CAA and PTR (reverse) lookups, TTL
values, resolution metadata and resolver comparison where available.
"""
import dns.resolver
import dns.exception
import socket
from config.settings import Config


def _resolver(servers=None):
    r = dns.resolver.Resolver()
    r.timeout = Config.CONN_TIMEOUT
    r.lifetime = Config.RESP_TIMEOUT
    if servers:
        r.nameservers = servers
    return r


def resolve_records(hostname, rtype, servers=None):
    """Resolve one record type. Returns (values, error). Backward compatible."""
    vals, ttl, err = resolve_records_ex(hostname, rtype, servers=servers)
    return vals, err


def resolve_records_ex(hostname, rtype, servers=None):
    """Extended resolve. Returns (values, ttl, error)."""
    try:
        r = _resolver(servers)
    except TypeError:
        r = _resolver()
        if servers:
            try:
                r.nameservers = servers
            except Exception:
                pass
    try:
        answers = r.resolve(hostname, rtype)
        vals = [str(a) for a in answers]
        ttl = None
        try:
            ttl = answers.rrset.ttl if answers.rrset is not None else None
        except Exception:
            ttl = None
        return vals, ttl, None
    except dns.resolver.NXDOMAIN:
        return [], None, "NXDOMAIN"
    except dns.resolver.NoAnswer:
        return [], None, "NO_ANSWER"
    except dns.exception.Timeout:
        return [], None, "TIMEOUT"
    except Exception as e:
        return [], None, str(e)


def resolve_ptr(ip):
    """Reverse DNS (PTR) for an IP. Returns (values, error)."""
    try:
        name = socket.gethostbyaddr(ip)[0]
        return [name], None
    except Exception as e:
        try:
            rev = dns.reversename.from_address(ip)
            vals, err = resolve_records(str(rev), "PTR")
            return vals, err
        except Exception:
            return [], str(e)


def dns_full(hostname):
    """Comprehensive DNS intelligence for a hostname."""
    result = {}
    record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
    for rtype in record_types:
        vals, ttl, err = resolve_records_ex(hostname, rtype)
        result[rtype] = {"values": vals, "ttl": ttl, "error": err}

    # Null MX detection: MX "0 ." means no mail service.
    mx_vals = result["MX"]["values"] or []
    result["null_mx"] = any(str(v).strip().startswith("0 ") and str(v).strip().endswith(".") for v in mx_vals) or any(str(v).strip() == "0 ." for v in mx_vals)
    result["mx_is_null"] = result["null_mx"]

    # PTR for resolved IPs
    ptrs = []
    for ip in (result["A"]["values"] or []) + (result["AAAA"]["values"] or []):
        pvals, perr = resolve_ptr(ip)
        ptrs.append({"ip": ip, "values": pvals, "error": perr})
    result["PTR"] = {"values": ptrs, "error": None if ptrs else "NO_IPS"}

    a = result["A"]["values"]
    aaaa = result["AAAA"]["values"]
    result["resolved"] = bool(a or aaaa)
    result["ipv4"] = a
    result["ipv6"] = aaaa
    result["timestamp"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()

    # Resolver comparison: default vs google (best-effort)
    try:
        vals_default, _, _ = resolve_records_ex(hostname, "A")
        vals_google, _, _ = resolve_records_ex(hostname, "A", servers=["8.8.8.8"])
        result["resolver_comparison"] = {
            "default": vals_default,
            "google": vals_google,
            "consistent": sorted(vals_default or []) == sorted(vals_google or []),
        }
    except Exception as e:
        result["resolver_comparison"] = {"error": str(e)}

    return result


def resolve_ip(hostname):
    try:
        return socket.gethostbyname(hostname)
    except Exception:
        return None


def is_null_mx(mx_values):
    """Return True if MX list contains a null MX (RFC 7505)."""
    if not mx_values:
        return False
    for v in mx_values:
        s = str(v).strip().lower()
        # forms: "0 ." or preference 0 with exchange "."
        if s == "0 ." or s == "0 ." or s.startswith("0 ") and s.endswith(".") and " " in s:
            parts = s.split()
            if len(parts) >= 2 and parts[0] == "0" and parts[1] in (".", "."):
                return True
    return False


def classify_mx(mx_values):
    """Classify MX list: null, present, or none."""
    if not mx_values:
        return "NONE"
    if is_null_mx(mx_values):
        return "NULL_MX"
    return "PRESENT"