"""DNS intelligence utilities.

Provides comprehensive DNS record collection for a hostname, including
A, AAAA, CNAME, MX, NS, TXT, SOA, CAA and PTR (reverse) lookups, TTL
values, resolution metadata and resolver comparison where available.
"""
import dns.resolver
import dns.exception
import socket
from config.settings import Config


def _resolver(servers=None, timeout=None):
    r = dns.resolver.Resolver()
    if timeout is not None:
        r.timeout = timeout
        r.lifetime = max(timeout + 1, timeout)
    else:
        r.timeout = Config.CONN_TIMEOUT
        r.lifetime = Config.RESP_TIMEOUT
    if servers:
        r.nameservers = servers
    return r


def resolve_records(hostname, rtype, servers=None):
    """Resolve one record type. Returns (values, error). Backward compatible."""
    vals, ttl, err = resolve_records_ex(hostname, rtype, servers=servers)
    return vals, err


def resolve_records_ex(hostname, rtype, servers=None, timeout=None):
    """Extended resolve. Returns (values, ttl, error)."""
    try:
        r = _resolver(servers, timeout=timeout)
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
    except dns.resolver.NoNameservers:
        return [], None, "SERVFAIL"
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


def dns_full(hostname, cancel_check=None):
    """Comprehensive DNS intelligence for a hostname.

    Every record carries its real query time and TTL.  TTL values are reported
    as the resolver returned them; they are not a promise about cache age.
    """
    result = {}
    record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
    for rtype in record_types:
        queried_at = __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat()
        vals, ttl, err = resolve_records_ex(hostname, rtype)
        result[rtype] = {
            "values": vals,
            "ttl": ttl,
            "ttl_source": "resolver answer" if ttl is not None else None,
            "error": err,
            "queried_at": queried_at,
        }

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
    result["observed_at"] = result["timestamp"]

    # Resolver comparison: default, Google and Cloudflare (best-effort).
    # A resolver error is INCONCLUSIVE, never a disagreement.
    try:
        checks = []
        for label, servers in (
            ("default", None),
            ("google", ["8.8.8.8"]),
            ("cloudflare", ["1.1.1.1"]),
        ):
            vals, _, err = resolve_records_ex(hostname, "A", servers=servers, timeout=2)
            checks.append({
                "resolver": label,
                "values": sorted(vals or []),
                "error": err,
                "observed_at": __import__("datetime").datetime.now(
                    __import__("datetime").timezone.utc
                ).isoformat(),
            })
        successful = [c for c in checks if c["error"] is None]
        if len(successful) >= 2:
            first = successful[0]["values"]
            consistent = all(c["values"] == first for c in successful[1:])
            comparison_status = "CONSISTENT" if consistent else "DISAGREEMENT"
        else:
            consistent = None
            comparison_status = "INCONCLUSIVE"
        result["resolver_comparison"] = {
            "default": next(c["values"] for c in checks if c["resolver"] == "default"),
            "google": next(c["values"] for c in checks if c["resolver"] == "google"),
            "cloudflare": next(c["values"] for c in checks if c["resolver"] == "cloudflare"),
            "consistent": consistent,
            "status": comparison_status,
            "results": checks,
            "note": (
                "Resolver disagreement can be propagation or a split-horizon answer. "
                "It is not proof that the host is offline."
            ),
        }
    except Exception as e:
        result["resolver_comparison"] = {
            "consistent": None,
            "status": "INCONCLUSIVE",
            "error": str(e),
        }

    # DNSSEC: collected and classified separately.  Record counts never prove
    # validation, so this section keeps its own status and evidence.
    try:
        from intelligence.dns.dnssec import inspect_dnssec
        try:
            result["dnssec"] = inspect_dnssec(hostname, cancel_check=cancel_check)
        except TypeError:
            # Compatibility with older call shapes in tests and integrations.
            result["dnssec"] = inspect_dnssec(hostname)
    except Exception as e:
        result["dnssec"] = {
            "hostname": hostname,
            "status": "DNSSEC INDETERMINATE",
            "reason": f"DNSSEC check failed: {type(e).__name__}: {e}",
            "validation_source": "NONE",
            "confidence": "LOW",
            "local_errors": [str(e)[:200]],
        }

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