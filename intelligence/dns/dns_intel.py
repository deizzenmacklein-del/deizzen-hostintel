"""DNS intelligence utilities.

Provides comprehensive DNS record collection for a hostname, including
A, AAAA, CNAME, MX, NS, TXT, SOA, CAA and PTR (reverse) lookups, TTL
values, resolution metadata and resolver comparison where available.
"""
import dns.resolver
import dns.exception
import socket
from concurrent.futures import ThreadPoolExecutor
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


def configured_resolvers():
    """Nameserver addresses from the system resolver configuration."""
    try:
        resolver = _resolver()
        return [str(server) for server in resolver.nameservers]
    except Exception:
        return []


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


def _timed_record(hostname, rtype):
    """One record query with the time it really ran."""
    queried_at = __import__("datetime").datetime.now(
        __import__("datetime").timezone.utc
    ).isoformat()
    vals, ttl, err = resolve_records_ex(hostname, rtype)
    return {
        "values": vals,
        "ttl": ttl,
        "ttl_source": "resolver answer" if ttl is not None else None,
        "error": err,
        "queried_at": queried_at,
    }


def _ptr_record(ip):
    pvals, perr = resolve_ptr(ip)
    return {"ip": ip, "values": pvals, "error": perr}


def _resolver_check(hostname, label, servers):
    vals, _, err = resolve_records_ex(hostname, "A", servers=servers, timeout=2)
    return {
        "resolver": label,
        "values": sorted(vals or []),
        "error": err,
        "observed_at": __import__("datetime").datetime.now(
            __import__("datetime").timezone.utc
        ).isoformat(),
    }


def dns_full(hostname, cancel_check=None):
    """Comprehensive DNS intelligence for a hostname.

    Every record carries its real query time and TTL.  TTL values are reported
    as the resolver returned them; they are not a promise about cache age.
    """
    result = {}
    record_types = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA"]
    # The record types are independent.  Query them together so eight
    # separate round trips do not run one after another.  Every query still
    # runs, and each answer keeps its own query time.
    with ThreadPoolExecutor(max_workers=len(record_types)) as pool:
        futures = {
            rtype: pool.submit(_timed_record, hostname, rtype)
            for rtype in record_types
        }
        for rtype in record_types:
            result[rtype] = futures[rtype].result()

    # Null MX detection: MX "0 ." means no mail service.
    mx_vals = result["MX"]["values"] or []
    result["null_mx"] = any(str(v).strip().startswith("0 ") and str(v).strip().endswith(".") for v in mx_vals) or any(str(v).strip() == "0 ." for v in mx_vals)
    result["mx_is_null"] = result["null_mx"]

    # PTR for resolved IPs, one reverse lookup per address in parallel.
    addresses = (result["A"]["values"] or []) + (result["AAAA"]["values"] or [])
    ptrs = []
    if addresses:
        with ThreadPoolExecutor(max_workers=min(8, len(addresses))) as pool:
            ptrs = list(pool.map(_ptr_record, addresses))
    result["PTR"] = {"values": ptrs, "error": None if ptrs else "NO_IPS"}

    a = result["A"]["values"]
    aaaa = result["AAAA"]["values"]
    result["resolved"] = bool(a or aaaa)
    result["ipv4"] = a
    result["ipv6"] = aaaa
    result["timestamp"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
    result["observed_at"] = result["timestamp"]
    resolver_servers = configured_resolvers()
    result["resolver"] = {
        "addresses": resolver_servers,
        "source": "system resolver configuration",
        "detail": (
            "Configured resolver address(es); the DNS response did not expose "
            "which server actually answered."
            if resolver_servers else
            "The system resolver configuration did not expose an address."
        ),
    }

    # Resolver comparison: default, Google and Cloudflare (best-effort).
    # A resolver error is INCONCLUSIVE, never a disagreement.
    try:
        resolver_sets = (
            ("default", None),
            ("google", ["8.8.8.8"]),
            ("cloudflare", ["1.1.1.1"]),
        )
        with ThreadPoolExecutor(max_workers=len(resolver_sets)) as pool:
            checks = list(pool.map(
                lambda item: _resolver_check(hostname, item[0], item[1]),
                resolver_sets,
            ))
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