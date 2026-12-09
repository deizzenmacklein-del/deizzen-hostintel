"""DNS intelligence utilities."""
import dns.resolver
import dns.exception
import socket
from config.settings import Config


def _resolver():
    r = dns.resolver.Resolver()
    r.timeout = Config.CONN_TIMEOUT
    r.lifetime = Config.RESP_TIMEOUT
    return r


def resolve_records(hostname, rtype):
    r = _resolver()
    try:
        answers = r.resolve(hostname, rtype)
        return [str(a) for a in answers], None
    except dns.resolver.NXDOMAIN:
        return [], "NXDOMAIN"
    except dns.resolver.NoAnswer:
        return [], "NO_ANSWER"
    except dns.exception.Timeout:
        return [], "TIMEOUT"
    except Exception as e:
        return [], str(e)


def dns_full(hostname):
    result = {}
    for rtype in ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]:
        vals, err = resolve_records(hostname, rtype)
        result[rtype] = {"values": vals, "error": err}
    # resolution success
    a = result["A"]["values"]
    aaaa = result["AAAA"]["values"]
    result["resolved"] = bool(a or aaaa)
    result["timestamp"] = __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat()
    return result


def resolve_ip(hostname):
    try:
        return socket.gethostbyname(hostname)
    except Exception:
        return None
