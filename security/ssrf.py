"""SSRF protection helpers."""
import ipaddress
import socket


BLOCKED_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
]


def is_private_ip(ip_str):
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for net in BLOCKED_NETWORKS:
        if ip in net:
            return True
    # cloud metadata
    if str(ip) == "169.254.169.254":
        return True
    return False


def resolve_and_check(hostname):
    """Resolve hostname and ensure no private IPs. Returns (ok, ips, error)."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except Exception as e:
        return False, [], str(e)
    ips = set()
    for info in infos:
        ip = info[4][0]
        ips.add(ip)
    for ip in ips:
        if is_private_ip(ip):
            return False, list(ips), "private_or_blocked_ip"
    return True, list(ips), None
