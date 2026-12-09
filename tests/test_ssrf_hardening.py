import pytest
from security.ssrf import is_private_ip, resolve_and_check, validate_url


def test_special_ipv4_ranges():
    for ip in ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "192.0.2.1", "198.51.100.1", "203.0.113.1", "224.0.0.1", "240.0.0.1"]:
        assert is_private_ip(ip) is True


def test_special_ipv6_ranges():
    for ip in ["::1", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1", "::"]:
        assert is_private_ip(ip) is True


def test_public_ip_allowed():
    assert is_private_ip("8.8.8.8") is False


def test_resolve_and_check_literal_blocked():
    ok, ips, err = resolve_and_check("127.0.0.1")
    assert ok is False


def test_validate_url_rejects_bad_scheme():
    ok, parsed, err = validate_url("ftp://example.com")
    assert ok is False


def test_validate_url_rejects_bad_port():
    ok, parsed, err = validate_url("http://example.com:23")
    assert ok is False


def test_validate_url_rejects_userinfo():
    ok, parsed, err = validate_url("http://user:pass@example.com")
    assert ok is False
