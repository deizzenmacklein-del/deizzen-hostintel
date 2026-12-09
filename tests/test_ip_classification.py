"""IP range, URL input and resource-limit tests."""
import security.ssrf as ssrf


def test_ipv4_blocked_ranges():
    for ip in ("0.0.0.1", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.169.254",
               "172.16.1.1", "192.0.2.1", "192.168.0.1", "198.18.0.1", "198.51.100.1",
               "203.0.113.1", "224.0.0.1", "240.0.0.1", "255.255.255.255"):
        assert ssrf.is_private_ip(ip) is True, ip


def test_ipv6_blocked_ranges():
    for ip in ("::", "::1", "64:ff9b::1", "100::1", "2001:db8::1", "2001::1",
               "2001:2::1", "2002::1", "3fff::1", "fc00::1", "fe80::1", "ff02::1"):
        assert ssrf.is_private_ip(ip) is True, ip


def test_ipv4_mapped_ipv6_is_blocked():
    assert ssrf.is_private_ip("::ffff:127.0.0.1") is True
    assert ssrf.is_private_ip("::ffff:10.0.0.1") is True
    assert ssrf.is_private_ip("::ffff:8.8.8.8") is False


def test_public_addresses_allowed():
    for ip in ("1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"):
        assert ssrf.is_private_ip(ip) is False, ip


def test_metadata_addresses_blocked():
    assert ssrf.is_private_ip("169.254.169.254") is True
    assert ssrf.is_private_ip("fd00:ec2::254") is True


def test_bad_inputs_are_blocked():
    for value in ("", "not-an-ip", "999.1.1.1", "example.com"):
        assert ssrf.is_private_ip(value) is True


def test_url_too_long_rejected():
    url = "https://example.com/" + ("a" * 5000)
    ok, parsed, err = ssrf._validate_url_syntax(url)
    assert ok is False
    assert err == "url_too_long"


def test_hostname_too_long_rejected():
    host = ("a" * 64 + ".") * 5 + "com"
    ok, parsed, err = ssrf._validate_url_syntax("https://" + host + "/")
    assert ok is False
    assert err in ("hostname_too_long", "invalid_hostname")


def test_idn_normalized_in_syntax():
    ok, parsed, err = ssrf._validate_url_syntax("https://bücher.example/")
    assert ok is True
    assert parsed.hostname == "xn--bcher-kva.example"


def test_ipv6_url_keeps_brackets_in_host():
    ok, parsed, err = ssrf._validate_url_syntax("https://[2606:4700:4700::1111]/")
    assert ok is True
    assert ssrf._host_header(parsed) == "[2606:4700:4700::1111]"


def test_control_and_space_hosts_rejected():
    for url in ("https://exa mple.com/", "https://exam\u0000ple.com/", "https://exa%0dmple.com/"):
        ok, parsed, err = ssrf._validate_url_syntax(url)
        assert ok is False, url
