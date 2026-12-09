from intelligence.historical_comparison import compare_host_scans, compare_sni_scans


def test_host_compare_detects_changes():
    old = {"ip": "1.1.1.1", "dns": {"A": {"values": ["1.1.1.1"]}}, "http": {"https_status": 200, "http_status": 200, "final_url": "https://a", "server_header": "nginx"}, "cdn": {"provider": "cf"}, "server_tech": {"technologies": ["Nginx"]}}
    new = {"ip": "2.2.2.2", "dns": {"A": {"values": ["2.2.2.2"]}}, "http": {"https_status": 200, "http_status": 200, "final_url": "https://b", "server_header": "apache"}, "cdn": {"provider": "akamai"}, "server_tech": {"technologies": ["Apache"]}}
    d = compare_host_scans(old, new)
    assert d["ip_changed"] is True
    assert d["http_status_changed"] is False
    assert d["redirect_changed"] is True
    assert d["server_changed"] is True
    assert d["cdn_changed"] is True
    assert d["tech_changed"] is True


def test_host_compare_unchanged():
    s = {"ip": "1.1.1.1", "dns": {"A": {"values": ["1.1.1.1"]}}, "http": {"https_status": 200, "http_status": 200, "final_url": "https://a", "server_header": "nginx"}, "cdn": {"provider": "cf"}, "server_tech": {"technologies": ["Nginx"]}}
    d = compare_host_scans(s, s)
    assert d["ip_changed"] is False
    assert "UNCHANGED" in d["summary"]


def test_sni_compare():
    old = {"tls_version": "TLSv1.2", "cipher_suite": "A", "cert_fingerprint_sha256": "abc", "trusted": True, "hostname_match": True}
    new = {"tls_version": "TLSv1.3", "cipher_suite": "B", "cert_fingerprint_sha256": "def", "trusted": False, "hostname_match": False}
    d = compare_sni_scans(old, new)
    assert d["tls_version_changed"] is True
    assert d["cert_changed"] is True
    assert d["trusted_changed"] is True
