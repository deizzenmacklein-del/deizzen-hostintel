from discovery.page_extractor.page_extractor import extract_hosts_from_text
from discovery.classification.classification import classify_host


def test_extract_hosts():
    text = '<a href="https://sub.example.com/x">x</a> https://other.test/path'
    hosts, urls = extract_hosts_from_text(text, "https://example.com")
    assert "sub.example.com" in hosts
    assert "other.test" in hosts


def test_classify_host():
    assert classify_host("api.example.com", "example.com") == "OWN SUBDOMAIN"
    assert classify_host("cdn.cloudflare.com", "example.com") == "THIRD-PARTY SERVICE"
