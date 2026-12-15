from intelligence.url_intelligence.url_extractor import extract_urls


def test_extract_urls_absolute():
    html = '<a href="https://example.com/page">x</a><img src="http://cdn.example.com/img.png">'
    r = extract_urls(html, base_url="https://example.com")
    assert "https://example.com/page" in r["absolute_https"]
    assert any("cdn.example.com" in h for h in r["unique_hosts"])


def test_extract_urls_relative():
    html = '<a href="/about">about</a>'
    r = extract_urls(html, base_url="https://example.com")
    assert "https://example.com/about" in r["absolute_https"]
