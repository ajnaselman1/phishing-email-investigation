from app.urlscan import scan_url


def test_urlscan_without_api_key(monkeypatch):
    monkeypatch.delenv("URLSCAN_API_KEY", raising=False)

    result = scan_url("https://example.com")

    assert result["status"] == "not_configured"
    assert result["url"] == "https://example.com"
