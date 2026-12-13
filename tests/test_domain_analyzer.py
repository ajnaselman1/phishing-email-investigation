from app.domain_analyzer import analyze_domain


def test_analyze_domain_returns_expected_structure():
    result = analyze_domain("example.test")

    assert result["domain"] == "example.test"
    assert "whois" in result
    assert "dns" in result
    assert "A" in result["dns"]
    assert "MX" in result["dns"]
    assert "NS" in result["dns"]
    assert "errors" in result
