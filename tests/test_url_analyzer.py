from app.url_analyzer import analyze_url


def test_detects_suspicious_url():
    result = analyze_url("http://login-example.com/verify")

    assert result["valid"] is True
    assert result["https"] is False
    assert len(result["suspicious_indicators"]) >= 2
    assert result["risk_level"] in ["MEDIUM", "HIGH"]
