
from app.header_analyzer import analyze_headers


def test_analyze_headers():
    result = analyze_headers("samples/sample_phishing_email.eml")

    assert result["sender"] != ""
    assert result["reply_to"] != ""
    assert isinstance(result["header_warnings"], list)


def test_authentication_status_fields():
    result = analyze_headers("samples/sample_phishing_email.eml")

    status = result["authentication_status"]

    assert "spf" in status
    assert "dkim" in status
    assert "dmarc" in status

    assert status["spf"] in ("pass", "fail", "not_found")
    assert status["dkim"] in ("pass", "fail", "not_found")
    assert status["dmarc"] in ("pass", "fail", "not_found")


def test_missing_authentication_results():
    result = analyze_headers("samples/sample_phishing_email.eml")

    status = result["authentication_status"]

    assert status["spf"] == "not_found"
    assert status["dkim"] == "not_found"
    assert status["dmarc"] == "not_found"


def test_reply_to_domain_mismatch_warning():
    result = analyze_headers("samples/sample_phishing_email.eml")

    warnings = result["header_warnings"]

    assert any(
        "Reply-To domain differs" in warning
        for warning in warnings
    )


def test_authentication_warnings():
    result = analyze_headers("samples/sample_phishing_email.eml")

    warnings = result["header_warnings"]

    assert any("SPF" in warning for warning in warnings)
    assert any("DKIM" in warning for warning in warnings)
    assert any("DMARC" in warning for warning in warnings)
