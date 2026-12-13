from app.header_analyzer import analyze_headers


def test_analyze_headers():
    result = analyze_headers("samples/sample_phishing_email.eml")

    assert result["sender"] != ""
    assert result["reply_to"] != ""
    assert isinstance(result["header_warnings"], list)
