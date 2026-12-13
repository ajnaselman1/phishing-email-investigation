from app.email_parser import parse_email


def test_parse_email():
    result = parse_email("samples/sample_phishing_email.eml")

    assert result["from"] != ""
    assert result["to"] != ""
    assert result["subject"] != ""
    assert result["body"] != ""
    assert isinstance(result["attachments"], list)
