from app.ioc_extractor import extract_iocs


def test_extract_iocs():
    result = extract_iocs("samples/sample_phishing_email.eml")

    assert len(result["urls"]) > 0
    assert len(result["domains"]) > 0
    assert isinstance(result["ip_addresses"], list)
