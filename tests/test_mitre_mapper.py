from app.mitre_mapper import map_techniques


def test_maps_phishing_techniques():
    email_data = {
        "body": "Please login and verify your account."
    }
    ioc_data = {
        "urls": ["http://example.com/login"]
    }

    result = map_techniques(email_data, ioc_data)

    technique_ids = [item["technique_id"] for item in result]

    assert "T1566" in technique_ids
    assert "T1566.002" in technique_ids
