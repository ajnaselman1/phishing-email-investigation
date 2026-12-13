from app.risk_assessor import assess_risk


def test_high_risk_assessment():
    result = assess_risk(
        url_analysis={
            "suspicious_indicators": [
                "No HTTPS",
                "Suspicious keyword: login",
                "Suspicious keyword: verify"
            ]
        },
        vt_results={"malicious": 2, "suspicious": 1},
        header_analysis={
            "header_warnings": ["Reply-To domain mismatch"]
        },
        ioc_data={"urls": ["http://example.com"]}
    )

    assert result["risk_score"] == 100
    assert result["severity"] == "HIGH"
    assert len(result["findings"]) > 0
