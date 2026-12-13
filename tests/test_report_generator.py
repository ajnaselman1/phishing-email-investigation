from pathlib import Path
from app.report_generator import generate_report


def test_generate_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    result = generate_report(
        email_data={"from": "test@example.com", "subject": "Test email"},
        header_data={"header_warnings": []},
        ioc_data={"urls": [], "domains": [], "ip_addresses": []},
        url_analysis={},
        vt_results={"status": "unavailable"},
        mitre_results=[],
        risk_results={
            "risk_score": 10,
            "severity": "LOW",
            "findings": []
        }
    )

    report = Path(result)

    assert report.exists()
    assert report.suffix == ".md"
    assert report.stat().st_size > 0
