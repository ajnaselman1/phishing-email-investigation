
def assess_risk(url_analysis=None, vt_results=None,
                header_analysis=None, ioc_data=None):

    score = 0
    findings = []

    url_analysis = url_analysis or {}
    vt_results = vt_results or {}
    header_analysis = header_analysis or {}
    ioc_data = ioc_data or {}

    # URL analysis
    indicators = url_analysis.get("suspicious_indicators", [])
    if indicators:
        points = min(len(indicators) * 10, 30)
        score += points
        findings.append({
            "finding": "Suspicious URL characteristics",
            "points": points,
            "evidence": indicators
        })

    # VirusTotal
    malicious = vt_results.get("malicious", 0)
    suspicious = vt_results.get("suspicious", 0)

    if isinstance(malicious, int) and malicious > 0:
        score += 40
        findings.append({
            "finding": "VirusTotal malicious detections",
            "points": 40,
            "evidence": malicious
        })

    if isinstance(suspicious, int) and suspicious > 0:
        score += 20
        findings.append({
            "finding": "VirusTotal suspicious detections",
            "points": 20,
            "evidence": suspicious
        })

    # Email header analysis
    warnings = header_analysis.get("header_warnings", [])
    if warnings:
        score += 15
        findings.append({
            "finding": "Email header warnings",
            "points": 15,
            "evidence": warnings
        })

    # IOC presence
    if ioc_data.get("urls"):
        score += 5
        findings.append({
            "finding": "URLs extracted from email",
            "points": 5,
            "evidence": ioc_data["urls"]
        })

    score = min(score, 100)

    if score >= 70:
        severity = "HIGH"
    elif score >= 40:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    return {
        "risk_score": score,
        "severity": severity,
        "findings": findings,
        "assessment_type": "Heuristic - requires analyst review"
    }
