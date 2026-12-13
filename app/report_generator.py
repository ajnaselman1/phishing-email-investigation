
from datetime import datetime, timezone
from pathlib import Path


def generate_report(email_data, header_data, ioc_data,
                    url_analysis, vt_results,
                    mitre_results, risk_results):

    report = []

    report.append("# Phishing Email Investigation Report")
    report.append("")
    report.append(f"**Report generated:** {datetime.now(timezone.utc).isoformat()}")
    report.append("**Investigation type:** Email Security Investigation")
    report.append("")

    report.append("## 1. Executive Summary")
    report.append(f"- Subject: {email_data.get('subject', 'Unknown')}")
    report.append(f"- Sender: {email_data.get('from', 'Unknown')}")
    report.append(f"- Risk score: {risk_results.get('risk_score', 'N/A')}/100")
    report.append(f"- Severity: {risk_results.get('severity', 'Unknown')}")
    report.append("")

    report.append("## 2. Email Header Analysis")
    report.append(f"- Sender: {header_data.get('sender', 'N/A')}")
    report.append(f"- Reply-To: {header_data.get('reply_to', 'N/A')}")
    report.append(f"- Return-Path: {header_data.get('return_path', 'N/A')}")
    report.append("### Header warnings")

    for warning in header_data.get("header_warnings", []):
        report.append(f"- {warning}")

    report.append("")
    report.append("## 3. Indicators of Compromise (IOCs)")

    for url in ioc_data.get("urls", []):
        report.append(f"- URL: `{url}`")

    for domain in ioc_data.get("domains", []):
        report.append(f"- Domain: `{domain}`")

    for ip in ioc_data.get("ip_addresses", []):
        report.append(f"- IP address: `{ip}`")

    report.append("")
    report.append("## 4. URL Analysis")
    report.append(f"- URL: {url_analysis.get('url', 'N/A')}")
    report.append(f"- Valid: {url_analysis.get('valid', 'N/A')}")
    report.append(f"- Risk level: {url_analysis.get('risk_level', 'N/A')}")

    for indicator in url_analysis.get("suspicious_indicators", []):
        report.append(f"- Suspicious indicator: {indicator}")

    report.append("")
    report.append("## 5. VirusTotal Threat Intelligence")
    report.append(f"- Status: {vt_results.get('status', 'N/A')}")
    report.append(f"- Malicious: {vt_results.get('malicious', 'N/A')}")
    report.append(f"- Suspicious: {vt_results.get('suspicious', 'N/A')}")
    report.append(f"- Harmless: {vt_results.get('harmless', 'N/A')}")
    report.append(f"- Undetected: {vt_results.get('undetected', 'N/A')}")

    report.append("")
    report.append("## 6. MITRE ATT&CK Mapping")

    for technique in mitre_results:
        report.append(
            f"- **{technique['technique_id']} – "
            f"{technique['technique_name']}**: "
            f"{technique['reason']}"
        )

    report.append("")
    report.append("## 7. Risk Assessment")

    for finding in risk_results.get("findings", []):
        report.append(
            f"- {finding['finding']} "
            f"(Points: {finding['points']})"
        )

    report.append("")
    report.append("## 8. Analyst Conclusion")
    report.append(
        "The findings require analyst review. "
        "The risk score is heuristic and does not independently "
        "confirm malicious activity."
    )

    report.append("")
    report.append("## 9. Recommended Actions")
    report.append("- Do not click suspicious links.")
    report.append("- Verify the sender through an independent channel.")
    report.append("- Block confirmed malicious indicators where appropriate.")
    report.append("- Preserve the original email and investigation evidence.")
    report.append("- Escalate confirmed incidents according to organizational procedures.")

    report.append("")
    report.append("## 10. Investigation Limitations")
    report.append("- Automated analysis may produce false positives.")
    report.append("- VirusTotal results depend on available vendor detections.")
    report.append("- URLScan results are not included unless an actual scan was performed.")
    report.append("- MITRE mapping indicates potential relevance, not proof of execution.")

    output_dir = Path("reports")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "incident_investigation_report.md"
    output_file.write_text("\n".join(report), encoding="utf-8")

    return str(output_file)
