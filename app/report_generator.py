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
    report.append("**Report classification:** Security Investigation")
    report.append("")

    # 1. Executive Summary
    report.append("## 1. Executive Summary")
    report.append(f"- Subject: {email_data.get('subject') or 'Not available'}")
    report.append(f"- Sender: {email_data.get('from') or 'Not available'}")
    report.append(f"- Risk score: {risk_results.get('risk_score', 'N/A')}/100")
    report.append(f"- Severity: {risk_results.get('severity', 'Unknown')}")
    report.append("")
    report.append(
        "This report documents the automated analysis of a potentially "
        "suspicious email. Findings require analyst validation."
    )
    report.append("")

    # 2. Email Header Analysis
    report.append("## 2. Email Header Analysis")
    report.append(f"- Sender: {header_data.get('sender') or 'Not available'}")
    report.append(f"- Reply-To: {header_data.get('reply_to') or 'Not available'}")
    report.append(f"- Return-Path: {header_data.get('return_path') or 'Not available'}")
    report.append("")
    report.append("### Header Warnings")

    warnings = header_data.get("header_warnings", [])

    if warnings:
        for warning in warnings:
            report.append(f"- {warning}")
    else:
        report.append("- No header warnings reported by the automated analyzer.")

    report.append("")

    # 3. Indicators of Compromise
    report.append("## 3. Indicators of Compromise (IOCs)")

    ioc_found = False

    for url in ioc_data.get("urls", []):
        report.append(f"- URL: `{url}`")
        ioc_found = True

    for domain in ioc_data.get("domains", []):
        report.append(f"- Domain: `{domain}`")
        ioc_found = True

    for ip in ioc_data.get("ip_addresses", []):
        report.append(f"- IP address: `{ip}`")
        ioc_found = True

    if not ioc_found:
        report.append("- No IOCs extracted.")

    report.append("")

    # 4. URL Analysis
    report.append("## 4. URL Analysis")
    report.append(f"- URL: {url_analysis.get('url') or 'Not available'}")
    report.append(f"- Valid: {url_analysis.get('valid', 'N/A')}")
    report.append(f"- Risk level: {url_analysis.get('risk_level', 'N/A')}")
    report.append("")
    report.append("### Suspicious URL Indicators")

    indicators = url_analysis.get("suspicious_indicators", [])

    if indicators:
        for indicator in indicators:
            report.append(f"- {indicator}")
    else:
        report.append("- No suspicious URL indicators reported.")

    report.append("")

    # 5. VirusTotal Threat Intelligence
    report.append("## 5. VirusTotal Threat Intelligence")

    vt_status = vt_results.get("status", "unavailable")
    report.append(f"- Status: {vt_status}")

    if vt_status == "success":
        report.append(f"- Malicious detections: {vt_results.get('malicious', 'N/A')}")
        report.append(f"- Suspicious detections: {vt_results.get('suspicious', 'N/A')}")
        report.append(f"- Harmless detections: {vt_results.get('harmless', 'N/A')}")
        report.append(f"- Undetected: {vt_results.get('undetected', 'N/A')}")
    else:
        report.append("- Threat intelligence lookup was unavailable.")
        report.append("- No VirusTotal detection verdict can be reported.")

    report.append("")

    # 6. MITRE ATT&CK Mapping
    report.append("## 6. MITRE ATT&CK Mapping")
    report.append(
        "The following techniques are potential mappings based on observed "
        "email characteristics. They do not confirm attacker activity."
    )
    report.append("")

    if mitre_results:
        for technique in mitre_results:
            report.append(
                f"- **{technique['technique_id']} – "
                f"{technique['technique_name']}**: "
                f"{technique['reason']}"
            )
    else:
        report.append("- No potential MITRE ATT&CK mappings identified.")

    report.append("")

    # 7. Risk Assessment
    report.append("## 7. Risk Assessment")
    report.append(
        "The risk score is based on automated heuristic indicators "
        "and should not be interpreted as definitive proof of malicious activity."
    )
    report.append("")

    for finding in risk_results.get("findings", []):
        report.append(
            f"- {finding['finding']} "
            f"(Points: {finding['points']})"
        )

    report.append("")

    # 8. Evidence and Analyst Notes
    report.append("## 8. Evidence and Analyst Notes")
    report.append("- Original email should be preserved for further investigation.")
    report.append("- Extracted IOCs should be validated before blocking.")
    report.append("- External threat intelligence results should be documented.")
    report.append("- Automated findings require manual verification.")
    report.append("")

    # 9. Analyst Conclusion
    report.append("## 9. Analyst Conclusion")
    report.append(
        "The automated investigation identified indicators requiring further "
        "review. The findings do not independently establish that the email "
        "is malicious. A qualified analyst should validate the evidence "
        "before making an incident determination."
    )
    report.append("")

    # 10. Recommended Actions
    report.append("## 10. Recommended Actions")
    report.append("- Do not click suspicious links or open untrusted attachments.")
    report.append("- Verify the sender through an independent communication channel.")
    report.append("- Validate extracted indicators using trusted threat intelligence sources.")
    report.append("- Block confirmed malicious indicators where appropriate.")
    report.append("- Preserve the original email and investigation evidence.")
    report.append("- Escalate confirmed incidents according to organizational procedures.")
    report.append("")

    # 11. Investigation Limitations
    report.append("## 11. Investigation Limitations")
    report.append("- Automated analysis may produce false positives or false negatives.")
    report.append("- VirusTotal results depend on API availability and vendor detections.")
    report.append("- URLScan results are not included unless an actual scan was performed.")
    report.append("- Missing email headers limit authentication analysis.")
    report.append("- MITRE ATT&CK mappings indicate potential relevance, not proof of execution.")
    report.append("")

    output_dir = Path("reports")
    output_dir.mkdir(exist_ok=True)

    output_file = output_dir / "incident_investigation_report.md"
    output_file.write_text("\n".join(report) + "\n", encoding="utf-8")

    return str(output_file)
