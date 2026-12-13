# Phishing Email Investigation Report

**Report generated:** 2026-12-13T14:37:50.766358+00:00
**Investigation type:** Email Security Investigation

## 1. Executive Summary
- Subject: Urgent: Account Verification Required
- Sender: IT Support <support@example-suspicious.test>
- Risk score: 50/100
- Severity: MEDIUM

## 2. Email Header Analysis
- Sender: support@example-suspicious.test
- Reply-To: verify@example-redirect.test
- Return-Path:
### Header warnings
- Reply-To domain differs from sender domain.
- No SPF or Authentication-Results information found.

## 3. Indicators of Compromise (IOCs)
- URL: `http://login.example-suspicious.test/verify`
- Domain: `login.example-suspicious.test`

## 4. URL Analysis
- URL: http://login.example-suspicious.test/verify
- Valid: True
- Risk level: HIGH
- Suspicious indicator: URL does not use HTTPS
- Suspicious indicator: Domain contains hyphens
- Suspicious indicator: Suspicious keyword detected: login
- Suspicious indicator: Suspicious keyword detected: verify

## 5. VirusTotal Threat Intelligence
- Status: unavailable
- Malicious: None
- Suspicious: None
- Harmless: None
- Undetected: None

## 6. MITRE ATT&CK Mapping
- **T1566 – Phishing**: Email contains one or more URLs.
- **T1566.002 – Spearphishing Link**: Email contains a URL and language encouraging account interaction.

## 7. Risk Assessment
- Suspicious URL characteristics (Points: 30)
- Email header warnings (Points: 15)
- URLs extracted from email (Points: 5)

## 8. Analyst Conclusion
The findings require analyst review. The risk score is heuristic and does not independently confirm malicious activity.

## 9. Recommended Actions
- Do not click suspicious links.
- Verify the sender through an independent channel.
- Block confirmed malicious indicators where appropriate.
- Preserve the original email and investigation evidence.
- Escalate confirmed incidents according to organizational procedures.

## 10. Investigation Limitations
- Automated analysis may produce false positives.
- VirusTotal results depend on available vendor detections.
- URLScan results are not included unless an actual scan was performed.
- MITRE mapping indicates potential relevance, not proof of execution.