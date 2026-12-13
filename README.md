# Phishing Email Investigation & Threat Intelligence Platform

A Python-based cybersecurity investigation tool designed to support SOC analysts in analyzing suspicious emails, identifying Indicators of Compromise (IOCs), collecting threat intelligence, and assessing potential security risks.

## Key Features

- Email parsing and content extraction
- Email header analysis
- Sender and Reply-To comparison
- URL and domain extraction
- Suspicious URL analysis
- WHOIS and DNS intelligence
- VirusTotal API integration
- Optional URLScan integration
- IOC identification and extraction
- MITRE ATT&CK technique mapping
- Heuristic risk assessment
- Automated incident investigation reports

## Technologies

- Python
- VirusTotal API
- URLScan API
- WHOIS
- DNS
- MITRE ATT&CK
- Pytest

## Project Structure

```text
phishing-email-investigation/
├── app/
│   ├── domain_analyzer.py
│   ├── email_parser.py
│   ├── header_analyzer.py
│   ├── ioc_extractor.py
│   ├── main.py
│   ├── mitre_mapper.py
│   ├── report_generator.py
│   ├── risk_assessor.py
│   ├── url_analyzer.py
│   ├── urlscan.py
│   └── virustotal.py
├── samples/
│   └── sample_phishing_email.eml
├── reports/
│   └── incident_investigation_report.md
├── tests/
├── .gitignore
├── pytest.ini
├── requirements.txt
└── README.md
```

## Installation

Clone the repository:

```bash
git clone https://github.com/ajnaselman1/phishing-email-investigation.git
cd phishing-email-investigation
```

Create and activate a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## Configuration

VirusTotal and URLScan integrations support external threat intelligence lookups.

API keys are optional. Without configured keys, the application can still run, but external API enrichment will not be available.

Never publish API keys, credentials, or `.env` files to GitHub.

## Usage

Run the investigation:

```bash
python -m app.main
```

## Investigation Workflow

1. Email parsing and content extraction
2. Email header analysis
3. IOC extraction
4. URL and domain analysis
5. WHOIS and DNS investigation
6. VirusTotal intelligence lookup
7. Optional URLScan integration
8. MITRE ATT&CK mapping
9. Risk assessment
10. Incident investigation report generation

## Automated Testing

Run the test suite:

```bash
pytest -v
```

**Test result:** 10 tests passed.

## Generated Report

The investigation report is available at:



## Limitations

- Threat intelligence enrichment depends on external API availability.
- URLScan requires a separately configured API key and is optional.
- WHOIS and DNS lookups may fail for reserved or unavailable domains.
- Risk scoring is heuristic and requires analyst review.
- MITRE ATT&CK mappings indicate potentially relevant techniques, not confirmed attacker activity.

## Disclaimer

This project is intended for educational purposes, defensive cybersecurity research, and authorized security investigations.

The included sample email uses synthetic data. Investigation results should be reviewed and validated by a security analyst before being treated as confirmed malicious activity.
