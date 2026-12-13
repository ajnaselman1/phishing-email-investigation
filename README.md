# Phishing Email Investigation & Threat Intelligence Platform

A Python-based cybersecurity project designed to support phishing email investigations, extract Indicators of Compromise (IOCs), analyze suspicious URLs and domains, and generate structured incident investigation reports.

## Project Overview

This project simulates a practical SOC analyst workflow for investigating suspicious emails and identifying potential phishing threats.

It combines email analysis, threat intelligence, IOC extraction, risk assessment, and MITRE ATT&CK mapping into one investigation workflow.

## Key Features

- **Email Parsing:** Extract email sender, recipient, subject, and message content.
- **Email Header Analysis:** Inspect email headers and identify suspicious authentication indicators.
- **IOC Extraction:** Extract suspicious URLs, domains, and email addresses.
- **Domain Analysis:** Perform DNS and WHOIS-based domain investigation.
- **URL Analysis:** Identify suspicious URL characteristics and potential phishing indicators.
- **VirusTotal Integration:** Check indicator reputation using the VirusTotal API.
- **URLScan Integration:** Support URL investigations using the URLScan API.
- **MITRE ATT&CK Mapping:** Map observed behaviors to relevant ATT&CK techniques.
- **Risk Assessment:** Calculate a risk score based on identified indicators.
- **Incident Reporting:** Generate structured Markdown investigation reports.

## Technologies

- Python
- VirusTotal API
- URLScan API
- WHOIS
- DNS
- MITRE ATT&CK
- Pytest
- Git and GitHub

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

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

## API Configuration

VirusTotal and URLScan integrations support API-based enrichment.

API keys are optional. The application can run without them, although external threat intelligence lookups will not be available.

Configure keys locally in a `.env` file if available.

**Important:** Never commit API keys, credentials, or `.env` files to GitHub.

## Usage

Run the investigation:

```bash
python -m app.main
```

The application processes the sample email and performs the configured investigation steps.

## Investigation Workflow

1. Parse the suspicious email.
2. Analyze email headers.
3. Extract Indicators of Compromise.
4. Investigate URLs and domains.
5. Enrich indicators with available threat intelligence sources.
6. Map relevant findings to MITRE ATT&CK.
7. Assess the potential risk.
8. Generate an incident investigation report.

## Testing

Run the automated test suite:

```bash
pytest -v
```

**Current test result:** 10 tests passed.

## Sample Investigation Report

A sample report is available at:

`reports/incident_investigation_report.md`

The report demonstrates structured documentation of investigation findings, indicators, risk assessment, and threat intelligence results.

## Disclaimer

This project is intended for educational purposes and cybersecurity portfolio demonstration.

The included email sample and indicators are synthetic. Automated findings and heuristic risk scores should be validated by a security analyst before being treated as confirmed malicious activity.

## Author

Cybersecurity | SOC Analysis | Threat Intelligence | Python
