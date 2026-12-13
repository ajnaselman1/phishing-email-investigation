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
- IOC identification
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
app/
samples/
reports/
evidence/
tests/
requirements.txt
pytest.ini
README.md

## Installation

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate

## Installation

Create a virtual environment:

```bash
python3 -m venv venv
source venv/bin/activate


Install dependencies:
pip install -r requirements.txt


Configuration
Create a .env file in the project root:
VIRUSTOTAL_API_KEY=your_virustotal_api_key


Never publish API keys or the .env file.
Usage
Run the investigation:
python -m app.main


Analyze a specific email:
python -m app.main samples/sample_phishing_email.eml


URLScan submission is optional and requires a separately configured API key.
Investigation Workflow
1. Email parsing
2. Email header analysis
3. IOC extraction
4. URL analysis
5. WHOIS and DNS investigation
6. VirusTotal intelligence lookup
7. Optional URLScan integration
8. MITRE ATT&CK mapping
9. Risk assessment
10. Incident report generation
Automated Testing
Run the test suite:
pytest -v


Current test status: 10 passed.
Generated Report
The application generates:

reports/incident_investigation_report.md
Limitations
- Threat intelligence depends on external API availability.
- URLScan requires an API key and is optional.
- WHOIS and DNS lookups may fail for reserved or unavailable domains.
- Risk scoring is heuristic and requires analyst review.
- MITRE ATT&CK mappings indicate potentially relevant techniques, not confirmed attacker activity.
Disclaimer
This project is intended for educational purposes, defensive cybersecurity research, and authorized security investigations.
