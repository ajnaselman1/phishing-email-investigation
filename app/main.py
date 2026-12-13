import argparse
import json
from pathlib import Path

from app.email_parser import parse_email
from app.header_analyzer import analyze_headers
from app.ioc_extractor import extract_iocs
from app.domain_analyzer import analyze_domain
from app.virustotal import check_indicator
from app.url_analyzer import analyze_url
from app.urlscan import scan_url
from app.mitre_mapper import map_techniques
from app.risk_assessor import assess_risk
from app.report_generator import generate_report


def run_investigation(email_file, submit_to_urlscan=False):
    email_path = Path(email_file)

    if not email_path.is_file():
        raise FileNotFoundError(
            f"Email file not found: {email_file}"
        )

    print("[1/8] Parsing email...")
    email_data = parse_email(email_path)

    print("[2/8] Analyzing email headers...")
    header_data = analyze_headers(email_path)

    print("[3/8] Extracting indicators...")
    ioc_data = extract_iocs(email_path)

    print("[4/8] Analyzing URLs...")
    url_analyses = [
        analyze_url(url) for url in ioc_data["urls"]
    ]

    primary_url_analysis = (
        url_analyses[0] if url_analyses else {}
    )

    print("[5/8] Collecting domain intelligence...")
    domain_results = [
        analyze_domain(domain)
        for domain in ioc_data["domains"]
    ]

    print("[6/8] Checking indicators with VirusTotal...")
    vt_results = []

    indicators = (
        [("url", value) for value in ioc_data["urls"]]
        + [("domain", value) for value in ioc_data["domains"]]
        + [("ip", value) for value in ioc_data["ip_addresses"]]
    )

    for indicator_type, indicator in indicators:
        result = check_indicator(indicator, indicator_type)
        vt_results.append(result)

    successful_vt = [
        result for result in vt_results
        if result.get("status") == "success"
    ]

    if successful_vt:
        vt_summary = {
            "status": "success",
            "malicious": max(
                result.get("malicious", 0)
                for result in successful_vt
            ),
            "suspicious": max(
                result.get("suspicious", 0)
                for result in successful_vt
            ),
            "harmless": max(
                result.get("harmless", 0)
                for result in successful_vt
            ),
            "undetected": max(
                result.get("undetected", 0)
                for result in successful_vt
            )
        }
    else:
        vt_summary = {
            "status": "unavailable",
            "malicious": None,
            "suspicious": None,
            "harmless": None,
            "undetected": None
        }

    print("[7/8] Mapping MITRE ATT&CK techniques...")
    mitre_results = map_techniques(email_data, ioc_data)

    print("[8/8] Assessing risk and generating report...")
    risk_results = assess_risk(
        url_analysis=primary_url_analysis,
        vt_results=vt_summary,
        header_analysis=header_data,
        ioc_data=ioc_data
    )

    urlscan_results = []

    if submit_to_urlscan:
        for url in ioc_data["urls"]:
            urlscan_results.append(scan_url(url))

    report_path = generate_report(
        email_data,
        header_data,
        ioc_data,
        primary_url_analysis,
        vt_summary,
        mitre_results,
        risk_results
    )

    return {
        "email": email_data,
        "headers": header_data,
        "iocs": ioc_data,
        "url_analysis": url_analyses,
        "domain_analysis": domain_results,
        "virustotal": vt_results,
        "virustotal_summary": vt_summary,
        "urlscan": urlscan_results,
        "mitre_attack": mitre_results,
        "risk_assessment": risk_results,
        "report": report_path
    }


def main():
    parser = argparse.ArgumentParser(
        description="Phishing Email Investigation Platform"
    )

    parser.add_argument(
        "email_file",
        nargs="?",
        default="samples/sample_phishing_email.eml",
        help="Path to the EML file"
    )

    parser.add_argument(
        "--submit-to-urlscan",
        action="store_true",
        help="Submit extracted URLs to URLScan"
    )

    args = parser.parse_args()

    try:
        results = run_investigation(
            args.email_file,
            submit_to_urlscan=args.submit_to_urlscan
        )

        print("\nINVESTIGATION RESULTS")
        print(json.dumps(results, indent=4, ensure_ascii=False))
        print("\nReport generated:", results["report"])

    except Exception as error:
        print(f"\nInvestigation failed: {error}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
