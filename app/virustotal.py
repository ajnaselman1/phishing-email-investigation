
import os
import base64
import requests

from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VIRUSTOTAL_API_KEY")
BASE_URL = "https://www.virustotal.com/api/v3"


def encode_url(url):
    """Encode URL for VirusTotal API lookup."""
    return base64.urlsafe_b64encode(
        url.encode()
    ).decode().rstrip("=")


def check_indicator(indicator, indicator_type):
    """Check an IOC against VirusTotal."""

    if not API_KEY:
        return {
            "status": "error",
            "message": "VirusTotal API key is not configured."
        }

    endpoints = {
        "url": f"{BASE_URL}/urls/{encode_url(indicator)}",
        "domain": f"{BASE_URL}/domains/{indicator}",
        "ip": f"{BASE_URL}/ip_addresses/{indicator}",
        "hash": f"{BASE_URL}/files/{indicator}"
    }

    if indicator_type not in endpoints:
        return {
            "status": "error",
            "message": "Unsupported indicator type."
        }

    headers = {
        "x-apikey": API_KEY,
        "Accept": "application/json"
    }

    try:
        response = requests.get(
            endpoints[indicator_type],
            headers=headers,
            timeout=20
        )

        if response.status_code == 404:
            return {
                "status": "not_found",
                "indicator": indicator,
                "message": "Indicator not found in VirusTotal."
            }

        if response.status_code == 401:
            return {
                "status": "error",
                "message": "Invalid or unauthorized API key."
            }

        if response.status_code == 429:
            return {
                "status": "error",
                "message": "VirusTotal API rate limit reached."
            }

        response.raise_for_status()

        data = response.json()
        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        return {
            "status": "success",
            "indicator": indicator,
            "indicator_type": indicator_type,
            "reputation": attributes.get("reputation"),
            "last_analysis_stats": stats,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "undetected": stats.get("undetected", 0)
        }

    except requests.exceptions.Timeout:
        return {
            "status": "error",
            "message": "VirusTotal request timed out."
        }

    except requests.exceptions.RequestException as error:
        return {
            "status": "error",
            "message": f"VirusTotal request failed: {error}"
        }


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 3:
        print(
            "Usage: python -m app.virustotal "
            "<url|domain|ip|hash> <indicator>"
        )
        sys.exit(1)

    indicator_type = sys.argv[1].lower()
    indicator = sys.argv[2]

    result = check_indicator(indicator, indicator_type)

    print(json.dumps(result, indent=4, ensure_ascii=False))
