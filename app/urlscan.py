import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("URLSCAN_API_KEY")
BASE_URL = "https://urlscan.io/api/v1"


def scan_url(url):
    if not API_KEY:
        return {
            "status": "not_configured",
            "message": "URLScan API key is not configured.",
            "url": url
        }

    headers = {
        "API-Key": API_KEY,
        "Content-Type": "application/json"
    }

    payload = {
        "url": url,
        "visibility": "private"
    }

    try:
        response = requests.post(
            f"{BASE_URL}/scan/",
            headers=headers,
            json=payload,
            timeout=30
        )

        if response.status_code == 429:
            return {
                "status": "rate_limited",
                "url": url
            }

        response.raise_for_status()
        data = response.json()

        return {
            "status": "success",
            "url": url,
            "uuid": data.get("uuid"),
            "result_url": data.get("result"),
            "api_url": data.get("api")
        }

    except requests.exceptions.RequestException as error:
        return {
            "status": "error",
            "message": str(error),
            "url": url
        }


if __name__ == "__main__":
    import sys
    import json

    if len(sys.argv) != 2:
        print("Usage: python -m app.urlscan <URL>")
        sys.exit(1)

    result = scan_url(sys.argv[1])
    print(json.dumps(result, indent=4))
