
import ipaddress
import re
from urllib.parse import urlparse, unquote


SUSPICIOUS_KEYWORDS = [
    "login", "verify", "update", "secure",
    "account", "password", "banking",
    "confirm", "signin", "payment"
]

SHORTENERS = [
    "bit.ly", "tinyurl.com", "t.co",
    "is.gd", "cutt.ly", "ow.ly"
]


def analyze_url(url):
    result = {
        "url": url,
        "valid": False,
        "scheme": None,
        "domain": None,
        "ip_address": False,
        "https": False,
        "suspicious_indicators": [],
        "risk_level": "LOW"
    }

    try:
        parsed = urlparse(url.strip())

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            result["error"] = "Invalid or unsupported URL."
            return result

        hostname = parsed.hostname.lower().rstrip(".")
        result["valid"] = True
        result["scheme"] = parsed.scheme
        result["domain"] = hostname
        result["https"] = parsed.scheme == "https"

        indicators = []

        if not result["https"]:
            indicators.append("URL does not use HTTPS")

        if parsed.username or parsed.password:
            indicators.append("URL contains embedded credentials")

        try:
            ipaddress.ip_address(hostname)
            result["ip_address"] = True
            indicators.append("URL uses an IP address instead of a domain")
        except ValueError:
            pass

        if hostname.startswith("xn--") or ".xn--" in hostname:
            indicators.append("Domain contains punycode")

        if hostname in SHORTENERS:
            indicators.append("URL uses a known URL shortening service")

        if len(url) > 200:
            indicators.append("Unusually long URL")

        if hostname.count(".") >= 3:
            indicators.append("Multiple subdomains detected")

        if "-" in hostname:
            indicators.append("Domain contains hyphens")

        decoded_url = unquote(url).lower()

        for keyword in SUSPICIOUS_KEYWORDS:
            if re.search(rf"(?<![a-z]){re.escape(keyword)}(?![a-z])", decoded_url):
                indicators.append(f"Suspicious keyword detected: {keyword}")

        if parsed.port not in (None, 80, 443):
            indicators.append("Non-standard port detected")

        result["suspicious_indicators"] = indicators

        if len(indicators) >= 4:
            result["risk_level"] = "HIGH"
        elif len(indicators) >= 2:
            result["risk_level"] = "MEDIUM"

        return result

    except (ValueError, TypeError) as error:
        result["error"] = str(error)
        return result


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m app.url_analyzer <URL>")
        sys.exit(1)

    print(json.dumps(analyze_url(sys.argv[1]), indent=4))
