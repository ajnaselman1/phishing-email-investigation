
import socket
import whois
import dns.resolver
from datetime import datetime, timezone


def analyze_domain(domain):
    """Collect WHOIS and DNS intelligence for a domain."""

    result = {
        "domain": domain,
        "whois": {},
        "dns": {
            "A": [],
            "MX": [],
            "NS": []
        },
        "errors": []
    }

    try:
        data = whois.whois(domain)

        creation_date = data.creation_date

        if isinstance(creation_date, list):
            creation_date = next(
                (item for item in creation_date if item),
                None
            )

        if creation_date and creation_date.tzinfo is None:
            creation_date = creation_date.replace(tzinfo=timezone.utc)

        age_days = None

        if creation_date:
            age_days = (
                datetime.now(timezone.utc) - creation_date
            ).days

        result["whois"] = {
            "registrar": str(data.registrar or ""),
            "creation_date": str(creation_date or ""),
            "expiration_date": str(data.expiration_date or ""),
            "domain_age_days": age_days
        }

    except Exception as error:
        result["errors"].append(f"WHOIS lookup failed: {error}")

    for record_type in ("A", "MX", "NS"):
        try:
            answers = dns.resolver.resolve(domain, record_type)
            result["dns"][record_type] = [
                str(answer) for answer in answers
            ]

        except Exception as error:
            result["errors"].append(
                f"{record_type} lookup failed: {error}"
            )

    return result


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m app.domain_analyzer <domain>")
        sys.exit(1)

    try:
        result = analyze_domain(sys.argv[1])
        print(json.dumps(result, indent=4, ensure_ascii=False))
    except Exception as error:
        print(f"Domain analysis failed: {error}")
        sys.exit(1)
