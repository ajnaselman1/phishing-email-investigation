
import re
from urllib.parse import urlparse
from email import policy
from email.parser import BytesParser


URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+",
    re.IGNORECASE
)

IP_PATTERN = re.compile(
    r"\b(?:\d{1,3}\.){3}\d{1,3}\b"
)


def extract_iocs(file_path):
    """Extract URLs, domains and IPv4 addresses from an EML file."""

    with open(file_path, "rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    text_parts = []

    for part in message.walk():
        if part.is_multipart():
            continue

        if part.get_content_type() in ("text/plain", "text/html"):
            try:
                content = part.get_content()
                if isinstance(content, str):
                    text_parts.append(content)
            except (ValueError, UnicodeDecodeError):
                continue

    email_text = "\n".join(text_parts)

    urls = set(URL_PATTERN.findall(email_text))

    domains = set()
    ips = set()

    for url in urls:
        clean_url = url.rstrip(".,;:!?)\"]}")
        parsed = urlparse(clean_url)
        hostname = parsed.hostname

        if not hostname:
            continue

        domains.add(hostname.lower())

        if re.fullmatch(IP_PATTERN, hostname):
            octets = hostname.split(".")
            if all(0 <= int(octet) <= 255 for octet in octets):
                ips.add(hostname)

    return {
        "urls": sorted(url.rstrip(".,;:!?)\"]}") for url in urls),
        "domains": sorted(domains),
        "ip_addresses": sorted(ips)
    }


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m app.ioc_extractor <email_file.eml>")
        sys.exit(1)

    try:
        result = extract_iocs(sys.argv[1])
        print(json.dumps(result, indent=4, ensure_ascii=False))
    except Exception as error:
        print(f"IOC extraction failed: {error}")
        sys.exit(1)
