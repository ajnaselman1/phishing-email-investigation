
from email import policy
from email.parser import BytesParser
from pathlib import Path


def parse_email(file_path):
    """Parse an EML file and extract email metadata and content."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Email file not found: {file_path}")

    with path.open("rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    body_parts = []
    attachments = []

    if message.is_multipart():
        for part in message.walk():
            if part.is_multipart():
                continue

            filename = part.get_filename()
            content_type = part.get_content_type()

            if filename:
                attachments.append({
                    "filename": filename,
                    "content_type": content_type
                })
            elif content_type == "text/plain":
                content = part.get_content()
                if isinstance(content, str):
                    body_parts.append(content)

    else:
        if message.get_content_type() == "text/plain":
            content = message.get_content()
            if isinstance(content, str):
                body_parts.append(content)

    return {
        "from": str(message.get("From", "")),
        "to": str(message.get("To", "")),
        "subject": str(message.get("Subject", "")),
        "date": str(message.get("Date", "")),
        "reply_to": str(message.get("Reply-To", "")),
        "body": "\n".join(body_parts),
        "attachments": attachments
    }


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m app.email_parser <email_file.eml>")
        sys.exit(1)

    try:
        result = parse_email(sys.argv[1])
        print(json.dumps(result, indent=4, ensure_ascii=False))
    except Exception as error:
        print(f"Email parsing failed: {error}")
        sys.exit(1)
