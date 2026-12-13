
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


def analyze_headers(file_path):
    """Extract and analyze authentication and routing headers."""

    with open(file_path, "rb") as email_file:
        message = BytesParser(policy=policy.default).parse(email_file)

    sender = parseaddr(message.get("From", ""))[1]
    reply_to = parseaddr(message.get("Reply-To", ""))[1]
    return_path = parseaddr(message.get("Return-Path", ""))[1]

    authentication_results = message.get_all(
        "Authentication-Results", []
    )

    received_spf = message.get_all("Received-SPF", [])

    received_headers = message.get_all("Received", [])

    result = {
        "sender": sender,
        "reply_to": reply_to,
        "return_path": return_path,
        "message_id": str(message.get("Message-ID", "")),
        "spf": [str(value) for value in received_spf],
        "authentication_results": [
            str(value) for value in authentication_results
        ],
        "received_servers": [
            str(value) for value in received_headers
        ],
        "header_warnings": []
    }

    if reply_to and sender:
        sender_domain = sender.split("@")[-1].lower()
        reply_domain = reply_to.split("@")[-1].lower()

        if sender_domain != reply_domain:
            result["header_warnings"].append(
                "Reply-To domain differs from sender domain."
            )

    if return_path and sender:
        return_domain = return_path.split("@")[-1].lower()
        sender_domain = sender.split("@")[-1].lower()

        if return_domain != sender_domain:
            result["header_warnings"].append(
                "Return-Path domain differs from sender domain."
            )

    if not authentication_results and not received_spf:
        result["header_warnings"].append(
            "No SPF or Authentication-Results information found."
        )

    return result


if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) != 2:
        print("Usage: python -m app.header_analyzer <email_file.eml>")
        sys.exit(1)

    try:
        result = analyze_headers(sys.argv[1])
        print(json.dumps(result, indent=4, ensure_ascii=False))
    except Exception as error:
        print(f"Header analysis failed: {error}")
        sys.exit(1)
