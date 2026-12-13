
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr


def analyze_headers(file_path):
    """Extract and analyze email authentication and routing headers."""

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

    auth_text = " ".join(
        str(value).lower() for value in authentication_results
    )

    spf_text = " ".join(
        str(value).lower() for value in received_spf
    )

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
        "authentication_status": {
            "spf": "not_found",
            "dkim": "not_found",
            "dmarc": "not_found"
        },
        "header_warnings": []
    }

    if "spf=pass" in auth_text or "pass" in spf_text:
        result["authentication_status"]["spf"] = "pass"
    elif "spf=fail" in auth_text or "fail" in spf_text:
        result["authentication_status"]["spf"] = "fail"

    if "dkim=pass" in auth_text:
        result["authentication_status"]["dkim"] = "pass"
    elif "dkim=fail" in auth_text:
        result["authentication_status"]["dkim"] = "fail"

    if "dmarc=pass" in auth_text:
        result["authentication_status"]["dmarc"] = "pass"
    elif "dmarc=fail" in auth_text:
        result["authentication_status"]["dmarc"] = "fail"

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

    for mechanism, status in result["authentication_status"].items():
        if status == "fail":
            result["header_warnings"].append(
                f"{mechanism.upper()} authentication failed."
            )
        elif status == "not_found":
            result["header_warnings"].append(
                f"{mechanism.upper()} authentication result not found."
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
