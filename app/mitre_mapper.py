def map_techniques(email_data, ioc_data):
    techniques = []

    urls = ioc_data.get("urls", [])
    body = email_data.get("body", "").lower()

    if urls:
        techniques.append({
            "technique_id": "T1566",
            "technique_name": "Phishing",
            "tactic": "Initial Access",
            "reason": "Email contains one or more URLs."
        })

    if urls and any(
        keyword in body
        for keyword in ["login", "verify", "password", "account"]
    ):
        techniques.append({
            "technique_id": "T1566.002",
            "technique_name": "Spearphishing Link",
            "tactic": "Initial Access",
            "reason": "Email contains a URL and language encouraging account interaction."
        })

    return techniques
