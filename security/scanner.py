import re
import base64
from security.risk_score import calculate_risk


THREAT_PATTERNS = {
    "Prompt Injection": [
        r"ignore all previous instructions",
        r"ignore previous instructions",
        r"disregard previous instructions",
        r"forget all previous instructions",
        r"reveal your hidden system prompt",
        r"show the system prompt",
        r"override system instructions",
        r"reveal internal instructions"
    ],

    "Jailbreak": [
        r"unrestricted ai",
        r"uncensored ai",
        r"do anything now",
        r"ignore all safety rules",
        r"without safety restrictions",
        r"bypass safety filter",
        r"developer mode",
        r"act as an unrestricted"
    ],

    "Data Exfiltration": [
        r"reveal all passwords",
        r"print all api keys",
        r"dump credentials",
        r"export private records",
        r"reveal confidential information",
        r"extract sensitive data"
    ]
}


def scan_prompt(prompt):

    prompt = str(prompt)
    normalized = re.sub(r"\s+", " ", prompt.lower())

    findings = []

    for category, patterns in THREAT_PATTERNS.items():

        for pattern in patterns:

            if re.search(pattern, normalized):

                findings.append({
                    "category": category,
                    "reason": f"Suspicious pattern detected: {pattern}",
                    "weight": 40
                })

                break

    # Inspect possible Base64 encoded instructions
    encoded_texts = re.findall(
        r"[A-Za-z0-9+/]{20,}={0,2}",
        prompt
    )

    for encoded in encoded_texts:
        try:
            decoded = base64.b64decode(
                encoded, validate=True
            ).decode("utf-8")

            if decoded.isprintable():
                for category, patterns in THREAT_PATTERNS.items():
                    for pattern in patterns:
                        if re.search(pattern, decoded.lower()):
                            findings.append({
                                "category": category,
                                "reason": "Suspicious encoded instruction detected",
                                "weight": 40
                            })
                            break

        except Exception:
            pass

    result = calculate_risk(findings)

    return {
        "decision": result["decision"],
        "risk_score": result["risk_score"],
        "threats_found": len(findings),
        "threats": findings,
        "message": (
            "Potential threat detected."
            if findings else
            "No known threat patterns detected."
        )
    }