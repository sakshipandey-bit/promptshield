
import re

PATTERNS = {
    "Email Address": re.compile(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
    ),

    "API Key": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b"
    ),

    "Password": re.compile(
        r"\b(password|passwd|pwd)\b(\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)",
        re.IGNORECASE
    ),

    "Phone Number": re.compile(
        r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\d[-.\s]?){9,12}\d(?!\w)"
    )
}


def scan_output(output):

    redacted_output = str(output)
    detected_threats = []

    for category, pattern in PATTERNS.items():

        if pattern.search(redacted_output):

            detected_threats.append(category)

            if category == "Password":
                redacted_output = pattern.sub(
                    lambda match: (
                        match.group(1)
                        + match.group(2)
                        + "[REDACTED]"
                    ),
                    redacted_output
                )

            else:
                redacted_output = pattern.sub(
                    "[REDACTED]",
                    redacted_output
                )

    return {
        "decision": "BLOCKED" if detected_threats else "ALLOWED",
        "threats": detected_threats,
        "threats_found": len(detected_threats),
        "redacted_output": redacted_output,
        "message": (
            "Sensitive information detected and redacted."
            if detected_threats
            else "No sensitive information detected."
        )
    }
