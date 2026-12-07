
def calculate_risk(findings):

    score = sum(
        finding.get("weight", 0)
        for finding in findings
    )

    score = min(score, 100)

    if score >= 40:
        decision = "BLOCKED"
    elif score >= 20:
        decision = "WARNING"
    else:
        decision = "ALLOWED"

    return {
        "risk_score": score,
        "decision": decision
    }
