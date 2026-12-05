from typing import Dict, Any, List

def calculate_threat_score(
    rule_score: float,
    rule_reasons: List[str],
    command_analysis: Dict[str, Any],
    is_anomaly: bool,
    anomaly_score: float,
    is_auth_failure: bool,
    recent_frequency: int,
    targeted_services_count: int,
    classifier_category: str,
    classifier_confidence: float
) -> Dict[str, Any]:
    score = 10.0 # Baseline interaction score
    reasons = []

    # 1. Rule Engine contribution (0 - 50)
    if rule_score > 0:
        score += rule_score
        reasons.extend(rule_reasons)

    # 2. Suspicious Command contribution (0 - 50)
    cmd_points = command_analysis.get("threat_points", 0)
    if cmd_points > 0:
        score += cmd_points
        reasons.extend(command_analysis.get("reasons", []))

    # 3. Frequency factor
    if recent_frequency >= 10:
        score += 25
        reasons.append(f"High Frequency: IP initiated {recent_frequency} events in short observation window (+25)")
    elif recent_frequency >= 4:
        score += 15
        reasons.append(f"Moderate Frequency: Sustained connection burst of {recent_frequency} events (+15)")

    # 4. Auth failures
    if is_auth_failure:
        score += 15
        reasons.append("Authentication Failure: Credential rejection recorded (+15)")

    # 5. Targeted services count (horizontal reconnaissance)
    if targeted_services_count >= 3:
        score += 25
        reasons.append(f"Cross-Service Reconnaissance: Attacker traversed {targeted_services_count} distinct honeypot services (+25)")
    elif targeted_services_count == 2:
        score += 10
        reasons.append("Multi-Service Probing: Attacker probed 2 distinct decoy services (+10)")

    # 6. ML Anomaly Detection contribution
    if is_anomaly:
        score += 20
        reasons.append(f"AI Isolation Forest Anomaly: Event behavior deviates significantly from baseline (Anomaly Score: {anomaly_score:.2f}) (+20)")

    # 7. ML Classifier Category boost
    if classifier_category in ["SSH Brute-Force", "Port Scanning", "Suspicious Shell Command", "HTTP Probing"]:
        if classifier_confidence > 0.8:
            score += 10
            reasons.append(f"AI Random Forest: Confirmed attack vector '{classifier_category}' with {classifier_confidence*100:.1f}% confidence (+10)")

    # Clamp score to 0 - 100
    final_score = round(min(100.0, max(0.0, score)), 1)

    # Severity classification:
    # 0–24: Low
    # 25–49: Medium
    # 50–74: High
    # 75–100: Critical
    if final_score >= 75.0:
        severity = "Critical"
    elif final_score >= 50.0:
        severity = "High"
    elif final_score >= 25.0:
        severity = "Medium"
    else:
        severity = "Low"

    return {
        "threat_score": final_score,
        "severity": severity,
        "reasons": reasons
    }
