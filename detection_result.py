def create_detection_result(
    is_attack,
    risk_score,
    severity,
    attack_type,
    confidence,
    action,
    reason,
    matched_rules
):
    return {
        "is_attack": is_attack,
        "risk_score": risk_score,
        "severity": severity,
        "attack_type": attack_type,
        "confidence": confidence,
        "action": action,
        "reason": reason,
        "matched_rules": matched_rules
    }