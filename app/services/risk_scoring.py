# Combine results from different analysis modules to calculate a risk score

def calculate_risk_score(scan_data: dict) -> int:
    """
    Example function to calculate risk score.
    Input: dictionary containing results from modules (SSL, urgency, crypto)
    Output: risk score (0-100)
    """
    score = 0

    # Example weights
    if scan_data.get("ssl_flag"):
        score += 30
    if scan_data.get("urgency_score", 0) > 0:
        score += 40
    if scan_data.get("crypto_detected"):
        score += 30

    # Cap score at 100
    return min(score, 100)