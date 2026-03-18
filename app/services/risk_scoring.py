from datetime import datetime, timezone

def calculate_risk_score(ssl: dict, domain: dict, crypto: dict, urgency: dict) -> dict:
    ssl_score     = ssl.get('risk_contribution', 0)     # max 25
    domain_score  = domain.get('risk_contribution', 0)  # max 25
    crypto_score  = crypto.get('risk_contribution', 0)  # max 30
    urgency_score = urgency.get('risk_contribution', 0) # max 20

    raw_score = ssl_score + domain_score + crypto_score + urgency_score
    final_score = min(100, max(0, raw_score))

    if final_score >= 70:       verdict = 'HIGH RISK'
    elif final_score >= 40:     verdict = 'SUSPICIOUS'
    else:                       verdict = 'SAFE'

    all_flags = (
        ssl.get('flags', []) +
        domain.get('flags', []) +
        crypto.get('flags', []) +
        urgency.get('flags', [])
    )

    return {
        'score': final_score,
        'verdict': verdict,
        'flags': all_flags,
        'breakdown': {
            'ssl': ssl_score,
            'domain': domain_score,
            'crypto': crypto_score,
            'urgency': urgency_score,
        },
        'timestamp': datetime.now(timezone.utc).isoformat()
    }