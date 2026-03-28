# app/services/risk_scoring.py — RISK SCORING ENGINE
# Combines results from ALL analysis modules into a final risk score

from datetime import datetime, timezone

def calculate_risk_score(ssl: dict, domain: dict, crypto: dict, urgency: dict,
                          url: dict = None, blacklist: dict = None) -> dict:

    ssl_score       = ssl.get('risk_contribution', 0)
    domain_score    = domain.get('risk_contribution', 0)
    crypto_score    = crypto.get('risk_contribution', 0)
    urgency_score   = urgency.get('risk_contribution', 0)
    url_score       = url.get('risk_contribution', 0) if url else 0
    blacklist_score = blacklist.get('risk_contribution', 0) if blacklist else 0

    raw_score   = ssl_score + domain_score + crypto_score + urgency_score + url_score + blacklist_score
    final_score = min(100, max(0, raw_score))

    # THRESHOLDS — calibrated for real world results
    # SAFE:        0  - 19  (legitimate sites like google, redcross)
    # SUSPICIOUS: 20 - 39  (borderline sites, some signals)
    # HIGH RISK:  40+       (clear scam indicators)
    if final_score >= 40:
        verdict = 'HIGH RISK'
    elif final_score >= 20:
        verdict = 'SUSPICIOUS'
    else:
        verdict = 'SAFE'

    # Determine confidence level
    modules_with_data = sum([
        ssl.get('has_ssl') is not None,
        domain.get('domain_age_days') is not None,
        True,  # crypto always runs
        True,  # urgency always runs
    ])
    confidence = 'high' if modules_with_data >= 3 else 'low'

    all_flags = (
        ssl.get('flags', []) +
        domain.get('flags', []) +
        crypto.get('flags', []) +
        urgency.get('flags', []) +
        (url.get('flags', []) if url else []) +
        (blacklist.get('flags', []) if blacklist else [])
    )

    messages = {
        'HIGH RISK':  'This website shows multiple scam indicators. Do not donate.',
        'SUSPICIOUS': 'This website has suspicious characteristics. Proceed with caution.',
        'SAFE':       'No major red flags detected. Basic verification still recommended.'
    }

    return {
        'score':           final_score,
        'verdict':         verdict,
        'verdict_message': messages[verdict],
        'confidence':      confidence,
        'flags':           all_flags,
        'breakdown': {
            'ssl':       ssl_score,
            'domain':    domain_score,
            'crypto':    crypto_score,
            'urgency':   urgency_score,
            'url':       url_score,
            'blacklist': blacklist_score,
        },
        'timestamp': datetime.now(timezone.utc).isoformat()
    }