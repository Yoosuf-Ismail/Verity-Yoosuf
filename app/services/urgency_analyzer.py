# app/services/urgency_analyzer.py
# UPGRADED: Rule-based phrase detection + ML classifier combined

import os
import joblib

# ── ML Model loader ──
_model = None

def _load_ml_model():
    global _model
    if _model is None:
        model_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'ml', 'urgency_model.pkl'
        )
        if os.path.exists(model_path):
            _model = joblib.load(model_path)
    return _model

def predict_urgency(text: str) -> dict:
    model = _load_ml_model()
    if model is None:
        return {
            'ml_verdict': 'UNAVAILABLE',
            'ml_scam_probability': 0.0,
            'ml_risk_contribution': 0,
            'ml_confidence': 'none',
            'flags': ['ML model not found — run train_model.py first']
        }
    try:
        proba = model.predict_proba([text])[0]
        classes = model.classes_.tolist()
        scam_index = classes.index('scam')
        scam_probability = round(proba[scam_index], 3)

        if scam_probability >= 0.85:
            risk = 20
            verdict = 'HIGH RISK'
            confidence = 'high'
        elif scam_probability >= 0.65:
            risk = 12
            verdict = 'SUSPICIOUS'
            confidence = 'medium'
        elif scam_probability >= 0.45:
            risk = 6
            verdict = 'UNCERTAIN'
            confidence = 'low'
        else:
            risk = 0
            verdict = 'SAFE'
            confidence = 'high'

        flags = []
        if scam_probability >= 0.65:
            flags.append(
                f'ML classifier detected scam language patterns '
                f'(confidence: {round(scam_probability * 100)}%)'
            )

        return {
            'ml_verdict': verdict,
            'ml_scam_probability': scam_probability,
            'ml_risk_contribution': risk,
            'ml_confidence': confidence,
            'flags': flags
        }
    except Exception as e:
        return {
            'ml_verdict': 'ERROR',
            'ml_scam_probability': 0.0,
            'ml_risk_contribution': 0,
            'ml_confidence': 'none',
            'flags': [f'ML error: {str(e)}']
        }

# ── Category 1: Time pressure phrases ──
URGENCY_PHRASES = [
    'donate now', 'act now', 'act fast', 'limited time', 'urgent',
    'emergency', 'time is running out', 'last chance', 'deadline',
    'expires today', 'ends tonight', 'final hours', 'do not wait',
    'immediate action required', 'respond immediately', 'right now',
    'today only', 'hurry', 'act immediately', 'before it is too late'
]

# ── Category 2: Donation pressure phrases ──
DONATION_PRESSURE = [
    'send money', 'transfer funds', 'wire transfer', 'bitcoin donation',
    'crypto donation', 'send crypto', 'venmo', 'cash app', 'zelle',
    'western union', 'moneygram', 'gift card', 'send gift cards',
    'your donation is needed', 'we need your help financially',
    'financial support needed', 'monetary help', 'fund us', 'crowdfund',
    'pay now', 'complete payment', 'secure payment now'
]

# ── Category 3: Emotional manipulation phrases ──
EMOTIONAL_PHRASES = [
    'children are dying', 'people are starving', 'they need you',
    'only you can', 'you can save', 'lives depend on you',
    'do not let them down', 'be their hero', 'make a difference today',
    'innocent victims', 'desperate situation', 'no one else will help',
    'critical situation', 'they are suffering', 'in your hands',
    'you are their only hope', 'millions suffering'
]

# ── Category 4: Threat/fear phrases ──
THREAT_PHRASES = [
    'account suspended', 'account will be closed', 'verify your account',
    'action required', 'your account is at risk', 'unauthorized access',
    'confirm your identity', 'security alert', 'fraud detected',
    'you owe', 'legal action', 'penalty', 'fine', 'arrest',
    'tax refund pending', 'claim your refund', 'you have won',
    'prize pending', 'reward waiting', 'claim now'
]

# ── Category 5: Fake legitimacy phrases ──
LEGITIMACY_PHRASES = [
    'certified charity', '100% goes to', 'zero admin fees',
    'government approved', 'un registered', 'officially recognised',
    'verified organisation', 'tax deductible', 'full transparency',
    'we promise', 'trust us', 'guaranteed', 'no questions asked'
]

ALL_CATEGORIES = [
    (URGENCY_PHRASES,    'Urgency',                1.5),
    (DONATION_PRESSURE,  'Donation pressure',      2.0),
    (EMOTIONAL_PHRASES,  'Emotional manipulation', 1.2),
    (THREAT_PHRASES,     'Threat/fear tactic',     1.8),
    (LEGITIMACY_PHRASES, 'Fake legitimacy',        1.0),
]

def analyze_urgency(text: str) -> dict:
    if not text:
        return {
            'urgency_score': 0,
            'risk_contribution': 0,
            'detected_phrases': [],
            'categories_hit': [],
            'ml_result': None,
            'flags': []
        }

    text_lower     = text.lower()
    detected       = []
    categories_hit = []
    weighted_score = 0

    # ── LAYER 1: Rule-based phrase detection ──
    for phrase_list, category_name, weight in ALL_CATEGORIES:
        found_in_category = []
        for phrase in phrase_list:
            if phrase in text_lower:
                found_in_category.append(phrase)
                detected.append(phrase)
                weighted_score += weight

        if found_in_category:
            categories_hit.append({
                'category': category_name,
                'phrases_found': found_in_category,
                'count': len(found_in_category)
            })

    num_categories = len(categories_hit)
    category_bonus = (num_categories - 1) * 3 if num_categories > 1 else 0
    rule_risk = min(25, int(weighted_score * 1.5) + category_bonus)

    flags = []
    if detected:
        total = len(detected)
        cats  = num_categories
        flags.append(
            f'Found {total} manipulation phrase(s) across '
            f'{cats} categor{"ies" if cats > 1 else "y"}'
        )
        if num_categories >= 3:
            flags.append(
                'Multiple manipulation categories detected — strong scam signal'
            )

    # ── LAYER 2: ML classifier ──
    try:
        ml_result = predict_urgency(text)
        ml_risk   = ml_result.get('ml_risk_contribution', 0)
        flags    += ml_result.get('flags', [])
    except Exception as e:
        ml_result = {'ml_verdict': 'ERROR', 'ml_risk_contribution': 0, 'flags': []}
        ml_risk   = 0

    # ── Combine both layers ──
    total_risk = min(30, rule_risk + ml_risk)

    return {
        'urgency_score':     len(detected),
        'weighted_score':    round(weighted_score, 1),
        'categories_hit':    categories_hit,
        'detected_phrases':  detected[:20],
        'ml_result':         ml_result,
        'risk_contribution': total_risk,
        'flags':             flags
    }