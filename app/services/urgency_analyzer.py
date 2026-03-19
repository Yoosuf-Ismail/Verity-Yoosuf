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

# All categories with their weights (higher = more suspicious)
ALL_CATEGORIES = [
    (URGENCY_PHRASES,     'Urgency',                1.5),
    (DONATION_PRESSURE,   'Donation pressure',      2.0),
    (EMOTIONAL_PHRASES,   'Emotional manipulation', 1.2),
    (THREAT_PHRASES,      'Threat/fear tactic',     1.8),
    (LEGITIMACY_PHRASES,  'Fake legitimacy',        1.0),
]

def analyze_urgency(text: str) -> dict:
    if not text:
        return {
            'urgency_score': 0,
            'risk_contribution': 0,
            'detected_phrases': [],
            'categories_hit': [],
            'flags': []
        }

    text_lower      = text.lower()
    detected        = []
    categories_hit  = []
    weighted_score  = 0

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
    raw_risk = min(25, int(weighted_score * 1.5) + category_bonus)

    flags = []
    if detected:
        total = len(detected)
        cats  = num_categories
        flags.append(
            f'Found {total} manipulation phrase(s) across {cats} categor{"ies" if cats > 1 else "y"}'
        )
        if num_categories >= 3:
            flags.append('Multiple manipulation categories detected — strong scam signal')

    return {
        'urgency_score': len(detected),
        'weighted_score': round(weighted_score, 1),
        'categories_hit': categories_hit,
        'detected_phrases': detected[:20],
        'risk_contribution': raw_risk,
        'flags': flags
    }