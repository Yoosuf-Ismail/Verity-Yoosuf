URGENCY_PHRASES = [
    'donate now', 'urgent', 'emergency', 'act fast', 'limited time',
    'send money immediately', 'help now', 'critical', 'desperate',
    'children are dying', 'only you can', 'last chance', 'time is running out'
]

def analyze_urgency(text: str) -> dict:
    if not text:
        return {'urgency_score': 0, 'risk_contribution': 0, 'detected_phrases': [], 'flags': []}

    text_lower = text.lower()
    detected = [phrase for phrase in URGENCY_PHRASES if phrase in text_lower]

    count = len(detected)
    if count >= 5:      risk = 20
    elif count >= 3:    risk = 12
    elif count >= 1:    risk = 5
    else:               risk = 0

    return {
        'urgency_score': count,
        'risk_contribution': risk,
        'detected_phrases': detected,
        'flags': [f'Found {count} urgency manipulation phrase(s)'] if count > 0 else []
    }