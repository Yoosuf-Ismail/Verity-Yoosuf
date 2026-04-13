import re

from app.utils.logger import get_logger

logger = get_logger(__name__)

# Charity / company registration number patterns
CHARITY_NUMBER_PATTERNS = [
    r'\bcharity\s*(no\.?|number|reg\.?|registration)?\s*:?\s*\d{6,8}\b',
    r'\bregistered\s+charity\s*\d{6,8}\b',
    r'\bregistration\s+number\s*:?\s*\d{6,8}\b',
    r'\bein\s*:?\s*\d{2}-\d{7}\b',
    r'\bcompany\s+no\.?\s*:?\s*\d{6,8}\b',
]

# Contact detail patterns
EMAIL_PATTERN = r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b'

PHONE_PATTERNS = [
    r'\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{3,5}[\s\-]?\d{3,5}',
    r'\b\d{3}[\s\-]\d{3}[\s\-]\d{4}\b',
    r'\b0\d{3}[\s\-]\d{6,8}\b',
    r'\b\(\d{3}\)\s?\d{3}[\s\-]\d{4}\b',
]

# Physical address indicators
ADDRESS_KEYWORDS = [
    'street', 'avenue', 'road', 'boulevard', 'lane', 'drive',
    'suite', 'floor', 'po box', 'p.o. box', 'postcode', 'zip code',
    'london', 'new york', 'washington', 'geneva', 'nairobi', 'amman',
]

# Social media / verifiability signals
SOCIAL_PATTERNS = [
    r'facebook\.com/',
    r'twitter\.com/',
    r'x\.com/',
    r'instagram\.com/',
    r'linkedin\.com/',
    r'youtube\.com/',
]

# Transparency language
TRANSPARENCY_TERMS = [
    'annual report', 'financial report', 'audited accounts',
    'board of directors', 'trustees', 'governance', 'accountability',
    'our mission', 'our impact', 'how we work', 'where your money goes',
    'privacy policy', 'terms of service', 'contact us', 'charity registration',
    'registered charity', 'tax exempt', 'ein number', 'company number',
    'registered number', 'safeguarding policy', 'complaints procedure',
    'gift aid', 'fundraising regulator',
    'strategic plan', 'theory of change',
    'independent auditor', 'financial statements',
]


def _get_org_info_weights() -> dict:
    # Loads org_info scoring weights from scoring_weights.json.
    # Falls back to hardcoded defaults if the file is unavailable.
    
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("org_info", {})
    except Exception:
        return {}


def check_org_info(text: str) -> dict:
    if not text:
        logger.debug("org_info_checker received empty text")
        return _empty_result()

    w = _get_org_info_weights()

    NO_INFO_PENALTY      = w.get("no_info_penalty",              5)
    SCORE_HIGH            = w.get("legitimacy_score_high",      -10)
    SCORE_MEDIUM          = w.get("legitimacy_score_medium",     -5)
    THRESHOLD_HIGH        = w.get("legitimacy_threshold_high",    6)
    THRESHOLD_MEDIUM      = w.get("legitimacy_threshold_medium",  3)

    text_lower = text.lower()
    flags: list[str] = []
    legitimacy_score: int = 0

    # 1. Charity / company registration numbers
    charity_numbers: list[str] = []
    for pattern in CHARITY_NUMBER_PATTERNS:
        matches = re.findall(pattern, text, re.IGNORECASE)
        charity_numbers.extend(matches)

    if charity_numbers:
        legitimacy_score += 3
        flags.append(
            f"Charity/company registration number detected "
            f"({len(charity_numbers)} found)"
        )

    # 2. Email addresses
    emails = re.findall(EMAIL_PATTERN, text)
    contact_emails = [
        e for e in emails
        if not any(skip in e for skip in ["noreply", "no-reply", "pixel", "cdn"])
    ]
    if contact_emails:
        legitimacy_score += 2
        flags.append(f"Contact email address found ({len(contact_emails)} address(es))")

    # 3. Phone numbers
    phones: list[str] = []
    for pattern in PHONE_PATTERNS:
        phones.extend(re.findall(pattern, text))

    if phones:
        legitimacy_score += 2
        flags.append(f"Phone number(s) found ({len(phones)} number(s))")

    # 4. Physical address indicators
    has_address = any(kw in text_lower for kw in ADDRESS_KEYWORDS)
    if has_address:
        legitimacy_score += 1
        flags.append("Physical address or location reference detected")

    # 5. Social media links
    social_hits = [p for p in SOCIAL_PATTERNS if re.search(p, text, re.IGNORECASE)]
    has_social  = bool(social_hits)
    if has_social:
        legitimacy_score += 1
        flags.append(f"Social media presence detected ({len(social_hits)} platform(s))")

    # 6. Transparency language
    transparency_found = [t for t in TRANSPARENCY_TERMS if t in text_lower]
    if transparency_found:
        legitimacy_score += min(2, len(transparency_found))
        flags.append(
            f"Transparency language detected: "
            f"{', '.join(transparency_found[:3])}"
        )

    # Risk contribution calculation
    if legitimacy_score >= THRESHOLD_HIGH:
        risk_contribution = SCORE_HIGH
    elif legitimacy_score >= THRESHOLD_MEDIUM:
        risk_contribution = SCORE_MEDIUM
    elif legitimacy_score == 0:
        risk_contribution = NO_INFO_PENALTY
        flags.append(
            "No verifiable organisational information found on this page"
        )
    else:
        risk_contribution = 0

    logger.debug(
        "org_info_checker: legitimacy_score=%d risk_contribution=%d",
        legitimacy_score, risk_contribution,
    )

    return {
        "charity_numbers_found":    charity_numbers[:5],
        "emails_found":             contact_emails[:5],
        "phones_found":             phones[:5],
        "has_address":              has_address,
        "has_social_links":         has_social,
        "transparency_terms_found": transparency_found[:5],
        "legitimacy_score":         legitimacy_score,
        "risk_contribution":        risk_contribution,
        "flags":                    flags,
    }


def _empty_result() -> dict:
    # Returns a neutral result when no text is available to analyse.
    return {
        "charity_numbers_found":    [],
        "emails_found":             [],
        "phones_found":             [],
        "has_address":              False,
        "has_social_links":         False,
        "transparency_terms_found": [],
        "legitimacy_score":         0,
        "risk_contribution":        0,
        "flags":                    ["No page content available for org info check"],
    }