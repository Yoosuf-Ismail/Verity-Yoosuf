import re
import requests

from app.utils.logger import get_logger

logger = get_logger(__name__)

CHARITY_NUMBER_PATTERNS = [
    r'\bcharity\s*(no\.?|number|reg\.?|registration)?\s*:?\s*\d{6,8}\b',
    r'\bregistered\s+charity\s*\d{6,8}\b',
    r'\bregistration\s+number\s*:?\s*\d{6,8}\b',
    r'\bein\s*:?\s*\d{2}-\d{7}\b',
    r'\bcompany\s+no\.?\s*:?\s*\d{6,8}\b',
]

_UK_CHARITY_NUMBER_RE = re.compile(
    r'(?:charity\s*(?:no\.?|number|reg\.?|registration)?\s*:?\s*|'
    r'registered\s+charity\s*|'
    r'registration\s+number\s*:?\s*|'
    r'company\s+no\.?\s*:?\s*)'
    r'(\d{6,8})\b',
    re.IGNORECASE,
)

_EIN_RE = re.compile(r'\bein\s*:?\s*\d{2}-\d{7}\b', re.IGNORECASE)

EMAIL_PATTERN = r'\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b'

PHONE_PATTERNS = [
    r'\+\d{1,3}[\s\-]?\(?\d{1,4}\)?[\s\-]?\d{3,5}[\s\-]?\d{3,5}',
    r'\b\d{3}[\s\-]\d{3}[\s\-]\d{4}\b',
    r'\b0\d{3}[\s\-]\d{6,8}\b',
    r'\b\(\d{3}\)\s?\d{3}[\s\-]\d{4}\b',
]

ADDRESS_STRUCTURED_PATTERN = re.compile(
    r'\b\d{1,5}[\s,]+(?:street|avenue|road|boulevard|lane|drive|suite|floor|'
    r'st\b|ave\b|rd\b|blvd\b)\b',
    re.IGNORECASE,
)
ADDRESS_STRUCTURAL_PATTERNS = [
    re.compile(r'\bpo\s*box\s+\d+\b', re.IGNORECASE),
    re.compile(r'\bp\.o\.\s*box\s+\d+\b', re.IGNORECASE),
    re.compile(r'\b[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}\b'),
    re.compile(r'\b\d{5}(?:-\d{4})?\b'),
]

SOCIAL_PATTERNS = [
    (r'facebook\.com/', 'facebook'),
    (r'twitter\.com/', 'twitter'),
    (r'x\.com/', 'x'),
    (r'instagram\.com/', 'instagram'),
    (r'linkedin\.com/', 'linkedin'),
    (r'youtube\.com/', 'youtube'),
]

TRANSPARENCY_TERMS_WEAK = [
    'annual report', 'financial statements', 'audited accounts',
    'independent auditor', 'safeguarding policy', 'complaints procedure',
    'gift aid', 'fundraising regulator', 'board of directors', 'trustees',
    'tax exempt', 'charity registration', 'registered charity',
]

UK_CHARITY_API = "https://api.charitycommission.gov.uk/register/api/charitydetails/{}"
UK_CHARITY_TIMEOUT = 4

_charity_cache: list[dict] | None = None


def _get_charities() -> list[dict]:
    global _charity_cache
    if _charity_cache is not None:
        return _charity_cache
    try:
        from app.services.database_service import get_verified_charities
        charities = get_verified_charities()
        if charities:
            _charity_cache = charities
            logger.debug("org_info: charity cache populated (%d entries)", len(charities))
            return _charity_cache
    except Exception as exc:
        logger.warning("org_info: could not load charity cache: %s", exc)
    return []


def invalidate_charity_cache() -> None:
    global _charity_cache
    _charity_cache = None
    logger.debug("org_info charity cache invalidated")


def _has_structured_address(text: str) -> bool:
    if ADDRESS_STRUCTURED_PATTERN.search(text):
        return True
    return any(p.search(text) for p in ADDRESS_STRUCTURAL_PATTERNS)


def _has_domain_matching_social(text: str, scanned_domain: str) -> bool:
    if not scanned_domain:
        return False
    domain_parts = scanned_domain.lower().replace("www.", "").split(".")
    org_name = domain_parts[0] if domain_parts else ""
    if len(org_name) < 3:
        return False
    text_lower = text.lower()
    for pattern, _ in SOCIAL_PATTERNS:
        for match in re.finditer(pattern, text_lower):
            handle = text_lower[match.end():match.end() + 60].split()[0] if text_lower[match.end():] else ""
            if org_name in handle:
                return True
    return False


def _is_uk_charity_number(raw_number: str) -> bool:
    if re.search(r'\d{2}-\d{7}', raw_number):
        return False
    if re.search(r'\d+-\d+', raw_number):
        return False

    return bool(_UK_CHARITY_NUMBER_RE.search(raw_number))


def _verify_uk_charity_number(raw_number: str) -> dict:
    number_match = re.search(r'\b(\d{6,8})\b(?!-)', raw_number)
    if not number_match:
        return {"legitimacy_bonus": 0, "risk_contribution": 0, "flag": None}

    number = number_match.group(1)
    try:
        response = requests.get(
            UK_CHARITY_API.format(number),
            timeout=UK_CHARITY_TIMEOUT,
            headers={"Accept": "application/json"},
        )
        if response.status_code == 200:
            data = response.json()
            name = data.get("charity_name") or data.get("name", "")
            status = (data.get("charity_status") or data.get("status", "")).lower()
            if status in ("registered", "active", ""):
                logger.debug("UK charity verified: %s → %s", number, name)
                return {
                    "legitimacy_bonus": 3,
                    "risk_contribution": 0,
                    "flag": f"Charity registration {number} verified with the UK Charity Commission ({name})",
                }
            return {
                "legitimacy_bonus": 0,
                "risk_contribution": 10,
                "flag": f"Charity number {number} belongs to a {status} charity ({name}) — no longer active",
            }
        if response.status_code == 404:
            return {
                "legitimacy_bonus": 0,
                "risk_contribution": 12,
                "flag": f"Charity number {number} could not be found in the UK Charity Commission register",
            }
        return {"legitimacy_bonus": 0, "risk_contribution": 0, "flag": None}
    except Exception as exc:
        logger.debug("UK charity API failed for %s: %s", number, exc)
        return {"legitimacy_bonus": 0, "risk_contribution": 0, "flag": None}


def _get_org_info_weights() -> dict:
    try:
        from app.services.risk_scoring import _load_weights
        return _load_weights().get("org_info", {})
    except Exception:
        return {}


def _email_domain_matches(email_domain: str, charity_domain: str) -> bool:
    if not email_domain or not charity_domain:
        return False
    email_domain = email_domain.lower().strip()
    charity_domain = charity_domain.lower().strip()
    if email_domain == charity_domain:
        return True
    if len(charity_domain) >= 6 and email_domain.endswith("." + charity_domain):
        return True
    return False


def _is_clean_email(email: str) -> bool:
    email = email.strip()
    if not email:
        return False

    lowered = email.lower()

    if lowered.startswith(("filler@", "example@", "test@", "sample@", "demo@")):
        return False

    if any(skip in lowered for skip in ["noreply", "no-reply", "donotreply", "pixel", "cdn"]):
        return False

    if not re.fullmatch(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}", email):
        return False

    local, domain = email.rsplit("@", 1)

    if ".." in email or domain.startswith(".") or domain.endswith("."):
        return False

    for part in domain.split("."):
        if len(part) > 24:
            return False

    if re.search(r"(home|about|contact|menu|donate|login|signup|register)$", domain, re.IGNORECASE):
        return False

    return True


def _normalise_and_filter_emails(emails: list[str]) -> list[str]:
    seen: set[str] = set()
    cleaned: list[str] = []

    for email in emails:
        candidate = email.strip().lower()
        if not _is_clean_email(candidate):
            continue
        if candidate in seen:
            continue
        seen.add(candidate)
        cleaned.append(candidate)

    return cleaned


def _cross_check_with_firestore(scanned_domain: str, emails_found: list[str]) -> dict:
    default = {
        "legitimacy_bonus": 0,
        "impersonation_flag": False,
        "impersonation_detail": None,
        "matched_charity": None,
    }

    if not scanned_domain:
        return default

    charities = _get_charities()
    if not charities:
        return default

    clean_scan = scanned_domain.lower().replace("www.", "").split(":")[0].strip()
    scan_parts = clean_scan.split(".")
    scan_root = ".".join(scan_parts[-2:]) if len(scan_parts) >= 2 else clean_scan

    by_domain: dict[str, dict] = {}
    for c in charities:
        cd = (c.get("domain") or "").lower().replace("www.", "").strip()
        if cd:
            by_domain[cd] = c

    record = by_domain.get(clean_scan)
    if not record:
        for charity_domain, charity_record in by_domain.items():
            if len(charity_domain) >= 6 and clean_scan.endswith("." + charity_domain):
                record = charity_record
                break

    if record:
        charity_domain = (record.get("domain") or "").lower().replace("www.", "").strip()
        email_ok = not emails_found
        for e in emails_found:
            e_domain = e.split("@")[1].lower() if "@" in e else ""
            if _email_domain_matches(e_domain, clean_scan) or _email_domain_matches(e_domain, charity_domain):
                email_ok = True
                break
        if email_ok:
            logger.debug("org_info: %s confirmed as %s", clean_scan, record.get("name"))
            return {
                "legitimacy_bonus": 5,
                "impersonation_flag": False,
                "impersonation_detail": None,
                "matched_charity": record.get("name"),
            }

    for email in emails_found:
        if "@" not in email:
            continue
        e_domain = email.split("@")[1].lower()

        for charity_domain, charity_record in by_domain.items():
            if not _email_domain_matches(e_domain, charity_domain):
                continue
            if _email_domain_matches(clean_scan, charity_domain):
                continue
            if _email_domain_matches(scan_root, charity_domain):
                continue

            detail = (
                f"Email on this page ({email}) belongs to "
                f"{charity_record.get('name', e_domain)}, but this site is at {clean_scan}"
            )
            logger.warning("org_info: impersonation — %s email on %s", e_domain, clean_scan)
            return {
                "legitimacy_bonus": 0,
                "impersonation_flag": True,
                "impersonation_detail": detail,
                "matched_charity": charity_record.get("name"),
            }

    return default


def check_org_info(text: str, scanned_domain: str = "") -> dict:
    if not text:
        logger.debug("org_info_checker received empty text")
        return _empty_result()

    w = _get_org_info_weights()
    NO_INFO_PENALTY = w.get("no_info_penalty", 8)
    IMPERSONATION_PENALTY = w.get("impersonation_penalty", 15)
    FIRESTORE_BONUS_HIGH = w.get("firestore_bonus_high", -8)
    FIRESTORE_BONUS_MED = w.get("firestore_bonus_med", -3)
    FIRESTORE_SCORE_HIGH = w.get("firestore_score_threshold", 5)

    text_lower = text.lower()
    flags: list[str] = []
    text_legitimacy_score: int = 0
    registry_risk: int = 0
    registry_bonus: int = 0

    charity_numbers: list[str] = []
    for pattern in CHARITY_NUMBER_PATTERNS:
        charity_numbers.extend(re.findall(pattern, text, re.IGNORECASE))

    if charity_numbers:
        text_legitimacy_score += 4
        count = len(charity_numbers)
        flags.append(
            f"{'A charity' if count == 1 else str(count) + ' charity'} "
            f"registration {'number' if count == 1 else 'numbers'} found on this page"
        )

        first_number = charity_numbers[0]
        if _is_uk_charity_number(first_number):
            uk = _verify_uk_charity_number(first_number)
            if uk["flag"]:
                flags.append(uk["flag"])
            registry_bonus = uk.get("legitimacy_bonus", 0)
            registry_risk = uk.get("risk_contribution", 0)
        else:
            logger.debug(
                "org_info: charity number '%s' is not UK format — skipping UK API check",
                first_number,
            )

    phones: list[str] = []
    for p in PHONE_PATTERNS:
        phones.extend(re.findall(p, text))
    if phones:
        text_legitimacy_score += 3
        count = len(phones)
        flags.append(
            f"{'A phone number' if count == 1 else str(count) + ' phone numbers'} found on this page"
        )

    raw_emails = re.findall(EMAIL_PATTERN, text)
    contact_emails = _normalise_and_filter_emails(raw_emails)

    if contact_emails:
        text_legitimacy_score += 2
        count = len(contact_emails)
        flags.append(
            f"{'An email address' if count == 1 else str(count) + ' email addresses'} found on this page"
        )
    elif raw_emails:
        logger.debug(
            "org_info: discarded %d malformed or non-contact email candidates",
            len(raw_emails),
        )

    has_address = _has_structured_address(text)
    if has_address:
        text_legitimacy_score += 2
        flags.append("A physical address is listed on this page")

    has_domain_social = _has_domain_matching_social(text, scanned_domain)
    if has_domain_social:
        text_legitimacy_score += 1
        flags.append("Social media presence linked to this organisation's name")

    weak_found = [t for t in TRANSPARENCY_TERMS_WEAK if t in text_lower]
    if weak_found:
        flags.append(
            f"Transparency language present on page ({', '.join(weak_found[:3])}) — "
            f"note: these terms can appear on any website and are not independently verified"
        )

    fs = _cross_check_with_firestore(scanned_domain, contact_emails)
    impersonation_flag = fs["impersonation_flag"]
    impersonation_detail = fs["impersonation_detail"]
    matched_charity = fs["matched_charity"]
    firestore_bonus = fs["legitimacy_bonus"]

    firestore_flags: list[str] = []
    if firestore_bonus > 0:
        text_legitimacy_score += firestore_bonus
        firestore_flags.append(
            f"Domain confirmed as a verified charity in our database ({matched_charity}) — "
            f"this is the primary basis for any risk reduction"
        )
    if impersonation_flag and impersonation_detail:
        firestore_flags.append(f"Possible impersonation detected: {impersonation_detail}")

    flags = firestore_flags + flags

    if impersonation_flag:
        risk_contribution = IMPERSONATION_PENALTY

    elif text_legitimacy_score == 0:
        risk_contribution = NO_INFO_PENALTY
        flags.append(
            "No contact details, registration number, or verifiable organisational "
            "information could be found on this page — legitimate charities always "
            "provide at least a contact email or phone number"
        )

    elif firestore_bonus > 0:
        if text_legitimacy_score >= (FIRESTORE_SCORE_HIGH + firestore_bonus):
            risk_contribution = FIRESTORE_BONUS_HIGH
        else:
            risk_contribution = FIRESTORE_BONUS_MED
        if registry_bonus > 0:
            risk_contribution -= 3

    else:
        risk_contribution = 0

    if registry_risk > 0:
        risk_contribution = max(risk_contribution, 0) + registry_risk

    risk_contribution = max(-12, min(risk_contribution, 20))

    logger.debug(
        "org_info: text_legitimacy=%d risk=%d firestore_confirmed=%s "
        "impersonation=%s matched=%s weak_terms=%d registry_risk=%d emails=%d(raw=%d)",
        text_legitimacy_score,
        risk_contribution,
        bool(firestore_bonus),
        impersonation_flag,
        matched_charity,
        len(weak_found),
        registry_risk,
        len(contact_emails),
        len(raw_emails),
    )

    return {
        "charity_numbers_found": charity_numbers[:5],
        "emails_found": contact_emails[:5],
        "phones_found": phones[:5],
        "has_address": has_address,
        "has_social_links": has_domain_social,
        "transparency_terms_found": weak_found[:5],
        "legitimacy_score": text_legitimacy_score,
        "risk_contribution": risk_contribution,
        "impersonation_flag": impersonation_flag,
        "matched_charity": matched_charity,
        "flags": flags,
    }


def _empty_result() -> dict:
    return {
        "charity_numbers_found": [],
        "emails_found": [],
        "phones_found": [],
        "has_address": False,
        "has_social_links": False,
        "transparency_terms_found": [],
        "legitimacy_score": 0,
        "risk_contribution": 0,
        "impersonation_flag": False,
        "matched_charity": None,
        "flags": ["Page content was not available for analysis"],
    }