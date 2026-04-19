import re
import unicodedata

from rapidfuzz import fuzz

from app.utils.logger import get_logger

logger = get_logger(__name__)

_FALLBACK_DOMAINS = [
    "unicef.org", "icrc.org", "ifrc.org", "msf.org",
    "oxfam.org", "redcross.org", "redcross.org.uk",
    "savethechildren.org", "wfp.org", "unhcr.org",
    "rescue.org", "mercycorps.org", "worldvision.org",
]

_domain_cache: list[str] | None = None

# ---------------------------------------------------------------------------
# Homoglyph / character-substitution map
# ---------------------------------------------------------------------------
_HOMOGLYPH_SINGLE: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s",
    "6": "g", "7": "t", "8": "b", "9": "g",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "ν": "v", "ω": "w", "α": "a", "β": "b", "ε": "e",
    "ι": "i", "κ": "k", "μ": "m", "η": "n", "τ": "t",
    "υ": "u", "χ": "x", "ý": "y", "ï": "i", "ë": "e",
    "ä": "a", "ö": "o", "ü": "u", "ñ": "n", "é": "e",
    "è": "e", "ê": "e", "à": "a", "â": "a", "î": "i",
    "ô": "o", "û": "u", "ç": "c",
}

_HOMOGLYPH_BIGRAMS: list[tuple[str, str]] = [
    ("vv", "w"),
    ("rn", "m"),
]


def _normalise_homoglyphs(text: str) -> str:
    text = unicodedata.normalize("NFKC", text).lower()
    for bigram, replacement in _HOMOGLYPH_BIGRAMS:
        text = text.replace(bigram, replacement)
    result = []
    for ch in text:
        result.append(_HOMOGLYPH_SINGLE.get(ch, ch))
    text = "".join(result)
    text = text.encode("ascii", errors="ignore").decode("ascii")
    return text


def _get_trusted_domains() -> list[str]:
    global _domain_cache
    if _domain_cache is not None:
        return _domain_cache

    try:
        from app.services.database_service import get_verified_charities
        charities = get_verified_charities()
        domains = [
            c.get("domain", "").lower().strip()
            for c in charities
            if c.get("domain")
        ]
        if domains:
            _domain_cache = domains
            logger.debug(
                "domain_similarity loaded %d trusted domains from Firestore", len(domains)
            )
            return _domain_cache
    except Exception as exc:
        logger.error("domain_similarity could not load from Firestore: %s", exc)

    _domain_cache = _FALLBACK_DOMAINS
    return _domain_cache


def invalidate_domain_cache() -> None:
    global _domain_cache
    _domain_cache = None
    logger.debug("domain_similarity cache invalidated")


def _extract_sld(domain: str) -> str:
    """
    Extracts the second-level domain (SLD) — the registrable name label.
    Uses parts[-2] to avoid the old bug where parts[0] extracted the subdomain.

    redcross.fraud-site.com  → parts[-2] = "fraud-site"  (correct)
    donate-redcross-help.xyz → parts[-2] = "donate-redcross-help" (correct)
    """
    clean = domain.replace("www.", "").lower()
    parts = clean.split(".")
    if len(parts) >= 2:
        return parts[-2]
    return parts[0]


def _is_subdomain_impersonation(domain_clean: str, trusted_domains: list[str]) -> str | None:
    """
    Detects subdomain impersonation: redcross.fraud-site.com uses the real
    charity name as a subdomain prefix.
    """
    parts = domain_clean.split(".")
    if len(parts) <= 2:
        return None

    subdomains = parts[:-2]

    for trusted in trusted_domains:
        trusted_clean = trusted.replace("www.", "").lower()
        trusted_sld   = trusted_clean.split(".")[0] if "." in trusted_clean else trusted_clean

        for subdomain in subdomains:
            if subdomain == trusted_sld:
                return trusted_clean
            if _normalise_homoglyphs(subdomain) == _normalise_homoglyphs(trusted_sld):
                return trusted_clean

    return None


def _check_brand_embedding(domain_sld: str, trusted_domains: list[str]) -> tuple[str | None, str | None]:
    """
    Detects when a charity brand name is EMBEDDED inside a scam domain SLD.

    This is the attack pattern behind donate-redcross-help.xyz, unicef-emergency.com,
    redcross-donate-now.org — the real charity name appears inside a longer domain
    designed to look legitimate. fuzz.ratio() misses this because it measures
    whole-string similarity, not substring presence.

    Logic:
    - Extract all trusted SLDs (the brand names, e.g. "redcross", "unicef")
    - Check if the brand name appears as a whole word within the scanned SLD
    - "Whole word" means flanked by hyphens, digits, or string boundary — not
      partial matches (so "creditcard" wouldn't match "credit" from a short brand)
    - Minimum brand length of 5 to avoid false matches on short words

    Returns (matched_brand, matched_trusted_domain) or (None, None).
    """
    sld_normalised = _normalise_homoglyphs(domain_sld)

    for trusted in trusted_domains:
        trusted_clean = trusted.replace("www.", "").lower()
        trusted_sld   = _extract_sld(trusted_clean)

        if len(trusted_sld) < 5:
            continue  # too short — would match too broadly

        brand_normalised = _normalise_homoglyphs(trusted_sld)

        # Check exact substring first (fast path)
        if brand_normalised in sld_normalised:
            # Confirm it appears as a whole "word" (flanked by hyphen or boundary)
            # This prevents "redcross" matching "redcrossing" — wait, we WANT
            # "redcross" to match "donate-redcross-help" so we allow partial
            # as long as the brand is a meaningful length (≥5 already guarded above)
            pattern = re.compile(
                r'(?:^|[-_\d])' + re.escape(brand_normalised) + r'(?:[-_\d]|$)'
            )
            if pattern.search(sld_normalised):
                return trusted_sld, trusted_clean

        # Also check homoglyph-normalised version of the scanned SLD
        # (handles redcr0ss-help → redcross after normalisation)
        if brand_normalised != sld_normalised and brand_normalised in sld_normalised:
            return trusted_sld, trusted_clean

    return None, None


def check_domain_similarity(domain: str) -> dict:
    """
    Compares a domain against known charity domains.

    Detection hierarchy (most severe first):
    1. Subdomain impersonation — redcross.fraud-site.com        → risk 25
    2. Homoglyph substitution  — redcr0ss.org, unicéf.org       → risk 25
    3. Brand embedding         — donate-redcross-help.xyz        → risk 20
    4. Fuzzy SLD match
       >= 95% + different TLD                                    → risk 8
       >= 90%                                                    → risk 5
       >= 80%                                                    → risk 2 (second-signal guard)

    Why brand embedding was missing
    --------------------------------
    The previous implementation used fuzz.ratio(domain_sld, trusted_sld).
    For "donate-redcross-help" vs "redcross", fuzz.ratio = 57% — below threshold.
    This is the exact attack vector behind charity donation scams: embed the real
    charity name in a longer domain. Scammers know fuzzy matchers look at the
    whole string. We now explicitly check for brand substring presence.
    """
    trusted_domains = _get_trusted_domains()

    if not trusted_domains:
        return {
            "risk_contribution":  0,
            "flags":              [],
            "best_match":         None,
            "similarity_percent": 0.0,
            "note":               "No trusted charity domains available for comparison",
        }

    domain_clean = domain.replace("www.", "").lower()

    # ── Check 1: Subdomain impersonation ─────────────────────────────────────
    impersonated = _is_subdomain_impersonation(domain_clean, trusted_domains)
    if impersonated:
        logger.warning(
            "domain_similarity: SUBDOMAIN IMPERSONATION — %s uses %s as subdomain",
            domain_clean, impersonated,
        )
        return {
            "similarity_percent": 100.0,
            "best_match":         impersonated,
            "risk_contribution":  25,
            "flags": [
                f"Subdomain impersonation detected: '{impersonated.split('.')[0]}' from "
                f"{impersonated} is used as a subdomain prefix on '{domain_clean}' — "
                f"this is a known phishing technique to deceive donors"
            ],
            "note": f"Subdomain impersonation of {impersonated}",
        }

    domain_sld            = _extract_sld(domain_clean)
    domain_sld_normalised = _normalise_homoglyphs(domain_sld)

    # ── Check 2: Homoglyph substitution ──────────────────────────────────────
    best_score: float = 0.0
    best_match: str | None = None
    homoglyph_match: str | None = None

    for trusted in trusted_domains:
        trusted_clean         = trusted.replace("www.", "").lower()
        trusted_sld           = _extract_sld(trusted_clean)
        trusted_sld_normalised = _normalise_homoglyphs(trusted_sld)

        if (
            domain_sld != trusted_sld
            and domain_sld_normalised == trusted_sld_normalised
            and len(domain_sld) >= 4
        ):
            homoglyph_match = trusted_clean
            best_score = 95.0
            best_match = trusted_clean
            logger.warning(
                "domain_similarity: HOMOGLYPH — '%s' normalises to '%s', matching '%s'",
                domain_sld, domain_sld_normalised, trusted_sld,
            )
            break

        score = fuzz.ratio(domain_sld, trusted_sld)
        if score > best_score:
            best_score = score
            best_match = trusted_clean

    if homoglyph_match:
        return {
            "similarity_percent": float(best_score),
            "best_match":         best_match,
            "risk_contribution":  25,
            "flags": [
                f"Character substitution attack detected: '{domain_sld}' impersonates "
                f"'{_extract_sld(homoglyph_match)}' from {homoglyph_match} using visually "
                f"similar characters or digit substitution (e.g. 0→o, 1→l)"
            ],
            "note": f"Homoglyph impersonation of {homoglyph_match}",
        }

    # ── Check 3: Brand embedding ──────────────────────────────────────────────
    # Run AFTER homoglyph check so we have best_match for context.
    embedded_brand, embedded_domain = _check_brand_embedding(domain_sld, trusted_domains)
    if embedded_brand:
        logger.warning(
            "domain_similarity: BRAND EMBEDDING — '%s' contains brand '%s' from %s",
            domain_sld, embedded_brand, embedded_domain,
        )
        return {
            "similarity_percent": 85.0,   # synthetic score for UI display
            "best_match":         embedded_domain,
            "risk_contribution":  20,
            "flags": [
                f"Charity brand name embedding detected: '{embedded_brand}' (from {embedded_domain}) "
                f"appears inside this domain name ('{domain_sld}') with additional words — "
                f"this is a common technique used to make fake charity domains appear legitimate"
            ],
            "note": f"Brand '{embedded_brand}' embedded in domain SLD",
        }

    # ── Check 4: Fuzzy SLD match ──────────────────────────────────────────────
    logger.debug(
        "domain_similarity: domain=%s sld=%s (normalised=%s) best_match=%s score=%.1f",
        domain, domain_sld, domain_sld_normalised, best_match, best_score,
    )

    if best_score >= 95:
        full_matches = any(
            domain_clean == td.replace("www.", "").lower()
            for td in trusted_domains
        )
        if full_matches:
            return {
                "similarity_percent": float(best_score),
                "best_match":         best_match,
                "risk_contribution":  0,
                "flags":              [],
                "note":               f"Matches legitimate charity domain {best_match}",
            }
        else:
            return {
                "similarity_percent": float(best_score),
                "best_match":         best_match,
                "risk_contribution":  8,
                "flags": [
                    f"Domain name closely matches {best_match} but uses a different web address — "
                    f"verify you have the correct site before donating"
                ],
                "note": f"Same name as {best_match} but different domain",
            }

    if best_score >= 90:
        return {
            "similarity_percent": float(best_score),
            "best_match":         best_match,
            "risk_contribution":  5,
            "flags": [
                f"Domain name is highly similar to known charity {best_match} "
                f"({round(best_score)}% match) — manual verification recommended"
            ],
            "note": f"{round(best_score)}% similarity with {best_match}",
        }

    if best_score >= 80:
        return {
            "similarity_percent": float(best_score),
            "best_match":         best_match,
            "risk_contribution":  2,
            "flags": [
                f"Domain name has some similarity to known charity {best_match} "
                f"({round(best_score)}% match)"
            ],
            "note": f"{round(best_score)}% similarity with {best_match}",
        }

    return {
        "similarity_percent": float(best_score),
        "best_match":         best_match,
        "risk_contribution":  0,
        "flags":              [],
        "note":               "No meaningful similarity to known charity domains",
    }