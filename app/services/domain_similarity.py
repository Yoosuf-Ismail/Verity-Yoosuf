import re
import unicodedata

from rapidfuzz import fuzz

from app.utils.logger import get_logger

logger = get_logger(__name__)

# fallback list used when firestore is unavailable
_FALLBACK_DOMAINS = [
    "unicef.org", "icrc.org", "ifrc.org", "msf.org",
    "oxfam.org", "redcross.org", "redcross.org.uk",
    "savethechildren.org", "wfp.org", "unhcr.org",
    "rescue.org", "mercycorps.org", "worldvision.org",
]

# cached at module level so we only hit firestore once per process
_domain_cache: list[str] | None = None

# single character substitutions used in homoglyph attacks
# covers cyrillic lookalikes, greek letters, accented chars, and digit swaps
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

# two-character sequences that visually resemble a single letter
_HOMOGLYPH_BIGRAMS: list[tuple[str, str]] = [
    ("vv", "w"),
    ("rn", "m"),
]


def _normalise_homoglyphs(text: str) -> str:
    # normalise unicode first so composed chars are broken into base form
    text = unicodedata.normalize("NFKC", text).lower()
    # replace bigrams before single chars so we don't double-process
    for bigram, replacement in _HOMOGLYPH_BIGRAMS:
        text = text.replace(bigram, replacement)
    result = []
    for ch in text:
        result.append(_HOMOGLYPH_SINGLE.get(ch, ch))
    text = "".join(result)
    # strip anything that isn't plain ascii so comparisons are consistent
    text = text.encode("ascii", errors="ignore").decode("ascii")
    return text


def _get_trusted_domains() -> list[str]:
    global _domain_cache
    # return early if we already loaded the list this process lifetime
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
            logger.debug("domain_similarity loaded %d trusted domains from Firestore", len(domains))
            return _domain_cache
    except Exception as exc:
        logger.error("domain_similarity could not load from Firestore: %s", exc)

    # fall back to the hardcoded list if firestore failed or returned nothing
    _domain_cache = _FALLBACK_DOMAINS
    return _domain_cache


def invalidate_domain_cache() -> None:
    # force a fresh firestore fetch on the next similarity check
    global _domain_cache
    _domain_cache = None
    logger.debug("domain_similarity cache invalidated")


def _extract_sld(domain: str) -> str:
    # returns the second-level domain, so "donate.unicef.org" becomes "unicef"
    clean = domain.replace("www.", "").lower()
    parts = clean.split(".")
    if len(parts) >= 2:
        return parts[-2]
    return parts[0]


def _is_exact_trusted_domain(domain_clean: str, trusted_domains: list[str]) -> str | None:
    # returns the matched trusted domain if this is a direct hit, otherwise None
    for trusted in trusted_domains:
        trusted_clean = trusted.replace("www.", "").lower()
        if domain_clean == trusted_clean:
            return trusted_clean
    return None


def _is_subdomain_of_trusted(domain_clean: str, trusted_domains: list[str]) -> str | None:
    # checks if this domain is a legitimate subdomain of a trusted charity
    # shop.unicef.org should pass cleanly, not get flagged
    for trusted in trusted_domains:
        trusted_clean = trusted.replace("www.", "").lower()
        if domain_clean.endswith("." + trusted_clean):
            return trusted_clean
    return None


def _is_subdomain_impersonation(domain_clean: str, trusted_domains: list[str]) -> str | None:
    # detects when a scammer puts a real charity name as the subdomain
    # pattern looks like: unicef.give-now.com or redcross.donate-here.net
    parts = domain_clean.split(".")
    if len(parts) <= 2:
        return None

    subdomains = parts[:-2]

    for trusted in trusted_domains:
        trusted_clean = trusted.replace("www.", "").lower()
        trusted_sld   = trusted_clean.split(".")[0] if "." in trusted_clean else trusted_clean

        for subdomain in subdomains:
            # check both the raw subdomain and the homoglyph-normalised version
            if subdomain == trusted_sld:
                return trusted_clean
            if _normalise_homoglyphs(subdomain) == _normalise_homoglyphs(trusted_sld):
                return trusted_clean

    return None


def _check_brand_embedding(domain_sld: str, trusted_domains: list[str]) -> tuple[str | None, str | None]:
    # detects when a scammer wraps a real charity name with extra words
    # something like "unicef-donate" or "help-redcross-fund" in the SLD
    sld_normalised = _normalise_homoglyphs(domain_sld)

    for trusted in trusted_domains:
        trusted_clean    = trusted.replace("www.", "").lower()
        trusted_sld      = _extract_sld(trusted_clean)

        # skip very short brand names to avoid false positives on common words
        if len(trusted_sld) < 5:
            continue

        brand_normalised = _normalise_homoglyphs(trusted_sld)

        # exact SLD match is not embedding, it gets caught earlier as an exact match
        if sld_normalised == brand_normalised:
            continue

        if brand_normalised in sld_normalised:
            # require the brand to be bounded by a separator or start/end of string
            # so "unicorn" doesn't falsely match "unic" from some short brand
            pattern = re.compile(
                r"(?:^|[-_\d])" + re.escape(brand_normalised) + r"(?:[-_\d]|$)"
            )
            if pattern.search(sld_normalised):
                return trusted_sld, trusted_clean

    return None, None


def check_domain_similarity(domain: str, is_verified_charity: bool = False) -> dict:
    # compares the scanned domain against known trusted charity domains to detect
    # impersonation, homoglyph attacks, and brand embedding
    #
    # we skip similarity entirely for verified charities because running it
    # unconditionally caused real charity domains to get flagged against other
    # real charities in the trusted list
    #
    # example of the old bug: scanning redcross.org would produce
    #   similarity_percent = 100.0, best_match = "redcross.lk"
    #   flag: "Domain name closely matches redcross.lk but uses a different web address"
    # this was wrong because redcross.org is the canonical american red cross site,
    # and redcross.lk (sri lanka red cross) was also in the verified list, so
    # fuzz.ratio() returned 100 on the shared "redcross" second-level domain
    #
    # fix: if is_verified_charity is True, return a clean result immediately
    # without running any similarity logic — a domain already confirmed in the
    # verified charity database cannot be impersonating itself
    if is_verified_charity:
        logger.debug(
            "domain_similarity: skipping for verified charity domain %s", domain
        )
        return {
            "similarity_percent": 100.0,
            "best_match":         None,
            "risk_contribution":  0,
            "flags":              [],
            "note":               "Verified charity — similarity check skipped",
        }

    trusted_domains = _get_trusted_domains()

    if not trusted_domains:
        return {
            "risk_contribution": 0,
            "flags":             [],
            "best_match":        None,
            "similarity_percent": 0.0,
            "note":              "No trusted charity domains available for comparison",
        }

    domain_clean = domain.replace("www.", "").lower()

    # exact match means this domain is already a trusted charity domain
    exact_match = _is_exact_trusted_domain(domain_clean, trusted_domains)
    if exact_match:
        return {
            "similarity_percent": 100.0,
            "best_match":         exact_match,
            "risk_contribution":  0,
            "flags":              [],
            "note":               f"Exact match with trusted charity domain {exact_match}",
        }

    # genuine subdomain of a trusted domain, like shop.unicef.org
    trusted_parent = _is_subdomain_of_trusted(domain_clean, trusted_domains)
    if trusted_parent:
        return {
            "similarity_percent": 100.0,
            "best_match":         trusted_parent,
            "risk_contribution":  0,
            "flags":              [],
            "note":               f"Subdomain of trusted charity domain {trusted_parent}",
        }

    # subdomain impersonation, like unicef.scamsite.com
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

    best_score: float      = 0.0
    best_match: str | None = None
    homoglyph_match: str | None = None

    for trusted in trusted_domains:
        trusted_clean          = trusted.replace("www.", "").lower()
        trusted_sld            = _extract_sld(trusted_clean)
        trusted_sld_normalised = _normalise_homoglyphs(trusted_sld)

        # homoglyph or digit substitution attack
        # the raw SLDs differ but normalise to the same string, which means
        # someone swapped a letter for a lookalike character or digit
        if (
            domain_sld != trusted_sld
            and domain_sld_normalised == trusted_sld_normalised
            and len(domain_sld) >= 4
        ):
            homoglyph_match = trusted_clean
            best_score      = 95.0
            best_match      = trusted_clean
            logger.warning(
                "domain_similarity: HOMOGLYPH — '%s' normalises to '%s', matching '%s'",
                domain_sld, domain_sld_normalised, trusted_sld,
            )
            break

        # standard fuzzy score used for typosquatting detection below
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
                f"similar characters or digit substitution (0 for o, 1 for l, and so on)"
            ],
            "note": f"Homoglyph impersonation of {homoglyph_match}",
        }

    # brand embedding check, catches patterns like unicef-donate.com or help-redcross-fund.org
    embedded_brand, embedded_domain = _check_brand_embedding(domain_sld, trusted_domains)
    if embedded_brand:
        logger.warning(
            "domain_similarity: BRAND EMBEDDING — '%s' contains brand '%s' from %s",
            domain_sld, embedded_brand, embedded_domain,
        )
        return {
            "similarity_percent": 85.0,
            "best_match":         embedded_domain,
            "risk_contribution":  20,
            "flags": [
                f"Charity brand name embedding detected: '{embedded_brand}' (from {embedded_domain}) "
                f"appears inside this domain name ('{domain_sld}') with additional words — "
                f"this is a common technique used to make fake charity domains appear legitimate"
            ],
            "note": f"Brand '{embedded_brand}' embedded in domain SLD",
        }

    logger.debug(
        "domain_similarity: domain=%s sld=%s best_match=%s score=%.1f",
        domain, domain_sld, best_match, best_score,
    )

    # high fuzzy similarity, likely typosquatting with a one or two character difference
    if best_score >= 95:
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

    # still very close, worth flagging but lower confidence than the tier above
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

    # moderate similarity, could be coincidence but still worth surfacing
    if best_score >= 80:
        return {
            "similarity_percent": float(best_score),
            "best_match":         best_match,
            "risk_contribution":  5,
            "flags": [
                f"Domain name has some similarity to known charity {best_match} "
                f"({round(best_score)}% match)"
            ],
            "note": f"{round(best_score)}% similarity with {best_match}",
        }

    # nothing suspicious found, return clean result with the best score we saw
    return {
        "similarity_percent": float(best_score),
        "best_match":         best_match,
        "risk_contribution":  0,
        "flags":              [],
        "note":               "No meaningful similarity to known charity domains",
    }
