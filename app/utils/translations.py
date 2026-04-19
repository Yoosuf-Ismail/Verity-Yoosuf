"""
Translation architecture
========================
The backend emits STABLE CODES only — no translated sentences.
All human-readable text lives in frontend JSON files (e.g. en.json, si.json).

Backend sends:
    verdict_code          → e.g. "HIGH_RISK"
    charity_context_code  → e.g. "alternative"
    flag_codes            → e.g. ["new_ssl_cert", "payment_pressure"]
    flag_details          → e.g. {"new_ssl_cert": {"cert_age_days": 5}}
    disclaimer_code       → e.g. "standard"
    human_summary_code    → e.g. "high_risk"
    human_summary_params  → e.g. {"count": 3, "score": 82}

Frontend reads the code, looks up its translation file, interpolates params.
Adding a new language = add a new frontend JSON file only. Backend unchanged.
"""


# ---------------------------------------------------------------------------
# Stable verdict codes  (4-tier)
# ---------------------------------------------------------------------------

class VerdictCode:
    HIGH_RISK     = "HIGH_RISK"
    SUSPICIOUS    = "SUSPICIOUS"
    LOW_RISK      = "LOW_RISK"
    VERY_LOW_RISK = "VERY_LOW_RISK"

    # Legacy alias kept so any existing DB documents that stored "SAFE" still
    # deserialise correctly.  New scans never emit this value.
    SAFE = "VERY_LOW_RISK"


# ---------------------------------------------------------------------------
# Stable charity context codes
# ---------------------------------------------------------------------------

class CharityContextCode:
    VERIFIED    = "verified"
    ALTERNATIVE = "alternative"
    SUGGESTION  = "suggestion"
    NONE        = "none"


# ---------------------------------------------------------------------------
# Stable human summary codes
# ---------------------------------------------------------------------------

class SummaryCode:
    VERIFIED         = "verified"
    VERY_LOW_RISK    = "very_low_risk"       # was SAFE_CLEAN
    VERY_LOW_INCOMPLETE = "very_low_incomplete"  # was SAFE_INCOMPLETE
    VERY_LOW_MINOR   = "very_low_minor"      # was SAFE_MINOR
    LOW_RISK         = "low_risk"            # NEW
    SUSPICIOUS       = "suspicious"          # params: {count}
    HIGH_RISK        = "high_risk"           # params: {count, score}

    # Legacy aliases — kept so old call-sites in scan_routes.py don't break
    # before they are updated to use the new names.
    SAFE_CLEAN      = "very_low_risk"
    SAFE_INCOMPLETE = "very_low_incomplete"
    SAFE_MINOR      = "very_low_minor"


# ---------------------------------------------------------------------------
# Stable disclaimer codes
# ---------------------------------------------------------------------------

class DisclaimerCode:
    STANDARD = "standard"
    PARTIAL  = "partial"        # params: {modules} — appended when modules failed


# ---------------------------------------------------------------------------
# Supported language codes — used for request validation only.
# No translated strings live here.
# ---------------------------------------------------------------------------

SUPPORTED_LANGUAGES = ["en", "si"]


def is_supported_language(lang: str) -> bool:
    return lang in SUPPORTED_LANGUAGES