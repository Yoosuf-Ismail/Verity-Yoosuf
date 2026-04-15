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
# Stable verdict codes
# ---------------------------------------------------------------------------

class VerdictCode:
    HIGH_RISK  = "HIGH_RISK"
    SUSPICIOUS = "SUSPICIOUS"
    SAFE       = "SAFE"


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

# ---------------------------------------------------------------------------
# Stable human summary codes
# ---------------------------------------------------------------------------

class SummaryCode:
    VERIFIED        = "verified"
    SAFE_CLEAN      = "safe_clean"
    SAFE_INCOMPLETE = "safe_incomplete"
    SAFE_MINOR      = "safe_minor"
    SUSPICIOUS      = "suspicious"   # params: {count}
    HIGH_RISK       = "high_risk"    # params: {count, score}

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