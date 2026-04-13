"""
Translations for scan result messages.
Supports: en (English), si (Sinhala)
"""

_TRANSLATIONS: dict[str, dict] = {

    "en": {
        "verdict": {
            "HIGH RISK":   "This website shows multiple scam indicators. Do not donate.",
            "SUSPICIOUS":  "This website has suspicious characteristics. Proceed with caution.",
            "SAFE":        "No major red flags detected. Basic verification still recommended.",
        },
        "charity_context": {
            "verified":    "This is a verified charity in our database.",
            "alternative": "This site appears risky. Consider these verified alternatives:",
            "suggestion":  "We suggest checking these verified charities instead:",
        },
        "disclaimer": (
            "Verity provides risk-based guidance only. Results are not legal or financial "
            "advice, and do not constitute official accreditation of any charity. "
            "Always verify independently before donating."
        ),
    },

    "si": {
        "verdict": {
            "HIGH RISK":   "මෙම වෙබ් අඩවිය වංචා ලකුණු කිහිපයක් පෙන්වයි. පරිත්‍යාග නොකරන්න.",
            "SUSPICIOUS":  "මෙම වෙබ් අඩවිය සැකසහිත ලක්ෂණ ඇත. ප්‍රවේශමෙන් ඉදිරියට යන්න.",
            "SAFE":        "ප්‍රධාන අනතුරු ලකුණු හමු නොවීය. මූලික සත්‍යාපනය නිර්දේශ කෙරේ.",
        },
        "charity_context": {
            "verified":    "මෙය අපගේ දත්ත ගබඩාවේ සත්‍යාපිත පුණ්‍යායතනයකි.",
            "alternative": "මෙම අඩවිය අවදානම් ලෙස පෙනේ. මෙම සත්‍යාපිත විකල්ප සලකා බලන්න:",
            "suggestion":  "ඒ වෙනුවට මෙම සත්‍යාපිත පුණ්‍යායතන පරීක්ෂා කිරීමට අපි යෝජනා කරමු:",
        },
        "disclaimer": (
            "Verity අවදානම් මත පදනම් වූ මඟ පෙන්වීමක් පමණක් සපයයි. "
            "ප්‍රතිඵල නීතිමය හෝ මූල්‍ය උපදෙස් නොවේ. "
            "පරිත්‍යාග කිරීමට පෙර සෑම විටම ස්වාධීනව සත්‍යාපනය කරන්න."
        ),
    },
}

SUPPORTED_LANGUAGES = list(_TRANSLATIONS.keys())  # ["en", "si"]


def get_translations(lang: str) -> dict:
    """
    Returns the translation dictionary for the given language code.
    Falls back to English if the requested language is not supported.

    Args:
        lang: 'en' or 'si'

    Returns:
        Translation dict with keys: verdict, charity_context, disclaimer
    """
    return _TRANSLATIONS.get(lang, _TRANSLATIONS["en"])