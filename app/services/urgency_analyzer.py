import os

from app.utils.logger import get_logger

logger = get_logger(__name__)

_MODEL_PATH = os.path.join(os.path.dirname(__file__), "urgency_model.pkl")
_model = None


def _load_model():
    global _model
    if _model is not None:
        return _model
    if os.path.exists(_MODEL_PATH):
        try:
            import joblib
            _model = joblib.load(_MODEL_PATH)
            logger.info("Urgency ML model loaded from %s", _MODEL_PATH)
        except Exception as exc:
            logger.warning("Could not load urgency ML model: %s", exc)
            _model = None
    return _model


# "donate now" removed — standard CTA button on every legitimate charity site.
# URGENCY_MIN_PHRASES = 2 means a single "urgent" doesn't fire alone.
URGENCY_PHRASES = [
    "act now", "urgent", "emergency appeal", "limited time",
    "time is running out", "last chance", "today only", "24 hours",
    "deadline", "don't wait", "before it's too late",
]

PAYMENT_PRESSURE_PHRASES = [
    "send money", "wire transfer", "western union", "moneygram",
    "bitcoin donation", "crypto donation", "cryptocurrency", "gift card",
    "pay now", "direct transfer", "cash only", "zelle", "venmo",
]

EMOTIONAL_MANIPULATION_PHRASES = [
    "children are dying", "people are starving", "only you can save",
    "lives depend on you", "you are their only hope", "don't let them die",
    "innocent victims", "babies are dying", "act before it's too late",
]

FALSE_LEGITIMACY_PHRASES = [
    "100% goes to", "zero admin fees", "government approved",
    "no questions asked", "guaranteed results", "certified charity",
    "officially registered", "un approved", "verified by",
]

CATEGORY_WEIGHTS = {
    "urgency":          {"max": 10, "per_phrase": 3},
    "payment_pressure": {"max": 12, "per_phrase": 4},
    "emotional":        {"max": 8,  "per_phrase": 3},
    "false_legitimacy": {"max": 8,  "per_phrase": 3},
}

URGENCY_MIN_PHRASES = 2

# Payment methods that are exclusively fraud — no legitimate charity uses these.
STRONG_PAYMENT_SIGNALS = {"western union", "moneygram", "gift card"}


def _build_payment_flag(detected_phrases: list[str]) -> str:
    has_strong = any(p in STRONG_PAYMENT_SIGNALS for p in detected_phrases)
    has_wire   = "wire transfer" in detected_phrases
    phrases_str = ", ".join(detected_phrases[:3])

    if has_strong:
        return (
            f"High-risk payment instructions found: {phrases_str} — "
            f"Western Union, MoneyGram, and gift card payments are used exclusively "
            f"in fraud. No legitimate charity accepts these. "
            f"(Source: FTC, UK Charity Commission, ACNC guidance)"
        )
    if has_wire and not has_strong:
        return (
            f"Wire or bank transfer instructions found — normal for large institutional "
            f"donations, but unusual if this page targets individual donors. "
            f"Verify the organisation before proceeding."
        )
    return (
        f"Unusual payment instructions found: {phrases_str} — "
        f"verify this is appropriate before donating"
    )


def _phrase_analysis(text: str, suppress_urgency: bool = False) -> dict:
    #Rule-based phrase detection.

    text_lower = text.lower()
    flags: list[str] = []
    categories_hit: dict = {}
    all_detected: list[str] = []
    total_risk: int = 0

    category_map = {
        "urgency":          URGENCY_PHRASES,
        "payment_pressure": PAYMENT_PRESSURE_PHRASES,
        "emotional":        EMOTIONAL_MANIPULATION_PHRASES,
        "false_legitimacy": FALSE_LEGITIMACY_PHRASES,
    }

    for category, phrases in category_map.items():
        detected = [p for p in phrases if p in text_lower]
        if not detected:
            continue

        # Urgency: require 2+ phrases AND not suppressed
        if category == "urgency":
            if len(detected) < URGENCY_MIN_PHRASES:
                logger.debug(
                    "urgency: skipping — %d phrase(s) (%s), minimum is %d",
                    len(detected), detected, URGENCY_MIN_PHRASES,
                )
                continue
            if suppress_urgency:
                logger.debug(
                    "urgency: suppressed for Firestore-confirmed site — %s", detected
                )
                continue

        weights = CATEGORY_WEIGHTS[category]
        capped  = min(len(detected) * weights["per_phrase"], weights["max"])
        categories_hit[category] = {"phrases": detected, "count": len(detected), "score": capped}
        all_detected.extend(detected)
        total_risk += capped

    if categories_hit.get("urgency"):
        flags.append(
            f"Urgency pressure language detected "
            f"({len(categories_hit['urgency']['phrases'])} phrase(s)) — "
            f"time pressure is a common tactic to prevent careful decision-making"
        )
    if categories_hit.get("payment_pressure"):
        flags.append(_build_payment_flag(categories_hit["payment_pressure"]["phrases"]))
    if categories_hit.get("emotional"):
        flags.append(
            f"Emotionally manipulative language detected "
            f"({len(categories_hit['emotional']['phrases'])} phrase(s))"
        )
    if categories_hit.get("false_legitimacy"):
        flags.append(
            f"Unverifiable legitimacy claims detected "
            f"({len(categories_hit['false_legitimacy']['phrases'])} phrase(s)) — "
            f"phrases like '100% goes to charity' cannot be independently verified"
        )

    return {
        "urgency_score":     len(all_detected),
        "detected_phrases":  all_detected[:15],
        "categories_hit":    categories_hit,
        "risk_contribution": min(30, total_risk),
        "flags":             flags,
        "method":            "phrase_matching",
    }


def _ml_analysis(text: str, model) -> dict | None:
    try:
        proba     = model.predict_proba([text])[0]
        classes   = model.classes_.tolist()
        scam_idx  = classes.index("scam")
        scam_prob = round(proba[scam_idx], 3)

        if scam_prob >= 0.85:
            risk, verdict = 20, "HIGH RISK"
        elif scam_prob >= 0.65:
            risk, verdict = 12, "SUSPICIOUS"
        elif scam_prob >= 0.45:
            risk, verdict = 6,  "UNCERTAIN"
        else:
            risk, verdict = 0,  "SAFE"

        flags = []
        if scam_prob >= 0.65:
            flags.append(f"ML classifier detected scam language patterns (confidence: {round(scam_prob * 100)}%)")

        return {
            "ml_verdict": verdict, "ml_scam_probability": scam_prob,
            "ml_risk": risk, "ml_flags": flags,
        }
    except Exception as exc:
        logger.warning("ML urgency prediction failed: %s", exc)
        return None


def analyze_urgency(text: str, suppress_urgency: bool = False) -> dict:
    #Analyses page text for scam urgency and payment pressure language.

    if not text:
        return {
            "urgency_score": 0, "detected_phrases": [], "categories_hit": {},
            "risk_contribution": 0, "flags": [], "method": "none",
        }

    phrase_result = _phrase_analysis(text, suppress_urgency=suppress_urgency)
    model         = _load_model()
    ml_result     = _ml_analysis(text, model) if model else None

    if ml_result:
        combined_risk  = max(phrase_result["risk_contribution"], ml_result["ml_risk"])
        combined_flags = phrase_result["flags"] + ml_result["ml_flags"]
        seen = set()
        unique_flags = [f for f in combined_flags if not (f in seen or seen.add(f))]

        return {
            "urgency_score":          phrase_result["urgency_score"],
            "detected_phrases":       phrase_result["detected_phrases"],
            "categories_hit":         phrase_result["categories_hit"],
            "risk_contribution":      min(30, combined_risk),
            "flags":                  unique_flags,
            "method":                 "ml_and_phrase",
            "ml_verdict":             ml_result["ml_verdict"],
            "ml_scam_probability":    ml_result["ml_scam_probability"],
        }

    return phrase_result