import os

from app.utils.logger import get_logger

logger = get_logger(__name__)

# ML model (loaded only if urgency model exists)
_MODEL_PATH = os.path.join(os.path.dirname(__file__), "urgency_model.pkl")
_model = None


def _load_model():
    # Loads the trained ML model if available. Returns None if not found.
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


# Scam phrase categories
URGENCY_PHRASES = [
    "donate now", "act now", "urgent", "emergency appeal", "limited time",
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


def _phrase_analysis(text: str) -> dict:
    # Rule-based phrase detection across 4 scam language categories.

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
        if detected:
            weights = CATEGORY_WEIGHTS[category]
            capped  = min(len(detected) * weights["per_phrase"], weights["max"])
            categories_hit[category] = {
                "phrases": detected,
                "count":   len(detected),
                "score":   capped,
            }
            all_detected.extend(detected)
            total_risk += capped

    if categories_hit.get("urgency"):
        flags.append(
            f"Urgency pressure language detected "
            f"({len(categories_hit['urgency']['phrases'])} phrase(s)) — "
            f"scammers use time pressure to prevent careful thinking"
        )
    if categories_hit.get("payment_pressure"):
        phrases_str = ", ".join(categories_hit["payment_pressure"]["phrases"][:3])
        flags.append(
            f"Unusual payment method references detected: {phrases_str} — "
            f"legitimate charities do not request wire transfers or crypto"
        )
    if categories_hit.get("emotional"):
        flags.append(
            f"Emotional manipulation language detected "
            f"({len(categories_hit['emotional']['phrases'])} phrase(s)) — "
            f"common tactic in scam donation campaigns"
        )
    if categories_hit.get("false_legitimacy"):
        flags.append(
            f"False legitimacy claims detected "
            f"({len(categories_hit['false_legitimacy']['phrases'])} phrase(s)) — "
            f"phrases like '100% goes to charity' are unverifiable red flags"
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
    # ML model prediction using the trained urgency_model.pkl.

    try:
        proba = model.predict_proba([text])[0]
        classes = model.classes_.tolist()
        scam_idx = classes.index("scam")
        scam_prob = round(proba[scam_idx], 3)

        if scam_prob >= 0.85:
            risk, verdict, confidence = 20, "HIGH RISK", "high"
        elif scam_prob >= 0.65:
            risk, verdict, confidence = 12, "SUSPICIOUS", "medium"
        elif scam_prob >= 0.45:
            risk, verdict, confidence = 6, "UNCERTAIN", "low"
        else:
            risk, verdict, confidence = 0, "SAFE", "high"

        flags = []
        if scam_prob >= 0.65:
            flags.append(
                f"ML classifier detected scam language patterns "
                f"(confidence: {round(scam_prob * 100)}%)"
            )

        logger.debug(
            "ML urgency prediction: prob=%.3f verdict=%s risk=%d",
            scam_prob, verdict, risk,
        )

        return {
            "ml_verdict":          verdict,
            "ml_scam_probability": scam_prob,
            "ml_confidence":       confidence,
            "ml_risk":             risk,
            "ml_flags":            flags,
        }

    except Exception as exc:
        logger.warning("ML urgency prediction failed: %s", exc)
        return None


def analyze_urgency(text: str) -> dict:
    # Analyses scraped page text for scam urgency language.

    if not text:
        return {
            "urgency_score":     0,
            "detected_phrases":  [],
            "categories_hit":    {},
            "risk_contribution": 0,
            "flags":             [],
            "method":            "none",
        }

    # Step 1: Phrase-based analysis (always runs)
    phrase_result = _phrase_analysis(text)

    # Step 2: ML analysis (runs if model exists)
    model = _load_model()
    ml_result = _ml_analysis(text, model) if model else None

    if ml_result:
        # Combine: take the higher risk, merge flags, add ML metadata
        combined_risk = max(
            phrase_result["risk_contribution"],
            ml_result["ml_risk"],
        )
        combined_flags = phrase_result["flags"] + ml_result["ml_flags"]

        # Deduplicate flags
        seen = set()
        unique_flags = []
        for f in combined_flags:
            if f not in seen:
                seen.add(f)
                unique_flags.append(f)

        logger.debug(
            "Urgency combined: phrase_risk=%d ml_risk=%d final=%d",
            phrase_result["risk_contribution"],
            ml_result["ml_risk"],
            combined_risk,
        )

        return {
            "urgency_score":          phrase_result["urgency_score"],
            "detected_phrases":       phrase_result["detected_phrases"],
            "categories_hit":         phrase_result["categories_hit"],
            "risk_contribution":      min(30, combined_risk),
            "flags":                  unique_flags,
            "method":                 "ml_and_phrase",
            "ml_verdict":             ml_result["ml_verdict"],
            "ml_scam_probability":    ml_result["ml_scam_probability"],
            "ml_confidence":          ml_result["ml_confidence"],
        }

    # ML not available so return phrase result only
    logger.debug(
        "Urgency analysis (phrase only): score=%d risk=%d",
        phrase_result["urgency_score"],
        phrase_result["risk_contribution"],
    )
    return phrase_result