# app/ml/urgency_ml.py
# Loads the trained model and predicts scam probability from page text

import os
import joblib

MODEL_PATH = os.path.join(os.path.dirname(__file__), 'urgency_model.pkl')

_model = None

def _load_model():
    global _model
    if _model is None:
        if os.path.exists(MODEL_PATH):
            _model = joblib.load(MODEL_PATH)
    return _model

def predict_urgency(text: str) -> dict:
    if not text:
        return {
            'ml_verdict': 'UNKNOWN',
            'ml_scam_probability': 0.0,
            'ml_risk_contribution': 0,
            'ml_confidence': 'low',
            'flags': []
        }

    model = _load_model()

    if model is None:
        return {
            'ml_verdict': 'UNAVAILABLE',
            'ml_scam_probability': 0.0,
            'ml_risk_contribution': 0,
            'ml_confidence': 'none',
            'flags': ['ML model not found — run train_model.py first']
        }

    try:
        proba = model.predict_proba([text])[0]
        classes = model.classes_.tolist()
        scam_index = classes.index('scam')
        scam_probability = round(proba[scam_index], 3)

        if scam_probability >= 0.85:
            risk = 20
            verdict = 'HIGH RISK'
            confidence = 'high'
        elif scam_probability >= 0.65:
            risk = 12
            verdict = 'SUSPICIOUS'
            confidence = 'medium'
        elif scam_probability >= 0.45:
            risk = 6
            verdict = 'UNCERTAIN'
            confidence = 'low'
        else:
            risk = 0
            verdict = 'SAFE'
            confidence = 'high'

        flags = []
        if scam_probability >= 0.65:
            flags.append(
                f'ML classifier detected scam language patterns '
                f'(confidence: {round(scam_probability * 100)}%)'
            )

        return {
            'ml_verdict': verdict,
            'ml_scam_probability': scam_probability,
            'ml_risk_contribution': risk,
            'ml_confidence': confidence,
            'flags': flags
        }

    except Exception as e:
        return {
            'ml_verdict': 'ERROR',
            'ml_scam_probability': 0.0,
            'ml_risk_contribution': 0,
            'ml_confidence': 'none',
            'flags': [f'ML prediction error: {str(e)}']
        }