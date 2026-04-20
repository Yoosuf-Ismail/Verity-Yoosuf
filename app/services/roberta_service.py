import os
from typing import Optional

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

# Global instance
roberta_detector = None


class RobertaScamDetector:
    def __init__(self, model_path: Optional[str] = None):
        """
        Loads RoBERTa scam detection model into memory.
        """
        if model_path is None:
            base_dir = os.path.dirname(
                os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            )
            model_path = os.path.join(base_dir, "final_roberta_scam_model")

        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Model not found at '{model_path}'. "
                "Place 'final_roberta_scam_model' in project root."
            )

        print("Loading RoBERTa model into memory...")

        self.tokenizer = AutoTokenizer.from_pretrained(model_path)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_path)

        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.model.to(self.device)
        self.model.eval()

        self.label_map = getattr(self.model.config, "id2label", None) or {
            0: "LABEL_0",
            1: "LABEL_1",
        }

        # IMPORTANT:
        # Adjust this mapping after testing with known legit/scam samples if needed.
        self.fallback_binary_label_map = {
            "label_0": "legit",
            "label_1": "scam",
        }

        print(f"RoBERTa loaded successfully on {self.device.upper()}!")

    @staticmethod
    def _normalise_label(raw_label: str) -> str:
        """
        Normalises raw model labels into the app's canonical label space:
        'scam' or 'legit'
        """
        label = (raw_label or "").strip().lower()

        positive_labels = {
            "scam",
            "fraud",
            "phishing",
            "fake",
            "suspicious",
            "malicious",
        }
        negative_labels = {
            "legit",
            "safe",
            "benign",
            "genuine",
            "real",
            "normal",
            "ham",
        }

        if label in positive_labels:
            return "scam"
        if label in negative_labels:
            return "legit"

        return label

    def _resolve_label(self, prediction_index: int) -> tuple[str, str]:
        """
        Returns (raw_label, normalised_label)
        """
        raw_label = str(self.label_map.get(prediction_index, f"LABEL_{prediction_index}"))

        normalised = self._normalise_label(raw_label)
        if normalised in {"scam", "legit"}:
            return raw_label, normalised

        fallback = self.fallback_binary_label_map.get(raw_label.lower())
        if fallback:
            return raw_label, fallback

        # Safe default if still unknown
        return raw_label, "legit"

    def predict(self, text: str) -> dict:
        """
        Predict scam/legit from input text.
        Always returns canonical labels expected by the scoring layer.
        """
        if not text or not text.strip():
            return {
                "label": "legit",
                "label_raw": "EMPTY_INPUT",
                "label_normalised": "legit",
                "confidence": 0.0,
            }

        inputs = self.tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            padding=True,
            max_length=256,
        ).to(self.device)

        with torch.no_grad():
            outputs = self.model(**inputs)
            probabilities = torch.nn.functional.softmax(outputs.logits, dim=-1)

            prediction_index = int(torch.argmax(probabilities, dim=-1).item())
            confidence = float(probabilities[0][prediction_index].item())

        raw_label, normalised_label = self._resolve_label(prediction_index)

        return {
            "label": normalised_label,
            "label_raw": raw_label,
            "label_normalised": normalised_label,
            "confidence": confidence,
        }


def init_roberta():
    """
    Initialize model once at Flask startup.
    """
    global roberta_detector

    if roberta_detector is None:
        try:
            roberta_detector = RobertaScamDetector()
        except Exception as exc:
            print(f"Failed to load RoBERTa: {exc}")
            roberta_detector = None