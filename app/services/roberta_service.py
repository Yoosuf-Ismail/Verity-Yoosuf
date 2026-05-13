import os
from typing import Optional

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer


# Global model instances — loaded once at startup and reused for all predictions

roberta_detector = None    # English RoBERTa scam detection model instance
sinhala_detector = None    # Sinhala XLM-RoBERTa scam detection model instance


class RobertaScamDetector:
    def __init__(self, model_path: str, language: str = "en"):
        """
        Loads a scam detection model into GPU/CPU memory.
        Args:
            model_path: Path to the model folder
            language:   'en' for English, 'si' for Sinhala
        """
        # Raise immediately if the model folder does not exist at the given path
        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Model not found at '{model_path}'. "
                f"Place the model folder in the project root next to run.py"
            )

        self.language = language  # Store language code for routing and result labelling
        model_name = "Sinhala XLM-RoBERTa" if language == "si" else "English RoBERTa"
        print(f"Loading {model_name} model from {model_path}...")

        # Load the tokenizer and model weights from the saved model directory
        self.tokenizer = AutoTokenizer.from_pretrained(model_path)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_path)

        # Use CUDA GPU if available for faster inference, otherwise fall back to CPU
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.model.to(self.device)   # Move model weights to the selected device
        self.model.eval()            # Set model to evaluation mode — disables dropout

        # Binary classification label map: 0 = legitimate, 1 = scam
        self.label_map = {0: "legit", 1: "scam"}

        print(f"{model_name} loaded on {self.device.upper()}!")

    def predict(self, text: str) -> dict:
        """
        Runs text through the model and returns verdict + confidence.
        Args:
            text: Text to analyze
        Returns:
            dict with label, confidence, language, label_raw
        """
        # Return an unknown result for empty or whitespace-only input
        if not text or not text.strip():
            return {
                "label":      "unknown",
                "label_raw":  "EMPTY_INPUT",
                "confidence": 0.0,
                "language":   self.language,
            }

        # Tokenize the input text and move tensors to the model's device
        inputs = self.tokenizer(
            text,
            return_tensors="pt",   # Return PyTorch tensors
            truncation=True,       # Truncate text that exceeds max_length
            padding=True,          # Pad shorter sequences to the same length
            max_length=256,        # Maximum token length the model can process
        ).to(self.device)

        with torch.no_grad():  # Disable gradient tracking for inference to save memory
            outputs = self.model(**inputs)
            # Convert raw logits to probabilities using softmax
            probs = torch.nn.functional.softmax(outputs.logits, dim=-1)
            # Get the index of the highest probability class
            prediction_index = int(torch.argmax(probs, dim=-1).item())
            # Extract the confidence score for the predicted class
            confidence = float(probs[0][prediction_index].item())

        # Map the predicted index to a human-readable label
        label = self.label_map.get(prediction_index, "unknown")

        return {
            "label":      label,           # "legit" or "scam"
            "label_raw":  f"LABEL_{prediction_index}",  # Raw model output label
            "confidence": confidence,      # Probability of the predicted class (0.0–1.0)
            "language":   self.language,   # Language code the model was trained on
        }



# Language Detection


def _detect_language(text: str) -> str:
    """
    Auto-detects if text is Sinhala or English based on Unicode character ranges.
    Sinhala Unicode range: U+0D80 to U+0DFF
    Returns 'si' if Sinhala, 'en' otherwise.
    """
    if not text:
        return "en"  # Default to English for empty input

    # Count characters that fall within the Sinhala Unicode block
    sinhala_chars = sum(
        1 for char in text
        if "\u0D80" <= char <= "\u0DFF"
    )

    # Classify as Sinhala if more than 5% of characters are Sinhala script
    ratio = sinhala_chars / max(len(text), 1)
    return "si" if ratio > 0.05 else "en"



# Auto-detect and route to correct model


def predict_with_auto_detect(text: str) -> dict:
    """
    Auto-detects the input language and routes the prediction to the correct model.
    Falls back to the English model if the Sinhala model is unavailable.
    """
    # Determine whether the text is primarily Sinhala or English
    detected_lang = _detect_language(text)

    # Route Sinhala text to the XLM-RoBERTa model if it has been loaded
    if detected_lang == "si" and sinhala_detector is not None:
        result = sinhala_detector.predict(text)
        result["model_used"] = "sinhala_xlm_roberta"  # Tag the result with the model used
        return result

    # Route English text (or Sinhala fallback) to the English RoBERTa model
    if roberta_detector is not None:
        result = roberta_detector.predict(text)
        result["model_used"] = "english_roberta"  # Tag the result with the model used
        return result

    # Return a structured error result if neither model has been loaded
    return {
        "label":      "unknown",
        "label_raw":  "NO_MODEL",
        "confidence": 0.0,
        "language":   detected_lang,
        "model_used": "none",
        "error":      "No models initialized",
    }



# Initialization — called once on Flask startup


def init_roberta():
    """
    Loads both English and Sinhala models into memory when Flask starts.
    Models are kept in GPU/CPU memory for fast per-request predictions.
    """
    global roberta_detector, sinhala_detector  # Modify the module-level model instances

    # Resolve the project root directory (two levels up from this service file)
    base_dir = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )

    #  Load English RoBERTa 
    if roberta_detector is None:
        # Build the full path to the English model folder in the project root
        english_path = os.path.join(base_dir, "final_roberta_scam_model")
        try:
            roberta_detector = RobertaScamDetector(
                model_path=english_path,
                language="en"
            )
        except FileNotFoundError as e:
            # Non-fatal — English model is optional if Sinhala model is present
            print(f"English RoBERTa not found — skipping: {e}")
        except Exception as e:
            print(f"Failed to load English RoBERTa: {e}")

    # Load Sinhala XLM-RoBERTa
    if sinhala_detector is None:
        # Build the full path to the Sinhala model folder in the project root
        sinhala_path = os.path.join(base_dir, "final_sinhala_scam_model")
        try:
            sinhala_detector = RobertaScamDetector(
                model_path=sinhala_path,
                language="si"
            )
        except FileNotFoundError as e:
            # Non-fatal — Sinhala model is optional if English model is present
            print(f"Sinhala RoBERTa not found — skipping: {e}")
        except Exception as e:
            print(f"Failed to load Sinhala RoBERTa: {e}")