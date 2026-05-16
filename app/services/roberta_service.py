import os
from typing import Optional

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

# global English RoBERTa model instance loaded once at startup and reused for all predictions
roberta_detector = None
# global Sinhala XLM-RoBERTa model instance loaded once at startup and reused for all predictions
sinhala_detector = None


class RobertaScamDetector:
    def __init__(self, model_path: str, language: str = "en"):
        # loads a fine-tuned scam detection model from disk into GPU or CPU memory

        # raise immediately if the model folder does not exist at the given path
        if not os.path.exists(model_path):
            raise FileNotFoundError(
                f"Model not found at '{model_path}'. "
                f"Place the model folder in the project root next to run.py"
            )

        # store the language code for routing and result labelling
        self.language = language
        model_name = "Sinhala XLM-RoBERTa" if language == "si" else "English RoBERTa"
        print(f"Loading {model_name} model from {model_path}...")

        # load the tokenizer and model weights from the saved model directory
        self.tokenizer = AutoTokenizer.from_pretrained(model_path)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_path)

        # use CUDA GPU if available for faster inference, otherwise fall back to CPU
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        # move all model weights to the selected device
        self.model.to(self.device)
        # set model to evaluation mode to disable dropout during prediction
        self.model.eval()

        # binary classification label map used to convert model output index to readable label
        self.label_map = {0: "legit", 1: "scam"}

        print(f"{model_name} loaded on {self.device.upper()}!")

    def predict(self, text: str) -> dict:
        # runs text through the model and returns the verdict and confidence score

        # return an unknown result immediately for empty or whitespace-only input
        if not text or not text.strip():
            return {
                "label":      "unknown",
                "label_raw":  "EMPTY_INPUT",
                "confidence": 0.0,
                "language":   self.language,
            }

        # tokenize the input text and move the resulting tensors to the model device
        inputs = self.tokenizer(
            text,
            return_tensors="pt",   # return PyTorch tensors
            truncation=True,       # truncate text that exceeds max_length
            padding=True,          # pad shorter sequences to a consistent length
            max_length=256,        # maximum token length the model can process
        ).to(self.device)

        with torch.no_grad():
            # disable gradient tracking during inference to reduce memory usage
            outputs = self.model(**inputs)
            # convert raw logits to probabilities using softmax
            probs = torch.nn.functional.softmax(outputs.logits, dim=-1)
            # get the index of the class with the highest probability
            prediction_index = int(torch.argmax(probs, dim=-1).item())
            # extract the confidence score for the predicted class
            confidence = float(probs[0][prediction_index].item())

        # map the predicted index to a human-readable legit or scam label
        label = self.label_map.get(prediction_index, "unknown")

        return {
            "label":      label,                          # legit or scam
            "label_raw":  f"LABEL_{prediction_index}",   # raw model output label for debugging
            "confidence": confidence,                     # probability of the predicted class
            "language":   self.language,                  # language code this model was trained on
        }


def _detect_language(text: str) -> str:
    # detects whether page text is Sinhala or English using Unicode character range analysis
    if not text:
        # default to English for empty input
        return "en"

    # count characters that fall within the Sinhala Unicode block U+0D80 to U+0DFF
    sinhala_chars = sum(
        1 for char in text
        if "\u0D80" <= char <= "\u0DFF"
    )

    # classify as Sinhala if more than 5% of characters are Sinhala script
    ratio = sinhala_chars / max(len(text), 1)
    return "si" if ratio > 0.05 else "en"


def predict_with_auto_detect(text: str) -> dict:
    # detects the input language and routes the prediction to the correct model automatically

    # determine whether the page text is primarily Sinhala or English
    detected_lang = _detect_language(text)

    if detected_lang == "si" and sinhala_detector is not None:
        # route Sinhala text to the XLM-RoBERTa model
        result = sinhala_detector.predict(text)
        # tag the result with which model produced the prediction
        result["model_used"] = "sinhala_xlm_roberta"
        return result

    if roberta_detector is not None:
        # route English text or Sinhala fallback to the English RoBERTa model
        result = roberta_detector.predict(text)
        # tag the result with which model produced the prediction
        result["model_used"] = "english_roberta"
        return result

    # return a structured error result if neither model has been loaded at startup
    return {
        "label":      "unknown",
        "label_raw":  "NO_MODEL",
        "confidence": 0.0,
        "language":   detected_lang,
        "model_used": "none",
        "error":      "No models initialized",
    }


def init_roberta():
    # loads both English and Sinhala models into memory when Flask starts up
    global roberta_detector, sinhala_detector

    # resolve the project root directory two levels up from this service file
    base_dir = os.path.dirname(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    )

    if roberta_detector is None:
        # build the full path to the English model folder in the project root
        english_path = os.path.join(base_dir, "final_roberta_scam_model")
        try:
            roberta_detector = RobertaScamDetector(
                model_path=english_path,
                language="en"
            )
        except FileNotFoundError as e:
            # non-fatal — scan continues with Sinhala model only if English model is missing
            print(f"English RoBERTa not found — skipping: {e}")
        except Exception as e:
            print(f"Failed to load English RoBERTa: {e}")

    if sinhala_detector is None:
        # build the full path to the Sinhala model folder in the project root
        sinhala_path = os.path.join(base_dir, "final_sinhala_scam_model")
        try:
            sinhala_detector = RobertaScamDetector(
                model_path=sinhala_path,
                language="si"
            )
        except FileNotFoundError as e:
            # non-fatal — scan continues with English model only if Sinhala model is missing
            print(f"Sinhala RoBERTa not found — skipping: {e}")
        except Exception as e:
            print(f"Failed to load Sinhala RoBERTa: {e}")