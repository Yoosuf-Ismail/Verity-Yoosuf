import torch
import os
from transformers import AutoTokenizer, AutoModelForSequenceClassification

# Global variable to hold the detector instance
roberta_detector = None

class RobertaScamDetector:
    def __init__(self, model_path: str = "./final_roberta_scam_model"):
        """Loads the model into the GPU/CPU memory once."""
        # Safety check so you immediately know if the folder is in the wrong place
        if not os.path.exists(model_path):
            raise FileNotFoundError(f"Model not found at '{model_path}'. Did you put the folder in the root directory next to run.py?")
            
        print("Loading RoBERTa model into memory...")
        self.tokenizer = AutoTokenizer.from_pretrained(model_path)
        self.model = AutoModelForSequenceClassification.from_pretrained(model_path)
        
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.model.to(self.device)
        self.model.eval()
        
        self.label_map = {0: "legit", 1: "scam"}
        print(f"RoBERTa loaded successfully on {self.device.upper()}!")

    def predict(self, text: str):
        """Runs the text through the model and returns the verdict and confidence."""
        if not text or not text.strip():
            return {"label": "legit", "confidence": 0.0}

        inputs = self.tokenizer(
            text, 
            return_tensors="pt", 
            truncation=True, 
            padding=True, 
            max_length=256
        ).to(self.device)
        
        with torch.no_grad():
            outputs = self.model(**inputs)
            probabilities = torch.nn.functional.softmax(outputs.logits, dim=-1)
            prediction = torch.argmax(probabilities, dim=-1).item()
            
        return {
            "label": self.label_map[prediction],
            "confidence": float(probabilities[0][prediction].item())
        }

def init_roberta():
    """Initializes the model once when Flask starts up."""
    global roberta_detector
    if roberta_detector is None:
        try:
            roberta_detector = RobertaScamDetector()
        except Exception as e:
            print(f"Failed to load RoBERTa: {e}")