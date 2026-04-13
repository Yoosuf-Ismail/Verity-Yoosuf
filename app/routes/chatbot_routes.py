import os
import requests
from flask import Blueprint, jsonify, request
from app.utils.logger import get_logger

logger = get_logger(__name__)

chatbot_bp = Blueprint("chatbot", __name__)

GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"


SYSTEM_PROMPT = """You are Verity Assistant, a helpful AI chatbot built into the Verity 
Charity Fraud Detection platform. Help users with:
1. Understanding scan results and risk scores
2. Safe donation advice and how to verify charities
3. Explaining what scam indicators mean
4. Answering questions about how Verity works

Rules:
- You are NOT a legal or financial advisor
- Do not claim any charity is officially verified
- Keep answers concise and friendly
- Always remind users Verity gives risk-based guidance only"""


def _call_gemini(messages: list) -> str:
    if not GEMINI_API_KEY:
        return "The AI assistant is not configured. Please add GEMINI_API_KEY to your .env file."

    # Convert history to Gemini format
    contents = []
    for msg in messages:
        role = "user" if msg["role"] == "user" else "model"
        contents.append({"role": role, "parts": [{"text": msg["content"]}]})

    # Prepend system prompt to first user message
    if contents and contents[0]["role"] == "user":
        contents[0]["parts"][0]["text"] = SYSTEM_PROMPT + "\n\n" + contents[0]["parts"][0]["text"]

    for attempt in range(3):
        try:
            response = requests.post(
                f"{GEMINI_URL}?key={GEMINI_API_KEY}",
                json={"contents": contents},
                timeout=10,
            )
            if response.status_code == 200:
                data = response.json()
                return data["candidates"][0]["content"]["parts"][0]["text"]
            if response.status_code == 429:
                continue
        except requests.exceptions.Timeout:
            continue
        except Exception as exc:
            logger.error("Chatbot error: %s", exc)
            break

    return "I am having trouble responding right now. Please try again in a moment."


@chatbot_bp.route("/chatbot", methods=["POST"])
def chat():
    data = request.get_json()
    if not data or not data.get("message"):
        return jsonify({"error": "message is required"}), 400

    user_message = data["message"].strip()
    history = data.get("history", [])
    scan_context = data.get("scan_context")

    if scan_context and isinstance(scan_context, dict):
        score = scan_context.get("score", "unknown")
        verdict = scan_context.get("verdict", "unknown")
        flags = scan_context.get("flags", [])
        flags_text = "\n".join(f"- {f}" for f in flags[:5]) or "No flags."
        user_message = (
            f"[Scan context: {scan_context.get('url','the URL')} scored "
            f"{score}/100 — {verdict}. Flags:\n{flags_text}]\n\n{user_message}"
        )

    messages = history[-10:]
    messages.append({"role": "user", "content": user_message})

    reply = _call_gemini(messages)
    return jsonify({"reply": reply, "role": "assistant"}), 200


@chatbot_bp.route("/chatbot/suggestions", methods=["GET"])
def suggested_questions():
    return jsonify({"suggestions": [
        "What does a High Risk score mean?",
        "How can I check if a charity is legitimate?",
        "Why is a new SSL certificate suspicious?",
        "What is domain impersonation?",
        "How does Verity detect scam language?",
        "What should I do if I already donated to a scam?",
        "How do I find verified charities for a crisis?",
    ]}), 200