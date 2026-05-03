import os
from typing import Any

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
- Always remind users Verity gives risk-based guidance only

Formatting rules:
- Use **bold** for important terms, risk levels, and key actions
- Use numbered lists (1. 2. 3.) for steps or ordered information
- Use bullet points (- item) for unordered lists
- Add a blank line between paragraphs and between list items
- Keep each point on its own line
- Do not use headers (# or ##) as responses are short
- Do not use tables
- Do not use code blocks
"""


def _call_gemini(messages: list[dict[str, str]]) -> str:
    contents: list[dict[str, Any]] = []

    for msg in messages:
        role = "user" if msg["role"] == "user" else "model"
        contents.append({
            "role": role,
            "parts": [{"text": msg["content"]}]
        })

    if contents and contents[0]["role"] == "user":
        contents[0]["parts"][0]["text"] = (
            SYSTEM_PROMPT + "\n\n" + contents[0]["parts"][0]["text"]
        )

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
                logger.warning("Gemini rate limited on attempt %d", attempt + 1)
                continue

            logger.warning(
                "Gemini returned non-200 status=%s body=%s",
                response.status_code,
                response.text[:300],
            )

        except requests.exceptions.Timeout:
            logger.warning("Gemini request timed out on attempt %d", attempt + 1)
            continue
        except Exception as exc:
            logger.error("Chatbot error: %s", exc)
            break

    return "I am having trouble responding right now. Please try again in a moment."


@chatbot_bp.route("/chatbot", methods=["POST"])
def chat():
    if not GEMINI_API_KEY:
        return jsonify({
            "error": "Chatbot service is not configured",
            "code": "CHATBOT_NOT_CONFIGURED",
            "status": "failed",
        }), 503

    data = request.get_json() or {}

    if not data.get("message"):
        return jsonify({"error": "message is required"}), 400

    history = data.get("history", [])
    if not isinstance(history, list):
        return jsonify({"error": "history must be a list"}), 400

    clean_history: list[dict[str, str]] = []
    for item in history[-10:]:
        if (
            isinstance(item, dict)
            and isinstance(item.get("role"), str)
            and isinstance(item.get("content"), str)
        ):
            clean_history.append({
                "role": item["role"],
                "content": item["content"],
            })

    user_message = str(data["message"]).strip()
    scan_context = data.get("scan_context")
    used_scan_context = False

    if scan_context and isinstance(scan_context, dict):
        score = scan_context.get("score", "unknown")
        verdict = scan_context.get("verdict", "unknown")
        flags = scan_context.get("flags", [])
        url = scan_context.get("url", "the URL")

        if not isinstance(flags, list):
            flags = []

        flags_text = "\n".join(f"- {str(f)}" for f in flags[:5]) or "No flags."
        user_message = (
            f"[Scan context: {url} scored {score}/100 — {verdict}. "
            f"Flags:\n{flags_text}]\n\n{user_message}"
        )
        used_scan_context = True

    messages = clean_history + [{"role": "user", "content": user_message}]
    reply = _call_gemini(messages)

    return jsonify({
        "reply": reply,
        "role": "assistant",
        "status": "ok",
        "provider": "gemini",
        "used_scan_context": used_scan_context,
        "format": "markdown",
    }), 200


@chatbot_bp.route("/chatbot/suggestions", methods=["GET"])
def suggested_questions():
    return jsonify({
        "suggestions": [
            "What does a High Risk score mean?",
            "How can I check if a charity is legitimate?",
            "Why is a new SSL certificate suspicious?",
            "What is domain impersonation?",
            "How does Verity detect scam language?",
            "What should I do if I already donated to a scam?",
            "How do I find verified charities for a crisis?",
        ]
    }), 200


@chatbot_bp.route("/chatbot/health", methods=["GET"])
def chatbot_health():
    return jsonify({
        "configured": bool(GEMINI_API_KEY),
        "provider": "gemini",
        "format": "markdown",
        "suggestions_available": True,
    }), 200