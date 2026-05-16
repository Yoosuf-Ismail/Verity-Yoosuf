import os
from typing import Any

import requests
from flask import Blueprint, jsonify, request

from app.utils.logger import get_logger

# module-level logger for all chatbot events
logger = get_logger(__name__)

# register this module as the "chatbot" Flask blueprint
chatbot_bp = Blueprint("chatbot", __name__)

# Gemini API key loaded from environment
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
# Gemini 2.5 Flash endpoint for fast conversational responses
GEMINI_URL = "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:generateContent"

# system prompt that defines VeriBot's persona, scope and response rules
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
- Return plain readable text only
- Do not use markdown formatting
- Do not use **bold**
- Do not use bullet points with markdown symbols
- Keep responses short and natural
- Use simple spacing between ideas
"""


def _call_gemini(messages: list[dict[str, str]]) -> str:
    # sends the conversation history to Gemini and returns the assistant reply
    contents: list[dict[str, Any]] = []

    for msg in messages:
        # map user/assistant roles to Gemini's user/model terminology
        role = "user" if msg["role"] == "user" else "model"
        contents.append({
            "role": role,
            "parts": [{"text": msg["content"]}]
        })

    if contents and contents[0]["role"] == "user":
        # prepend the system prompt to the first user message to set context
        contents[0]["parts"][0]["text"] = (
            SYSTEM_PROMPT + "\n\n" + contents[0]["parts"][0]["text"]
        )

    # retry the API call up to 3 times to handle transient failures
    for attempt in range(3):
        try:
            response = requests.post(
                f"{GEMINI_URL}?key={GEMINI_API_KEY}",
                json={"contents": contents},
                timeout=10,  # abort if Gemini takes longer than 10 seconds
            )

            if response.status_code == 200:
                data = response.json()
                # extract the text from the first candidate's first part
                return data["candidates"][0]["content"]["parts"][0]["text"]

            if response.status_code == 429:
                # rate limited — log and retry on the next attempt
                logger.warning("Gemini rate limited on attempt %d", attempt + 1)
                continue

            # log unexpected non-200 responses with a truncated body for debugging
            logger.warning(
                "Gemini returned non-200 status=%s body=%s",
                response.status_code,
                response.text[:300],
            )

        except requests.exceptions.Timeout:
            # log the timeout and retry on the next attempt
            logger.warning("Gemini request timed out on attempt %d", attempt + 1)
            continue
        except Exception as exc:
            # log unexpected errors and stop retrying immediately
            logger.error("Chatbot error: %s", exc)
            break

    # return a user-friendly fallback message if all attempts failed
    return "I am having trouble responding right now. Please try again in a moment."


@chatbot_bp.route("/chatbot", methods=["POST"])
def chat():
    # accepts a user message and conversation history and returns an AI reply
    if not GEMINI_API_KEY:
        # return 503 if the Gemini API key has not been configured
        return jsonify({
            "error": "Chatbot service is not configured",
            "code": "CHATBOT_NOT_CONFIGURED",
            "status": "failed",
        }), 503

    data = request.get_json() or {}

    # require a non-empty message field in the request body
    if not data.get("message"):
        return jsonify({"error": "message is required"}), 400

    # conversation history is optional but must be a list if provided
    history = data.get("history", [])
    if not isinstance(history, list):
        return jsonify({"error": "history must be a list"}), 400

    clean_history: list[dict[str, str]] = []
    # keep only the last 10 turns to stay within Gemini's context window
    for item in history[-10:]:
        if (
            isinstance(item, dict)
            and isinstance(item.get("role"), str)
            and isinstance(item.get("content"), str)
        ):
            # only include well-formed turns with string role and content fields
            clean_history.append({
                "role": item["role"],
                "content": item["content"],
            })

    # sanitise the incoming user message
    user_message = str(data["message"]).strip()
    # optional scan result to give the AI context about a specific scan
    scan_context = data.get("scan_context")
    used_scan_context = False

    if scan_context and isinstance(scan_context, dict):
        # extract key scan fields to inject as context for the AI response
        score = scan_context.get("score", "unknown")
        verdict = scan_context.get("verdict", "unknown")
        flags = scan_context.get("flags", [])
        url = scan_context.get("url", "the URL")

        if not isinstance(flags, list):
            flags = []

        # format up to 5 flags as a list for the AI to reference
        flags_text = "\n".join(f"- {str(f)}" for f in flags[:5]) or "No flags."
        # prepend a structured scan summary to the user message
        user_message = (
            f"[Scan context: {url} scored {score}/100 — {verdict}. "
            f"Flags:\n{flags_text}]\n\n{user_message}"
        )
        used_scan_context = True

    # combine history with the new user message to form the full conversation
    messages = clean_history + [{"role": "user", "content": user_message}]
    reply = _call_gemini(messages)

    return jsonify({
        "reply": reply,
        "role": "assistant",
        "status": "ok",
        "provider": "gemini",
        # tells the frontend whether scan context was injected into the message
        "used_scan_context": used_scan_context,
        "format": "markdown",
    }), 200


@chatbot_bp.route("/chatbot/suggestions", methods=["GET"])
def suggested_questions():
    # returns a static list of suggested starter questions for the chatbot UI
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
    # returns the chatbot configuration status for the admin health dashboard
    return jsonify({
        # true only if the Gemini API key is set
        "configured": bool(GEMINI_API_KEY),
        "provider": "gemini",
        "format": "markdown",
        "suggestions_available": True,
    }), 200