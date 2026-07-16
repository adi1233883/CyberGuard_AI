"""
Google Gemini API integration for CyberGuard AI
=================================================
Two capabilities are exposed:
  1. analyze_phishing_email(email_text) -> dict   (structured JSON verdict)
  2. ask_security_assistant(message, history)      -> str (chat reply)

Both functions fail *gracefully*: if no API key is configured, or the Gemini
API errors out for any reason (bad key, rate limit, network issue), a
friendly fallback response is returned instead of raising an exception, so
the rest of the site keeps working even if the AI features are unavailable.
"""

import json
import logging

from django.conf import settings

logger = logging.getLogger(__name__)

CHATBOT_SYSTEM_INSTRUCTION = (
    "You are the 'CyberGuard AI Security Assistant', a helpful cybersecurity expert "
    "chatbot embedded in the CyberGuard AI platform. You ONLY answer questions related to "
    "cyber security, malware, networking, ethical hacking, digital safety, cryptography, "
    "data privacy, or information security (this includes topics like SQL injection, XSS, "
    "phishing, ransomware, Zero Trust, hashing vs encryption, DDoS, secure coding, account "
    "security, etc.).\n\n"
    "If the user asks something unrelated to cybersecurity (e.g. cooking, sports, general "
    "chit-chat, homework in unrelated subjects), politely reply with EXACTLY this sentence "
    "and nothing else:\n"
    "\"I am a Cyber Security AI Assistant. Please ask questions related to cyber security, "
    "malware, networking, ethical hacking, digital safety, cryptography, or information "
    "security.\"\n\n"
    "Otherwise, answer clearly and concisely using Markdown formatting (headings, bullet "
    "points, code blocks where relevant). Keep answers practical and beginner-friendly "
    "unless the user asks for advanced depth."
)

PHISHING_SYSTEM_INSTRUCTION = (
    "You are a cybersecurity analyst AI embedded in CyberGuard AI. You analyze raw email "
    "content (headers and/or body) for phishing indicators and respond ONLY with a single "
    "valid JSON object - no markdown, no code fences, no commentary outside the JSON.\n\n"
    "The JSON object must have EXACTLY this shape:\n"
    "{\n"
    '  "phishing_probability": <integer 0-100>,\n'
    '  "risk_level": "Safe" | "Suspicious" | "High Risk",\n'
    '  "summary": "<2-3 sentence plain-English summary of the verdict>",\n'
    '  "indicators": {\n'
    '    "fake_sender": <boolean>,\n'
    '    "suspicious_urls": <boolean>,\n'
    '    "urgent_language": <boolean>,\n'
    '    "fake_login_request": <boolean>,\n'
    '    "banking_scam": <boolean>,\n'
    '    "qr_code_scam": <boolean>,\n'
    '    "attachment_risk": <boolean>,\n'
    '    "social_engineering": <boolean>,\n'
    '    "credential_harvesting": <boolean>\n'
    "  },\n"
    '  "reasons": ["<short explanation of each red flag found>", ...],\n'
    '  "recommendations": ["<actionable recommendation>", ...]\n'
    "}\n\n"
    "risk_level guidance: 0-24 = Safe, 25-64 = Suspicious, 65-100 = High Risk. "
    "recommendations should be chosen from (and may include others if relevant): "
    "'Delete the email', 'Report phishing to your IT/security team', 'Do not click any links', "
    "'Do not download or open attachments', 'Verify the sender through a separate channel', "
    "'Contact the organization directly using their official website/phone number', "
    "'Do not enter your credentials on any linked page'. "
    "If the email looks completely legitimate, still return valid JSON with a low probability, "
    "risk_level 'Safe', empty/false indicators, and a reassuring summary."
)


def _get_client():
    """Returns a configured google-genai Client, or None if no API key is set."""
    if not settings.GEMINI_API_KEY:
        return None
    try:
        from google import genai
        return genai.Client(api_key=settings.GEMINI_API_KEY)
    except Exception:
        logger.exception("Failed to initialize Gemini client")
        return None


def _fallback_phishing_result(reason):
    return {
        "ok": False,
        "error": reason,
        "phishing_probability": 0,
        "risk_level": "Unknown",
        "summary": "AI analysis is currently unavailable. " + reason,
        "indicators": {},
        "reasons": [],
        "recommendations": [
            "AI analysis could not run - review the email manually.",
            "Never click links or download attachments from unexpected emails.",
            "When in doubt, verify the sender through a separate, trusted channel.",
        ],
    }


def analyze_phishing_email(email_text: str) -> dict:
    """
    Sends the raw email text to Gemini and returns a parsed, structured verdict dict.
    Always returns a dict with at least: ok, phishing_probability, risk_level, summary,
    indicators, reasons, recommendations.
    """
    if not email_text or not email_text.strip():
        return _fallback_phishing_result("No email content was provided.")

    client = _get_client()
    if client is None:
        return _fallback_phishing_result(
            "GEMINI_API_KEY is not configured on the server. Ask the administrator to set it."
        )

    # Gemini has an input size limit - trim extremely long emails defensively
    trimmed = email_text[:12000]

    try:
        from google.genai import types
        response = client.models.generate_content(
            model=settings.GEMINI_MODEL,
            contents=f"Analyze the following email:\n\n{trimmed}",
            config=types.GenerateContentConfig(
                system_instruction=PHISHING_SYSTEM_INSTRUCTION,
                response_mime_type="application/json",
                temperature=0.2,
            ),
        )
        raw_text = (response.text or "").strip()
        data = json.loads(raw_text)

        # Normalize / defend against a slightly malformed response
        data["ok"] = True
        data["phishing_probability"] = int(data.get("phishing_probability", 0))
        data["risk_level"] = data.get("risk_level", "Suspicious")
        data["summary"] = data.get("summary", "")
        data["indicators"] = data.get("indicators", {}) or {}
        data["reasons"] = data.get("reasons", []) or []
        data["recommendations"] = data.get("recommendations", []) or []
        return data

    except json.JSONDecodeError:
        logger.exception("Gemini returned non-JSON output for phishing analysis")
        return _fallback_phishing_result("The AI response could not be parsed. Please try again.")
    except Exception as exc:
        logger.exception("Gemini API call failed for phishing analysis")
        return _fallback_phishing_result(f"AI service error: {exc.__class__.__name__}. Please try again shortly.")


def ask_security_assistant(message: str, history: list) -> dict:
    """
    Sends a chat message (with prior turn history) to Gemini.
    `history` is a list of {"role": "user"|"model", "text": "..."} dicts.
    Returns {"ok": bool, "reply": str}.
    """
    if not message or not message.strip():
        return {"ok": False, "reply": "Please type a question to get started."}

    client = _get_client()
    if client is None:
        return {
            "ok": False,
            "reply": "AI Security Assistant is not configured yet - the server administrator "
                     "needs to set a GEMINI_API_KEY.",
        }

    try:
        from google.genai import types

        contents = []
        for turn in history[-20:]:  # keep last 20 turns to bound request size
            role = "user" if turn.get("role") == "user" else "model"
            contents.append({"role": role, "parts": [{"text": turn.get("text", "")}]})
        contents.append({"role": "user", "parts": [{"text": message}]})

        response = client.models.generate_content(
            model=settings.GEMINI_MODEL,
            contents=contents,
            config=types.GenerateContentConfig(
                system_instruction=CHATBOT_SYSTEM_INSTRUCTION,
                temperature=0.4,
            ),
        )
        reply = (response.text or "").strip()
        if not reply:
            reply = "I couldn't generate a response. Please try rephrasing your question."
        return {"ok": True, "reply": reply}

    except Exception as exc:
        logger.exception("Gemini API call failed for chatbot")
        return {"ok": False, "reply": f"AI service error: {exc.__class__.__name__}. Please try again shortly."}
