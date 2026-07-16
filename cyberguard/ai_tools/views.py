import email
import json
from email import policy

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import render
from django.views.decorators.http import require_POST

from .forms import PhishingEmailForm
from .gemini_client import analyze_phishing_email, ask_security_assistant
from .models import PhishingEmailAnalysis
from logs_app.models import ActivityLog
from threats.models import ThreatAlert


def _extract_text_from_upload(uploaded_file):
    """Extracts plain text content from an uploaded .txt or .eml file."""
    raw_bytes = uploaded_file.read()
    name = uploaded_file.name.lower()

    if name.endswith(".eml"):
        try:
            msg = email.message_from_bytes(raw_bytes, policy=policy.default)
            headers = (
                f"From: {msg.get('From', '')}\n"
                f"To: {msg.get('To', '')}\n"
                f"Subject: {msg.get('Subject', '')}\n"
                f"Date: {msg.get('Date', '')}\n\n"
            )
            body = ""
            if msg.is_multipart():
                for part in msg.walk():
                    if part.get_content_type() == "text/plain":
                        body = part.get_content()
                        break
                if not body:
                    for part in msg.walk():
                        if part.get_content_type() == "text/html":
                            body = part.get_content()
                            break
            else:
                body = msg.get_content()
            return headers + str(body)
        except Exception:
            return raw_bytes.decode("utf-8", errors="ignore")
    else:
        # .txt file
        return raw_bytes.decode("utf-8", errors="ignore")


@login_required
def phishing_detector_view(request):
    """Renders the AI Phishing Detector page."""
    form = PhishingEmailForm()
    history = PhishingEmailAnalysis.objects.filter(user=request.user)[:10]
    return render(request, "ai_tools/phishing_detector.html", {"form": form, "history": history})


@login_required
@require_POST
def phishing_analyze_api(request):
    """AJAX endpoint: analyzes a pasted email or uploaded file via Gemini and returns JSON."""
    form = PhishingEmailForm(request.POST, request.FILES)
    if not form.is_valid():
        errors = " ".join(sum(form.errors.values(), []))
        return JsonResponse({"ok": False, "error": errors or "Invalid submission."}, status=400)

    email_text = form.cleaned_data.get("email_text", "").strip()
    uploaded_file = form.cleaned_data.get("email_file")
    source_name = ""

    if uploaded_file:
        email_text = _extract_text_from_upload(uploaded_file)
        source_name = uploaded_file.name

    result = analyze_phishing_email(email_text)

    # Persist to history (even failures, so users see what was attempted)
    analysis = PhishingEmailAnalysis.objects.create(
        user=request.user,
        source_name=source_name,
        email_excerpt=email_text[:1000],
        phishing_probability=result.get("phishing_probability", 0),
        risk_level=result.get("risk_level", "Unknown"),
        summary=result.get("summary", ""),
        indicators_json=result.get("indicators", {}),
        reasons_json=result.get("reasons", []),
        recommendations_json=result.get("recommendations", []),
    )

    ActivityLog.record(
        request.user, "ai_phishing_scan",
        f"AI phishing analysis run ({analysis.risk_level}, {analysis.phishing_probability}%).",
        request,
    )

    if result.get("ok") and analysis.risk_level == "High Risk":
        ThreatAlert.objects.create(
            user=request.user, threat_type="phishing_url", risk_level="high",
            description=f"AI Phishing Detector flagged an email as High Risk "
                        f"({analysis.phishing_probability}% probability).",
        )

    result["id"] = analysis.id
    return JsonResponse(result)


@login_required
def chatbot_view(request):
    """Renders the AI Security Assistant chat page, restoring this session's history."""
    history = request.session.setdefault("ai_chat_history", [])
    return render(request, "ai_tools/chatbot.html", {
        "history": history,
        "history_json": json.dumps(history),
    })


@login_required
@require_POST
def chatbot_api(request):
    """AJAX endpoint: sends a chat message + session history to Gemini and returns the reply."""
    try:
        payload = json.loads(request.body.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError):
        return JsonResponse({"ok": False, "reply": "Invalid request."}, status=400)

    message = (payload.get("message") or "").strip()
    if not message:
        return JsonResponse({"ok": False, "reply": "Please type a message."}, status=400)

    history = request.session.get("ai_chat_history", [])
    result = ask_security_assistant(message, history)

    history.append({"role": "user", "text": message})
    history.append({"role": "model", "text": result.get("reply", "")})
    request.session["ai_chat_history"] = history[-40:]  # cap session size
    request.session.modified = True

    ActivityLog.record(request.user, "ai_chat", "Asked the AI Security Assistant a question.", request)

    return JsonResponse(result)


@login_required
@require_POST
def chatbot_clear_api(request):
    """Clears the current session's chat history."""
    request.session["ai_chat_history"] = []
    request.session.modified = True
    return JsonResponse({"ok": True})
