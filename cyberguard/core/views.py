from django.shortcuts import render, redirect


def landing(request):
    """Public marketing / landing page for CyberGuard AI."""
    if request.user.is_authenticated:
        return redirect("dashboard:home")

    features = [
        {"icon": "bi-shield-check", "title": "Real-Time Threat Detection",
         "desc": "Rule-based engine flags brute-force attempts, suspicious logins and risky behaviour instantly."},
        {"icon": "bi-heart-pulse", "title": "Security Health Score",
         "desc": "A single 0-100 score summarises your account's overall security posture."},
        {"icon": "bi-link-45deg", "title": "URL Phishing Checker",
         "desc": "Paste any link and get an instant Safe / Suspicious / Dangerous verdict with reasons."},
        {"icon": "bi-file-earmark-lock2", "title": "File Scanner",
         "desc": "Upload files to check extensions, size and other red flags before you open them."},
        {"icon": "bi-clock-history", "title": "Activity Logging",
         "desc": "Every login, scan and security event is logged and searchable."},
        {"icon": "bi-envelope-check", "title": "Email Alerts",
         "desc": "Get notified immediately about new logins, password changes and suspicious activity."},
    ]
    return render(request, "core/landing.html", {"features": features})


def about(request):
    return render(request, "core/about.html")
