import json
from datetime import timedelta

from django.contrib.auth.decorators import login_required, user_passes_test
from django.contrib.auth.models import User
from django.http import JsonResponse
from django.shortcuts import render
from django.utils import timezone

from accounts.models import LoginHistory, UserProfile
from logs_app.models import ActivityLog
from threats.models import ThreatAlert
from scanner.models import URLScanResult, FileScanResult
from .scoring import calculate_security_score

SECURITY_TIPS = [
    "Use a unique, strong password for every online account.",
    "Enable email verification and never share OTP codes with anyone.",
    "Avoid clicking links from unknown or unexpected emails.",
    "Regularly review your activity log for unfamiliar logins.",
    "Keep your browser and operating system up to date.",
    "Never download or run files from untrusted sources.",
]


@login_required
def dashboard_home(request):
    user = request.user
    profile, _ = UserProfile.objects.get_or_create(user=user)

    score_data = calculate_security_score(user)

    recent_activities = ActivityLog.objects.filter(user=user)[:8]
    last_login = LoginHistory.objects.filter(user=user, was_successful=True).order_by("-timestamp").first()
    active_sessions = LoginHistory.objects.filter(
        user=user, was_successful=True, timestamp__gte=timezone.now() - timedelta(hours=24)
    ).count()

    threat_counts = {
        "low": ThreatAlert.objects.filter(user=user, risk_level="low").count(),
        "medium": ThreatAlert.objects.filter(user=user, risk_level="medium").count(),
        "high": ThreatAlert.objects.filter(user=user, risk_level="high").count(),
    }

    import random
    tip = random.choice(SECURITY_TIPS)

    context = {
        "profile": profile,
        "score_data": score_data,
        "recent_activities": recent_activities,
        "last_login": last_login,
        "active_sessions": active_sessions,
        "threat_counts": threat_counts,
        "failed_attempts": profile.failed_login_attempts,
        "tip": tip,
        "url_scan_count": URLScanResult.objects.filter(user=user).count(),
        "file_scan_count": FileScanResult.objects.filter(user=user).count(),
    }
    return render(request, "dashboard/home.html", context)


@login_required
def dashboard_chart_data(request):
    """JSON endpoint powering the Chart.js graphs on the user dashboard."""
    user = request.user
    today = timezone.now().date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]

    daily_logins = []
    for day in days:
        count = LoginHistory.objects.filter(
            user=user, was_successful=True, timestamp__date=day
        ).count()
        daily_logins.append(count)

    threat_counts = {
        "low": ThreatAlert.objects.filter(user=user, risk_level="low").count(),
        "medium": ThreatAlert.objects.filter(user=user, risk_level="medium").count(),
        "high": ThreatAlert.objects.filter(user=user, risk_level="high").count(),
    }

    url_verdicts = {
        "safe": URLScanResult.objects.filter(user=user, verdict="safe").count(),
        "suspicious": URLScanResult.objects.filter(user=user, verdict="suspicious").count(),
        "dangerous": URLScanResult.objects.filter(user=user, verdict="dangerous").count(),
    }

    file_verdicts = {
        "safe": FileScanResult.objects.filter(user=user, verdict="safe").count(),
        "suspicious": FileScanResult.objects.filter(user=user, verdict="suspicious").count(),
        "dangerous": FileScanResult.objects.filter(user=user, verdict="dangerous").count(),
    }

    return JsonResponse({
        "labels": [d.strftime("%a") for d in days],
        "daily_logins": daily_logins,
        "threat_distribution": threat_counts,
        "url_scan_results": url_verdicts,
        "file_scan_results": file_verdicts,
    })


def is_staff_user(user):
    return user.is_active and user.is_staff


@user_passes_test(is_staff_user)
def admin_dashboard(request):
    """Custom modern admin analytics dashboard (in addition to Django Admin)."""
    total_users = User.objects.count()
    active_users = User.objects.filter(is_active=True).count()
    locked_accounts = UserProfile.objects.filter(is_locked=True).count()

    total_threats = ThreatAlert.objects.count()
    high_threats = ThreatAlert.objects.filter(risk_level="high").count()
    unresolved_threats = ThreatAlert.objects.filter(is_resolved=False).count()

    total_url_scans = URLScanResult.objects.count()
    total_file_scans = FileScanResult.objects.count()

    recent_logs = ActivityLog.objects.all()[:15]
    recent_threats = ThreatAlert.objects.all()[:10]

    context = {
        "total_users": total_users,
        "active_users": active_users,
        "locked_accounts": locked_accounts,
        "total_threats": total_threats,
        "high_threats": high_threats,
        "unresolved_threats": unresolved_threats,
        "total_url_scans": total_url_scans,
        "total_file_scans": total_file_scans,
        "recent_logs": recent_logs,
        "recent_threats": recent_threats,
    }
    return render(request, "dashboard/admin_dashboard.html", context)


@user_passes_test(is_staff_user)
def admin_chart_data(request):
    today = timezone.now().date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]

    daily_logins = [LoginHistory.objects.filter(was_successful=True, timestamp__date=d).count() for d in days]
    failed_logins = [LoginHistory.objects.filter(was_successful=False, timestamp__date=d).count() for d in days]

    threat_distribution = {
        "low": ThreatAlert.objects.filter(risk_level="low").count(),
        "medium": ThreatAlert.objects.filter(risk_level="medium").count(),
        "high": ThreatAlert.objects.filter(risk_level="high").count(),
    }

    return JsonResponse({
        "labels": [d.strftime("%a") for d in days],
        "daily_logins": daily_logins,
        "failed_logins": failed_logins,
        "threat_distribution": threat_distribution,
    })


@user_passes_test(is_staff_user)
def admin_user_management(request):
    """Allows staff to view and activate/deactivate user accounts."""
    users = User.objects.select_related("profile").all().order_by("-date_joined")
    return render(request, "dashboard/admin_users.html", {"users": users})


@user_passes_test(is_staff_user)
def admin_toggle_user(request, user_id):
    from django.shortcuts import redirect, get_object_or_404
    target = get_object_or_404(User, id=user_id)
    if target != request.user:
        target.is_active = not target.is_active
        target.save(update_fields=["is_active"])
    return redirect("dashboard:admin_users")
