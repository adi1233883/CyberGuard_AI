"""
Security Health Score Engine
==============================
Calculates a 0-100 score representing the overall security posture of a
user's account, based on several weighted factors.
"""

from django.utils import timezone
from datetime import timedelta


def calculate_security_score(user):
    """
    Returns a dict: {
        'score': int (0-100),
        'label': str,
        'breakdown': list of {'factor', 'points', 'max_points'},
        'recommendations': list of str,
    }
    """
    from accounts.models import UserProfile
    from threats.models import ThreatAlert

    profile, _ = UserProfile.objects.get_or_create(user=user)
    breakdown = []
    recommendations = []

    # 1. Password strength (already cached on profile from last set) - max 30
    pw_points = min(int(profile.security_score * 0.3), 30)
    breakdown.append({"factor": "Password Strength", "points": pw_points, "max_points": 30})
    if pw_points < 20:
        recommendations.append("Use a longer password with a mix of uppercase, numbers and symbols.")

    # 2. Email verification - max 20
    email_points = 20 if profile.email_verified else 0
    breakdown.append({"factor": "Email Verification", "points": email_points, "max_points": 20})
    if not profile.email_verified:
        recommendations.append("Verify your email address to secure account recovery.")

    # 3. Failed login attempts (fewer is better) - max 20
    if profile.failed_login_attempts == 0:
        fail_points = 20
    elif profile.failed_login_attempts <= 2:
        fail_points = 12
    else:
        fail_points = 0
    breakdown.append({"factor": "Failed Login Attempts", "points": fail_points, "max_points": 20})
    if fail_points < 20:
        recommendations.append("Multiple failed logins detected - ensure your credentials are secure.")

    # 4. Recent security events (threat alerts in last 30 days) - max 20
    recent_alerts = ThreatAlert.objects.filter(user=user, created_at__gte=timezone.now() - timedelta(days=30))
    high_count = recent_alerts.filter(risk_level="high").count()
    med_count = recent_alerts.filter(risk_level="medium").count()

    if high_count > 0:
        event_points = 0
    elif med_count > 0:
        event_points = 10
    else:
        event_points = 20
    breakdown.append({"factor": "Recent Security Events", "points": event_points, "max_points": 20})
    if event_points < 20:
        recommendations.append("Review recent threat alerts on your account and resolve them.")

    # 5. Account lock status - max 10
    lock_points = 0 if profile.is_locked else 10
    breakdown.append({"factor": "Account Lock Status", "points": lock_points, "max_points": 10})
    if profile.is_locked:
        recommendations.append("Your account is currently locked - wait for auto-unlock or reset your password.")

    total_score = sum(item["points"] for item in breakdown)

    if total_score >= 85:
        label = "Excellent"
    elif total_score >= 65:
        label = "Good"
    elif total_score >= 40:
        label = "Needs Improvement"
    else:
        label = "High Risk"

    if not recommendations:
        recommendations.append("Great job! Keep your password fresh and review your activity log periodically.")

    return {
        "score": total_score,
        "label": label,
        "breakdown": breakdown,
        "recommendations": recommendations,
    }
