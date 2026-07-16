"""
Rule-based Threat Detection Engine
===================================
This module inspects recent login activity and request metadata to decide
whether a login (or other event) looks suspicious, and if so, creates a
ThreatAlert with an appropriate risk level.

This is intentionally rule-based (not ML) so behaviour is fully transparent
and explainable - ideal for an academic/portfolio project.
"""

from datetime import timedelta
from django.utils import timezone
from .models import ThreatAlert


KNOWN_SAFE_HOURS = range(6, 23)  # 6 AM - 11 PM considered "normal" hours


def _create_alert(user, threat_type, risk_level, description, ip_address=None):
    return ThreatAlert.objects.create(
        user=user, threat_type=threat_type, risk_level=risk_level,
        description=description, ip_address=ip_address,
    )


def analyze_login(user, request, ip_address, user_agent, was_successful):
    """
    Runs all detection rules for a single login event and returns a list of
    ThreatAlert objects that were created (may be empty).
    """
    from accounts.models import LoginHistory

    alerts = []
    now = timezone.now()

    recent_window = now - timedelta(minutes=15)
    recent_attempts = LoginHistory.objects.filter(user=user, timestamp__gte=recent_window)
    recent_failed = recent_attempts.filter(was_successful=False).count()
    recent_total = recent_attempts.count()

    # Rule 1: Multiple failed login attempts within a short window
    if recent_failed >= 3:
        alerts.append(_create_alert(
            user, "multiple_failed_logins", "medium" if recent_failed < 5 else "high",
            f"{recent_failed} failed login attempts detected within the last 15 minutes.",
            ip_address,
        ))

    # Rule 2: Brute force pattern - many attempts (success or fail) in a short window
    if recent_total >= 6:
        alerts.append(_create_alert(
            user, "brute_force", "high",
            f"{recent_total} login attempts within 15 minutes - possible brute-force attack.",
            ip_address,
        ))

    # Rule 3: Suspicious login time (late night / early morning)
    local_hour = timezone.localtime(now).hour
    if local_hour not in KNOWN_SAFE_HOURS:
        alerts.append(_create_alert(
            user, "suspicious_time", "low",
            f"Login detected at unusual hour ({local_hour}:00). Typical usage is between 6 AM and 11 PM.",
            ip_address,
        ))

    # Rule 4: Unknown / new browser-device combination
    known_agents = set(
        LoginHistory.objects.filter(user=user, was_successful=True)
        .exclude(user_agent="")
        .values_list("user_agent", flat=True)[:50]
    )
    if user_agent and known_agents and user_agent not in known_agents:
        alerts.append(_create_alert(
            user, "unknown_device", "medium",
            "Login attempted from a browser/device not previously seen on this account.",
            ip_address,
        ))

    # Rule 5: New/unusual IP address (basic behavioural check)
    known_ips = set(
        LoginHistory.objects.filter(user=user, was_successful=True)
        .exclude(ip_address__isnull=True)
        .values_list("ip_address", flat=True)[:50]
    )
    if ip_address and known_ips and ip_address not in known_ips:
        alerts.append(_create_alert(
            user, "suspicious_behavior", "low",
            f"Login from a new IP address ({ip_address}) not previously associated with this account.",
            ip_address,
        ))

    return alerts


def get_risk_summary(user):
    """Returns counts of alerts by risk level for a given user (for dashboards)."""
    qs = ThreatAlert.objects.filter(user=user)
    return {
        "low": qs.filter(risk_level="low").count(),
        "medium": qs.filter(risk_level="medium").count(),
        "high": qs.filter(risk_level="high").count(),
        "total": qs.count(),
    }
