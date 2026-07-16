"""
Utility helpers for the accounts app: OTP emails, security alert emails,
and request metadata extraction (IP address / user agent).
"""

from django.core.mail import send_mail
from django.conf import settings
from django.template.loader import render_to_string


def get_client_ip(request):
    """Extract the real client IP address, respecting reverse proxies."""
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        return x_forwarded_for.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "0.0.0.0")


def get_user_agent(request):
    return request.META.get("HTTP_USER_AGENT", "Unknown")[:300]


def send_otp_email(user, code, purpose="signup"):
    subject_map = {
        "signup": "Verify your CyberGuard AI account",
        "reset": "CyberGuard AI - Password Reset OTP",
        "login": "CyberGuard AI - Login Verification Code",
    }
    subject = subject_map.get(purpose, "CyberGuard AI Verification Code")
    message = (
        f"Hello {user.first_name or user.username},\n\n"
        f"Your CyberGuard AI verification code is: {code}\n"
        f"This code expires in {settings.OTP_EXPIRY_MINUTES} minutes.\n\n"
        f"If you did not request this, please ignore this email or secure your account.\n\n"
        f"- CyberGuard AI Security Team"
    )
    send_mail(subject, message, settings.DEFAULT_FROM_EMAIL, [user.email], fail_silently=True)


def send_security_alert_email(user, subject, message):
    """Generic security notification email (new login, password change, lockout, etc.)."""
    full_message = f"Hello {user.first_name or user.username},\n\n{message}\n\n- CyberGuard AI Security Team"
    send_mail(f"CyberGuard AI Alert: {subject}", full_message, settings.DEFAULT_FROM_EMAIL,
               [user.email], fail_silently=True)


def password_strength_score(password):
    """Return a 0-100 score estimating password strength based on simple rules."""
    score = 0
    if len(password) >= 8:
        score += 25
    if len(password) >= 12:
        score += 15
    if any(c.isupper() for c in password):
        score += 15
    if any(c.islower() for c in password):
        score += 10
    if any(c.isdigit() for c in password):
        score += 15
    if any(not c.isalnum() for c in password):
        score += 20
    return min(score, 100)
