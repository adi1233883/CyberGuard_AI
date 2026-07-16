from django.conf import settings
from django.db import models


class ActivityLog(models.Model):
    """Central activity log recording all significant user/security events."""

    ACTION_CHOICES = [
        ("login", "Login"),
        ("logout", "Logout"),
        ("failed_login", "Failed Login"),
        ("password_change", "Password Change"),
        ("password_reset", "Password Reset"),
        ("otp_verify", "OTP Verification"),
        ("url_scan", "URL Scan"),
        ("file_scan", "File Scan"),
        ("account_locked", "Account Locked"),
        ("account_unlocked", "Account Unlocked"),
        ("registration", "Registration"),
        ("threat_detected", "Threat Detected"),
        ("profile_update", "Profile Update"),
        ("ai_phishing_scan", "AI Phishing Email Scan"),
        ("ai_chat", "AI Security Assistant Chat"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                              related_name="activity_logs", null=True, blank=True)
    action = models.CharField(max_length=30, choices=ACTION_CHOICES)
    description = models.CharField(max_length=255, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)
    timestamp = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["action"]),
            models.Index(fields=["timestamp"]),
        ]

    def __str__(self):
        who = self.user.username if self.user else "Anonymous"
        return f"[{self.timestamp:%Y-%m-%d %H:%M}] {who} - {self.get_action_display()}"

    @staticmethod
    def record(user, action, description="", request=None):
        """Convenience helper to create a log entry, pulling IP/UA from request if given."""
        ip, ua = None, ""
        if request is not None:
            from accounts.utils import get_client_ip, get_user_agent
            ip = get_client_ip(request)
            ua = get_user_agent(request)
        return ActivityLog.objects.create(
            user=user, action=action, description=description,
            ip_address=ip, user_agent=ua,
        )
