from django.conf import settings
from django.db import models


class PhishingEmailAnalysis(models.Model):
    """Stores the result of an AI-powered phishing email analysis."""

    RISK_LEVELS = [
        ("Safe", "Safe"),
        ("Suspicious", "Suspicious"),
        ("High Risk", "High Risk"),
        ("Unknown", "Unknown"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="phishing_analyses")
    source_name = models.CharField(max_length=255, blank=True, help_text="Original filename, if uploaded")
    email_excerpt = models.TextField(help_text="First portion of the analyzed email, for reference")
    phishing_probability = models.PositiveIntegerField(default=0)
    risk_level = models.CharField(max_length=15, choices=RISK_LEVELS, default="Unknown")
    summary = models.TextField(blank=True)
    indicators_json = models.JSONField(default=dict, blank=True)
    reasons_json = models.JSONField(default=list, blank=True)
    recommendations_json = models.JSONField(default=list, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created_at"]
        verbose_name_plural = "Phishing Email Analyses"

    def __str__(self):
        return f"{self.user.username} - {self.risk_level} ({self.phishing_probability}%)"

    @property
    def badge_class(self):
        return {
            "Safe": "success", "Suspicious": "warning",
            "High Risk": "danger", "Unknown": "secondary",
        }.get(self.risk_level, "secondary")
