from django.conf import settings
from django.db import models


class URLScanResult(models.Model):
    VERDICT_CHOICES = [
        ("safe", "Safe"),
        ("suspicious", "Suspicious"),
        ("dangerous", "Dangerous"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="url_scans")
    url = models.URLField(max_length=1000)
    verdict = models.CharField(max_length=15, choices=VERDICT_CHOICES)
    score = models.IntegerField(default=0)  # risk score, higher = more dangerous
    reasons = models.TextField(help_text="Newline-separated list of findings")
    scanned_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-scanned_at"]

    def reasons_list(self):
        return [r for r in self.reasons.split("\n") if r.strip()]

    @property
    def badge_class(self):
        return {"safe": "success", "suspicious": "warning", "dangerous": "danger"}.get(self.verdict, "secondary")

    def __str__(self):
        return f"{self.url[:50]} -> {self.verdict}"


class FileScanResult(models.Model):
    VERDICT_CHOICES = [
        ("safe", "Safe"),
        ("suspicious", "Suspicious"),
        ("dangerous", "Potentially Dangerous"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="file_scans")
    file_name = models.CharField(max_length=255)
    file_size = models.PositiveBigIntegerField(default=0)  # bytes
    verdict = models.CharField(max_length=15, choices=VERDICT_CHOICES)
    reasons = models.TextField(help_text="Newline-separated list of findings")
    scanned_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-scanned_at"]

    def reasons_list(self):
        return [r for r in self.reasons.split("\n") if r.strip()]

    @property
    def badge_class(self):
        return {"safe": "success", "suspicious": "warning", "dangerous": "danger"}.get(self.verdict, "secondary")

    def file_size_display(self):
        size = self.file_size
        for unit in ["B", "KB", "MB", "GB"]:
            if size < 1024:
                return f"{size:.1f} {unit}"
            size /= 1024
        return f"{size:.1f} TB"

    def __str__(self):
        return f"{self.file_name} -> {self.verdict}"
