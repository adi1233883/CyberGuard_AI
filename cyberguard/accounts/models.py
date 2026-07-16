"""
Accounts models
===============
UserProfile   - extends the built-in Django User with security-related fields.
OTPVerification - stores one-time passwords sent via email for verification.
LoginHistory  - records every login attempt (successful or failed) for auditing.
"""

from django.conf import settings
from django.db import models
from django.utils import timezone
from datetime import timedelta
import random


class UserProfile(models.Model):
    """Extra security-related fields attached 1-1 to Django's built-in User model."""

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="profile")

    # Verification & lockout
    email_verified = models.BooleanField(default=False)
    failed_login_attempts = models.PositiveIntegerField(default=0)
    is_locked = models.BooleanField(default=False)
    locked_until = models.DateTimeField(null=True, blank=True)

    # Activity tracking
    last_login_ip = models.GenericIPAddressField(null=True, blank=True)
    last_seen = models.DateTimeField(null=True, blank=True)

    # Security score (cached; recalculated on demand)
    security_score = models.PositiveIntegerField(default=50)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self):
        return f"Profile<{self.user.username}>"

    def lock_account(self, minutes=15):
        self.is_locked = True
        self.locked_until = timezone.now() + timedelta(minutes=minutes)
        self.save(update_fields=["is_locked", "locked_until"])

    def unlock_account(self):
        self.is_locked = False
        self.locked_until = None
        self.failed_login_attempts = 0
        self.save(update_fields=["is_locked", "locked_until", "failed_login_attempts"])

    def check_and_auto_unlock(self):
        """If the lock period has expired, automatically unlock the account."""
        if self.is_locked and self.locked_until and timezone.now() >= self.locked_until:
            self.unlock_account()
            return True
        return False


class OTPVerification(models.Model):
    """One-time password sent to a user's email for verification purposes."""

    PURPOSE_CHOICES = [
        ("signup", "Signup Verification"),
        ("reset", "Password Reset"),
        ("login", "Login Verification"),
    ]

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="otps")
    code = models.CharField(max_length=6)
    purpose = models.CharField(max_length=10, choices=PURPOSE_CHOICES, default="signup")
    created_at = models.DateTimeField(auto_now_add=True)
    is_used = models.BooleanField(default=False)

    class Meta:
        ordering = ["-created_at"]

    def __str__(self):
        return f"OTP({self.user.username}, {self.purpose})"

    @staticmethod
    def generate_code():
        return f"{random.randint(0, 999999):06d}"

    def is_expired(self):
        from django.conf import settings as dj_settings
        expiry_minutes = getattr(dj_settings, "OTP_EXPIRY_MINUTES", 10)
        return timezone.now() > self.created_at + timedelta(minutes=expiry_minutes)

    def is_valid(self):
        return not self.is_used and not self.is_expired()


class LoginHistory(models.Model):
    """Records every login attempt - successful or failed - for auditing & threat detection."""

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="login_history")
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=300, blank=True)
    was_successful = models.BooleanField(default=True)
    timestamp = models.DateTimeField(auto_now_add=True)
    location_guess = models.CharField(max_length=150, blank=True, default="Unknown")

    class Meta:
        ordering = ["-timestamp"]
        verbose_name_plural = "Login Histories"

    def __str__(self):
        status = "SUCCESS" if self.was_successful else "FAILED"
        return f"{self.user.username} - {status} - {self.timestamp:%Y-%m-%d %H:%M}"
