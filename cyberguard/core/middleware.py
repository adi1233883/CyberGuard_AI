"""
Custom middleware for CyberGuard AI
====================================
1. SessionTimeoutMiddleware - automatically logs a user out after a period
   of inactivity (idle timeout), a common security control.
2. ActivityTrackingMiddleware - updates the UserProfile's last_seen field
   so the dashboard can show "Active Sessions" info.
"""

import time
from django.conf import settings
from django.contrib.auth import logout
from django.contrib import messages
from django.shortcuts import redirect


class SessionTimeoutMiddleware:
    """Logs the user out automatically if idle longer than SESSION_IDLE_TIMEOUT."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.user.is_authenticated:
            last_activity = request.session.get("last_activity_ts")
            now = time.time()
            timeout = getattr(settings, "SESSION_IDLE_TIMEOUT", 900)

            if last_activity and (now - last_activity) > timeout:
                logout(request)
                messages.warning(request, "You were logged out due to inactivity. Please log in again.")
                return redirect("accounts:login")

            request.session["last_activity_ts"] = now

        response = self.get_response(request)
        return response


class ActivityTrackingMiddleware:
    """Updates the authenticated user's profile 'last_seen' timestamp on each request."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        response = self.get_response(request)
        if request.user.is_authenticated:
            try:
                profile = request.user.profile
                from django.utils import timezone
                profile.last_seen = timezone.now()
                profile.save(update_fields=["last_seen"])
            except Exception:
                # Profile may not exist yet (e.g. during signup flow) - fail silently
                pass
        return response
