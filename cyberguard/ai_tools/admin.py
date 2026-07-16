from django.contrib import admin
from .models import PhishingEmailAnalysis


@admin.register(PhishingEmailAnalysis)
class PhishingEmailAnalysisAdmin(admin.ModelAdmin):
    list_display = ("user", "source_name", "risk_level", "phishing_probability", "created_at")
    list_filter = ("risk_level",)
    search_fields = ("user__username", "source_name", "email_excerpt")
