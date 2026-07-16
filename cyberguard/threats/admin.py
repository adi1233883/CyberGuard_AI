from django.contrib import admin
from .models import ThreatAlert


@admin.register(ThreatAlert)
class ThreatAlertAdmin(admin.ModelAdmin):
    list_display = ("user", "threat_type", "risk_level", "is_resolved", "created_at")
    list_filter = ("risk_level", "threat_type", "is_resolved")
    search_fields = ("user__username", "description")
    actions = ["mark_resolved"]

    @admin.action(description="Mark selected alerts as resolved")
    def mark_resolved(self, request, queryset):
        queryset.update(is_resolved=True)
