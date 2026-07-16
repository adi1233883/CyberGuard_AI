from django.contrib import admin
from .models import ActivityLog


@admin.register(ActivityLog)
class ActivityLogAdmin(admin.ModelAdmin):
    list_display = ("user", "action", "description", "ip_address", "timestamp")
    list_filter = ("action",)
    search_fields = ("user__username", "description", "ip_address")
    date_hierarchy = "timestamp"
