from django.contrib import admin
from .models import UserProfile, OTPVerification, LoginHistory


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    list_display = ("user", "email_verified", "is_locked", "failed_login_attempts", "security_score", "last_seen")
    list_filter = ("email_verified", "is_locked")
    search_fields = ("user__username", "user__email")
    actions = ["unlock_accounts"]

    @admin.action(description="Unlock selected accounts")
    def unlock_accounts(self, request, queryset):
        for profile in queryset:
            profile.unlock_account()


@admin.register(OTPVerification)
class OTPVerificationAdmin(admin.ModelAdmin):
    list_display = ("user", "purpose", "code", "is_used", "created_at")
    list_filter = ("purpose", "is_used")


@admin.register(LoginHistory)
class LoginHistoryAdmin(admin.ModelAdmin):
    list_display = ("user", "was_successful", "ip_address", "timestamp")
    list_filter = ("was_successful",)
    search_fields = ("user__username", "ip_address")
