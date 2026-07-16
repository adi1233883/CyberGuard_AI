"""CyberGuard AI - Root URL Configuration"""

from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static

urlpatterns = [
    path("admin/", admin.site.urls),

    path("", include("core.urls")),
    path("accounts/", include("accounts.urls")),
    path("dashboard/", include("dashboard.urls")),
    path("threats/", include("threats.urls")),
    path("scanner/", include("scanner.urls")),
    path("logs/", include("logs_app.urls")),
    path("reports/", include("reports.urls")),
    path("ai/", include("ai_tools.urls")),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)

admin.site.site_header = "CyberGuard AI - Administration"
admin.site.site_title = "CyberGuard AI Admin"
admin.site.index_title = "Security Platform Management"
