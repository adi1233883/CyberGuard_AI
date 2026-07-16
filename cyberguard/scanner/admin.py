from django.contrib import admin
from .models import URLScanResult, FileScanResult


@admin.register(URLScanResult)
class URLScanResultAdmin(admin.ModelAdmin):
    list_display = ("user", "url", "verdict", "score", "scanned_at")
    list_filter = ("verdict",)
    search_fields = ("url", "user__username")


@admin.register(FileScanResult)
class FileScanResultAdmin(admin.ModelAdmin):
    list_display = ("user", "file_name", "verdict", "file_size", "scanned_at")
    list_filter = ("verdict",)
    search_fields = ("file_name", "user__username")
