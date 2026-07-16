from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect

from .engine import check_url, check_file
from .models import URLScanResult, FileScanResult
from .forms import URLScanForm, FileScanForm
from logs_app.models import ActivityLog
from threats.models import ThreatAlert


@login_required
def url_scanner_view(request):
    result = None
    if request.method == "POST":
        form = URLScanForm(request.POST)
        if form.is_valid():
            url = form.cleaned_data["url"].strip()
            verdict, score, reasons = check_url(url)

            result = URLScanResult.objects.create(
                user=request.user, url=url, verdict=verdict, score=score,
                reasons="\n".join(reasons),
            )
            ActivityLog.record(request.user, "url_scan", f"Scanned URL: {url} -> {verdict}", request)

            if verdict == "dangerous":
                ThreatAlert.objects.create(
                    user=request.user, threat_type="phishing_url", risk_level="high",
                    description=f"User scanned a dangerous/phishing URL: {url}",
                )
    else:
        form = URLScanForm()

    history = URLScanResult.objects.filter(user=request.user)[:10]
    return render(request, "scanner/url_scanner.html", {"form": form, "result": result, "history": history})


@login_required
def file_scanner_view(request):
    result = None
    if request.method == "POST":
        form = FileScanForm(request.POST, request.FILES)
        if form.is_valid():
            uploaded_file = form.cleaned_data["file"]
            verdict, reasons = check_file(
                uploaded_file.name, uploaded_file.size,
                settings.FILE_SCANNER_MAX_SIZE_MB, settings.FILE_SCANNER_DANGEROUS_EXTENSIONS,
            )

            result = FileScanResult.objects.create(
                user=request.user, file_name=uploaded_file.name, file_size=uploaded_file.size,
                verdict=verdict, reasons="\n".join(reasons),
            )
            ActivityLog.record(request.user, "file_scan", f"Scanned file: {uploaded_file.name} -> {verdict}", request)

            if verdict == "dangerous":
                ThreatAlert.objects.create(
                    user=request.user, threat_type="malicious_file", risk_level="high",
                    description=f"User uploaded a potentially dangerous file: {uploaded_file.name}",
                )
    else:
        form = FileScanForm()

    history = FileScanResult.objects.filter(user=request.user)[:10]
    return render(request, "scanner/file_scanner.html", {"form": form, "result": result, "history": history})
