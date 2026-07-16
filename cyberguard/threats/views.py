from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from .models import ThreatAlert


@login_required
def threat_list_view(request):
    risk_filter = request.GET.get("risk", "")
    alerts = ThreatAlert.objects.filter(user=request.user)
    if risk_filter in ("low", "medium", "high"):
        alerts = alerts.filter(risk_level=risk_filter)

    context = {
        "alerts": alerts[:100],
        "risk_filter": risk_filter,
        "counts": {
            "low": ThreatAlert.objects.filter(user=request.user, risk_level="low").count(),
            "medium": ThreatAlert.objects.filter(user=request.user, risk_level="medium").count(),
            "high": ThreatAlert.objects.filter(user=request.user, risk_level="high").count(),
        }
    }
    return render(request, "threats/threat_list.html", context)


@login_required
def resolve_threat_view(request, pk):
    alert = get_object_or_404(ThreatAlert, pk=pk, user=request.user)
    alert.is_resolved = True
    alert.save(update_fields=["is_resolved"])
    messages.success(request, "Threat alert marked as resolved.")
    return redirect("threats:list")
