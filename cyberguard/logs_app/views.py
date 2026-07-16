from django.contrib.auth.decorators import login_required
from django.core.paginator import Paginator
from django.shortcuts import render
from .models import ActivityLog


@login_required
def activity_log_view(request):
    logs = ActivityLog.objects.filter(user=request.user)

    query = request.GET.get("q", "").strip()
    action_filter = request.GET.get("action", "")

    if query:
        logs = logs.filter(description__icontains=query)
    if action_filter:
        logs = logs.filter(action=action_filter)

    paginator = Paginator(logs, 20)
    page_number = request.GET.get("page")
    page_obj = paginator.get_page(page_number)

    context = {
        "page_obj": page_obj,
        "query": query,
        "action_filter": action_filter,
        "action_choices": ActivityLog.ACTION_CHOICES,
    }
    return render(request, "logs_app/activity_log.html", context)
