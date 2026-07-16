from django.urls import path
from . import views

app_name = "threats"

urlpatterns = [
    path("", views.threat_list_view, name="list"),
    path("resolve/<int:pk>/", views.resolve_threat_view, name="resolve"),
]
