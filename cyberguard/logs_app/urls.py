from django.urls import path
from . import views

app_name = "logs_app"

urlpatterns = [
    path("", views.activity_log_view, name="activity_log"),
]
