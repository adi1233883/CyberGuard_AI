from django.urls import path
from . import views

app_name = "dashboard"

urlpatterns = [
    path("", views.dashboard_home, name="home"),
    path("chart-data/", views.dashboard_chart_data, name="chart_data"),

    path("admin-panel/", views.admin_dashboard, name="admin_dashboard"),
    path("admin-panel/chart-data/", views.admin_chart_data, name="admin_chart_data"),
    path("admin-panel/users/", views.admin_user_management, name="admin_users"),
    path("admin-panel/users/<int:user_id>/toggle/", views.admin_toggle_user, name="admin_toggle_user"),
]
