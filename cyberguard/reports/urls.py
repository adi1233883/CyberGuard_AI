from django.urls import path
from . import views

app_name = "reports"

urlpatterns = [
    path("", views.security_summary_view, name="summary"),
    path("export/pdf/", views.export_pdf_report, name="export_pdf"),
    path("export/csv/", views.export_activity_csv, name="export_csv"),
]
