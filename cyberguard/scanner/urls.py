from django.urls import path
from . import views

app_name = "scanner"

urlpatterns = [
    path("url/", views.url_scanner_view, name="url_scanner"),
    path("file/", views.file_scanner_view, name="file_scanner"),
]
