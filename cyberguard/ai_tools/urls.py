from django.urls import path
from . import views

app_name = "ai_tools"

urlpatterns = [
    path("phishing-detector/", views.phishing_detector_view, name="phishing_detector"),
    path("phishing-detector/analyze/", views.phishing_analyze_api, name="phishing_analyze_api"),

    path("assistant/", views.chatbot_view, name="chatbot"),
    path("assistant/chat/", views.chatbot_api, name="chatbot_api"),
    path("assistant/clear/", views.chatbot_clear_api, name="chatbot_clear_api"),
]
