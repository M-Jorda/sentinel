from django.urls import path

from . import views

urlpatterns = [
    path("", views.source_list, name="source_list"),
    path("upload/", views.upload, name="upload"),
    path("sources/<int:pk>/", views.source_detail, name="source_detail"),
    path("events/", views.event_list, name="event_list"),
    path("events/<int:pk>/", views.event_detail, name="event_detail"),
    path("detections/", views.detection_list, name="detection_list"),
    path("detections/<int:pk>/", views.detection_detail, name="detection_detail"),
    path("detections/<int:pk>/briefing/", views.briefing_create, name="briefing_create"),
    path("briefings/", views.briefing_list, name="briefing_list"),
    path("briefings/<int:pk>/", views.briefing_detail, name="briefing_detail"),
]
