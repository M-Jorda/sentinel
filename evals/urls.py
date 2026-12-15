from django.urls import path

from . import views

urlpatterns = [
    path("", views.run_list, name="eval_run_list"),
    path("runs/<int:pk>/", views.run_detail, name="eval_run_detail"),
    path("compare/", views.compare, name="eval_compare"),
    path("results/<int:pk>/", views.result_detail, name="eval_result_detail"),
]
