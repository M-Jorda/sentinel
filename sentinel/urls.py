from django.contrib import admin
from django.contrib.auth import views as auth_views
from django.urls import include, path

from . import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("health/", views.health, name="health"),
    # Login/logout only (not django.contrib.auth.urls: its password-reset pages need
    # templates and an email backend that this project does not have).
    path("accounts/login/", auth_views.LoginView.as_view(), name="login"),
    path("accounts/logout/", auth_views.LogoutView.as_view(), name="logout"),
    path("evals/", include("evals.urls")),
    path("", include("incidents.urls")),
]
