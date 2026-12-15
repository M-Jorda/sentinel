"""Celery application for the Sentinel project."""

import os

from celery import Celery

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "sentinel.settings")

# `include`: sentinel is not an installed app, so its tasks module is listed explicitly.
app = Celery("sentinel", include=["sentinel.tasks"])

# Read every Django setting that starts with CELERY_ (e.g. CELERY_BROKER_URL).
app.config_from_object("django.conf:settings", namespace="CELERY")

# Find `tasks.py` modules in every installed app.
app.autodiscover_tasks()
