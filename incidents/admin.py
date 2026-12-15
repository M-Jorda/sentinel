"""Admin registrations for the incidents app."""

from django.contrib import admin

from .models import Briefing, BriefingAttempt, Detection, LogEvent, LogSource


@admin.register(LogSource)
class LogSourceAdmin(admin.ModelAdmin):
    list_display = ["name", "kind", "status", "year", "parsed_count", "skipped_count", "created_at"]
    list_filter = ["kind", "status"]


@admin.register(LogEvent)
class LogEventAdmin(admin.ModelAdmin):
    list_display = ["timestamp", "source_ip", "event_type", "username", "source"]
    list_filter = ["event_type"]
    search_fields = ["source_ip", "username"]
    list_select_related = ["source"]  # avoids one extra query per row for the "source" column


@admin.register(Detection)
class DetectionAdmin(admin.ModelAdmin):
    list_display = ["kind", "source_ip", "severity", "event_count", "window_start", "source"]
    list_filter = ["kind", "severity"]
    list_select_related = ["source"]


class BriefingAttemptInline(admin.TabularInline):
    model = BriefingAttempt
    extra = 0
    can_delete = False


@admin.register(Briefing)
class BriefingAdmin(admin.ModelAdmin):
    list_display = [
        "id",
        "detection",
        "status",
        "provider",
        "model",
        "prompt_version",
        "created_at",
    ]
    list_filter = ["status", "provider"]
    list_select_related = ["detection"]
    inlines = [BriefingAttemptInline]
