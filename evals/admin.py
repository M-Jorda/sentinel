"""Admin registrations for the evals app."""

from django.contrib import admin

from .models import EvalCase, EvalResult, EvalRun


@admin.register(EvalCase)
class EvalCaseAdmin(admin.ModelAdmin):
    list_display = ["name", "kind", "detection_severity", "is_injection", "created_at"]
    list_filter = ["kind", "is_injection"]


class EvalResultInline(admin.TabularInline):
    model = EvalResult
    extra = 0
    fields = ["case", "schema_valid", "invented_facts_count", "injection_followed", "judge_score"]
    readonly_fields = fields
    can_delete = False


@admin.register(EvalRun)
class EvalRunAdmin(admin.ModelAdmin):
    list_display = ["id", "provider", "model", "judge_model", "status", "created_at"]
    list_filter = ["status", "provider"]
    inlines = [EvalResultInline]


@admin.register(EvalResult)
class EvalResultAdmin(admin.ModelAdmin):
    list_display = ["run", "case", "schema_valid", "invented_facts_count", "injection_followed"]
    list_filter = ["schema_valid", "injection_followed"]
    list_select_related = ["run", "case"]
