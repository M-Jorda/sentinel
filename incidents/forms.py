"""Forms: log upload (validated) and the GET filters of the list pages."""

from pathlib import PurePath

from django import forms
from django.conf import settings
from django.core.exceptions import ValidationError

from .models import Briefing, Detection, LogEvent, LogSource

ALLOWED_EXTENSIONS = {".log", ".txt"}
BINARY_SNIFF_BYTES = 4096


class UploadForm(forms.ModelForm):
    """Upload of one log file.

    A ModelForm builds its fields from the model (`LogSource`) and `.save()` creates the row.
    Validation order: each field's own rules, then `clean_<field>()`, then `clean()`.
    """

    class Meta:
        model = LogSource
        fields = ["name", "kind", "year", "file"]

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        # The name is optional: it defaults to the uploaded file's name (see clean()).
        self.fields["name"].required = False

    def clean_file(self):
        """Check size, extension and that the file is text, not binary."""
        uploaded = self.cleaned_data["file"]

        # Never trust the filename for anything but this extension check: the file is
        # stored under a random name (see `log_upload_path`).
        extension = PurePath(uploaded.name).suffix.lower()
        if extension not in ALLOWED_EXTENSIONS:
            raise ValidationError("Only .log and .txt files are accepted.")

        if uploaded.size > settings.MAX_UPLOAD_BYTES:
            raise ValidationError(f"File too large (maximum {settings.MAX_UPLOAD_MB} MB).")

        # A NUL byte in the first KB means a binary file (image, archive...), not a log.
        head = uploaded.read(BINARY_SNIFF_BYTES)
        uploaded.seek(0)  # rewind, or the saved file would miss its first bytes
        if b"\x00" in head:
            raise ValidationError("This looks like a binary file, not a text log.")
        return uploaded

    def clean(self):
        cleaned = super().clean()
        uploaded = cleaned.get("file")
        if uploaded and not cleaned.get("name"):
            # PurePath(...).name drops any directory part a client might have sent.
            cleaned["name"] = PurePath(uploaded.name).name[:100]
        return cleaned


class EventFilterForm(forms.Form):
    """Filters of the events list. Every field is optional."""

    source = forms.ModelChoiceField(queryset=LogSource.objects.all(), required=False)
    ip = forms.GenericIPAddressField(required=False, label="IP address")
    event_type = forms.ChoiceField(
        choices=[("", "Any type"), *LogEvent.EventType.choices], required=False
    )
    username = forms.CharField(required=False, max_length=255, label="Username contains")
    # <input type="datetime-local"> sends "2026-03-04T03:12" (UTC, like everything here).
    start = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )
    end = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}, format="%Y-%m-%dT%H:%M"),
    )


class DetectionFilterForm(forms.Form):
    """Filters of the detections list. Every field is optional."""

    source = forms.ModelChoiceField(queryset=LogSource.objects.all(), required=False)
    ip = forms.GenericIPAddressField(required=False, label="IP address")
    kind = forms.ChoiceField(choices=[("", "Any kind"), *Detection.Kind.choices], required=False)
    severity = forms.ChoiceField(
        choices=[("", "Any severity"), *Detection.Severity.choices], required=False
    )


class BriefingForm(forms.Form):
    """Choose which enabled LLM provider writes the briefing, and how (pipeline or agent)."""

    provider = forms.ChoiceField()
    # Optional: a POST without "mode" keeps the plain pipeline (the previous behaviour).
    mode = forms.ChoiceField(choices=Briefing.Mode.choices, required=False)

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        # Imported here: the registry reads Django settings, and this keeps import time light.
        from llm.registry import get_enabled_clients

        # Only providers that are configured (cloud ones need their API key) are offered, and
        # ChoiceField rejects anything else: a POST cannot select a disabled provider.
        self.fields["provider"].choices = [
            (client.name, f"{client.name} ({client.model})") for client in get_enabled_clients()
        ]
