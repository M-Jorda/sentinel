"""The committed CSS must be the compiled SCSS (run `make scss` after editing static/scss)."""

from pathlib import Path

import pytest

sass = pytest.importorskip("sass")  # libsass is a dev dependency

STATIC = Path(__file__).resolve().parents[2] / "static"


def test_compiled_css_is_up_to_date():
    compiled = sass.compile(
        filename=str(STATIC / "scss" / "sentinel.scss"), output_style="expanded"
    )

    assert compiled == (STATIC / "css" / "sentinel.css").read_text(encoding="utf-8")
