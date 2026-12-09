"""The import refuses a ``cryptography`` below the SDK's floor."""

from __future__ import annotations

import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from occam import _crypto_floor

from conftest import declared_minimum

ROOT = Path(__file__).resolve().parents[1]


def test_the_floor_is_the_one_pyproject_declares():
    assert _crypto_floor.MINIMUM == declared_minimum((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("installed", ["41.0.7", "45.0.6", "50.0.0", "49.9.9"])
def test_a_version_below_is_refused_naming_both(installed):
    why = _crypto_floor.refusal(installed, "50.0.1", executable="/usr/bin/python3")
    assert why is not None
    assert f"cryptography {installed}" in why
    assert "cryptography>=50.0.1" in why
    assert "/usr/bin/python3" in why


@pytest.mark.parametrize("installed", ["50.0.1", "50.0.2", "51.0.0", "50.0.1.post1", "60.0.0rc1"])
def test_the_floor_and_above_pass(installed):
    assert _crypto_floor.refusal(installed, "50.0.1") is None


def test_importing_occam_under_an_older_cryptography_raises_import_error():
    """A child interpreter whose ``cryptography`` says 41.0.7: ``import occam`` refuses."""
    code = textwrap.dedent(f"""
        import sys
        sys.path.insert(0, {str(ROOT)!r})
        import cryptography
        cryptography.__version__ = "41.0.7"
        try:
            import occam
        except ImportError as e:
            print("REFUSED", e)
        else:
            print("IMPORTED")
    """)
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout
    assert out.startswith("REFUSED ovhcloud-occam requires cryptography>="), out
    assert "cryptography 41.0.7" in out
