"""The SDK's version is declared in two places, and the changelog names it.

``RELEASING.md`` (step 3) checks the two declarations agree on what was
built; this holds them, and the changelog's section for the version, on every
run of the suite, so that a version bumped in one place only fails before a
wheel is built (lot COHERENCE, 2026-10-19, when 0.8.0 was prepared).
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SDK))

import occam  # noqa: E402


def _pyproject_version() -> str:
    text = (SDK / "pyproject.toml").read_text(encoding="utf-8")
    found = re.findall(r'^version = "([^"]+)"$', text, re.M)
    assert len(found) == 1, f"pyproject.toml declares {len(found)} versions"
    return found[0]


def test_the_package_and_pyproject_declare_one_version() -> None:
    assert occam.__version__ == _pyproject_version()


def test_the_changelog_has_a_section_for_the_version() -> None:
    changelog = SDK / "CHANGELOG.md"
    if not changelog.is_file():
        pytest.skip("no CHANGELOG.md beside the tests (not a checkout)")
    headings = [line for line in changelog.read_text(encoding="utf-8").splitlines() if line.startswith("## ")]
    version = re.escape(occam.__version__)
    assert any(re.match(rf"## {version}( |$)", h) for h in headings), (
        f"CHANGELOG.md has no '## {occam.__version__}' section: {headings[:3]}")
