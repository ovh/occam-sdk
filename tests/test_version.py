"""The SDK's version is declared in two places, and the changelog names it.

This holds the two declarations equal, and the changelog's section for the
version, on every run of the suite, so that a version bumped in one place
only fails before a wheel is built.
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


#: The one sentence that says the package's status, wherever it is said.
ALPHA = "occam-sdk is in alpha, as the oCCAM service is: interfaces can still change between releases"


def _one_line(markdown: str) -> str:
    """A Markdown text as one line: quote markers, emphasis and line breaks out."""
    lines = [re.sub(r"^\s*>\s?", "", line) for line in markdown.splitlines()]
    return " ".join(" ".join(lines).replace("**", "").split())


def test_the_package_says_alpha_in_its_classifier_its_readme_and_its_changelog() -> None:
    pyproject = (SDK / "pyproject.toml").read_text(encoding="utf-8")
    statuses = re.findall(r'"(Development Status :: [^"]+)"', pyproject)
    assert statuses == ["Development Status :: 3 - Alpha"], statuses
    for name in ("README.md", "CHANGELOG.md"):
        page = SDK / name
        if not page.is_file():
            pytest.skip(f"no {name} beside the tests (not a checkout)")
        assert ALPHA in _one_line(page.read_text(encoding="utf-8")), f"{name} does not say the package is in alpha"


def test_the_metadata_names_ovhcloud_and_the_public_repository() -> None:
    pyproject = (SDK / "pyproject.toml").read_text(encoding="utf-8")
    assert 'authors = [{ name = "OVHcloud" }]' in pyproject
    assert 'maintainers = [{ name = "OVHcloud" }]' in pyproject
    assert "@" not in pyproject, "no personal address in the package's metadata"
    assert 'Source = "https://github.com/ovh/occam-sdk"' in pyproject
    assert 'Issues = "https://github.com/ovh/occam-sdk/issues"' in pyproject
