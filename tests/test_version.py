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


PUBLIC = "https://github.com/ovh/occam-sdk"
#: The other public repository: the sources of each deployed decision plane.
TRANSPARENCY = "https://github.com/ovh/occam-transparency"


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
    # Every project URL is the public repository's: the service's own
    # repository is internal, a link to it answers nobody outside.
    section = pyproject.split("[project.urls]", 1)[1].split("\n[", 1)[0]
    urls = re.findall(r'^\w+ = "(https?://[^"]+)"', section, re.M)
    assert len(urls) == 5, urls
    assert all(u == PUBLIC or u.startswith(PUBLIC + "/") for u in urls), urls
    assert 'Homepage = "https://github.com/ovh/occam-sdk"' in pyproject
    assert 'Documentation = "https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/README.md"' in pyproject
    assert 'Changelog = "https://github.com/ovh/occam-sdk/blob/main/CHANGELOG.md"' in pyproject


def test_the_readme_links_only_the_public_repository() -> None:
    page = SDK / "README.md"
    if not page.is_file():
        pytest.skip("no README.md beside the tests (not a checkout)")
    links = re.findall(r"https?://github\.com/[\w.-]+/[\w.-]+", page.read_text(encoding="utf-8"))
    assert links, "the README links the public repository"
    assert all(u in (PUBLIC, TRANSPARENCY) for u in links), sorted(set(links))
    assert PUBLIC in links, "the README links the public repository"
