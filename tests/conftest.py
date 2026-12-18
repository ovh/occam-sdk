"""The suite refuses to run under a `cryptography` older than the SDK declares.

A green run below the declared minimum says nothing about the SDK as
installed: it tests a version the SDK does not support. The minimum is read
from `pyproject.toml` beside this directory, so the two cannot drift.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest


def _version(text: str) -> tuple[int, ...]:
    """`50.0.1` gives `(50, 0, 1)`; a suffix (`rc1`, `.dev0`) ends the number."""
    parts = []
    for piece in text.split("."):
        digits = re.match(r"\d+", piece)
        if not digits:
            break
        parts.append(int(digits.group(0)))
    return tuple(parts)


def declared_minimum(pyproject: str) -> str | None:
    """The `cryptography>=X` of the `dependencies` line, or None."""
    found = re.search(r'^dependencies\s*=\s*\[[^\]]*"cryptography>=([0-9][^",\s]*)"', pyproject, re.M)
    return found.group(1) if found else None


def refusal(installed: str, minimum: str | None) -> str | None:
    """Why the suite must not run, or None."""
    if minimum is None:
        return "pyproject.toml declares no cryptography>= minimum: the suite cannot tell what it tests"
    if _version(installed) < _version(minimum):
        return (
            f"cryptography {installed} is installed and the SDK requires >={minimum}: "
            "a run under it tests no version the SDK supports. Install a conforming one "
            f"(pip install 'cryptography>={minimum}') or run in a fresh virtual environment"
        )
    return None


def pytest_configure(config: pytest.Config) -> None:
    import cryptography

    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    why = refusal(cryptography.__version__, declared_minimum(pyproject.read_text(encoding="utf-8")))
    if why:
        pytest.exit(why, returncode=4)


@pytest.fixture(autouse=True)
def _no_occam_cp_or_client_id(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test reads the developer's own `OCCAM_CP` or `OCCAM_CLIENT_ID`:
    each would give `--cp` or `--client-id` to every command that takes it.
    A test that wants one sets it."""
    for name in ("OCCAM_CP", "OCCAM_CLIENT_ID"):
        monkeypatch.delenv(name, raising=False)
