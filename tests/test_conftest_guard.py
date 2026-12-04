"""The conftest guard: the suite refuses a `cryptography` below the declared minimum."""

from __future__ import annotations

from pathlib import Path

import conftest


def test_the_minimum_is_read_from_this_pyproject() -> None:
    text = (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    assert conftest.declared_minimum(text) == "50.0.1"


def test_an_older_cryptography_is_refused_and_a_conforming_one_runs() -> None:
    assert conftest.refusal("46.0.5", "50.0.1")
    assert conftest.refusal("45.0.6", "50.0.1")
    assert conftest.refusal("50.0.0", "50.0.1")
    assert conftest.refusal("50.0.1", "50.0.1") is None
    assert conftest.refusal("51.0.0rc1", "50.0.1") is None
    assert conftest.refusal("50.0.1", None)
