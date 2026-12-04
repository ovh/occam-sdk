"""``occam.relying_party_nonce`` against the vectors the service is held to.

The fixture, ``vectors/relying_party_nonce.json``,
is read by ``occam_shared::relying_party_nonce``'s tests, by api-gw's
``POST /v1/attest`` tests and by the agent's, and here: one set of verdicts,
computed outside every implementation, for two implementations of one rule.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import OccamError  # noqa: E402
from occam import relying_party_nonce as rpn  # noqa: E402
from occam.share_releaser import NonceBook  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads(
    (VECTOR_DIR / "relying_party_nonce.json").read_text(encoding="utf-8")
)
VECTORS = FIXTURE["vectors"]


def test_the_bound_is_the_fixtures():
    assert FIXTURE["bound"] == {
        "min_bytes": rpn.MIN_BYTES,
        "max_bytes": rpn.MAX_BYTES,
        "min_chars": rpn.MIN_CHARS,
        "max_chars": rpn.MAX_CHARS,
    }
    assert (rpn.MIN_BYTES, rpn.MAX_BYTES, rpn.MIN_CHARS, rpn.MAX_CHARS) == (8, 64, 11, 86)


@pytest.mark.parametrize("case", VECTORS, ids=[c["why"] for c in VECTORS])
def test_every_vector_gets_the_fixtures_verdict(case):
    assert rpn.check(case["nonce"]) == case["refusal"]


def test_the_fixture_holds_every_refusal_and_accepted_nonces():
    assert len(VECTORS) >= 20
    assert {c["refusal"] for c in VECTORS} == {None, *rpn.REFUSALS}


def test_every_length_from_8_to_64_bytes_is_accepted_and_no_other():
    for n in range(0, 101):
        nonce = base64.urlsafe_b64encode(bytes([0xA5]) * n).decode().rstrip("=")
        want = None if rpn.MIN_BYTES <= n <= rpn.MAX_BYTES else "length"
        assert rpn.check(nonce) == want, n


def test_require_names_the_bound_and_never_repeats_the_nonce():
    for case in VECTORS:
        if case["refusal"] is None:
            assert rpn.require(case["nonce"]) == case["nonce"]
            continue
        with pytest.raises(rpn.NonceRefused) as e:
            rpn.require(case["nonce"])
        assert e.value.refusal == case["refusal"]
        message = str(e.value)
        assert "11 to 86 characters" in message and "8 to 64 bytes" in message
        if len(case["nonce"]) >= 4:
            assert case["nonce"] not in message
    # One family with every other SDK error, and a ValueError to a caller
    # that does not know the SDK's.
    assert issubclass(rpn.NonceRefused, OccamError) and issubclass(rpn.NonceRefused, ValueError)


def test_new_draws_nonces_the_service_accepts_and_refuses_other_sizes():
    for n in (rpn.MIN_BYTES, 32, rpn.MAX_BYTES):
        nonce = rpn.new(n)
        assert rpn.check(nonce) is None
        assert len(base64.urlsafe_b64decode(nonce + "=" * (-len(nonce) % 4))) == n
    assert len(rpn.new()) == 43
    assert rpn.new() != rpn.new()
    for bad in (rpn.MIN_BYTES - 1, rpn.MAX_BYTES + 1, 0, True, "32", 32.0):
        with pytest.raises(ValueError):
            rpn.new(bad)


def test_only_text_is_a_nonce():
    for bad in (b"AAAAAAAAAAA", None, 12345678901):
        with pytest.raises(TypeError):
            rpn.check(bad)


def test_the_share_releaser_issues_nonces_the_service_accepts():
    book = NonceBook()
    nonces = {book.issue() for _ in range(64)}
    assert len(nonces) == 64
    assert all(rpn.check(n) is None and len(n) == 43 for n in nonces)
