"""``occam.attest_binding`` against the vectors ``occam_shared::attest_binding`` is held to,
and what a Relying Party's verification makes of ``eat_nonce_bound``.

The fixture, ``vectors/attest_binding_v2.json``, was written outside both
halves with hashlib alone; the Rust module's tests read the same bytes.
"""

from __future__ import annotations

import json
import sys
import uuid
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import attest_binding as ab  # noqa: E402
from occam.errors import VerificationError  # noqa: E402
from occam.verify import VerifyOptions, verify  # noqa: E402

from test_verify import AUDIENCE, ISSUER, jwks, key, make_token  # noqa: E402,F401

FIXTURE = json.loads((Path(__file__).resolve().parent / "vectors/attest_binding_v2.json").read_text(encoding="utf-8"))

NONCE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"


def test_the_domain_is_the_fixtures():
    assert FIXTURE["domain"].encode("ascii") == ab.BINDING_V2_DOMAIN
    assert FIXTURE["binding_version"] == ab.BINDING_V2 == 2


@pytest.mark.parametrize("case", FIXTURE["heads"], ids=[c["why"] for c in FIXTURE["heads"]])
def test_every_head(case):
    v2 = ab.attest_binding_v2(case["server_nonce"], case["enclave_id"], case["rp_nonce"])
    assert v2.hex() == case["head_v2"]
    assert ab.attest_binding_v1(case["server_nonce"], case["enclave_id"]).hex() == case["head_v1"]
    assert v2.hex() != case["head_v1"]
    assert ab.attest_binding_v2(case["server_nonce"], uuid.UUID(case["enclave_id"]), case["rp_nonce"]) == v2


@pytest.mark.parametrize("case", FIXTURE["blocks"], ids=[c["why"] for c in FIXTURE["blocks"]])
def test_every_block_keeps_the_v1_tail(case):
    v1 = bytes.fromhex(case["user_data_v1"])
    v2 = ab.with_relying_party_nonce(v1, case["server_nonce"], case["enclave_id"], case["rp_nonce"])
    assert v2.hex() == case["user_data_v2"]
    assert v2[32:] == v1[32:]


def test_the_request_body_carries_the_v2_block_and_version():
    body = FIXTURE["attest_request"]["body"]
    v2 = ab.attest_binding_v2(body["server_nonce"], body["enclave_id"], body["nonce"])
    assert bytes(body["user_data"][:32]) == v2
    assert body["binding_version"] == ab.BINDING_V2


def test_the_decoded_nonce_is_not_what_is_hashed():
    with pytest.raises(TypeError):
        ab.attest_binding_v2(b"server", uuid.uuid4(), NONCE)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        ab.attest_binding_v2("server", uuid.uuid4(), NONCE.encode())  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ab.with_relying_party_nonce(b"\x00" * 32, "server", uuid.uuid4(), NONCE)


@pytest.mark.parametrize(
    "claims, bound",
    [
        ({"eat_nonce": NONCE, "eat_nonce_bound": True}, True),
        ({"eat_nonce": NONCE}, False),
        ({"eat_nonce": NONCE, "eat_nonce_bound": False}, False),
        ({"eat_nonce": NONCE, "eat_nonce_bound": "true"}, False),
        ({"eat_nonce_bound": True}, False),
    ],
)
def test_nonce_bound_reads_only_a_true_with_a_nonce(claims, bound):
    assert ab.nonce_bound(claims) is bound


# -- what verify() makes of the claim ---------------------------------------


def opts(**kw) -> VerifyOptions:
    base = {"issuer": ISSUER, "audience": AUDIENCE, "expected_nonce": NONCE}
    base.update(kw)
    return VerifyOptions(**base)


def test_a_bound_result_passes_and_says_so(key, jwks):
    token = make_token(key, nonce=NONCE, eat_nonce=NONCE, eat_nonce_bound=True)
    r = verify(token, jwks, opts(require_bound_nonce=True))
    assert r.nonce_bound is True


def test_an_unbound_result_passes_by_default_and_says_so(key, jwks):
    """An agent of before (binding v1): accepted unless the caller requires the binding."""
    token = make_token(key, nonce=NONCE, eat_nonce=NONCE)
    r = verify(token, jwks, opts())
    assert r.nonce_bound is False


def test_an_unbound_result_is_refused_when_the_binding_is_required(key, jwks):
    for extra in ({}, {"eat_nonce_bound": False}):
        token = make_token(key, nonce=NONCE, eat_nonce=NONCE, **extra)
        with pytest.raises(VerificationError, match="not bound by the hardware"):
            verify(token, jwks, opts(require_bound_nonce=True))


def test_a_bound_claim_without_eat_nonce_is_refused(key, jwks):
    token = make_token(key, nonce=NONCE, eat_nonce_bound=True)
    with pytest.raises(VerificationError, match="carries no eat_nonce"):
        verify(token, jwks, opts())


def test_a_bound_eat_nonce_that_is_not_yours_is_refused(key, jwks):
    other = "BBECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    token = make_token(key, nonce=NONCE, eat_nonce=other, eat_nonce_bound=True)
    with pytest.raises(VerificationError, match="not one string|does not match"):
        verify(token, jwks, opts())


def test_a_bound_claim_that_is_not_a_boolean_is_refused(key, jwks):
    token = make_token(key, nonce=NONCE, eat_nonce=NONCE, eat_nonce_bound="yes")
    with pytest.raises(VerificationError, match="not a boolean"):
        verify(token, jwks, opts())


def test_requiring_the_binding_without_a_nonce_is_a_configuration_error():
    with pytest.raises(ValueError, match="needs expected_nonce"):
        VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=None, require_bound_nonce=True)
