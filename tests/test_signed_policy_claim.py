"""A result's ``policy`` claim, against what the Relying Party pins.

The shape is that of ``occam_shared::types::SignedPolicyClaim``:
``{id, name, digest, set_epoch, signer}``. The result is built here without
going through :func:`occam.verify.verify`, which ``test_verify.py`` already exercises:
what is tested is the decision taken **after** a valid signature.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam.errors import VerificationError  # noqa: E402
from occam.verify import AttestationResult, require_signed_policy  # noqa: E402

SIGNER = "q1w2e3r4t5y6u7i8o9p0asdfghjklzxcvbnm1234567"
# The v2 digest of the vectors' "prod" (2026-09-28, policy_set.rs
# KNOWN_DIGEST_PROD_HEX); the claim itself is only compared, never recomputed here.
DIGEST = "7e6610d83c67380f20bbef6ce0a1648f41ed8654cbd4ebe08f57c765dd04d717"


def result(policy=..., policy_result="pass"):
    other = {}
    if policy is ...:
        policy = {"id": "p1", "name": "signed-prod", "digest": DIGEST, "set_epoch": 3, "signer": SIGNER}
    if policy is not None:
        other["policy"] = policy
    return AttestationResult(
        iss="https://cp", sub="e", jti="j", iat=0, exp=1, aud=["rp"], policy_result=policy_result, other=other
    )


def test_the_expected_claim_passes_and_is_returned():
    claim = require_signed_policy(result(), signer=SIGNER, digests={"signed-prod": DIGEST}, min_set_epoch=3)
    assert claim["name"] == "signed-prod"
    assert result().signed_policy == claim


@pytest.mark.parametrize(
    ("res", "kwargs", "match"),
    [
        (result(policy=None), {}, "no policy claim"),
        (result(policy_result="fail"), {}, "pass"),
        (result(), {"signer": "other"}, "you pin"),
        (result(), {"digests": {"other": DIGEST}}, "none of those you accept"),
        (result(), {"digests": {"signed-prod": "00" * 32}}, "digest"),
        (result(), {"min_set_epoch": 4}, "set_epoch"),
    ],
)
def test_every_deviation_is_a_refusal_that_names_the_rule(res, kwargs, match):
    kw = {"signer": SIGNER, **kwargs}
    with pytest.raises(VerificationError, match=match):
        require_signed_policy(res, **kw)
