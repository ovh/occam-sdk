"""``occam.verify.require_gpu`` and the GPU claims of a composite result.

The result is the one of ``vectors/composite_result_v3.json``,
written by the service's vector generator (hashlib and json,
outside the Rust and this SDK): its ``payload`` is the exact JWT payload
api-gw builds (held there by ``rest::attest``'s ``composite_bytes_tests``),
signed here with a key of the test so that :func:`occam.verify.verify` reads
it as a Relying Party does. Each refusal alters one thing of a copy and signs
it again.
"""

from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import gpu_binding  # noqa: E402
from occam.errors import VerificationError  # noqa: E402
from occam.verify import VerifyOptions, require_gpu, verify  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads(
    (VECTOR_DIR / "composite_result_v3.json").read_text(encoding="utf-8")
)
KEY = ec.generate_private_key(ec.SECP256R1())


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwks() -> bytes:
    n = KEY.public_key().public_numbers()
    return json.dumps(
        {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}]}
    ).encode()


def sign(payload: str) -> str:
    """A compact JWS over these exact payload bytes."""
    header = b64(json.dumps({"alg": "ES256", "kid": "k1", "typ": "JWT"}).encode())
    body = b64(payload.encode())
    der = KEY.sign(f"{header}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der)
    return f"{header}.{body}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def verified(payload: str):
    options = VerifyOptions(issuer=FIXTURE["issuer"], audience=FIXTURE["audience"], expected_nonce=FIXTURE["nonce"])
    return verify(sign(payload), jwks(), options, now=FIXTURE["now"])


def altered(change) -> str:
    """The fixture's payload, changed by ``change`` on its parsed claims."""
    claims = json.loads(FIXTURE["payload"])
    change(claims)
    return json.dumps(claims, separators=(",", ":"))


def test_the_fixtures_result_verifies_and_reads_its_gpus():
    result = verified(FIXTURE["payload"])
    assert result.tee_type == "SEV_SNP_WITH_NVIDIA_GPU"
    assert result.is_composite
    assert result.cpu_tee == "SEV_SNP"
    assert result.gpu_claims == FIXTURE["gpus"]
    assert [g["index"] for g in result.gpu_claims] == [0, 7]
    assert require_gpu(result, min_count=2) == FIXTURE["gpus"]
    assert require_gpu(result, min_count=1, hwmodels={"GB100"}) == FIXTURE["gpus"]
    assert require_gpu(result, min_count=2, hwmodels=["GB100", "GB110"]) == FIXTURE["gpus"]


def test_the_fixtures_gpu_ids_are_the_independent_halfs():
    for claim in FIXTURE["gpus"]:
        assert claim["gpu_id"] == str(gpu_binding.gpu_id(FIXTURE["enclave_id"], claim["index"]))


def test_a_cpu_result_has_no_gpu_claims_and_is_refused():
    def cpu(claims):
        claims["tee_type"] = "SEV_SNP"
        claims["gpu_claims"] = None
        claims["eat_profile"] = FIXTURE["issuer"] + "/eat/profile/v2"

    result = verified(altered(cpu))
    assert result.gpu_claims is None
    assert not result.is_composite
    with pytest.raises(VerificationError, match="not a composite type"):
        require_gpu(result, min_count=1)


@pytest.mark.parametrize(
    "why, change, message",
    [
        ("more GPUs required", None, "fewer than the 3"),
        ("another model", "hwmodel", "none of those you accept"),
        ("a gpu_id altered", lambda c: c["gpu_claims"][1].update(gpu_id=c["gpu_claims"][1]["gpu_id"][:-1] + "0"), "gpu_id is not"),
        ("a gpu_id of the position", lambda c: c["gpu_claims"][1].update(gpu_id=c["gpu_claims"][0]["gpu_id"]), "gpu_id is not"),
        ("tcb_status Unknown", lambda c: c["gpu_claims"][0].update(tcb_status="Unknown"), "tcb_status"),
        ("ocsp_status absent", lambda c: c["gpu_claims"][1].update(ocsp_status="absent"), "ocsp_status"),
        ("rim_driver_ok a string", lambda c: c["gpu_claims"][0].update(rim_driver_ok="true"), "rim_driver_ok"),
        ("rim_vbios_ok false", lambda c: c["gpu_claims"][1].update(rim_vbios_ok=False), "rim_vbios_ok"),
        ("an unknown verdict source", lambda c: c["gpu_claims"][0].update(verdict_source="self"), "verdict_source"),
        ("index 7 twice", lambda c: c["gpu_claims"][0].update(index=7, gpu_id=c["gpu_claims"][1]["gpu_id"]), "named twice"),
        ("an index out of range", lambda c: c["gpu_claims"][0].update(index=256), "^a GPU index is 256, not"),
        ("an index that is a boolean", lambda c: c["gpu_claims"][0].update(index=True), "^a GPU index is True, not"),
        ("profile v2 with GPU claims", lambda c: c.update(eat_profile=FIXTURE["issuer"] + "/eat/profile/v2"), "profile v3"),
        ("cpu_claims.tee the composite", lambda c: c["cpu_claims"].update(tee="SEV_SNP_WITH_NVIDIA_GPU"), "cpu_claims.tee"),
        ("cpu_claims.tee the other CPU", lambda c: c["cpu_claims"].update(tee="TDX"), "cpu_claims.tee"),
        ("no GPU claims", lambda c: c.update(gpu_claims=[]), "non-empty list"),
        ("GPU claims null", lambda c: c.update(gpu_claims=None), "non-empty list"),
        ("a GPU claim that is not an object", lambda c: c["gpu_claims"].append("GB100"), "non-empty list"),
    ],
)
def test_require_gpu_refuses(why, change, message):
    if change is None:
        result = verified(FIXTURE["payload"])
        with pytest.raises(VerificationError, match=message):
            require_gpu(result, min_count=3)
        return
    if change == "hwmodel":
        result = verified(FIXTURE["payload"])
        with pytest.raises(VerificationError, match=message):
            require_gpu(result, min_count=1, hwmodels={"GB110"})
        return
    result = verified(altered(change))
    with pytest.raises(VerificationError, match=message):
        require_gpu(result, min_count=1)


@pytest.mark.parametrize("accepted", [{"GB"}, {"GB10"}, {"gb100"}, {"B100"}, {"GB1000"}, ["GB", "GB10", "B100"]])
def test_require_gpu_compares_hwmodel_exactly(accepted):
    # A prefix, a suffix, another case
    # or a longer name is not the chip the fixture's GPUs name ("GB100").
    result = verified(FIXTURE["payload"])
    with pytest.raises(VerificationError, match="hwmodel 'GB100' is none of those you accept"):
        require_gpu(result, min_count=1, hwmodels=accepted)


def test_require_gpu_refuses_a_count_or_models_it_cannot_read():
    result = verified(FIXTURE["payload"])
    for bad in (0, -1, True, 1.5, "2"):
        with pytest.raises(ValueError, match="at least 1"):
            require_gpu(result, min_count=bad)
    with pytest.raises(ValueError, match="not one string"):
        require_gpu(result, min_count=1, hwmodels="GB100")


def test_a_result_whose_sub_is_not_an_enclave_id_is_refused():
    result = verified(altered(lambda c: c.update(sub="not-a-uuid")))
    with pytest.raises(VerificationError, match="not an enclave id"):
        require_gpu(result, min_count=1)


def test_from_claims_is_what_verify_returns():
    # The share releaser builds its result with
    # AttestationResult.from_claims; verify returns that same construction.
    from occam.verify import AttestationResult

    payload = json.loads(FIXTURE["payload"])
    assert verified(FIXTURE["payload"]) == AttestationResult.from_claims(payload)
    one_aud = dict(payload, aud=payload["aud"][0])
    assert AttestationResult.from_claims(one_aud).aud == payload["aud"]
    assert AttestationResult.from_claims(payload).other["gpu_claims"] == payload["gpu_claims"]
