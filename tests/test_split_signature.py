"""``occam.split_signature`` against the vectors ``occam_shared::split_signature`` is held to.

The fixture, ``vectors/split_signature.json``, was written by the service's
vector generator (cryptography with RFC 6979 nonces, outside both halves) and
is read by the Rust module's tests and here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from occam import k8s_secret_signature as kss  # noqa: E402
from occam import secret_split  # noqa: E402
from occam import split_signature as sps  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads((VECTOR_DIR / "split_signature.json").read_text(encoding="utf-8"))


def _tenant_key() -> ec.EllipticCurvePrivateKey:
    return ec.derive_private_key(int.from_bytes(b"\x11" * 32, "big"), ec.SECP256R1())


def test_the_constants_are_the_fixtures():
    assert sps.DOMAIN.hex() == FIXTURE["domain_hex"]
    assert sps.HEADER == FIXTURE["header"]
    assert sps.MAX_PAYLOAD_BYTES == FIXTURE["max_payload_bytes"]
    assert sps.MAX_ENVELOPE_BYTES == FIXTURE["max_envelope_bytes"] == secret_split.MAX_SECRET_LEN
    assert sps.DOMAIN != kss.DOMAIN and sps.HEADER != kss.HEADER


@pytest.mark.parametrize("case", FIXTURE["accepted"], ids=lambda c: c["name"])
def test_every_accepted_vector_verifies(case):
    payload = bytes.fromhex(case["payload_hex"])
    assert sps.signing_input(case["stored_name"], case["epoch"], payload).hex() == case["signing_input_hex"]
    env = sps.verify(case["envelope"].encode("ascii"), case["stored_name"], FIXTURE["pinned_thumbprint"])
    assert (env.epoch, env.payload) == (case["epoch"], payload)


@pytest.mark.parametrize("case", FIXTURE["refused"], ids=lambda c: c["name"])
def test_every_refused_vector_is_refused_for_its_reason(case):
    with pytest.raises(sps.SignatureRefused) as e:
        sps.verify(case["envelope"].encode("utf-8"), case["expect_name"], case["pinned_thumbprint"])
    assert e.value.code == case["refusal"]


def test_what_sign_writes_verifies_and_splits():
    """The envelope this half writes is the one the vectors
    verify, recombines from its two shares, and the operator's XOR delta on
    its own share is refused."""
    key = _tenant_key()
    env = sps.sign(key, "0123456789ab-db-password", 1765584000000, b"s3cr3t")
    assert sps.verify(env, "0123456789ab-db-password", FIXTURE["pinned_thumbprint"]).payload == b"s3cr3t"
    shares = secret_split.split(env)
    assert secret_split.combine(shares.held, shares.kept) == env
    delta = bytearray(len(env))
    at = env.index(b"payload=") + len(b"payload=") + 1
    delta[at] = env[at] ^ (ord("A") if env[at] != ord("A") else ord("B"))
    tampered = secret_split.combine(bytes(a ^ b for a, b in zip(shares.held, delta)), shares.kept)
    with pytest.raises(sps.SignatureRefused) as e:
        sps.verify(tampered, "0123456789ab-db-password", FIXTURE["pinned_thumbprint"])
    assert e.value.code == "bad_signature"


def test_the_largest_value_signed_still_splits():
    env = sps.sign(_tenant_key(), "z" * 192, 2**63 - 1, b"\xff" * sps.MAX_PAYLOAD_BYTES)
    assert len(env) <= secret_split.MAX_SECRET_LEN
    secret_split.split(env)


@pytest.mark.parametrize("name, epoch, payload", [
    ("", 1, b"x"), (".x", 1, b"x"), ("a/b", 1, b"x"), ("z" * 193, 1, b"x"), ("é", 1, b"x"),
    ("a", 0, b"x"), ("a", 2**63, b"x"), ("a", True, b"x"),
    ("a", 1, b""), ("a", 1, b"x" * (47 * 1024 + 1)),
], ids=["empty-name", "dot-name", "slash-name", "long-name", "non-ascii-name", "epoch-0", "epoch-2^63",
        "epoch-bool", "empty-payload", "long-payload"])
def test_sign_refuses_what_the_enclave_would_refuse(name, epoch, payload):
    with pytest.raises(ValueError):
        sps.sign(_tenant_key(), name, epoch, payload)


def test_sign_refuses_a_key_that_is_not_p256():
    with pytest.raises(ValueError):
        sps.sign(ec.generate_private_key(ec.SECP384R1()), "a", 1, b"x")


def test_the_repr_never_carries_the_payload():
    env = sps.parse(sps.sign(_tenant_key(), "a", 1, b"the-secret-itself"))
    assert "the-secret-itself" not in repr(env)
