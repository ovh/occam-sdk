"""``occam.k8s_secret_signature`` against the vectors ``occam_shared::k8s_secret_signature`` is held to.

The fixture, ``vectors/k8s_secret_signature.json``,
was written by the service's vector generator
(cryptography with RFC 6979 nonces, outside both halves) and is read by the
Rust module's tests and here.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402

from occam import k8s_secret_signature as kss  # noqa: E402
from occam import tenant_signing  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads(
    (VECTOR_DIR / "k8s_secret_signature.json").read_text(encoding="utf-8")
)


def test_the_constants_are_the_fixtures():
    assert kss.DOMAIN.hex() == FIXTURE["domain_hex"]
    assert kss.CI_API_KEYS_DOMAIN.hex() == FIXTURE["ci_api_keys_domain_hex"]
    assert kss.HEADER == FIXTURE["header"]
    assert kss.MAX_PAYLOAD_BYTES == FIXTURE["max_payload_bytes"]


@pytest.mark.parametrize("case", FIXTURE["accepted"], ids=lambda c: c["name"])
def test_every_accepted_vector_verifies(case):
    payload = bytes.fromhex(case["payload_hex"])
    assert kss.signing_input(case["image_id"], case["kind"], case["epoch"], payload).hex() == case["signing_input_hex"]
    env = kss.verify(case["envelope"].encode("ascii"), case["image_id"], case["kind"], FIXTURE["pinned_thumbprint"])
    assert (env.epoch, env.payload) == (case["epoch"], payload)
    assert kss.payload_digest(payload).hex() == case["payload_sha256"]


@pytest.mark.parametrize("case", FIXTURE["refused"], ids=lambda c: c["name"])
def test_every_refused_vector_is_refused_for_its_reason(case):
    with pytest.raises(kss.SignatureRefused) as e:
        kss.verify(case["envelope"].encode("utf-8"), case["expect_image_id"], case["expect_kind"],
                   case["pinned_thumbprint"])
    assert e.value.code == case["refusal"]


@pytest.mark.parametrize("case", FIXTURE["floor"], ids=lambda c: c["name"])
def test_the_floor_is_the_fixtures(case):
    floor = None if case["floor"] is None else (case["floor"]["epoch"], bytes.fromhex(case["floor"]["digest"]))
    assert kss.judge(floor, case["epoch"], bytes.fromhex(case["digest"])) == case["verdict"]


def test_sign_round_trips_and_its_thumbprint_is_tenant_signing():
    key = ec.generate_private_key(ec.SECP256R1())
    pinned = tenant_signing.signer_thumbprint(key)
    env = kss.sign(key, "0123456789ab", "k8s-net", 5, b"OCCAM-K8S-NET/1\nEND\n")
    got = kss.verify(env, "0123456789ab", "k8s-net", pinned)
    assert (got.epoch, got.payload) == (5, b"OCCAM-K8S-NET/1\nEND\n")
    with pytest.raises(kss.SignatureRefused) as e:
        kss.verify(env, "0123456789ab", "k8s-net", kss.thumbprint_of_point(bytes.fromhex(FIXTURE["test_key_sec1_hex"])))
    assert e.value.code == "unpinned_key"
    assert "OCCAM-K8S-NET" not in repr(got)


def test_the_epoch_is_strictly_above_the_last():
    assert kss.next_epoch(None, now_ms=1000) == 1000
    assert kss.next_epoch(999, now_ms=1000) == 1000
    assert kss.next_epoch(1000, now_ms=1000) == 1001
    assert kss.next_epoch(5000, now_ms=1000) == 5001
    with pytest.raises(ValueError):
        kss.next_epoch(2**63 - 1, now_ms=1)


@pytest.mark.parametrize("bad", [("0123456789AB", "k8s-join", 1, b"x"), ("0123456789ab", "k8s-pod", 1, b"x"),
                                 ("0123456789ab", "k8s-join", 0, b"x"), ("0123456789ab", "k8s-join", 1, b""),
                                 ("0123456789ab", "k8s-join", 2**63, b"x")])
def test_sign_refuses_what_a_node_would_refuse(bad):
    with pytest.raises(ValueError):
        kss.sign(ec.generate_private_key(ec.SECP256R1()), *bad)


@pytest.mark.parametrize("case", FIXTURE["stored_names"], ids=lambda c: c["name"][:40])
def test_the_stored_names_are_the_fixtures(case):
    """Each stored name gives the image and kind the fixture says,
    a pod secret's kind ``pod-<NAME>``, or none."""
    want = None if case["kind"] is None else (case["image_id"], case["kind"])
    assert kss.kind_of_stored_name(case["name"]) == want
    if case["pod_name"] is not None:
        assert kss.pod_kind(case["pod_name"]) == case["kind"]


def test_a_pod_secret_signs_and_verifies_under_its_own_kind():
    """A pod secret signed as ``pod-<NAME>`` verifies as that kind
    only: never as another pod secret, nor as the join secret."""
    key = ec.generate_private_key(ec.SECP256R1())
    pinned = tenant_signing.signer_thumbprint(key)
    env = kss.sign(key, "0123456789ab", kss.pod_kind("db"), 3, b"value")
    assert kss.verify(env, "0123456789ab", "pod-db", pinned).payload == b"value"
    for other in ("pod-cache", "k8s-join"):
        with pytest.raises(kss.SignatureRefused) as e:
            kss.verify(env, "0123456789ab", other, pinned)
        assert e.value.code == "other_kind"


def test_the_api_key_list_signs_under_its_own_domain():
    """The API key list's signing input starts with its own domain; a
    list signed so verifies as ``ci-api-keys`` only."""
    key = ec.generate_private_key(ec.SECP256R1())
    pinned = tenant_signing.signer_thumbprint(key)
    assert kss.signing_input("0123456789ab", "ci-api-keys", 1, b"x").startswith(kss.CI_API_KEYS_DOMAIN)
    assert kss.signing_input("0123456789ab", "k8s-join", 1, b"x").startswith(kss.DOMAIN)
    env = kss.sign(key, "0123456789ab", kss.CI_API_KEYS_KIND, 3, b"list\n")
    assert kss.verify(env, "0123456789ab", "ci-api-keys", pinned).payload == b"list\n"
    with pytest.raises(kss.SignatureRefused) as e:
        kss.verify(env, "0123456789ab", "k8s-join", pinned)
    assert e.value.code == "other_kind"


@pytest.mark.parametrize("bad", ["", ".x", "a/b", "a b", "z" * 129, "é"])
def test_a_pod_kind_refuses_a_name_outside_the_builders_rule(bad):
    with pytest.raises(ValueError):
        kss.pod_kind(bad)
    with pytest.raises(ValueError):
        kss.sign(ec.generate_private_key(ec.SECP256R1()), "0123456789ab", "pod-" + bad, 1, b"x")
