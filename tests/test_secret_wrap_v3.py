"""occam.secret_wrap v3 - HPKE with MLKEM1024-P384, HKDF-SHA384, AES-256-GCM.

Held to the fixture the Rust halves read (``occam_shared::secret_wrap`` and
the independent verifier ``occam-verify``), anchored on draft-ietf-hpke-pq-05 Appendix A.6.1,
the published vector of exactly this suite.
"""

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from occam import secret_wrap as sw
from occam.errors import VerificationError

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads(
    (VECTOR_DIR / "secret_wrap_v3.json").read_text(
        encoding="utf-8"
    )
)
FIXTURE_V2 = json.loads(
    (VECTOR_DIR / "secret_wrap.json").read_text(
        encoding="utf-8"
    )
)


def seed_of(name):
    return bytes.fromhex(next(r for r in FIXTURE["v3"]["recipients"] if r["name"] == name)["seed"])


def raw(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def test_the_draft_a6_key_and_the_recipients_are_their_seeds_public_keys():
    anchor = FIXTURE["anchor"]
    assert anchor["source"]["section"] == "A.6.1"
    assert anchor["suite"] == {"kem_id": 0x51, "kdf_id": 2, "aead_id": 2}
    assert sw.mlkem1024p384_public_key(bytes.fromhex(anchor["skRm"])).hex() == anchor["pkRm"]
    for r in FIXTURE["v3"]["recipients"]:
        assert sw.mlkem1024p384_public_key(bytes.fromhex(r["seed"])).hex() == r["public_key"]
        assert len(bytes.fromhex(r["public_key"])) == sw.MLKEM1024P384_PUBKEY_LEN


def test_the_fixtures_v3_vectors_open_and_their_info_is_this_modules():
    assert FIXTURE["v3"]["domain"].encode() == sw.DOMAIN_V3
    assert FIXTURE["v3"]["suite"] == {"kem_id": 0x51, "kdf_id": 2, "aead_id": 2}
    for a in FIXTURE["v3"]["accepted"]:
        seed = seed_of(a["recipient"])
        assert (sw.DOMAIN_V3 + sw.mlkem1024p384_public_key(seed)).hex() == a["info"]
        assert sw.unwrap_v3(seed, a["wrapped"]).hex() == a["plaintext"], a["name"]


def test_the_fixtures_refused_v3_vectors_are_refused_for_their_reason():
    assert len(FIXTURE["v3"]["refused"]) == 12
    for r in FIXTURE["v3"]["refused"]:
        with pytest.raises(VerificationError) as e:
            sw.unwrap_v3(seed_of(r["recipient"]), r["wrapped"])
        said = str(e.value)
        if r["error"] == "malformed":
            assert "malformed" in said or "not a v3" in said, (r["name"], said)
        else:
            assert "does not open" in said, (r["name"], said)


def test_a_v3_wrap_is_the_wire_form_and_opens_only_with_its_seed():
    seed = seed_of("alice")
    w = sw.wrap_v3(sw.mlkem1024p384_public_key(seed), b"one share of the weights key")
    assert set(w) == {"v", "enc", "ct"} and w["v"] == 3
    assert len(raw(w["enc"])) == 1665
    assert len(raw(w["ct"])) == len(b"one share of the weights key") + 16
    assert sw.unwrap_v3(seed, w) == b"one share of the weights key"
    with pytest.raises(VerificationError):
        sw.unwrap_v3(seed_of("bob"), w)
    with pytest.raises(VerificationError):
        sw.unwrap_v2(bytes(32), w)


def test_wrap_for_takes_v3_whenever_an_mlkem1024_p384_key_is_given():
    p256 = sw.public_point(ec.generate_private_key(ec.SECP256R1()))
    x = sw.xwing_public_key(bytes.fromhex(FIXTURE_V2["v2"]["recipients"][0]["seed"]))
    k = sw.mlkem1024p384_public_key(seed_of("alice"))
    assert sw.wrap_for(p256, x, b"s", k)["v"] == 3
    assert sw.wrap_for(None, None, b"s", k)["v"] == 3
    assert sw.wrap_for(p256, x, b"s", b"")["v"] == 2
    assert sw.wrap_for(p256, x, b"s")["v"] == 2
    with pytest.raises(VerificationError):
        sw.wrap_for(p256, x, b"s", b"\x01" * 10)


def test_a_key_that_is_not_mlkem1024_p384_is_refused():
    k = sw.mlkem1024p384_public_key(seed_of("alice"))
    off_curve = k[:-1] + bytes([k[-1] ^ 1])
    x = sw.xwing_public_key(bytes.fromhex(FIXTURE_V2["v2"]["recipients"][0]["seed"]))
    for bad in (k[:-1], k + b"\x00", b"", off_curve, x):
        with pytest.raises(VerificationError):
            sw.wrap_v3(bad, b"x")
