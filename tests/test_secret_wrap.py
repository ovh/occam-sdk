"""occam.secret_wrap - the customer half of the ECIES scheme.

Interop with the Rust half (``occam_shared::secret_wrap``, which the agent
unwraps with) cannot be run on the workstation; it is measured on the SNP host,
where the agent opens a share this module wrapped. These tests pin what can be
pinned here: the round trip, the refusals, and that the wire form is the one
the Rust struct ``WrappedSecret {v, epk, nonce, ct}`` deserialises.
"""

import base64
import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from occam import secret_wrap as sw
from occam.errors import VerificationError

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte


def key():
    return ec.generate_private_key(ec.SECP256R1())


def test_a_wrapped_secret_comes_back_out():
    k = key()
    w = sw.wrap(sw.public_point(k), b"one share of the disk key")
    assert sw.unwrap(k, w) == b"one share of the disk key"


def test_the_wire_form_is_the_rust_structs():
    w = sw.wrap(sw.public_point(key()), b"x")
    assert set(w) == {"v", "epk", "nonce", "ct"} and w["v"] == 1
    raw = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
    assert len(raw(w["epk"])) == 65 and raw(w["epk"])[0] == 4
    assert len(raw(w["nonce"])) == 12
    assert len(raw(w["ct"])) == 1 + 16, "plaintext then the 16-byte GCM tag"
    assert all("=" not in w[f] for f in ("epk", "nonce", "ct")), "base64url without padding"


def test_another_key_cannot_open_it():
    w = sw.wrap(sw.public_point(key()), b"secret")
    with pytest.raises(VerificationError):
        sw.unwrap(key(), w)


def test_two_wraps_of_one_secret_share_nothing():
    pk = sw.public_point(key())
    a, b = sw.wrap(pk, b"same"), sw.wrap(pk, b"same")
    assert a["epk"] != b["epk"] and a["ct"] != b["ct"]


def test_a_tampered_ciphertext_or_substituted_epk_is_refused():
    k = key()
    w = sw.wrap(sw.public_point(k), b"secret")
    ct = bytearray(base64.urlsafe_b64decode(w["ct"] + "=="))
    ct[0] ^= 1
    with pytest.raises(VerificationError):
        sw.unwrap(k, {**w, "ct": base64.urlsafe_b64encode(bytes(ct)).decode().rstrip("=")})
    with pytest.raises(VerificationError):
        sw.unwrap(k, {**w, "epk": sw.wrap(sw.public_point(k), b"y")["epk"]})


def test_a_recipient_key_that_is_not_a_point_is_refused():
    with pytest.raises(VerificationError):
        sw.wrap(b"\x04" + b"\x00" * 64, b"x")
    with pytest.raises(VerificationError):
        sw.wrap(b"\x02" + b"\x11" * 32, b"x")


def test_an_unknown_version_is_refused():
    k = key()
    w = sw.wrap(sw.public_point(k), b"x")
    with pytest.raises(VerificationError):
        sw.unwrap(k, {**w, "v": 2})


# --- v2, held to the shared fixture ------------------------------------------

FIXTURE = json.loads(
    (VECTOR_DIR / "secret_wrap.json").read_text(
        encoding="utf-8"
    )
)


def seed_of(name):
    return bytes.fromhex(next(r for r in FIXTURE["v2"]["recipients"] if r["name"] == name)["seed"])


def test_the_fixtures_recipients_are_their_seeds_public_keys():
    for r in FIXTURE["v2"]["recipients"]:
        assert sw.xwing_public_key(bytes.fromhex(r["seed"])).hex() == r["public_key"]
    anchor = FIXTURE["anchor"]
    assert sw.xwing_public_key(bytes.fromhex(anchor["skRm"])).hex() == anchor["pkRm"], "draft-ietf-hpke-pq-05 A.5.1"


def test_the_fixtures_v2_vectors_open_and_their_info_is_this_modules():
    assert FIXTURE["v2"]["domain"].encode() == sw.DOMAIN_V2
    assert FIXTURE["v2"]["suite"] == {"kem_id": 0x647A, "kdf_id": 1, "aead_id": 2}
    for a in FIXTURE["v2"]["accepted"]:
        seed = seed_of(a["recipient"])
        assert (sw.DOMAIN_V2 + sw.xwing_public_key(seed)).hex() == a["info"]
        assert sw.unwrap_v2(seed, a["wrapped"]).hex() == a["plaintext"], a["name"]


def test_the_fixtures_refused_v2_vectors_are_refused():
    assert len(FIXTURE["v2"]["refused"]) == 12
    for r in FIXTURE["v2"]["refused"]:
        with pytest.raises(VerificationError) as e:
            sw.unwrap_v2(seed_of(r["recipient"]), r["wrapped"])
        # Each for the fixture's reason: refused as malformed before any
        # decryption, or by the decryption itself.
        said = str(e.value)
        if r["error"] == "malformed":
            assert "malformed" in said or "not a v2" in said, (r["name"], said)
        else:
            assert "does not open" in said, (r["name"], said)


def test_a_v2_wrap_is_the_wire_form_and_opens_only_with_its_seed():
    seed = seed_of("alice")
    w = sw.wrap_v2(sw.xwing_public_key(seed), b"one share of the weights key")
    assert set(w) == {"v", "enc", "ct"} and w["v"] == 2
    raw = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))  # noqa: E731
    assert len(raw(w["enc"])) == 1120
    assert len(raw(w["ct"])) == len(b"one share of the weights key") + 16
    assert sw.unwrap_v2(seed, w) == b"one share of the weights key"
    with pytest.raises(VerificationError):
        sw.unwrap_v2(seed_of("bob"), w)


def test_wrap_for_takes_v2_whenever_an_x_wing_key_is_given():
    p256 = sw.public_point(key())
    x = sw.xwing_public_key(seed_of("alice"))
    assert sw.wrap_for(p256, x, b"s")["v"] == 2
    assert sw.wrap_for(None, x, b"s")["v"] == 2
    assert sw.wrap_for(p256, None, b"s")["v"] == 1
    assert sw.wrap_for(p256, b"", b"s")["v"] == 1
    assert sw.wrap_for(None, None, b"s") is None
    with pytest.raises(VerificationError):
        sw.wrap_for(p256, b"\x01" * 10, b"s")


def test_an_x_wing_key_of_another_length_is_refused():
    x = sw.xwing_public_key(seed_of("alice"))
    for bad in (x[:-1], x + b"\x00", b""):
        with pytest.raises(VerificationError):
            sw.wrap_v2(bad, b"x")
