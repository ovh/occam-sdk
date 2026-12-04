"""occam.release_statement against the vectors written outside it.

The fixture, ``vectors/release_statement.json``,
was written by the service's vector generator with
``hashlib``, ``json``, ``base64`` and ``cryptography`` alone. Every accepted
envelope must verify to its release, and the module, signing that release
with the same key, must give the same bytes (RFC 6979); every refused
envelope must be refused under its code, the first rule it breaks; and every
code of :data:`REFUSALS` must have at least one refused vector.
"""

from __future__ import annotations

import json
import pathlib

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from occam import release_statement as rs
from occam.errors import VerificationError

VECTOR_DIR = pathlib.Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads(
    (VECTOR_DIR / "release_statement.json").read_text(encoding="utf-8"))
KEYS = [rs.load_public_key(k["pem"]) for k in FIXTURE["pinned"]]
# The scalars the vectors' script documents: the two pinned keys.
PRIVATE = {k: ec.derive_private_key(int(h * 32, 16), ec.SECP256R1()) for k, h in
           zip((p["keyid"] for p in FIXTURE["pinned"]), ("5e", "6b"))}


def release_of(d: dict) -> rs.Release:
    return rs.Release(d["decision_plane_measurement"], d["commit"], d["released_at"],
                      tuple(rs.Image(**i) for i in d["images"]))


def test_the_fixture_names_this_formats_types():
    assert FIXTURE["payload_type"] == rs.PAYLOAD_TYPE
    assert FIXTURE["predicate_type"] == rs.PREDICATE_TYPE


def test_key_id_is_the_fixtures_thumbprint():
    for k in FIXTURE["pinned"] + [FIXTURE["unpinned"]]:
        assert rs.key_id(rs.load_public_key(k["pem"])) == k["keyid"]
    for kid, sk in PRIVATE.items():
        assert rs.key_id(sk) == kid


@pytest.mark.parametrize("vector", FIXTURE["accepted"], ids=lambda v: v["name"])
def test_an_accepted_vector_verifies_to_its_release(vector):
    assert rs.verify(vector["envelope"], KEYS) == release_of(vector["release"])
    # From the file's text too, as a releaser reads it.
    assert rs.verify(rs.envelope_text(vector["envelope"]), KEYS) == release_of(vector["release"])


@pytest.mark.parametrize("vector", FIXTURE["accepted"], ids=lambda v: v["name"])
def test_signing_the_release_gives_the_vectors_bytes(vector):
    kid = vector["envelope"]["signatures"][0]["keyid"]
    assert rs.sign(release_of(vector["release"]), PRIVATE[kid]) == vector["envelope"]


@pytest.mark.parametrize("vector", FIXTURE["refused"], ids=lambda v: "%s: %s" % (v["code"], v["name"]))
def test_a_refused_vector_is_refused_under_its_code(vector):
    with pytest.raises(rs.ReleaseStatementError) as e:
        rs.verify(vector["envelope"], KEYS)
    assert e.value.code == vector["code"], str(e.value)
    assert isinstance(e.value, VerificationError)


def test_every_refusal_has_a_refused_vector():
    # retires has its vectors under retires_refused.
    assert {v["code"] for v in FIXTURE["refused"] + FIXTURE["retires_refused"]} == set(rs.REFUSALS)


def test_an_accepted_vector_is_refused_without_its_key():
    a = FIXTURE["accepted"][0]
    other = [k for k, p in zip(KEYS, FIXTURE["pinned"]) if p["keyid"] != a["envelope"]["signatures"][0]["keyid"]]
    with pytest.raises(rs.ReleaseStatementError) as e:
        rs.verify(a["envelope"], other)
    assert e.value.code == "keyid"


def test_verify_needs_a_pinned_key():
    with pytest.raises(ValueError):
        rs.verify(FIXTURE["accepted"][0]["envelope"], [])


def test_a_p384_key_is_refused_as_a_release_key():
    pem = ec.generate_private_key(ec.SECP384R1()).public_key().public_bytes(
        rs.serialization.Encoding.PEM, rs.serialization.PublicFormat.SubjectPublicKeyInfo)
    with pytest.raises(ValueError, match="P-256"):
        rs.load_public_key(pem)
    with pytest.raises(ValueError, match="P-256"):
        rs.sign(release_of(FIXTURE["accepted"][0]["release"]), ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(ValueError):
        rs.load_public_key(b"not a key")


def test_the_envelope_is_one_byte_form():
    env = FIXTURE["accepted"][1]["envelope"]
    text = rs.envelope_text(env)
    assert text.endswith("}\n") and json.loads(text) == env


GOOD = rs.Release("ab" * 48, "c" * 40, "2026-10-22T10:00:00Z",
                  (rs.Image("0123456789ab", "cd" * 48, "ef" * 32),))


@pytest.mark.parametrize("bad, code", [
    (rs.Release("ab" * 48, "C" * 40, GOOD.released_at), "commit"),
    (rs.Release("ab" * 48, "c" * 39, GOOD.released_at), "commit"),
    (rs.Release("ab" * 48, "c" * 40, GOOD.released_at.replace("T", " ")), "released_at"),
    (rs.Release("ab" * 48, "c" * 40, "2026-13-01T10:00:00Z"), "released_at"),
    (rs.Release("ab" * 47, "c" * 40, GOOD.released_at), "decision_plane"),
    (rs.Release("AB" * 48, "c" * 40, GOOD.released_at), "decision_plane"),
    (rs.Release("ab" * 48, "c" * 40, GOOD.released_at, (GOOD.images[0], GOOD.images[0])), "images"),
    (rs.Release("ab" * 48, "c" * 40, GOOD.released_at, [GOOD.images[0]]), "images"),
    (rs.Release("ab" * 48, "c" * 40, GOOD.released_at,
                (rs.Image("0123456789ab", "cd" * 48, "ef" * 31),)), "images"),
    (rs.Release("ab" * 48, "c" * 40, GOOD.released_at,
                tuple(rs.Image("%012x" % i, "cd" * 48, "ef" * 32) for i in range(rs.MAX_IMAGES + 1))), "images"),
])
def test_sign_refuses_what_verify_would(bad, code):
    sk = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(rs.ReleaseStatementError) as e:
        rs.sign(bad, sk)
    assert e.value.code == code


def test_a_signed_release_round_trips():
    sk = ec.generate_private_key(ec.SECP256R1())
    assert rs.verify(rs.sign(GOOD, sk), [sk.public_key()]) == GOOD


def test_pae_is_dsse_v1():
    assert rs.pae("a/b", b"xyz") == b"DSSEv1 3 a/b 3 xyz"
    assert rs.pae(rs.PAYLOAD_TYPE, b"") == b"DSSEv1 28 application/vnd.in-toto+json 0 "


def test_read_statements_reads_a_directorys_statements_only(tmp_path):
    for i, v in enumerate(FIXTURE["accepted"]):
        (tmp_path / f"good-{i}{rs.STATEMENT_SUFFIX}").write_text(rs.envelope_text(v["envelope"]), encoding="utf-8")
    bad = FIXTURE["refused"][-1]
    (tmp_path / f"bad{rs.STATEMENT_SUFFIX}").write_text(rs.envelope_text(bad["envelope"]), encoding="utf-8")
    (tmp_path / "notes.json").write_text(rs.envelope_text(FIXTURE["accepted"][0]["envelope"]), encoding="utf-8")
    (tmp_path / f"huge{rs.STATEMENT_SUFFIX}").write_bytes(b" " * (rs.MAX_STATEMENT_BYTES + 1))
    accepted, refused = rs.read_statements(tmp_path, KEYS)
    assert [f.name for f, _ in accepted] == [f"good-{i}{rs.STATEMENT_SUFFIX}" for i in range(len(FIXTURE["accepted"]))]
    assert [r for _, r in accepted] == [release_of(v["release"]) for v in FIXTURE["accepted"]]
    names = {f.name: why for f, why in refused}
    assert set(names) == {f"bad{rs.STATEMENT_SUFFIX}", f"huge{rs.STATEMENT_SUFFIX}"}
    assert names[f"bad{rs.STATEMENT_SUFFIX}"].startswith(bad["code"] + ":")
    assert "larger than" in names[f"huge{rs.STATEMENT_SUFFIX}"]


def test_read_statements_reads_one_file(tmp_path):
    f = tmp_path / "one.json"
    f.write_text(rs.envelope_text(FIXTURE["accepted"][0]["envelope"]), encoding="utf-8")
    accepted, refused = rs.read_statements(f, KEYS)
    assert [r for _, r in accepted] == [release_of(FIXTURE["accepted"][0]["release"])] and refused == []
    with pytest.raises(OSError):
        rs.read_statements(tmp_path / "absent.dsse.json", KEYS)
