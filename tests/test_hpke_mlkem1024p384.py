"""``occam.hpke_mlkem1024p384`` held to ``draft-ietf-hpke-pq-05`` Appendix A.6 and to ``cryptography``'s own MLKEM1024-P384 HPKE.

The A.6 vector (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM: exactly the one
suite of confidential inference; DeriveKeyPair, decapsulation, key schedule,
ten encryptions, five exports) is read from the gateway's fixture, where
the service's vector generator copied it from the hpke working
group's test-vectors.json (pinned by its SHA-256) and checked it against the
draft's own text: a published vector, the same bytes the gateway's ``hpke``
crate is held to, never computed here.

``cryptography`` has no deterministic ML-KEM encapsulation, so the vector's
encapsulation from ``ikmE`` is not reproduced: its P-384 half is, and the
module's encapsulation is held instead to ``cryptography``'s single-shot
HPKE with ``KEM.MLKEM1024_P384``, both ways.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import hpke_mlkem1024p384 as hm  # noqa: E402
from occam import secret_wrap  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = VECTOR_DIR / "hpke_ohttp_vectors.json"
KEM = hm.MLKEM1024_P384


def a6() -> dict:
    doc = json.loads(FIXTURE.read_text(encoding="utf-8"))
    (v,) = doc["hpke_pq"]
    return v


def b(h: str) -> bytes:
    return bytes.fromhex(h)


def test_the_vector_is_the_one_suite():
    v = a6()
    assert (v["mode"], v["kem_id"], v["kdf_id"], v["aead_id"]) == (
        0, hm.KEM_MLKEM1024_P384, hm.KDF_HKDF_SHA384, hm.AEAD_AES_256_GCM
    )
    assert (hm.KEM_MLKEM1024_P384, hm.KDF_HKDF_SHA384) == (0x0051, 0x0002)
    assert (KEM.nsk, KEM.npk, KEM.nenc, KEM.nsecret) == (32, 1665, 1665, 32)
    assert (len(b(v["skRm"])), len(b(v["pkRm"])), len(b(v["enc"]))) == (32, 1665, 1665)


def test_derive_keypair_is_the_drafts():
    v = a6()
    sk, pk = KEM.derive_keypair(b(v["ikmR"]))
    assert sk.hex() == v["skRm"]
    assert pk.hex() == v["pkRm"]
    assert KEM.public_key(b(v["skRm"])).hex() == v["pkRm"]


def test_the_public_key_is_secret_wraps_reading_of_the_seed():
    """One reading of this KEM's keys in the SDK: ``secret_wrap`` v3's."""
    seed = bytes(range(32))
    assert KEM.public_key(seed) == secret_wrap.mlkem1024p384_public_key(seed)


def test_decapsulation_is_the_drafts():
    v = a6()
    assert KEM.decap(b(v["skRm"]), b(v["enc"])).hex() == v["shared_secret"]


def test_the_p384_half_of_enc_is_ikmEs():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    v = a6()
    ek = ec.derive_private_key(int.from_bytes(b(v["ikmE"])[32:80], "big"), ec.SECP384R1())
    point = ek.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    assert point == b(v["enc"])[1568:]


def test_the_key_schedule_is_the_drafts():
    v = a6()
    ctx = hm.key_schedule(b(v["shared_secret"]), b(v["info"]), kem_id=v["kem_id"], kdf_id=v["kdf_id"], aead_id=v["aead_id"])
    assert ctx.suite_id.hex() == v["suite_id"]
    assert (ctx.key.hex(), ctx.base_nonce.hex(), ctx.exporter_secret.hex()) == (v["key"], v["base_nonce"], v["exporter_secret"])
    assert len(ctx.exporter_secret) == 48, "Nh of HKDF-SHA384"


def test_every_encryption_and_export_of_the_draft():
    v = a6()
    ctx = hm.setup_base_receiver(KEM, b(v["skRm"]), b(v["enc"]), b(v["info"]), kdf_id=v["kdf_id"], aead_id=v["aead_id"])
    assert len(v["encryptions"]) == 10
    for e in v["encryptions"]:
        assert ctx._nonce().hex() == e["nonce"]
        assert ctx.open(b(e["ct"]), b(e["aad"])) == b(e["pt"])
    assert len(v["exports"]) == 5
    for x in v["exports"]:
        assert ctx.export(b(x["exporter_context"]), x["L"]).hex() == x["exported_value"]
    # The sender's side of the same schedule seals the same bytes.
    sender = hm.key_schedule(b(v["shared_secret"]), b(v["info"]), kem_id=v["kem_id"], kdf_id=v["kdf_id"], aead_id=v["aead_id"])
    for e in v["encryptions"]:
        assert sender.seal(b(e["pt"]), b(e["aad"])).hex() == e["ct"]


def _crypto_hpke():
    hpke = pytest.importorskip("cryptography.hazmat.primitives.hpke", reason="cryptography before 50 has no HPKE module")
    if not hasattr(hpke, "MLKEM1024P384PrivateKey"):  # pragma: no cover
        pytest.skip("this cryptography's HPKE has no MLKEM1024-P384")
    return hpke


def _suite(hpke):
    return hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)


def test_cryptography_opens_what_this_module_seals():
    hpke = _crypto_hpke()
    sk, pk = KEM.derive_keypair(b"\x07" * 32)
    enc, ctx = hm.setup_base_sender(KEM, pk, b"info", kdf_id=hm.KDF_HKDF_SHA384, aead_id=hm.AEAD_AES_256_GCM)
    ct = ctx.seal(b"a prompt", b"")
    private = hpke.MLKEM1024P384PrivateKey(*KEM.private_key_objects(sk))
    assert _suite(hpke).decrypt(enc + ct, private, info=b"info") == b"a prompt"
    with pytest.raises(Exception):  # noqa: B017 - InvalidTag, whatever its class
        _suite(hpke).decrypt(enc + ct, private, info=b"another info")


def test_this_module_opens_what_cryptography_seals():
    hpke = _crypto_hpke()
    sk, _ = KEM.derive_keypair(b"\x09" * 32)
    m_sk, e_sk = KEM.private_key_objects(sk)
    public = hpke.MLKEM1024P384PublicKey(m_sk.public_key(), e_sk.public_key())
    sealed = _suite(hpke).encrypt(b"an answer", public, info=b"info")
    assert len(sealed) == 1665 + len(b"an answer") + 16
    ctx = hm.setup_base_receiver(KEM, sk, sealed[:1665], b"info", kdf_id=hm.KDF_HKDF_SHA384, aead_id=hm.AEAD_AES_256_GCM)
    assert ctx.open(sealed[1665:], b"") == b"an answer"


def test_a_round_trip_with_export():
    sk, pk = KEM.derive_keypair(b"\x01" * 32)
    enc, sender = hm.setup_base_sender(KEM, pk, b"i", kdf_id=2, aead_id=hm.AEAD_AES_256_GCM)
    receiver = hm.setup_base_receiver(KEM, sk, enc, b"i", kdf_id=2, aead_id=hm.AEAD_AES_256_GCM)
    assert receiver.open(sender.seal(b"x")) == b"x"
    assert sender.export(b"message/bhttp response", 32) == receiver.export(b"message/bhttp response", 32)
    other, _ = KEM.derive_keypair(b"\x02" * 32)
    wrong = hm.setup_base_receiver(KEM, other, enc, b"i", kdf_id=2, aead_id=hm.AEAD_AES_256_GCM)
    with pytest.raises(hm.HpkeError):
        wrong.open(sender.seal(b"y"))


def test_two_encapsulations_differ():
    _, pk = KEM.derive_keypair(b"\x03" * 32)
    (s1, e1), (s2, e2) = KEM.encap(pk), KEM.encap(pk)
    assert e1 != e2 and s1 != s2


@pytest.mark.parametrize(
    "call",
    [
        lambda: KEM.public_key(bytes(31)),
        lambda: KEM.decap(bytes(32), bytes(1664)),
        lambda: KEM.encap(bytes(1216)),  # an X-Wing key is not an MLKEM1024-P384 key
        lambda: hm.key_schedule(bytes(32), b"", kem_id=hm.KEM_MLKEM1024_P384, kdf_id=0x0011, aead_id=2),
        lambda: hm.key_schedule(bytes(32), b"", kem_id=hm.KEM_MLKEM1024_P384, kdf_id=2, aead_id=0xFFFF),
    ],
)
def test_what_does_not_hold_is_refused(call):
    with pytest.raises(hm.HpkeError):
        call()


def test_a_p384_half_off_the_curve_is_refused():
    _, pk = KEM.derive_keypair(b"\x04" * 32)
    off = bytearray(pk)
    off[-1] ^= 1  # y no longer on the curve
    with pytest.raises(hm.HpkeError):
        KEM.encap(bytes(off))


def test_a_compressed_p384_half_is_refused():
    _, pk = KEM.derive_keypair(b"\x05" * 32)
    with pytest.raises(hm.HpkeError, match="uncompressed"):
        KEM.encap(pk[:1568] + b"\x02" + pk[1569:])
