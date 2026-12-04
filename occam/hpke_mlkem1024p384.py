"""HPKE base mode with MLKEM1024-P384, the client's half of confidential inference.

Confidential inference encrypts each prompt end to end to a key born in the
gateway of an attested VM (RFC 9458, :mod:`occam.ohttp`). The one suite is
hybrid post-quantum: MLKEM1024-P384, HPKE KEM ``0x0051``
(``draft-ietf-hpke-pq-05`` section 4, from ``draft-irtf-cfrg-concrete-hybrid-kems``),
HKDF-SHA384 (``0x0002``), AES-256-GCM (``0x0002``): exactly the suite of the
draft's Appendix A.6, and the suite of ``secret_wrap`` v3. A recording of a
request is safe as long as either ML-KEM-1024 or P-384 holds. It replaced
X-Wing (ML-KEM-768 and X25519, KEM ``0x647a``, the suite of earlier
releases): ML-KEM-1024 is the parameter set CNSA 2.0 approves, and there is
one suite at a time, no weaker one to fall back to.

# Why HPKE is written here

``cryptography`` 50 has this KEM's HPKE (``hpke.KEM.MLKEM1024_P384``), but
single-shot only: no context, so no ``Export``, which RFC 9458 section 4.4
needs to encrypt the response. So this module writes RFC 9180's base-mode key
schedule and its exporter (sections 5.1, 5.2, 5.3) and the hybrid KEM's
encapsulation and decapsulation over ``cryptography``'s vetted primitives
only: ML-KEM-1024 (FIPS 203) and P-384 ECDH for the two halves, SHA3-256 for
the combiner, SHAKE256 for DeriveKeyPair, HMAC and HKDF-Expand (SHA-384, and
SHA-256 for the RFC 9458 example the tests run) for the key schedule,
AES-GCM for the AEAD. Nothing here is a primitive of its own. The seed's
expansion (SHAKE256 to 112 bytes: ML-KEM-1024's ``d || z``, then the P-384
scalar, refused when zero or not below the order) and the public key of a
seed are :mod:`occam.secret_wrap`'s, the SDK's one reading of this KEM's
keys (``secret_wrap`` v3), never a second one.

It is a port of a published format, not a second reading of the gateway:
``tests/test_hpke_mlkem1024p384.py`` holds it to ``draft-ietf-hpke-pq-05``
Appendix A.6 (DeriveKeyPair, decapsulation, the key schedule, ten
encryptions and five exports, copied from the hpke working group's
test-vectors.json into the gateway's test vectors), to RFC 9180's
KEM-free part of the same key schedule through RFC 9458's worked example, and
to ``cryptography``'s own single-shot MLKEM1024-P384 HPKE in both directions
(it opens what this module seals, and this module opens what it seals).

One limit, said: ``cryptography`` offers no deterministic ML-KEM
encapsulation, so the vector's encapsulation itself (from its ``ikmE``) is
not reproduced; its decapsulation is, and the P-384 half of its ``enc`` is
recomputed from ``ikmE``.

# MLKEM1024-P384, as the module computes it

::

    DeriveKeyPair(ikm): sk = SHAKE256(ikm ‖ "HPKE-v1" ‖ "KEM" ‖ 0x0051 ‖
                                      u16(13) ‖ "DeriveKeyPair" ‖ u16(32), 32)
    expand(sk):         e = SHAKE256(sk, 112); ML-KEM-1024 from the seed
                        e[0:64] (d ‖ z), P-384 scalar OS2IP(e[64:112])
    pk                = ek_PQ (1568) ‖ ek_T (97, uncompressed)
    enc               = ct_PQ (1568) ‖ ct_T (97, uncompressed)
    shared_secret     = SHA3-256(ss_PQ ‖ ss_T (48, the x coordinate) ‖ ct_T ‖
                                 ek_T ‖ "MLKEM1024-P384")
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from . import secret_wrap
from .errors import OccamError, VerificationError

__all__ = [
    "AEAD_AES_128_GCM",
    "AEAD_AES_256_GCM",
    "AEAD_CHACHA20_POLY1305",
    "KDF_HKDF_SHA256",
    "KDF_HKDF_SHA384",
    "KEM_MLKEM1024_P384",
    "MLKEM1024_P384",
    "Context",
    "HpkeError",
    "MlKem1024P384Kem",
    "key_schedule",
    "labeled_expand",
    "labeled_extract",
    "setup_base_receiver",
    "setup_base_sender",
]

KEM_MLKEM1024_P384 = 0x0051
KDF_HKDF_SHA256 = 0x0001
KDF_HKDF_SHA384 = 0x0002
AEAD_AES_128_GCM = 0x0001
AEAD_AES_256_GCM = 0x0002
AEAD_CHACHA20_POLY1305 = 0x0003

_VERSION = b"HPKE-v1"
_KEM_LABEL = b"MLKEM1024-P384"
_MLKEM_LEN = 1568  # ML-KEM-1024's encapsulation key and ciphertext alike
_POINT_LEN = 97  # an uncompressed P-384 point
#: The hash of each KDF this module implements, and its Nh (RFC 9180 section 7.2).
_KDF = {KDF_HKDF_SHA256: (hashes.SHA256, 32), KDF_HKDF_SHA384: (hashes.SHA384, 48)}
#: (Nk, Nn) of each AEAD (RFC 9180 section 7.3).
_AEAD = {AEAD_AES_128_GCM: (16, 12), AEAD_AES_256_GCM: (32, 12), AEAD_CHACHA20_POLY1305: (32, 12)}


class HpkeError(OccamError, ValueError):
    """A key, an encapsulation or a ciphertext that does not hold, or does not open."""


def _mlkem():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem  # noqa: PLC0415
    except ImportError as exc:  # pragma: no cover - the message is the point
        raise HpkeError(
            "MLKEM1024-P384 needs ML-KEM-1024 from cryptography: cryptography 50.0.1 or later (the SDK's floor), "
            "built on an OpenSSL (3.5 or later), AWS-LC or BoringSSL that has it, as its published wheels are"
        ) from exc
    return mlkem


def _shake256(data: bytes, n: int) -> bytes:
    h = hashes.Hash(hashes.SHAKE256(digest_size=n))
    h.update(data)
    return h.finalize()


def _sha3_256(data: bytes) -> bytes:
    h = hashes.Hash(hashes.SHA3_256())
    h.update(data)
    return h.finalize()


def _u16(n: int) -> bytes:
    return struct.pack(">H", n)


def _point(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


# ── MLKEM1024-P384 (draft-ietf-hpke-pq-05 section 4, draft-irtf-cfrg-concrete-hybrid-kems) ──


class MlKem1024P384Kem:
    """MLKEM1024-P384, HPKE KEM ``0x0051``: Nsk 32, Npk 1665, Nenc 1665, Nsecret 32."""

    kem_id = KEM_MLKEM1024_P384
    nsk = 32
    npk = 1665
    nenc = 1665
    nsecret = 32

    def derive_keypair(self, ikm: bytes) -> tuple[bytes, bytes]:
        """``(sk, pk)``: HPKE's DeriveKeyPair (SHAKE256 LabeledDerive to a 32-byte seed)."""
        ikm = bytes(ikm)
        msg = (
            ikm + _VERSION + b"KEM" + _u16(KEM_MLKEM1024_P384)
            + _u16(len(b"DeriveKeyPair")) + b"DeriveKeyPair" + _u16(32)
        )
        sk = _shake256(msg, 32)
        return sk, self.public_key(sk)

    def _expand(self, sk: bytes):
        _mlkem()
        if len(sk) != self.nsk:
            raise HpkeError(f"an MLKEM1024-P384 private key is {self.nsk} bytes, not {len(sk)}")
        try:
            return secret_wrap._mlkem1024p384_parts(bytes(sk))  # noqa: SLF001 - the SDK's one expansion
        except VerificationError as exc:  # a P-384 candidate that is no scalar, about one seed in 2^190
            raise HpkeError(str(exc)) from exc

    def public_key(self, sk: bytes) -> bytes:
        """The 1665-byte public key of a 32-byte private key."""
        self._expand(sk)  # the length and the scalar refused here, as an HpkeError
        return secret_wrap.mlkem1024p384_public_key(bytes(sk))

    def private_key_objects(self, sk: bytes):
        """``(ML-KEM-1024 private key, P-384 private key)``, as ``cryptography`` holds them."""
        return self._expand(sk)

    def _public(self, pk: bytes):
        mlkem = _mlkem()
        pk = bytes(pk)
        if len(pk) != self.npk:
            raise HpkeError(f"an MLKEM1024-P384 public key is {self.npk} bytes, not {len(pk)}")
        if pk[_MLKEM_LEN] != 0x04:
            raise HpkeError("the MLKEM1024-P384 public key's P-384 half is not an uncompressed point")
        try:
            return (
                mlkem.MLKEM1024PublicKey.from_public_bytes(pk[:_MLKEM_LEN]),
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), pk[_MLKEM_LEN:]),
            )
        except ValueError as exc:
            raise HpkeError("the MLKEM1024-P384 public key does not hold") from exc

    @staticmethod
    def _combine(ss_pq: bytes, ss_t: bytes, ct_t: bytes, ek_t: bytes) -> bytes:
        return _sha3_256(ss_pq + ss_t + ct_t + ek_t + _KEM_LABEL)

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        """``(shared_secret, enc)`` to the public key ``pk``, with fresh randomness."""
        pk_pq, pk_t = self._public(pk)
        ss_pq, ct_pq = pk_pq.encapsulate()
        ek = ec.generate_private_key(ec.SECP384R1())
        ct_t = _point(ek.public_key())
        ss_t = ek.exchange(ec.ECDH(), pk_t)
        return self._combine(ss_pq, ss_t, ct_t, bytes(pk[_MLKEM_LEN:])), ct_pq + ct_t

    def decap(self, sk: bytes, enc: bytes) -> bytes:
        """The shared secret ``enc`` carries for the private key ``sk``."""
        enc = bytes(enc)
        if len(enc) != self.nenc:
            raise HpkeError(f"an MLKEM1024-P384 encapsulation is {self.nenc} bytes, not {len(enc)}")
        sk_pq, sk_t = self._expand(sk)
        ct_t = enc[_MLKEM_LEN:]
        if ct_t[0] != 0x04:
            raise HpkeError("the MLKEM1024-P384 encapsulation's P-384 half is not an uncompressed point")
        try:
            ss_pq = sk_pq.decapsulate(enc[:_MLKEM_LEN])
            ss_t = sk_t.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), ct_t))
        except ValueError as exc:
            raise HpkeError("the MLKEM1024-P384 encapsulation does not decapsulate") from exc
        return self._combine(ss_pq, ss_t, ct_t, _point(sk_t.public_key()))


#: The one KEM confidential inference uses.
MLKEM1024_P384 = MlKem1024P384Kem()


# ── RFC 9180 section 5: the key schedule, base mode ──────────────────────────


def _hash(kdf_id: int):
    if kdf_id not in _KDF:
        raise HpkeError(f"the KDF 0x{kdf_id:04x} is not one this module implements")
    return _KDF[kdf_id]


def _suite_id(kem_id: int, kdf_id: int, aead_id: int) -> bytes:
    return b"HPKE" + struct.pack(">HHH", kem_id, kdf_id, aead_id)


def labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes, *, kdf_id: int) -> bytes:
    """RFC 9180 section 4: HKDF-Extract(salt, "HPKE-v1" ‖ suite_id ‖ label ‖ ikm), the KDF's hash."""
    algorithm, _ = _hash(kdf_id)
    h = hmac.HMAC(bytes(salt), algorithm())  # an empty salt is HMAC's zero key, as RFC 5869 says
    h.update(_VERSION + suite_id + label + bytes(ikm))
    return h.finalize()


def labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int, *, kdf_id: int) -> bytes:
    """RFC 9180 section 4: HKDF-Expand(prk, u16(L) ‖ "HPKE-v1" ‖ suite_id ‖ label ‖ info, L), the KDF's hash."""
    algorithm, _ = _hash(kdf_id)
    return HKDFExpand(algorithm(), length, _u16(length) + _VERSION + suite_id + label + bytes(info)).derive(prk)


@dataclass
class Context:
    """An HPKE context (RFC 9180 section 5.2): seal or open in sequence, export."""

    suite_id: bytes
    kdf_id: int
    aead_id: int
    key: bytes
    base_nonce: bytes
    exporter_secret: bytes
    seq: int = field(default=0)

    def _aead(self):
        return ChaCha20Poly1305(self.key) if self.aead_id == AEAD_CHACHA20_POLY1305 else AESGCM(self.key)

    def _nonce(self) -> bytes:
        nn = len(self.base_nonce)
        if self.seq >= 1 << (8 * nn):
            raise HpkeError("the context's sequence number is exhausted")
        seq = self.seq.to_bytes(nn, "big")
        return bytes(a ^ b for a, b in zip(self.base_nonce, seq))

    def seal(self, pt: bytes, aad: bytes = b"") -> bytes:
        ct = self._aead().encrypt(self._nonce(), bytes(pt), bytes(aad))
        self.seq += 1
        return ct

    def open(self, ct: bytes, aad: bytes = b"") -> bytes:
        try:
            pt = self._aead().decrypt(self._nonce(), bytes(ct), bytes(aad))
        except Exception as exc:  # noqa: BLE001 - InvalidTag and length errors alike
            raise HpkeError("the ciphertext does not open with this context") from exc
        self.seq += 1
        return pt

    def export(self, exporter_context: bytes, length: int) -> bytes:
        """RFC 9180 section 5.3: LabeledExpand(exporter_secret, "sec", exporter_context, L)."""
        return labeled_expand(self.suite_id, self.exporter_secret, b"sec", exporter_context, length, kdf_id=self.kdf_id)


def key_schedule(shared_secret: bytes, info: bytes, *, kem_id: int, kdf_id: int, aead_id: int) -> Context:
    """RFC 9180 section 5.1, base mode (no PSK): the context of ``shared_secret`` and ``info``."""
    _, nh = _hash(kdf_id)
    if aead_id not in _AEAD:
        raise HpkeError(f"the AEAD 0x{aead_id:04x} is not one this module implements")
    nk, nn = _AEAD[aead_id]
    sid = _suite_id(kem_id, kdf_id, aead_id)
    psk_id_hash = labeled_extract(sid, b"", b"psk_id_hash", b"", kdf_id=kdf_id)
    info_hash = labeled_extract(sid, b"", b"info_hash", info, kdf_id=kdf_id)
    ks_context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(sid, shared_secret, b"secret", b"", kdf_id=kdf_id)
    return Context(
        suite_id=sid,
        kdf_id=kdf_id,
        aead_id=aead_id,
        key=labeled_expand(sid, secret, b"key", ks_context, nk, kdf_id=kdf_id),
        base_nonce=labeled_expand(sid, secret, b"base_nonce", ks_context, nn, kdf_id=kdf_id),
        exporter_secret=labeled_expand(sid, secret, b"exp", ks_context, nh, kdf_id=kdf_id),
    )


def setup_base_sender(kem, pk: bytes, info: bytes, *, kdf_id: int, aead_id: int) -> tuple[bytes, Context]:
    """``(enc, context)``: RFC 9180 SetupBaseS with ``kem`` (MLKEM1024-P384 in production)."""
    shared_secret, enc = kem.encap(pk)
    return enc, key_schedule(shared_secret, info, kem_id=kem.kem_id, kdf_id=kdf_id, aead_id=aead_id)


def setup_base_receiver(kem, sk: bytes, enc: bytes, info: bytes, *, kdf_id: int, aead_id: int) -> Context:
    """RFC 9180 SetupBaseR with ``kem``."""
    shared_secret = kem.decap(sk, enc)
    return key_schedule(shared_secret, info, kem_id=kem.kem_id, kdf_id=kdf_id, aead_id=aead_id)
