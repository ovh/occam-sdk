"""HPKE base mode with X-Wing (MLKEM768-X25519), the client's half of confidential inference.

Confidential inference encrypts each prompt end to end to a key born in the
gateway of an attested VM (RFC 9458, :mod:`occam.ohttp`). The one suite is
hybrid post-quantum: X-Wing,
HPKE KEM ``0x647a`` (``draft-ietf-hpke-pq-05`` section 4, "MLKEM768-X25519",
which ``draft-irtf-cfrg-concrete-hybrid-kems`` says is identical to X-Wing),
HKDF-SHA256 (``0x0001``), AES-256-GCM (``0x0002``). A recording of a request
is safe as long as either ML-KEM-768 or X25519 holds.

# Why HPKE is written here

``cryptography`` 50 has X-Wing's HPKE (``hpke.KEM.MLKEM768_X25519``), but
single-shot only: no context, so no ``Export``, which RFC 9458 section 4.4
needs to encrypt the response. ``pyhpke`` has no post-quantum KEM. So this
module writes RFC 9180's base-mode key schedule and its exporter (section
5.1, 5.2, 5.3) and X-Wing's encapsulation over ``cryptography``'s vetted
primitives only: ML-KEM-768 (FIPS 203) and X25519 for the two halves,
SHA3-256 for the X-Wing combiner, SHAKE256 for the key expansion and
DeriveKeyPair, HMAC-SHA256 and HKDF-Expand for the key schedule, AES-GCM and
ChaCha20-Poly1305 for the AEAD. Nothing here is a primitive of its own.

It is a port of a published format, not a second reading of the gateway:
``tests/test_hpke_xwing.py``
holds it to ``draft-ietf-hpke-pq-05`` Appendix A.5 (DeriveKeyPair,
decapsulation, the key schedule, ten encryptions and five exports, copied by
``tools/testdata/ci-gateway-vectors.py`` from the hpke working group's
test-vectors.json into the gateway's fixture), to RFC 9180's DHKEM-free part
of the same key schedule through RFC 9458's worked example, and to
``cryptography``'s own single-shot X-Wing HPKE in both directions (it opens
what this module seals, and this module opens what it seals).

One limit, said: ``cryptography`` offers no deterministic ML-KEM
encapsulation, so the vector's encapsulation itself (from its ``ikmE``) is
not reproduced; its decapsulation is, and the X25519 half of its ``enc`` is
recomputed from ``ikmE``.

# X-Wing, as the module computes it

::

    DeriveKeyPair(ikm): sk = SHAKE256(ikm ‖ "HPKE-v1" ‖ "KEM" ‖ 0x647a ‖
                                      u16(13) ‖ "DeriveKeyPair" ‖ u16(32), 32)
    expand(sk):         e = SHAKE256(sk, 96); ML-KEM-768 from the seed
                        e[0:64] (d ‖ z), X25519 private key e[64:96]
    pk                = pk_M (1184) ‖ pk_X (32)
    enc               = ct_M (1088) ‖ ct_X (32)
    shared_secret     = SHA3-256(ss_M ‖ ss_X ‖ ct_X ‖ pk_X ‖ "\\.//^\\")
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from .errors import OccamError

__all__ = [
    "AEAD_AES_128_GCM",
    "AEAD_AES_256_GCM",
    "AEAD_CHACHA20_POLY1305",
    "KDF_HKDF_SHA256",
    "KEM_XWING",
    "XWING",
    "Context",
    "HpkeError",
    "XWingKem",
    "key_schedule",
    "labeled_expand",
    "labeled_extract",
    "setup_base_receiver",
    "setup_base_sender",
]

KEM_XWING = 0x647A
KDF_HKDF_SHA256 = 0x0001
AEAD_AES_128_GCM = 0x0001
AEAD_AES_256_GCM = 0x0002
AEAD_CHACHA20_POLY1305 = 0x0003

_VERSION = b"HPKE-v1"
_XWING_LABEL = b"\\.//^\\"
_NH = 32  # HKDF-SHA256
#: (Nk, Nn) of each AEAD (RFC 9180 section 7.3).
_AEAD = {AEAD_AES_128_GCM: (16, 12), AEAD_AES_256_GCM: (32, 12), AEAD_CHACHA20_POLY1305: (32, 12)}


class HpkeError(OccamError, ValueError):
    """A key, an encapsulation or a ciphertext that does not hold, or does not open."""


def _mlkem():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem, x25519  # noqa: PLC0415
    except ImportError as exc:  # pragma: no cover - the message is the point
        raise HpkeError(
            "X-Wing needs ML-KEM-768 from cryptography: cryptography 50.0.1 or later, built on an "
            "OpenSSL (3.5 or later), AWS-LC or BoringSSL that has it (every published wheel since 48 does)"
        ) from exc
    return mlkem, x25519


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


# ── X-Wing (draft-ietf-hpke-pq-05 section 4, draft-connolly-cfrg-xwing-kem) ──


class XWingKem:
    """X-Wing, HPKE KEM ``0x647a``: Nsk 32, Npk 1216, Nenc 1120, Nsecret 32."""

    kem_id = KEM_XWING
    nsk = 32
    npk = 1216
    nenc = 1120
    nsecret = 32

    def derive_keypair(self, ikm: bytes) -> tuple[bytes, bytes]:
        """``(sk, pk)``: HPKE's DeriveKeyPair (SHAKE256 LabeledDerive to a 32-byte seed)."""
        ikm = bytes(ikm)
        msg = ikm + _VERSION + b"KEM" + _u16(KEM_XWING) + _u16(len(b"DeriveKeyPair")) + b"DeriveKeyPair" + _u16(32)
        sk = _shake256(msg, 32)
        return sk, self.public_key(sk)

    def _expand(self, sk: bytes):
        mlkem, x25519 = _mlkem()
        if len(sk) != self.nsk:
            raise HpkeError(f"an X-Wing private key is {self.nsk} bytes, not {len(sk)}")
        e = _shake256(bytes(sk), 96)
        sk_m = mlkem.MLKEM768PrivateKey.from_seed_bytes(e[:64])
        sk_x = x25519.X25519PrivateKey.from_private_bytes(e[64:96])
        return sk_m, sk_x

    def public_key(self, sk: bytes) -> bytes:
        """The 1216-byte public key of a 32-byte private key."""
        sk_m, sk_x = self._expand(sk)
        return sk_m.public_key().public_bytes_raw() + sk_x.public_key().public_bytes_raw()

    def private_key_objects(self, sk: bytes):
        """``(ML-KEM-768 private key, X25519 private key)``, as ``cryptography`` holds them."""
        return self._expand(sk)

    def _public(self, pk: bytes):
        mlkem, x25519 = _mlkem()
        if len(pk) != self.npk:
            raise HpkeError(f"an X-Wing public key is {self.npk} bytes, not {len(pk)}")
        try:
            return (
                mlkem.MLKEM768PublicKey.from_public_bytes(bytes(pk[:1184])),
                x25519.X25519PublicKey.from_public_bytes(bytes(pk[1184:])),
            )
        except ValueError as exc:
            raise HpkeError("the X-Wing public key does not hold") from exc

    @staticmethod
    def _combine(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
        return _sha3_256(ss_m + ss_x + ct_x + pk_x + _XWING_LABEL)

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        """``(shared_secret, enc)`` to the public key ``pk``, with fresh randomness."""
        _, x25519 = _mlkem()
        pk_m, pk_x = self._public(pk)
        ss_m, ct_m = pk_m.encapsulate()
        ek_x = x25519.X25519PrivateKey.generate()
        ct_x = ek_x.public_key().public_bytes_raw()
        try:
            ss_x = ek_x.exchange(pk_x)
        except ValueError as exc:  # a low-order point: refused, never an all-zero secret
            raise HpkeError("the X-Wing public key's X25519 half is not usable") from exc
        return self._combine(ss_m, ss_x, ct_x, bytes(pk[1184:])), ct_m + ct_x

    def decap(self, sk: bytes, enc: bytes) -> bytes:
        """The shared secret ``enc`` carries for the private key ``sk``."""
        _, x25519 = _mlkem()
        enc = bytes(enc)
        if len(enc) != self.nenc:
            raise HpkeError(f"an X-Wing encapsulation is {self.nenc} bytes, not {len(enc)}")
        sk_m, sk_x = self._expand(sk)
        try:
            ss_m = sk_m.decapsulate(enc[:1088])
            ss_x = sk_x.exchange(x25519.X25519PublicKey.from_public_bytes(enc[1088:]))
        except ValueError as exc:
            raise HpkeError("the X-Wing encapsulation does not decapsulate") from exc
        pk_x = sk_x.public_key().public_bytes_raw()
        return self._combine(ss_m, ss_x, enc[1088:], pk_x)


#: The one KEM confidential inference uses.
XWING = XWingKem()


# ── RFC 9180 section 5: the key schedule, base mode, HKDF-SHA256 ─────────────


def _suite_id(kem_id: int, kdf_id: int, aead_id: int) -> bytes:
    return b"HPKE" + struct.pack(">HHH", kem_id, kdf_id, aead_id)


def labeled_extract(suite_id: bytes, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    """RFC 9180 section 4: HKDF-Extract(salt, "HPKE-v1" ‖ suite_id ‖ label ‖ ikm), SHA-256."""
    h = hmac.HMAC(bytes(salt), hashes.SHA256())  # an empty salt is HMAC's zero key, as RFC 5869 says
    h.update(_VERSION + suite_id + label + bytes(ikm))
    return h.finalize()


def labeled_expand(suite_id: bytes, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    """RFC 9180 section 4: HKDF-Expand(prk, u16(L) ‖ "HPKE-v1" ‖ suite_id ‖ label ‖ info, L), SHA-256."""
    return HKDFExpand(hashes.SHA256(), length, _u16(length) + _VERSION + suite_id + label + bytes(info)).derive(prk)


@dataclass
class Context:
    """An HPKE context (RFC 9180 section 5.2): seal or open in sequence, export."""

    suite_id: bytes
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
        return labeled_expand(self.suite_id, self.exporter_secret, b"sec", exporter_context, length)


def key_schedule(shared_secret: bytes, info: bytes, *, kem_id: int, kdf_id: int, aead_id: int) -> Context:
    """RFC 9180 section 5.1, base mode (no PSK): the context of ``shared_secret`` and ``info``."""
    if kdf_id != KDF_HKDF_SHA256:
        raise HpkeError(f"the KDF 0x{kdf_id:04x} is not one this module implements")
    if aead_id not in _AEAD:
        raise HpkeError(f"the AEAD 0x{aead_id:04x} is not one this module implements")
    nk, nn = _AEAD[aead_id]
    sid = _suite_id(kem_id, kdf_id, aead_id)
    psk_id_hash = labeled_extract(sid, b"", b"psk_id_hash", b"")
    info_hash = labeled_extract(sid, b"", b"info_hash", info)
    ks_context = b"\x00" + psk_id_hash + info_hash
    secret = labeled_extract(sid, shared_secret, b"secret", b"")
    return Context(
        suite_id=sid,
        aead_id=aead_id,
        key=labeled_expand(sid, secret, b"key", ks_context, nk),
        base_nonce=labeled_expand(sid, secret, b"base_nonce", ks_context, nn),
        exporter_secret=labeled_expand(sid, secret, b"exp", ks_context, _NH),
    )


def setup_base_sender(kem, pk: bytes, info: bytes, *, kdf_id: int, aead_id: int) -> tuple[bytes, Context]:
    """``(enc, context)``: RFC 9180 SetupBaseS with ``kem`` (X-Wing in production)."""
    shared_secret, enc = kem.encap(pk)
    return enc, key_schedule(shared_secret, info, kem_id=kem.kem_id, kdf_id=kdf_id, aead_id=aead_id)


def setup_base_receiver(kem, sk: bytes, enc: bytes, info: bytes, *, kdf_id: int, aead_id: int) -> Context:
    """RFC 9180 SetupBaseR with ``kem``."""
    shared_secret = kem.decap(sk, enc)
    return key_schedule(shared_secret, info, kem_id=kem.kem_id, kdf_id=kdf_id, aead_id=aead_id)
