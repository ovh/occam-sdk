"""Wrapping a secret to a key only an enclave holds - the customer-side half.

Written from the scheme documented in ``occam_shared::secret_wrap`` and not
from its code, like ``clients/occam-verify``'s Rust reimplementation: two
readings of one document that must agree on bytes. The first user is
``occam.share_releaser``, which wraps its share of a split secret to the
key the enclave's ATTESTATION quote committed to (claim
``enclave_encryption_key``) instead of answering it in the clear to
whoever holds a valid result.

The scheme, ECIES over P-256::

    eph_sk, eph_pk <- fresh P-256 keypair, one per wrap
    z              <- ECDH(eph_sk, recipient_pk)          # x-coordinate, 32 B
    info           <- b"occam/secret-wrap/v1" || recipient_pk || eph_pk
    key            <- HKDF-SHA256(ikm=z, salt=none, info) # 32 B
    nonce          <- 12 random bytes
    ct             <- AES-256-GCM(key, nonce, plaintext, aad=info)

Both public keys are uncompressed SEC1 (65 bytes). The wire form is
``{"v": 1, "epk": b64url, "nonce": b64url, "ct": b64url}``, ``ct`` carrying the
16-byte GCM tag appended - the shape the agent's ``secret_wrap::unwrap`` reads.

Version 2: HPKE
(RFC 9180) base mode, single-shot, suite KEM 0x647a MLKEM768-X25519 (X-Wing),
KDF 0x0001 HKDF-SHA256, AEAD 0x0002 AES-256-GCM, through ``cryptography``'s own
HPKE (``KEM.MLKEM768_X25519``, its wheel's OpenSSL)::

    info    <- b"occam/secret-wrap/v2" || recipient_pk     # the 1216-byte X-Wing key
    aad     <- empty
    enc, ct <- SealBase(recipient_pk, info, aad, plaintext)

The wire form is ``{"v": 2, "enc": b64url(1120 bytes), "ct": b64url}``. The AAD
is empty: ``Suite.encrypt`` takes none in cryptography 50.0.1's public API, and
HPKE binds ``info`` into its key schedule already. An X-Wing key is the
ML-KEM-768 encapsulation key (1184 bytes) then the X25519 public key (32); its
private half is a 32-byte seed, expanded by SHAKE256 to 96 bytes (the ML-KEM
``d || z``, then the X25519 key). ``wrap_for`` is the choice of the version: v2
whenever the enclave registered an X-Wing key, never v1 then.

Held, with the Rust halves, to
``control-plane/shared/tests/fixtures/secret_wrap.json``, anchored on draft-ietf-hpke-pq-05
Appendix A.5.1.
"""

from __future__ import annotations

import base64
import os
import re
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import VerificationError

DOMAIN = b"occam/secret-wrap/v1"
PUBKEY_LEN = 65
VERSION = 1

DOMAIN_V2 = b"occam/secret-wrap/v2"
XWING_PUBKEY_LEN = 1216
XWING_ENC_LEN = 1120
XWING_SEED_LEN = 32
VERSION_V2 = 2
_MLKEM768_PK_LEN = 1184
_TAG_LEN = 16
_B64URL = re.compile(r"[A-Za-z0-9_-]*")

__all__ = [
    "wrap",
    "unwrap",
    "public_point",
    "wrap_v2",
    "unwrap_v2",
    "wrap_for",
    "seal_v2_with_info",
    "open_v2_with_info",
    "xwing_public_key",
    "DOMAIN",
    "DOMAIN_V2",
    "PUBKEY_LEN",
    "XWING_PUBKEY_LEN",
]


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _point(raw: bytes) -> ec.EllipticCurvePublicKey:
    if len(raw) != PUBKEY_LEN or raw[0] != 0x04:
        raise VerificationError("the recipient key is not a 65-byte uncompressed SEC1 point")
    try:
        return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError as e:
        raise VerificationError(f"the recipient key is not a point on P-256: {e}") from e


def _derive(z: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(z)


def public_point(private_key: ec.EllipticCurvePrivateKey) -> bytes:
    """The uncompressed SEC1 point of a private key - what a wrap targets."""
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


def wrap(recipient_pubkey: bytes, plaintext: bytes) -> dict[str, Any]:
    """Wrap ``plaintext`` to ``recipient_pubkey`` (65-byte SEC1). A fresh
    ephemeral key and nonce every call, so two wraps share no bytes."""
    recipient = _point(recipient_pubkey)
    eph = ec.generate_private_key(ec.SECP256R1())
    eph_pk = public_point(eph)
    z = eph.exchange(ec.ECDH(), recipient)
    info = DOMAIN + recipient_pubkey + eph_pk
    nonce = os.urandom(12)
    ct = AESGCM(_derive(z, info)).encrypt(nonce, plaintext, info)
    return {"v": VERSION, "epk": _b64(eph_pk), "nonce": _b64(nonce), "ct": _b64(ct)}


def unwrap(private_key: ec.EllipticCurvePrivateKey, wrapped: dict[str, Any]) -> bytes:
    """The recipient's side. Refuses, without saying which step failed, a
    version it does not know, a malformed field, or a ciphertext whose tag
    does not verify under the ``info`` both keys define."""
    if wrapped.get("v") != VERSION:
        raise VerificationError(f"unknown wrap version {wrapped.get('v')!r}")
    try:
        eph_pk = _unb64(wrapped["epk"])
        nonce = _unb64(wrapped["nonce"])
        ct = _unb64(wrapped["ct"])
    except (KeyError, ValueError, TypeError) as e:
        raise VerificationError("malformed wrapped secret") from e
    if len(nonce) != 12:
        raise VerificationError("malformed wrapped secret")
    eph = _point(eph_pk)
    info = DOMAIN + public_point(private_key) + eph_pk
    try:
        return AESGCM(_derive(private_key.exchange(ec.ECDH(), eph), info)).decrypt(nonce, ct, info)
    except Exception as e:  # noqa: BLE001 - one refusal for every failed step, by design
        raise VerificationError("the wrapped secret does not open with this key") from e


# --- v2: HPKE with X-Wing ----------------------------------------------------

def _suite():
    from cryptography.hazmat.primitives import hpke  # noqa: PLC0415 - cryptography 50 or newer

    return hpke.Suite(hpke.KEM.MLKEM768_X25519, hpke.KDF.HKDF_SHA256, hpke.AEAD.AES_256_GCM)


def _xwing_public(raw: bytes):
    from cryptography.hazmat.primitives import hpke  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519  # noqa: PLC0415

    if len(raw) != XWING_PUBKEY_LEN:
        raise VerificationError("the recipient key is not a 1216-byte X-Wing public key")
    try:
        return hpke.MLKEM768X25519PublicKey(
            mlkem.MLKEM768PublicKey.from_public_bytes(raw[:_MLKEM768_PK_LEN]),
            x25519.X25519PublicKey.from_public_bytes(raw[_MLKEM768_PK_LEN:]),
        )
    except ValueError as e:
        raise VerificationError(f"the recipient key is not an X-Wing public key: {e}") from e


def _xwing_parts(seed: bytes):
    import hashlib  # noqa: PLC0415

    from cryptography.hazmat.primitives.asymmetric import mlkem, x25519  # noqa: PLC0415

    if len(seed) != XWING_SEED_LEN:
        raise VerificationError("an X-Wing private key is a 32-byte seed")
    expanded = hashlib.shake_256(seed).digest(96)
    return (
        mlkem.MLKEM768PrivateKey.from_seed_bytes(expanded[:64]),
        x25519.X25519PrivateKey.from_private_bytes(expanded[64:96]),
    )


def xwing_public_key(seed: bytes) -> bytes:
    """The 1216-byte X-Wing public key of a 32-byte seed."""
    m, x = _xwing_parts(seed)
    raw = serialization.Encoding.Raw, serialization.PublicFormat.Raw
    return m.public_key().public_bytes(*raw) + x.public_key().public_bytes(*raw)


def seal_v2_with_info(recipient_pubkey: bytes, plaintext: bytes, info: bytes) -> tuple[bytes, bytes]:
    """The HPKE seal of v2 (X-Wing, HKDF-SHA256, AES-256-GCM, empty AAD) under
    a caller's ``info``: ``(enc, ct)``, ``enc`` 1120 bytes, ``ct`` with its
    tag. ``wrap_v2`` calls it with v2's info; the key mode ``okms``
    (``occam.okms_release``) with ``"okms/attested-decrypt/v1\\0" || key id ||
    nonce``. The one HPKE seal of this module."""
    recipient = _xwing_public(recipient_pubkey)
    out = _suite().encrypt(plaintext, recipient, info=info)
    return out[:XWING_ENC_LEN], out[XWING_ENC_LEN:]


def open_v2_with_info(seed: bytes, enc: bytes, ct: bytes, info: bytes) -> bytes:
    """The HPKE open of v2 under a caller's ``info``, for the holder of the
    32-byte X-Wing seed. Refuses an ``enc`` that is not 1120 bytes, a ``ct``
    shorter than its tag, and any failed open, with one refusal for the
    latter. The one HPKE open of this module."""
    from cryptography.hazmat.primitives import hpke  # noqa: PLC0415

    if len(enc) != XWING_ENC_LEN or len(ct) < _TAG_LEN:
        raise VerificationError("malformed wrapped secret")
    private = hpke.MLKEM768X25519PrivateKey(*_xwing_parts(seed))
    try:
        return _suite().decrypt(enc + ct, private, info=info)
    except Exception as e:  # noqa: BLE001 - one refusal for every failed step, by design
        raise VerificationError("the wrapped secret does not open with this key") from e


def wrap_v2(recipient_pubkey: bytes, plaintext: bytes) -> dict[str, Any]:
    """Wrap ``plaintext`` to an enclave's X-Wing key (1216 bytes), v2. A fresh
    encapsulation every call, so two wraps share no bytes."""
    enc, ct = seal_v2_with_info(recipient_pubkey, plaintext, DOMAIN_V2 + recipient_pubkey)
    return {"v": VERSION_V2, "enc": _b64(enc), "ct": _b64(ct)}


def unwrap_v2(seed: bytes, wrapped: dict[str, Any]) -> bytes:
    """The recipient's side of v2, for a Relying Party that holds the seed and
    for the tests. One refusal for every failed step."""
    if wrapped.get("v") != VERSION_V2 or set(wrapped) != {"v", "enc", "ct"}:
        raise VerificationError(f"not a v2 wrapped secret (v={wrapped.get('v')!r})")
    try:
        # The strict alphabet, as the Rust halves read it: Python's
        # urlsafe_b64decode also takes "+" and "/", which no base64url carries.
        if not all(_B64URL.fullmatch(wrapped[k]) for k in ("enc", "ct")):
            raise ValueError("not base64url")
        enc = _unb64(wrapped["enc"])
        ct = _unb64(wrapped["ct"])
    except (KeyError, ValueError, TypeError) as e:
        raise VerificationError("malformed wrapped secret") from e
    if len(enc) != XWING_ENC_LEN or len(ct) < _TAG_LEN:
        raise VerificationError("malformed wrapped secret")
    return open_v2_with_info(seed, enc, ct, DOMAIN_V2 + xwing_public_key(seed))


def wrap_for(p256_pubkey: bytes | None, xwing_pubkey: bytes | None, plaintext: bytes) -> dict[str, Any] | None:
    """The choice of the version, as ``occam_shared::secret_wrap::wrap_for``
    makes it: v2 to the X-Wing key whenever there is one (never v1 then), v1
    to the P-256 key otherwise, ``None`` (nothing to wrap to) without either.
    An empty key counts as none; a key that does not parse is refused."""
    if xwing_pubkey:
        return wrap_v2(xwing_pubkey, plaintext)
    if p256_pubkey:
        return wrap(p256_pubkey, plaintext)
    return None
