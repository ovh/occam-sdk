"""Attestation binding v2: the independent half of ``occam_shared::attest_binding``'s v2.

A Relying Party that wants a result about *now* gives the enclave a nonce,
which the service signs into the result's ``eat_nonce``. Under binding v2 the enclave's agent also puts that nonce
into what its TEE signs:

    head_v2      = SHA256("occam/attest-binding/v2\\0"
                          || u32_be(len) || server_nonce text
                          || enclave_id (16 bytes)
                          || u32_be(len) || rp_nonce text)
    user_data_v2 = head_v2 || the tail of the v1 block (32 zero bytes,
                   SHA256 of the key set, or the GPU part)
    REPORT_DATA  = SHA256(user_data_v2) || 32 zero bytes

The service verifies the quote against that block before it signs a result,
and then writes ``"eat_nonce_bound": true`` into it. A result whose quote did
not commit to its nonce (an agent of before, binding v1) carries no
``eat_nonce_bound``: its freshness toward you rests on a database row the
operator can write, not on the hardware's signature. Ask
:class:`occam.verify.VerifyOptions` for ``require_bound_nonce=True`` to refuse
such a result.

- Both nonces enter as their base64url TEXT, never their decoded bytes: this
  half takes ``str`` and refuses ``bytes``.
- The domain keeps a v2 head from ever equalling a v1 head.

This module was written from that description, not ported from the Rust: two
readings of one binding, held to the same vectors
(``tests/vectors/attest_binding_v2.json``), computed outside both.

Standard library only.
"""

from __future__ import annotations

import hashlib
import struct
import uuid
from typing import Any, Mapping, Union

__all__ = [
    "BINDING_V2",
    "BINDING_V2_DOMAIN",
    "BOUND_CLAIM",
    "attest_binding_v1",
    "attest_binding_v2",
    "nonce_bound",
    "with_relying_party_nonce",
]

BINDING_V2_DOMAIN = b"occam/attest-binding/v2\x00"

#: The ``binding_version`` an agent sends for binding v2.
BINDING_V2 = 2

#: The result's claim that its quote committed to its ``eat_nonce``.
BOUND_CLAIM = "eat_nonce_bound"

_U32_MAX = 0xFFFFFFFF

EnclaveId = Union[str, uuid.UUID]


def _enclave_bytes(enclave_id: EnclaveId) -> bytes:
    if isinstance(enclave_id, uuid.UUID):
        return enclave_id.bytes
    if isinstance(enclave_id, str):
        return uuid.UUID(enclave_id).bytes
    raise TypeError("enclave_id is a UUID or its text")


def _text(name: str, value: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f"{name} is the base64url text (a str), never its decoded bytes")
    raw = value.encode("ascii")
    if len(raw) > _U32_MAX:
        raise ValueError(f"{name} is longer than a u32 prefix carries")
    return raw


def attest_binding_v1(server_nonce: str, enclave_id: EnclaveId) -> bytes:
    """Binding v1's head, ``SHA256(server_nonce text || enclave_id)``: what a quote of before commits to."""
    return hashlib.sha256(_text("server_nonce", server_nonce) + _enclave_bytes(enclave_id)).digest()


def attest_binding_v2(server_nonce: str, enclave_id: EnclaveId, rp_nonce: str) -> bytes:
    """Binding v2's 32-byte head: the server nonce, the enclave and the Relying Party nonce."""
    sn = _text("server_nonce", server_nonce)
    rp = _text("rp_nonce", rp_nonce)
    return hashlib.sha256(
        BINDING_V2_DOMAIN
        + struct.pack(">I", len(sn))
        + sn
        + _enclave_bytes(enclave_id)
        + struct.pack(">I", len(rp))
        + rp
    ).digest()


def with_relying_party_nonce(block: bytes, server_nonce: str, enclave_id: EnclaveId, rp_nonce: str) -> bytes:
    """A 64-byte v1 block with its head replaced by :func:`attest_binding_v2`'s, its tail unchanged."""
    if not isinstance(block, (bytes, bytearray)) or len(block) != 64:
        raise ValueError("block is the 64-byte user_data of binding v1")
    return attest_binding_v2(server_nonce, enclave_id, rp_nonce) + bytes(block[32:])


def nonce_bound(claims: Mapping[str, Any]) -> bool:
    """Whether a result's ``eat_nonce`` is bound by the hardware: ``eat_nonce_bound`` is ``true``
    and an ``eat_nonce`` is present. Anything else (absent, ``false``, not a boolean) is not bound."""
    return claims.get(BOUND_CLAIM) is True and isinstance(claims.get("eat_nonce"), str)
