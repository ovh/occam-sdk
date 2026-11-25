"""The confidential inference binding: the independent half of ``occam_shared::inference_binding``.

In confidential inference, a client's proxy encrypts prompts end to end
(OHTTP, RFC 9458) to an HPKE key born in the gateway of an attested cVM or
TD. Before it sends anything, it must know that the key configuration it
encrypts to is the one a VM of the expected measurement asked a verdict for.
The gateway has the agent sign this nonce into its attestation result as
``eat_nonce``:

    ci_key_nonce = SHA256("occam/ci-key/v1\\0"
                          || u32_be(len) || key_config     (RFC 9458 section 3, its bytes as published)
                          || u64_be(not_after)             (Unix seconds)
                          || u32_be(len) || client nonce)  (its base64url TEXT, as sent)
    eat_nonce    = base64url without padding of the 32 bytes: 43 characters

- The key configuration is bound as the bytes published, never parsed or
  re-encoded here: 1 to ``MAX_KEY_CONFIG_BYTES`` (2048) bytes.
- ``not_after`` is the key's last second (Unix time), 1 to 2**64 - 1; 0 is
  refused.
- The client nonce is a Relying Party nonce (:mod:`occam.relying_party_nonce`:
  11 to 86 base64url characters, canonical) and enters as its text.
- The refusals are checked in a fixed order, the service's:
  ``key_config_empty``, ``key_config_too_long``, ``not_after_zero``, then
  ``nonce_alphabet``, ``nonce_length``, ``nonce_encoding`` (the Relying Party
  nonce's own order). Inputs that break two rules are refused under the
  earlier one.

The binding proves "a VM of this measurement asked, now, for a verdict over
this key configuration"; it does not prove that the private key never left
the VM (that rests on the gateway's measured code), and it says
nothing of the clock: whether ``not_after`` is ahead and the result's ``iat``
recent is the caller's to check.

This module was written from that description, not ported from the Rust: two
readings of one binding that must agree, held to the same vectors
(``control-plane/shared/tests/fixtures/inference_binding.json``), computed
outside both by ``tools/testdata/inference-binding-vectors.py``. Standard
library only.

    from occam import inference_binding as ib
    from occam import relying_party_nonce

    mine = relying_party_nonce.new()
    n = ib.ci_key_nonce(key_config, not_after=not_after, client_nonce=mine)
    expected = ib.eat_nonce(n)   # hand to verify(..., expected_nonce=expected)
"""

from __future__ import annotations

import base64
import hashlib
import struct

from . import relying_party_nonce
from .errors import OccamError

__all__ = [
    "BindingRefused",
    "CI_KEY_NONCE_DOMAIN",
    "EAT_NONCE_CHARS",
    "MAX_KEY_CONFIG_BYTES",
    "NONCE_LEN",
    "REFUSALS",
    "ci_key_nonce",
    "eat_nonce",
]

CI_KEY_NONCE_DOMAIN = b"occam/ci-key/v1\x00"

#: The nonce is 32 bytes.
NONCE_LEN = 32
#: The nonce as an EAT carries it, base64url without padding: 43 characters.
EAT_NONCE_CHARS = -(-NONCE_LEN * 4 // 3)
#: The longest key configuration bound, in bytes.
MAX_KEY_CONFIG_BYTES = 2048

#: The names a refusal can have, in the order the rules are checked.
REFUSALS = (
    "key_config_empty",
    "key_config_too_long",
    "not_after_zero",
    "nonce_alphabet",
    "nonce_length",
    "nonce_encoding",
)

_U64_MAX = 2**64 - 1


class BindingRefused(OccamError, ValueError):
    """Inputs the binding refuses; ``refusal`` names the rule, as the service does.

    The message never repeats the client nonce.
    """

    def __init__(self, refusal: str, message: str) -> None:
        self.refusal = refusal
        super().__init__(message)


def _prefixed(b: bytes) -> bytes:
    # Both lengths are bounded before they are written (2048 and 86), far
    # below what a u32 carries.
    return struct.pack(">I", len(b)) + b


def ci_key_nonce(key_config: bytes, *, not_after: int, client_nonce: str) -> bytes:
    """The 32-byte nonce a gateway's attestation result carries as ``eat_nonce`` (see :func:`eat_nonce`).

    :raises TypeError: a field of the wrong type.
    :raises ValueError: ``not_after`` outside 0 to 2**64 - 1 (a u64 cannot hold it).
    :raises BindingRefused: a rule broken; ``refusal`` names the first.
    """
    if not isinstance(key_config, (bytes, bytearray)):
        raise TypeError(f"key_config is bytes, not {type(key_config).__name__}")
    if isinstance(not_after, bool) or not isinstance(not_after, int):
        raise TypeError(f"not_after is an int, not {type(not_after).__name__}")
    if not 0 <= not_after <= _U64_MAX:
        raise ValueError("not_after is Unix seconds in a u64, 0 to 2**64 - 1")
    if not isinstance(client_nonce, str):
        raise TypeError(f"client_nonce is a str, not {type(client_nonce).__name__}")
    config = bytes(key_config)
    if not config:
        raise BindingRefused("key_config_empty", "the key configuration is empty")
    if len(config) > MAX_KEY_CONFIG_BYTES:
        raise BindingRefused(
            "key_config_too_long",
            f"the key configuration is {len(config)} bytes, more than the {MAX_KEY_CONFIG_BYTES} bound",
        )
    if not_after == 0:
        raise BindingRefused("not_after_zero", "the key's not_after is 0")
    rule = relying_party_nonce.check(client_nonce)
    if rule is not None:
        said = relying_party_nonce.NonceRefused(rule)
        raise BindingRefused("nonce_" + rule, f"the client nonce: {said}")
    return hashlib.sha256(
        CI_KEY_NONCE_DOMAIN
        + _prefixed(config)
        + struct.pack(">Q", not_after)
        + _prefixed(client_nonce.encode("ascii"))
    ).digest()


def eat_nonce(nonce: bytes) -> str:
    """A 32-byte nonce as an EAT carries it: base64url without padding, 43 characters."""
    if not isinstance(nonce, (bytes, bytearray)):
        raise TypeError(f"nonce is bytes, not {type(nonce).__name__}")
    if len(nonce) != NONCE_LEN:
        raise ValueError(f"a nonce is {NONCE_LEN} bytes, not {len(nonce)}")
    return base64.urlsafe_b64encode(bytes(nonce)).rstrip(b"=").decode("ascii")
