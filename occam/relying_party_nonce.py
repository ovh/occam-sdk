"""The Relying Party nonce a result may carry: the customer-side half.

A Relying Party that wants a result about *now* hands the workload a nonce of
its own. The agent sends it to the control plane as ``AttestRequest.nonce``,
and the service signs it into the result's ``eat_nonce`` and ``nonce`` claims
(RFC 9711 section 4.1); :class:`occam.verify.VerifyOptions` ``expected_nonce``
is then how you require it.

Every end holds the nonce to one bound: **11 to 86 characters of the base64url
alphabet without padding (RFC 4648 section 5), the canonical encoding of 8 to
64 bytes**. 8 to 64 bytes is RFC 9711's bound for a nonce as a byte string,
and 11 to 86 characters lies inside the 8 to 88 it allows the text a JSON
token carries. Canonical: never ``4n+1`` characters, and the bits the last
character carries beyond the last byte all zero, so one byte string has one
accepted spelling. The service (``occam_shared::relying_party_nonce``)
answers any other ``400 OCCAM_ERR_014`` before it spends the agent's server
nonce, and the agent's workload socket answers ``422`` before it takes a
quote.

This module is a separate implementation of that rule, written from its
description and not ported from the service: two readings of one rule that
must agree. Both are held to the same test vectors, whose verdicts were
computed outside both. The checks run in the service's order -
alphabet, then length, then encoding - and the alphabet is ASCII, so a length
in characters here and in bytes there is one number, and a refused nonce gets
the same name on both sides.

    from occam import relying_party_nonce as rpn

    nonce = rpn.new()        # 32 random bytes, 43 characters: hand it out
    rpn.check(nonce)         # None: the service will carry it
    rpn.check("hello")       # "length"
    rpn.require("hello")     # raises NonceRefused, naming the bound
"""

from __future__ import annotations

import base64
import secrets

from .errors import OccamError

#: The fewest bytes a nonce may encode: RFC 9711 section 4.1, 64 bits.
MIN_BYTES = 8
#: The most bytes a nonce may encode: RFC 9711 section 4.1.
MAX_BYTES = 64
#: The shortest nonce, in characters: ``MIN_BYTES`` in unpadded base64url, 11.
MIN_CHARS = -(-MIN_BYTES * 4 // 3)
#: The longest nonce, in characters: ``MAX_BYTES`` in unpadded base64url, 86.
MAX_CHARS = -(-MAX_BYTES * 4 // 3)

#: RFC 4648 section 5, in the order of the six-bit values it encodes.
ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
_VALUE = {c: i for i, c in enumerate(ALPHABET)}

#: The names a refusal can have, in the order the rules are checked.
REFUSALS = ("alphabet", "length", "encoding")

_FAULT = {
    "alphabet": "the nonce has a character outside the base64url alphabet",
    "length": "the nonce is too short or too long",
    "encoding": "the nonce is not the canonical base64url encoding of a byte "
                "string (its length is 4n+1, or its last character sets unused bits)",
}


__all__ = [
    "ALPHABET",
    "MAX_BYTES",
    "MAX_CHARS",
    "MIN_BYTES",
    "MIN_CHARS",
    "REFUSALS",
    "NonceRefused",
    "check",
    "new",
    "require",
]


class NonceRefused(OccamError, ValueError):
    """A nonce no result can carry. ``refusal`` names the first rule it breaks.

    The message states the bound and never repeats the nonce.
    """

    def __init__(self, refusal: str) -> None:
        self.refusal = refusal
        super().__init__(
            f"{_FAULT[refusal]}; a Relying Party nonce is {MIN_CHARS} to {MAX_CHARS} "
            f"characters of A-Z, a-z, 0-9, '-' and '_' without padding, the canonical "
            f"base64url encoding of {MIN_BYTES} to {MAX_BYTES} bytes "
            "(RFC 4648 section 5, RFC 9711 section 4.1)"
        )


def check(nonce: str) -> str | None:
    """``None`` when the service will sign ``nonce`` into a result, else the
    first rule it breaks: ``"alphabet"``, ``"length"`` or ``"encoding"``.

    :raises TypeError: ``nonce`` is not a ``str``. Bytes are not a nonce
        until they are encoded: :func:`new` does that, and so does
        ``base64.urlsafe_b64encode(raw).rstrip(b"=")``.
    """
    if not isinstance(nonce, str):
        raise TypeError(f"a nonce is text, not {type(nonce).__name__}")
    if any(c not in _VALUE for c in nonce):
        return "alphabet"
    if not MIN_CHARS <= len(nonce) <= MAX_CHARS:
        return "length"
    # The last group of four characters may be cut to two or three. One
    # character alone encodes no byte; two carry one byte and four bits more,
    # three carry two bytes and two bits more, and those bits must be zero.
    tail = len(nonce) % 4
    if tail == 1:
        return "encoding"
    spare = tail * 6 % 8
    if spare and _VALUE[nonce[-1]] & ((1 << spare) - 1):
        return "encoding"
    return None


def require(nonce: str) -> str:
    """``nonce`` itself when the service will carry it.

    :raises NonceRefused: it breaks a rule; ``refusal`` says which.
    """
    refusal = check(nonce)
    if refusal is not None:
        raise NonceRefused(refusal)
    return nonce


def new(nbytes: int = 32) -> str:
    """A fresh nonce of ``nbytes`` random bytes, in the form the service carries.

    32 bytes (43 characters) by default, what a share releaser's ``GET /nonce``
    answers. Keep it, hand it to the workload, and pass it to
    :func:`occam.verify.verify` as ``expected_nonce``: a result carrying it was
    produced after you asked.

    :raises ValueError: ``nbytes`` is outside ``MIN_BYTES`` to ``MAX_BYTES``.
    """
    if isinstance(nbytes, bool) or not isinstance(nbytes, int) or not MIN_BYTES <= nbytes <= MAX_BYTES:
        raise ValueError(f"a nonce is {MIN_BYTES} to {MAX_BYTES} bytes, not {nbytes!r}")
    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).decode("ascii").rstrip("=")
