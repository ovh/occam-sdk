"""Splitting a secret so that oCCAM cannot release it alone - the customer side.

Two-of-two by XOR, the scheme of ``occam_shared::secret_split`` byte for
byte (at this threshold, Shamir over GF(256) reduces exactly to this):

    held   = N bytes from the system CSPRNG     -> deposited with oCCAM, is_share
    kept   = secret XOR held                    -> kept by you
    secret = held XOR kept                      -> recombined INSIDE the enclave

Each share alone is uniformly distributed and independent of the secret:
whoever holds one, with unlimited time, learns the length and nothing else.

# Where this must run

On **your** machine. A service that received the secret in order to split it
would have held it whole. oCCAM receives only ``held``, declared as a share
(:meth:`occam.client.OccamClient.put_secret` with ``is_share=True``); you
hand ``kept`` to the enclave yourself, after verifying the attestation result
oCCAM signed for it (``examples/release_split_secret.py``).

# Two Python implementations, and why that is said

The source repository carries a second implementation of this scheme, a
standalone tool; the SDK's tests have it recombine the shares produced here,
so that they cannot diverge silently.

# The two ways to get it wrong

1. **Reusing a share.** Two secrets split against the same ``held``
   give ``kept1 XOR kept2 = secret1 XOR secret2``: one-time pad reuse,
   fatal without any share leaking. :func:`split` draws
   ``held`` itself and offers no way to supply one.
2. **Believing your share harmless** because it "is not the secret". It is
   half of it. Guard it exactly like the secret.

XOR carries no integrity: two shares of *different* secrets recombine
without error into worthless bytes. Whatever carries them must authenticate
them - oCCAM's release does so with the AEAD of ``secret_wrap``.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass

__all__ = ["MAX_SECRET_LEN", "Shares", "combine", "split"]

#: The ceiling of ``occam_shared::secret_split`` - not a cryptographic limit.
MAX_SECRET_LEN = 64 * 1024


def _b64u(raw: bytes) -> str:
    """base64url without padding, the encoding of ``value_b64``. Internal."""
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _unb64u(text: str) -> bytes:
    """The inverse of :func:`_b64u`, padding tolerated. Internal."""
    text = text.strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# The names other modules of the SDK and its tests read; internal, not part
# of the supported surface (absent from __all__).
b64u = _b64u
unb64u = _unb64u


@dataclass(frozen=True)
class Shares:
    """The two shares. ``held`` goes to oCCAM, ``kept`` stays with you."""

    held: bytes
    kept: bytes

    @property
    def held_b64(self) -> str:
        """``held`` in base64url - the ``value_b64`` to deposit, with ``is_share=True``."""
        return b64u(self.held)

    @property
    def kept_b64(self) -> str:
        """``kept`` in base64url - what you will hand to the enclave."""
        return b64u(self.kept)

    def __repr__(self) -> str:  # a share in a log is half of a secret
        return f"Shares(<{len(self.held)} bytes each>)"


def _xor(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError(f"the two shares are {len(a)} and {len(b)} bytes; two shares of one secret have the same length")
    return bytes(x ^ y for x, y in zip(a, b))


def split(secret: bytes) -> Shares:
    """Split ``secret``; check the recombination before returning anything.

    An empty secret is refused: two empty shares recombine into an empty
    secret and look exactly like a success.
    """
    if not secret:
        raise ValueError("refusing to split an empty secret")
    if len(secret) > MAX_SECRET_LEN:
        raise ValueError(f"the secret is {len(secret)} bytes; the limit is {MAX_SECRET_LEN}")
    held = os.urandom(len(secret))
    kept = _xor(secret, held)
    if _xor(held, kept) != secret:  # pragma: no cover - a split that does not recombine destroys the secret
        raise RuntimeError("the shares do not recombine; nothing was returned")
    return Shares(held=held, kept=kept)


def combine(held: bytes, kept: bytes) -> bytes:
    """``held XOR kept``. What the agent does inside the enclave; here, for testing."""
    return _xor(held, kept)
