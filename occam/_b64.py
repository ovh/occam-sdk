"""One strict base64url decoder, for every document the SDK verifies.

``base64.urlsafe_b64decode`` discards characters outside its alphabet and
accepts the standard alphabet's ``+`` and ``/`` beside ``-`` and ``_``: two
different texts then decode to the same bytes, and a field that is not
base64url at all decodes to something. :func:`b64url_decode` accepts only
the base64url alphabet, without padding or with the padding its length
needs, and raises ``ValueError`` for anything else.
"""

from __future__ import annotations

import base64
import binascii
import re

__all__ = ["b64url_decode"]

_ALPHABET = re.compile(r"[A-Za-z0-9_-]*")


def b64url_decode(text: str | bytes) -> bytes:
    """Decode base64url (RFC 4648 section 5), unpadded as JOSE writes it or
    padded; ``ValueError`` for any other character, a stray ``=`` or an
    impossible length."""
    if isinstance(text, (bytes, bytearray)):
        try:
            text = bytes(text).decode("ascii")
        except UnicodeDecodeError:
            raise ValueError("base64url text is ASCII") from None
    if not isinstance(text, str):
        raise ValueError(f"base64url text expected, not {type(text).__name__}")
    body = text.rstrip("=")
    pad = len(text) - len(body)
    if not _ALPHABET.fullmatch(body):
        raise ValueError("not base64url: a character outside A-Z a-z 0-9 - _")
    if len(body) % 4 == 1:
        raise ValueError("not base64url: impossible length")
    if pad and (len(body) + pad) % 4 != 0:
        raise ValueError("not base64url: wrong padding")
    try:
        return base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"not base64url: {exc}") from None
