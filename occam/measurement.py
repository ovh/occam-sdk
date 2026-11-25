"""A measurement as oCCAM carries it: the whole digest, 32 or 48 bytes.

A measurement is 64 hex characters for a SHA-256 digest (a 32-byte value, today a
GPU measurement) or 96 for a SHA-384 one (SEV-SNP ``MEASUREMENT``, the TDX TD
measurement of :mod:`occam.tdx_measurement`), and the service
accepts no other length. Two values are equal only when they have the same
length and every byte: a 64-character SEV-SNP value is a truncated 32-byte
prefix, and it matches nothing.

Used by :mod:`occam.client` for what it sends and by the examples and tools
for what an operator types. It imports nothing that needs a credential.
"""

from __future__ import annotations

import argparse

__all__ = ["MEASUREMENT_HEX_LENGTHS", "measurement_arg", "measurement_hex"]

#: The lengths a measurement has, in hex characters: 64 for a SHA-256 digest
#: (a 32-byte value), 96 for a SHA-384 one (SEV-SNP ``MEASUREMENT``, TDX TD
#: measurement). The service accepts no other, and compares the whole value.
MEASUREMENT_HEX_LENGTHS = (64, 96)


def measurement_hex(value: str, what: str = "measurement") -> str:
    """A measurement as the service reads it: 64 or 96 hex characters, lowercase.

    Any other length is refused here, with its length named, rather than sent
    and silently matching nothing. Nothing is truncated or padded: the length
    is part of the value. Surrounding whitespace is stripped.
    """
    v = value.strip()
    if len(v) not in MEASUREMENT_HEX_LENGTHS or any(c not in "0123456789abcdefABCDEF" for c in v):
        raise ValueError(
            f"{what} must be 64 (SHA-256) or 96 (SHA-384, SEV-SNP/TDX) hexadecimal characters, got {len(v)}"
        )
    return v.lower()


def measurement_arg(value: str) -> str:
    """:func:`measurement_hex` as an ``argparse`` ``type=``: a refusal names the length.

    A plain ``ValueError`` would reach the operator as "invalid value", which
    says nothing about why a 64-character SEV-SNP value is refused.
    """
    try:
        return measurement_hex(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(str(e)) from None
