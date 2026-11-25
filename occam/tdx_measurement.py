"""What a TDX measurement on an oCCAM whitelist stands for.

A TDX whitelist value is not the ``MRTD`` alone, which covers the TD's
firmware and nothing else. It is::

    SHA-384( b"occam/tdx-td/v1\\0" || MRTD || RTMR0 || RTMR1 || RTMR2 )

``RTMR0`` covers the launch configuration QEMU hands the firmware (TD HOB,
ACPI tables), ``RTMR1`` the kernel, ``RTMR2`` its command line and initrd.
``RTMR3`` is left out: the running TD may extend it itself.

This is the customer-side, **independent** implementation of
``occam_shared::tdx_td_measurement``, written from the description above. The
two carry the same test vectors, computed with ``hashlib`` and checked with
``openssl dgst -sha384``; a disagreement between them is a format that is
under-specified, which is the bug worth knowing about.

Use it to compute the value to register for a TD whose registers you read
yourself (from a quote, or from
``/sys/devices/virtual/misc/tdx_guest/measurements/`` inside the TD), and to
check ``cpu_claims.measurement`` against ``cpu_claims.tdx`` in a result.
"""

from __future__ import annotations

import hashlib
from typing import Mapping

DOMAIN = b"occam/tdx-td/v1\x00"
REGISTER_LEN = 48

# Offsets in a TDX quote: a 48-byte header, then the TD report body (version
# 4); or the header, a 6-byte body descriptor - body type (u16), body size
# (u32), little-endian - and the body (version 5, TDX 1.5). MRTD and RTMR0 sit
# at the same offsets in the body of both: a TD report 1.5 is a TD report 1.0
# with TEE_TCB_SVN2 and MRSERVICETD appended (Intel's QVL, QuoteStructures.h).
_HEADER = 48
_DESCRIPTOR = 6
# The only version-5 body the verifier reads: type 3, a 648-byte TD report 1.5.
_TD_REPORT_15 = (3, 648)
_MRTD_IN_BODY = 136
_RTMR0_IN_BODY = 328


def _body_offset(quote: bytes) -> int:
    """Where the TD report body of ``quote`` begins, or ``ValueError``."""
    version = int.from_bytes(quote[0:2], "little")
    if version == 4:
        return _HEADER
    if version == 5 and len(quote) >= _HEADER + _DESCRIPTOR:
        descriptor = (int.from_bytes(quote[_HEADER:_HEADER + 2], "little"),
                      int.from_bytes(quote[_HEADER + 2:_HEADER + _DESCRIPTOR], "little"))
        if descriptor == _TD_REPORT_15:
            return _HEADER + _DESCRIPTOR
        raise ValueError(f"a TDX quote v5 with body type {descriptor[0]} of {descriptor[1]} bytes:"
                         " only type 3, a 648-byte TD report 1.5, is read")
    raise ValueError("not a TDX quote v4 or v5")


def _register(value: bytes | str, name: str) -> bytes:
    raw = bytes.fromhex(value) if isinstance(value, str) else bytes(value)
    if len(raw) != REGISTER_LEN:
        raise ValueError(f"{name} is {len(raw)} bytes, a TD register is {REGISTER_LEN}")
    return raw


def td_measurement(mrtd: bytes | str, rtmr0: bytes | str, rtmr1: bytes | str, rtmr2: bytes | str) -> str:
    """The 48-byte TD measurement, lower-case hex (96 characters)."""
    h = hashlib.sha384(DOMAIN)
    for name, v in (("mrtd", mrtd), ("rtmr0", rtmr0), ("rtmr1", rtmr1), ("rtmr2", rtmr2)):
        h.update(_register(v, name))
    return h.hexdigest()


def registers_from_quote(quote: bytes) -> dict[str, str]:
    """``mrtd`` and ``rtmr0``..``rtmr3`` of a TDX quote, lower-case hex.

    A quote of version 4, or of version 5 carrying a TD report 1.5 (body type
    3) - the two the verifier reads; anything else is a ``ValueError``.

    Reads the bytes only: it does not verify the quote. Verify the quote
    (or the Attestation Result) before trusting what it says.
    """
    body = _body_offset(quote)
    mrtd, rtmr0 = body + _MRTD_IN_BODY, body + _RTMR0_IN_BODY
    if len(quote) < rtmr0 + 4 * REGISTER_LEN:
        raise ValueError(f"a TDX quote of {len(quote)} bytes is shorter than its TD report")
    out = {"mrtd": quote[mrtd:mrtd + REGISTER_LEN].hex()}
    for i in range(4):
        start = rtmr0 + i * REGISTER_LEN
        out[f"rtmr{i}"] = quote[start:start + REGISTER_LEN].hex()
    return out


def td_measurement_from_quote(quote: bytes) -> str:
    """The value to register for the TD that produced ``quote``."""
    r = registers_from_quote(quote)
    return td_measurement(r["mrtd"], r["rtmr0"], r["rtmr1"], r["rtmr2"])


def claims_agree(cpu_claims: Mapping[str, object]) -> bool:
    """Whether a result's ``measurement`` is the digest of its ``tdx`` registers.

    ``False`` when ``tdx`` is absent (SEV-SNP, or an older service) or
    malformed: absence proves nothing, so it is never an agreement.
    """
    tdx = cpu_claims.get("tdx")
    if not isinstance(tdx, Mapping):
        return False
    try:
        expected = td_measurement(tdx["mrtd"], tdx["rtmr0"], tdx["rtmr1"], tdx["rtmr2"])  # type: ignore[arg-type]
    except (KeyError, TypeError, ValueError):
        return False
    return str(cpu_claims.get("measurement", "")).lower() == expected
