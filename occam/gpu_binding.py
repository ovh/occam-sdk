"""The CPU-GPU binding: the independent half of ``occam_shared::gpu_binding``.

An attestation with GPU evidence (``SEV_SNP_WITH_NVIDIA_GPU``,
``TDX_WITH_NVIDIA_GPU``) ties the GPU reports to the CPU quote by three rules:

    gpu_nonce       = SHA256("occam/gpu-nonce/v1\\0" || server_nonce || enclave_id)
    evidence_digest = SHA256("occam/gpu-evidence/v1\\0" || u32_be(n)
                             || for each evidence, in the order sent:
                                u8(index) || u32_be(len report) || report
                                || u32_be(len chain) || chain)
    user_data       = SHA256(server_nonce || enclave_id)
                      || SHA256("occam/attest-gpu/v1\\0" || encryption_pubkey || evidence_digest)

and a GPU's identifier in a result is opaque (version 8 UUID over
``SHA256("occam/gpu-id/v1\\0" || enclave_id || u8(index))[:16]``). The quote
then carries ``REPORT_DATA = SHA256(user_data) || 32 zero bytes``, as every
CPU quote of this service does.

- ``server_nonce`` is the base64url TEXT the service issued, never its decoded
  bytes: this half takes a ``str`` and refuses ``bytes``, so the decoded form
  cannot be passed by mistake.
- One ``gpu_nonce`` for every GPU of an attestation; NRAS receives it as 64
  lowercase hexadecimal characters (:func:`gpu_nonce_hex`).
- The report and the certificate chain enter as the bytes NVML returns (the
  report, the PEM chain), never their base64 on the wire.
- The first half of ``user_data`` is the CPU-only binding, unchanged; the
  second is never ``SHA256(encryption_pubkey)``, the CPU-only keyed tail.

This module was written from that description, not ported from the Rust: two
readings of one binding that must agree, held to the same vectors
(``control-plane/shared/tests/fixtures/gpu_binding.json``), computed outside
both. A disagreement between the
two halves is a format the description left unsaid.

Standard library only.
"""

from __future__ import annotations

import hashlib
import struct
import uuid
from typing import Sequence, Tuple, Union

__all__ = [
    "ATTEST_GPU_DOMAIN",
    "EVIDENCE_DOMAIN",
    "GPU_ID_DOMAIN",
    "GPU_NONCE_DOMAIN",
    "GPU_NONCE_LEN",
    "attest_user_data_with_gpu",
    "evidence_digest",
    "gpu_id",
    "gpu_nonce",
    "gpu_nonce_hex",
]

GPU_NONCE_DOMAIN = b"occam/gpu-nonce/v1\x00"
EVIDENCE_DOMAIN = b"occam/gpu-evidence/v1\x00"
ATTEST_GPU_DOMAIN = b"occam/attest-gpu/v1\x00"
GPU_ID_DOMAIN = b"occam/gpu-id/v1\x00"

#: NVML's nonce size (``NVML_CC_GPU_CEC_NONCE_SIZE``): what :func:`gpu_nonce` returns.
GPU_NONCE_LEN = 32

_U32_MAX = 0xFFFFFFFF

EnclaveId = Union[str, uuid.UUID]
Evidence = Tuple[int, bytes, bytes]


def _enclave_bytes(enclave_id: EnclaveId) -> bytes:
    if isinstance(enclave_id, uuid.UUID):
        return enclave_id.bytes
    if isinstance(enclave_id, str):
        return uuid.UUID(enclave_id).bytes
    raise TypeError("enclave_id is a UUID or its text")


def _nonce_text(server_nonce: str) -> bytes:
    if not isinstance(server_nonce, str):
        raise TypeError(
            "server_nonce is the base64url text the service issued (a str), never its decoded bytes"
        )
    return server_nonce.encode("ascii")


def gpu_nonce(server_nonce: str, enclave_id: EnclaveId) -> bytes:
    """The 32-byte nonce every GPU of the attestation signs."""
    return hashlib.sha256(GPU_NONCE_DOMAIN + _nonce_text(server_nonce) + _enclave_bytes(enclave_id)).digest()


def gpu_nonce_hex(server_nonce: str, enclave_id: EnclaveId) -> str:
    """:func:`gpu_nonce` as NRAS takes it: 64 lowercase hexadecimal characters."""
    return gpu_nonce(server_nonce, enclave_id).hex()


def _length(n: int) -> bytes:
    if n > _U32_MAX:
        raise ValueError(f"a length of {n} exceeds what a u32 prefix carries")
    return struct.pack(">I", n)


def evidence_digest(evidences: Sequence[Evidence]) -> bytes:
    """The digest of the evidences ``(index, report, cert_chain)``, in the order given.

    ``index`` is an integer from 0 to 255 (``bool`` refused); ``report`` and
    ``cert_chain`` are the decoded bytes. An empty sequence has a digest: the
    service refuses an empty set before it computes one.
    """
    out = bytearray(EVIDENCE_DOMAIN)
    out += _length(len(evidences))
    for index, report, chain in evidences:
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= 255:
            raise ValueError(f"a GPU index is an integer from 0 to 255, not {index!r}")
        for name, field in (("report", report), ("cert_chain", chain)):
            if not isinstance(field, (bytes, bytearray)):
                raise TypeError(f"{name} is bytes (decoded), not {type(field).__name__}")
        out.append(index)
        out += _length(len(report)) + bytes(report)
        out += _length(len(chain)) + bytes(chain)
    return hashlib.sha256(bytes(out)).digest()


def attest_user_data_with_gpu(
    server_nonce: str, enclave_id: EnclaveId, encryption_pubkey: bytes, evidence_digest: bytes
) -> bytes:
    """The 64 bytes the CPU quote of an attestation with GPU evidence commits to."""
    if not isinstance(evidence_digest, (bytes, bytearray)) or len(evidence_digest) != 32:
        raise ValueError("evidence_digest is the 32 bytes of evidence_digest()")
    if not isinstance(encryption_pubkey, (bytes, bytearray)):
        raise TypeError("encryption_pubkey is bytes (the uncompressed SEC1 point)")
    head = hashlib.sha256(_nonce_text(server_nonce) + _enclave_bytes(enclave_id)).digest()
    tail = hashlib.sha256(ATTEST_GPU_DOMAIN + bytes(encryption_pubkey) + bytes(evidence_digest)).digest()
    return head + tail


def gpu_id(enclave_id: EnclaveId, index: int) -> uuid.UUID:
    """The opaque identifier of the GPU at ``index``: a version 8 UUID, never its hardware identity."""
    if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= 255:
        raise ValueError(f"a GPU index is an integer from 0 to 255, not {index!r}")
    b = bytearray(hashlib.sha256(GPU_ID_DOMAIN + _enclave_bytes(enclave_id) + bytes([index])).digest()[:16])
    b[6] = (b[6] & 0x0F) | 0x80  # version 8 (RFC 9562 section 5.8)
    b[8] = (b[8] & 0x3F) | 0x80  # variant 10
    return uuid.UUID(bytes=bytes(b))
