"""A test kit for code that uses the SDK: offline vectors and a stub control plane.

**Vectors** (:func:`load_vectors`): files the package ships under
``occam/testing/vectors/``, enough to run a Relying Party's verification with
no network and no operator:

- a genuine AMD SEV-SNP attestation report (an AMD EPYC 9135, Turin) with the
  VCEK and ASK/ARK chain that verify it to AMD's root, which the SDK pins
  (:func:`occam.signer_evidence.verify_snp_report`);
- an attestation result, a composite result (two NVIDIA GPUs) and a release
  receipt, signed by a **sample key**, with the issuer, audience, nonce and
  instant to verify them at;
- release log vectors (:mod:`occam.release_log`).

The sample key's private scalar is published, so anyone can sign with it:
:func:`sample_jwks` returns its key set only to a caller that says it trusts
it (``trust_sample_key=True``). Never put it in a production configuration.

The genuine report is not bound to the sample key: a real decision plane's
key is bound to its own report by ``REPORT_DATA``
(:func:`occam.signer_evidence.verify_signer_evidence`), which no sample can
reproduce without the AMD hardware that signs it.

**Stub control plane** (:class:`StubControlPlane`, :mod:`occam.testing.stub`):
an in-process HTTP server on 127.0.0.1 answering the routes a tenant's code
and a Relying Party call, in the service's shapes, for your own tests.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from importlib import resources
from typing import Any

__all__ = ["SAMPLE_KEY_WARNING", "StubControlPlane", "Vectors", "load_vectors", "sample_jwks"]

#: What the sample key is, said wherever it is handed out.
SAMPLE_KEY_WARNING = ("sample key, not a production key: its private scalar is published, "
                      "anyone can sign with it")


@dataclass(frozen=True)
class Vectors:
    """The shipped vectors, read once."""

    #: The genuine SEV-SNP report (1184 bytes), its VCEK (DER) and the
    #: ASK/ARK chain (PEM).
    amd_report: bytes
    amd_vcek: bytes
    amd_cert_chain: bytes
    #: ``sample.json``: ``issuer``, ``audience``, ``nonce``, ``verify_at``,
    #: ``jwks``, ``result``, ``composite`` and ``release_receipt``.
    sample: dict[str, Any]
    #: The release log vectors (``release-log.json``).
    release_log: dict[str, Any]


def _read(name: str) -> bytes:
    return resources.files(__package__).joinpath("vectors", name).read_bytes()


def load_vectors() -> Vectors:
    """The vectors the package ships, read from its data files."""
    return Vectors(
        amd_report=_read("amd-turin-report.bin"),
        amd_vcek=_read("amd-turin-vcek.der"),
        amd_cert_chain=_read("amd-turin-cert-chain.pem"),
        sample=json.loads(_read("sample.json")),
        release_log=json.loads(_read("release-log.json")),
    )


def sample_jwks(*, trust_sample_key: bool) -> bytes:
    """The sample key's key set, as the bytes :func:`occam.verify_result` takes.

    :param trust_sample_key: must be ``True``: you say that you trust a key
        whose private half is published. Anything else raises ``ValueError``.
    """
    if trust_sample_key is not True:
        raise ValueError(f"pass trust_sample_key=True to use the {SAMPLE_KEY_WARNING}")
    return json.dumps(load_vectors().sample["jwks"]).encode()


def __getattr__(name: str) -> Any:
    # The stub's HTTP server is loaded on first use only.
    if name == "StubControlPlane":
        from .stub import StubControlPlane

        return StubControlPlane
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
