"""Python SDK for oCCAM.

Three roles that do not mix, and the separation is the product:

- **Relying Party** - :mod:`occam.verify` verifies an attestation result with
  public ``GET`` requests and no credentials (the key set; the revocation
  lookups for a result and for an agent certificate; the discovery
  document); its :func:`occam.verify.verify` is exported here as
  :func:`verify_result`, so that ``occam.verify`` stays the module.
  :mod:`occam.signer_evidence` verifies, with AMD's root, that
  the key that signs the results was born in a measured SEV-SNP guest;
  :mod:`occam.relying_party_nonce` draws and checks the nonce a result can
  carry for you; :mod:`occam.k8s_binding` recomputes
  the nonce a pod's result carries in confidential Kubernetes, and
  :mod:`occam.k8s_pod` verifies that result whole
  (``verify_pod_result``) and asks for it from inside the pod
  (``request_pod_attestation``); :mod:`occam.inference_binding`
  recomputes the nonce an inference gateway's result carries
  for its OHTTP key configuration. A Relying
  Party that has to authenticate in order to verify does not verify, it
  trusts.

- **Tenant, on its own machine** - :mod:`occam.tenant_signing` signs the
  whitelist, the key rotation and the policy set with a key oCCAM never sees;
  :mod:`occam.secret_split` splits a secret so that oCCAM holds only one share
  of it; :mod:`occam.enable_signed_policies` turns on signed policies in the
  only safe order; :mod:`occam.enrolment_credential` draws the
  credential that admits a node's enrolment into the tenant, and signs it.

- **Tenant, facing the API** - :mod:`occam.client` drives measurements,
  whitelist, policies, enclaves, results, secrets, the audit log and the
  tenant's hardening report, with a ``client_credentials`` token;
  :mod:`occam.fail_codes` explains a refused attestation's ``fail_code``;
  :mod:`occam.revocation_stream` reads the tenant's revocation stream, and
  :mod:`occam.k8s_controller` (``occam-k8s-controller``) asks a
  Kubernetes cluster to cordon and drain a revoked enclave's node;
  :mod:`occam.k8s` (``occam-k8s``) builds, registers, launches,
  lists and removes a pool of confidential Kubernetes nodes, and
  ``occam-k8s upgrade`` (:mod:`occam.k8s_upgrade`) replaces it node by node
  with a new image's; :mod:`occam.measurement_withdrawal`
  withdraws a measurement from the tenant, policies first, then the
  whitelist.

Importing the first role requires no credentials; that is deliberate.

**The supported surface** is what this package and each public module list
in ``__all__``. A name with a leading underscore, a module whose name starts
with one, and the package data under ``occam/_*/`` are internal and may
change in any release. A few functions serve the operator of a control
plane, not its customers, and say so in their docstrings:
``occam.dp_bundle.make``, ``occam.release_statement.sign``
and ``load_private_key``, ``occam-firmware publish``.
"""

from . import _crypto_floor

# Before any module that reads a certificate: below the floor the import
# refuses, naming both versions.
_crypto_floor.check()

from .client import (
    AUDIT_KEY_DESTROYED_MARKER,
    AUDIT_LEGACY_DETAILS_MARKER,
    CA_ROTATION_MODES,
    FAIL_CODES,
    REVOCATION_REASONS,
    ROOT_ROTATION_MODES,
    SIGNATURE_RETRIES,
    OccamClient,
)
from .errors import (
    ApiError,
    AuthError,
    NotFound,
    OccamConnectionError,
    OccamError,
    RevocationCheckFailed,
    SignatureNotConfirmed,
    StreamEnded,
    VerificationError,
)
from .measurement import MEASUREMENT_HEX_LENGTHS, measurement_hex

# Loaded with the package, so that ``occam.relying_party_nonce.new()`` works
# after a bare ``import occam``, as the guide spells it (the module needs the
# standard library only). Every other module is imported by its own name.
from . import relying_party_nonce  # noqa: F401
# The meaning, cause and remedy of each ``fail_code`` (standard library only):
# ``occam.fail_codes.explain(code)``, also exported as ``explain_fail_code``.
from . import fail_codes  # noqa: F401
from .fail_codes import explain as explain_fail_code
from .verify import (
    RELEASE_RECEIPT_TYP,
    AttestationResult,
    PolicyNotPassed,
    ReleaseReceipt,
    ResultLifetime,
    RevocationStatus,
    VerifyOptions,
    audience_from_discovery,
    check_certificate_revocation,
    check_revocation,
    discover,
    fetch_jwks,
    require_gpu,
    require_signed_policy,
    release_receipt_name_commitment,
    parse_snp_tcb_floor_by_generation,
    require_snp_tcb,
    require_tcb_posture,
    result_lifetime_from_discovery,
    snp_platform_of,
    revocation_url,
    verify_release_receipt,
)
from .verify import verify as verify_result

__all__ = [
    "AUDIT_KEY_DESTROYED_MARKER",
    "AUDIT_LEGACY_DETAILS_MARKER",
    "CA_ROTATION_MODES",
    "FAIL_CODES",
    "MEASUREMENT_HEX_LENGTHS",
    "RELEASE_RECEIPT_TYP",
    "ROOT_ROTATION_MODES",
    "REVOCATION_REASONS",
    "SIGNATURE_RETRIES",
    "ApiError",
    "AttestationResult",
    "AuthError",
    "NotFound",
    "OccamClient",
    "OccamConnectionError",
    "OccamError",
    "PolicyNotPassed",
    "ReleaseReceipt",
    "ResultLifetime",
    "RevocationCheckFailed",
    "RevocationStatus",
    "SignatureNotConfirmed",
    "StreamEnded",
    "VerificationError",
    "VerifyOptions",
    "audience_from_discovery",
    "check_certificate_revocation",
    "check_revocation",
    "discover",
    "explain_fail_code",
    "fetch_jwks",
    "measurement_hex",
    "release_receipt_name_commitment",
    "require_gpu",
    "require_signed_policy",
    "parse_snp_tcb_floor_by_generation",
    "require_snp_tcb",
    "snp_platform_of",
    "require_tcb_posture",
    "result_lifetime_from_discovery",
    "revocation_url",
    "verify_release_receipt",
    "verify_result",
]

__version__ = "1.1.2"
