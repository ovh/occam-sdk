"""Python SDK for oCCAM.

Three roles that do not mix, and the separation is the product:

- **Relying Party** - :mod:`occam.verify` verifies an attestation result with
  public ``GET`` requests and no credentials (the key set; the revocation
  lookups for a result and for an agent certificate; the discovery
  document); :mod:`occam.signer_evidence` verifies, with AMD's root, that
  the key that signs the results was born in a measured SEV-SNP guest;
  :mod:`occam.relying_party_nonce` draws and checks the nonce a result can
  carry for you (0.6.0); :mod:`occam.k8s_binding` (0.8.0) recomputes
  the nonce a pod's result carries in confidential Kubernetes, and
  :mod:`occam.k8s_pod` (0.8.0) verifies that result whole
  (``verify_pod_result``) and asks for it from inside the pod
  (``request_pod_attestation``); :mod:`occam.inference_binding`
  (1.0.0) recomputes the nonce an inference gateway's result carries
  for its OHTTP key configuration. A Relying
  Party that has to authenticate in order to verify does not verify, it
  trusts.

- **Tenant, on its own machine** - :mod:`occam.tenant_signing` signs the
  whitelist, the key rotation and the policy set with a key oCCAM never sees;
  :mod:`occam.secret_split` splits a secret so that oCCAM holds only one share
  of it; :mod:`occam.enable_signed_policies` turns on signed policies in the
  only safe order; :mod:`occam.enrolment_credential` (0.5.0) draws the
  credential that admits a node's enrolment into the tenant, and signs it.

- **Tenant, facing the API** - :mod:`occam.client` drives measurements,
  whitelist, policies, enclaves, results, secrets, the audit log and the
  tenant's hardening report, with a ``client_credentials`` token;
  :mod:`occam.revocation_stream` reads the tenant's revocation stream, and
  :mod:`occam.k8s_controller` (``occam-k8s-controller``, 0.8.0) asks a
  Kubernetes cluster to cordon and drain a revoked enclave's node;
  :mod:`occam.k8s` (``occam-k8s``, 0.8.0) builds, registers, launches,
  lists and removes a pool of confidential Kubernetes nodes, and
  ``occam-k8s upgrade`` (:mod:`occam.k8s_upgrade`) replaces it node by node
  with a new image's; :mod:`occam.measurement_withdrawal` (0.8.0)
  withdraws a measurement from the tenant, policies first, then the
  whitelist.

Importing the first role requires no credentials; that is deliberate.
"""

from .client import (
    AUDIT_KEY_DESTROYED_MARKER,
    AUDIT_LEGACY_DETAILS_MARKER,
    CA_ROTATION_MODES,
    FAIL_CODES,
    REVOCATION_REASONS,
    ROOT_ROTATION_MODES,
    OccamClient,
)
from .errors import (
    ApiError,
    AuthError,
    NotFound,
    OccamError,
    RevocationCheckFailed,
    StreamEnded,
    VerificationError,
)
from .measurement import MEASUREMENT_HEX_LENGTHS, measurement_hex
from .verify import (
    RELEASE_RECEIPT_TYP,
    AttestationResult,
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
    require_snp_tcb,
    result_lifetime_from_discovery,
    revocation_url,
    verify,
    verify_release_receipt,
)

__all__ = [
    "AUDIT_KEY_DESTROYED_MARKER",
    "AUDIT_LEGACY_DETAILS_MARKER",
    "CA_ROTATION_MODES",
    "FAIL_CODES",
    "MEASUREMENT_HEX_LENGTHS",
    "RELEASE_RECEIPT_TYP",
    "ROOT_ROTATION_MODES",
    "REVOCATION_REASONS",
    "ApiError",
    "AttestationResult",
    "AuthError",
    "NotFound",
    "OccamClient",
    "OccamError",
    "ReleaseReceipt",
    "ResultLifetime",
    "RevocationCheckFailed",
    "RevocationStatus",
    "StreamEnded",
    "VerificationError",
    "VerifyOptions",
    "audience_from_discovery",
    "check_certificate_revocation",
    "check_revocation",
    "discover",
    "fetch_jwks",
    "measurement_hex",
    "release_receipt_name_commitment",
    "require_gpu",
    "require_signed_policy",
    "require_snp_tcb",
    "result_lifetime_from_discovery",
    "revocation_url",
    "verify",
    "verify_release_receipt",
]

__version__ = "1.1.0"
