"""What each ``OCCAM_ERR_*`` code of the service means, and what to do about it.

The service's error body is ``{"error_code": "OCCAM_ERR_0xx", "message": ...,
"request_id": ...}``. :class:`occam.ApiError` carries the code as
``error_code`` and, from this table, ``explanation`` (what the code means) and
``remedy`` (what to do). The message stays the service's own sentence: it is
the precise one, the code is the stable one.

The codes and their names are the service's (its ``OccamErrorCode``, the
``error_code`` enum of its OpenAPI document). A code a newer service sends and
this table lacks is kept as is on the error, with no explanation: it is never
read as one of the codes below.

One code covers several situations (``OCCAM_ERR_014`` is every refusal of a
body you sent): the explanation says what the code means, the message says
which case it is.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

__all__ = ["ERROR_CODES", "ErrorCodeInfo", "explain"]


@dataclass(frozen=True)
class ErrorCodeInfo:
    """One code: ``code`` (``OCCAM_ERR_0xx``), ``name`` (the service's name for
    it), ``meaning`` (one sentence) and ``remedy`` (what to do)."""

    code: str
    name: str
    meaning: str
    remedy: str


_TABLE = (
    ErrorCodeInfo(
        "OCCAM_ERR_001", "MalformedQuote",
        "The TEE report or the request carrying it was refused before any decision: the report did not "
        "verify, the TEE type is refused, or a field of the request is malformed.",
        "Read the message: at enrolment, give the node an enrolment credential if it has none (the most "
        "frequent cause); otherwise give the operator the time, the route and the request id."),
    ErrorCodeInfo(
        "OCCAM_ERR_002", "CertExpiredOrRevoked",
        "No valid credential: the token expired or was not accepted, or (on a secret release) the "
        "attestation result does not authorise this secret.",
        "Let the SDK obtain its own tokens (a token passed as access_token is never renewed); on a release, "
        "present a passing result that meets the secret's conditions."),
    ErrorCodeInfo(
        "OCCAM_ERR_003", "TenantMismatch",
        "The tenant named by the request is not the one the credential is bound to, or is unavailable.",
        "Check the tenant id the node or the call names against the tenant your OAuth client belongs to."),
    ErrorCodeInfo(
        "OCCAM_ERR_004", "InsufficientRole",
        "The route is reserved to an administrator, or the tenant asked for is not yours.",
        "Use the call on your own tenant, or ask the operator to perform it."),
    ErrorCodeInfo(
        "OCCAM_ERR_005", "EnclaveNotFound",
        "The enclave, attestation, certificate, CA or secret does not exist, or is not yours.",
        "Check the identifier, and that it belongs to the tenant of your OAuth client."),
    ErrorCodeInfo(
        "OCCAM_ERR_006", "AlreadyEnrolled",
        "The node is already enrolled, outside the window in which it may renew.",
        "Wait for the renewal window, or check the policy's certificate lifetime (cert_ttl_secs)."),
    ErrorCodeInfo(
        "OCCAM_ERR_007", "MrenclaveNotWhitelisted",
        "The enclave's measurement is not approved: it is not on the whitelist, or the signed whitelist no "
        "longer matches the set (or an older signed set was put back).",
        "Register the measurement the node really has, then sign the whitelist again with your tenant key."),
    ErrorCodeInfo(
        "OCCAM_ERR_008", "TcbNonCompliant",
        "The platform's TCB was refused before any policy (permissive included): the message names "
        "Intel's status and the part behind (platform level, TDX module, Quoting Enclave, advisories), "
        "Intel's collateral not obtained, or the SEV-SNP level against the operator's floor for the "
        "platform's generation (Milan, Genoa, Siena, Turin; another generation is not admitted).",
        "Update the part the message names (BIOS, microcode, TDX module, SEV-SNP firmware); on SEV-SNP, "
        "once the BIOS is updated, commit the TCB on the host (SNP_COMMIT) and relaunch the guest; ask "
        "the operator when it says Intel's collateral could not be obtained or the generation is not "
        "admitted. A permissive policy changes nothing."),
    ErrorCodeInfo(
        "OCCAM_ERR_009", "PolicyViolation",
        "The change would leave the tenant's signed policy set unsigned, or an attestation failed its "
        "policy.",
        "Make the change where your tenant key is and sign the set right after (acknowledge_unsigned=True "
        "only for a caller that signs next)."),
    ErrorCodeInfo(
        "OCCAM_ERR_010", "EnclaveRevoked",
        "The enclave (or its node id) was revoked by its tenant and stays refused.",
        "An administrator reinstates it, or enrol the machine as a new node with a valid enrolment "
        "credential."),
    ErrorCodeInfo(
        "OCCAM_ERR_011", "RateLimited",
        "Too many requests, or the rate limiter could not be consulted.",
        "Retry later, more slowly."),
    ErrorCodeInfo(
        "OCCAM_ERR_012", "KmsUnavailable",
        "A transient failure of storage, of the key management service or of a verifier: no decision was "
        "made.",
        "Retry later; tell the operator if it lasts."),
    ErrorCodeInfo(
        "OCCAM_ERR_013", "DuplicateKmsKey",
        "A key pair already exists for this tenant in the key management service (a duplicated "
        "provisioning).",
        "Give the operator the time, the route and the request id."),
    ErrorCodeInfo(
        "OCCAM_ERR_014", "ValidationFailed",
        "The request body was refused: a malformed field, or a combination the service refuses to store.",
        "Read the message, which names the field and the rule; correct the request and send it again."),
    ErrorCodeInfo(
        "OCCAM_ERR_015", "ResourceNotFound",
        "The resource does not exist, or belongs to another tenant (the same answer on purpose).",
        "Check the identifier, and that it belongs to the tenant of your OAuth client."),
    ErrorCodeInfo(
        "OCCAM_ERR_016", "AuditUnavailable",
        "Nothing was done: the service writes the audit entry of every audited action first, and could not.",
        "Retry later: nothing happened, so retrying is safe; tell the operator if it lasts."),
    ErrorCodeInfo(
        "OCCAM_ERR_017", "PolicyRetired",
        "The policy is retired: nothing is admitted, attested, stored or changed under it.",
        "Attach a policy in force to the enclave, or list the measurement in one."),
    ErrorCodeInfo(
        "OCCAM_ERR_018", "EnrolmentCredentialRefused",
        "The enrolment credential was refused, or none was presented to a tenant that requires one (one "
        "answer whatever the cause).",
        "Issue a credential for this measurement (occam-credential issue) and give it to the node; the "
        "cause is in your tenant's audit log (action enrollment.rejected)."),
)

#: Every code the service defines, by code, in order.
ERROR_CODES: Mapping[str, ErrorCodeInfo] = {info.code: info for info in _TABLE}


def explain(code: str | None) -> ErrorCodeInfo | None:
    """The entry of ``code``, or ``None`` for no code or a code this table
    does not know (a newer service's): never a guess."""
    if not isinstance(code, str):
        return None
    return ERROR_CODES.get(code)
