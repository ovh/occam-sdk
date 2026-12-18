"""What each attestation ``fail_code`` means, and what to do about it.

A refused attestation leaves a record (``list_attestations``,
``enclave_history``, the agent's answer to ``POST /v1/attest``) carrying
``fail_code``, the refusal's stable code (one of :data:`occam.FAIL_CODES`),
beside ``fail_reason``, the sentence the verifier or the policy engine wrote.
Branch on the code; read the sentence, which is the precise one and often
names what to change.

Each entry says what the code means, its likely cause, the remedy, whether
retrying the same attestation can help (``retry``: ``"yes"``, ``"no"``, or
``"depends"`` when the remedy says on what), and who acts (``who``: the
``tenant``, who owns the policies, the whitelist and the signing key; the
``node owner``, who runs the machine, its firmware, its image and its agent;
the ``operator`` of the control plane). The tenant and the node owner are
often the same organisation.

A code a newer service sends and this table lacks gets ``None`` from
:func:`explain`: read it as ``unclassified``, never as one of the codes below.

    from occam import fail_codes
    info = fail_codes.explain(record["fail_code"])
    if info is not None:
        print(info.meaning, "-", info.remedy)
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

__all__ = ["FAIL_CODE_INFO", "FailCodeInfo", "RETRY_VALUES", "WHO_VALUES", "explain"]

#: The values of :attr:`FailCodeInfo.retry`.
RETRY_VALUES = ("yes", "no", "depends")

#: The values :attr:`FailCodeInfo.who` names.
WHO_VALUES = ("tenant", "node owner", "operator")


@dataclass(frozen=True)
class FailCodeInfo:
    """One code: ``code`` (the ``fail_code``), ``meaning`` (one sentence),
    ``cause`` (what usually leads there), ``remedy`` (what to do), ``retry``
    (one of :data:`RETRY_VALUES`) and ``who`` (a tuple of :data:`WHO_VALUES`,
    the first one acting first)."""

    code: str
    meaning: str
    cause: str
    remedy: str
    retry: str
    who: tuple[str, ...]


_T, _N, _O = "tenant", "node owner", "operator"

_TABLE = (
    FailCodeInfo(
        "quote_rejected",
        "The verifier refused the TEE evidence itself.",
        "The quote's format, signature, certificate chain or binding to this service's nonce did not verify.",
        "Check that the node runs an agent the control plane serves on a genuine TEE; give the operator the "
        "time and the enclave id, the verifier's log names the check.",
        "no", (_N, _O)),
    FailCodeInfo(
        "platform_tcb_rejected",
        "The verifier's own TCB checks refused the platform, before any policy (permissive included).",
        "A TCB status the verifier never accepts, a SEV-SNP level below the region's floor for the processor "
        "generation, or a generation the floor does not admit; fail_reason names the part and the minimum.",
        "Update the firmware fail_reason names (on SEV-SNP: the BIOS, then commit the TCB on the host and "
        "relaunch the guest); ask the operator when the generation is not admitted.",
        "no", (_N, _O)),
    FailCodeInfo(
        "verifier_error",
        "The verifier did not appraise the evidence: not a verdict on it.",
        "Collateral, the certificate cache or the key management service unavailable, or an internal fault.",
        "Retry later; tell the operator if it lasts.",
        "yes", (_O,)),
    FailCodeInfo(
        "gpu_evidence_unverified",
        "A GPU's evidence does not verify against NVIDIA's references, refused before any policy.",
        "An expired or invalid certificate chain, an unreadable or badly signed GPU report, a RIM that does "
        "not verify or is not the one of the reported driver or VBIOS, or measurements that differ from the "
        "RIMs' reference values (a GPU not in CC mode on, among others); fail_reason says which.",
        "Move to a driver whose RIM is current and run the GPU in CC mode on; differing measurements mean "
        "the GPU does not run what NVIDIA published for that driver and VBIOS.",
        "no", (_N,)),
    FailCodeInfo(
        "gpu_revoked",
        "NVIDIA's OCSP says a GPU certificate (the device's, or its driver's or VBIOS's RIM) is revoked.",
        "NVIDIA revoked the certificate fail_reason names, refused before any policy.",
        "Decide: revoke the enclave, or wait for NVIDIA's fix (a driver or VBIOS with a new RIM).",
        "no", (_T, _N)),
    FailCodeInfo(
        "gpu_certificate_on_hold",
        "NVIDIA's OCSP says a GPU certificate is on hold, refused before any policy.",
        "NVIDIA put the certificate fail_reason names on hold; this service never accepts a hold.",
        "As for gpu_revoked: a hold is NVIDIA's to lift.",
        "no", (_T, _N)),
    FailCodeInfo(
        "gpu_tcb_unknown",
        "A GPU's TCB status could not be established; never a pass, permissive included.",
        "No OCSP answer, a RIM not obtained, a RIM NVIDIA does not publish for the reported driver or VBIOS, "
        "a RIM without reference values, measurements not compared, or no GPU evidence at all.",
        "Read fail_reason: a RIM not published, or one without reference values, is definitive (move to a "
        "driver or VBIOS NVIDIA publishes a RIM for); no GPU evidence points at the agent's GPU collector; "
        "otherwise retry, and tell the operator if NVIDIA's services stay unreachable.",
        "depends", (_N, _O)),
    FailCodeInfo(
        "nras_answer_unverified",
        "NVIDIA's NRAS answered and its answer does not verify, so nothing about a GPU is read from it.",
        "Its form, a token's key, signature, issuer, validity or nonce, a claim missing, NRAS refusing the "
        "evidence, or its overall result false; fail_reason names the token.",
        "Retry once (a key NRAS rotated is fetched again); if it persists, give the operator the time; a "
        "nonce mismatch means the evidence was not produced for this attestation.",
        "depends", (_O, _N)),
    FailCodeInfo(
        "gpu_evidence_missing",
        "No longer written: an older service refused a composite (GPU) attestation that carried no GPU "
        "evidence.",
        "An attestation without GPU evidence is now a CPU-only result; the code stays on older records.",
        "None on a current service; a policy with gpu_required and a secret with require_gpu_evidence still "
        "refuse a CPU-only result.",
        "no", (_N,)),
    FailCodeInfo(
        "no_policy_applies",
        "No policy applies to this enclave.",
        "A tenant that does not sign its policies, and an enclave bound to no policy.",
        "Attach a policy to the enclave (set_enclave_policy), or sign a policy set.",
        "no", (_T,)),
    FailCodeInfo(
        "policy_not_evaluated",
        "The verifier passed and the policy engine gave no usable verdict.",
        "A policy deleted while attached, or an answer of the engine not understood.",
        "Check the enclave's policy still exists and attach one in force; otherwise give the operator the time "
        "and the enclave id.",
        "depends", (_T, _O)),
    FailCodeInfo(
        "policy_retired",
        "The deciding policy is retired, or only retired policies list the measurement.",
        "The policy was retired: nothing is admitted under it (the agent's answer is OCCAM_ERR_017).",
        "Create another policy to admit the measurement: a retirement is one-way.",
        "no", (_T,)),
    FailCodeInfo(
        "policy_set_not_signed",
        "The tenant registered a policy key and submitted no signed policy set.",
        "Signed policies turned on without the signature, the state occam.enable_signed_policies avoids.",
        "Sign the policy set with the tenant key and submit the signature.",
        "no", (_T,)),
    FailCodeInfo(
        "policy_set_signature_invalid",
        "The policy-set signature does not verify over the policies as stored; every attestation of the "
        "tenant is refused until it does.",
        "A policy changed without the set being signed again (through the API or behind it), or a signature "
        "in neither raw r||s nor DER.",
        "Read the stored signature; if the change was yours, sign the set again; if it was not, investigate it.",
        "no", (_T,)),
    FailCodeInfo(
        "policy_set_rollback",
        "An older signed policy set is in force than one already accepted for this tenant.",
        "Someone put an older signed set back (the epoch floor is kept across restarts).",
        "Investigate who rolled the set back, then restore your policies and sign them above the floor.",
        "no", (_T, _O)),
    FailCodeInfo(
        "policy_set_unreadable",
        "A policy row of the tenant could not be read or decrypted.",
        "A storage or key management fault; fail_reason says which row and why.",
        "Retry; if it persists, tell the operator.",
        "yes", (_O,)),
    FailCodeInfo(
        "policy_set_unusable",
        "The stored policy set cannot be used as signed.",
        "Two policies with one name, a tenant key that is not an uncompressed P-256 point, a field too long to "
        "encode, or a selected policy with no stored id.",
        "Fix what fail_reason names, and sign the set again.",
        "no", (_T,)),
    FailCodeInfo(
        "no_signed_policy_lists_measurement",
        "No policy the tenant signed lists this enclave's measurement.",
        "A measurement (often a new build) not in any signed policy.",
        "Add the measurement to a policy and sign the set again.",
        "no", (_T,)),
    FailCodeInfo(
        "signed_policies_ambiguous",
        "Several signed policies list this measurement.",
        "Two policies select the same measurement.",
        "Make exactly one policy list it, and sign the set again.",
        "no", (_T,)),
    FailCodeInfo(
        "signed_policy_changed",
        "The signed policy changed while it was being evaluated; the decision was withheld.",
        "A policy row changed between the evaluation and the second signature check.",
        "Retry; if it recurs, find what is writing the policies.",
        "yes", (_T, _O)),
    FailCodeInfo(
        "tee_type_not_allowed",
        "The evidence comes from a TEE type the policy does not list.",
        "The workload moved to another TEE, or the policy's tee_types is too narrow.",
        "Run the workload on a listed TEE, or add its type to the policy (and sign the set again).",
        "no", (_T,)),
    FailCodeInfo(
        "tee_type_refused",
        "The enclave's TEE type is one this service refuses whatever the policy says.",
        "An enclave enrolled as AMD_MI300X, which has no verifier here (older records: a GPU composite type "
        "before GPU evidence was verified).",
        "Enrol the VM again as a supported type (SEV_SNP, as the sentence names).",
        "no", (_N,)),
    FailCodeInfo(
        "policy_identifies_nothing",
        "The policy lists no measurement and no signer, so it refuses everything.",
        "A policy created empty.",
        "List a measurement in it (and sign the set again).",
        "no", (_T,)),
    FailCodeInfo(
        "measurement_not_whitelisted",
        "The enclave's measurement is not in the deciding policy's whitelist.",
        "Most often an upgrade whose new measurement was not registered.",
        "Register the measurement the node really runs and add it to the policy; sign the set again if the "
        "tenant signs its policies.",
        "no", (_T,)),
    FailCodeInfo(
        "signer_not_whitelisted",
        "The enclave is signed by an identity the policy does not accept.",
        "A build signed with another key than the one the policy lists.",
        "Check the build pipeline signed with the expected identity, or list it in the policy.",
        "no", (_N, _T)),
    FailCodeInfo(
        "policy_min_svn_invalid",
        "The policy's stored minimum SVN is negative, which no valid policy holds.",
        "A policy stored with an invalid min_isvsvn.",
        "Store a valid min_isvsvn.",
        "no", (_T,)),
    FailCodeInfo(
        "svn_below_minimum",
        "The enclave's SVN is below the policy's minimum.",
        "A rollback, or an older build.",
        "Deploy a current build; do not lower the floor.",
        "no", (_N,)),
    FailCodeInfo(
        "tcb_status_not_accepted",
        "The platform's TCB status is outside the policy's tcb_policy.",
        "On SEV-SNP, most often a strict policy meeting NotPublished (AMD publishes no status).",
        "Update the platform, or review the policy's tcb_policy (standard accepts NotPublished).",
        "no", (_T, _N)),
    FailCodeInfo(
        "tcb_posture_behind",
        "The policy requires the firmware posture current, or named bulletins met, and the result's posture "
        "is not.",
        "Firmware behind a security bulletin, or a posture unknown or absent; fail_reason names the bulletin.",
        "Install the firmware the bulletin names, or review the policy's tcb_posture_required.",
        "no", (_N, _T)),
    FailCodeInfo(
        "gpu_requirement_not_met",
        "A GPU constraint of the policy is not met.",
        "A policy with gpu_required meeting a result without GPUs, or a GPU breaking a constraint (model, "
        "VBIOS, driver); a sentence about one GPU ends with its index.",
        "Bring the GPU within the constraint, or review the policy; for a GPU image use gpu_constrained with "
        "gpu_min_count, as occam-image register writes.",
        "no", (_N, _T)),
    FailCodeInfo(
        "gpu_count_below_minimum",
        "Fewer GPUs were attested than the policy's gpu_min_count.",
        "A node attesting without all its GPUs.",
        "Attest with every GPU of the node, or lower the minimum.",
        "no", (_N, _T)),
    FailCodeInfo(
        "gpu_devtools_mode_refused",
        "A GPU in NVIDIA's devtools mode under a policy that refuses it.",
        "Reached by the policy dry-run's simulated GPUs only: a real devtools GPU is refused earlier with "
        "gpu_evidence_unverified.",
        "Set the GPU's CC mode to on.",
        "no", (_N,)),
    FailCodeInfo(
        "gpu_tcb_status_not_accepted",
        "A GPU's own TCB status is outside the policy's tcb_policy.",
        "A GPU driver or VBIOS whose status the policy does not accept.",
        "Update the GPU's driver or VBIOS, or review tcb_policy.",
        "no", (_N, _T)),
    FailCodeInfo(
        "gpu_driver_version_unreadable",
        "The GPU's driver version could not be read, so the policy's driver floor cannot be compared.",
        "A driver version that is not one to four decimal numbers, or none given by the verification route.",
        "Report it to the operator with the time and the enclave id.",
        "no", (_O,)),
    FailCodeInfo(
        "measured_root_not_established",
        "The policy requires a measured root, and the measurement was registered without its root hash.",
        "A measurement registered without root_hash under a policy with require_measured_root.",
        "Register the measurement again with its root hash (occam-image register does).",
        "no", (_T,)),
    FailCodeInfo(
        "measured_root_unverified",
        "The registered root hash could not be read or did not verify.",
        "fail_reason says why; a recurring case means the row was changed behind the API.",
        "Register the measurement again; if it recurs, tell the operator.",
        "no", (_T, _O)),
    FailCodeInfo(
        "unclassified",
        "A refusal with no reason, or a sentence this build does not classify.",
        "An older record, or a verifier answer written without its code.",
        "Read fail_reason; give the operator the time and the enclave id.",
        "depends", (_O,)),
)

#: Every code, by code, in the service's order (the order of ``FAIL_CODES``).
FAIL_CODE_INFO: Mapping[str, FailCodeInfo] = {info.code: info for info in _TABLE}


def explain(code: str | None) -> FailCodeInfo | None:
    """The entry of ``code``, or ``None`` for no code (a pass) or a code this
    table does not know (a newer service's): never a guess."""
    if not isinstance(code, str):
        return None
    return FAIL_CODE_INFO.get(code)
