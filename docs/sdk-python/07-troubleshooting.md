---
title: "Troubleshooting"
excerpt: "The real error texts of the SDK and the service, grepped from the code, with cause and fix"
updated: 2026-12-18
status: built
---

# Troubleshooting

> **Status: built.** The messages a tenant or Relying Party meets are copied from the source of
> the service's API gateway, its enrolment service, the agent and this
> SDK (the share releaser included, `occam/share_releaser.py`) - and, for
> the dashboard's sign-in, the dashboard - verbatim, so that you can
> grep for them, and the ones marked *observed* were met on the live service.
> A message spread over several source lines is quoted joined. The messages
> are those of `occam-sdk` 1.1.0.

**This page is for** anyone holding an exception, an HTTP status or an
agent log line: find where it failed, what it means, and the fix. For the
messages of `occam-image`, see
[Build a cVM (Confidential VM) image](10-build-a-confidential-vm-image.md); for a
disk-bound node, [Bind a node's disk](09-bind-a-node-disk.md).

## First, find out where it failed

| Exception | Meaning |
|---|---|
| `occam.AuthError` | the **token endpoint** refused, or was unreachable. Nothing reached the API |
| `occam.ApiError` / `NotFound` | the **API** answered non-2xx. Read `.status`, `.error_code`, `.message`, and keep `.request_id` with the time: the operator finds the error under it |
| `ApiError` with `.status == 0` | no HTTP answer at all, or an answer the SDK refuses as malformed: a list response without `data`, for one |
| `occam.VerificationError` | a token, a `policy` claim or a signer evidence failed a check. The message names the check |
| `EnableRefused` | a precondition of `enable_signed_policies` did not hold |
| `ValueError` | the SDK refused your input before sending anything |

The reason an **attestation** failed is returned (next section). Refusals
at **enrolment** and at **secret release** are deliberately generic: for
their reason, give the operator the `request_id`, the time and the route
(each is logged under its `request_id`).

## Why an enclave's attestation failed

An attestation that fails still leaves a record, and the record says why:

```python
h = client.enclave_history(enclave_id, limit=1)[0] # newest first
print(h["passed"], h["fail_reason"])
rec = client.list_attestations(status="fail", latest=1)[0]
print(rec["fail_reason"])
```

`fail_reason` is `None` when the attestation passed. Otherwise it is the
policy's refusal, or the verifier's deliberately generic message followed by
its error code. Common refusals:

| `fail_reason` | `fail_code` | What it means |
|---|---|---|
| `the measurement's root filesystem was not established as dm-verity-measured at registration` | `measured_root_not_established` | the deciding policy has `require_measured_root`, and the image's measurement was registered without `root_hash` |
| `the policy-set signature does not verify over the policies as stored: a policy was changed since the tenant signed, or the set was never signed` | `policy_set_signature_invalid` | a policy changed and the set is not re-signed yet - every attestation of the tenant is refused until it is |
| `MRENCLAVE not in whitelist` | `measurement_not_whitelisted` | the measurement is not in the deciding policy's `mrenclave_whitelist` |
| `TEE type not allowed by policy` | `tee_type_not_allowed` | the policy's `tee_types` does not list this TEE |
| `no policy applies to this enclave: attach one, or sign a policy set` | `no_policy_applies` | unsigned tenant, no policy attached to the enclave: sign a policy set ([Enrol, step 3](03-enrol-your-enclave.md)) or attach one |

Both routes return `fail_reason`.

### Branch on the code, not the sentence

Each refused record and history entry also carries `fail_code`, the
refusal's stable code - one of `occam.FAIL_CODES`, `None` on a pass. The
sentence is prose and may be reworded; the code is a contract. The whole
table, with each code's cause and fix, is in
[Statuses - Refusal codes](../attestation-service/reference/statuses.md#refusal-codes).

```python
import occam

for rec in client.list_attestations(fail_code="measurement_not_whitelisted"):
    print(rec["enclave_name"], rec["created_at"])   # an upgrade to register

code = client.enclave_history(enclave_id, limit=1)[0]["fail_code"]
if code in ("verifier_error", "policy_set_unreadable", "signed_policy_changed"):
    ...                                             # transient: retry later
elif code not in occam.FAIL_CODES:
    ...                                             # a newer service's code: as "unclassified"
```

| You see | Why |
|---|---|
| `ApiError: … the service did not filter on fail_code (an older service ignores it) …` | the control plane runs an older build without refusal codes: it ignored `fail_code=` and answered every record, so the SDK refused the list rather than hand you the wrong rows |
| `ValueError: fail_code must name a code (see FAIL_CODES), not be empty` | an empty `fail_code=`, which the service would read as no filter at all |
| `ApiError` 400 `OCCAM_ERR_014`, "fail_code must be one of: …" | a value that is not a code; the message lists them |
| `fail_code` absent from a record | the same older build; read `fail_reason` |
| `unclassified` | a refusal recorded with no reason, or with a sentence no rule names (an old record, a verifier answer without its code) |

### Every refusal code

Each code, what it means, what to do, whether retrying the same
attestation can help, and who acts: the **tenant** (policies, whitelist,
signing key), the **node owner** (the machine, its firmware, its image and
its agent) or the **operator** of the control plane, the first named acting
first. The same table is `occam.fail_codes` (since occam-sdk 1.1.2:
`occam.fail_codes.explain(code)`, or `occam.explain_fail_code(code)`), which returns `None` for a code it does
not know: read that as `unclassified`. *depends*: the remedy says on what.

```python
from occam import fail_codes

info = fail_codes.explain(rec["fail_code"])
if info is not None:
    print(info.meaning, "-", info.remedy, "- retry:", info.retry, "- who:", ", ".join(info.who))
```

| `fail_code` | Meaning | What to do | Retry | Who acts |
|---|---|---|---|---|
| `quote_rejected` | The verifier refused the TEE evidence itself. | Check that the node runs an agent the control plane serves on a genuine TEE; give the operator the time and the enclave id, the verifier's log names the check. | no | node owner, operator |
| `platform_tcb_rejected` | The verifier's own TCB checks refused the platform, before any policy (permissive included). | Update the firmware fail_reason names (on SEV-SNP: the BIOS, then commit the TCB on the host and relaunch the guest); ask the operator when the generation is not admitted. | no | node owner, operator |
| `verifier_error` | The verifier did not appraise the evidence: not a verdict on it. | Retry later; tell the operator if it lasts. | yes | operator |
| `gpu_evidence_unverified` | A GPU's evidence does not verify against NVIDIA's references, refused before any policy. | Move to a driver whose RIM is current and run the GPU in CC mode on; differing measurements mean the GPU does not run what NVIDIA published for that driver and VBIOS. | no | node owner |
| `gpu_revoked` | NVIDIA's OCSP says a GPU certificate (the device's, or its driver's or VBIOS's RIM) is revoked. | Decide: revoke the enclave, or wait for NVIDIA's fix (a driver or VBIOS with a new RIM). | no | tenant, node owner |
| `gpu_certificate_on_hold` | NVIDIA's OCSP says a GPU certificate is on hold, refused before any policy. | As for gpu_revoked: a hold is NVIDIA's to lift. | no | tenant, node owner |
| `gpu_tcb_unknown` | A GPU's TCB status could not be established; never a pass, permissive included. | Read fail_reason: a RIM not published, or one without reference values, is definitive (move to a driver or VBIOS NVIDIA publishes a RIM for); no GPU evidence points at the agent's GPU collector; otherwise retry, and tell the operator if NVIDIA's services stay unreachable. | depends | node owner, operator |
| `nras_answer_unverified` | NVIDIA's NRAS answered and its answer does not verify, so nothing about a GPU is read from it. | Retry once (a key NRAS rotated is fetched again); if it persists, give the operator the time; a nonce mismatch means the evidence was not produced for this attestation. | depends | operator, node owner |
| `gpu_evidence_missing` | No longer written: an older service refused a composite (GPU) attestation that carried no GPU evidence. | None on a current service; a policy with gpu_required and a secret with require_gpu_evidence still refuse a CPU-only result. | no | node owner |
| `no_policy_applies` | No policy applies to this enclave. | Attach a policy to the enclave (set_enclave_policy), or sign a policy set. | no | tenant |
| `policy_not_evaluated` | The verifier passed and the policy engine gave no usable verdict. | Check the enclave's policy still exists and attach one in force; otherwise give the operator the time and the enclave id. | depends | tenant, operator |
| `policy_retired` | The deciding policy is retired, or only retired policies list the measurement. | Create another policy to admit the measurement: a retirement is one-way. | no | tenant |
| `policy_set_not_signed` | The tenant registered a policy key and submitted no signed policy set. | Sign the policy set with the tenant key and submit the signature. | no | tenant |
| `policy_set_signature_invalid` | The policy-set signature does not verify over the policies as stored; every attestation of the tenant is refused until it does. | Read the stored signature; if the change was yours, sign the set again; if it was not, investigate it. | no | tenant |
| `policy_set_rollback` | An older signed policy set is in force than one already accepted for this tenant. | Investigate who rolled the set back, then restore your policies and sign them above the floor. | no | tenant, operator |
| `policy_set_unreadable` | A policy row of the tenant could not be read or decrypted. | Retry; if it persists, tell the operator. | yes | operator |
| `policy_set_unusable` | The stored policy set cannot be used as signed. | Fix what fail_reason names, and sign the set again. | no | tenant |
| `no_signed_policy_lists_measurement` | No policy the tenant signed lists this enclave's measurement. | Add the measurement to a policy and sign the set again. | no | tenant |
| `signed_policies_ambiguous` | Several signed policies list this measurement. | Make exactly one policy list it, and sign the set again. | no | tenant |
| `signed_policy_changed` | The signed policy changed while it was being evaluated; the decision was withheld. | Retry; if it recurs, find what is writing the policies. | yes | tenant, operator |
| `tee_type_not_allowed` | The evidence comes from a TEE type the policy does not list. | Run the workload on a listed TEE, or add its type to the policy (and sign the set again). | no | tenant |
| `tee_type_refused` | The enclave's TEE type is one this service refuses whatever the policy says. | Enrol the VM again as a supported type (SEV_SNP, as the sentence names). | no | node owner |
| `policy_identifies_nothing` | The policy lists no measurement and no signer, so it refuses everything. | List a measurement in it (and sign the set again). | no | tenant |
| `measurement_not_whitelisted` | The enclave's measurement is not in the deciding policy's whitelist. | Register the measurement the node really runs and add it to the policy; sign the set again if the tenant signs its policies. | no | tenant |
| `signer_not_whitelisted` | The enclave is signed by an identity the policy does not accept. | Check the build pipeline signed with the expected identity, or list it in the policy. | no | node owner, tenant |
| `policy_min_svn_invalid` | The policy's stored minimum SVN is negative, which no valid policy holds. | Store a valid min_isvsvn. | no | tenant |
| `svn_below_minimum` | The enclave's SVN is below the policy's minimum. | Deploy a current build; do not lower the floor. | no | node owner |
| `tcb_status_not_accepted` | The platform's TCB status is outside the policy's tcb_policy. | Update the platform, or review the policy's tcb_policy (standard accepts NotPublished). | no | tenant, node owner |
| `tcb_posture_behind` | The policy requires the firmware posture current, or named bulletins met, and the result's posture is not. | Install the firmware the bulletin names, or review the policy's tcb_posture_required. | no | node owner, tenant |
| `gpu_requirement_not_met` | A GPU constraint of the policy is not met. | Bring the GPU within the constraint, or review the policy; for a GPU image use gpu_constrained with gpu_min_count, as occam-image register writes. | no | node owner, tenant |
| `gpu_count_below_minimum` | Fewer GPUs were attested than the policy's gpu_min_count. | Attest with every GPU of the node, or lower the minimum. | no | node owner, tenant |
| `gpu_devtools_mode_refused` | A GPU in NVIDIA's devtools mode under a policy that refuses it. | Set the GPU's CC mode to on. | no | node owner |
| `gpu_tcb_status_not_accepted` | A GPU's own TCB status is outside the policy's tcb_policy. | Update the GPU's driver or VBIOS, or review tcb_policy. | no | node owner, tenant |
| `gpu_driver_version_unreadable` | The GPU's driver version could not be read, so the policy's driver floor cannot be compared. | Report it to the operator with the time and the enclave id. | no | operator |
| `measured_root_not_established` | The policy requires a measured root, and the measurement was registered without its root hash. | Register the measurement again with its root hash (occam-image register does). | no | tenant |
| `measured_root_unverified` | The registered root hash could not be read or did not verify. | Register the measurement again; if it recurs, tell the operator. | no | tenant, operator |
| `unclassified` | A refusal with no reason, or a sentence this build does not classify. | Read fail_reason; give the operator the time and the enclave id. | depends | operator |

### A composite (GPU) enclave

*Observed on NVIDIA HGX B300 hardware under Intel TDX: a TD's eight B300
verified by NRAS, `UpToDate`, and the same GPUs refused `gpu_tcb_unknown` for
a VBIOS NVIDIA publishes no RIM for.* An enclave
`SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU` meets these besides the
CPU's, each sentence as the service writes it (the whole table:
[Statuses - Refusal codes](../attestation-service/reference/statuses.md#refusal-codes)):

| You see | Why | What to do |
|---|---|---|
| `NRAS's answer for the GPU evidence does not verify …` (`nras_answer_unverified`) | NVIDIA's NRAS answered and its answer does not verify, so nothing about a GPU is read from it | retry once (a key NRAS rotated is fetched again); if it persists, the operator reads verifier-svc's log |
| `a GPU certificate is revoked by NVIDIA …` (`gpu_revoked`), `a GPU certificate is on hold at NVIDIA …` (`gpu_certificate_on_hold`), `the GPU evidence does not verify against NVIDIA's references …` (`gpu_evidence_unverified`), `the GPU TCB status is unknown …` (`gpu_tcb_unknown`) | a GPU's verdict, refused before any policy, `permissive` included | by the sentence's end: a revoked or held certificate is NVIDIA's decision; an unknown status may be transient (retry) or definitive (a driver or VBIOS NVIDIA publishes no RIM for) |
| `GPU required by policy but no GPU report provided` (`gpu_requirement_not_met`) | the deciding policy has `gpu_required` and the result carries no GPU: a CPU-only result | use a policy with `gpu_constrained` and `gpu_min_count` instead, as `occam-image register` writes for a GPU image |
| `503 OCCAM_ERR_012`, `The GPU evidence could not be verified now; retry later`, and no record at all | NRAS unreachable, slow or rate-limited, its breaker open, or the deployment in air-gap mode: no verdict, nothing recorded | none: the agent backs off and attests again (the first wait two heartbeats, doubling up to 300 s); tell the operator if it lasts |
| `403 OCCAM_ERR_002`, `Attestation does not authorise this secret`, on a secret stored with `require_gpu_evidence` | release condition 13: the result carries no `gpu_claims` (a CPU-only result, the initramfs's among them), or fewer than the policy's `gpu_min_count` | present a result with GPU claims: the running system's agent claims a GPU image's weights key itself after its first result with its GPUs |
| the agent's journal, after a passing result: `The GPUs' ready state was not set: nvmlSystemSetConfComputeGpusReadyState returned NVML_ERROR_NO_PERMISSION (4)` | an older agent: it runs unprivileged and asked NVML itself, whose setter needs root; the current agent asks the root helper `occam-gpu-ready`, which sets the state | install the agent the control plane serves now and check that `occam-gpu-ready.path` is enabled. Recovery only, in the guest: `sudo nvidia-smi conf-compute -srs 1`, then `sudo nvidia-smi conf-compute -grs` must answer `ready`; only after a passing composite result, and never set it back to 0 on a guest whose GPUs should serve (after a `-srs 0`, every `-srs 1` failed `Invalid Argument` until the TD and its host were restarted) |
| the agent's journal, in a GPU image: `NVML_ERROR_DRIVER_NOT_LOADED` at every attestation, the weights volume never opened | an image built by an older `occam-image`, before the builder ordered the boot: `nvidia-persistenced` started before the `nvidia` module, made no `/dev/nvidia*`, and was never restarted | rebuild the image with a current `occam-image` (it writes `20-occam-gpu-order.conf` and `50-occam-module.conf`); a rebuilt image boots with its GPUs attested and its weights released (observed). The rebuild gives a new image id and measurement: register it, and withdraw the old one |
| a result whose `gpu_claims` is `null` though the enclave is composite | a CPU-only result: the attestation sent no GPU evidence | expected from a GPU image's initramfs only: the running system's agent never sends a composite attestation without its GPUs (when NVML cannot read them, the attestation fails with nothing sent and its journal names NVML's error), so a CPU-only result after `switch_root` is not from this agent: report it to the operator |

## Error codes a tenant meets

The service's error body is `{"error_code": "OCCAM_ERR_0xx", "message": …,
"request_id": …}`.

| Code | Name | Where you meet it | What to do |
|---|---|---|---|
| `OCCAM_ERR_001` | `MalformedQuote` | enrolment: `400 Quote verification failed` (since the cutover of 2026-12-01 most often an agent without an enrolment credential, see below), or `400` with a sentence naming a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`). `put_secret` with a `value_b64` that is not base64url | Read the message: at enrolment, give the node an enrolment credential if it has none (the most frequent cause); otherwise give the operator the time, the route and the request id. |
| `OCCAM_ERR_002` | `CertExpiredOrRevoked` | any `401 Authentication required`. Secret release: `403 Attestation does not authorise this secret` | Let the SDK obtain its own tokens (a token passed as access_token is never renewed); on a release, present a passing result that meets the secret's conditions. |
| `OCCAM_ERR_003` | `TenantMismatch` | enrolment: `403 Tenant authorization failed` (the named tenant is unavailable) | Check the tenant id the node or the call names against the tenant your OAuth client belongs to. |
| `OCCAM_ERR_004` | `InsufficientRole` | `403 Forbidden`: an administrator-only route, such as `create_tenant` | Use the call on your own tenant, or ask the operator to perform it. |
| `OCCAM_ERR_005` | `EnclaveNotFound` | `404` for an enclave, an attestation, a certificate, the tenant CA or a secret that does not exist or is not yours, whatever the name says: `Enclave not found` (`get_enclave`), `Attestation not found`, `Certificate not found, not yours, or already revoked` (`revoke_certificate`), `No CA certificate for this tenant yet` (`get_ca`), `No such secret`. The SDK raises `NotFound` | Check the identifier, and that it belongs to the tenant of your OAuth client. |
| `OCCAM_ERR_006` | `AlreadyEnrolled` | enrolment: `409 Node already enrolled` | Wait for the renewal window, or check the policy's certificate lifetime (cert_ttl_secs). |
| `OCCAM_ERR_007` | `MrenclaveNotWhitelisted` | enrolment: `403 Enclave measurement not approved` | Register the measurement the node really has, then sign the whitelist again with your tenant key. |
| `OCCAM_ERR_008` | `TcbNonCompliant` | enrolment: `400` with a sentence that names the status and its cause: on Intel TDX Intel's verdict on each part (platform level, TDX module, Quoting Enclave) and the advisories, or Intel's collateral not obtained; on AMD SEV-SNP the level against the floor of the platform's own processor generation (Milan, Genoa, Siena, Turin), with each component behind and the minimum it must reach, a generation the region does not admit, or a revoked VCEK. It ends `No policy can admit it: the verifier checks the platform's TCB before any policy, whatever its level, permissive included` ([every sentence](../attestation-service/reference/api-reference.md#when-the-platforms-tcb-is-refused)). An attestation's `fail_code` `platform_tcb_rejected`, its `fail_reason` the same sentence | Update the part the message names (BIOS, microcode, TDX module, SEV-SNP firmware); on SEV-SNP, once the BIOS is updated, commit the TCB on the host (SNP_COMMIT) and relaunch the guest; ask the operator when it says Intel's collateral could not be obtained or the generation is not admitted. A permissive policy changes nothing. |
| `OCCAM_ERR_009` | `PolicyViolation` | `409 This tenant signs its policies: …` on a policy write without `acknowledge_unsigned` ([below](#measurements-whitelist-policies-api)) | Make the change where your tenant key is and sign the set right after (acknowledge_unsigned=True only for a caller that signs next). |
| `OCCAM_ERR_010` | `EnclaveRevoked` | enrolment: `403`, the node (TEE type, measurement, signer and hostname) was revoked and has not been reinstated (`POST /api/v1/enclaves/{id}/reinstate`, administrator). A revoked enclave answers this everywhere. The agent exits 79 on it at an enrolment or a renewal, not restarted | An administrator reinstates it, or enrol the machine as a new node with a valid enrolment credential. |
| `OCCAM_ERR_011` | `RateLimited` | `429 Rate limit exceeded. Try again later.` or `503 Rate limiter unavailable. Try again later.` | Retry later, more slowly. |
| `OCCAM_ERR_012` | `KmsUnavailable` | `503` on a transient storage or KMS failure (`Could not read the policy set`, `Could not store the policy signature`, `Service temporarily unavailable`). At enrolment, also verifier-svc unable to decide; the agent retries. Retry | Retry later; tell the operator if it lasts. |
| `OCCAM_ERR_013` | `DuplicateKmsKey` | not on the paths a tenant calls: a duplicated key provisioning, on the operator's side | Give the operator the time, the route and the request id. |
| `OCCAM_ERR_014` | `ValidationFailed` | every `400`/`403`/`409` about a body you sent: the rows below | Read the message, which names the field and the rule; correct the request and send it again. |
| `OCCAM_ERR_015` | `ResourceNotFound` | `404`. "Does not exist" and "belongs to another tenant" are the same answer on purpose | Check the identifier, and that it belongs to the tenant of your OAuth client. |
| `OCCAM_ERR_016` | `AuditUnavailable` | `503`. Nothing was done: the service writes every audited action's entry first and refused because it could not. While audit-svc is down nothing audited happens - administration, enrolment, attestation results, secret store, delete and release. Retry later; `ApiError.error_code` says which | Retry later: nothing happened, so retrying is safe; tell the operator if it lasts. |
| `OCCAM_ERR_017` | `PolicyRetired` | the policy is retired: enrolment and renewal `403 The policy that governs this enclave is retired: …`, an attestation `403` (the agent exits 77, [below](#the-agent-inside-your-guest)), and `409` for a change to it, a secret stored under it or an enclave attached to it | Attach a policy in force to the enclave, or list the measurement in one. |
| `OCCAM_ERR_018` | `EnrolmentCredentialRefused` | enrolment: `403 Enrolment not authorised: present a valid enrolment credential this tenant issued (OCCAM_ENROLMENT_CREDENTIAL_FILE)`, one answer whatever the cause; the agent exits 79 | Issue a credential for this measurement (occam-credential issue) and give it to the node; the cause is in your tenant's audit log (action enrollment.rejected). |

The code, its name and what to do are `occam.error_codes.ERROR_CODES`, the table
`ApiError.explanation` and `ApiError.remedy` read: the SDK's test holds these rows to it.

### The audit log (`OccamClient`)

| Message | Cause | Fix |
|---|---|---|
| `ApiError` 400 `OCCAM_ERR_014`, `action "…" is not an audit action (dot notation, e.g. enclave.revoked)` or `actor_type "…" is not an actor type (admin, user, client, agent or system)` | a filter the service does not know | correct the value; `actor_type` is also checked by the SDK (`ValueError`) |
| `ApiError` 503 `OCCAM_ERR_012` `Audit service temporarily unavailable` on `export_audit_csv()` | from an older service: a full export over thousands of entries in the service's first details format, each needing one OKMS call to read | filter the export (`action`, `actor_type`, `enclave_id`), or walk `list_audit` by pages. A current service exports them unopened instead |
| `key-destroyed: details unreadable` in `details`, in a listing or an `export_audit_csv()` file | an entry of a deleted tenant whose encryption key was destroyed in OKMS; `details_withheld` counts it | nothing reads it again: its key is gone; its other columns are as stored |
| `legacy-format-1: details not exported` in the `details` column of an `export_audit_csv()` file | an entry in the service's first details format, exported without being opened; `details_withheld` counts them | read that entry through `list_audit` (one OKMS call each); its integrity is `verify_audit_chain`'s answer |
| `ApiError` `audit export with X-Occam-Export-Details-Withheld '…', not a whole number` | the service, or a proxy before it, sent a count the SDK cannot read | report it: api-gw writes a decimal count |

### An AMD host below its generation's floor

A SEV-SNP enrolment or attestation refused `OCCAM_ERR_008` with "below this
region's floor for AMD <generation>" names the platform's level, the floor of
its own generation, and each component behind:

```
The platform's TCB is OutOfDate: the TCB the platform's firmware committed to is
below this region's floor for AMD Siena (EPYC 8004; ...) (platform bl=12 tee=0
snp=28 ucode=28 against the floor bl=0 tee=0 snp=30 ucode=0; behind: snp 28 < 30).
```

Each generation has a level of its own because AMD numbers each generation's
TCB on a scale of its own; the region's levels are in the discovery document,
`snp_tcb_floor.by_generation` (`curl -s https://<endpoint>/.well-known/attestation-service`).
`snp` is the SEV-SNP firmware's version, `ucode` the microcode's, `bl` the
bootloader's, `tee` the PSP OS's: the host's BIOS update from the server's
vendor carries them. On the host, in this order:

1. Update the BIOS to a release that carries the SEV-SNP firmware and
   microcode at or above the floor.
2. Start a SEV-SNP guest once and check it runs: the platform's
   `current` TCB moves, the `committed` one does not yet.
3. Commit the TCB (`SNP_COMMIT`, for instance `snphost commit` from
   virtee's `snphost`). This is what the verifier reads, and it is final: the
   older firmware can then no longer run SEV-SNP guests (the anti-rollback
   guarantee the floor rests on).
4. Relaunch the guest: its launch TCB is held to the floor too, so a guest
   started before the commit is still refused.

A sentence "which it does not admit" means the region names no level for this
generation, or the processor is not one this verifier knows (Venice is not
supported yet): ask the operator.

## Authentication

`AuthError.cause` names each case below with a stable code, and
`AuthError.remedy` says what to do ([Install, step 2](02-install-and-authenticate.md#2-authenticate-to-the-api)).
`occam-doctor` runs the token request and the other checks a new tenant
needs, and prints the remedy of each failure.

| Message | Cause | Fix |
|---|---|---|
| `no client secret: pass client_secret …` (`cause` `no_secret`) | neither was given | pass `client_secret=` read from your `0600` file ([Install, step 2](02-install-and-authenticate.md#2-authenticate-to-the-api)) |
| `ValueError: the password grant needs both username and password` | one of the two given | pass both, or neither |
| `the authorization server answered 401: {"error":"unauthorized_client","error_description":"Invalid client or Invalid client credentials"} - …` (`cause` `wrong_secret`) | wrong client secret, often with a final newline or a space copied with it | read it from the file the operator gave, without its final newline; otherwise ask the operator |
| `… unauthorized_client … "Client not enabled to retrieve service account"` (`cause` `service_account_disabled`) | the client exists, the secret is right, its service account is disabled | the operator must enable its service account |
| `… {"error":"invalid_client"…}` (`cause` `unknown_or_disabled_client`) | no client with this id, or the client is disabled: Keycloak's answer is the same for both | check the client id; otherwise ask the operator whether the client exists and is enabled |
| `… unauthorized_client …` with another description (`cause` `grant_not_allowed`) | the client may not use this grant | a customer's client uses `client_credentials`; ask the operator |
| `the authorization server is unreachable: …` (`OccamConnectionError`, `cause` `unreachable`) | wrong endpoint, or `token_url` | the default is `{endpoint}/auth/realms/occam/protocol/openid-connect/token` |
| `401`, `OCCAM_ERR_002`, `Authentication required` | a token that expired (`access_token=` is never renewed), or one from another realm | let the SDK obtain tokens itself |
| `503` with `Retry-After` on every call | Keycloak is unreachable and api-gw holds no cached signing keys to check your token with | retry after the delay; tell the operator |
| `400`, `An administrator must name the tenant this belongs to. Pass tenant_id, or create it from that tenant's own context.` | an administrator token on a write without `tenant_id` | pass `tenant_id=` |
| `403`, `OCCAM_ERR_004`, `Forbidden` on `create_tenant` / `delete_tenant` | a tenant-scoped identity, such as `occam-automation` | the operator creates tenants |
| Your temporary password, at the **dashboard's** first sign-in | the dashboard's *Sign in* button sends you to Keycloak's own login page (the authorization code flow with PKCE): type your e-mail and the temporary password there, and Keycloak asks for a new one (12 characters at least, not your e-mail, none of your last three) and possibly your name, then brings you back to the dashboard, signed in | nothing to do first. A temporary password lost: the operator sets a new one in Keycloak's admin console |
| `The sign-in could not be completed: Keycloak refused the code it had issued (expired, already used, or not this tab's). Sign in again`, `The answer Keycloak sent back does not match the sign-in this tab started: sign in again`, or `The sign-in was cancelled or refused by Keycloak` on the dashboard's sign-in screen | the one-time code Keycloak sends back was refused at its exchange (a reload of the returned address, a code older than Keycloak's minute, another tab's), the `state` did not match the one this tab drew, or Keycloak sent an `error` back | press *Sign in* again, in the same tab; a sign-in started in one tab ends in that tab |
| `The dashboard's client may not use the authorization code flow: ask your operator to run ... again, which configures occam-dashboard` (it names the operator's deployment script) | Keycloak answered `unauthorized_client`: the deployment's `occam-dashboard` client is configured for an older sign-in | the operator deploys again |
| `Account is temporarily disabled`, or `Invalid user credentials` with the right password, after several attempts | the realm locks a user after 10 failed sign-ins within 12 hours (Keycloak's brute-force protection, for the dashboard and for the SDK's password grant alike), 60 s more for each further failure, at most 15 minutes, never permanently | wait, or ask the operator to unlock you |
| `Invalid password: minimum length 12` (or `must not be equal to the username` / `email`, `must not be equal to any of last 3 passwords`) when you set a password | the realm's password policy: 12 characters at least, not your user name or e-mail address, none of your last three | choose another |

## Measurements, whitelist, policies (API)

| Message | Cause | Fix |
|---|---|---|
| `409`, `OCCAM_ERR_009`, `This tenant signs its policies: …`, on `create_policy`, `update_policy`, `retire_policy` or `delete_policy` | the tenant signs its policies: the write would leave the stored set unsigned and every attestation of the tenant refused | make the change where your key is: `examples/resign_policies.py --apply <name>` or `--delete <name>`, `examples/retire_policy.py`; a caller that signs right after passes `acknowledge_unsigned=True`. If the key is lost, nobody can sign again for this tenant, the operator included: [the recovery is a new tenant](03-enrol-your-enclave.md#if-your-key-is-lost) |
| `400`, `Attestation TTL must be between 60 and 86400 seconds; got …`, on `create_policy` / `update_policy` | outside 60 to 86400 seconds | a value from a minute to a day |
| `unknown vcpu_type. The save areas depend on it, so there is no safe default to fall back to - send the value QEMU was given as -cpu, for example EPYC-v4, EPYC-Milan or EPYC-Turin` | the `-cpu` name is not in the table | QEMU's exact `-cpu` value |
| `the request body must be the OVMF image, raw. It is not base64 and not a JSON field…` | an empty body | pass the `.fd` path or bytes to `compute_measurement` |
| `initrd_sha256 without kernel_sha256: an initrd is measured only as part of a direct boot` | initrd without kernel | measured direct boot needs the kernel. The SDK refuses this locally too (`ValueError: initrd or cmdline without a kernel: …`) |
| `a measurement is 96 hex characters (SHA-384, SEV-SNP and TDX) or 64 (SHA-256, a 32-byte value); this one has N` | a value of another length: cut, padded, or copied with a stray character | send the whole value - `m["mrenclave"]` from `compute_measurement`, 96 hex for SEV-SNP and TDX. Nothing is truncated |
| `ValueError: mrenclave must be 64 (SHA-256) or 96 (SHA-384, SEV-SNP/TDX) hexadecimal characters, got N` | the same, caught by the SDK before sending | the same |
| `ValueError: vcpus and vcpu_type are required for SEV_SNP` | `compute_measurement` for SEV-SNP without QEMU's `-smp`/`-cpu` | pass both, exactly as the guest is launched |
| `ValueError: …: SEV-SNP parameters, refused for TDX - a TD's vCPUs are in its ACPI tables, and its kernel and initrd are sent as SHA-384 digests` | `vcpus`, `vcpu_type`, `sev_features` or the SHA-256 digests with `tee_type="TDX"` | drop them; pass `memory`, `kernel`, `initrd`, `cmdline`, `acpi_dir` |
| `ValueError: TDX needs memory, acpi_dir, …` | a TDX input missing | give every input named, or `image=` |
| `ValueError: memory and acpi_dir are TDX parameters: pass tee_type="TDX"` / `image is a TDX input: pass tee_type="TDX"` | TDX inputs without `tee_type="TDX"` | add it |
| `ValueError: …: the image file carries the TDX inputs; give one or the other` | `image=` beside the individual TDX inputs | pass the file alone |
| `ValueError: the firmware is not the one the image file was computed with (sha256 …, file says …)` | the OVMF you send is not the one recorded in the image file | send the firmware the image was built for |
| `ValueError: root_hash … differs from the image file's …` | a `root_hash` beside the image file that is not the file's | give one, or the same value |
| enrolment `403 OCCAM_ERR_007`, or every attestation refused, **after the full-length cutover**, although nothing changed on your side | your whitelist row and your policies hold the 64-hex prefix registered before the cutover: a 48-byte report matches only a 48-byte entry, and a v1 signature is no longer accepted | [the cutover](03-enrol-your-enclave.md#after-the-full-length-cutover): `compute_measurement` again, 96-hex values in your policies, re-sign both sets, withdraw the 64-hex row |
| `onboard_tenant.py`: `the service holds measurements your file does not approve: […] … A 64-hex SEV-SNP or TDX row is a 32-byte prefix left by an older service and matches nothing any more` | a truncated row from an older service is still on the whitelist | withdraw it (`examples/withdraw_measurement.py --measurement <64 hex>`), then run again |
| `That measurement is not on the whitelist` (404) | `remove_measurement` of an absent value | `list_measurements()` |
| `An administrator must name the tenant whose measurement this is: pass ?tenant_id=. Two tenants running the same image hold the same value.` (400) | an administrator's `remove_measurement` without `tenant_id` | pass `tenant_id=` |
| `This tenant has no whitelist signing key. Register one with PUT /whitelist/key first.` | whitelist signature before the key | follow the order of [Enrol, step 3](03-enrol-your-enclave.md) |
| `epoch must be greater than N; an older signed set would otherwise replay, including a measurement since withdrawn` | stale epoch | `get_whitelist_signature()["set_epoch"] + 1` |
| `epoch must be greater than M: the epoch in force, N, is below M, the highest epoch already put in force for this tenant, so an older signed whitelist was put back…` (400) | someone with write access to the database put your tenant back on an older signed whitelist: `set_epoch` is below the highest epoch ever put in force, which the service records and the application's role cannot lower through its grants | investigate with the operator; compare `list_measurements()` with the set you approve, withdraw what you did not, then sign at the epoch the message names (`sign-whitelist.py sign-set --epoch <M + 1>`) |
| `Epoch N is no longer above the epoch in force and every epoch already put in force for this tenant: another submission went first…` (409) | two submissions read the same `set_epoch`; the other was put in force first | nothing was stored: read `get_whitelist_signature()`; if `signature_matches_current_set` is true the set in force is the current one, otherwise sign again above its `set_epoch` |
| `The signature does not verify over the whitelist as it now stands. If a measurement was added or withdrawn since it was produced, sign the current set.` (403) | the table differs from what you signed | compare `list_measurements()` with your approved set. If you did not add it, someone else did |
| `No signature on record matches the whitelist as it now stands, so requiring one would refuse every enrolment for this tenant…` (409) | `require_signed_whitelist(True)` too early | submit a covering signature first |
| `public_key must be an uncompressed SEC1 point: 65 octets starting 0x04` | wrong key format | `tenant_signing.public_sec1_hex(key)` |
| `This tenant already has a whitelist key, so the new one must be authorised by the outgoing key: pass rotation_signature…` (400, `OCCAM_ERR_014`), or `rotation_signature is required to replace a key…` | a second `set_whitelist_key` without rotation | `sign_key_rotation(old, new, tenant, key_epoch)`, with the **outgoing** key. If the key is lost, nobody can sign again for this tenant, the operator included: [the recovery is a new tenant](03-enrol-your-enclave.md#if-your-key-is-lost) |
| `The rotation is not signed by the outgoing key` (403) | signed with the wrong key or for the wrong epoch | sign with the **current** key, `key_epoch` = stored + 1. `occam-doctor --key <file>` says whether a file is the registered key |
| `This tenant signs: tenant_signature is required (occam-credential issue --key tenant.pem).` (400, `OCCAM_ERR_014`) | an enrolment credential issued without your key's signature, on a tenant that signs | `occam-credential issue --key tenant.pem`, where your key is. If the key is lost, nobody can sign again for this tenant, the operator included: [the recovery is a new tenant](03-enrol-your-enclave.md#if-your-key-is-lost) |
| `key_epoch must be greater than N; a rotation that does not advance it replays` | stale `key_epoch` | stored + 1 |
| `This tenant has no signing key. Register one with PUT /whitelist/key first; the same key signs the whitelist and the policies.` | policy-set signature before the key | use `enable_signed_policies` |
| `epoch must be greater than N: an older signed set would otherwise replay` | stale policy-set epoch | `get_policy_signature()["set_epoch"] + 1` |
| `epoch must be greater than M: the epoch in force, N, is below M, the highest epoch already put in force for this tenant, so an older signed set was put back…` (400) | the tenant's epoch was written back below the recorded floor: an older signed set replayed | investigate with the operator, compare `policy_digests(defs)` with `get_policy_signature()["policies"]`, restore what differs, then sign at the epoch the message names |
| `Epoch N is no longer above the epoch in force and every epoch already put in force for this tenant: another submission went first…` (409) | two submissions read the same `set_epoch`, and the other was put in force first - at a higher epoch, or at the same one | nothing was stored: read `get_policy_signature()`; if `signature_matches_current_set` is true and its digests are yours, you are done, otherwise sign again above its `set_epoch` |
| `SignatureNotConfirmed: the policy set signature … at epoch N: …; the policy set is CHANGED AND NOT SIGNED: every attestation of the tenant is refused until it is. To finish: …` (or the same for the enrolment whitelist) | a tool wrote a policy (or a whitelist row), then its signature had no answer, or a 502, 503 or 504, for longer than its `--retries` (7 by default), or another signature moved the epoch meanwhile | run the command the message names once the service answers: the same command again, which writes nothing twice and signs what the service holds. If it says another signature moved the epoch, read `get_policy_signature()` first ([A signature confirmed through a transient failure](06-api-reference.md#a-signature-confirmed-through-a-transient-failure)) |
| `A signature at epoch N is already stored, and this submission stored nothing…` (409) | a signature sits at that epoch, and the service could not read its state afterwards to say whose | read `get_policy_signature()`, then act as for the row above |
| `The signature does not verify over the policies as they now stand. Compare the digests GET /policies/signature lists with the ones sign-policies printed…` (403) | a stored row differs from your definition, or a policy exists that is not in your file | `policy_digests(defs)` against `get_policy_signature()["policies"]` |
| `Policy name already exists for this tenant` (409) | `create_policy` on an existing name | `update_policy` |
| `cert_ttl_secs must be at least 3600: below that, every re-enrolment counts as a renewal and the MRENCLAVE whitelist stops being checked` | TTL too short | ≥ 3600. The default is 14400 |
| `This policy requires a split secret. Split it on your own machine with ...` (400, `OCCAM_ERR_014`) | a whole secret under `require_split_secret` | [Release secrets](05-release-secrets.md) |
| `A secret stored whole (is_share false) is sealed under your tenant's OKMS key, which this control plane's operator can open without any attestation…` (400, `OCCAM_ERR_014`) | `put_secret` of a whole secret without `acknowledge_operator_access=True` (an SDK before 1.1.0 cannot send it) | store a 2-of-2 share instead ([Release secrets](05-release-secrets.md)), or pass `acknowledge_operator_access=True` to accept that the operator can read it |
| `acknowledge_operator_access is for a secret stored whole only…` (400, `OCCAM_ERR_014`) | the flag on a share (`is_share=True`) | leave it out |
| `This tenant holds N policies, and this write would bring it to M: the most one tenant may hold is …` (409, `OCCAM_ERR_014`; the same for secrets, whitelisted measurements, live enrolment credentials, enrolment credentials in all and bytes of Kubernetes allowlists) | the tenant is at its ceiling of stored objects; nothing was written | delete, withdraw or revoke what the tenant no longer uses, as the message says, then send the request again; a tenant that needs more asks the operator, as does one at its ceiling of enrolment credentials in all (a revoked or expired credential keeps its row, so revoking frees no room there) |
| `ValueError: a secret's name is at most 192 characters…`, `… starts with a letter or a digit`, `… is of A-Z a-z 0-9 . _ - only…` | `put_secret` refuses the name before sending (occam-sdk 1.1.0; the service refuses the same with `400`) | rename it; every name the SDK writes for an image or a pool already is one |
| `ApiError` status 0, ``list response without a `data` array`` | a proxy or a wrong URL answered | check `endpoint`; the API always answers `{"data": [...]}` |

## Safe enablement (`EnableRefused`)

| Message (start) | Meaning | Fix |
|---|---|---|
| `no definitions: an empty signed set would refuse every attestation` | no definitions: an empty set would refuse everything | pass your policies |
| `two definitions carry the same name` / `two policies are named …; a signed set requires unique names` | two definitions share a name | names must be unique |
| `the tenant already has a key (signer …)` | a key is already registered | re-sign at `set_epoch + 1` instead. `examples/onboard_tenant.py` does it |
| `the tenant has policies you did not define: [...]` | stored policies absent from your file | add them to your file, or delete them first |
| `the policy '…' does not exist on the service` | `create_missing=False` and a policy is missing | allow creation |
| `the digests differ, the signature would be refused. No key registered, no attestation affected. …` | digests differ; **nothing changed** | compare the fields of `get_policy(id)` with your file |
| `AFTER the key was registered, the signature was refused: every attestation of this tenant is refused until a signature is accepted. …` | the key **is** registered and the signature failed: **every attestation of the tenant is refused** | fix and submit a policy-set signature at once |
| `the service says the stored signature does NOT cover the set: every attestation of this tenant is refused. …` | the read-back contradicts the submission | stop and ask the operator: something changed a row in between |

## Verification (`VerificationError`)

| Message | Meaning | Fix |
|---|---|---|
| `the token does not have three segments; it is not a compact JWS` / `the token does not decode: …` | not a JWS, or truncated in transit | check how the token was copied; otherwise refuse |
| `alg is 'HS256'; this profile admits only ES256` | `alg` is not ES256 | nothing to fix: refuse |
| `the signature is N bytes; ES256 produces 64 (r‖s)` | a DER-encoded or otherwise malformed signature | refuse: the service signs `r‖s` |
| `key '…' is RSA/None; this profile admits only EC/P-256` | the key carrying the `kid` is not P-256 | refuse; check that the JWKS is the issuer's |
| `no published key carries kid '…'` | unknown `kid` | refetch the JWKS. In `tee` mode, redo the signer-evidence check (the key changes at every boot) |
| `no published key verifies this signature` | bad signature | refuse |
| `iss is '…', not '…' which you pinned` | issuer mismatch | take `issuer` from the discovery document, `/api` included |
| `aud is [...] and does not contain '…'` (or `aud is empty and does not contain '…'`) | your audience is not in `aud` | use `audience_from_discovery(disco)`. `aud is [...] and does not contain [...]` with **brackets on both sides** means you passed the discovery document's whole array as your audience |
| `the result expired N s ago` | expired (beyond the 120 s leeway) | ask for a fresh result |
| `exp is missing or is not a number` | no usable `exp` claim | refuse |
| `the result is not valid yet (N s early)` | `nbf` is in the future beyond the leeway | check this machine's clock (NTP); otherwise refuse |
| `nonce does not match: this result was not produced for your request` | nonce mismatch. Periodic results, the ones the API lists, carry no nonce | `expected_nonce=None` for those; a result with your nonce comes through the agent's workload socket. See [Verify results](04-verify-results.md) |
| `policy_result is 'no-policy', not pass` | a result issued by an older service, before it refused an attestation with no policy: the enclave passed with no policy (unsigned tenant). The service now refuses such an attestation, "no policy applies to this enclave: attach one, or sign a policy set" | enable signed policies, or attach a policy |
| `RevocationCheckFailed`: `GET …/.well-known/revocations/… answered 503: …. The revocation status is unknown, which is not the same as not revoked` (or `the service was not reached`) | `check_revocation` / `check_certificate_revocation` got no answer about the object | retry later; until an answer arrives, do not accept the result or the certificate |
| `RevocationCheckFailed`: `… the answer is about jti=…, not what was asked`, `revoked=… contradicts status=…`, `a not_listed answer that carries revocation details` | the body is not the service's answer about what you asked | refuse, and look at what sits between you and the issuer |
| `the discovery document names issuer '…', not '…' which you asked; …` | `discover(issuer)` was given a base URL other than the document's `issuer` | pass `https://<domain>/api`, the value results carry as `iss` |
| `the result carries no policy claim: no signed policy decided it` | no `policy` claim | the tenant is not in signed mode, or the key was removed: refuse |
| `policy.signer is '…', not the key you pin` | another key signed the set | refuse and investigate: a key was registered in the tenant's place |
| `policy '…' is none of those you accept` | a signed policy whose name is not a key of your `digests` decided the result - typically the first refusal after the tenant adds a second policy | add that policy's name and digest to `digests` if you accept it; otherwise refuse |
| `policy.digest of '…' is not the one you signed` | the policy is not the one you signed | refuse |
| `policy.set_epoch is N, below M` | an older set was replayed | refuse |
| examples: `measurement <64 hex> is not one you accept`, on a SEV-SNP result | a v1 result (from an older service, before full-length measurements) whose measurement is the first 64 hex, checked against the 96-hex values you pinned - or a v2 result against a 64-hex pin | pin what the service you verify emits: 96 hex under EAT profile v2. A prefix is never accepted |
| examples: `measurement None is not one you accept` | the result carries no measurement, in `cpu_claims` or at the top level. An earlier copy of the SDK read the top level only, and says this of every genuine result | install the current release ([Install](02-install-and-authenticate.md)); `result.measurement` reads `cpu_claims` |

Signer evidence (`occam.signer_evidence`):

| Message | Meaning |
|---|---|
| `this control plane signs with an OKMS key: it has no TEE evidence to provide` | `result_signer = okms`: there is no evidence to verify |
| `no signing key of this service carries the kid '…'` (`UnknownSignerKid`) | `?kid=` answered 404: no live guest holds that key (a guest restarted since, or a forged header). Refuse the result |
| `empty kid: omit it for the current key` (`ValueError`) | `fetch_signer_evidence(issuer, "")` |
| `trusted_measurements is empty: no measurement can be accepted` / `an SEV-SNP measurement is 48 bytes` | empty list, or not 48 bytes (96 hex) |
| `the chain's ARK is none of the ones we pin` | the root is not one of AMD's pinned ARKs |
| `the ARK → ASK → VCEK chain does not verify: …` | broken chain |
| `the report signature does not verify under the VCEK` | the report is not signed by this VCEK |
| `report version N outside (2, 5)` | unsupported report version |
| `policy DEBUG: …` / `policy MIGRATE_MA: …` | the guest could be read by the host or migrated out. Refuse |
| `the measurement … is none of the ones you accept` | not a build you trust |
| `REPORT_DATA does not bind this key: the report is genuine, the key is not tied to it` | a genuine report, and a key it does not vouch for |
| `the published kid is not the key's RFC 7638 thumbprint (…)` | `kid` mismatch |
| `the evidence is for key …, not for '…', which you asked for` | `expected_kid` differs from the key the report binds: the server answered another guest's evidence. Refuse |
| `unreadable certificates: …` | the ARK/ASK chain or the VCEK could not be parsed. With a cryptography release that refuses non-positive serial numbers, this is what every genuine Turin report gives: see below |

### `CryptographyDeprecationWarning: Parsed a serial number which wasn't positive`

The full text, printed by `verify_signer_evidence` (through
`verify_snp_report`) on a real AMD EPYC 9135 (Turin) report, whose VCEK
(issuer `CN=SEV-Turin, O=Advanced Micro Devices`) has serial number `0`,
with cryptography 45 and 50:

```text
CryptographyDeprecationWarning: Parsed a serial number which wasn't positive
(i.e., it was negative or zero), which is disallowed by RFC 5280. Loading this
certificate will cause an exception in a future release of cryptography.
```

- **What it is.** The VCEK - the certificate **AMD's** Key Distribution
  Service issues for the chip, which `occam.signer_evidence` loads with
  `x509.load_der_x509_certificate` - carries a serial number of 0. RFC 5280
  requires a positive one. Neither oCCAM nor your code made this certificate,
  and the verification still succeeds: the warning is not a failed check.
- **What it will become.** cryptography says a future release will refuse to
  load such a certificate. From that release on, `verify_signer_evidence`
  raises `VerificationError("unreadable certificates: …")` on **every**
  genuine report from such a chip, and a Relying Party that upgrades
  cryptography stops accepting the decision plane - while nothing about the
  guest changed. No release refuses it yet (the 45 and 50.0.1 lines both warn
  and accept).
- **What to do.** Leave the warning visible; the SDK does not silence it on
  purpose. Watch cryptography's changelog. When the refusing release ships,
  pin cryptography **below it** in your own requirements (`cryptography>=50.0.1,<N`)
  until AMD issues positive serial numbers or the SDK carries a workaround,
  and read the SDK's CHANGELOG. The SDK's own tests carry the real Turin
  vector, so they fail on that release instead of your production.

## The agent (inside your guest)

`journalctl -u occam-agent -n 50 --no-pager`, and `systemctl status occam-agent`.

| Message | Cause | Fix |
|---|---|---|
| `Enclave measurement not approved` (403, `OCCAM_ERR_007`) | measurement not on the whitelist, **or** gate 2 required and the set no longer matches your signature, **or** the whitelist epoch in force is below the highest one ever put in force: an older signed set was put back | same launch parameters as registered; re-sign the set; for the last, `signature_matches_current_set` is false and `set_epoch` lower than the epoch you last signed - see the row above |
| `Quote verification failed` (400, `OCCAM_ERR_001`) | **since the cutover of 2026-12-01, most often no enrolment credential at all**: every tenant requires one and the tenant the agent names is no longer read, so the enrolment falls on auto-provisioning, which is off, and is refused with this misleading message before the quote is verified, not audited; the agent exits 1, restarted every 5 s, final under `--claim-once` (the disks stay locked). Otherwise the report did not verify: bad chain or signature, binding mismatch, a report version outside 2 to 5, an `encryption_pubkey` that is empty or not a P-256 point; or the request names a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`), answered with a sentence that says so. A refusal of the platform's TCB is `OCCAM_ERR_008` and a verifier that cannot decide is `503`, not this code. A CSR that is not PKCS#10, or whose self-signature fails, is this code, with a message that starts `CSR refused:` and names the cause, answered before the enrolment nonce is spent, nothing audited and no node counted on the credential, at enrolment and renewal alike (an older service answered it `503 OCCAM_ERR_012` after the nonce was spent; the quote binds the CSR, so only a broken agent sends one) | without a credential, give the node one (`occam-credential issue`, then the installer's `--enrolment-credential-file` or the image's credential); otherwise give the operator the time, the route and the `request_id` |
| a sentence ending `No policy can admit it: the verifier checks the platform's TCB before any policy, whatever its level, permissive included` (400, `OCCAM_ERR_008`) | the platform's TCB, not the quote: the sentence names Intel's status and the part behind, or the SEV-SNP level and the floor; see the `OCCAM_ERR_008` row [above](#error-codes-a-tenant-meets) | update the part it names, or ask the operator when it says the collateral could not be obtained |
| enrolment `503`, `OCCAM_ERR_012` or `OCCAM_ERR_016` | verifier-svc could not decide, or could not store its audit entry | nothing in the guest: the agent retries (exit 75 under `--claim-once`) |
| `Node already enrolled` (409, `OCCAM_ERR_006`) | a re-enrolment outside the 30-minute renewal window | wait, or check `cert_ttl_secs` |
| `the share releaser refused (HTTP …). It verifies the EAT itself, so a refusal here is its verdict and not this control plane's` | your releaser said no | read its log |
| `the share releaser at … did not answer GET /nonce` / `the share releaser at … did not answer` | wrong `OCCAM_SHARE_RELEASER_URL`, or it is down | check the URL; the agent calls `{url}/nonce`, then posts to `{url}/share` |
| `the share releaser refused a nonce (HTTP …). An older releaser has no GET /nonce; it must be updated before this agent can claim through it` | a releaser too old to issue nonces | run the current `occam-share-releaser` |
| `… is one share of a split secret and no releaser is configured. Set OCCAM_SHARE_RELEASER_URL to the service holding the other share. …` | a share was released and no releaser is configured | set it in `/etc/occam/agent.env` |
| `the control plane released … in the clear. …` | a cleartext release to an agent that registered a key | ask the operator: a downgrade or a lost key |
| `the share releaser answered the kept share of … in the clear (share_b64). …` | your releaser answered `share_b64`, which the agent refuses | answer `{"wrapped": …}`, wrapped to the result's `enclave_encryption_key` (`occam-share-releaser` does) |
| `heartbeat refused (401)`, then `the control plane keeps refusing this agent's certificate - revoked or unknown; clearing the identity and stopping` | 401s repeated over a window (at least three, and at least five minutes): the enclave was revoked or its certificate is unknown. A control plane that cannot decide answers `503` with `Retry-After` instead, which the agent waits out | read the enclave's status: a revoked node needs reinstating (`reinstate_enclave`, administrator); an unknown one re-enrols when systemd restarts the agent |
| `Heartbeat rejected by CP - the agent has been revoked, stopping` | the heartbeat answered `ok: false`: revoked | as above |
| `A TEE device is present but the CPU contradicts it, so this machine is not the platform the device claims. Not enrolling, not restarting.` (exit 78) | the TEE device the agent found is contradicted by `/proc/cpuinfo` (vendor, or the `tdx_guest` flag) | check the machine; `OCCAM_TEE_TYPE` overrides detection |
| `The enrolment credential was refused, or cannot be used: absent where the tenant requires one, unknown, revoked, expired, outside its measurements, exhausted, or a file owned or readable too widely. Not retrying, not restarting. …` (exit 79) | the enrolment was refused `403 OCCAM_ERR_018`, or the credential file is unusable (observed: a guest without its credential, and one launched as a new node beyond its credential's bound). For a refusal, read the cause in your tenant's own audit: `client.list_audit(action="enrollment.rejected")` (or `GET /api/v1/audit?action=enrollment.rejected`); each entry's `details` is base64url text without padding, which decodes to `enrolment_credential: <cause> credential=<id>`, the cause one of `credential_required`, `credential_unknown`, `revoked`, `expired`, `signature`, `possession`, `scope`, `max_nodes`, `tenant_mismatch`. `occam-credential list` gives each credential's `status` (`active`, `exhausted`, `expired`, `revoked`) and `nodes_admitted`. A credential id the service does not know is filed under the system tenant, so you see no entry for it: ask the operator | issue a credential for this measurement ([Enrol, step 5](03-enrol-your-enclave.md#5-install-the-agent-boot-measured-and-let-it-enrol)), put it at `/etc/occam/enrolment.credential` (0600 for the agent's user, or `root:occamgrp` 0640), then `systemctl restart occam-agent` - the unit does not restart on 79 |
| `The control plane refused this node: the enclave of this node id was revoked by its tenant (403 OCCAM_ERR_010) …` (exit 79, `refusal=enclave_revoked`, its `node_id` and the service's `answer`), or at a renewal `The renewal was refused: this node was revoked (OCCAM_ERR_010) …` | this node id belongs to an enclave its tenant revoked, and a revoked node stays refused until an administrator reinstates it (an older agent exited 1 and was restarted about every 5 s) | an administrator reinstates the node (`client.reinstate_enclave(id)`), then `systemctl restart occam-agent` - the unit does not restart on 79; or enrol the machine as a new node, under another node id, with a valid enrolment credential. To keep an image out rather than one node, withdraw its measurement or retire its policy ([what a revocation reaches](../attestation-service/how-to/revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not)) |
| `The policy that governs this enclave is retired: the control plane admits, attests and releases nothing under it, …` (exit 77) | the enrolment was refused `403 OCCAM_ERR_017`: every policy that would govern the node is retired; also a secret claim's attestation refused the same way (neither provoked on the live service) | attach a policy in force to the enclave, or list the measurement in one; then `systemctl restart occam-agent` - the unit does not restart on 77 |
| `Stopping because the policy that governs this enclave is retired - not restarted: …` (exit 77) | a renewal was refused `403 OCCAM_ERR_017` while the agent ran | as above |
| `The policy that governs this enclave is retired: the control plane attests, renews and releases nothing under it, …`, then `Stopping because the policy that governs this enclave is retired - not restarted: …` (exit 77) | an attestation was refused `403 OCCAM_ERR_017`: the policy that decides it was retired while the agent ran (observed: the attestation recorded `policy_retired`, the agent's exit 77, not restarted) | as above |
| `optional secret not released - not configured now` (info) | a `name?=path` secret that is not there, such as a next disk key between rotations | nothing: an optional secret is not fatal |
| `each entry must be name=path or name?=path, comma-separated` | malformed `OCCAM_SECRETS` | `name=/run/occam/secrets/name,…`; `?` after the name marks it optional |
| the installer warns `No --signing-key-sha256 given: the signing key is trusted…` | no pin | pass `--signing-key-sha256` |

## Your share releaser (`occam-share-releaser`)

| Message | Cause | Fix |
|---|---|---|
| exits at start with `--jwks was removed: it released the share in the clear and trusted every key the operator publishes, …` | a command line written for the removed `--jwks` mode (or `--i-accept-that-the-operator-can-sign`) | use `--signer-evidence https://<domain>/.well-known/signer-evidence` with `--decision-plane-measurement <96 hex>` |
| warns `no --measurement given: any enclave whose attestation passed, in this tenant, gets the share` | no enclave build pinned | pass `--measurement` (repeatable) |
| answers `403 {"error": "refused"}` to the agent | the token failed one of its checks (evidence, nonce, audience, tenant, policy claim, measurement, or a recipient key other than the result's `enclave_encryption_key`); the reason is in the releaser's own log, not in the answer | read the releaser's log |
| answers `400 {"error": "body is not JSON"}` | not an agent's request | nothing |

## The commands (`occam-*`)

| Message | Cause | Fix |
|---|---|---|
| `interrupted`, exit status 130 | the command was stopped by Ctrl-C (SIGINT); what it was doing was cut where it was (`occam-ci-proxy` listening and `occam-k8s-controller` watching stop cleanly with exit 0 instead) | run it again; a command that writes then signs names the command that finishes the work when it stops with something unsigned |
| `control plane from OCCAM_CP: <url>` (or `client id from OCCAM_CLIENT_ID: <id>`) on standard error | `--cp` (or `--client-id`) was not given and the variable gave it; your client secret is sent to that control plane | nothing if it is yours; otherwise pass `--cp`, or `unset OCCAM_CP` |
| `warning: --insecure-jwks: ...` on standard error | `occam-share-releaser` runs with `--insecure-jwks` | a lab only: drop it, and pass `--ca-cert` for a control plane under a private CA |
| `warning: --insecure: TLS certificates are not verified, the server is not authenticated (testing only)` on standard error | the command runs with `--insecure` | a lab only: drop `--insecure`, and pass `--ca-cert` for a control plane under a private CA |
| `--insecure and --ca-cert: give one or the other. ...` | both given | `--ca-cert` alone |
| `the following arguments are required: --cp` (or `--client-id`), exit 2 | neither the flag nor `OCCAM_CP` (or `OCCAM_CLIENT_ID`) given | pass the flag, or export the variable ([Install and authenticate](02-install-and-authenticate.md)) |
| `[occam-image] STOPPED: docker not found on PATH: install Docker or pass --docker` | `occam-image build` or `weights pack` found no `docker` command (or the one `--docker` names) | install Docker, or pass `--docker` with the command's path |
| `[occam-image] STOPPED: Docker is not running or not reachable (docker said: ...): start it, or check that this user may use it` | the Docker daemon is stopped, or this user may not use its socket (`permission denied`) | start Docker (`sudo systemctl start docker`), or run as a user in the `docker` group, or with `sudo` |
| `[occam-image] STOPPED: no container image ...: build it with --build-container, or load it` | Docker answers, but the builder image is not on this machine | add `--build-container` |

## Still stuck

Give the operator: the UTC time, the route, the `error_code` and the
`request_id` (each error is logged under it), your tenant id, and for
enrolment the 96-hex `mrenclave` (`digest_full`) you registered and the vCPU count, `-cpu` and
command line you launched with.

## Security notes

- **Never treat no answer as a pass.** A `RevocationCheckFailed`, a `503`
  or an unreachable lookup means the status is unknown; refuse until you
  have an answer.
- **Generic refusals are deliberate.** Enrolment and secret release never
  say why, so that a caller learns nothing about your whitelist or your
  policies; the reason is in the operator's log, under the `request_id`.
- **Keep `request_id` and the time, not the token.** Do not paste an
  Attestation Result, a client secret or a share into a support request.

## Related pages

- [SDK reference](06-api-reference.md) - what each method raises
- [Enrol your enclave](03-enrol-your-enclave.md#errors-and-refusals),
  [Verify results](04-verify-results.md#errors-and-refusals),
  [Release secrets](05-release-secrets.md#errors-and-refusals) - the same
  refusals, step by step
- [API reference](../attestation-service/reference/api-reference.md) - the
  error body and every status

## Not yet available

- **Every GPU refusal met on hardware.** Composite results with eight B300
  GPUs verified have been observed on NVIDIA HGX B300 hardware under Intel
  TDX; most rows of *A composite (GPU) enclave* above are still the
  service's sentences, held by tests, not provoked on hardware. No
  `SEV_SNP_WITH_NVIDIA_GPU` enclave has been observed.
- **An agent surviving a burst of transient `401`s.** Built and held by
  tests, not provocable on the deployed service. The `503` that replaced a
  `401` when the control plane cannot decide was observed with the database
  unreachable: the agent backed off and attested again after it.
- **The `503 OCCAM_ERR_016` refusal watched during an audit-svc outage.**
  Tested; no outage has been watched. Tracked in the
  [capability matrix](../as-built/capability-matrix.md).
- **The epoch floors' refusals watched live.** The `400` rows above, of
  the whitelist and of the policy set, the whitelist's `409` and the policy
  set's *already stored* `409`, are not yet provoked on the live service
  (the policy set's `409` of a submission another one overtook was, and so
  was an enrolment refused under a whitelist put back below its floor).
  Tracked in [Known gaps](../as-built/known-gaps.md) §14.
