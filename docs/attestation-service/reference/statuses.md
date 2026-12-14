---
title: "oCCAM - Statuses"
excerpt: "Every status a caller can see, and what to do about it"
updated: 2026-12-08
status: built
---

# Statuses

Every status, verdict and error code a caller of oCCAM can see, what it
means, and what to do about it. Each table is read from the enum or the
handler that produces the value, named under it.

## Before you start

| You need | Where it comes from |
|---|---|
| The control plane's base URL, `$OCCAM` | Your region's endpoint; see [API reference](api-reference.md#before-you-start) |
| A tenant bearer token, `$TOKEN` | Your tenant's OAuth client (`occam-<your tenant>`, made by the operator; `occam-automation` is the deployment's own tenant's; the SDK assumes no client); see [API reference - Your first calls](api-reference.md#your-first-calls) |
| Optional: the Python SDK, `occam-sdk` 1.1.0 | `occam.client.OccamClient`; an error answer raises `occam.errors.ApiError` (`status`, `error_code`, `message`, `request_id`), a `404` its subclass `NotFound` |

## Reading a status

1. **An enclave's status and TCB verdict** - the enclave record:

   ```bash
   curl -s "$OCCAM/api/v1/enclaves/$ENCLAVE_ID" -H "Authorization: Bearer $TOKEN"
   ```

   Expected: `{"id": …, "status": "verified", "tcb_status": "NotPublished",
   "last_attestation": …, "evaluated_policy_name": …, …}`. SDK:
   `client.get_enclave(enclave_id)`. The fleet filtered by status:
   `GET /api/v1/enclaves?status=stale` (`client.list_enclaves(status="stale")`).

2. **Why it is in that status** - its attestation history, newest first:

   ```bash
   curl -s "$OCCAM/api/v1/enclaves/$ENCLAVE_ID/history" -H "Authorization: Bearer $TOKEN"
   ```

   Each entry carries `passed`, `status` (`success` or `failure`),
   `tcb_status`, `timestamp`, `latency_ms`, `fail_reason` - `null` on a
   pass - and `fail_code`, the refusal's stable code (see
   [Refusal codes](#refusal-codes)). SDK:
   `client.enclave_history(enclave_id)`.

3. **An error answer** - read `error_code`:

   ```json
   { "error_code": "OCCAM_ERR_007", "message": "…", "request_id": "…" }
   ```

   Branch on the HTTP status first, then on `error_code` (see
   [Error codes](#error-codes) for why the code alone is not enough). In a
   support request, give `request_id` with the time and the route: api-gw
   draws it afresh for the answer and logs it beside the
   status and the `error_code` (see
   [API reference - The shapes](api-reference.md#the-shapes)).

## Enclave status

Returned as `status` on the enclave endpoints (`EnclaveStatus` in
`occam_shared::types`).

| Status | Meaning | What to do |
|---|---|---|
| `enrolled` | The node proved what it is and holds a credential, but has not completed an attestation cycle - or a re-attestation was requested, or its certificate was re-issued (a renewal or a re-enrolment) | Wait. It becomes `verified` on the next successful attestation |
| `verified` | Its last attestation passed | Nothing |
| `stale` | Its last attestation failed, **or** nothing has changed its row for `OCCAM_HEARTBEAT_STALE_AFTER_SECS` (default **300 s**) | Usually nothing - a reboot or a network blip. A successful attestation returns it to `verified`. If it persists, the node or the agent is broken, or it is failing appraisal: read its history |
| `revoked` | **Terminal.** Reached by the tenant or an administrator - and, for a tenant that opted in, by enrollment-svc's sweep after a long silence | To return the node to service, an administrator reinstates its node (`POST /enclaves/{id}/reinstate`), and it re-enrols as a new enclave. There is no transition back |

Transitions:

```text
            attestation passes
 enrolled ─────────────────────► verified ◄────────────► stale
    ▲  │                           │  ▲      passes /     │ ▲
    │  │ silence or a failed       │  │      fails or     │ │
    │  │ attestation ──────────────┼──┼───── silence ─────┘ │
    │  └───────────────────────────┼──┼─────────────────────┘
    │                              │  │
    └──── POST /enclaves/{id}/re-attest, or a renewal or re-enrolment (from verified or stale)

 any of the three ──── POST /enclaves/{id}/revoke  or  DELETE /pki/certs/{id} ────► revoked
                       (the tenant or an administrator)

 stale ──── enrollment-svc's sweep, for a tenant that set
            auto_revoke_stale_after_secs, once unheard for longer
            ────► revoked

 revoked ──── its node id refused at enrolment (OCCAM_ERR_010) until
              POST /enclaves/{id}/reinstate, which readmits the node, not the enclave
```

- **Only a successful `/v1/attest` writes `verified`**, and a failed one writes
  `stale` (`rest/attest.rs`). A heartbeat never promotes an enclave.
- **The sweeper** in `api-gw` sets `enrolled` and `verified` enclaves to
  `stale` when `enclaves.updated_at` is older than the threshold.
  `updated_at` is the last time the row changed for any reason - an admin
  action or an attestation bumps it too - so the sweeper can be late in
  declaring an enclave stale and never early.
- **Re-attestation** (`POST /enclaves/{id}/re-attest`, `202`) sets a
  `verified` or `stale` enclave back to `enrolled` and audits the request.
  Nothing contacts the agent; its next periodic attestation decides.
- **A renewal or a re-enrolment** - a certificate re-issued to the same
  enclave - also sets it back to `enrolled` (`renew_cert` in enrollment-svc's
  `pg_stores.rs`, never out of `revoked`), until its next attestation passes.
- **Revocation is an act of the tenant or an administrator, or the tenant's
  own rule.** `RevocationReason::StaleHeartbeat` and `TcbRevoked` are values
  the caller may give, and nothing ingests vendor advisories. An enclave
  that stops heartbeating reaches `stale` and stays there - unless its tenant
  set `auto_revoke_stale_after_secs` (`PUT /tenants/{id}/stale-revocation`):
  enrollment-svc's sweep then
  revokes it `stale_heartbeat` once it has been unheard for longer, audited
  first, and never while the control plane has heard no enclave at all in
  ten minutes. See [Revoke an enclave](../how-to/revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in).
- **A revocation is sticky to the node.** The revoked
  enclave's node id (TEE type, measurement, signer and hostname) is recorded in
  `node_revocations`, and an enrolment under it is refused with
  `OCCAM_ERR_010` until an administrator calls
  `POST /api/v1/enclaves/{id}/reinstate` (audited, `enclave.node_reinstated`).
  The enclave itself stays `revoked`; the node enrols again as a new one.

### Revocation reasons

The `reason` of `POST /enclaves/{id}/revoke` and
`POST /pki/certificates/{serial}/revoke`, published on the revocation lookups
and stream (`RevocationReason` in `occam_shared::types`). Every one is the
caller's word - the tenant's, for its own enclaves, or an administrator's;
nothing assigns them automatically but a renewal
(`superseded`) and, for a tenant that opted in, enrollment-svc's sweep
(`stale_heartbeat`).

| `reason` | What it tells a Relying Party | Who may give it |
|---|---|---|
| `admin_revoked` | Do not expect a replacement | The caller - the SDK's default |
| `tcb_out_of_date` | Expect a re-attested replacement once the platform is patched | The caller |
| `tcb_revoked` | The platform's TCB level was revoked | The caller |
| `stale_heartbeat` | The node had gone silent | The caller; or, for a tenant that turned on automatic revocation (`PUT /tenants/{id}/stale-revocation`), enrollment-svc's sweep once the enclave has been `stale` and unheard for longer than the tenant's setting |
| `policy_violation` | The workload broke a policy | The caller |
| `superseded` | A renewal replaced this certificate | **Only a renewal.** A request giving it is refused `400` |

### History entry status

`GET /enclaves/{id}/history` adds a UI-facing `status` beside `passed`:
`success` when `passed` is `true`, `failure` otherwise. It is not the enclave
status.

The field reflects appraisal. The attestation history
(`GET /enclaves/{id}/history`) is still better, because it tells you *when*
and, in `fail_reason`, *why* (see [below](#attestation-result)).

## TCB status

Returned as `tcb_status` on attestation records and results, and in
`cpu_claims.tcb_status` inside a result. This is the firmware and microcode
verdict.

The rule is one function - `TcbPolicy::accepts`, `shared/src/types.rs` - and
this table is read from it.

| Status | Meaning | Passes under |
|---|---|---|
| `UpToDate` | At the manufacturer's current TCB level, as the TCB information the verifier reads states it (on Intel TDX, Intel's standard feed, which can lag published advisories: see the note below) | All policies |
| `SwHardeningNeeded` | Current, but a known issue needs a software mitigation | `standard`, `permissive` |
| `ConfigurationNeeded` | A platform configuration change is required | `permissive` only |
| `ConfigurationAndSwHardeningNeeded` | Both of the above | `permissive` only |
| `OutOfDate` | Behind the current level - a published vulnerability may apply | `permissive` only |
| `Revoked` | The manufacturer revoked this platform or TCB level | **Never** |
| `Unknown` | A status exists and oCCAM did not obtain it - collateral missing, unfetched, past its `nextUpdate`, or a platform below every published level | `permissive` only |
| `NotPublished` | The manufacturer publishes no TCB status for this platform, so there is none to obtain | `standard`, `permissive` |

> **The spelling above is what a client must match on.** `TcbStatus` carries
> no serde rename, so a JSON body and an Attestation Result both carry
> `SwHardeningNeeded` and `ConfigurationAndSwHardeningNeeded` - lowercase
> `w`. A conformance test in `api-gw` fails if the two drift. The `SW` form
> exists in two other places and neither is a response body: it is what
> `Display` renders into a log line, and it is the spelling Intel's own
> collateral uses, which is why the verifier's `intel_tcb` module maps it on
> the way in.
>
> **One field keeps Intel's spelling on purpose.** `cpu_claims.intel_tcb`
> (TDX; observed on a TDX result) carries
> the level matched - `level.status` - and the TDX module's
> `tdx_module.status` *verbatim from Intel*, so there you read
> `SWHardeningNeeded`, capital `W`, and any value Intel publishes, not only
> the eight above. `intel_tcb.qe_status` is a `TcbStatus` and takes the
> spelling of the table. Gate on `tcb_status`; read `intel_tcb` for what it
> rests on.

`strict` accepts exactly one status. `standard` - the schema default -
accepts three. `permissive` accepts everything except `Revoked`.

**`Unknown` and `NotPublished` both mean "no verdict here", and they fail
differently:**

- **`Unknown` is a fault.** A status exists at the manufacturer and this
  service did not get it. Something is wrong with the deployment, the answer
  is not trustworthy, and it fails closed under anything but `permissive`.
- **`NotPublished` is a fact about the manufacturer.** No amount of correct
  configuration will produce a status, because none is published. Refusing it
  under `standard` would be a permanent refusal of an entire vendor.

`strict` refuses `NotPublished` deliberately: `strict` means "the TCB must be
*proven* current", and on a platform whose manufacturer publishes nothing that
proof cannot exist. An operator who selects `strict` on AMD is asking for
something unobtainable and is told so by a refusal.

> **In practice:**
>
> - **SEV-SNP: `NotPublished` on every attestation.** AMD publishes no signed
>   equivalent of Intel's `tcbInfo`. The real control on SEV-SNP is
>   `OCCAM_SNP_MIN_TCB`, an operator-set floor compared component by component
>   against the report's committed TCB, plus the report-internal `reported ≤
>   current` check - both watched refusing on real hardware. **A policy left at
>   the schema default, `standard`, passes.**
> - **TDX: Intel's signed verdict**: the signed `tcbInfo` and QE
>   identity are fetched (no
>   subscription key is needed, measured), their issuer chain validated to the
>   pinned Intel root, their signatures verified over the served bytes,
>   `nextUpdate`, fmspc and pceId checked, and the worst of the platform, QE
>   and TDX module statuses taken. The TDX verifier admits only `UpToDate`
>   and `SwHardeningNeeded`, with no operator floor over them. **On TDX this
>   is measured**: a live TD attested `UpToDate` every minute, so `strict`
>   can pass a TDX attestation. Intel SGX is not supported. `UpToDate` is
>   Intel's word from its standard TCB information, which lags the early
>   one Intel publishes new levels in first: a platform it calls `UpToDate`
>   can be below an advisory Intel has already published. The firmware
>   posture (`cpu_claims.tcb_posture`) is where that shows: a TDX posture
>   is judged against the baseline's Intel entries, read from the early
>   feed.
> - **GPU-only types are refused.** verifier-svc refuses a GPU-only TEE
>   type ("… alone is not attested: a GPU report binds no nonce of this
>   service"), and the discovery document lists such types under
>   `tee_types_refused`. A co-attestation (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`) carries
>   the CPU verifier's `tcb_status`. `/v1/attest` verifies as the TEE the
>   enclave enrolled as.

**Neither `Unknown` nor `NotPublished` is the same thing as a TCB floor.** The
floor (`OCCAM_SNP_MIN_TCB`) compares the report's four version numbers to
values an operator sets; the status is a verdict about whether those numbers
are current, which needs the manufacturer. A deployment can satisfy its floor
perfectly and still report `NotPublished` - and on AMD it always will. See
[the TCB lock](tee-support-matrix.md#the-tcb-lock).

## Attestation result

Several places carry an outcome, and they are not the same object.

| Where | Field | Values | Meaning |
|---|---|---|---|
| The attestation record (`GET /attestations/{id}`) | `passed` | `true` / `false` | Whether the attestation passed |
| The attestation record (`GET /attestations`, `GET /enclaves/{id}/history`) | `fail_reason` | free text, or `null` | Why not - the policy's reason, or the verifier's error with its machine code; `null` on a pass. Also in the `api-gw` log line `attest: … refused the attestation`. Prose: read it, do not branch on it |
| The attestation record, the history entry, and the agent's `POST /v1/attest` answer | `fail_code` | a [refusal code](#refusal-codes), or `null` | Why not, as a stable code to branch on; `null` on a pass |
| The enclave record | `evaluated_policy_id`, `evaluated_policy_name` | a policy, or `null` | The policy that decided the last attestation - attached, or selected by measurement for a tenant that signs its policies |
| The Attestation Result (the JWT) | `policy_result` | `pass` | A result exists **only when the attestation passed**, so it never says `fail`. There is no `no-policy` value: an enclave bound to no policy, whose tenant signs none, is refused |
| The Attestation Result | `policy` | object, or absent | The tenant-signed policy that decided - see [the claim](attestation-result-claims.md#the-policy-claim) |

### Refusal codes

*An older service sends `fail_reason` and no `fail_code`.*

Every refused attestation carries `fail_code`, a stable machine code, beside
`fail_reason`, the sentence the policy engine or the verifier produced. The
code is computed when the record is read, from that sentence
(`occam_shared::fail_code`, one table of each writer's fixed prefixes), so a
record written before the code existed gets one too. **Branch on `fail_code`;
read `fail_reason`**: the sentence is prose and may be reworded, the code is a
contract - never renamed, never reused. Treat a code this page does not list
(a newer service's) as `unclassified`.

- The records of one code: `GET /api/v1/attestations?fail_code=measurement_not_whitelisted`
  (`client.list_attestations(fail_code="measurement_not_whitelisted")`). Only a
  refusal has a code, so the filter lists refusals alone, and `total` counts
  them. A value that is not a code is refused `400 OCCAM_ERR_014`, its message
  listing the codes - never ignored.
- The agent's answer to `POST /v1/attest` carries the code alone, never the
  sentence, which stays in the record. A refusal under a retired policy is
  answered `403 OCCAM_ERR_017` instead; its record is coded `policy_retired`.
- The dashboard shows the code on each refused row and filters the
  attestation list by it.

| `fail_code` | `fail_reason` starts with | Cause | Fix |
|---|---|---|---|
| `measurement_not_whitelisted` | `MRENCLAVE not in whitelist`; for a TDX result under a policy listing no measurement, `TD measurement required: ...` (*not deployed yet*) | The binary is not one the policy approved - most often an upgrade whose measurement was not registered; or a TDX policy that names only a signer, which never admits a TD (its `MROWNER` is the launcher's choice) | Add it to the policy - and re-sign the set if the tenant signs its policies. See [Define an attestation policy](../how-to/define-an-attestation-policy.md#surviving-an-upgrade) |
| `signer_not_whitelisted` | `MRSIGNER not in whitelist` | Signed by an identity the policy does not accept | Verify the build pipeline signed with the expected identity |
| `svn_below_minimum` | `ISV SVN below minimum required` | A rollback, or an older build | Deploy a current build. Do not lower the floor |
| `policy_min_svn_invalid` | `Policy has a negative minimum ISV SVN` | The policy's stored minimum is one no valid policy can hold | Store a valid `min_isvsvn` |
| `tcb_status_not_accepted` | `TCB status not acceptable per policy` | The TCB status is outside the policy's `tcb_policy` - on SEV-SNP, a `strict` policy meeting `NotPublished` | See [TCB status](#tcb-status) and [handling a TCB advisory](../how-to/define-an-attestation-policy.md#handling-a-tcb-advisory) |
| `tcb_posture_behind` | `TCB posture requirement not met` | *Deployed, not yet observed refusing.* The policy's `tcb_posture_required` is `current` and the result's firmware posture is `behind`, `unknown` or absent, or it is `advisories` and a named bulletin is not listed `met` (on Intel TDX, as deployed, none ever is: the posture is Intel's verdict, each advisory `behind`; written and tested, not deployed: a TDX posture judged against the baseline's Intel entries, where a named Intel advisory is `met` once the platform reaches its fix); the rest of the sentence names the bulletin. A policy with `report` never gives this code: the same judgement is recorded on the attestation as `posture_compliance` and the attestation passes | Install the firmware the bulletin names, or review the requirement. See [Requiring the firmware posture](../how-to/define-an-attestation-policy.md#requiring-the-firmware-posture) |
| `tee_type_not_allowed` | `TEE type not allowed by policy` | The evidence is from a TEE the policy does not list | Either the workload moved, or the policy is too narrow |
| `tee_type_refused` | `AMD_MI300X is refused: this service has no verifier of its evidence`, or, on older records only, `a TEE type with an NVIDIA GPU is refused until this service verifies GPU evidence` | The enclave was enrolled as `AMD_MI300X`, which this service does not enrol or attest, whatever the policy says. The composite sentence is no longer written: the composite types are admitted with their GPUs verified | Enrol the VM again as `SEV_SNP`, which the sentence names |
| `policy_identifies_nothing` | `policy identifies no permitted measurement or signer` | The policy lists no measurement and no signer, so it refuses everything | List a measurement in it |
| `gpu_requirement_not_met` | `GPU …` (model, firmware, driver, isolation mode, "GPU required by policy but no GPU report provided"); a sentence about one GPU ends `: GPU <index>`. Older records may also carry `SPDM transcript …` or `Co-attestation …` | A GPU constraint | A policy that requires a GPU refuses a result without GPUs (`no GPU report provided`) or a GPU that breaks a constraint (`: GPU <index>`). Observed both accepting eight B300 under a required GPU part and refusing them when the policy's VBIOS list left out the GPUs' version |
| `gpu_count_below_minimum` | `fewer GPUs than the policy's minimum: <n> of <min>` | *Not yet observed.* Fewer GPUs attested than the policy's `gpu_min_count` (a result without a GPU is refused by `gpu_required` alone, with `gpu_requirement_not_met`) | Attest with every GPU of the node, or lower the minimum |
| `gpu_devtools_mode_refused` | `GPU in devtools mode, which the policy refuses: GPU <index>` | *Produced by no attestation: no source this service verifies carries a GPU's mode, so a devtools GPU is not refused by this code; only the policy dry-run's simulated GPUs reach it. A devtools GPU is refused before any policy with `gpu_evidence_unverified` instead, its measurements differing from NVIDIA's RIMs (observed under both GPU verification routes).* A GPU in NVIDIA's `devtools` mode under `gpu_dev_mode_refused` | Set the GPU's CC mode to `on` (NVIDIA's `gpu_admin.py`) |
| `gpu_tcb_status_not_accepted` | `GPU TCB status not acceptable per policy: GPU <index>` | *An accepted set of GPUs is always `UpToDate`, so no attestation gives it yet.* The GPU's own TCB status is outside the policy's `tcb_policy`; never the CPU's `tcb_status_not_accepted` | Update the GPU's driver or VBIOS, or review `tcb_policy` |
| `gpu_driver_version_unreadable` | `GPU driver version unreadable: GPU <index>` | *Not yet observed.* The driver version the GPU reports is not numbers, or the verifier's route gave none, so the policy's floor cannot be compared | Report it: a driver version is one to four decimal numbers |
| `measured_root_not_established` | `the measurement's root filesystem was not established as dm-verity-measured at registration` | The policy requires a measured root, and the measurement was registered without its root hash | Register it with its root hash. See [Bind a node's disk](../how-to/bind-a-node-disk.md) |
| `measured_root_unverified` | `the measurement's root filesystem could not be established as dm-verity-measured: …` | The registered root hash could not be read or did not verify; the rest of the sentence says why | Register the measurement again; if it recurs, the row was changed behind the API |
| `policy_retired` | `the policy is retired` | The deciding policy is retired, or only retired policies list the measurement (`OCCAM_ERR_017`) | Create another policy to admit the value: a retirement is one-way |
| `no_policy_applies` | `no policy applies to this enclave: attach one, or sign a policy set` | **Unsigned tenant.** The enclave is bound to no policy (`enclaves.policy_id` is null), and nothing on enrolment binds one | Attach one (`PUT /enclaves/{id}/policy`), or sign a policy set |
| `policy_set_signature_invalid` | `the policy-set signature …` - does not verify over the policies as stored, or is neither raw r‖s nor DER | **Signed policies.** A policy row no longer matches what the tenant signed - changed through the API without re-signing, or behind it | Read `GET /policies/signature`; if the change was yours, re-sign; if it was not, you have found it |
| `no_signed_policy_lists_measurement` | `no policy the tenant signed lists this measurement` | **Signed policies.** The enclave is refused, deliberately | Add the measurement to a policy and re-sign |
| `signed_policies_ambiguous` | `several signed policies list this measurement (…)` | **Signed policies.** Two policies select the same measurement | Make exactly one list it, and re-sign |
| `policy_set_not_signed` | `the tenant has a policy key and no signed policy set at epoch …` | **Signed policies.** The key is registered and no signature has been submitted - the state the SDK's `occam.enable_signed_policies` exists to avoid | Submit the signature: `POST /policies/signature` |
| `policy_set_rollback` | `policy-set epoch … is older than epoch …, already accepted for this tenant` | **Signed policies.** An older signed set is being replayed. Every load and release says it, after a restart too, from the floor recorded in `policy_set_epoch_floor` | Investigate: someone rolled the stored epoch back. Then restore your policies and sign above the floor ([Sign your policies](../how-to/sign-your-policies.md), troubleshooting) |
| `policy_set_unusable` | `two policies are named …`, `the tenant's key is not an uncompressed SEC1 P-256 point`, `a policy field is too long to encode`, `the selected policy has no stored id` | **Signed policies.** The stored set cannot be used as signed | Fix what the sentence names, and re-sign |
| `policy_set_unreadable` | `could not read the tenant's policies: …` | **Signed policies.** A policy row could not be read or decrypted; the rest of the sentence says which and why | Retry; if it persists, the deployment is at fault |
| `signed_policy_changed` | `the signed policy changed while it was being evaluated; decision withheld` | A row changed between the evaluation and the second signature check | Retry; if it recurs, something is writing the table |
| `quote_rejected` | `Verification failed (OCCAM_ERR_001)` | The evidence itself failed the verifier - format, signature, certificate chain, binding to this service's nonce | The verifier's log names the check; see [Error codes](#error-codes) |
| `platform_tcb_rejected` | `Verification failed (OCCAM_ERR_008)` | The verifier's own TCB checks refused the platform - a status it never accepts, the operator's floor (`OCCAM_SNP_MIN_TCB`, a level per AMD generation where the region names one), or a generation the floor does not admit | Update the platform's firmware to the minimum the `fail_reason` names (on SEV-SNP: BIOS, then commit the TCB and relaunch the guest); the floor is the operator's to set |
| `verifier_error` | `Verification failed (OCCAM_ERR_012)`, or `OCCAM_ERR_002` alone | The verifier did not appraise the evidence: collateral, the PCK cache or the KMS unavailable, an internal fault - or it refused the control plane's own call. Not a verdict on the evidence | Retry; if it persists, the deployment is at fault |
| `gpu_revoked` | `a GPU certificate is revoked by NVIDIA` | **Not yet observed.** NVIDIA's OCSP says the GPU's device certificate, or the certificate of its driver or VBIOS RIM, is revoked; the sentence names the GPU's index and the certificate. Refused before any policy | The tenant decides: revoke the enclave, or wait for NVIDIA's fix (a driver or VBIOS with a new RIM) |
| `gpu_certificate_on_hold` | `a GPU certificate is on hold at NVIDIA` | **Not yet observed.** NVIDIA's OCSP says such a certificate is on hold (`certificateHold`): refused before any policy, with its own code; this service never asks NVIDIA to accept a hold | As for `gpu_revoked`: a hold is NVIDIA's to lift |
| `gpu_evidence_unverified` | `the GPU evidence does not verify against NVIDIA's references` | **Observed** for measurements that differ: eight B300 GPUs in CC mode `devtools`, under NRAS and under this service's own GPU verification, "GPU 0, its measurements differ from the RIMs' reference values"; its other causes not observed. A certificate chain has expired or does not verify (a driver RIM's certificate expires three months after its branch's last update), the GPU's attestation report cannot be read or its signature, its nonce or its FWID does not verify, a RIM does not follow NVIDIA's schema, its signature does not verify or it is not the RIM of the driver or VBIOS version the GPU reports, or the GPU's measurements differ from the RIMs' reference values; the sentence says which. Refused before any policy | Move to a driver whose RIM is current; measurements that differ mean the GPU does not run what NVIDIA published for that driver and VBIOS |
| `gpu_tcb_unknown` | `the GPU TCB status is unknown` | **Observed**: every attestation of a TD with eight B300 GPUs on a VBIOS NVIDIA publishes no RIM for, until a firmware update moved them to a VBIOS NVIDIA publishes one for, whose attestation passed. A status could not be established, and the sentence says why: no OCSP answer, online or cached; a RIM that could not be obtained (NVIDIA's RIM service gave no answer); a RIM NVIDIA does not publish for the driver or VBIOS version the GPU reports (its RIM service answers `404`); a RIM that carries no reference values; measurements not compared; or no GPU evidence at all. Refused before any policy, **`permissive` included**: unlike a CPU's `Unknown`, which `permissive` accepts, an `Unknown` GPU status is never a pass | By the sentence, since not every case is transient. *is not published by NVIDIA for the version the GPU reports* is definitive, no retry changes it: move to a driver or VBIOS NVIDIA publishes a RIM for; so is *carries no reference values*. *no GPU evidence to appraise*: the attestation carried none, look at the agent and the GPU evidence collector in the cVM. Otherwise (no answer from the RIM service, no OCSP answer, measurements not compared): retry; if it persists, NVIDIA's RIM service or OCSP responder is unreachable from the verifier (an air-gapped deployment has neither) |
| `nras_answer_unverified` | `NRAS's answer for the GPU evidence does not verify` | **Not yet observed.** NVIDIA's NRAS answered, and its answer itself does not verify, so no fact about any GPU is read from it: its form, a token's algorithm, key (NRAS's published keys), signature, issuer, validity window, nonce or claims version, the digest of a GPU token, a claim absent or left null with nothing to explain it, NRAS refusing the evidence (`HTTP 400`, `413` or `422`; a `401` to `407` or `415` is the service's own fault and any other `4xx` unexpected, both answered `503 OCCAM_ERR_012`), or NRAS's overall result `false` while every GPU's claims verify; the sentence says which, naming the token and never a string NRAS wrote. Refused before any policy | Retry once: a key NRAS rotated is fetched again. If it persists, the verifier's log names the check; a nonce mismatch means the evidence was not produced for this attestation |
| `gpu_evidence_missing` | `a TEE type with an NVIDIA GPU is attested only with the evidence of its GPUs` | **No longer written**: an attestation of an enclave `SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU` that carries no `co_attestation` is a CPU-only result (`gpu_claims` null, EAT profile v2). An earlier version refused such an attestation with this code; the code stays so that those records keep it | None: a secret that requires GPU evidence (`require_gpu_evidence`, release condition 13) is still not released on a CPU-only result, and a policy with `gpu_required` refuses it |
| `policy_not_evaluated` | `the policy could not be evaluated: the policy engine gave no usable verdict` | The verifier passed and the policy engine answered neither a verdict nor a `503` - a policy deleted while attached, an answer not understood. An older record of this kind has no reason, and reads `unclassified` | The `api-gw` log line names the engine's answer |
| `unclassified` | anything else, or nothing | A refusal recorded with no reason - an older engine fault, or an older verifier answer written without its code (`Verification failed` alone) - or a sentence this build does not know | Read `fail_reason` and the service's log |

**Any refusal takes the enclave to `stale`**, including a signed-policy
refusal. A successful attestation returns it to `verified`.

## HTTP status codes

| Code | Meaning |
|---|---|
| `200` | Success - including the `DELETE`s that answer with a body (`/attestations`, `/pki/certs/{certId}`, `/enclaves/mrenclaves/{mrenclave}`, `/kms/keys/{keyName}`, `/enclaves/{id}`, `/tenants/{id}`, `/audit`, `/enrolment-credentials/{id}`) |
| `201` | Created - `POST /tenants`, `POST /policies`, `POST /enclaves/mrenclaves`, `POST /enclaves/mrenclaves/compute`, `POST /enrolment-credentials` |
| `202` | Accepted - `POST /enclaves/{id}/re-attest`, which resets the status to `enrolled` and contacts no agent; `POST /audit/export`, which queues an export job |
| `204` | Success, no body - `PUT /secrets/{name}`, `DELETE /secrets/{name}`, `DELETE /policies/{id}`, `POST /auth/session` |
| `400` | Malformed request or failed validation - including a whole secret refused by `require_split_secret`, a measurement of a length other than 64 or 96 hex, an unusable `encryption_pubkey`, an administrator's `DELETE /enclaves/mrenclaves/{mrenclave}` without `?tenant_id=`, an `encryption_pubkey` on `/v1/attest` other than the key the enclave registered, an `attestation_ttl_secs` outside 60..86400, and a revocation reason `superseded` (the renewal's own); an enrolment without `enrolment_nonce` - an agent too old to ask for one - or with one forged, malformed, older than 300 s or dated more than 30 s ahead; and a `POST /whitelist/signature` whose epoch is not above both the epoch in force and the highest one already put in force, the message naming the epoch to sign at, and a `POST /pki/rotate` body without `from_epoch` |
| `401` | Missing or invalid credential, or an agent certificate that is revoked, unrecorded or not forwarded by the ingress. Agent headers from a peer outside `OCCAM_TRUSTED_PROXIES` and a revocation lookup that cannot reach the database are `503` `OCCAM_ERR_012` with `Retry-After`, not `401` |
| `403` | Authenticated, not permitted - including `MrenclaveNotWhitelisted` (`OCCAM_ERR_007`), the most common first-enrolment outcome and the answer to every enrolment of a tenant whose required signed whitelist no longer matches its set - or whose whitelist epoch in force is below the highest one already put in force (`whitelist_epoch_floor`) - a revoked enclave or node at enrolment (`OCCAM_ERR_010`), an enrolment credential refused, or absent where the tenant requires one (`OCCAM_ERR_018`), an unusable server nonce, an enrolment nonce already spent (`OCCAM_ERR_002`, "Enrolment nonce already spent: ask POST /v1/enroll/nonce for a new one"), and every secret-release refusal - among them a result naming an encryption key other than the enclave's registered one |
| `404` | Not found, or not yours |
| `405` | A verb the route does not serve |
| `409` | A conflict - already enrolled, a duplicate policy name, a KMS key still in use, a live enclave asked to be deleted, a signing tenant's policy written without `acknowledge_unsigned=true`, every `POST /kms/keys/{name}/rotate`, a tenant whose gate-2 key chain does not hold on the `/whitelist/*` routes (a chain whose query failed is their `503`), and a `POST /policies/signature` or `POST /whitelist/signature` another submission overtook, which stored nothing |
| `413` | Body too large. 256 KiB generally, 2 MiB on `/v1/attest`, 8 MiB on `POST /enclaves/mrenclaves/compute` and `PUT /firmware/{sha256}` (the firmware image), 64 KiB on the enrolment proxy. Plain text, never the JSON envelope |
| `415` | A JSON route called without `Content-Type: application/json`. Plain text, from the framework |
| `422` | A JSON body that does not fit the route - a missing field, a wrong type, a value outside an enum such as an unknown revocation `reason`. Plain text, from the framework: api-gw installs no JSON rejection of its own (see [API reference - Errors](api-reference.md#errors)) |
| `429` | Rate limited, **per replica**, `Retry-After: 60`, one table per class of route: the public pages and the demo feed 200 per address, the public reads (`/.well-known/*`, `/eat/profile/*`, the key set, the revocation lookups, the firmware, the launch bundle, `/agent/*`) 600 per address, the enrolment proxy 200 per address, the agents' routes 3000 per address then 120 per enclave, `/api/v1` 1200 per address then 600 per token subject |
| `500` | Server error - including a tenant name already taken |
| `501` | Not implemented - `POST /audit/export` without a `destination`. A tenant CA rotation (`POST /pki/rotate`) answers `200`, `404` for a tenant with no CA yet, `409` when the live CA is not at the request's `from_epoch` - required; the message names the epoch in force - when another rotation committed first, or when a tenant's own caller has left two retired CA keys in OKMS |
| `502` | The enrolment proxy could not reach `enrollment-svc` (plain text) |
| `503` | A dependency is unavailable - OKMS, the database on some routes, `verifier-svc`, the revocation list, the AMD collateral for the signer evidence, audit-svc (`OCCAM_ERR_016`: the action was not performed), or Keycloak with no signing keys cached (`OCCAM_ERR_012`, with `Retry-After`). **Never means "allowed"** |

## Error codes

Returned as `error_code`, from `OccamErrorCode` in `occam_shared::types`. The
HTTP status is decided by the handler, not by the code, so the same code can
appear under several statuses.

| Code | Name | Meaning, and where it is really emitted |
|---|---|---|
| `OCCAM_ERR_001` | `MalformedQuote` | Evidence malformed or failed structural checks (`400` on enrolment: since the cutover of 2026-12-01 most often an agent without an enrolment credential, whose enrolment falls on auto-provisioning, off, with the same message `Quote verification failed` and no audit entry; otherwise the report did not verify: bad chain or signature, binding mismatch, a report version outside 2 to 5, an `encryption_pubkey` that is empty or not a P-256 point; or the request names a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`), answered with a sentence that says so. A refusal of the platform's TCB is `OCCAM_ERR_008` and a verifier that cannot decide is `503`, not this code. A CSR that is not PKCS#10, or whose self-signature fails, is this code, with a message that starts `CSR refused:` and names the cause, answered before the enrolment nonce is spent, nothing audited and no node counted on the credential, at enrolment and renewal alike (the quote binds the CSR, so only a broken agent sends one)). Also a `value_b64` that is not base64url on `PUT /secrets/{name}`, and an export `format` other than `csv` or `json` on `POST /audit/export` |
| `OCCAM_ERR_002` | `CertExpiredOrRevoked` | **Also every 401** - `unauthorized()` returns this code with the message `Authentication required`, so it does not mean what its name says. Also the `403` of `/v1/nonce` and `/v1/attest` for a non-agent identity, an enclave mismatch or an unusable nonce, and of every refused secret release; and the `403` of `/v1/enroll` for an enrolment nonce already spent ("Enrolment nonce already spent: ask POST /v1/enroll/nonce for a new one") - a replay, or the retry of an enrolment whose answer was lost |
| `OCCAM_ERR_003` | `TenantMismatch` | The resource belongs to another tenant. **⚠** Also returned by several admin gates - `DELETE /kms/keys/{keyName}`, the purges - where `InsufficientRole` would be the right name |
| `OCCAM_ERR_004` | `InsufficientRole` | Emitted by the admin gates on `POST /settings/air-gap/{enable,disable}`, the tenant routes, `POST /audit/verify`, `GET /tenants/{id}/hardening`, `POST /enclaves/{id}/reinstate` and `PUT /firmware/{sha256}` |
| `OCCAM_ERR_005` | `EnclaveNotFound` | An enclave - including `404` on `/v1/attest` for an enclave that is unknown or revoked. **⚠** Also the `404` of things that are not enclaves: `GET /attestations/{id}` and its `/jwt`, `GET /pki/ca` before the tenant's first enrolment, `DELETE /pki/certs/{certId}`, `POST /pki/certificates/{serial}/revoke` and `DELETE /secrets/{name}` |
| `OCCAM_ERR_006` | `AlreadyEnrolled` | `409` from `enrollment-svc` |
| `OCCAM_ERR_007` | `MrenclaveNotWhitelisted` | `403` from `enrollment-svc`: the measurement is not approved for the tenant, or gate 2 is required and the signature no longer matches the set |
| `OCCAM_ERR_008` | `TcbNonCompliant` | A TCB status the verifier refuses (`verifier-svc`, internal); reaches a tenant as prose in `fail_reason` and as `fail_code` `platform_tcb_rejected`. Also `400` from `enrollment-svc` at `/v1/enroll` and `/v1/enroll/renew`, with a sentence that names the status and its cause (Intel's verdict on the platform level, the TDX module and the Quoting Enclave with the advisories, Intel's collateral not obtained, the SEV-SNP level against the floor, a revoked key) and that no policy admits it: [every sentence](api-reference.md#when-the-platforms-tcb-is-refused). An attestation's `fail_reason` carries the same sentence behind `Verification failed (OCCAM_ERR_008): ` |
| `OCCAM_ERR_009` | `PolicyViolation` | An attestation failed a policy. **⚠** Also the `404` of a missing policy and the `409` of a duplicate policy name in `rest/policies.rs` |
| `OCCAM_ERR_010` | `EnclaveRevoked` | `403` from `enrollment-svc`: a revoked enclave's re-enrolment or renewal, and an enrolment under a revoked node id until `POST /enclaves/{id}/reinstate`. An agent request on the mTLS path from a revoked enclave gets an opaque `401` (`OCCAM_ERR_002`), by design. Final for the agent at an enrolment or a renewal: it exits `79`, which its unit does not restart, read by the code - `OCCAM_ERR_002`, whose message is the same "Enclave revoked", is not final |
| `OCCAM_ERR_011` | `RateLimited` | `429` |
| `OCCAM_ERR_012` | `KmsUnavailable` | Documented as a transient KMS error. **⚠** Also used as a catch-all for SQL failures and a failed tenant insert - **do not build a retry on it**. At enrolment, a `503` when verifier-svc is unreachable or cannot decide; the agent retries it. `GET /audit/export.csv` exports audit entries of the older details format unopened, a fixed marker in `details`, counted in `X-Occam-Export-Details-Withheld`, rather than answering this code |
| `OCCAM_ERR_013` | `DuplicateKmsKey` | `409` from `enrollment-svc` |
| `OCCAM_ERR_014` | `ValidationFailed` | The request body is invalid. Also `/v1/enroll`'s refusal of an absent enrolment nonce ("enrolment needs a server nonce (POST /v1/enroll/nonce): this agent predates it") or of an unusable one, the message naming why. Also an audit filter that names no action or actor type, on `GET /audit` and `GET /audit/export.csv` |
| `OCCAM_ERR_015` | `ResourceNotFound` | The resource is absent, or belongs to another tenant - deliberately the same answer, so it cannot enumerate another tenant's ids. Also the `404` of `/.well-known/signer-evidence` |
| `OCCAM_ERR_016` | `AuditUnavailable` | `503`: the action was **not performed**, because its audit entry could not be stored. An audit entry is mandatory and written before the action; while audit-svc is down, nothing audited happens - administration, enrolment, attestation results. Retrying is safe |
| `OCCAM_ERR_017` | `PolicyRetired` | The policy is retired (`POST /policies/{id}/retire`): `403` from `enrollment-svc` for an enrolment or renewal it would govern, `409` from api-gw for a `PUT` of it, a secret stored under it or attaching it to an enclave. Not retryable: a retirement is one-way - create another policy. The agent exits 77 on it at enrolment or renewal and is not restarted. Also `403` from api-gw's `POST /v1/attest` for an attestation it would decide - recorded `fail`, the refusal in `message` - on which the agent exits 77 at once rather than at its next renewal |
| `OCCAM_ERR_018` | `EnrolmentCredentialRefused` | `403` from `enrollment-svc`: the enrolment's credential was refused - unknown, revoked, expired, its tenant signature or proof of possession not verifying, outside its measurements, already used by its `max_nodes` nodes - or none was presented to a tenant that requires one. One message whatever the cause; the cause is in the log and the `enrollment.rejected` audit entry: to read it, read the cause in your tenant's own audit: `client.list_audit(action="enrollment.rejected")` (or `GET /api/v1/audit?action=enrollment.rejected`); each entry's `details` is base64url text without padding, which decodes to `enrolment_credential: <cause> credential=<id>`, the cause one of `credential_required`, `credential_unknown`, `revoked`, `expired`, `signature`, `possession`, `scope`, `max_nodes`, `tenant_mismatch`. `occam-credential list` gives each credential's `status` (`active`, `exhausted`, `expired`, `revoked`) and `nodes_admitted`. A credential id the service does not know is filed under the system tenant, so you see no entry for it: ask the operator. Final for the agent: it exits 79, and its unit does not restart it |

Every route under `/api/v1` and every `/.well-known` endpoint returns
`{error_code, message, request_id}` when the handler refuses - except the
JWKS and signer-evidence error bodies and the `502` and `503` of
`POST /settings/air-gap/{enable,disable}`, which carry no `request_id`. What the
framework refuses before the handler runs - a body that is not JSON or does
not fit the route (`400`, `415`, `422`), a query or path parameter that does
not parse (`400`), a body over the limit (`413`) - is plain text with no
`error_code`. `/v1/enroll` is a proxy: `enrollment-svc` refusals are the JSON
envelope, the proxy's own `413` and `502` are plain text, so a client of that
route branches on the HTTP status first.

## Security notes

- **A `503` never means "allowed".** Every dependency failure fails closed;
  retry after `Retry-After`, and treat a revocation lookup's `503` as
  "unknown", not "not revoked".
- **Refusals say little on purpose.** No message names a measurement, a
  policy rule or a key, and every refused secret release is the same `403
  OCCAM_ERR_002`: a verifier that explains a refusal is an oracle for
  building evidence that passes. A [refusal code](#refusal-codes) names the
  class of check that refused - to the tenant through the API, and to its
  own enclave's agent - never a value: every failure of the evidence itself
  is one code, `quote_rejected`, as it is one error code, `OCCAM_ERR_001`.
- **`404` covers "not yours".** Another tenant's resource answers exactly
  like an absent one, so ids cannot be enumerated across tenants.
- **Gate on `tcb_status` and `policy_result`, never on the enclave status
  alone.** `verified` is the conjunction of every check at the last
  attestation; a Relying Party verifies the result it is given.

## Go further

- [API reference](api-reference.md) - every route and its refusals
- [Attestation result claims](attestation-result-claims.md) - where
  `tcb_status` and `policy_result` sit in the token
- [TEE support matrix](tee-support-matrix.md) - where each TCB verdict comes from
- [Revoke an enclave](../how-to/revoke-an-enclave.md)
- [Define an attestation policy](../how-to/define-an-attestation-policy.md)
- [Limitations](limitations.md)

## Not yet available

- **Some refusals are deployed and unit-tested but not yet watched on the
  live service**: a GPU-only quote refused, and the `400` for a `tee_type`
  other than the enclave's; an enrolment nonce replayed
  (`403 OCCAM_ERR_002`) or expired (`400`). See the
  [capability matrix](../../as-built/capability-matrix.md).
- **Error codes named for what they mean.** `OCCAM_ERR_002` on every `401`,
  `OCCAM_ERR_003` on admin gates, `OCCAM_ERR_005` on the `404` of things
  that are not enclaves, `OCCAM_ERR_009` on a missing or duplicate policy and
  `OCCAM_ERR_012` on SQL faults are marked ⚠ above; renaming them would break
  clients, and nothing is planned.
- **Most GPU codes observed.** By default the GPU verdict is NVIDIA NRAS's.
  On hardware, `gpu_tcb_unknown`, `gpu_requirement_not_met` (a policy's
  VBIOS list without the GPUs' version) and `gpu_evidence_unverified` (GPUs
  in devtools mode) have been recorded, a composite attestation with eight
  B300 has passed `UpToDate`, and this service's own GPU verification has
  passed the same eight B300; none of the other GPU codes above has been
  recorded; see
  [TEE support matrix](tee-support-matrix.md#nvidia-gpu-confidential-computing).
