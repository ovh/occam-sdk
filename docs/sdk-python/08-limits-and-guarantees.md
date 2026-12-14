---
title: "Limits and guarantees"
excerpt: "What is measured on hardware, what is only built, what does not exist, and what the operator can and cannot do to you"
updated: 2026-11-30
status: built
---

# Limits and guarantees

> **Status: built.** This page states what the service's record and its
> code say, checked against the code. "Measured" means observed on real
> hardware: AMD SEV-SNP on an AMD EPYC 9135 (Turin), hosting the control
> plane and the guests, and Intel TDX on an Intel Xeon Gold 6542Y. After a
> deploy the operator runs the control plane's checks from end to end: the
> decision-plane guests on one measurement with the region's SEV-SNP TCB
> floor, the disk-bound node's check (`disk-bound-check.sh`, no failure) and
> this SDK's path against the live service. `occam-sdk` 1.1.0, installed from
> its wheel, has run that path against the live service with no failure.
> What is built but not yet observed, or not built, is in
> [Not yet available](#not-yet-available).

**This page is for** anyone about to promise something to their own
customers on the strength of oCCAM: what has been measured, the limits of
what exists, and what the operator can and cannot do to you.


What it covers: one region (`eu-west-gra`), one host, the control plane on
AMD SEV-SNP with two decision-plane guests on one measurement, attesting AMD
SEV-SNP and Intel TDX workloads. Not covered: high availability (one
database instance, one replica per service, one host), a deployment cut off
from the network (air-gap mode was observed for one ten-minute window; no
deployment runs cut off).

Three residual risks are left by the keys' commitments of
occam-sdk 1.1.0 ([page 10](10-build-a-confidential-vm-image.md#4b-application-secrets)):
a Kubernetes node's first claim takes any join or network secret you signed
for its image; an older copy of a node's `/data`, put back by the host,
restores the older epoch it remembers; and an image built by an older SDK, without the keys' commitments,
before those commitments existed, is not protected against a substituted
key. A substituted key refused by a running cVM is held by tests, not
provoked.

## Measured on hardware

| What | Notes |
|---|---|
| The SEV-SNP attestation chain: agent report (versions 2 to 5 accepted) → mTLS → verifier (ARK pinned, VCEK from AMD KDS, P-384) → server nonce spent once → policy → `verified` → result (JWT ES256) | also after a fresh install |
| Measured direct boot; the service computes the measurement from the artefacts, and it equals what the silicon reports (48 bytes) | an agent changed by one byte is refused at enrolment |
| Whitelist gate 1 (per-row MAC) and gate 2 (your signature over the set) | a measurement added behind the tenant is refused |
| **Signed policy sets**: a pass carrying the `policy` claim; a `tcb_policy` rewritten in SQL refused and recorded; restored, then passed again | the quote's measurement selects the policy |
| Secret release wrapped (ECIES P-256) to the key the enrolment quote committed to; 2-of-2 split secrets; `require_split_secret` refusing a whole secret and accepting a declared share | through the SDK, for a signed tenant |
| The cVM image key mode `customer`: an image registered with no secret stored by oCCAM, both disk keys handed over by the customer's releaser alone, none released by oCCAM, the disks locked with the releaser stopped; SEV-SNP and Intel TDX cVMs and Kubernetes nodes run in that mode | occam-sdk 1.1.0; the releaser signs no oCCAM receipt, and its revocation check is oCCAM's word |
| The attestation quote committing to the enclave's encryption key, and the result's `enclave_encryption_key` claim | the Rust unwrap opens what `occam.secret_wrap` wraps |
| Revocation per enclave and per certificate, public lookups; deletion keeps revocations | |
| The superseded certificate revoked at every renewal (`revoked_by = enrollment-svc:superseded-at-renewal`, its serial answering `revoked` publicly with reason `superseded`; rows revoked by an older service read `admin_revoked`); `DELETE /api/v1/pki/certs/{certId}` revoking the enclave, audited, its result published `revoked`; an audited measurement removal; the `revocation` event received through the ingress on your tenant's stream, and at a live agent, which cleared its identity, shut down and re-enrolled under a new enclave id | the stream read with your tenant's OAuth client |
| `tcb_status = NotPublished` on SEV-SNP: `standard` accepts, `strict` refuses; `Unknown` fails closed; the operator floor `OCCAM_SNP_MIN_TCB` refuses, one level or a level per AMD generation, and refuses a generation it does not name | |
| **Attested decision plane** (`result_signer = tee`) with **two guests** on RELEASE firmware: each result key born in its own measured SEV-SNP guest, each guest's evidence served by `?kid=`, both keys in the JWKS, the routing kept across a redeploy; both guests boot **one** image, so one measurement for the whole decision plane, each guest's address confined to the measured network | a Relying Party checks it with `occam.signer_evidence` and trusts one value |
| **The fixes of an internal security audit**, observed on the deployment: one decision-plane measurement; your tenant key read as the last link of a signed chain; the identity server's database role separated; forged agent identity headers sent to a guest from the host refused `503`; a tenant CA key's rotation refused `409`; GPU types published as refused in the discovery document | each observed |
| **Intel TDX**: a TD enrolls and attests every minute through the live control plane, Intel's verdict `UpToDate` (collateral from Intel PCS, no subscription key needed), on the **TD measurement** over MRTD and RTMR0-2 (an MRTD alone on the whitelist refused `403`), computed by the service from the image (`source = build`) and equal to the hardware's | `cpu_claims.tdx` carries the registers; `occam.tdx_measurement.claims_agree` recomputes them |
| **cVM (Confidential VM) images** (`occam-image`, from a `pip` install): on SEV-SNP, `whole` and `split` images built from an Ubuntu cloud QCOW2, two builds identical, measurement equal across the builder, `sev-snp-measure` and the service, registered, booted to `switch_root` with the encrypted, dm-verity-checked root and encrypted `/data` opened only after attestation, the agent attesting; refused when the releaser is down (disks stay locked) and when one bit of the root image is flipped (dm-verity refuses). On TDX, a `whole` image: the service computed its TD measurement with its root hash, the keys were released and the TD reached `switch_root`; a `split` image booted with its enrolment credential, both shares released (your releaser's after it checked the decision plane's evidence), `switch_root`, its agent attesting `UpToDate`, and its next boot refused its keys with the releaser stopped | [page 10](10-build-a-confidential-vm-image.md) |
| The share releaser in `--signer-evidence` mode: evidence checked by `kid`, its own nonce required, your share served **wrapped** to the enclave's quote-bound key | the result signed by one guest, the release served by the other |
| **This SDK's path, steps 1 to 9 of the kit**, against the live control plane: `discover`, `check_revocation`, `check_certificate_revocation`, `hardening_report`, `list_audit`, `export_audit_csv` (the whole export of a tenant, its entries in the service's first details format withheld and counted, no `503`) and `result_lifetime_from_discovery` among the passes | |
| **Disk bound to attestation** ([page 9](09-bind-a-node-disk.md)): the operator's disk-bound check 10 passed, 0 failed, the disk key's rotation included; the node image reproducible (8 of 8 checks, on an earlier build of the image) | a reference node built from the deployment's scripts; `occam-image` is the product route |
| **Measurements at their full length**: the whole 48-byte SEV-SNP and TDX measurement stored, compared exactly and carried in `cpu_claims.measurement` (EAT profile v2); whitelist and policy-set signatures v2 | a tenant registered before then follows [the cutover](03-enrol-your-enclave.md#after-the-full-length-cutover) |
| The service's write-time and enrolment rules: the sticky revocation and its reinstatement, the audit entry written before every audited action (`audited: true`), the enrolment nonce spent once (enrolment binding v2) | observed live; the refusal branches listed under *Not yet available* are tested, not watched |
| **One audit entry per attestation**: api-gw's `attestation.completed` or `attestation.failed`, stored before the attestation is recorded or answered; entries written by an older service may hold each attestation twice (verifier-svc wrote an `attestation.completed` of its own) | observed on passes; a refusal's single `attestation.failed` is held by tests. Count attestations with `list_attestations` (on an older service's entries `list_audit` may count one twice); an attestation the service could not decide (`503`) leaves no audit entry |

## Known limits of what does exist

| Limit | Consequence |
|---|---|
| **The root filesystem is not in the launch measurement** unless the image checks it with dm-verity and is registered with its root hash | an image built by `occam-image`, or the disk-bound node, measures its root this way; any other image's root, `/etc/occam/agent.env` and your workload's files included, is not measured. No writable volume is ever measured, and a rollback of `/data` is not detected |
| A 64-hex SEV-SNP or TDX value registered or pinned on an older service is a 32-byte prefix | it matches nothing on the deployed service, which compares all 48 bytes: register it again and re-pin |
| A result lives for the deciding policy's `attestation_ttl_secs`, 60 to 86400 s (a value outside is refused at write; an older row is clamped into the range; 3600 s when the row cannot be read) | a revoked result stays valid until `exp` for a Relying Party that skips the lookup. Read `exp` |
| Periodic results carry no Relying Party nonce | only a result obtained for a nonce (your share releaser's, or your workload's through the agent's opt-in socket) carries one; bound the age of the others yourself |
| `result_signer = okms` on the api-gw pods, which the chart writes; `tee` is the binary's default, and a process asked for `tee` without an SEV-SNP report stops at start-up | while the pods serve, the operator can sign a result. Read `result_signer` in the discovery document |
| In `tee` mode each guest is its own key, all guests on one measurement, another guest's key admitted only on its verified SEV-SNP report; a guest silent for ten minutes drops out of the JWKS; a dead guest stays in the routing until the operator re-routes (a guard that removes it, and routes to the pods when no guest is left, is written and not deployed); `DP_MAX_GUESTS` caps it at two guests | check each result's signer by `kid`; a request routed to a dead guest fails; once the guard is deployed, with no guest left the pods serve and `result_signer` reads `okms` |
| The decision plane runs on SEV-SNP only, by design | no TDX decision-plane guest exists or is planned; it attests TDX nodes like SEV-SNP ones |
| The decision-plane image has been rebuilt on one machine only | each deploy publishes its launch bundle, from which `occam-dp-bundle fetch` recomputes the measurement on your machine (observed): that proves which bytes were measured, not that they come from the sources. A nightly gate on the operator's host rebuilt the archive equal to the one in service; no second machine has. The archive's three binaries rebuild byte for byte from the public sources of each deployed version, `https://github.com/ovh/occam-transparency` (tag `dp-` and the measurement's first 12 hex; its README gives the commands); no rebuild by a third party is recorded yet |
| The policy set's epoch floor is recorded in `policy_set_epoch_floor`, append-only for the application's database role by its grants, and read after a restart; every service pins its search path at connection, so that role cannot hide the table behind one of its own (observed). A replay refused after a restart was observed | the database superuser can still lower the floor, and a restore of an older backup brings an older one back. Pin `min_set_epoch` |
| The discovery document's `caveats` are the operator's statement | read `result_signer` and the evidence instead |
| An agent upgraded by `dpkg` on a measured boot would not be the measured binary until the next reboot; the installer and the package refuse there (observed) | install or upgrade on a normal boot, then boot measured |
| Nothing revokes automatically on the deployed service unless the tenant opted in; a silent agent becomes `stale` | revocation is a decision someone takes; `set_stale_revocation` (observed revoking) lets the tenant take it once for its enclaves left stale too long, each node then refused until an administrator reinstates it |
| A revocation is sticky to the node id (TEE type, measurement, signer and hostname): the node is refused at enrolment (`OCCAM_ERR_010`) until an administrator reinstates it. The hostname is the agent's own claim, except on the disk-bound node, and the signer is the ID block (SEV-SNP) or MROWNER (TDX) the node is launched with | to lock an image out whatever the node claims, sign a policy set that no longer covers its measurement ([page 9](09-bind-a-node-disk.md), step 7) |
| Revoking an enrolment credential closes entry only: a node it admitted keeps attesting and renewing. An `occam-image` VM draws a new node name at every boot, so revoking its enclave stops the current boot only. A VM keeps its disks open after its agent exits. `occam-share-releaser` asks the control plane's revocation lookup for each result before it spends the token's nonce and refuses a revoked result and no answer alike, so it reaches a revoked boot's results, not the next boot's ([what a revocation reaches](../attestation-service/how-to/revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not)) | revoke a credential with `--revoke-enclaves` to stop the nodes it admitted; to ban an image, withdraw its measurement or retire its policy, revoke every credential that lists it, and stop its running VMs |
| TDX: Intel's verdict has no operator floor; the ACPI and kernel/initrd digests sent to `/compute?tee_type=TDX` are the caller's; a variable store persisted on the guest's ESP (`NvVars`) moves RTMR0 and is not modelled; one OVMF build and one QEMU version (Ubuntu 25.10's) measured | apply your own rule on `result.intel_tcb`; boot TDs from an empty variable store |
| A composite type's GPUs are verified by NVIDIA's NRAS, the result carrying `gpu_claims`. Observed on one NVIDIA HGX B300 host, Intel TDX only: a TD's eight B300 passed a composite attestation, `UpToDate`, the result carrying eight `gpu_claims` (and, on a VBIOS NVIDIA publishes no RIM for, every attestation refused `gpu_tcb_unknown`); after a passing result, the agent setting the GPUs' ready state through a root helper; a policy's GPU part refusing a VBIOS off its list (`gpu_requirement_not_met`); the service's own GPU verification for one deployment; and a GPU image built with `occam-image`, its measurement computed by the service, its weights key released on GPU evidence. A composite result without `gpu_claims` (a CPU-only result) attests no GPU; v3 does not assert the GPUs' CC and devtools modes, NVLink, NVSwitch, HBM encryption or the product model; a policy's GPU count, model, TCB status, VBIOS list and driver floor apply, its CC and devtools settings do not; a GPU-only type is refused | require the GPUs with `occam.require_gpu`, never the `tee_type` alone; the discovery document lists the composites under `tee_types_gpu_not_observed` |
| The AMD ARK pins were fetched from AMD over HTTPS and have not been compared with an out-of-band publication | compare them yourself if the root is what you rely on |
| `occam.signer_evidence` does not check VCEK revocation. Its TCB floor (occam-sdk 1.1.0) applies only when you give one; the certificates' validity windows are checked in every case | pass `snp_tcb_floor=` (`--min-dp-snp-tcb` on the releasers and `occam-ci-proxy`): committed, launch and the signing VCEK's level held to it, the reported level not |
| A decision-plane measurement named in the release log stays accepted until a later statement retires it (`retires`) or your releaser stops accepting it | `--release-log-min-index N` and `--max-statement-age DAYS` retire on your side |
| AMD's VCEK for a Turin (EPYC 9135) chip has serial number 0, which RFC 5280 forbids. cryptography 50.0.1 loads it with a `CryptographyDeprecationWarning` ("Parsed a serial number which wasn't positive … will cause an exception in a future release of cryptography") | the day a cryptography release refuses it, `verify_signer_evidence` fails with `unreadable certificates: …` on every genuine report from such a chip. The warning is not silenced; watch cryptography's releases and pin below the refusing one when it ships ([Troubleshooting](07-troubleshooting.md#cryptographydeprecationwarning-parsed-a-serial-number-which-wasnt-positive)) |
| The reference share releaser has no TLS or rate limiting. Its revocation check is the operator's statement: it stops a result the operator withdrew, not the operator; it fails closed, so every share is refused while the releaser's host does not reach the control plane | put your own service in front, or write your own |
| A pod's result (confidential Kubernetes; observed in a node, a relay pod's result verified through the decision plane's signer evidence) names a namespace and a UID the untrusted Kubernetes server declared, the node reading them through the CRI; it does not prove the pod holds its key. A SEV-SNP result names the TCB level of the key that signed the node's report (`cpu_claims.snp_tcb.signing`), and occam-sdk 1.1.0 holds your floor to it; a result of an older service, which names no `signing`, is held to `committed` only. A command the server has run in an admitted container (an exec probe, an exec lifecycle hook) would be identified as that pod and obtain a pod result for a key of its own; the node's runtime guard refuses every `runc exec`, the path such a command takes, but that refusal has not been provoked in a node. The pods of one node are isolated by the VM's kernel, not the processor | require it with `occam.k8s_pod.verify_pod_result`, prove the key with a challenge the pod signs, hold your SEV-SNP floor; give a sensitive pod a node of its own ([chapter 11](11-kubernetes-nodes.md)) |
| A cVM image does not detect a rollback of its `/data`, a swap of `data.img` between two cVMs of one image, or a clone of the whole cVM; its serial console is the host's; no boot is offline | none is closed: [What a cVM image does not protect](../attestation-service/reference/limitations.md#what-a-cvm-image-does-not-protect). Keep on `/data` nothing whose age matters without a check of your own, and log no secret to the console |
| A plain volume of a cVM image (`occam-image build --plain-volume`) is not encrypted and has no integrity: the host reads it, rewrites it and puts an older copy back, and nothing in the cVM notices | by design: it is for public data your application verifies itself. The cVM executes nothing from it and follows no symbolic link on it (unless you asked with `:follow-symlinks`). Keep keys in application secrets and private state on `/data` |
| Your tenant key is a file on your machine | custody is yours. Your own KMS is improvement I4, not written |
| The audit CSV export lists entries in the service's first details format unopened: `AUDIT_LEGACY_DETAILS_MARKER` in place of their details, counted in `details_withheld`. Each such entry costs one OKMS call to open, and they are not re-sealed | the file holds no details of those entries: read one through `list_audit` (one OKMS call each), and their integrity through `verify_audit_chain`; entries written since are read without OKMS |

## What the operator can and cannot do

Assume the strongest configuration you can have: signed policies, gate 2
required, `result_signer = tee` verified with signer evidence by `kid`, and
split secrets served by a `--signer-evidence` releaser. Each row that differs
in the default configuration says so.

| The operator tries to | Outcome |
|---|---|
| read or use your tenant key | **cannot**: it never leaves your machine |
| act on your tenant through the API | **can**: it holds the `occam-admin` role and administers Keycloak, where your OAuth client is an object it creates, rotates or disables. What such a caller changes is bounded by the rows below: where gate 2 and signed policies hold, what your key did not sign is refused |
| give you a new key when you lost yours | **cannot**, by design: no route removes a key, and a rotation needs your outgoing key's signature. The recovery is a new tenant ([If your key is lost](03-enrol-your-enclave.md#if-your-key-is-lost)) |
| widen your enrolment whitelist | **refused** at enrolment when gate 2 is required. Without it, nothing stops this |
| change a policy row, or detach an enclave from its policy | **refused** and recorded, under signed policies. Unsigned: a changed row applies silently; an enclave detached from its policy is refused |
| replace your key with one of its own | **refused** without a rotation signed by your outgoing key: every reader verifies your key as the last link of an insert-only chain, and the key column must equal it (observed). Clearing your key entirely switches you back to unsigned mode, and results then lack the `policy` claim, which `require_signed_policy` refuses |
| replay an older signed policy set | possible for whoever holds the database superuser: the epoch floor is recorded where the application's role cannot lower it and is read after a restart (observed refusing a replay), so a replay takes lowering it as the superuser. **Visible** through `policy.set_epoch` if you pin a minimum |
| forge an Attestation Result | `okms` (what the chart sets on the pods): **can**, with the OKMS key. `tee`: **cannot** without the Relying Party noticing, since results are verified against the key the SNP report vouches for |
| collect your share with a result it minted or replayed | `--signer-evidence` releaser: **cannot**; it accepts only a guest key it verified, spends its own nonce once, and wraps to the key the quote committed to. The reference releaser's former `--jwks` mode, which **could**, was removed |
| mint an agent certificate for an enclave id | **still possible**: the tenant CA is in the operator's OKMS (improvement I1) |
| impersonate an enclave on the mTLS path | possible for whoever holds root on the control-plane host: the ingress terminates mTLS and asserts the client identity in a header (improvement I2). The service believes that header only from a peer presenting the ingress's own client certificate, so another process or pod cannot forge it (observed: forged headers sent to a decision-plane guest from the host refused `503`) |
| sign a result with another decision-plane guest's key | `tee`: a guest admits another guest's key only after verifying that guest's SEV-SNP report to AMD's root, with the same measurement and a `REPORT_DATA` committing to the key; a row in the database is not enough |
| move an enclave to another tenant, feed a stale server nonce, set the clock | possible: those inputs come from PostgreSQL and the host, outside the guest |
| release your secret | stored whole: **can**, since it holds the OKMS key that encrypts it, whatever the decision plane's enclave proves (the service requires `acknowledge_operator_access` on a whole store, observed). Split: releases a share that is uniformly random on its own. A `customer` image (occam-sdk 1.1.0; observed: no `secret.released` of the image in oCCAM's audit): oCCAM stores nothing to release |
| stop answering, or lose its database | **can**. Nothing here is an availability guarantee, and no database restore has been run (see *Not yet available*) |

The improvements recorded and **not scheduled**: I1, enrolment and a CA born
in the guest. I2, mTLS terminated in the guest. I3, the guest's result key
held in OKMS and released only on attestation (whether OKMS offers that is
unknown). I4, your policy key in your own KMS. I5, secret release under a
signed policy, its refusal exercised on hardware. (I6, an enclave
revocation that survives a reboot, is done: the sticky revocation.)

## Security notes

- Pin everything this page says protects you: your build measurements, your
  tenant key's thumbprint, your policy digests and a minimum `set_epoch`,
  and in `tee` mode the decision-plane measurement. Each one you skip hands
  that decision to the operator.
- Prefer `source = build` to `observed`, `tee` to `okms`, and split secrets
  to whole ones: each is the stronger half of a row above.

## Related pages

- [As-built: capability matrix](../as-built/capability-matrix.md), with
  the file and line behind each claim
- [Known gaps](../as-built/known-gaps.md)
- [The attested decision plane](../attestation-service/reference/attested-decision-plane.md)
- [High availability](../attestation-service/reference/high-availability.md)
- [Trusting the verifier](../attestation-service/reference/trusting-the-verifier.md)

## Not yet available

Each item: what, and why. Unless it says otherwise, "built" means compiled
and tested on the server and deployed.

- **Refusals deployed and not yet watched live**: a result signed by a
  decision-plane key listed without verified evidence; a key column
  rewritten outside the signed chain; an agent surviving a burst of
  transient `401`s (its `503` instead of a `401` when the control plane
  cannot decide was observed, and the burst, which the deployed service
  cannot provoke, is held by tests); a GPU-only quote refused (tested; the
  agent never sends one, its GPUs being attested inside a composite type).
  The accepting paths are observed.
- **Refusal branches of the service's write-time rules, watched live**: `503
  OCCAM_ERR_016` during an audit-svc outage, an attestation refused for
  naming another encryption key, a bootstrap token spent twice, a TEE device
  contradicted by `/proc/cpuinfo`. Tested; tracked in the
  [capability matrix](../as-built/capability-matrix.md).
- **Not yet watched live**: the automatic revocation's hold-back while no
  enclave of any tenant is heard. Watched: an older signed whitelist put
  back in the database refused at enrolment by its epoch floor, while an
  enclave already running kept attesting; an older signed policy set
  refused after every evaluator restarted; a tenant CA rotation, planned
  then after a compromise, with its `from_epoch` refusal and the agent's
  re-enrolment after the compromise; and a tenant's automatic revocation of
  an enclave left stale too long.
  Tracked in [Known gaps](../as-built/known-gaps.md) §14.
- **A secret release refused because the result's signed policy is not the
  secret's, on hardware** (improvement I5), and **a running fleet stopped at
  renewal by a withdrawn measurement**, watched live. Both built and tested.
- **`occam-image` beyond what was observed**: two TDs of one image at once;
  an application secret in a TD. Observed on SEV-SNP: a releaser pinned to
  another measurement refusing at start, an image's policy retired, a cVM
  booted with its enrolment credential, an application secret in a
  whole-key and a split-key cVM, and two cVMs of one image at once; on TDX,
  a split-key image booted with its enrolment credential.
  Tracked on [page 10](10-build-a-confidential-vm-image.md).
- **Intel TDX for a disk-bound node**: not built. The decision plane runs on
  AMD SEV-SNP only, by design, and attests TDX nodes like SEV-SNP ones.
- **GPU confidential computing beyond one host**: CPU+GPU co-attestation is
  observed on one NVIDIA HGX B300 host (NRAS verifies the GPUs), with the
  GPUs' ready state set by the agent; a GPU image built with `occam-image`
  and its weights key released on GPU evidence, a refusal by a policy's GPU
  constraint, and the service's own verification of the GPUs (for one
  deployment) were observed there too. Not observed: a GPU enclave on AMD
  SEV-SNP, the GPUs' CC and devtools mode enforced, confidential inference
  with its gateway inside a measured image (a question was answered
  encrypted end to end on that host with the gateway copied into a running
  TD, outside its measurement:
  [chapter 12](12-confidential-inference-proxy.md)).
- **A full audit CSV export on a fresh install** (entries in the current
  details format only): expected to pass, not yet observed.
- **A rebuild of the decision-plane image on a second machine.** Its launch
  bundle is published and its measurement recomputed from it, and the
  operator's host rebuilds the archive equal; nobody else has.
- **A tenant key rotation run against the live service.** Built, tested and
  deployed; none recorded as observed.
- **A published package.** Install from the repository or a wheel
  ([Install](02-install-and-authenticate.md#not-yet-available)).
- **An append-only log of what the service said**: not written.
- **An availability figure.** 99.5 % is announced and not measured; an
  availability probe runs every minute on the control-plane server, and no
  figure is claimed until a month of its records exists.
- **The Terraform provider's `auto_revoke_stale_after_secs` against a live
  control plane**: tested against a stub of the handlers, with a real
  Terraform; the provider's acceptance test passed against the live control
  plane and has no case for it.
