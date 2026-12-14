---
title: "oCCAM Attestation Service"
excerpt: "Prove that a workload is running inside a genuine, up-to-date, unmodified TEE - before you trust it with anything"
updated: 2026-12-03
status: built
---

# oCCAM Attestation Service

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** Everything this page describes runs on the deployed
> service, and each row of [What it supports](#what-it-supports) names the
> hardware it was observed on. What the product does not do yet is listed,
> with the reason, under [Not yet available](#not-yet-available). The
> [capability matrix](../as-built/capability-matrix.md) carries the evidence
> behind every statement, and wins any disagreement.

**oCCAM** answers one question, and refuses to answer any other: *is this
workload really running inside a trusted execution environment, on genuine
silicon, with acceptable firmware, executing the exact code I approved?* It
supports **AMD SEV-SNP** and **Intel TDX** cVMs.

Confidential computing hardware encrypts memory so that a compromised
hypervisor, physical access to a DIMM or a DMA attack cannot read it. That is
a property of the CPU, and you get it by booting on the right machine. What
you do **not** get for free is any reason to believe you are on that machine.
A TEE that cannot prove itself is indistinguishable from an emulator claiming
to be one.

oCCAM is the thing that checks the proof. A workload produces a hardware
report; oCCAM validates it against the manufacturer's root of trust, checks
the firmware level and that the measurement is one you approved, applies the
policy **you** signed, and issues a **signed attestation result** that anyone
can verify without trusting oCCAM's database, its operators, or OVHcloud.

It is a **sovereign** service: it runs per region in an autonomous silo
(`eu-west-gra` today), and its signing and encryption keys live in OVHcloud
KMS (OKMS) or are born inside a measured guest: outside OKMS the control
plane holds only the result-signing key born inside each measured
decision-plane guest, and a per-tenant audit data key, held in memory by
audit-svc and wrapped under OKMS at rest. The credentials its services
present to each other and to OKMS (TLS certificates, a shared token, the
OKMS client certificate) are Kubernetes Secrets the operator holds:
[Keys and trust](reference/keys-and-trust.md#2quater-the-service-to-service-credentials).

## How it works, in six steps

| # | Who | What happens | Reference |
|---|---|---|---|
| 1 | You, on your machine | Build a guest image whose measurement covers your kernel, initrd, command line and the oCCAM agent; the service **computes** its expected measurement from the artefacts (`POST /api/v1/enclaves/mrenclaves/compute`) and puts it on your whitelist with `source = build` | [Put the agent inside the measurement](how-to/measure-the-agent.md) |
| 2 | You, on your machine | Sign your policies and your whitelist with a P-256 key that never leaves your machine | [Sign your policies](how-to/sign-your-policies.md) |
| 3 | The agent, in the guest | Enrols: a hardware report bound to a server nonce, its CSR and its encryption key (`POST /v1/enroll/nonce`, `POST /v1/enroll`); admitted only if its measurement is on your signed whitelist and, where your tenant requires one (new tenants do), it presents an enrolment credential your tenant issued; receives an X.509 client certificate from your tenant's CA | [Enroll a TEE node](how-to/enroll-a-tee-node.md) |
| 4 | The agent | Attests every cycle over mTLS against a fresh server nonce (`POST /v1/nonce`, `POST /v1/attest`); the verifier checks the report against AMD's or Intel's root, the TCB and **your** signed policy | [Statuses](reference/statuses.md) |
| 5 | The service | Issues a signed **Attestation Result**, an ES256 JWT, that anyone verifies offline against `/.well-known/jwks.json` | [Consume an attestation result](how-to/consume-an-attestation-result.md) |
| 6 | Your Relying Party, or the agent | Acts on it: releases a secret wrapped to the key the report committed to - by default a policy lets oCCAM hold only one share of a 2-of-2 split, so oCCAM alone releases nothing; in a cVM image's key mode `customer` oCCAM holds nothing and your releaser hands the keys over - or opens an encrypted disk | [Release a secret](how-to/release-a-secret.md) |

## What you take on faith, and what you do not

A verifier operated by the cloud provider is a verifier inside your trust
boundary, and oCCAM accepts that objection rather than arguing with it. Four
things reduce what you have to take on faith, and each is observed on
hardware:

- every result is **independently re-verifiable**, against a public key set;
- your **enrolment whitelist and your policies are signed by you**, with a
  key oCCAM never holds, so an operator who widens the list or rewrites a
  policy produces a refusal, not a pass;
- the **result-signing key can be born inside a measured SEV-SNP guest**, so
  the operator cannot sign a result for evidence nobody verified;
- a **secret can be split** so that a release by oCCAM alone yields nothing.

The signatures need your key, so turning them on is yours to do; the `tee`
signer is the deployment's choice, published as `result_signer` in
`/.well-known/attestation-service`; and a policy requires the split
(`require_split_secret`) unless it says otherwise.
`GET /api/v1/tenants/{id}/hardening` reports, for your tenant, which of
them are on - the service's reading of its own database, useful to find a
gap, and not evidence against the operator.

None of them makes the objection disappear. See
[Trusting the verifier](reference/trusting-the-verifier.md) and
[the attested decision plane](reference/attested-decision-plane.md), which
state the residual trust plainly.

## Essential guides to get started

There are two ways in, and a tenant can use both. Either you build a cVM
from your own image: `occam-image`, on your machine, turns your Ubuntu cloud
QCOW2 into a cVM whose disks open only after it attests
([kit chapter 10](../sdk-python/10-build-a-confidential-vm-image.md),
[Build a cVM image](how-to/build-a-confidential-vm-image.md)). Or you run
the oCCAM agent in a SEV-SNP or TDX guest you launch yourself, and it enrols
as an enclave ([Quickstart](quickstart.md),
[Enroll a TEE node](how-to/enroll-a-tee-node.md),
[kit chapter 3](../sdk-python/03-enrol-your-enclave.md)). Both start from
[the Python SDK kit](../sdk-python/README.md).

| Guide | What it gives you |
|---|---|
| [Concepts](concepts.md) | The actors and trust boundaries, the four objects, the enclave lifecycle, and what a measurement actually measures |
| [Quickstart](quickstart.md) | One cVM enrolled, judged by a policy you signed, and its result validated - end to end |
| [The Python SDK kit](../sdk-python/README.md) | Everything a customer needs to do the same from Python: verification, signer evidence, operator calls |
| [Build a cVM image](how-to/build-a-confidential-vm-image.md) | Your QCOW2 as a cVM that attests before its disks open, its keys whole (readable by the operator), split 2-of-2, or held by your releaser alone (key mode `customer`, observed); a fourth mode, `okms`, released by your own OKMS, is not available yet (built and tested against a fake OKMS only) |
| [Enroll a TEE node](how-to/enroll-a-tee-node.md) | The enrolment sequence, and what every refusal means |
| [Sign your policies](how-to/sign-your-policies.md) | Making the verdict yours rather than a database row's |
| [Consume an attestation result](how-to/consume-an-attestation-result.md) | The Relying Party side - the part most people get wrong |

## Popular tasks

- [Put the agent inside the measurement](how-to/measure-the-agent.md) - boot
  so the measurement covers your kernel, initrd and agent, not only the firmware
- [Define an attestation policy](how-to/define-an-attestation-policy.md) -
  what each field decides
- [Verify the decision plane](how-to/verify-the-decision-plane.md) - check
  who holds the key that signs your results
- [Release a secret against an attestation](how-to/release-a-secret.md) -
  closing the loop, so a key only reaches a verified enclave - including
  [splitting it](how-to/release-a-secret.md#splitting-the-secret-so-occam-cannot-release-it-alone)
  so that this service cannot release it by itself, and
  [requiring the split by policy](how-to/release-a-secret.md#making-the-split-mandatory-require_split_secret)
- [Bind a node's disk to its attestation](how-to/bind-a-node-disk.md) - a
  `/data` that opens only after the node attests, with a key you can rotate
  and withdraw
- [Build a cVM (Confidential VM) image and get it attested](how-to/build-a-confidential-vm-image.md) -
  `occam-image` turns your Ubuntu cloud QCOW2 into a cVM whose encrypted,
  dm-verity-checked root and encrypted `/data` open only after it attests
- [Revoke an enclave](how-to/revoke-an-enclave.md) - and why revoking an
  enclave and invalidating its outstanding results are two operations
- [Run air-gapped](how-to/run-air-gapped.md) when the service cannot reach AMD
  or Intel

## What it supports

Every row is observed on real hardware unless it says otherwise: AMD SEV-SNP
on an EPYC 9135 Turin, Intel TDX on a Xeon Gold 6542Y. Those machines are the
operator's evidence, not something you use.

| | What runs | Evidence |
|---|---|---|
| **CPU TEE** | **AMD SEV-SNP** (report versions 2 to 5) and **Intel TDX** (quote version 4). DEBUG guests refused on both, migration-agent guests refused on SEV-SNP | Both observed end to end through the deployed control plane: enrolment, attestation every cycle, signed results |
| **What a measurement covers** | SEV-SNP: the 48-byte launch `MEASUREMENT` - OVMF, kernel, initrd and command line under measured direct boot. TDX: the **TD measurement**, `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` - firmware, launch configuration, kernel, command line and initrd. The whole value is compared, length included | Observed: a TD whose MRTD alone was whitelisted was refused at enrolment (`403 OCCAM_ERR_007`); its TD measurement enrolled it |
| **Image measurement computed by the service** | `POST /api/v1/enclaves/mrenclaves/compute` (SEV-SNP) and `…/compute?tee_type=TDX` compute the expected value from the image artefacts, before any guest runs, and record it `source = build`; a value read off a running node is recorded `observed` | Observed: equal, byte for byte, to what the SEV-SNP silicon reported and to a real TD's quote |
| **Roots of trust** | AMD's ARK, one per processor generation (the ASK comes from AMD KDS and is checked as an intermediate), and the Intel SGX Root CA (Intel's PKI for TDX), pinned by **public key**; a full RFC 5280 path walked to them. AMD VCEK revocation checked against the KDS CRL; VCEKs cached, encrypted, in a table every verifier replica shares. Intel TCB info, QE identity and both CRLs fetched and verified; no PCS subscription key needed | Observed on both TEEs |
| **TCB verdict** | SEV-SNP: `NotPublished` (AMD publishes no TCB document), constrained by `reported ≤ current` and the operator floor `OCCAM_SNP_MIN_TCB` - `0,0,1,71` on the operator's deployment, a level per AMD generation (Turin `0,0,1,71`, Genoa and Siena `0,0,30,0`, Milan `0,0,31,0`) once the release that carries it is deployed, on the verifier pods and in the decision-plane guests, which decide in `tee` mode ([Limitations](reference/limitations.md#the-attested-decision-plane-and-signed-policies)); the four TCB levels travel in the result. TDX: Intel's signed verdict, and what it rests on in `cpu_claims.intel_tcb` | Observed: the operator floor refusing a real EPYC, on the verifier pods; a TD accepted `UpToDate` with `intel_tcb` in its result |
| **Result format** | ES256 JWT with a published EAT profile (RFC 9711, `/eat/profile/v2`); persisted, revocable (`/.well-known/revocations/{jti}`), `nbf` = `iat`, validated by third-party JWT libraries and by the Python SDK | Observed |
| **Result signer** | `okms` - a regional OKMS key, usable by whoever holds the control plane's OKMS credentials - or `tee` - a key born inside each measured SEV-SNP decision-plane guest, whose evidence `/.well-known/signer-evidence?kid=` serves for a Relying Party to check against AMD's root. Every guest boots one image and is **one** measurement | Observed with two guests on one measurement |
| **Roles** | RATS RFC 9334: your workload is the Attester, oCCAM the Verifier, your service the Relying Party | - |
| **Policy** | Per tenant: allowed TEE types, measurement and signer whitelists, minimum SVN, TCB strictness, lifetimes, whether a whole secret may be stored, whether the root filesystem must be dm-verity-measured. **Evaluated on every attestation, fail-closed.** With a tenant key, only a policy set the tenant **signed** decides, selected by the quote's measurement, and named in the result's `policy` claim. Without one, the policy attached to the enclave decides, and an enclave with none is refused. A result lives the deciding policy's `attestation_ttl_secs`, 60 to 86400 s | Observed, both ways; a policy row edited in the database refused |
| **Secret release** | `PUT /api/v1/secrets/{name}` stores, `POST /v1/secrets/{name}/release` releases over mTLS on a fresh passing result, wrapped to the key the enrolment report committed to: HPKE X-Wing (ML-KEM-768 + X25519, `secret_wrap` v2) to an agent that registered an X-Wing key, which then refuses a v1 wrap, ECIES P-256 (v1) to an older one; HPKE MLKEM1024-P384 (`secret_wrap` v3) to an agent that registered that key (deployed, not yet observed). `require_split_secret` (default `true`) makes the service hold only one share of a 2-of-2 split; your share releaser (`occam-share-releaser` from the SDK, or `share-releaser.py`) holds the other and answers only after verifying the decision plane's evidence. A whole secret is readable by the operator through OKMS; the store requires `acknowledge_operator_access: true` | Observed, whole and split; the acknowledgement required, both refusals observed |
| **Disk binding** | Opt-in: a dm-verity root in the measurement and a LUKS2 `/data` opened by a 2-of-2 key - one share from oCCAM, one from your releaser, wrapped to the key the quote commits to; rotatable | Observed: `disk-bound-check.sh` 10 passed, 0 failed, key rotation included |
| **cVM images** | `occam-image` (SDK 1.1.0) converts your Ubuntu cloud QCOW2 into a cVM whose LUKS2 + dm-verity root and LUKS2 `/data` open only after it attests; keys whole (`--acknowledge-operator-access` required, occam-sdk 1.1.0) or split 2-of-2, or in the key mode `customer` stored nowhere by oCCAM (occam-sdk 1.1.0; observed: booted with both disk keys from the customer's releaser alone, none released by oCCAM, refused with the releaser stopped); `occam-image verify` recomputes the measurement on your machine (on SEV-SNP with `sev-snp-measure`, which shares no code with oCCAM; on TDX with the builder's own `tdx_launch`, not an independent reading) | SEV-SNP observed, whole and split, two builds identical; TDX observed for a whole-key image and a split-key one booted with its enrolment credential: keys released, `switch_root`, its running agent attesting; the key mode `customer` observed on SEV-SNP and on TDX, keys handed over by the customer's releaser |
| **Revocation** | An administrator or the tenant revokes an enclave (refused on the mTLS path within ten seconds, sticky to its node until an administrator reinstates it); its unexpired results are listed at the public `/.well-known/revocations/{jti}`; a renewal revokes the certificate it supersedes, answered at `/.well-known/revocations/certificates/{serial}`; a live revocation stream for agents and tenants | Observed |
| **Isolation** | Per tenant: a PKI CA, an encryption key, an audit HMAC key and a whitelist-MAC key, all in OKMS, plus an audit data key wrapped under the encryption key; every query scoped by an explicit `WHERE tenant_id = $n`. **Row Level Security is absent by decision** (`BYPASSRLS`) | Observed |
| **Audit** | **Mandatory**: every audited action writes its entry first and is not performed when audit-svc cannot store it (`503 OCCAM_ERR_016`). Append-only against `UPDATE`; chained HMAC-SHA256 per tenant under an OKMS-wrapped key; details sealed (AES-256-GCM) under the tenant's audit data key; a listing filtered by action, actor type and enclave | Observed: sealed entries, the filters, an unknown filter refused `400`, `audited: true` on revocations and removals |

## Limits worth knowing before you design

- **An attestation is a snapshot, not a guarantee about behaviour.** The
  measurement is a hash of the image that booted, taken once at load. It
  proves you booted the binary you approved. It says nothing about what that
  binary does afterwards.
- **A result has a lifetime, and you must decide what to do when it lapses.**
  A Relying Party that caches one until its `exp` will keep trusting an
  enclave that was revoked in the meantime - which is why there is a public
  revocation lookup, and why you should call it.
- **The measurement changes when the binary changes.** A patch, a
  recompilation, a different kernel command line or vCPU count: a new
  measurement, which no longer matches your whitelist or your signed policy,
  and attestation fails. That is the mechanism working. Plan a
  measurement-update procedure alongside your deployment pipeline - and
  remember that with signed policies, re-signing is part of it.
- **The service must be reachable when a workload needs to prove itself.**
  If you gate a workload's startup on attestation, oCCAM is on that critical
  path. The decision plane runs as two guests; everything else is one node
  with one replica per service. Read
  [High availability](reference/high-availability.md).
- **Some TEE features are mutually exclusive with confidentiality.** Live
  migration, snapshots of a running enclave and memory hot-plug are restricted
  on confidential hardware. Those are silicon constraints.
- **A disk is bound to attestation only if you build it that way.**
  [Bind a node's disk](how-to/bind-a-node-disk.md) and
  [`occam-image`](how-to/build-a-confidential-vm-image.md) are opt-in, need
  the control plane (and, in split or customer mode, your releaser) at every boot -
  there is no offline mode - and do not detect a rollback of old `/data`
  sectors.
- **Nothing revokes on its own, unless you asked.** A sweeper marks a silent
  enclave `stale` after 300 s and stops there; a lost node, or a vendor
  advisory, is revoked by you or an administrator. Your opt-in revocation of
  enclaves left stale too long is deployed and was
  observed revoking: [Revoke an enclave](how-to/revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in).
- **The operator still supplies some inputs.** Even with `result_signer =
  tee`, the guests take from outside which tenant an enclave belongs to,
  which enclave is calling (mTLS ends at the ingress), nonce freshness and the
  time, and agent certificates are issued outside them. See
  [Limitations](reference/limitations.md).

## Security notes

- **Pin, do not discover, in production.** A Relying Party pins `issuer`,
  `audience`, the signer it trusts (your tenant key's thumbprint for the
  `policy` claim; a decision-plane measurement in `tee` mode) and the
  measurements it accepts. The discovery document is a convenience, served by
  the party you are checking.
- **Check revocation, not only `exp`.** A cached result outlives a
  revocation until it expires.
- **No error message carries a measurement or a rule.** A verifier that
  explains why a quote failed is an oracle for building one that passes;
  give support the time, the route, the `error_code` and the `request_id`
  instead (api-gw logs no line under the `request_id` of its own errors).

## Go further

- [API reference](reference/api-reference.md)
- [TEE support matrix](reference/tee-support-matrix.md) - per TEE, what is
  checked and against which root
- [Attestation result claims](reference/attestation-result-claims.md)
- [Statuses](reference/statuses.md)
- [**Limitations**](reference/limitations.md) - read this one before you
  commit to a design
- Security model
- Join the [OVHcloud community](https://community.ovh.com/)

## Not yet available

- **GPU attestation beyond its first observation.** A composite type
  (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`) is admitted only with its
  GPUs verified by NVIDIA's NRAS, its result carrying
  `gpu_claims` under EAT profile v3. **A composite CPU+GPU attestation has
  been observed** (on HGX B300: a TD with eight NVIDIA B300,
  `TDX_WITH_NVIDIA_GPU`, the eight GPUs verified by NRAS, `hwmodel` `GB110`,
  and a policy's signed GPU constraints in force and accepting). Also
  observed on the same hardware: the agent setting the GPUs' ready state
  itself after a passing composite result, through a root helper; this
  service's own GPU verification (route B: NVIDIA's RIMs, OCSP and the
  measurements, no NRAS), a policy's GPU
  part refusing a VBIOS off its list (`gpu_requirement_not_met`), NRAS cut
  answered `503 OCCAM_ERR_012` with the agent backing off, and a GPU image
  built with `occam-image` (its TD measurement computed by the service,
  `source = build`) booting with its eight GPUs, its weights key released on
  GPU evidence and its weights volume opened. Not yet observed: a
  `SEV_SNP_WITH_NVIDIA_GPU` enclave, route B in air-gap mode, the GPUs' CC
  and devtools mode enforced by the policy (not enforced; a devtools
  GPU was refused by route A (NRAS) and by route B, its
  measurements differing from NVIDIA's RIMs), confidential inference end to end (the GPUs compute right under
  CC with PyTorch and `transformers`; vLLM 0.32.0 computes wrong on these
  GPUs), and a signed release statement. A GPU report alone is refused
  (`NVIDIA_B300_CC`, under `tee_types_refused`), and the four other GPU-only
  types are not TEE types. A composite result without `gpu_claims` attests no
  GPU. Tracked in the
  [capability matrix](../as-built/capability-matrix.md) (GPU rows) and
  [known gaps](../as-built/known-gaps.md).
- **An EAR output** (`draft-ietf-rats-ear-04`). Results are EATs; EAR is a
  draft, not implemented. [Attestation result claims](reference/attestation-result-claims.md).
- **An Intel TDX quote version 5** (TDX 1.5) **from a TD of ours.** The
  deployed service reads it - body type 3, a TD report 1.5,
  graded on the TCB the TD was launched under and the one it runs under now -
  proven on two genuine quotes published by others; no host of the
  operator's produces one. There is **no operator floor over Intel's TCB
  verdict**. [TEE support matrix](reference/tee-support-matrix.md).
- **On TDX images:** two TDs of one image at once, and an application
  secret released to a TD, are not yet observed (a
  whole-key image and a split-key one booted with its
  enrolment credential were, each running system's agent
  attesting after `switch_root`); a releaser pinned to another measurement
  refusing, an image's policy retired, a cVM booted with its enrolment
  credential and two cVMs of one image at once were observed on SEV-SNP.
  [Build a cVM image](how-to/build-a-confidential-vm-image.md).
- **High availability beyond the decision plane, and a measured SLA.** One
  node, one replica per service; the 99.5 % availability is announced and not
  measured - a probe runs every minute and no figure exists until it has a
  month of lines. [High availability](reference/high-availability.md).
- **Audit export to S3 or syslog** (refused, naming what is missing), and
  the details of entries in the older details format in a CSV export: the
  export lists those entries without their details, counted in
  `X-Occam-Export-Details-Withheld` (read one through `GET /audit`). Verification of a live audit chain
  has not been observed.
- **Rotating an OKMS key in place** (refused, `409`, with the reason, and
  staying so). A tenant CA is rotated instead into a new key and a new CA
  (`POST /api/v1/pki/rotate`, planned or after a compromise), observed.
- **Deployed, not yet observed:** revoking a single agent certificate by
  serial (`POST /api/v1/pki/certificates/{serial}/revoke`); an agent
  surviving a burst of `401`s (not provocable on the deployed service, held
  by tests). A signed whitelist put back below its recorded epoch floor was
  observed refused, as was a policy set below its floor. An attestation
  refused under a retired policy was observed, through the agent's exit 77,
  and an agent answered `503` (not `401`) while the database was
  unreachable, attesting again after it.

---

**Questions?** Access [OVHcloud support](https://help.ovhcloud.com/).
