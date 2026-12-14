---
title: "oCCAM - Concepts"
excerpt: "The actors and their trust boundaries, the four objects, the enclave lifecycle, and what a measurement actually measures"
updated: 2026-10-23
status: built
---

# Concepts

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** Every mechanism on this page runs on the deployed
> service, for **AMD SEV-SNP** (observed on an EPYC 9135 Turin) and **Intel
> TDX** (observed on a Xeon Gold 6542Y). GPU attestation and CPU+GPU
> co-attestation are deployed and observed on one machine only; they are
> described under
> [Not yet available](#not-yet-available). The
> [capability matrix](../as-built/capability-matrix.md) carries the file and
> line behind each statement.

The words this documentation uses, the parties and where each one's trust
ends, and what an attestation proves and does not. Read it before designing
on the service; every how-to assumes it.

## The actors, and where the trust boundaries are

oCCAM implements [RFC 9334](https://datatracker.ietf.org/doc/rfc9334/), and
using its vocabulary saves a lot of confusion:

| Role | Who | Does what |
|---|---|---|
| **Attester** | Your workload, via the oCCAM agent inside its cVM (Confidential VM) | Produces **evidence**: a hardware report signed by the CPU's Secure Processor |
| **Verifier** | oCCAM | Appraises the evidence against the manufacturer's roots and **your** policy, and issues an **attestation result** |
| **Relying Party** | Your service, your KMS, your share releaser, a third party | Validates the result and decides whether to release something |
| **Endorser** | AMD (and Intel) | Signs the certificates the evidence chains to - the VCEK, ASK and ARK on AMD, the PCK chain to the Intel SGX Root CA on Intel |
| **Tenant** | You, as a customer of the service | Approves measurements and signs, with a key oCCAM never holds, what the verifier must apply |

```text
  YOUR SIDE                                   OVHcloud REGION  (eu-west-gra)
  ─────────                                   ──────────────────────────────

  your machine                                oCCAM control plane (Kubernetes)
  ┌──────────────────────────┐                ┌───────────────────────────────────────┐
  │ tenant key (P-256)       │ measure image, │ ingress: /api /v1 /agent /.well-known │
  │   never leaves           │ signatures     │    │                                  │
  │ image artefacts          │───────────────►│    ▼  (tee mode: EndpointSlice        │
  │ your half of a split     │                │    │   occam-api-gw-guests)           │
  └──────────────────────────┘                │ ╔══╧════════════════════════════════╗ │
                                              │ ║ decision-plane guests (SEV-SNP)   ║ │
  SNP host  (hypervisor: untrusted)           │ ║ N = 0,1… at 192.168.100.(3+N)     ║ │
  ┌──────────────────────────┐                │ ║ api-gw + verifier-svc +           ║ │
  │ ╔══════════════════════╗ │ enrol, attest, │ ║ policy-engine; result key born    ║ │
  │ ║ cVM                  ║─┼── release ────►│ ║ inside each, bound to its report  ║ │
  │ ║ workload + occam-    ║ │  (mTLS)        │ ╚══╤════════════════════════════════╝ │
  │ ║ agent  (measured)    ║◄┼────────────────│    │   (okms mode: api-gw pods)       │
  │ ╚══════════════════════╝ │ cert, result,  │    ▼                                  │
  └──────────────────────────┘ wrapped secret │ enrollment-svc (tenant CA), audit-svc │
                                              │ PostgreSQL  ◄── operator can write    │
  Relying Party / share releaser              │ OVHcloud KMS: root CA, OKMS result    │
  ┌──────────────────────────┐  JWKS,         │ key, per-tenant ENC/PKI/HMAC/WLMAC    │
  │ verifies the result      │◄─ evidence, ───│   (keys by reference only)            │
  │ itself; trusts no DB     │   revocation   └───────────────────┬───────────────────┘
  └──────────────────────────┘   (public GETs)                    │ VCEK, CRL
                                                                  ▼
                                                   AMD KDS   (Intel PCS for TDX)

  ╔═══╗  a TEE boundary: memory the host, the operator and oCCAM cannot read
```

What each boundary means, in one line each:

- **The cVM** is the only place your workload's data is in the
  clear. The SNP host, its hypervisor and OVHcloud are outside it.
- **The control plane** holds its signing and encryption keys as OKMS
  references in `okms` mode; what it holds itself are the credentials its
  services present to each other and to OKMS, as Kubernetes Secrets, and a
  per-tenant audit data key, in memory, wrapped under OKMS at rest
  ([Keys and trust](reference/keys-and-trust.md)). It does hold metadata - enclaves, measurements,
  attestation records, audit - per tenant, and its database is **writable by
  the operator**. Every guarantee below that must survive an operator is one
  that does not rest on a database row: the manufacturer's signature, your
  signature, or a key born in a measured guest.
- **The Relying Party never trusts oCCAM's database.** It validates a
  signature against a published key and reads claims. That is why a result is
  a token and not an API answer, and why you can hand a result to a party that
  has no access to your tenant.
- **The decision-plane guests** (`result_signer = tee`, a deployment choice)
  move the code that decides and the key that signs into measured SEV-SNP
  guests, so the operator can no longer sign a result for evidence nobody
  verified. Each guest has its own key, and a Relying Party checks the one a
  result names against the decision-plane measurement it trusts - one value
  for every guest, since every guest boots the same image. A guest admits
  another guest's key only after verifying that guest's SEV-SNP report.
  `enrollment-svc` and `audit-svc` stay outside. See
  [Verify the decision plane](how-to/verify-the-decision-plane.md).

## The four objects

### Enclave

A workload oCCAM knows about - in practice a **confidential virtual
machine**: an AMD SEV-SNP VM or an Intel TDX VM (a TD), booted from an image
you built. ("Enclave" is a word inherited from Intel
SGX, where the protected unit is a process; for SEV-SNP and TDX it is the
whole VM.) It is created by
enrolment, not by you: a VM enrols itself by proving what it is - its
measurement, the fingerprint of the image it booted - and receives an X.509
client certificate signed by its tenant's CA.

An enclave carries its tenant, its TEE type, its status, the policy attached
to it (`policy_id`, `policy_name`, used only by a tenant without signed
policies), the policy that decided its last attestation
(`evaluated_policy_id`, `evaluated_policy_name`, whichever way it was
selected) and its attestation history.

### Attestation policy

Your definition of "trusted", per tenant. A policy names:

- **Allowed TEE types** (`tee_types`: `SEV_SNP`, `TDX`). A policy that
  accepts everything accepts a TDX quote where you expected SEV-SNP. List
  a CPU+GPU type (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`) only for
  a GPU cVM: its result attests the GPUs only when it carries `gpu_claims`,
  and one without GPU evidence is a CPU-only result (`gpu_claims` null; see
  [Not yet available](#not-yet-available)).
- **Measurement whitelist** (`mrenclave_whitelist`) - the values you approve.
  This is the field that says *which binary*. For a tenant with signed
  policies it is also the **selector**: the policy that governs an enclave is
  the one whose whitelist contains the enclave's measurement.
- **Signer whitelist** (`mrsigner_whitelist`) - the launch's signing
  identity: SEV-SNP `ID_KEY_DIGEST` (non-zero only with a signed ID block),
  TDX `MROWNER`. Normally all zeros; use it only if your launch sets one.
  A TDX `MROWNER` is the launcher's unsigned choice, so a TDX result is never
  admitted on this list alone: the measurement whitelist must list its TD
  measurement too (*not deployed yet*).
- **Minimum SVN** (`min_isvsvn`) - a floor on the SEV-SNP `GUEST_SVN` (0
  without an ID block) or the TDX `TEE_TCB_SVN`.
- **TCB policy** - see below.
- **Measured root** (`require_measured_root`) - pass only a measurement
  registered with a dm-verity root hash on its measured command line. See
  [Bind a node's disk](how-to/bind-a-node-disk.md).
- **Lifetimes.** `attestation_ttl_secs` (default 3600) is the lifetime of a
  result the policy decides, 60 to 86400 s; a value outside is refused at
  write (`400`). `cert_ttl_secs` (default 14400, 4 h) is the lifetime of the
  agent certificate; a value under 3600 is accepted at write and raised to
  3600 at issue (`POST /api/v1/policies/{id}/validate` reports it); zero and
  more than a year are refused (`400`).
- **Whether a whole secret may be stored at all** - `require_split_secret`,
  **`true` by default** (`occam_shared::default_require_split_secret`, and the
  column's `DEFAULT TRUE`). With it set, the control plane refuses to hold a
  secret for this tenant that is not declared one share of a 2-of-2 split.
  See [Release a secret](how-to/release-a-secret.md#making-the-split-mandatory-require_split_secret).
  A cVM image has three key modes, chosen per image: `whole` (oCCAM stores
  each key whole, readable by the operator), `split` (oCCAM stores one share,
  your releaser the other) and `customer` (oCCAM stores nothing, your
  releaser holds each key whole and hands it over after verifying the
  result itself). A fourth, `okms` (oCCAM stores nothing, each key travels
  in the image encrypted under your own OKMS key, which releases it to an
  attested cVM), is not available yet: built and tested against a fake OKMS
  only, it needs an attested release OKMS does not offer yet. See
  [Build a cVM image, whole, split or customer](how-to/build-a-confidential-vm-image.md#whole-split-or-customer).

A policy with **neither** a measurement nor a signer whitelist is refused at
creation. An empty whitelist is a configuration error, not a wildcard.

**How a policy comes to decide an attestation** depends on one thing: whether
the tenant has registered a signing key.

| Tenant | Which policy decides | An enclave no policy covers |
|---|---|---|
| **No key** | the one in `enclaves.policy_id`, set by `PUT /api/v1/enclaves/{id}/policy` after enrolment | **refused** - "no policy applies to this enclave: attach one, or sign a policy set". Nothing attaches a policy automatically |
| **Key registered** (`PUT /api/v1/whitelist/key`) | the policy of the **signed set** whose whitelist holds the quote's measurement; `enclaves.policy_id` is ignored | **refused** |

The second is what [Sign your policies](how-to/sign-your-policies.md)
switches on, and it is measured. The first is kept for tenants that have not
opted in, and it is the weaker one: the policy that decides is whichever row
`enclaves.policy_id` names, which the operator can write.

### Attestation result

The output. A JWT signed **ES256**, published as an EAT profile (RFC 9711),
carrying:

- what was attested, **nested under `cpu_claims`**: `tee`, `measurement`,
  `tcb_status`, and for SEV-SNP the reported, current, committed and launch
  TCB in `snp_tcb`; for TDX, `intel_tcb` - what Intel's verdict rests
  on: the platform's FMSPC and SVNs, the TCB info document, the level matched
  with its date and advisories, the TDX module's level and the Quoting
  Enclave's verdict - and `tdx`, the registers (MRTD, RTMR0-3) the TD
  measurement was computed from;
- `tenant_id`, `enclave_id` (also `sub`), `tee_type` and `region`;
- the verdict, `policy_result` - always `pass`, since a failed attestation
  issues no result - and `policy_id`;
- for a tenant with signed policies, a **`policy` claim** -
  `{id, name, digest, set_epoch, signer}` - naming the signed policy that
  decided, its digest, the epoch of the set and the thumbprint of your key;
- `enclave_encryption_key`, when the agent's report committed to its
  encryption key (see [the attest binding](#freshness-and-the-attest-binding));
- the freshness value the Relying Party supplied, as `nonce` and `eat_nonce`,
  when one was supplied;
- `eat_profile`, `ueid`, `aud`, `iss`, `iat`, `nbf` (equal to `iat`), `exp`,
  and a unique `jti` - the handle for revocation.

Which key signs it is the deployment's choice, published as `result_signer`
in `/.well-known/attestation-service`:

| `result_signer` | The key | Who can sign a result |
|---|---|---|
| `okms` | a regional key in OVHcloud KMS - only when written (`OCCAM_RESULT_SIGNER=okms`, which the chart sets on the api-gw pods) | whoever holds the control plane's OKMS credentials - the operator included |
| `tee` | a P-256 key generated inside **each** decision-plane guest at boot, bound into its SEV-SNP report; the JWKS lists every guest that published its evidence in the last ten minutes. api-gw's own default: a process with no SEV-SNP report then stops at start rather than fall back | only a measured guest; checked with `/.well-known/signer-evidence?kid=<the result's kid>` |

Verify it against `/.well-known/jwks.json` - or, in `tee` mode, against the key
the signer evidence proves and no other. The profile is served at
`/eat/profile/v2` (`/eat/profile/v1` stays served, as superseded, for older
results); read [the EAT profile](reference/eat-profile.md) to consume a
result. There is no top-level `measurement`, `signer`, `svn` or `tcb_date`
claim.

### Tenant

The isolation boundary. Each tenant gets its own PKI certificate authority,
data-encryption key, audit-chaining key and whitelist-MAC key, all in OKMS
(`T_eu-west-gra_<tid8>_{ENC,PKI,HMAC,WLMAC}`) - plus an audit data key that
seals its audit entries' details, stored wrapped under its `ENC` key - and
every query is scoped to it
by an explicit `WHERE tenant_id = $n` - Row Level Security is absent by
decision.

A tenant is **created explicitly**: the deployment creates the first one
(`06-deploy.sh --tenant <NAME>`), an administrator creates others with
`POST /api/v1/tenants`, `provision-tenant.sh` or
`onboard-customer.py` (which also makes the tenant its own OAuth
client), and a node enrols into
one by naming it (`--tenant-id` at install) and presenting an **enrolment
credential** that tenant issued, which a new tenant
requires ([Enroll a TEE node](how-to/enroll-a-tee-node.md#3b-issue-the-nodes-enrolment-credential)).
Only when auto-provisioning is
enabled (`OCCAM_ALLOW_AUTO_PROVISION=true`) and a node names no tenant is one
derived, deterministically, from `(region, node_id)`, with an **empty**
whitelist.

A tenant can also hold a **P-256 public key of its own**. With it, the tenant
signs its enrolment whitelist (gate 2: an operator who adds a measurement
causes a refusal) and its policy set. Both are measured. The private key
stays with the tenant. `GET /api/v1/tenants/{id}/hardening` says which of the
tenant's protections against the operator are on.

## Enclave lifecycle

```text
  new node
      │  enrolment accepted (quote verified, measurement whitelisted)
      ▼
  ENROLLED
      │  first successful attestation
      ▼
  VERIFIED ◄──────────────────────────────────┐
      │  no heartbeat for 300 s (a sweeper),  │ successful /v1/attest
      │  or a failed attestation              │
      ▼                                       │
   STALE ─────────────────────────────────────┘
      │
      │  revocation ONLY: by an administrator or the tenant (from any
      │  status), or by the tenant's opt-in revocation of enclaves left
      │  stale too long
      ▼
  REVOKED   (terminal - there is no way back; a revoked enclave may be deleted,
             and its revocations survive the deletion)
```

> **The only edge into `REVOKED` is an administrator or the tenant**
> (`POST /api/v1/enclaves/{id}/revoke`), or the tenant's opt-in revocation
> of enclaves left `stale` too long (observed).
> Without that opt-in there is no grace period and no escalation: a sweeper
> marks an enclave `stale` after `OCCAM_HEARTBEAT_STALE_AFTER_SECS` (default
> 300 s) and stops there, and nothing ingests TCB advisories. A node can be
> gone for a week and sit at `stale` forever; its certificate lifetime
> (`cert_ttl_secs`) bounds what it can still do.
>
> `verified` is reached only by a successful `/v1/attest`. A heartbeat
> refreshes liveness and deliberately does **not** promote an enclave.

`REVOKED` being terminal is deliberate. A node revoked because its firmware
carries a published vulnerability should not silently return to service
because a heartbeat succeeded. The revocation also sticks to the **node**
(its node id): its next enrolment is refused (`403 OCCAM_ERR_010`) until an
administrator calls `POST /api/v1/enclaves/{id}/reinstate`; it then enrols as
a new enclave, appraised against the current policy. Its agent exits `79`
on that refusal, which its unit does not restart: restart the agent after the reinstatement. What a
revocation does not reach - a running node a revoked credential admitted,
a VM's open disks, your own share releaser - is in
[Revoke an enclave](how-to/revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not).

See [Statuses](reference/statuses.md) for what each one means for a caller.

## Freshness and the attest binding

Two bindings tie a report to the moment and to the keys it vouches for, each
computed by one shared function on both ends:

- **At enrolment**, the agent first obtains an enrolment nonce
  (`POST /v1/enroll/nonce`, 300 s, spent once by the first enrolment whose
  quote verifies), and `REPORT_DATA` commits to
  `SHA256("occam/enrolment/v2\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖ encryption_pubkey)`
  followed by 32 zero bytes (`occam_shared::enrolment_binding`, v2). A report
  cannot certify another key, cannot be replayed to enrol again, and a
  released secret is wrapped to a key the report vouched for. An agent that
  sends no enrolment nonce, or an unusable one, is refused
  (`400 OCCAM_ERR_014`, the message naming why); a nonce already spent is
  refused `403`.
- **At every attestation**, the agent first obtains a server nonce
  (`POST /v1/nonce`, spent once), and the report commits to
  `SHA256(server_nonce ‖ enclave_id)` followed by 32 zero bytes - or, when the
  agent sends its encryption key, by `SHA256(encryption_pubkey)`
  (`occam_shared::attest_binding`). In the second case the result names that
  key as `enclave_encryption_key`, and a share releaser can wrap to it.

## What a measurement measures

> **A measurement is not a hash of memory during execution.** It is the
> hash of the **boot image**, computed once while loading. Think of it as
> the hash of the ISO you booted, not a snapshot of RAM five minutes later.

| TEE | Field | Algorithm | Covers |
|---|---|---|---|
| AMD SEV-SNP | `MEASUREMENT` | SHA-384 | OVMF + kernel + initrd + cmdline **only when the guest is launched with measured direct boot** (`-kernel`/`-initrd`/`-append` with `kernel-hashes=on`). Booted from a disk image with `-bios`, the digest covers the firmware and the VMSA pages and **nothing the guest then runs** |
| Intel TDX | TD measurement: `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` | SHA-384 | `MRTD` the TDVF firmware, `RTMR0` the launch configuration (TD HOB, ACPI tables: memory, vCPUs, devices), `RTMR1` the kernel, `RTMR2` command line and initrd; `RTMR3` excluded, since the running TD may extend it. Booted from its disk, a TD's RTMR1/2 move when its own updates install a new kernel and it reboots - hence measured direct boot (QEMU `-kernel`/`-initrd`/`-append`), and an empty UEFI variable store (no `NvVars` on the guest's ESP), which `/compute` assumes |

Three consequences to design around:

**The measurement should be computed from the image, not read off the
machine.** `POST /api/v1/enclaves/mrenclaves/compute` (SDK:
`OccamClient.compute_measurement`) computes the expected value and records it
with `source = build`:

- **SEV-SNP** - from the OVMF, the kernel and initrd SHA-256, the command
  line and the vCPU shape (`vcpus`, `vcpu_type`). Observed equal, over all 48
  bytes, to the `MEASUREMENT` the silicon reported.
- **TDX** (`?tee_type=TDX`, SDK `tee_type="TDX"`) - from the OVMF (TDVF), the
  memory size, the kernel's Authenticode SHA-384, the initrd's SHA-384, the
  command line and the three ACPI blobs your host's QEMU gives a TD of that
  shape. Observed equal to a real TD's measurement. The ACPI and
  kernel/initrd digests are yours: the service takes them as given.

A value read off a running node is recorded as `observed`, and says so.

**The whitelist compares the whole measurement.** A SEV-SNP `MEASUREMENT` and
a TDX measurement are 48 bytes (96 hex), a SHA-256 value 32 (64 hex), and the
length is part of the value: two measurements are equal only when their
lengths and every byte are. A 64-hex row for a SEV-SNP or TDX image matches
nothing; register the image again - see
[Define an attestation policy](how-to/define-an-attestation-policy.md) and
[the cutover](../sdk-python/03-enrol-your-enclave.md#after-the-full-length-cutover).

**Any change to the binary changes the measurement.** Patch, recompile,
change a kernel parameter or the vCPU count, and your whitelist no longer
matches: one byte appended to the agent gave an unrelated digest, and the
node was refused at enrolment. Treat measurement values as a build artefact
and publish them from your pipeline. Withdrawing one is a change to the set
your whitelist signature covers: `GET /api/v1/enclaves/mrenclaves` reports
`enclaves_using` for each (observed on the live service), so check
what still uses it first.

## What attestation proves - and does not

| | Guarantee | How |
|---|---|---|
| 1 | **Genuine, non-emulated silicon** | The report's signature chains to a manufacturer root pinned in the binary by its **public key**, not its name |
| 2 | **Firmware and microcode at an acceptable level** | TCB version numbers against the manufacturer's published levels - or, where the manufacturer publishes none, against an operator floor |
| 3 | **The exact binary you approved** | The measurement matches your whitelist |

> **On SEV-SNP, guarantee 2 is a floor, not a verdict.** AMD publishes no
> signed TCB document, so a SEV-SNP result carries `tcb_status =
> NotPublished`. What constrains the platform is `reported ≤ current` inside
> the report and `OCCAM_SNP_MIN_TCB`, an operator floor compared against the
> committed TCB (one level, or a level per AMD generation, since each
> generation numbers its TCB its own way), observed refusing on the verifier pods. The decision-plane
> guests, which decide in `tee` mode, carry the floor measured into their
> archive - on the operator's deployment the region's
> ([Limitations](reference/limitations.md#the-attested-decision-plane-and-signed-policies)).
> The four levels travel in the result (`cpu_claims.snp_tcb`) so a Relying
> Party can apply its own.
>
> **On TDX, guarantee 2 is Intel's signed verdict**, and the result carries
> what it rests on (`cpu_claims.intel_tcb`: the level matched, its `tcb_date`
> and `advisory_ids`, the TCB info document's dates), so a Relying Party can
> apply its own rule there too.

It does **not** give you runtime behaviour (bugs in attested code are still
there), current memory state (the report reflects load time), or correctness.

Confidentiality is the other half, and it comes from the hardware rather
than from oCCAM: SEV-SNP and TDX encrypt the whole VM's RAM. oCCAM does not
provide that; it provides the reason to believe you are on hardware that
does.

## TCB policy

The rule is one function - `TcbPolicy::accepts` in `occam_shared::types` -
and this table is read from it.

| Policy | Accepts |
|---|---|
| **strict** | `UpToDate`, and nothing else |
| **standard** (the default) | `UpToDate`, `SwHardeningNeeded`, `NotPublished` |
| **permissive** | **everything except `Revoked`** - including `OutOfDate`, `ConfigurationNeeded`, `ConfigurationAndSwHardeningNeeded` and `Unknown` |

Two absences, two values, and they must not be confused:

- **`NotPublished`** - the manufacturer publishes no status. Every SEV-SNP
  result carries it. `standard` accepts it; `strict` refuses it, because
  "prove the TCB is current" is unanswerable where no statement exists.
- **`Unknown`** - a status exists and was not obtained. A fault. Only
  `permissive` accepts it, and `snp_verifier::tcb_status_is_refused` fails
  closed on it.

The spellings are what **serde writes**: `SwHardeningNeeded`, with a lower-case
`w`. The enum's `Display` writes `SWHardeningNeeded`, which is what log lines
show; a client must match on the serde one.

**What it does not do is guess.** An undetermined status is reported as
`Unknown` and left for the policy to judge; it is never upgraded to
`UpToDate`, and a test reads the collateral module's own source and fails if a
constant `UpToDate` comes back.

**On Intel**, the verifier takes the FMSPC from the quote's PCK certificate,
fetches TCB info, QE identity and both CRLs from Intel PCS, validates their
chain to the pinned Intel root and checks their signatures; no PCS endpoint
needs a subscription key. The worst of the platform, Quoting Enclave and TDX
module levels wins, and the verifier accepts only `UpToDate` and
`SwHardeningNeeded` before the policy is even consulted.

## Security notes

- **The guarantees that survive the operator** are the ones that rest on a
  signature: the manufacturer's (the report), yours (whitelist and policy
  set), or a measured guest's (the `tee` result key). Anything that rests on
  a database row - an attached policy, an unsigned whitelist - the operator
  can write.
- **A measurement is only as good as what it covers.** A SEV-SNP guest
  booted from a disk with `-bios` proves its firmware and nothing it runs;
  check `covers` in the `/compute` answer.
- **`Unknown` is a fault, not a verdict.** Never accept it outside an
  explicit, time-boxed `permissive` window.

## Go further

- [Quickstart](quickstart.md) - the whole path, end to end
- [Enroll a TEE node](how-to/enroll-a-tee-node.md) - the enrolment sequence
- [Sign your policies](how-to/sign-your-policies.md)
- [Verify the decision plane](how-to/verify-the-decision-plane.md)
- [Put the agent inside the measurement](how-to/measure-the-agent.md)
- [Architecture](reference/architecture.md) - components and workflows
- [TEE support matrix](reference/tee-support-matrix.md)
- Attestation flows - the
  message-level detail

## Not yet available

- **GPU attestation and CPU+GPU co-attestation beyond its first
  observation** (NVIDIA B300, Blackwell, in CC mode). A composite type
  (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`) enrols on its CPU quote
  and is admitted at attestation only with its GPUs verified by NVIDIA's
  NRAS; the agent reads the GPUs' evidence through NVML in the running
  system and sends it as `co_attestation`, which `POST /v1/attest` binds to
  the CPU quote (`arch` BLACKWELL only); the result carries `gpu_claims`
  under EAT profile v3, and an attestation without GPU evidence is a
  CPU-only result, `gpu_claims` null. **A CPU+GPU attestation has been
  observed**: on HGX B300, with VBIOS 97.10.86.00.0B on the eight B300 (a
  version whose RIM NVIDIA publishes for those boards' chip SKU 887R), a TD
  holding them attests every minute, `UpToDate`, its eight GPUs verified by
  NRAS, the result carrying eight `gpu_claims` under EAT profile v3. On
  VBIOS 97.10.64.00.0A, which NVIDIA publishes no RIM for on 887R, NRAS
  refuses every attestation (`gpu_tcb_unknown`). After a passing composite
  result the agent sets the GPUs' ready state itself, through a root helper
  it asks (observed), so the workload can use them. NRAS verifies the GPUs
  by default (route A); this service can verify a GPU's RIMs, OCSP status
  and measurements itself (route B, selected by the operator), observed on
  the same eight B300. The GPUs the verifier accepted reach the policy
  engine, one fact per GPU,
  so a policy's GPU count, model, TCB status, VBIOS list and driver floor
  apply; the CC and devtools mode are not enforced (no verified source
  carries a GPU's mode). A GPU report alone is
  refused (`NVIDIA_B300_CC`, under `tee_types_refused`), and the discovery
  document lists the two composites under `tee_types_gpu_not_observed`.
  Tracked in the [capability matrix](../as-built/capability-matrix.md), GPU
  rows, and the
  [TEE support matrix](reference/tee-support-matrix.md#cpu--gpu-co-attestation).
- **Revocation on a vendor advisory.** No TCB advisory is ingested, by the
  tenant's opt-in revocation of its enclaves left `stale` too long
  (`PUT /tenants/{id}/stale-revocation`, revoked `stale_heartbeat`, the node
  refused until an administrator reinstates it) or by anything else. That
  opt-in was observed revoking; its hold-back while no enclave
  of any tenant is heard has not been watched.
  [Revoke an enclave](how-to/revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in),
  [Limitations](reference/limitations.md).
- **An operator floor over Intel's TCB verdict**, as `OCCAM_SNP_MIN_TCB` is
  for SEV-SNP. [TEE support matrix](reference/tee-support-matrix.md#the-tcb-lock).
- **A peer guest's key refused for lack of evidence.** That a decision-plane
  guest refuses another guest's key listed without a verifiable report is
  unit-tested and deployed, not yet observed live.
- **A signer whitelist on TDX, or on a cVM.** On SEV-SNP it was observed on
  a guest launched from the repository's scripts: launched with an ID block, the
  guest passed under a policy naming the block's key, and without the block
  it was refused `MRSIGNER not in whitelist`. No TD with a non-zero
  `MROWNER` has been attested, and no `occam-image` cVM launched with an ID
  block. [Define an attestation policy](how-to/define-an-attestation-policy.md).
