---
title: "Concepts"
excerpt: "Enclave, measurement, the two whitelist gates, signed policies, the Attestation Result, the result signer, revocation and split secrets"
updated: 2026-11-16
status: built
---

# Concepts

> **Status: built.** Every mechanism on this page is deployed and has been
> verified on real hardware - AMD SEV-SNP (AMD EPYC, Turin) and Intel TDX
> (Intel Xeon). Where a mechanism has a limit,
> the limit is stated next to it; what is not yet available is listed at the
> end.

**This page is for** anyone about to use the kit: the words every other page
uses - enclave, measurement, whitelist gates, policy, Attestation Result,
result signer, revocation, split secret - and where each trust boundary is.

## Trust boundaries

```text
 ┌──────────────── YOU ────────────────┐   ┌──────── OVHcloud (operator) ─────────┐
 │ tenant.pem ── signs ──► whitelist   │   │ decision plane: api-gw, verifier-svc,│
 │                       ► policy set  │   │   policy-engine (pods, or measured   │
 │                       ► key rotation│   │   SEV-SNP guests in tee mode)        │
 │ policies.json (your definitions)    │   │ enrollment-svc                       │
 │ kept share of a split secret,       │   │ PostgreSQL  (rows it can rewrite)    │
 │ served by your share releaser       │   │ OKMS (tenant CA, gate-1 MAC keys,    │
 └─────────────────────────────────────┘   │       result key in okms mode)       │
          │ signatures, a share            └──────────────────────────────────────┘
          ▼                                      ▲ quote        │ results (JWT)
 ┌──── YOUR SEV-SNP GUEST OR TDX TD ───┐   ┌──── AMD / Intel ─────┐   ┌── RELYING PARTY ──┐
 │ measured: firmware, kernel, initrd  │   │ AMD: ARK → ASK → VCEK│   │ public GETs only  │
 │ (agent inside), cmdline             │──►│ Intel: root → PCK    │   │ verifies with     │
 │ agent keys: memory only             │   │ (the root of trust)  │   │ occam.verify      │
 └─────────────────────────────────────┘   └──────────────────────┘   └───────────────────┘
```

Where each guarantee comes from:

- **The CPU vendor's signature** (AMD, or Intel for TDX): the report is
  genuine and names the image that booted.
- **Your signature**: the approved measurements and the policies are the
  ones you approved. oCCAM can rewrite the rows. It cannot rewrite them
  without the change being refused.
- **oCCAM's signature**: the verdict. In `okms` mode, which the deployment
  sets on its api-gw pods, the key is in OVHcloud KMS and the operator can
  use it. In `tee` mode, the default and that of the measured decision-plane
  guests that serve the public API, each key is born in a measured SEV-SNP
  guest, and you can check that yourself.

## Enclave

A cVM (Confidential VM) - an AMD SEV-SNP VM or an Intel TDX VM (a TD) -
that runs the oCCAM agent and has enrolled. It has an id
(UUID), a `node_id`, a tenant, and a status: `enrolled`, then `verified`
after its first passing attestation, `stale` when heartbeats stop, and
`revoked`. A missed heartbeat gives `stale`, and nothing more, unless your
tenant opted in to automatic revocation (`set_stale_revocation`, off by
default): an enclave left `stale` and unheard for longer than the setting is
then revoked `stale_heartbeat`. Nothing else moves
an enclave to `revoked` automatically.

## Measurement

The fingerprint of the VM image the enclave booted, 48 bytes (96 hex):

| TEE | What the measurement is | What it covers with measured direct boot |
|---|---|---|
| SEV-SNP | the report's `MEASUREMENT`, a chained SHA-384 over what the Secure Processor loaded at launch | `OVMF, kernel, initrd, cmdline, VMSA` |
| TDX | the **TD measurement**, `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` | the firmware (MRTD), the launch configuration (RTMR0), the kernel (RTMR1), its command line and initrd (RTMR2). RTMR3 is left out: the running TD may extend it |

The agent ships in the initrd, so a changed agent produces a different
measurement. With a plain `-bios` boot from a disk, the measurement covers
the firmware and the vCPU state and **nothing else**: any kernel and any agent
would match. On TDX a result carries the four registers in `cpu_claims.tdx`
(`AttestationResult.tdx`), and `occam.tdx_measurement` recomputes the TD
measurement from them independently of the service.

oCCAM **stores and compares the whole measurement**: 96 hex characters for
SEV-SNP and TDX (64 for a 32-byte SHA-256 value, which today means a GPU
measurement), the length part of the value. A whitelist entry, a policy's
`mrenclave_whitelist` and the result's `cpu_claims.measurement` (EAT profile
v2) are all the full digest; two are equal only when their lengths and every
byte are. A 64-hex SEV-SNP value registered before the full-length
release matches nothing today - see
[the cutover](03-enrol-your-enclave.md#after-the-full-length-cutover).

A measurement has a `source`:

| `source` | Meaning | Who writes it |
|---|---|---|
| `build` | computed from the image before it ran | the service, when **it** computes the value (`POST /api/v1/enclaves/mrenclaves/compute`). The value it computes equals what the silicon reports, byte for byte (observed on SEV-SNP and on TDX). The same call approves the value on your whitelist (`added` says whether the row is new) |
| `observed` | read off a running machine | you, with `add_measurement(..., source="observed")`. It proves continuity, not conformity |

**A measured root filesystem.** The measurement covers firmware, kernel,
initrd and command line - not the root filesystem. An image whose initramfs
checks its root with dm-verity and whose command line carries the root hash
as `roothash=<64 hex>` can be registered with that hash (`root_hash=` on
`compute_measurement`; the service checks the token and records the hash
under the row's MAC), and a policy with `require_measured_root: true` then
passes only measurements registered this way. The service checks the
command line, not that your initramfs enforces it: `occam-image`
([page 10](10-build-a-confidential-vm-image.md)) and the disk-bound node
([page 9](09-bind-a-node-disk.md)) build images that do. Verified on SEV-SNP
and on TDX.

## The whitelist, and its two gates

The **enrolment whitelist** is the set of measurements your tenant accepts.
An enclave whose measurement is not on it gets a `403` at enrolment and no
certificate.

| Gate | What it is | Stops | Does not stop |
|---|---|---|---|
| **1** | each row carries a MAC under your tenant's key in OKMS | someone who reaches PostgreSQL | oCCAM, which holds that OKMS key |
| **2** | **you** sign the whole set with your tenant key (ECDSA P-256, domain `occam/whitelist-set/ecdsa-p256/v2`, each measurement length-prefixed, sorted, with an epoch that only goes up) | **oCCAM** adding a measurement: the set no longer matches your signature and every enrolment is refused | nothing it covers, once `require_signed_whitelist` is on |

Both gates are observed on hardware. Gate 2 applies only once you turn on
`require_signed_whitelist`, and the service refuses to turn it on (`409`)
until a signature covers the current set. It cuts both ways: **removing** a
measurement also changes the set, and every enrolment of the tenant is then
refused until you sign the new one.

**Your key is a signed chain.** The key gate 2 and your policy set are
verified under is the last link of an insert-only chain (`whitelist_keys`):
the first link is the key you registered, and every later one is signed by
the key before it (`occam/whitelist-keyrot/ecdsa-p256/v1`) at a greater
epoch. Every reader verifies the chain, and the key column the service keeps
must equal its last link. Without a link signed by your outgoing key, oCCAM cannot
install a key of its own.

## Policy, and the signed policy set

A **policy** judges an attestation. Its fields: `name`, `tee_types`
(`SEV_SNP`, `TDX`), `mrenclave_whitelist`, `mrsigner_whitelist`,
`min_isvsvn`, `tcb_policy` (`permissive`, `standard` or `strict`),
`require_split_secret` (`true` when omitted), `require_measured_root`
(`false` when omitted), `attestation_ttl_secs` (60 to 86400; a value outside
is refused with `400` when the policy is written), `cert_ttl_secs` (at least
3600), and GPU fields.

There are two modes, and **registering your tenant key switches between them**:

| | Unsigned (no tenant key) | Signed (key registered with `PUT /whitelist/key`) |
|---|---|---|
| Which policy applies | the one attached to the enclave (`enclaves.policy_id`), a row the operator can change | **the one whose `mrenclave_whitelist` holds the quote's measurement** |
| An enclave no policy covers | **refused**: "no policy applies to this enclave: attach one, or sign a policy set" | **refused** |
| Two policies cover it | n/a | refused: `several signed policies list this measurement` |
| A row changed after you signed | applied as changed | **refused**, with the reason recorded |
| No signature at the epoch in force | n/a | **every attestation refused** |

A signed set covers **all** your policies at one epoch
(`occam/policy-set/ecdsa-p256/v2`, sorted by name), signed with the **same**
key as gate 2. Each policy has a digest,
`SHA-256("occam/policy/sha256/v2\0" ‖ policy)`, that you compute from **your
file**. Every measurement in it is written `len ‖ digest`; a `v1` signature
is refused. The service never hands you bytes to sign. Observed on hardware:
a pass that carried the `policy` claim, a `tcb_policy` rewritten in SQL that
was refused, and a pass again once the row was restored. The enclave views
(`list_enclaves`) name the policy that decided the last attestation in
`evaluated_policy_id` / `evaluated_policy_name`, since under a signed set
nothing is attached.

## The Attestation Result

A JWT signed with ES256, aligned with EAT (RFC 9711), issued only for an
attestation that **passed**. Its lifetime is the deciding policy's
`attestation_ttl_secs`, 60 to 86400 s (a row stored before the write-time
refusal is clamped into that range), and 3600 s when the policy's row could
not be read. Read `exp`; never assume the hour. `nbf` equals `iat` in every
result. The claims a Relying Party reads:

| Claim | Meaning |
|---|---|
| `iss` | the issuer, `https://<domain>/api` by default. Read it from the discovery document |
| `aud` | an **array**. By default the issuer. `OCCAM_ATTESTATION_AUDIENCE` sets it per deployment, not per Relying Party |
| `sub`, `enclave_id`, `ueid` | the enclave |
| `tenant_id`, `region`, `tee_type` | whose, where, which TEE |
| `jti` | the id to look up in the revocation list |
| `policy_result` | `pass`. A failure produces no token. `no-policy` appears only in results from an earlier version of the service, when an enclave with no policy still passed |
| `policy_id` | the policy that decided |
| `policy` | **signed mode only**, and absent otherwise: `{id, name, digest, set_epoch, signer}`. `signer` is the RFC 7638 thumbprint of your tenant key |
| `cpu_claims` | `{tee, tcb_status, measurement, …}` - with `snp_tcb` on SEV-SNP; with `intel_tcb` and `tdx` (the registers) on TDX. **The measurement and the TCB status live here**, and at no other level |
| `enclave_encryption_key` | the enclave's encryption key (SEC1, base64url) **that its attestation quote committed to**, when the agent sent it. A share releaser wraps to this key. The service compares it with the key the enclave registered at enrolment: `/v1/attest` refuses another (`400`), and a secret release refuses a result naming another (`403`) |
| `nonce`, `eat_nonce` | a Relying Party nonce, **when one was sent** |

**`tcb_status` has three answers that matter on SEV-SNP.** `NotPublished`
is what every SEV-SNP result carries: AMD publishes no signed TCB statement.
`standard` accepts it and `strict` refuses it. `Unknown` means a status
exists and could not be fetched. That is a fault, and only `permissive`
accepts it. `UpToDate` never appears on SEV-SNP. `snp_tcb` carries the
decoded AMD levels so you can apply your own floor. The operator applies its
own with `OCCAM_SNP_MIN_TCB`, against the committed TCB: one level, or a
level per AMD processor generation (Milan, Genoa, Siena, Turin), each
generation numbering its TCB its own way. `tcb_posture.platform` names the
processor family the verifier read (`occam.snp_platform_of`).

**On TDX, `tcb_status` is Intel's verdict** - `UpToDate` on a verified
TD - computed from Intel's signed TCB info for the platform in the quote's
PCK certificate, and **`intel_tcb` says what that verdict rests on**. It names
the platform (`fmspc`, `pce_id`, `pce_svn`, `sgx_tcb_components` - Intel's
name - from the PCK certificate, and the TD's `tee_tcb_svn`), the TCB info document Intel signed (`tcb_info`: `id`,
`issue_date`, `next_update`, `tcb_evaluation_data_number`), the published
`level` the platform matched - the same match `tcb_status` was computed from -
with Intel's `status` verbatim, its `tcb_date` and its `advisory_ids`, the
TDX module's level (`tdx_module`) and the Quoting Enclave's verdict
(`qe_status`). The SDK reads both as `result.snp_tcb` and `result.intel_tcb`,
`None` when absent. Intel's verdict has no operator floor.

**Freshness.** Every report the agent sends commits to a server nonce spent
once: the first 32 bytes of `REPORT_DATA` are the SHA-256 of a 64-byte
block, `SHA256(server_nonce ‖ enclave_id)` followed by
`SHA256(encryption_pubkey)` when the agent names its key, or by 32 zero
bytes when it does not. The evidence is therefore fresh. A **Relying Party** nonce is a different thing:
`POST /v1/attest` accepts one and echoes it into `nonce`/`eat_nonce`. The
agent sends one in two cases: when it claims a share from your releaser,
which issues the nonce (`GET /nonce`) and refuses a result without it, and
for a workload that posts its own through the agent's workload socket
(`OCCAM_AGENT_SOCKET`, served only when the agent is started with it set).
The periodic results the agent obtains, the ones the
API lists, carry no nonce. See [Verify results](04-verify-results.md).

## Result signer: `okms` or `tee`

`GET /.well-known/attestation-service` says `result_signer`.

- **`okms`**. The result key is in OVHcloud KMS, and whoever holds the
  control plane's OKMS credentials, the operator included, can sign a result.
  `/.well-known/signer-evidence` answers `404`. The deployment writes `okms`
  explicitly on its api-gw pods; a process asked for `tee` outside an SEV-SNP
  guest stops at start-up instead of signing with anything else.
- **`tee`**. `api-gw`, `verifier-svc` and `policy-engine` run in measured
  SEV-SNP guests, one or more for high availability. Each guest generates its
  result key at boot and binds it into its report as
  `REPORT_DATA = SHA-512("occam/result-signer/v1\0" ‖ 0x04 ‖ X ‖ Y)`. Each
  guest has **its own key**, and all of them boot one image: **one**
  measurement for the whole decision plane. The JWKS
  lists every live guest's key, and
  `GET /.well-known/signer-evidence?kid=<kid>` serves the evidence of the
  guest that holds that key. `occam.signer_evidence.verify_signer_evidence`
  checks it with AMD's root and a measurement list **you** supply. A key
  changes at every boot of its guest. Inside the decision plane, a guest
  accepts a result signed by another guest only after verifying that guest's
  SEV-SNP report to AMD's root, with the same measurement and a
  `REPORT_DATA` that commits to the key - never on the strength of a
  database row.

## Revocation

You, for your own tenant (`OccamClient.revoke_enclave`,
`revoke_certificate`), or the operator for any tenant, revoke an **enclave**
(`POST /api/v1/enclaves/{id}/revoke`,
with one of `admin_revoked`, `tcb_out_of_date`, `tcb_revoked`,
`stale_heartbeat` or `policy_violation`) or a single **certificate**
(`POST /api/v1/pki/certificates/{serial}/revoke`; `GET /api/v1/pki/certs`
lists the issued certificates with their serials;
`DELETE /api/v1/pki/certs/{certId}` revokes the enclave whose id it is given).
What a revocation does (verified on the live service; the `503` branch is
tested, not yet seen in service):

- the enclave's outstanding results go on the revocation list, and its
  certificate stops being admitted on the mTLS path within ten seconds;
- the audit entry is written **before** the revocation: the response always
  carries `audited: true`, and when audit-svc cannot store the entry nothing
  is revoked (`503`, `OCCAM_ERR_016`);
- the revocation is **sticky to the node** (TEE type, measurement, signer and hostname): the
  node cannot enrol again (`OCCAM_ERR_010`) until an administrator calls
  `POST /api/v1/enclaves/{id}/reinstate` (`OccamClient.reinstate_enclave`);
  the revoked enclave stays revoked and the node enrols as a new one;
- a live agent hears it on its revocation stream, clears its identity and
  stops; restarted, it is refused `OCCAM_ERR_010`, exits 79 and stays
  stopped;
- it does not reach a running node a revoked credential admitted or a VM's
  open disks; `occam-share-releaser` asks the revocation lookup below before
  it answers a share, and refuses a revoked result and no answer alike
  ([what a revocation reaches](../attestation-service/how-to/revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not)).

A certificate renewal revokes the certificate it replaces with reason
`superseded`, a reason no caller may give. Two lookups are public and need
no credential:

- `GET {issuer}/.well-known/revocations/{jti}` answers `status: revoked`
  (with `revoked_at` and `reason`) or `status: not_listed`. **`not_listed`
  means this control plane has not revoked that `jti`.** It is also the
  answer for a `jti` that was never issued. It is not an endorsement.
- `GET {issuer}/.well-known/revocations/certificates/{serial}`, the same
  two words about an agent's client certificate.

The SDK makes these calls with `check_revocation(result)` and
`check_certificate_revocation(issuer, serial)`, which raise rather than
return when the service gives no answer - a 503 is "I do not know", never
"not revoked".

Deleting a revoked enclave keeps its revocations; otherwise deletion would
amount to un-revoking it. The node id a revocation sticks to is only as
strong as the hostname in it, which is the agent's own claim except on the
disk-bound node; to lock an image out whatever the node claims, sign a
policy set that no longer covers its measurement
([Bind a node's disk](09-bind-a-node-disk.md), step 7).

## Secrets, and the split secret

`PUT /api/v1/secrets/{name}` stores a value under a policy, encrypted under
your tenant's OKMS key. The enclave claims it over mTLS with its result. The
secret is released **wrapped** (ECIES P-256, AES-GCM) to the encryption key
its enrolment quote committed to - through enrolment binding v2,
`SHA256("occam/enrolment/v2\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖
encryption_pubkey)`, with a server nonce from `POST /v1/enroll/nonce` so that
a captured enrolment cannot be replayed - so only that guest can decrypt it.
A current agent also registers two post-quantum keys, an X-Wing key
(ML-KEM-768 + X25519) and an MLKEM1024-P384 key (ML-KEM-1024 + P-384): its
enrolment binding is then v4, over every key, and the secret is wrapped to
the MLKEM1024-P384 key with `secret_wrap` v3 (HPKE, HKDF-SHA384,
AES-256-GCM; `{v: 3, enc, ct}`), never v2 or v1 (deployed; a v3 release has
not yet been read back in service). An agent that registered an X-Wing key
alone (binding v3) receives `secret_wrap` v2 (HPKE, X-Wing; `{v: 2, enc,
ct}`), never v1.
Every refusal is the same `403`, with no detail.

A **split secret** is 2-of-2 XOR. You split on your machine and give oCCAM
one share (`is_share = true`). You keep the other and hand it to the enclave
only after verifying **its** result yourself, wrapped to the key the result's
`enclave_encryption_key` names. A release by oCCAM alone yields uniformly
random bytes. A policy with `require_split_secret = true`, the default for a
policy created without the field, refuses to store a whole secret. Both
halves are observed on hardware.

A **whole** secret is one the operator can read: OKMS opens your tenant's
key for the control plane without any attestation, so the decision plane's
enclave protects the verdict, not that secret. The service refuses a whole
store unless you say you accept this (`acknowledge_operator_access`). In
the image key mode `customer` (occam-sdk 1.1.0; verified on real hardware)
oCCAM stores no value at all: your releaser holds each key whole and hands it over after verifying
the cVM's result itself
([Build a cVM image, 4c](10-build-a-confidential-vm-image.md#4c-customer-mode-occam-holds-no-key)).
A cVM image's key mode is chosen per image, and the three guarantee
different things:

| What each mode guarantees | Whole | Split 2-of-2 | Customer |
|---|---|---|---|
| Memory encrypted by the chip | yes | yes | yes |
| Only the registered image gets its keys | yes | yes | yes |
| Keys handed over only after verification | yes | yes | yes |
| The operator cannot read the disk keys | no | yes | yes |
| oCCAM holds no part of the keys | no | no | yes |
| oCCAM signs a receipt for every key it hands over | yes | yes | no |
| The VM boots without a service run by the customer | yes | no | no |

In split mode the receipt covers oCCAM's share; the share your releaser
hands over has none.
A fourth mode, `okms`, in which your own OKMS releases each key carried in
the image to the attested cVM, oCCAM storing nothing and you running no
releaser, is not available yet: built and tested against a fake OKMS only,
it needs an attested release OKMS does not offer yet
([Build a cVM image](10-build-a-confidential-vm-image.md)).

## Security notes

- Each signature protects against a different party: the vendor's against a
  forged report, yours against the operator widening what you approved,
  oCCAM's (in `tee` mode, checked through its evidence) against a forged
  verdict. Drop one and the corresponding attack is open - see
  [Limits and guarantees](08-limits-and-guarantees.md#what-the-operator-can-and-cannot-do).
- `observed` measurements and `okms` signing both rest on trust in whoever
  produced them. Prefer `build` and `tee` where you can.
- `not_listed` at a revocation lookup is not an endorsement, and no answer
  is not `not_listed`.

## Related pages

- [Enrol your enclave](03-enrol-your-enclave.md): these concepts in order
- [The EAT profile](../attestation-service/reference/eat-profile.md): every
  claim, normatively
- [The attested decision plane](../attestation-service/reference/attested-decision-plane.md)
- [High availability](../attestation-service/reference/high-availability.md)

## Not yet available

- **The audit entry of a revocation naming the caller, read back live.**
  Built and deployed; read back live only for the automatic revocation of a
  stale enclave (an `enclave.revoked` entry by
  `enrollment-svc:stale-revocation`), not for a revocation through the API.
  Tracked in the
  [capability matrix](../as-built/capability-matrix.md)
  (*Revocation attribution and audit*).
- **The `503 OCCAM_ERR_016` refusal seen in service.** Every audited action
  writes its entry first and does nothing without it; that branch is tested,
  and no outage of audit-svc has yet been seen refusing an action. Tracked in
  the [capability matrix](../as-built/capability-matrix.md).
- **Two refusals of the decision plane seen in service**: a result signed by
  a decision-plane key listed without verified evidence, and a key column
  rewritten outside the signed chain. Both are tested and deployed; the
  accepting path is verified in service.
