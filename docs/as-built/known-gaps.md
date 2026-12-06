---
title: "As-built - known gaps"
excerpt: "What is still open, in dependency order, with the current state first"
updated: 2026-12-05
status: built
---

# Known gaps

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

Ordered by **dependency**, not by severity: each step makes the next one
verifiable. Every entry states the current state first. What is closed is not
listed here - it is in [what works today](what-works-today.md) with the
evidence behind it.

**In production** (signed tag
`occam-v1.2.0`): every blocking item of the service's closure list is closed
or accepted. The residuals of the fix that authenticates a released key: the
refusal of a substituted key is held by tests only, a cK8S node's first claim
takes any signed value for its image, an older `/data` copy restores an older
floor, and images built before that fix are not protected. They are said to a
customer before it puts a workload on the service.

## Open, in one place

| Open | Step |
|---|---|
| The Terraform provider's `auto_revoke_stale_after_secs` and `force_stale_revocation`, never run against the service | 06 |
| Written or deployed, not yet observed: a TDX enrolment refused `400 OCCAM_ERR_008` or `503` (deployed); a customer-key releaser reading the release log again on a measurement it does not yet accept (written and tested, the running releasers not restarted on it); the release log required by a releaser on a customer's own machine, by the disk-bound node's releaser, or with a minimum statement age (observed so far: the demonstration's customer-key releasers accept the decision plane the log names, and refused one the published log did not name yet); the public demonstration page still reading its `#measurement=` link | 03, 08 |
| Fixes of an internal logic security review, deployed and not yet read back in service: the monitoring credentials, the v1 secret wrap, the audit key rotation, the image digest, and one database role and one internal token per service (observed: the shared token refused; the former shared role is still the database's owner, with its privileges); four code-quality fixes deployed, their effect not provoked (a database fault while the attestation nonce is spent answered `503`, not `403`; the KMS key registry; a graceful stop, so that a deploy does not cut attestations in flight; retry jitter); a pod's refused secret audited `admitted` by the agent (fixed and deployed, a refused entry not yet read) | 06 |
| The Intel TDX test host runs Ubuntu 25.10, out of support since July 2026; powering off a TD that held GPUs leaves its VM in the kernel, the GPUs freed only by a host reboot | 05 |
| Hybrid post-quantum key agreement: `secret_wrap` v2 and the confidential inference channel in HPKE X-Wing (ML-KEM-768 + X25519) deployed (the inference channel moved to MLKEM1024-P384, HKDF-SHA384, AES-256-GCM, deployed in the SDK and the demo page, its gateway in no image yet, the inference images to rebuild), the reference VMs' agents registering an X-Wing key; no v2 release read back yet, no inference gateway deployed, so no X-Wing inference exchange observed; hybrid TLS `X25519MLKEM768` offered first at the service's ingress and by the services' own TLS (both observed; a classical client is served in X25519; the agent's handshake through the ingress not observed); ML-KEM-1024 (MLKEM1024-P384: `secret_wrap` v3 to a fourth agent key, `SecP384r1MLKEM1024` at the ingress) deployed, no v3 release and no ML-KEM-1024 handshake observed yet; the services' and the agent's own TLS stay at ML-KEM-768 until their TLS library offers the 1024 hybrid; cK8S node to node traffic (WireGuard) is X25519 with a post-quantum preshared key between each pair of nodes, built into the demonstration cluster's rebuilt node pools, the preshared key itself not yet observed on a node; signatures and AES-256 at rest classical by design | 14 |
| A cVM's `/data` rolled back, swapped between two cVMs of one image, or a whole cVM cloned: none detected (every cVM of an image shares `<id>-data`, dm-integrity authenticates sectors and not their age); a rollback also puts back a cK8S node's epoch floor (an accepted residual). Not designed: a monotonic counter kept off the host | 08 |
| No CI, by design: every Rust change waits for a Linux build and test pass | 01 |
| The internal token names no service and no tenant; a bootstrap token is not bound to a `node_id` | 02 |
| Intel TDX: the ACPI and kernel/initrd digests of a TD measurement computed from the image are the caller's; a variable store on the guest's ESP, Secure Boot and RTMR3 not modelled; one OVMF build and one QEMU version measured; no version-5 quote from a TD of ours (accepted); no Intel operator floor | 03, 05 |
| Cloud Hypervisor (SEV-SNP): observed for one image on one host; the stage0 firmware's build not reproduced on a second machine; snapshots refused; `occam-image build` computes QEMU measurements only | 05 |
| EAR output; the result lifetime not carried in the signed evaluation | 04 |
| GPU, end to end: the CC and devtools mode not enforced by the policy, though a devtools GPU has been observed refused by the comparison of its measurements with NVIDIA's RIMs, by NRAS (route A) and by the service's own RIMs (route B) (`gpu_evidence_unverified`, the weights locked); no `SEV_SNP_WITH_NVIDIA_GPU` enclave, route B in air-gap mode not observed, confidential inference end to end not observed, no signed release statement | 05 |
| The revocation stream not watched delivering to the dashboard; no HA; plaintext `_enc` rows re-sealed at start-up (deployed, not observed) | 06 |
| The OpenAPI document is generated from a mirror and field names are not compared | 07 |
| CoRIM / CoSERV; receipts or a transparency log for results | 08 |
| Automatic revocation: a tenant's opt-in revocation of enclaves left `stale` too long observed revoking, its hold-back not yet; vendor TCB advisories read daily by the operator's bulletin watch, which only proposes: a person approves a bulletin in the Vulnerabilities tab (deployed, not yet observed), the control plane prepares the baseline's revision, the operator commits and deploys it, and raises the floor | 08 |
| The signing-key fingerprint has no channel; nobody else has rebuilt the package | 09 |
| dpkg and measured boot both place the agent binary: the installer and the package refuse on a measured-boot guest (observed); a guard against the honest mistake, not a control | 10 |
| Measured images regenerated rather than kept (except the disk-bound node) | 11 |
| Service credentials arrive by environment, not by attestation | 12 |
| Improvements I1-I5 | 13 |
| Built and deployed, not yet observed on a live system | 14 |
| Purging the history erased the evidence of the purge, and the refusals first: deployed, a purge's own record not read back live | 16 |
| The first internal audit: what its deployed fixes leave | 18 |
| An availability figure | 14 |
| The second internal audit: its fixes observed but three (an agent surviving a `401` burst held by tests only, two type refusals deployed and not observed) | 21 |
| Doc and code contradictions: the pages are corrected; what remains in code comments, the SDK and tools | 22 |
| `occam-image`: `/data` re-keying exists in the guest init only; a policy revoked refusing the keys at boot not observed, nor on TDX two TDs of one image at once | 21, 22 |
| Audit entries in the first details format (`details_format = 1`) still cost one OKMS call each to read and are not re-sealed, by design; the CSV export lists them unopened | 20 |

## 02 - Close the open doors

**Current state.** The mock KMS is out of release builds, the export stubs
refuse, the internal services require a bearer, the SSE stream is filtered per
tenant, and bootstrap tokens carry `exp` and a `jti` spent once. The
client-certificate headers are believed only from a trusted address that
presents the ingress's client certificate (CN `occam-ingress-proxy`;
observed), and `x-client-cert-cn` not at all (deployed: only
`ssl-client-verify: SUCCESS` asserts a certificate). What remains:

- **Internal token.** `OCCAM_INTERNAL_TOKEN` proves the caller is a
  control-plane service, not which one, and carries no tenant: policy-engine
  takes the tenant from `X-Tenant-Id`. Per-service mTLS is the fix (step 06).
- **The agent identity is a header from a proxy.** The host's root, which
  reads every Secret and so the ingress certificate's key, can still assert
  one. Terminating mTLS in api-gw is improvement I2.
- **Bootstrap tokens** are not bound to a `node_id`
  (`enrollment-svc/src/enrollment.rs`).

## 03 - Implement verification, with real vectors

**Current state.** SEV-SNP verification is complete and measured. TDX is
verified through the deployed control plane on the TD measurement over MRTD
and RTMR0-2 (observed, Intel's verdict `UpToDate`), and that value can be
computed from the image (`source = build`, observed). Intel SGX is not
supported. Open:

- **The TD measurement computed from the image** takes the ACPI digests and
  the kernel/initrd digests from the caller (as SEV-SNP's kernel/initrd
  digests are); a variable store persisted on the guest's ESP (`NvVars` with
  boot options) moves RTMR0 and is not supported by `/compute`; a firmware
  with Secure Boot enabled and RTMR3 are not modelled; one OVMF build and one
  QEMU version are measured (Ubuntu 25.10's).
- **Intel vectors.** TDX quote version 5 (body type 3) is read by the
  deployed verifier, proven on two genuine quotes published by others; no
  version-5 quote of a TD of ours has been seen, and no host available to
  the project can produce one: accepted. Body
  types 2 and 4 are refused, no genuine quote of either having been found.
- **An Intel operator floor is deliberately not written.** The PCK
  certificate's SGX extension (Intel's PKI, used by TDX) carries enough for
  one, but Intel's path refuses `Unknown` unconditionally, so such a floor
  could never bite. It becomes worth writing when the product decides an
  Intel attestation may pass on an operator floor rather than a manufacturer
  verdict.
- **Intel's `UpToDate` is not "current".** The deployed verifier reads
  Intel's standard TCB info for `tcb_status`, which lags the evaluation
  Intel publishes early (`update=early`): a TD can be `UpToDate` there while
  the early feed lists advisories its platform is below. The TDX posture,
  judged like SEV-SNP's against the baseline's Intel entries (taken from the
  early feed), is deployed and observed: a TD shown `behind` beside Intel's
  `UpToDate`, then, after its host's BIOS update and the platform's
  re-registration with Intel, a test TD relaunched on that host judged
  `current`, no Intel advisory `behind`. What stays: `tcb_status` is Intel's
  word from the standard feed, and `standard` and `strict` still decide on
  it; a policy or a Relying Party that wants the early feed's verdict asks
  for the posture (`require_tcb_posture`, advisories in a policy). The
  service's own TDX host is current against the baseline; a TD launched
  before a host update stays `behind` until relaunched.
- **A changed policy default reaches new rows only.** `policies` records no
  provenance for its columns, so a row that inherited an old default cannot be
  told from one an administrator chose, and a default change is never applied
  to existing tenants.

## 04 - Ship the product's output

**Current state.** X.509 issuance, the Attestation Result with `nbf`, the
EAT profile at `/eat/profile/v2` (v1 still served, as superseded; v3 for a
composite GPU result), the policy's lifetime (refused at write outside
60..86400) and the `jti` revocation lookup exist. Open:

- **The result lifetime on the signed path** is re-read from the `policies`
  row rather than carried in the signed evaluation.
- **An output aligned with `draft-ietf-rats-ear-04`.** Say "aligned with the
  draft", never "EAR compliant": it is not an RFC.

## 05 - Connect the hardware

**Current state.** SEV-SNP runs on real hardware through configfs-tsm, on the
control-plane host itself; a TD on an Intel TDX host enrols and attests
through the deployed control plane (observed). The agent
runs as `occam` with `CAP_DAC_OVERRIDE` and
`ReadWritePaths=/sys/kernel/config` (`pkg/occam-agent.service`). Enrolment
carries a server nonce (deployed and observed spending); its
`403` on a replayed nonce and `400` on an expired one are not yet observed,
and the nonce binds a moment, not a node (the operator holds the key the
nonces are tagged with). Open:

- **TDX.** `provision-tenant.sh` still writes SEV-SNP-only policies; Intel's
  verdict has no operator floor (§03). The Intel TDX test host runs Ubuntu
  25.10, out of support since July 2026.
- **The `SNP_GET_REPORT` ioctl** is not implemented, so a kernel without
  configfs-tsm fails rather than degrades; `SNP_GET_DERIVED_KEY` (sealing) is
  not offered by configfs-tsm at all.
- **GPU, end to end.** On an NVIDIA HGX B300 host a composite
  `TDX_WITH_NVIDIA_GPU` attestation passes (observed: eight B300 verified by
  NVIDIA's NRAS, the result under EAT profile v3, a policy's signed GPU part
  accepting it, the ready state set by the agent's root helper). Also
  observed: route B (this service's own RIM, OCSP and measurement checks)
  verified the eight GPUs; a VBIOS off a policy's list was refused
  `gpu_requirement_not_met`; NRAS cut was answered `503 OCCAM_ERR_012`; a
  GPU image built with `occam-image`, its TD measurement `source = build`,
  released its weights key on GPU evidence. `AMD_MI300X` and
  `NVIDIA_B300_CC` stay refused (`tee_type_refused`). What stays open: no
  `SEV_SNP_WITH_NVIDIA_GPU` enclave; the CC and devtools mode not enforced by
  the policy, a devtools GPU refused by its measurements' comparison with
  NVIDIA's RIMs only, under route A and route B (observed); route B in
  air-gap mode; confidential inference end to end (vLLM 0.32.0 computes
  wrong on the B300's sm_103); powering off a TD that held the GPUs leaves
  its VM in the kernel, the GPUs freed only by a host reboot.
- **Cloud Hypervisor (SEV-SNP).** Its launch measurement is computed by the
  service and was observed for one image on one host, `require_measured_root`
  in force; the stage0 firmware's build is not yet reproduced on a second
  machine, a snapshot is refused by Cloud Hypervisor under SEV-SNP, and
  `occam-image build` computes QEMU measurements only (the image is
  registered for Cloud Hypervisor through the SDK's `compute_measurement`).

## 06 - Make it operable

**Current state.** A single-node deployment in one command, measured on a clean
install; `/readyz` checks the database in every service and three metrics
are fed. Open:

- **The revocation stream** is observed delivering to a tenant-scoped reader
  through the ingress and to a live agent. Its arrival in the
  **dashboard** has not been watched.
- **High availability.** Everything runs with one replica
  (`06-deploy.sh` overrides `values.eu-west-gra.yaml` with `--set`), no
  HPA, one CNPG instance on `local-path` storage (the chart's default of
  three, on the same storage, is overridden by `--set database.instances=1`),
  Keycloak one replica without a PDB, and `k3s ctr images import` forbids
  multi-node. Only the decision plane has two instances.
- **A compromise rotation of the regional root never run**: a planned
  rotation has been carried through (agents renewed under the new root, the
  old one untrusted at its horizon, observed); `retire` answering `200`
  during an overlap is held by tests only.
- **Terraform.** `okms` builds the product's key
  names; the configuration and its three modules pass `terraform validate`
  (Terraform 1.16.5) and have never been planned or applied, and the scripted
  deployment does not use them. The Terraform provider's acceptance test
  passed against the live control plane; `occam_tenant`'s
  `auto_revoke_stale_after_secs` and `force_stale_revocation` have no case in
  it and have not run against the service.
- **Schema.** One file and its ConfigMap copy, held together by a drift
  check and checked against a live database by a convergence check.
  Plaintext rows in `_enc` columns from before encryption are re-sealed at
  start-up, each audited per tenant first (deployed, not observed).
- **The fixes of an internal logic security review** (monitoring
  credentials, the v1 secret wrap, the audit key rotation, per-service
  database roles and tokens, the image digest), deployed and not yet read
  back in service, and four code-quality fixes deployed, their effect not
  provoked: the table above lists them.

## 07 - Realign the prose with the code

- **OpenAPI from the handlers.** `gen-openapi.py` generates the document
  from a Python mirror of the structs (78 paths, 93 operations at the last
  count); the
  conformance suite compares paths, enums, defaults and the absence of secrets,
  **not field names**.
- **Doc-comments** are to be read against the code on every change; they are
  the ones a reviewer trusts.

## 08 - Close the product loop

**Current state.** Conditional secret release, the 2-of-2 split, the
quote-bound key, the committed-key comparison, the certificate listing and
retention sweep, and the disk-bound node are measured; `tee` is the default
result signer. Open:

- **The refusal of a bearer asking for its own key** is covered by offline
  releaser cases only, not demonstrated against a live guest.
- **Every deploy moves the decision plane's measurement**, and every customer
  share releaser pins it: a releaser pinned to the old value refuses the
  guests' evidence until its customer re-pins it. The release log and
  `--release-key`/`--release-log` are in use: the demonstration's
  customer-key releasers, pinned to no measurement, accept the decision
  plane the log names, and refused one the published log did not name yet
  (both observed). Not yet observed: a releaser on a customer's own
  machine, the disk-bound node's releaser (it does not pass the options),
  and `--min-statement-age`; the public demonstration page still reads its
  `#measurement=` link. A customer-key releaser reading the log again on a
  measurement it does not yet accept is written and tested, the running
  releasers not restarted on it.
- **Automatic revocation.** A tenant's opt-in revocation of its enclaves
  left `stale` too long is deployed and was observed revoking; its hold-back (nothing revoked while no enclave of any tenant
  has been heard in ten minutes) is not yet observed
  ([Revoke an enclave](../attestation-service/how-to/revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in)).
  Vendor TCB advisories are read daily by the operator's bulletin watch and
  shown with the enclaves they make vulnerable in the Vulnerabilities tab
  (deployed, not yet observed); nothing revokes on one, and a
  bulletin moves a verdict only once the baseline revision holding it is
  deployed.
- **Reference-value distribution**: consume CoRIM, distribute through a
  CoSERV-style endpoint.
- **Receipts / a transparency log** for results (phase 5 of the decision
  plane).
- **The disk-bound node** is opt-in; has no offline mode (every boot needs the
  control plane and the share releaser); does not detect a rollback of old
  `/data` sectors (dm-integrity authenticates sectors, not freshness); rotation
  replaces the LUKS2 key slot, not the volume key, and while it is open the
  tenant's machine holds both shares of the next key.
- **A cVM image's `/data` has no freshness either** (stated in one place in
  [Limitations](../attestation-service/reference/limitations.md#what-a-cvm-image-does-not-protect)):
  the host can put back an earlier `data.img`, give one cVM another's (every
  cVM of an image is released the same `<id>-data`), or clone a whole cVM and
  boot it as often as the credential's `max_nodes` and a releaser allow. A
  cK8S node's epoch floor of its signed secrets lives on `/data` and goes
  back with it (an accepted residual). Closing it needs a
  monotonic counter kept off the host, checked at each boot by oCCAM or, in
  customer mode, by the customer's releaser: not designed.

## 09 - The two ends of the supply chain that are still ours alone

- **The signing-key fingerprint has no channel.** `--signing-key-sha256` makes
  the `okms` package check real; the fingerprint is printed by
  `06-deploy.sh` and kept in `.env`, which works for an
  operator and not for a customer, and the pin is optional. Closing it:
  publish the fingerprint away from the download origin, then make the pin
  mandatory.
- **Nobody else has rebuilt the package.** The `.deb` rebuilt byte-identical on
  one machine (measured): repeatable, not reproduced.
  `verify-deb-reproducible.sh` and `.buildinfo` are what a second builder
  needs; both, with the sources of each deployed version, are in the public
  `occam-transparency` repository (`https://github.com/ovh/occam-transparency`).
- **The installer's `reproducible` check, observed against the control
  plane, not run through the installer**: the package served by the control plane and its `.buildinfo`, fetched from the addresses that mode reads, rebuilt identical by the tool it runs (`verify-deb-reproducible.sh`); the installer itself, which installs the agent, was not run for it.
  The installer refuses `--verify sigstore`, no version having ever been
  published with a Sigstore bundle. What stops a substituted agent is the
  launch measurement.

## 10 - dpkg and measured boot both place the agent binary

`build-measured-initrd.sh` puts the agent in the initrd and a `local-bottom`
hook copies it over `/usr/bin/occam-agent`; `install.sh` installs a
`.deb` that writes the same path, so a package install on a measured-boot
guest would run the package's binary until the next reboot.

**Current state**: the hook copies the initrd's record to
`/run/occam-measured-boot`, a marker of **this boot**, and
`install.sh` and the package's `preinst` refuse when it exists.
Observed on a measured-boot guest: the served installer refused before
`check_os`, the `preinst` run alone refused, nothing changed. To install or
reconfigure the agent on such a guest: boot the disk without the measured
kernel and initrd, install, then boot measured again.

**What it does not do.** An initrd built before this guard writes no marker,
so its boot is not recognised until it is rebuilt. It is a guard against the
honest mistake, not a control: root can delete the marker.

## 11 - A measured image must be kept, not remade

`source = build` is worth something only for a fixed artefact. The qcow2 agent
guest regenerates its base initrd with `update-initramfs` on each install, so
its measurement changes with every rebuild and `register-image.sh` must be
re-run.

- **The disk-bound node is a fixed artefact**: two builds gave the same
  measurement (measured); not re-run since later agent changes, each of
  which moves the node's measurement.
- **An `occam-image` build is a fixed artefact**: two split-key builds gave
  the same image id, root hash, initramfs and measurement (measured). No
  second builder machine has reproduced one.
- **The decision-plane initramfs** is reproduced on one machine only: the
  deploy builds it from the commit's reproducible binaries and a nightly gate
  compared the deployed archive equal to its own rebuild (observed); no
  second machine has rebuilt it, and the Ubuntu inputs are recorded, not
  pinned. Its three binaries rebuild from the public sources of each
  deployed version (`occam-transparency`, tag `dp-` and the measurement's
  first 12 hex). Its launch bundle is published by every deploy under Object Lock
  and its measurement has been recomputed from the published files on
  another machine (observed).
- **What closing it takes:** publish kernel and initrd as artefacts of an
  image build and boot those.

## 12 - Credentials by attestation, not by environment

**Current state.** The whitelist is authenticated twice (gate 1, oCCAM's MAC;
gate 2, the tenant's signature) and the policies are signed by the tenant, so
an enclaved decision plane no longer reads a forged file. The decision-plane
guest receives the operator's credentials on an unmeasured disk, by design,
and its measured `/init` exports only names on a measured allowlist and
refuses to boot on any other. Open:

- `DATABASE_URL` and `KMS_ENDPOINT` still arrive as environment, from the
  operator. Obtaining them on attestation is circular - it is what oCCAM does
  for its customers - and has to be broken deliberately: either OKMS gates a
  release on evidence (unknown, improvement I3) or a small bootstrap holder
  does it and its compromise is written down as accepted.
- `DP_MAX_GUESTS` caps the decision plane at two guests by default (the
  current SEV-SNP host reports 1006 SNP ASIDs).

**What an enclaved decision plane buys**: it resists an operator who reads
process memory, substitutes a binary or signs a result with the service's KMS
credentials (measured), and, with both gates and signed policies, one who
rewrites the whitelist or a policy in the database. It does **not** resist one
who changes which tenant an enclave belongs to, asserts an agent identity at
the ingress, mints an agent certificate, or controls the clock.

## 13 - Improvements recorded when phase 3 closed

Phase 3 of the attested decision plane closed at tenant-signed policies, by
decision. The rest is recorded, **not scheduled**:

| # | Improvement | What it closes | What stands in the way |
|---|---|---|---|
| I1 | Enrolment and a CA born in the guest | The operator minting an agent certificate for an enclave id | A CA that changes at every boot, or a CA key sealed with `SNP_GET_DERIVED_KEY`, which configfs-tsm does not offer |
| I2 | mTLS terminated in the guest | The proxy asserting an identity (`OCCAM_TRUSTED_PROXIES`) | A second host name and certificate; worth nothing without I1 |
| I3 | The guest's result key in OKMS, released only on attestation | A key that changes at every boot and must be re-pinned | Unknown whether OKMS offers attestation-gated release |
| I4 | The tenant's policy key in the tenant's own KMS | A private key in a PEM file - on the tenant's own machine, or on the SEV-SNP host for the disk-bound node | `sign-whitelist.py` and the SDK signing through a KMS that is never the operator's OKMS |
| I5 | Secret release under a signed policy, refusal exercised | A rule seen accepting (the disk-bound release, measured) and never seen refusing | One run: a result whose `policy` claim is not the secret's policy, answered 403 |
| I6 | Enclave revocation sticky per node - **closed** (deployed and observed) | A revoked node that reboots enrolling as a new enclave | What it does not reach: it is as strong as the node id (the hostname is the agent's own claim, measured only on the disk-bound node), and an `occam-image` cVM draws a new node name at every boot, so for it revoking the enclave stops the current boot and withdrawing the measurement or retiring the policy keeps the image out ([Revoke an enclave](../attestation-service/how-to/revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not)) |

The detail and the decisions D1-D5 are in
[the attested decision plane](../attestation-service/reference/attested-decision-plane.md).

## 14 - Built and deployed, not yet observed

Each of these is compiled, tested and in the deployed build,
and has not been watched doing its job on a live system. What has been
observed since is listed in [what works today](what-works-today.md) and no
longer here; every planned observation sequence has been run. The dashboard's receipt of a revocation
event is not among them (§06):

| Item | What observing it takes |
|---|---|
| Result lifetime from `attestation_ttl_secs` | A result issued under a policy with a non-default lifetime, `exp - iat` read |
| Tenant hardening report | Read live (the deployment's own tenant hardened, nothing missing); the five sections not yet checked one by one |
| Availability | The probe runs on the control-plane host; no figure published yet |
| A result signed by a listed decision-plane key without evidence, refused (an internal audit's fix, deployed) | A row planted in `decision_plane_signers` with a key no guest's report commits to, and a result signed by it refused by a guest |
| A rewritten `tenants.whitelist_pubkey`, refused (an internal audit's fix, deployed) | The column changed in PostgreSQL, the next enrolment of the tenant refused because it no longer equals the end of `whitelist_keys` |
| A GPU-only quote refused, and a `tee_type` other than the enclave's refused `400` (an internal audit's fix, deployed) | An enrolment or attestation under a refused type answered with the refusal's reason; the discovery document's `tee_types_refused` is observed |
| The opt-in stale revocation's hold-back (its revocation observed) | Every enclave of the deployment silent for ten minutes while one is due, and nothing revoked: an outage not yet provoked, by choice |

## 16 - Purging the history erased the evidence of the purge, and the refusals first: deployed

**Current state.** Deployed: both purges (`DELETE
/attestations`, `DELETE /audit`) write their entry first, once per tenant
whose rows went, under that tenant; audit-svc never deletes
`audit.logs_purged` nor `attestation.records_purged`; `DELETE /attestations`
keeps refusals of the last 7 days and reports `retained_refusals`.

| Item | What closing it takes |
|---|---|
| Seen live | A purge of each kind, then its `audit.logs_purged` / `attestation.records_purged` row read from `audit_log` under the tenant, surviving a second audit purge; a refusal surviving an attestation purge |

## 18 - An earlier audit: what its fixes leave

A read-only internal audit found 26 defects; all are fixed and deployed (the
CHANGELOG lists them). What the fixes leave open:

| Item | What closing it takes |
|---|---|
| Observed live | An agent certificate refused on `/api/v1`, a chain verification with `from_seq` |
| The audit chain before the fix | Entries written before the fix stay unverifiable, and nothing can re-MAC them honestly; verification of a tenant's chain is meaningful from its first new entry, and `POST /audit/verify?from_seq=<n>` walks from there |
| A chain after a purge | A purged tenant's chain reads `broken` at its first surviving entry unless walked with `from_seq`, which says it did not look further back |
| Re-enrolment is bound to a name | A re-issue is decided by the node id the agent declares, so two machines sharing one supersede each other. Binding a re-issue to proof of the previous key is not done, because a restarted agent holds no key |
| A 401 to a revoked agent is opaque | The gateway does not tell a revoked agent it is revoked, by design; the agent stops after three consecutive `401`s spanning at least 300 s (§21) |

## 20 - Audit entries in the first details format stay slow to read

**Current state.** Audit details are sealed under a per-tenant audit data
key and an OKMS `429` is retried (deployed and observed). The entries written
in the first format (`details_format = 1`) are not re-sealed: the chain MAC
covers `details_enc` as stored, and they are not migrated, by design (a fresh
install has none). Each still costs one OKMS `decrypt` to read;
`GET /api/v1/audit` opens them, and `export.csv` lists them unopened with the
fixed text `legacy-format-1: details not exported` and counts them. They
leave only with an explicit audit purge. Not yet observed: `POST
/api/v1/audit/verify` over the mixed trail.

## 21 - An internal audit: what is observed and what is not

A full read-only internal audit found high findings; each one the table below
calls fixed is deployed, and its fix was checked on the deployment. This is what
remains of each.

| Finding | State | Still open |
|---|---|---|
| A release accepted any key listed in `decision_plane_signers` | **observed**: one measurement for every guest; a peer's key admitted only after its SEV-SNP report is verified to AMD's root with the same measurement and `REPORT_DATA` bound to the key | A result signed by a listed key without evidence, refused (§14) |
| Gate 2's key was an ordinary column | **observed**: the key is the end of `whitelist_keys`, an INSERT-only signed chain | A rewritten column refused (§14) |
| Three transient `401`s stopped agents | **closed**, a residual accepted; the `503` on an unreachable database observed | An agent surviving a `401` burst: not provocable here, held by tests, accepted so |
| The guests trusted the whole host as mTLS proxy | **observed**: headers believed only from a peer presenting the ingress's client certificate and from a trusted address | The host's root reads every Secret, the proxy's key included; mTLS in the guest is improvement I2 (§13) |
| A tenant CA key rotated under a stored certificate | **observed**: `409` for every key family; a tenant CA rotates through `POST /api/v1/pki/rotate` (observed) | A tenant's own caller refused past two retired keys not watched |
| A GPU-only type was reachable and bound no nonce | **discovery observed** (`tee_types_refused`); the refusals deployed, not observed | Those two refusals live (§14) |

The audit's medium and low findings are **not re-verified here** one by
one. Among them: the tenant at enrolment
was the client's `X-Tenant-Id` header for a tenant that did not require an
enrolment credential, until the cutover of 2026-12-01T00:00Z (since then
every tenant requires one, and an agent without one is refused `400
OCCAM_ERR_001` "Quote verification failed", a message that does not name
the missing credential); `audit_log` admits the purge's `DELETE` and
its chain has no external anchor (capability matrix, *Audit log append-only*
and *Audit chain*).

**`occam-image`, not observed or not built** (the image builder was outside
the audit; its state is the capability matrix's row): a revoked policy
refusing the keys at boot, two TDs of one image at once and the printed
systemd unit; re-keying `/data` (§22); profiles are unsigned, and the SEV-SNP
firmware is the operator's own build - served by the control plane and
checked by its SHA-256, never rebuilt independently.

## 22 - Contradictions between the documentation and the code

Found while the product documentation was rewritten, each checked in the
code. The product pages are corrected; what remains lies in
code, tools or files that pass did not edit:

| Where | Says | Does |
|---|---|---|
| `image-init.sh` | re-keys `/data` from an optional `<id>-data-next` secret "when the builder enables rotation" | `build.py` never provisions it and `occam-image` has no rotate command: the capability exists in the guest init only |
| api-gw, the revocation reason | (earlier pages: an unknown reason refused `400` like `superseded`) | only `superseded` gets the explicit `400` `OCCAM_ERR_014`; a value outside the enum fails JSON deserialisation with axum's default `422` - api-gw has no custom JSON rejection, so it is not a structured oCCAM error |

## Closed since, see CHANGELOG

Kept only so that links into this page still resolve.

### 19 - Measurements compared on 32 of 48 bytes: closed

Deployed and observed: the whitelist and the policies compare all
48 bytes of a SEV-SNP or TDX measurement since
([what works today](what-works-today.md)).

## Go further

- [Capability matrix](capability-matrix.md) - the file behind each gap
- [What works today](what-works-today.md) - what is closed, and how far it
  is proven
