---
title: "oCCAM - Limitations"
excerpt: "What the service does not do, stated plainly"
updated: 2026-12-03
status: built
---

# Limitations

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

Written down because a limitation a customer discovers is worse than one
they read about.

Everything on this page is read from the code and from the observations
recorded in the as-built set. It is deliberately blunt, and it should be read
before any design decision that depends on oCCAM. Per-capability detail, with
the file behind each claim, is in
[the capability matrix](../../as-built/capability-matrix.md).

## Before you start

- Each section names a limitation, why it exists and what to do about it.
  Where a limitation has a workaround, the linked page gives the commands.
- "Observed" means seen on real hardware in a deployed control plane;
  "deployed" means running, not yet watched doing the thing named.
- What the service does do is in [Architecture](architecture.md); what the
  operator can still do is in
  [Trusting the verifier](trusting-the-verifier.md).

## What the service attests

**AMD SEV-SNP and Intel TDX, on real hardware, end to end; nothing else.**
Observed on an EPYC 9135 Turin: a guest enrols, produces an SNP
report (versions up to 5), has it verified against a VCEK fetched from AMD
KDS and validated to the pinned AMD root, spends a server nonce, is judged
against its tenant's policy, receives a signed Attestation Result, and
obtains a secret wrapped to the key its enrolment quote committed to.
Observed on a Xeon Gold 6542Y: a TD (debug off) runs the agent,
enrols and attests every minute on its TD measurement,
`SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`, with Intel's
TCB verdict `UpToDate` and no Intel subscription key. What TDX does not do:

- **A TD booted from its own disk changes measurement at its next reboot**
  onto a kernel its own updates installed (observed: a newer kernel installed
  while the old one ran). Boot the kernel and initrd from the host
  (measured direct boot) so the measurement is the one you registered.
- **A TDX value computed by the service rests on the caller's digests.**
  `POST /enclaves/mrenclaves/compute?tee_type=TDX` (observed: a real TD's
  value computed and stored `source = build`) takes the ACPI digests and the
  kernel/initrd digests from the caller, as SEV-SNP's kernel/initrd digests
  are. A variable store persisted on the guest's ESP (`NvVars` with boot
  options) moves RTMR0 and is not supported; one OVMF build and one QEMU
  version are measured (Ubuntu 25.10's).
- **Version-5 quotes (TDX 1.5) are proven on published quotes only** - a TD
  whose TDX module was updated under it, or with a service TD bound, produces
  one. The service reads body type 3 (a TD report 1.5), accepted in its
  tests on two genuine quotes published by others; no version-5 quote from
  a TD of this service's own has been seen. Other body types and a bound
  service TD stay refused.
- **Intel's verdict has no operator floor**: only `UpToDate` and
  `SwHardeningNeeded` pass, and nothing lets an operator demand more.
- **`UpToDate` is Intel's standard feed, which lags.** The verifier reads
  Intel's standard TCB information; Intel publishes new levels first in its
  early one, so a platform the standard feed calls `UpToDate` can be below
  advisories Intel has already published. The firmware posture is where
  that shows: a TDX result's `cpu_claims.tcb_posture` is judged like
  SEV-SNP's, against the baseline's Intel entries (read from the early
  feed), and a policy's `tcb_posture_required` holds it; an FMSPC the
  baseline does not cover is `unknown`. Such a platform is brought up to
  the baseline by the BIOS update and re-registration of
  [Check and prepare a server](../how-to/check-and-prepare-a-server.md#what-it-checks).
- **Observed on few machines**, not a fleet. A TDX host whose QCNL points
  at Intel PCS directly is supported by Intel for testing only; production
  needs a PCCS, which needs an Intel PCS subscription key.
- **A TDX host's QGS stops producing quotes seven days after it starts**:
  when its cached PCK certificate expires it asks Intel PCS again with a
  zero PPID, which is refused, and every TD's quote is empty until `qgsd`
  restarts (measured). A watchdog that restarts it within a minute of the
  first failed quote is provided for the host; the cause stays.
- **The decision plane runs on AMD SEV-SNP only, by design**: TDX workloads
  are attested by it like SEV-SNP ones. No TDX disk-bound node. A TD with
  eight NVIDIA B300 has been attested as `TDX_WITH_NVIDIA_GPU` (observed,
  [CPU + GPU](#cpu--gpu)). A TDX cVM is observed with a whole key and with
  a split key and its enrolment credential; see below.

**Intel SGX is not supported**: no SGX verifier, no `SGX` TEE type, no agent
path. Intel's PKI that TDX needs (the Intel SGX Root CA, PCK certificates)
stays.

**The pinned roots have not been compared out of band.** The AMD ARKs and
the Intel SGX Root CA compiled into verifier-svc were downloaded from AMD and
Intel over HTTPS, and nobody has yet compared them with a fingerprint the
manufacturers publish through another channel. The SDK carries the ARKs'
public-key hashes (`occam.signer_evidence.AMD_ARK_SPKI_SHA256`) for a Relying
Party that makes that comparison itself. See [Keys and trust](keys-and-trust.md).

**A GPU is attested only inside a composite type, and that path has been
observed on one host.** A GPU-only TEE type (`NVIDIA_B300_CC`) and
`AMD_MI300X` are refused. The two composite types are admitted with every
GPU verified by NVIDIA's NRAS; a composite CPU+GPU attestation has passed
(observed: a TD with eight B300, Intel TDX). Observed on the same host:
this service's own GPU verification (route B), a policy's GPU part refusing
a VBIOS off its list, and a GPU image built with `occam-image` whose weights
key was released on GPU evidence. Not observed: a `SEV_SNP_WITH_NVIDIA_GPU`
enclave, route B in air-gap mode, and the GPUs' CC and devtools mode
enforced by the policy (a devtools GPU is refused by route A (NRAS) and by
route B, its measurements differing from NVIDIA's RIMs, observed). See
[CPU + GPU](#cpu--gpu).

## The attested decision plane and signed policies

Both are observed on hardware. What they do **not** do:

- **`result_signer = okms` is how the pods deploy.** In that mode results
  are signed by an OKMS key, and whoever holds this control plane's OKMS
  credentials - the operator - can sign one. api-gw's own default is `tee`,
  and the chart writes `okms` on the pods; serving results from `tee`, where
  each key is born in a measured SEV-SNP guest, is an explicit routing choice
  (`decision-plane-route.sh --to-guest`).
- **Each guest is its own key, and the key changes at every boot.** Every
  instance boots one archive and is one measurement (observed), and a guest
  admits another guest's key only on that guest's verified report, not on
  its database row. Two guests serve at once by default (`DP_MAX_GUESTS`
  2). A Relying Party pins the decision-plane measurement it trusts,
  fetches `/.well-known/signer-evidence?kid=` for the `kid` a result names,
  and re-fetches after a restart. The JWKS lists a guest
  seen in the last ten minutes, so a guest silent for longer drops out before
  its results expire. A dead guest stays in the `occam-api-gw-guests`
  EndpointSlice until `decision-plane-route.sh --to-guest` is run again; a
  guard that removes it, puts back one that answers again and routes to the
  pods when no guest is left (results then signed by the OKMS key) is
  written and not deployed, never run on a host. A key
  managed in OKMS and released only to an attested guest (improvement **I3**)
  depends on whether OKMS offers attestation-gated release, which is not
  known.
- **The measured image is reproduced by one machine only.** The firmware is
  an AmdSev OVMF RELEASE build, and every rebuild moves the measurement,
  which must then be re-published and re-pinned. Each deploy builds the
  decision-plane archive from the commit's reproducible binaries, and a
  nightly rebuild on the same host gave the archive in service (observed);
  no second machine has rebuilt it, and the Ubuntu inputs (kernel, busybox,
  glibc) are recorded, not pinned. Each deploy publishes the launch bundle
  under Object Lock (`occam-dp-bundle fetch` recomputed the measurement
  from another machine, observed): it proves which bytes were measured, not
  that they come from the sources. The sources of each deployed version are
  public in `occam-transparency` (`https://github.com/ovh/occam-transparency`,
  tagged `dp-` and the measurement's first 12 hex), with the procedure that
  rebuilds the archive's three binaries byte for byte; no rebuild by a third
  party is recorded yet. A release statement signed offline names
  each measurement in a public release log, which a share releaser can
  require (`--release-log`).
- **Inputs the guest still takes on trust:** which tenant an enclave belongs
  to (PostgreSQL); which enclave is calling (`ssl-client-subject-dn`, set by
  the ingress (Traefik) after it terminates mTLS - improvement **I2**); the server
  nonce's freshness (PostgreSQL); and the time (the host's clock - SEV-SNP has
  no trusted time source, and it decides `iat`, `exp`, certificate validity
  and CRL freshness). The Relying Party's nonce is echoed into the result and
  is **not** bound into the quote. Its length is bounded: 11 to 86
  characters of canonical base64url, 8 to 64 bytes, `400` otherwise.
  Observed through the agent's workload socket, which refuses a 3-byte
  nonce `422` before asking; the service's own `400` has not been provoked.
- **The guests' SEV-SNP TCB floor is measured, not configured.** The
  floor, `OCCAM_SNP_MIN_TCB`, is measured into the guests' archive: the
  region chart's (`0,0,1,71` for `eu-west-gra`, the value the cluster's
  verifier pods carry; a level per AMD generation (Turin `0,0,1,71`, Genoa and Siena `0,0,30,0`, Milan `0,0,31,0`) with the next release) unless `build-decision-plane-initrd.sh --snp-min-tcb`
  gives another. Changing it means a new
  archive, hence a new decision-plane measurement to pin. A refusal by it in
  a guest has not been provoked (it has on the pods); every result carries
  `cpu_claims.snp_tcb` for a floor of your own: `occam.verify.require_snp_tcb`,
  or `--min-snp-tcb` on your share releaser for a split secret. A whole secret, released by oCCAM alone, is held
  to the operator's floor only. A tenant floor is held at the committed
  level and at `snp_tcb.signing`, the level of the key that signed the
  report (observed on a real SEV-SNP result; held by occam-sdk 1.1.0); a result of a
  service without that field is held at the committed level only:
  [Trusting the verifier](trusting-the-verifier.md).
- **Agent certificates are issued outside the guest**, by `enrollment-svc`
  under an OKMS CA key, so the operator can mint one for an enclave id
  (improvement **I1**). Passing an attestation still takes a report signed by
  AMD silicon for a measurement the tenant approved.
- **Signed policy sets are opt-in per tenant.** A tenant that registers no
  signing key keeps the older rule: the policy bound to the enclave in
  PostgreSQL, which the operator can change. With **none** bound, the
  attestation is refused.
- **A signed set can still be rolled back by the database superuser.** The
  epoch is stored in PostgreSQL. The highest epoch put in force is recorded
  in `policy_set_epoch_floor`, a table the application's database role can
  only append to by its grants, and every load and every release refuses an
  epoch below it, after a restart too (a rollback refused after a restart
  observed). The database superuser can still lower that record, and a
  backup restored from before the newer epoch brings the older one back
  with it. The application's role also owns the database and may create a
  schema of its own, where a table of the same name would hide the record
  from a session that searched it: every service pins its sessions' search
  path to `public` when it connects, which the role's own
  settings cannot move. The role can still drop the database or change
  another of its settings, a denial and not a substitution. The operator can also register a key for a tenant that has
  none (the first link of the key chain is unsigned by construction); a key
  written over an existing one in the database is refused. Both are visible
  only to a Relying Party that pins the `policy` claim's `signer` and a
  minimum `set_epoch`.
- **The refusal of a secret release under a signed policy has not been run
  on hardware** (improvement **I5**). For a tenant with a key, the result's
  `policy` claim must name the secret's policy: the accepting path runs at
  every boot of a disk-bound node and of a signing tenant's cVM; the
  refusal is unit-tested only.
- **The tenant's signing key is a PEM file.** Keeping it in the tenant's own
  KMS is improvement **I4**.
- **Withdrawing a measurement under a required signed whitelist refuses every
  enrolment of the tenant** (`403 OCCAM_ERR_007`) until the tenant re-signs,
  because the signature no longer matches the set. `GET /enclaves/mrenclaves`
  reports `enclaves_using` (observed on the live service). The dashboard
  does not withdraw for such a tenant: it cannot re-sign, and gives the
  `examples/withdraw_measurement.py` command, which withdraws and re-signs both
  sets where the key is. The API route still withdraws without re-signing.
- **A signed whitelist can still be rolled back by the database
  superuser.** Its epoch is stored in PostgreSQL (`tenants.whitelist_epoch`).
  The highest whitelist epoch put in force is recorded in
  `whitelist_epoch_floor` (append-only for the application's role by its
  grants), every verification refuses an epoch below it, naming the
  rollback (observed), and a submission must sign above it. The database superuser and
  a backup restored from before the newer epoch are beyond it. Compare
  `set_epoch` in `GET /whitelist/signature` with the epoch you last signed.

See [the attested decision plane](attested-decision-plane.md) for the phases,
the measurements and the decisions, and
[High availability](high-availability.md) for several guests.

## Access control

**Agent mTLS is terminated at the ingress, not in the service.** api-gw reads
the identity from headers the ingress (Traefik) sets (`ssl-client-verify`,
`ssl-client-subject-dn`, `ssl-client-cert`), which a client cannot forge from
outside. api-gw believes them only from a peer inside
`OCCAM_TRUSTED_PROXIES` that also presents a verified client certificate
with CN `occam-ingress-proxy`, a certificate only the ingress is given
(`OCCAM_TRUSTED_PROXY_CN`) - an address alone is not enough, since on the
SNP host every process and pod reaches the guests from the same address
(observed: forged agent headers sent from the host to the guests answered
`503`). Root on the host still can: it reads every Secret,
that one included. Terminating mTLS in the guest is improvement I2.

**Internal services authenticate with a token per service.** It proves which
control-plane service calls, and each callee accepts only its callers; it
carries no tenant claim and opens every route of its callee, so a compromised
control-plane service can still ask its callees for any tenant. Each service
also logs in to the database as a role of its own, granted only its tables.

**The role model is one boolean.** `is_admin`, derived from the Keycloak realm
role `occam-admin`. There is no read/write separation: any authenticated
tenant user can delete policies, revoke enclaves and delete certificates.
Purges of attestation records and of the audit log require admin.

**The OKMS result key is no API credential.**
`REGION_<region>_JWT_SIGN` signs results in `okms` mode; an API request
carrying an ES256 bearer token is a `401`, so whoever can sign with that
key cannot act as a tenant through it.

**Audit entries name the caller.** Revocations and measurement withdrawals
name the calling identity, and the revocation trigger records
`db:<session_user>`. So do the policy, measurement, tenant and signature
handlers; each entry's actor type is the caller's (`admin`, `user`,
`client` or `agent`).

**No audited action happens without its audit entry.**
Every audited action - administration, secrets stored, released and deleted
(`secret.stored`, `secret.deleted`), revocations, reinstatements
(`enclave.node_reinstated`), certificate purges (`pki.certificates_purged`),
enrolment, attestation results - writes its entry first; when audit-svc
cannot store it the caller gets `503` `OCCAM_ERR_016` and nothing is done, so
`audited` is always `true`. The cost is availability: **while audit-svc is
down, nothing audited happens**, attestation included. An entry written for
an action that then fails describes the request (`… requested`). Each
attestation is one entry, api-gw's `attestation.completed` or
`attestation.failed` (verifier-svc writes only its `collateral.*` entries),
so an attestation policy-engine could not decide (`503` `OCCAM_ERR_012`)
leaves none.

**An enrolment refused before its tenant is known leaves no entry.** An enrolment refused before this service knows its tenant writes no audit entry, by design: an entry is filed under a tenant, and nothing before the quote authenticates the request. That is a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`), an empty `encryption_pubkey`, an enrolment nonce absent, unusable or expired (`OCCAM_ERR_014`), the quote, the platform's TCB or a verifier fault (`OCCAM_ERR_001`, `OCCAM_ERR_008`, `503`), an `encryption_pubkey` that is not a P-256 point, a nonce already spent (`OCCAM_ERR_002`), a tenant named that does not exist (`OCCAM_ERR_003`), and the auto-provisioning refusals. `enrollment.rejected` records the refusals after it: `OCCAM_ERR_007` (the whitelist), `OCCAM_ERR_010` (a revoked node), `OCCAM_ERR_017` (a retired policy), `OCCAM_ERR_018` (the credential) and a credential of another tenant (`400 OCCAM_ERR_014`); when that entry cannot be stored the answer is `503 OCCAM_ERR_016`. A refused enrolment of that kind is therefore seen in enrollment-svc's log only, under its `request_id`; give the operator the time and the `request_id`. A TCB refusal at `/v1/attest` is audited (`attestation.failed`), the same refusal at enrolment is not.

## Multi-tenancy

**There is no Row Level Security, by written decision.** The role holds
`BYPASSRLS`; the architecture's security model states the decision and what
turning RLS on would require. Isolation rests on
hand-written `WHERE tenant_id = $n` clauses with no backstop, and three
omissions of exactly the kind that model makes inevitable remain: `/kms/info`
and `/region/keys` are unscoped, as is the dashboard's cache-hit ratio.

**Columns named `_enc` hold ciphertext.** The four of `policies` and
`enclaves` are encrypted under the tenant's OKMS key when written. Each table has a format column
(`policies.whitelist_format`, `enclaves.measurement_format`) so the reader is
told rather than guessing, and a start-up pass re-seals any row an older
release wrote in the clear, audited per tenant first.

**The database application role still owns the database.** It does not
own the `public` schema: the schema replay hands it and its tables to the
database superuser, so the role cannot drop
a table there whatever the grants (`SELECT, INSERT` on the signature,
key-chain and audit tables). It can still drop the database itself or change
another of its settings: a denial, not a substitution, since every service
pins its sessions' search path to `public`. No service logs in as that role
any more (each has a role of its own, with its own grants), and a deploy
written since retires it: the database then belongs to the database
superuser and the role is dropped. Tested against a throwaway PostgreSQL,
not deployed: until it is, this paragraph describes the running service.

**Schema migrations, deployed.** The schema is a sequence
of versioned migrations (sql-migrate), each applied once and recorded by
the deploy, and a database built before them is adopted only when its
schema equals theirs. Before that deploy, the running service's schema was
one file replayed by `06-deploy.sh` after the database was healthy:
`CREATE TABLE IF NOT EXISTS` does nothing to a table that exists, so every
column added later had its own `ALTER TABLE … ADD COLUMN IF NOT EXISTS`,
which the project checked before a release.

**An enrolment needs a credential the tenant issued - for a tenant that
requires one.** Without one, the tenant an agent enrols into is the one its
`x-tenant-id` names, and a measurement is a credential for every tenant
whose whitelist holds it: anyone who can launch an image you whitelisted -
a public image, for instance - can enrol it into your tenant, and a copy
naming a known node's hostname is re-issued that enclave's certificate
**and replaces its encryption key**. With one, the tenant is the one an
**enrolment credential** names: a P-256 key you draw on your own machine (`occam-credential issue`),
whose public half you register and whose private half reaches the guest
outside its measurement (an installer file, cloud-init, a credentials disk);
the agent proves possession over the binding its quote commits to. A renewal
is authenticated by the certificate it renews (`POST /v1/enroll/renew`) and
needs no credential. What still holds:

- **Only for a tenant that requires one.** A newly created tenant does; an
  older one may keep the old admission - audited
  `enrollment.legacy_tenant_asserted`, counted in the hardening report -
  until it turns the requirement on (`PUT /tenants/{id}/enrolment-policy`,
  one-way) or until the cutover, **2026-12-01T00:00Z**, after which every
  tenant does and `x-tenant-id` is neither relayed nor read. Since then
  an agent without a credential is refused `400 OCCAM_ERR_001` with the
  message `Quote verification failed` (its enrolment falls on
  auto-provisioning, which is off), not `403 OCCAM_ERR_018`: the message
  does not name the missing credential.
- **The credential is a launch authorisation, not a VM's identity.** Whoever
  launches the VM sees it (the disk, the seed) and can launch more copies of
  the same image into your tenant, within its expiry, its `max_nodes` and its
  measurements, each admission audited with the credential's id. Scope it to
  the measurement you built and to one node where you can; revoke it with
  `revoke_enclaves=true` if it leaks.
- **The node id is still the agent's.** `max_nodes` counts the node id the
  service derives from the TEE type, the measurement, the signer and the
  agent's hostname: a copy that names another hostname, or is launched with
  another ID block, is another node.
- **Without a signing key, the operator can issue for you.** For a tenant
  that signs (gate 2), a credential admits only with your signature over it,
  re-verified at every enrolment. For one that does not, the operator can
  register a credential, as it can already edit your whitelist.
- **A key rotation suspends every credential until you re-sign it.** For a
  tenant that signs, a credential admits only under the key the chain ends
  with: after `PUT /whitelist/key` (and from a first registration, for the
  credentials issued unsigned) each one is refused at its node's next
  enrolment - the agent exits 79 and is not restarted, a disk-bound node
  powers off - until `occam-credential resign` re-signs it under the new
  key. The rotation's answer counts them
  (`enrolment_credentials_to_resign`), as does the hardening report. An
  outgoing key is deliberately not accepted for a grace period: a rotation
  that follows a key compromise must stop that key admitting at once. Re-sign
  right after rotating; a node refused in between enrols again on
  `systemctl restart occam-agent` (or a relaunch) once its credential is
  re-signed.
- **A credential expires under a running node.** An expiry is required (one
  year at most). A node that reboots after it is refused like any other.
  `occam-credential renew` issues the successor for the same tenant, bound
  and measurements - no rebuild - and revokes the one it replaces. The
  hardening report
  counts the credentials that expire within fourteen days and admitted a
  node in the last seven.
- **What the operator's database role cannot do, its owner can.** Triggers
  make a revocation final, the count of admitted nodes monotonic and the
  requirement one-way against the application's role; the table owner (a
  superuser) can drop a trigger. For a tenant that signs, a row the owner
  rewrites (scope, bound, expiry) no longer verifies; a revocation it clears
  or a count it lowers does.
- **A TDX image built under an older launch profile cannot enrol.**
  `image-guest.sh` attaches the credential's drive to every TD launched
  from an image, so the TD's measurement never depends on it, and the TDX
  profile's ACPI digests cover those devices: an image built under a
  profile without them is another measurement than any launch gives, and is
  built again. Under the current profile a split-key image enrolled with
  its credential (observed).

**Tenant key names use 32 bits of the tenant id.** Two tenants whose UUIDs
share their first eight hex characters share every tenant key, the four and
those of their CA rotations.

**What one tenant stores is bounded.** At most 2000 policies (retired ones
included), 10 000 secrets, 20 000 whitelisted measurements, 1000 live
enrolment credentials (unrevoked and unexpired), 20 000 enrolment
credentials in all and 64 MiB of Kubernetes allowlists over all its
policies. A revoked or expired enrolment credential is never deleted and
still counts toward the 20 000: revoking frees room among the live ones
only. A write past a ceiling is refused
`409 OCCAM_ERR_014`, the message naming what the tenant holds and the
ceiling, and nothing is written. Storing a secret again under its name,
registering a measurement again or rewriting a policy's allowlist counts
only what it adds. The ceilings are the same for every tenant: one that
needs more asks the operator, who cannot raise them for one tenant alone.

**Deleting a tenant does not erase it.** `DELETE /api/v1/tenants/{id}`
(administrator only) marks the tenant deleted and nothing else: the rows
that name it stay in the database, and its OKMS keys stay in OKMS -
`DELETE /api/v1/kms/keys/{name}` refuses (`409`) a key a tenant's row still
names, whatever the tenant's status, so a deleted tenant's keys are kept.

## Keys, certificates and enrolment

**`policies.cert_ttl_secs` applies from the second certificate, unless the
tenant signs its policies.** For a tenant that signs, the signed policy its
measurement selects sizes the first certificate too. For any other tenant a
policy is attached after enrolment, so the first certificate carries the
deployment default (four hours). At renewal the policy's value, floored at
3600 s, is the certificate's own `notAfter`.

**The result lifetime is the policy's, at most a day.** `exp − iat` is the
deciding policy's `attestation_ttl_secs`, which the policy API refuses (400)
outside 60..86400; an older row with a larger value is clamped to a day at
issuance. 3600 when the policy's row could not be read. The EAT profile and
the discovery document publish the bounds and the default as
`result_lifetime`.

**The bootstrap token is not bound to a node.** Its signed payload must be
`{"exp":<unix>,"jti":"<unique>"}`, `exp` is checked and each `jti` is
spent once; a token without both is refused. Any node may spend a valid
token, once.

**The enrolment nonce binds a moment, not a node.** Each enrolment spends a
server nonce (`POST /v1/enroll/nonce`, 300 s, spent once by the first
enrolment whose quote verifies), bound into the quote (observed live). An
agent too old to ask for one is refused `400` until upgraded. The nonce does
not keep the operator out - it can mint nonces, and already runs the CA -
and the quote, not the nonce, is what binds the node. A replayed nonce is
refused `403` in the unit tests; that refusal has not been observed live.

**Binding is not authorisation.** The auto-provisioning branch trusts the
bootstrap token as its only authorisation, and needs none when an explicit
`tenant_id` is supplied; the MRENCLAVE whitelist (gate 1, and gate 2 when
required) is what refuses an unapproved measurement.

**The regional root is rotated into a new key, and no key in place.**
`POST /api/v1/pki/root/rotate` (administrator) creates the next epoch's root
and re-issues every tenant CA under it, the old root trusted until its last
certificate expires or `POST /api/v1/pki/root/retire` (a planned rotation
observed, agents renewing through it; a retirement not yet). A single
tenant CA is rotated by `POST /api/v1/pki/rotate` into a new key and a new
CA, planned or after a compromise (observed), and no OKMS key is rotated in
place (`POST /api/v1/kms/keys/{name}/rotate` answers `409` with the reason).
See [Keys and trust](keys-and-trust.md#5bis-rotating-the-regional-root)
and [5ter](keys-and-trust.md#5ter-rotating-a-tenant-ca).

**Certificate revocation is JSON, not X.509.** Per-enclave and per-certificate
revocation work and are published at `/.well-known/revocations/{jti}` and
`/.well-known/revocations/certificates/{serial}`. There is no CRL and no OCSP.
`GET /api/v1/pki/certs` lists the issued certificates, newest first, one
page at a time (`limit`, 100 by default and 500 at most, and `offset`). A renewal's previous certificate is revoked with the reason
`superseded` once the new one has been presented on the mTLS path
(observed): until then it stays valid, never beyond its own expiry, so a
renewal answer lost on the way back no longer leaves the agent with a
revoked certificate. A replacement never presented leaves the previous
certificate valid for the rest of its TTL (four hours at most). Certificate rows 90 days past expiry are deleted hourly,
audited per tenant; the revocation of a still-valid certificate is never
deleted.

**A VCEK not yet cached fails in air-gap mode.** The VCEK cache has an
in-process layer and a shared, durable layer (`pck_cache`), both with a
7-day lifetime. In air-gap mode a chip whose VCEK is in neither, or whose
entry is older than 7 days, is refused: a cache miss is fail-closed.

**`OvhKmsClient::verify` reads no response body** and treats any 2xx as a valid
signature. It has no production call site.

**The Terraform OKMS module has never been run.** It builds the
`REGION_eu-west-gra_…` key names the code builds, with no default region. It
passes `terraform validate`; it has never been planned or applied, and the
scripted deployment does not use it.

## What a cVM image does not protect

Each item is a fact of the image's design as it stands, not a measurement;
none is closed.

- **A rollback of `/data` is not detected.** The host may put back an
  earlier copy of a cVM's `data.img`. It opens: its LUKS header and its key
  are the same, and dm-integrity authenticates each sector under the data
  key, not its age. What the running system wrote since is lost, and
  anything the image keeps on `/data` as a floor (a cK8S node's epoch of
  its signed secrets, `<dir>/<kind>.floor`) goes back with it. This is an
  accepted residual risk.
- **Two cVMs of one image can swap or share a `/data`.** Every cVM of an
  image is released the same `<id>-data` key, so the host can boot one cVM
  on another's `data.img`, or two cVMs on copies of one. Each boot is its
  own node (`OCCAM_NODE_ID` draws a new instance), so oCCAM sees two
  attested nodes and nothing ties a node to a disk.
- **A whole cVM, root and `/data`, can be cloned** and booted again as
  many times as its enrolment credential admits nodes (`max_nodes`) and
  until its expiry, and as many times as a releaser in split or customer
  mode, or your OKMS in `okms` mode, answers. Each copy attests as a genuine cVM of the image, because it
  is one.
- **What the running system writes is not measured.** It lands in the
  overlay's upper layer on `/data`, which shadows the verified root for as
  long as that `/data` lives.
- **A plain volume is not protected at all** (`occam-image build
  --plain-volume`). It is the customer's choice, for public
  data its application verifies: the host reads the disk, rewrites it and
  puts an older copy back. What the image guarantees of it is narrower:
  which volumes exist and where each is mounted is in the measured root;
  nothing on it is executed; no symbolic link on it is followed unless
  the customer asked; it is never formatted over data. The kernel parses
  an ext4 filesystem the host wrote.
- **The serial console is the host's.** The agent's lines, oCCAM's `/init`
  lines and systemd's notices are written there in the clear (node id,
  image id, which secret was released, every refusal). A workload that logs
  a secret to the console hands it to the host. The login consoles are
  masked and cloud-init is disabled, so the host can read the console but
  cannot type on it or configure the cVM.
- **Every boot needs the control plane**, and in split or customer mode
  your releaser, in `okms` mode your OKMS: no offline start.

What would close the first three is a counter kept off the host and checked
at each boot (by oCCAM, or by your releaser in customer mode): not designed,
tracked in [known gaps](../../as-built/known-gaps.md#08---close-the-product-loop).

## Revocation

**Revocation is an administrative act, unless the tenant opted in.** Nothing
ingests vendor advisories. An enclave that stops heartbeating becomes `stale`
and stays there - unless its tenant set `auto_revoke_stale_after_secs`
(`PUT /api/v1/tenants/{id}/stale-revocation`, an hour to 365 days; observed
revoking): enrollment-svc then revokes it
`stale_heartbeat` once it has been unheard for longer, audited first. That
revocation is sticky like any other, so a node switched off or cut off for
longer than the setting needs an administrator to come back; and the sweep
revokes nothing while the control plane has heard no enclave at all in ten
minutes, so a fleet whose every enclave is silent - a fleet of one node - is
never revoked by it ([Revoke an enclave](../how-to/revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in)).
Revocation is sticky per node:
the node id is refused at enrolment
(`OCCAM_ERR_010`) until an administrator calls
`POST /api/v1/enclaves/{id}/reinstate`. The node id is the TEE type, the
measurement, the signer and the hostname, which the agent declares: a node
that changes its hostname is a new node, except on the disk-bound node,
whose hostname is measured; and so is a node launched with another SEV-SNP
ID block or TDX MROWNER, which its launcher chooses. An `occam-image`
confidential VM draws a new instance suffix for its node name at every
boot, so revoking its enclave stops the current boot only. The agent exits
`79` on `OCCAM_ERR_010` at an enrolment or a renewal and its unit does not
restart it.

**What a revocation does not reach.** Revoking an enrolment
credential closes entry only: a node it admitted keeps attesting and
renewing; `--revoke-enclaves` is the kill switch for those nodes. A VM
keeps its disks open after its agent exits: whoever runs it stops it.
Banning an image or a measurement is withdrawing the measurement or
retiring its policy, revoking every credential that lists it, and stopping
the running VMs. A customer's share releaser does not consult enclave
revocations: it releases to any fresh passing result of the measurement it
pins. [Revoke an enclave](../how-to/revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not).

**The SSE revocation streams are proven at the agent, not in the
dashboard.** Every
frame is `event: revocation` with an `id` and `{enclave_id, reason,
revoked_at}`, a durable source is re-read every 10 s so several replicas
agree, `Last-Event-ID` resumes, the agent parses the stream incrementally and
the dashboard reads it with `fetch` and the bearer token. The frame format is
one module, `occam_shared::revocation_stream`, with one fixture every side's
tests read. Observed: an event received through the ingress on
`GET /api/v1/revocations/stream`, and a live agent logging `REVOCATION
RECEIVED` 1.5 s after its enclave was revoked, then shutting down; its arrival
in the dashboard has not been watched. The bearer stream is tenant-scoped: an
administrator token without a `tenant_id` claim is the system tenant's and
does not hear another tenant's revocations, so an operator watching every
tenant reads `GET /api/v1/revocations?tenant_id=`. The durable paths - `GET /api/v1/revocations` and
the public lookups - are the ones to build on.

**Uninstalling an agent does not revoke its enclave.**

## Policy

**There is no Rego engine.** Evaluation is an imperative Rust cascade over a
fixed schema.

**Nothing binds a policy at enrolment.** For a tenant that signs no
policies, an enclave passes only once a policy is attached to it
(`PUT /api/v1/enclaves/{id}/policy`); unbound, it is refused. For a tenant
with a signing key, an enclave no signed policy covers is refused.

**A tenant that signs its policies writes them only where its key is**
*(the refusal of a create, an update and a deletion observed)*: a create,
an update, a retirement or a
deletion of one of its policies is `409 OCCAM_ERR_009` unless the request
says the caller signs the set again at once (`?acknowledge_unsigned=true`,
sent by the SDK's tools that sign: `resign_policies.py --apply` and
`--delete`, `retire_policy.py`, `onboard_tenant.py`,
`withdraw_measurement.py`, `occam-image register`). The dashboard does not
sign, so for such a tenant it shows the command instead. The window itself
remains: between the write and the signature every attestation of the
tenant is refused, and the tools keep it to one run.

**A policy that has decided anything cannot be deleted, only retired** -
and a retirement is one-way *(a retirement and the `409`s of a `PUT`, a
secret and an enclave attachment under it observed)*.
Enclaves, attestation records and secrets reference the policy, and that
history is kept; `POST /api/v1/policies/{id}/retire` ends it instead. No route
brings a retired policy back: a new policy, under another name, admits a value
again. For a tenant that signs its policies, retiring is a change to the
signed set, so every attestation of the tenant is refused until the set is
signed again. An agent refused under a retired policy (`OCCAM_ERR_017`) at enrolment or renewal exits with status 77 and is not restarted (the unit's `RestartPreventExitStatus=77`; a disk-bound node powers off at once) *(not provoked live)*. At attestation too *(observed: the attestation recorded `policy_retired`, the agent's exit 77, not restarted)*: `POST /v1/attest` answers an attestation under a policy retired while the agent runs `403 OCCAM_ERR_017` (still recorded `fail`), and the agent exits 77 at once. An older agent, which does not read that answer, stops at the latest when its renewal is refused - up to about three and a half hours with the default four-hour certificate, which is renewed 30 minutes before it expires, failing one attestation per interval until then. A secret release re-reads the signed policy
the result names *(not provoked live)*: it releases
only while the tenant's policy-set epoch is still the result's `set_epoch`
and the policy row, as it is now, encodes to the result's `digest`. A
`retired_at` the database's owner cleared after a signed retirement, or any
other owner edit of the policy within a result's lifetime, releases nothing.
The price: any re-signing of the tenant's set ends the release power of the
results issued before it, until the next attestation (the agent attests every
minute) - every tool that re-signs, listed in *Sign your policies*. An owner
who also rewrites the epoch back is a rollback the release refuses - the same
floor as for attestations (a rollback refused at attestation observed, at
release not provoked): the release reads the floor recorded in
`policy_set_epoch_floor` with the epoch, and refuses an epoch below it
across a restart too. The same floor makes a
database restore to an older epoch refuse every release (and every
attestation) of that tenant with the uniform 403 until the decision-plane
guests and pods are restarted: relaunch them as part of the restore's
cut-over. The recorded floor is restored with the database, so a restarted
process reads the restored one.

**A 64-hex SEV-SNP or TDX measurement matches nothing.** Measurements are
compared on all 48 bytes and emitted whole in `cpu_claims.measurement` (EAT
profile v2). A 32-byte value registered for a 48-byte TEE never matches.

**The service does not know whether a measurement covers the agent.** A guest
booted without measured direct boot produces a measurement over the firmware
alone, the same 48 bytes in form. `source = build` rows are computed by the
service from the image artefacts; `observed` rows record what someone saw.

**An agent installed from the package on a measured boot would not be the
measured one** until the next reboot: `dpkg` and the measured initramfs hook
write the same path. The installer and the package's `preinst` refuse on a
guest whose boot came through the measured initrd
(`/run/occam-measured-boot`, written by the hook) - observed (the served
installer and the package's `preinst` each refused, nothing changed), and
blind to an initrd built before the marker existed.

## CPU + GPU

**A composite type is admitted only with GPUs NVIDIA verified, and one has
been observed passing, on one host.** `SEV_SNP_WITH_NVIDIA_GPU` and
`TDX_WITH_NVIDIA_GPU`: a composite node enrols on its CPU quote; with GPU
evidence, the CPU quote is verified first, then every GPU by NVIDIA's Remote
Attestation Service (NRAS), whose signed answer is verified
(`nras_answer_unverified` when it does not) and read into the GPU verdict
before any policy; NRAS unreachable, or air-gap mode, is a `503` with
nothing recorded. **Observed**: on an HGX B300 host, a TD holding eight
NVIDIA B300 (`TDX_WITH_NVIDIA_GPU`) passed a composite attestation every
minute, `UpToDate`, its eight GPUs verified by NRAS: EAT profile v3, eight
`gpu_claims`, `hwmodel` `GB110`, the audit entry `gpus:8
gpu_verdict_source:nras`. On an older VBIOS for which NVIDIA publishes no
VBIOS RIM, the same TD's evidence was refused `gpu_tcb_unknown`; a vendor
firmware update to a VBIOS NVIDIA publishes a RIM for closed that. One
host, Intel TDX only: no `SEV_SNP_WITH_NVIDIA_GPU` enclave has been
observed. The discovery document still lists the composites under
`tee_types_gpu_not_observed` (a key of the build, not moved by an
observation).

**The GPUs' ready state is set by the agent through a root helper.** The
agent runs unprivileged, and NVML refuses it the ready state
(`NVML_ERROR_NO_PERMISSION`), so it asks a root helper (`occam-gpu-ready`),
which runs `nvidia-smi conf-compute -srs 1` after a passing composite result
(observed: `before 0, after 1`, `-grs` answering `ready`, also in a GPU
image). Never set the ready state back to 0 on a cVM whose GPUs should
serve: after a manual `-srs 0`, every `-srs 1` failed `Invalid Argument`
until the TD and its host were restarted (observed).

**A GPU image starts the driver's persistence daemon after the `nvidia`
module.** An image whose builder started `nvidia-persistenced` before the
`nvidia` module was loaded had no `/dev/nvidia*`, NVML answering
`NVML_ERROR_DRIVER_NOT_LOADED`, and its weights stayed locked (observed).
The builder now orders them; an image rebuilt with it booted with its GPUs
attested and its weights released (observed). An image built by an older
builder has the defect: rebuild it.

**A composite result's GPUs** (observed: eight B300 under TDX). A composite
result with GPUs names EAT profile v3 and carries `gpu_claims`, one per GPU
NRAS accepted ([Attestation result claims](attestation-result-claims.md)).
What NRAS receives for each attestation: each GPU's attestation report and
certificate chain (the GPU's hardware identity and firmware measurements)
and the GPU nonce, never workload data; NVIDIA's terms say NRAS collects the
caller's IP address and the GPU's unique identity with its certificates.
The discovery document says so in `caveats.gpu_verification.sent_to_nvidia`.
v3 does not assert NVSwitch state, NVLink encryption, HBM encryption, the
GPUs' CC and devtools modes, or the GPU product model (`hwmodel` names the
chip).

**A composite attestation without GPU evidence is a CPU-only result.** Its
`tee_type` is the composite, `cpu_claims.tee` its CPU half, `gpu_claims`
`null`, its profile v2: what a GPU image's initramfs gets before its GPUs
are read. Only a policy's `gpu_required` and a secret's
`require_gpu_evidence` refuse it. **A Relying Party that accepts a composite
`tee_type` without checking `gpu_claims` accepts a VM whose GPUs nobody
verified**: check them with the SDK's `occam.require_gpu` or `occam-verify`'s `require_gpu`, which refuse it.

**Release condition 13.** A secret stored with `require_gpu_evidence` is
released only on a composite result carrying `gpu_claims`, at least one and
at least the deciding policy's `gpu_min_count`; `occam-image register`
stores a GPU image's weights key so. A store never lowers the requirement
(`409`). Observed: a GPU image's weights key released on a composite result
whose eight GPUs NRAS verified; the refusal on a CPU-only result is not
recorded here.

**The policy evaluates the GPUs' facts.** The verifier's per-GPU facts are
carried into the policy evaluation: the count, the model (the chip `GB110`
read as a B300; any other chip is no model), the TCB status, the VBIOS list
and the driver floor apply, and a required GPU part passes a composite whose
GPUs were verified. **Observed accepting**: a policy given a signed GPU part
(`required`, model `B300`, at least 8 GPUs, `multi_gpu`, a driver floor, a
VBIOS list) passed eight B300. **Observed refusing**: the VBIOS list reduced
to a version the GPUs do not run, two attestations refused
`gpu_requirement_not_met`, then passing again with the right version put
back. A count, a model or a driver that fails them is held by tests only.
**A GPU in devtools mode is not refused by oCCAM's policy**:
`gpu_dev_mode_refused` is true by default, but no source this service
verifies carries a GPU's mode (NRAS's claims have none, and NVIDIA's libnvat
writes `dbgstat` as a constant `"disabled"` whenever the measurements match,
its `mode` claim being the multi-GPU feature flag, not the CC mode), so
neither it nor `gpu_cc_mode_required` is enforced on a real attestation (the
v3 profile carries no `dev_mode` claim). What NRAS answers for such a GPU
decides, and it refuses one: **observed** on an HGX B300 host, the eight
B300 set to CC mode `devtools` with NVIDIA's `gpu-admin-tools`, every
attestation of the GPU image's TD was refused `gpu_evidence_unverified`
("GPU 0, its measurements differ from the RIMs' reference values"),
`tcb_status` `Unknown`, before any policy, and the weights key stayed
locked. A devtools GPU measures otherwise than NVIDIA's RIMs, so it is
refused indirectly; route B compares the same measurements with the RIMs
and refused it the same way (observed, `OCCAM_GPU_ROUTE=local`). The
policy's own rule stays unenforced.

**The agent reads its GPUs through NVML** (observed with eight B300: eight
reports and chains read in 72 to 118 ms). The running system of a composite
type reads every GPU's attestation report and certificate chain over the
attestation's GPU nonce; a library that does not load fails the attestation
with nothing sent; an initramfs reads no GPU. A GPU image launched without
its GPUs therefore gets a CPU-only result at boot (its root and `/data`
opened), then attests nothing: its weights stay locked.

**GPU evidence on the wire is Blackwell only**: a `co_attestation` evidence
whose `arch` is not `BLACKWELL` is refused before the server nonce is spent.

**The model weights key does not rotate.** There is no rotate command, as
for the data disk's key: another key is another image (another id, another
`<id>-weights`), registered and released anew.

**A composite result lives as every result does.** Its lifetime is the
deciding policy's `attestation_ttl_secs`, 60 to 86 400 seconds, 3 600 by
default (what `occam-image register` writes for an image's policy). It keeps
vouching for the GPUs as NRAS found them for that whole lifetime: shorten it
for a GPU workload.

**A composite with its GPUs cannot be attested in air-gap mode under the
default route**: air-gap mode answers a composite attestation carrying GPU
evidence `503` under route A (NRAS). Route B, the service's own RIM and OCSP
verification, has not been observed in air-gap mode. A CPU-only composite
result asks NRAS nothing.

**`AMD_MI300X` is refused**: no verifier of its evidence exists, and the
sentence says to enrol and attest the VM as `SEV_SNP`.

**A GPU report alone is refused.** `NVIDIA_B300_CC` binds no nonce of this
service, so verifier-svc refuses it, and `/v1/attest` refuses (`400`) a
`tee_type` other than the enclave's; `NVIDIA_H100_CC`, `NVIDIA_H200_CC`,
`NVIDIA_B100_CC` and `NVIDIA_B200_CC` are no TEE types. The discovery
document lists the refused types under `tee_types_refused`; the refusals
themselves are unit-tested, not observed live.

**The rule for a GPU's TCB status.** `occam_shared::gpu_tcb` is the one
verdict both GPU routes call, before any policy: the only success is
`UpToDate` (every chain valid, the GPU's attestation report read, signed,
carrying this attestation's nonce and its certificate's FWID, both RIMs
obtained, following NVIDIA's schema, signed, of the driver and VBIOS
versions the GPU reports and carrying reference values, every OCSP answer
good, the measurements equal to the RIMs'). A revoked certificate
(`gpu_revoked`), one on hold (`gpu_certificate_on_hold`), evidence that does
not verify (`gpu_evidence_unverified`) and a status not established
(`gpu_tcb_unknown`) are refused whatever the policy says, **`permissive`
included**, where a CPU's `Unknown` passes `permissive`. One GPU refused
refuses them all. **A status not established is not always a fault**, and
its sentence says which: a RIM or an OCSP answer NVIDIA's services did not
give is transient, retried; a RIM NVIDIA does not publish for the driver or
VBIOS version the GPU reports (its RIM service answers `404`), or one
without reference values, is definitive, cleared only by a driver or VBIOS
NVIDIA publishes a RIM for; no GPU evidence at all is the agent's or its
collector's ([Statuses](statuses.md), `gpu_tcb_unknown`). **An OCSP answer
that cannot be obtained refuses**, online and cached alike, deliberately
unlike a CPU's CRL, which fails open because AMD KDS rate-limits hard: so a
deployment that cuts NVIDIA off (air-gap mode) attests no GPU unless it can
reach NVIDIA's OCSP responder or holds a cached answer still valid: under
route A (NRAS, the default) none is cached, so an air-gapped deployment
attests no GPU; under route B (`OCCAM_GPU_ROUTE=local`, observed online, in
air-gap mode not observed) the service's own cache serves, until each
answer's `nextUpdate` ([how long](../../as-built/nvidia-collateral-cache.md)).
`gpu_tcb_unknown` (a VBIOS NVIDIA publishes no RIM for), `UpToDate` and
`gpu_evidence_unverified` (a devtools GPU) have been observed; no record
carrying `gpu_revoked` or `gpu_certificate_on_hold` has.

### Confidential AI on NVIDIA B300 - target

What follows is the **target** of the confidential AI work on NVIDIA HGX
B300, not a property of the service today: every paragraph is labelled
**target**, and nothing of it is built or deployed. The paragraphs above
this heading describe the service as it is.

**Target: the HBM's encryption is not asserted.** No NVIDIA source read so
far says a B300's high-bandwidth memory is encrypted in CC mode; the
one such sentence concerns the RTX PRO 6000's external memory. oCCAM will not
claim it until NVIDIA documents it for that SKU.

**Target: the NVSwitch fabric and Fabric Manager are outside the TCB.** On a
multi-GPU Blackwell board, NVIDIA Fabric Manager runs on the host and drives
the NVSwitches; the host is not trusted. NVLink between the GPUs of one
confidential VM is encrypted in NVIDIA's multi-GPU CC mode.

**Target: what NVIDIA receives.** With NVIDIA's Remote Attestation Service
(NRAS), the GPU's evidence goes to NVIDIA: its unique identity and
certificates, its firmware measurements, the nonce, metadata and the caller's
IP address, never workload data. Commercial use of NRAS falls under NVIDIA's
terms (Enterprise Product licence; a decision for OVHcloud), and a service
that caches NVIDIA's output must publish how often it does (clause 1.7.4 of
NVIDIA's terms). This service's own GPU verification, without NRAS, is
route B, described above.

**Target: side channels.** In CC mode the GPU's performance counters are off
and JTAG is disabled by the GPU; the devtools mode, which allows profiling,
is to be refused by the default policy (`gpu_dev_mode_refused`, true by
default). Today nothing feeds that rule (above, *The policy evaluates the
GPUs' facts*). Whether NVIDIA's `dbgstat` claim reports the devtools mode
is not established. A devtools GPU is refused by its measurements instead
(observed: eight B300 in CC mode `devtools`, every attestation refused
`gpu_evidence_unverified` before any policy, their measurements differing
from NVIDIA's RIMs, under route A and under route B).

**Target: an attestation every minute is oCCAM's choice.** NVIDIA describes
GPU attestation as a startup event; the agent attests every 60 seconds, and
the cost of a composite attestation at that rate is measured, not assumed.


## API and integration

**The OpenAPI document is generated from a Python mirror of the structs**,
held to the router by a conformance suite that checks paths, enums and
defaults, and to the agent-plane structs' field names by the generator, which
reads the Rust source and refuses to write a document that disagrees - a
heuristic, not a serialisation test. The seven `/agent/*` package routes are
served and deliberately not in the document. See
[API reference](api-reference.md).

**There is no gRPC.** The agent speaks HTTP and JSON only.

**Only the Python SDK is published to a registry.** The Python SDK is on
PyPI as `ovhcloud-occam`. The independent verifier `occam-verify` (Rust) and
the Terraform provider exist and are tested; neither is on crates.io or the
Terraform registry yet. The SDK's installed wheel
passes its live checks against a deployed control plane; the Terraform
provider's acceptance test (one enrolment credential registered, read back,
then revoked) passed against a live control plane (`run-acceptance.sh`).
The provider's `occam_tenant` attributes for the
opt-in stale revocation (`auto_revoke_stale_after_secs`,
`force_stale_revocation`) are tested against a stub only, never against the
service.

**CORS covers only the public Relying Party endpoints.** The JWKS, the signer
evidence, the revocation lookups and the two firmware routes
(`/.well-known/firmware`) send `Access-Control-Allow-Origin: *`; nothing else
does - not the discovery document, not `/eat/profile/*` - and no
authenticated route is reachable from a cross-origin browser.

**The audit export does not work.** Both destinations return an error naming
what is missing - there is no object-store client and no syslog transport. Do
not use it to satisfy a retention requirement. `GET /audit/export.csv` is the
synchronous alternative - with one limit: **entries written before the
per-tenant audit data key existed are exported without their details.** Each
of those entries costs one OKMS call to read, so a large export that opened
them all would hit OKMS's rate limit. Newer entries are sealed under the
tenant's audit data key and read without OKMS; the older ones are not
re-sealed, because the chain MAC covers the stored ciphertext. A fresh
install is not affected. The export does not open those older entries
(observed on a full export). Each is exported with its other columns and the
fixed text `legacy-format-1: details not exported` in `details`, and
`X-Occam-Export-Details-Withheld` counts them: **their details are not in the
file.** Read one through `GET /audit` (one OKMS call each); whether the
entries are intact is `POST /audit/verify`'s answer, not the export's.

**`OCCAM_ERR_012` is overloaded.** Documented as a transient KMS error, it is
also returned for SQL failures, so a client retrying on it will loop on a
database bug.

## Deployment and operations

**There is no availability figure.** An availability of 99.5 % is announced
and has not been measured. A probe runs every minute on the control-plane
server; no figure is claimed. It reads the public `/.well-known` routes, not
the agent's routes nor the dashboard.

**The only scripted deployment is a single node.** `06-deploy.sh` loads
the regional values file and then overrides it - one replica per service, no
disruption budgets, one database instance - and images are imported into the
local container store, which prevents a second node. The decision plane's
high availability is several SNP guests on that one host. See
[High availability](high-availability.md).


**Multi-region is naming only.** No replication, no federation, no
cross-region revocation.

**No operator and no CRD.** The two agent DaemonSets exist in the chart and
have never run.

**Readiness checks the database, nothing else.** `/readyz` queries the
database in all five services. No probe checks OKMS or Keycloak. A Keycloak
outage with no cached keys answers `503` with `Retry-After`, not `401`.

**Metrics cover verdicts, durations, revocations and three fleet gauges**
(`occam_enrollments_active_total{tee_type}`,
`occam_pck_cache_entries_expiring_within_hours`,
`occam_tls_cert_expiry_seconds{service}` for `pki-root` and
`pki-tenant-ca`, whose alert rule is set 30 days ahead). There is no
TCB-advisory metric: nothing ingests vendor advisories.


**There is no continuous integration.** Nothing builds or tests the code
automatically; it is built and tested by hand before a deploy.

**Images are unsigned**, because the deployment has no registry and no
admission controller that would check a signature. The deploy writes a
CycloneDX SBOM for each image, as a file beside the agent packages
(`.build/sbom/`): with no registry, there is nothing to attach it to. The
release's SBOMs (one per shipped artefact) and its CBOM are read from the
repository's sources and locks, not from the built artefacts: a binary, a
wheel or an image is not scanned.

**The agent package checks are defence in depth, not the binding control.**
`--verify okms` is real only with `--signing-key-sha256`, and that pin is
optional and reaches an operator only by being read off the deploy summary;
`reproducible` was measured byte-identical on one machine and no second
builder has confirmed it. api-gw serves the `.buildinfo`
`--verify reproducible` needs beside the package (the check that mode runs
observed against the service: the served package rebuilt identical), and
the installer refuses `--verify
sigstore`, no release being published with a Sigstore bundle
([Enroll a TEE node](../how-to/enroll-a-tee-node.md)). What refuses a
substituted agent is the launch measurement.

**Binding a node's disk to attestation is opt-in, and a reference, not a
product feature.** Nothing in oCCAM itself unlocks a volume on a passing
attestation; the reference built on secret release is observed on real
SEV-SNP hardware (every check passed, key rotation included): a dm-verity
root whose hash is on the
measured command line, `occam-agent --claim-once` enrolling
and attesting from the initramfs, and a LUKS2 `--integrity` `/data`, formatted
in the guest, that opens only with both shares of a 2-of-2 key - oCCAM's, and
the customer's `--signer-evidence` share releaser's, wrapped to the key the
attestation quote commits to. Another measurement, a tampered root, the
releaser down and the tenant's revocation each leave it shut. Limits: no
offline mode (every boot needs the control plane and the share releaser), a
rollback of old `/data` sectors is not detected, revoking a node is the
tenant's as well as the service's (sticky), and rotation replaces the key
slot and not the volume key. The build is reproducible on one machine; no
second builder has tried. The procedure:
[Bind a node's disk to its attestation](../how-to/bind-a-node-disk.md).

**cVM (Confidential VM) images (`occam-image`) have stated limits.** Observed
end to end on SEV-SNP and on Intel TDX, whole and split keys
([Build a cVM image](../how-to/build-a-confidential-vm-image.md)).
What they do not do:

- **Whole-key mode trusts the operator**: the keys are sealed under the
  tenant's OKMS key, which the operator's credentials open. Use
  `--key-mode split` when that matters. Since occam-sdk 1.1.0
  `--key-mode whole` is refused without `--acknowledge-operator-access`, and
  the service refuses a whole store without `acknowledge_operator_access`
  (the refusal observed); the key mode `customer` stores nothing with oCCAM.
- **The key mode `okms` is not available yet**: each key travels in the
  image encrypted under your own OKMS key, which releases it to an attested
  cVM, so oCCAM stores nothing and you run no releaser. It is built and
  tested against a fake OKMS only, never observed; it needs an attested
  release from OKMS that does not exist yet, and the service does not know
  the mode (its declaration is answered 400 and passed). Once available: one
  OKMS key per image (a policy naming two images' measurements lets each
  have the other's keys released), no GPU image, weights volume,
  Kubernetes pool or pod secret, no release receipt from oCCAM, no recovery
  copy of a key (a deleted OKMS key or a wrong key policy locks every
  boot), and the OKMS operator in the trust base of your key, as for any
  KMS.
- **No offline boot**: every boot needs the control plane, and in split mode
  your share releaser.
- **`/data` rollback, and a swap of `/data` between cVMs of one image, are not
  detected**: every cVM of an image shares `K_data`.
- **SEV-SNP firmware comes from the operator**, and launch profiles are
  unsigned. The control plane publishes it by its SHA-256 (`GET
  /.well-known/firmware`, observed), and no
  independent rebuild has been compared with it:
  [Obtain and verify the firmware](../how-to/obtain-and-verify-firmware.md).
- **One shape per TEE is published**: two launch profiles, 2 vCPUs and 2G
  on SEV-SNP, 4 vCPUs and 8G on TDX. Other shapes are supported: on
  SEV-SNP, a copy of the profile you make with another vCPU count (1 to
  255) and another name; on TDX, on request to the operator, who
  regenerates the ACPI digests on a TDX host. No image has yet booted
  under a profile of another shape:
  [Build a confidential VM image](../how-to/build-a-confidential-vm-image.md#1-choose-a-launch-profile).
- **Not observed**: two TDs of one image at once, an application secret on
  TDX, a policy revoked refusing the keys at boot. Observed: on SEV-SNP, a
  releaser pinned to another measurement refusing, an image's policy
  retired, a cVM booted with its enrolment credential and two cVMs of one
  image at once; on TDX, a split-key image booted with its enrolment
  credential, then its measurement withdrawn with `withdraw_measurement.py`,
  and the TD's own agent attesting after `switch_root`.

**`99-uninstall.sh --clean-kms` deletes every key in the OKMS domain whose
name matches oCCAM's naming** (`REGION_`/`R_<region>_…`, `T_[<region>_]<tid8>_…`),
and lists and keeps the others. Do not run it against an OKMS domain another
deployment shares with the same names.

## Dashboard

**Login is the authorization code flow with PKCE** (an administrator's
sign-in with PKCE then TOTP observed): the dashboard sends a person to
Keycloak's own login page and never sees the password, and a person holding
`occam-admin` gives a TOTP code there. Identity federation is not
configured.

**A displayed JWT is labelled `[verified]` and nothing verifies it**
(`JwtViewer.tsx`). The decoder is a base64 decode.

**The quote viewer and the GPU claims badge are dead**, because no handler
sends `quote_body` or `gpu_claims`.

## Not limitations of oCCAM

Worth separating out, because they apply wherever confidential computing
runs and are often blamed on the service:

- **Live migration, snapshots of a running enclave, and memory or vCPU
  hot-plug** are restricted or unavailable on confidential hardware.
  Silicon constraints.
- **A measurement changes on every rebuild.** The mechanism working - which is
  why a measured image must be kept as an artefact, not regenerated per node.
- **Simultaneous multithreading remains enabled**, so side-channel
  exposure is a hardware property, not something attestation removes.
- **Attestation says nothing about runtime behaviour.** See
  [Concepts](../concepts.md#what-attestation-proves---and-does-not).
- **SEV-SNP publishes no TCB verdict.** `tcb_status` is `NotPublished` on every
  SEV-SNP result because AMD publishes none; the control is the operator floor
  `OCCAM_SNP_MIN_TCB`, measured into the decision-plane guests (see
  [above](#the-attested-decision-plane-and-signed-policies)), and the four TCB
  levels are in the result for a Relying Party to judge itself.

## Who verifies the verifier

A Relying Party can, for results signed in `tee` mode: it verifies the signing
decision-plane guest's SEV-SNP report against AMD's root and its own list of
trusted measurements, then accepts results under that key only. What it
cannot check is that nothing different was said to somebody else: results
are entered in no transparency log (the release log records the decision
plane's release statements, not results). See [Trusting the verifier](trusting-the-verifier.md)
and [Verify the decision plane](../how-to/verify-the-decision-plane.md).

## Not yet available

Behaviours that are written or deployed but have not been watched happening.
Until they are, do not rely on them; each is tracked in the
[capability matrix](../../as-built/capability-matrix.md).

- **An agent that survives a burst of `401`s**: held by tests, not
  provocable on the deployed service. The `503` when the database is
  unavailable was observed.
- **The bound of the agent restarts on the disk-bound node** (up to 5
  restarts, a power-off at the 6th exit): one restart observed (the node
  revoked, its agent exiting and enrolling again, the node not rebooted),
  the bound not exercised.
- **The opt-in stale revocation's hold-back** while no enclave of any
  tenant is heard: deployed, not yet observed.
- **On a GPU**: a `SEV_SNP_WITH_NVIDIA_GPU` enclave, route B (this
  service's own GPU verification) in air-gap mode, and a GPU in devtools
  mode refused by the policy (not enforced; NRAS and route B refuse one by
  its measurements).
- **The refusal of a replayed enrolment nonce (`403`)**, of a GPU-only quote,
  of a rewritten tenant key and of a decision-plane key listed without
  evidence: unit-tested, not observed live.
- **The SSE revocation event arriving in the dashboard**: proven at the agent
  and on the bearer stream, not watched in the dashboard.

## Go further

- [High availability](high-availability.md) and
  [Keys and trust](keys-and-trust.md)
- [As-built capability matrix](../../as-built/capability-matrix.md) - the
  same facts with file references
- [Known gaps](../../as-built/known-gaps.md) - in dependency order
- [Concepts](../concepts.md)
