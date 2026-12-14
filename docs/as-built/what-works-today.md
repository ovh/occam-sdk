---
title: "As-built - what works today"
excerpt: "The demonstrable subset, and what a demo must not be allowed to imply"
updated: 2026-12-03
status: built
---

# What works today

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

Written for whoever has to give a demo, answer "is there something to show",
or decide what to build on. The [capability matrix](capability-matrix.md) is
the exhaustive version; this page is the usable subset. It says what holds
in the deployed build.

Every piece carries one of four markers, and they are not interchangeable:

| Marker | Means |
|---|---|
| **measured** | Observed working on real hardware - SEV-SNP on an AMD EPYC 9135 (Turin) that runs the control plane and the guests; Intel TDX on an Intel Xeon Gold 6542Y whose TDs attest to that control plane |
| **built** | Compiled and tested, in the deployed build; not watched doing its job on a live system |
| **tested** | Python, Go or dashboard code run by its test suites |
| **written** | Rust not yet built and tested. Say so in a demo, or leave it out. No piece of this page is in that state today: everything below is in the deployed build or is client code (**tested**). A piece deployed and not yet observed is **built**, never **measured**, and says so |

## The honest framing for any demo

**What can be shown, on real hardware:** a guest on an EPYC 9135 enrols with a
real SEV-SNP report, is admitted only if its launch measurement is one its
tenant approved and signed, attests every cycle against a fresh server nonce,
is judged by the policy its tenant signed, receives an Attestation Result
signed by a key born inside a measured SEV-SNP guest, and obtains a secret
wrapped to a key only it holds - split 2-of-2, so oCCAM alone releases
nothing. A Relying Party checks the signing guest against AMD's root with the
Python SDK, using none of the service's code.

```mermaid
flowchart LR
    subgraph customer["Customer machine"]
        sign["sign-whitelist.py or occam.tenant_signing<br/>tenant P-256 key stays here"]
        rel["occam-share-releaser --signer-evidence<br/>holds share B"]
        rp["Relying Party<br/>occam.signer_evidence + occam.verify"]
    end
    subgraph host["SEV-SNP host and control plane"]
        subgraph node["SEV-SNP guest: node"]
            agent["occam-agent"]
        end
        ingress["Traefik (ingress)<br/>agent mTLS; presents its own<br/>client certificate CN occam-ingress-proxy"]
        subgraph dp["Decision-plane guests 0 and 1: SEV-SNP, ONE measurement"]
            gw["api-gw + verifier-svc + policy-engine<br/>result key born in each guest,<br/>a peer's key admitted on its evidence"]
        end
        pods["enrollment-svc, audit-svc<br/>PostgreSQL, Keycloak: pods"]
    end
    okms["OVHcloud KMS<br/>share A under the tenant key"]
    kds["AMD KDS"]

    sign -- "signed whitelist and policy set" --> gw
    agent -- "quote bound to server nonce<br/>and encryption key" --> ingress
    ingress -- "proxy certificate + agent headers" --> gw
    gw -- "VCEK, CRL" --> kds
    gw --> pods
    gw --> okms
    gw -- "result JWT, share A wrapped to the enclave key" --> agent
    agent -- "result + releaser nonce" --> rel
    rel -- "share B wrapped to the enclave key" --> agent
    rp -- "GET /.well-known/signer-evidence?kid=" --> gw
```

**What a demo must not be allowed to imply**, said out loud before being asked:

1. **That this is the default.** `result_signer = okms` - pods, key in OKMS,
   usable by whoever holds the OKMS credentials - is how the service deploys
   until the guests are built and routed to. Each guest's key changes at every
   boot. Every instance boots one archive and is one measurement; a rebuild
   that changes the archive moves it, and a Relying Party re-pins then. (api-gw's own
   default is `tee`: the chart writes `okms` on the pods, and a process left
   on `tee` outside an SEV-SNP guest refuses to start.)
2. **That the operator is out of the picture.** The guests still take from
   outside which tenant an enclave belongs to, which enclave is calling (mTLS
   ends at the ingress), nonce freshness and the time; agent certificates are
   issued outside them. See
   [Limitations](../attestation-service/reference/limitations.md#the-attested-decision-plane-and-signed-policies).
3. **Anything about Intel beyond one TDX host, or about GPUs beyond one
   HGX B300 host.** TDs on one Intel Xeon host enrol and attest through the
   service, Intel's verdict `UpToDate`, under the TD measurement over MRTD
   and RTMR0-2, which the service computes from the image
   (`source = build`); whole-key and split-key `occam-image` TDs reached
   `switch_root` and attested. Not shown: two TDs of one image at once, a
   version-5 quote from a TD of ours (the verifier reads version 5, proven
   only on two genuine quotes published by others; accepted), an operator
   floor on Intel's verdict, another OVMF or QEMU build. Intel SGX is not
   supported. GPUs: one TD on one HGX B300 host, its eight GPUs verified by
   NVIDIA's NRAS and by the service's own route B (observed); not shown:
   another GPU host, a `SEV_SNP_WITH_NVIDIA_GPU` enclave, the CC and devtools
   mode enforced, confidential inference end to end. See the last section.
4. **That `tcb_status` is a verdict.** On SEV-SNP it is `NotPublished`,
   because AMD publishes none. The control is the operator floor
   `OCCAM_SNP_MIN_TCB` (one level today; a level per generation is written (Turin `0,0,1,71`, Genoa and Siena `0,0,30,0`, Milan `0,0,31,0`) and not deployed yet), and the patch levels are in the result. On the
   production deployment that floor is set on the verifier-svc pods, which
   verify enrolment quotes, and measured into the decision-plane guests,
   which verify every attestation; it has been watched refusing on the pods,
   not provoked in a guest. A result also names the TCB level of the key
   that signed the report (`cpu_claims.snp_tcb.signing`) - **observed**: a
   real SEV-SNP result carrying it has been read, and occam-sdk 1.1.0 holds a
   floor on it.
5. **That anything is highly available** except the decision plane's two
   guests: the rest is a single node with one replica per service.

One sentence that covers it: *"on SEV-SNP the whole chain is real and has been
watched refusing; taking the operator out of the signature, the policy and the
secret is real and optional; Intel TDX attests on the whole launched TD
(MRTD and RTMR0-2), computed by the service from the image; `occam-image`
turns a customer's QCOW2 into a VM whose disks open only after it attests, on
SEV-SNP and on TDX; SGX is not supported, and GPU works on one B300 host
only."*

## The pieces that work

### Deployment - measured

One command on the control-plane server installs the control plane and its
first tenant:

```bash
# control-plane server, from /opt/occam
./06-deploy.sh --deploy --region <region> --domain <domain> --tenant <NAME>
```

It derives the OKMS endpoint (`https://eu-west-gra.okms.ovh.net`) and region
from `--region`, creates the tenant through the API, binds the machine
identity `occam-automation` to it, replays the schema, waits for the API to
answer 2xx, and ends with a key inventory check as its verification - a red
check fails the deploy. Every key is under
`REGION_eu-west-gra_*` and `T_eu-west-gra_<tid8>_*`. A re-deploy is
`--deploy` alone, followed by the SEV-SNP host's post-deploy sequence, which
rebuilds the guests and checks them end to end. Values are kept in
`.env` and never read from the caller's shell.

### Enrolment, identity and the whitelist - measured

A node enrols with a real SNP report (or a TDX quote) whose report data
commits, through binding v2, to a server nonce from `POST /v1/enroll/nonce`,
its CSR and its encryption key (observed live; the older
binding v1, without the nonce, is refused), receives an X.509 certificate from
its tenant's CA (`CN=<enclave>,O=<tenant>`, chained to a regional root, every
key in OKMS), and is admitted only if its launch measurement is on the
tenant's whitelist. The service computes the expected measurement from the
image (`POST /api/v1/enclaves/mrenclaves/compute`): equal to what the silicon
reported, all 48 bytes, and one byte appended to the agent moved it and got
the node refused. The whitelist and the policies compare all 48 bytes (see
[known gaps §19](known-gaps.md#19---measurements-compared-on-32-of-48-bytes-closed)).

Two gates protect the whitelist, both watched refusing **and** accepting:

- **gate 1** - each row carries a MAC under a tenant key sealed in OKMS; a row
  altered in PostgreSQL was refused on the renewal path before a certificate
  was issued;
- **gate 2** - the tenant signs the whole set with its own P-256 key; a
  measurement oCCAM added through its own admin API refused the next
  enrolment. Its cost is real: **any** change to the set, a withdrawal
  included, refuses every enrolment of the tenant until it re-signs. The
  dashboard cannot re-sign (the tenant key is not on the server): for such a
  tenant its Measurements page disables the withdrawal and gives the command
  to run where the key is, with a button that copies it,
  `python examples/withdraw_measurement.py --cp https://<domain> --client-id <your client id> --client-secret-file client_secret --key tenant.pem --key-password-file tenant.pass --policies policies.json --measurement <hex>`
  from a checkout's root (the dialog prints the path from the SDK's
  directory, `examples/withdraw_measurement.py`; the SDK's wheel carries no
  `examples/`), which removes the value from the tenant's policies, re-signs
  the policy set, withdraws it and re-signs the whitelist.
  `DELETE /enclaves/mrenclaves/{hex}` is unchanged: an API caller can still
  withdraw, and gate 2 then refuses until the tenant re-signs. The page also
  lists the measurements no enclave uses and prints
  `withdraw_measurement.py ... --unused` (deployed, the command not run
  against the service), and the Enclaves page revokes or deletes several
  enclaves at once, one audited request per enclave.
  An older signed whitelist put back in the database is refused at the next
  enrolment (`403` `OCCAM_ERR_007`, the rollback named), while a cVM already
  running attests throughout (observed).

### Attestation and the result - measured

Every cycle the agent fetches a server nonce (`POST /v1/nonce`), its quote
commits to `SHA256(nonce ‖ enclave_id)` followed by `SHA256(encryption_pubkey)`,
and the nonce is spent once. The verifier checks the report against a VCEK from
AMD KDS, validated to the pinned ARK and the KDS CRL; refuses DEBUG and
migration-agent guests; checks `reported ≤ current` and the operator floor
(on the verifier-svc pods and in the decision-plane guests). The result is an
ES256 JWT with `eat_profile`, `ueid`, `eat_nonce`, `aud`, `nbf`,
`cpu_claims`, `enclave_encryption_key` and, for a tenant that signs its
policies, `policy: {id, name, digest, set_epoch, signer}`. It verifies offline
against the JWKS - with the Python SDK's `occam.verify`, with the share
releaser's standard-library P-256 (`occam.share_releaser`), or with
`occam-verify`.

An enclave with no policy at all - a tenant that signs none and binds none -
is refused ("no policy applies to this enclave: attach one, or sign a policy
set"). An
attestation or a release naming an encryption key other than the enclave's
registered one is refused (400, 403).

**The firmware posture** (deployed; observed in the discovery
document). Every result carries `cpu_claims.tcb_posture`, the platform's
firmware judged against the security bulletins of the service's baseline
(`current`, `behind` or `unknown`, and a status per bulletin); the region's
`/transparency` page lists those bulletins and the firmware each processor
generation must run. It is a warning by default: a signed policy refuses on it
(`tcb_posture_required` `current` or `advisories`, refusal
`tcb_posture_behind`, not yet observed refusing) or records it without
refusing (`report`, not yet observed). Observed: the decision plane's own
guests read `behind` on AMD-SB-3059. The operator's daily bulletin watch reports to the control plane
(observed); its Vulnerabilities view, which lists per bulletin the enclaves it
makes vulnerable and prepares the baseline's next revision, is deployed and
not yet observed (**built**).

### Policy - measured, two ways

The policy is applied on every attestation and fails closed if policy-engine
cannot answer.

- **Signed by the tenant:** the tenant signs all its policies at one epoch with
  its gate 2 key (`sign-whitelist.py sign-policies`, or the SDK;
  the SDK's `occam.enable_signed_policies` turns it on in the order that
  refuses nothing); the quote's measurement selects the policy. `tcb_policy` edited
  directly in PostgreSQL → **refused**, recorded with the reason; restored →
  passed. **This is the demo that shows the operator changing a rule and
  failing.**
- **An older signed set put back in the database:** refused at every
  attestation, also after every evaluator restarted, from the epoch floor
  recorded in `policy_set_epoch_floor`; a second submission at one epoch is
  answered `409` (observed).
- **Unsigned:** the policy bound to the enclave (`PUT /enclaves/{id}/policy`),
  measured refusing a stale measurement and accepting the right one.

### The attested decision plane - measured, two guests

`build-decision-plane-initrd.sh` builds an initramfs that is the
whole root filesystem - no sshd, no getty, no login - and
`decision-plane-guest.sh [--instance N] --creds-from-cluster`
launches guest *N* at `192.168.100.(3+N)` on the RELEASE AmdSev OVMF,
recomputes its launch measurement with `sev-snp-measure`, and runs the SDK's
Relying Party check against that value. `decision-plane-route.sh
--to-guest` routes api-gw to every verified guest through the EndpointSlice
`occam-api-gw-guests`, and the routing survives a deploy.

Measured with two guests on RELEASE firmware, and again after deploys: both
measurements recomputed and accepted, both keys in the JWKS,
`/.well-known/signer-evidence?kid=` answering 200 for each and 404 for an
unknown `kid`, a secret release working whichever guest signed the result,
and the SDK's end-to-end run passing against it. Every instance boots
one archive and is one measurement (the network and gateway measured, each
instance's address on its credentials disk, refused by `/init` outside that
network), and a guest admits another guest's result-signing key only after
verifying that guest's SEV-SNP report - AMD chain, the same measurement as
its own, `REPORT_DATA` bound to the key. The refusal of a key
listed without evidence is unit-tested, not observed: do not demo it as
observed.

Show `/.well-known/attestation-service` (`result_signer: tee`), the evidence
by `kid`, then the SDK accepting it. On the production deployment the guests
serve the public API: leave them routed there. On another deployment, do **not** leave the guests routed at
the end of a demo without saying so: `--to-pods` puts the default back.

### Secret release - measured

An agent claims a named secret over mTLS on a fresh result; the service
re-encrypts it (ECIES P-256, HKDF-SHA256, AES-256-GCM) to the key its
enrolment quote committed to; the agent decrypts it inside the guest and
writes it `0400` on tmpfs. `policies.require_split_secret`, **true by default**
for new policies, makes the service accept only a share
(`OCCAM_ERR_014` on a whole secret), so oCCAM alone holds random bytes. The
customer's releaser, in `--signer-evidence` mode, verifies the signing guest's
evidence, requires a nonce it issued, and answers its share **wrapped** to the
enclave's quote-bound key - a stolen result obtains a ciphertext. The whole
flow ran as a customer would, through the SDK kit, and runs again at every
deploy through the disk-bound node's check and a split-key cVM whose share
`occam-image releaser` serves. The releaser is `occam.share_releaser` in the
SDK (`occam-share-releaser`); `share-releaser.py` is a shim over it.

**The signed release receipt is deployed and observed**: every release
answers a `receipt` signed by the result key and stored; the public
demonstration feed lists one tenant's newest receipts with their signers'
evidence; the SDK verifies it (`verify_release_receipt`), and that
verification runs at every deploy. The customer's half of a split secret has none.

**A hybrid post-quantum wrap is deployed** (**built**):
`secret_wrap` v2, HPKE X-Wing (ML-KEM-768 + X25519) to a second key the
agent registers; an agent without that key still receives ECIES P-256 (v1).
No v2 release has been read back yet. Its ML-KEM-1024 form, `secret_wrap` v3
(HPKE MLKEM1024-P384, HKDF-SHA384) to a fourth agent key, is deployed,
no v3 release read back yet: it is not to be shown as working.

What must not be implied: that the split is automatic (the customer splits and
runs a releaser); that the reference releaser has a `--jwks` mode (it
answered in the clear and was removed); or that the signed-policy rule on a
release has been seen refusing (improvement I5).

### A node disk bound to attestation - measured, opt-in

Its end-to-end check passes every criterion, on RELEASE firmware, on a clean
install and after every deploy; the node is provisioned by
`provision-disk-bound-node.py` through the SDK with the
tenant's own OAuth client, released by a `--signer-evidence` releaser pinning
the decision plane. A dm-verity root whose hash is in the measured
initramfs; the agent enrolling and attesting from the initramfs; a LUKS2
`--integrity` `/data` that opens only with both shares of a 2-of-2 key.
Another measurement, a tampered root, the releaser down and the tenant's
revocation each leave it shut; the tenant can rotate the disk key without
losing `/data`. Two builds of the image are identical (measured). See
[bind a node's disk](../sdk-python/09-bind-a-node-disk.md). Limits: opt-in, no
offline mode, a rollback of old `/data` sectors is not detected, node
revocation is the tenant's.

### Revocation - measured for enclaves

A revoked enclave stops being admitted on the mTLS path within ten seconds,
fail-closed four ways. Its unexpired results are listed at the public, CORS
`GET /.well-known/revocations/{jti}`, watched answering both `revoked` and
`not_listed`. A single certificate can be revoked
(`POST /api/v1/pki/certificates/{serial}/revoke`) and looked up at
`/.well-known/revocations/certificates/{serial}` (built). A renewal revokes the
certificate it supersedes (reason `superseded`; observed: only the newest
stays live, a superseded serial answers `revoked` at the public lookup).
`GET /api/v1/pki/certs` lists the certificates themselves, and certificate
rows 90 days past expiry are deleted hourly, audited per tenant.
`DELETE /api/v1/pki/certs/{certId}` (which revokes the *enclave*) was observed
revoking a disk-bound node's enclave, `audited: true`, its newest result
published `revoked`.

Nothing revokes on its own by default - not a lost heartbeat, not a vendor
advisory. A tenant's opt-in revocation of enclaves left stale too long was
observed revoking (a stopped cVM's enclave revoked `stale_heartbeat`, its
entry stored first); its hold-back has not been
observed. A revocation is sticky to the node: its node id is refused at
enrolment (`OCCAM_ERR_010`) until an administrator calls
`POST /api/v1/enclaves/{id}/reinstate`; the agent exits 79 on that refusal,
which its unit does not restart (deployed, never observed). A
revocation heard at run time still exits 1, so that a certificate revoked
without its enclave is recovered by enrolling again.

The live stream was watched delivering: `GET /api/v1/revocations/stream`,
opened through the ingress with the tenant's OAuth client, received the
`revocation` event. The stream is tenant-scoped: an administrator token
without a `tenant_id` claim is the system tenant's and does not hear another
tenant's revocations (the cross-tenant view is
`GET /api/v1/revocations?tenant_id=`). The agent in an SNP guest logged
`REVOCATION RECEIVED - clearing identity and shutting down` on
`/v1/events/revocations` 1.5 s after the revocation, cleared its mTLS
identity, zeroized its secrets and exited; systemd restarted it and it
re-enrolled under a new enclave id, `verified` within 6 s. The dashboard's
receipt of an event has not been watched.

### PKI and keys - measured

One naming convention, `REGION_eu-west-gra_*` and `T_eu-west-gra_<tid8>_*`,
with the region always given and never defaulted.

**The regional root rotates**: `POST /api/v1/pki/root/rotate` is deployed
and has been run (observed): a planned rotation from epoch 1 to 2, every
tenant CA signed again under the new root, both roots in the ingress's agent
CA. The agents then renewed under the new root, and the old root stopped
being trusted at its horizon, after which `--agent-ca` wrote the new root
alone (observed). Not observed: `POST /api/v1/pki/root/retire` answering
`200` during an overlap (it answered `409`, the horizon having come first),
a compromise rotation. The older `OCCAM_PKI_ROOT_ROTATE=1` only renamed a
legacy root to its canonical name, once, and is no rotation.

A **tenant CA rotates** (`POST /api/v1/pki/rotate`), observed on a
throwaway signing tenant: a
`planned` rotation, the previous CA published in `previous` until its last
certificate expired, the agent renewed onto the new CA; then a `compromise`,
its live certificate revoked, the agent told on its revocation stream and
enrolled again with its enrolment credential; the same compromise request
sent again refused `409` naming the epoch in force; both rotations audited
first. Not observed: a tenant's own caller refused past two retired keys.

### The audit log - built

Append-only against `UPDATE`; each entry chained by `HMAC-SHA256` under a
per-tenant key OKMS wraps, verifiable by an admin through
`POST /api/v1/audit/verify`. No verification of the live chain is recorded.
Each entry's details are sealed under the tenant's audit data key, wrapped by
OKMS (`details_format = 2`, observed); older entries keep their per-entry OKMS
encryption, and the CSV export lists them unopened, their details withheld and
counted (observed). The listing filters by action, actor type and
enclave before it pages, and refuses an unknown filter (400), observed through
the SDK. Older entries answer `unverifiable`, never `verified`. The S3 and
syslog exports refuse - do not use them for retention.

The entry is **mandatory**: every audited action writes it first and, when
audit-svc cannot store it, is not performed (`503` `OCCAM_ERR_016`), so
`audited` is always `true` - and while audit-svc is down, nothing audited
happens (administration, enrolment, attestation results). Observed live: a
revocation and a measurement removal answering `audited: true`, the entry of
an automatic revocation (`enclave.revoked` under the system actor
`enrollment-svc:stale-revocation`, stored before the revocation); not read
back live: the entry of a revocation route naming its caller. Each
attestation is one entry, api-gw's `attestation.completed` or
`attestation.failed` (observed).

### The clients - tested, and the SDK measured

| Client | What it does | Evidence |
|---|---|---|
| Python SDK 1.1.0, `ovhcloud-occam` | `occam.verify` (revocation lookups, `discover`), `occam.signer_evidence`, `occam.client` (`client_credentials` or `username=`/`password=`), `occam.tenant_signing`, `occam.secret_split`, `occam.secret_wrap`, `occam.tdx_measurement`, `occam.tdx_image`, `occam.share_releaser` (`occam-share-releaser`), `occam.image` (`occam-image`), `occam.enrolment_credential` (`occam-credential`), `occam.firmware` (`occam-firmware`), `occam.relying_party_nonce` | Its test suite, part of it against a real AMD Turin report; an end-to-end run against the deployed service with the released wheel installed, without a failure; the [kit](../sdk-python/README.md) followed end to end on a clean install. Its rule on `cpu_claims.snp_tcb.signing` accepted a real result carrying it at its level and refused a floor one microcode step above. On PyPI as `ovhcloud-occam` |
| Terraform provider | Tenants (with their automatic revocation of stale enclaves, `auto_revoke_stale_after_secs`), measurements, enrolment credentials (drawn where Terraform runs, written to a 0600 file and never to state, re-signed on a tenant-key rotation, revoked at destroy); enclaves and enrolment-policy data sources | Go tests, fixtures the handlers' JSON, a real Terraform driven against a stub of the handlers. The acceptance test (one credential registered, read back and revoked) passed against the live control plane; `auto_revoke_stale_after_secs` has not run against the service |
| `occam-verify` (Rust) | Result verification and independent secret unwrapping | Its tests. No `tee` signer check |

### The dashboard and the infrastructure - tested

Sixteen screens on real data, each showing its own query failure; its tests,
lint and type check run against fakes, not a live server. Deployed and looked at in a browser: the compact PKI and KMS
tabs and the Tenants table (each tenant's protection count, the hardening
report in a row's details), and the revocations panel saying `Every 15s`, the
poll, to an administrator, whose stream carries one tenant's revocations.
Enclaves show the policy "selected by measurement" (the field behind it is
built and deployed); the Measurements page asks for an explicit
acknowledgement before a withdrawal and refuses one for a gate-2 tenant
(above); Enclaves → Architecture draws interactive sequence diagrams of six
workflows with the keys each uses. No screen for signed policies: the tools
above drive them. A Transparency page (deployed, seen in a browser) shows an administrator the release in service (the decision
plane's launch bundle recorded for the measurement in service, its commit,
links to the public transparency page opened on that measurement, to the
bundle, to the occam-transparency tag of its sources and to the release log
the discovery document names, and to the public demo opened on that same
measurement, so the demo link follows each deploy), the record of that
bundle on the same tab, the `occam-dp-bundle fetch` command a reader
runs to verify, and in a History sub-tab, read only when opened, only the bundles recorded before it; it verifies nothing itself and
reads no release log entry (the public page does). Each secret stored whole is
marked readable by the operator, the policy editor warns when a split secret
is no longer required, and an image policy's declared key mode is shown
(declared, not attested). The dashboard is in English by default, with a
FR/EN switch kept in the browser; messages the service returns stay in
English. Deployed: an enclave's page in sections
(identity, platform and TCB, measurement and its whitelist row, the published
firmware the measurement was computed with, keys and key mode, policy,
attestations, certificates), Role and declared key mode filters on the
Enclaves list, a search and type filters on the Policies page, and a
Firmware tab saying whether each published firmware has a newer upstream
release, which the browser asks of GitHub and Launchpad (the control plane
makes no request of its own).  The home page's fourth tile is the fleet's
TCB posture (the active enclaves in scope by the posture verdict of their
newest passing record, each count a link to the filtered Enclaves list;
"Not measured by this service version" when the service sends none). The Policies list shows, per row, the tenant's policy set
signed or not (a state it could not read is never shown as unsigned), the
firmware posture required ("not recorded" when the answer carries none), the
GPU part and what a release requires, with a detail row opened under it
(measurements read only then), policies in force first; a failed read is an
error, never "no policies"; and an opened policy is laid out in two columns
(general, admission, secrets and root; measurements), the GPU part below.

The NetworkPolicies are default-deny both ways with twelve targeted rules, and
four more for the decision-plane guests, which reach PostgreSQL through
`decisionPlane.guestCidr`. An availability probe runs every minute on the
control-plane host; no figure exists and nothing alerts.

### The agent package - measured, and not the binding control

`--verify okms,reproducible` at install; `reproducible` rebuilt the package
byte-identical on one machine - *repeatable*, not yet *reproduced*. api-gw
serves the `.buildinfo` beside the `.deb` and its signed checksums, and
the check `--verify reproducible` runs was observed against the service:
the package served by the control plane and its `.buildinfo`, fetched from the addresses that mode reads, rebuilt identical by the tool it runs (`verify-deb-reproducible.sh`) (the installer itself not run for it). `--verify sigstore` is
refused: no release has ever been published with a Sigstore bundle. Neither
is what stops a substituted agent: the launch measurement is.

### The fixes of an internal audit

The fixes of the high findings of an internal audit are deployed. **Observed** on the running deployment:

- **Gate 2's key is a signed chain**: the tenant key is the end of
  `whitelist_keys`, INSERT-only, each later link signed by the key before
  it; `tenants.whitelist_pubkey` is a cache held to it. Observed: the
  tenant's chain ends with its column's key, policies and whitelist verified
  under it. Not observed: a rewritten column refused.
- **Keycloak has its own database role**: role `keycloak`, Secret
  `occam-db-keycloak`, owner of the `keycloak` schema, `occam` with no
  privilege on it. Observed: the deploy reads it back, and Keycloak runs
  under its role.
- **No KMS key is rotated in place**: `POST
  /api/v1/kms/keys/{name}/rotate` answers `409` with the reason for the
  key's family; the dashboard's Rotate button is gone. Observed on the
  tenant's PKI key.
- **Agent headers are believed only from the ingress's own certificate**:
  the ingress presents a client certificate CN `occam-ingress-proxy`
  (Secret `occam-ingress-proxy-tls`), and api-gw, pods and guests, requires
  it as well as the address. Observed: forged agent headers sent straight to
  both guests answered `503`; real agents still admitted. The host's root
  still can (it reads every Secret).

Deployed, **not observed**:

- **A transient refusal no longer stops agents**: `503` with
  `Retry-After`, not `401`, for an unreachable database or a peer outside
  `OCCAM_TRUSTED_PROXIES`; an agent stops only after three `401`s over at
  least 300 s; the disk-bound node restarts a dead agent up to five times
  before powering off. The `503` on an unavailable database was watched
  (seven `503`s, backing off from 2 to 128 s, never a `401`, then attesting
  again without enrolling); an agent surviving a burst of `401`s, which the
  deployed service cannot provoke, is held by the agent's tests, accepted so.
- **A GPU report alone is refused**: verifier-svc refuses an
  `NVIDIA_*_CC` type with the reason, and `/v1/attest` refuses `400` a
  `tee_type` other than the enclave's. Neither refusal has been watched live.
  The discovery document's `tee_types_refused` (today `NVIDIA_B300_CC` and
  `AMD_MI300X`) **is observed**.


### cVM (Confidential VM) images (`occam-image`) - SEV-SNP and TDX

**Plain volumes, measured on SEV-SNP**:
`occam-image build --plain-volume NAME=PATH:SIZE[:follow-symlinks]`, dedicated
disks besides `/data` that are not encrypted and have no integrity, for
public data the application verifies itself. One image per key mode
(`whole`, `split`, `customer`), each booted twice: the volume formatted at
the first boot and mounted `nodev,nosuid,noexec,nosymfollow` (one volume
built `:follow-symlinks`, without the last), the mounter's lines on the
serial console, `blkid` from the host reading the ext4 filesystem, the same
filesystem found again and not formatted at the second boot, the cVM
attesting. Not measured: a mount point owned by another account than root,
the mounter's refusals in a cVM, and any write speed. Not on Intel TDX (a
TD's devices are measured), not with a GPU profile.

**Measured on SEV-SNP**: an Ubuntu 24.04 cloud QCOW2
converted by `occam-image build`, `occam-image verify` recomputing the
measurement with `sev-snp-measure`, registered (`source = build`, the
service's measurement equal to the builder's, signed policy, secrets), and
booted as a cVM in `whole` and in `split` mode - keys claimed, root LUKS2
opened, full dm-verity check, `/data` formatted with integrity at first boot,
`switch_root`, the running Ubuntu's agent attesting every minute, no login
prompt and no cloud-init on its console. Two split-key builds from a pip
install of the SDK are identical. In `split` mode the customer's releaser
serves its shares only after verifying the decision plane's evidence, the
policy signature and the image's measurement. Refusals: the releaser down
leaves the disks locked; a bit flipped in `root.img` is refused by dm-verity
although both keys were released; a releaser pinned to another measurement
refuses at start; an image's retired policy refuses its next attestation
(`policy_retired`, the agent's exit 77, not restarted). Two cVMs of one image
run at once, each its own node, both `verified`.

**Measured on Intel TDX** on an Intel Xeon Gold 6542Y host (Ubuntu 25.10,
QEMU `1:10.1.0+ds-5ubuntu2.6`) with the SDK installed by pip: a whole-key
image and a split-key image built under `tdx-u2510-4c-8g`, `verify` without
a failure, `register` with the service's `/compute?tee_type=TDX` computing the
builder's measurement with the root hash, the TD launched with
`image-guest.sh`: keys released (the hardware's TD
measurement the registered one), full dm-verity check, `switch_root`, its
running system's agent attesting `UpToDate`. The split image's releaser on
the TDX host was pinned to the decision plane's measurement; launched again
with the releaser stopped, the TD kept its disks locked. A TD enrolled with
its own enrolment credential.

**The enrolment credential** is observed on SEV-SNP and TDX: cVMs booted with
theirs (`occam-image register --credential-out`, then `image-guest.sh
--enrolment-credential`) to `verified`; an image launched without it stopped
before `switch_root` (`occam-agent --claim-once exited 79`), its disks locked.
On TDX the credential's drive is attached at every launch, so the profile
carries ACPI digests generated for those devices.

**Application secrets** are observed on SEV-SNP: an image built
with `occam-image build --secret NAME=PATH` and registered with `register
--secret-value NAME=FILE` stores the value as `<image id>-NAME`, bound to the
image's policy; once enrolled, the running system's agent claims it and
writes it to PATH, under `/run/occam/secrets/`, in a whole-key and in a
split-key cVM (whose `occam-image releaser` served the secret's share).

**Not observed:** a policy revoked refusing the keys at boot; the printed
systemd unit installed; on TDX, two TDs of one image at once and an
application secret. The firmware is published by the control plane, SEV-SNP
and TDX ([Obtain and verify the firmware](../attestation-service/how-to/obtain-and-verify-firmware.md)),
and `occam-image --firmware` fetched and verified both profiles' firmware
from it (observed). Customer guide:
[Build a cVM image](../attestation-service/how-to/build-a-confidential-vm-image.md).

**Under Cloud Hypervisor** (SEV-SNP, deployed and observed,
one image on one host): an image built under a QEMU profile was launched by
Cloud Hypervisor v55.0 from Oak's stage0, its launch measurement computed by
the service (`compute_measurement(vmm="cloud-hypervisor")`, `source =
build`, with its root hash), the policy requiring the measured root; its root
was verified, `/data` unlocked and the running system attested 12.9 s after
launch. Not shown: a second image or host, the stage0 build reproduced
elsewhere; a snapshot is refused by Cloud Hypervisor under SEV-SNP.

### Confidential Kubernetes (cK8S) - observed in part

The node is the enclave: each Kubernetes node is an enrolled oCCAM cVM, a
pod gets an attested identity from its node's agent, the Kubernetes server
runs outside every enclave and is trusted for nothing. The pods of one node
are isolated by the VM's kernel, not the CPU; a sensitive pod gets a node of
its own (a pool whose VMs run that pod only, by placement and allowlist;
nothing new to build, a one-pod pool never run). A pod as its own enclave is
not planned.

**Observed** on an SEV-SNP host and an Intel TDX host: node images built
and pools registered with `occam-k8s` (the service computing each builder's
measurement); SEV-SNP nodes and an Intel TDX node on a tap
(its measurement the registered one) enrolled, `verified` and joined to a k3s
server outside any enclave (`Ready`, the label and taint declared by the
server, not attested); the NRI plugin admitting the allowlisted pod and
refusing the other; a node revoked through the audited route, its fence
stopping every pod, the revocation controller asking for a cordon (declared);
a `hostNetwork` relay pod's EAT from its node's pod socket verified
through the decision plane's signer evidence and bound to the pod, from the
host and through the public ingress; a node's agent refusing the other pool's
node as a WireGuard peer (`measurement_refused`). A cluster has run in the
customer key mode (oCCAM storing no secret of its nodes).

**Not observed in a node**: `occam-runc` refusing an exec, a pod's secrets
through the node's CSI driver, a WireGuard tunnel carrying pod traffic
between two nodes, the signed allowlist (no node pins a tenant key), join
rotation, `upgrade`, the systematic observation of a cluster's refusals and
acceptances, the full test sequence on an Intel TDX node. Customer page:
[A pool of confidential Kubernetes nodes](../sdk-python/11-kubernetes-nodes.md).

## What does not work, and must not be shown as working

| | State |
|---|---|
| Intel TDX | **Works on one host, measured**: TDs on an Intel TDX host enrol and attest through the deployed control plane under the TD measurement, `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` (registers in `cpu_claims.tdx`), computed by `/compute?tee_type=TDX` and stored `source = build`; Intel's verdict `UpToDate`; whole-key and split-key `occam-image` TDs observed. **Not to be shown as working:** two TDs of one image at once, a version-5 quote from a TD of ours (proven only on two genuine quotes published by others; accepted), an operator floor on Intel's verdict, a second TDX host, OVMF or QEMU build. The Intel TDX test host runs Ubuntu 25.10, out of support since July 2026 (open) |
| Intel SGX | **Not supported**: no verifier, no TEE type, no agent path. The former SGX verifier was never run against an SGX quote |
| GPU CC, CPU+GPU co-attestation | **Works on one host, observed**: on an NVIDIA HGX B300 host (VBIOS 97.10.86.00.0B, whose RIM NVIDIA publishes for chip SKU 887R), a TD holding the eight B300 attests `TDX_WITH_NVIDIA_GPU`, `UpToDate`, its eight GPUs read through NVML and verified by NVIDIA's NRAS (route A, no service key), and by the service's own route B; the result under EAT profile v3 with eight `gpu_claims`, `hwmodel` `GB110`, the audit entry `gpus:8 gpu_verdict_source:nras`, also under a policy with a signed GPU part. Also observed: the GPUs' ready state set by the agent; a VBIOS off the policy's list refused `gpu_requirement_not_met`; NRAS cut, the agent answered `503 OCCAM_ERR_012` and backing off; a GPU image built by `occam-image` (TD measurement computed by the service, `source = build`), its weights key released on GPU evidence and its weights volume opened; GPUs in `devtools` refused by their measurements. GPU compute right under CC with torch and transformers; vLLM 0.32.0 computes wrong on this chip (sm_103). **Not shown**: the CC and devtools mode enforced by the policy, a `SEV_SNP_WITH_NVIDIA_GPU` enclave, confidential inference end to end, a second GPU host. Powering off a TD that held the GPUs leaves its KVM VM alive and needs a host reboot (open). A GPU type alone is refused, and `AMD_MI300X` too (`tee_types_refused`); an attestation without GPU evidence is a CPU-only result (`gpu_claims` null), never an attested GPU: require the GPUs (`occam.require_gpu`), never the type |
| Post-quantum encryption | Deployed (**built**): the confidential inference channel's one suite MLKEM1024-P384 (KEM `0x0051`, HKDF-SHA384, AES-256-GCM) in the SDK and the demo page, X-Wing refused, to the gateway's key born in the attested VM, the gateway in no image yet (every inference image to rebuild); HPKE X-Wing (ML-KEM-768 + X25519, KEM `0x647a`, HKDF-SHA256, AES-256-GCM) before it; `secret_wrap` v2, HPKE X-Wing single-shot to an X-Wing key the agent registers beside its P-256 key (enrolment binding v3), a tenant able to require it and every tenant from 2027-01-01. An agent without an X-Wing key still receives ECIES P-256 (v1). **Not to be shown as working:** a post-quantum inference exchange (no inference gateway deployed); a v2 release until one is read back. Hybrid TLS (`X25519MLKEM768`) is observed at the service's ingress and between the services (a client without it is served in X25519; the agent's handshake through the ingress not observed). ML-KEM-1024 (`secret_wrap` v3 in MLKEM1024-P384, `SecP384r1MLKEM1024` at the ingress) is deployed; no v3 release and no ML-KEM-1024 handshake observed yet. Signatures and AES-256 at rest stay classical by design. Every key and cryptographic operation is listed in the CBOM published with each release |
| High availability | Single node, one database instance, one replica per service; only the decision plane has two guests. 99.5 % availability announced, not measured |
| Air-gapped operation | Observed: air-gap turned on through the API with the TCP egress of the decision-plane guests and of the pods cut except to OKMS; ten minutes of SEV-SNP and TDX attestations from cache, no failure; the shared VCEK cache serving an enrolment after the verifier pods restarted; an enrolment refused at once with the cache emptied; everything restored. The pods' cut was not certain for up to 67 s (k3s's network-policy controller) |
| Rotating an OKMS key in place | Refused for every key (`409` with the reason), observed on the tenant's PKI key |
| Rotating the regional PKI root | Deployed, a planned rotation carried through (epoch 1 to 2, agents renewed under the new root, the old one untrusted at its horizon, observed); a compromise rotation not run. A tenant CA does rotate (above) |
| A refused CSR's answer, an enrolment refused on the platform TCB | Deployed, not observed: a malformed CSR answered `400 OCCAM_ERR_001`, a TCB refusal `400 OCCAM_ERR_008` and a verifier that cannot decide `503` |
| Audit export | S3 and syslog refuse |
| Onboarding a second customer | **Works, observed**: the operator's onboarding tool made a tenant, its own OAuth client (its token checked: its `tenant_id`, audience `occam-api`, no `occam-admin`, `GET /api/v1/tenants` listing that tenant only) and a dashboard user, who replaced the temporary password at the account console and whom the dashboard shows that tenant alone; a second run changed nothing, rotating the secret replaced it, disabling then enabling the client worked. Not tried: a sign-in during a deactivation |

## Running a demo

Single-node K3s on the SNP host, which is also the control-plane server. Every
block names the machine it runs on.

**Tested reference platform** - every value measured on the reference
platform:

| | |
|---|---|
| CPU | AMD EPYC 9135 (Turin), 16 cores, 1 socket |
| Board / BIOS | MiTAC S8056GM2NE / AMI BIOS V1.42 (UEFI) |
| BIOS settings (AMI Aptio) | SVM; **SMEE** Enable (required); **SEV Control** Enable; **SEV-ES ASID Space Limit** (Chipset → CPU Common Options) = concurrent SNP guests + 1, 1007 on the reference platform (1006 SNP ASIDs), and 1 disables SEV-ES and SNP; **SEV-SNP Support** Enable; **SNP Memory (RMP Table) Coverage** Enabled (Auto means disabled); IOMMU Enabled. Item names of an AMI Aptio BIOS, as OVHcloud's SEV-SNP guidance gives them (public sources: OVHcloud KB0044018, AMD 58207); the values set on the reference platform were not recorded, but for that limit |
| OS / kernel | Ubuntu 24.04.5 LTS, kernel `7.0.0-38-generic` at the last audit (an SNP host needs 6.11 or later; an unattended update moves it at a reboot, so re-run the audit after every reboot). Command line `mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1`, the required one, SME active (measured); **never `iommu=pt`**, which turns SEV-SNP off |
| GRUB (`/etc/default/grub`) | **Required:** `GRUB_CMDLINE_LINUX_DEFAULT="mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1"`, no `iommu=pt` anywhere, then `update-grub` and a reboot. Check `cat /proc/cmdline`; `journalctl -k -b 0` must show `Memory Encryption Features active: AMD SME` (and `/proc/cpuinfo` the `sme` flag); `cat /sys/module/kvm_amd/parameters/sev_snp` must read `Y`. SME - the host's memory encrypted, not only the guests' - is required by design; the reference platform shows the `AMD SME` line, the `sme` flag and an audit of 29 PASS, 0 FAIL, `oCCAM READY` (measured). Its `GRUB_CMDLINE_LINUX="nomodeset console=tty0 console=ttyS0,115200n8"` is the host's serial console, not a requirement |
| If SEV-SNP does not come up | `kvm_amd: SEV-ES disabled (ASIDs 0 - 0)`: the ASID Space Limit is 1; `AMD-Vi: SNP: IOMMU disabled or configured in passthrough mode`: remove `iommu=pt`, enable the IOMMU; no `SEV-SNP: RMP table physical range` line: RMP coverage left on Auto; `vm-type SEV-SNP not supported by KVM`: one of these, or a kernel below 6.11 |
| SEV firmware | API 1.58 build 6 (SEV and SEV-SNP) |
| SNP guests | 1006 SEV-SNP ASIDs; the deployment runs its 2 decision-plane guests beside an agent test guest, the disk-bound node, the public demo's VM and its confidential Kubernetes pool |
| Guest stack | QEMU 10.0.0; OVMF AmdSev **RELEASE**, edk2 `edk2-stable202611` (`556dcfb466`), SHA-256 `9bc9ce1f…28e6`; Cloud Hypervisor v55.0 with Oak's stage0, observed for one image |
| Control plane | K3s v1.37.2, Helm 4.3.2, CloudNativePG, PostgreSQL 16.16 on Debian trixie, Traefik 3.8.0 ingress |
| Toolchain | Rust 1.100.0, Go 1.27.4 |

Other hardware may work; none has been tried.

```bash
# control-plane server and SNP host, from /opt/occam - deploy
sudo ./host-audit.sh
sudo ./03-setup.sh
./06-deploy.sh --deploy --region <region> --domain <domain> --tenant <NAME>
```

Admit the guests to PostgreSQL with
`./06-deploy.sh --deploy --decision-plane-guests 192.168.100.3/32,192.168.100.4/32`;
the value is kept in `.env` for later deploys. Never `source`
`.env` into the shell that runs the deploy.

```bash
# control-plane server and SNP host, from /opt/occam - build, launch and route two decision-plane guests
sudo ./build-amdsev-ovmf.sh
sudo OVMF=<AmdSev build> ./snp-lab.sh --measured-boot --keep   # the agent test guest, which the post-deploy sequence needs running
sudo ./build-decision-plane-initrd.sh --trusted-proxies 192.168.100.1/32 --dns 213.186.33.99   # once, for every instance; the kernel from dp-kernel.pin.json
sudo ./decision-plane-guest.sh --creds-from-cluster
sudo ./decision-plane-guest.sh --instance 1 --creds-from-cluster
sudo ./decision-plane-route.sh --to-guest
sudo ./decision-plane-route.sh --status
sudo ./decision-plane-route.sh --verify-latest
```

```bash
# a control-plane server outside production, from /opt/occam - at the end of the demo
# (never on a deployment whose guests serve the API in production)
sudo ./decision-plane-route.sh --to-pods
```

Three things to check before trusting what the screen says, because none of
them surfaces as a failure:

1. **Which signer answered.** `GET /.well-known/attestation-service` says
   `result_signer`; `--status` says where ingress routes.
2. **Where the tenant's key is**, if the demo claims the tenant signed. In the
   kit it is on the tenant's own machine; for the disk-bound node it may be
   on the SNP host - say so.
3. **That a green deploy is a green build.** `06-deploy.sh` compiles no
   test target; run `cargo test` for the crates you changed.

`99-uninstall.sh --clean-kms` deletes oCCAM's keys from the OKMS domain - the
names matching `OCCAM_KEY_NAMES` (`99-uninstall.sh`), rotated tenant
CA and root keys included - and lists and keeps the others. On a shared OKMS
instance, read that list before confirming: another deployment's oCCAM keys
match the same pattern. A test holds it to every key name the code and the
deployment scripts give.

## Go further

- [Capability matrix](capability-matrix.md)
- [Known gaps](known-gaps.md)
- [The attested decision plane](../attestation-service/reference/attested-decision-plane.md)
