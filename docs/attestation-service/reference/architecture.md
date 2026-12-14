---
title: "Architecture - how oCCAM works end to end"
excerpt: "The reference for a customer architect and an auditor: every component, every workflow, every key, and what is measured, built, written or absent"
updated: 2026-12-03
status: built
---

# Architecture - how oCCAM works end to end

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

The reference for a customer architect and an auditor: every component,
every workflow with its code and its evidence, every key, and every trust
boundary. It is read against the code of the service's repository: its
control plane, its agent, its clients, its deployment scripts, its chart and
its database schema. Every row
says how far it is proven, with these markers:

| Marker | Meaning |
|---|---|
| ● | **observed**: seen working on real hardware. Unless a row says otherwise, the machine is an AMD EPYC 9135 (Turin) host, kernel 7.0, which runs the control plane **and** the SEV-SNP guests. Intel TDX rows were observed on an Intel Xeon Gold 6542Y host |
| ○ | **built and deployed**: compiled, its tests passing on the server, running in the deployment, but the behaviour named has not been watched on hardware |
| ✗ | **absent**: stated as a fact of the design (a trust-boundary row that says *cannot be detected*); what is not built is under [Not yet available](#not-yet-available) |

## Before you start

- For the customer procedures, read the how-to pages linked from each
  workflow; this page explains, it does not replace them.
- Names of internal services, routes and scripts appear on purpose: a trust
  boundary cannot be judged without seeing both sides. Commands that need a
  node shell name the machine they run on.

The detail pages remain the reference for each topic:
[Keys and trust](keys-and-trust.md),
[the attested decision plane](attested-decision-plane.md),
[high availability](high-availability.md),
[Trusting the verifier](trusting-the-verifier.md),
[the EAT profile](eat-profile.md) and [the API reference](api-reference.md).
[The capability matrix](../../as-built/capability-matrix.md) carries the
file-by-file evidence for each capability.

---

## 1. What oCCAM is

oCCAM is a hosted attestation service for cVMs. An agent inside
an AMD SEV-SNP guest or an Intel TDX trust domain proves, with a report
signed by the CPU, which software was launched. oCCAM verifies that report
against the manufacturer's root of trust, applies the tenant's policy, and
issues a signed Attestation Result: a JWT, ES256, using the EAT profile. The
result gates secret release and certificate issuance. Secrets are released by
ECIES to a key the quote committed to, and by default 2-of-2, with a share
the customer keeps behind its own releaser (a cVM image in the key mode
`customer` leaves oCCAM no part at all: the customer's releaser holds each
key whole); a hybrid post-quantum wrap
(HPKE X-Wing) is deployed, no v2 release read back yet
([Not yet available](#not-yet-available)). On top of secret release,
`occam-image` turns a customer's QCOW2 into a cVM (Confidential VM) whose LUKS2 +
dm-verity root and LUKS2 `/data` open only after it attests.

On TDX the measurement is the TD measurement over MRTD and RTMR0-2 (the
firmware, the kernel, the initrd and the command line), and the TCB verdict
is Intel's. SGX is not supported. GPU attestation is a stub, and a GPU
report alone (`NVIDIA_*_CC`) is refused.

**The one question it answers:** *is the workload in this cVM
the software the tenant approved, running on genuine, sufficiently patched
hardware, right now?*

---

## 2. The big picture

### 2.1 Components and channels

```text
 TENANT (customer machines)                    SNP HOST (bridge 192.168.100.0/24, host = .1)
+-----------------------------------------+   +------------------------------------------------------------+
| tenant signing key  ECDSA P-256 PEM     |   | agent guest            .2      occam-agent                 |
|   (oCCAM stores the public half only)   |   | decision-plane guest 0 .3  ┐   api-gw + verifier-svc +     |
| sign-whitelist.py   gate 2, policy sets |   | decision-plane guest 1 .4  ┘   policy-engine, key born in  |
| split-secret.py / occam.secret_split    |   |   ONE measurement for both     each guest (result_signer=tee)|
| provision-disk-bound-node.py (SDK)      |   | disk-bound node        .20     dm-verity root, LUKS2 /data,|
| Relying Party + Python SDK              |   |                                occam-agent --claim-once    |
| occam-image build / verify / register   |   | occam-image cVMs               LUKS2 + dm-verity root,     |
|   (customer QCOW2 -> cVM)               |   |                                keys claimed in the initrd  |
+----+-----------------+------------------+   | share releaser :8099 on .1     `kept` shares               |
     | (1) admin API   | (2) public GETs    |   +----+---------------------------+-----------------+---------+
     | Keycloak bearer | no credential      |        | (3) agent routes, mTLS    | (9) agent to   |
     v                 v                    |        v                           |  releaser      |
+-- CONTROL PLANE: k3s on the SNP host, namespace occam-system ------------------+ |                |
| Traefik: TLS; agent Ingress verifies the client cert against the regional      | |                |
|   root (auth-tls-verify-client optional, depth 2) and forwards the cert headers |
|   upstream presenting its own client certificate, CN occam-ingress-proxy        | |                |
|        |                                                                        | |                |
|        v   Service occam-api-gw (name, ClusterIP and port never change)         | |                |
|        +--- okms mode: selector -> api-gw pods                                  | |                |
|        +--- tee mode:  EndpointSlice occam-api-gw-guests -> guests .3, .4 ------+-+ (on the bridge) |
|                                                                                |                  |
| +-- pods ----------------------------+   enrollment-svc :8443  nonce -> quote -> gates -> leaf  |
| | api-gw :8446  (okms-mode signer,   |   audit-svc :8447       HMAC chain, per-tenant data key    |
| |   JWKS, discovery, revocations)    |   Keycloak (realm occam) RS256; occam-dashboard,           |
| | verifier-svc :8444                 |     occam-automation clients                               |
| | policy-engine :8445                |   dashboard (React SPA)                                    |
| +------------------------------------+                                                            |
|   (4) internal TLS (Helm CA) + a bearer per calling service (OCCAM_INTERNAL_TOKEN)              |
|   (7) PostgreSQL: CloudNativePG cluster occam-db, 31 tables, no Row-Level Security              |
|       guests admitted by decisionPlane.guestCidr (networkpolicy-decision-plane.yaml)            |
+----------+-----------------------------------------+--------------------------------------------+
           | (5) OKMS mTLS                           | (6) HTTPS, no credential
           v                                         v
  OVHcloud OKMS https://eu-west-gra.okms.ovh.net     AMD KDS kdsintf.amd.com: VCEK, ASK/ARK, CRL
  REGION_eu-west-gra_* and T_eu-west-gra_<t8>_*      Intel PCS: TCB info, QE identity, CRLs (no key needed)
```

| Arrow | Channel | Authentication | What crosses it |
|---|---|---|---|
| (1) | tenant or operator to `/api/v1/*` | TLS at the ingress (Traefik), then a **Keycloak RS256** bearer. People use the dashboard (client `occam-dashboard`, password login). Machines use an OAuth client of their tenant (`client_credentials`), scoped by its `tenant_id` attribute: `occam-automation` for the tenant the deployment creates, and `occam-<slug>` for each customer the operator onboards. The SDK does both (`OccamClient(client_secret=…)` or `OccamClient(username=, password=)`). `is_admin` comes only from the realm role `occam-admin`. An older service accepted an **ES256 JWT signed by `REGION_<region>_JWT_SIGN`** as a machine credential; that branch is removed (`middleware/auth.rs`) | tenants, whitelists, signatures, policies, secrets, revocations |
| (2) | anyone to `/.well-known/attestation-service`, `/.well-known/jwks.json`, `/.well-known/signer-evidence[?kid=]`, `/.well-known/revocations/{jti}`, `/.well-known/revocations/certificates/{serial}`, `/.well-known/firmware` and `/.well-known/firmware/{sha256}`, `/eat/profile/v2` (and `/eat/profile/v1`, superseded), `/agent/*` package downloads | **none**: public GETs, served at the root and again under the issuer's path (`/api/...`), `/agent/*` at the root only | public keys, AMD evidence, revocation verdicts, the published firmware |
| (3) | agent to `POST /v1/enroll/nonce` and `POST /v1/enroll` | **none** at the transport: public, rate-limited, 64 KiB. The enrolment quote is the credential, with the proof of possession of the tenant's enrolment credential, which names the tenant | an enrolment nonce out; quote, CSR, encryption public key, that nonce and the credential proof in |
| (3) | agent to `POST /v1/nonce`, `/v1/attest`, `/v1/heartbeat`, `/v1/secrets/{name}/release`, `/v1/enroll/renew`, `GET /v1/events/revocations` | **mTLS**: the ingress (Traefik) verifies the client certificate, and refuses in the TLS handshake one the regional root did not sign. api-gw believes the forwarded headers only from a peer in `OCCAM_TRUSTED_PROXIES` that presents the ingress's client certificate, CN `occam-ingress-proxy` (observed: agent headers forged from the host refused `503` by both guests), then checks the enclave (`enclaves.status`) and the certificate serial (`agent_certificates`). The check is cached for 10 s and fails closed | quotes, nonces, results, wrapped secrets |
| (4) | api-gw to verifier-svc, policy-engine, audit-svc, enrollment-svc | one-way TLS with a CA that Helm mints (`internal-tls.yaml`), plus the calling service's own bearer `OCCAM_INTERNAL_TOKEN`, each callee accepting the SHA-256 of its callers' bearers alone. **Not mTLS**. Inside a decision-plane guest, verifier-svc and policy-engine are on loopback | verification requests, evaluations, audit entries |
| (5) | the control-plane services and the guests to OKMS | **OKMS mTLS** with one OKMS client certificate (Secret `occam-okms-mtls`) | sign, encrypt, decrypt, create key; never the key material |
| (6) | verifier-svc to AMD KDS and Intel PCS | HTTPS, no credential. Everything served is signed by the manufacturer | VCEK, ASK/ARK, CRL; Intel collateral |
| (7) | every service and guest to PostgreSQL | password, over TLS, the server verified (`sslmode=verify-full` against the database's CA, whatever `DATABASE_URL` says; a session without TLS refused, observed) | all state |
| (8) | api-gw to Keycloak | HTTPS | the realm JWKS |
| (9) | agent to the customer's share releaser (`occam-share-releaser`, `occam-image releaser`) | the URL in `OCCAM_SHARE_RELEASER_URL`. When the releaser runs on the SNP host itself, this is plain HTTP on the host's bridge (`http://192.168.100.1:8099`) | `GET /nonce`, then `POST /share` with the attestation JWT and `recipient_pubkey_b64`. The answer is `{wrapped}`, ECIES to the result's `enclave_encryption_key`; the releaser has no other mode, and the agent refuses a share in the clear |

### 2.2 The two modes of the decision plane

```text
                     the ingress (Traefik)
                               |
               Service occam-api-gw (name, ClusterIP, port never change)
                               |
      decision-plane-route.sh --to-pods          decision-plane-route.sh --to-guest
      selector restored                           selector removed; EndpointSlice
                |                                 occam-api-gw-guests written, recorded in
                |                                 .env as OCCAM_DECISION_PLANE_GUEST_ENDPOINTS,
                |                                 kept by every deploy (decisionPlane.guestEndpoints)
 +--------------v---------------+       +---------------------v------------------------------+
 | result_signer = okms         |       | result_signer = tee                                |
 | api-gw, verifier-svc,        |       | api-gw, verifier-svc, policy-engine in each of     |
 | policy-engine as pods        |       | N measured SEV-SNP guests, N <= DP_MAX_GUESTS (2)  |
 | result key: OKMS             |       | guest N at 192.168.100.(3+N); one measurement for  |
 |                              |       |   all (●), a peer's key on its evidence          |
 |   REGION_<r>_JWT_SIGN        |       | result key: P-256 born at boot in each guest,      |
 | usable by whoever holds the  |       |   REPORT_DATA = SHA-512(domain || 0x04 || X || Y), |
 | OKMS client certificate      |       |   kid = RFC 7638 thumbprint                        |
 | JWKS: the OKMS key           |       | JWKS: answering guest first, then live guests      |
 | signer-evidence: 404         |       | signer-evidence: 200; ?kid= any live guest         |
 +------------------------------+       +----------------------------------------------------+
   default deployment (chart: okms)       opt-in; ● two guests on RELEASE firmware
```

`OCCAM_RESULT_SIGNER` accepts `okms` and `tee`, and unset means `tee`. The
chart writes `okms` on the api-gw pods, so the pods deploy in `okms`
mode; the decision-plane guests set `tee` in their measured environment.
Anything else stops api-gw, and so does `tee` without a report - a process
left unconfigured outside an SEV-SNP guest stops at start, naming the
configfs step that failed: there is no fallback between the modes
(`api-gw/src/result_signer.rs`). The discovery document
publishes `result_signer`, `signer_evidence_uri` and
`signer_evidence_by_kid_uri`, and its `caveats` follow the running mode. All
of that is the service's own claim. Only the evidence proves it.

**Several guests (● measured with two guests on RELEASE firmware).** Each
`tee` api-gw upserts its own evidence document (report, JWK, VCEK and chain)
into `decision_plane_signers` at start-up. It retries every 10 s until the
write succeeds, then repeats every 60 s
(`result_signer::publish_evidence_forever`). `GET /.well-known/signer-evidence`
without a `kid`, or with the answering guest's own, returns that guest's
evidence. `?kid=<kid>` returns the stored evidence of any guest seen in the
last 600 s (`SIGNER_LIVENESS_SECS`), and 404 for any other kid or a
malformed one. The JWKS lists the answering guest's key first, then every
live guest's key whose `kid` equals the RFC 7638 thumbprint of its own
stored JWK. Being listed is not an endorsement. The Relying Party checks
each key against its `?kid=` evidence, which verifies itself against AMD, so
the database that carries the evidence is not trusted for it. A secret
release verifies a result under the key its `kid` names, so it works
whichever guest the Service picks. The database row lists that key; it does
not admit it. A guest admits another guest's listed key only after
verifier-svc has verified that guest's SEV-SNP report to the AMD root
(`POST /collateral/snp`, which also returns the report's measurement and
`REPORT_DATA`), the report's measurement equals the guest's own and its
`REPORT_DATA` commits to the key (`occam_shared::result_signer_binding`);
positive verdicts are cached 600 s, and the release path also requires
`iss` to be this issuer (● both guests on one measurement and releases
through them; ○ the refusal of a key without evidence, unit-tested). That comparison works because every instance is one
measurement: the archive measures the guests' network and gateway, the
instance's address comes from its credentials disk
(`decision-plane-guest.sh --instance N`), and `/init` refuses one outside the
measured network.

What stays in Kubernetes in `tee` mode: enrollment-svc (and so the tenant
CAs), audit-svc, Keycloak, the dashboard, PostgreSQL and the ingress (Traefik). Each
guest's database password, OKMS client certificate, internal token and TLS
leaves arrive on an **unmeasured** credentials disk, filtered by a measured
allowlist. The signer mode, the service URLs, the issuer, the audience, the
trusted proxies, the region, the TCB floor and the guests' network and
gateway are measured (`decision-plane-init.sh`); the guest's
own address reaches it on the credentials disk, checked against the measured
network.

### 2.3 What the processor encrypts, and with which key

The figure at the top of the README draws this
perimeter. It is the vendors' mechanism, cited below and not measured by
oCCAM; what oCCAM measures is that a guest runs in it (its report or quote
says so, and the verifier checks it).

**Encrypted in memory**: each customer cVM or TD, and each decision-plane
guest (api-gw, verifier-svc and policy-engine, with the result-signing key
born in it). **Outside it**: the host, its hypervisor and its
administrators, and what runs in Kubernetes on the host: the ingress (Traefik),
where the agents' mTLS and the customers' TLS end (it opens a new TLS
connection, verified against the internal CA, to a guest); the api-gw pods
(the agent packages); the verifier-svc pods, which verify enrolment quotes,
since enrollment-svc calls the `occam-verifier-svc` Service and not a guest;
enrollment-svc, which admits nodes and certifies them (and so the tenant
CAs); audit-svc, Keycloak, the dashboard and PostgreSQL. A tenant's secrets,
held shares, whitelists, enclave measurements and audit details are sealed
under its OKMS keys (section 4); its records, results (`attestation_records.jwt`,
`fail_reason`, `policy_result`) and audit metadata (actor, action, enclave,
time) are stored in clear. OKMS is a separate service, reached over mTLS.

**AMD SEV-SNP: one key per ASID.** When the hypervisor creates an SNP guest,
the AMD Secure Processor's firmware generates the guest's VM encryption key
(VEK) "using a CSRNG" and keeps it in the guest context, a page the firmware
encrypts so that the hypervisor cannot read it. `SNP_ACTIVATE` binds the
guest to an ASID: the firmware "installs the guest's VEK into the memory
controller in the key slot associated with" that ASID, and "a guest's ASID
selects the key used by the memory controller to encrypt that guest's
memory". So each guest, cVM or decision-plane guest, has its own ASID and
its own VEK, and two decision-plane guests of one measurement still have two
keys. The deployment runs at most `DP_MAX_GUESTS` (2) decision-plane guests
by default, beside the customer guests.

**Intel TDX: one key per private KeyID (HKID).** The TDX module assigns each
TD a unique private KeyID and has the CPU program "a CPU-generated, unique,
and ephemeral" key for it into the TME-MK memory encryption engine; the CPU
allows "only private KeyIDs to be programmed with keys when called from SEAM
mode", and refuses a memory access with a private KeyID by any software other
than the TDX module and the TDs. A TD runs on an Intel TDX host, never beside
the decision plane, which is SEV-SNP only.

**The signing keys of the hardware** are not memory keys: the VCEK, "an
attestation signing key derived from chip-unique secrets and a TCB_VERSION",
signs each SEV-SNP report; on TDX the TD quoting enclave's attestation key
signs each quote and the PCK certifies that enclave. [Section 4](#4-the-key-inventory)
lists them with every other key.

Sources: AMD, *SEV Secure Nested Paging Firmware ABI Specification*, publication 56860 rev. 1.58: section 2.3 (the VCEK), 4.1 (the guest context and its VEK), 4.4 (guest activation), 8.9 (`SNP_GCTX_CREATE`) and 8.10 (`SNP_ACTIVATE`); Intel, *Intel Trust Domain Extensions* white paper (June 2025), sections on TME-MK, the private KeyIDs and remote attestation; the Linux kernel's documentation, *AMD Memory Encryption* and *Intel TDX*.

---

## 3. The workflows

The dashboard draws the six workflows of this section - onboarding,
enrolment, attestation, Relying Party verification, secret release,
revocation - as interactive sequence diagrams, under **Enclaves →
Architecture** (`/architecture`): step by step, with the keys each step uses, what each key is for,
who holds it and what losing it costs. Its content is
`architecture.ts`, whose test refuses an OKMS key name the
key inventory of §4 and `keys-and-trust.md` do not list.

### 3.1 Installing the control plane

```text
 control-plane server (as root, from /opt/occam)
   ./06-deploy.sh --deploy --region <region> --domain <domain> --tenant <NAME>
     OKMS endpoint https://<region>.okms.ovh.net  (--okms-endpoint / --okms-region to override)
     credentials   *.pem          values kept in .env
     build images -> docker save | k3s ctr images import
     helm upgrade --install occam  (single-node profile, decisionPlane.* from .env)
     REGION_<r>_AGENT_SIGN created if absent; agent package signed
     database healthy -> schema migrated (the migrations, sql-migrate)
     smoke check: /.well-known answers 2xx within two minutes, or the deploy fails
     POST /api/v1/tenants {name: <NAME>} if absent -> OCCAM_AUTOMATION_TENANT_ID in .env
     occam-automation bound to that tenant (tenant_id attribute)
     key inventory check  -> a red check fails the deploy
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | One command, parameters only: nothing exported and nothing sourced. A re-deploy is `--deploy` alone. The decision-plane routing is read from `.env` only, never from the caller's shell | `06-deploy.sh` | ● fresh install and re-deploy: tenant created by the script, `occam-automation` bound to it |
| 2 | The region is validated by `occam_shared::region::validate` (`eu-west-gra`, never `GRA`) and never defaulted | `06-deploy.sh`, `shared/src/region.rs` | ● |
| 3 | The verification at the end checks the key inventory, and records the tenant CA and whitelist MAC key as absent until the first enrolment and the first measurement create them | the deploy script | ● green on a fresh install |
| 4 | The guests' addresses reach PostgreSQL through `OCCAM_DECISION_PLANE_GUEST_CIDR`, a comma-separated list of /32 addresses rendered as `decisionPlane.guestCidr` | `06-deploy.sh`, `networkpolicy-decision-plane.yaml` | ● two addresses |

### 3.2 Tenant onboarding

```text
 operator (admin)          api-gw                      OKMS                PostgreSQL
      |  POST /api/v1/tenants  |                          |                      |
      |  {name, region?}  ---->| region validated         |                      |
      |                        |------------------------------ INSERT tenants -->|
      |                        |-- create T_<r>_<t8>_PKI ->|  EC P-256            |
      |                        |-- create T_<r>_<t8>_ENC ->|  AES-256             |
      |                        |-- create _HMAC, _WLMAC -->|  oct 256 (wrap only) |
      |                        |------------------------------ INSERT kms_keys -->|
      |<-- 201 tenant, key refs|                          |                      |
 tenant machine
      |  sign-whitelist.py genkey (or occam.tenant_signing)  ->  P-256 PEM stays there
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | An administrator (or `06-deploy.sh --tenant`) creates the tenant. The region names its keys | `rest/tenants.rs` `create_tenant` | ● |
| 2 | Four OKMS keys are created: `T_<region>_<tid8>_PKI`, `_ENC`, `_HMAC` and `_WLMAC`. A key that fails to create does not fail the request, and `POST /api/v1/tenants/{id}/provision-keys` retries it | `rest/tenants.rs`, `types.rs` `KeyRef` | ● |
| 3 | At every api-gw start, the regional keys (`JWT_SIGN`, `PCK_ENC`, `RIM_ENC`, and the root through `resolve_pki_root`) and every tenant's regional `_ENC` key are created if missing | `api-gw/src/main.rs` | ● |
| 4 | The tenant CA certificate is created lazily, at the first agent certificate, and signed by the regional root | `enrollment-svc/src/pki.rs` | ● |
| 5 | The tenant generates its signing key on **its own machine** (`sign-whitelist.py genkey`, or `occam.tenant_signing.generate_key`). Only the public point is ever sent (keeping it in a KMS of the tenant's is improvement I4) | `sign-whitelist.py`, SDK | ● |
| 6 | Alternative path: auto-provisioning at enrolment, opt-in (`OCCAM_ALLOW_AUTO_PROVISION` plus an HMAC `bootstrap_token`). The token's signed payload is `{"exp":<unix>,"jti":"<unique>"}`: signature and `exp` checked, and each `jti` spent once (`bootstrap_tokens_spent`); a token without both is refused. Not bound to a `node_id` | `enrollment.rs` `verify_bootstrap_token` | ○ |

### 3.3 Registering what may run

```text
 image builder / tenant       api-gw                         OKMS             PostgreSQL
   | OVMF(AmdSev) kernel initrd cmdline vCPUs                   |                    |
   | POST /api/v1/enclaves/mrenclaves/compute (body = OVMF) -->  |                    |
   |                        | snp_measurement / tdx_launch:    |                    |
   |                        | 48-byte digest, source = build   |                    |
   |                        | load_or_create_key: unwrap k ----> T_<r>_<t8>_WLMAC   |
   |                        | mac = HMAC(k, row) ---------------------- mrenclave_whitelist
   | tenant machine: sign-whitelist.py sign-set --epoch N  (gate 2)                 |
   | PUT  /api/v1/whitelist/key {pubkey [, rotation sig]} ---------- whitelist_keys (chain)
   |                                                    + tenants.whitelist_pubkey (cache)
   | POST /api/v1/whitelist/signature {epoch, sig} ----------------- whitelist_signatures
   | PUT  /api/v1/whitelist/signature/required  (refused until a signature matches) |
```

Measurements are stored and compared at their full 48 bytes.

Who computes the value, and which tools you can run yourself to recompute
it without oCCAM's code (virtee's `sev-snp-measure` for SEV-SNP, virtee's
`tdx-measure` through `occam-image verify --independent` for Intel TDX):

![Who recomputes a launch measurement: for SEV-SNP, the builder and every verify run virtee's sev-snp-measure and the service's own code must agree at registration; for Intel TDX, oCCAM's two implementations agree at registration and verify --independent holds them to virtee's tdx-measure, register by register; the processor signs what was launched](../../architecture/occam-arch-measurement-verification.png)


| # | Step | Code | Status |
|---|---|---|---|
| 1 | **Measured direct boot.** The launch digest covers OVMF (built from `OvmfPkg/AmdSev` by `build-amdsev-ovmf.sh`, RELEASE by default), the kernel, the initrd, the command line and one VMSA page per vCPU. The agent is placed inside the initrd (`build-measured-initrd.sh`), so a changed agent is a changed measurement | `build-amdsev-ovmf.sh`, `build-measured-initrd.sh` | ● a one-byte change to the agent moved the digest and was refused at enrolment |
| 2 | `POST /api/v1/enclaves/mrenclaves/compute` computes the 48-byte digest **from the artefacts** (firmware as the body, hashes and parameters as the query), and stores it with `source = build` and a `source_ref` the service writes. It approves the value in the same call. `mrenclave` in the answer is 96 hex. With `?tee_type=TDX` it computes the TD measurement (MRTD, RTMR0-2) from the TDVF, the kernel Authenticode and initrd digests, the command line, the memory size and the ACPI digests; with `?root_hash=` it also checks the command line's `roothash=` token and records it | `rest/mrenclaves.rs`, `shared/src/snp_measurement.rs`, `shared/src/tdx_launch.rs` | ● SEV-SNP: all 48 bytes equal to the silicon's; ● TDX: a real TD's measurement reproduced and stored `source = build`, and an `occam-image` TD measurement with its root hash |
| 3 | `POST /api/v1/enclaves/mrenclaves` takes a **caller-supplied** value, `source = observed` by default. A caller may also write `source = build` with a `source_ref` of its choosing, and the label is then the caller's assertion, not the service's computation | `rest/mrenclaves.rs` | ● |
| 4 | **Gate 1: provenance, asserted by oCCAM.** Every write path stores `mac = HMAC-SHA256(k, "occam/whitelist-row/hmac-sha256/v3\0" ‖ tenant ‖ len ‖ mrenclave ‖ opt source ‖ opt source_ref ‖ opt root_hash)` (scheme 3; older rows under schemes 1 and 2 verify a 32-byte value only), where `k` is a 32-byte key wrapped under `T_<region>_<tid8>_WLMAC` (`whitelist_mac_keys`). enrollment-svc verifies it before admitting. A row with no MAC (`mac_scheme = 0`) is admitted with a warning unless `OCCAM_REQUIRE_AUTHENTICATED_WHITELIST` is set. This stops a database writer. It does **not** stop oCCAM, which holds the key | `shared/src/whitelist_integrity.rs`, `enrollment-svc/src/pg_stores.rs` | ● watched refusing and accepting |
| 5 | **Gate 2: decision, asserted by the tenant.** ECDSA P-256 over `"occam/whitelist-set/ecdsa-p256/v2\0" ‖ tenant (16) ‖ epoch (i64 BE) ‖ count (u32 BE) ‖ (len ‖ digest)*` (sorted, deduplicated); a v1 signature is refused. The epoch strictly increases and is inside the signature. It is enforced per tenant when `tenants.require_signed_whitelist` is on, and every failure refuses | `whitelist_integrity.rs`, `rest/whitelist_signature.rs` | ● watched refusing oCCAM's own addition |
| 6 | **Key continuity.** The first `PUT /whitelist/key` signs nothing: its trust is the authenticated admin channel. Every later key needs a signature by the **outgoing** key over `"occam/whitelist-keyrot/ecdsa-p256/v1\0" ‖ tenant ‖ key_epoch ‖ len ‖ old ‖ len ‖ new`. Each registration is a link of the INSERT-only chain `whitelist_keys`; every reader verifies the chain, and `tenants.whitelist_pubkey` must equal its end | `key_rotation_signing_input`, `occam_shared::whitelist_key_chain` | ● the rotation; ● the chain ending with the column's key; ○ a rewritten column refused (unit-tested) |
| 7 | **Withdrawing a measurement.** `DELETE /api/v1/enclaves/mrenclaves/{hex}` acts on one tenant. Under gate 2 it breaks `signature_matches_current_set`, and every enrolment of the tenant is refused (`OCCAM_ERR_007`) until the tenant signs the new set. The effect is always a refusal, never an admission. The dashboard's Measurements page names the policies and live enclaves using a measurement. For a gate-2 tenant its Withdraw button is disabled - the dashboard cannot re-sign, the tenant key is not on the server - and it gives the command to run where the key is, `python examples/withdraw_measurement.py --cp https://<domain> --client-id <your client id> --client-secret-file client_secret --key tenant.pem --key-password-file tenant.pass --policies policies.json --measurement <hex>`, which removes the value from the tenant's policies, re-signs the policy set, withdraws it and re-signs the whitelist; for any other tenant it asks for an explicit acknowledgement. The `DELETE` route itself is unchanged. The enclave half of that listing is `enclaves_using` on `GET /api/v1/enclaves/mrenclaves`. An admin `DELETE` without `?tenant_id=` is refused with 400, and the removal is audited, with `audited` in the response | `rest/mrenclaves.rs`, `measurementUsage.ts` | ● the refusal after a withdrawal; `enclaves_using` and the 400 observed on the live service, a removal answering `audited: true` with gate 2 unchanged; dashboard tested |

### 3.4 Signed policy sets

```text
 tenant machine                 api-gw                  policy-engine            PostgreSQL
   | policy file (by NAME)        |                          |                        |
   | POST /api/v1/policies ------>|------------------------->| row, whitelists sealed |
   | sign-whitelist.py sign-policies --epoch N               | under T_<r>_<t8>_ENC -->|
   |   prints signature + per-policy digests                 |                        |
   | GET /api/v1/policies/signature -> service's digests over its rows; compare       |
   | PUT  /api/v1/whitelist/key            (THE SWITCH: from here only a signed set)  |
   | POST /api/v1/policies/signature {epoch, sig}  immediately after                  |
   ...                                                                                |
 at attestation:  api-gw --POST /api/v1/policies/signed-evaluate (X-Tenant-Id)-->     |
                  policy_set_store::load_verified: signature over stored rows at      |
                  tenants.policy_set_epoch  ->  EpochFloor::admit  ->  select(measurement)
                  -> evaluate_signed(the selected SignablePolicy)                     
                  -> load_verified again (same epoch, same digest) -> outcome
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | The tenant keeps its own definition of every policy, identified by **name** (unique per tenant), never by the UUID the service assigns | `shared/src/policy_set.rs` | ● |
| 2 | Signing input: `"occam/policy-set/ecdsa-p256/v2\0" ‖ tenant (16) ‖ epoch (i64 BE) ‖ count (u32 BE) ‖ policy…`, sorted by name, each measurement written `len ‖ digest`. Each policy is length-prefixed binary: TEE types, MRENCLAVE and MRSIGNER lists, `min_isvsvn`, `tcb_policy`, `require_split_secret`, `attestation_ttl_secs`, `cert_ttl_secs` and the GPU block. It is signed with the **same key as gate 2** (decision D1), kept apart by the domain tag | `policy_set.rs`, `sign-whitelist.py sign-policies` (independent) | ● |
| 3 | The per-policy digest is `SHA-256("occam/policy/sha256/v2\0" ‖ policy)`. The tool prints it at signing time, and `GET /api/v1/policies/signature` computes it over the stored rows | `policy_digest` | ● agreed on both sides |
| 4 | **The switch is the key.** From `PUT /api/v1/whitelist/key` on, the tenant is decided only by a signed set, and every attestation is refused until a signature exists at the epoch in force. The SDK's `occam.enable_signed_policies` therefore does everything that can fail first, then registers the key and submits the signature one straight after the other | `rest/policy_signature.rs`, SDK | ● |
| 5 | **Selection by measurement.** The governing policy is the one whose MRENCLAVE list holds the quote's measurement (all 48 bytes, compared exactly - observed, an enclave `verified` under a signed policy). None means refused (`Uncovered`). More than one means refused (`Ambiguous`). A policy with an empty MRENCLAVE list governs nothing, and `enclaves.policy_id` decides nothing for such a tenant. The enclave views name the deciding policy as `evaluated_policy_id` and `evaluated_policy_name`, "selected by measurement" in the dashboard | `policy_set::select`, `rest/enclaves.rs` | ● selection; ○ `evaluated_policy_*`, deployed |
| 6 | **Epoch floor.** `EpochFloor` refuses an epoch older than the highest seen, in memory; in an older service that was all, and a rollback written into `tenants.policy_set_epoch` was **accepted after a restart**. A Relying Party pinning a minimum `set_epoch` sees it. Today the highest epoch put in force is recorded in `policy_set_epoch_floor` (`SELECT, INSERT` only for the application's role), by `POST /policies/signature` in the transaction that puts the epoch in force (`policy_set_store::put_in_force`, which also moves the epoch only forward: a slower concurrent submission is answered 409 and stores nothing) and by a load that verified a newer epoch; every load and every release reads it with the epoch in force and refuses an epoch below it, naming the rollback; a submission must sign above it; policy-engine and api-gw raise their in-memory floors to it at start. A failure of that read is a 503, never a refusal. The database superuser can still lower it; the application's role, which owns the database, can no longer hide the table behind a schema of its own, since every service pins its search path at connection (`occam_shared::db_session`, observed) | `EpochFloor::admit`; `policy_set_store::{signature_state, put_in_force, seed_epoch_floor}`, `policy_set_epoch_floor` | ● the recorded floor: the restarted pods read it, and a rollback was refused after every evaluator restarted |
| 7 | **The signed policy is what is judged.** The evaluation reads every rule (TEE types, both whitelists, `min_isvsvn`, `tcb_policy`, the GPU part, `require_measured_root`) from the `SignablePolicy` selected in the set whose signature verified, never from the `policies` row again (an older service judged a row its own `SELECT` read, which a view or a row-level policy could answer otherwise than the loader). After evaluating, policy-engine verifies the set again and requires the same epoch and digest, so a set signed again meanwhile withholds the decision | `policy-engine/src/main.rs` `signed_evaluate`, `pg_store.rs` `evaluate_signed`, `rules_of_signable` | ● a tampered `tcb_policy` refused with `fail_reason`; restored, it passed; ○ the signed route judging the policy it verified: deployed |
| 8 | The result carries `policy: {id, name, digest, set_epoch, signer}`, where `signer` is the RFC 7638 thumbprint of the tenant key. The claim is absent (not `null`) for a tenant without a key | `types.rs` `SignedPolicyClaim` | ● |
| 9 | A tenant **without** a key: the policy in `enclaves.policy_id` decides. With none, the attestation is **refused**, `fail_reason` "no policy applies to this enclave: attach one, or sign a policy set" (`unsigned_decision`); `no-policy` no longer appears in a result | `rest/attest.rs` | ● the bound policy; ○ the refusal |

### 3.5 Enrolment

```text
 occam-agent (guest)          api-gw        enrollment-svc      verifier-svc      OKMS
   | gen identity key + encryption key (P-256, RAM)  |                 |              |
   | CSR (PKCS#10, CN=node_id)                       |                 |              |
   | POST /v1/enroll/nonce -->| proxy ->| issue: time || random || tag |              |
   |<-- {nonce, expires_in: 300} -------| (stateless, writes nothing)  |              |
   | ud = SHA256("occam/enrolment/v2\0" || nonce || u32be(len csr)                     |
   |             || csr || enc_pub) || 0^32                                            |
   | report via configfs-tsm, REPORT_DATA[0:32] = SHA256(ud)           |              |
   | POST /v1/enroll -------->| proxy ->| nonce: tag, age (else 400)   |              |
   |   (+ nonce, credential)  |         | POST /verify {quote, ud} --->|              |
   |                          |         |<-- valid, measurement -------|              |
   |                          |         | enc_pub is a P-256 point?    |              |
   |                          |         | spend nonce (spent -> 403)   |              |
   |                          |         | node_id = TEE+measurement+signer+host         |
   |                          |         | tenant = the credential's (proof, else 403)   |
   |                          |         | gate 1 (row MAC) + gate 2 (set signature)     |
   |                          |         | enrolled already? -> renewal / reissue path   |
   |                          |         | CSR proof of possession; TBS built locally    |
   |                          |         |------------- sign TBS ---------------------->|
   |                          |         |              T_<r>_<t8>_PKI                   |
   |                          |         | enclaves, agent_certificates, audit           |
   |                          |         | earlier certificates of this enclave revoked  |
   |<-- leaf + CA chain + cert_ttl -----|                 |                             |
   | mTLS identity = leaf || tenant CA || root || key, RAM only (ZeroizeOnDrop)        |
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | The agent generates an identity key and an encryption key, both P-256, in memory only | `bootstrap/` | ● |
| 2 | Binding v2: `SHA256("occam/enrolment/v2\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖ encryption_pubkey)`, padded with 32 zero bytes into a 64-byte block whose SHA-256 is what `REPORT_DATA` begins with. **One function** serves both ends. The older v1 binding (`SHA256(csr ‖ encryption_pubkey)`) is refused | `occam_shared::enrolment_binding` (`enrolment_user_data_v2`) | ● |
| 2b | **Enrolment nonce.** Before its quote the agent calls `POST /v1/enroll/nonce` (public, rate-limited, no body), proxied to enrollment-svc `POST /enroll/nonce`: `200 {"nonce": [32 ints], "expires_in": 300}`. Stateless: `issued_at (u64 BE) ‖ random (8) ‖ tag (16)`, `tag = HMAC-SHA256(key, "occam/enrolment-nonce/v1\0" ‖ issued_at ‖ random)[..16]`, `key = SHA256("occam/enrolment-nonce-key/v1\0" ‖ secret)`, the secret enrollment-svc's own `OCCAM_ENROLMENT_NONCE_SECRET`. Issuing writes nothing. A new nonce for every enrolment and renewal | `occam_shared::enrolment_nonce`, `rest/enrollment_proxy.rs`, agent `bootstrap/enrollment.rs` | ● |
| 3 | The report comes from configfs-tsm (`/sys/kernel/config/tsm/report`, provider `sev_guest`, or `tdx_guest` in a TD). The `SNP_GET_REPORT` ioctl is not implemented | `shared/src/tsm_report.rs` | ● SNP report v4 and v5 (EPYC hosts); ● TDX quote v4 (Xeon host) |
| 4 | `POST /v1/enroll` is public and rate-limited. api-gw proxies it to enrollment-svc `POST /enroll`, which asks verifier-svc to verify the quote **against the binding it recomputed** | `rest/enrollment_proxy.rs`, `enrollment.rs` step 1 | ● |
| 4b | **Nonce check and spend.** Before the quote: `enrolment_nonce` absent → 400 `ValidationFailed` ("this agent predates it"); not ours, malformed, older than 300 s or more than 30 s ahead → 400 with the reason. After the quote verified, before anything is issued: `INSERT INTO enrolment_nonces_spent … ON CONFLICT (nonce) DO NOTHING` (`GRANT SELECT, INSERT, DELETE`); already there → 403 `OCCAM_ERR_002`. A failed quote does not spend it; a later refusal does. The hourly retention sweep deletes rows expired for more than an hour, **not audited** (the rows belong to no tenant and record no action; the enrolment is audited) | `enrollment.rs` step 1, `pg_stores.rs`, `retention.rs` | ● the spend; ● the absent/forged 400 and the sweep; ○ the 403 and the expired 400 |
| 5 | Tenant: the one the tenant's **enrolment credential** names (`enrolment_authorization`: the credential's id and the agent's proof of possession over the binding v2, `occam_shared::enrolment_credential`), judged after the quote verified and the nonce is spent; a request also naming another tenant is refused 400. A tenant that requires a credential - a new tenant by default, and every tenant of this deployment - refuses an enrolment without a valid one, 403 `OCCAM_ERR_018`, and the agent exits 79, not restarted. Without a credential, a tenant that does not require one is named by `X-Tenant-Id` until the cutover of 2026-12-01, or the opt-in auto-provisioning path applies. `node_id` is derived from the verified TEE type, measurement and signer and the agent's hostname, so a changed image, or a launch with another ID block, is a new node | `enrollment.rs` step 1b, step 2, `derive_node_id` | ● the agent without its credential refused, exit 79, not restarted; nodes admitted with theirs on SEV-SNP and TDX |
| 6 | Gates 1 and 2 run **before** the renewal branch, so withdrawing a measurement also stops renewals | `enrollment.rs` step 3 | ● |
| 7 | Leaf issuance: proof of possession verified; the tenant CA (1825 days, pathLen 0) signs through OKMS with `T_<region>_<tid8>_PKI`. Subject `CN=<enclave>,O=<tenant>`, SAN `<enclave_id>.<tenant_id>`. Validity is 14400 s by default (`DEFAULT_TTL_SECS`) | `enrollment-svc/src/pki.rs`, `shared/src/x509.rs` | ● |
| 8 | **Lifetimes.** The renewal window is **30 minutes** (`RENEWAL_WINDOW_SECS`) and the minimum TTL 3600 s, both defined once. The governing policy's `cert_ttl_secs`, floored at 3600 (`effective_ttl_secs`), is the certificate's own lifetime: for a signing tenant from the first enrolment (the policy its measurement selects), otherwise the policy attached to the enclave, from its first renewal or re-enrolment; 14400 s when no policy governs. `agent_certificates`, `enclaves.cert_expires_at` and the response's `cert_ttl` are read back from the signed certificate | `occam_shared::cert_lifetime`, `enrollment.rs`, `pki.rs` `leaf_validity` | ● a signed policy's 3600 s at enrolment and at each renewal |
| 9 | **Renewal in place, and the superseded certificate revoked.** The agent renews in the last 30 minutes without restarting, over `POST /v1/enroll/renew`, authenticated by the certificate it renews (no credential; a fresh nonce and quote, the same gates): its mTLS clients take the client certificate from the identity store at each handshake, with TLS session resumption disabled so that the renewed certificate is presented. Once the new certificate is recorded, the enclave's earlier unrevoked certificates are revoked with reason `superseded` and `revoked_by = 'enrollment-svc:superseded-at-renewal'`; a caller asking for `superseded` is refused (400). A failure is logged and audited, and does not fail the renewal. Another enclave's certificates are never touched | `enrollment.rs` step 4 and `renew`, `rest/enrollment_proxy.rs` `renewal_routes`, `EnclaveStore::revoke_superseded_certificates`, agent `cert_store.rs`, `mtls_client_tls_config` | ● running nodes each renewed in place, one new row each, the previous certificate revoked `superseded`, no `401`, no re-enrolment; ● over the mTLS route, certificates `issued_via = renewal_mtls` |
| 10 | **Audit action.** `cert.renewed` near expiry or for a stale enclave, `cert.reissued` otherwise: a reboot enrols again and gets a new certificate without being a renewal | `enrollment.rs`, `AuditAction::CertReissued` | ○ deployed |
| 11 | Every leaf is recorded in `agent_certificates` (serial as the DER carries it, enclave, tenant, subject, validity). The encryption public key is stored in `enclaves.encryption_pubkey` | `pg_stores.rs` | ● |
| 12 | **What the nonce does not do.** It does not keep the operator out (it holds the nonce secret, and runs the CA) and does not bind a node - the quote does. An agent too old to ask for a nonce is refused `400` until upgraded | `EnrollRequest.enrolment_nonce` | ● |

### 3.6 Attestation

```text
 occam-agent          Traefik               api-gw              verifier-svc   policy-engine
   | POST /v1/nonce (mTLS) ---->| headers --->| 32 B nonce, 300 s  |               |
   |<------------------------------------------ attestation_nonces |               |
   | ud = SHA256(nonce_b64 || enclave_id) || SHA256(enc_pub)       |               |
   |      (|| 0^32 when no key is sent); new report                |               |
   | POST /v1/attest {enclave_id, quote, server_nonce, encryption_pubkey, nonce?} ->|
   |                                          | cert enclave == body enclave       |
   |                                          | spend nonce: one conditional UPDATE|
   |                                          |-- POST /verify {quote, ud} ------->|
   |                                          |   VCEK: L1 -> L2 pck_cache -> KDS  |
   |                                          |   chain to pinned ARK, KDS CRL,    |
   |                                          |   policy bits, TCB, P-384 sig      |
   |                                          |<-- valid, tcb_status, measurement -|
   |                                          |-- signed-evaluate or evaluate ------------->|
   |                                          |<-- pass / fail, policy claim ---------------|
   |                                          | sign EAT: OKMS JWT_SIGN, or this guest's key |
   |                                          | attestation_records row, enclave verified|stale
   |<-- {success, attestation_id, tcb_status, jwt, ttl_secs, fail_code} -|             |
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | `POST /v1/nonce`: 32 random bytes, base64url, valid 300 s, bound to the certificate's enclave in `attestation_nonces` | `rest/attest.rs` `issue_nonce` | ● |
| 2 | Binding: `SHA256(server_nonce ‖ enclave_id)`, with the nonce as its base64url text. The tail of the 64-byte block is `SHA256(encryption_pubkey)` when the agent sends its key (`attest_user_data_with_key`), and 32 zero bytes otherwise. The agent sends the key it generated at enrolment on both its attestation paths (heartbeat loop and secret claim). A key that is not a P-256 point is a 400 `ValidationFailed`, never a fallback to the zero tail. A key other than the enclave's registered `enclaves.encryption_pubkey` is a 400 (`committed_key_agrees`, the rule the release applies too) | `occam_shared::attest_binding`, `rest/attest.rs` `requested_encryption_key`, agent `bootstrap/attestation.rs` | ● the binding; ○ the comparison |
| 3 | mTLS identity: the ingress (Traefik, reading the annotation through its ingress-nginx provider) sets `ssl-client-verify`, `ssl-client-subject-dn` and, with `auth-tls-pass-certificate-to-upstream: "true"`, `ssl-client-cert`. api-gw reads them only from a peer in `OCCAM_TRUSTED_PROXIES` that presents the ingress's client certificate, CN `occam-ingress-proxy`, verified against the internal CA (`OCCAM_TRUSTED_PROXY_CN`) - the address alone is not enough, since every process and pod on the SNP host reaches the guests from `192.168.100.1`. It refuses a DN unless the verify header says `SUCCESS`, then checks the enclave and the serial. The `/v1/attest` request must also name the TEE type the enclave enrolled as, else 400 | `middleware/auth.rs`, `middleware/revocation.rs`, `occam_shared::tls`, `rest/attest.rs` | ● forged agent headers from the host answered `503` by both guests, real agents still admitted; ○ the TEE-type 400 |
| 4 | The nonce is spent by one `UPDATE … WHERE nonce AND enclave AND unspent AND unexpired`. Unknown, spent, expired and foreign nonces all get the same 403 | `consume_nonce` | ● |
| 5 | **Verifier, SEV-SNP.** Report versions up to 5 are parsed. `GUEST_POLICY` refuses DEBUG, MIGRATE_MA, and a missing SINGLE_SOCKET unless `OCCAM_SNP_REQUIRE_SINGLE_SOCKET=false` (KVM cannot set bit 20). The product comes from CPUID (Milan; Genoa for Genoa, Bergamo and Siena; Turin); the floor's generation too, Siena (and Bergamo, the same model) a generation of its own there. The VCEK is validated on every use as a path to the **pinned ARK** of its generation (compiled in, `verifier-svc/anchors/`), with the ASK from KDS. Then the KDS CRL, the P-384 signature over the report, and the binding comparison | `snp_verifier.rs`, `chain.rs`, `crl.rs`, `anchors.rs` | ● |
| 5b | **Verifier, TDX.** Quote version 4, ECDSA P-256, TEE type TDX, DEBUG refused; the PCK chain from the quote validated to the pinned Intel SGX Root CA (Intel's name for its PKI); the QE report and the quote signature; `REPORT_DATA` checked with `occam_shared::quote_report_data`. The FMSPC and TCB come from the PCK certificate, and Intel's signed TCB info, QE identity and CRLs are fetched and verified (`intel_collateral`), no subscription key required; the leaf that signs the TCB info and QE identity must also be Intel's *TCB Signing* certificate, not any certificate under Intel's root. The measurement is `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` (`occam_shared::tdx_td_measurement`), the registers carried in `cpu_claims.tdx`. Version 5 with a TD report 1.5 (body type 3) is read too - the signature over header, body descriptor and body, `TEE_TCB_SVN2` graded with `TEE_TCB_SVN` (the worse wins), a non-zero `MRSERVICETD` refused | `tdx_verifier.rs`, `intel_collateral.rs`, `intel_tcb.rs`, `pck_ext.rs` | ● a TD enrols and attests `UpToDate` through the deployed control plane, on the TD measurement; ○ version 5, accepted in the tests on two genuine published quotes, never seen from a TD of ours (an accepted residual) |
| 6 | **VCEK caches.** L1 is an in-process map. L2 is the `pck_cache` table, shared by replicas. Both last 7 days. Each entry is envelope-sealed: a 32-byte data key wrapped under `REGION_<region>_PCK_ENC`, the entry under AES-256-GCM (OKMS caps plaintext at 4098 bytes). A cache hit is still chain-validated. In air-gap mode a miss refuses | `pck_cache.rs`, `shared/src/kms_envelope.rs` | ● L1; ○ L2 persistence across restarts not measured on its own |
| 7 | **TCB.** AMD publishes no TCB status, so SNP results carry `NotPublished`: `standard` accepts it, `strict` refuses it. `Unknown` means a fetch fault and is refused. The report must satisfy `reported ≤ current` and `current ≥ committed`, and the operator floor `OCCAM_SNP_MIN_TCB` (`bl,tee,snp,ucode[,fmc]`) is compared against the **committed** TCB. A malformed floor becomes unsatisfiable, never absent. The four levels travel in `cpu_claims.snp_tcb` | `snp_verifier.rs` `check_report_tcb`, `tcb_status_is_refused` | ● floor watched refusing; `NotPublished` accepted by `standard` |
| 8 | **Policy.** The signed set (3.4) for a tenant with a key, else `enclaves.policy_id`, else none. Any policy-engine failure fails the attestation, except an outage (not provoked live): a `503` from policy-engine (OKMS unavailable) or an unreachable policy-engine is answered `503` `OCCAM_ERR_012` with `Retry-After`, no attestation record, the enclave's status unchanged, a policy with `require_measured_root` included (its whitelist MAC key unavailable), and no audit entry | `rest/attest.rs` | ● fail-closed; ○ the `503` |
| 9 | **The result.** JWS ES256, raw `r‖s`. Claims: `iss`, `sub`, `jti`, `iat`, `exp`, `aud` (from `OCCAM_ATTESTATION_AUDIENCE`, defaulting to the issuer), `region`, `tee_type`, `enclave_id`, `tenant_id`, `cpu_claims {tee, tcb_status, measurement, snp_tcb}` (and on TDX `intel_tcb` - what Intel's verdict rests on - and `tdx`, the TD's MRTD and RTMR0-3, RTMR3 in no measurement), `policy_result` (always `pass`), `policy_id`, `policy` (signing tenants), `nonce` and `eat_nonce` (the Relying Party's nonce, echoed, **not** bound into the quote), `eat_profile`, `ueid`, and `enclave_encryption_key` when the quote committed to one - which must be the key the enclave registered at enrolment, else 400 (`committed_key_agrees`). `nbf` equals `iat`. `gpu_claims` is never emitted | `api-gw/src/jwt.rs`, `rest/attest.rs` `issue_result`, `types.rs` | ● the claims; ○ `nbf` and the key comparison; ● `intel_tcb` on a TDX result |
| 10 | **Result lifetime.** `exp = iat +` the deciding policy's `attestation_ttl_secs`. The policy API refuses (400) a value outside 60..86400 (`occam_shared::policy_rules::ATTESTATION_TTL_SECS`), and an older stored value is clamped into that range at issuance (`result_ttl_secs`). Under a signed policy the value is the one the tenant signed, carried by `policy-engine` from the verified policy (`SignedPolicyOutcome::attestation_ttl_secs`), never the row read again (written, not yet built or deployed). It is 3600 s when the policy's row could not be read. The discovery document and the EAT profile publish the range and that default as `result_lifetime`, from the same constants (`DEFAULT_ATTESTATION_TTL_SECS` beside the range) | `rest/attest.rs`, `rest/well_known.rs`, `shared/src/policy_rules.rs` | ○ built and tested; ● `result_lifetime` read in both documents, and a result living 3600 s |
| 11 | **Which key signs.** `okms`: `REGION_<region>_JWT_SIGN`, with `kid` = the key name. `tee`: the answering guest's key, with `kid` = its RFC 7638 thumbprint. A signing failure gives no result, and the record is still written | `result_signer.rs` | ● both modes |
| 12 | **A Relying Party's nonce through the agent.** With `OCCAM_SHARE_RELEASER_URL` set, the agent claims each secret with its own `GET <releaser>/nonce` and a fresh attestation carrying that nonce in `AttestRequest.nonce`. With `OCCAM_AGENT_SOCKET` set, it serves a Unix socket (mode 0660, optional group `OCCAM_AGENT_SOCKET_GROUP`). There, a local workload posts `POST /attest {"nonce": <11 to 86 characters of base64url, the canonical encoding of 8 to 64 bytes>}` and receives `{attestation_jwt, attestation_id, tcb_status, nonce}`: a result, never a secret. The shipped systemd unit carries `RuntimeDirectory=occam`. Heartbeat attestations carry no nonce. Every path checks the nonce with `occam_shared::relying_party_nonce` before it asks the control plane for anything, and api-gw applies the same function to `AttestRequest.nonce` (`400`, before the server nonce is spent) | agent `main.rs`, `secrets.rs`, `workload_socket.rs`, `config.rs`, `shared/src/relying_party_nonce.rs` | ● claim path (a disk-bound node against a `--signer-evidence` releaser); ● socket: a 3-byte nonce refused `422`, two nonces each carried by its verified result; ○ api-gw's `400`, which the agent's own check prevents from being provoked |
| 13 | `attestation_records` stores the verdict, `fail_reason`, `policy_id`, `policy_result` and **the JWT in cleartext**, with `jwt_jti` and `jwt_expires_at`. `GET /api/v1/attestations/{id}/jwt` serves it (admins across tenants, audited). The enclave becomes `verified` or `stale`. A refusal's stable `fail_code` is read from `fail_reason` (`occam_shared::fail_code`) and served on the records, the history and the agent's answer | `rest/attest.rs`, `rest/attestations.rs` | ●; ● `fail_code` on the newest refusals and its filter |
| 14 | **Audit.** api-gw stores the attestation's one audit entry, `attestation.completed` for a pass or `attestation.failed` for a refusal, before the record and the result: without it, `503` `OCCAM_ERR_016` and nothing recorded. verifier-svc writes only its collateral entries (`collateral.*`) | `rest/attest.rs`, verifier-svc `main.rs` | ● one entry per attestation |

### 3.7 Relying Party verification

```text
 Relying Party                                oCCAM (public)                 its anchors
   | GET /.well-known/attestation-service --->  issuer, audience, result_signer,
   |                                            jwks_uri, signer_evidence_by_kid_uri
   | tee:  read the result's header kid
   |       GET /.well-known/signer-evidence?kid=<kid> -> report, jwk, vcek, ASK/ARK
   |       verify_signer_evidence(trusted_measurements=YOUR builds, expected_kid=kid)
   |       -> the ONE key to accept for this result  ------------------> AMD ARK (pinned
   | okms: GET /.well-known/jwks.json --------> the OKMS public key         in the SDK) +
   |                                                  --------> the operator  your own list
   | verify JWS, iss, aud, exp, eat_nonce  (occam.verify.verify)
   | require_signed_policy(signer, digests, min_set_epoch) ------------------> the tenant key
   | GET /.well-known/revocations/{jti} ------> revoked | not_listed -------> the operator DB
```

| # | Step | What it proves | Against whom | Status |
|---|---|---|---|---|
| 1 | Read the discovery document. Its `caveats` follow the running mode: `verifier_in_tee` is true in `tee` mode, with `verifier_in_tee_proof` saying that the value is a claim and the evidence is the proof. `tcb_status` is an object, `NotPublished` for SEV-SNP. `occam.verify.discover` reads it and refuses one whose `issuer` is not the one you asked | Nothing: the operator writes it | - | ● (`discover` against the live service) |
| 2a | `tee`: fetch the evidence for the result's header `kid` with `?kid=`, and run `occam.signer_evidence.verify_signer_evidence` with **your own** list of trusted 48-byte measurements and `expected_kid=`. It checks: the ARK pinned by SPKI hash, then ASK, then VCEK, then the report signature; no DEBUG, no MIGRATE_MA; the measurement in your list; `REPORT_DATA == SHA-512("occam/result-signer/v1\0" ‖ 0x04 ‖ X ‖ Y)`; and `kid` equal to the RFC 7638 thumbprint. `expected_kid` catches a server that ignores the parameter | The result key was generated inside a non-debug SEV-SNP guest running a build you chose, on genuine AMD silicon | AMD's ARK and your measurement list, not oCCAM. But the measurement is only as good as your reason to trust the build, and the decision-plane image has **no reproducible build** | ● two guests on RELEASE firmware, one measurement; the SDK accepted only the key of the guest the result named, and refused an untrusted build, an unknown kid and the OKMS key alone |
| 2b | `okms`: fetch `/.well-known/jwks.json` | The result was signed by whoever can use `REGION_<region>_JWT_SIGN`: the service, or anyone holding the OKMS client certificate, including the operator | the operator | ● |
| 3 | Verify ES256 under **that key only**. Check `iss`, `aud` and `exp`, and compare `eat_nonce` with the nonce you gave the agent | Integrity, audience and lifetime, and that the result was issued after you chose the nonce (not that the evidence was produced after it) | the key from step 2 | ● `occam.verify.verify`; `decision-plane-route.sh --verify-latest` on a live result |
| 4 | Check `policy_result == "pass"`. For a signing tenant, also check `occam.verify.require_signed_policy(result, signer=…, digests=…, min_set_epoch=…)` | The verdict was reached under a policy set the tenant signed, at an epoch you accept. This catches a key registered in the tenant's place and a replayed older set | the tenant key's thumbprint | ● |
| 5 | Compare `cpu_claims.measurement` with your own list, and `cpu_claims.snp_tcb` with your own floor - on TDX, `cpu_claims.intel_tcb` (the level matched, its `tcb_date` and `advisory_ids`) with your own rule | Defence in depth against a loosened policy, and your TCB judgement instead of the operator's | your lists | ● fields emitted; ● `intel_tcb` on a TDX result |
| 6 | `GET /.well-known/revocations/{jti}` (and `/certificates/{serial}` for a leaf). Read `status`, not the HTTP code. `occam.verify.check_revocation` and `check_certificate_revocation` make the call and raise `RevocationCheckFailed` on anything but the service's answer about that object | That **this control plane** has not revoked it. `not_listed` is not an endorsement, and `503` means unknown, never fine. The operator can delete a row | the operator's database | ● jti and certificate lookup, both through the SDK |

The SDK has been run against the live deployment, the Relying Party steps
included (`discover`, `check_revocation`, `check_certificate_revocation`,
`hardening_report`, `list_audit`, `export_audit_csv` among them), and also
through steps that change the service: an enclave revoked, a throwaway
measurement added and removed (`audited: true`, gate 2 unchanged), and a
certificate revoked through `DELETE /api/v1/pki/certs/{id}`, audited, the
result published `revoked` and the `revocation` event received on the
tenant-scoped stream through the ingress.
`occam-verify` (Rust) independently reimplements step 3 and secret
unwrapping, but performs none of step 2a. The share releaser
(`occam.share_releaser`) performs 2a (through the SDK), 3, 4 and a
measurement pin, but not 6.

### 3.8 Secret release

```text
 tenant machine     api-gw (pod or guest)          OKMS         enclave agent        customer releaser
  | split-secret.py: secret -> held + kept                          |                      |
  | PUT /api/v1/secrets/{name} {policy_id, value_b64=held, is_share=true}                   |
  |   require_split_secret (default true)? whole secret refused     |                      |
  |   seal under T_<r>_<t8>_ENC ---->| -> released_secrets          |                      |
  |   kept -> releaser key directory ---------------------------------------------------->|
  |                  |<-- POST /v1/secrets/{name}/release {attestation_jwt} (mTLS) ---|    |
  |                  | conditions 1..8 (below)                     |                      |
  |                  | open held --------------------------------->|                      |
  |                  | ECIES to enclaves.encryption_pubkey         |                      |
  |                  |-- {wrapped, is_share} --------------------->|                      |
  |                  |                                             |-- GET /nonce ------->|
  |                  |                                             |-- attest with nonce  |
  |                  |                                             |-- POST /share ------>|
  |                  |                                             |   {name, jwt,        |
  |                  |                                             |    recipient_pubkey_b64}
  |                  |                                             |   verify: signer evidence by kid,
  |                  |                                             |   nonce spent once, tenant,
  |                  |                                             |   measurement, policy signer,
  |                  |                                             |   min epoch; recipient ==
  |                  |                                             |   enclave_encryption_key
  |                  |                                             |<-- {wrapped} --------|
  |                  |                                             | secret = held XOR unwrap(kept)
```

The release conditions (`rest/secrets.rs` `release_secret`). Each failure
gives a single undifferentiated 403, and a 503 when a store cannot answer:

1. the JWT verifies ES256 under the key its `kid` names: this control
   plane's own result key, or, in `tee` mode, another live guest's listed key
   (`live_jwks`, admitted only on that guest's verified evidence, 2.2). An
   `okms` control plane trusts its own key alone;
2. `exp` is in the future;
3. `aud` contains this control plane's issuer;
4. on the mTLS path only, the result names the **calling** enclave (a result
   is stored in cleartext, so without this check a sibling enclave could
   present it);
5. its `jti` is not in `revocation_list`;
6. a secret of that name exists for the result's tenant;
7. the secret's `policy_id` equals the result's, and `policy_result == "pass"`;
7a. the key the result names in `enclave_encryption_key`, when it names one, is
   the enclave's registered `enclaves.encryption_pubkey`;
8. for a tenant with a registered key, the result's `policy` claim names that
   same policy (`signed_policy_allows`; if the key state cannot be read, the
   stricter rule is assumed).

| # | Step | Code | Status |
|---|---|---|---|
| 1 | The response is **ECIES P-256** to the key the enrolment quote committed to: an ephemeral key, ECDH, HKDF-SHA256 with `info = "occam/secret-wrap/v1" ‖ recipient ‖ ephemeral`, and AES-256-GCM with the same bytes as AAD. With no registered key the response is a cleartext `value_b64`, which the agent refuses | `occam_shared::secret_wrap`, `build_release_response`, agent `secrets.rs` | ● |
| 2 | The recipient key is read from `enclaves.encryption_pubkey` at release time; the enrolment quote bound it. A result naming another key in `enclave_encryption_key` is refused (403), with the same rule `/v1/attest` applies (`committed_key_agrees`) | `protect_for_enclave`, `result_key_is_registered` | ● the wrap; ○ the comparison |
| 3 | `policies.require_split_secret` refuses a whole secret at `PUT`, before any KMS call (`OCCAM_ERR_014`). It defaults to **true** for a policy created without the field, through one function (`occam_shared::default_require_split_secret`) that api-gw, policy-engine's `PolicySpec`, the column default, the dashboard's editor and the SDK's `DEFAULT_REQUIRE_SPLIT_SECRET` all follow. A `PUT` without the field keeps the stored value | `rest/secrets.rs` `store_secret`, `types.rs` | ● refusal of a whole secret on the fresh install |
| 4 | 2-of-2 XOR (`occam_shared::secret_split`). `split-secret.py` and `occam.secret_split` are the customer half, run on a machine oCCAM does not run on | `secret_split.rs`, `split-secret.py` | ● |
| 5 | The release handler verifies under the key its `kid` names, so a claim works whichever guest the Service picks | `rest/secrets.rs` `verify_attestation` | ● the SDK kit's release with two guests |
| 6 | Share releaser (`occam-share-releaser`, or `occam-image releaser OUT` for an image), `--signer-evidence URL --decision-plane-measurement HEX96` (repeatable; one value covers every guest, since they share one measurement): it accepts only results signed by a key that a measured decision plane proves it holds. `--policy-signer` and `--min-set-epoch` add the tenant's pins. A new `kid` triggers a fresh evidence check, by `?kid=<kid>` first, then the plain URL. It keeps up to 8 verified keys, and fetches for the same kid at most every 30 s. **Every token must carry a nonce from the releaser's own `GET /nonce`**: 32 bytes, single use, 300 s, held in process memory, and spent once the signature, claims and policy checks pass | `occam/share_releaser.py` (`share-releaser.py` is a shim to it) | ● disk-bound nodes through it; ● an `occam-image` split VM served by `occam-image releaser`, on SEV-SNP and on TDX |
| 7 | Its answer in `--signer-evidence` mode is only `{"wrapped": {v, epk, nonce, ct}}`: ECIES with `occam.secret_wrap` (the SDK's independent half of `occam_shared::secret_wrap`) to the result's `enclave_encryption_key`, and only when the request's `recipient_pubkey_b64` equals it. A result naming no key is refused. The agent's Rust unwrap opens what the Python half wraps | `occam/share_releaser.py`, `occam/secret_wrap.py`, agent `secrets.rs` | ● `/data` unlocked on shares wrapped this way. A bearer asking for its own key is refused in the offline tests, and that refusal has not been shown separately against a live guest |
| 8 | The releaser refuses at start the removed `--jwks` mode (which trusted every key the operator serves and answered in the clear), with the reason. The agent itself refuses a share answered in the clear (`share_b64`) | same, agent `secrets.rs` | ○ refusal, in the offline tests |
| 9 | Release rule 8 for a signing tenant | `signed_policy_allows` | ● accepting path (a tenant with a key obtained its disk share); refusal not run (I5) |

**What the split does and does not keep from the operator.** A secret stored
whole is sealed under `T_<region>_<tid8>_ENC`, which the operator's OKMS
credentials can open, so the operator can read it in any mode. The split
reduces that to one share. The operator can also obtain genuine results:
they are stored in cleartext in `attestation_records.jwt` and served to
administrators by `GET /api/v1/attestations/{id}/jwt`.

- **`--signer-evidence` mode**: the attestation quote commits to the
  enclave's encryption key, the guest-signed result names it in
  `enclave_encryption_key`, and the releaser wraps its share to that key
  only, against a nonce it issued. A result copied from the database
  therefore gets a ciphertext only the enclave can open. This holds against
  an operator who is both control-plane administrator and OKMS holder.
- **A releaser of your own that trusts the JWKS** and answers in the clear
  would let such an operator present a stored result within its lifetime,
  collect the `kept` share, and open `held` through OKMS. Do not write one.

A releaser run on the SNP host itself is reached in plain HTTP across the
operator's own host bridge; the share still travels wrapped to the enclave.

### 3.9 Revocation

```text
 operator/tenant         api-gw                        PostgreSQL            anyone
   | POST /api/v1/enclaves/{id}/revoke ---> enclaves.status = revoked
   | DELETE /api/v1/pki/certs/{certId}      trigger -> revocation_list (reason, jti,
   |   (same function, rest::enclaves::revoke)          revoked_by = caller | 'db:'||session_user)
   |   audit entry written FIRST, names the caller; no entry -> 503, nothing revoked
   |   next mTLS call of that enclave: agent_is_admitted = false (<= 10 s cache) -> 401
   | POST /api/v1/pki/certificates/{serial}/revoke --> agent_certificates.revoked_at
   |   next mTLS call with that serial: certificate_is_admitted = false -> 401
   |                                                              GET /.well-known/
   |                                                              revocations/{jti}
   |                                                              revocations/certificates/{s}
   | streams: GET /api/v1/revocations/stream (bearer), GET /v1/events/revocations (agent)
   | DELETE /api/v1/enclaves/{id}: revoked certificates and revocation rows are kept
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | Enclave revocation: a status change, a trigger-written `revocation_list` row, and refusal on the mTLS path within the 10 s verdict cache. Four cases fail closed: revoked, no row, database error, timeout | `rest/enclaves.rs`, `migrations/v0001.sql` triggers, `middleware/revocation.rs` | ● |
| 2 | Result revocation: the unexpired `jti`s of a revoked enclave. Public `GET /.well-known/revocations/{jti}`, with CORS `*`. `revoked` is cacheable, `not_listed` is `no-store`, and an unknown `jti` gets 200 `not_listed` | `rest/revocations.rs` | ● both answers |
| 3 | Certificate revocation by serial, with a `cert.revoked` audit entry and the public `GET /.well-known/revocations/certificates/{serial}`. A serial with no row is refused, so the agent Ingress needs `auth-tls-pass-certificate-to-upstream` | `rest/pki.rs`, `rest/revocations.rs`, `middleware/auth.rs` | ○ deployed; the public lookup seen answering `revoked` for a superseded serial; the revoke-by-serial route not run live |
| 4 | **Attribution.** `POST /enclaves/{id}/revoke` and `DELETE /pki/certs/{certId}` go through one function, `rest::enclaves::revoke`, with reason `admin_revoked` and the outstanding `jti`s blacklisted. The audit entry names the caller (`ActorKind::audit_id`) with `reason=` and `results_blacklisted=`, and is written **before** the revocation through `AuditClient::require`: without it nothing is revoked and the caller gets `503` `OCCAM_ERR_016`, so `audited` in the response is always `true`. The trigger's rows carry `revoked_by = 'db:' \|\| session_user` | `rest/enclaves.rs`, `shared/src/audit_client.rs`, `migrations/v0001.sql` | ● `audited: true` on `POST /enclaves/{id}/revoke` and on `DELETE /pki/certs/{certId}`, the trigger checked in the live database; ○ the entry naming the caller not read back live |
| 5 | Deleting a revoked enclave keeps its revoked certificates and revocation rows, so the public lookups keep answering | `rest/enclaves.rs` | ● |
| 6 | **Sticky per node.** A trigger on every revocation path records the node id (TEE type, measurement, signer and hostname) in `node_revocations`; enrolment refuses it with `OCCAM_ERR_010`, what a revoked enclave answers everywhere, until an administrator calls `POST /api/v1/enclaves/{id}/reinstate` (audited `enclave.node_reinstated`). The hostname is the agent's claim, measured only on the disk-bound node, and the signer the launcher's choice (an SEV-SNP ID block, a TDX MROWNER). The agent exits 79 on `OCCAM_ERR_010` at an enrolment or a renewal, not restarted (deployed, not observed); a revocation heard at run time still exits 1, so that a certificate revoked without its enclave is recovered by enrolling again | `migrations/v0001.sql`, `enrollment.rs`, `rest/enclaves.rs`, the agent's `main.rs` | ● a revoked node reinstated, its agent enrolled again; ○ the refusal before the reinstatement |
| 7 | **Retention.** `agent_certificates` rows 90 days past expiry, or past the revocation of an already expired certificate, are deleted hourly, audited per tenant first (`pki.certificates_purged`); the revocation of a still-valid certificate is never deleted | `enrollment-svc/src/retention.rs` | ○ |
| 8 | Secret release checks `revocation_list`, failing closed (3.8 condition 5). The reference share releaser asks the public lookup `GET /.well-known/revocations/{jti}` before each release, failing closed too | `rest/secrets.rs`, `occam/share_releaser.py` | ● the release check; the releaser: tested offline, not observed against the service |
| 9 | A renewal revokes the certificate it supersedes (3.5 step 9). There is no CRL and no OCSP | - | ● the renewal |
| 10 | **The streams.** `GET /api/v1/revocations/stream` (bearer) and `GET /v1/events/revocations` (agent certificate). Frames are `event: revocation`, `id: <revoked_at in µs>`, `data: {enclave_id, reason, revoked_at}`, plus `: connected`, `retry:5000` and `: keep-alive` after 15 s of silence, with `X-Accel-Buffering: no`. The in-process broadcast is combined with `revocation_list WHERE jti IS NULL`, re-read every 10 s, so another replica's revocations arrive within 10 s. `Last-Event-ID` resumes at most 1 h back, delivering at least once. A bearer subscriber sees its tenant - an administrator's token without a `tenant_id` claim is the system tenant's and does not hear another tenant's revocations, whose cross-tenant view is `GET /api/v1/revocations?tenant_id=` - and an agent **only its own enclave**. The agent's watcher parses incrementally, and the dashboard reads with `fetch` and the bearer token | `rest/revocations.rs`, agent `revocation_watcher.rs`, `useRevocationStream.ts` | ● an event received through the ingress on the bearer stream opened with the tenant's OAuth client, and at a live agent, which logged `REVOCATION RECEIVED` 1.5 s after the revocation, shut down and re-enrolled; ○ the dashboard not watched |

### 3.10 The disk-bound node (option C with the 2-of-2 guard of B)

A confidential node whose data volume opens only after an attestation, with
the key split between oCCAM and the customer's releaser.

```text
 SNP host (operator)                        the node's guest (measured), 192.168.100.20
  build-disk-bound-guest.sh
   root.img (ext4) + root.verity  --------> /dev/vda, /dev/vdb (read-only)
   roothash=<hex> on the measured cmdline   /init = disk-bound-init.sh (measured)
  disk-bound-guest.sh --measure             | mount proc/sys/dev/run/configfs, insmod
   (sev-snp-measure over OVMF, kernel,      | /dev/sev-guest present?  else power off
    initramfs, cmdline, 2 vCPU EPYC-v4)     | veritysetup verify (whole device) + open
  tenant: provision-disk-bound-node.py      | mount root read-only
   (the SDK: compute, policy, re-sign,      | occam-agent --claim-once
    split; --client-secret-file, --key)     |   enrol, attest, claim disk-data:
   32 B key -> split -> held to oCCAM,      |   held from oCCAM (ECIES) ------> api-gw
   kept to the releaser                     |   kept from releaser (nonce, wrapped) -> releaser
  disk-bound-releaser.sh start              |   write /run/occam/secrets/disk-data
   --signer-evidence, one pin per           |   clear identity; exit 0 | 75 retry | 77-79 stop
   decision-plane guest report,             |
   --policy-signer, --min-set-epoch         |
  data.img (sparse, empty)  --------------> /dev/vdc
                                            | LUKS2? open : luksFormat --integrity
                                            |   hmac-sha256, then mke2fs  (first boot)
                                            | shred key; mount /data; switch_root
                                            | /sbin/init: occam-agent daemon + witness
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | The root is an ext4 image with a dm-verity hash tree. Its root hash is the `roothash=` token of the **measured** command line, so the launch measurement covers every byte of the root without holding it in memory, and `POST /enclaves/mrenclaves/compute?root_hash=` can check the token and record the root hash for a policy with `require_measured_root` | `build-disk-bound-guest.sh` | ● the full disk-bound check passed under `require_measured_root` |
| 2 | The node's default address is `192.168.100.20/24`. `--guest-cidr` refuses `.1` to `.12` (the bridge and the addresses reserved for other guests, the decision-plane guests among them). The address is in the measured initramfs | same | ● |
| 3 | The build fixes UUIDs, hash seed, salt, mtimes, cpio order and gzip flags, zeroes every inode and superblock time with one `debugfs` pass after `mkfs.ext4 -d`, stages on `/dev/shm`, and requires `cpio --reproducible` | same | ● two builds gave the same root image, verity root hash, initramfs and measurement, and a changed node id changed all four. That was one machine, on an earlier agent. No second builder has tried |
| 4 | The node's measurement is recomputed from the artefacts (`disk-bound-guest.sh --measure`, `sev-snp-measure`) and registered through `POST /api/v1/enclaves/mrenclaves/compute`. The **service** computes the launch digest, records it with `source = build`, and the tool refuses to continue unless it equals `sev-snp-measure`'s: two implementations sharing no code | `provision-disk-bound-node.py` | ● |
| 5 | A policy covering the node is added to the tenant's own definition (`--policy-file`), and the whole set is re-signed at the next epoch. The disk key (32 random bytes) is split with `occam.secret_split`, `held` is stored as a share bound to that policy, and `kept` is written for the releaser. Every call goes through the Python SDK, with the tenant's OAuth client (`--client-secret-file`, `--client-id`) and an encrypted key (`--key`, with `--key-password-file` or `--key-password-env`), or the administrator route | same | ● through the SDK tool and a tenant OAuth client on a fresh install (caveat: run with the tenant key on the SNP host; a tenant key kept off that host has not been tried) |
| 6 | `/init` reads the root hash from the one `roothash=` token of `/proc/cmdline` (halting on none, two, or a value that is not 64 lowercase hex), and verifies the **whole** root against it before asking for any key, then opens and mounts it read-only. Any failure powers the guest off: there is no console to type a passphrase at | `disk-bound-init.sh` | ● |
| 7 | `occam-agent --claim-once` enrols, attests, claims the configured secrets, writes them under `/run/occam/secrets`, clears the identity and exits (0 released, 75 retry, 78 misconfigured, 77 under a retired policy, 79 on a refused enrolment credential or a revoked node, `OCCAM_ERR_010`; 77 and 79 are final: the init retries only 75) | `occam-agent/src/main.rs` | ● |
| 8 | The releaser is started by `disk-bound-releaser.sh start` in `--signer-evidence` mode, with a `--decision-plane-measurement` for the decision-plane guests' measurement | `disk-bound-releaser.sh` | ● with the measurement pinned alone (now `--pin-reports --no-release-log`). The script now follows the signed release log by default (`--release-key`, `--release-log`, `--release-log-state`, no measurement pinned) and `--pin-reports` adds the pin: written and tested, not yet run on hardware |
| 9 | The first boot formats `/data` inside the guest (`luksFormat --type luks2 --integrity hmac-sha256`, then `mke2fs`), so the whole key never exists on the host. Later boots open it | `disk-bound-init.sh` | ● |
| 10 | After `switch_root`, `/sbin/init` starts the agent as a daemon and a witness that appends one line per boot to `/data`. A dead agent is restarted, and enrols again, up to 5 times (an hour alive clears the count); the node powers off at the 6th exit - a revoked node, refused at enrolment, still goes down | `disk-bound-root-init.sh` (block `agent-supervisor`) | ● the witness's boot records; ● a dead agent restarted and enrolled again without the node rebooting; ○ the power-off at the sixth exit, not exercised |
| 11 | **Rotation, opening.** `provision-disk-bound-node.py --rotate-key` splits a next key 2-of-2: oCCAM's share as `disk-data-next` (same policy, `is_share`), the customer's as `disk-data-next.kept`. The releaser serves both while the next key exists. The next key's held share stays (0600) on the tenant's machine until finalisation | `provision-disk-bound-node.py`, `disk-bound-releaser.sh` | ● |
| 12 | The node's measured `OCCAM_SECRETS` names `disk-data-next?=…` as **optional**, so a rotation changes no measurement. On the boot that obtains it, `/init` opens `/data` with the current key, adds the next key, proves it opens, removes the current key and proves it no longer opens. If any step fails, the node powers off with the current key still in place | `occam-agent/src/config.rs` (`parse_secrets`), `disk-bound-init.sh` | ● |
| 13 | **Rotation, closing.** `--finalize-rotation` stores the next held share as `disk-data`, renames the next kept share over the current one, shreds the old shares and deletes `disk-data-next`. The next boot opens `/data` with the new key alone | same | ● |

`disk-bound-check.sh` runs the whole finish line against a
running node. It passed every check on AMD EPYC (Turin) hardware through the
decision-plane guests, with a node on RELEASE firmware, provisioned through
the SDK tool with a tenant OAuth client, and released by a
`--signer-evidence` releaser. It checks:

- a second boot reopens the same volume;
- another measurement is refused at enrolment;
- a tampered root is refused by dm-verity before any key is released;
- no key is released while the share releaser is down;
- no key is released after the tenant re-signs its policy to revoke the
  node, and the node boots again once the policy is restored;
- the key rotates without losing `/data`.

Rotating the disk key (steps 11 to 13):

```text
 tenant                         oCCAM              releaser          the node's /init
 --rotate-key
   next key -> split ---------> disk-data-next
             \----------------------------------> disk-data-next.kept
 restart the releaser (serves disk-data and disk-data-next)
                                                                     boot: claim disk-data
                                                                     and disk-data-next?
                                                                     open /data (current)
                                                                     luksAddKey next, test it
                                                                     luksRemoveKey current,
                                                                     test it no longer opens
 --finalize-rotation
   next held share ------------> disk-data (replaced); disk-data-next deleted
   next kept share ---------------------------------> disk-data.kept (renamed)
 restart the releaser                                                boot: /data opens with
                                                                     the new key alone
```

What the host **cannot** do:

- read `/data` without the key (it never holds more than one share, and the
  `--signer-evidence` releaser wraps its share to the enclave);
- change the root without the guest stopping at dm-verity;
- change the kernel, initramfs or command line without changing the
  measurement, which no signed policy then covers
  (`disk-bound-guest.sh --tamper-root` and `--append-extra` exist to show
  both).

What it **can** do:

- refuse to boot the guest;
- wipe or corrupt `data.img`, which is a denial of service (a wiped volume
  is reformatted empty, with the key released at that boot);
- roll the whole of `data.img` back to an older copy (LUKS2 with
  dm-integrity authenticates sectors, not freshness);
- read the serial console;
- observe the releaser leg when the releaser runs on the SNP host, where
  it is plain HTTP on the host's bridge (the share stays wrapped).

### 3.11 PKI root rotation

Two mechanisms. The rotation with an overlap: `POST /api/v1/pki/root/rotate` (administrator,
`{"mode", "from_epoch"}`, audited first) creates `REGION_<r>_E<n>_ROOT_PKI`
and a new root, re-issues every live tenant CA under it with its key,
epoch and subject unchanged, and keeps the old root trusted until its last
certificate expires or `POST /api/v1/pki/root/retire`; `GET
/api/v1/pki/root` publishes every root still trusted, and
`06-deploy.sh --agent-ca` writes them into the ingress after each step
(`enrollment-svc/src/pki.rs`, `occam_shared::root_rotation`). A planned
rotation was observed (epoch 1 to 2, every tenant CA re-issued); agents
renewing under the new root and a retirement are not observed yet. The older move away from the legacy name, below,
runs at start-up:

```text
 operator: OCCAM_PKI_ROOT_ROTATE=1 on enrollment-svc, then deploy
 enrollment-svc startup:
   1. create REGION_<r>_ROOT_PKI in OKMS
   2. re-resolve; STOP unless the resolver now names that key
   3. mark the live root and EVERY tenant CA of the region superseded_at
   4. clear the in-process cache; the next issuance rebuilds root + tenant CA
 06-deploy.sh writes the new root into the agent Ingress auth-tls-secret
 every agent re-enrols (its old chain is refused by the ingress)
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | Runs only at startup, armed by `OCCAM_PKI_ROOT_ROTATE=1`, and disarms itself: once the canonical key exists, the next start does nothing. It is therefore a move away from the legacy name `R_<region>_ROOT_PKI`, once: on a root already under `REGION_<region>_ROOT_PKI` (every fresh install) it rotates nothing; `POST /api/v1/pki/root/rotate` (above) is the rotation of a canonical root | `enrollment-svc/src/main.rs` `rotate_root_if_asked`, `pki.rs` `rotate_root_to_canonical` | ● the move from the legacy name |
| 2 | Old rows stay (`superseded_at`), and the partial unique indexes carry `superseded_at IS NULL`. The old key stays in OKMS until deleted deliberately (`DELETE /api/v1/kms/keys/{name}`) | `migrations/v0001.sql`, `rest/kms.rs` | ● |
| 3 | An install that still holds `R_<region>_ROOT_PKI` resolves it until it rotates (`resolve_pki_root`) | `shared/src/kms_client.rs` | ○ |
| 4 | Rotating one tenant CA alone: `POST /api/v1/pki/rotate` creates a new key under the next epoch's name and a new CA, relayed to enrollment-svc, which stores the `pki.rotation` entry first. Rotating any OKMS key in place is refused: `POST /api/v1/kms/keys/{name}/rotate` answers `409` with the reason | `rest/pki.rs`, `rest/kms.rs`, enrollment-svc `pki.rs`, `occam_shared::ca_rotation` | ● the `409`; ● the rotation, planned then after a compromise, and a request sent again refused `409` |

### 3.12 An Intel TDX node

The same enrolment, attestation and release as 3.5 to 3.8; what differs is
the host, the measurement and the collateral.

| # | Step | Code | Status |
|---|---|---|---|
| 1 | The TDX host is prepared once: Intel's DCAP packages, platform registration with Intel, the QGS quote service (`sudo ./occam-tdx.sh status`, then `--dry-run all`, then `all`, on the TDX host), then `qgs-watchdog install`: the QGS stops quoting 7 days after it starts, when Intel PCS refuses its zero-PPID refetch of the PCK certificate, and the watchdog restarts `qgsd` within a minute | `occam-tdx.sh` | ● on an Intel Xeon host, the watchdog installed; ○ a restart of its own not yet observed |
| 2 | The TD boots its kernel and initrd from the host (measured direct boot), so RTMR1/2 are the image's and not whatever the guest last installed | the host's launcher (measured direct boot) | ● |
| 3 | The tenant registers the **TD measurement**: computed by the service from the image (`POST /api/v1/enclaves/mrenclaves/compute?tee_type=TDX`, `source = build`, e.g. the SDK's `examples/onboard_tenant.py --tee-type TDX --tdx-image …`) or, failing that, as observed | `rest/mrenclaves.rs`, `occam_shared::tdx_launch`, `occam.tdx_image` | ● a real TD's value reproduced and stored `source = build` |
| 4 | The agent installs with `--tee-type TDX` (auto-detected otherwise), reads its quote from configfs-tsm (`tdx_guest`), enrols and attests; the verifier checks the quote as in 3.6 row 5b and grades the TCB with Intel's signed TCB info | `install.sh`, `tdx_verifier.rs` | ● `UpToDate` every minute, through the deployed control plane |

### 3.13 A cVM image (`occam-image`)

`occam-image` (occam-sdk 1.1.0, builder 0.3.0) turns a customer's QCOW2 into an image whose root
is LUKS2 over a dm-verity tree and whose `/data` is LUKS2 with integrity, both
opened only after the cVM attests. It is built on secret release (3.8) and the
disk-bound node (3.10). The procedure is
[Build a cVM image](../how-to/build-a-confidential-vm-image.md).

```text
 customer machine                                   control plane            the cVM (SEV-SNP or TDX)
  occam-image build --qcow2 … --profile … --key-mode whole|split|customer|okms [--acknowledge-operator-access]
    builder container: root.img (LUKS2: root ‖ verity tree), data.img,
    vmlinuz, initrd.img (agent, /init), cmdline (roothash=…), manifest.json,
    keys/ (root.key, data.key | *.held + *.kept | customer: *.kept only, whole)
  occam-image verify OUT          (recomputes what it can locally)
  occam-image register OUT ---> /compute (source = build, root_hash) ->  policy image-<id>,
                                set re-signed, secrets <id>-root / <id>-data stored
  occam-image releaser OUT  (split or customer mode: serves *.kept, --signer-evidence)
                                                                           /init: enrol, attest,
                                                                           claim <id>-root, <id>-data
                                                                           open root, full verity check
                                                                           open or format /data
                                                                           switch_root
```

| # | Step | Code | Status |
|---|---|---|---|
| 1 | Build: the pinned builder container converts the QCOW2, writes the LUKS2 + dm-verity root, an empty `data.img`, the measured kernel, initrd and command line, and the keys `K_root`, `K_data` (64 random bytes each), whole or split 2-of-2 | `occam/image.py`, `builder/` | ● SEV-SNP whole and split, two identical split builds from a pip-installed SDK; ● TDX whole and split |
| 2 | Verify: recomputes the measurement (`sev-snp-measure` with `ovhcloud-occam[image]`, or the builder's `tdx_launch`) and the other local checks | `occam/image.py` `verify` | ● 9 PASS (SEV-SNP), 10 PASS (TDX) |
| 3 | Register: the **service** computes the measurement from the outputs (`/compute`, with `?tee_type=TDX` and `root_hash` on TDX) and the tool refuses a value other than the builder's; creates the policy `image-<id>` (`require_measured_root`, `require_split_secret` per key mode), re-signs the tenant's set, uploads the two secrets and shreds the uploaded files, and stores each application secret given with `--secret-value`. It requires only the files it reads (`manifest.json`, `cmdline`, `vmlinuz`, `initrd.img` and the keys it uploads), and `--kept-elsewhere` registers a split image away from the customer's `.kept` shares | `occam/image.py` `register` | ● both TEEs; a TDX measurement computed with the root hash |
| 4 | Boot: `/init` enrols with the tenant's enrolment credential (on its own drive, `image-guest.sh --enrolment-credential`) and attests, claims both keys, opens the root and checks the whole verity tree before mounting it, opens or formats `/data`, then `switch_root` into the customer's system, whose agent goes on attesting | `image-init.sh` | ● SEV-SNP and TDX, whole and split, two cVMs of one image at once (SEV-SNP); ● refusals: releaser down → locked (SEV-SNP and TDX), one bit flipped in `root.img` → dm-verity refuses (SEV-SNP), no enrolment credential → exit 79, disks locked |
| 5 | Split mode: the customer's releaser, started from `out/registration.json`, serves the `*.kept` shares only to a result signed by a measured decision-plane key, wrapped to the cVM's quote-bound key | `occam-image releaser`, `occam.share_releaser` | ● SEV-SNP and TDX; ● a releaser pinned to another measurement refuses to start |
| 6 | Customer mode: oCCAM stores no value; the `*.kept` files are the whole keys, `occam-image releaser` passes `--customer-keys`, `--tenant`, `--measurement` and `--policy-signer`, and the agent never asks oCCAM's release route (`OCCAM_SECRET_SOURCE=releaser`); not for a GPU image or a weights volume | `occam/image.py`, `occam.share_releaser`, `image-init.sh`, the agent's `config::secret_source_from` | ● an image built `--key-mode customer`, registered with no secret stored by oCCAM and its policy declared `customer`, booted with both disk keys handed over by the customer's releaser alone, no `secret.released` of the image in oCCAM's audit, refused with the releaser stopped |

---

## 4. The key inventory

Every key or credential the system uses. "Who can use it" means the party
that can make the key do its job, which is not always who stores it: an OKMS
key is stored by OVHcloud KMS and can be used by **anyone holding the OKMS
client certificate**, meaning the services and therefore the operator. The
region is shown as `eu-west-gra`, and `<t8>` is the first 8 hex characters of
the tenant UUID. Names are built only in `occam_shared::types::KeyRef`,
except `AGENT_SIGN` (`06-deploy.sh`).
[Keys and trust](keys-and-trust.md) explains each key in prose.

| Name as it appears | Where it lives | Algorithm | Who can use it | Signs / encrypts | Created / rotated | An attacker holding it could | Status |
|---|---|---|---|---|---|---|---|
| `REGION_eu-west-gra_ROOT_PKI` | OKMS | ECDSA P-256 | OKMS-certificate holders; enrollment-svc | the self-signed regional root (3650 days) and every tenant CA certificate | api-gw start or first issuance; `OCCAM_PKI_ROOT_ROTATE=1` (3.11) moves a root to this name from the legacy one; `POST /api/v1/pki/root/rotate` (3.11) creates the next epoch's `REGION_eu-west-gra_E<n>_ROOT_PKI` | issue a tenant CA, and so agent certificates the ingress accepts: an mTLS identity for any enclave. Not an attestation pass, which needs an AMD-signed report for a signed measurement | ● the move from the legacy name, on hardware |
| `R_eu-west-gra_ROOT_PKI` | OKMS, older installs only | ECDSA P-256 | as above | as above | never created now; resolved if it is what exists | as above | ○ legacy |
| `REGION_eu-west-gra_JWT_SIGN` | OKMS | ECDSA P-256 (ES256) | OKMS-certificate holders; api-gw | `okms` mode: every Attestation Result (`kid` = this name). No longer accepted as an API machine credential | api-gw start; never rotated in place (`POST /api/v1/kms/keys/{name}/rotate` answers `409`: every Relying Party pins it) | `okms` mode: forge any result | ● |
| `REGION_eu-west-gra_AGENT_SIGN` | OKMS | ECDSA P-256 | OKMS-certificate holders; `06-deploy.sh` | the agent package's `CHECKSUMS.txt`; `install.sh --signing-key-sha256` pins its public key | created by the deploy script if absent | sign a modified agent package. A node started by measured direct boot would still be refused, because the agent is in the measurement | ● the pin is optional |
| `REGION_eu-west-gra_PCK_ENC` | OKMS | AES-256 | OKMS-certificate holders; verifier-svc | wraps the 32-byte data key of each VCEK cache entry (`pck_cache`) | api-gw start | read or replace cached collateral. A planted VCEK still fails chain validation to the pinned ARK | ● |
| `REGION_eu-west-gra_RIM_ENC` | OKMS | AES-256 | as above | wraps nothing: reserved for a RIM cache in the database | api-gw start | nothing of consequence | ○ created, unused |
| `T_eu-west-gra_<t8>_PKI` | OKMS | ECDSA P-256 | OKMS-certificate holders; enrollment-svc | the tenant CA (1825 days) and that tenant's agent leaf certificates | tenant creation; the CA certificate lazily; a per-tenant rotation creates `T_eu-west-gra_<t8>_E<n>_PKI` and a new CA, the old key kept until deleted | mint agent certificates for that tenant (I1); after a compromise rotation, nothing api-gw admits - the admission requires the issuer recorded for the serial | ● |
| `T_eu-west-gra_<t8>_ENC` (and the historical `T_<t8>_ENC`, read only) | OKMS | AES-256 | OKMS-certificate holders; api-gw, policy-engine, audit-svc, enrollment-svc | policy whitelists, stored secrets and shares, `enclaves.mrenclave_enc`/`mrsigner_enc`, `occam-image` keys; it wraps the tenant's audit data key (next row), and seals directly the audit details written before that key existed | tenant creation and every api-gw start; `open` falls back to the historical name | read every whole secret and every `held` share of that tenant | ● |
| the tenant's audit data key | `audit_data_keys.wrapped_dek`, wrapped under `T_eu-west-gra_<t8>_ENC`; audit-svc memory, 15 minutes at most per unwrap | AES-256-GCM, 32 bytes | audit-svc | the details of every audit entry written since it exists (`details_format = 2`), AAD = tenant ‖ key epoch ‖ `seq`; entries before it stay OKMS ciphertexts | on the tenant's first audit entry, `INSERT … ON CONFLICT DO NOTHING`; a new key epoch every 2^28 values of the shared `seq` (`key_epoch = 1 + seq / 2^28`, at most 2^28 entries under one key, the older epochs' keys kept to open their rows) | read that tenant's audit details, from audit-svc's memory while cached | ● created on the tenant's first entry, entries sealed under it |
| `T_eu-west-gra_<t8>_HMAC` (and the historical `T_<t8>_HMAC`, read only) | OKMS | `oct` 256, wrap only | as above; audit-svc | wraps the 32-byte audit chain key (`audit_chain_keys`). audit-svc computes `HMAC-SHA256(k, "occam/audit-chain/hmac-sha256/v2\0" ‖ entry)` | tenant creation | recompute the chain after editing entries: against oCCAM, the chain proves nothing | ● the live chain verified from a recent entry, `intact`, its head `matched`; ○ a whole live chain |
| `T_eu-west-gra_<t8>_WLMAC` | OKMS | `oct` 256, wrap only | as above; api-gw writes, enrollment-svc verifies | wraps the gate 1 row-MAC key (`whitelist_mac_keys`) | tenant creation; the wrapped key on first use | forge a gate 1 MAC for an inserted row. Gate 2, when required, still refuses | ● |
| each `tee` result key | api-gw process memory inside one decision-plane guest | ECDSA P-256 | that measured guest only | Attestation Results in `tee` mode; bound into the guest's SNP report; evidence in `decision_plane_signers` | generated at every boot, never written; one per guest | forge results, which requires reading the guest's encrypted memory | ● two guests, one measurement |
| the tenant signing key | the tenant's machine (PEM, may be encrypted); oCCAM stores the public point as the last link of `whitelist_keys`, an INSERT-only chain in which every later link is signed by the key before it (`occam_shared::whitelist_key_chain`; the chain ending with the column's key observed); `tenants.whitelist_pubkey` is a cache held to it, and a column that differs is a refusal | ECDSA P-256 | the tenant | gate 2 whitelist sets, policy sets, enrolment credentials, rotations to the next key | by the tenant; each rotation signed by the outgoing key | approve any measurement and any policy for that tenant | ● (I4) |
| an enrolment credential (`occam-ec1.<id>.<private scalar>`) | the node, outside its measurement: `/etc/occam/enrolment.credential`, or a drive beside a disk-bound node or a cVM; oCCAM stores only the public key and, for a signing tenant, the tenant's signature over it | ECDSA P-256 | whoever holds the file | the agent's proof of possession over the credential id and the enrolment binding v2, which admits an enrolment into the tenant (`occam_shared::enrolment_credential`) | drawn by the tenant (`occam-credential issue`, the SDK, the Terraform provider), scoped to measurements, a number of nodes and an expiry (365 days at most); revoked by the tenant | enrol into that tenant, within that scope, a node that also produces a genuine quote of an admitted measurement | ● |
| the agent's encryption key | agent RAM | P-256 (ECDH) | the enclave | receives every released secret or share by ECIES: oCCAM's `held` share and the releaser's `kept` share | for each enrolment; bound by the enrolment quote and committed in every attestation quote (`SHA256(key)` as the user-data tail), named in the result as `enclave_encryption_key` | read every secret released to that enclave | ● |
| the agent's mTLS identity key | agent RAM, `ZeroizeOnDrop` | ECDSA P-256 | the enclave | the TLS handshake of the `/v1/*` agent routes | for each enrolment and renewal | call agent routes as that enclave. Passing an attestation still needs a fresh AMD-signed report | ● |
| the agent leaf certificate | agent RAM; recorded in `agent_certificates` | X.509, signed P-256 | public | - | for each enrolment; 14400 s by default, else the governing policy's `cert_ttl_secs` (3.5 step 8); renewed in the last 30 min; the superseded one revoked | nothing without the private key | ● (including the lifetime from a signed policy) |
| the disk key | whole only inside the guest: `/run/occam/secrets/disk-data` until LUKS2 is opened, then shredded | 32 random bytes, LUKS2 key file | the guest | the node's `/data` volume | by `provision-disk-bound-node.py`, split without being written whole; **rotated** by `--rotate-key`, a boot that re-keys the LUKS2 slot, and `--finalize-rotation`. The LUKS2 volume key itself does not change | read `/data` | ● released, unlocked and rotated |
| an image's `K_root` and `K_data` | whole only inside the VM at boot; stored as the secrets `<id>-root`, `<id>-data` (whole, or oCCAM's `held` share) sealed under `T_…_ENC`; in split mode the customer keeps `root.kept`, `data.kept` | 64 random bytes each, LUKS2 key files | the VM; in whole mode also the operator through OKMS | the image's encrypted root and its `/data` | by the builder container, at `occam-image build`; the uploaded files shredded by `register`; no rotation | read the image's root filesystem and every VM's `/data` (one `K_data` per image) | ● SEV-SNP whole and split; ● TDX whole |
| its `held` share | `released_secrets.ciphertext`, sealed under `T_…_ENC` | XOR share | the operator (through OKMS); the enclave (ECIES) | - | at provisioning; during a rotation a second one, `disk-data-next` | nothing alone | ● |
| its `kept` share | the releaser's key directory (the customer's machine) | XOR share | the releaser's operator | - | at provisioning; during a rotation `disk-data-next.kept` beside it, and the next key's held share on the tenant's machine until finalisation | nothing alone; with `held`, the disk key | ● a releaser on the SNP host is a test placement, not production |
| `occam-internal-tls` CA and leaves (Secret `occam-internal-tls`) | Kubernetes Secret; copies on each decision-plane guest's credentials disk | Helm `genCA` / `genSignedCert` | the five services | server certificates for service-to-service TLS (not client authentication) | first `helm install`, then reused; 3650 days; rotated only by deleting the Secret | impersonate an internal service to a caller on the cluster network | ● |
| `OCCAM_INTERNAL_TOKEN` (Secret `occam-internal-auth-<service>`, one per service; an older shared Secret `occam-internal-auth` is accepted by no service) | Kubernetes Secret; the guests' credentials disks | bearer | its service; its callees hold its SHA-256 only | authenticates the service to its callees, every internal route except the probes | created once by the deploy script, then reused | call that service's callees as that service, for any tenant, on every route they serve | ● |
| `OCCAM_ENROLMENT_NONCE_SECRET` (Secret `occam-enrolment-nonce`) | Kubernetes Secret | 32 random bytes, hex | enrollment-svc | the enrolment-nonce key, `SHA256("occam/enrolment-nonce-key/v1\0" ‖ secret)` | created once by the deploy script, then reused | mint enrolment nonces, which gains nothing without a genuine quote | ● |
| the OKMS client certificate (Secret `occam-okms-mtls`) | Kubernetes Secret; `*.pem` on the server; the guests' credentials disks | X.509 client certificate and key | the operator and every service | authenticates to OKMS | provisioned outside this repository | **use every OKMS key above** | ● |
| Keycloak realm keys (realm `occam`) | Keycloak's schema in the CNPG database | RS256 (what api-gw accepts on that path) | Keycloak | user tokens (`occam-dashboard`), and the tokens of `occam-automation` and of each customer's `occam-<slug>` client | Keycloak defaults | mint any user or admin token | ● |
| `occam-automation` client secret | Keycloak; `OCCAM_AUTOMATION_CLIENT_SECRET` in `.env` (0600) | OAuth2 client secret | whoever reads it | `client_credentials` tokens for one tenant (`OCCAM_AUTOMATION_TENANT_ID`) | read, never regenerated, by each deploy; bound to the `--tenant` tenant | act as that tenant's automation | ● |
| database password | Kubernetes Secret; the guests' credentials disks | password | the services | PostgreSQL | deploy script | read and write every table, stored results included (3.8); nothing in Keycloak's schema (the deploy reads back `'occam' USAGE false` on schema `keycloak`, observed) | ● |
| Keycloak's database password (Secret `occam-db-keycloak`, role `keycloak`) | Kubernetes Secret | password, 64 hex | Keycloak | PostgreSQL, the `keycloak` schema only, which the role owns; `occam` has no privilege on it | created by the deploy script, reused when present; the role and its password set by `ensure_keycloak_schema()` | rewrite Keycloak's users and realm - no oCCAM table | ● read back by the deploy, Keycloak running under its role |
| the ingress's client certificate, CN `occam-ingress-proxy` (Secret `occam-ingress-proxy-tls`) | Kubernetes Secret, read by the ingress (Traefik) | X.509 client certificate, signed by the internal CA | the ingress (Traefik) | presented on every upstream connection; the only peer whose agent headers api-gw believes (`OCCAM_TRUSTED_PROXY_CN`) | Helm, in the same render as the internal CA | assert any agent identity to api-gw (an mTLS identity, not an attestation pass) | ● forged headers without it refused `503` |
| `OCCAM_BOOTSTRAP_HMAC_KEY` | enrollment-svc environment, when auto-provisioning is enabled | HMAC key | enrollment-svc | verifies `bootstrap_token` | operator | mint auto-provisioning tokens (each with an `exp`, spent once by its `jti`) | ○ opt-in |
| AMD ARK | compiled into verifier-svc (`anchors/amd-{milan,genoa,turin}-chain.pem`); SPKI hashes in the SDK | RSA-PSS (AMD) | AMD | ASKs | AMD's; pinned as downloaded, not yet compared out of band | nothing (AMD's key) | ● Turin |
| AMD ASK | in each KDS answer and in the signer evidence | RSA-PSS | AMD | VCEKs | AMD's | nothing | ● |
| AMD VCEK | the CPU (private half); certificate from KDS, cached | ECDSA P-384 | the AMD Secure Processor | SEV-SNP reports | one per chip and TCB level | forge reports for that chip at that TCB | ● |
| a guest's memory encryption key (AMD VEK) | the AMD Secure Processor's guest context, and the memory controller's key slot of the guest's ASID | AES (the processor's) | the memory controller, for that ASID; no software, the hypervisor included | that guest's RAM | generated by the firmware when the guest is created, installed at `SNP_ACTIVATE`; one per guest (section 2.3) | read that guest's memory; no software can read the key | vendor's mechanism, cited |
| a TD's private key (Intel TDX, private KeyID or HKID) | TME-MK, programmed by the TDX module | AES-XTS (the processor's) | the CPU, for that KeyID, in SEAM mode and the TD only | the TD's private memory | CPU-generated, ephemeral, at the TD's creation; one per TD (section 2.3) | read that TD's private memory; no software can read the key | vendor's mechanism, cited |
| Intel PCK and the TD quoting enclave's attestation key | the platform (PCK); the TD quoting enclave, an SGX enclave on the TDX host (attestation key) | ECDSA P-256 | Intel's quoting enclave | the quoting enclave's key signs each TD quote; the PCK certifies that enclave | Intel's; the PCK certificate from Intel PCS, cached | forge TD quotes for that platform | ● on TDX, a TD quote's chain validated to Intel's root |
| an image's application secrets `<id>-NAME` | whole only inside the VM, written under `/run/occam/secrets`; stored like `K_root` (whole, or oCCAM's `held` share), sealed under `T_…_ENC` | the customer's bytes | the VM; in whole mode also the operator through OKMS | whatever the application uses them for | `occam-image register --secret-value`; no rotation | read that secret | ● whole and split |
| a GPU image's weights key `<id>-weights` | whole only inside the VM, released to the running system's agent; stored like `K_root`, with `require_gpu_evidence` | 64 random bytes, LUKS2 key file | the VM; in whole mode also the operator through OKMS | the image's weights volume | at `occam-image build`; released only on a composite result whose GPUs were verified (release condition 13) | read the model's weights | ○ deployed, never observed with a GPU |
| Intel SGX Root CA (Intel's PKI for TDX; the name is Intel's) | compiled into verifier-svc | ECDSA P-256 | Intel | PCK chains, TCB info | Intel's | nothing | ● on TDX: a live TD quote's PCK chain and Intel's TCB info validated to it |

Names that doc comments use but **no code creates**: `jwt_signing_{region}`,
`pki_root_{region}`, `pki_ca_{tenant}_{region}`, `audit_enc_{tenant}` and
`backup_enc_{region}`. The Terraform module
`okms` builds `REGION_eu-west-gra_…` in
`KeyRef`'s form. It passes `terraform validate`; it has never been planned
or applied, and the scripted deployment does not use it.

---

## 5. Trust boundaries

OVHcloud is both the **host** of the cVMs and the **operator**
of the control plane and of its OKMS credentials. Each row gives what the
operator tries to do, the outcome, the mechanism, and whether the mechanism
has been measured.

**Two promises, two trust models.** The decision plane runs in SEV-SNP
guests to protect the verdict, not the secrets:

| What | Kept from the operator? | What it rests on |
|---|---|---|
| **The attestation result** (the verdict an EAT carries) | **yes** in `tee` mode with the tenant's key registered, for a Relying Party that verifies the signer evidence against its own measurement list; **no** in `okms` mode | a key born in each decision-plane guest and bound to its SEV-SNP report; the tenant's signature over its policy set |
| **A secret stored whole** (`--key-mode whole`, or a policy with `require_split_secret = false`) | **no**, in every mode | it is sealed under the tenant's OKMS key `T_<region>_<tid8>_ENC`; OKMS asks no attestation, and its client certificate is on the control-plane host, so the operator can decrypt it without going through the decision plane |
| **A secret stored as a 2-of-2 share** (the default) | **yes**, while the customer's releaser runs in `--signer-evidence` mode | the customer's share and the customer's releaser, which verifies the result itself (signer evidence, its own nonce) and wraps its share to the key the quote committed to; oCCAM's share is readable by the operator |
| **A cVM image's keys in the key mode `customer`** | **yes**: oCCAM stores no part of them | the customer's releaser alone (`--customer-keys`, `--tenant`, `--measurement`, `--policy-signer`), which verifies the result itself, pins the decision plane, and hands each key over whole, wrapped to the key the quote committed to; it asks oCCAM's public revocation lookup first and refuses without an answer |
| **A cVM image's keys in the image key mode `okms`** (not the result signer's `okms` mode; built and tested against a simulated OKMS only, never observed) | **yes**, by design: oCCAM stores no part of them and sees none | the customer's own OKMS key, which is to decrypt each key carried in the image only for an attested cVM, answering in HPKE X-Wing to the key the signed result names, the agent holding each value to its measured commitment; it needs an attested release OKMS does not offer yet, and the OKMS operator stays in the trust base of that key |
| **The decision-plane measurement** a Relying Party pins | **no** | it is a number the operator publishes, checkable from outside: each deploy publishes the launch bundle a third party recomputes it from (`occam-dp-bundle`, observed) and the archive is built reproducibly from the commit (a nightly check on the operator's host rebuilds it equal; no second machine yet); the release log holds the statements the offline release key signs, from which a releaser (occam-sdk 1.1.0: `--release-log`, `--min-dp-snp-tcb`, a measurement the operator retired refused) accepts a measurement |

A secret stored whole is as readable by the operator as it would be with no
enclave at all. Against the operator, a split secret rests on the customer's
share and releaser; oCCAM's share only adds that the customer's share alone
releases nothing, and that oCCAM's revocations stop its share on their own.

| The operator tries to | Outcome | Mechanism | Status |
|---|---|---|---|
| Read the memory of a node or of a decision-plane guest | cannot, unless the guest was launched with DEBUG | SEV-SNP; the verifier and the SDK refuse DEBUG and MIGRATE_MA | ● |
| Replay an old quote for a fresh result | cannot through the API. A writer of `attestation_nonces` (the application's database role holds `UPDATE` on it) can re-arm the spent nonce an old quote committed to, and replay that quote with an mTLS identity for its enclave (the freshness, enclave-identity and agent-certificate rows below) | the server nonce, spent once by one conditional `UPDATE`, bound with the enclave id | ● the spend; ✗ against a database writer |
| Pass an attestation for software the tenant did not approve | cannot when gate 2 is required and policies are signed; can widen the list otherwise (gate 1's key is oCCAM's) | gates 1 and 2; the signed set | ● |
| Alter a whitelist row in SQL | refused | gate 1 | ● |
| Forge an Attestation Result | `okms`: **can**. `tee`: cannot, against a Relying Party that verifies the signer evidence for the result's `kid` against its own measurement list | a key born in each guest | ● |
| Run a modified decision-plane image and publish its measurement | can; a Relying Party that trusts only builds it has checked refuses it. There is no reproducible build of the decision-plane image, so its measurement is a number the operator published | the Relying Party's own list | ● check; ✗ reproducible build |
| Add a guest of its own to the JWKS | can list it; a Relying Party that checks each key against its evidence and its own measurement list refuses it | evidence by `?kid=` | ● |
| List a key of its own in `decision_plane_signers` (the application's database role) so that a guest accepts a forged result at secret release | refused: a listed key is admitted only on a report verified to the AMD root, of the guest's own measurement, whose `REPORT_DATA` commits to the key | `TeeSigner::peer_key`, `POST /collateral/snp`, `result_signer_binding` | ○ deployed, the refusal unit-tested, not observed |
| Change a signed policy in SQL | refused and recorded | signature over the stored rows, verified again after evaluation | ● |
| Detach or rebind a policy (`enclaves.policy_id`) | no effect for a signing tenant; effective otherwise | selection by measurement | ● |
| Roll a tenant back to an older signed set | refused, after a restart too, by the floor recorded in `policy_set_epoch_floor`, which the application's database role cannot lower through its grants, nor hide behind a table of its own on its search path, since each service pins its search path at connection; the database superuser still can lower it. Visible to a Relying Party pinning `set_epoch` | `EpochFloor`, the `policy` claim, `policy_set_epoch_floor`, `occam_shared::db_session` | ● the refusal after every evaluator restarted; ● the search path pinned |
| Put an older signed whitelist back in force (`tenants.whitelist_epoch` and its rows) | refused at enrolment and renewal, by the floor recorded in `whitelist_epoch_floor`, which the application's database role cannot lower; the database superuser still can. A running enclave goes on attesting: gate 2 is read at enrolment and renewal | `occam_shared::whitelist_gate_two`, `whitelist_epoch_floor` | ● an enrolment refused; ○ a renewal refused |
| Register its own key for a tenant that has none | can; visible to a Relying Party pinning `signer` | the `policy` claim | ○ |
| Replace a tenant's gate-2 key by writing `tenants.whitelist_pubkey` in SQL (the application's database role), then sign a whitelist and a policy set with it | refused: the key is the end of the INSERT-only chain `whitelist_keys`, each later link signed by the key before it, and a column that differs from it is a refusal | `occam_shared::whitelist_key_chain` | ● the chain observed ending with the column's key; ○ a rewritten column refused, unit-tested |
| Use a flaw in Keycloak to write oCCAM's tables | cannot: Keycloak is its own role `keycloak`, owning its schema and no oCCAM table, and `occam` has no privilege on that schema | `ensure_keycloak_schema()`, Secret `occam-db-keycloak` | ● read back by the deploy, twice |
| Mint an agent certificate for an enclave id | can (the tenant CA key is in OKMS, and enrollment-svc runs outside the guests). It yields an mTLS identity, not a pass | a pass needs an AMD report bound to the nonce, for a signed measurement | ● reasoning; I1 |
| Assert which enclave is calling | can: the ingress (Traefik) asserts it, and only a peer presenting the ingress's certificate (CN `occam-ingress-proxy`) is believed - not every process that shares its address; root on the host still can, since it reads that Secret | mTLS terminates at the ingress; the ingress's client certificate | ● (I2); ● the certificate, headers forged from the host refused `503` |
| Decide which tenant an enclave belongs to, the nonce's freshness, the time | can: these are PostgreSQL rows and the host clock (SEV-SNP has no trusted time) | none yet | ✗ |
| Read a secret stored whole | can | `T_…_ENC` is usable with the OKMS credentials | ● |
| Obtain a split secret | one share by itself. From the releaser, which runs only in `--signer-evidence` mode, a stored result obtains only a ciphertext for the enclave (3.8) | the split; the releaser wraps to the key the quote committed to, against its own nonce | ● |
| Redirect a release by rewriting `enclaves.encryption_pubkey` | can for oCCAM's share; with a split, gets one share. The `--signer-evidence` releaser wraps to the quote's key, not the row. A rewritten row no longer matches the key the enclave's results name, so a release to it is refused (403); the rewrite still redirects a release for an enclave whose results name no key | the release's key comparison | ○ |
| Hide a revocation from a Relying Party | can delete a `revocation_list` row; the public lookup then answers `not_listed`. The schema takes `UPDATE, DELETE` on that table from the application role, which still holds them on `agent_certificates` and `enclaves`, and the operator is a database superuser | none; no transparency log | ✗ |
| Edit the audit log and recompute the chain | can: the chain key is oCCAM's | the HMAC chain proves integrity only against parties without the key | ○ |
| Say something different to somebody else | cannot be detected: no receipts, no append-only log | - | ✗ |
| Read the disk-bound node's `/data`, or a split-key cVM's root and `/data` | cannot with one share, nor as control-plane administrator and OKMS holder together, since the releaser wraps its share to the enclave's quote-bound key | dm-verity root, measured command line, LUKS2, 2-of-2, quote-bound wrapping | ● |
| Read a whole-key cVM's root and `/data` | can: both keys are sealed under the tenant's OKMS key | the customer's choice of `--key-mode whole` | ● |
| Read a customer-key cVM's root and `/data` | cannot: oCCAM stores no part of the keys | `--key-mode customer`, the customer's releaser holding each key whole | ● |

**What is on and what is opt-in.** A policy created without
`require_split_secret` requires the split (`true` by default), and existing
policies keep their value. An enrolment needs the tenant's enrolment
credential: a new tenant requires one by default, every tenant of this
deployment does, and the requirement cannot be turned off.
Everything else is opt-in:

- gate 2 enforcement: `PUT /api/v1/whitelist/signature/required` sets
  `tenants.require_signed_whitelist`;
- signed policy sets: registering the tenant key with
  `PUT /api/v1/whitelist/key`;
- the `tee` decision plane: guests built with
  `build-decision-plane-initrd.sh`, launched with
  `decision-plane-guest.sh [--instance N] --creds-from-cluster`,
  and routed with `decision-plane-route.sh --to-guest` (a deploy
  keeps that routing);
- a customer releaser in `--signer-evidence` mode;
- refusing unauthenticated legacy whitelist rows:
  `OCCAM_REQUIRE_AUTHENTICATED_WHITELIST`;
- an SNP TCB floor: `OCCAM_SNP_MIN_TCB` (unset means no floor).

`GET /api/v1/tenants/{id}/hardening` (●, read live through the SDK) reports,
per tenant, which of the five properties is on (signed whitelist, signed
policy set, split secrets, `tee` result signer and enrolment
credentials), and `hardened` when all five are. It is the service
reading its own records. An operator could answer `true`, so it is not
evidence to anyone who distrusts the operator. That evidence remains the
signed whitelist, the result's `policy` claim and the signer evidence.

---

## 6. What is done, and where it was observed

| Capability | Status | Where |
|---|---|---|
| One-command install with the first tenant (`06-deploy.sh --deploy --region --domain --tenant`) | ● | fresh install and re-deploy |
| SEV-SNP report generation (configfs-tsm) | ● | AMD EPYC hosts (report v4 and v5) |
| Measured direct boot, agent inside the measurement | ● | AMD EPYC (Turin) |
| `source = build` computed by the service (`/compute`), SEV-SNP and TDX | ● | AMD EPYC (Turin); a TDX value reproduced from a real TD's image |
| Enrolment nonce (`POST /v1/enroll/nonce`, binding v2, `enrolment_nonces_spent`) | ● | nonces spent by the re-enrolments; an old agent and a forged nonce refused 400; the hourly sweep deleting expired rows. ○ a replay refused 403, an expired nonce |
| Enrolment credential (`occam-ec1.…`): the enrolment admitted into the tenant the credential names, required by every tenant; renewal over mTLS (`POST /v1/enroll/renew`) | ● | an agent without its credential refused, exit 79, not restarted; certificates `issued_via = renewal_mtls`; a cVM without its credential refused, disks locked; on Intel TDX, TDs admitted with theirs, a split-key image's TD among them |
| Gate 1 (row MAC) | ● | AMD EPYC (Turin) |
| Gate 2 (tenant signature, signed rotation) | ● | AMD EPYC (Turin) |
| Attestation chain: nonce, ARK, VCEK from KDS, P-384, policy, EAT | ● | AMD EPYC (Turin) |
| Attestation quote committed to the enclave's encryption key, `enclave_encryption_key` claim | ● | AMD EPYC (Turin) |
| TCB `NotPublished` / `Unknown`, `OCCAM_SNP_MIN_TCB` | ● | AMD EPYC (Turin) |
| VCEK cache L1 / L2 (`pck_cache`) | ● / ○ | - |
| Result signing, `okms` mode | ● | verified by an independent P-256 implementation |
| Result signing, `tee` mode, signer evidence, SDK check | ● | AMD EPYC (Turin) |
| Several decision-plane guests, `?kid=` evidence, JWKS of live guests, routing by EndpointSlice kept across a deploy | ● | two guests on RELEASE firmware, AMD EPYC (Turin) |
| One measurement for every guest; a peer guest's key admitted only on its verified evidence | ● / ○ refusal | both guests on one measurement, releases through them; the refusal of a key without evidence unit-tested |
| Agent identity headers believed only from the ingress's client certificate | ● | forged headers from the host refused `503` by both guests |
| RELEASE OVMF for the decision plane (`build-amdsev-ovmf.sh`) | ● | built on the SNP host, `publishable: yes (RELEASE)` |
| Discovery caveats that follow the running mode | ● | the SDK kit's step 4 against the live service |
| The SDK against the live service | ● | its Relying Party and administration steps passing against the deployed service, from the source tree and from an installed release |
| Tenant-signed policy sets, `policy` claim | ● | AMD EPYC (Turin) |
| Policy-set epoch floor (`policy_set_epoch_floor`): a set put back refused after every evaluator restarted; a submission another one overtook answered `409` | ● | AMD EPYC (Turin) |
| Tenant key as an INSERT-only chain (`whitelist_keys`) | ● / ○ refusal | the chain ending with the column's key; a rewritten column refused, unit-tested |
| Keycloak under its own database role | ● | read back by the deploy |
| OKMS key rotation refused in place (`409` with the reason) | ● | the live service |
| Secret release, ECIES to the enrolment-bound key | ● | AMD EPYC (Turin) |
| Release verified under the key the result's `kid` names | ● | the SDK kit with two guests |
| `require_split_secret` (default true), 2-of-2 split | ● | AMD EPYC (Turin) |
| Share releaser `--signer-evidence`: evidence by kid, own nonce, answer wrapped to the quote-bound key | ● | disk-bound nodes and the SDK kit |
| Release rule for a signing tenant (I5) | ● accepting / ○ refusal | accepting path through a disk-bound node |
| Agent Relying Party nonce: claim path / workload socket | ● / ● | the claim path through a disk-bound node; the workload socket (a 3-byte nonce refused `422`, two nonces each carried by its verified result) |
| Result lifetime from `attestation_ttl_secs`; certificate `notAfter` from `cert_ttl_secs` | ○ / ● | the result lifetime built and tested; a signed policy's `cert_ttl_secs` of 3600 at enrolment and at each renewal |
| Renewal in place, superseded certificate revoked `superseded` | ● | running nodes, one new row each, no re-enrolment |
| Revocation streams readable by the agent and the dashboard, across replicas | ● agent and tenant bearer stream / ○ dashboard | an agent shut down 1.5 s after its revocation; the event through the ingress on the tenant-scoped stream |
| Tenant hardening report | ● | read live through the SDK |
| Audit details sealed under a per-tenant data key (`audit_data_keys`, `details_format = 2`); OKMS `429` retried | ● data key / ○ 429 resent | one data key created, entries sealed under it beside older format-1 entries (not re-sealed, by design) |
| Audit listing filtered before paging, unknown filter 400; export job id from audit-svc | ● filters / ○ the rest | the filtered page and the 400 through the SDK |
| Revocation attribution, `audited`, `db:`‖`session_user`, one revoke function | ● `audited` / ○ caller read back | `audited: true` on both revoke routes and a measurement removal; the trigger checked in the live database |
| Audit entry mandatory: every audited action writes its entry first, else `503` `OCCAM_ERR_016` and nothing done | ○ | deployed |
| No-policy refusal, committed-key comparison (attest 400, release 403), `nbf`, `tee` default signer, a revoked node refused before its reinstatement, bootstrap `exp`/`jti`, certificate retention (the listing read live through the SDK), `/readyz` on the database, Keycloak outage 503, `cert.reissued` | ○ | deployed |
| `enclaves_using` on the measurement list; `evaluated_policy_id/name` on enclaves | ● / ○ | `enclaves_using` observed on the live service |
| Signer measurement returned by `POST /collateral/snp`, used to admit a peer guest's key | ○ | deployed |
| Enclave revocation, public `jti` lookup | ● | AMD EPYC (Turin) |
| Sticky node revocation: a revoked node reinstated, its agent enrolled again as a new enclave of the same node | ● | AMD EPYC (Turin) |
| Per-certificate revocation and its public lookup | ○ | the lookup seen answering `revoked` for a superseded serial; the revoke-by-serial route not run live |
| Deletion keeps revocations | ● | AMD EPYC (Turin) |
| PKI root moved from its legacy name (3.11) | ● | AMD EPYC (Turin) |
| Regional root rotation with an overlap and an explicit retirement (`POST /api/v1/pki/root/rotate`, `/retire`) | ● the planned rotation; ○ renewals under the new root, the retirement, a compromise rotation | a planned rotation, epoch 1 to 2, every tenant CA re-issued, both roots in the ingress |
| Tenant CA rotation (`POST /api/v1/pki/rotate`), planned then after a compromise; the compromise framed on the agent's revocation stream; a rotation sent again refused `409` | ● | an agent renewed onto the new CA, then was told 9 s after the compromise and enrolled again with its credential 14 s after |
| Disk-bound node: verified root, key released 2-of-2, `/data` formatted and reopened, key rotation, the full disk-bound check | ● | AMD EPYC (Turin) |
| Disk-bound node: reproducible image | ● | two equal builds on one machine |
| cVM images (`occam-image`): build, verify, register, boot to `switch_root` | ● | SEV-SNP whole and split on AMD EPYC (Turin); TDX whole-key and split-key images, the latter with its enrolment credential, on an Intel Xeon host |
| Availability probe | ● running | `occam-availability-probe.timer` on the control-plane server; no figure yet |
| Intel TDX verification, enrolment and attestation on the TD measurement | ● | Intel Xeon Gold 6542Y: a TD enrols and attests every minute through the deployed control plane, Intel's verdict `UpToDate`; a TD registered on its MRTD alone refused `403 OCCAM_ERR_007` |
| GPU-only TEE types refused, listed as `tee_types_refused` | ● listing / ○ refusal | the discovery document; the refusal unit-tested |

## Not yet available

Each item is absent or unobserved today; the as-built
[known gaps](../../as-built/known-gaps.md) track them.

- **Hybrid post-quantum key agreement** (deployed; no v2 release read
  back yet, no inference gateway deployed): `secret_wrap` v2, HPKE base mode single-shot with X-Wing
  (ML-KEM-768 + X25519, KEM `0x647a`), HKDF-SHA256, AES-256-GCM, to an X-Wing
  key the agent registers beside its P-256 key (enrolment binding v3), never
  ECIES then, a tenant able to require it (`require_secret_wrap_v2`) and every
  tenant from 2027-01-01; and the confidential inference channel, one
  suite, to the gateway's key born in the attested VM: MLKEM1024-P384
  (ML-KEM-1024 + P-384, HKDF-SHA384, AES-256-GCM) in the deployed SDK, X-Wing
  refused, the gateway in no image yet (the inference images to
  rebuild). TLS offers the hybrid
  `X25519MLKEM768` first (the ingress and the services, observed; a
  classical client gets X25519); signatures and AES-256 at rest stay
  classical by design. ML-KEM-1024 is deployed, not yet observed: `secret_wrap` v3
  (HPKE MLKEM1024-P384, HKDF-SHA384) to an MLKEM1024-P384 key the agent
  registers (enrolment binding v4), and `SecP384r1MLKEM1024` at the ingress
  ([Keys and trust](keys-and-trust.md#post-quantum-cryptography-where-it-stands)).
- **The epoch floors against the database superuser**: the signed
  whitelist's floor, `whitelist_epoch_floor`, refused a rollback, and the
  policy set's, `policy_set_epoch_floor`, one after every evaluator
  restarted. Both hold against the application role's grants and, since
  every service pins its search path at connection (observed), against its
  ownership of the database; not against the database superuser (visible to
  a Relying Party pinning `set_epoch`).
- **GPU attestation beyond its first observation**: a composite's GPUs are
  verified by NVIDIA's NRAS (route A) and a composite result carries
  `gpu_claims` under EAT profile v3; a composite result was observed on an
  NVIDIA HGX B300 host (a TD with eight B300, `TDX_WITH_NVIDIA_GPU`).
  Observed on the same platform: the GPUs' ready state set by the agent
  through a root helper; the service's own route (RIM, OCSP, measurements)
  verifying the eight GPUs, a policy's GPU part refusing a VBIOS off its
  list (`gpu_requirement_not_met`), and a GPU image built with
  `occam-image` (`source = build`) whose weights key was released on GPU
  evidence. Not observed: a `SEV_SNP_WITH_NVIDIA_GPU` enclave, the CC and
  devtools mode enforced, confidential inference end to end; `AMD_MI300X`
  is refused.
- **Sealing, derived keys and anti-rollback on the node**: the agent's keys
  live in ordinary process memory; a `/data` rollback is not detected.
- **Intel SGX**: not supported.
- **TDX at scale**: no PCCS (the TDX host's QCNL points at Intel PCS
  directly, testing-only by Intel's terms; the QGS watchdog restarts `qgsd`
  after its zero-PPID refetch is refused, a restart of its own not yet
  observed), no TDX disk-bound node; two TDs of one image and an
  application secret on TDX not observed (a split-key TDX image was);
  version-5 quotes (body type 3) are read, never seen from a TD of ours (an
  accepted residual).
- **The control plane runs on AMD SEV-SNP only, by design**: the
  decision-plane guests are SEV-SNP VMs, no TDX decision
  plane is planned, and TDX workloads are attested by them like SEV-SNP ones.
- **A reproducible build of the decision-plane image**: its measurement is a
  number the operator published.
- **High availability of the control plane**: one node, one replica each;
  the decision-plane guests are the only multi-instance part
  ([High availability](high-availability.md)).
- **A regional root rotation seen through to its end** (3.11): a planned
  rotation ran; agents renewing under the new root,
  the old root's retirement (`POST /api/v1/pki/root/retire`) and a
  compromise rotation are not observed yet.
- **A node-bound bootstrap token, CRL or OCSP, a transparency log of
  results, Row-Level Security (by design), per-service mTLS** (each
  service authenticates to its callees with its own bearer). The release
  log, a public log of the decision-plane measurements signed offline
  (RFC 9162), is in service; no releaser has yet been observed requiring
  it.
- **Improvements I1 to I5** - enrolment and CA in the guest, mTLS
  terminated in the guest, an attestation-gated result key in OKMS, the
  tenant key in the tenant's own KMS, the release refusal under a signed
  policy run on hardware:
  [the attested decision plane](attested-decision-plane.md#not-yet-available).
- **Observations still owed**: an agent surviving a burst of `401`s (not
  provocable on the deployed service and held by tests; the `503` on an
  unavailable database observed); the bound of the disk-bound node's agent
  restarts, a power-off at the sixth exit (one restart observed); the
  revocation event in the dashboard; the hold-back of a tenant's opt-in
  stale revocation (its revocation observed).

---

## 7. Glossary

| Term | Meaning here |
|---|---|
| Agent | `occam-agent`, the process in the cVM that obtains reports, enrols, attests and claims secrets |
| ARK / ASK / VCEK | AMD Root Key, AMD SEV Key, Versioned Chip Endorsement Key: the certificate chain from AMD down to the per-chip, per-TCB key that signs SNP reports |
| AMD KDS | AMD's Key Distribution Service, which serves VCEKs, the ASK/ARK chain and CRLs |
| Attestation Result | the ES256 JWT oCCAM issues for a passing attestation, also called the EAT |
| Binding | the value a report's `REPORT_DATA` commits to: the enrolment, attestation and result-signer bindings, each defined in one `occam_shared` module |
| configfs-tsm | the Linux interface (`/sys/kernel/config/tsm/report`) through which a guest obtains an SNP report, or a TD its TDX quote |
| Decision plane | api-gw, verifier-svc and policy-engine: the services that decide and sign |
| Decision-plane guest | a measured SEV-SNP guest running the decision plane with `result_signer = tee`; instance *N* at `192.168.100.(3+N)` |
| dm-verity | a Linux device-mapper target that checks every block of a read-only device against a hash tree whose root hash is known |
| EAT | Entity Attestation Token, RFC 9711. oCCAM's profile is served at `/eat/profile/v2`, whose `cpu_claims.measurement` is the whole digest; `/eat/profile/v1` stays served, as superseded |
| EndpointSlice `occam-api-gw-guests` | the object through which the `occam-api-gw` Service leads to the decision-plane guests in `tee` mode |
| Epoch | a strictly increasing counter inside a signed whitelist set or policy set, so that an older set cannot be replayed |
| Gate 1 / gate 2 | the per-row HMAC oCCAM computes over whitelist rows / the tenant's signature over the whole whitelist set |
| Held / kept share | the two halves of a 2-of-2 XOR split: `held` is stored with oCCAM, `kept` stays with the customer's releaser |
| `kid` | the JWT header naming the signing key: an OKMS key name in `okms` mode, an RFC 7638 thumbprint in `tee` mode |
| LUKS2 | the Linux disk-encryption format used for the disk-bound node's `/data`, here with dm-integrity (`hmac-sha256`) |
| Measured direct boot | QEMU launching OVMF with the kernel, initrd and command line hashed into the launch measurement |
| Measurement | the 48-byte SNP `MEASUREMENT` of a guest launch, or on TDX the TD measurement, `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`. Compared on all 48 bytes with whitelists and policies |
| `occam-image` | the SDK's tool that turns a customer QCOW2 into a cVM image (3.13) |
| Nonce (server) | 32 random bytes from `POST /v1/nonce`, spent once, which makes each periodic report fresh |
| OKMS | OVHcloud Key Management Service, which holds every regional and tenant key and performs the operations |
| Relying Party | whoever consumes a result to make a decision: a customer service, a share releaser |
| `result_signer` | `okms` or `tee`: which key signs results, published in the discovery document |
| Share releaser | the customer-run service that hands over the `kept` share against a result it verified itself (`occam.share_releaser` in the SDK, run as `occam-share-releaser` or `occam-image releaser`) |
| Signed policy set | every policy of a tenant, at one epoch, signed with the tenant key. The quote's measurement selects the governing policy |
| Signer evidence | `/.well-known/signer-evidence[?kid=]`: a decision-plane guest's SNP report, its result key and AMD collateral |
| TCB | Trusted Computing Base version (`bl`, `tee`, `snp`, `ucode`, and `fmc` on Turin), reported, current, committed and launch in an SNP report |
| Tenant signing key | the customer's ECDSA P-256 key for whitelist sets, policy sets, enrolment credentials and rotations. oCCAM holds only its public half |
| Whitelist | `mrenclave_whitelist`: the measurements a tenant allows to enrol, each with a `source` (`build` or `observed`) |

## Go further

- [Keys and trust](keys-and-trust.md): each key, what breaks if it is lost,
  and root and tenant CA rotation in detail
- [The attested decision plane](attested-decision-plane.md): the guests,
  their phases, and I1 to I5
- [High availability](high-availability.md): what runs as several instances,
  and what blocks the rest
- [Trusting the verifier](trusting-the-verifier.md): the objection to a
  host-operated verifier
- [EAT profile](eat-profile.md) and
  [attestation result claims](attestation-result-claims.md): the token
- [Enroll a TEE node](../how-to/enroll-a-tee-node.md),
  [Sign your policies](../how-to/sign-your-policies.md),
  [Release a secret](../how-to/release-a-secret.md),
  [Verify the decision plane](../how-to/verify-the-decision-plane.md),
  [Bind a node's disk](../how-to/bind-a-node-disk.md)
- [SDK concepts](../../sdk-python/01-concepts.md), the customer's side of the
  same model, and [binding a node's disk with the SDK](../../sdk-python/09-bind-a-node-disk.md)
- [Capability matrix](../../as-built/capability-matrix.md): file-by-file
  evidence for each capability
