---
title: "Keys and trust - the whole attestation setup"
excerpt: "Every key the attestation workflow uses: what it is, where it lives, who can reach it, and what breaks if it is lost"
updated: 2026-12-03
status: built
---

# Keys and trust

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

Every key the attestation workflow uses: what it is for, where it lives, who
can make it work, and which step fails without it.

The page describes the keys the code creates and uses, on the paths it runs.
Where a key is not what a reader would assume, the page says so. Region names
are written the way the code writes them, `eu-west-gra`, in lower case.
Nothing computes a default region: `OCCAM_REGION` comes from
`06-deploy.sh --region`, stored in `.env`.

## Before you start

- **Tenant:** you hold one key oCCAM never sees, your **tenant signing key**
  ([section 2bis](#2bis-the-key-the-tenant-holds)). Generate it on your own
  machine with `python sign-whitelist.py genkey` or
  `occam.tenant_signing`.
- **Relying Party:** you need the public half of whichever key signs results -
  the guest's key, from its evidence, in `tee` mode
  ([section 2ter](#2ter-the-result-keys-born-in-the-guests)), or the JWKS in
  `okms` mode - and the AMD roots, pinned in the SDK.
- **Operator:** every other key below is created by the deployment or the
  services; none is typed by hand.

Read it alongside [Trusting the verifier](trusting-the-verifier.md), which
covers why a Relying Party should believe any of this, and
[the EAT profile](eat-profile.md), which covers what the issued token claims.
[Architecture, section 4](architecture.md#4-the-key-inventory) has the same
inventory in one table, with what an attacker holding each key could do.

The figure below draws every key of this page in one place, grouped by where it lives (the regional KMS, PostgreSQL under a KMS key, TEE memory, the customer's side, the silicon, the operator's Kubernetes Secrets, offline, on the host or in Keycloak), with what each one does, then, in its section 8, how a key travels today from where it is kept to the cVM that opens its disks in each key mode, where it is in the clear and what the operator's access reaches; its source is [occam-keys.html](../../architecture/occam-keys.html).

![oCCAM keys: the regional and tenant keys in the KMS, the system tenant's two keys, the certificate chains, the keys born in TEE memory, the keys sealed in PostgreSQL, the customer's keys, the memory and evidence keys in the silicon, the operator's Kubernetes Secrets, and the release key, the K3s Secrets key and the administrators' TOTP secrets, then each enclave's key custody (customer, split, whole, none), derived, not attested, and how a key travels today from where it is kept to the cVM in the whole, split and customer key modes, where it is in the clear and what signs the result the release checks](../../architecture/occam-keys.png)

---

## The shape of it

There are five parties, and the whole design follows from one rule: **the
control plane never holds a private key it could use to impersonate an
enclave, and never holds a released secret in a form the operator can
read.** A second rule applies to a tenant that opts in: **what decides an
attestation is signed by a key the operator does not have.**

```text
┌── the tenant ────────────┐ ┌── the node (guest) ─────┐ ┌── the control plane ──────────┐ ┌── OVHcloud OKMS ─────┐
│ tenant signing key       │ │ agent identity keypair  │ │ pinned AMD and Intel roots,   │ │ every key the pods   │
│ ECDSA P-256, on its own  │ │ enclave encryption pair │ │ compiled in                   │ │ use, private half    │
│ machine: signs the       │ │ ── both in RAM only ──  │ │                               │ │ never returned:      │
│ whitelist (gate 2), the  │ │                         │ │ pods: no private key at rest; │ │ REGION_<r>_* (5)     │
│ policy set and the       │ │ TEE attestation key     │ │ every sign/decrypt via OKMS   │ │ T_<r>_<t8>_* (4 per  │
│ enrolment credentials    │ │ (VCEK, in silicon)      │ │                               │ │ tenant, + 1 per CA   │
│ oCCAM stores the PUBLIC  │ │ enrolment credential    │ │ decision-plane guests (tee):  │ │ rotation)            │
│ half only                │ │ disk key (disk-bound    │ │ one result key per guest, in  │ │                      │
│ share releaser: `kept`   │ │ node), whole only in    │ │ guest RAM, born at boot,      │ │                      │
│ shares, no key of its own│ │ the guest               │ │ bound to its SEV-SNP report   │ │                      │
└──────────────────────────┘ └─────────────────────────┘ └───────────────────────────────┘ └──────────────────────┘
                                   ┌── Keycloak (realm occam) ── RS256 realm keys; clients occam-dashboard, occam-automation, occam-<slug> per customer ──┐
```

With `result_signer = okms` - how the api-gw pods deploy, since the chart
writes it; api-gw's own default is `tee` - nothing in the control plane holds
a signing key in its own process. Every signature and every decryption is a
call to OKMS, which holds the private half and never returns it. That is why
`kms_client.rs` exists, and why an OKMS outage stops issuance instead of
degrading it.

With `result_signer = tee`, one private key per guest **is** held in a
process, on purpose: the result-signing key, generated inside each measured
SEV-SNP guest that runs `api-gw`, `verifier-svc` and `policy-engine`. It
never exists outside that guest's memory, which the host cannot read, and it
dies with the guest. See
[section 2ter](#2ter-the-result-keys-born-in-the-guests).

**Keycloak's realm keys live in its own database schema, behind its own
database role.** Keycloak connects to PostgreSQL as `keycloak` (Secret
`occam-db-keycloak`), owner of the `keycloak` schema and of nothing else, and
the application role `occam` has no privilege on that schema: a flaw in
Keycloak writes no oCCAM table, and no control-plane pod can rewrite
Keycloak's users or realm keys. The deploy checks it and prints
`Checked: schema 'keycloak' owner keycloak, 'occam' USAGE false, 0 object
owned by another role`.

---

## 1. Keys the node holds

These keys are generated on the node, live **in memory only**, and are never
written to disk. `cert_store.rs` enforces this, and `MtlsIdentity` is
`ZeroizeOnDrop`, so the old material is wiped when an identity is replaced.

| Key | Algorithm | Created | Lives | Purpose |
|---|---|---|---|---|
| **Agent identity keypair** | ECDSA P-256 | At enrolment, by the agent | Agent RAM | Its public half goes into the CSR and comes back as the agent's mTLS client certificate, signed by the tenant CA. Its private half authenticates every later call in the TLS handshake |
| **Enclave encryption keypair** | P-256 (ECDH) | At enrolment, by the agent | Agent RAM | The public half is registered with the control plane (`enclaves.encryption_pubkey`) and committed in every attestation quote. Released secrets and shares are encrypted **to it** (`secret_wrap` v1, ECIES) when the agent registered no X-Wing key, so the plaintext never exists in the control plane |
| **Enclave MLKEM1024-P384 keypair** | MLKEM1024-P384: ML-KEM-1024 + P-384, hybrid post-quantum; its private half a 32-byte seed | At enrolment, by the agent, beside the other two | Agent RAM | Its public half (1665 bytes) is registered beside them, every key bound by the enrolment binding v4, and named in the result as `enclave_encryption_key_mlkem1024p384`. Released secrets and shares are then encrypted to it with `secret_wrap` v3 (HPKE MLKEM1024-P384, HKDF-SHA384, AES-256-GCM), never v2 or v1 |
| **Enclave X-Wing keypair** | X-Wing: ML-KEM-768 + X25519, hybrid post-quantum; its private half a 32-byte seed | At enrolment, by the agent, beside the P-256 keypair | Agent RAM | Its public half (1216 bytes) is registered beside the P-256 key, both bound by the enrolment binding v3, and named in the result as `enclave_encryption_key_xwing`. Released secrets and shares are then encrypted to it with `secret_wrap` v2 (HPKE X-Wing, HKDF-SHA256, AES-256-GCM), never v1: a release recorded today stays unreadable to a future quantum computer while ML-KEM-768 or X25519 holds |
| **TEE attestation key** | AMD VCEK (ECDSA P-384) | In silicon, by the manufacturer | The CPU's Secure Processor | Signs the attestation report. Neither the node nor oCCAM can extract it |
| **Disk key** (disk-bound node only) | 32 random bytes, a LUKS2 key file | By `provision-disk-bound-node.py`, then split 2-of-2 | Whole only inside the guest, under `/run/occam/secrets/disk-data` until `/data` is opened, then shredded | Unlocks the node's LUKS2 `/data`. See [Bind a node's disk](../how-to/bind-a-node-disk.md) |
| **Image keys `K_root` and `K_data`** (cVMs - Confidential VMs - built by `occam-image`) | 64 random bytes each, LUKS2 key files | In the builder container, by `occam-image build`; `--key-mode whole` writes `out/keys/root.key` and `data.key`, `--key-mode split` writes `*.held` (uploaded) and `*.kept` (yours), `--key-mode customer` (verified on hardware) writes `*.kept` only, each the whole key, and nothing is uploaded; `--key-mode okms` (built and tested against a test double of OKMS only, not yet observed) writes each key only as `*.okms`, a blob your own OKMS key encrypted at build, and no key in the clear | Whole and split mode: stored as the secrets `<image id>-root` and `<image id>-data` under the image's policy `image-<id>`; `occam-image register` uploads them and shreds the uploaded files. Customer mode: never stored by oCCAM, the whole keys stay in your `out/keys/*.kept`, beside your releaser. `okms` mode: never stored by oCCAM, the blobs travel in the measured image. Whole only inside the VM, at boot | `K_root` opens the LUKS2 container holding the dm-verity-checked root; `K_data` opens the LUKS2 `--integrity hmac-sha256` `/data`, formatted in the VM. In whole mode oCCAM releases each key whole (the operator can read it through OKMS); in split mode the customer's releaser holds the other share; in customer mode the customer's releaser (`occam-image releaser`, which passes `--customer-keys`, `--tenant`, `--measurement` and `--policy-signer`) holds each key whole and serves it only on a result it verified itself under a decision-plane measurement you pinned, so the operator reads neither; in `okms` mode your own OKMS decrypts each blob only for an attested cVM, answering in HPKE X-Wing to the key the signed result names, and the agent holds each value to its measured commitment, so neither oCCAM nor the operator sees a key and you run no releaser. That mode needs an attested release from OKMS that does not exist yet. See [Build a cVM image](../how-to/build-a-confidential-vm-image.md) |
| **Enrolment credential** | ECDSA P-256, carried in one string `occam-ec1.<id>.<private scalar>` | By the tenant, on its own machine (`occam-credential issue`, `occam.enrolment_credential`, the Terraform provider's `occam_enrolment_credential`); oCCAM stores only the public key - for a tenant that signs, with the tenant's signature over it (section 2bis) | On the node, outside its measurement: `/etc/occam/enrolment.credential` (`root:occamgrp`, `0640`), or a drive beside a disk-bound node or a cVM | Admits an enrolment into the tenant: the agent signs the credential id and the enrolment binding v2 with it (`occam_shared::enrolment_credential`), within the measurements, the number of nodes and the expiry (365 days at most) the tenant set. A tenant that requires one refuses an enrolment without a valid one, `403 OCCAM_ERR_018` |

Beside these, the processor holds keys of its own that encrypt the node's
memory: on AMD SEV-SNP the VM encryption key (VEK) the AMD Secure Processor
generates for the guest and installs in the memory controller's key slot of
its ASID, on Intel TDX the key the TDX module has the CPU program into TME-MK
for the TD's private KeyID (HKID). They are the vendors', never readable by
software, and listed here for completeness, with the VCEK above and Intel's
PCK and quoting enclave key: see
[Architecture, section 2.3](architecture.md#23-what-the-processor-encrypts-and-with-which-key)
and the README's figure.

The confidential inference gateway (`occam-ci-gateway`, in the inference
cVM or TD) holds one more key born in TEE memory: its **HPKE key**,
MLKEM1024-P384 (ML-KEM-1024 + P-384, KEM `0x0051`; X-Wing, ML-KEM-768 +
X25519, before), current for 24 hours by default, then
accepted 10 minutes more and erased, never written to disk. It is published
as an OHTTP key configuration at `GET /ci/v1/keys`, each configuration bound
to an Attestation Result by `occam_shared::inference_binding`, so a client
encrypts its prompt only to a key the verdict vouches for, and the answer
comes back under the same HPKE context (HKDF-SHA384, AES-256-GCM). One
suite: a gateway or a client still on X-Wing is refused, so the gateway and
the SDK move together. Deployed in the SDK, the gateway in no image yet (the inference images to be rebuilt); X-Wing run once in a
TD with eight NVIDIA B300 GPUs, in no measured image yet ([Confidential inference proxy](../../sdk-python/12-confidential-inference-proxy.md)).

Losing the first four is not a recovery problem: the agent restarts,
generates fresh keys and enrols again, which is the point of their being
ephemeral. Losing both shares of the disk key loses `/data`; losing a split
image's `*.kept` file means rebuilding the image. A lost enrolment
credential is replaced by issuing another; a stolen one admits, within its
scope, only a node that also produces a genuine quote of a measurement it
admits - revoke it (`occam-credential revoke`).

### How the agent's keys are bound to the hardware

Generating a keypair proves nothing. What makes it an *enclave's* key is that
the TEE report commits to it. Each binding is computed by **one function
that both ends use**:

```text
enrolment    ud = SHA256("occam/enrolment/v2\0" ‖ enrolment_nonce
                         ‖ u32_be(len csr) ‖ csr ‖ encryption_pubkey) ‖ 0^32
                                                                 occam_shared::enrolment_binding (v2)
             v3, with an X-Wing key: "occam/enrolment/v3\0" ‖ nonce
                         ‖ lp(csr) ‖ lp(p256) ‖ lp(xwing)
             v4, with an MLKEM1024-P384 key: "occam/enrolment/v4\0"
                         ‖ nonce ‖ lp(csr) ‖ lp(p256) ‖ lp(xwing, empty when absent)
                         ‖ lp(mlkem1024p384)             lp(x) = u32_be(len x) ‖ x
attestation  ud = SHA256(server_nonce ‖ enclave_id) ‖ SHA256(encryption_pubkey)
                                   (‖ 0^32 when no key is sent)  occam_shared::attest_binding
             with a post-quantum key, the second half commits to every key:
             SHA256("occam/attest-keys/v1\0" ‖ lp(p256) ‖ lp(xwing)), or
             SHA256("occam/attest-keys/v2\0" ‖ lp(p256) ‖ lp(xwing, empty when absent)
                    ‖ lp(mlkem1024p384))
report_data = SHA256(ud) ‖ 0^32                                 written into the report
                                                                 occam_shared::quote_report_data
```

When the agent sends its encryption key with an attestation, the quote
commits to that key, and the result names it in `enclave_encryption_key`.
A key that is not a P-256 point is refused with a 400, and so is a key other
than the one the enclave registered at enrolment. It never falls back to the
zero tail.

The enrolment line is binding **v2** for an agent with a P-256 key alone,
**v3** when it also registers an X-Wing key, and **v4** when it also registers an MLKEM1024-P384 key: one function
chooses, on both ends, from the keys sent, so an older agent keeps its
binding byte for byte. The
older v1 binding, which bound nothing the service chose, is refused. The `enrolment_nonce` comes from
`POST /v1/enroll/nonce` and is issued and checked by enrollment-svc alone
(`occam_shared::enrolment_nonce`); the agent only carries it. It is not a key
the agent holds, and it is tagged under a key that is not in OKMS either:
enrollment-svc derives it in memory as
`SHA256("occam/enrolment-nonce-key/v1\0" ‖ OCCAM_ENROLMENT_NONCE_SECRET)` (its own
secret) and computes
`HMAC-SHA256(key, "occam/enrolment-nonce/v1\0" ‖ issued_at ‖ random)[..16]`
as the nonce's last 16 bytes. Nothing is stored at issuance; a nonce is
written to `enrolment_nonces_spent` when a verified quote spends it. Whoever
holds that secret - the operator - can mint nonces, and gains
nothing by it: a nonce enrols nothing without a genuine quote over it, and the
operator already runs the tenant CAs.

One consequence is worth stating plainly: the secret-wrapping key is
trustworthy *because of this binding*, not because of the wrapping scheme.
ECIES to a key that nobody vouched for proves only that the secret reached
whoever registered that key.

---

## 2. Keys in OKMS

Every key in this section is an OVHcloud KMS key in the regional OKMS
(`https://<region>.okms.ovh.net`, derived from `--region` unless
`--okms-endpoint` is given). The control plane holds only the **name**. OKMS
holds the material and performs the operation. Names are built in exactly one
place, `occam_shared::types::KeyRef`, so two services cannot disagree about
which key a thing is under. The one exception is `AGENT_SIGN`, whose name the
deploy script builds.

### Regional keys: one set per region, shared by every tenant

| Name | Algorithm | Created by | Used by | For |
|---|---|---|---|---|
| `REGION_<region>_ROOT_PKI` | ECDSA P-256 | api-gw at start-up, or enrollment-svc at first issuance (idempotent), both through `resolve_pki_root` | `enrollment-svc/pki.rs` | The regional PKI root, a self-signed certificate valid 3650 days; from the second rotation's epoch on, `REGION_<region>_E<n>_ROOT_PKI` ([5bis](#5bis-rotating-the-regional-root)). **This is the anchor a Relying Party pins** (during a rotation's overlap, every root `GET /api/v1/pki/root` lists), and the ingress (Traefik) verifies agent certificates against it. Tenant CAs are intermediates signed by it, so adding a tenant adds no anchor |
| `REGION_<region>_JWT_SIGN` | ECDSA P-256 (ES256) | api-gw at start-up | `api-gw/src/result_signer.rs`, `middleware/auth.rs` | In `okms` mode it signs every Attestation Result (its name is the token's `kid`). It is never accepted as a machine credential, so a result is never an API credential |
| `REGION_<region>_AGENT_SIGN` | ECDSA P-256 | `06-deploy.sh`, if absent | the deploy script | Signs the agent package's `CHECKSUMS.txt`. The SHA-256 of its public half is what `install.sh --signing-key-sha256` pins. No service creates or uses it |
| `REGION_<region>_PCK_ENC` | AES-256 | api-gw at start-up | `verifier-svc/pck_cache.rs` | **Wraps the data key** that protects each cached VCEK entry. See the envelope note below |
| `REGION_<region>_RIM_ENC` | AES-256 | api-gw at start-up | nothing | Reserved for a RIM cache in the database, planned; still created |

With `--region eu-west-gra`, the five regional names are
`REGION_eu-west-gra_ROOT_PKI`, `…_JWT_SIGN`, `…_AGENT_SIGN`, `…_PCK_ENC`
and `…_RIM_ENC`. `KeyRef` lower-cases the region, so a tenant whose
`home_region` was typed `EU-WEST-GRA` gets the same names.
`occam_shared::region::validate` refuses a region such as `GRA`.

**The legacy root name.** An install that predates the current naming still
holds its root as `R_<region>_ROOT_PKI`. `occam_shared::kms_client::resolve_pki_root`
decides once, at start-up: the canonical name, or the old one where only the
old one exists. The reason is that `PkiManager` recomputes the root's name
on every tenant-CA signature. A bare rename on a live install would create a
second root, and every tenant CA it then signed would carry a key the stored
root certificate does not. Such an install keeps `R_…` until the move of
[section 5bis](#5bis-rotating-the-regional-root).

**The Terraform module.** `okms` builds
`REGION_${lower(var.region)}_{JWT_SIGN,PCK_ENC,RIM_ENC}`, which is `KeyRef`'s
form. It has no default region and refuses through a variable validation
what `occam_shared::region::validate` refuses. It creates neither
`_ROOT_PKI` nor `_AGENT_SIGN`. Two Go tests in the Terraform provider hold
the module to `types.rs` and `region.rs`. The module passes `terraform
validate`; it has never been planned or applied, and the
scripted deployment does not use it.

#### Why the cache keys wrap rather than encrypt

OKMS caps an `encrypt` plaintext at **4098 bytes** (on the base64 form it
answers `maximum string length is 5464`). A VCEK certificate chain is larger
than that, so encrypting one directly does not just run slowly: it fails.

`occam_shared::kms_envelope` is the standard answer:

```text
DEK        <- 32 random bytes, generated locally
ciphertext <- AES-256-GCM(DEK, nonce, plaintext)        any size
wrapped    <- OKMS.encrypt(REGION_<region>_PCK_ENC, DEK)  always 32 bytes
stored     <- MAGIC ‖ u32(len) ‖ wrapped ‖ nonce ‖ ciphertext
```

OKMS therefore only ever sees 32 bytes, whatever the size of the payload. A
test double asserts exactly that and refuses anything over the limit, so the
constraint cannot come back unnoticed.

### Tenant keys: one set per tenant

All four are created **at tenant creation**, by `POST /api/v1/tenants`
(`api-gw/rest/tenants.rs`) and by opt-in auto-provisioning
(`enrollment-svc/enrollment.rs`). A key that fails to create does not fail
the request, and `POST /api/v1/tenants/{id}/provision-keys` retries it. At
every start, api-gw also creates any tenant's `_ENC` key that is missing.
`06-deploy.sh --tenant <NAME>` creates the first tenant through that
same API.

| Name | OKMS type | Used by | For |
|---|---|---|---|
| `T_<region>_<tid8>_PKI` | EC P-256 | `enrollment-svc/pki.rs` | The tenant's CA, valid 1825 days, created lazily at the first agent certificate and signed by the regional root. It signs the mTLS certificate each agent receives. After a rotation ([5ter](#5ter-rotating-a-tenant-ca)) the CA of epoch n ≥ 2 has its own key, `T_<region>_<tid8>_E<n>_PKI` |
| `T_<region>_<tid8>_ENC` | AES-256 | api-gw, policy-engine, audit-svc, enrollment-svc | Encrypts policy whitelists, stored secrets and shares (the `occam-image` keys included), and `enclaves.mrenclave_enc`/`mrsigner_enc` before they reach the database. It **wraps** the tenant's audit data key (below); audit entries written before that key existed (`details_format = 1`) are sealed directly under it, one OKMS call per entry |
| `T_<region>_<tid8>_HMAC` | `oct` 256 (`HmacSha256`), encrypt/decrypt only | `audit-svc/pg_engine.rs` | **Wraps** the audit chain key. It does not compute the MAC: OKMS has no MAC operation, so audit-svc computes `HMAC-SHA256(k, "occam/audit-chain/hmac-sha256/v2\0" ‖ entry)` itself, under a 32-byte key `k` that this key wraps into `audit_chain_keys.wrapped_key`. A copy of the database is therefore not enough to forge a chain |
| `T_<region>_00000000_ENC`, `T_<region>_00000000_HMAC` | AES-256; `oct` 256 | api-gw at start-up (`provision_system_tenant`) | The **system tenant** of the region (`00000000-…-0001`, `__system__`): its audit entries - an administrator's session, the air-gap switch, a regional key deleted - sealed and chained like any tenant's. Two keys, not four: nothing enrols under it, so it has no CA and no whitelist key. Its `_ENC` key also wraps a purged tenant's archived audit keys (`audit_key_archive`), so that the purged tenant's history stays readable to an administrator after its own keys are destroyed |
| `T_<region>_<tid8>_WLMAC` | `oct` 256 (`HmacSha256`), encrypt/decrypt only | `occam_shared::whitelist_integrity` (api-gw writes, enrollment-svc verifies) | **Wraps** the whitelist MAC key, on the same pattern. Every new `mrenclave_whitelist` row is authenticated under **scheme 3**: `HMAC-SHA256(k, "occam/whitelist-row/hmac-sha256/v3\0" ‖ tenant ‖ len ‖ mrenclave ‖ opt source ‖ opt source_ref ‖ opt root_hash)`, the measurement at its whole 32 or 48 bytes, the dm-verity `root_hash` present when `POST /enclaves/mrenclaves/compute?root_hash=` recorded one - so a root hash written into the table by hand verifies under nothing. Older rows under schemes 1 and 2 verify only a 32-byte value. This is gate 1: a measurement inserted directly into PostgreSQL does not enrol. The wrapped key and its `whitelist_mac_keys` row are created on first use by `load_or_create_key`, which also calls the idempotent `create_key` |

`<region>` is the **tenant's** region (`tenants.home_region`), never the
calling service's, so every service computes the same name for the same
tenant, and a cross-region read works. `occam_shared::tenant_region::lookup`
is the only code that reads that column, and `occam_shared::tenant_crypto`
the only code that seals and opens under `_ENC`.

**Historical names.** `KeyRef` still builds the region-free names
`T_<tid8>_ENC`, `T_<tid8>_HMAC` and `T_<tid8>_WLMAC`, for reading only.
`tenant_crypto::open` tries the regional `_ENC` name and falls back to
`T_<tid8>_ENC`, and audit-svc falls back to `T_<tid8>_HMAC`, so a row sealed
before the regional names still decrypts. While such a row exists, that key
must stay in OKMS. `finish-key-migration.sh` names these keys instead
of counting them right or wrong. A clean install has none:
`finish-key-migration.sh --fresh`, which `06-deploy.sh` runs at the end
of a fresh install (with `--no-agent`), demands the conventional names with
no exception.

**The audit data key - not in OKMS.** One per tenant and key epoch: 32 random bytes, AES-256-GCM, created
by audit-svc on the tenant's first audit entry, sealed by
`tenant_crypto::seal` under `T_<region>_<tid8>_ENC` - one OKMS `encrypt` - and
stored only wrapped, in `audit_data_keys` (`occam` holds `SELECT, INSERT`).
audit-svc seals each new entry's details with it locally (`details_format =
2`), the AAD binding the blob to its tenant, its key epoch and its `seq`
(`audit-svc/src/details_envelope.rs`), and unwraps it once - one OKMS
`decrypt` - for any number of reads, where one OKMS call per entry was
refused by OKMS's rate limit on a large export. The accepted cost: an
unwrapped key stays in audit-svc's memory for at most 15 minutes (at most
1,024 held, zeroised on drop), and whoever can read that memory reads the
tenant's audit details in that window without OKMS. Entries written before
the key existed are not re-sealed - the chain MAC covers their stored
ciphertext - and each still costs one OKMS `decrypt` to read. A full CSV
export lists them without their
details, counted in `X-Occam-Export-Details-Withheld`. A fresh install has
none. No rotation exists; every entry is written under epoch 1.

**Per-row rule.** Anything belonging to a tenant is encrypted under *that
tenant's* key, never the caller's. An administrator storing a secret for
tenant A encrypts it under A's key. A secret encrypted under the system
tenant's key could never be released to any enclave.

---

## 2bis. The key the tenant holds

| Key | Algorithm | Created | Lives | Purpose |
|---|---|---|---|---|
| **Tenant signing key** | ECDSA P-256 | By the tenant, with `sign-whitelist.py genkey` or the Python SDK (`occam.tenant_signing`) | **The tenant's machine**, as a PEM file, which may be encrypted. oCCAM stores only the public half, as the last link of `whitelist_keys`, a chain the application may only INSERT into: the first link is the tenant's first registration, every later one signed by the key before it at a greater epoch. Every reader verifies the chain (`occam_shared::whitelist_key_chain`), and `tenants.whitelist_pubkey` is a cache that must equal its end - another key there, or NULL under a registered chain, is a refusal | Signs the tenant's MRENCLAVE whitelist set (**gate 2**), its **policy set** and its **enrolment credentials**. The same key does all three, and the domain tag in each signed message keeps them apart |

It is the one key in the system that the operator must **not** be able to
use, and everything it protects depends on that:

- **Gate 2.** With `require_signed_whitelist` on, an enrolment is admitted
  only if the tenant's signature covers the current whitelist. A measurement
  that oCCAM adds through its own admin API is refused. Withdrawing a
  measurement also breaks the match (`signature_matches_current_set`
  becomes false), and every enrolment of the tenant is refused with
  `OCCAM_ERR_007` until the tenant signs the new set.
- **The policy set.** Once `PUT /api/v1/whitelist/key` stores the key, only
  a policy from the set the tenant signed decides that tenant's
  attestations. The quote's measurement selects which policy, and the result
  names it in the `policy` claim, whose `signer` is this key's RFC 7638
  thumbprint. See [Sign your policies](../how-to/sign-your-policies.md).
- **Enrolment credentials.** For a tenant that signs, a credential is
  accepted only with this key's signature over it, checked at registration
  and at every enrolment (`occam_shared::enrolment_credential`), so a
  credential the operator registered in the tenant's name admits nothing.
- **Rotation.** A new key is accepted only with a signature by the
  **outgoing** key over
  `"occam/whitelist-keyrot/ecdsa-p256/v1\0" ‖ tenant ‖ key_epoch ‖ len ‖ old ‖ len ‖ new`
  (`key_rotation_signing_input`), so oCCAM cannot replace it with a key of
  its own through the API. The first registration signs nothing: its trust
  is the authenticated admin channel. **The rule holds in the database
  too**: each registration is a link of `whitelist_keys`, which the
  application may only INSERT into, and every reader re-verifies the chain
  from the first link, so a key written into `tenants.whitelist_pubkey` by
  hand signs nothing that is accepted.

What it does not protect against, stated because both gaps are real: the
public key and the epoch are stored in PostgreSQL. So the operator can
register a key **for a tenant that has none** - a chain's first link is
unsigned by construction, and the chain cannot tell it from the tenant's.
The application role does not own the database's `public` schema: it
belongs to the database superuser, so the role cannot drop a table there
whatever the grants. It still owns the database itself, though, and may
create a schema of its own, where a table of the same name would hide the
real one from a session that searched it: PostgreSQL's default search path,
`"$user", public`, puts a schema named after the role first. Every service
therefore pins its sessions' search path to `public` when it connects
(`occam_shared::db_session`) - a client setting, which the role's own
`ALTER ROLE` and `ALTER DATABASE` defaults rank below - so no table of such
a schema is read. The ownership itself stays: the role can still drop the
database or change another database-wide setting (a deploy written,
tested against a throwaway PostgreSQL and not deployed, retires
that role and gives the database to the database superuser). The highest policy-set
epoch put in force is recorded in `policy_set_epoch_floor`, which the
application's database role can only append to by its grants, and every
load refuses an epoch below it, so the application role cannot roll a
tenant back to an older signed set, even after `policy-engine` restarts; the
database superuser can still lower it. A Relying Party that pins `signer`
and a minimum `set_epoch` sees both, which is why both are in the result.

The signed **whitelist** is held the same way. `tenants.whitelist_epoch` is
the application's to write, so without a floor a writer of the database
could put an older epoch back with the rows its signature covers - a
measurement since withdrawn among them - and the older signature would
verify again. The highest whitelist epoch put in force is therefore recorded
in `whitelist_epoch_floor` (`SELECT, INSERT` only for the application's
role), by `POST /whitelist/signature` in the transaction that puts the epoch
in force, which moves it only forward, and by a verification that found a
newer epoch holding; gate 2 reads it with the epoch in force and refuses an
epoch below it as a rollback before any row is read, and
`signature_matches_current_set` reads `false` meanwhile (a rollback refused
has been observed). The database superuser and a backup restored from
before the newer epoch are beyond it, as for the policy set; `set_epoch` in
`GET /whitelist/signature` is what a tenant compares with the epoch it last
signed.

**Where it must not live.** A key held in the operator's OKMS would let the
operator sign in the tenant's place, and signed policies would then assert
nothing. A tenant key kept on a machine oCCAM also runs on is the opposite
of what the key is for. Keeping it in the tenant's **own** KMS account,
under its own credentials, is a recorded improvement, not scheduled.

Losing it cannot be recovered. A rotation needs the outgoing key, and
nothing resets the key: no route does, and the operator has no tool to.
The only recovery today is a new tenant: the operator purges the old one
(its enclaves, credentials and secrets revoked or deleted, its audit trail
kept) and onboards the customer again, which then registers a new key,
enrols its nodes again, stores its secrets and shares again and gives its
Relying Parties the new tenant. Keep a copy of the key and of its password
with the rest of your recovery material.

**The operator may narrow what this key signed, never widen it.** An
administrator can remove a measurement no enclave uses from a signing
tenant's whitelist, and retire a policy nothing uses, from the dashboard or
with the operator's cleanup tool. The
stored sets then no longer match the tenant's signature, so the tenant is
refused - every enrolment after a removal, every attestation after a
retirement - until its owner signs again with this key, which the operator
never holds. Each entry says `forced_by_operator:true`. Nothing lets the
operator add a value or change a policy under this key: that is still
refused at enrolment and at evaluation.

---

## 2ter. The result keys born in the guests

With `OCCAM_RESULT_SIGNER=tee`, each decision-plane guest's `api-gw`
generates a P-256 key at start-up, from randomness inside the SEV-SNP guest.
It then obtains a report from the Secure Processor, over configfs-tsm, whose
`REPORT_DATA` commits to that key:

```text
REPORT_DATA = SHA-512("occam/result-signer/v1\0" ‖ 0x04 ‖ X ‖ Y)      occam_shared::result_signer_binding
kid         = RFC 7638 thumbprint of the public JWK
```

`GET /.well-known/signer-evidence` publishes the report, the JWK, the VCEK
and the ASK/ARK chain. It answers **404** in `okms` mode. A Relying Party
does six things:

1. verifies the report to AMD's root;
2. refuses DEBUG and MIGRATE_MA;
3. compares the measurement with **its own** list of trusted builds;
4. recomputes the binding;
5. recomputes the `kid`;
6. accepts results under that key only.

`occam.signer_evidence.verify_signer_evidence` does all six. See
[Verify the decision plane](../how-to/verify-the-decision-plane.md).

| | |
|---|---|
| Observed | A result signed in a guest verified end to end against that guest's key alone, and a pod-signed result refused by the same check. With two guests, both keys are in the JWKS and `?kid=` answers for each; every guest runs one measurement |
| Changes | At **every boot**. The key is never written anywhere, so a Relying Party fetches the evidence again after a restart; it pins the measurement, not the key |
| Several guests | Each guest keeps its own key and records its evidence in `decision_plane_signers` at start-up and every 60 s. The JWKS lists the answering guest's key first, then every guest seen in the last 600 s. `GET /.well-known/signer-evidence?kid=<kid>` serves that guest's evidence, and 404 for a kid no live guest recorded. A secret release verifies a result under the key its `kid` names, and a guest admits another guest's listed key only on that guest's report verified to the AMD root, of its own measurement, bound to the key. Being listed is not an endorsement: verify each key you accept against its own evidence |
| Lost | Nothing to recover: reboot, new key, new evidence. Unexpired results signed by the old key stop verifying once it leaves the JWKS, ten minutes after the guest falls silent |

**A second use: release receipts.** The same key signs, at every secret release,
a receipt (`occam_shared::release_receipt`): the enclave, the `jti` of the
result the secret was released on, that result's TEE type and measurement,
a SHA-256 commitment to the secret's name, `whole` or `share`. Under its own
header `typ`, `occam-release-receipt+jwt`, and with claims disjoint from a
result's (no `aud`, no `exp`), so that neither is taken for the other: the
release path refuses a receipt's `typ` where a result is presented. A
receipt outlives its guest: a feed that lists receipts serves the evidence of every key
that signed one, whatever the guest's age, so that the
receipt still verifies to AMD's root after a restart. See
[Release a secret, the release receipt](../how-to/release-a-secret.md#the-release-receipt).

---

## 2quater. The service-to-service credentials

These never leave the operator's infrastructure, and none of them can pass
an attestation. They decide who may talk to whom inside the control plane.

| Credential | Where it lives | Purpose | Created / rotated |
|---|---|---|---|
| Internal CA and one leaf per service (Secret `occam-internal-tls`) | Kubernetes Secret; copies on each decision-plane guest's credentials disk | Server certificates for service-to-service TLS (not client authentication) | Minted by Helm (`genCA`) at the first install and reused; rotated only by deleting the Secret |
| The ingress's client certificate, CN `occam-ingress-proxy` (Secret `occam-ingress-proxy-tls`) | Kubernetes Secret, read by the ingress (Traefik, through the `proxy-ssl-secret` annotation) | the ingress presents it on every upstream connection; api-gw believes the agent identity headers only from a peer presenting it (`OCCAM_TRUSTED_PROXY_CN`, measured into the decision-plane guests). Forged agent headers sent from the host to the guests are refused `503` | Signed by the internal CA in the same render; `06-deploy.sh` re-issues the internal Secret once on a cluster where it predates this certificate |
| `OCCAM_INTERNAL_TOKEN` (Secret `occam-internal-auth-<service>`, one per service) | Kubernetes Secret; the guests' credentials disks | Each service's bearer to its callees, which hold its SHA-256 only | Created once by the deploy script |
| `OCCAM_ENROLMENT_NONCE_SECRET` (Secret `occam-enrolment-nonce`) | Kubernetes Secret | enrollment-svc's enrolment-nonce key | Created once by the deploy script |
| The OKMS client certificate (Secret `occam-okms-mtls`) | Kubernetes Secret; `*.pem` on the server; the guests' credentials disks | Authenticates to OKMS: whoever holds it can **use every OKMS key** of section 2 | Provisioned outside this repository |

Root on the host reads every one of these Secrets. That is why none of them
is what a Relying Party trusts: the result key born in the guest, the
tenant's signature and the AMD report are.

---

## 3. Keys compiled into the binary

| What | Where | Why it is not configurable |
|---|---|---|
| AMD ARK, Milan / Genoa / Turin | `verifier-svc/anchors/amd-*-chain.pem`; SPKI hashes also in the Python SDK | A trust anchor fetched at runtime is not an anchor. Only the self-signed ARK is pinned. The ASK comes from the KDS chain and is validated against the ARK |
| Intel SGX Root CA | `verifier-svc/anchors/intel-sgx-root-ca.pem` | The same reason. It roots every PCK chain, TDX's included - the name is Intel's, and it stays though SGX is not supported |
| NVIDIA Device Identity CA | `occam-nvidia-evidence`, by the SHA-256 of its whole DER, which verifier-svc's `anchors` reads through that crate | The same reason. It roots the GPU device chains of route B (the service's own GPU verification); a re-issued NVIDIA root needs a release |

There are three AMD roots, not four: Bergamo and Siena VCEKs are issued
under the Genoa ARK, so `amd_product_name` maps them to Genoa (KDS answers
404 for a `Bergamo` endpoint). A generation with no pinned root fails
closed, because no path can end at an anchor. A test holds the resolvable
set against the pinned set so that neither can change alone.

---

## 4. The workflow, key by key

### Enrolment

```text
agent                                control plane                OKMS
  │ generate identity + encryption keypairs (RAM)
  │ csr, encryption_pubkey
  ├──── POST /v1/enroll/nonce ─────────►  issue: time ‖ random ‖ HMAC tag
  │◄─── nonce (300 s) ──────────────────   (key from the nonce secret)
  │ report over SHA256(enrolment_user_data_v2(nonce, csr, encryption_pubkey))
  ├──── POST /v1/enroll ───────────────►
  │                          nonce: our tag, not expired
  │                          verify the report: VCEK → ASK → pinned ARK
  │                          spend the nonce (enrolment_nonces_spent)
  │                          enrolment credential: the agent's proof, its scope
  │                          gate 1: row MAC under the key _WLMAC wraps
  │                          gate 2: tenant signature over the set
  │                          recompute the binding, compare
  │                                          ├─ sign TBS ─────────► T_<region>_<tid8>_PKI
  │◄─── leaf + CA chain + cert_ttl ───────────┤
  │ hold in RAM, ZeroizeOnDrop
```

The measurement check uses the MRENCLAVE whitelist
(`GET`/`POST /api/v1/enclaves/mrenclaves`, or `…/compute`, which computes the
digest from the image artefacts and records it with `source = build`). An
empty whitelist refuses every enrolment, which is the state every fresh
install starts in.

### Attestation

```text
  ├──── POST /v1/nonce (mTLS) ───────────────► 32 B, 300 s, bound to the enclave
  ├──── POST /v1/attest {quote, server_nonce, encryption_pubkey} ─►
  │                          verify the report signature with the VCEK
  │                          VCEK from AMD KDS, cached under
  │                                          REGION_<region>_PCK_ENC
  │                          check the CRL, the TCB floor, the binding
  │                          tenant has a signing key?
  │                            yes: verify the policy set against the
  │                                 tenant's PUBLIC key, select the policy
  │                                 by the quote's measurement
  │                            no:  the enclave's attached policy; none -> refused
  │                                          ├─ sign EAT ─────────► okms: REGION_<region>_JWT_SIGN
  │                                          │                      tee:  the guest's own key
  │◄─── Attestation Result (ES256 JWT, enclave_encryption_key) ─┤
```

The nonce is the server's (`occam_shared::attest_binding`), so a report
cannot be replayed. The token's `kid` is the OKMS key name in `okms` mode
and the key's thumbprint in `tee` mode. That is how a Relying Party finds
the public half, and with several guests it is also the `?kid=` parameter
that fetches the evidence for that key.

### Secret release

```text
  ├──── POST /v1/secrets/{name}/release { attestation_jwt } (mTLS) ─►
  │                          verify under the key the result's kid names
  │                            (own key, or a live guest's in tee mode)
  │                          exp, aud, calling enclave == result's enclave
  │                          jti not in revocation_list  ← fail-closed
  │                          secret's policy == result's, result passed
  │                          result's enclave_encryption_key, if any,
  │                            == enclaves.encryption_pubkey, else 403
  │                          signing tenant? the `policy` claim names it
  │                                          ├─ decrypt ──────────► T_<region>_<tid8>_ENC
  │                          ECIES-P256 / HKDF-SHA256 / AES-256-GCM
  │                            to enclaves.encryption_pubkey
  │◄─── {wrapped, is_share} ─────────────────┤
  │ unwrap with the encryption private key (RAM only)
  │ is_share? ── POST <releaser>/share ──► customer releaser (--signer-evidence)
  │                                        wraps `kept` to enclave_encryption_key
  │                                        (a share in the clear is refused)
  │ secret = held XOR kept
```

The control plane decrypts the secret and immediately re-encrypts it to the
enclave. The plaintext exists only in that request's memory: never in a
response body, never in a log. Both public keys are bound into the HKDF
`info` (`"occam/secret-wrap/v1" ‖ recipient ‖ ephemeral`) and into the
AEAD's additional data, so a recipient that derives a different context gets
an AEAD failure, not plaintext.

**v2, hybrid post-quantum**:
an enclave whose agent registered an X-Wing key (ML-KEM-768 + X25519, 1216
bytes; its private half a 32-byte seed in RAM only) beside its P-256 key, the
two bound by the enrolment binding v3 and named in the result as
`enclave_encryption_key` and `enclave_encryption_key_xwing`, receives HPKE
(RFC 9180) base mode, single-shot, KEM 0x647a, HKDF-SHA256, AES-256-GCM, with
`info` = `"occam/secret-wrap/v2" ‖ recipient key` and an empty AAD, never the
ECIES form then. A tenant may require v2; from 2027-01-01 every tenant does.

**v3, ML-KEM-1024** (deployed; no v3 release observed yet): an enclave whose
agent also registered an MLKEM1024-P384 key (ML-KEM-1024, the parameter set
CNSA 2.0 approves, with P-384; 1665 bytes; its private half a 32-byte seed
in RAM only), bound with the others by the enrolment binding v4 and named in
the result as `enclave_encryption_key_mlkem1024p384`, receives HPKE base
mode, single-shot, KEM 0x0051, HKDF-SHA384, AES-256-GCM, with `info` =
`"occam/secret-wrap/v3" ‖ recipient key`, never v2 or v1 then. A tenant may
require v3; no date requires it for every tenant.

`occam-verify` reimplements the unwrapping **independently** in
Rust (v2 with its own HPKE key schedule over RustCrypto's `x-wing`), and
`occam.secret_wrap` in the Python SDK is the customer-side wrapping half (v2
through `cryptography`'s own HPKE); all three are held to
`secret_wrap.json`, anchored on
draft-ietf-hpke-pq-05 Appendix A.5.1. The Rust unwrap opens what the Python half wraps, as measured. A second implementation that agrees is evidence. A shared
helper would only prove that the helper agrees with itself.

The split itself, `occam_shared::secret_split` (2-of-2 XOR), is done on the
customer's side by `split-secret.py` or `occam.secret_split`, on a
machine oCCAM does not run on. `require_split_secret` defaults to `true`
(`occam_shared::default_require_split_secret`), so a policy created without
the field refuses a whole secret.

### How the custody of an enclave's keys is shown

Each enclave of
`GET /api/v1/enclaves` and `GET /api/v1/enclaves/{id}` carries `key_custody`,
and the dashboard shows it in the **Keys** column of the Enclaves table and on
the enclave's page (with the counts and a link to the policy read):

| `mode` | Dashboard | What it means |
|---|---|---|
| `customer` | Customer | The policy is declared in the customer key mode and oCCAM stores nothing under it: your releaser holds every key |
| `split` | 2-of-2 | Only shares are stored: oCCAM holds one share of each 2-of-2 split, nothing it can open alone |
| `whole` | Whole, operator-readable | At least one whole secret is stored under the policy, which the operator can read through OKMS (a mix of whole secrets and shares is `whole`) |
| `none` | None | Nothing is stored under the policy, or no policy is known for the enclave |

The policy read is the one attached to the enclave, else the one that decided
its last attestation (`policy_id`); `whole_secrets`, `share_secrets` and the
policy's `declared_mode` come with it. What is stored comes before what is
declared. It is **derived, not attested**: api-gw reads it, when the listing
is read, from the policy's declared key mode (`GET
/api/v1/policies/{id}/key-mode`, the tenant's tool's declaration) and the
`is_share` column of the secrets stored under it. It is a label for a person
reading the table; no policy, release or verdict reads it, and no signed
result carries it. The way to verify a split or customer mode is your own
releaser's log, not this label. The service does not know the key mode
`okms` yet: an `okms` image stores nothing, so its enclaves read `none`;
the record of its releases is your OKMS's own, not oCCAM's.

---

## 5. What breaks if a key is lost

| Key | Consequence |
|---|---|
| `REGION_<region>_ROOT_PKI` | Every certificate chain in the region stops validating, and Relying Parties have pinned it |
| `REGION_<region>_JWT_SIGN` | In `okms` mode, outstanding Attestation Results stop verifying and new ones cannot be issued |
| `REGION_<region>_AGENT_SIGN` | New agent packages cannot be signed. Installers pinned to the old fingerprint refuse a new key until the pin changes |
| `REGION_<region>_PCK_ENC` / `_RIM_ENC` | Cached collateral is discarded and fetched again. No data is lost |
| `T_<region>_<tid8>_PKI` | That tenant's agents cannot enrol or renew until a rotation gives the tenant a new CA ([5ter](#5ter-rotating-a-tenant-ca)), which needs only the regional root, not the lost key. Certificates already issued keep working until they expire |
| `T_<region>_<tid8>_ENC` (and the historical `T_<tid8>_ENC` while rows sealed under it remain) | **Unrecoverable data loss**: that tenant's policies, stored secrets and shares, and audit details become permanently unreadable - the format-2 ones too, since the audit data key is wrapped under it |
| The audit data key's row (`audit_data_keys`) | Every format-2 audit entry of that tenant and epoch becomes unreadable; its chain still verifies. `occam` cannot delete or update the row |
| `T_<region>_<tid8>_HMAC` | The audit chain key can no longer be unwrapped, so nothing can be MACed or verified. The entries survive, but the proof that they were not edited does not |
| `T_<region>_<tid8>_WLMAC` | Gate 1 stops working: no whitelist row can be verified, so every enrolment is refused instead of being admitted unchecked. It fails closed. The entries survive, and registering each measurement again re-authenticates it |
| The tenant signing key | Not an oCCAM key. The tenant cannot sign a new whitelist or policy set, and cannot rotate, since rotation needs the outgoing key. Enrolments and attestations keep passing on the last signed set until something changes it, but no new enrolment credential can be issued. Nobody can reset or replace it, the operator included: the recovery is a new tenant |
| A `tee` result key | Nothing is lost: it is regenerated at the next boot, with new evidence |
| One share of the disk key | The node's `/data` cannot be opened. With the other share alone, the key cannot be rebuilt |
| A split image's `root.kept` or `data.kept` | No cVM of that image can open its root or its `/data`. Rebuild and register a new image |
| The ingress's client certificate, the internal CA | Agent calls fail until the Secrets are re-issued by a deploy; no data is lost |

This is why the dashboard's KMS Keys page requires the key name to be typed
before a key is destroyed, and why the server refuses to delete a key that a
tenant still references.

---

## 5bis. Rotating the regional root

**It is not a rename.** An OKMS key cannot be extracted, so the old key
cannot be copied under a new name. A new name means a new root.

**The rotation, with an overlap** (one planned rotation observed: epoch 1
to 2, every tenant CA re-issued, the ingress trusting both roots, agents
renewing under the new root; a retirement and a compromise rotation not yet
observed). An administrator calls:

```
POST /api/v1/pki/root/rotate  {"mode": "planned" | "compromise", "from_epoch": <GET /api/v1/pki/root's current.epoch>}
```

It stores its `pki.root_rotation` audit entry first, creates a new key
under the next epoch's name (`REGION_<region>_E<n>_ROOT_PKI`; epoch 1 keeps
`REGION_<region>_ROOT_PKI`) and a new self-signed root, and re-issues every
live tenant CA under it **with its key, epoch and subject unchanged**, so
every certificate already issued still verifies; one transaction, a
repeated request refused `409` naming the epoch in force. `planned` keeps
the old root trusted until the last certificate chaining to it expires, or
until `POST /api/v1/pki/root/retire {"epoch": n}` (audited first, `409`
while an unrevoked, unexpired certificate still chains to it). `compromise`
trusts the old root until now and revokes every agent certificate of the
region. `GET /api/v1/pki/root` publishes every root still trusted, each
with its SHA-256: **a Relying Party that pins the root pins that set**. The
ingress does not learn of a rotation by itself: the operator runs
`./06-deploy.sh --agent-ca` after a rotation and after a
retirement (the answer's `next_step`). The old key stays in OKMS until an
administrator deletes it. SDK: `get_roots`, `rotate_root`, `retire_root`,
in occam-sdk 1.1.0.

**The move from the legacy name** (older installs only).

```
OCCAM_PKI_ROOT_ROTATE=1   on enrollment-svc, then deploy
```

It moves a root still held under
the legacy name `R_<region>_ROOT_PKI` to a new root under the canonical
`REGION_<region>_ROOT_PKI`, once, with no overlap. On an install whose root already has the
canonical name - every fresh install, since `finish-key-migration.sh
--fresh` demands the conventional names - it logs `OCCAM_PKI_ROOT_ROTATE is
set and the root is already canonical; nothing done` and rotates nothing
(`rotate_root_to_canonical`, `enrollment-svc/src/pki.rs`). The rest of this
section describes that move.

The move runs at startup and only there. A rotation invalidates
`PkiManager`'s caches. Behind an admin route, that would need invalidation
across services for something that happens once a decade. At startup the
caches are empty by construction, and the rolling restart is already part of
the deploy.

In order, stopping instead of continuing if any step fails, it:

1. creates `REGION_<region>_ROOT_PKI` in OKMS;
2. re-reads the resolver and **stops** unless the resolver now points at
   that key, because retiring a root without being able to install another
   would leave the region with no anchor;
3. marks the live root and **every tenant CA of the region** `superseded_at`,
   together, because a tenant CA signed by a retired root chains to nothing;
4. clears the in-process cache, so the next use rebuilds both under the new
   key.

`06-deploy.sh` then writes the new root into the agent Ingress's
`auth-tls-secret`.

The old rows stay. A superseded root certificate is the only remaining
answer to "was this old leaf ever legitimate". The partial unique indexes
carry `superseded_at IS NULL`, so keeping it does not break the rule of one
root per region.

**What it breaks, unavoidably.** Every live agent certificate chains to the
old root. Until each agent enrols again, its mTLS is refused, because
the ingress (Traefik) verifies the client chain against the new anchor. Plan the
window. On a single-agent deployment it is one restart.

**It disarms itself.** Its first act is to create the canonical key, so the
next startup resolves to it and does nothing. The flag can be left set
without rotating the root on every boot.

**The old key stays in OKMS**, holding no certificate, and the rotation logs
its name. Delete it deliberately through `DELETE /api/v1/kms/keys/{name}`,
not as a side effect of an operation.

The move has run on hardware: the old root and CA were
retired, the new ones rebuilt, and an agent enrolled again and attested
under them.

## 5ter. Rotating a tenant CA

**Observed**: a `planned` rotation, the agent renewed onto the new CA, then
a `compromise`, the agent told on its revocation stream 9 s after and
enrolled again with its enrolment credential 14 s after, and the same
compromise request sent again refused `409`.

**It is a new key and a new CA, never new material under a name.**
`POST /api/v1/kms/keys/{name}/rotate` keeps answering `409`: the
certificates already issued name the key they were signed with. A rotation
creates the next epoch's key in OKMS - `T_<region>_<tid8>_E<n>_PKI` for
epoch n ≥ 2; epoch 1 keeps `T_<region>_<tid8>_PKI` - and a CA certificate
signed by the regional root, as the first was, whose common name ends with
` E<n>` so that no two CAs of a tenant share a name.

```
POST /api/v1/pki/rotate?tenant_id=<tenant>   {"mode": "planned" | "compromise", "from_epoch": <GET /api/v1/pki/ca's epoch>}
```

| | `planned` | `compromise` |
|---|---|---|
| New key, new CA, every later certificate - renewals included - under it | yes | yes |
| The previous CA | trusted until its last certificate expires (`trusted_until`), published by `GET /api/v1/pki/ca` until then | not trusted from the rotation on |
| The tenant's certificates | valid; each agent moves at its next renewal | **all revoked**, expired ones included; each agent listening to its revocation stream is told within the stream's 10 s poll (observed: told 9 s after the rotation), one that is not is refused; each then enrols again with its enrolment credential |

**The epoch rotated from** (observed: the same compromise request sent again refused `409`, nothing rotated). `from_epoch` is
required: the epoch of the live CA, as `GET /api/v1/pki/ca` names it.
api-gw's relay to enrollment-svc gives up after 30 s, so a `502` can hide a
rotation that committed; without the epoch, the same request sent again
would rotate a second time - after a compromise, revoking the certificates the
agents had just enrolled again for. The plan is held to it before the
audit entry, and the live CA under the lock of the rotation's transaction:
another epoch rotates nothing, `409` naming the epoch in force.

**Who.** An administrator, for the tenant it names; a tenant's own user or
machine client, for its own CA. The tenant already revokes its own enclaves
and certificates, and a compromise of its CA is its incident to answer. A
tenant's own caller is bounded, though: every rotation creates an OKMS key,
the keys of every tenant share the deployment's OKMS, and only an
administrator deletes one - so once two keys earlier rotations retired are
still in OKMS, the tenant's next rotation is refused `409`, naming them,
until an administrator deletes them or rotates the CA itself. An
administrator is never bounded.

**In order**, enrollment-svc, which alone holds the PKI, behind api-gw:

1. reads the tenant's live CA and the next epoch - nothing written, `404`
   when no agent of the tenant has enrolled yet, `409` naming the epoch in
   force when it is not `from_epoch` (no audit entry);
2. stores the `pki.rotation` entry - mode and both keys - and stops there,
   `503 OCCAM_ERR_016`, if audit-svc does not store it;
3. creates the key (idempotent: one a failed attempt created is reused) and
   the new CA certificate;
4. in one transaction: locks the live CA's row and stops, `409`, if it is
   not at `from_epoch` (naming the epoch in force) or another rotation
   retired it first; retires it with its reason and horizon;
   inserts the new CA; points `tenants.pki_ca_key_ref` and the key inventory
   at the new key; for a compromise, revokes the certificates.

**What keeps the two CAs apart.** The ingress verifies an agent's chain to
the regional root, and both CAs are signed by it: a leaf of the retired CA
verifies there as well as a live one. So each certificate is recorded with
the CA row that signed it (`agent_certificates.issuer_ca_id`), api-gw admits
a certificate only when the issuer it names is that CA, and enrollment-svc
records a certificate only while its CA is still live. A key a compromise
retired can sign a copy of a live certificate, its serial and subject; that
copy names the retired CA and is refused. What the check does not cover is a
compromise of the live CA's key before it is rotated: admission matches the
serial and the issuer, not the certificate's bytes.

**A party that verifies agent certificates itself** - terminating an agent's
mTLS against the regional root - has the ingress's blind spot without
api-gw's record: a leaf of the CA a compromise retired chains to that root
too, and the public lookup `/.well-known/revocations/certificates/{serial}`
answers `not_listed` for a serial nobody issued, so it cannot refuse a
leaf carrying a fresh serial. After a compromise, such a party also requires
the issuer to be one of the CAs of `GET /api/v1/pki/ca`'s `bundle_pem`: the
live CA and the ones a planned rotation retired that are still trusted - a
CA a compromise retired is never in it.

**No live agent loses its mTLS to a planned rotation.** Its certificate stays
valid, its renewal goes over mTLS with that certificate and comes back signed
by the new CA with the new chain, and the agent presents the new chain at its
next handshake (observed, a renewal across a planned rotation). A compromise is the opposite by
intent. An agent listening to its revocation stream is told
within the stream's 10 s poll, on every replica - a frame naming its own
enclave, `admin_revoked`, on its own connection only - and clears its
identity, exits and enrols again with the node's credential; one not
listening meets about five minutes of `401`s first, then does the same. A
node without a valid credential stays out. The tenant's own stream carries
no frame for a compromise: each of its frames names an enclave revoked,
for good, and a compromise revokes certificates and leaves every enclave
enrolled - the format has no way to say so, and the dashboard's
Revocations panel, which lists enclave revocations, does not show it
either. The dashboard's PKI page does: its certificate list shows each
certificate `Revoked (admin_revoked)`. The rotation's answer
(`certificates_revoked`) and its `pki.rotation` audit entry are the record.

**The previous key stays in OKMS.** Delete it through
`DELETE /api/v1/kms/keys/{name}` once you no longer want it - at once after
a compromise. A root rotation re-creates a tenant CA under the key of its
latest epoch, and ends the trust of a CA a planned rotation retired, since
that CA is signed by the root retired.

---

## 6. What this setup does not do

Stated here rather than left out, because a reader who assumes otherwise
will build on something that is not there.

- **No key is sealed to the TEE.** The agent's keys live in ordinary process
  memory, so a root-level attacker inside the node's guest can read them.
  Sealing them to the hardware would need a derived-key path
  (`SNP_GET_DERIVED_KEY`) that configfs-tsm does not offer and this code does
  not implement.
- **`tcb_status` is not a manufacturer verdict on SEV-SNP.** AMD publishes
  no signed TCB status, so SNP results carry `NotPublished`. The only
  control on the patch level is `OCCAM_SNP_MIN_TCB`, compared against the
  report's committed TCB, together with the four levels in
  `cpu_claims.snp_tcb`. On TDX, the verifier fetches and verifies
  Intel's signed TCB info, QE identity and CRLs, with no subscription key
  required: a TD attests `UpToDate` through the control plane
  (observed). What that verdict rests on - the level
  matched, its date and advisories, the TDX module's level - reaches the
  result as `cpu_claims.intel_tcb`.
- **The MRENCLAVE whitelist proves conformity only for `source = build`
  rows.** `POST /api/v1/enclaves/mrenclaves/compute` computes the launch
  measurement from the image artefacts - on SEV-SNP all 48 bytes matched what
  the silicon reported, and on TDX (`?tee_type=TDX`) the service reproduced a
  real TD's measurement. A row pasted by hand (`observed`) records only what
  someone saw on a running machine. Gate 1 stops a row being altered in
  PostgreSQL, and gate 2 stops oCCAM adding one.
- **The regional root is rotated into a new key and a new root, never a
  key in place** ([5bis](#5bis-rotating-the-regional-root); one planned rotation carried
  through and observed: agents renewed under the new root, the old root
  untrusted at its horizon).
  A **tenant CA** is rotated into a new key and a new CA
  ([5ter](#5ter-rotating-a-tenant-ca); observed). And no OKMS key is rotated in place:
  `POST /api/v1/kms/keys/{name}/rotate` answers `409` for every key, naming
  why - a PKI key is named by every certificate it issued, the region's
  signing key is pinned by every Relying Party, a MAC key by every row MACed
  under it, and whether OKMS keeps an envelope key's previous version usable
  has not been measured (`409` with the reason, observed).
- **The VCEK cache has two layers, and a miss in air-gap mode fails
  closed.** L1 is a map in each `verifier-svc` process. L2 is the
  `pck_cache` table in PostgreSQL, shared by every replica and durable
  across restarts. Both use a 7-day TTL, and entries are sealed under
  `REGION_<region>_PCK_ENC`. In air-gap mode, a chip whose VCEK is in
  neither layer, or whose entry is older than 7 days, is refused. It does not
  degrade to `Unknown`.
- **Certificate revocation is administrative and JSON-only.** Revoking an
  enclave puts its outstanding Attestation Result `jti`s on
  `revocation_list`. Revoking one certificate
  (`POST /api/v1/pki/certificates/{serial}/revoke`) stops it being admitted
  on the mTLS path, and `/.well-known/revocations/certificates/{serial}`
  publishes the answer. A renewal revokes the certificate it supersedes.
  There is no CRL and no OCSP.
- **The tenant signing key is only as private as the tenant keeps it.** See
  section 2bis, and the recorded improvement of moving it into the tenant's own KMS.
- **The share releaser holds no key**, only `kept` shares in its key
  directory. It (`occam-share-releaser`, or `occam-image releaser` for an
  image) trusts only a key a measured decision plane proves it holds
  (`--signer-evidence`) and answers only with its share wrapped to the
  enclave's quote-bound key. The agent refuses a share answered in the clear
  (`share_b64`), whichever releaser sends it.
- **A whole-key secret is readable by the operator.** Anything stored whole -
  an `occam-image` built with `--key-mode whole` included - is sealed under
  `T_<region>_<tid8>_ENC`, which the OKMS credentials open. Split it when the
  operator is in your threat model, or use the key mode `customer`, in which
  oCCAM stores nothing (verified on hardware), or,
  once OKMS offers an attested release, the key mode `okms` (built and
  tested against a test double of OKMS only). The
  service refuses a whole store without `acknowledge_operator_access: true`.
- **The release key** signs the release statements that name each
  decision-plane measurement, and the release log's tree heads; a releaser
  given `--release-key` accepts the measurements they name instead of a
  pinned value. It lives offline, never on a host of the service; its
  public half is `release-key.pub.pem`, and the log
  is published. A releaser that is given neither still
  pins the decision-plane measurement.

## Post-quantum cryptography: where it stands

The threat is *harvest now, decrypt later*: traffic recorded today and
opened once a quantum computer can break X25519, P-256 or P-384. What
matters against it is key agreement; a signature is checked when it is used,
so a quantum computer later cannot make a past verification accept.

| What | Algorithm today | State |
|---|---|---|
| Released secrets and shares (disk keys, application secrets, the weights key) | `secret_wrap` v2: HPKE X-Wing (ML-KEM-768 + X25519), HKDF-SHA256, AES-256-GCM, to the agent's X-Wing key; v1 (ECIES P-256) only for an agent without one | Deployed |
| Released secrets and shares, CNSA 2.0 level | `secret_wrap` v3: HPKE MLKEM1024-P384 (ML-KEM-1024 + P-384), HKDF-SHA384, AES-256-GCM, to the agent's MLKEM1024-P384 key, never v2 or v1 then; a tenant may require it | Deployed; no v3 release observed yet |
| TLS to the service (the ingress) | `X25519MLKEM768` first, then X25519 and P-256; and `SecP384r1MLKEM1024` (ML-KEM-1024 + P-384) to a client that offers it (browsers offer `X25519MLKEM768`) | `X25519MLKEM768` deployed and observed; `SecP384r1MLKEM1024` deployed, not yet observed |
| TLS between the services, and the agent's | `X25519MLKEM768` first, then X25519 and P-256 | Deployed; the ML-KEM-1024 hybrid waits for the TLS library to offer it |
| Confidential inference, prompts and answers | HPKE X-Wing only (ML-KEM-768 + X25519); a move to MLKEM1024-P384 is decided <!-- inference channel: update when its ML-KEM-1024 work ships --> | Built and tested; not offered as a service |
| Confidential Kubernetes, node to node (WireGuard) | X25519 and, for a pool built with this version's node images, a preshared key per pair of nodes derived (HKDF-SHA384) from a root your network secret carries, released only to attested nodes under `secret_wrap` | Hybrid post-quantum for such a pool (not yet seen on running nodes); classical for a pool built before, and for a link to such a pool's nodes while it is upgraded |
| Signatures: results, receipts, your policy and whitelist signatures, enrolment credentials, the release statement, certificates | ECDSA P-256 (the vendors' chains: ECDSA P-384, RSA) | Classical by design; hybrid options (ECDSA P-256 + ML-DSA-87, both required) studied, not decided |
| Storage | AES-256-GCM (OKMS keys, audit details), LUKS2 AES-256 | About 128 bits against a quantum computer; classical by design |

A hybrid scheme stays secret as long as either half holds. Every key and
cryptographic operation of the service is listed, with its algorithm,
holder and lifetime, in a CycloneDX 1.6 cryptographic bill of materials
(CBOM), published with one software bill of materials (SBOM) per shipped
artefact and regenerated at each release; the Python SDK's SBOM ships in
its package source as `sbom.cdx.json`. Ask your operator for the service's
CBOM and SBOMs.

## Errors and refusals that name a key

| Call | Answer | Meaning | Fix |
|---|---|---|---|
| `POST /api/v1/kms/keys/{name}/rotate` | `409` `OCCAM_ERR_014`, "Rotating {name} in place is not offered: …" | No key is rotated in place; the reason names what depends on it | Rotate a tenant CA with `POST /api/v1/pki/rotate` ([5ter](#5ter-rotating-a-tenant-ca)); rotate the regional root with `POST /api/v1/pki/root/rotate` ([5bis](#5bis-rotating-the-regional-root)) |
| `POST /api/v1/kms/keys/{name}/rotate` (non-administrator) | `403` `OCCAM_ERR_003` | The key is not your tenant's | - |
| `POST /api/v1/pki/rotate` | `501` | An older version of the service, which did not rotate a tenant CA | - |
| `POST /api/v1/pki/rotate` | `404` `OCCAM_ERR_015`; `409` `OCCAM_ERR_014`; `503` `OCCAM_ERR_016` | No CA yet (no agent enrolled); the live CA is not at `from_epoch` - the message names the epoch in force - or another rotation committed first; the audit entry was not stored. Nothing changed in any | Enrol first; read `GET /api/v1/pki/ca` and decide again; retry |
| `POST /api/v1/pki/rotate` (a tenant's own caller) | `409` `OCCAM_ERR_014`, naming the keys | Two keys earlier rotations of the tenant's CA retired are still in OKMS, the most a tenant may leave; nothing changed, no audit entry | An administrator deletes them (`DELETE /api/v1/kms/keys/{name}`) or rotates the CA itself |
| `POST /api/v1/pki/rotate` | `502`, or `504` from the ingress | The answer did not arrive (the relay to enrollment-svc gives up after 30 s); the rotation **may have committed** | Read `GET /api/v1/pki/ca`. The same request sent again is refused `409` if it did (`from_epoch`); a request naming the new epoch is a second rotation |
| `DELETE /api/v1/kms/keys/{name}` | `409` `OCCAM_ERR_014` | A tenant still uses the key, or it is one of the regional keys the deployment provisions | Detach or delete the tenant first; regional keys are not deleted |
| `DELETE /api/v1/kms/keys/{name}` | `503` `OCCAM_ERR_012` | The in-use check could not run; nothing was deleted | Retry |
| `POST /v1/attest` | `400` `OCCAM_ERR_014` | The `encryption_pubkey` sent is not a P-256 point, or not the key the enclave registered at enrolment | Send the key generated at enrolment |
| `POST /v1/secrets/{name}/release` | `403` | Among other conditions: the result's `kid` names no admitted key, or its `enclave_encryption_key` is not the enclave's registered key | Attest again with the enrolment key |
| Enrolment | `403` `OCCAM_ERR_007` | Gate 1 (row MAC) or gate 2 (tenant signature over the set) refused the measurement | Register the measurement through the API; re-sign the whitelist |
| Enrolment | `403` `OCCAM_ERR_018`; the agent exits 79 and is not restarted | No enrolment credential, or one refused: unknown, revoked, expired, outside its measurements or nodes, or not signed by the tenant's current key | Issue one for this measurement (`occam-credential issue`), or re-sign it after a key rotation (`occam-credential resign`) |
| `PUT /api/v1/whitelist/key` with a new key | `400` or `403` `OCCAM_ERR_014` | 400: a key is already registered and `rotation_signature` is missing or not valid hex. 403: the rotation is not signed by the outgoing key | Sign the rotation input with the outgoing key (`sign-whitelist.py`, `occam.tenant_signing`) |
| `verify_signer_evidence` | `VerificationError` | The guest's key is not bound to a genuine report of a measurement you trust | Refuse results under that key |

## Not yet available

- **The agent's hybrid post-quantum TLS handshake, observed**
  (`X25519MLKEM768`): the service's ingress offers it first and the
  services' own TLS uses it, both observed (a classical client is served in
  X25519); the agent's handshake through the ingress is not observed yet.
- **ML-KEM-1024 (MLKEM1024-P384) in service**: `secret_wrap` v3, the
  agent's MLKEM1024-P384 key, the claim
  `enclave_encryption_key_mlkem1024p384` and `SecP384r1MLKEM1024` at the
  ingress are deployed; no v3 release and no
  ML-KEM-1024 handshake observed yet. See
  [Post-quantum cryptography](#post-quantum-cryptography-where-it-stands).
  Signatures (results, receipts, the tenant's signatures, certificates) and
  AES-256 at rest stay classical by design: a signature is checked when it
  is used, and AES-256 keeps about 128 bits against a quantum computer.
- **Keys sealed to the TEE** (`SNP_GET_DERIVED_KEY`): configfs-tsm does not
  offer it. Tracked in [Known gaps](../../as-built/known-gaps.md).
- **A tenant's own caller refused past two retired keys**: the rotations
  observed ([5ter](#5ter-rotating-a-tenant-ca)) were an
  administrator's, and the `409` a tenant's own user or client meets once
  two keys earlier rotations retired are still in OKMS has not been watched.
  **Rotation of any OKMS key in place**: refused by design (`409`), and
  staying so.
- **A compromise rotation of the regional root**: a planned rotation
  ([5bis](#5bis-rotating-the-regional-root)) was carried through
  (observed); a compromise rotation, and `POST /api/v1/pki/root/retire`
  answering `200` during an overlap, are not.
- **A stable result key released to the guest only on attestation**:
  whether OKMS offers attestation-gated release is not
  known. [The attested decision plane](attested-decision-plane.md#not-yet-available).
- **The tenant signing key in the tenant's own KMS**.
- **An audit data key rotation**: every entry is written under epoch 1.
- **An observed refusal of a rewritten `tenants.whitelist_pubkey`**: the
  chain is observed, the refusal is unit-tested only.
- **An observed refusal of a decision-plane key listed without evidence**:
  unit-tested only.
- **An out-of-band comparison of the pinned AMD and Intel roots** with the
  fingerprints the manufacturers publish: `verifier-svc/src/anchors.rs`
  (*Provenance*) records the digests of the files as fetched, and that they
  were never compared.
- **CRL and OCSP** for agent certificates: revocation is JSON only.
