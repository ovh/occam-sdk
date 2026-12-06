---
title: "Enroll a TEE node"
excerpt: "Getting a confidential workload known to the service, without ever trusting what it says about itself"
updated: 2026-12-01
status: built
---

# Enroll a TEE node

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** On **AMD SEV-SNP** every step below was run end to end
> on an AMD EPYC (Turin): a guest launched by measured direct boot enrolled against a
> measurement the service had computed from the image (`source = build`),
> received an X.509 certificate from its tenant CA, attested and reached
> `verified`; the same guest with one byte appended to its agent was
> **refused** at enrolment. On **Intel TDX** a TD enrols and attests every
> minute through the deployed control plane, Intel's verdict `UpToDate`, under
> its TD measurement computed from the image (verified on Intel Xeon). What is not yet available is listed in
> [Not yet available](#not-yet-available).

**Purpose:** get a cVM known to the service, so that it can
attest - without the service ever trusting what the VM says about itself.
About ten minutes once the image exists, most of it the platform check.

The property that makes enrolment worth doing at all: **a node is never
trusted for what it claims to be.** It enrols by producing a hardware report,
and its credential is issued only if that report appraises and its
measurement is one **you** approved beforehand. There is no path where a node
asserts an identity and receives one.

## The sequence

```text
 guest (agent)            api-gw           enrollment-svc      verifier-svc     OKMS / AMD KDS
 ─────────────            ──────           ──────────────      ────────────     ──────────────
 P-256 keypair (memory)
 CSR for <node_id>
 encryption key (P-256)
      │ POST /v1/enroll/nonce (no body)
      ├──────────────────►│ public, rate-limited
      │                   ├──────────────────►│ issue: time ‖ random ‖ HMAC tag
      │◄──────────────────┤◄──────────────────┤ (stores nothing)
      │ {nonce, expires_in: 300}
 report ← SEV-SNP PSP,
   REPORT_DATA commits to
   SHA256("occam/enrolment/v2\0" ‖ nonce
          ‖ u32be(len csr) ‖ csr ‖ enc_pubkey)
      │ POST /v1/enroll
      │ {quote, csr, encryption_pubkey, enrolment_nonce,
      │  tenant_id, node_id, tee_type, enrolment_authorization}
      ├──────────────────►│ public, rate-limited
      │                   ├──────────────────►│
      │                   │                   │ nonce ours, ≤ 300 s old? (else 400)
      │                   │                   │ verify quote ────►│ ARK→ASK→VCEK ─────►│ VCEK, CRL
      │                   │                   │ + binding         │ report signature   │ (VCEK 7 d,
      │                   │                   │◄──────────────────┤ measurement        │  CRL 6 h)
      │                   │                   │ spend the nonce (already spent: 403)
      │                   │                   │ enrolment credential valid? (else 403)
      │                   │                   │ tenant exists?
      │                   │                   │ measurement on the tenant's
      │                   │                   │ enrolment whitelist? (gate 1 MAC,
      │                   │                   │ gate 2 signature when required)
      │                   │                   │ ── refused here: 403, no certificate
      │                   │                   │ re-issue (the superseded certificate
      │                   │                   │ revoked once the new one is
      │                   │                   │ presented) or first issue,
      │                   │                   │ leaf under tenant CA ─────────────────►│ sign (OKMS)
      │                   │◄──────────────────┤
      │◄──────────────────┤ leaf ‖ tenant CA ‖ root
      │
      │ from here, mTLS with that certificate:
      │ POST /v1/nonce → report committing to SHA256(server_nonce ‖ enclave_id)
      │                  ‖ SHA256(encryption_pubkey)
      │ POST /v1/attest → verify → policy → Attestation Result (JWT)
      │ POST /v1/heartbeat, periodically
```

Three things in that picture are the whole design:

- **The report commits to a server nonce, the CSR and the encryption key**,
  `SHA256("occam/enrolment/v2\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖
  encryption_pubkey)` - `occam_shared::enrolment_binding` (v2), one function
  both ends call. A report cannot certify an attacker's key, a captured
  enrolment cannot be replayed (its nonce is spent or expired), and a secret
  released later is wrapped to a key the report vouched for. A report that
  commits to `SHA256(csr ‖ encryption_pubkey)` alone (v1) is refused.
  Each later attestation commits again to `SHA256(encryption_pubkey)`
  (`occam_shared::attest_binding`), and the result names that key as
  `enclave_encryption_key`.
- **The whitelist is checked before any certificate is issued or re-issued.**
  A node whose measurement you did not approve gets a `403` and nothing else.
- **The measurement you approved came from the image, not from the node.**
  See step 2.

## Before you start

| You need | Why |
|---|---|
| **An SNP host** with SEV-SNP enabled in firmware, able to launch a guest by **measured direct boot** (`-kernel`/`-initrd`/`-append`, `kernel-hashes=on`) - or a **TDX host**, see [Intel TDX](#intel-tdx) | The report must come from real hardware, and its measurement must cover the agent |
| **The image the guest will boot** - OVMF, kernel, initrd carrying the agent, command line | Built as in [Put the agent inside the measurement](measure-the-agent.md), or with [`occam-image`](build-a-confidential-vm-image.md) |
| **An oCCAM endpoint**, `$OCCAM` below, e.g. `https://<domain>` | - |
| **A tenant** (`$TENANT`, a UUID) and **a credential** for it, `$TOKEN` below | Your tenant's confidential OAuth client (client credentials), whose service account carries your `tenant_id` - `occam-automation` is the one the deployment binds to its first tenant; one the operator made with `onboard-customer.py` is `occam-<your tenant>` (put its id in `$CLIENT_ID`: the commands below pass it as `--client-id`, which the tools require). An administrator token works too, and must then pass `tenant_id` in every write |
| **The agent signing-key fingerprint** your operator gave you (`OCCAM_SIGNING_KEY_SHA256`) | Pins the agent package's signing key; [step 4](#4-install-the-agent-in-the-guest) |

```bash
# your machine: a client-credentials token for your tenant's client
TOKEN=$(curl -s -X POST "$OCCAM/auth/realms/occam/protocol/openid-connect/token" \
  -d grant_type=client_credentials -d client_id="$CLIENT_ID" \
  -d client_secret="$(head -1 client_secret)" | jq -r .access_token)
```

The Python SDK does the same with `OccamClient(OCCAM, client_id=…,
client_secret=…)`; see the [SDK kit](../../sdk-python/02-install-and-authenticate.md).
The example scripts below (`examples/`) come with a
checkout of the repository or the SDK's sdist; the wheel does not carry them.

## 1. Check the platform

```bash
# SNP host, as root, with the SDK installed there
sudo occam-host audit
# or the script alone, which `occam-host scripts --out DIR` writes into DIR
sudo ./host-audit.sh
```

`occam-host configure` then does what the audit says is left on the
operating system's side (kernel, command line, swap, and on Intel the quote
service): [Check and prepare a TEE server](check-and-prepare-a-server.md).

It runs on the host, as root: on a host someone else operates, it is
theirs to run. It reads `/proc/cpuinfo`, `/sys/module/kvm_*/parameters/*`,
`/sys/firmware/{sev,tdx}/`, the kernel log since boot (`journalctl -k -b 0`,
`dmesg` as a fallback) and `lspci`, and says
whether the TEE is actually available - and what is missing in BIOS or on the
kernel command line if it is not. On a host with an NVIDIA GPU its section 5
reads `/sys/bus/pci/devices`, `/proc/modules` and the module configuration,
never `nvidia-smi`: a host prepared for confidential GPUs runs no NVIDIA
driver (following NVIDIA's deployment guide; verified on an HGX B300 host,
every GPU check PASS with `--gpu-cc-query`). Its checks FAIL only on a host that
declares itself a confidential GPU host (`gpu-host.env`) and WARN
on any other, and in a confidential guest (a GPU cVM, where the driver is
required) it lists the GPUs and judges nothing. A host is ready when it prints
`oCCAM READY - TEE type: SEV_SNP`; SEV-SNP needs SME, SEV-ES with a non-zero
ASID split, then SNP enabled in the BIOS, and a kernel recent enough to host
SNP guests.

The failure it prevents is the expensive one: a node that looks confidential,
is not, and produces evidence that proves nothing.

**Tested reference platform** - the platform oCCAM is tested on:

| | |
|---|---|
| CPU | AMD EPYC 9135 (Turin), 16 cores, 1 socket |
| Board / BIOS | MiTAC S8056GM2NE / AMI BIOS V1.42 (UEFI) |
| BIOS settings (AMI Aptio) | SVM; **SMEE** Enable (required); **SEV Control** Enable; **SEV-ES ASID Space Limit** (Chipset → CPU Common Options) = concurrent SNP guests + 1 - the reference uses 1007 (1006 SNP ASIDs), and 1 disables SEV-ES and SNP; **SEV-SNP Support** Enable; **SNP Memory (RMP Table) Coverage** Enabled (Auto means disabled); IOMMU Enabled. Item names of an AMI Aptio BIOS, as OVHcloud's SEV-SNP guidance gives them (public sources: OVHcloud KB0044018, AMD 58207) |
| OS / kernel | Ubuntu 24.04.5 LTS, kernel `7.0.0-38-generic` (an SNP host needs 6.11 or later; an unattended update can move the kernel at a reboot, so re-run the audit after every reboot). Command line `mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1`, the required one, SME active; **never `iommu=pt`**, which turns SEV-SNP off |
| GRUB (`/etc/default/grub`) | **Required:** `GRUB_CMDLINE_LINUX_DEFAULT="mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1"`, no `iommu=pt` anywhere, then `update-grub` and a reboot. Check `cat /proc/cmdline`; `journalctl -k -b 0` must show `Memory Encryption Features active: AMD SME` (and `/proc/cpuinfo` the `sme` flag); `cat /sys/module/kvm_amd/parameters/sev_snp` must read `Y`. SME - the host's memory encrypted, not only the guests' - is required by design; the reference shows the `AMD SME` line, the `sme` flag and an audit of 29 PASS, 0 FAIL, `oCCAM READY`. Its `GRUB_CMDLINE_LINUX="nomodeset console=tty0 console=ttyS0,115200n8"` is the host's serial console, not a requirement |
| If SEV-SNP does not come up | `kvm_amd: SEV-ES disabled (ASIDs 0 - 0)`: the ASID Space Limit is 1; `AMD-Vi: SNP: IOMMU disabled or configured in passthrough mode`: remove `iommu=pt`, enable the IOMMU; no `SEV-SNP: RMP table physical range` line: RMP coverage left on Auto; `vm-type SEV-SNP not supported by KVM`: one of these, or a kernel below 6.11 |
| SEV firmware | API 1.58 build 6 (SEV and SEV-SNP) |
| SNP guests | 1006 SEV-SNP ASIDs (the BIOS limit above) |
| Guest stack | QEMU 10.0.0; OVMF AmdSev **RELEASE**, edk2 `edk2-stable202611` (`556dcfb466`), SHA-256 `9bc9ce1f…28e6` |
| Control plane | K3s v1.37.2, Helm 4.3.2, CloudNativePG, PostgreSQL 16.16 |
| Toolchain | Rust 1.100.0 |

Other hardware may work; none has been tried.

**The agent runs in the guest, not on the host.** It probes
`/dev/sev-guest`, a guest device, and finds nothing on a host. The audit runs
on the host; the agent is installed inside the cVM.

## 2. Register the image measurement

The measurement has to be derived from the artefacts, by something that is not
the machine being measured, **before** the machine boots. The service does it.
From the machine that holds the artefacts and your tenant key, the customer
path measures, records, adds the value to a policy of your file and re-signs:

```bash
# your machine, from a checkout of the public SDK repository, https://github.com/ovh/occam-sdk
python examples/onboard_tenant.py \
    --cp "$OCCAM" --client-secret-file client_secret --client-id "$CLIENT_ID" \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --policy prod \
    --ovmf OVMF.fd --kernel vmlinuz-measured --initrd initrd-measured.img \
    --cmdline '<the measured command line, exactly>' \
    --vcpus 8 --vcpu-type EPYC-v4
```

Or the measurement alone, from Python:

```python
from occam import OccamClient

client = OccamClient(OCCAM, client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
row = client.compute_measurement(
    "OVMF.fd", vcpus=8, vcpu_type="EPYC-v4",
    kernel="vmlinuz-measured", initrd="initrd-measured.img", cmdline=CMDLINE,
)
print(row["mrenclave"], row["covers"])   # 96 hex; "OVMF, kernel, initrd, cmdline, VMSA"
```

Either one uploads the OVMF, sends the SHA-256 of the kernel and the initrd
and the exact command line to `POST /api/v1/enclaves/mrenclaves/compute`, and
the service computes the SEV-SNP launch measurement
(`occam_shared::snp_measurement`) and records all 48 bytes on your enrolment
whitelist with `source = build` and a `source_ref` **it** writes. Expected:
`201` with `mrenclave`, `covers`, `source_ref`, `transcript` and `added`. The
vCPU count, the vCPU type, the command line (and `sev_features`, if you launch
with any) are part of the digest: state them as the guest will be launched,
byte for byte. Verified on hardware: the 48 bytes returned were the 48
bytes the silicon reported for that guest. The full request and response are
in [Put the agent inside the measurement](measure-the-agent.md#5-register-the-value-the-service-computes).

An operator acting for a tenant makes the same call with
`register-image.sh` (`--cp`, `--tenant-id`, `--ovmf`, `--kernel`,
`--initrd`, `--cmdline`, `--vcpus`, `--vcpu-type`, `--sev-features`), which
authenticates as the deployment's administrator.

If you computed the value yourself - with `sev-snp-measure`, for instance -
register it directly (SDK: `client.add_measurement`):

```bash
curl -X POST "$OCCAM/api/v1/enclaves/mrenclaves" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant_id":"'"$TENANT"'","mrenclave":"<96 hex: the whole measurement>","source":"build","source_ref":"<build artefact>"}'
```

- **The whole measurement: 96 hex characters for SEV-SNP and TDX.** A 64-hex
  value is a 32-byte SHA-256, which no SEV-SNP or TDX report matches. A
  32-byte row from an older deployment is registered again -
  [the cutover](../../sdk-python/03-enrol-your-enclave.md#after-the-full-length-cutover).
- `source = build` without a `source_ref` is refused `400`; an entry with no
  `source` is recorded as `observed`, the honest label for a value read off a
  running machine.
- **If your tenant requires gate 2** (a signed enrolment whitelist), adding or
  withdrawing a measurement breaks the set signature and **every** enrolment
  and renewal of the tenant is refused until you re-sign at the next epoch.
  `onboard_tenant.py` and `examples/withdraw_measurement.py` re-sign for you;
  the bare `compute_measurement` and `POST /mrenclaves` calls do not. See
  [Sign your policies](sign-your-policies.md#changing-a-policy-later).

## 3. Decide which policy will judge it

Enrolment only checks the whitelist. What an **attestation** is judged
against is a policy, and there are two ways to have one:

| | How | What an uncovered enclave does |
|---|---|---|
| **Signed policies** (recommended) | [Sign your policies](sign-your-policies.md) - `examples/onboard_tenant.py` (step 2 above already did it), or the SDK's `enable_signed_policies`. The quote's measurement selects the policy | refused - "no policy the tenant signed lists this measurement" |
| **An unsigned policy** | `POST /api/v1/policies`, then attach it to the enclave after it enrols (step 5) | refused - "no policy applies to this enclave: attach one, or sign a policy set" |

For the unsigned path:

```bash
curl -X POST "$OCCAM/api/v1/policies" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{
    "tenant_id": "'"$TENANT"'",
    "name": "inference-snp",
    "tee_types": ["SEV_SNP"],
    "mrenclave_whitelist": ["<the same 96 hex>"],
    "tcb_policy": "standard",
    "require_split_secret": true,
    "attestation_ttl_secs": 3600,
    "cert_ttl_secs": 14400
  }'
```

Keep the returned `id` as `$POLICY`. `tenant_id` is required from an
administrator and ignored from a tenant-scoped token. `standard` is the
default and the right choice on SEV-SNP, whose TCB status is `NotPublished`;
`strict` refuses every SEV-SNP attestation. See
[Define an attestation policy](define-an-attestation-policy.md).

## 3b. Issue the node's enrolment credential

> Until 2026-12-01 a tenant that did not require a credential admitted on
> the measurement and the tenant the agent named. Since the cutover,
> **2026-12-01T00:00Z**, every tenant requires one and the tenant an agent
> names is no longer read - see
> [limitations](../reference/limitations.md).

The measurement says **what** runs; it does not say **for whom**: anyone who
launches an image you whitelisted could enrol it into your tenant. What admits
a node into your tenant is an **enrolment credential** you issue - a P-256 key
drawn on your machine, whose public half you register and whose private half
the guest receives **outside its measurement**. A new tenant requires one; an
older tenant does once it turns the requirement on, and every tenant does from
**2026-12-01**.

```bash
# your machine (the SDK, 1.1.0): draws the key here, registers its public half
occam-credential issue --cp "$OCCAM" --client-secret-file client_secret \
    --client-id "$CLIENT_ID" \
    --tenant "$TENANT" --expires 30d --max-nodes 1 \
    --measurement "<the same 96 hex>" --label "node-17" \
    --key tenant.pem --key-password-file tenant.pass \
    --out node-17.credential
```

- `--measurement` scopes it to the image you built: a credential for one build
  admits no other. `--max-nodes 1` admits one node - and that node again at
  every reboot (the node id is derived from its TEE type, measurement, signer
  and the node name the agent sends: the installer's `--node-id`, by default
  `occam-vm-` (`occam-openstack-` on an OpenStack Nova guest), the hostname
  and the start of `/etc/machine-id`), so a rebuild
  needs a new credential, and so does a guest
  relaunched with an SEV-SNP ID block: its report's signer (`ID_KEY_DIGEST`)
  is then non-zero, which makes it a new node (the agent then exits 79 on a
  one-node credential already used). Omit `--max-nodes` for an image whose every boot is a
  new node.
- `--key` is required when your tenant signs (gate 2): the credential carries
  your signature, re-verified at every enrolment, so a row the operator wrote
  or changed admits nothing.
- `node-17.credential` (0600) is a **secret**: one line,
  `occam-ec1.<id>.<key>`. Hand it to the guest and delete your copy. Keep
  its sidecar `node-17.credential.meta` (no secret in it): `renew` and
  `resign` below read it.
- `occam-credential list`, `revoke <id> [--revoke-enclaves]`, `policy` and
  `require` manage them; the dashboard's *Enrolment credentials* page lists and
  revokes, and never issues. `revoke <id>` closes entry only: a node the
  credential admitted keeps attesting and renews over mTLS without it;
  `--revoke-enclaves` also revokes the nodes it admitted, the kill switch
  ([What a revocation reaches](revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not)).
- From Terraform, the resource `occam_enrolment_credential` issues the same
  credential - the key drawn on the machine running Terraform, your
  signature from `tenant_key_file`, the credential written to a 0600
  `credential_file` and never to the state, re-signed in place when your
  signing key rotates, revoked at destroy - and the data source
  `occam_enrolment_policy` reads the requirement
  (`terraform-provider-occam/README.md`). Its acceptance test
  registers, reads back and revokes one credential against a live control
  plane.

How the guest receives it, by case. The first row is the one you run inside
your VM; the others are the reference launchers of the service's repository, run as
root by whoever operates the SNP or TDX host:

| Guest | Channel |
|---|---|
| A VM the installer sets up (below) | `--enrolment-credential-file node-17.credential` |
| The SEV-SNP reference guest of `snp-lab.sh` (measured boot) | `snp-lab.sh` puts `/opt/AMDSEV/lab-enrolment.credential` in the cloud-init seed; `occam-snp.sh lab --rebuild` issues it, and copies the packaged agent unit (exit 79 not restarted) into the guest, since the installer does not run on a measured boot |
| The disk-bound node | a read-only credentials disk built by `disk-bound-guest.sh` from `/opt/AMDSEV/disk-bound-enrolment.credential`; `provision-disk-bound-node.py --issue-credential` issues it |
| An `occam-image` VM, SEV-SNP | `occam-image register … --credential-out FILE`, then `image-guest.sh OUT --enrolment-credential FILE` (a third, read-only disk) |
| An `occam-image` VM, TDX | the same: `image-guest.sh` attaches the credential's drive at every TDX launch (zeros without one), so the TD's measurement does not depend on it - under a profile whose ACPI digests were regenerated for those devices (`tdx-acpi-tables.sh --layout image`), as the published one is |
| The reference TD of `tdx-lab.sh` | `tdx-lab.sh --enrolment-credential FILE`, copied over SSH; with `--measured-boot`, put in place before the restart, the agent not restarted. `tdx-lab.sh --refresh-agent` first moves the TD onto the control plane's current agent (an older one predates the credentials) |

A renewal needs no credential: the agent renews over mTLS
(`POST /v1/enroll/renew`), authenticated by the certificate it renews. A
reboot enrols again, with the credential. **So does an outage of the
service longer than the agent's certificate has left to live** (a
certificate lasts four hours by default, and the agent renews it in its
last thirty minutes): a certificate that expired while the service could
not renew it is refused once the service is back, and the agent restarts
into a full enrolment, with the credential in the guest. A node whose
credential has expired meanwhile, the usual state of a long-running node
that has renewed over mTLS since its first enrolment, is then refused and
stops for good (exit 79, not restarted) until you give it a valid
credential and restart its agent. Keep a valid credential on every running
node, not only on the ones you plan to reboot: renew it ahead of its
expiry, as below. Two more moments refuse that enrolment until you act:

- **Before the credential expires**, `occam-credential renew --credential
  node-17.credential --expires 30d [--key tenant.pem …]` issues its successor
  for the same measurement, bound and tenant (read from the sidecar
  `node-17.credential.meta`), writes it over the file and revokes the old one;
  put the new file where the guest reads it. The hardening report counts the
  credentials that expire within fourteen days and admitted a node in the
  last seven.
- **After you rotate your signing key** (`PUT /whitelist/key`), every
  credential signed under the outgoing key is refused until `occam-credential
  resign --credential FILE --key tenant-next.pem` re-signs it. The rotation's
  answer says how many (`enrolment_credentials_to_resign`). Re-sign right
  after rotating, before such a node reboots.

## 4. Install the agent in the guest

```bash
# inside the cVM
# <region-name>: your oCCAM region, e.g. eu-west-gra
export OCCAM_SIGNING_KEY_SHA256=<the fingerprint your operator gave you>
curl -sfL "$OCCAM/agent/install.sh" | sudo bash -s -- \
    --cp-endpoint "$OCCAM" \
    --region <region-name> \
    --tenant-id "$TENANT" \
    --enrolment-credential-file node-17.credential \
    --version <x.y.z> \
    --signing-key-sha256 "$OCCAM_SIGNING_KEY_SHA256"
```

`--enrolment-credential-file` installs the credential at
`/etc/occam/enrolment.credential`, `root:occamgrp` 0640. A credential the
service refuses - absent where the tenant requires one, unknown, revoked,
expired, outside its measurements, exhausted - is answered 403
`OCCAM_ERR_018`, one message whatever the cause; the agent exits **79** and
its unit does not restart it. Put a valid credential in place, then
`systemctl restart occam-agent`. Since 2026-12-01T00:00Z an agent that enrols **without any credential** is not answered `403 OCCAM_ERR_018`: the tenant it names is no longer read, so its enrolment falls on auto-provisioning, which is off, and is refused `400 OCCAM_ERR_001` with the misleading message `Quote verification failed`, before its quote is verified and without an audit entry. The agent exits 1: as a daemon systemd restarts it every 5 s, each attempt refused the same way; under `--claim-once` (an image's initramfs) the refusal is final and the disks stay locked. An agent already enrolled keeps renewing over mTLS (a renewal needs no credential) until it restarts and has to enrol again. To know the cause, read the cause in your tenant's own audit: `client.list_audit(action="enrollment.rejected")` (or `GET /api/v1/audit?action=enrollment.rejected`); each entry's `details` is base64url text without padding, which decodes to `enrolment_credential: <cause> credential=<id>`, the cause one of `credential_required`, `credential_unknown`, `revoked`, `expired`, `signature`, `possession`, `scope`, `max_nodes`, `tenant_mismatch`. `occam-credential list` gives each credential's `status` (`active`, `exhausted`, `expired`, `revoked`) and `nodes_admitted`. A credential id the service does not know is filed under the system tenant, so you see no entry for it: ask the operator.

`/agent/install.sh` serves `install.sh`. The installer
detects the TEE (`/dev/tdx_guest` or `/dev/tdx-guest`, then `/dev/sev-guest`;
`--tee-type SEV_SNP|TDX` to state it), creates a system user,
installs a hardened systemd unit and starts the agent, which enrols at once.
A guest given NVIDIA GPUs takes a composite type, which is stated and never
detected: `--tee-type TDX_WITH_NVIDIA_GPU` (or `SEV_SNP_WITH_NVIDIA_GPU`)
with `--gpu-count N`, 1 to 16, the number of GPUs the agent attests; the
installer then also gives the agent the NVIDIA device nodes NVML reads and
enables the GPUs' ready-state helper the package carries
(`occam-gpu-ready.path`). A reinstall keeps the TEE type `/etc/occam/agent.env`
names when `--tee-type` is not given, and refuses another one unless
`--force-tee-type` is given: the node id hashes the TEE type, so another type
enrols a new enclave. (This GPU mode, the kept type and the OS gate below
need a recent control plane: ask your operator whether its installer has
them.)
It was tested on Ubuntu 24.04 and 26.04 on x86_64, and refuses arm64,
Ubuntu older than 24.04 and Debian older than 12 (`--allow-untested-os`
installs anyway, at your risk, saying so); another Ubuntu from 24.04, Debian
12 or later or another system gets a warning. Swap must be turned off: with swap on it asks whether to disable it,
on your terminal even when piped, and without a terminal refuses with the
remedy (an older installer could not ask under a pipe and stopped right
after `Swap is ENABLED`, saying nothing). Turning swap off
first avoids the question (`sudo swapoff -a`, and remove it from
`/etc/fstab`).
`--region` is the OKMS region name, in lower case, such as `eu-west-gra`;
there is no default anywhere in the product. Other options: `--node-id`
(default `occam-vm-<hostname>-<12 characters of /etc/machine-id>`, which the
enclave listings show as `cvm_agent`, a confidential VM with the agent
installed, never an oCCAM image; on an OpenStack Nova guest, detected from
its DMI or named with `--platform openstack`,
`occam-openstack-<hostname>-<12 characters>`, shown as `cvm_nova`; a label
derived from the node id, never attested; an agent installed by an
earlier installer outside Nova kept `<hostname>-<12 characters>`, shown `unknown`,
until it is installed again or given `--node-id occam-vm-<name>`, which is a
new node id and so a new enrolment),
`--heartbeat <secs>`, `--deb <path>` for a package already on the machine,
`--download-url <url>` to fetch the package from another base URL (default
`<control plane>/agent`), `--mode package|build` (`package` is the default;
`build` compiles the agent from a checkout, with `--skip-build` to reuse a
binary already built), `--verify` (below), `--uninstall`.

Expected: the installer ends with the service running, and the agent's log
(`journalctl -u occam-agent`) shows `Enrollment complete`, then
`Attestation passed` once a policy covers the enclave.

**Install on a normal boot, run on a measured one.** In the measured-boot
procedure the agent that runs is the one **in the initrd**, copied over the
root filesystem's by an initramfs hook. A package installed on a guest booted
that way would put an unmeasured binary in the running path until the next
reboot, so the installer refuses there: it finds `/run/occam-measured-boot`,
which the hook writes on each measured boot, prints the initrd's record and
exits 1 before installing anything, and the package's `preinst` refuses the
same way under a bare `dpkg -i`. Install on a normal boot of the guest's disk,
rebuild the initrd, then relaunch by measured direct boot - see
[Put the agent inside the measurement](measure-the-agent.md#why-the-initrd-and-why-a-hook).

> **Pin the signing key.** Without `--signing-key-sha256` the installer
> downloads `signing-key.pem`, `CHECKSUMS.txt` and `CHECKSUMS.sig` from the
> **same origin** as the `.deb`, and the signature check establishes nothing
> against anyone controlling that origin. With the pin, the served key is
> compared against a fingerprint you carried out of band - the operator's
> deployment prints it. Two things the pin does not fix: the installer script
> itself arrives by `curl | sudo bash`, unverified (download it, read it, then
> run it), and `--version latest` (the default) takes the version the control
> plane's `/agent/latest` names - name the version (`curl -s "$OCCAM/agent/latest"`
> prints the one the control plane serves). An older installer fell back
> silently to `1.0.0` on a failed lookup; a current one refuses an empty or
> malformed version before downloading anything (`MAJOR.MINOR.PATCH`, with an optional
> `-prerelease` and `+build`), reads the package's line of the signed
> `CHECKSUMS.txt` by its exact name, and refuses to install a version older
> than the agent already installed, by dpkg's own ordering, unless
> `--allow-downgrade` is given: an older agent may lack a fix or a refusal a
> newer one carries.

### Choosing what must be checked

`--verify MODES`, comma-separated, default `okms`. Every mode named must pass,
and **a mode that cannot run fails the install rather than being skipped**.

| Mode | The question | The authority |
|---|---|---|
| `okms` | did it arrive intact? | us |
| `reproducible` | is it what the source produces? | nobody |

`sigstore` is refused, before anything is downloaded: no oCCAM release is
published with a Sigstore bundle and the control plane serves none, so the
mode could only fail.

`reproducible` fetches the package's `.buildinfo`, which the control plane
serves beside it (`/agent/<version>/occam-agent_<version>_<arch>.buildinfo`, on a recent
control plane; any other name of that directory answers `403`), rebuilds
the package from the commit the `.buildinfo` names and compares byte for
byte. The sources are in the public `occam-transparency` repository
(`https://github.com/ovh/occam-transparency`), one commit per deployed
version: `OCCAM_SOURCE_DIR` is a clone of it checked out at the commit whose
`MANIFEST.json` names the `.buildinfo`'s `source-commit`. It needs git,
cargo, `dpkg-deb` and the matching rustc, and takes minutes - it is how you
audit a release, not how you install a hundred nodes. The same check by hand:

```bash
# one Linux machine, once, to check a release
curl -fsSLO "$OCCAM/agent/1.0.0/occam-agent_1.0.0_amd64.deb"
curl -fsSLO "$OCCAM/agent/1.0.0/occam-agent_1.0.0_amd64.buildinfo"
git clone https://github.com/ovh/occam-transparency
commit=$(sed -n 's/^source-commit: //p' occam-agent_1.0.0_amd64.buildinfo)
git -C occam-transparency checkout "$(git -C occam-transparency log --all --format=%H --grep "$commit" | head -1)"
occam-transparency/tools/verify-deb-reproducible.sh occam-agent_1.0.0_amd64.deb occam-agent_1.0.0_amd64.buildinfo
```

A deployment whose commit changed no source of the binaries still gets a
commit of its own there, naming its oCCAM commit, while the tag of that
measurement stays on the first commit that published it. A `.buildinfo`
whose commit no `MANIFEST.json` names was not published there, and the
script says so.

The `.buildinfo` is not covered by the signed `CHECKSUMS.txt`; it needs no
signature, since the rebuild either produces the served bytes from the
commit it names or does not. Check that the commit is one you expect. A
control plane that does not serve it yet: ask the operator for the
`.buildinfo` (`.build/agent-packages/<version>/` on the control-plane host).

A full rebuild after `cargo clean` has produced a byte-identical package -
**on one machine**, which says the build is repeatable rather than
reproducible until someone else rebuilds it.

> **None of these is what stops a substituted agent.** The measurement covers
> `OVMF, kernel, initrd, cmdline, VMSA`, and the agent ships in the initrd - an
> agent altered anywhere produces a launch measurement the whitelist does not
> carry, and enrolment fails with no signature involved (verified). These
> checks earn their place by failing early, on the node, with a readable
> message.

## 5. Confirm, and attach the policy if it is unsigned

```bash
# anywhere with the token
curl -s "$OCCAM/api/v1/enclaves?limit=20" -H "Authorization: Bearer $TOKEN" \
  | jq '.data[] | {id, node_id, status, policy_id, evaluated_policy_name}'
```

`enrolled`, moving to `verified` after the first successful attestation. A
heartbeat alone does **not** promote it - only `/v1/attest` does.
`evaluated_policy_name` names the policy that decided the last attestation,
attached or selected by measurement.

SDK: `client.list_enclaves()`. For the unsigned path, attach the policy now.
Nothing does it for you, and until you do every attestation of the enclave is
refused:

```bash
curl -X PUT "$OCCAM/api/v1/enclaves/$ENCLAVE/policy" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"policy_id":"'"$POLICY"'"}'
```

SDK: `client.set_enclave_policy(enclave_id, policy_id)`. From the next
attestation, a report that does not satisfy the policy is refused and no
result is issued. Verified: `fail` once a policy naming a previous image was
attached, `pass` once it named the running image.

An operator can do steps 2, 3 and this attachment in one idempotent command,
`provision-tenant.sh` (`--cp`, `--tenant`, `--region`, `--node-id`,
`--mrenclave`, `--source`, `--source-ref`, `--tcb-policy`, `--wait`), as the
deployment's administrator.

On the node, the agent's own view:

```bash
# inside the cVM
systemctl status occam-agent
journalctl -u occam-agent -n 50 --no-pager
```

## What the agent does, and in what order

1. Generates an **ephemeral P-256 keypair** from the OS CSPRNG. The private
   half stays in memory, in a zeroizing wrapper, and is never written to disk.
2. Builds a real **PKCS#10 certificate request** for `<node_id>`.
3. Asks `POST /v1/enroll/nonce` for an **enrolment nonce** - a new one for
   every attempt, renewal included.
4. Obtains a **hardware report** committing to the nonce, the CSR and the
   encryption key (binding v2 above).
5. Signs that same binding with its **enrolment credential**, when it was
   given one, and sends everything to
   `POST /v1/enroll`. The tenant is the credential's; the tenant it was
   installed for (`x-tenant-id`) is only checked against it. Until the
   cutover of 2026-12-01 the header named the tenant of an agent without a
   credential, for a tenant that did not require one; since then it is
   neither relayed nor read ([limitations](../reference/limitations.md)).

oCCAM then, **in this order**:

1. checks the nonce - issued by this deployment, at most 300 s old - then
   verifies the report through `verifier-svc`, and the binding; then spends
   the nonce, so the same enrolment cannot be submitted twice;
2. derives `node_id` from the verified TEE type, measurement and signer and
   the node name the agent sends (`OCCAM_NODE_ID`: the installer's
   `--node-id`, by default `occam-vm-<hostname>-<the first 12 characters of
   /etc/machine-id>`, `occam-openstack-...` on an OpenStack Nova guest);
   judges the credential -
   known, unrevoked, unexpired, your signature over it when your tenant signs,
   and the proof of possession over the binding the quote committed to -
   after the quote and never before, so an anonymous caller without a TEE
   makes the service do no work; resolves the tenant - the credential's; or,
   without one, the one named, which must exist and must not require a
   credential; or, only with auto-provisioning enabled and no tenant named,
   one derived from `(region, node_id)` with an empty whitelist - which needs
   a bootstrap token (below);
   **refuses a revoked node** (`OCCAM_ERR_010`): a node id whose enclave was
   revoked stays refused until an administrator calls
   `POST /api/v1/enclaves/{id}/reinstate` - see
   [Revoke an enclave](revoke-an-enclave.md#a-revoked-node-stays-refused);
3. **checks the measurement against the tenant's whitelist** (and, when the
   tenant requires it, the whitelist's signature), then against the
   credential's measurements when it names some;
4. re-issues a certificate if this node already has an enclave - on the
   same terms as a first enrolment: its credential (a reboot), never a header
   alone once the tenant requires one. The certificates the new one
   supersedes are revoked `superseded` once the agent has presented the new
   one, not at the re-issue, so an answer lost on the way leaves the agent
   its previous certificate; or
5. issues a first certificate and creates the enclave.

The credential's node is counted after the audit entry is stored and before
the certificate is signed, so an audit outage spends no slot of `max_nodes`.

**Step 3 before step 4** is what makes withdrawing a measurement stop a fleet
that is already running it: a node already enrolled is not re-issued a
certificate once its measurement is withdrawn (covered by the test
`a_withdrawn_measurement_stops_renewing`; the live observation is listed in
[Not yet available](#not-yet-available)). What has been verified is the other
half: a node whose measurement was never approved is refused before any
certificate exists.

The certificate is a real X.509 leaf: subject `CN=<enclave>,O=<tenant>`, SAN
`<enclave_id>.<tenant_id>`, signed by the tenant CA, which is signed by the
regional root - all built in `occam_shared::x509` and signed through OKMS, so
no private key enters the service. The agent presents leaf ‖ tenant CA ‖ root,
because the ingress holds only the regional roots (one, or two during a
root rotation's overlap), no tenant CA. Its lifetime is the
`cert_ttl_secs` of the governing policy, written into the certificate's own
`notAfter`: in a signed tenant, the signed policy the measurement selects, at
enrolment and at each re-issue; otherwise, on a re-issue, the policy **attached** to the enclave
(`enclaves.policy_id`). A first certificate in an unsigned tenant, or an
enclave no policy governs, gets the default, 4 h.
Both ends read the 30-minute renewal window from `occam_shared::cert_lifetime`. A re-issue is
audited as `cert.renewed` when the certificate was inside that window or the
enclave was `stale`, and as `cert.reissued` otherwise (a restarted agent). A
renewal is swapped in at the agent's next TLS handshake, with session
resumption disabled so the renewed certificate is the one presented -
verified: one new certificate per renewal, the previous one revoked
`superseded`, no re-enrolment.

## Intel TDX

The steps above apply to a TD, with the differences below. Verified on Intel
Xeon (Ubuntu 25.10), a TD enrolled and attesting through a deployed control
plane.

**1. Prepare the host so its TDs get a quote** (instead of step 1):

```bash
# TDX host, as root, with occam-sdk installed: Intel DCAP (QGS, QPL,
# registration agent), the platform registered with Intel, the QCNL, QGS and
# its watchdog, the kernel command line, swap off
sudo occam-host audit                  # read-only
sudo occam-host configure --dry-run    # the plan
sudo occam-host configure --yes
# the suite of Intel's repository follows the host's VERSION_CODENAME (resolute on
# 26.04, noble on 24.04 and on an interim release)
```

[Check and prepare a TEE server](check-and-prepare-a-server.md) says what
each step changes and the BIOS settings it needs. `occam-host scripts --out
DIR` writes the script it runs, `host-tdx.sh`, for running a step alone
(`sudo ./host-tdx.sh status`, `sudo ./host-tdx.sh qcnl --pccs URL`).

Expected: registration `PLATFORM_ESTABLISHMENT … passed`, `qgsd` active, and
`status` saying, per TD, whether QGS serves it. QGS listens on a Unix socket
by default; a TD's `quote-generation-socket` must name the transport
`qgs.conf` names (the SDK's `image-guest.sh` reads it from `/etc/qgs.conf`, as the operator's reference launcher `tdx-lab.sh` does).

The DCAP install refuses only a package it would remove or replace. It has
run end to end on a two-socket Xeon 6 host on Ubuntu 26.04.1 (Intel
publishes `noble` and `resolute`, not the interim releases; the script reads
the suite from the host's release): 13 new packages, none upgraded or
removed, the platform registered, `qgsd` active. Ubuntu 25.10 is out of
support since July 2026: a new TDX host runs 26.04.

The TD firmware of the profile `tdx-u2510-4c-8g` is Ubuntu 25.10's
`/usr/share/ovmf/OVMF.fd` of `ovmf 2025.02-8ubuntu3.2` (`83e3549c…d2be`,
published as `ubuntu-25.10-ovmf-2025.02-8ubuntu3.2`); a host with another
`ovmf` package installed takes the file from that version's `.deb`
([obtain and verify the firmware](obtain-and-verify-firmware.md#tdx-the-distributions-package)).
Ubuntu 26.04's `OVMF.fd` faults inside a TD: the profile's firmware is
checked by its SHA-256 before any launch, so use the file the profile names.

QGS stops producing quotes seven days after it starts: when its cached PCK
certificate expires it asks Intel PCS again with a zero PPID, which is
refused, and every TD's quote is then empty until `qgsd` restarts.
`configure` installs a watchdog timer that restarts `qgsd` when, and only
when, that refusal happens, and `host-tdx.sh status` flags it.

**2. Boot the TD by measured direct boot**, with the agent in its initrd and
an empty variable store - the reference procedure is
[Put the agent inside the measurement - On Intel TDX](measure-the-agent.md#on-intel-tdx)
(`tdx-lab.sh --fetch-image`, `build-measured-initrd.sh`,
`tdx-acpi-tables.sh`, `tdx-lab.sh --measured-boot`).

**3. Register the TD measurement the service computes** (instead of step 2):

```bash
# your machine, with OVMF.fd, the kernel, the initrd and the ACPI directory
# copied from the TDX host
python examples/onboard_tenant.py --cp "$OCCAM" \
    --client-secret-file client_secret --client-id "$CLIENT_ID" \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --policy tdx-prod --tee-type TDX \
    --ovmf OVMF.fd --memory 8G --acpi-dir acpi \
    --kernel vmlinuz-measured --initrd initrd-measured.img \
    --cmdline '<the -append string, exactly>'
```

This calls `POST /api/v1/enclaves/mrenclaves/compute?tee_type=TDX`, stores
the TD measurement `source = build`, and gives the policy
`tee_types: ["TDX"]`. To register the value read off the running TD instead
(`source = observed`), pass `--tee-type TDX --measurement <96 hex>` in place
of the build inputs.

**4. Install the agent with `--tee-type TDX`** and the TD's enrolment
credential (step 3b, issued for the TD measurement), on a normal boot of the
TD's disk (step 4's rule applies):

```bash
# inside the TD
# <region-name>: your oCCAM region, e.g. eu-west-gra
curl -sfL "$OCCAM/agent/install.sh" | sudo bash -s -- \
    --cp-endpoint "$OCCAM" --region <region-name> --tenant-id "$TENANT" \
    --tee-type TDX --enrolment-credential-file td.credential \
    --version <x.y.z> --signing-key-sha256 "$OCCAM_SIGNING_KEY_SHA256"
```

What differs from SEV-SNP:

- **The measurement is the TD measurement**, not the MRTD:
  `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` - firmware
  (MRTD), launch configuration (RTMR0: TD HOB, ACPI tables), kernel (RTMR1),
  command line and initrd (RTMR2); RTMR3 is left out, since the running TD
  may extend it. An MRTD alone on the whitelist matches nothing (refused
  `403 OCCAM_ERR_007`). The SDK computes the same value independently
  from a quote (`occam.tdx_measurement.td_measurement_from_quote`).
- **Computed from the image.** `/compute?tee_type=TDX` computes MRTD and
  RTMR0-2 from the OVMF, the memory, the kernel's Authenticode SHA-384, the
  initrd's SHA-384, the command line and the three ACPI digests
  (`occam_shared::tdx_launch`). Verified: the value it computed equalled
  the TD's quote, and the TD enrolled with its credential and attests under
  it. It assumes an empty variable store (no `NvVars` on the
  guest's ESP) and the ACPI tables of the host's own QEMU version; another
  QEMU, vCPU count, memory or device list is another measurement.
- **Boot measured, not from the disk.** A TD booted from its disk measures
  whatever kernel its boot loader picked, which its own unattended updates
  replace, so its measurement moves at the next reboot.
- **The TCB verdict is Intel's.** Only `UpToDate` and `SwHardeningNeeded`
  pass, whatever the policy; there is no operator floor over Intel's verdict.
  `UpToDate` has been verified, which `strict` accepts. A TD produces
  version 5 (TDX 1.5) after a TD-preserving update of its TDX module, or
  with a service TD bound; the verifier reads the first kind (tested on
  genuine published quotes, not yet on a TD run here), and the second stays
  refused.

Verified: `Enrollment complete`, then `Attestation passed`,
`tcb_status: UpToDate`, every minute. TDX for cVM (Confidential VM) images built
with `occam-image` is described in
[Build a cVM image](build-a-confidential-vm-image.md).

## If enrolment is refused

| Symptom | Cause | Fix |
|---|---|---|
| `403`, `OCCAM_ERR_007`, `Enclave measurement not approved` | The measurement is not on the tenant's enrolment whitelist, the image is not the one you registered - or, under gate 2, the whitelist no longer matches your signature. The `enrollment-svc` log says which: `MRENCLAVE not in tenant whitelist`, or `gate 2 refused this enrolment` | Check the encoding first: the whole 96 hex of the SHA-384 - a 64-hex SEV-SNP row registered by an older deployment matches nothing and must be registered again. Then check the guest is launched with exactly the vCPU count, type and command line you registered: each changes the digest. Under gate 2, read `signature_matches_current_set` and re-sign with `sign-whitelist.py sign-set`; if you did not change the set, someone else did |
| `400`, `OCCAM_ERR_001`, `Quote verification failed`, from an agent without an enrolment credential | **Since the cutover of 2026-12-01 the most likely cause**: every tenant requires a credential and the tenant the agent names (`--tenant-id`, `X-Tenant-Id`) is no longer read, so an enrolment without a credential falls on auto-provisioning, which is off (`OCCAM_ALLOW_AUTO_PROVISION` not set), and is refused before the quote is verified, not audited; the message does not say so. With auto-provisioning on: the bootstrap token is invalid, expired, lacks `exp` or `jti`, or was already spent. The agent exits 1: restarted every 5 s as a daemon, final under `--claim-once`, whose disks stay locked | Give the node its enrolment credential, which names the tenant (`--enrolment-credential-file`, or the image's `--enrolment-credential`); naming the tenant no longer admits anything. A bootstrap token is `<payload_b64url>.<HMAC-SHA256 hex>` under `OCCAM_BOOTSTRAP_HMAC_KEY`, over the payload `{"exp":<unix>,"jti":"<unique>"}`; `exp` is enforced and each `jti` opens **one** enrolment, so a token without both claims is refused - mint a new one. The token is not bound to a `node_id` |
| `403`, `OCCAM_ERR_017` at enrolment, renewal or attestation (the agent exits 77; at an attestation the record reads `policy_retired`; an older agent fails one attestation per interval until its renewal is refused) | The policy that governs this enclave is retired: the one attached to it, or every policy that lists the measurement of a new node. A retirement is one-way, so the agent is not restarted (`RestartPreventExitStatus=77`), and a disk-bound node powers off | Attach a policy in force to the enclave (`PUT /api/v1/enclaves/{id}/policy`), or list the measurement in a policy in force (and re-sign the set, for a signing tenant); then `systemctl restart occam-agent`, or boot the disk-bound node again |
| `OCCAM_ERR_010` at enrolment | The node id (TEE type, measurement, signer and the node name the agent sends) belongs to a revoked enclave: revocation is sticky to the node. The agent exits `79` on it and its unit does not restart it (an older agent exited 1 and was restarted about every 5 s, each attempt refused); its last line carries `refusal=enclave_revoked` | An administrator reinstates it with `POST /api/v1/enclaves/{id}/reinstate` (audited), then `systemctl restart occam-agent` - [Revoke an enclave](revoke-an-enclave.md#a-revoked-node-stays-refused); or enrol the machine as a new node, under another node id, with a valid enrolment credential |
| `400`, `OCCAM_ERR_014`, "enrolment needs a server nonce (POST /v1/enroll/nonce): this agent predates it" | The agent predates the enrolment nonce and sends none | Upgrade the agent: install the current `.deb`, or rebuild the measured image - which moves its measurement, so register the new one. There is no transition period |
| `400`, `OCCAM_ERR_014`, "the enrolment nonce has expired" (or "was not issued by this service", "is dated in the future", "is not 32 bytes") | More than 300 s between `POST /v1/enroll/nonce` and `POST /v1/enroll`, a clock more than 30 s apart, or a nonce from another deployment | The agent asks a new one on its next attempt; check the guest's clock if it recurs |
| `403`, `OCCAM_ERR_002`, "Enrolment nonce already spent: ask POST /v1/enroll/nonce for a new one" | The enrolment nonce was already spent: a replayed enrolment, or the retry of one whose answer was lost | A genuine agent asks a new nonce on its next attempt. Repeated from one source, treat it as a replay attempt |
| `503`, `OCCAM_ERR_016` | audit-svc could not store the enrolment's audit entry, so nothing was enrolled | Retry once audit-svc is back; while it is down no enrolment happens |
| `400`, `OCCAM_ERR_001`, `Quote verification failed`, with a credential | the report did not verify: bad chain or signature, binding mismatch, a report version outside 2 to 5, an `encryption_pubkey` that is empty or not a P-256 point; or the request names a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`), answered with a sentence that says so. A refusal of the platform's TCB is `OCCAM_ERR_008` and a verifier that cannot decide is `503`, not this code. A CSR that is not PKCS#10, or whose self-signature fails, is this code, with a message that starts `CSR refused:` and names the cause, answered before the enrolment nonce is spent, nothing audited and no node counted on the credential, at enrolment and renewal alike; an older service answers it `503 OCCAM_ERR_012` after the nonce is spent (the quote binds the CSR, so only a broken agent sends one) | Give the operator the time and the `request_id`; enrollment-svc's log line `Enrollment request failed` carries verifier-svc's answer |
| `400`, `OCCAM_ERR_008`, "The platform's TCB was refused: on Intel TDX, Intel's TCB status for this platform or its TDX module is neither UpToDate nor SwHardeningNeeded, or none could be obtained; on AMD SEV-SNP, the platform's TCB is below the operator's floor (OCCAM_SNP_MIN_TCB), or AMD revoked its VCEK. Update the platform's firmware, or ask the operator" | The platform's TCB, not its quote (an older service answered `OCCAM_ERR_001`) | Update the platform's firmware (BIOS, microcode, TDX module), or ask the operator; the unit restarts the agent every 5 s and each attempt is refused the same way until the firmware changes; under `--claim-once` it exits 1 and the measured boot stops |
| `503`, `OCCAM_ERR_012` at enrolment | verifier-svc could not decide: unreachable, collateral or a cache unreadable, an internal fault (an older service answered `400 OCCAM_ERR_001`) | Nothing in the guest: the agent retries (systemd restarts it; `--claim-once` exits 75) |
| `403`, `OCCAM_ERR_003`, "Tenant authorization failed" | The `--tenant-id` names no tenant (the same answer is given to a renewal whose quote derives another enclave than its certificate's) | Create the tenant first (administrator, or `provision-tenant.sh`), or correct `--tenant-id` |
| `400`, `OCCAM_ERR_014`, "The request names another tenant than its enrolment credential" | `--tenant-id` names one tenant and the enrolment credential belongs to another | Install with the `--tenant-id` the credential was issued for, or the credential issued for that tenant |
| `409`, `OCCAM_ERR_006`, `Node already enrolled` | Two first enrolments of the same node raced, and the database's unique constraint caught the second | Retry: a re-enrolment of an enrolled node is re-issued a certificate |
| Enrolled, then every **attestation** fails | Signed mode: no signed policy covers the measurement, or the set no longer verifies. Unsigned: the attached policy does not name this image | `GET /api/v1/enclaves/{id}/history` shows `passed: false` and `fail_reason`; an unsigned tenant's enclave with no policy attached reads "no policy applies to this enclave: attach one, or sign a policy set". See [Sign your policies](sign-your-policies.md#if-it-goes-wrong) |
| Report verification fails, the TEE looks fine | On TDX, a version-5 quote (TDX 1.5) whose body is not a TD report 1.5 (body type 3), or whose TD has a service TD bound, is refused, and Intel's verdict must be `UpToDate` or `SwHardeningNeeded`. (An `SGX` TEE type is refused as unknown: SGX is not supported) | TDX: version 4 and version 5 of body type 3 are read; a TD with a service TD bound stays refused. A platform Intel rates below `SwHardeningNeeded` needs Intel's update |
| "Unknown quote format" on real hardware | A report version the verifier does not accept. Versions up to 5 - which the EPYC 9135 emits - are accepted | Report the version the platform emits |
| `503` with `Retry-After` on the agent's calls | The service could not decide (its database unreachable for a revocation lookup, or a proxy it does not trust): not a verdict on the node | Nothing on the node; the agent retries. Tell the operator if it lasts |
| The agent stops and clears its identity | At least three consecutive `401`s over at least 300 s - a verdict, usually a revoked enclave - or a revocation received on its stream. It exits `1`, so systemd restarts it: a certificate revoked without its enclave is recovered by enrolling again; a revoked enclave's restart is refused `OCCAM_ERR_010`, exits `79` and stays stopped | Check whether the enclave was revoked (`GET /api/v1/enclaves/{id}`); a revoked node needs an administrator's reinstatement |

## Removing a node

```bash
# inside the cVM
curl -sfL "$OCCAM/agent/uninstall.sh" | sudo bash
```

**Uninstalling does not revoke the enclave.** Revoke it explicitly - see
[Revoke an enclave](revoke-an-enclave.md). Revocation is enforced on the mTLS
path within ten seconds and fails closed (verified). Nothing revokes a node
automatically unless its tenant opted in: an agent that stops heartbeating is
marked `stale` (after 300 s) and stays there, unless a tenant's opt-in
revocation of enclaves left stale too long revokes it
([Revoke an enclave](revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in)). Once revoked, the same node id is refused at its next
enrolment (`OCCAM_ERR_010`) until an administrator reinstates it; its agent
then exits `79`, which the unit does not restart.

## Security notes

- **A node never asserts its identity.** Its certificate is issued only after
  a hardware report, bound to a fresh server nonce, the CSR and the encryption
  key, appraises and its measurement is on your whitelist.
- **The whitelist is only as good as the measurement on it.** A value read
  off a running machine (`observed`), or one covering the firmware only, says
  nothing about the agent; register values computed from the image
  (`source = build`) by measured direct boot.
- **No private key enters the service.** Certificates are signed by your
  tenant CA through OKMS; the agent's key stays in its memory, never on disk.
- **`curl | sudo bash` is a trust decision.** Pin the signing key, name the
  version, and read the installer before you run it.
- **Gate 2 makes a whitelist change visible.** A measurement added behind
  your back breaks your signature and refuses every enrolment - the refusal is
  the alarm.

## Go further

- [Put the agent inside the measurement](measure-the-agent.md)
- [Sign your policies](sign-your-policies.md)
- [Define an attestation policy](define-an-attestation-policy.md)
- [Revoke an enclave](revoke-an-enclave.md)
- [The Python SDK kit](../../sdk-python/README.md) - the same calls from Python
- Enrollment flow - the
  message-level detail and the KMS key layout
- [API reference](../reference/api-reference.md) - `POST /v1/enroll/nonce`,
  `POST /v1/enroll`, `/api/v1/enclaves/mrenclaves`

## Not yet available

- **A withdrawn measurement stopping a running node's renewal, verified on a
  deployment.** Covered by the server test
  `a_withdrawn_measurement_stops_renewing`; not yet verified by withdrawing
  a measurement on a live tenant and watching the next renewal fail - try it
  on a test tenant before relying on it.
- **The installer's refusal on a measured boot from an older initrd.** The
  refusal has been verified on a measured-boot guest (the served installer
  and the package's `preinst` each refused, nothing changed); an initrd
  built by an older release writes no marker and is not recognised.
  [Known gaps 10](../../as-built/known-gaps.md#10---dpkg-and-measured-boot-both-place-the-agent-binary).
- **Sigstore-signed agent releases.** No release is published with a
  Sigstore bundle, and the installer refuses `--verify sigstore`.
  `--verify reproducible` has reproduced a package on one machine only,
  which shows a repeatable build until someone else rebuilds it.
- **Intel TDX in production shape.** One host and a few TDs: weeks of
  operation and a second machine are not verified (a TD's certificate
  renews in place, one row per renewal); the QCNL points at Intel PCS
  directly, which Intel accepts for testing only (production needs a PCCS,
  with an Intel PCS subscription key); no TDX disk-bound node, no TDX with a
  GPU. The decision plane runs on AMD SEV-SNP only, by design: it attests
  TDX nodes like SEV-SNP ones. See the
  [TEE support matrix](../reference/tee-support-matrix.md).
- **The agent surviving a burst of `401`s, verified on a deployment.** The
  agent waits 300 s of `401`s before giving up: tested, not provocable on a
  deployed service. The other half, api-gw answering `503` rather than
  `401` when it cannot decide, has been verified: with the database fenced
  for three minutes, an agent was answered `503`, backed off, then attested
  again without enrolling.
- **Intel SGX** is not supported.
