---
title: "Bind a node's disk to its attestation"
excerpt: "A node whose /data volume opens only after it has proven what it booted, with the disk key split between oCCAM and your own releaser: build, measure, provision, boot, check, rotate, revoke"
updated: 2026-11-11
status: built
---

# Bind a node's disk to its attestation

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

**Purpose.** Give an SEV-SNP node a `/data` volume that only a guest which
booted the image you approved, on genuine hardware, under the policy set you
signed, can open. Neither oCCAM nor the host ever holds the disk key whole.

> **Status: built.** Everything below is built, deployed and observed on
> an AMD EPYC 9135 Turin: `disk-bound-check.sh`,
> seven criteria, **10 passed, 0 failed**, its releaser pinning
> decision-plane guests that all run one measurement, the node enrolling
> with its own enrolment credential; `check-disk-bound-reproducible.sh`
> **8/8**; a policy requiring the measured root passed the node and refused an
> image registered without one. This is an **opt-in reference procedure**
> built from the deployment's SNP scripts: it binds one node built by
> `build-disk-bound-guest.sh`. To turn your own Ubuntu image into a
> cVM (Confidential VM) with an encrypted root and `/data`, use
> [Build a cVM image](build-a-confidential-vm-image.md), the
> customer tool that grew out of it. What is missing is listed in
> [Not yet available](#not-yet-available).

The design, step by step, is [Architecture §3.10](../reference/architecture.md).
The same procedure written around the SDK calls is the kit page
[Bind a node's disk](../../sdk-python/09-bind-a-node-disk.md).

## What you get

```text
 you (tenant)                    oCCAM                     the node's guest (measured)
 ------------                    -----                     ---------------------------
 approve the image  -----------> whitelist, source=build   /init verifies the WHOLE root
   (the service computes it)                                (dm-verity) before any key
 sign the policy set ----------> your signed set decides   occam-agent --claim-once:
 split the disk key 2-of-2 ----> held share (is_share)       attests, claims disk-data
   kept share -> YOUR releaser   releases held, wrapped --->  from oCCAM
 your releaser: a verdict signed by a measured decision-plane
   guest, about THIS measurement, under YOUR set  -------->   and from your releaser,
   wraps your share to the key the quote commits to           wrapped to its quote-bound key
                                                              XOR -> LUKS2 key -> /data
```

Every property below marked ● is one of the criteria of
`disk-bound-check.sh` ([step 5](#5-check-the-node-against-the-seven-criteria)),
observed passing.

- **The root is in the measurement.** The root filesystem is a read-only ext4
  image with a dm-verity hash tree; its root hash is the `roothash=` token of
  the **measured** kernel command line, so the launch measurement covers every
  byte of the root. The guest's `/init` reads it from `/proc/cmdline`, halts
  unless there is exactly one token of 64 lowercase hex characters, and runs
  `veritysetup verify` over the **whole** root before asking for any key,
  because dm-verity alone checks blocks only as they are read. ● One byte of
  the root changed on the host is refused before any key is asked for.
- **`/data` is formatted inside the guest**: LUKS2 with `--integrity
  hmac-sha256`, formatted with the released key on the first boot, so the key
  never exists on the host. ● Later boots reopen it without reformatting.
- **Both shares are needed.** oCCAM releases its share only after the node's
  attestation passes under your signed policy, wrapped to the encryption key
  the node's quote commits to; your releaser does the same with yours, and
  only for a verdict signed by the attested decision plane. ● With your
  releaser down the node gets no key; ● another measurement gets no key.
- **You revoke the node yourself**, with your key. ● After you re-sign the
  node's policy to cover nothing that can boot, it gets no key; restored, it
  boots. The operator cannot undo a revocation made with your key.
- **The key rotates without losing the data.** ● The next boot re-keys
  `/data` and the volume keeps its records.
- **The image builds the same twice.** Two builds from the same inputs give
  the same root image, root hash, initramfs and measurement (8/8).

## Before you start

| You need | Why | How to get it |
|---|---|---|
| A tenant with **signed policies**, its key (`tenant.pem`, with its password file) and its definitions file (`policies.json`) | the node's policy is added to *your* file and the whole set re-signed with *your* key | [Sign your policies](sign-your-policies.md) |
| An OAuth client of your tenant (`client_credentials`) and its secret in a file | the provisioning tool authenticates as you | [Install and authenticate](../../sdk-python/02-install-and-authenticate.md) |
| The **attested decision plane** running and routed to | your releaser accepts only a verdict signed by a key a measured decision-plane guest proves it holds | [Verify the decision plane](verify-the-decision-plane.md) |
| An **SEV-SNP host** with the deployment checked out at `/opt/occam` and the AmdSev OVMF | the scripts build, measure and launch the node there | `sudo ./build-amdsev-ovmf.sh` (RELEASE by default; it ends with `publishable: yes (RELEASE)`) |
| GNU cpio 2.13 or later, `cryptsetup-bin`, `e2fsprogs`, `zstd`, a static busybox (`busybox-static`) | the build makes a reproducible initramfs and filesystem images | the distribution's packages; the build names a missing one |
| `/opt/snp-measure`: a Python with `sev-snp-measure` and `cryptography` | the measurement is computed by a tool that is not oCCAM's | a virtualenv at that path |
| The deployment's **agent guest** running (`sudo ./snp-lab.sh --measured-boot --keep`, at `192.168.100.2`) | `build-disk-bound-guest.sh` copies the kernel and the agent configuration (control-plane endpoint, region, tenant) from it, and the agent binary from `/opt/occam/target/release` | started by whoever operates the SNP host |

Every block below runs as root from `/opt/occam` on the SNP host, except the
provisioning, which runs wherever your tenant key is. In the observed runs the
tool ran on the SNP host with the key copied there; a customer's key must
never be on a machine the operator controls.

## 1. Build the node

```bash
# SNP host, as root, with the reference agent guest running
cd /opt/occam
export OVMF=/opt/AMDSEV/ovmf/Build/AmdSev/RELEASE_GCC/FV/OVMF.fd
sudo ./build-disk-bound-guest.sh --share-releaser http://192.168.100.1:8099 --dns <DNS server the node uses> \
    --split-signer <your tenant key's thumbprint>
```

| Option | Required | Meaning |
|---|---|---|
| `--share-releaser URL` | yes | **your** releaser as the node reaches it. It is written into the measured initramfs: moving the releaser means rebuilding |
| `--dns IP` | yes | the resolver the node's agent uses to find the control plane |
| `--split-signer THUMBPRINT` | recommended | the RFC 7638 thumbprint of your tenant key (`occam-keys show`). It is measured, and the node then takes its disk key only as your signed value for its name, which `provision-disk-bound-node.py` writes (rotation included): oCCAM, which holds one share, cannot change the key by changing its share. Without it the node recombines an unsigned key, and the build says so |
| `--guest-cidr CIDR` | no | the node's address, default `192.168.100.20/24`; `.1` to `.12` are refused (the bridge, the agent guest and the decision-plane guests) |
| `--gateway IP` | no | default `192.168.100.1` |
| `--node-id ID`, `--claim-tries N`, `--bins DIR` | no | the node id (measured), how many times the initramfs retries a transient refusal (default 5), where the agent binary is taken from (default `/opt/occam/target/release`) |

**Expected output.** The build ends with `Built`, then the kernel, the
initramfs, the archive's SHA-256, the root hash and the command line. It writes
into `/opt/AMDSEV`:

| File | What it is |
|---|---|
| `disk-bound-root.img`, `disk-bound-root.verity` | the read-only root filesystem and its dm-verity hash tree |
| `disk-bound-vmlinuz` | the kernel, copied from the agent guest |
| `disk-bound-initrd.img` | the measured initramfs: busybox, the device-mapper modules, `cryptsetup`/`veritysetup`/`mke2fs`, `occam-agent`, `disk-bound-init.sh` as `/init`, and the node's configuration |
| `disk-bound.env` | what the launcher and the provisioning tool read: `DB_KERNEL`, `DB_INITRD`, `DB_APPEND` (the measured command line, ending in `roothash=<root hash>`), `DB_ROOT_HASH`, `DB_TENANT` |

The data volume is **not** built here: the node formats it itself at first
boot, with the released key.

## 2. Compute its measurement

```bash
# SNP host, as root
cd /opt/occam
sudo OVMF=$OVMF ./disk-bound-guest.sh --measure
```

**Expected output:** the 96-hex launch measurement those artefacts produce,
computed by `sev-snp-measure` - not by oCCAM's code. Keep it: step 3 has the
service compute the same value with its own code and stops unless the two
agree. `disk-bound-guest.sh` defaults `OVMF` to
`/opt/AMDSEV/usr/local/share/qemu/OVMF.fd`, which is not the AmdSev RELEASE
build the node is measured with: always set it. It refuses to measure or boot an
image whose command line does not carry `roothash=$DB_ROOT_HASH` (an image
built by an older build script): rebuild it.

## 3. Provision it: whitelist, policy, disk key

`provision-disk-bound-node.py` does every call through the Python SDK
(`OccamClient`, `occam.tenant_signing`, `occam.secret_split`). Run it where
your tenant key is, the SDK installed (the file alone is enough),
authenticated as your own OAuth client:

```bash
# the machine that holds your tenant key, with OVMF.fd, the kernel, the initramfs
# and a copy of disk-bound.env whose DB_KERNEL/DB_INITRD name the local copies
OCCAM=https://<domain>
python provision-disk-bound-node.py --tenant <tenant-uuid> \
    --measurement <96 hex from step 2> \
    --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policy-file policies.json \
    --key-dir ~/.occam/disk-shares \
    --issue-credential disk-bound-enrolment.credential \
    --ovmf OVMF.fd --image-env disk-bound.env [--require-measured-root]
```

| Option | Default | Meaning |
|---|---|---|
| `--tenant UUID` | required | your tenant. An OAuth client is bound to one tenant and the service ignores `tenant_id` from it, but your signatures cover the tenant, so it is required |
| `--measurement HEX` | required (not with `--rotate-key`, `--finalize-rotation`, `--revoke-node`) | the 96 hex of step 2 |
| `--cp URL`, `--client-secret-file F`, `--client-id ID` | `https://$OCCAM_DOMAIN`, -, `occam-automation` | the control plane and your OAuth client (`client_credentials`) |
| `--key PEM`, `--policy-file JSON` | `<key-dir>/<tenant>.pem`, `<key-dir>/<tenant>-policies.json` | your tenant key and policy definitions file |
| `--key-password-file F` / `--key-password-env VAR` | - | the key's password: the first line of a `0600` file (preferred), or an environment variable; the tool refuses both together |
| `--key-dir DIR` | `/root/occam-tenant-keys` | where your share (`disk-data.kept`) is written |
| `--ovmf F`, `--image-env F` | `$OVMF`, `/opt/AMDSEV/disk-bound.env` | the firmware and the build's description |
| `--vcpus N`, `--vcpu-type T` | `2`, `EPYC-v4` | as `disk-bound-guest.sh` launches the node |
| `--policy-name N`, `--secret-name N` | `disk-bound-node`, `disk-data` | the names written in your set and secret store |
| `--require-measured-root` | off | the node's policy also requires the measured root ([below](#a-measured-root-optional)) |
| `--replace-measurement` | off | for a rebuilt image ([below](#a-rebuilt-image)) |
| `--issue-credential FILE`, `--credential-lifetime`, `--replace-credential` | -, `30d` (365 days at most), off | the node's **enrolment credential**, which a new tenant requires (every tenant from 2026-12-01): scoped to this measurement, one node, signed with your key, written to `FILE` (`0600`) and `FILE.meta`; `--replace-credential` revokes the one `FILE.meta` named before ([step 4](#4-start-your-releaser-and-boot-the-node)) |
| `--rotate-key`, `--finalize-rotation`, `--revoke-node` | - | [Rotate the disk key](#rotate-the-disk-key), [Revoke the node](#revoke-the-node) |

Without `--client-secret-file`, the tool authenticates with the deployment's
administrator credentials from `.env` (`--env`) - an operator's
route, not a tenant's.

What it does, in the order that refuses least:

1. **Whitelist.** The tool sends the image's OVMF, the SHA-256 of its kernel
   and initramfs, its command line and vCPUs to
   `POST /api/v1/enclaves/mrenclaves/compute`; the **service** computes the
   launch digest and records it with `source = build`. The tool stops unless
   that equals your `--measurement` - two implementations that share no code.
   **⚠** On a mismatch the compute call has already approved the service's
   value, because the route computes and approves in one step; the tool
   writes nothing further and names that row (and its `added` flag) so that
   you can remove it. If the tenant requires gate 2, the whitelist is
   re-signed with your key. The image's `DB_ROOT_HASH` goes with the call as
   `root_hash`: the service checks that the command line carries exactly
   `roothash=<it>` and records it on the row.
2. **Policy.** A policy named `disk-bound-node` (`--policy-name`) covering the
   whole 96-hex measurement, with `require_split_secret: true`, is
   added to your definition file and created or updated in the service. Your
   digests are compared with the ones the service computes over its rows, and
   only then is the whole set signed and submitted at the next epoch. Between
   the new row and the new signature your attestations are refused for a few
   seconds - the switch working.
3. **Disk key.** 32 random bytes, split 2-of-2 by `occam.secret_split`:
   oCCAM's share stored as the secret `disk-data` (`--secret-name`,
   `is_share`, bound to that policy), yours written to
   `<key-dir>/disk-data.kept` (`0600`) for your releaser. The whole key
   exists only in the tool's memory. An existing `disk-data` is left as it is.

With `--issue-credential FILE`, between the policy and the disk key, the tool
also issues the node its **enrolment credential**. A new tenant
requires one (an older tenant once it turns the requirement on,
every tenant from 2026-12-01): without it the node's enrolment is refused and
`/data` stays locked. It is scoped to this measurement and to one node (the node's
reboots are the same node, a rebuild is another), so a rebuild needs a new one:
`--issue-credential` again, with `--replace-credential` to revoke the previous
one. It is a secret: carry it to the SNP host as step 4 says.

**Expected output.** One line per step - `the service computed the same …
as sev-snp-measure (covers …)`, `policy 'disk-bound-node' created` (or `now
covers …`), the signed and stored digest of every policy side by side with
`same`, `policy set re-signed: epoch N, M policies` - and, last, the releaser
command with your policy signer's thumbprint (`--policy-signer`), the epoch
(`--min-set-epoch`) and `--key-dir` when yours is not the default: the pins
your releaser needs in step 4.

### A rebuilt image

Any rebuild moves the measurement - a changed agent, script, kernel, setting,
or even a comment in a crate the agent is built from. Run step 2 again, then
the tool with the new value and `--replace-measurement` (without it the tool
refuses to touch a policy that covers another measurement), and restart your
releaser with the new epoch. The tool also withdraws the replaced value from
your enrolment whitelist when no other policy of your file lists it, and
re-signs the whitelist (observed). It revokes nothing: an enclave still running the old image keeps
its certificate until its renewal, which the re-signed policy refuses.

A node registered before the full-length measurement change
(a 64-hex value in its policy) matches nothing any more: provision it again
the same way, with the 96-hex value and `--replace-measurement`, then withdraw
the old row with `examples/withdraw_measurement.py`
([the cutover](../../sdk-python/03-enrol-your-enclave.md#after-the-full-length-cutover)).

## 4. Start your releaser and boot the node

First put the node's enrolment credential where the launcher reads it: the
`FILE` and `FILE.meta` of step 3 on the SNP host as
`/opt/AMDSEV/disk-bound-enrolment.credential` and
`/opt/AMDSEV/disk-bound-enrolment.credential.meta` (`0600`), the path
`disk-bound-check.sh` boots with too (`disk-bound-guest.sh
--enrolment-credential FILE` names another). `disk-bound-guest.sh` attaches it
as a fourth, read-only drive, outside the measurement, and refuses one that
has expired or is scoped to another measurement; with none it warns, and the
node enrols without a credential, which a tenant that requires one refuses.

```bash
# SNP host, as root - your releaser runs here in this layout
cd /opt/occam
sudo OVMF=$OVMF ./disk-bound-releaser.sh start --policy-signer <thumbprint> --min-set-epoch <epoch> --key-dir <your --key-dir>
sudo OVMF=$OVMF ./disk-bound-guest.sh
```

`disk-bound-releaser.sh start` computes the node's measurement rather than
asking for it (recomputed from the artefacts), and decides which decision
plane it trusts. By default (written and tested, not yet run on
hardware) it follows the signed release log: it passes the share releaser
`--release-key` (the release key the host's checkout carries),
`--release-log` (the address the host's configuration names) and
`--release-log-state`, pins no decision-plane measurement, and so accepts a
later deployment's decision plane once its release statement is published,
with no restart. The decision plane in service must be named by the
published log, or the releaser refuses to start. `--pin-reports` also pins,
by value, every decision-plane guest's measurement read from the reports
`decision-plane-guest.sh` saved after checking them (all guests run one
measurement): what the observed runs below did, pinning alone, and what the
operator's own sequence passes right after a deployment, before that
deployment's statement exists. `--pin-reports --no-release-log` pins
alone, as before. It runs the SDK's share releaser (`occam.share_releaser`,
also `share-releaser.py`) with `--signer-evidence`, listening on
`192.168.100.1:8099` (the `LISTEN` environment variable changes it). It reads
your share from `--key-dir` (default `/root/occam-tenant-keys`) **on the SNP
host**: pass the one you provisioned with, and if you provisioned on another
machine, put the `.kept` files the tool wrote (`disk-data.kept`, and
`disk-data-next.kept` during a rotation) in that directory first, `0600` -
on a host the operator controls, which is what *Security notes* below says
about the observed runs. `disk-bound-releaser.sh stop` stops it and `log` shows
its log (`/opt/AMDSEV/share-releaser.log`).

The releaser answers only with your share **wrapped** to the key the node's
quote commits to, only for a verdict signed by a pinned decision-plane guest
about this node's measurement under a policy set signed by your key at
`--min-set-epoch` or later, and only to a token carrying a nonce it issued at
`GET /nonce` and has not yet spent. **`start` fails** unless its log says
"signer evidence verified" and "requiring a nonce". The node's agent asks for
one nonce per secret and attests with it; each release is logged as
`released 'disk-data' to enclave … wrapped to its quote-bound key`.

**Every rebuild of the decision plane moves its measurement**: restart your
releaser after it, or it refuses every verdict and the node stays locked.

**Expected output.** A boot that reached its root ends, in
`/opt/AMDSEV/disk-bound-console.log`, with `/data holds N boot record(s)`; the
first boot prints `first boot: /data has no LUKS header - formatting it with
the released key`, later ones `/data unlocked (current key)`.

**A new disk key needs an empty `/data`.** The host keeps the data volume,
`/opt/AMDSEV/disk-bound-data.img`, across boots and rebuilds;
`disk-bound-guest.sh` creates it once and never touches it again. A node
provisioned under a **new** disk key - a new tenant, or a re-provision after
the old `disk-data` secret or its kept share was lost - is released a key that
cannot open the volume formatted under the old one, and its boot stops with
`the released key does not open /data: another key, or a header changed on the
host`. That refusal is correct. Wipe the volume first, with the node stopped:

```bash
# SNP host, as root
cd /opt/occam
sudo ./disk-bound-guest.sh --stop               # if it runs; --wipe-data refuses a running guest
sudo OVMF=$OVMF ./disk-bound-guest.sh --wipe-data
```

**Wiping destroys everything on `/data`**: the next boot formats a new volume
with the released key. Do not wipe for a rotation ([Rotate the disk key](#rotate-the-disk-key)) or for a
`--replace-measurement` re-provision: those keep the disk key, or re-key the
volume's slot, and the volume keeps its records.

## 5. Check the node against the seven criteria

```bash
# SNP host, as root - on a node you may revoke and re-key: criteria 6 and 7 do both
cd /opt/occam
sudo OVMF=$OVMF ./disk-bound-check.sh --policy-signer <thumbprint> --min-set-epoch <epoch> \
    --cp "$OCCAM" --client-secret-file <client_secret> --client-id <your client id> --key <tenant.pem> \
    --key-password-file <tenant.pass> --policy-file <policies.json> --key-dir <your --key-dir> | tee disk-bound-check.log
```

`--policy-signer` and `--min-set-epoch` are required. `--cp`,
`--client-secret-file`, `--client-id`, `--key`, `--key-password-file`,
`--policy-file` and `--key-dir` are passed to every provisioning call the check
makes (criteria 6 and 7), and `--key-dir` to the releaser too; without them the
check uses the operator's default layout and fails criteria 6 and 7 on a
missing `<tenant>.pem`. Every provisioning call is logged to
`/opt/AMDSEV/disk-bound-provision.log`, and a failed criterion quotes the
tool's own refusal. The check runs for minutes: `tee` it.

**Expected output:** a `PASS` or `FAIL` line per check, then `N passed, M
failed`; exit 0 only when nothing failed. The node is left stopped.

| # | Criterion | Observed |
|---|---|---|
| 1 | The node boots; `/data` opens only after both shares are released | ● |
| 2 | A second boot reopens the same volume: one more boot record, no format | ● |
| 3 | The same image with one byte more on the command line - another measurement - gets no key | ● |
| 4 | One byte of the root changed on the host: dm-verity refuses it before any key | ● |
| 5 | Your releaser down: no key; up again: the next boot passes | ● |
| 6 | You revoke the node by re-signing its policy to cover nothing that can boot: no key; restored, it boots | ● |
| 7 | You rotate the disk key: the next boot re-keys `/data`, and once finalised it opens with the new key alone, its records kept | ● |

**10 passed, 0 failed** on an AMD EPYC 9135 Turin, from a fresh install
with a tenant OAuth client and an encrypted tenant key, under a policy
requiring the measured root, and again after later deploys. Ten
`PASS` lines for seven criteria: criteria 5, 6 and 7 each check two things.

## Rotate the disk key

The node's measured configuration already names the next key as an
**optional** secret - `disk-data-next?=/run/occam/secrets/disk-data-next` in
`OCCAM_SECRETS`, the `name?=path` form the agent accepts - so a rotation
changes no measurement, no policy and no image.

```bash
# where your tenant key and shares are: 1. a next key, split 2-of-2 -
# oCCAM's share stored as disk-data-next, yours written as disk-data-next.kept
AUTH="--cp $OCCAM --client-secret-file client_secret --client-id <your client id> --key tenant.pem --key-password-file tenant.pass --policy-file policies.json --key-dir ~/.occam/disk-shares"
python provision-disk-bound-node.py --tenant <tenant-uuid> $AUTH --rotate-key

# SNP host, as root: 2. restart your releaser, so it serves disk-data and disk-data-next
# (disk-data-next.kept from step 1 in its --key-dir)
sudo OVMF=$OVMF ./disk-bound-releaser.sh start --policy-signer <thumbprint> --min-set-epoch <epoch> --key-dir <your --key-dir>
# 3. boot the node: it re-keys /data
sudo ./disk-bound-guest.sh --stop
sudo OVMF=$OVMF ./disk-bound-guest.sh

# where your tenant key is: 4. the next key becomes the current one for both holders; disk-data-next is deleted
python provision-disk-bound-node.py --tenant <tenant-uuid> $AUTH --finalize-rotation

# SNP host, as root: 5. restart your releaser, which now serves the new disk-data only
# (the disk-data.kept step 4 wrote in its --key-dir)
sudo OVMF=$OVMF ./disk-bound-releaser.sh start --policy-signer <thumbprint> --min-set-epoch <epoch> --key-dir <your --key-dir>
```

A rotation signs nothing, but the tool still requires the key and the
definitions file.

On the boot of step 3 the node's `/init` opens `/data` with the current key,
adds the next one, proves it opens, removes the current one and proves it no
longer opens; the console says `/data re-keyed: the next key opens it and the
previous one no longer does`. Any of those steps failing powers the node off.
After step 5 the boot says `/data unlocked (current key)`. ● Criterion 7.

`--rotate-key` refuses before the node is provisioned and while a rotation
is open; `--finalize-rotation` refuses
unless `disk-data-next` exists in oCCAM and both next shares are on your
machine. Between steps 1 and 4 **your machine holds both shares of the next
key** - oCCAM's is kept (`0600`) for step 4. It is your own key on your own
machine, which is why that machine must not be one oCCAM runs on.

## Revoke the node

```bash
# where your tenant key is ($AUTH as in the rotation above; no --measurement)
python provision-disk-bound-node.py --tenant <tenant-uuid> $AUTH --revoke-node
```

The node's policy is replaced by one covering the sentinel `00…00` (an API
whitelist may not be empty, and no launch digest is all zeros), and the whole
set re-signed with your key: no attestation of that image passes under your
set, and neither share is released. The whitelist is left as it is. The
operator cannot undo it without your key. **Restore** the node with a normal
run (step 3) and `--replace-measurement`. ● Criterion 6.

oCCAM's own enclave revocation is a different, operator-side tool: a revoked
node id is refused at enrolment (`OCCAM_ERR_010`) until an administrator
reinstates it ([Revoke an enclave](revoke-an-enclave.md#a-revoked-node-stays-refused)).
The node id is derived from the TEE type, the measurement, the signer and the
node name the agent sends, and the disk-bound node's is measured (`--node-id`
of the build, `OCCAM_NODE_ID` in its initramfs), so
this holds for it as `disk-bound-guest.sh` launches it, with no SEV-SNP ID
block (one would give it another signer, so another node id). Only the
revocation above is one the operator cannot undo.

## Check that the image is reproducible

A measurement you name in a policy is worth something only if the image can be
rebuilt from its sources and give that number back.

```bash
# SNP host, as root, with the reference agent guest running
cd /opt/occam
sudo -E OVMF=$OVMF ./check-disk-bound-reproducible.sh
```

It builds the node twice from the same inputs and once with the node id
changed, and requires the root image, the verity root hash, the measured
initramfs and the launch measurement to agree between the first two and **all
four** to differ in the third. **Expected output:** 8 checks, each `PASS` -
observed 8/8 on RELEASE firmware. The build zeroes every inode and
superblock time of the root image with one `debugfs` pass, stages on
`/dev/shm`, and requires `cpio --reproducible`.

## A measured root (optional)

Off by default; observed both ways: `disk-bound-check.sh` 10 passed, 0 failed
under a policy with `require_measured_root`, and an image registered
without a root hash refused under such a policy.

- **At registration.** `provision-disk-bound-node.py` sends
  `DB_ROOT_HASH` as `root_hash` to `POST /enclaves/mrenclaves/compute`. The
  service requires a kernel and exactly one `roothash=<root_hash>` token on the
  command line it measures, or answers 400 and stores nothing. It then records
  `root_hash` on the whitelist row under a MAC that covers it (gate 1, scheme
  2 for a row registered before the full-length measurement change, scheme 3
  since), and `covers` reads `OVMF, kernel, initrd, cmdline, VMSA, root filesystem
  (dm-verity)`.
- **In the policy.** With `--require-measured-root` the tool writes
  `"require_measured_root": true` into the node's policy and signs it. An
  attestation then passes only if the tenant's whitelist row for the quote's
  measurement records a root hash that verifies under gate 1; otherwise it
  fails with `the measurement's root filesystem was not established as
  dm-verity-measured at registration`. See
  [Define an attestation policy](define-an-attestation-policy.md).
- **What the service checks** is the command line, which it is sent byte for
  byte. It is sent only the initramfs's SHA-256, so it does **not** check that
  the initramfs enforces dm-verity with that hash: this repository's `/init`
  does, and the measurement pins that `/init`, but an image whose init ignored
  the token would be recorded the same way.

## Errors and refusals

### When the boot stops

The node powers off on any failure. Its reason is the last
`occam-init: FATAL:` (initramfs) or `occam-root: FATAL:` (running root) line of
`/opt/AMDSEV/disk-bound-console.log`.

| Console line | Cause | What to do |
|---|---|---|
| `the disk key was not released after N attempts: /data stays locked` | no key: your releaser stopped or refusing (● criterion 5), a measurement no signed policy covers (● criterion 3), the node revoked by your signature (● criterion 6), or the control plane unreachable | `disk-bound-releaser.sh log` first (each refusal is logged with its reason, table below); then the enclave's `fail_reason` |
| `occam-agent --claim-once exited N: not a transient failure, not retrying` | a final refusal, typically at enrolment (a measurement off your whitelist, a revoked node id); **79**: the enrolment credential was refused, or none was given and your tenant requires one - or the node id is revoked (`OCCAM_ERR_010`, the agent's line carrying `refusal=enclave_revoked`) | read the agent's lines above it; [Enroll a TEE node](enroll-a-tee-node.md#if-enrolment-is-refused); for 79, a credential for this measurement ([step 3](#3-provision-it-whitelist-policy-disk-key)), in place ([step 4](#4-start-your-releaser-and-boot-the-node)) |
| `/dev/vdd is not a tar archive: the credentials disk is unusable`, `the credentials disk holds '…', not enrolment.credential alone`, `enrolment.credential on /dev/vdd is empty` (or `is not a regular file`) | the fourth drive is not what `disk-bound-guest.sh` writes from the credential file | launch with `disk-bound-guest.sh`, the credential file in place |
| `occam-agent exited N times within an hour; this node does not run without it`, `occam-agent exited 77: …`, `occam-agent exited 79: …` (the running root's) | after `switch_root` the node's PID 1 restarts a dead agent, which enrols again, up to 5 times (an hour alive clears the count; ● observed: the node's enclave revoked and reinstated, its agent exiting, restarted and enrolled again, the node not rebooted); it powers the node off at the 6th exit, and at once on 77 (the policy retired) or 79 (the credential refused, or the node revoked, `OCCAM_ERR_010`) | read the agent's lines above it; for 77 a policy that lists this measurement, for 79 a credential for it, or the node reinstated by an administrator; then boot again |
| `dm-verity refused the root against <hash> (full check, before any key): it is not the root this image was built with` | `disk-bound-root.img` or its hash tree changed on the host (● criterion 4) | restore the build's files, or rebuild and re-provision |
| `the command line carries N roothash= tokens; exactly one is required: this boot binds no root` (and `roothash= is not lowercase hexadecimal` / `is N characters, not 64`) | the node was launched with a command line other than `DB_APPEND` | launch with `disk-bound-guest.sh`, which passes it |
| `the released key does not open /data: another key, or a header changed on the host` | the key released is not the one `/data` was formatted with: the node was provisioned under a new disk key (a new tenant, or a re-provision after the old key was lost) while the host kept the old volume - or the host changed the LUKS2 header | if the key is new on purpose, wipe the volume, which **destroys its data** ([step 4](#4-start-your-releaser-and-boot-the-node)). Otherwise do not wipe: find out what changed the header |
| `luksAddKey of the next key failed; …`, `the next key was added and does not open /data: …`, `the previous key still opens /data after its removal` | a rotation step failed; `/data` still opens with the key it reports | boot again before `--finalize-rotation`; do not finalise a rotation whose boot did not print `/data re-keyed` |
| `no /dev/sev-guest: sev-guest did not load, or this is not an SEV-SNP guest` | launched as a plain VM | launch with `disk-bound-guest.sh` and the AmdSev OVMF |
| `no eth0: virtio_net did not bind`, `no /dev/vdX: vda is the root, vdb its hash tree, vdc the data volume` | a device missing from the launch | launch with `disk-bound-guest.sh` |
| `luksFormat /data failed`, `mkfs /data failed` | the first boot could not format the data volume | check `/opt/AMDSEV/disk-bound-data.img` is writable |

### When the provisioning tool refuses

It writes nothing after a refusal, except where noted.

| Message (start) | Cause | What to do |
|---|---|---|
| `--measurement must be the 96 hex characters sev-snp-measure prints` | a truncated or 64-hex value | the whole output of step 2 |
| `… names no DB_KERNEL` (or `DB_INITRD`, `DB_APPEND`)`: rebuild with build-disk-bound-guest.sh` | the `--image-env` file is incomplete | the build's `disk-bound.env`, with local paths |
| `--ovmf (or $OVMF) must name the AmdSev OVMF the node boots` | no firmware file | `--ovmf` |
| `DB_ROOT_HASH … is not a roothash= token of DB_APPEND` | an image built by an older build script | rebuild; then `--replace-measurement` |
| `--require-measured-root, and … names no DB_ROOT_HASH: the service would record no root hash …` | an image built by an older build script, or a hand-edited `disk-bound.env` | rebuild; then `--replace-measurement` |
| `the service did not record the root hash …: an older service ignores it …` | the control plane did not store the root hash, so a policy with `require_measured_root` would refuse every attestation | ask the operator; do not provision with `--require-measured-root` until it records it |
| `cannot read --client-secret-file …`, `--client-secret-file … is empty` | the client-secret file is missing, unreadable or empty | the file holding your OAuth client secret |
| `POST /enclaves/mrenclaves/compute answered 400: …` | the service refused the image (no kernel-hashes section, no single `roothash=` token, …) | read the reason |
| `the service computed X and sev-snp-measure computed Y: …` | the two implementations disagree - **the compute call has already approved the service's value** | report it; remove that row with `DELETE /api/v1/enclaves/mrenclaves/<hex>?tenant_id=<tenant>` (the message gives it) unless wanted |
| `policy 'disk-bound-node' exists in your file with other measurements (…); pass --replace-measurement` | a rebuilt image | `--replace-measurement` |
| `your definition file names policies the service does not hold` | `policies.json` is not the file your set was signed from | use that file |
| `the digests differ: nothing submitted. …` | the policies the service stores differ from your file; your tenant stays refused until a matching set is signed | compare the file with the service's policies, then run again |
| `no tenant key or definition file in <dir>: run enable-signed-policies.py first` | no `--key`/`--policy-file` and nothing in `--key-dir` | pass `--key` and `--policy-file` |
| `--key-password-file and --key-password-env name the same password: give one`, `… is empty`, `cannot load the tenant key …` | the key's password | one source, the right password |
| `no secret 'disk-data' to rotate: provision the node first` | `--rotate-key` or `--finalize-rotation` before the node was provisioned | provision first (step 3) |
| `a rotation is already in progress ('disk-data-next' exists): boot the node, then --finalize-rotation` | `--rotate-key` twice | finish the open rotation |
| `no rotation to finalize: …` | `--finalize-rotation` without `disk-data-next` in oCCAM and both next shares on your machine | `--rotate-key` first |

### When your releaser refuses

`disk-bound-releaser.sh log` shows `refused 'disk-data': <reason>`; the node
receives only `403 {"error": "refused"}`.

| Reason | Cause | What to do |
|---|---|---|
| `the token carries no nonce: …` | the node's agent does not ask this releaser for a nonce (an image built by an older build script) | rebuild the node; re-provision with `--replace-measurement` |
| `the nonce is not one this releaser issued, or it was already spent`, `the nonce expired …` | a replayed or old token, or the releaser restarted between nonce and claim | the next attempt asks a new nonce |
| `measurement … is not one this releaser accepts` | the node's measurement is not the one the releaser recomputed | restart the releaser after every rebuild |
| `the policy was signed under …, not your key …`, `the policy set is at epoch N, older than the M you require` | the verdict was given under another key or an older set than `--min-set-epoch` | pass the epoch the tool printed |
| `no P-256 key in the JWKS matches kid …`, `the signature does not verify against the published key` | a verdict not signed by a decision-plane key the releaser verified | if the decision plane was rebuilt, restart the releaser |

`disk-bound-releaser.sh start` itself refuses, printing the log:

| Message | Cause | What to do |
|---|---|---|
| `--policy-signer and --min-set-epoch are required: they are the tenant's pins` | a pin missing | the values the provisioning tool printed |
| `no DB_TENANT in …/disk-bound.env: build the node first` | the node was not built on this host (or `WORK` points elsewhere) | step 1 |
| `the releaser exited at startup (above)` | the releaser process stopped within 5 s; its log is printed above | read the log's last lines and fix what it names |
| `no decision-plane report: run decision-plane-guest.sh, which saves it after checking it` | the decision plane's reports are not on this host | ask the operator |
| `no <key-dir>/disk-data.kept: run provision-disk-bound-node.py` | wrong `--key-dir`, or not provisioned | the `--key-dir` you provisioned with |
| `could not compute the node's measurement (is OVMF set?)` | `OVMF` not set | `sudo OVMF=$OVMF …` |
| `the releaser did not verify the decision plane` | the evidence at `/.well-known/signer-evidence` did not verify against AMD's root or the saved measurements | the decision plane was rebuilt or is not routed to: [Verify the decision plane](verify-the-decision-plane.md) |

## Security notes

- **A measured `/data`.** No measurement covers the writable volume; its
  integrity is dm-integrity's and its confidentiality the released key's.
  `require_measured_root` is about the read-only root only.
- **Your key and your share belong on your machine.** In the observed runs
  the tenant key, your kept share and your releaser ran on the SNP host, which
  the operator controls; whoever holds both shares holds the disk key. Between
  `--rotate-key` and `--finalize-rotation` your machine holds both shares of
  the next key (oCCAM's is kept `0600` for the finalisation) - another reason
  that machine must not be one oCCAM runs on.
- **Every boot needs the control plane and your releaser.** There is no second
  key slot for a disconnected start.
- **Freshness.** dm-integrity authenticates sectors, not their age: the host
  can roll `/data` back to an older copy, undetected. It can also refuse to
  boot the node, or wipe the volume - which the next boot formats empty.
- **A rotation replaces the LUKS2 key slot, not the volume key.** A host that
  kept an old copy of the header and later obtains the old key still reads the
  data. This is LUKS2's semantics, stated, not measured.
- **Firmware is yours to check.** `disk-bound-guest.sh` does not refuse a
  DEBUG OVMF; a DEBUG firmware gives a test value, never a measurement to
  publish. Use the one `build-amdsev-ovmf.sh` reports `publishable: yes
  (RELEASE)`.
- **The service checks the command line, not the initramfs's behaviour**
  ([A measured root](#a-measured-root-optional)).

## Related pages

- [Build a cVM image](build-a-confidential-vm-image.md) - the customer tool for your own images
- [Release a secret](release-a-secret.md) - the 2-of-2 split this is built on
- [Sign your policies](sign-your-policies.md) and [Define an attestation policy](define-an-attestation-policy.md)
- [Verify the decision plane](verify-the-decision-plane.md) - what your releaser checks
- [Revoke an enclave](revoke-an-enclave.md) - the operator-side revocation
- [Bind a node's disk (SDK kit)](../../sdk-python/09-bind-a-node-disk.md) - the same procedure around the SDK calls
- [Architecture §3.10](../reference/architecture.md) - every step, its code and its status
- [Limitations](../reference/limitations.md)

## Not yet available

- **Building the node without the deployment's agent guest.**
  `build-disk-bound-guest.sh` copies the kernel and agent configuration from
  the running guest at `192.168.100.2`; no customer host has run these
  scripts. For your own images, [occam-image](build-a-confidential-vm-image.md)
  builds without it. Tracked in Architecture §3.10.
- **Provisioning observed with the tenant key off the SNP host.** The tool is
  the same SDK code wherever it runs, but every observed run had the key on
  the SNP host.
- **An offline boot**, and **detection of a `/data` rollback**: not designed
  yet ([Limitations](../reference/limitations.md)).
- **A second builder.** Reproducibility was shown by two builds on one
  machine; nobody else has rebuilt the image.

