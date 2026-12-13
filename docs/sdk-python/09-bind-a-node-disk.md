---
title: "Bind a node's disk to its attestation"
excerpt: "A node whose /data volume opens only after it has proven what it booted, with the disk key split between oCCAM and your own releaser: build, measure, provision, boot, rotate, revoke"
updated: 2026-11-16
status: built
---

# Bind a node's disk to its attestation

> **Operator-only.** This procedure runs the operator's deployment scripts on
> the SEV-SNP host (`build-disk-bound-guest.sh`, `disk-bound-guest.sh`,
> `disk-bound-releaser.sh`, `disk-bound-check.sh`) and the operator's
> provisioning tool (`provision-disk-bound-node.py`): none of them ships with
> the SDK. Ask your operator for them, or build your own image with
> `occam-image` ([Build a cVM (Confidential VM) image](10-build-a-confidential-vm-image.md)),
> the customer route. The commands below are written as the operator runs
> them, from the directory that holds those scripts.

**Purpose.** Give an SEV-SNP node a `/data` volume that only a guest which
booted the image you approved, on genuine AMD hardware, under the policy set
you signed, can open - with the disk key split between oCCAM and your own
releaser, so that neither oCCAM nor the host ever holds it whole.

> **Status: built.** Built, deployed and observed on AMD EPYC 9135 (Turin)
> hardware: `disk-bound-check.sh`, seven criteria, **10 passed,
> 0 failed** - on a fresh install with the node provisioned through this SDK
> as **your OAuth client** with the kit's **encrypted** `tenant.pem`, and
> again after later deploys of the control plane, its releaser pinning
> decision-plane guests on one measurement, the node enrolling with its own
> enrolment credential;
> `check-disk-bound-reproducible.sh` **8/8**; the measured root required
> by a policy and refused without one. It is an **opt-in reference
> procedure** built from the deployment's SNP scripts. For your own Ubuntu
> image, the customer tool is
> [Build a cVM (Confidential VM) image](10-build-a-confidential-vm-image.md). What is
> missing is in [Not yet available](#not-yet-available).

This page is written from your side, around the SDK calls. The same procedure
in the attestation-service set, with the full option and error tables, is
[Bind a node's disk to its attestation](../attestation-service/how-to/bind-a-node-disk.md);
the design is [Architecture §3.10](../attestation-service/reference/architecture.md).

## What disk binding guarantees

```text
 YOU (tenant)                      oCCAM                          THE NODE'S GUEST (measured)
 ────────────                      ─────                          ───────────────────────────
 approve the image  ─────────────► whitelist, source=build        /init checks the WHOLE root
   (the service computes it)       (computed by the service)      (dm-verity) before any key
 sign the policy set ────────────► your signed set decides        occam-agent --claim-once:
 split the disk key 2-of-2 ──────► held share (is_share)            attests, claims disk-data
   kept share ─► YOUR releaser     releases held, wrapped ───────►   from oCCAM
 your releaser: a verdict signed by the measured decision plane,
   about THIS measurement, under YOUR set ─────────────────────►   and from your releaser,
   wraps your share to the key the quote commits to                  wrapped to its quote-bound key
                                                                   XOR ─► LUKS2 key ─► /data
```

- **The root is inside the measurement.** The node's root filesystem is a
  read-only ext4 image with a dm-verity hash tree. Its root hash is the
  `roothash=` token of the **measured** command line, so the launch measurement covers every byte of
  the root without the root being loaded into memory. The guest's `/init`
  halts unless the command line carries exactly one such token. ● A root
  changed on the host is refused by dm-verity before any key is asked for
  (`disk-bound-check.sh` criterion 4). The guest runs
  `veritysetup verify` over the whole root first, because dm-verity alone
  checks blocks only when they are read.
- **`/data` is formatted inside the guest.** It is LUKS2 with
  `--integrity hmac-sha256`, formatted with the released key on the first
  boot, so the key never exists on the host. ● Later boots reopen it without
  reformatting.
- **The key is released only to an attested enclave.** oCCAM releases its
  share only after the node's attestation passes under your signed policy. The
  share is wrapped to the encryption key the node's quote commits to.
- **Both shares are needed: a 2-of-2 split with your releaser.** oCCAM holds
  one share and your share releaser holds the other. Your releaser answers
  only a verdict signed by the attested decision plane's key, about this
  node's measurement, under a policy set signed by your key at an epoch you
  pin. It runs `occam-share-releaser --signer-evidence` and wraps your share
  to the same quote-bound key. ● With your releaser down, the node gets no
  key. ● A different measurement gets no key.
- **The key rotates without losing the data.** A next key is split the same
  way, the next boot re-keys `/data`, and finalising makes the next key the
  current one. ● The volume kept its records.
- **You can revoke the node yourself.** Re-sign the node's policy so that it
  covers nothing that can boot. ● The node gets no key. Because the
  revocation is your signature, the operator cannot undo it. ● After you
  restore the policy, the node boots again.
- **The image builds the same twice.** ● Two builds of the same inputs give
  the same root image, root hash, initramfs and measurement.

## Who does what

| Step | Whose it is | Where it runs |
|---|---|---|
| 0. Tenant, OAuth client, decision plane booted, verified and routed to | **operator** | the control plane and the SNP host |
| 0. Signed policies enabled for your tenant ([Enrol, step 3](03-enrol-your-enclave.md)) | **you** | where your tenant key is |
| 1. Build the node image | **you** | the SNP host, with the deployment's reference agent guest running (below) |
| 2. Compute its measurement with `sev-snp-measure` | **you** | the SNP host |
| 3. Provision: whitelist, policy, disk key | **you** | where your tenant key is |
| 4. Run your share releaser | **you**: it holds your share | reachable by the node (`192.168.100.1:8099` by default) |
| 5. Boot the node and check it | **you** | the SNP host |
| 6. Rotate the disk key | **you** | where your tenant key is, then the SNP host |
| 7. Revoke the node | **you**, with your key | where your tenant key is |

Steps 1, 2, 4 and 5 run as root on the SNP host (the scripts refuse
otherwise): on a host someone else operates, they are that operator's to run.

**Step 1 needs the deployment's reference agent guest.**
`build-disk-bound-guest.sh` copies its kernel and its agent configuration
(control-plane endpoint, region, tenant) from the running guest at
`192.168.100.2` (`snp-lab.sh`), and the agent binary from
`/opt/occam/target/release`. With `--pin-reports`, `disk-bound-releaser.sh`
reads the decision plane's reports that `decision-plane-guest.sh` saved on
the SNP host (`/opt/AMDSEV/decision-plane-report.bin`,
`decision-plane-1-report.bin`, …; all one measurement); without it, it reads
the signed release log and no report.

## Before you start

- **Your tenant has signed policies**, and you hold the tenant key
  (`tenant.pem`, its password in `tenant.pass`) and your policy definitions
  file (`policies.json`): [Enrol your enclave, step 3](03-enrol-your-enclave.md).
  The node's policy is **added to your file** and the **whole set** is
  re-signed with your key.
- **Your OAuth client secret** in a file (`client_secret`):
  [Install and authenticate](02-install-and-authenticate.md).
- **The SDK** (`occam-sdk`), which the provisioning tool imports - from a
  checkout of the repository first, else an installed `occam`. The tool
  itself runs alone, as the documentation's `files/` hands it out.
- **The attested decision plane is running and routed to**
  ([Verify results](04-verify-results.md), signer evidence). Your releaser
  accepts only a verdict signed by the key that guest proves it holds.
- **An SEV-SNP host** with the deployment at `/opt/occam`, the AmdSev OVMF
  (`sudo ./build-amdsev-ovmf.sh`, RELEASE by default), GNU cpio
  2.13 or later, `cryptsetup-bin`, `e2fsprogs`, `zstd`, `busybox-static`, and
  `/opt/snp-measure` (a Python with `sev-snp-measure` and `cryptography`).
  Every SNP-host block below runs as root from `/opt/occam`.

## 1. Build the node image

```bash
# SNP host, as root, with the reference agent guest running
cd /opt/occam
export OVMF=/opt/AMDSEV/ovmf/Build/AmdSev/RELEASE_GCC/FV/OVMF.fd
sudo ./build-disk-bound-guest.sh --share-releaser http://192.168.100.1:8099 --dns <DNS server the node uses> \
    --split-signer <your tenant key's thumbprint>
```

`--split-signer` takes the RFC 7638 thumbprint of your tenant key
(`occam-keys show`). It is measured, and the node then takes its disk key
only as your signed value for its name, which `provision-disk-bound-node.py`
writes, rotation included: oCCAM holds one share of the key, and without the
signature it could change the key by changing its share. A node built
without it recombines an unsigned key, as before; rebuild it with the option
(see *Moving a node built before to a signed key* below).

**Expected output:** `Built`, then the kernel, the initramfs, the archive's
SHA-256, the root hash and the command line. The build writes the following
into `/opt/AMDSEV`:

- `disk-bound-root.img` and `disk-bound-root.verity`, the root image and its
  hash tree;
- `disk-bound-vmlinuz`, the kernel, copied from the reference agent guest;
- `disk-bound-initrd.img`, the measured initramfs, which contains the agent
  and `/init`;
- `disk-bound.env`, which names the kernel, the initramfs, the command line
  (`DB_APPEND`, ending in `roothash=<the verity root hash>`), the root hash
  (`DB_ROOT_HASH`) and your tenant (`DB_TENANT`). An image built by an older
  version of the build script has no token on its command line; `disk-bound-guest.sh` and the
  provisioning tool refuse it: rebuild.

`--share-releaser` is the address of **your** releaser as the guest will reach
it. It is inside the measurement, so moving the releaser means rebuilding.
The node's own address is `192.168.100.20` by default (`--guest-cidr` to
change it); the build refuses `.1` to `.12`, which belong to the bridge, the
reference agent guest and the decision-plane guests (`192.168.100.(3+N)`).

## 2. Compute its measurement

```bash
# SNP host, as root
cd /opt/occam
sudo OVMF=$OVMF ./disk-bound-guest.sh --measure
```

`--measure` prints the 96-hex launch measurement that these artefacts produce.
The value is computed by `sev-snp-measure`, not by oCCAM's code. In step 3 the
service computes the same digest with its own code, and the tool goes on only
if the two agree.

## 3. Provision: whitelist, policy, disk key

You provision with your own OAuth client (`client_credentials`) and your own
files - the form observed:

```bash
# the machine that holds your tenant key, with the image artefacts of step 1 copied to it
OCCAM=https://<domain>
python provision-disk-bound-node.py --tenant <tenant-uuid> \
    --measurement <96 hex from --measure> \
    --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policy-file policies.json \
    --key-dir ~/.occam/disk-shares \
    --ovmf OVMF.fd --image-env disk-bound.env \
    --issue-credential disk-bound-enrolment.credential [--require-measured-root]
```

`--issue-credential FILE` also issues the node's enrolment
credential, scoped to `--measurement`, one node, `--credential-lifetime` (30d
by default), written to FILE (0600) and `FILE.meta`. A newer tenant requires
one from its creation (an older tenant once it turns the requirement on,
every tenant from 2026-12-01): copy both files to the SNP host as
`/opt/AMDSEV/disk-bound-enrolment.credential` and its `.meta`, which
`disk-bound-guest.sh` attaches as a read-only disk, refusing one that expired
or is scoped to another measurement. Without it the node's agent is refused
(`403 OCCAM_ERR_018`, exit 79) and the node powers off. A rebuilt image needs
a new one; `--replace-credential` revokes the previous one once replaced.

`--key-password-file` names a file whose first line is the key's password;
keep it `0600`. `--key-password-env VAR` reads the password from an
environment variable instead; prefer the file, so that no password is
exported. The tool refuses the two together. `--client-id` defaults to
`occam-automation`; `--policy-name` and `--secret-name` default to
`disk-bound-node` and `disk-data`. Without `--client-secret-file` the tool
authenticates with the deployment's administrator credentials from
the deployment's `.env` - an operator's route, not yours.

The tool needs the OVMF, the kernel and the initramfs themselves, because
the SDK sends their SHA-256 values and the OVMF bytes. `disk-bound.env` names
them by absolute paths on the SNP host (`DB_KERNEL`, `DB_INITRD`, `DB_APPEND`).
On another machine, write a copy of that file with local paths. `--vcpus 2`
and `--vcpu-type EPYC-v4` are the defaults because `disk-bound-guest.sh`
launches the node that way. Your OAuth client is bound to one tenant, and the
service ignores `tenant_id` from it. `--tenant` must still name that tenant,
because your signatures cover it.

The tool works in the order that refuses least:

1. **Whitelist.** `OccamClient.compute_measurement` sends the OVMF, the
   SHA-256 of the kernel and initramfs, the command line and the vCPUs to
   `POST /api/v1/enclaves/mrenclaves/compute`. The **service** computes the
   launch digest and records it with `source = build`. **The tool stops unless
   the result equals `--measurement`:** the two implementations share no code.
   On a mismatch the tool writes nothing further: no signature, no policy and
   no key. **⚠** The compute call itself has already approved the service's
   value on your enrolment whitelist, because the route computes and approves
   in one step. The refusal names that row and its `added` flag so that you
   can remove it (`remove_measurement`). If your tenant requires gate 2, the
   whitelist is re-signed with your key (`tenant_signing.sign_whitelist`).
   ● The service's value equalled `sev-snp-measure`'s. The tool also passes
   `DB_ROOT_HASH` as `root_hash=`, so the service checks the `roothash=` token
   and records the root hash.
2. **Policy.** A policy named `disk-bound-node` (`--policy-name`) is added to
   your definitions file and created or updated in the service
   (`create_policy`/`update_policy`). It covers the whole 96-hex measurement,
   with `require_split_secret: true`, results valid 3600 s and certificates
   14400 s. Your
   digests (`policy_digests`) are compared with the ones the service computes
   over its stored rows. Only if they match is the whole set signed
   (`sign_policy_set`) and submitted at the next epoch. Between the new row
   and the new signature, your tenant's attestations are refused for a few
   seconds. That is the switch working. ●
3. **Disk key.** 32 random bytes are split 2-of-2 by `occam.secret_split`.
   oCCAM's share is stored as the secret `disk-data` (`--secret-name`) with
   `is_share` set, bound to that policy (`put_secret`). Your share is written
   to `<key-dir>/disk-data.kept` with mode `0600`. The whole key exists only
   in the tool's memory. If `disk-data` already exists, the key is left as it
   is.

**Expected output:** one line per step (`the service computed the same … as
sev-snp-measure`, the policy created or updated, each policy's signed and
stored digest side by side with `same`, `policy set re-signed: epoch N`), then
the releaser command with your policy signer's thumbprint (`--policy-signer`),
the epoch (`--min-set-epoch`) and `--key-dir` when yours is not the default
`/root/occam-tenant-keys`: the pins your releaser needs.

**A rebuilt image** has a new measurement - any change to the agent, a
script, the kernel or a setting moves it. Pass `--replace-measurement` with the
new value; without it the tool refuses to touch a policy that already covers
another measurement. The tool then withdraws the old value from the enrolment
whitelist, when no other policy of your file lists it, and re-signs the
whitelist (observed). It revokes
nothing: an enclave still on the old image keeps its certificate until its
renewal, which the re-signed policy refuses. A node registered before the
move to full-length measurements (64 hex in its policy) is
provisioned again the same way, then its old row withdrawn with
`examples/withdraw_measurement.py` -
[the cutover](03-enrol-your-enclave.md#after-the-full-length-cutover).

## 4. Run your share releaser

```bash
# SNP host, as root - your releaser runs here in the reference layout
cd /opt/occam
sudo OVMF=$OVMF ./disk-bound-releaser.sh start --policy-signer <thumbprint> --min-set-epoch <epoch> --key-dir <your --key-dir>
```

`disk-bound-releaser.sh` computes the node's measurement instead of asking
you for it (recomputed from the artefacts), and decides which decision plane
it trusts:

- by default (written and tested, not yet run on hardware), every decision plane the signed release log names: it passes
  `--release-key` (the release key the host's checkout carries), `--release-log` (the address
  the host's configuration names) and `--release-log-state`, and pins no
  decision-plane measurement. A later deployment's decision plane is accepted
  once its release statement is published, with no restart; the one in
  service must be named by the log, or the releaser refuses to start;
- with `--pin-reports`, also the decision plane's measurement read from the
  report that `decision-plane-guest.sh` saved after checking it: what the
  observed runs did (pinning alone), and what is needed between a deployment
  and the publication of its release statement;
- with `--pin-reports --no-release-log`, the reports alone, as before.

The node's measurement reaches the releaser as `--measurement` (96 hex),
compared whole with the result's `cpu_claims.measurement`.

It reads your share from `--key-dir` (default `/root/occam-tenant-keys`) on
the SNP host. If you provisioned on another machine, put the `.kept` files
the tool wrote there first (`disk-data.kept`, and `disk-data-next.kept`
during a rotation), `0600` - on a host the operator controls, as *Security
notes* says of the observed runs.

It pins **every** decision-plane guest's measurement, one per saved report;
every instance boots one archive, so every
report carries the same value. Every rebuild of the decision plane moves it:
restart the releaser after one. It then runs the SDK's share releaser
(`occam.share_releaser`, also `occam-share-releaser`) with
`--signer-evidence`, its only mode: it answers only with your share wrapped to
the key the node's quote commits to, for a verdict about this measurement
under a policy set signed by your key at `--min-set-epoch` or later.

The releaser requires every token to carry a nonce that it issued at
`GET /nonce`, spent once, and the node's agent asks for one before each
claim. `disk-bound-releaser.sh start` fails if the releaser's log lacks
"signer evidence verified" or "requiring a nonce". A node image built with an
agent too old to ask for the nonce stays locked: rebuild the image (its
measurement moves), provision again with `--replace-measurement`, and pass the
new epoch. `disk-bound-releaser.sh stop` and `log` stop it and show its log;
each release is logged as `released 'disk-data' to enclave …`, each refusal
as `refused 'disk-data': <reason>` ([Errors and refusals](#errors-and-refusals)).

## 5. Boot the node, and check it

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
with the released key. Do not wipe for a rotation (step 6) or for a
`--replace-measurement` re-provision: those keep the disk key, or re-key the
volume's slot, and the volume keeps its records.

```bash
# SNP host, as root
cd /opt/occam
sudo OVMF=$OVMF ./disk-bound-guest.sh
```

**Expected output:** a boot that reached its root ends with `/data holds N
boot record(s)` in `/opt/AMDSEV/disk-bound-console.log` - after `first boot:
/data has no LUKS header - formatting it with the released key` the first
time, `/data unlocked (current key)` afterwards.

Then judge it against seven criteria. Criteria 6 and 7 revoke and restore your
node and rotate its key, so run the check only on a node you may do that to.
They call `provision-disk-bound-node.py`; give the check the options of step 3
and it passes them to every provisioning call (`--key-dir` to the releaser
too):

```bash
# SNP host, as root
cd /opt/occam
sudo OVMF=$OVMF ./disk-bound-check.sh --policy-signer <thumbprint> --min-set-epoch <epoch> \
    --cp "$OCCAM" --client-secret-file <client_secret> --client-id <your client id> --key <tenant.pem> \
    --key-password-file <tenant.pass> --policy-file <policies.json> --key-dir <your --key-dir> | tee disk-bound-check.log
```

`--client-id` is accepted as well. It prints a `PASS` or `FAIL` line per check
and `N passed, M failed`, exits 0 only when nothing failed, and leaves the node
stopped. Every provisioning call is logged to
`/opt/AMDSEV/disk-bound-provision.log`, and a failed criterion quotes the
tool's own refusal.

| # | Criterion | Observed |
|---|---|---|
| 1 | The node boots; `/data` opens only after both shares are released | ● |
| 2 | A second boot reopens the same volume: one more boot record, no format | ● |
| 3 | The same image with one byte more on the command line (another measurement) gets no key | ● |
| 4 | One byte of the root changed on the host: dm-verity refuses it before any key | ● |
| 5 | Your releaser down: no key; up again: the next boot passes | ● |
| 6 | You revoke the node: no key; restored, it boots | ● |
| 7 | You rotate the disk key: the next boot re-keys `/data`; once finalised, it opens with the new key alone and keeps its records | ● "finalised: /data opens with the new key alone, and the volume kept its records" |

**10 passed, 0 failed** on AMD EPYC (Turin) hardware - with the SDK tool, your
OAuth client and your encrypted key, and again after later deploys of the
control plane. Ten
`PASS` lines for seven criteria: 5, 6 and 7 each check two things.

To check that your image is reproducible, run
`sudo -E OVMF=$OVMF ./check-disk-bound-reproducible.sh` on the SNP host,
with the reference agent guest running. It builds the node twice from the
same inputs and once with the node id changed. The root image, verity root
hash, initramfs and measurement must agree between the first two builds, and
all four must differ in the third. ● 8/8 on RELEASE firmware.

## 6. Rotate the disk key

The node's measured configuration already names the next key as an
**optional** secret (`disk-data-next?=…` in `OCCAM_SECRETS`). A rotation
therefore changes no measurement, no policy and no image.

```bash
# where your tenant key and shares are: 1. a next key, split 2-of-2 -
# oCCAM's share stored as disk-data-next, yours written as disk-data-next.kept
AUTH="--cp $OCCAM --client-secret-file client_secret --client-id <your client id> --key tenant.pem --key-password-file tenant.pass --policy-file policies.json --key-dir ~/.occam/disk-shares"
python provision-disk-bound-node.py --tenant <tenant-uuid> $AUTH --rotate-key

# SNP host, as root: 2. restart your releaser, so that it serves disk-data and disk-data-next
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

A rotation signs no policy, but the tool still requires the key and the
definitions file to exist. On a node built with `--split-signer` it signs
each disk key for its name: `disk-data-next` at step 1, and at step 4 the
same key again for `disk-data`, from the two shares on your machine. The
tool reads the pinned thumbprint from `disk-bound.env` (`DB_SPLIT_SIGNER`);
on a machine without that file, add `--split-signer <thumbprint>` to `$AUTH`.

On the boot of step 3, the node's `/init` does the following:

1. opens `/data` with the current key;
2. adds the next key, and proves that it opens the volume;
3. removes the current key, and proves that it no longer opens the volume.

The console then prints `/data re-keyed: the next key opens it and the
previous one no longer does`. If any of these steps fails, the node powers
off. After step 5 the boot prints `/data unlocked (current key)`.
● Measured as criterion 7.

`--rotate-key` refuses while a rotation is open. `--finalize-rotation`
refuses unless `disk-data-next` exists in oCCAM and both next shares are on
your machine. **Between steps 1 and 4 your machine holds both shares of the
next key**, because oCCAM's share is kept (`0600`) for step 4. It is your own
key on your own machine, and that is why this machine must not be one that
oCCAM runs on.

### Moving a node built before to a signed key

A node built without `--split-signer` recombines an unsigned disk key; a node
built with it refuses that key. To move one without losing `/data`, rotate
the key across the rebuild: the next key is stored unsigned, the old node
re-keys `/data` to it, and `--finalize-rotation` signs it for `disk-data`
once the new image pins your key.

1. `--rotate-key` (with the old image's `disk-bound.env`), restart your
   releaser, boot the old node once: it re-keys `/data`.
2. Rebuild the node with `--split-signer` (section 1), and provision its new
   measurement with `--replace-measurement` (section 3).
3. `--finalize-rotation`: it says `stored unsigned ... signing it now`.
4. Restart your releaser, boot the new node, and check it (section 5).

## 7. Revoke the node

```bash
# where your tenant key is ($AUTH as in step 6; no --measurement)
python provision-disk-bound-node.py --tenant <tenant-uuid> $AUTH --revoke-node
```

The node's policy is replaced by one that covers the sentinel `00…00` (48
zero bytes): an API whitelist may not be empty, and no launch digest is all
zeros. The whole set is then re-signed with your key (`sign_policy_set`); the
enrolment whitelist is left as it is. From then on, no attestation of that
image passes under your set, and neither share is released. ● Criterion 6.
The operator cannot undo this without your key. Restore the node with a
normal run (step 3) and `--replace-measurement`.

oCCAM's own `revoke_enclave` is **not** this. A revocation there is sticky to
the node id - its TEE type, measurement, signer and the node name the agent
sends, measured on this node too (`--node-id` of the build) -
and the node is refused at enrolment (`OCCAM_ERR_010`) until an administrator
calls `POST /api/v1/enclaves/{id}/reinstate` (audited); its agent exits 79
on that refusal, final in the initramfs. That is the operator's
decision to undo; the revocation above is yours, and only your key undoes it.

## A measured root (optional)

Off by default; observed both ways: `disk-bound-check.sh` 10 passed, 0 failed
under a policy with `require_measured_root`, and an image registered without a
root hash refused under such a policy.

`compute_measurement(..., root_hash=...)` - which the provisioning tool calls
with `DB_ROOT_HASH` - asks the service to check that the measured command line
carries exactly one `roothash=<root_hash>` token. If it does not, the answer
is 400 and nothing is stored. If it does, the whitelist row records
`root_hash` under a MAC that covers it, and `list_measurements()` shows it.

Pass `--require-measured-root` to the tool (or set `"require_measured_root":
true` in your definition) and your signed policy passes only measurements
registered that way. Anything else fails with `the measurement's root
filesystem was not established as dm-verity-measured at registration`.

The service checks the command line. It is sent only the initramfs's SHA-256,
so it cannot check that the initramfs enforces dm-verity with that hash; the
measurement pins the `/init` that does.

## Errors and refusals

### The boot stops

The node powers off; its reason is the last `occam-init: FATAL:` or
`occam-root: FATAL:` line of `/opt/AMDSEV/disk-bound-console.log`.

| Line | Cause | What to do |
|---|---|---|
| `the disk key was not released after N attempts: /data stays locked` | your releaser stopped or refusing, a measurement your set does not cover, the node revoked by you, or the control plane unreachable | `disk-bound-releaser.sh log` first (table below); then `client.enclave_history(id)` for the `fail_reason` |
| `occam-agent --claim-once exited N: not a transient failure, not retrying` | a final refusal, typically at enrolment (79: no enrolment credential, or one that does not admit this node, or the node revoked, `OCCAM_ERR_010`) | read the agent's lines above it; [Enrol, errors and refusals](03-enrol-your-enclave.md#errors-and-refusals) |
| `dm-verity refused the root against <hash> (full check, before any key): …` | the root image changed on the host | restore the build's files, or rebuild and re-provision |
| `the released key does not open /data: another key, or a header changed on the host` | the key released is not the one `/data` was formatted with: the node was provisioned under a new disk key (a new tenant, or a re-provision after the old key was lost) while the host kept the old volume - or the host changed the LUKS2 header | if the key is new on purpose, wipe the volume, which **destroys its data** ([step 5](#5-boot-the-node-and-check-it)). Otherwise do not wipe: find out what changed the header |
| `the next key was added and does not open /data: …`, `the previous key still opens /data after its removal` | a rotation step failed | do not `--finalize-rotation`; boot again |

### The provisioning tool refuses

| Message (start) | Cause | What to do |
|---|---|---|
| `the service computed X and sev-snp-measure computed Y: …` | the two implementations disagree - the compute call has **already approved** the service's value | report it; remove that row with `client.remove_measurement('<hex>')` unless wanted |
| `policy 'disk-bound-node' exists in your file with other measurements (…)` | a rebuilt image | `--replace-measurement` |
| `your definition file names policies the service does not hold` | not the file your set was signed from | use that file |
| `the digests differ: nothing submitted. …` | the stored policies differ from your file; your tenant stays refused until a matching set is signed | compare them, then run again |
| `DB_ROOT_HASH … is not a roothash= token of DB_APPEND` | an image built by an older version of the build script | rebuild, then `--replace-measurement` |
| `--measurement must be the 96 hex characters sev-snp-measure prints` | a truncated value | the whole output of step 2 |
| `a rotation is already in progress …`, `no rotation to finalize: …` | rotation steps out of order | follow step 6 in order |

### Your releaser refuses

`disk-bound-releaser.sh log` shows `refused 'disk-data': <reason>`; the node
only receives `403`.

| Reason | What to do |
|---|---|
| `the token carries no nonce: …` | the node's agent predates the releaser nonce: rebuild, re-provision with `--replace-measurement` |
| `measurement … is not one this releaser accepts` | restart the releaser after every rebuild of the node |
| `the policy set is at epoch N, older than the M you require`, `the policy was signed under …, not your key …` | pass the epoch and signer the tool printed |
| `the signature does not verify against the published key`, `no P-256 key in the JWKS matches kid …` | the decision plane changed: restart the releaser so it re-reads its reports |

`disk-bound-releaser.sh start` stops with `the releaser did not verify the
decision plane` when the evidence at `/.well-known/signer-evidence` does not
verify, and with `no <key-dir>/disk-data.kept` when `--key-dir` is not the one
you provisioned with.

## Security notes

- **A measured `/data`** does not exist: no measurement covers the writable
  volume. `require_measured_root` is about the read-only root only.
- **Your key and your share belong on your machine.** In the observed runs
  your tenant key, your share and your releaser ran on the SNP host, which the
  operator controls; whoever holds both shares holds the disk key.
- **Every boot needs the control plane and your releaser.** There is no
  second key slot for a disconnected start.
- **Freshness.** dm-integrity authenticates sectors, not their age. The host
  can roll `/data` back to an older copy without being detected. It can also
  refuse to boot the node, or wipe the volume, which the next boot then
  formats empty.
- **Re-encryption on rotation.** A rotation replaces the LUKS2 key slot, not
  the volume key. A host that kept an old copy of the header and later obtains
  the old key can still read the data. This follows from how LUKS2 works; it
  is stated, not measured.
- **The disk key is not committed in the measurement.** It is drawn at
  provisioning (step 3), after the image is built, so the measured image
  names no commitment of it, unlike an `occam-image` cVM since occam-sdk
  1.1.0 ([page 10](10-build-a-confidential-vm-image.md#4b-application-secrets));
  the node's `/init` formats a `/data` that has no LUKS header with the
  key it was released. Stated from the scripts (`disk-bound-init.sh` checks
  no commitment), not provoked: whoever can both wipe the volume's header and
  answer in place of both share holders chooses the new volume's key.
- **Debug firmware is not refused.** `build-amdsev-ovmf.sh` builds RELEASE by
  default, but `disk-bound-guest.sh` does not refuse a DEBUG OVMF: which
  firmware you pass is yours to check.

## Related pages

- [Build a cVM image](10-build-a-confidential-vm-image.md): the customer tool for your own images
- [Release secrets](05-release-secrets.md): the 2-of-2 split this builds on
- [Verify results](04-verify-results.md): the decision plane's signer evidence your releaser checks
- [Bind a node's disk to its attestation](../attestation-service/how-to/bind-a-node-disk.md): the same procedure in the attestation-service set, with every option
- [Limits and guarantees](08-limits-and-guarantees.md)

## Not yet available

- **Building the node without the deployment's reference agent guest**, on a
  customer's own host: `build-disk-bound-guest.sh` copies its kernel and agent
  configuration from that guest. For your own images use
  [occam-image](10-build-a-confidential-vm-image.md). Tracked in
  Architecture §3.10.
- **Provisioning observed with the tenant key off the SNP host**: same SDK
  code, but every observed run had the key copied to the SNP host.
- **An offline boot** and **detection of a `/data` rollback**: not designed
  yet ([Limits and guarantees](08-limits-and-guarantees.md)).
- **The node powering off after its agent died 5 times within an hour**:
  its PID 1 restarts a dead agent up to 5 times within an hour before
  powering off with `occam-agent exited N times within an hour; …`. A
  restart was observed (the node revoked then reinstated, its agent exited,
  was restarted and enrolled again, the node never rebooting); the power-off
  was not provoked.
- **A second builder**: reproducibility was shown by two builds on one
  machine; nobody else has rebuilt the image.

