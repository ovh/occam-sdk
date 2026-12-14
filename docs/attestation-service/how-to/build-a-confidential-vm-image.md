---
title: "Build a cVM image and get it attested"
excerpt: "Turn your Ubuntu cloud QCOW2 into a cVM whose encrypted, dm-verity-checked root and encrypted /data open only after the cVM has attested - occam-image build, verify, register and releaser, on AMD SEV-SNP and Intel TDX"
updated: 2026-12-01
status: built
---

# Build a cVM image and get it attested

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

**Purpose.** Turn your own Ubuntu cloud QCOW2 into a cVM (Confidential VM) whose
encrypted, dm-verity-checked root and encrypted `/data` open only inside a cVM
that booted exactly this image on genuine hardware, under a policy you signed.

> **Status: built.** Everything this page describes as done is built and
> verified end to end: on **AMD SEV-SNP** (AMD EPYC Turin) whole-key and
> split-key images, from build to the running system's agent attesting; on
> **Intel TDX** (Intel Xeon) a **whole-key** image and a **split-key** image
> booted with its enrolment credential, from build to the running system's
> agent attesting. What is not yet verified is listed in
> [Not yet available](#not-yet-available).
>
> **The enrolment credential.** A new tenant requires one (an earlier tenant
> once it turns the setting on, every tenant from 2026-12-01):
> `register --credential-out` issues it for the image's measurement, and the
> launcher attaches it with `image-guest.sh --enrolment-credential`
> ([4](#4-register), [6](#6-hand-the-image-to-whoever-launches-it)). Verified
> on SEV-SNP with a whole-key and a split-key image (the split one launched
> without its credential was refused: exit 79, disks locked), and on TDX
> with a split-key image. On **TDX** the credential's drive is attached at
> every launch, so the TDX profile's ACPI digests must have been generated
> for the image's devices: `build`, `register`, `verify` and `image-guest.sh`
> refuse a profile generated for other devices, with the command that
> regenerates it ([Intel TDX](#intel-tdx)).
>
> What was verified, on SEV-SNP: an Ubuntu 24.04 cloud QCOW2 converted (its
> separate `/boot` handled, and `linux-modules-extra` of the image's exact
> kernel added from the pinned package snapshot for `sev_guest`); a
> whole-key image built in under a minute; `occam-image verify` all PASS,
> the measurement recomputed by `sev-snp-measure`; `occam-image register`
> had the service compute the same measurement and stored the keys; the cVM
> booted - keys released, root LUKS2 opened, the full dm-verity check
> passed, `/data` formatted with integrity on first boot, `switch_root` into
> the customer's Ubuntu - and the running system's agent enrolled and
> attested every minute. A split-key image booted too: the customer's
> releaser released its share of each key only after verifying the decision
> plane's evidence, the policy signature and this image's measurement; a
> share's verdict signed by another decision-plane instance was accepted
> once the releaser fetched and verified that instance's key. Two
> refusals were verified: the releaser stopped leaves the disks locked, and
> one bit flipped in `root.img` is refused by dm-verity although both keys
> were released. Two split-key builds of one QCOW2, from a pip install of
> the SDK, were identical (builder digest, image id, root hash, initramfs,
> measurement); the cVM's console showed no login prompt and no cloud-init.
>
> On Intel TDX: a whole-key image built under the profile
> `tdx-u2510-4c-8g`, its TD measurement computed by the builder, recomputed
> by `verify` and computed by the service's `/compute?tee_type=TDX` with the
> root hash - oCCAM's Rust, the independent reading; registered; the TD
> booted with its keys released - so the hardware's TD measurement was the
> registered one - the whole root checked by dm-verity, `/data` formatted,
> `switch_root` into the customer's Ubuntu, and the running system's agent
> attesting. A split-key image, built and registered on two different
> machines, its TD launched with its enrolment credential: both shares
> released, your releaser's after it verified the decision plane's
> evidence, the root checked by dm-verity, `switch_root`, and the running
> system's agent attesting `UpToDate`, each certificate issued by the
> image's credential; launched again with the releaser stopped, its disks
> stayed locked.

The design, its interfaces and its guarantees are in
`image-builder.md`. The same procedure from the SDK user's
side is the kit chapter
[Build a cVM image](../../sdk-python/10-build-a-confidential-vm-image.md).

## What you get

```text
 YOUR LINUX MACHINE                 oCCAM                                THE cVM (measured)
 ──────────────────                 ─────                                ──────────────────
 app.qcow2 (Ubuntu cloud image      /compute: the service computes       /init in the measured initramfs:
   + your application)                the measurement, source = build      1 attest, claim <id>-root and <id>-data
 occam-image build ──► out/         policy image-<id>, signed by you     2 open root.img (LUKS2)
   vmlinuz initrd.img cmdline         require_measured_root: true        3 veritysetup verify the WHOLE root
   root.img data.img manifest.json  secrets <id>-root, <id>-data           against roothash= of the cmdline
 occam-image verify                   whole: released by oCCAM           4 open /data, or format it (1st boot)
 occam-image register ────────────►   split: oCCAM's share only          5 overlay: verified root + /data
 split: occam-image releaser ──────── your share, after checking ──────► 6 switch_root to your /sbin/init;
          (your machine)              the decision plane's verdict         its agent attests every minute
```

- **The root is encrypted and verified.** `root.img` is a LUKS2 container
  (aes-xts-plain64) holding your root filesystem followed by its dm-verity
  hash tree. The tree's root hash is the `roothash=` token of the **measured**
  kernel command line, so the launch measurement covers every byte of the
  root. The cVM reads the whole root against that hash before mounting
  anything. ● A bit flipped in `root.img` is refused.
- **`/data` is encrypted and integrity-protected, and made in the cVM.**
  `data.img` is an empty sparse file. At first boot the cVM formats it LUKS2
  with `--integrity hmac-sha256`, with a key released after attestation; the
  key never exists on the host.
- **The keys go only to the registered measurement.** Each image has two
  secrets, `<id>-root` and `<id>-data`, bound to the policy `image-<id>`,
  which covers this image's measurement only and which you sign. oCCAM
  releases a key wrapped to the encryption key the cVM's quote commits to.
- **The running system is yours.** After the checks, the cVM switches to your
  image's `/sbin/init`. The base system is the verified, read-only root; what
  the running system writes goes to an overlay on `/data`. The agent
  installed in the root attests every minute from there.

Any failure before your system starts powers the cVM off. There is no console
passphrase: the serial line belongs to the host.

## Before you start

- **A Linux machine with Docker and Python's `venv`** that can run a `--privileged` container
  with `/dev` mounted and has loop devices: the builder opens LUKS and
  device-mapper volumes, as any LUKS tool must. It needs no TEE. On a stock Ubuntu,
  `python3 -m venv` fails until the `venv` package is installed:
  `sudo apt install python3-venv` (24.04), `sudo apt install python3.13-venv`
  (25.10). `occam-image build` refuses
  to run where there is no POSIX uid (Windows) unless you pass `--uid` and
  `--gid`, and even then the container needs a Linux kernel.
- **`occam-sdk`**, which provides the `occam-image` command and
  carries the builder, the guest init and the launch profiles, so that no
  checkout of the repository is needed:
  [Install and authenticate](../../sdk-python/02-install-and-authenticate.md).
  Install it with the `image` extra, which adds `sev-snp-measure` (0.0.13,
  the version the builder container uses) so that `verify` recomputes an
  SEV-SNP measurement with a tool that is not oCCAM's - from a checkout of
  the public repository, `python -m pip install ".[image]"`, from the
  release's wheel
  `python -m pip install "ovhcloud_occam-1.1.1-py3-none-any.whl[image]"`. Without
  it that check is `SKIP`.
- **A tenant with signed policies**, and on the machine that registers: your
  OAuth client secret (`client_secret`), your tenant key (`tenant.pem`, with
  `tenant.pass`) and your policy definitions file (`policies.json`). These
  come from kit chapters [2](../../sdk-python/02-install-and-authenticate.md)
  and [3](../../sdk-python/03-enrol-your-enclave.md); `register` refuses a
  tenant without signed policies. Signed policies themselves:
  [Sign your policies](sign-your-policies.md). A **new** tenant whose first
  workload is this image has no measurement to sign before it builds: it
  turns signed policies on with the image's own policy, after build and
  verify and before `register` - kit chapter 10,
  [step 2b](../../sdk-python/10-build-a-confidential-vm-image.md#2b-a-new-tenant-the-first-signed-set).
- **The launch profile's firmware file.** A measurement depends on how the
  host launches the cVM, so the operator publishes **launch profiles**
  (firmware, vCPUs, memory, and for TDX the QEMU version and ACPI tables).
  `occam-image profiles` lists them with the firmware's SHA-256. **You
  obtain the SEV-SNP firmware from the operator**: it is an AmdSev OVMF built
  on the operator's host. The TDX
  profile's firmware is Ubuntu's `ovmf` package. Every command that takes
  `--ovmf` refuses a file whose SHA-256 is not the profile's. The control
  plane serves both - `GET /.well-known/firmware`, and `--firmware` in place
  of `--ovmf`:
  [Obtain and verify the firmware](obtain-and-verify-firmware.md).
- **The `occam-agent` binary of your control plane's agent package.** It goes
  into the image, in the initramfs (claiming the keys) and in the root
  (attesting afterwards), so it is inside the measurement. Take it out of the
  signed package the control plane serves, checked against the signing-key
  fingerprint the operator gave you - the checks `install.sh` makes
  ([Enroll a TEE node](enroll-a-tee-node.md)):

  ```bash
  # your Linux machine
  OCCAM=https://<domain>
  FP=<the agent signing-key fingerprint the operator gave you>
  V=$(curl -fsSL "$OCCAM/agent/latest" || echo 1.0.0)
  curl -fsSLO "$OCCAM/agent/signing-key.pem"
  curl -fsSLO "$OCCAM/agent/$V/CHECKSUMS.txt"
  curl -fsSLO "$OCCAM/agent/$V/CHECKSUMS.sig"
  curl -fsSLO "$OCCAM/agent/$V/occam-agent_${V}_amd64.deb"
  test "$(sha256sum signing-key.pem | cut -d' ' -f1)" = "$FP" && echo "signing key: the pinned one" || echo "SIGNING KEY MISMATCH"
  openssl dgst -sha256 -verify signing-key.pem -signature CHECKSUMS.sig CHECKSUMS.txt   # Verified OK
  grep "occam-agent_${V}_amd64.deb" CHECKSUMS.txt | sha256sum -c -                       # …deb: OK
  dpkg-deb -x "occam-agent_${V}_amd64.deb" agent-pkg                                   # agent-pkg/usr/bin/occam-agent
  ```

  Stop at a mismatch or a failed line: the binary you would build in is then
  not the one the operator signed.

- **Your QCOW2**: an Ubuntu cloud image with your application **and its whole
  configuration** in it. The cVM takes no configuration from its host -
  cloud-init is disabled and the login consoles are masked - so an SSH key,
  a user, a service or a firewall rule you need must already be in the QCOW2.
  The builder finds the root partition by the label `cloudimg-rootfs`, else
  the largest ext4 partition.
- **Who launches the cVM.** The cVM is started by whoever operates the SEV-SNP
  or TDX hosts - the cloud operator - with the shape of the launch profile.
  You give them the image's files (step 6); they never receive a key.

## Whole, split or customer

You choose per image, at build time, with `--key-mode whole|split|customer`;
the choice is written into the measured initramfs, so it is part of the
image. The three modes guarantee different things:

| What each mode guarantees | Whole | Split 2-of-2 | Customer |
|---|---|---|---|
| Memory encrypted by the chip | yes | yes | yes |
| Only the registered image gets its keys | yes | yes | yes |
| Keys handed over only after verification | yes | yes | yes |
| The operator cannot read the disk keys | no | yes | yes |
| oCCAM holds no part of the keys | no | no | yes |
| oCCAM signs a receipt for every key it hands over | yes | yes | no |
| The VM boots without a service run by the customer | yes | no | no |

In split mode the receipt covers oCCAM's share
([the release receipt](release-a-secret.md#the-release-receipt)); the share
your releaser hands over has none. In customer mode oCCAM releases nothing,
so it signs no receipt: your releaser's own log is the only record.

A fourth mode, **`okms`**, is written but **not available yet**: built and
tested against a simulated OKMS only, never run against a real one, and the
service does not know it. In it oCCAM stores nothing and you run no
releaser: each key travels in the image encrypted under a key you create in
your own OKMS, which decrypts it only for an attested cVM and answers in
HPKE to the key the cVM's quote committed to. It waits for OKMS's attested
release (`occam-image build --key-mode okms --okms-url URL --okms-key-id
UUID ... --okms-ca-cert FILE`; one OKMS key per image; the CA of your OKMS's
server certificate is measured into the image, and the cVM trusts it alone
for your OKMS, never the public roots).

How each mode works:

| | `whole` | `split` | `customer` |
|---|---|---|---|
| Who releases the keys | oCCAM, each key whole | oCCAM **and** your share releaser, each one share (2-of-2 XOR) | your releaser alone, each key whole; oCCAM stores nothing and only attests |
| Who could open your disks without you | whoever controls the control plane and its key store (OKMS) | nobody: oCCAM's share alone opens nothing | nobody: oCCAM holds nothing |
| What you run | nothing after `register` | `occam-image releaser`, reachable by the cVMs at every boot | the same, holding the whole keys |
| Policy | `require_split_secret: false` (the tenant [hardening report](../reference/api-reference.md#hardening-report) counts such policies) | `require_split_secret: true` | `require_split_secret: true` (no value is stored under it) |
| A revoked cVM | refused by oCCAM at once | refused by oCCAM at once (its share) | refused by your releaser: it asks oCCAM's public revocation lookup for every result before it releases, and refuses when no answer comes |
| Verified on SEV-SNP | ● booted, the running agent attesting | ● booted; releaser stopped → disks locked | ● booted, both disk keys handed over by your releaser alone, none released by oCCAM; releaser stopped → disks locked; Kubernetes nodes run in this mode too |
| Verified on TDX | ● booted, keys released, the running agent attesting | ● booted, both shares released, the running agent attesting `UpToDate`; releaser stopped → disks locked | ● booted, its keys handed over by the customer's releaser, `verified` and `UpToDate`; a Kubernetes TDX node too |

**How to choose.**

- **`whole`** when you accept that the operator of the service can read your
  disk keys (they are sealed under your tenant's OKMS key, which the control
  plane opens without any attestation) and want no service of your own on
  the boot path. A build refuses it without `--acknowledge-operator-access`.
- **`split`** when the operator must not read your disks and you want
  oCCAM's revocation of a cVM to stop its share at once, with a receipt
  signed for every share oCCAM hands over. You run a releaser that every
  boot reaches.
- **`customer`** when oCCAM must hold no part of your keys at all: a stolen
  OKMS access, a copy of the service's database or root on its host gives no
  key of the image. `register` stores no secret, and refuses an image whose
  `<image id>-*` secrets the service already holds. The price: your releaser
  holds the keys whole (whoever holds `keys/*.kept` opens every cVM of the
  image), it is the only gate (its revocation check is oCCAM's word), no receipt exists,
  and no cVM of the image boots while it is down. Run it with
  `occam-image releaser`, which passes `--customer-keys`, `--tenant`,
  `--measurement` and `--policy-signer`, and pins the decision plane by
  value or through the operator's signed release log (`--release-key`,
  `--release-log`); trust on first use is refused for such an image. The
  SDK kit's
  [chapter 10, 4c](../../sdk-python/10-build-a-confidential-vm-image.md#4c-customer-mode-occam-holds-no-key).
  Not for a GPU image or a weights volume (refused); a Kubernetes node pool
  can use it (`occam-k8s node-image build --key-mode customer`).

## 1. Choose a launch profile

```bash
# your Linux machine
occam-image profiles
```

```text
profiles of the copy packaged in ovhcloud-occam 1.1.0 (…/site-packages/occam/_image_assets):
snp-ch-stage0-2c-2g  SEV_SNP  2 vCPU  2G  firmware sha256 4b4c2a3c877cdae6eb4c4a8642288d28155ec4df0fbbe5bd168d65951d6e25d9
    firmware from: Oak's stage0 (project-oak/oak 51814eefcdd50d58866a1f13268e162718b82a54, built in Oak's development container) with oCCAM's two stage0 patches (the kernel hashes table checked, VMPCK0 left to the kernel), the raw firmware, never the IGVM file; published by the control plane as oak-stage0-51814eef-occam-4b4c2a3c: occam-firmware fetch, or occam-image register --firmware, fetches it and checks its SHA-256
snp-epyc-v4-2c-2g  SEV_SNP  2 vCPU  2G  firmware sha256 9bc9ce1f1ad3769325f6fead0d391be002708e3353e01b3b3a886925232c28e6
    firmware from: AMD's AmdSev OVMF, a RELEASE build of edk2 556dcfb466 (edk2-stable202611), published by the control plane as amdsev-release-556dcfb466-9bc9ce1f: occam-firmware fetch, or occam-image build --firmware, fetches it and checks its SHA-256
snp-epyc-v4-4c-8g  SEV_SNP  4 vCPU  8G  firmware sha256 9bc9ce1f1ad3769325f6fead0d391be002708e3353e01b3b3a886925232c28e6
    firmware from: AMD's AmdSev OVMF, a RELEASE build of edk2 556dcfb466 (edk2-stable202611), published by the control plane as amdsev-release-556dcfb466-9bc9ce1f: occam-firmware fetch, or occam-image build --firmware, fetches it and checks its SHA-256
tdx-u2510-4c-8g  TDX  4 vCPU  8G  firmware sha256 83e3549c312d98f6dfa21676826a8d1f18f90cc3ff35699c459b7ce4497ed2be
    firmware from: Ubuntu 25.10 package ovmf 2025.02-8ubuntu3.2 (ovmf_2025.02-8ubuntu3.2_all.deb): /usr/share/ovmf/OVMF.fd
    images: its ACPI digests are an image launch
tdx-u2604-b300x8-16c-64g  TDX  16 vCPU  64G  firmware sha256 a8135e3ddf1a3217cf36fa579c3cd24baed74a7879a656a5d7097e828af0a72e
    firmware from: Ubuntu 25.10 package ovmf 2025.02-8ubuntu3 (ovmf_2025.02-8ubuntu3_all.deb): /usr/share/ovmf/OVMF.fd, published as ubuntu-25.10-ovmf-2025.02-8ubuntu3
    gpu: 8 functions 0000:1a:00.0 0000:40:00.0 0000:62:00.0 0000:73:00.0 0000:9a:00.0 0000:bd:00.0 0000:df:00.0 0000:f0:00.0 (a GPU image: --weights-image and --weights-root-hash, or --weights-size)
    images: its ACPI digests are an image launch
```

(The first line names `the checkout at …` instead when the SDK runs from a
checkout of the repository. A TDX profile's `images:` line says whether its ACPI digests
were generated for an image's launch; `REFUSED - …` names what is missing,
and `build` refuses that profile.) For SEV-SNP, ask the operator for the profile's
OVMF and check it:

```bash
# your Linux machine
sha256sum OVMF.fd      # must print the profile's 9bc9ce1f…28e6
```

A profile is a promise about the host: the cVM must be launched with exactly
its firmware, vCPU count and type, and SEV features, or its measurement is
another one and no key is released. The profile goes verbatim into the
image's `manifest.json`. Profiles are not signed yet.

**Another vCPU count or memory size.** One profile per TEE is published, and other
shapes are supported, differently on each TEE:

- **SEV-SNP: copy the profile yourself.** What enters the measurement is the
  firmware, the vCPU count (one VMSA page per vCPU), `snp.vcpu_type` and
  `snp.sev_features`; the memory size does not. A copy of a published
  profile with another `vcpus` (and the `memory` you want) and another
  `name`, keeping the same firmware, `vcpu_type` and `sev_features`, is
  supported: `occam-image build --profile ./my-copy.json`, `verify` and
  `register` accept it (the service computes the measurement through
  `/compute` with those `vcpus`), and `image-guest.sh`
  launches the manifest's vCPU count with `-smp N,maxcpus=255`, so at most
  255 vCPUs (`/compute` measures up to 512). Any copy, even one that changes
  only the memory, gives another image id, since the profile's bytes are
  part of it, so another measurement: build again. The cVM must then be
  launched with exactly that shape. Level of evidence: the measurement
  `/compute` gives for another vCPU count (8 vCPUs of `EPYC-v4`) has been
  verified equal to the hardware's, but no image has yet booted under a
  profile of another vCPU count.
- **Intel TDX: ask the operator.** The memory, the vCPU count, the QEMU
  version and the device list enter RTMR0 through the ACPI tables, which
  only the TDX host generates. The operator copies the profile (`name`,
  `vcpus`, `memory`), runs
  `sudo ./tdx-acpi-tables.sh --layout image --profile <copy>`
  on the TDX host and publishes the copy it writes; never a digest written
  by hand, never `tdx-u2510-4c-8g` edited in place. It reaches you by name
  with a release of the SDK (`occam-image profiles`) and, until then, as a
  file the operator hands you (`--profile FILE`). No TDX profile of another
  shape has been generated yet.

The format of a profile: `README.md` in the repository.

## 2. Build

```bash
# your Linux machine, in the directory that holds app.qcow2
# <region-name>: your oCCAM region, e.g. eu-west-gra
occam-image build --qcow2 app.qcow2 --profile snp-epyc-v4-2c-2g --key-mode whole --acknowledge-operator-access \
    --cp "$OCCAM" --tenant <your tenant id> --region <region-name> \
    --agent agent-pkg/usr/bin/occam-agent --ovmf OVMF.fd --out out/ \
    --build-container
```

> **Whole mode lets the operator read the keys.** A key stored whole
> is sealed under your tenant's OKMS key, which OKMS opens for the
> control plane's client certificate without any attestation, and that
> certificate is on the operator's host: the enclave protects the
> verdict, not these keys ([*Two promises, two trust models*](../reference/architecture.md#5-trust-boundaries)).
> A build refuses `--key-mode whole` without `--acknowledge-operator-access`.
> Choose `--key-mode split` to keep the keys from the operator.

For a split-key image, add the address at which **the cVM** will reach your
share releaser:

```bash
# your Linux machine
# <region-name>: your oCCAM region, e.g. eu-west-gra
occam-image build --qcow2 app.qcow2 --profile snp-epyc-v4-2c-2g --key-mode split \
    --share-releaser-url http://<releaser address>:8099 \
    --cp "$OCCAM" --tenant <your tenant id> --region <region-name> \
    --agent agent-pkg/usr/bin/occam-agent --ovmf OVMF.fd --out out/
```

- `--build-container` builds the builder container (`occam-image-builder:0.3.0`)
  first: from the SDK's packaged copy, or from a checkout when the SDK runs
  from one; the log names which. Needed once per SDK version.
- `--region` is the control plane's region name, lower case (`eu-west-gra`);
  there is no default.
- `--ca-cert` names the control plane's CA certificate if it is not publicly
  trusted; it goes into the image. `register` and `releaser` take the same
  option (below).
- `--net` is how the cVM gets its address: `dhcp` (default) or
  `static:<cidr>,<gateway>,<dns>`. It must match the network the launcher
  gives the cVM; ask them (on a network with no DHCP server, build with a
  static address).
- `--data-size` (default `4G`) is the size of `data.img`; `--ephemeral` puts
  the overlay's writable layer on a tmpfs instead of `/data` (lost at every
  power-off); `--kernel-version` picks a kernel other than the newest in the
  image's `/boot`; `--image-id` sets the 12-hex image id instead of letting
  the builder derive it; `--dry-run` prints the `docker` commands only;
  `--uid`/`--gid` set the owner of the outputs (required where there is no
  POSIX uid); `--container-image` and `--docker` name another builder image
  or Docker binary.
- `--secret NAME=PATH` (repeatable) names an application secret
  the running system's agent claims once enrolled and writes to PATH, under
  `/run/occam/secrets/` (`NAME?=PATH` when it may be absent); `register
  --secret-value NAME=FILE` stores its value. See
  [Application secrets](#application-secrets).
- `--secret-value NAME=FILE` on `build` too: the value of a
  secret given with `--secret`, read on your machine and mounted read-only
  into the builder, which measures its commitment and writes the value
  nowhere. Every cVM of the image then refuses any other value, one a host
  substituted on the way included. Give the same FILE to `register
  --secret-value`, which refuses another. A secret built without it is
  measured as *uncommitted*: the build says so, and the host can substitute
  its value in split and customer modes.
- `--split-signer THUMBPRINT` (key mode split): the RFC 7638 thumbprint of
  your tenant key, measured as `OCCAM_SPLIT_SIGNER`. Every cVM of the image
  then takes an uncommitted application secret only as your signed value for
  its stored name, which `register` writes with `--key`: oCCAM, which holds
  one share, cannot change the value by changing its share. Required in split
  mode when a secret is built without `--secret-value` (the Kubernetes join
  and network secrets and the API key list, signed in their own format,
  excepted); refused in the other modes and when every secret is committed.
- **Everything you pass is in the measurement** or in the image id: the
  control plane, region, tenant, releaser URL, network, key mode and the
  application secrets' names and paths are written into the measured
  initramfs or root. Changing any of them means a new
  build, a new id and a new registration.

What the builder does, each change listed in `manifest.json`'s `changes`: it
converts the QCOW2, copies the root (and a separate `/boot`) into a staging
tree, reduces `/etc/fstab` to what the overlay root needs, disables
`growpart`, cloud-init and the kernel post-install hooks (a kernel update in
the cVM cannot change a measured boot), masks the login consoles, installs the
agent with its unit and your control plane's settings, writes the network
configuration from `--net`, and adds `linux-modules-extra` of the image's
kernel from the pinned Ubuntu snapshot when a module the cVM needs
(`sev_guest` on Ubuntu 24.04) is not in the base package - a kernel version
the snapshot lacks is refused, naming the package. It then builds the root
filesystem reproducibly, its dm-verity tree, the LUKS2 container, the
initramfs and the expected measurement.

The output, in `out/`:

| File | What it is | Give it to the launcher? |
|---|---|---|
| `vmlinuz`, `initrd.img`, `cmdline` | your image's kernel, oCCAM's measured initramfs, the measured command line (`… roothash=<hex> occam.image=<id>`) | yes |
| `root.img` | LUKS2: your root filesystem and its dm-verity tree | yes |
| `data.img` | empty sparse file, formatted in the cVM at first boot | yes, one copy per cVM |
| `manifest.json` | image id, root hash, secret names, key mode, the control plane and (split) the releaser URL it was built for, its application secrets, profile, expected measurement, tool and container versions | yes (not secret) |
| `keys/` (0700) | whole: `root.key`, `data.key`; split: `root.held`, `data.held` (oCCAM's shares) and `root.kept`, `data.kept` (**yours**) | **never** |

It ends with `[occam-image] built image <id>, root hash …, expected measurement …; next: occam-image verify out/, then register`.

## 3. Verify

```bash
# your Linux machine
occam-image verify out/ --ovmf OVMF.fd
occam-image verify out/ --firmware        # or the profile's firmware, from the image's control plane
```

`--firmware` takes the firmware from the control plane the image was built
for (`manifest.json`'s `cp`; an image built by an older SDK needs `--cp`), and refuses a `--cp` that is not that one.

One line per check, `PASS`, `FAIL`, `WARN` or `SKIP`, then a count; exit 1 on
any `FAIL`. It checks the manifest, the files, the kernel's and initramfs's
SHA-256, that the command line carries exactly one `roothash=` and one
`occam.image=` equal to the manifest's, that `root.img` holds more than the
filesystem, the kept shares (split), the firmware against the profile,
on TDX that the profile's ACPI digests are an image launch's (`tdx.devices`)
and the kernel's Authenticode SHA-384 and the initramfs's SHA-384 against
the manifest (the three lines that make a whole-key TDX image's count 11), and
recomputes the expected measurement: on SEV-SNP with `sev-snp-measure` - a
tool that shares no code with oCCAM; on TDX with the builder's own
`tdx_launch` (packaged in the SDK), which checks that the outputs give the
manifest's value but is not a second implementation - the independent TDX
reading is the service's, at `register` ([Intel TDX](#intel-tdx)). Without `sev-snp-measure` installed (SEV-SNP), or without `--ovmf`, the measurement
check is `SKIP`.

To check that your build is reproducible, build a second time into another
directory with the same inputs and compare the two manifests' `image_id`,
`root_hash`, `initrd_sha256` and `expected_measurement`. ● Verified equal
across two split-key builds. `root.img`'s ciphertext differs between builds
(LUKS salts are random) and nothing measures it. **Register only one of the
two** (see [Rebuilding](#rebuilding-replacing-and-retiring-an-image)).

### Recompute the measurement with an independent tool

```bash
# your Linux machine
occam-image verify out/ --firmware --independent [--tdx-measure PATH]
```

`--independent` recomputes the launch measurement with a tool oCCAM did not
write, so that you need not trust oCCAM's arithmetic to trust the value you
pin:

- **SEV-SNP**: `sev-snp-measure` (virtee), already what `verify` runs; the
  line says so.
- **Intel TDX**: virtee's `tdx-measure`, on the same inputs (the profile's
  firmware, vCPUs, memory and ACPI tables, your `vmlinuz`, `initrd.img` and
  command line), given the profile's QEMU and OVMF versions. One line per
  register, `MRTD`, `RTMR0`, `RTMR1`, `RTMR2`, `PASS` when it equals oCCAM's
  value and `FAIL` naming the register when it does not; then the TD
  measurement composed from the tool's registers against the manifest's.

`tdx-measure` is a Rust program, not part of the SDK. Install the revision
the SDK names (`occam.tdx_xcheck.TDX_MEASURE_REV`):

```bash
# your Linux machine, with Rust
cargo install --git https://github.com/virtee/tdx-measure --rev <TDX_MEASURE_REV> --locked tdx-measure-cli
```

Without it on `PATH` (or `--tdx-measure PATH`) the TDX lines are `SKIP`, and
say how to install it. RTMR0 hashes the ACPI tables QEMU generates for the
profile; the SDK ships them for `tdx-u2510-4c-8g`, held to the profile's
`tdx.acpi` digests, and a profile published without them gives `SKIP` on
`RTMR0` and on the TD measurement: the other three registers are still
compared. A `SKIP` proves nothing. ● Observed on two TDX images the builder
made under `tdx-u2510-4c-8g`, the SDK installed from its package: 19 PASS,
0 FAIL each, the four registers and the TD measurement equal; on public
Ubuntu packages the tool also agrees with a real TD on MRTD and RTMR1.

![Who recomputes a launch measurement: for SEV-SNP, the builder and every verify run virtee's sev-snp-measure and the service's own code must agree at registration; for Intel TDX, oCCAM's two implementations agree at registration and verify --independent holds them to virtee's tdx-measure, register by register; the processor signs what was launched](../../architecture/occam-arch-measurement-verification.png)


## 4. Register

```bash
# the machine that holds your tenant key, with out/
occam-image register out/ --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policies policies.json \
    --ovmf OVMF.fd --credential-out image.credential
```

| Option | Default | Meaning |
|---|---|---|
| `--cp URL` | required | your control plane; recorded in `registration.json` for the releaser. The one the image was built for (`manifest.json`): another is refused before anything is read or sent |
| `--client-secret-file F`, `--client-id ID` | required, required | your OAuth client (`client_credentials`), the one the operator made for your tenant (`occam-<your tenant>`): the command assumes none ([Install and authenticate](../../sdk-python/02-install-and-authenticate.md#2-authenticate-to-the-api)) |
| `--key PEM`, `--key-password-file F` | required, - | your tenant key and the first line of its password file |
| `--policies JSON` | required | your policy definitions file; the image's policy is added to it |
| `--ovmf F`, or `--firmware [REF]` | one of the two | the profile's firmware (its SHA-256 is checked); `--firmware` takes it from `--cp`, the profile's unless `REF` names another ([Obtain and verify the firmware](obtain-and-verify-firmware.md)) |
| `--tcb-policy` | `standard` | `permissive`, `standard` or `strict` for the image's policy |
| `--tenant-id UUID` | - | only for an administrator acting on a tenant |
| `--replace-secrets` | off | replace keys already stored for this image id ([Rebuilding](#rebuilding-replacing-and-retiring-an-image)) |
| `--kept-elsewhere` | off | split mode, your shares (`out/keys/*.kept`) stay on the machine that built the image and runs your releaser, and are not checked here - `register` says so and names what to carry back there (`registration.json`, an application secret's `keys/NAME.kept`). Without it a missing share is refused before anything is written. A whole-key image refuses it |
| `--listen ADDR:PORT` | the host and port of the image's `--share-releaser-url` (`manifest.json`), `127.0.0.1:<port>` when that host is `10.0.2.2` (a TD on QEMU user networking), else `<host:port of the --share-releaser-url given to build>` | only fills the releaser command `register` prints |
| `--ca-cert FILE` | - | the control plane's CA certificate (PEM), when a private CA issued its TLS certificate. The token request, every call and `--firmware` go through it, and the releaser commands `register` prints carry it. |
| `--insecure` | off | skips TLS verification; for a test control plane only; refused with `--ca-cert` |
| `--credential-out FILE` | - | also issues the image's **enrolment credential**: scoped to this measurement, signed with your key, written to `FILE` (0600) and `FILE.meta`; the launcher attaches it ([6](#6-hand-the-image-to-whoever-launches-it)) |
| `--credential-lifetime`, `--credential-max-nodes` | `30d`, no bound | its lifetime (365 days at most), and how many distinct cVMs it admits - every boot of an image is a new node |
| `--secret-value NAME=FILE` | - | repeatable: the value of an application secret the image was built with (`--secret`), stored bound to the image's policy; in split mode a share, the other written to `out/keys/NAME.kept` (0600). FILE is yours and is not shredded ([Application secrets](#application-secrets)) |

A new tenant requires an enrolment credential (an earlier tenant once it turns the setting on, every tenant from 2026-12-01):
without one a cVM's enrolment is refused and its disks stay locked.
`--credential-out` (issued once the rest of `register` has succeeded), or
`occam-credential issue … --measurement <the image's>` later, gives one; it is
a secret, handed to the launcher for the launches you allow, never put in the
image.

`register` need not run where you built. It reads `manifest.json`,
`cmdline`, `vmlinuz`, `initrd.img` and the key files it uploads -
`keys/*.key` (whole) or `keys/*.held` (split) - and requires nothing else: copy those to
the machine that holds your tenant key, and for a split image pass
`--kept-elsewhere`, so that your `keys/*.kept` never leave the machine that
built the image and runs your releaser; carry `registration.json` back there
once it has run. `register`
shreds the uploaded key files only on the machine where it runs: **shred
them on every other copy yourself**, e.g. on the build machine
`shred -u out/keys/*.key` (whole) or `shred -u out/keys/*.held` (split - and
keep your `*.kept` shares, backed up, where you choose).

In the order that refuses least, writing nothing until every local check and
your key's identity pass:

1. **The service computes the measurement** from the image's firmware,
   kernel, initramfs, command line and the profile's vCPUs, with the root
   hash (`POST /api/v1/enclaves/mrenclaves/compute`, recorded
   `source = build`), and `register` stops unless it equals the builder's
   expected measurement - two implementations that share no code. Under gate 2 the whitelist is re-signed with your key.
2. **The image's policy**, `image-<id>`: the profile's TEE type, this
   measurement only, `require_measured_root: true`, `require_split_secret`
   per key mode, `tcb_policy` from `--tcb-policy` (default `standard`),
   results valid 3600 s, certificates 14400 s. It is added to your
   `policies.json`, written to the service, and the whole set re-signed at the
   next epoch. Between the two, your tenant's attestations are refused for a
   moment: the switch working. **Leave `--tcb-policy` at `standard` for
   SEV-SNP**: AMD publishes no TCB status, so an SEV-SNP result's
   `tcb_status` is `NotPublished`, which `strict` refuses.
3. **The keys**: `<id>-root` and `<id>-data` stored in your tenant's secret
   store, bound to that policy - whole (`*.key`) or as oCCAM's shares
   (`*.held`, `is_share`) - and each uploaded file shredded once the service
   holds it. In split mode `keys/root.kept` and `keys/data.kept` stay: they
   are your shares. A missing one is refused with the local checks, before
   anything is written, unless `--kept-elsewhere`.

It writes `out/registration.json` - image id, tenant, control plane, audience,
measurement, your policy signer's thumbprint, the epoch it signed, secret
names, key mode - which `occam-image releaser` reads. A second `register`
over an image already registered signs nothing and stores nothing again
(with `--credential-out`, it issues another credential).

**Back up `keys/*.kept` (split mode).** They exist nowhere else; without them
no cVM of this image ever opens its disks again.

## 5. Split mode: run your share releaser

Skip this step for a whole-key image (`occam-image releaser` refuses one).

Your releaser holds your share of each key. It answers a cVM only with a
verdict **signed by the attested decision plane** about **this image's
measurement**, under **a policy set signed by your key** at the registered
epoch or later, carrying a nonce it issued itself; and it answers only with
your share **wrapped** to the key the cVM's quote commits to. It needs to reach
the control plane (to fetch the decision plane's evidence) and to be reachable
by the cVMs at the `--share-releaser-url` you built with.

**Trust the decision plane through the release log (recommended).** The
releaser checks the evidence of the key that signed the verdict against
AMD's root and requires the guest's measurement to be one you accept. Every
deployment of oCCAM moves it; the operator signs each new one, offline, in a
release statement appended to a public log in the deployment's bucket
(`https://<storage-host>/release-log/`, the address the discovery document's `release_log` key gives), so give the releaser the release key and the log, and no re-pin
is needed:

```bash
# your releaser host
occam-image releaser out/ --release-key release-key.pub.pem --release-log https://<storage-host>/release-log/ \
    --min-dp-snp-tcb <bl,tee,snp,ucode> \n    [--min-statement-age 7 --release-log-state /var/lib/occam/release-log-state.json]
```

Take the release key's public half once, from the bucket
(`https://<storage-host>/release-log/release-key.pub.pem`), and **compare its key id
with one you obtained outside the control plane** (the operator's
announcement, your contract): `python -c "from occam import release_statement as r;
print(r.key_id(r.load_public_key(open('release-key.pub.pem','rb').read())))"` must print
`0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY`. The bucket and the control plane are the operator's: neither alone
vouches for the key. The rules: [the SDK kit, chapter 10](../../sdk-python/10-build-a-confidential-vm-image.md#4-split-mode-your-share-releaser).
In occam-sdk 1.1.0, with `--min-dp-snp-tcb` (the
decision plane's own SEV-SNP evidence held to your TCB floor; the releaser
warns at start without it), `--release-log-min-index N` and
`--max-statement-age DAYS` ([Release a secret](release-a-secret.md)); not yet
run by a customer.

**Or pin the decision plane's measurement (the fallback).** Every decision-plane instance has one
measurement, which the operator publishes; you can also reproduce it
([Verify the decision plane](verify-the-decision-plane.md#2-decide-which-measurements-you-trust)).
To see what the control plane runs now:

```bash
# your releaser host
occam-image releaser out/ --decision-plane-measurement-from-cp --print-systemd-unit
```

That fetches `<control plane>/.well-known/signer-evidence`, verifies it
against AMD's root and prints `the decision plane at … proves measurement
<96 hex>; pin it: --decision-plane-measurement <96 hex>` before the unit. This
is **trust on first use** of whatever the operator runs today, and it says so:
compare the value with the one the operator published before you pin it.
Then run the releaser with the value pinned:

```bash
# your releaser host - in the foreground
occam-image releaser out/ --decision-plane-measurement <96 hex>
```

**A control plane under a private CA**: add
`--ca-cert CA.pem`. The releaser fetches the decision plane's evidence
verifying the control plane's certificate against that CA, and so does
`--decision-plane-measurement-from-cp`; the unit `--print-systemd-unit`
prints carries it as an absolute path.

or install it as a service:

```bash
# your releaser host
occam-image releaser out/ --decision-plane-measurement <96 hex> \
    --print-systemd-unit > occam-share-releaser-<image id>.service
```

The unit's comments say where to install it and which `User=` to set (the
owner of `out/keys`); it runs the same command with the measurement pinned,
read-only on `out/`. The command's own
`[occam-image]` lines (where it listens, the loopback warning, a trust on
first use) go to standard error, and the file holds the unit alone. `--listen` defaults to the host and port of the
image's `--share-releaser-url`, from its `manifest.json`, and the releaser says so at its start; pass it when this host
reaches that address through NAT (`0.0.0.0:<port>`) or when the URL is
`https://` (a proxy in front). For an image whose manifest names no
releaser address (an older SDK), the default is `127.0.0.1:8099`, which a
cVM reaches only through a proxy on that host, and the command warns about
it at its start, before it prints a unit too.

On TDX with QEMU user networking, an image built with `--share-releaser-url http://10.0.2.2:<port>`
is served by a releaser on the host that launches its TDs, listening on
`127.0.0.1:<port>`, its default for such an image, and nothing is warned:
the TD reaches that host's loopback at `10.0.2.2`, and the releaser, which
holds your shares, is exposed to no network. The share releaser binds its address
before it fetches the decision plane's evidence (with
`--decision-plane-measurement-from-cp`, after its trust on first use), and a
refusal names its cause (an address that is not this host's, a port in use).

**When the operator rebuilds the decision plane, its measurement moves**, and
a releaser that pins by value refuses every verdict until you pin the new
value (one given the release log accepts it once its statement is
published): cVMs of your image then stay locked. `--decision-plane-measurement` is repeatable, so you
can accept the old and the new value across a planned change.

● Verified: the releaser served both shares of a split-key image only after
those checks, and with the releaser stopped the cVM's disks stayed locked;
`occam-image releaser`, from a pip install, verified the decision plane's
evidence and served the shares, the split-key cVM reaching `switch_root`
and its enclave `verified`. (The printed unit itself: see
[Not yet available](#not-yet-available).)

### Application secrets

Verified on SEV-SNP in a whole-key cVM: the running system's agent claimed
the secret once enrolled and wrote it to its path, both lines on the serial
console; in split mode too, your releaser serving the secret's share and
the agent recombining it.
A secret your application needs is built in by name and stored by value:
`build --secret db-password=/run/occam/secrets/db-password` writes
`OCCAM_SECRETS` into the image's measured `/etc/occam/agent.env` (and, in
split mode, `OCCAM_SHARE_RELEASER_URL`, since the image's policy requires
split secrets); `register --secret-value db-password=FILE` stores the value
as `<image id>-db-password`, bound to the image's policy, whole or as two
shares (yours in `out/keys/db-password.kept`), and `occam-image releaser`
serves that share too. Each image has its own copy, so a rebuilt image's
values are registered with it and two images run side by side; rotation is
`register --secret-value` again (or `client.put_secret("<image id>-NAME",
…)`). `root`, `data` and `data-next` are not names: prefixed, they are the
disk keys'. Once enrolled, the running system's agent writes the value to the path:
mode `0400`, owner `occam`, on a tmpfs that goes when the agent stops. Your
service reads it as root, or copies it for its own user as it starts
(`ExecStartPre=+…`): the kit's [step 4b](../../sdk-python/10-build-a-confidential-vm-image.md#4b-application-secrets)
has the unit. A value changed on the service reaches a running cVM at its
next boot.

### Plain volumes: data that needs no encryption

> **Status: verified on AMD SEV-SNP**, in the three key modes
> (whole, split, customer): each image booted twice, its volumes formatted at
> the first boot and found again at the second, one of them built
> `:follow-symlinks`. AMD SEV-SNP profiles only. Not yet verified: a mount
> point owned by another account than root.

`/data` is encrypted and every block of it is authenticated, which costs
every write. For data that is public and that your application verifies
itself (a blockchain ledger, a download cache), you can add dedicated disks
that are **not encrypted and have no integrity**:

```bash
occam-image build ... --plain-volume ledger=/var/lib/ledger:200G
```

`NAME=PATH:SIZE[:follow-symlinks]`, repeatable, four at most. `NAME` is a lowercase letter then
lowercase letters and digits (11 at most); `PATH` is the mount point, under
`/srv`, `/mnt` or `/var/lib`, empty or absent in your QCOW2; `SIZE` as
`--data-size`. If your application does not run as root, create the mount
point in your QCOW2, empty, with the owner and mode it needs: the volume
takes them when the cVM formats it at its first boot. The build writes `plain-ledger.img` beside `data.img`: hand it
to whoever launches the image with the rest.

| | Root | `/data` | A plain volume |
|---|---|---|---|
| What goes there | your binary, libraries, configuration | your application's private state | public data your application verifies |
| The host can read it | no | no | **yes** |
| The host can change it unseen | no | no | **yes** |
| Cost on writes | read-only | high | none |
| Code runs from it | yes | yes | never (`noexec`) |
| A symbolic link on it is followed | yes | yes | no, unless you ask |

A plain volume works the same in the three key modes: it has no key, so who
holds your disk keys changes nothing of it.

What does not change: your binary is in the root, encrypted, verified and in
the measurement; your keys arrive as application secrets, in memory, after
attestation. Which volumes exist and where each is mounted is part of the
measured root, so the host cannot add one or move one.

In the cVM each volume is mounted by `occam-plain-volume@<NAME>.service`. A
service of yours that needs it says so:

```ini
[Unit]
After=occam-plain-volume@ledger.service
Requires=occam-plain-volume@ledger.service
```

**Never put on a plain volume**: a private key, a wallet, a password, an
executable or a configuration file your application trusts. The host reads
it, rewrites it, or puts an older copy back, and nothing in the cVM notices.

**Symbolic links.** No symbolic link on a plain volume is followed
(`nosymfollow`): the host writes that disk, and a link it planted towards
one of your secrets would otherwise send your application there. If your
application keeps links of its own in its data, end that volume's entry
with `:follow-symlinks` (`ledger=/var/lib/ledger:200G:follow-symlinks`),
and have it check where a path leads before it opens it. The default needs
an image based on Ubuntu 24.04 or later; the build refuses an older one
and says so.

## 6. Hand the image to whoever launches it

Give the launcher `vmlinuz`, `initrd.img`, `cmdline`, `root.img`, `data.img`
and `manifest.json`, and the enrolment credential `register --credential-out`
wrote, by a channel you trust: it is a secret. **Never `keys/`.** Each cVM
needs its own copy of the empty `data.img`; one image can run as several cVMs,
and each cVM is its own node (`occam-image-<id>-<8 hex>`, drawn at every
boot).

The launch must match the profile and the image contract: the profile's
firmware, vCPU count and type and SEV features, a measured direct boot of
`vmlinuz` and `initrd.img` with `cmdline` as the exact command line
(`kernel-hashes=on` on SEV-SNP), `root.img` as the **first** virtio-blk drive
(`vda`, read-only), `data.img` as the **second** (`vdb`), the credential's
drive as the **third** (`vdc`, read-only: a tar of the one file
`enrolment.credential`), and a network device. On SEV-SNP the third drive is
there only with a credential: SEV-SNP measures no device. On TDX it is there
at **every** launch - the credential's tar, or 64 KiB of zeros, which the cVM
reads as no credential - because a TD measures its device list (the ACPI
tables, in RTMR0) but not the drives' contents: the TD's measurement is then
the same with a credential or without, whichever credential it is. For the
SEV-SNP profile, its `qemu_args_hint` is the QEMU command line of the
verified launches; the TDX profile names its device list (`tdx.devices`) and
its launch shape is the one `image-guest.sh` applies (the profile's QEMU
package version, 4 vCPU, 8G, those devices).

```bash
# the TEE host, as root: image-guest.sh as `occam-host scripts --out DIR` writes it (the SDK's occam/_image_assets)
sudo ./image-guest.sh out/ --ovmf <the profile's firmware> --enrolment-credential image.credential
```

The verified launches used
`image-guest.sh` (also packaged in the SDK as
`occam/_image_assets/image-guest.sh`), which refuses artefacts or a firmware
that are not the manifest's before it launches and writes the serial console
to `console.log`; it is launcher tooling, run on the TEE host. The packaged
copy needs no file beside it: for a TD it reads the quote service's
transport from `/etc/qgs.conf` itself (the Unix socket, Intel's default, or
the vsock port the file names). A TD launched from the packaged copy, rather
than from a checkout, has not yet been observed on a TDX host.

Ask the launcher for the serial console when a cVM does not come up: it is the
only place the cVM says why ([When the cVM stops](#when-the-cvm-stops)).

## 7. Check that it attests

A cVM that reached your system shows, on its console:

```text
occam-init: root verified against <root hash>
occam-init: first boot: /data has no LUKS header - formatting it with the released key
occam-init: overlay root mounted (upper on data); switching to the verified root
occam-init: switch_root to /sbin/init of image <id>
```

Then, in the dashboard (**Enclaves**) or with the SDK, an enclave whose
`node_id` is `N_occam-image-<id>-<suffix>_<32 hex>` (the service's `N_<hostname>_<hash>`), `verified`, its
`evaluated_policy_name` `image-<id>`, with a passing attestation every minute:

```python
# your machine
for e in client.list_enclaves(status="verified"):
    if e["node_id"].startswith("N_occam-image-"):
        print(e["id"], e["node_id"], e["tcb_status"], e["evaluated_policy_name"])
```

Verify its results as any Relying Party does:
[Consume an attestation result](consume-an-attestation-result.md). Expect two
certificates per boot in the enclave's history: one for the initramfs's claim,
one for the running system's agent, the first revoked as superseded. The running
system's agent writes its lines to the serial console in images built with
and none in earlier ones
([When the cVM stops](#when-the-cvm-stops)); the service's records are the
evidence.

### Keep the credential alive

The enrolment credential expires (30 days by default, `--credential-lifetime`,
365 days at most), and `register --credential-out` prints the date. Each boot
of an image is a new node and enrols with it, so after that date any boot or
reboot of the cVM is refused (`403 OCCAM_ERR_018`, the agent exits 79 in the
initramfs), its keys are not released and it does not come up; a cVM already
running keeps running. Before the expiry, on the machine that holds your
tenant key:

```bash
# the machine that holds your tenant key, with FILE and FILE.meta from --credential-out
occam-credential renew --cp https://<domain> --client-id <your client id> --client-secret-file client_secret \
  --credential FILE --key tenant.pem --key-password-file tenant.pass --expires 30d --keep-previous
```

It issues the successor for the same tenant, bound and measurement (from
`FILE.meta`; no rebuild), signed with your key, written over `FILE`. Hand the
new `FILE` to the launcher by the same trusted channel (a new credential's
drive, `image-guest.sh OUT --enrolment-credential FILE`, or on OpenStack Nova
the user data of a server created or rebuilt with it), then revoke the
previous one (`occam-credential revoke <previous id>`). Without
`--keep-previous`, `renew` revokes it at once and a boot before the launcher
holds the new file is refused. `occam-doctor` warns when an active credential
expires within 14 days.

## Intel TDX

> **Verified for a whole-key image** on Intel Xeon (Ubuntu 25.10, QEMU
> `1:10.1.0+ds-5ubuntu2.6`): built, verified, registered, booted to
> `switch_root`, its running agent attesting. **And for a split-key image
> with its enrolment credential**, under the image-launch profile (below).
> The rest is in [Not yet available](#not-yet-available).
>
> **The TDX profile's ACPI digests are generated for the image's devices.**
> A TD launched from an image has the enrolment credential's drive as a
> third drive, at every launch. The operator
> regenerates them on the TDX host whenever the device list changes -
> `sudo ./tdx-acpi-tables.sh --layout image --profile tdx-u2510-4c-8g.json` -
> and publishes the profile it writes; until then `occam-image build`,
> `register` and `verify` and `image-guest.sh` refuse the profile with that
> command, before anything is built, written or launched. An image built
> under older digests is another measurement than any launch gives: build
> it again under the new profile (a new image id).

The commands are the SEV-SNP ones with the TDX profile, in order:

```bash
# the build machine, Ubuntu 25.10
# <region-name>: your oCCAM region, e.g. eu-west-gra
sudo apt install python3.13-venv          # python3 -m venv fails without it
python3 -m venv .venv && . .venv/bin/activate
python -m pip install "ovhcloud_occam-1.1.1-py3-none-any.whl[image]"   # or ".[image]" in a checkout of the public repository
# the agent package, fetched and checked as in "Before you start" (signing key, CHECKSUMS.sig, the .deb's hash)
dpkg-deb -x occam-agent_<version>_amd64.deb agent-pkg
sha256sum OVMF.fd      # 83e3549c…d2be: Ubuntu 25.10's ovmf 2025.02-8ubuntu3.2, /usr/share/ovmf/OVMF.fd
occam-image build --qcow2 app.qcow2 --profile tdx-u2510-4c-8g --key-mode whole --acknowledge-operator-access --net dhcp \
    --cp "$OCCAM" --tenant <your tenant id> --region <region-name> \
    --agent agent-pkg/usr/bin/occam-agent --ovmf OVMF.fd --out out/ --build-container
occam-image verify out/ --ovmf OVMF.fd
```

```bash
# the machine that holds your tenant key, with a copy of the whole out/
occam-image register out/ --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policies policies.json --ovmf OVMF.fd
# add --credential-out image.credential (step 4): a tenant that requires a credential refuses the TD without it
# then on the build machine's copy (register shredded only its own): shred -u out/keys/*.key
```

● What each step gives:

- **`build`**: the image from an Ubuntu 24.04 cloud QCOW2, in about a
  minute, the builder container built from the copy packaged in the SDK,
  and its expected TD measurement.
- **`verify`**: all PASS, the TD measurement recomputed (11 lines for a
  whole-key image, [3](#3-verify)). On a copy with one byte of `initrd.img`
  changed, the initramfs digest and the TD measurement `FAIL`.
- **`register`**: the service's `/compute?tee_type=TDX` **with the root
  hash** computes the same TD measurement from the firmware's TDVF metadata
  (MRTD), the TD HOB, the configuration firmware volume, the profile's ACPI
  tables, the boot variables of an empty variable store, the kernel, the
  command line, the initramfs and the root filesystem's dm-verity root hash.
  Whitelist re-signed, policy set signed, the two secrets stored, the key
  files shredded.
- **Boot**, by the operator with `image-guest.sh`: DHCP
  lease (QEMU user networking), **keys released** - so the TD measurement
  the hardware reported equalled the registered one, the profile's ACPI
  digests included - root verified by dm-verity (full check), `/data`
  formatted at first boot, `switch_root` into the customer's Ubuntu. Its
  console shows no login prompt and no cloud-init. Then the running
  system's agent attests: an enclave `N_occam-image-<id>-<suffix>…` (TDX),
  `stale` once the TD is stopped.

● **A split-key image**, built on the TDX host and registered on the
machine that holds the tenant key. The commands are the split-key ones
with the TDX profile; the TD, on QEMU's user network, reaches a releaser on
its host at `10.0.2.2`:

```bash
# the TDX host
# <region-name>: your oCCAM region, e.g. eu-west-gra
occam-image build --qcow2 app.qcow2 --profile tdx-u2510-4c-8g --key-mode split \
    --share-releaser-url http://10.0.2.2:8099 --net dhcp --firmware \
    --cp "$OCCAM" --tenant <your tenant id> --region <region-name> \
    --agent agent-pkg/usr/bin/occam-agent --out out/ --build-container
occam-image verify out/ --firmware --cp "$OCCAM"
# after register (--firmware --credential-out FILE), on the TDX host
occam-image releaser out/ --decision-plane-measurement <HEX96> --listen 127.0.0.1:8099
# the launcher (step 6), as root on the TDX host: image-guest.sh as `occam-host scripts --out DIR` writes it
sudo ./image-guest.sh out/ --ovmf OVMF.fd --enrolment-credential FILE
```

With occam-sdk 0.7.x the releaser warns that no cVM reaches a loopback
address. `--listen` is not needed for such an image:
`127.0.0.1:<port>` is its default, and nothing is warned.

- **`build`** and **`verify`**: `verify` 0 FAIL.
- **`register`**, run on the machine that holds the tenant key: the
  service computed the builder's TD measurement, stored its two shares and
  issued the image's enrolment credential.
- **Boot**: the releaser verified the decision plane's evidence and
  released its share of each key, the service its own, each wrapped to the
  TD's quote-bound key; the root verified, `switch_root`, then the running
  system's agent attested, `UpToDate`, each certificate issued by
  the image's credential.
- **Refused**: launched again with the releaser stopped, the TD kept its
  disks locked (`the keys of image <id> were not released after N
  attempts: the disks stay locked`).

What differs from SEV-SNP:

- **The firmware** is Ubuntu 25.10's `ovmf 2025.02-8ubuntu3.2`,
  `/usr/share/ovmf/OVMF.fd`, SHA-256 `83e3549c…d2be`; any copy with that
  SHA-256 is the profile's firmware, and nothing has to come from the
  operator. A host whose installed `ovmf` package is older takes the file
  from that version's `.deb` ([obtain and verify the firmware](obtain-and-verify-firmware.md#tdx-the-distributions-package)),
  or `occam-image build --firmware` fetches the profile's firmware from the
  control plane, checked by its SHA-256.
- **The measurement** is the TD measurement, SHA-384 over MRTD and RTMR0-2:
  the kernel is measured into RTMR1, the initramfs and command line into
  RTMR2. `register` sends the image's kernel Authenticode digest, initramfs
  digest, command line and root hash to `/compute?tee_type=TDX`.
- **The launch** must use the profile's QEMU version, firmware, vCPUs,
  memory and **device list** (`tdx.devices`): the ACPI tables QEMU generates
  are in RTMR0 and describe every device and its PCI slot, so
  `image-guest.sh` refuses another QEMU package and a profile whose digests
  were generated for other devices. The drives' contents and formats are not
  in the tables, only the devices.
- **`verify`'s recomputation is the builder's own code** (`tdx_launch`), so a
  `PASS` says the outputs give the manifest's value, not that a second
  reading of Intel's, edk2's and QEMU's formats agrees. That second reading
  is the service's Rust, and `register` refuses a difference.
- **In the cVM**, `/init` requires `/dev/tdx_guest` and configfs-tsm
  (`/sys/kernel/config/tsm/report`), through which the agent obtains a quote
  from the host's Quoting Enclave. The host must run Intel's QGS
  ([TEE support matrix](../reference/tee-support-matrix.md)).

## What the cVM does at boot

The initramfs's `/init`, inside the measurement, in this order; every failure
prints `occam-init: FATAL: <reason>`, shreds any key it holds and powers the
cVM off:

1. Loads the guest modules from your image's `/lib/modules`, reads its
   measured configuration (`/etc/occam/node.env`, read as data, never
   executed), and checks the TEE device (`/dev/sev-guest` or
   `/dev/tdx_guest`) and the command line's single `roothash=` and
   `occam.image=` tokens.
2. Brings up the network (DHCP or the static address built in).
3. Draws this cVM's node id, and takes the enrolment credential from the
   third drive (`vdc`): a tar of the one file `enrolment.credential`, copied
   into `/run` for the agent. No drive, or an empty archive (a TD launched
   without one): it enrols without a credential, which your tenant refuses.
4. Runs `occam-agent --claim-once`: enrol, attest,
   and claim `<id>-root` and `<id>-data` - from oCCAM, and in split mode from
   your releaser too. A transient failure is retried every 10 s, five
   attempts in all.
5. Opens `root.img` read-only with the root key and shreds the key, then runs
   `veritysetup verify` over the **whole** root against the measured root hash
   before opening it with dm-verity. The tree is inside the encryption, so the
   keys necessarily come before the check; a changed ciphertext decrypts to
   garbage and fails the check before anything is mounted.
6. Opens `data.img` with the data key, or formats it at first boot (LUKS2,
   `--integrity hmac-sha256`, ext4), and shreds the key.
7. Mounts an overlay - lower: the verified root, read-only; upper:
   `/data/overlay` (or a tmpfs with `--ephemeral`) - and `switch_root`s to
   your `/sbin/init`. The verified root and `/data` stay visible at
   `/run/occam-image/lower` and `/run/occam-image/data`.

## Errors and refusals

### When the cVM stops

The reason is the last `occam-init: FATAL:` line on the serial console.
After `switch_root`, the running system's agent writes there too - its
attestations, each application secret written (`secret written`), its
refusals - in images built with before it,
its unit's lines were logged below the level journald copies to the console,
and none reached it.

| Console line | Cause | What to do |
|---|---|---|
| `the keys of image <id> were not released after 5 attempts: the disks stay locked` | no key was released: in split mode your releaser is stopped or unreachable, or refuses (another decision-plane measurement than the one pinned, a policy set below the registered epoch); or the cVM's measurement is not the registered one (launched off-profile: firmware, vCPU count or type, command line); or your signed set no longer covers the image; or the control plane is unreachable | check your releaser's log first; then the enclave's `fail_reason` (`client.enclave_history(id)`); then ask the launcher whether the launch matched the profile |
| `occam-agent --claim-once exited <n>: not a transient failure, not retrying` | a final refusal, or an image whose agent configuration is wrong (exit 78); **77**: the image's policy is retired, which is never undone; **79**: the enrolment credential was refused, or none was given and your tenant requires one (also a revoked node, `OCCAM_ERR_010`; a cVM's `/init` draws a new node name at every boot, so it is the running system's agent that meets that one, after a revocation heard at run time - the VM then still running, its disks open, until whoever runs it stops it) | read the agent's lines above it; a refusal at enrolment is explained in [Enroll a TEE node](enroll-a-tee-node.md); for 77, none: a retired policy releases nothing again, so this image's keys stay locked; for 79, launch with a valid credential (`register --credential-out`, `occam-credential issue`). To keep the image out rather than one boot, withdraw its measurement or retire its policy and revoke its credentials ([What a revocation reaches](revoke-an-enclave.md#what-a-revocation-reaches-and-what-it-does-not)) |
| `/dev/vdc is not a tar archive: the credentials disk is unusable`, `the credentials disk holds '…', not enrolment.credential alone`, `enrolment.credential on /dev/vdc is empty` (or `is not a regular file`) | the third drive is not what `image-guest.sh --enrolment-credential` writes | launch with the credential file itself; on TDX, with `image-guest.sh`, which writes the drive |
| `dm-verity refused the root against <hash> (full check): it is not the root this image was built with` | `root.img` was changed after the build - on the host, in transit, or by a different file. The keys were released: the measurement was right | give the launcher the `root.img` of this build again; compare its size and the manifest |
| `the released root key does not open /dev/vda: another key, or a header changed on the host` | `root.img` comes from another build of the same image id, or the keys were replaced with `--replace-secrets` after this build, or the header was changed | use the `root.img` of the build that was registered |
| `the released key does not open /data: another key, or a header changed on the host` | `data.img` was formatted by another image or build, or by this image before its keys were replaced | give this cVM an empty `data.img`, which **loses** that volume's data, or find out what changed the header |
| `no DHCP lease on eth0 after 10 attempts` | built with `--net dhcp` on a network with no DHCP server | rebuild with `--net static:<cidr>,<gateway>,<dns>` (a new image id) |
| `no eth0: virtio_net did not bind` | no network device given to the cVM | the launch needs a virtio network device |
| `no /dev/vda: vda is the encrypted root, vdb the data volume` (or `/dev/vdb`) | a drive missing, or not virtio-blk | `root.img` first, `data.img` second, both virtio-blk |
| `no /dev/sev-guest: the guest driver did not load, or this is not a SEV_SNP guest` (or `/dev/tdx_guest`, `TDX`) | the cVM was not launched as a confidential guest, or the guest module is missing | launch per the profile; a module missing from the build is a builder defect to report |
| `no /sys/kernel/config/tsm/report: configfs-tsm is missing (tsm_report), so this TD cannot produce a quote` | TDX: the image's kernel lacks `tsm_report` | a kernel with configfs-tsm (Ubuntu 25.10's has it) |
| `the command line carries <n> roothash= tokens; exactly one is required: this boot binds no root` (and the other `roothash=` / `occam.image=` lines) | the launcher did not pass `cmdline` exactly | pass the file's contents as the whole command line |
| `no /etc/occam/node.env: this initramfs was not built by occam-image`, `IMAGE_ID …`, `KEY_MODE …`, `node.env sets … more than once` | an initramfs that is not the build's | give the launcher the build's `initrd.img`; `occam-image verify` checks its digest |
| `luksFormat /data failed`, `mkfs /data failed` | first boot could not format `data.img` (too small, read-only) | a writable `data.img` of the built `--data-size` |
| `the root has no /sbin/init` | your QCOW2's root has no init | fix the QCOW2 and rebuild |

### When `occam-image` refuses

On your machine (the same messages as `ImageError` from `occam.image`):

| Message | Cause | What to do |
|---|---|---|
| `no container image occam-image-builder:0.3.0: build it with --build-container, or load it` | the builder container is not on this machine | add `--build-container` |
| `--ovmf has sha256 …, profile … names …` | not the profile's firmware | get the profile's firmware from the operator |
| `--key-mode split needs --share-releaser-url: …` | split without the releaser's address | add `--share-releaser-url` |
| `profile tdx-u2510-4c-8g: its ACPI digests were generated with the devices …; a TD launched from an image … has …: regenerate them on the TDX host: …` (also in `verify`, `register` with `Nothing was written`, and `image-guest.sh`) | a TDX profile whose ACPI digests are not those of an image's launch, which has the enrolment credential's drive (`tdx.devices`) | the operator runs the command the message names and publishes the profile it writes; build again under it |
| `the builder exited <n> (its output is above); nothing in out/ is to be trusted` | the container failed; it names the step (a QCOW2 with no root partition, a kernel version the package snapshot lacks, …) | read its output; delete `out/` before building again |
| `signed policies are not on for this tenant: …` | your tenant has no signed policies | a tenant with other workloads: kit [chapter 3](../../sdk-python/03-enrol-your-enclave.md); a new tenant whose first workload is this image: kit chapter 10, [step 2b](../../sdk-python/10-build-a-confidential-vm-image.md#2b-a-new-tenant-the-first-signed-set) |
| `the tenant's key is <thumbprint>, --key is <thumbprint>` | not your tenant's registered key | the right `tenant.pem` |
| `your definition file names policies the service does not hold: […]` | `policies.json` is not the file your set was signed from | use that file |
| `the service computed <hex>, the builder expected <hex>: two implementations disagree, …` | the service and the builder disagree; nothing was signed, but the compute call approved the service's value | report it, and remove that value with `OccamClient.remove_measurement('<hex>')` unless wanted |
| `the service already holds <id>-root, <id>-data: another build of image <id> was registered, …` | this image id was registered from another build | see [Rebuilding](#rebuilding-replacing-and-retiring-an-image) |
| `policy 'image-<id>' exists in your file with other measurements (…): the same image id built twice must give the same measurement - compare the two builds` | a second build of the same image id gave another measurement | compare the two builds' manifests; register only a build that reproduces |
| `the service stores policies whose digests differ from your file's: nothing signed. Compare <file> with GET /policies/{id}` | the service's policies differ from your `policies.json` | compare the two, correct your file, run `register` again |
| `<…>.kept is missing: a stored share whose other half is gone opens nothing` | split: a share of yours is not in `out/keys/` - deleted, or `register` runs on another machine than the one that keeps them | on another machine, `--kept-elsewhere`; deleted, rebuild |
| `image <id> is a whole-key image: … no releaser to run` | `releaser` on a whole-key image | nothing to run |
| `no decision-plane measurement: pass --decision-plane-measurement <96 hex> …` | the releaser has nothing to pin | step 5 |
| `the decision plane's evidence at … does not verify: …` | `--decision-plane-measurement-from-cp` could not verify the evidence | do not pin anything; ask the operator |
| `no POSIX uid on this machine: pass --uid and --gid …` | building from Windows | build on Linux (the container needs a Linux kernel anyway) |

### When your releaser refuses a cVM

The releaser logs `refused '<id>-root': <reason>` (or `<id>-data`); the cVM
receives only `403`, retries, and stops with `the keys of image <id> were not
released after 5 attempts`.

| Reason | Cause | What to do |
|---|---|---|
| `measurement … is not one this releaser accepts` | the cVM was launched off-profile, or is another image | ask the launcher to follow the profile |
| `the policy set is at epoch N, older than the M you require`, `the policy was signed under …, not your key …` | a verdict under an older set or another key | the epoch and signer in `registration.json` are what `register` signed |
| `no P-256 key in the JWKS matches kid …`, `the signature does not verify against the published key` | the verdict's key is not one whose evidence verified under your pinned decision-plane measurement - typically the decision plane was rebuilt | compare the new measurement with the operator's, then pin it |
| `the token carries no nonce: …`, `the nonce is not one this releaser issued, or it was already spent` | a token not asked for at this releaser, or replayed | nothing, unless it persists: check the cVM reaches the releaser at its `--share-releaser-url` |

A build killed before its cleanup (SIGKILL, out of memory) leaves its mapper
`occam-build-<id>-<suffix>` open on your machine, with the root key in the
kernel: remove it with `dmsetup remove`, and its loop devices with
`losetup -d`. `docker stop` is caught and cleans up.

## Rebuilding, replacing and retiring an image

- **One registration per image id.** The image id covers the QCOW2, the
  agent, the profile, the key mode, every build setting and the builder's own
  content, so a rebuild with the same inputs gets the **same id** - and new
  random keys. `register` refuses to replace keys the service already holds
  for that id. `--replace-secrets` replaces them, and **locks out every cVM of
  the earlier build**: their root no longer opens and their `/data` is lost.
  A second build is for checking reproducibility, not for registering.
- **A new version of your image is a new image**: new id, new measurement,
  new policy, new keys. Its cVMs cannot open the `data.img` of the previous
  version's cVMs, which was formatted under another key. Moving data across
  versions is yours to plan at the application level; `occam-image` provides
  no migration.
- **Retiring an image** is withdrawing its measurement and its policy from
  your signed set, as for any image:
  [Enrol your enclave, Changing things later](../../sdk-python/03-enrol-your-enclave.md#changing-things-later)
  (`examples/withdraw_measurement.py`, which removes the value from your
  policies, re-signs the policy set, withdraws it and re-signs the
  whitelist). An image's measurement is the only one of its policy
  `image-<id>`, which holds the image's keys: the tool refuses, changing
  nothing, until you add `--retire-emptied` (the policy is retired, one-way)
  and name each of its secrets with `--abandon-secret` (`<id>-root`,
  `<id>-data`, and each `<id>-NAME`); `--revoke-stale` for cVMs of the image
  that are stopped. A running cVM of the image stops it. There is no
  `occam-image` command for it. Once your signed set no longer covers the
  measurement, no key is released.

## Security notes

What holds, by construction and, where marked ●, verified:

- **The host never sees a key or plaintext.** It can refuse to boot the cVM,
  drop or wipe a disk, or read the ciphertext. It cannot read the disks, and
  it cannot change the root without a dm-verity refusal (●) or a different
  measurement.
- **The measurement covers** the firmware, the kernel, the initramfs (oCCAM's
  `/init`, the agent, the guest modules and the measured configuration: image
  id, TEE type, key mode, control plane, region, tenant, releaser URL,
  network, overlay mode), the command line (with `roothash=` and
  `occam.image=`) and the launch's vCPUs and SEV features. **dm-verity
  covers** the base root filesystem through the root hash on the command line.
  **Nothing measures `/data`**: its confidentiality is the released key's, its
  integrity dm-integrity's.
- **What the running system writes is not measured.** It lands in the
  overlay's upper layer on `/data`: encrypted and integrity-protected, but a
  change there - a package upgraded in the cVM, a file replaced - shadows the
  verified root for as long as that `/data` lives. dm-verity vouches for the
  base system at boot, not for what the system later did to itself.
- **The host can roll `/data` back** to an earlier copy of itself, or **swap
  the `data.img` of two cVMs of one image**: dm-integrity authenticates each
  sector under the data key, which every cVM of the image shares - not its age,
  nor which cVM wrote it.
- **The cVM takes no configuration from its host.** cloud-init is disabled,
  because its user-data is the host's to serve and would run as root in an
  attested cVM; the login consoles (`serial-getty@ttyS0`, `getty@tty1`) are
  masked, because the console is the host's. **Your configuration belongs in
  the QCOW2.**
- **A released key is the one the image was built with.** A key
  is wrapped to the cVM's public key, which anyone can wrap to, so the image
  measures each disk key's commitment, and the weights key's and each
  application secret's given at build: the cVM refuses any other value, and
  refuses to format `/data` with it. A next `/data` key cannot be committed
  in advance, so rotating `/data`'s key means a new image. An application
  secret built without `--secret-value` is not covered (said by the build);
  in split mode it is held to your signature instead (`--split-signer`).
- **Every boot needs the control plane** (and in split mode your releaser).
  There is no offline start.
- **Every boot needs an unexpired enrolment credential.** Past its expiry a
  running cVM keeps running and its next boot is refused: renew it before
  then ([Keep the credential alive](#keep-the-credential-alive)).
- **Whole mode trusts the operator** with your keys: whoever controls the
  control plane and its key store can release them. Split mode does not.
- **The tool does not vouch for your QCOW2** (its vulnerabilities are yours),
  for the agent binary you give it (check the package first), nor for a
  profile's firmware having been built reproducibly. Check the firmware's
  SHA-256 against the profile; every command that takes `--ovmf` does.
- **Every step is reproducible by hand.** `occam-image` assembles documented
  transformations; `image-builder.md` specifies the files,
  the manifest and the container's command line, and `verify` recomputes an
  SEV-SNP measurement without oCCAM's code (a TDX one with the builder's
  `tdx_launch`, the service's Rust being the independent reading).

## Related pages

- [Build a cVM image](../../sdk-python/10-build-a-confidential-vm-image.md) - the kit chapter, with the Python API
- [Release a secret](release-a-secret.md) - the release and the 2-of-2 split this builds on
- [Verify the decision plane](verify-the-decision-plane.md) - what your releaser checks
- [Consume an attestation result](consume-an-attestation-result.md) - verifying the image's results
- [Enroll a TEE node](enroll-a-tee-node.md) - checking the agent package, and enrolment refusals
- [Bind a node's disk](bind-a-node-disk.md) - the reference procedure this tool grew from
- [TEE support matrix](../reference/tee-support-matrix.md) and [Limitations](../reference/limitations.md)

## Not yet available

Each item is tracked in the capability matrix row *cVM image* and in
`image-builder.md`.

- **A GPU image** (NVIDIA HGX B300): the builder writes one, and `register`
  and `releaser` take it (the weights key stored with
  `require_gpu_evidence`); a GPU image was built, registered and booted on
  an HGX B300 host, its weights key released on GPU evidence. A model
  server reading the weights, a split-key GPU image and a GPU image on
  SEV-SNP are not yet verified:
  [Build a GPU cVM image](build-a-gpu-cvm-image.md) (partial).
- **Two TDs of one image running at once**, each its own node. On SEV-SNP,
  two cVMs of one image at once have been verified: each its own node, both
  `verified`, neither superseding the other.
- **An application secret in a TD.** Verified on SEV-SNP only (whole and
  split key).
- **`register --kept-elsewhere` against a live service**:
  tested, not yet run against the service. It sends what `register` sent
  before, only its checks of local files changed.
- **The unit printed by `--print-systemd-unit`**, installed and run; the
  releaser itself has run in the foreground.
- **A policy revoked** (the set re-signed without the image) refusing the
  keys at boot: designed and unit-tested in the releaser and the policy
  engine, not yet verified for an image. Verified: a releaser pinned to
  another measurement refusing at start, and the image's policy retired
  refusing its attestations (the agent stops, exit 77).
- **An image booted under a profile of another vCPU count** (SEV-SNP), and
  **a TDX profile of another shape** regenerated by the operator: supported
  (section 1), not yet verified.
- **Signed launch profiles**, and **an independent rebuild of the SEV-SNP
  firmware**: a profile is trusted as packaged in the SDK, and the firmware
  the control plane publishes is the operator's build, compared with no
  independent rebuild:
  [Obtain and verify the firmware](obtain-and-verify-firmware.md).
- **Rotating an image's data key.** The guest init re-keys `/data` when an
  optional `<id>-data-next` secret is released, as the disk-bound node does,
  but the builder does not enable it and `occam-image` has no rotate command.
- **An offline boot**, and **detection of a `/data` rollback or swap** between
  cVMs of one image: not designed yet ([Limitations](../reference/limitations.md)).
