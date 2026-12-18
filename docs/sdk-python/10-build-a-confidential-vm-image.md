---
title: "Build a cVM image"
excerpt: "occam-image: turn your Ubuntu cloud QCOW2 into a cVM whose encrypted root and /data open only after it attests - build, verify, register, releaser, from the CLI or occam.image"
updated: 2026-12-18
status: built
---

# Build a cVM image

**Purpose.** With `occam-image` (or `occam.image` from Python), turn your
Ubuntu cloud QCOW2 into a cVM (Confidential VM) whose encrypted root and `/data`
open only after the cVM has attested as exactly this image, under a policy you
signed.

> **Status: built.** Everything this chapter describes as done is built and
> verified end to end on hardware: **AMD SEV-SNP** whole-key and split-key
> images (AMD EPYC Turin), and on **Intel TDX** (Intel Xeon) a whole-key and a
> split-key image, each from build to the running system's agent attesting,
> the split-key one booted with its enrolment credential
> ([Intel TDX](#intel-tdx)). Two TDs of one image and the rest are in
> [Not yet available](#not-yet-available).
>
> What has been verified: an Ubuntu 24.04 cloud QCOW2 converted and built into
> an image in about a minute; `occam-image verify` recomputing the measurement
> with `sev-snp-measure`; `occam-image register` having the service compute the
> same measurement and store the keys; the cVM booted - keys released, root
> opened and fully checked by dm-verity, `/data` formatted with integrity on
> first boot, `switch_root` into the customer's Ubuntu, no login prompt and no
> cloud-init on its console - and its agent attesting every minute. A
> split-key image boots with your releaser serving its share only after
> verifying the decision plane's evidence, the policy signature and the
> image's measurement. Two builds of one QCOW2 give the same builder digest,
> image id, root hash, initramfs and measurement, from an SDK installed by pip
> with no checkout of the repository. A new tenant can follow this chapter
> alone to a whole-key and then a split-key cVM `verified`, each booted with
> its enrolment credential, its signed policies turned on with the image's
> own policy ([step 2b](#2b-a-new-tenant-the-first-signed-set)), gate 2
> required.
>
> The refusals have been provoked too: with your releaser stopped, the disks
> stay locked; with one bit flipped in `root.img`, dm-verity refuses the root
> although both keys were released; the same image launched without its
> enrolment credential is refused (exit 79).

**You come out with** a directory `out/` holding a cVM image built
from your own QCOW2, registered under a policy you signed, and - in split mode -
your share releaser serving its half of each disk key, or in customer mode
your releaser serving each key whole.

A fourth key mode, `okms` (`--key-mode okms --okms-url URL --okms-key-id
UUID --okms-client-cert FILE --okms-client-key FILE --okms-ca-cert FILE`), is in the SDK but
**not available yet**: built and tested against a simulated OKMS only,
never run against a real one, and the service does not know it. oCCAM stores nothing
and you run no releaser: each key travels in the image encrypted under your
own OKMS key, which releases it to an attested cVM; `register` prints the
OKMS key policy to set (`out/okms-policy.json`), and `verify` fails on any
key in the clear. One OKMS key per image. Your OKMS client certificate and
key are required for an https OKMS, and so is the CA of your OKMS's server
certificate (`--okms-ca-cert`): it is measured into the image, and the cVM
trusts that CA for your OKMS and never the public roots, as the build does.
`--okms-insecure-http` admits an `http://` `--okms-url`, for testing only.
`register --okms-min-snp-tcb BL,TEE,SNP,UCODE[,FMC]` (SEV-SNP) writes that
committed TCB floor into `out/okms-policy.json`, the policy to set on your
OKMS key.
The mode needs `--build-container` until a builder container carrying it is
published.

This chapter is the SDK user's view. The task-oriented guide, with the full
troubleshooting table, the boot sequence and the security properties, is
[Build a cVM image and get it attested](../attestation-service/how-to/build-a-confidential-vm-image.md).

## Before you start

You already have, from the earlier chapters:

- `occam-sdk` installed and an `OccamClient` that authenticates, your OAuth
  client secret in `client_secret`, your tenant key `tenant.pem` and its
  password `tenant.pass` - [chapter 2](02-install-and-authenticate.md);
- **signed policies** on your tenant and your definitions file
  `policies.json`; `register` refuses a tenant without them. A tenant that
  already signs its policies has them from
  [chapter 3, step 3](03-enrol-your-enclave.md#3-define-your-policies-then-sign-them-in-the-order-that-refuses-nothing).
  A **new** tenant whose first workload is this image has no measurement
  to put in a policy before it builds: it turns signed policies on with
  the image's own policy, after build and verify and before register -
  [step 2b](#2b-a-new-tenant-the-first-signed-set).

New for this chapter:

- **The SDK (the package `ovhcloud-occam`), with
  the `image` extra**:

  ```bash
  # your Linux machine (stock Ubuntu: sudo apt install python3-venv first,
  # python3.13-venv on 25.10, or python3 -m venv fails)
  python3 -m venv .venv && . .venv/bin/activate
  python -m pip install "ovhcloud-occam[image]"   # or ".[image]" from a checkout of the occam-sdk repository
  occam-image --version        # occam-image 1.1.2 (builder 0.4.1)
  ```

  The extra adds `sev-snp-measure` 0.0.13, so that `verify` recomputes an
  SEV-SNP measurement with a tool that shares no code with oCCAM. The wheel
  carries the builder's Docker context, the guest init and the launch
  profiles (`occam/_image_assets/`): no checkout of the repository is needed
  to build.
- **A Linux machine with Docker** able to run a `--privileged` container with
  `/dev` mounted and loop devices. No TEE is needed to build. The `docker`
  command must be on `PATH` (or named by `--docker`), its daemon running and
  usable by the user who runs `occam-image`: `build` and `weights pack`
  check both before anything else and stop with `docker not found on PATH`
  or `Docker is not running or not reachable` (see the table at the end).
  Docker's classic image store and its containerd image store both give a
  reproducible builder: since 1.1.2 the builder container is built without
  BuildKit's default attestations (`BUILDX_NO_DEFAULT_ATTESTATIONS=1`), which
  under the containerd image store gave it another image id, so another
  measurement, at every `--build-container`.
- **The launch profile's firmware.** `occam-image profiles` names it with its
  SHA-256. The SEV-SNP firmware is an AmdSev OVMF built by the operator:
  **you obtain it from the operator**. The TDX profile's is Ubuntu 25.10's
  `ovmf` package (`/usr/share/ovmf/OVMF.fd`). Every command that takes
  `--ovmf` refuses a file whose SHA-256 is not the profile's. The control
  plane serves both (`GET /.well-known/firmware`): `--firmware` in place of
  `--ovmf` fetches the profile's and checks its SHA-256 (`occam.firmware`) -
  [Obtain and verify the firmware](../attestation-service/how-to/obtain-and-verify-firmware.md).
- **The `occam-agent` binary** of the control plane's agent package. It goes
  inside the measurement, so take it from the package the control plane
  serves, checked against the signing-key fingerprint the operator gave you,
  with `occam-agent fetch` (the checks the agent installer makes: the
  signing key's SHA-256, the signature over `CHECKSUMS.txt`, the package's
  SHA-256 listed there):

  ```bash
  # your machine
  occam-agent fetch --cp https://<domain> \
      --signing-key-sha256 <the agent signing-key fingerprint, published in trust-anchors.md> \
      --out occam-agent
  # signing key  the pinned one (…)
  # package      occam-agent 1.x.y, sha256 …, listed in the signed CHECKSUMS.txt
  # agent        occam-agent, sha256 …
  ```

  It refuses (exit 1) and writes nothing at a mismatch: the binary you would
  build in is then not the one the operator signed. Pass the file to
  `occam-image build --agent occam-agent`.
- **Your QCOW2**, an Ubuntu cloud image with your application and **all of its
  configuration**: the image disables cloud-init and masks the login
  consoles, so nothing comes from the host at boot.

## The commands

| Command | Does |
|---|---|
| `occam-image profiles` | lists the launch profiles: name, TEE, vCPUs, memory, firmware SHA-256 and where the firmware comes from; another vCPU count is a copy of a profile you make (SEV-SNP) or one the operator generates on request (TDX): [Build a confidential VM image, section 1](../attestation-service/how-to/build-a-confidential-vm-image.md#1-choose-a-launch-profile) |
| `occam-image build --qcow2 … --profile … --key-mode whole\|split\|customer\|okms [--acknowledge-operator-access] --cp … --tenant … --region … --agent … (--ovmf … \| --firmware [REF]) --out … [--share-releaser-url …] [--secret NAME=PATH …] [--split-signer THUMBPRINT] [--build-container]` | runs the pinned builder container over your QCOW2 and writes the image into `--out`; `--secret` names an application secret, `--split-signer` holds an uncommitted one to your signature in split mode ([4b](#4b-application-secrets)) |
| `occam-image verify OUT [--ovmf … \| --firmware [REF] [--cp …]] [--independent [--tdx-measure PATH]]` | recomputes what the outputs let it recompute, one PASS/FAIL/WARN/SKIP line per check, exit 1 on a FAIL; `--cp` defaults to the control plane the image was built for; `--independent` also recomputes the measurement with a tool oCCAM did not write ([2a](#2a-recompute-the-measurement-with-an-independent-tool)) |
| `occam-image register OUT --cp … --client-id … --client-secret-file … --key … [--key-password-file …] --policies … (--ovmf … \| --firmware [REF]) [--tcb-policy …] [--tenant-id …] [--replace-secrets] [--kept-elsewhere] [--listen ADDR:PORT] [--ca-cert FILE \| --insecure] [--credential-out FILE [--credential-lifetime 30d] [--credential-max-nodes N]] [--secret-value NAME=FILE …]` | has the service compute the measurement, writes and signs the image's policy, stores the two disk keys and the application secrets' values, writes `OUT/registration.json`; with `--credential-out`, issues the image's enrolment credential (0600), which your tenant may already require (every tenant from 2026-12-01); `--kept-elsewhere` (split) registers on a machine that does not keep your shares ([3](#3-register)) |
| `occam-image releaser OUT (--release-key FILE --release-log DIR\|URL \| --decision-plane-measurement HEX … \| --decision-plane-measurement-from-cp) [--listen ADDR:PORT] [--print-systemd-unit] [--ca-cert FILE] [--min-snp-tcb BL,TEE,SNP,UCODE[,FMC]] [--min-dp-snp-tcb BL,TEE,SNP,UCODE[,FMC]] [--show-advisories] [--refuse-advisory ID] [--require-posture current]` | split or customer mode: runs your releaser for the image, from `registration.json` and the kept files (your shares, or in customer mode the whole keys); `--release-key` with `--release-log` (1.1.0) accepts the decision planes the operator's release log names ([4](#4-split-mode-your-share-releaser)); `--min-dp-snp-tcb` (1.1.0) holds the decision plane's own SEV-SNP evidence to a floor, and the releaser warns at start when none is given; `--min-snp-tcb` answers the shares only on a SEV-SNP result whose committed TCB meets your floor, refused for a TDX image ([Trusting the verifier](../attestation-service/reference/trusting-the-verifier.md)); `--refuse-advisory ID` and `--require-posture current` answer the shares only on a platform that meets those security bulletins, `--show-advisories` prints each result's advisories ([Release secrets](05-release-secrets.md#serve-your-share-only-against-a-result-you-verified-and-wrap-it)); for an image built with `--share-releaser-url http://10.0.2.2:<port>` (a TD on QEMU user networking) it listens on `127.0.0.1:<port>` by default ([4](#4-split-mode-your-share-releaser)) |

Every flag is in `occam-image <command> --help`. `occam-share-releaser` is the
same releaser as a command of its own, for a hand-written argument list.

**A control plane under a private CA** (its TLS certificate issued by a CA
your system does not trust): `--ca-cert CA.pem` on `build`, on `verify
--firmware`, and on `register` and `releaser` (and on
`occam-share-releaser`). `releaser` passes it to the share releaser it
starts, and into the unit `--print-systemd-unit` prints, as an absolute
path. `--insecure` verifies no certificate, so `register` would send your
client secret to whoever answers: a test setup only, and refused with
`--ca-cert`.

## 1. Build

```bash
# your Linux machine
# <region-name>: your oCCAM region, e.g. eu-west-gra
OCCAM=https://<domain>
occam-image profiles
occam-image build --qcow2 app.qcow2 --profile snp-epyc-v4-2c-2g --key-mode split \
    --share-releaser-url http://<releaser address>:8099 \
    --cp "$OCCAM" --tenant <your tenant id> --region <region-name> \
    --agent agent-pkg/usr/bin/occam-agent --ovmf OVMF.fd --out out/ --build-container
```

For a whole-key image, `--key-mode whole --acknowledge-operator-access` and no `--share-releaser-url`.

> **Whole mode lets the operator read the keys.** A key stored whole
> is sealed under your tenant's OKMS key, which OKMS opens for the
> control plane's client certificate without any attestation, and that
> certificate is on the operator's host: the enclave protects the
> verdict, not these keys ([*Two promises, two trust models*](../attestation-service/reference/architecture.md#5-trust-boundaries)).
> A build refuses `--key-mode whole` without `--acknowledge-operator-access`.
> Choose `--key-mode split` to keep the keys from the operator.

The key mode is chosen per image (`--key-mode whole|split|customer`, and
`okms`, not available yet), and they guarantee different things:

| What each mode guarantees | Whole | Split 2-of-2 | Customer | OKMS (not available yet) |
|---|---|---|---|---|
| Memory encrypted by the chip | yes | yes | yes | yes |
| Only the registered image gets its keys | yes | yes | yes | yes, while your OKMS key policy names it alone |
| Keys handed over only after verification | yes | yes | yes | yes, by your OKMS |
| The operator cannot read the disk keys | no | yes | yes | yes |
| oCCAM holds no part of the keys | no | no | yes | yes |
| oCCAM signs a receipt for every key it hands over | yes | yes | no | no |
| The VM boots without a service run by the customer | yes | no | no | yes (your OKMS key, no releaser) |

The OKMS column is a design built and tested against a simulated OKMS only,
never run against a real one: it needs an attested release that OKMS does not offer yet.

In split mode the receipt covers oCCAM's share; the share your releaser
hands over has none. Customer mode is [4c](#4c-customer-mode-occam-holds-no-key);
the task guide's [Whole, split or customer](../attestation-service/how-to/build-a-confidential-vm-image.md#whole-split-or-customer)
says how to choose.

`--build-container` builds `occam-image-builder:0.3.0` first (once per SDK
version); the log line `builder context from …` says whether it came from
the SDK's packaged copy or a checkout. `--net static:<cidr>,<gateway>,<dns>`
replaces the default DHCP when the cVM's network has no DHCP server - ask
whoever launches the cVM. Every setting you pass is written into the measured
initramfs or the image id: change one, and it is a new image.

**Expected output:** the builder's log, ending with `[occam-image] built
image <id>, root hash …, expected measurement …; next: occam-image verify
out/, then register`. `out/` then holds `vmlinuz`, `initrd.img`, `cmdline`,
`root.img`, `data.img`, `manifest.json` and `keys/` (0700): `root.key` and
`data.key` in whole mode, `root.held`/`data.held` (oCCAM's shares) and
`root.kept`/`data.kept` (**yours**) in split mode, `root.kept`/`data.kept`
alone, the whole keys, in customer mode. Give the launcher
everything but `keys/`.

## 2. Verify

```bash
# your Linux machine
occam-image verify out/ --ovmf OVMF.fd
occam-image verify out/ --firmware     # or the profile's firmware, from the image's control plane
```

`--firmware` takes the firmware from the control plane the image was built
for, which its `manifest.json` records (`cp`); a `--cp` given must be that
one, or `verify` refuses naming both. An image built by an older SDK records
none: give `--cp` (without it `verify` stops with `--firmware takes the
firmware from the control plane: give --cp`).

The last check, `expected measurement (sev-snp-measure)`, is the one that
matters: your own recomputation of the value the service will be asked to
approve. On a TDX image it reads `expected measurement (tdx_launch (the
builder's))`: the builder's own code, packaged in the SDK, so it confirms the
outputs and is not an independent reading - the service's computation at
`register` is. To check reproducibility, build again into another directory and
compare the two manifests' `image_id`, `root_hash`, `initrd_sha256` and
`expected_measurement`, which must be equal; register only one of the two.
With the `[image]` extra, `verify` gives 8 PASS for a whole-key image and 9
for a split-key one, the recomputed measurement equal to the registered one.

From Python:

```python
from occam import image

for status, check, detail in image.verify("out", ovmf="OVMF.fd"):
    print(status, check, detail)
```

## 2a. Recompute the measurement with an independent tool

```bash
# your Linux machine
occam-image verify out/ --firmware --independent [--tdx-measure PATH]
```

`--independent` recomputes the launch measurement with an open-source tool
oCCAM did not write, so that trusting the value you register does not mean
trusting oCCAM's arithmetic:

- **SEV-SNP**: virtee's `sev-snp-measure`, which `verify` already runs with
  the `[image]` extra; the line says it is independent.
- **Intel TDX**: virtee's `tdx-measure`, on the same inputs: the profile's
  firmware, vCPUs, memory and ACPI tables, your `vmlinuz`, `initrd.img` and
  command line, with the profile's QEMU and OVMF versions. One line per
  register (`MRTD`, `RTMR0`, `RTMR1`, `RTMR2`), `PASS` when the tool's value
  equals oCCAM's and `FAIL` naming the register when it does not; then the TD
  measurement composed from the tool's registers, against the manifest's.

`tdx-measure` is a Rust program, not part of the SDK. Install the revision
the SDK pins (`occam.tdx_xcheck.TDX_MEASURE_REV`; `python -c "from occam
import tdx_xcheck; print(tdx_xcheck.install_command())"` prints the
command):

```bash
# your Linux machine, with Rust
cargo install --git https://github.com/virtee/tdx-measure --rev <TDX_MEASURE_REV> --locked tdx-measure-cli
```

Without it on `PATH` (or `--tdx-measure PATH`) the TDX lines are `SKIP` and
say how to install it; a `SKIP` proves nothing. RTMR0 hashes the ACPI tables
QEMU generates for the profile: the SDK ships them beside the profile
(`occam/_image_assets/profiles/acpi/<profile>/`), each held to the profile's
`tdx.acpi` digest, so `tdx-u2510-4c-8g` is compared on all four registers. A
profile shipped without its tables (`tdx-u2604-b300x8-16c-64g` today) gives
`SKIP` on `RTMR0` and on the TD measurement, the other three registers still
compared.

**Expected output** on a TDX image, with the tool installed: the checks of
section 2, then

```
PASS  independent recomputation (tdx-measure)  - tdx-measure <rev>, https://github.com/virtee/tdx-measure, QEMU …, OVMF …
PASS  ACPI blobs = profile's tdx.acpi  - …/occam/_image_assets/profiles/acpi/tdx-u2510-4c-8g
PASS  MRTD (tdx-measure = oCCAM)  - …
PASS  RTMR0 (tdx-measure = oCCAM)  - …
PASS  RTMR1 (tdx-measure = oCCAM)  - …
PASS  RTMR2 (tdx-measure = oCCAM)  - …
PASS  TD measurement (tdx-measure's registers)  - <the manifest's expected measurement>
19 PASS, 0 FAIL
```

● Observed on two TDX images built with this SDK under `tdx-u2510-4c-8g`,
the SDK installed from its package: 19 PASS, 0 FAIL each, the four registers
and the TD measurement equal. From Python: `image.verify("out",
ovmf="OVMF.fd", independent=True)`.

## 2b. A new tenant: the first signed set

Skip this step when your tenant already signs its policies
([chapter 3](03-enrol-your-enclave.md#3-define-your-policies-then-sign-them-in-the-order-that-refuses-nothing)).
A tenant created for this image has no key yet, and `register` refuses it
(`signed policies are not on for this tenant: …`), while chapter 3's route
starts from a measurement you computed by hand. Turn signed policies on with
the image's own policy - the one `register` would write: this measurement
only, `require_measured_root: true`, `require_split_secret` per key mode -
after build and verify, and before register:

```python
# the machine that holds your tenant key, with out/
import json
from pathlib import Path
from occam import OccamClient, image, tenant_signing as ts
from occam.enable_signed_policies import enable_signed_policies

client = OccamClient("https://<domain>",
                     client_secret=Path("client_secret").read_text().strip(),
                     client_id="<your client id>")
client.authenticate()
key = ts.load_key_file("tenant.pem", password=Path("tenant.pass").read_text().strip().encode())
m = image.load_manifest("out")
pol = image.image_policy(m, m["expected_measurement"])      # image-<id>, as register writes it
out = enable_signed_policies(client, key, [pol], log=print)
Path("policies.json").write_text(json.dumps({"policies": [pol]}, indent=2), encoding="utf-8")
```

**Expected output:**

```text
tenant <your tenant id>: no key, epoch 0, 0 policy(ies)
policy 'image-<id>' created, id <uuid>
the service computes, over its rows, the digests you are signing
key registered - from here on the tenant is decided only by signed policies
signature_matches_current_set = true, epoch 1, signer <your thumbprint>
```

It refuses nothing: `enable_signed_policies` registers your key only after
the digests the service computes over its stored rows equal yours, and signs
the set at once. `register` then finds `image-<id>` stored as in your file
and the set signed, and signs nothing new (`policy 'image-<id>' already
stored as in your file and the set signed (epoch 1): nothing to sign`); it
still has the service compute the measurement, stores the keys and writes
`registration.json`. Gate 2 comes after register:
[chapter 3, step 4](03-enrol-your-enclave.md#4-sign-the-whitelist-gate-2-then-require-it)
signs the whitelist `register` filled, then requires it; until then
`register` says `gate 2 is not required for this tenant: the whitelist needs
no new signature`. Verified end to end on AMD SEV-SNP with a whole-key image
and a newly created tenant; a split-key image and TDX have not been run this
way yet.

## 3. Register

```bash
# the machine that holds your tenant key, with out/
occam-image register out/ --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policies policies.json --ovmf OVMF.fd \
    --credential-out image.credential
```

Since occam-sdk 1.1.0 `register` also **declares the image's key mode** on its
policy `image-<id>`, before any secret is stored (`PUT
/api/v1/policies/{id}/key-mode`), and prints one line: `key mode <mode>
declared on image-<id>: declared, not attested`, or `key mode <mode> already
declared on image-<id>` on a second run. The mode is what your tool says, not
something the service attests; it lets the dashboard show the image's mode,
and the service then refuses a secret under a `customer` image's policy. It
is written once: an image id registered before in another mode stops
`register` before anything is stored (`image-<id> is declared in the whole key
mode, this image is customer`). A service older than the route answers with
no error code and `register` says `WARNING: the service has no key-mode route
(an older service)` and goes on; any other refusal of the declaration
(the policy not found, a retired policy, `customer` over secrets already
stored) stops it with `the service refused to record key mode ...: No secret
was stored`.

`--credential-out` also issues the image's enrolment credential, scoped to
its measurement and signed with your key: `image.credential` (0600) and
`image.credential.meta`, 30 days unless `--credential-lifetime` (365 days at
most). Your tenant may already refuse a cVM's enrolment without one (every
tenant does from 2026-12-01); the launcher attaches it
([5](#5-launch-then-watch-it-attest)). `register` prints its expiry:

```
[occam-image] the credential expires 2027-01-04T10:00:00Z: a boot or reboot of this image after that date is refused (OCCAM_ERR_018, exit 79) and the VM does not come up. Renew it before then: ...
```

Each boot of an image enrols as a new node, so a cVM that runs past that date
keeps running, and its next boot fails: renew the credential before then
([5b](#5b-keep-the-credential-alive)).

It need not run where you built. It reads `manifest.json`, `cmdline`,
`vmlinuz`, `initrd.img` and the key files it uploads - `keys/*.key` (whole)
or `keys/*.held` (split) - and requires nothing
else: copy those to the machine with your
tenant key, and for a split image add `--kept-elsewhere`, so that your
`keys/*.kept` never leave the machine that built the image and runs your
releaser; `register` says it did not check them, and names what to carry
back there (`registration.json`, and the `keys/NAME.kept` of an
application secret it stored). It shreds the
uploaded key files only where it runs, so **shred them on every other copy**
(`shred -u out/keys/*.key`, or `*.held` in split mode - your `*.kept` shares
you keep and back up).

What it does, in the order that refuses least:

1. checks the files it reads, the firmware against the profile, in split
   mode that your shares are there (unless `--kept-elsewhere`), and that
   `--key` is your tenant's registered key - before writing anything;
2. has the service compute the measurement (`compute_measurement`, with the
   image's root hash, recorded `source = build`) and stops unless it equals
   the builder's; re-signs the whitelist under gate 2;
3. adds the policy `image-<id>` to **your** `policies.json` - the profile's
   TEE type, this measurement only, `require_measured_root: true`,
   `require_split_secret` per key mode, `tcb_policy` `standard` (keep it for
   SEV-SNP: `strict` refuses `NotPublished`, which is every SEV-SNP result) -
   writes it to the service and re-signs the whole set at the next epoch. A
   GPU image's policy names the composite type with a GPU part that
   constrains without requiring, `min_count` the profile's count; an
   `image-<id>` already in your file of another shape is refused before
   anything is written;
4. stores `<id>-root` and `<id>-data` (`put_secret`, `is_share=True` in split
   mode), bound to that policy, reads each back and then shreds its uploaded
   file; a GPU image's `<id>-weights` first, with `require_gpu_evidence`,
   deleted again and nothing shredded when the service does not hold the
   requirement;
5. with `--credential-out`, issues the enrolment credential, once the rest
   has succeeded.

A second run over a registered image signs and stores nothing (with
`--credential-out`, it issues another credential). A run over an
image id whose keys the service already holds from **another build** refuses,
because replacing them locks every cVM of that build out; `--replace-secrets`
does it anyway.

It ends by writing `out/registration.json`:

```json
{ "version": 1, "image_id": "<12 hex>", "tenant": "<uuid>", "cp": "https://<domain>",
  "audience": "https://<domain>/api", "measurement": "<96 hex, the service's>",
  "policy_signer": "<your key's RFC 7638 thumbprint>", "min_set_epoch": <the epoch register signed>,
  "secrets": {"root": "<id>-root", "data": "<id>-data"}, "key_mode": "whole"|"split"|"customer",
  "registered_at": "<UTC>",
  "app_secrets": [{"name": "<NAME>", "secret": "<id>-<NAME>", "optional": false}] }
```

Nothing in it is secret; it is what your releaser pins. **Back up
`keys/*.kept`** in split mode: they exist nowhere else.

From Python, with the client of chapter 2:

```python
from pathlib import Path
from occam import OccamClient, image
import occam.tenant_signing as ts

client = OccamClient("https://<domain>",
                     client_secret=Path("client_secret").read_text().strip(),
                     client_id="<your client id>")
client.authenticate()
key = ts.load_key_file("tenant.pem", password=Path("tenant.pass").read_text().strip().encode())
res = image.register("out", client, key, "policies.json", ovmf="OVMF.fd",
                     domain="<your control plane's host name>")   # the cp registration.json records
print(res["image_id"], res["measurement"], res["set_epoch"], res["registration"])
```

Pass `domain`: without it `registration.json` records no control plane and
`occam-image releaser` refuses it. `kept_elsewhere=True` is
`--kept-elsewhere`. `image.register` issues no enrolment credential
(`--credential-out` is the command's): `issued = client.issue_enrolment_credential(tenant_id=…,
lifetime_secs=30 * 86400, measurements=[res["measurement"]], tenant_key=key)`,
then `occam.enrolment_credential.write_credential_file("image.credential", issued)`.

## 4. Split mode: your share releaser

```bash
# your releaser host, reachable by the cVMs at --share-releaser-url
# recommended: the decision planes the operator's release key published
occam-image releaser out/ --release-key release-key.pub.pem \
    --release-log https://<storage-host>/release-log/ \
    [--min-statement-age 7 --release-log-state /var/lib/occam/release-log-state.json]
# fallback: one value you pinned yourself, re-pinned after each deployment
occam-image releaser out/ --decision-plane-measurement <96 hex>
```

It listens where the image's cVMs ask: the host and port of the
`--share-releaser-url` the image was built with, which its `manifest.json`
records (`share_releaser_url`), and it says so at its start. Pass `--listen` when this host reaches that address through
NAT or a port forward (`--listen 0.0.0.0:<port>`), or when the URL is
`https://` (a proxy in front of the releaser, whose backend address the
image cannot know). For an image built by an older SDK, whose manifest
records no URL, pass `--listen <host:port of the --share-releaser-url>`:
without it the releaser listens on `127.0.0.1:8099`, which no cVM reaches,
and warns. `register` prints the command with the same address (older SDK
versions printed `:8099` whatever the image's port: check it against the
image's URL).

**On TDX with QEMU user networking**: `image-guest.sh` launches a TD with a `-netdev user` NIC,
and the TD reaches the host that launches it at `10.0.2.2`, QEMU user
networking's gateway, which QEMU delivers to that host's loopback. Build
such an image with `--share-releaser-url http://10.0.2.2:<port>` and run its
releaser on the host that launches its TDs: it listens on
`127.0.0.1:<port>` by default, says so at its start and warns of nothing,
and `register` prints that address. It is also the better posture: the
releaser, which holds your shares, is exposed to no network. An address this host cannot listen on is refused before the share
releaser fetches the decision plane's evidence (with
`--decision-plane-measurement-from-cp`, after its trust on first use), its
cause named.

It runs `occam.share_releaser` with every argument taken from
`registration.json`: the control plane's signer evidence, the audience, your
tenant, this image's measurement, your policy signer and the registered epoch
(or later), and your two kept shares. It answers a cVM only with a verdict
signed by a decision-plane guest whose evidence verifies against AMD's root
**and** whose measurement you pinned, about this measurement, under a set you
signed, carrying a nonce it issued; and only with your share wrapped to the
key the cVM's quote commits to. It refuses a whole-key image, a missing
`registration.json` or kept share, and a run with nothing pinned.

A GPU image's releaser serves `<id>-weights`
only with `--require-gpu <count> --gpu-share <id>-weights`, from
`registration.json`'s `gpu_count`: on a result whose GPUs NRAS verified, at
least that many; `--gpu-hwmodel H` is passed through to pin the chip. The
root and data shares are served on the CPU result. `register
--kept-elsewhere` names `weights.kept` among the shares to keep here.

**Which decision plane to trust: the release log (recommended).** Each
deployment of oCCAM moves the decision plane's measurement. The operator
signs, offline, a release statement naming each new measurement and appends
it to a public, append-only log (RFC 9162's Merkle tree, each head signed by
the same key), published in the deployment's Object Storage bucket under
Object Lock, `https://<storage-host>/release-log/` (the address the discovery document's `release_log` key gives). With `--release-key` and `--release-log` the releaser
accepts every decision-plane measurement a statement in that log names,
under a head that verifies, and no other (`--decision-plane-measurement`
values given beside are accepted too); it reads the log again every hour,
and at once (at most every 30 s) when the decision plane's evidence names a
measurement it does not accept yet (occam-sdk 1.1.0), so a new
deployment needs no re-pin and a cVM booting right after it waits only for
the statement's publication. It holds the newest head it accepted:
a log rewritten or cut back afterwards refuses everything until it extends
that head again. `--min-statement-age DAYS` with `--release-log-state FILE`
accepts a measurement only once its statement has been in the log that long
(counted from the later of its head's date and this releaser's first sight
of it), the time to reproduce it or object. In occam-sdk 1.1.0: releasers
run by the operator read the published log; no customer's releaser has run
against it yet.

Take the release key's public half once, from
[What you pin](trust-anchors.md), which prints it with its key id and the
region's log address, or from the bucket
(`https://<storage-host>/release-log/release-key.pub.pem`) or from your operator, and **compare its key id
with one you obtained outside the control plane** (the operator's
announcement, your contract): `python -c "from occam import release_statement as r;
print(r.key_id(r.load_public_key(open('release-key.pub.pem','rb').read())))"` must print
`0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY`. The bucket and the control plane are the operator's: neither alone
vouches for the key.

**Pinning by value (the fallback).** The decision plane has one measurement for every
instance, published by the operator; you can reproduce it
([Verify the decision plane](../attestation-service/how-to/verify-the-decision-plane.md#2-decide-which-measurements-you-trust)).
`--decision-plane-measurement-from-cp` instead learns it from the control
plane's evidence, verified against AMD's root - trust on first use of what
the operator runs today, which the log says, printing the value to pin.
Compare it with the published one before pinning it. When the operator
rebuilds the decision plane its measurement moves and your releaser refuses
until you pin the new value (`--decision-plane-measurement` repeats, to
accept both across a change).

**As a service:** add `--print-systemd-unit > occam-share-releaser-<id>.service`;
the unit runs the same command with the measurements pinned, and its comments
say where to install it and which `User=` to set (the unit itself: see
[Not yet available](#not-yet-available)). The
command's own `[occam-image]` lines (where it listens, the loopback warning,
a trust on first use) go to standard error, and the file holds the unit
alone.

**Expected output:** at start, the releaser logs `signer evidence verified:
kid …, measurement …` and `requiring a nonce from GET /nonce in every token`;
each served share is logged as `released '<id>-root' to enclave … wrapped to
its quote-bound key` (and `<id>-data`), each refusal as `refused '<name>':
<reason>`. Verified end to end: the releaser verifies the decision plane's
evidence and serves both shares of a split-key image whose cVM reaches
`switch_root`, its enclave `verified`; with the releaser stopped, the cVM's
disks stay locked.

From Python, the argument list without running it:

```python
from occam import image

reg = image.load_registration("out")
argv = image.releaser_argv("out", reg, ["<96 hex>"], "<releaser address>:8099")  # ca_cert="ca.pem": a private CA
# occam-share-releaser <argv…>, or occam.share_releaser.main(argv)
```

## 4b. Application secrets

Verified end to end on AMD SEV-SNP in a whole-key cVM: once enrolled, the
running system's agent logs `secret released` for `<image id>-<NAME>` (with
the value's size) and `secret written` to its path, on the serial console.
In split mode too: your releaser, started without `--listen`, listens where
the image says and serves the secret's share; the agent recombines it
(`secret recombined from both shares`) and writes it.

A secret your application needs - a database password, an API key, a TLS
private key - is released to the cVM the way its disk keys are: only to a cVM
attested as this image, under your signed policy, wrapped to the key its
quote commits to, and written on a tmpfs, never on a disk.

```bash
# your Linux machine: the names and paths go into the image, so into its measurement
occam-image build … --secret db-password=/run/occam/secrets/db-password \
                    --secret-value db-password=db-password.txt \
                    --secret 'tls.key?=/run/occam/secrets/tls.key'
# the machine that holds your tenant key: the values, never measured
occam-image register out/ … --secret-value db-password=db-password.txt \
                            --secret-value tls.key=tls.key.pem
```

- `--secret NAME=PATH` (repeatable) writes `OCCAM_SECRETS` into the image's
  `/etc/occam/agent.env`, part of the verified root: the running system's
  agent claims each secret once it has enrolled and writes it to PATH.
  PATH is `/run/occam/secrets/FILE`, the one place the agent's unit lets it
  write; `NAME?=PATH` marks a secret that may be absent. NAME and FILE are 1
  to 128 of `A-Z a-z 0-9 . _ -`, starting with a letter or a digit, and NAME
  is none of `root`, `data` and `data-next`. The names and paths are in the
  image id and the measurement; the values are not. `occam-image build`
  checks the entries with the builder's own rule before it starts a
  container.
- **Each image has its own copy.** The secret the service stores and the
  agent claims is `<image id>-NAME` (`db-password` of image `cca91bc95208`
  is `cca91bc95208-db-password`), as the disk keys are `<id>-root` and
  `<id>-data`: a stored secret is bound to one policy, and each image has its
  own, `image-<id>`. So a rebuilt image's values are registered with it
  (`register --secret-value` again), and the old image's cVMs keep claiming
  theirs: two images run side by side, the way a rolling upgrade needs.
- `--secret-value NAME=FILE` (repeatable) stores a value bound to the
  image's policy, beside its disk keys: whole in whole mode; in split mode as
  two shares, oCCAM's stored and yours written to `out/keys/NAME.kept`
  (0600). FILE is yours: `register` does not shred it. Before it writes
  anything, `register` refuses a NAME the image was not built with, an empty
  FILE or one over 64 KiB, and an image whose required secret has no value
  given and none stored.
- **Give the value at build too** (`build --secret-value NAME=FILE`, occam-sdk
  1.1.0): the builder reads FILE, measures a commitment of the
  value into the image (`OCCAM_SECRET_COMMITMENTS` in the verified
  `agent.env`; the disk keys' in `node.env`), and writes the value nowhere;
  the agent refuses a released value whose commitment differs, so the host,
  which carries your releaser in the key modes split and customer, cannot
  substitute one. `register --secret-value` with the same FILE then refuses a
  value whose commitment is not the manifest's, before anything is written.
  A secret given at register only is listed in the build's log and the
  manifest as uncommitted (`OCCAM_SECRETS_UNCOMMITTED`): a value the host can
  still substitute. A committed secret is rotated by a new image.
- **Or sign it** (split mode, `build --split-signer THUMBPRINT`, the
  thumbprint `occam-keys show` prints for your tenant key): the image
  measures `OCCAM_SPLIT_SIGNER`, and its agent takes an uncommitted value
  only as your signed value for its stored name (`<image id>-NAME`):
  oCCAM holds one share, and without the signature it could change the value
  by changing its share. `register` signs each value it is given with
  `--key` before splitting it (and refuses a `--key` that is not the one the
  image pins), at an epoch above the last one `registration.json` records, so
  a rotation by `register --secret-value` stays signed. In split mode a build
  with an uncommitted secret requires `--split-signer`; the Kubernetes join
  and network secrets and the API key list, signed in their own format, do
  not count. An image built before it recombines unsigned values: rebuild it
  with `--split-signer` and register it again.
- **Rotation** of an uncommitted secret is `register --secret-value` again
  (whole: or `client.put_secret("<image id>-NAME", …,
  acknowledge_operator_access=True)`, which the service requires for a whole
  secret): it replaces the
  value it finds stored, and says `rotated`; the new value reaches a running
  cVM at its next boot. In split mode that is a new split, and the releaser
  reads its shares at start: restart it too.
- In split mode the image's `agent.env` also names your releaser for the
  running agent, and `occam-image releaser` serves these shares beside the
  disk keys' (from `registration.json`'s `app_secrets`).

What your application sees: `PATH`, mode `0400`, owned by the agent's user
`occam`, on a tmpfs, written after the agent enrols - about a minute after
boot. It goes when the agent stops, and a value changed on the service
reaches a running cVM only when its agent starts again, at its next boot.
Read it as root, or have your service's unit copy it for its own user as it
starts, in your QCOW2:

```ini
# /etc/systemd/system/myapp.service, in your QCOW2
[Unit]
After=occam-agent.service
Wants=occam-agent.service

[Service]
User=myapp
RuntimeDirectory=myapp
# '+': as root, before the service's own user takes over; at most 5 minutes.
# '$$' is a '$' in a unit file: systemd expands '$i' itself otherwise.
ExecStartPre=+/bin/sh -c 'i=0; until [ -s /run/occam/secrets/db-password ]; do i=$$((i+1)); [ "$$i" -lt 300 ] || exit 1; sleep 1; done'
ExecStartPre=+/usr/bin/install -m 0400 -o myapp /run/occam/secrets/db-password /run/myapp/db-password
ExecStart=/usr/bin/myapp --db-password-file /run/myapp/db-password
```

From Python: `image.register(…, secret_values=["db-password=db-password.txt"])`.

## 4c. Customer mode: oCCAM holds no key

> **Status: verified end to end, available in occam-sdk 1.1.0.** An image
> built `--key-mode customer` has been registered with no secret stored by
> oCCAM and booted with both disk keys handed over by the customer's releaser
> alone, none released by oCCAM; with the releaser stopped its disks stay
> locked. AMD SEV-SNP and Intel TDX cVMs and Kubernetes node pools run in this
> mode, their keys released by the customer's releaser.

In `whole` mode oCCAM stores each disk key whole, sealed under your
tenant's OKMS key, which the operator of the service can read. In `split`
mode it stores one share. In `customer` mode it stores **nothing**: your
releaser holds each key whole, and oCCAM only attests. The cVM asks your
releaser for each key with a result the decision plane signed; your
releaser verifies that result itself (the decision plane's signer evidence
against the measurement you pinned, its own nonce, your tenant, the image's
measurement, your policy key) and answers the key wrapped to the key the
cVM's quote committed to. A stolen OKMS access, a copy of the service's
database or root on its host gives no key of the image.

```bash
# your Linux machine
# <region-name>: your oCCAM region, e.g. eu-west-gra
OCCAM=https://<domain>
occam-image build --qcow2 app.qcow2 --profile snp-epyc-v4-2c-2g --key-mode customer \
    --share-releaser-url http://<releaser address>:8099 \
    --cp "$OCCAM" --tenant <your tenant id> --region <region-name> \
    --agent agent-pkg/usr/bin/occam-agent --ovmf OVMF.fd --out out/ --build-container
occam-image verify out/ --ovmf OVMF.fd
occam-image register out/ --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policies policies.json --ovmf OVMF.fd \
    --credential-out image.credential
# your releaser host: the decision planes the operator's release key published
occam-image releaser out/ --release-key release-key.pub.pem \
    --release-log https://<storage-host>/release-log/
# or one value you pinned yourself, re-pinned after each deployment
occam-image releaser out/ --decision-plane-measurement <96 hex>
```

- `out/keys/root.kept` and `out/keys/data.kept` are the **whole** keys. Keep
  them as you would keep the disks themselves: whoever holds them opens every
  cVM of the image, with or without oCCAM. Nothing in `out/keys/` is sent to
  the service.
- `register` writes and signs the image's policy as for any image, declares
  it `customer` ([3](#3-register)), and stores no secret; the service then
  refuses any secret stored under that policy (`409`). It refuses an image whose names (`<image id>-*`) the
  service already holds: delete those first. An application secret's value
  (`--secret-value NAME=FILE`) is written whole to `out/keys/NAME.kept`, for
  your releaser, and not sent.
- **Your releaser must run** for any cVM of the image to boot: oCCAM has
  nothing to release in its place.
- **Your releaser is the only gate.** `occam-image releaser` runs it with
  `--customer-keys`, `--tenant`, `--measurement` and `--policy-signer`;
  started by hand, `occam-share-releaser --customer-keys` refuses to start
  without the tenant, the measurement and your policy
  signer (without them any passing cVM of your tenant, or of any tenant,
  or a result under a policy the operator wrote and you never signed,
  would get the whole keys). Name the decision planes you accept through
  the release log or by a value you pinned:
  `--decision-plane-measurement-from-cp` (trust on first use) is refused
  for a `customer` image.
- A second `register` of the image needs no `--secret-value` again for an
  application secret whose `out/keys/NAME.kept` is already there.
- **Revocation is asked of oCCAM, and fails closed.** Before it spends a
  result's nonce, the releaser asks the control plane's public revocation
  lookup, `GET <cp>/.well-known/revocations/{jti}` (no credential, the
  control plane `--signer-evidence` names), and refuses a revoked result and
  no answer alike: a lookup not reached, a status other than 200, an answer
  that is not about that result. The answer is the operator's statement: it
  stops a result the operator withdrew (an enclave revoked between issue
  and use), not the operator itself, which the signer evidence and your
  policy signer are there for. While the control plane does not answer, no
  key is released.
- **No release receipt.** oCCAM releases nothing for such an image, so it
  signs no receipt; your releaser's own log is the record.
- Not for a GPU image or a weights volume: `build` refuses
  `--key-mode customer` on a GPU profile and `weights pack` does not offer
  it. A Kubernetes node pool can use it
  (`occam-k8s node-image build --key-mode customer`, without pod secrets,
  [chapter 11](11-kubernetes-nodes.md)).

## 4d. Plain volumes: data that needs no encryption

> **Status: verified end to end on AMD SEV-SNP**, in the three key modes,
> each image booted twice (formatted at the first boot, mounted again
> unchanged at the second); in occam-sdk 1.1.0. AMD SEV-SNP profiles only.

`/data` is encrypted and every block of it is authenticated, which costs
every write. For data that is public and that your application verifies
itself (a blockchain ledger, a download cache), add dedicated disks that are
**not encrypted and have no integrity**:

```bash
occam-image build ... --plain-volume ledger=/var/lib/ledger:200G
```

`NAME=PATH:SIZE[:follow-symlinks]`, repeatable, four at most. `NAME`: a
lowercase letter then lowercase letters and digits, 11 at most. `PATH`: the
mount point, under `/srv`, `/mnt` or `/var/lib`, empty or absent in your
QCOW2. The build writes `plain-<NAME>.img` beside `data.img`: hand it to
whoever launches the image with the rest. From Python:
`image.docker_run_command(..., plain_volumes=["ledger=/var/lib/ledger:200G"])`;
`image.plain_volumes(manifest)` lists an image's.

| | Root | `/data` | A plain volume |
|---|---|---|---|
| What goes there | your binary, libraries, configuration | your application's private state | public data your application verifies |
| The host can read it | no | no | **yes** |
| The host can change it unseen | no | no | **yes** |
| Cost on writes | read-only | high | none |
| Code runs from it | yes | yes | never |
| A symbolic link on it is followed | yes | yes | no, unless you ask |

It works the same in the three key modes: a plain volume has no key. Your
binary stays in the root, measured; your keys stay application secrets.
Which volumes exist, where each is mounted and with which options is part
of the measured root: the host cannot add one or move one.

- In the cVM each volume is mounted by `occam-plain-volume@<NAME>.service`;
  a service of yours that needs it sets `After=` and `Requires=` on it.
- The cVM formats the volume (ext4) at its first boot and gives it the owner
  and mode the mount point has in your QCOW2: if your application does not
  run as root, create that directory in the QCOW2, empty, as it needs it.
- No symbolic link on the volume is followed, since the host writes that
  disk; end the entry with `:follow-symlinks` if your application keeps
  links in its data, and then check where a path leads before opening it.
  The default needs an image based on Ubuntu 24.04 or later.
- **Never put there** a private key, a wallet, a password, an executable or
  a configuration file your application trusts.

## 5. Launch, then watch it attest

Give whoever launches the cVM - the cloud operator - `vmlinuz`, `initrd.img`,
`cmdline`, `root.img`, a copy of `data.img` per cVM, and `manifest.json`, and
the enrolment credential `register --credential-out` wrote, by a channel you
trust (a secret). **Never `keys/`.** The launch must follow the profile
(firmware, vCPUs, SEV features; its `qemu_args_hint`; on TDX its QEMU version
and `tdx.devices`), boot `vmlinuz`/`initrd.img` directly with `cmdline`, and
attach `root.img` as the first virtio-blk drive, `data.img` as the second and
the credential's drive as the third (the operator's `image-guest.sh OUT
--enrolment-credential FILE`: on TDX that drive is there at every launch,
zeros without a credential, so the TD's measurement never depends on it).
On SEV-SNP, whole-key and split-key cVMs boot with their credentials to
`verified`, and a split image launched without its credential stops before
`switch_root` (`occam-init: FATAL: occam-agent --claim-once exited 79`), its
disks locked. On TDX a split-key image boots with its credential
([Intel TDX](#intel-tdx)); a launch without one has not been tried there.

Then, with your client:

```python
for e in client.list_enclaves(status="verified"):
    if e["node_id"].startswith("N_occam-image-"):        # N_occam-image-<id>-<8 hex>_<32 hex>, one per cVM
        print(e["id"], e["node_id"], e["tcb_status"], e["evaluated_policy_name"])   # image-<id>
        print(client.enclave_history(e["id"], limit=3))
```

or the dashboard's **Enclaves** page. Verify the results as in
[chapter 4](04-verify-results.md). A cVM that stopped says why on its serial
console (`occam-init: FATAL: …`): the table is in
[the how-to](../attestation-service/how-to/build-a-confidential-vm-image.md#when-the-cvm-stops).
The console also shows the running
system's agent after `switch_root`: its attestations, each application
secret written (`secret written`), its refusals.

`enclave_history(id)` reads every record (about 1440 a day for a cVM that
attests every minute); `enclave_history(id, limit=3)` reads the newest three,
and `enclave_history(id, since=..., until=...)` the records of one period
(aware `datetime`s or RFC 3339 date-times, `since` included and `until`
not), filtered by the service.

## 5b. Keep the credential alive

The enrolment credential expires (30 days by default). Each boot of the image
is a new node and enrols with it, so after its expiry **any boot or reboot**
(a host maintenance, a crash, a kernel update on the host) is refused with
`403 OCCAM_ERR_018`, the agent exits 79 in the initramfs, the root and `/data`
keys are never released, and the cVM does not come up. A cVM already running
keeps running and renews its certificate over mTLS: only its next boot fails.

Renew the credential before its expiry, on the machine that holds your tenant
key, then replace the file the launcher attaches:

```bash
# the machine that holds your tenant key, with image.credential and image.credential.meta
occam-credential renew --cp https://<domain> --client-id occam-acme --client-secret-file client_secret \
  --credential image.credential --key tenant.pem --key-password-file tenant.pass \
  --expires 30d --keep-previous
```

It issues the successor for the same tenant, bound and measurement (read from
`image.credential.meta`, no rebuild, no new measurement), signed with your
key, and writes it over `image.credential`. Then:

1. hand the new `image.credential` to whoever launches the cVM, by the same
   trusted channel: they rebuild the credential's drive
   (`image-guest.sh OUT --enrolment-credential image.credential`) or, on
   OpenStack Nova, where a server reads the user data it was created (or
   rebuilt) with, launch or rebuild it with the new file
   (`occam-image nova-commands out/ --credential image.credential`,
   [OpenStack Nova](#openstack-nova-amd-sev-snp));
2. once the launcher holds the new file, revoke the previous credential
   (`occam-credential revoke <previous id>`, the id `renew` printed): until
   then a reboot still enrols with it.

Without `--keep-previous`, `renew` revokes the previous credential at once,
and a boot before the launcher holds the new file is refused. Run it on a
schedule well inside the lifetime (every 20 days for a 30-day credential, for
example), or issue a longer one (`--credential-lifetime 180d`, 365 days at
most) and accept that a stolen credential admits nodes that long.
`occam-doctor` warns (`WARN enrolment`) when an active credential expires
within 14 days ([chapter 2](02-install-and-authenticate.md#check-your-whole-setup-occam-doctor)),
and `occam-credential list` shows each one's `expires_at`.

## OpenStack Nova (AMD SEV-SNP)

An image can be launched by OpenStack Nova instead of `image-guest.sh`:
`occam-image build ... --target nova` builds it for Nova's direct kernel
boot (SEV-SNP, the network by DHCP), its manifest naming the Glance images
and their properties, its enrolment credential handed as the instance's
user data. Observed on one Nova compute host, in the whole and customer key
modes. The compute host is prepared first (`sudo occam-host configure
--openstack`, [Check and prepare a TEE server](../attestation-service/how-to/check-and-prepare-a-server.md)).
Intel TDX on Nova is not supported.

Nova starts its guests with `-cpu host` by default, so the measurement
depends on the compute host's CPU signature, and the profile must carry it
(`snp.vcpu_sig`). `occam-image nova-profile` writes such a profile from the
flavor and the host's `/proc/cpuinfo`:

```bash
occam-image nova-profile --name snp-nova-2c-2g --vcpus 2 --memory 2G   --family 26 --model 2 --stepping 1 --out snp-nova-2c-2g.json
```

`--vcpus` is the flavor's, `--memory` the flavor's memory with its unit
(not measured), `--family`, `--model` and `--stepping` the `cpu family`,
`model` and `stepping` lines of the compute host's `/proc/cpuinfo`; the
file named by `--out` must not exist. A profile naming a CPU model
(`snp.vcpu_type`) instead is refused with `--target nova` unless you pass
`--nova-custom-cpu`, which says the compute host runs Nova's `cpu_mode =
custom` with that model.

After `register`, `occam-image nova-commands out/ [--flavor F] [--network N]
[--server NAME] [--credential FILE]` prints the shell script that uploads
the build to Glance and launches the cVM: `--flavor` a flavor with the
profile's vCPUs and an ephemeral disk, `--network` a Neutron network with
DHCP and a router for the metadata service, `--server` the server's name,
`--credential` the enrolment credential file passed as user data. It prints
the commands and runs none of them.

## Intel TDX

**Verified end to end for a whole-key image and for a split-key image
booted with its enrolment credential** (below), on Intel Xeon with Ubuntu
25.10 and QEMU `1:10.1.0+ds-5ubuntu2.6`. A TD launched from an image has the
credential's drive at every launch, and `occam-image build`, `register`,
`verify` - `occam.image.tdx_launch_problem` - and `image-guest.sh` refuse a
profile whose ACPI digests were generated for other devices, until the
operator regenerates them (`tdx-acpi-tables.sh --layout image --profile …`
on the TDX host; `occam-image profiles` says which profiles an image can
launch under). The same
commands with `--profile tdx-u2510-4c-8g` and Ubuntu 25.10's OVMF
(`/usr/share/ovmf/OVMF.fd` of the `ovmf` package version
`2025.02-8ubuntu3.2`, SHA-256 `83e3549c…d2be`; a host with an older package
installed takes the file from that version's `.deb`, as
[obtain and verify the firmware](../attestation-service/how-to/obtain-and-verify-firmware.md)
shows):

```bash
# the build machine, Ubuntu 25.10, after: sudo apt install python3.13-venv, the venv, pip install "…[image]"
# <region-name>: your oCCAM region, e.g. eu-west-gra
occam-image build --qcow2 app.qcow2 --profile tdx-u2510-4c-8g --key-mode whole --acknowledge-operator-access --net dhcp \
    --cp "$OCCAM" --tenant <your tenant id> --region <region-name> \
    --agent agent-pkg/usr/bin/occam-agent --ovmf OVMF.fd --out out/ --build-container
occam-image verify out/ --ovmf OVMF.fd
# the machine with your tenant key, with a copy of the whole out/
occam-image register out/ --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policies policies.json --ovmf OVMF.fd
# add --credential-out image.credential (step 3)
# back on the build machine: shred -u out/keys/*.key
```

- `build`: an image from an Ubuntu 24.04 cloud QCOW2 in about a minute, from
  the builder copy packaged in the SDK, with its expected TD measurement.
- `verify`: 11 PASS for a whole-key image; it recomputes the TD measurement
  with the builder's `tdx_launch`. One byte of `initrd.img` changed in a copy:
  the initramfs digest and the TD measurement `FAIL`.
- `register`: `compute_measurement(tee_type="TDX")` **with the root hash**
  gives the same value (MRTD, TD HOB, configuration firmware volume, ACPI
  tables, boot variables of an empty store, kernel, command line, initramfs,
  dm-verity root); the secrets are stored and the key files shredded.
- Boot, by the operator with its `image-guest.sh`: DHCP lease,
  node `occam-image-<id>-<8 hex>`, keys released - the TD's measurement on
  the hardware is the registered one, the profile's ACPI digests included -
  root fully checked by dm-verity, `/data` formatted, `switch_root` into the
  customer's Ubuntu; no login prompt and no cloud-init on the console. Then
  the running system's agent attests, its enclave listed under TDX.

**A split-key image**: the split-key commands of this chapter with the TDX
profile, the releaser on the TDX host, which a TD on QEMU's user network
reaches at `10.0.2.2`:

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
```

`--listen` is not needed for such an image: `127.0.0.1:<port>` is its
default, and nothing is warned.

- `build` and `verify`: `verify` 0 FAIL.
- `register`, on the machine with the tenant key: the service computed the
  builder's TD measurement, stored its two shares and issued the image's
  enrolment credential.
- Boot, by the operator with `image-guest.sh out/ --enrolment-credential
  FILE`: the releaser verifies the decision plane's evidence and releases
  its share of each key, the service its own, each wrapped to the TD's
  quote-bound key; the root is verified, `switch_root`, then the running
  system's agent attests, `UpToDate`, each certificate issued by the image's
  credential.
- Launched again with the releaser stopped: `the keys of image <id> were
  not released after N attempts: the disks stay locked`.

The launch must use the profile's QEMU version and device list too: its
ACPI tables are in RTMR0. `verify`'s TDX recomputation is the builder's own `tdx_launch`; the
independent reading is the service's, at `register`, which refuses a
difference.

## Security notes

- The host never holds a key or plaintext; it cannot change the root without a
  dm-verity refusal or another measurement. It **can** refuse to boot, wipe a
  disk, roll `/data` back to an earlier copy, or swap the `data.img` of two
  cVMs of one image (they share the data key).
- Nothing measures `/data`, nor what the running system writes there (the
  overlay's upper layer): dm-verity vouches for the base root at boot.
- A plain volume (`--plain-volume`, section 4d) is the one disk the host
  reads and rewrites: nothing on it is confidential or authenticated.
- Whole mode trusts the operator with your keys; split and customer modes
  do not.
- A whole cVM, root and `/data`, can be cloned and booted again as often as
  its enrolment credential admits nodes and your releaser answers; and its
  serial console is the host's, in the clear: log no secret there. Both are
  in [What a cVM image does not protect](../attestation-service/reference/limitations.md#what-a-cvm-image-does-not-protect).
- One `register` per image id; a new version of your image is a new image
  with new keys, which cannot open the previous version's `data.img`.
- Every boot needs the control plane, and in split or customer mode your
  releaser.
- Every boot needs an enrolment credential that has not expired: past its
  expiry (30 days by default) a running cVM keeps running and its next boot
  is refused (exit 79). Renew it before then
  ([5b](#5b-keep-the-credential-alive)).

The full list is in
[the how-to's security section](../attestation-service/how-to/build-a-confidential-vm-image.md#security-notes)
and in [Limits and guarantees](08-limits-and-guarantees.md).

## Errors and refusals

On your machine, `occam-image` (and `occam.image`, as `ImageError`) stops with
a reason and, before `register` writes anything, writes nothing:

| Message (start) | Cause | What to do |
|---|---|---|
| `docker not found on PATH: install Docker or pass --docker` | no `docker` command (or not the one `--docker` names) | install Docker, or pass `--docker` with its path |
| `Docker is not running or not reachable (docker said: …): start it, or check that this user may use it` | the daemon is stopped, or this user may not use its socket | start Docker, or run as a user Docker admits (the `docker` group, or `sudo`) |
| `no container image occam-image-builder:<version>: build it with --build-container, or load it` | the builder container is not on this machine | add `--build-container` |
| `--ovmf has sha256 …, profile … names …` | not the profile's firmware | the profile's firmware (`occam-image profiles`) |
| `--key-mode split needs --share-releaser-url: …` | split without the releaser's address | add `--share-releaser-url` |
| `--key-mode customer needs --share-releaser-url: …` | customer without the releaser's address | add `--share-releaser-url` |
| `the service holds <id>-…: image … is a customer-key image, …` | a value of the image's names is stored | delete it (`OccamClient.delete_secret`), then `register` again |
| `--decision-plane-measurement-from-cp is refused for image …, a customer-key image: …` | trust on first use for a customer image | `--release-key` with `--release-log` (or `--release-statements`), or a `--decision-plane-measurement <96 hex>` you pinned |
| `--customer-keys needs --tenant, --measurement and --policy-signer: …` | `occam-share-releaser` started by hand without its gates | add `--tenant`, `--measurement` and `--policy-signer` (your key's thumbprint), or run `occam-image releaser` |
| `no POSIX uid on this machine: pass --uid and --gid …` | building from Windows | build on Linux |
| `the builder exited <n> (its output is above); nothing in out/ is to be trusted` | the container failed and named the step | read its output; delete `out/` before building again |
| `signed policies are not on for this tenant: …` | no signed policies | a tenant with other workloads: [chapter 3](03-enrol-your-enclave.md); a new tenant whose first workload is this image: [step 2b](#2b-a-new-tenant-the-first-signed-set) |
| `the tenant's key is <thumbprint>, --key is <thumbprint>` | not your tenant's key | the right `tenant.pem` |
| `your definition file names policies the service does not hold: […]` | `policies.json` is not the file your set was signed from | use that file |
| `the service computed <hex>, the builder expected <hex>: two implementations disagree, …` | nothing signed, but the compute call approved the service's value | report it; `client.remove_measurement('<hex>')` unless wanted |
| `the service already holds <id>-root, <id>-data: another build of image <id> was registered, …` | this image id was registered from another build | register that build, or `--replace-secrets` (locks out its cVMs) |
| `policy 'image-<id>' exists in your file with other measurements (…): the same image id built twice must give the same measurement - compare the two builds` | a second build of the same image id gave another measurement | compare the two builds; register only one that reproduces |
| `the service stores policies whose digests differ from your file's: nothing signed. …` | the service's policies differ from your `policies.json` | compare with `GET /policies/{id}`, correct your file, run `register` again |
| `<…>.kept is missing: a stored share whose other half is gone opens nothing` | split: a share of yours is not in `out/keys/` - deleted, or `register` runs on another machine than the one that keeps them | on another machine, `--kept-elsewhere`; deleted, rebuild |
| `image <id> is a whole-key image: …` | `releaser` on a whole-key image | nothing to run |
| `no decision-plane measurement: pass --decision-plane-measurement <96 hex> …` | the releaser has nothing to pin | step 4 |
| `the decision plane's evidence at … does not verify: …` | `--decision-plane-measurement-from-cp` could not verify it | pin nothing; ask the operator |

A cVM that stops prints `occam-init: FATAL: <reason>` on its serial console and
powers off; the full table is in
[the how-to](../attestation-service/how-to/build-a-confidential-vm-image.md#when-the-cvm-stops).
The most common: `the keys of image <id> were not released after 5 attempts:
the disks stay locked` (your releaser down or refusing, a launch off-profile,
your set no longer covering the image), and `dm-verity refused the root
against <hash> (full check): …` (`root.img` changed after the build).

## Related pages

- [Build a cVM image and get it attested](../attestation-service/how-to/build-a-confidential-vm-image.md): the guide, the boot sequence, every console refusal and the security properties
- [Release secrets](05-release-secrets.md): the release and the 2-of-2 split this builds on
- [Verify results](04-verify-results.md): verifying the image's results as a Relying Party
- [Bind a node's disk](09-bind-a-node-disk.md): the reference procedure this tool grew from
- [The SDK reference](06-api-reference.md): `occam.image` and `occam.share_releaser`

## Not yet available

Tracked in the capability matrix row *cVM image*:

- **A GPU image** (NVIDIA HGX B300): the builder writes one, and `register`
  and `releaser` take it (the weights key stored with
  `require_gpu_evidence`); one has been built, registered and booted on HGX
  B300 hardware, its weights key released on GPU evidence, while a model
  server reading the weights, a split-key GPU image and a GPU image on
  SEV-SNP have not been run:
  [Build a GPU cVM image](../attestation-service/how-to/build-a-gpu-cvm-image.md) (partial).
- **Two TDs of one image running at once** (two cVMs of one image have been
  verified on SEV-SNP).
- **An application secret in a TD** (verified on SEV-SNP only).
- **`register --kept-elsewhere` run by a customer**: so far
  run only by the operator.
- **The unit printed by `--print-systemd-unit`**, installed and run.
- **A policy revoked** (the set re-signed without the image) **refusing the
  keys at boot**, provoked for an image. Verified: a releaser pinned to
  another measurement refusing at start, and the image's policy retired
  refusing its attestations (the agent stops, exit 77).
- **Signed launch profiles**, and **an independent rebuild of the SEV-SNP
  firmware** to compare with the one the control plane publishes.
- **A `customer`-mode image built by a customer**: the mode is verified in
  images run by the operator ([4c](#4c-customer-mode-occam-holds-no-key));
  and **a substituted key refused by a running cVM** (the keys' commitments
  of occam-sdk 1.1.0): held by tests, not provoked.
- **Rotating an image's data key**: not offered. Since occam-sdk 1.1.0 the
  disk keys' commitments are in the measured image and the guest init
  refuses a next key (`a next /data key was written: no commitment can name
  a key chosen after the build`): a new data key is a new image.
- **An offline boot**, and **detection of a `/data` rollback or swap**.

