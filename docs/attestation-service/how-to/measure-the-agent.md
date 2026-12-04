---
title: "Put the agent inside the measurement"
excerpt: "Booting so that MEASUREMENT covers the binary that talks to this service, and computing the value before the machine runs"
updated: 2026-11-30
status: built
---

# Put the agent inside the measurement

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** On **AMD SEV-SNP** every step below was run on an EPYC
> 9135 Turin: the measurement the service computed
> from the artefacts was the one the Secure Processor reported, all 48 bytes,
> and one byte appended to the agent moved it and got the guest refused at
> enrolment. On **Intel TDX** the measured boot and the value computed by the
> service (`source = build`) were observed on a Xeon Gold 6542Y: the TD
> measurement computed from the image equalled the TD's quote, and the TD
> attested `UpToDate` under it, again after its agent was updated to the
> control plane's current one. What is not
> yet available is listed in [Not yet available](#not-yet-available).

**Purpose:** boot a cVM so that its launch measurement covers the
kernel, the initrd and the kernel command line, with the oCCAM agent inside
that initrd - and register the expected value **computed from the image by
the service**, before the VM ever runs, rather than read off the running VM.

> **What oCCAM does and does not do here.** oCCAM does not launch your
> guests. It computes the measurement an image will produce
> (`POST /api/v1/enclaves/mrenclaves/compute`), records it on your enrolment
> whitelist with `source = build`, and writes the `source_ref` itself from
> what it was given. A measurement **typed in** through
> `POST /api/v1/enclaves/mrenclaves` is recorded as stated: nothing can tell
> from 48 bytes whether they cover your agent or only your firmware.
>
> If you want a whole root filesystem covered - not only the agent - and
> disks that open only after attestation, use
> [Build a cVM (Confidential VM) image](build-a-confidential-vm-image.md)
> (`occam-image`), which produces such an image from your QCOW2 and registers
> it for you. This page is the lower-level procedure.

## Why it matters

A SEV-SNP guest booted from a disk image - `qemu … -bios OVMF.fd`, no
`-kernel` - has a launch measurement over **the firmware and the vCPU state
and nothing else**. Not the kernel, not the root filesystem, not the agent.
Observed: the digest computed from OVMF alone reproduced the
report byte for byte. A whitelist entry like that admits any guest booting
that firmware, with any kernel and any agent binary - including a replaced
one, which produces a valid quote, a whitelisted measurement and a
`verified` enclave.

On Intel TDX the same is true of the MRTD alone, which covers the firmware
only. oCCAM therefore compares the **TD measurement**,
`SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`: firmware,
launch configuration, kernel, command line and initrd in one 48-byte value.
A TD booted from its own disk measures, in RTMR1/2, whatever kernel its boot
loader picked - which its own unattended updates replace (observed: a new
kernel installed while the old one ran) - so its
measurement moves at the next reboot. Measured direct boot pins it.

## Before you start

| You need | Why |
|---|---|
| A tenant and a credential for it | The SDK's `OccamClient(endpoint, client_id=…, client_secret=…)` with your tenant's OAuth client, or an administrator token that passes `tenant_id`. See [Enroll a TEE node](enroll-a-tee-node.md#before-you-start) |
| The Python SDK (`occam-sdk` 1.1.0) on the machine that holds the artefacts | `examples/onboard_tenant.py` and `OccamClient.compute_measurement` call `/compute` |
| **SEV-SNP:** an SNP host that can launch a guest with `-kernel`/`-initrd`/`-append` and `kernel-hashes=on` | Measured direct boot. Host requirements: [Enroll a TEE node](enroll-a-tee-node.md#1-check-the-platform) |
| **TDX:** a TDX host prepared with `occam-host configure` ([Check and prepare a TEE server](check-and-prepare-a-server.md)) | QGS and Intel registration, so the TD gets a quote |
| A guest that has booted once from its disk, with the agent installed | The initrd is built from that guest's own kernel and initrd |

The commands below are the reference procedure, run with the service
operator's own launch scripts (`snp/` and `tdx/`), which are not part of the
SDK (the SDK ships the host preparation, `occam-host`, and the image
launcher of `occam-image`); they are what produced every value on this
page. Use your own launcher if you have one; the
inputs that enter the measurement are the same.

## On AMD SEV-SNP

### Prerequisites specific to SEV-SNP

- An OVMF that **reserves a kernel-hashes table**. Most do not. The stock
  `OvmfPkg/OvmfPkgX64.dsc` build carries the GUID with base and size zero,
  which is the shape QEMU refuses with `guest firmware hashes table area is
  invalid (base=0x0 size=0x0)`. Only `OvmfPkg/AmdSev/AmdSevX64.dsc` fills it
  in. `build-amdsev-ovmf.sh` builds one - RELEASE by default,
  `--debug` for DEBUG - and ends with `publishable: yes (RELEASE)` or
  `publishable: NO`, printing the path, its sha256 and the edk2 revision.
  `ovmf-hash-table.py` says in one command whether a given `.fd` is
  usable, without launching anything.
- `sev-snp-measure` (`pip install sev-snp-measure`). The expected digest in
  this procedure is deliberately computed by an independent implementation: a
  value used to check this product must not come from this product's own
  code. oCCAM also computes launch measurements itself - see
  [Checking oCCAM's own arithmetic](#checking-occams-own-arithmetic) - and
  that does not change this sentence. The in-tree implementation is what lets
  the *service* check a customer's claim; `sev-snp-measure` is what checks
  the in-tree implementation. The same arrangement as
  `occam_shared::secret_wrap` and `occam-verify`.
- `cpio` (GNU 2.13 or later, for `--reproducible`) and `initramfs-tools-core`
  on the host that builds the initrd.

### 1. Build a firmware that can carry the hashes table

```bash
# SNP host, from the repository checkout (/opt/occam)
sudo ./build-amdsev-ovmf.sh
```

Expected: the last lines print the path of `OVMF.fd`, its sha256, the edk2
revision and `publishable: yes (RELEASE)`. The build directory is
`RELEASE_GCC` or `RELEASE_GCC5` (`DEBUG_…` with `--debug`), depending on the
toolchain tag the edk2 tree declares; use the path the script printed. A
RELEASE and a DEBUG firmware give different measurements, and only a RELEASE
one belongs in a published image. To check another `.fd` without building:
`python ovmf-hash-table.py <OVMF.fd>`.

### 2. Build an initrd that carries the agent

```bash
# SNP host: copies the kernel and initrd out of the guest (192.168.100.2 by
# default) over SSH, and appends the agent and its initramfs hook
sudo ./build-measured-initrd.sh
#   --agent <path>   inject another occam-agent binary than the guest's
```

It writes, in `$WORK` (default `/opt/AMDSEV`): `vmlinuz-measured`,
`initrd-measured.img` and `measured-boot.env`, whose `MEASURED_APPEND=` line
is the exact kernel command line to launch with. The guest must be running
and answer SSH as `ubuntu` with sudo, and hold the agent at
`/usr/bin/occam-agent` unless you pass `--agent`; `GUEST_IP`, `GUEST_PORT`,
`WORK` and `SSH_KEY` select another one. Build from the same agent binary
you will ship: any change to the agent -
a rebuild from a tree that differs by a comment included - moves the
measurement.

### 3. Launch with the kernel, the initrd and the command line measured

```bash
# SNP host
sudo OVMF=/opt/AMDSEV/ovmf/Build/AmdSev/RELEASE_GCC/FV/OVMF.fd \
  ./snp-lab.sh --measured-boot --redeploy --keep
```

`--measured-boot` passes `-kernel`, `-initrd` and `-append` from
`measured-boot.env`, with `kernel-hashes=on`; the guest's disk stays its root
filesystem. In your own launcher the inputs that enter the digest are: the
OVMF, the vCPU count, the vCPU type (`-cpu`), the kernel, the initrd, the
command line byte for byte, and the SEV features if you set any.

### 4. Check what the number covers

```bash
# SNP host: recomputes the expected value with sev-snp-measure from the live
# QEMU command line, and compares it with the guest's report
sudo python3 expected-measurement.py --report /opt/AMDSEV/report.bin
```

Expected: `covers: OVMF, kernel, initrd, cmdline, VMSA`, and the computed
value equal to the reported one. If it says `covers: OVMF and the VMSA pages
-- and NOTHING ELSE`, the guest is not booting the way you think it is and
the number means nothing.

### 5. Register the value the service computes

On the machine that holds the artefacts and your tenant key, the customer
path - measure, add to your policy, re-sign:

```bash
# your machine, from a checkout of the public SDK repository, https://github.com/ovh/occam-sdk
python examples/onboard_tenant.py \
    --cp "$OCCAM" --client-secret-file client_secret --client-id "$CLIENT_ID" \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --policy prod \
    --ovmf OVMF.fd --kernel vmlinuz-measured --initrd initrd-measured.img \
    --cmdline "<the MEASURED_APPEND value, exactly>" \
    --vcpus 8 --vcpu-type EPYC-v4
```

Or the call alone, from Python:

```python
from occam import OccamClient

client = OccamClient(OCCAM, client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
row = client.compute_measurement(
    "OVMF.fd", vcpus=8, vcpu_type="EPYC-v4",
    kernel="vmlinuz-measured", initrd="initrd-measured.img",
    cmdline=MEASURED_APPEND,
)
print(row["mrenclave"], row["covers"])
```

The OVMF is uploaded as the request body (8 MiB at most); the kernel and the
initrd are hashed on your machine and only their SHA-256 is sent, with the
command line, `vcpus` and `vcpu_type`. The service assembles the launch
measurement with `occam_shared::snp_measurement` - the code the verifier
compares against - and stores all 48 bytes with `source = build`.

Expected response (201):

```json
{
  "mrenclave": "<96 hex: the whole launch digest>",
  "digest_full": "<the same 96 hex>",
  "covers": "OVMF, kernel, initrd, cmdline, VMSA",
  "source_ref": "computed by api-gw: firmware <n> bytes, 8 x EPYC-v4, sev_features 0x1, covers OVMF, kernel, initrd, cmdline, VMSA",
  "transcript": ["…every intermediate digest…"],
  "added": true
}
```

**Observed:** the 96 hex characters returned,
`8a03fb0d…f7d4301`, were the `MEASUREMENT` the Secure Processor reported for
that guest, with `sev-snp-measure` involved nowhere. `register-image.sh`
makes the same call with an administrator's credential, for an operator
acting on a tenant (`--cp`, `--tenant-id`, `--ovmf`, `--kernel`, `--initrd`,
`--cmdline`, `--vcpus`, `--vcpu-type`, `--sev-features`).

If your tenant signs its whitelist (gate 2), adding the value breaks the set
signature until you re-sign: `onboard_tenant.py` re-signs both the policy set
and the whitelist; the bare `compute_measurement` call does not - see
[Sign your policies](sign-your-policies.md#changing-a-policy-later).

## On Intel TDX

### 1. A TD, then an initrd carrying the agent

```bash
# TDX host, as root: an Ubuntu 25.10 TD (overlay disk, debug off) on
# 127.0.0.1:10023, one quote checked; its measurements in /var/lib/occam-tdx-lab
sudo ./tdx-lab.sh --fetch-image

# install the agent in the TD (normal boot), then build the measured initrd
# against the running TD
sudo GUEST_IP=127.0.0.1 GUEST_PORT=10023 WORK=/var/lib/occam-tdx-lab \
     SSH_KEY=/var/lib/occam-tdx-lab/occam-tdx-lab_key \
     ./build-measured-initrd.sh
```

### 2. The ACPI tables this host's QEMU gives a TD of this shape

```bash
# TDX host, as root: the distribution's QEMU at the host's exact version,
# launched with the TD's memory and vCPUs, writes the three ACPI blobs
sudo ./tdx-acpi-tables.sh --mem 8G --vcpus 4 \
     --out /var/lib/occam-tdx-lab/acpi
```

The ACPI tables enter RTMR0. Another QEMU version, vCPU count, memory size or
device list is another measurement.

### 3. An empty variable store, then the measured boot

```bash
# TDX host: remove the boot options the guest wrote, then restart measured
ssh -i /var/lib/occam-tdx-lab/occam-tdx-lab_key -p 10023 ubuntu@127.0.0.1 \
    'sudo rm -f /boot/efi/NvVars && sudo poweroff'
sudo ./tdx-lab.sh --measured-boot
```

`--measured-boot` restarts the TD with `-kernel`/`-initrd`/`-append` from
`/var/lib/occam-tdx-lab/measured-boot.env`, the disk kept as the root
filesystem, and writes the TD measurement from its quote to
`td-measurement.hex` (with `mrtd.hex` and `rtmr0.hex` … `rtmr3.hex` beside
it). In the TD, `/run/occam-measured-boot` is present.

An `NvVars` file left on the guest's EFI system partition makes the firmware
restore boot options the guest wrote, and the TD measures to something else:
observed, `5c165618…` with it, `fd2a46e0cf9fb8eb…daf0f3` twice without it.

### 4. Register the value the service computes

```bash
# your machine, with OVMF.fd, the kernel, the initrd and the acpi directory
# copied from the TDX host
python examples/onboard_tenant.py \
    --cp "$OCCAM" --client-secret-file client_secret --client-id "$CLIENT_ID" \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --policy tdx-prod --tee-type TDX \
    --ovmf OVMF.fd --memory 8G --acpi-dir acpi \
    --kernel vmlinuz-measured --initrd initrd-measured.img \
    --cmdline '<the -append string, exactly>'
```

The OVMF is uploaded; the kernel's Authenticode SHA-384, the initrd's
SHA-384 and the three ACPI blobs' SHA-384 are computed on your machine
(`occam.tdx_image`) and sent with `memory` and `cmdline` to
`POST /api/v1/enclaves/mrenclaves/compute?tee_type=TDX`. The service computes
MRTD and RTMR0-2 (`occam_shared::tdx_launch`), combines them into the TD
measurement, stores it `source = build`, and the policy gets
`tee_types: ["TDX"]`. `--cmdline` is the `-append` string exactly: the
firmware appends ` initrd=initrd` itself. `--tdx-image <file> --ovmf …`
takes the same inputs from an image file written by `occam.tdx_image` on the
TDX host.

**Observed:** the service computed a TD's measurement from its image
file, equal to the TD's quote, and stored it `source = build`; the TD
enrolled and attested `UpToDate` under it. The independent reference,
`tdx-measure.py`, reproduced the same value from the artefacts,
matching the quote on every event and register. After the TD's agent was
updated (`tdx-lab.sh --refresh-agent`), the service computed the new value
the same way, the one `tdx-measure.py` expected; the TD enrolled under
it with its enrolment credential and attests `UpToDate`, and the old value
was withdrawn.

To register the value read off the running TD instead - `source = observed`,
the honest label for a value the machine reported - pass
`--tee-type TDX --measurement $(cat /var/lib/occam-tdx-lab/td-measurement.hex)`
in place of the build inputs.

## Why the initrd, and why a hook

Copying the agent into the initrd puts its bytes in the digest. **On its own
that is theatre:** the process that runs would still be
`/usr/bin/occam-agent` on the root filesystem, which nothing measures, so
replacing it would go unnoticed and the digest would still match. The
addendum therefore carries an initramfs `local-bottom` hook that installs the
measured binary over the root filesystem's copy after the real root is
mounted and before `init` runs.

Three things about that hook are not obvious:

- `initramfs-tools` does not run every executable in a script directory. It
  sources an `ORDER` file when one exists and runs only what that lists, so a
  script added by concatenation is invisible. The addendum ships the original
  `ORDER` with its own entry appended.
- The root filesystem is mounted **read-only** at `local-bottom`. The hook
  remounts read-write only if it has to and puts the mount back.
- Nothing in an initramfs may prompt. The hook moves with `mv -f`: on a guest
  with no keyboard, a prompt is a boot that hangs until it times out. A hook
  that refuses is acceptable; a hook that hangs is not.

The hook also writes `/run/occam-measured-boot` on each measured boot. The
agent installer (`install.sh`) and the package's `preinst` refuse to
run when it exists, because a package installed on a measured boot would put
an unmeasured binary in the running path until the next reboot. Install or
upgrade the agent on a normal boot of the guest's disk, rebuild the initrd,
and boot measured again.

For a node whose whole root must be covered, not only the agent, see
[Bind a node's disk to its attestation](bind-a-node-disk.md) or
[Build a cVM image](build-a-confidential-vm-image.md): the root is
a dm-verity image whose root hash is on the measured command line
(`roothash=`), which the service checks at registration
(`/compute?root_hash=`) and a policy can require (`require_measured_root`).

## Registering a value you computed yourself

From the dashboard's **Measurements** page, `OccamClient.add_measurement`, or:

```bash
curl -X POST "$OCCAM/api/v1/enclaves/mrenclaves" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"mrenclave":"<96 hex>","source":"build","source_ref":"<your build artefact>"}'
```

`source = build` without a `source_ref` is refused with 400; an entry with no
`source` is recorded as `observed`. Mark an entry `build` only when the value
was computed from the image before it ran. An entry marked `observed` is the
honest record of a value read off a machine: it proves continuity - the same
image as last time - rather than conformity to an approved build.

## What was observed, and how to repeat it

| Claim | How it was shown (SEV-SNP on an AMD EPYC Turin; TDX on an Intel Xeon) |
|---|---|
| The digest covers the kernel, initrd and cmdline | `expected-measurement.py` prints what the launch covers, from the live QEMU command line |
| The expected value can be computed before boot | SEV-SNP: computed equals reported (`77316d6d…`, then `8a03fb0d…` through `/compute`). TDX: `/compute?tee_type=TDX` gave `fd2a46e0…daf0f3`, the TD's quote |
| The agent that runs is the measured one | the guest's `/usr/bin/occam-agent` returned the sha256 of the injected binary, after `occam: agent replaced with the measured copy` on the console |
| The measurement is sensitive to the agent | one trailing byte of difference moved it (`77316d6d…` against `3f0921e4…`), and that guest was refused at enrolment |
| Two builds of the same inputs agree | the addendum's sha256 was `ef507ef3…` twice; the TD measured `fd2a46e0…` across two reboots |

Reproducibility is what makes `source = build` mean anything: a measurement
that changes on every rebuild of identical inputs describes the moment
somebody ran a script, not the image. The build removes timestamps from
measured files, normalises every mtime `cpio` records, sorts `find`'s output,
and passes `gzip -n` and `cpio --reproducible`. The values in the first rows
were taken on a DEBUG firmware; the procedure is the same on the RELEASE
firmware `build-amdsev-ovmf.sh` builds by default, the measurement is not.

## Checking oCCAM's own arithmetic

oCCAM computes launch measurements itself - `occam_shared::snp_measurement`
for SEV-SNP, `occam_shared::tdx_launch` for TDX - and `/compute` depends on
them. The SEV-SNP one was cross-checked against `sev-snp-measure` line by
line, for the stock OVMF and for the AmdSev one with the measured kernel,
initrd and command line, and matched the silicon (`77531313…`, all 48 bytes,
computed before that guest existed). The TDX one reproduces its reference,
`tdx-measure.py`, which reproduced a real TD's value.

Checking it is not comparing two 48-byte numbers. The digest is a chained
SHA-384, so a section measured as the wrong page type, sections folded in the
wrong order, or the hashes table at the wrong offset each produce a
well-formed value for a guest that does not exist. So both sides print a
**transcript**: the running digest after every group of pages, one line
each. On SEV-SNP, the `transcript` field of the `/compute` response is
oCCAM's; compare it with the independent one:

```bash
# SNP host
APPEND="$(sed -n 's/^MEASURED_APPEND=//p' /opt/AMDSEV/measured-boot.env)"
/opt/snp-measure/bin/python snp-digest-steps.py --ovmf "$OVMF" \
    --vcpus 8 --vcpu-type EPYC-v4 \
    --kernel /opt/AMDSEV/vmlinuz-measured --initrd /opt/AMDSEV/initrd-measured.img \
    --append "$APPEND"
```

The first line that differs names the stage - the firmware image, a named
metadata section, or a particular vCPU's save area. On TDX,
`python tdx-measure.py` with `--ccel`/`--quote` names the event that
differs from a TD's own event log or quote.

The two SEV-SNP implementations disagree about one thing on purpose: where
`sev-snp-measure` ignores a kernel that the firmware has no
`SNP_KERNEL_HASHES` section to record, and returns a digest for a guest that
boots something else, oCCAM refuses.

## If it goes wrong

| Symptom | Meaning | Fix |
|---|---|---|
| QEMU: `guest firmware hashes table area is invalid (base=0x0 size=0x0)` | The OVMF reserves no kernel-hashes table (a stock `OvmfPkgX64` build) | Build `OvmfPkg/AmdSev/AmdSevX64.dsc` with `build-amdsev-ovmf.sh`; check with `ovmf-hash-table.py` |
| `expected-measurement.py`: `covers: OVMF and the VMSA pages -- and NOTHING ELSE` | The guest was launched without `-kernel`, or without `kernel-hashes=on` | Launch with `--measured-boot` (or the equivalent flags in your launcher) |
| `/compute` 400 `vcpus is required for SEV_SNP…` or `vcpu_type is required for SEV_SNP…` | One VMSA page per vCPU and the CPU signature enter the digest | Pass them as the guest is launched |
| `/compute` 400 naming a firmware with no SEV metadata, or no `SNP_KERNEL_HASHES` section for the kernel you named | The firmware cannot produce the boot you described | Use an AmdSev OVMF; the service refuses rather than approximates |
| `/compute` 400 `cmdline is required with tee_type=TDX…` / `memory is required with tee_type=TDX…` | TDX inputs missing | Pass `--cmdline` (the `-append` string) and `--memory 8G` |
| SDK `ValueError: initrd or cmdline without a kernel: …` | The initrd and command line are measured only in a direct boot, through the kernel hashes table | Give the kernel too |
| Computed value ≠ the quote, TDX, and the TD boots fine | An `NvVars` on the guest's ESP, another QEMU version, vCPU count or memory than the ACPI blobs were made with | Remove `NvVars`; regenerate the ACPI blobs with the TD's `--mem`/`--vcpus`; or register the value `observed` |
| Enrolment refused `403 OCCAM_ERR_007` after a rebuild | The measurement moved: a new agent, a new initrd, a changed command line or firmware - a change to a comment in a crate the agent builds from included | Register the new value (step 5), and withdraw the old one once no node uses it |
| The installer prints the initrd's record and exits 1 | It found `/run/occam-measured-boot`: this is a measured boot | Install on a normal boot, rebuild the initrd, boot measured |

## Security notes

- **A typed-in `build` is a claim.** `POST /api/v1/enclaves/mrenclaves` stores
  what `source` says; a firmware-only value marked `build` gets no complaint.
  `/compute` is the path the service checks, and its `source_ref` is written
  by the service.
- **The service measures what it is given.** It can say what these bytes
  measure to, not that they are the bytes your build pipeline produced: keep
  the artefacts you register as release artefacts.
- **What the measurement does not cover:** the agent's configuration, the
  root filesystem (unless it is dm-verity with `roothash=` on the command
  line), anything the running system loads later, and RTMR3 on TDX.
- **On SEV-SNP, the operator's firmware choice is in the digest**, so a
  RELEASE and a DEBUG OVMF are different images. Publish only RELEASE.

## Go further

- [Enroll a TEE node](enroll-a-tee-node.md) - where the whitelist is checked
- [Build a cVM image](build-a-confidential-vm-image.md) - a whole
  root and `/data` covered, built from your QCOW2
- [Bind a node's disk to its attestation](bind-a-node-disk.md) - a root covered
  by the measurement
- [Define an attestation policy](define-an-attestation-policy.md) and
  [Sign your policies](sign-your-policies.md) - what the registered value is
  used for
- [Capability matrix](../../as-built/capability-matrix.md) - the evidence

## Not yet available

- **The installer's refusal on a measured boot from an older initrd.** The
  refusal was observed (the served installer and the package's `preinst`
  each refused, nothing changed), and is tested offline; an initrd built
  before the marker existed writes none and is not recognised.
  Tracked in [known gaps 10](../../as-built/known-gaps.md#10---dpkg-and-measured-boot-both-place-the-agent-binary).
- **TDX: a variable store persisted on the guest's ESP (`NvVars`) is not
  modelled** by `/compute`, and one OVMF build and one QEMU version (Ubuntu
  25.10's) have been measured. Remove `NvVars`, or register the value
  `observed`. Tracked in the capability matrix, *Expected TD measurement
  computed by the service*.
- **Nothing measures the agent's configuration, containers or IMA**, and on
  TDX RTMR3 is not part of the TD measurement. Tracked in the capability
  matrix, *Workload measurement*.

