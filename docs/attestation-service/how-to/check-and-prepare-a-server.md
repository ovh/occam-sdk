---
title: "Check and prepare a TEE server"
excerpt: "occam-host: audit a server for AMD SEV-SNP or Intel TDX, and on request prepare its operating system"
updated: 2026-12-18
status: partial
---

# Check and prepare a TEE server

> **Status: partial.** The checks and the preparation steps `occam-host`
> runs are the ones the service's own SEV-SNP and Intel TDX hosts were
> prepared and audited with (the audit on AMD EPYC and Intel Xeon hosts, the
> TDX preparation on Intel Xeon hosts). `occam-host` itself, the SDK command
> that runs them, is tested against the scripts' own test fixtures and has not
> yet been run on a server.

**Purpose:** before a confidential VM can enrol, the server it runs on must
offer a working TEE: the CPU's confidential computing enabled in the BIOS, a
kernel that hosts confidential guests, the right kernel command line, and on
Intel the quote service. `occam-host` says what is missing, and on request
does the part that belongs to the operating system.

Install the SDK on the server from PyPI (`pip install ovhcloud-occam`), or
from the public repository, `https://github.com/ovh/occam-sdk`, as the
release's wheel checked against the `SHA256SUMS` file published beside it,
or with `pip install .` in a checkout
([Install](../../sdk-python/02-install-and-authenticate.md)).

```bash
# the TEE server, as root, in the directory holding the wheel and SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing     # ovhcloud_occam-1.1.1-py3-none-any.whl: OK
python3 -m venv /opt/occam-sdk && /opt/occam-sdk/bin/pip install ovhcloud_occam-1.1.1-py3-none-any.whl
ln -s /opt/occam-sdk/bin/occam-host /usr/local/bin/occam-host
sudo occam-host audit                  # read-only
sudo occam-host configure --dry-run    # the plan, nothing changed
sudo occam-host configure --yes        # do it
```

It runs on the TEE server itself (Linux, as root). Run elsewhere, it says so
and does nothing; `occam-host scripts --out DIR` writes the scripts to a
directory, for reading them or copying them to the server.

## What it checks

`occam-host audit` changes nothing. It reads the CPU's vendor, then:

1. **The platform audit**: the CPU and its confidential computing features,
   the kernel and its command line, the TEE state the kernel reports (SEV,
   SEV-ES and SEV-SNP with their ASIDs, the RMP table and the IOMMU's SNP
   support on AMD; on Intel, TDX initialised and its key IDs, SGX and SGX
   launch control, the platform's registration with Intel reading
   `complete` and the quote service `qgsd` active, each a FAIL otherwise, since a TD gets
   no quote without them), the memory
   encryption, swap, the services attestation reaches (AMD KDS, Intel PCS),
   and NVIDIA GPUs when there are some. Each check is PASS, FAIL, WARN or
   SKIP, and the audit ends with one line:

   - `oCCAM READY - TEE type: SEV_SNP` (or `TDX`): the server can host
     attested guests;
   - `oCCAM NOT READY - ...`: at least one check failed; the report says
     which, and what to change;
   - `oCCAM PARTIAL - TEE device not yet available`: nothing failed, but
     the kernel does not offer the TEE device yet (typically before the
     reboot `configure` asks for).

   Section 9e, *Unattended upgrades (needrestart)*, says whether
   needrestart, which runs after each unattended upgrade, could restart an
   `occam-*` service (the share releaser, a cVM's launcher) and so stop
   what it started: PASS when `/etc/needrestart/conf.d/occam.conf` holds the
   line below, INFO when needrestart is not installed, WARN when the file
   is missing or holds something else. Never a FAIL: it decides nothing
   about the TEE. On AMD the WARN names `occam-host configure`, which
   writes the file; on Intel it gives the line to write by hand, as root:

   ```
   $nrconf{override_rc}{qr(^occam-)} = 0;
   ```

2. **What is left to do**, one line per item (on AMD: the items are read
   from the SEV-SNP check, and an Intel host lists none, its FAILs above
   saying what is left):

   | State | Meaning |
   |---|---|
   | `OK` | nothing to do |
   | `TODO` | `occam-host configure` does it |
   | `REBOOT` | done, takes effect at the next boot |
   | `BIOS` | a firmware setting: only the BIOS setup changes it (below) |
   | `REFUSED` | to change by hand: the line says why `configure` will not |

On AMD the audit also judges the server's own firmware against the
security bulletins oCCAM tracks (section 4b): it reads the platform TCB with
[snphost](https://github.com/virtee/snphost) when snphost is installed (it
installs nothing), and prints one line per bulletin: `[PASS] ... met`,
`[WARN] ... behind` naming the components missing, the firmware package
(PI) and SEV firmware to install and the bulletin's page, `[INFO] ...
no_value` when the bulletin gives no value for this processor generation,
`[PASS] ... not affected` when the bulletin leaves this generation out, AMD
believing it not affected.
Without snphost it prints what the generation needs. A BIOS update stops
every guest on the server at its reboot; relaunch them after it so that
their launch level moves.

On Intel the audit does not judge the firmware posture: a TDX platform's
level is read from a TD's quote (the PCK certificate's SVNs and the TD
report's `TEE_TCB_SVN`), so the posture is judged on each TD's attestation
result (`cpu_claims.tcb_posture`, against the Intel entries of oCCAM's
bulletin baseline), and an Intel host can audit `oCCAM READY` while its TDs
are `behind`. `python -m occam.tcb_posture required` prints, per covered
FMSPC, the level the baseline requires and the date of Intel's TCB recovery
that brings it. To bring an Intel host up to it:

1. install the server maker's BIOS that carries Intel's platform update
   (its microcode and TDX module); the reboot stops every TD;
2. set the TDX settings of the table below again: a BIOS flash resets them
   to their defaults. `occam-host audit` sees TDX not initialised, and
   FAILs while the registration does not read `complete`; it reads no
   BIOS setting itself, so a registration that does not reach `complete`
   in step 3 is the sign one of the SGX settings is off;
3. run `occam-host configure --yes` again, which re-registers the platform
   with Intel (the registration agent reports the TCB recovery, and the
   UEFI registration status must read `complete`);
4. set aside the quote service's cached PCK certificate (the quote
   library's local cache, kept up to 168 hours, `pck_cache_expire_hours`
   in `/etc/sgx_default_qcnl.conf`; by Intel's default a `.dcap-qcnl`
   directory under the home of the account `qgsd` runs as, which your
   QCNL version's documentation confirms) and restart it, `systemctl restart
   qgsd`, so that the next quotes carry a PCK certificate of the new level;
5. relaunch the TDs and read their posture in their next attestation
   result: a TD launched before the update keeps the old level until it
   is relaunched.

`occam-host audit --json` prints the same as one JSON document: the
verdict (`READY`, `NOT READY` or `PARTIAL`), the TEE type, the audit's
counts, each item and what is left (`items` and `left` come from the
SEV-SNP check: `[]` and `null` on Intel), the firmware posture
(`tcb_posture`: the platform TCB read, the verdict, each bulletin's
status), and the full report.
The exit status is 0 only when the audit ends `oCCAM READY`: 1 on
`NOT READY` and on `PARTIAL`, and the audit's own status when it could not
run.

The full report is also written under `/var/log/occam/`.

## The BIOS, by vendor

`occam-host` never touches the BIOS. On AMD it lists the settings the
running kernel says are missing, each with the kernel line that shows it; on
Intel it reads the CPU's registers (with `msr-tools`) and names the setting
behind each one not set, once the `msr` kernel module is loaded
(`modprobe msr`, which `occam-host` never does itself); without it the
report says `MSRs not read` and names no setting. The names below are those of an AMI Aptio setup;
your server's manual may name them otherwise.

**AMD SEV-SNP** (EPYC 7003 or later):

| Setting | Value |
|---|---|
| SMEE (Secure Memory Encryption) | Enabled |
| SEV Control | Enabled |
| SEV-ES ASID Space Limit | above 1 (the default can leave SEV-ES 0 ASIDs, and SEV-SNP needs them) |
| SEV-SNP Support | Enabled |
| SNP Memory (RMP Table) Coverage | Enabled |
| IOMMU | Enabled |
| SVM (virtualization) | Enabled |

**Intel TDX** (Xeon 5th generation or later):

| Setting | Value |
|---|---|
| Memory Encryption (TME) | Enabled |
| TME-MT (multi-key) | Enabled |
| TME-MT/TDX key split | above 0 |
| TDX | Enabled |
| SEAM Loader | Enabled |
| SW Guard Extensions (SGX) | Enabled (Intel's quoting enclave is an SGX enclave) |
| SGX Auto MP Registration | Enabled (the registration with Intel that `configure` reads back) |
| SGX Package Info In-Band Access | Enabled, on a server with two or more sockets (multi-package registration) |

A BIOS update resets these settings: set them again after every flash.

## What `configure` changes

`occam-host configure` prints its plan first. Without `--yes` it stops
there and changes nothing; `--dry-run` prints the plan alone.

**AMD SEV-SNP:**

- the distribution's kernel 6.11 or later, when the running one is older
  (Ubuntu 24.04's HWE kernel);
- the kernel command line: `mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1`,
  and `iommu=pt` removed, which turns SEV-SNP off; the previous GRUB file is
  kept beside it;
- swap off, now and in `/etc/fstab`;
- when needrestart is installed, `/etc/needrestart/conf.d/occam.conf`, so
  that an unattended upgrade never restarts an `occam-*` service (the
  audit's section 9e; the check's `needrestart` item);
- AMD's QEMU for SEV-SNP guests, built from AMDSEV;
- after the reboot it asks for: the audit again, and the kernel packages
  held so that an unattended upgrade does not move the kernel the server's
  guests are measured against.

**Intel TDX:**

- Intel's DCAP packages (the TD quote generation service and the
  provisioning library), after a simulation that refuses any upgrade or
  removal of an installed package. Intel's apt signing key is fetched
  and accepted only when its fingerprint is the one `occam-host` pins
  (`150434D1488BF80308B69398E5C7F0FA1C6C6C3C`), which needs `gpg` on the
  host (`apt-get install gnupg`; `--dry-run` refuses without it too). The
  key carries an expiry date (`gpg --show-keys` prints it): an extension
  by Intel keeps its fingerprint, a new key is refused until an SDK
  release pins it;
- swap off and the kernel command line (`nohibernate kvm_intel.tdx=1`,
  and `iommu=pt` removed), before the registration;
- the memlock limit QEMU needs for a TD's memory
  (`/etc/security/limits.d/99-tdx-memlock.conf`, unlimited);
- the platform's registration with Intel; when it does not reach
  `complete`, `configure` names the BIOS settings to enable (the SGX rows
  of the table above), then asks for a reboot and another run;
- the quote library (QCNL) pointed at Intel's certification service (PCS)
  directly, which Intel supports for testing only: in production Intel
  requires a caching service (PCCS) of your own, set after each
  `configure` with `host-tdx.sh qcnl --pccs https://<your PCCS>/sgx/certification/v4/`
  (`occam-host scripts --out DIR` writes `host-tdx.sh`), since `configure`
  points the QCNL at PCS again every time it runs;
- the quote service, and a watchdog that restarts it when Intel's
  certification service stops answering it.

`configure` does not write needrestart's file on Intel: when the audit's
section 9e warns, write the line it gives by hand.

Every step is idempotent: run `configure`, reboot when it says so (setting
the BIOS during that reboot), then run `configure` again until `audit` says
`oCCAM READY`.

Ubuntu 24.04 or later is supported; Debian 12 or later is accepted on AMD.

## OpenStack Nova compute hosts (AMD SEV-SNP)

For a compute node whose SEV-SNP guests Nova launches with the
distribution's QEMU and libvirt:

```bash
# the compute host, as root
sudo occam-host audit --openstack
sudo occam-host configure --openstack --cp https://<domain> --dry-run
sudo occam-host configure --openstack --cp https://<domain> --yes
```

`configure --openstack` does the kernel, command line, swap and needrestart steps above
(not AMD's QEMU), then: the SEV-SNP firmware copy and its QEMU descriptor,
access to `/dev/sev` for libvirt's QEMU (a udev rule and an AppArmor line),
and Nova's `ram_allocation_ratio = 1.0` when unset. `--cp` is your control
plane: the AmdSev firmware an [occam-image cVM](build-a-confidential-vm-image.md)
launched by Nova boots is fetched from it by the SDK's `occam-firmware` and
verified by its SHA-256 (see [Obtain and verify the firmware](obtain-and-verify-firmware.md)).
Nova's serial console, when it listens on a public address, is reported
`REFUSED` with the two ways to close it. The controller's side (placement,
flavor, image properties) is printed, never run.

Intel TDX on OpenStack Nova is not supported: `--openstack` on an Intel
server is refused.

![A confidential VM on OpenStack 2026.2 (Hibiscus) attested by oCCAM: what the controller, the Nova compute host and oCCAM each do, the two firmwares, the two kinds of cVM and the steps from the build to the running system](../../architecture/occam-openstack-cvm.png)

*What makes an AMD SEV-SNP confidential VM work in OpenStack with oCCAM:
the controller's images, flavor and Placement trait, what the compute host
needs (what `configure --openstack` writes), the firmware oCCAM publishes,
and the two kinds of cVM, an oCCAM image whose OS is measured and your own
image with the agent installed.*

## What it never does

- It never reboots: it says `REBOOT NEEDED` and why.
- It never touches the BIOS or the firmware settings.
- It never installs an NVIDIA driver, and never starts, stops or changes a
  VM.
- `audit` changes nothing, and `configure` changes nothing without `--yes`.

## Other commands

| Command | |
|---|---|
| `occam-host scripts --out DIR` | writes the bash scripts it runs, with their SHA-256 (`--force` to replace different files) |
| `occam-host version` | the SDK's version and each script's SHA-256 |

The exit status of `audit` and `configure` is the scripts' own.

## Next

- [Enroll a TEE node](enroll-a-tee-node.md), once the server says
  `oCCAM READY`.
