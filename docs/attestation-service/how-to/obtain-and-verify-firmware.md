---
title: "Obtain and verify the firmware"
excerpt: "The OVMF a launch measurement starts with, served by the control plane by its SHA-256 - and how to rebuild it and compare"
updated: 2026-10-10
status: built
---

# Obtain and verify the firmware

> **Status: built - deployed and observed.** Both firmwares are published:
> SEV-SNP (`amdsev-release-6abc1c0658-1eb00a4e`, `1eb00a4e…034d7a`) by the
> operator's host tooling, TDX (`ubuntu-25.10-ovmf-2025.02-8ubuntu3`,
> `a8135e3d…a72e`) by `occam-firmware publish`, after downloading Ubuntu's
> package by the recipe gave the same SHA-256 the launch profile records.
> Observed: the listing, a download whose bytes hash to their address, a
> `304` to an `If-None-Match` naming it, a `404` for a hash nothing
> published, and `firmware_uri` in the discovery document. Observed as well:
> `occam-image --firmware`'s fetch against the live service (both profiles'
> firmware fetched and verified, served again from the cache, a damaged
> cached copy fetched again), and a re-publication replacing a firmware's
> profile list. What is still missing is listed in
> [Not yet available](#not-yet-available).

**Purpose:** get the exact firmware your launch measurement is computed
against, check that you have the right bytes, and - if you need more than the
operator's word - rebuild it and compare.

## Why the firmware matters

A launch measurement starts with the firmware. On **AMD SEV-SNP** the OVMF
pages are the first thing the Secure Processor folds into `MEASUREMENT`; on
**Intel TDX** the TDVF sections are what `MRTD` covers, and the TD
measurement includes `MRTD`. A different firmware is a different measurement,
so whoever computes one - you, with `occam-image verify` or
`sev-snp-measure`, or the service, with `/enclaves/mrenclaves/compute` - needs
those exact bytes.

Each launch profile names its firmware by SHA-256 (`occam-image profiles`),
and every command that takes a firmware refuses a file whose SHA-256 is not
the profile's:

| Profile | TEE | Firmware SHA-256 | What it is |
|---|---|---|---|
| `snp-epyc-v4-2c-2g` | SEV_SNP | `1eb00a4ec5e48a4ffe2719be46e721289759a4cc7c322956f79dccd20e034d7a` | The AmdSev OVMF (`OvmfPkg/AmdSev/AmdSevX64.dsc`, RELEASE) the operator builds with `deployment/snp/build-amdsev-ovmf.sh` - edk2 `6abc1c0658`. The only OVMF that reserves the kernel hashes table measured direct boot needs |
| `tdx-u2510-4c-8g` | TDX | `a8135e3ddf1a3217cf36fa579c3cd24baed74a7879a656a5d7097e828af0a72e` | `/usr/share/ovmf/OVMF.fd` of Ubuntu 25.10's `ovmf` package, version `2025.02-8ubuntu3` |

## 1. See what the control plane publishes

No credential is needed:

```bash
# any machine
curl -s https://<domain>/.well-known/firmware
```

Each entry carries `sha256` (the address of its bytes), `name`, `tee_type`,
`size`, `version` (an edk2 revision, a package version), `build_recipe` (how
to rebuild or obtain the same bytes), `profiles` (the launch profiles whose
`ovmf.sha256` names it, as the publication said), `published_at` and
`download_uri`. The
discovery document (`/.well-known/attestation-service`) names the listing as
`firmware_uri`.

With the SDK:

```bash
occam-firmware list --cp https://<domain>
```

## 2. Download it, and check what you received

The bytes are addressed by their SHA-256, so the check is a hash:

```bash
# any machine
curl -sSfo OVMF.fd https://<domain>/.well-known/firmware/<sha256>
sha256sum OVMF.fd        # must print <sha256>, the address you asked for
```

`occam-firmware fetch` does both and refuses - writing nothing - bytes that
do not hash to their address or do not weigh the listed size:

```bash
occam-firmware fetch --cp https://<domain> <name or sha256> --out OVMF.fd
occam-firmware verify OVMF.fd --sha256 <sha256>      # a file you already hold
```

The control plane hashes the stored bytes too, when it reads them, and
answers `500` rather than serve bytes that no longer hash to their address;
it keeps the last two it verified in memory. The download is served
`Cache-Control: immutable`, with `ETag: "<sha256>"` and
`Repr-Digest: sha-256=:<base64>:`. A client that already holds the bytes can
ask again with `If-None-Match: "<sha256>"` and gets `304 Not Modified`, no
body:

```bash
# any machine
curl -sS -o /dev/null -w '%{http_code}\n' -H 'If-None-Match: "<sha256>"' \
    https://<domain>/.well-known/firmware/<sha256>       # 304
```

A control plane under a private CA: `occam-firmware … --ca-cert CA.pem`, or
`curl --cacert CA.pem`. `occam-firmware` refuses an `http://` URL unless
`--allow-http` says it is a local test.

## 3. Use it

Any command that took a firmware file takes the published one:

```bash
# the profile's firmware, from the control plane, verified and cached by its hash
occam-image build … --firmware
occam-image verify out/ --firmware --cp https://<domain>
occam-image register out/ … --firmware

# the service computes your measurement from it (SEV-SNP or TDX)
python examples/onboard_tenant.py … --firmware <name or sha256>
```

`--ovmf FILE` works as before; give one or the other. A published firmware
that is not the profile's is refused like a local one. The cache is
`~/.cache/occam/firmware/<sha256>.fd`, hashed again at every use.

## 4. Check that it is the firmware its recipe builds

A matching SHA-256 proves you have the bytes the control plane publishes. It
does not prove those bytes are what the recipe produces - the operator chose
what to publish. To establish that, rebuild and compare.

### SEV-SNP: rebuild the AmdSev OVMF

The listing's `version` names the edk2 revision, and its `build_recipe` the
repository it was cloned from and the GRUB package it was built with: the
AmdSev firmware embeds a `grub.efi` assembled from the build machine's
`grub-efi-amd64-bin`, so that version is part of the bytes, and so are the
compiler and the build target.

```bash
# a Linux machine of the build host's distribution (Ubuntu 24.04), with the
# edk2 prerequisites, grub-efi-amd64-bin at the version the recipe names,
# grub-common, mtools and dosfstools; in a checkout of oCCAM (the script is
# not in the SDK)
git clone <the repository the recipe names> /opt/AMDSEV/ovmf
git -C /opt/AMDSEV/ovmf checkout <the revision the version names>
git -C /opt/AMDSEV/ovmf submodule update --init --recursive
sudo OVMF_SRC=/opt/AMDSEV/ovmf ./deployment/snp/build-amdsev-ovmf.sh
sha256sum /opt/AMDSEV/ovmf/Build/AmdSev/RELEASE_*/FV/OVMF.fd
```

The script ends with `publishable: yes (RELEASE)` and writes
`OVMF.fd.provenance` beside the firmware: the revision, the repository, the
GRUB package and the compiler it used. Compare its `sha256` with the
published one.

**This comparison has never been made.** No independent rebuild of the
published AmdSev OVMF has been compared with it, so whether this build is
reproducible across machines is not established. A difference is expected
unless the revision, the build target, the compiler and the GRUB package are
all the same. The firmware published from a build made before provenance
files were written carries none: its `version` says the revision was read from the
build tree at publication, and its recipe that the GRUB package was not
recorded.

### TDX: the distribution's package

The TDX firmware is not built by the operator: it is Ubuntu's.

```bash
# Ubuntu 25.10 (questing)
apt-get download ovmf=2025.02-8ubuntu3
dpkg-deb -x ovmf_2025.02-8ubuntu3_all.deb ovmf-pkg
sha256sum ovmf-pkg/usr/share/ovmf/OVMF.fd    # a8135e3d…a72e
```

`apt-get download` checks the package against the archive's signed index.
The SHA-256 in the profile was read from the file installed on a TDX host;
the package, downloaded from Launchpad and unpacked with `dpkg-deb -x`, gave
the same SHA-256.

## What a match proves, and what it does not

- **A matching download**: you hold the bytes this control plane publishes
  under that address. Integrity, in transit and at rest.
- **A matching rebuild**: the published firmware is what the recipe builds -
  you trust it as far as you trust edk2 at that revision (or Ubuntu's
  package).
- **Neither** says what the operator's hosts boot. The launch measurement
  does: it is computed by the hardware over the firmware actually loaded, so
  a host booting another firmware produces another measurement, which a
  policy approving yours refuses.

## For the operator: publishing

```bash
# SNP host - the firmware OVMF in deployment/snp-host.env names (the AmdSev
# RELEASE build); after-deploy runs it too
sudo ./deployment/5_HOST_TEE_SNP.sh firmware publish

# any machine with the SDK, the file, and the administrator - e.g. the TDX
# firmware, copied from the TDX host to the control plane's host
occam-firmware publish --cp https://<domain> --file OVMF.fd --tee-type TDX \
    --name ubuntu-25.10-ovmf-2025.02-8ubuntu3 \
    --version "ovmf 2025.02-8ubuntu3 (Ubuntu 25.10)" \
    --build-recipe "apt-get download ovmf=2025.02-8ubuntu3 on Ubuntu 25.10; dpkg-deb -x; usr/share/ovmf/OVMF.fd" \
    --profiles-from deployment/profiles --env-file deployment/.env
```

`PUT /api/v1/firmware/{sha256}`, for an administrator (`occam-admin`): the
body is the file, raw, and must hash to the path; the service refuses a file
that is not a firmware for the TEE named (SEV metadata for `SEV_SNP`, TDVF
metadata for `TDX`, read with the product's own parsers), and writes the
audit entry `firmware.published` before it reads or writes the table. A firmware is
published once under one name: the same bytes and description again change
nothing, a new profile list replaces the old one, and anything else is `409`.
There is no withdrawal: a measurement computed against a firmware stays
checkable for as long as the firmware is served. A fresh install starts with
none published.

`firmware publish` names the firmware after the edk2 revision its build
recorded in `OVMF.fd.provenance`, and refuses - saying why - a provenance of
other bytes, or one that records no revision: a firmware built outside a git
checkout of edk2 is not published, since its recipe could not name what to
rebuild. The repository URL goes into the recipe without any user
information a clone may carry (`https://user:token@…`). `occam-firmware
publish` sends the administrator's password only over `https://` (unless
`--allow-http`), verified against `--ca-cert` when the control plane's CA is
private.

## Not yet available

- **A provenance for the published SEV-SNP firmware.** It was built before
  provenance files were written, so no `OVMF.fd.provenance` exists for it: the revision
  published is the edk2 tree's HEAD at publication, which its `version`
  says, and the GRUB package it embeds is not recorded.
- **A rebuilt SEV-SNP firmware.** No independent rebuild of the published
  AmdSev OVMF has been compared with its SHA-256. The TDX firmware was
  reproduced from Ubuntu's package by its recipe: the same SHA-256.
- **A signed listing, and signed launch profiles.** The listing is the
  operator's statement: the hash gives integrity, a rebuild provenance.
- **Withdrawing a firmware.** There is no `DELETE`, deliberately.
- **A rate limit on the download**, like the rest of the public surface.
