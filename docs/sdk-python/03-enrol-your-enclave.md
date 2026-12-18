---
title: "Enrol your enclave"
excerpt: "From an image to a verified enclave: measure it through the API, sign the whitelist and the policies in the order that refuses nothing, boot it, and watch it enrol"
updated: 2026-12-08
status: built
---

# Enrol your enclave

> **Status: built.** Verified through the SDK calls of this page: on AMD
> SEV-SNP (AMD EPYC, Turin) `compute_measurement` returned the
> value the silicon then reported, `enable_signed_policies` and gate 2 went
> through in the order below, and the guest, booted by measured direct boot,
> enrolled, attested and reached `verified` under the signed policy `prod`;
> the same guest with one byte appended to its agent was refused at
> enrolment. On Intel TDX (Intel Xeon) a TD enrolled and
> attests `UpToDate` under a TD measurement the service computed from the
> image (`source = build`). `examples/onboard_tenant.py` and
> `examples/withdraw_measurement.py` have run against the live control plane.

**This page is for** the tenant who has an image and wants an enclave in
`verified`: measure the image through the API, sign the policies and the
whitelist in the order that refuses nothing, boot it, and watch it enrol.
To turn an existing Ubuntu cloud QCOW2 into such an image without building
one by hand, use `occam-image` ([Build a cVM (Confidential VM) image](10-build-a-confidential-vm-image.md)),
which performs steps 1 to 4 for you.

## The whole sequence

```text
 YOUR MACHINE (SDK)             oCCAM api-gw / enrollment-svc / verifier     YOUR SNP HOST: guest + agent
 ──────────────────             ─────────────────────────────────────────    ────────────────────────────
 1 build image: AmdSev OVMF, kernel, initrd (agent inside), cmdline
 2 compute_measurement ───────► POST /enclaves/mrenclaves/compute
   OVMF raw body,               computes SNP launch digest, stores all
   sha256(kernel, initrd)       48 bytes: source=build, gate-1 MAC
                   ◄─────────── mrenclave, digest_full, covers, transcript
 3 enable_signed_policies:
   create policies ───────────► POST /policies
   compare digests ◄──────────► GET  /policies/signature   (stops here on a mismatch:
   register key    ───────────► PUT  /whitelist/key         no key registered yet)
   sign the set    ───────────► POST /policies/signature
 4 sign whitelist  ───────────► POST /whitelist/signature   (gate 2)
   require it      ───────────► PUT  /whitelist/signature/required
                                                                            5 launch, measured direct boot
                                                                              agent: P-256 key + CSR + enc key
                                POST /v1/enroll/nonce ◄──────────────────────
                                nonce (300 s, stateless) ───────────────────►
                                                                              report, REPORT_DATA commits to
                                                                              the nonce, the CSR and enc key
                                                                              (enrolment binding v2)
                                POST /v1/enroll ◄────────────────────────────
                                nonce ours and fresh? else 400
                                verify report: ARK→ASK→VCEK (AMD KDS)
                                spend the nonce (already spent → 403)
                                measurement on whitelist? gate 1 MAC,
                                gate 2 signature → else 403, no certificate
                                issue leaf under tenant CA (OKMS) ──────────► leaf ‖ tenant CA ‖ root
                                POST /v1/nonce ◄─────────── mTLS ─────────────
                                POST /v1/attest ◄────────── report committing to
                                                            SHA256(server_nonce ‖ enclave_id)
                                                            ‖ SHA256(encryption_pubkey)
                                verify → select YOUR signed policy by
                                measurement → evaluate → result (JWT)
 6 list_enclaves ─────────────► status: enrolled → verified
   get_attestation_jwt ───────► the result, which you verify like any Relying Party
```

## Before you start

- `occam-sdk` installed, an `OccamClient` that works, and `tenant.pem`:
  see [Install and authenticate](02-install-and-authenticate.md).
- Your tenant has **no key registered yet**. If it has one,
  `enable_signed_policies` refuses. Go to
  [Changing things later](#changing-things-later).
- On an SEV-SNP host: `sudo occam-host audit` must print
  `oCCAM READY - TEE type: SEV_SNP`. SEV-SNP needs SME, SEV-ES with a
  non-zero ASID split and SNP enabled in the BIOS, and a kernel recent
  enough to host SNP guests; the audit says which is missing.
- On an Intel TDX host: `sudo occam-host audit` must show the Quote
  Generation Service running and say, for each TD, whether it is served
  ([Enroll a TEE node](../attestation-service/how-to/enroll-a-tee-node.md#intel-tdx)).

## 1. Build an image whose measurement covers the agent

**Order.** The builder takes the agent from the running guest, so install the
agent in the guest first ([step 5](#5-install-the-agent-boot-measured-and-let-it-enrol)
shows the installer), then build, then measure (step 2), sign (steps 3 and
4) and relaunch measured. The agent's first enrolment, before its measurement
is approved, is refused: that is correct.

A guest booted `-bios OVMF.fd` from a disk has a measurement over the
firmware **only**. Any kernel and any agent would match it. You need
**measured direct boot**: QEMU `-kernel`, `-initrd`, `-append` with
`kernel-hashes=on`, and an OVMF that reserves the kernel-hashes table.

```bash
# your machine: the firmware the control plane publishes, verified by its SHA-256
occam-firmware list --cp https://<domain>
occam-firmware fetch --cp https://<domain> <name|sha256> --out OVMF.fd
```

Only an OVMF built from `OvmfPkg/AmdSev/AmdSevX64.dsc` reserves the table.
The stock `OvmfPkgX64.dsc` build is refused by QEMU with `guest firmware
hashes table area is invalid (base=0x0 size=0x0)`.

The agent must be **inside the initrd**, with a hook that installs it over
the root filesystem's copy before `init` runs. Otherwise the process that
runs is an unmeasured binary. **For your own image, `occam-image build` does
all of this** ([Build a cVM (Confidential VM) image](10-build-a-confidential-vm-image.md)):
it is the route this kit recommends. The rest of this step describes the
operator's reference procedure for a hand-built guest, run with the
deployment's scripts on the host (ask your operator for them):

```bash
# SNP host, the operator's deployment scripts
sudo ./build-amdsev-ovmf.sh                  # an OVMF with the table (RELEASE by default)
sudo GUEST_IP=<guest address> GUEST_PORT=22 SSH_KEY=<key> \
     ./build-measured-initrd.sh              # guest must be up once; copies its kernel,
                                             # appends the agent + hook to its initrd
sudo OVMF=<the .fd step 1 printed> ./snp-lab.sh --measured-boot --redeploy --keep
```

`build-measured-initrd.sh` reaches the running guest over SSH
(`GUEST_IP`, `GUEST_PORT`, `SSH_KEY`) and writes into `WORK` (default
`/opt/AMDSEV`); `--agent <path>` takes the agent binary from a file instead
of the guest. `snp-lab.sh` is the deployment's own launcher; any launcher
that keeps the three properties below will do.

**The ordinary boot is only a way to get a running guest.** It needs the
stock OVMF (`snp-lab.sh` refuses without it and says `build-amdsev-ovmf.sh
--plain`). A guest already booted by measured direct boot does just as well,
because `build-measured-initrd.sh` reads the kernel, the command line and the
agent out of **whichever guest is running**: install the agent in it, run
the builder, relaunch measured; that is the way when no stock OVMF is
installed. Do not rebuild after you have
computed the measurement (step 2): the builder reads the running guest again,
and a rebuilt image is one the whitelist does not carry. It writes
`vmlinuz-measured`, `initrd-measured.img` and `measured-boot.env` (the
command line, as `MEASURED_APPEND=`) to `/opt/AMDSEV`. If you launch guests
some other way, keep the three properties: measured direct boot, agent in
the initrd, and a hook that puts it in place. The build must also be
reproducible: timestamps out of measured files, normalised `cpio` mtimes,
`gzip -n`. Otherwise `source = build` describes the moment a script ran,
not an image. See
[Put the agent inside the measurement](../attestation-service/how-to/measure-the-agent.md).

## 2. Have the service compute the measurement

```python
# your machine, with the artefacts
m = client.compute_measurement(
    "OVMF.fd",
    kernel="vmlinuz-measured", initrd="initrd-measured.img",
    cmdline="<exactly the -append the guest will get>",
    vcpus=4, vcpu_type="EPYC-v4",           # exactly QEMU's -smp and -cpu
)
print(m["mrenclave"])        # 96 hex: all 48 bytes, what is stored, compared and reported
print(m["digest_full"])      # the same 96 hex, kept for one release
print(m["covers"])           # must be "OVMF, kernel, initrd, cmdline, VMSA"
```

The OVMF is uploaded raw (8 MiB at most). The kernel and initrd are **not**
uploaded: the SDK hashes them locally and sends their SHA-256. The service
computes the SEV-SNP launch digest,
stores all 48 bytes on your whitelist with `source = build` **in the
same call** (`added` says whether the row is new), and writes a `source_ref`
from what it was given. Observed: the 48 bytes it returns are the 48 bytes
the silicon reports. The vCPU count, the vCPU type
(`EPYC`, `EPYC-v1`…`EPYC-v4`, `EPYC-IBPB`, `EPYC-Rome` and its `-v1`…`-v3`,
`EPYC-Milan` and its `-v1`, `-v2`, `EPYC-Genoa` and its `-v1`, `EPYC-Turin`:
exactly these names, no other version), `sev_features` and the command line
all enter the digest.
State them byte for byte as the guest will be launched.

If `covers` says `OVMF and VMSA only - no kernel, no initrd, no agent`, you
omitted `kernel`, and the value constrains nothing you care about.
`transcript` lists every intermediate digest, to diff against
`sev-snp-measure`'s own steps if you disagree.

**Optional: a measured root filesystem** (verified on real hardware: a
disk-bound node registered this way runs under a policy requiring it, and a
TDX image registered with its root hash by `occam-image register` was
computed and released). If your
image checks its root with dm-verity and its command line carries the root
hash as the token `roothash=<64 hex>`, pass `root_hash=` too:

```python
# your machine, with the artefacts
m = client.compute_measurement(
    "OVMF.fd", kernel="vmlinuz-measured", initrd="initrd-measured.img",
    cmdline=f"console=ttyS0 rdinit=/init panic=-1 roothash={root_hash}",
    vcpus=4, vcpu_type="EPYC-v4", root_hash=root_hash,
)
print(m["root_hash"])        # recorded on the row
print(m["covers"])           # "OVMF, kernel, initrd, cmdline, VMSA, root filesystem (dm-verity)"
```

The service refuses it (400, nothing stored) without a kernel, or unless the
command line carries exactly one `roothash=` token equal to `root_hash` in
lowercase. It records the root hash under a MAC that covers it, and a policy
with `"require_measured_root": true` then passes only measurements registered
this way. It checks the command line, not that your initramfs enforces
dm-verity with that hash, and no writable volume is ever measured. The
disk-bound node and `occam-image` do this for you:
[Bind a node's disk](09-bind-a-node-disk.md),
[Build a cVM image](10-build-a-confidential-vm-image.md). With
`tee_type="TDX"` the same rule applies to the `-append` string, passed
directly or carried by the image file (`occam.tdx_image.image_inputs(root_hash=)`).

## 3. Define your policies, then sign them, in the order that refuses nothing

Registering your key **is** the switch to signed policies. From that call on,
only a signed set decides, and until one is signed every attestation of your
tenant is refused. So everything that can fail happens **before** the key:

```python
# your machine
from pathlib import Path
from occam import tenant_signing as ts
from occam.enable_signed_policies import enable_signed_policies

key = ts.load_key_file("tenant.pem", password=Path("tenant.pass").read_text().strip().encode())

policies = [{                                   # YOUR definitions; keep them in a file you own
    "name": "prod",
    "tee_types": ["SEV_SNP"],
    "mrenclave_whitelist": [m["mrenclave"]],
    "mrsigner_whitelist": [],
    "min_isvsvn": 0,
    "tcb_policy": "standard",                   # strict refuses every SEV-SNP result: NotPublished
    "require_split_secret": False,              # omitted means True; False lets page 5 store a whole secret first
    "attestation_ttl_secs": 3600,               # also the result's lifetime; 60 to 86400, else 400
    "cert_ttl_secs": 14400,                     # at least 3600
    "gpu": None,
}]

out = enable_signed_policies(client, key, policies, log=print)
print(out.signer, out.set_epoch, out.digests)   # what your Relying Parties pin

import json                                     # keep the definitions: every later signature needs all of them
with open("policies.json", "w", encoding="utf-8") as fh:
    json.dump({"policies": policies}, fh, indent=2)
```

`examples/onboard_tenant.py` and the operator's disk-bound node tool
([chapter 9](09-bind-a-node-disk.md)) read `policies.json` in this form or as a
bare list, and write it back in the form they read.

`enable_signed_policies`:

1. refuses a tenant that already has a key, and a tenant holding policies
   you did not define. The set must cover them all;
2. creates the missing policies from **your** definitions
   (`create_policy_body`);
3. compares your digests with the ones `GET /api/v1/policies/signature`
   computes over the **stored** rows. **A mismatch stops here**, with no key
   registered and no attestation affected;
4. registers the key (`PUT /whitelist/key`, `key_epoch` 1) and at once
   submits the set signature at `set_epoch + 1`;
5. reads the state back and requires `signature_matches_current_set` and
   your `signer`.

It raises `EnableRefused`. Unless the message says `AFTER the key was
registered`, nothing was changed.

## 4. Sign the whitelist (gate 2), then require it

Gate 2 needs the key registered, so it comes after step 3. Sign the set
**you** approve, and refuse to sign if the service holds anything else:

```python
tenant = out.tenant_id
approved = {h.lower() for p in policies for h in p["mrenclave_whitelist"]}
held = {r["mrenclave"].lower() for r in client.list_measurements()}
if held != approved:
    raise SystemExit(f"service holds {sorted(held - approved)}, lacks {sorted(approved - held)}")

state = client.get_whitelist_signature()
epoch = state["set_epoch"] + 1
client.submit_whitelist_signature(epoch, ts.sign_whitelist(key, tenant, epoch, sorted(approved)))
client.require_signed_whitelist(True)           # 409 until a signature covers the current set
if not client.get_whitelist_signature()["signature_matches_current_set"]:
    raise RuntimeError("the signature does not cover the whitelist the service holds")
```

A measurement you did not put there makes `held != approved`. That is gate 2
doing its job: an operator who adds one behind your back produces exactly
this refusal (verified on hardware).

**Steps 2 to 4 in one command.** `examples/onboard_tenant.py` does
measure → policy file → `enable_signed_policies` (or re-signs if your key
is already there) → whitelist signature → optionally require it:

```bash
# your machine
python examples/onboard_tenant.py \
    --cp https://<domain> \
    --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --policy prod \
    --ovmf OVMF.fd --kernel vmlinuz-measured --initrd initrd-measured.img \
    --cmdline "<exact -append>" --vcpus 4 --vcpu-type EPYC-v4 \
    --require-signed-whitelist
```

**It does not create the policy above.** A `--policy` that is not already in
`policies.json` is created with the SDK default, `"require_split_secret":
True` (`tenant_signing.DEFAULT_REQUIRE_SPLIT_SECRET`), not with the `False`
of the manual block. Under such a policy [Release secrets](05-release-secrets.md)
§1 - `put_secret` of a **whole** secret - is refused: go straight to its §3
and split the secret. A policy already in `policies.json` keeps what the file
says. To store a whole secret first, write the policy by hand as above (or
edit `policies.json` before running the command).

It prints the signer and the digest to pin. Verified against the live
control plane: the measurement computed by the service, added to `prod`, the
set and the whitelist re-signed, the agent verified under it. The client
secret and the key's password are read from
files (first line), nothing from the environment. On a tenant with no key
yet, `--create-key` generates one, mode 0600, **encrypted under
`--key-password-file`** when you pass one and unencrypted otherwise - then
move it into your secret store, or pass a password file from the first run. On a tenant that already has
your key, the same command is how a **rebuilt image** is approved: the new
measurement is added to `--policy`, the set and the whitelist are re-signed.

### Intel TDX: the same steps for a TD

A TD's measurement is the TD measurement over MRTD and RTMR0-2
([Concepts](01-concepts.md#measurement)); the policy carries
`tee_types: ["TDX"]`. Register it one of two ways.

**Computed by the service from the image (`source = build`, preferred).**
For a TD booted by measured direct boot, `compute_measurement(...,
tee_type="TDX")` has the service compute MRTD and RTMR0-2 from the OVMF (the
body), the memory, the kernel's Authenticode SHA-384, the initrd's SHA-384,
the command line and the three ACPI blobs the TDX host's operator generates
for its QEMU (your operator gives you them, or uses a launch profile that
records their digests). The SDK computes
those digests locally (`occam.tdx_image`) and never sends the kernel or the
initrd. Verified on real hardware: the service computed a running TD's
measurement from its image, stored it `source = build`, and the TD attests
under it.

```python
m = client.compute_measurement(
    "OVMF.fd",
    tee_type="TDX",
    memory="8G",                         # QEMU's -m, with its unit
    kernel="vmlinuz-measured",           # Authenticode SHA-384 computed here
    initrd="initrd-measured.img",        # SHA-384 computed here
    cmdline="root=LABEL=cloudimg-rootfs ro console=tty1 console=ttyS0",
    acpi_dir="acpi",                     # table-loader.bin, rsdp.bin, acpi-tables.bin
)
m["mrenclave"], m["registers"]["rtmr1"], m["events"][0]
```

Or from the shell: `onboard_tenant.py --tee-type TDX --ovmf OVMF.fd --memory
8G --acpi-dir acpi --kernel … --initrd … --cmdline '…'`. When the image was
built on another machine than the one holding your credentials, write the
digests to an **image file** there (`python3 occam/tdx_image.py … --out
tdx-image.json`, or `occam.tdx_image.write_image_file`) and pass
`--tdx-image tdx-image.json --ovmf OVMF.fd` (or `image=` to
`compute_measurement`); a firmware other than the one the file recorded is
refused. It assumes an **empty variable store**: remove `NvVars` from the
guest's ESP before the measured boot, or the firmware measures boot options
earlier boots persisted (guest state) and the value will not match. The ACPI
blobs belong to the host's QEMU version, vCPU count, memory and devices:
change one and regenerate them.

**Read from a running TD (`source = observed`).** Pass the TD measurement
read from the TD's own quote - `occam.tdx_measurement.td_measurement_from_quote`
computes it from a quote; save it to `td-measurement.hex`:

```bash
# your machine
python examples/onboard_tenant.py \
    --cp https://<domain> \
    --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --policy tdx-lab \
    --tee-type TDX --measurement <96 hex from td-measurement.hex>
```

`--measurement` and the build arguments together are refused, and so are
`--root-hash` and `--require-measured-root` with `--measurement` (an observed
value has no checked root). An MRTD alone on the whitelist matches nothing
(`403 OCCAM_ERR_007`). A TD booted from its disk moves RTMR1/2 when
its own updates install a new kernel and it reboots: boot kernel and initrd
from the host (measured direct boot) instead. The agent is then installed in
the TD with `--tee-type TDX` (step 5). Host preparation:
[Enroll a TEE node](../attestation-service/how-to/enroll-a-tee-node.md#intel-tdx).

A TD given NVIDIA GPUs takes `--tee-type TDX_WITH_NVIDIA_GPU`
with `--measurement` only: its policy names that composite type, the TD's
agent declares the same type with `OCCAM_GPU_COUNT` (the agent installer's
`--tee-type TDX_WITH_NVIDIA_GPU --gpu-count N` writes both; `--gpu-count`, 1
to 16, is required with a composite type, and the installer the control
plane serves carries it), and the build route is
refused, the service not computing the measurement of such a launch
given GPUs. A GPU image built with `occam-image` is the other way: the
service computes its TD measurement from the image (`source = build`,
verified on an NVIDIA HGX B300 machine,
[Build a GPU cVM image](../attestation-service/how-to/build-a-gpu-cvm-image.md)).
Without a GPU option the policy has no GPU part: GPU evidence is checked by
NRAS when sent, and not required. To **require** the GPUs, add
`--gpu-required` and its options (the command line tested against a stub
only), e.g. for eight B300 `--gpu-required
--gpu-min-count 8 --gpu-isolation multi_gpu --gpu-min-driver 595.58.03
--gpu-vbios 97.10.86.00.0B` (`--gpu-model` is `B300` when not given); for a
policy that already exists, `examples/set_policy_gpu.py --policy NAME` with
the same options writes the part and signs the set. Verified on an NVIDIA
HGX B300 machine: a composite attestation under such a part passed; with
its VBIOS list set by `set_policy_gpu.py` to a version the GPUs do not run,
the attestations were refused `gpu_requirement_not_met`, then passed again
with the version put back. The rules and the dashboard's way:
[Requiring attested GPUs](../attestation-service/how-to/define-an-attestation-policy.md#requiring-attested-gpus).

## 5. Install the agent, boot measured, and let it enrol

**First, the node's enrolment credential.** The measurement says what runs,
not for whom: what admits a node into your tenant is an enrolment credential
you issue. A new tenant requires one; an older tenant
does once it turns the requirement on (`occam-credential require`), and
every tenant does from 2026-12-01. An agent with an invalid one is refused
at enrolment (`403 OCCAM_ERR_018`) and exits 79, not restarted. An agent
with **none** is refused `400 OCCAM_ERR_001` `Quote verification failed`
since the cutover of 2026-12-01 (the tenant it names is no longer read, and
auto-provisioning is off: the message is misleading) and exits 1,
restarted every 5 s, or final under `--claim-once`
([troubleshooting](07-troubleshooting.md)). Issue it where your key is, scoped to the
measurement of step 2:

```bash
# your machine
OCCAM=https://<domain>
occam-credential issue --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --tenant <your tenant id> --expires 30d --max-nodes 1 --measurement <m["mrenclave"]> \
    --key tenant.pem --key-password-file tenant.pass --out node.credential
```

`node.credential` (0600) is a **secret**, outside the measurement: copy it
into the guest by a channel you trust, then delete your copy. Keep its
sidecar `node.credential.meta` (no secret in it), which `occam-credential
renew` and `resign` read. `--max-nodes 1` admits one node and its reboots (a
node id is derived from the TEE type, the measurement, the signer and the
node name the agent sends: the installer's `--node-id`, by default
`occam-vm-` (`occam-openstack-` on an OpenStack Nova guest), the hostname
and the start of `/etc/machine-id`); a rebuilt image needs
a new credential. Keep it valid on a running node too, renewed before it
expires: a node enrols again, with this credential, after any outage of the
service longer than its agent's certificate has left to live (four hours by
default), and a credential that expired meanwhile stops the node for good
(exit 79) until it gets a valid one and its agent is restarted. Renewal, a
key rotation and the other ways to hand it over:
[Enroll a TEE node, 3b](../attestation-service/how-to/enroll-a-tee-node.md#3b-issue-the-nodes-enrolment-credential).

Inside the guest, for the boot that `build-measured-initrd.sh` copies the
agent from:

```bash
# inside the cVM
OCCAM=https://<domain>
curl -fsSL -o /tmp/occam-install.sh "$OCCAM/agent/install.sh"   # fails loudly on a 404
sudo bash /tmp/occam-install.sh \
    --cp-endpoint "$OCCAM" --region <region> --tenant-id <your tenant id> \
    --enrolment-credential-file node.credential \
    --version <x.y.z> --signing-key-sha256 <the fingerprint the operator gave you>
```

`--enrolment-credential-file` installs the credential at
`/etc/occam/enrolment.credential`, `root:occamgrp` 0640.

Download, then run: `curl -sf … | sudo bash` hides a failed download, since
`-s` silences the error, `-f` sends nothing, and bash runs the empty script
without a word. `install.sh` is the agent's installer as the control plane serves
it. It detects the TEE, installs the signed `.deb`, writes
`/etc/occam/agent.env` and a hardened systemd unit, and starts the agent.
**Pin the signing key**, with the fingerprint published in
[What you pin](trust-anchors.md). Without `--signing-key-sha256` the key is fetched
from the same origin as the package and the check proves nothing. Name the
version: `--version latest` asks the control plane, and a failed lookup or
a version that is not `MAJOR.MINOR.PATCH` stops the installer
(`curl -s "$OCCAM/agent/latest"` prints the one the control plane
serves). `--verify okms,reproducible` (with `OCCAM_SOURCE_DIR` set to a
clone of the public `occam-transparency` repository,
`https://github.com/ovh/occam-transparency`, checked out at the commit whose
`MANIFEST.json` names the `.buildinfo`'s `source-commit`) also rebuilds the
package from those sources and compares it byte for byte; the control plane serves
that `.buildinfo` beside the package (the check `--verify reproducible`
runs observed against the service: the served package rebuilt identical). `--verify sigstore` is refused: no release is
published with a Sigstore bundle. None of this is what stops a substituted
agent. The **measurement** stops it.

**Install on a normal boot, not a measured one.** On a measured boot the
initrd's hook copies the measured agent over `/usr/bin/occam-agent`; a
package installed then would replace the measured agent until the next
reboot. The installer and the package's `preinst` refuse there, when
`/run/occam-measured-boot` exists - the marker the measured initrd's hook
writes (an initrd built by an older version of the builder does not):
install or upgrade on a normal boot,
then rebuild and boot measured.

Then relaunch the guest by measured direct boot. What the agent does:

1. generates an ephemeral P-256 identity key and an encryption key, in
   memory only;
2. builds a PKCS#10 CSR, asks `POST /v1/enroll/nonce` for an enrolment
   nonce, and obtains a report whose `REPORT_DATA` commits to
   `SHA256("occam/enrolment/v2\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖
   encryption_pubkey)` (enrolment binding v2). A report cannot
   certify another key, a captured enrolment cannot be replayed, and a released
   secret is wrapped to a key the report vouched for (verified in service; the
   older binding without a nonce, v1, is refused). A current agent also
   generates an X-Wing key and an MLKEM1024-P384 key and binds every key with
   v4 (an agent with an X-Wing key alone binds both keys with v3); a secret is
   then released to it with `secret_wrap` v3, to the MLKEM1024-P384 key;
3. `POST /v1/enroll`, the nonce included, and the binding signed with its
   enrolment credential's key. oCCAM checks the nonce (issued by
   this deployment, at most 300 s old), verifies the report (AMD chain,
   signature, binding), spends the nonce, resolves your tenant - the one the
   credential names - and checks that credential (unexpired, unrevoked,
   admitting this measurement and this node), **checks the measurement against your
   whitelist** (gate 1, and gate 2 when required) **before** issuing or
   re-issuing any certificate, and issues an X.509 leaf
   (`CN=<enclave>,O=<tenant>`) under your tenant CA, signed through OKMS;
4. from then on over mTLS: `POST /v1/nonce`, then `POST /v1/attest` with a
   report committing to `SHA256(server_nonce ‖ enclave_id) ‖
   SHA256(encryption_pubkey)`, and the key
   itself in the request, so that the result names it in
   `enclave_encryption_key`. The nonce is spent once. This repeats on every
   heartbeat (default 60 s, or the interval the control plane returns).
   Certificates renew in place inside a 30-minute window before expiry, one
   new certificate per renewal, the previous one revoked `superseded`.

## 6. See it in the API

```python
for e in client.list_enclaves(status="verified"):
    print(e["id"], e["node_id"], e["status"], e["tcb_status"], e["evaluated_policy_name"])

eid = next(e["id"] for e in client.list_enclaves())
print(client.enclave_history(eid, limit=3))   # passed, tcb_status, created_at, newest first
rec = client.list_attestations(status="pass", latest=1)[0]   # one request, newest first
token = client.get_attestation_jwt(rec["id"])   # verify it: page 4
```

`enrolled` becomes `verified` after the first passing attestation. A
heartbeat alone does not promote it. Under signed policies there is
**nothing to attach**: the quote's measurement selects the policy, and
`set_enclave_policy` has no effect. So `policy_id` and `policy_name` (the
**attached** policy) stay `null`, and `evaluated_policy_id` /
`evaluated_policy_name` name the policy that decided the **last attestation**
(`prod` here). Without signed policies, an enclave with no attached
policy is **refused**, "no policy applies to this enclave: attach one, or
sign a policy set". Signed policies are what this page enables, so nothing
has to be attached.

**Expected output:** one line per enclave, status `verified`,
`tcb_status` `NotPublished` on SEV-SNP or `UpToDate` on TDX, and
`evaluated_policy_name` the policy you signed.

## Errors and refusals

A failed **attestation**'s reason is returned as `fail_reason` by
`client.enclave_history()` and `client.list_attestations()`. A refused
**enrolment** gives a status and a generic message; for its reason, ask the
operator with the `request_id` from the error body.

| Step | What you see | Cause | Fix |
|---|---|---|---|
| 2 | `ApiError 400`, `unknown vcpu_type…` | a `-cpu` value the table does not know | send QEMU's exact `-cpu` value |
| 2 | `covers: OVMF and VMSA only…` | no `kernel` given | measured direct boot; pass `kernel=` |
| 2 | `ApiError 400` about the body | empty OVMF, or JSON instead of the raw file | pass the `.fd` path or its bytes |
| 3 | `EnableRefused … the tenant already has a key` | a key is registered: gate 2 or an earlier run | re-sign at `set_epoch + 1` ([Changing things later](#changing-things-later)) |
| 3 | `EnableRefused … the digests differ` | your file and the stored row disagree on a field | compare with `client.get_policy(id)`. Nothing was registered |
| 3 | `EnableRefused … AFTER the key was registered` | the set signature was refused after the key was stored | **every attestation is being refused**: fix and resubmit at once |
| 4 | `ApiError 403` `The signature does not verify over the whitelist as it now stands` | the table differs from the set you signed | list, compare, re-sign |
| 4 | `ApiError 409` `No signature on record matches…` | `require_signed_whitelist(True)` before a covering signature | submit the signature first |
| 5 | agent log: `403`, `OCCAM_ERR_007`, `Enclave measurement not approved` | measurement not on the whitelist, **or** gate 2 required and the set no longer matches your signature (both give the same answer; the operator's log says which) | check vCPUs, `-cpu`, command line and OVMF are exactly those you registered; re-sign the set if you changed it |
| 5 | first enrolment refused on the unmeasured boot | expected: that boot measures the firmware only | boot measured |
| 5 | `409`, `OCCAM_ERR_006`, `Node already enrolled` | two first enrolments of the same node raced, and the database's unique constraint caught the second | retry: a re-enrolment of an enrolled node is re-issued a certificate, whenever it comes |
| 5 | agent log: `400`, `OCCAM_ERR_001`, `Quote verification failed` | the report did not verify: bad chain or signature, binding mismatch, a report version outside 2 to 5, an `encryption_pubkey` that is empty or not a P-256 point; or the request names a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`), answered with a sentence that says so. A refusal of the platform's TCB is `OCCAM_ERR_008` and a verifier that cannot decide is `503`, not this code (the operator's log says `UnknownQuoteFormat` for a report version). A CSR that is not PKCS#10, or whose self-signature fails, is this code, with a message that starts `CSR refused:` and names the cause, answered before the enrolment nonce is spent, nothing audited and no node counted on the credential, at enrolment and renewal alike (the quote binds the CSR, so only a broken agent sends one) | give the operator the `request_id` |
| 5 | agent log: `400`, `OCCAM_ERR_008`, a sentence ending `No policy can admit it: the verifier checks the platform's TCB before any policy, whatever its level, permissive included` | the platform's firmware or TDX module, not the quote: the sentence names Intel's status and the part behind (platform level, TDX module, Quoting Enclave, advisories), or that Intel's collateral could not be obtained, or the SEV-SNP level against the floor of the platform's processor generation, with each component behind, or a generation the region does not admit ([every sentence](../attestation-service/reference/api-reference.md#when-the-platforms-tcb-is-refused)) | update the part it names (BIOS, microcode, TDX module; on SEV-SNP then commit the TCB and relaunch the guest, [07](07-troubleshooting.md#an-amd-host-below-its-generations-floor)), or ask the operator when it names the collateral or a generation not admitted; a `permissive` policy changes nothing; the unit restarts the agent every 5 s and each attempt is refused the same way until the firmware changes; under `--claim-once` it exits 1 and the measured boot stops |
| 5 | agent log: `503`, `OCCAM_ERR_012`, `Service temporarily unavailable` (or `OCCAM_ERR_016`) at enrolment | verifier-svc could not decide: unreachable, collateral or a cache it could not read, or its audit entry not stored. The service's fault, not the quote's | nothing to fix in the guest: the agent retries (systemd restarts it; under `--claim-once` it exits 75, which the measured boot retries) |
| 5 | agent log: `400`, `OCCAM_ERR_014`, `enrolment needs a server nonce (POST /v1/enroll/nonce): this agent predates it` | an agent older than the enrolment nonce; the service requires it, with no transition period | rebuild the measured image from the current agent - its measurement moves, so compute and register the new one (step 2) |
| 5 | agent log: `400`, `OCCAM_ERR_014`, `the enrolment nonce has expired` (or `was not issued by this service`, `is dated in the future`) | more than 300 s between asking the nonce and enrolling, or a guest clock more than 30 s off | the agent asks a new one on its next attempt; check the guest's clock if it recurs |
| 5 | agent log: `403`, `OCCAM_ERR_002`, `Enrolment nonce already spent: ask POST /v1/enroll/nonce for a new one` | the enrolment nonce was already spent: a replay, or a retry of an enrolment whose answer was lost | a genuine agent asks a new nonce on its next attempt |
| 5 | agent log: `403`, `OCCAM_ERR_003`, `Tenant authorization failed` | `--tenant-id` names no tenant (or a renewal's quote derives another enclave than its certificate's) | check the id with the operator |
| 5 | agent log: `400`, `OCCAM_ERR_014`, `The request names another tenant than its enrolment credential` | `--tenant-id` names one tenant, the credential belongs to another | install with the tenant the credential was issued for |
| 5 | agent log: `403`, `OCCAM_ERR_018`, `Enrolment not authorised: present a valid enrolment credential this tenant issued (OCCAM_ENROLMENT_CREDENTIAL_FILE)`, then exit 79, not restarted | no credential, or one the service refuses: unknown, revoked, expired, outside its measurements, or out of nodes (one answer whatever the cause): read the cause in your tenant's own audit: `client.list_audit(action="enrollment.rejected")` (or `GET /api/v1/audit?action=enrollment.rejected`); each entry's `details` is base64url text without padding, which decodes to `enrolment_credential: <cause> credential=<id>`, the cause one of `credential_required`, `credential_unknown`, `revoked`, `expired`, `signature`, `possession`, `scope`, `max_nodes`, `tenant_mismatch`. `occam-credential list` gives each credential's `status` (`active`, `exhausted`, `expired`, `revoked`) and `nodes_admitted`. A credential id the service does not know is filed under the system tenant, so you see no entry for it: ask the operator | issue one for this measurement (step 5), put it at `/etc/occam/enrolment.credential`, then `systemctl restart occam-agent` |
| 5 | agent log: `403`, `OCCAM_ERR_010`, enclave revoked | this node (TEE type, measurement, signer and the node name the agent sends) was revoked, and a revocation is sticky to the node. The agent exits `79` on it, `refusal=enclave_revoked` in its last line, and systemd does not restart it | an administrator reinstates it: `client.reinstate_enclave(id)` (`POST /api/v1/enclaves/{id}/reinstate`, audited), then `systemctl restart occam-agent` |
| 5 | agent log: `400`, `tee_type is not the TEE type this enclave enrolled as` | an attestation naming another TEE type than the enrolment | reinstall the agent with the right `--tee-type` |
| 5 | agent log: `heartbeat refused (401)`, then `the control plane keeps refusing this agent's certificate - revoked or unknown; clearing the identity and stopping` | at least three `401`s over at least 300 s: the enclave was revoked or its certificate is unknown (a control plane that cannot decide answers `503`, not `401`) | read the enclave's status; a revoked node needs reinstating, an unknown one re-enrols when systemd restarts the agent |
| any | `503`, `OCCAM_ERR_016`, `The action was not performed: its audit entry could not be stored` | audit-svc could not store the entry of an audited action (an enrolment is one), so nothing was done | retry once audit-svc is back |
| any | `503` with `Retry-After` | the control plane could not decide (database or key cache unavailable); not a refusal | nothing: the agent retries |
| 6 | enrolled, every attestation `passed: false` | signed mode: no signed policy lists the measurement, two do, or a row changed since you signed; unsigned mode: no policy attached | add the measurement to your file and re-sign; read `fail_reason` from `client.enclave_history(id, limit=1)[0]` |
| 6 | `verified`, `tcb_status: NotPublished` | normal on SEV-SNP | nothing. `Unknown` would be a fault |

## Changing things later

- **A new image.** Compute its measurement (step 2), add it to the policy's
  `mrenclave_whitelist` in **your file**, update the policy
  (`client.update_policy(id, ts.create_policy_body(defn))`), re-sign the
  policy set at `set_epoch + 1` and the whitelist at its `set_epoch + 1`.
  **Between the update and the new signature every attestation of the tenant
  is refused**, and no order avoids it. Keep that window short.
  `onboard_tenant.py` does exactly this on a tenant that already has your
  key.
- **Withdraw an image.** Run, where your key is:

  ```bash
  # your machine
  python examples/withdraw_measurement.py \
      --cp https://<domain> --client-secret-file client_secret --client-id <your client id> \
      --key tenant.pem --key-password-file tenant.pass \
      --policies policies.json --measurement <96 hex, or 64 for a pre-cutover row> [--revoke-stale]
  ```

  It works in the order that refuses least: it stops while
  `enclaves_using` is not 0 or if the value is a policy's only measurement;
  with `--revoke-stale` it first revokes the enclaves the listing names in
  `stale_enclaves` (still `stale` when re-read), reads the count again and
  needs 0; then it removes the value from your policies and re-signs the
  set, removes the row and re-signs the whitelist (verified against the live
  service, `--revoke-stale` included). By hand: `client.remove_measurement(mrenclave)` and re-sign.
  **If your tenant requires the signed whitelist (gate 2), the removal
  changes the set your signature covers: from that moment
  `signature_matches_current_set` is `false` and every enrolment of the
  tenant is refused (`403 OCCAM_ERR_007`) until you submit a signature over
  the new set** (`tenant_signing.sign_whitelist`, then
  `client.submit_whitelist_signature(set_epoch + 1, …)`). Before removing
  one, check what uses it: a policy of yours may still list it in its
  `mrenclave_whitelist`, and `list_measurements()` carries `enclaves_using`
  (live enclaves whose last attestation passed with it; absent means not
  established, not 0). The operator's dashboard never withdraws a
  measurement for a gate-2 tenant - it cannot re-sign, your key is not on
  the server - and shows the command above instead. The whitelist is
  checked before any certificate re-issue, so a running fleet on a withdrawn
  image stops at its next renewal.
- **Withdraw every measurement no enclave uses, at once** (built and tested
  against stubs of the service, not yet run against it). Same command, `--unused` in place of `--measurement`:

  ```bash
  # your machine: the plan first, nothing changed
  python examples/withdraw_measurement.py \
      --cp https://<domain> --client-secret-file client_secret --client-id <your client id> \
      --key tenant.pem --key-password-file tenant.pass \
      --policies policies.json --unused [--keep <hex> ...] [--retire-emptied [--abandon-secret NAME ...]]
  # then the same line with --apply
  ```

  It takes every row whose `enclaves_using` is 0, but a value you name with
  `--keep`, a row whose usage the service does not report, a value listed by
  a policy that holds a stored secret (unless you name each of its secrets
  with `--abandon-secret`), and, without `--retire-emptied`, the values that
  would leave a policy with no measurement; it prints each value with what
  lists it, or why it is kept. With `--apply` every value is checked again,
  the policies listing them are updated (or retired, with
  `--retire-emptied`) and the policy set is signed **once**, then every row
  is removed and the whitelist is signed **once**, over the rows read before
  the removals. The first refusal stops the run, before anything changes
  when it comes at the check. The Measurements page lists the same values
  under *Clean unused measurements* and prints this command; in Python,
  `occam.measurement_withdrawal.withdraw_measurements`.
- **Rotate your key.** Sign the rotation with the outgoing key, register the
  new one, then sign both sets under the new key before the next enrolment.
  Relying Parties must re-pin the new `signer_thumbprint`. The code is
  below this list.
- **Remove a node.** `curl -fsSL -o /tmp/occam-uninstall.sh
  "$OCCAM/agent/uninstall.sh" && sudo bash /tmp/occam-uninstall.sh` inside
  the guest removes the agent and does **not** revoke the enclave. Ask the operator to revoke the
  enclave (`POST /api/v1/enclaves/{id}/revoke`), or call
  `client.revoke_enclave(id, "admin_revoked")` yourself.

The key rotation:

```python
key_epoch = client.get_whitelist_signature()["key_epoch"] + 1
sig = ts.sign_key_rotation(old_key, new_key, tenant, key_epoch)
answer = client.set_whitelist_key(ts.public_sec1_hex(new_key), key_epoch, rotation_signature=sig)
print(answer.get("enrolment_credentials_to_resign"))   # live credentials the new key does not sign yet
```

`tenant` is your tenant id (`out.tenant_id` of step 3). Then, under the new
key and before any node reboots: sign the policy set and the whitelist
again, and re-sign each live enrolment credential (`occam-credential resign
--credential node.credential.meta --key new.pem`, with `--cp` and your
client as for `issue`). A credential the new key does not sign is refused
at its node's next enrolment (the agent exits 79).

### If your key is lost

**Your tenant key cannot be replaced without itself, by design.** Once
registered, every policy set, whitelist, rotation and enrolment credential
of your tenant is accepted only under that key's signature, and nothing
resets it: no route removes a key, a rotation needs the outgoing key's
signature, and the operator cannot do either for you. That is what keeps
anyone but you, oCCAM included, from widening what you approved.

So a tenant whose key (or its password) is lost:

- keeps running what it already approved: enrolled nodes keep attesting and
  renewing, secrets keep being released to them;
- can never again add or change a policy (`409 OCCAM_ERR_009`), sign a
  whitelist, issue an enrolment credential (`400 OCCAM_ERR_014`, `This
  tenant signs: tenant_signature is required`) or rotate the key (`This
  tenant already has a whitelist key, so the new one must be authorised by
  the outgoing key`). With no new credential, no new node can enrol.

**The recovery is a new tenant**, not a support request. Ask your operator
to create one; the old tenant is purged on your written request. Then start
over as on a first day: a new key (backed up twice this time), your
policies and whitelist signed, a credential issued for each node, each node
enrolled again, each secret and share stored again, and your Relying
Parties given the new tenant id and signer thumbprint. Nothing of the old
tenant carries over.

Before concluding it is lost, check the file you have:
`occam-doctor --cp https://<domain> --client-id occam-<customer>
--client-secret-file client_secret --key tenant.pem --key-password-file
tenant.pass` says whether it is the registered key.

## After the full-length cutover

**Only for a tenant registered before the service moved to full-length
measurements.** A tenant created since has nothing to do here. Verified on a
tenant that went through it: images registered again at 48 bytes, the 32-byte rows withdrawn
with `examples/withdraw_measurement.py`, both sets re-signed v2, and the
enclave `verified` again under its signed policy.

**What changes.** A SEV-SNP or TDX measurement is carried whole - 48 bytes,
96 hex - on the whitelist, in policies and in `cpu_claims.measurement` (EAT
profile `/eat/profile/v2`); a 32-byte value (today a GPU measurement) keeps
its 64 hex. Every signature
moves to a new version that length-prefixes each measurement: whitelist set
signature v2 (`occam/whitelist-set/ecdsa-p256/v2`), policy set v2 and
`policy.digest` v2. It is a **clean cutover**: a 64-hex SEV-SNP or TDX row
stays where it is and matches nothing, and a v1 signature is no longer
accepted. Until you have done the steps below, a tenant that signs its
policies has **every attestation refused**, and under gate 2 every enrolment
and renewal too. A 32-byte prefix cannot be lengthened: an image you no
longer have is registered again from a fresh build.

**The steps**, from your machine
([Install](02-install-and-authenticate.md)):

1. **Register each image again** with `compute_measurement` (step 2): the
   service stores all 48 bytes and answers a 96-hex `mrenclave`
   (`digest_full`, kept equal to it for one release). `onboard_tenant.py`
   stops if it receives anything else.
2. **Put the 96-hex values in your policy file**, in place of the 64-hex
   ones, and update each policy (`client.update_policy`).
3. **Re-sign the policy set** at `set_epoch + 1`
   (`tenant_signing.sign_policy_set`, v2) and compare your digests with
   `get_policy_signature()` first, as `enable_signed_policies` does.
4. **Withdraw the old 64-hex rows** (`client.remove_measurement(old)`, or
   `examples/withdraw_measurement.py --measurement <64 hex>`, which takes the
   old length for exactly this). The example refuses while `enclaves_using`
   is not 0, which counts enclaves whose last *passing* result named that
   value: run it after your enclaves have attested once under the new set.
   `enclaves_using` also counts `stale` enclaves, so an old enclave that
   will never attest again - a rebuilt image enrols under a new node id -
   keeps the count above 0. The service names those enclaves in
   `stale_enclaves`, and the example revokes the ones still `stale` when
   given `--revoke-stale`; without the flag it lists them and stops, because
   a node merely switched off needs the value at its next boot.
5. **Re-sign the whitelist** at its `set_epoch + 1`
   (`tenant_signing.sign_whitelist`, v2), over the rows the service now
   holds. `onboard_tenant.py` refuses to sign while a row is not in your
   file, and says that a 64-hex SEV-SNP row is a dead pre-cutover prefix.
6. **Tell your Relying Parties.** Every `policy.digest` changed, even for a
   policy you did not edit: publish the new digests
   (`tenant_signing.policy_digests(defs)`) for them to re-pin, with a new
   minimum `set_epoch`. A Relying Party that pins measurements re-pins the
   96-hex values; a share releaser is restarted with the 96-hex
   `--measurement` ([Release secrets](05-release-secrets.md)); a
   disk-bound node is re-provisioned with `--replace-measurement`
   ([Bind a node's disk](09-bind-a-node-disk.md)).

`examples/onboard_tenant.py` does steps 1 to 3 and step 5 on a tenant that
already has your key; with the old rows still in your file it signs them
too, so withdraw them (step 4) and sign once more, or remove them from your
file and the service before running it.

## Security notes

- **Only measured direct boot constrains the agent.** A firmware-only value
  (`covers: OVMF and VMSA only…`, or an MRTD alone) approves any kernel and
  any agent booted on that firmware.
- **Back your key up before you register it.** Once registered it is
  write-once: lost, the recovery is a new tenant
  ([If your key is lost](#if-your-key-is-lost)).
- **Register before you sign, sign before you require.** Registering your
  key switches the tenant to signed policies at once; `enable_signed_policies`
  does every check that can fail before that call.
- **Compare before you sign the whitelist.** Sign only the set you approved,
  and stop if the service holds anything else: that difference is gate 2
  showing you a measurement you did not add.
- **Pin the agent package's signing key** at install
  (`--signing-key-sha256`); without it the key comes from the same origin as
  the package. The measurement, not the package signature, is what stops a
  substituted agent.
- Keep `policies.json`: every later signature covers all your policies, and
  your Relying Parties pin the digests computed from it.

## Related pages

- [Verify results](04-verify-results.md) - the next step
- [Build a cVM image](10-build-a-confidential-vm-image.md) -
  steps 1 to 4 from a QCOW2, in one tool
- [Enroll a TEE node](../attestation-service/how-to/enroll-a-tee-node.md),
  the same flow with `curl`
- [Sign your policies](../attestation-service/how-to/sign-your-policies.md)
- [Put the agent inside the measurement](../attestation-service/how-to/measure-the-agent.md)

## Not yet available

- **A running fleet stopped at renewal by a withdrawn measurement, seen in
  service.** The whitelist check before re-issue is built and tested. Tracked
  in the [capability matrix](../as-built/capability-matrix.md).
- **A tenant key rotation run against the live service.** `set_whitelist_key`
  with a rotation signature is built, tested and deployed; no rotation is
  recorded as seen in service. Tracked in the
  [capability matrix](../as-built/capability-matrix.md) (gate 2).
- **A Relying Party re-pinning after the full-length cutover**, seen in service.
  Step 6 of the cutover is your Relying Parties' action; none has been
  seen yet.
- **Intel TDX with a variable store persisted on the guest's ESP
  (`NvVars`).** It moves RTMR0 and `/compute?tee_type=TDX` does not model
  it; one OVMF build and one QEMU version (Ubuntu 25.10's) have been
  verified. Tracked in [Limits and guarantees](08-limits-and-guarantees.md).
