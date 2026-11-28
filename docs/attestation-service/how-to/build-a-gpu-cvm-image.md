---
title: "Build a GPU cVM image (NVIDIA HGX B300)"
excerpt: "What occam-image does with a launch profile that names GPUs: the composite type measured into the image, a weights volume opened only once the agent is released its key, the agent's NVML device nodes, and the recipe of a QCOW2 that runs NVIDIA's confidential-computing driver"
updated: 2026-11-01
status: partial
---

# Build a GPU cVM image (NVIDIA HGX B300)

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

**Purpose.** Turn an Ubuntu QCOW2 that carries NVIDIA's driver and your model
server into a cVM image whose GPUs are part of its identity, and whose model
weights live on a volume that opens only once the cVM's attestation, GPUs
included, has been accepted.

> **Status: partial: a GPU image has been built, registered and booted on
> an HGX B300 host and its weights key released on GPU evidence, but no
> model server has yet read the weights, and no split-key or SEV-SNP GPU
> image has run.** Verified on Intel TDX with eight B300: a whole-key image
> under the profile `tdx-u2604-b300x8-16c-64g` with a 64 GiB weights volume,
> `occam-image verify` all PASS, its TD measurement computed by the service
> from its artefacts (`source = build`); launched with
> `image-guest.sh --gpu`, its initramfs's CPU-only result released the root
> and `/data` keys, then in the running system the agent's composite result
> verified the eight GPUs (NRAS), the agent set the GPUs' ready state, the
> service released `<image id>-weights` once, on a result carrying the
> eight GPUs, and the weights volume opened (its first-use format with
> integrity took about five minutes for 64 GiB). Not yet verified: a GPU
> image on AMD SEV-SNP, a split-key GPU image and its releaser serving the
> weights share, a model server reading the weights. The state of each
> part:
>
> - `occam-image build` builds a GPU image (a launch profile with a `gpu`
>   key and `--weights-size`), and `occam-image verify` reads it;
> - `occam-image register` and `occam-image releaser` **take a GPU image**: the weights key stored first with
>   `require_gpu_evidence` and read back before any shred, the image's
>   policy naming the composite type with its GPU count as a constraint,
>   and the releaser serving the weights share only on a result whose GPUs
>   NRAS verified (`--require-gpu`); `register` also refuses an
>   `image-<id>` of another shape already in your policy file
>   ([below](#registering-it-and-serving-its-shares)). The service's half
>   (release condition 13, the CPU-only result of the initramfs) has been
>   verified with the image above; against a service without it `register`
>   refuses, deleting the weights key again;
> - the cVM's agent must come from a recent agent package: an older agent
>   does not know the composite type (the cVM stops at its first boot), or
>   reads it but collects no GPU evidence, so it never gets the weights. A
>   current agent reads the GPUs through NVML in the running system (run
>   with eight B300), and claims the weights key only after its first
>   passing result that carried every GPU's evidence (below);
> - **a composite enclave enrols on its CPU quote and is admitted only with
>   GPU evidence NRAS verified**: the image's initramfs, which sends no GPU
>   evidence, gets a CPU-only result its policy admits, which opens the
>   root and `/data`;
> - one GPU launch profile exists, `tdx-u2604-b300x8-16c-64g` (an HGX B300
>   node: Intel TDX, eight GPUs, its ACPI digests generated with those GPUs
>   on the host); none for AMD SEV-SNP.
>
> Everything else on this page describes what the builder writes; what has
> run is only what the list above says.

## What changes with a GPU profile

A launch profile (`<name>.json`, published by the
operator) may carry a `gpu` key:

```json
"gpu": {"count": 2, "vfio": ["0000:41:00.0", "0000:61:00.0"],
        "kernel_params": ["pci=realloc,nocrs", "swiotlb=4194304,any"]}
```

`count` is 1 to 16, `vfio` one PCI function per GPU (`DDDD:BB:DD.F`,
lowercase), `kernel_params` taken from a closed list: exactly
`pci=realloc,nocrs`, and `swiotlb=<slabs>[,any|,force]`. Without the key,
an image is built exactly as before.

With it, `occam-image build --weights-size SIZE` (required, refused without
a GPU profile) produces:

| What | Where | Measured |
|---|---|---|
| `OCCAM_TEE_TYPE=SEV_SNP_WITH_NVIDIA_GPU` (or `TDX_WITH_NVIDIA_GPU`) and `OCCAM_GPU_COUNT=N` | the initramfs's `node.env` and the root's `agent.env` | yes: the profile, not a detection, says the cVM has GPUs |
| the profile's kernel parameters, after the image's own | the command line | yes |
| `weights.img`, empty and sparse, `SIZE` bytes | beside `data.img` | no: its content is encrypted, with integrity |
| a third key, `<image id>-weights` | `keys/weights.key`, or `weights.held` and `weights.kept` in split mode | no |
| a drop-in allowing the agent `/dev/nvidiactl` and `/dev/nvidia0` to `/dev/nvidiaN-1` | `/etc/systemd/system/occam-agent.service.d/10-occam-gpu.conf` | yes (the root) |
| `occam-weights.path`, `occam-weights.service` and `/usr/lib/occam-image/open-weights.sh` | the root | yes |
| `occam-gpu-ready.path` (enabled), `occam-gpu-ready.service` and `/usr/lib/occam/occam-gpu-ready`: the root helper that sets the GPUs' ready state when the agent asks, after its first passing composite result (the driver refuses it to the agent, which holds no `CAP_SYS_ADMIN`) | the root | yes |
| `occam-agent.service.d/20-occam-gpu-order.conf` (the agent after `nvidia-persistenced`) and `nvidia-persistenced.service.d/50-occam-module.conf` (`modprobe nvidia` before the daemon, restarted on failure): without them the daemon starts before the module, makes no `/dev/nvidia*`, and the agent's NVML answers `NVML_ERROR_DRIVER_NOT_LOADED` | the root | yes |
| `manifest.json` version 2, with `secrets.weights` and `weights` | `out/` | - |

No NVIDIA module enters the initramfs: the initramfs opens the root and
`/data` with the CPU's attestation alone, and never claims the weights key.

## How the weights open

1. The initramfs claims `<id>-root` and `<id>-data` only, attests, opens the
   root and `/data`, and switches to your system.
2. The running system's agent reads the GPUs' evidence through NVML,
   attests the CPU and the GPUs together and, after the first such result
   that passes, sets the GPUs' ready state (they accept CUDA work only
   then), then claims `<id>-weights`: the service releases it only to an
   attestation that carries the GPUs' evidence and passes your policy (with
   a split image, your releaser releases its share under the same
   condition). A failure is retried at most 8 times, the first wait two
   heartbeat intervals, doubling up to 300 s (about 31 minutes at the 60 s
   heartbeat); then the weights stay locked until
   `systemctl restart occam-agent`, said by an ERROR line in the agent's
   journal. An agent that reads no GPU never claims the key: the weights
   stay locked.
3. The agent writes the key to `/run/occam/secrets/weights`;
   `occam-weights.path` starts `occam-weights.service`, whose script opens
   the volume found by its serial (`/dev/disk/by-id/virtio-occam-weights`),
   formats it at its first use (LUKS2 with `hmac-sha256` integrity, ext4),
   removes the key and mounts it on `/var/lib/occam-weights`.
4. Your model server starts after it.

An application secret of a GPU image (`--secret NAME=PATH`) cannot be named
`weights`, in addition to `root`, `data` and `data-next`: stored as
`<image id>-weights`, it would be the weights key. Nor can its PATH be
`/run/occam/secrets/weights`, where the agent writes the weights key, under
any other name.

A host that wipes the volume gets it formatted empty at the next boot: the
weights are lost, never read. A key the cVM is not released leaves the volume
closed: the model server never starts.

## The recipe of the QCOW2

On the QCOW2 you hand to `occam-image build`, never on the host:

- **Ubuntu 24.04** (NVIDIA's release notes R595 list it as the guest).
- **NVIDIA's driver R595, its open kernel modules**, and **CUDA 13.2**
  (R595 TRD1: driver 595.58.03 with CUDA 13.2), **OpenSSL 3.5 or later**.
  The builder refuses a GPU image whose root lacks `libnvidia-ml.so.1`,
  `nvidia-smi`, `nvidia-persistenced` or an `nvidia.ko*` for the image's
  kernel (in a builder newer than the current SDK release): such a cVM would open
  its root and `/data` and never read a GPU. Its kernel also needs
  `linux-modules-extra` for `tdx_guest` on Intel TDX (the 24.04 cloud
  image lacks it).
- **The LKCA modprobe line** NVIDIA's deployment guide gives, in
  `/etc/modprobe.d/` of the image:
  `install nvidia /sbin/modprobe ecdsa_generic; /sbin/modprobe ecdh; /sbin/modprobe --ignore-install nvidia`.
  The guide then runs `update-initramfs`; an occam-image initramfs is the
  builder's and carries no NVIDIA module, so the line only needs to be in
  the root, where the driver loads.
- **`nvidia-persistenced` in `--uvm-persistence-mode`** (the guide's
  setting; the package starts it with `--no-persistence-mode`).
- **`cryptsetup-bin` and `e2fsprogs`**: the weights volume is opened in the
  running system, which needs its own `cryptsetup` and `mke2fs`. The builder
  refuses a GPU image without them.
- **Your model server**, as a unit that waits for the weights:

  ```ini
  [Unit]
  After=occam-weights.service
  Requires=occam-weights.service

  [Service]
  ExecStartPre=/usr/bin/mountpoint -q /var/lib/occam-weights
  ExecStart=/usr/local/bin/my-model-server --weights /var/lib/occam-weights

  [Install]
  WantedBy=occam-weights.service
  ```

  enabled in the image (`systemctl enable`): `occam-weights.service` starts
  it each time the volume is opened.

The kernel parameters NVIDIA's guide puts in GRUB (`pci=realloc,nocrs` for
an AMD guest, for the large BARs) go in the launch profile instead: a cVM
boots the measured command line, never the image's GRUB. NVIDIA publishes no
`swiotlb` value; the kernel's default for a confidential guest is about 6 %
of its memory, at most 1 GiB, which may be short with eight GPUs. On the
an HGX B300 TD (Intel TDX, eight B300, the default bounce buffers) the
GPUs computed right under CC (PyTorch and `transformers`), host-to-GPU
copies ran at 3.3 to 3.4 GB/s and GPU-to-host at 2.4 to 3.9 GB/s per GPU
through the encrypted bounce buffers, and an NCCL all-reduce over NVLink at
about 510 GB/s (measured). vLLM 0.32.0 computed
wrong text on these GPUs (sm_103), not because of CC: use another model
server or version, and check its output.

## Registering it, and serving its shares

```bash
# the machine that holds your tenant key
occam-image register out/ --cp https://<domain> --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass --policies policies.json --firmware
```

For a GPU image (manifest version 2), `register`:

- writes the image's policy `image-<id>` with the composite type
  (`SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU`) and a GPU part that
  **constrains without requiring** (`gpu_constrained`, `min_count` the
  profile's GPU count): the image's initramfs attests with its CPU alone to
  unlock the root and `/data`, and a policy requiring the GPUs would refuse
  it;
- stores `<id>-weights` first, with `require_gpu_evidence`, and reads it
  back before any local key file is shredded: a service that does not hold
  the requirement (an older service ignores the field) has the
  secret deleted again, and nothing is shredded;
- refuses, before anything is written, an `image-<id>` already in your
  policy file whose shape is not that one (another TEE type, no GPU part,
  the GPUs required, another `min_count`): fewer GPUs than the profile's
  would weaken the only condition that holds a whole weights key, more
  would lock the weights forever. Write `occam.image.image_policy(manifest,
  measurement)` in its place; the rest of the GPU part is yours.

**Split mode.** Your releaser, on the machine that keeps your shares
(`--kept-elsewhere` names `weights.kept` beside `root.kept` and
`data.kept`):

```bash
# https://<storage-host>/release-log/: the address the discovery document's release_log key gives
occam-image releaser out/ --release-key release-key.pub.pem --release-log https://<storage-host>/release-log/ [--gpu-hwmodel H]
# or, the fallback, a value you pinned: --decision-plane-measurement <96 hex>
```

It serves the weights share only on a result whose GPUs NRAS verified, at
least the profile's count (`--require-gpu <count> --gpu-share <id>-weights`,
from `registration.json`'s `gpu_count`), and the root and data shares on the
CPU result. `--gpu-hwmodel` pins the chip name NRAS gives (`hwmodel`, which
names the chip, not the product); a B300 is named `GB110`.

> **Security note, whole mode.** A whole weights key is held by the
> service's release condition 13 alone, on the column
> `require_gpu_evidence`, which is not signed: the table's owner can clear
> it, like `is_share`. A split key keeps your releaser's own check whatever
> the column says.

## Launching it

```bash
sudo ./image-guest.sh out/ --ovmf <firmware> --gpu
```

`--gpu` hands QEMU each VFIO function on its own PCIe root port, through
iommufd, the shape of NVIDIA's deployment guide. Without it, on AMD SEV-SNP,
the cVM is launched without its GPUs and says so: it attests the CPU alone,
which a GPU policy refuses, and its weights stay closed. On Intel TDX the
GPUs are part of the device list the TD measures, so the profile's ACPI
digests must have been generated with them on the host
(`tdx-acpi-tables.sh --layout image --profile`), and a TD
launched without them is refused.

The drives of a GPU image are, in this order: the root, `/data`, the
enrolment credential's drive (always attached, zeros without a credential)
and the weights volume. Another launcher must keep that order.

## Not yet available

- A GPU image on AMD SEV-SNP (`SEV_SNP_WITH_NVIDIA_GPU`), and a GPU launch
  profile for it.
- A split-key GPU image: `occam-image releaser` serving the weights share
  on a GPU result (tested, not yet run with a GPU image).
- A model server serving from the weights volume, verified end to end.
- The GPUs' CC and devtools mode enforced by a policy (not enforced: no
  source this service verifies carries it).
- Signed launch profiles: planned.

## Related pages

- [Build a cVM image and get it attested](build-a-confidential-vm-image.md): the image this extends
- [Release a secret](release-a-secret.md): the release, whole or split
