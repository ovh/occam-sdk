#!/usr/bin/env python3
"""occam-image builder - runs INSIDE the pinned builder container.

It converts the customer's QCOW2 into the image's files: the encrypted,
integrity-protected root, the data volume, the measured initramfs and the
manifest.

    docker run --rm --privileged -v /dev:/dev \
        -v <inputs>:/in:ro -v <out>:/out <builder image> \
        --qcow2 /in/app.qcow2 --profile /in/profile.json --ovmf /in/OVMF.fd \
        --key-mode split --share-releaser http://… \
        --cp https://… --region … --tenant <uuid> --ca-cert /in/ca.crt \
        --agent /in/occam-agent --uid 1000 --gid 1000

How the image is made reproducible: mkfs.ext4 -d with E2FSPROGS_FAKE_TIME and
SOURCE_DATE_EPOCH, a fixed filesystem UUID and hash seed, one debugfs pass
zeroing every time field the staging tree cannot set, veritysetup format with
a fixed salt and UUID, the ldd carry, modprobe --show-depends one module per
call, /lib/modules-occam + /etc/occam/modules.order, cpio --reproducible over
a sorted list with every time at 0, gzip -9n. The salt, UUIDs
and hash seed are derived from the image id (two
images must not share them), the customer's own mtimes are kept (they are the
input; only atime/ctime/crtime and their _extra halves are zeroed), and the
root plus its hash tree go inside a LUKS2 container.

Partitions: not `losetup -P`.
Here each partition gets its own loop device at its offset (`losetup
--offset --sizelimit`), read from `sfdisk -J`. Inside a container the
partition nodes /dev/loopNpK that -P makes are created by the host's udev, and
appear in the container only if /dev is bind-mounted and only after udev ran;
an offset loop needs no partition node at all.

GPU images: a launch profile with the key `gpu` gets
the composite type and its GPU count in node.env and agent.env, a weights
volume (weights.img) opened in the running system by occam-weights.service,
a drop-in for the agent's NVML nodes and a version-2 manifest. Without the key,
every file is written as for an image without GPUs.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import posixpath
import re
import secrets
import signal
import shlex
import shutil
import stat as stat_module
import subprocess
import sys
import time
import uuid
from typing import NamedTuple
import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent


def _load_beside(name: str, repo_rel: str):
    """A stdlib-only module copied beside this file in the container
    (/opt/occam-image), or read from the repository when the tests run, or -
    this file being the copy packaged in the SDK (occam/_image_assets/builder/)
    - the SDK's own module two directories up. The SDK loads this file on the
    customer's machine for parse_app_secrets, so that the rule of
    an application secret has one implementation, the one the image is built
    with."""
    candidates = [HERE / f"{name}.py", HERE.parents[2] / repo_rel if len(HERE.parents) > 2 else None]
    if HERE.parent.name == "_image_assets":
        candidates.append(HERE.parents[1] / f"{name}.py")
    for path in candidates:
        if path is not None and path.is_file():
            spec = importlib.util.spec_from_file_location(f"occam_image_{name}", path)
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)  # type: ignore[union-attr]
            return mod
    raise ImportError(f"{name}.py is neither beside {__file__} nor at {repo_rel}")


tdx_launch = _load_beside("tdx_launch", "deployment/image/builder/tdx_launch.py")
# The SDK's own files, copied unchanged into the container: the kernel's
# Authenticode digest and the TD measurement are the customer-side half of
# /compute?tee_type=TDX, and a second copy of either would be a second reading.
tdx_image = _load_beside("tdx_image", "clients/occam-sdk-python/occam/tdx_image.py")
tdx_measurement = _load_beside("tdx_measurement", "clients/occam-sdk-python/occam/tdx_measurement.py")
# The key mode `okms`: the SDK's one implementation of its rules
# (key id, URL, blob, the OCCAM_OKMS_BLOBS line) and of the OKMS client the
# build encrypts the image's keys with. Standard library only.
okms_release = _load_beside("okms_release", "clients/occam-sdk-python/occam/okms_release.py")

TOOL_VERSION = "occam-image 0.4.0"
INIT_SOURCE = Path("/opt/occam-image/image-init.sh")
BUSYBOX = "/bin/busybox"

# LUKS2 data offset, fixed rather than left to cryptsetup's default so that
# root.img's layout is a documented constant: 32768 sectors of 512 bytes =
# 16 MiB, which is LUKS2's default header area (metadata + keyslots) as well.
LUKS_DATA_OFFSET_SECTORS = 32768
LUKS_HEADER_BYTES = LUKS_DATA_OFFSET_SECTORS * 512
MIB = 1024 * 1024
BLOCK = 4096

# The modules the initramfs needs. Whichever are builtin in the customer's
# kernel (modules.builtin) are skipped; modprobe --show-depends adds their
# dependencies. dm_mod is builtin on Ubuntu kernels.
BASE_MODULES = (
    "virtio_net", "virtio_blk", "virtio_pci",
    "dm_crypt", "dm_verity", "dm_integrity",
    "authenc", "aesni_intel", "algif_skcipher", "algif_hash",
    "overlay",
)
TEE_MODULES = {"SEV_SNP": ("sev_guest",), "TDX": ("tdx_guest",)}

# debugfs fields zeroed on every inode. Not mtime nor mtime_extra: the
# customer's mtimes are the input and are kept. ctime is
# the time of the copy and crtime that of mkfs, so both move between builds.
DEBUGFS_INODE_FIELDS = ("atime", "ctime", "crtime",
                        "atime_extra", "ctime_extra", "crtime_extra")
# Superblock fields.
DEBUGFS_SUPER_FIELDS = ("mkfs_time", "wtime", "mtime", "lastcheck", "kbytes_written")

# The agent's unit, the agent package's own with its comments removed.
# Unchanged directives; ExecStart and EnvironmentFile are the package's own.
AGENT_UNIT = """\
# Installed by occam-image, from the unit of the agent package (its
# commented original is in that package).
[Unit]
Description=oCCAM Attestation Agent
After=network-online.target
After=cloud-init.service cloud-init-network.service
Wants=network-online.target

[Service]
Type=simple
User=occam
Group=occamgrp
EnvironmentFile=/etc/occam/agent.env
# The node id this boot's initramfs drew (image-init.sh, instance-node-id):
# read after agent.env, so it wins; '-' because a root booted any other way
# has no such file and keeps agent.env's.
EnvironmentFile=-/run/occam-image/agent.env
ExecStart=/usr/bin/occam-agent
Restart=on-failure
RestartSec=5
RestartPreventExitStatus=78
RestartPreventExitStatus=77
RestartPreventExitStatus=79
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ProtectKernelTunables=false
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
MemoryDenyWriteExecute=true
CapabilityBoundingSet=CAP_DAC_OVERRIDE
AmbientCapabilities=CAP_DAC_OVERRIDE
ReadWritePaths=/sys/kernel/config
RuntimeDirectory=occam
RuntimeDirectoryMode=0755
DeviceAllow=/dev/sev-guest rw
DeviceAllow=/dev/tdx_guest rw
# journal+console where the package says journal: a confidential VM has no
# shell for the operator, and its serial console is the one place its agent's
# refusals can be read (the first image's agent was silent there).
StandardOutput=journal+console
StandardError=journal+console
SyslogIdentifier=occam-agent
# Its lines at notice: journald copies a line to the console only
# at MaxLevelConsole=notice or above, and a unit's output is logged at
# SyslogLevel=, info by default, so after switch_root not one of the agent's
# own lines reached the serial console - a claimed secret's "secret written"
# and a refusal alike. They carry names, paths and ids, never a value.
SyslogLevel=notice

[Install]
WantedBy=multi-user.target
"""

# busybox's examples/udhcp/simple.script, reduced to what the initramfs needs:
# address, default route, resolv.conf. image-init.sh runs it as
# /etc/occam/udhcpc.script (`udhcpc -s`), and only when NET=dhcp.
UDHCPC_SCRIPT = """\
#!/bin/sh
# udhcpc event script, written by occam-image (busybox simple.script).
RESOLV_CONF=/etc/resolv.conf
case "$1" in
    deconfig)
        ifconfig "$interface" 0.0.0.0
        ;;
    renew|bound)
        ifconfig "$interface" "$ip" ${broadcast:+broadcast "$broadcast"} ${subnet:+netmask "$subnet"}
        if [ -n "$router" ]; then
            while route del default gw 0.0.0.0 dev "$interface" 2>/dev/null; do :; done
            for r in $router; do
                route add default gw "$r" dev "$interface"
            done
        fi
        : > "$RESOLV_CONF"
        [ -n "$domain" ] && echo "search $domain" >> "$RESOLV_CONF"
        for d in $dns; do
            echo "nameserver $d" >> "$RESOLV_CONF"
        done
        ;;
esac
exit 0
"""

CLOUD_CFG_DROPIN = """\
# Written by occam-image. The root is a read-only verity device under an
# overlay: there is no partition to grow and no filesystem to resize.
growpart:
  mode: "off"
resize_rootfs: false
# The network is the image's own (/etc/systemd/network/10-occam-image.network,
# from the build's --net), the one the initramfs used to fetch the keys.
network:
  config: disabled
"""

# A kernel update cannot change a measured boot (the kernel, initramfs and
# command line are outside the disk), so the packages that would install one
# are pinned away rather than left to install a kernel that never boots.
# UNVERIFIED: the glob pattern list and `Pin: version *` read by apt on a
# real Ubuntu image (apt_preferences(5) documents both forms).
APT_NO_KERNEL = """\
# Written by occam-image: this VM boots the measured kernel given to the
# hypervisor, never one from /boot. A new kernel here would never run.
Package: linux-image-* linux-modules-* linux-headers-* linux-generic* linux-virtual* linux-kvm* linux-signed-*
Pin: version *
Pin-Priority: -1
"""

# ---------------------------------------------------------------- GPU images
# Everything below is taken only by a launch profile that
# carries the key `gpu` (gpu_of): without it every text this file writes is
# the one of an image without GPUs, byte for byte.
#
# The kernel parameters a GPU profile may add to the measured command line: a
# closed list, so that a profile (the operator's, not signed) can never turn the command line into something else (init=,
# rdinit=, roothash=, occam.image=, console=). `pci=realloc,nocrs` exactly,
# which NVIDIA's deployment guide (DU-12302-001 v7.1) gives for an AMD guest;
# and `swiotlb=<slabs>[,any|,force]` (docs.kernel.org, core-api/swiotlb), for
# which NVIDIA publishes no value: admitted, never imposed.
GPU_CMDLINE_ALLOWED = (
    re.compile(r"pci=realloc,nocrs"),
    re.compile(r"swiotlb=[1-9][0-9]{0,7}(,(any|force))?"),
)
# At most 16 GPUs per image: the bound of D12 (16 evidences per attestation).
GPU_MAX_COUNT = 16
_VFIO_ADDRESS = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
# The weights volume: a disk designated by its virtio serial, never by
# /dev/vdX (the enrolment credential's disk is optional on SEV-SNP). QEMU
# hands a virtio-blk guest at most VIRTIO_BLK_ID_BYTES = 20 bytes of the
# serial (hw/block/virtio-blk.c of QEMU v10.1.0, the GET_ID handler, read on
# it truncates, it does not refuse) - "occam-weights" is 13 - and
# systemd's udev rule makes /dev/disk/by-id/virtio-<serial> of it
# (rules.d/60-persistent-storage.rules.in of systemd v255, Ubuntu 24.04's,
# read the same day). UNVERIFIED until a guest shows the link.
WEIGHTS_SERIAL = "occam-weights"
WEIGHTS_DEVICE = "/dev/disk/by-id/virtio-" + WEIGHTS_SERIAL
WEIGHTS_MOUNT = "/var/lib/occam-weights"
# Where the running system's agent writes the weights key: its runtime
# directory, as an application secret's (the initramfs never
# claims it, so a CPU-only attestation never releases it).
WEIGHTS_KEY = "/run/occam/secrets/weights"
GPU_DROPIN_PATH = "/etc/systemd/system/occam-agent.service.d/10-occam-gpu.conf"
GPU_ORDER_DROPIN_PATH = "/etc/systemd/system/occam-agent.service.d/20-occam-gpu-order.conf"
PERSISTENCED_DROPIN_PATH = "/etc/systemd/system/nvidia-persistenced.service.d/50-occam-module.conf"
# The boot order of a GPU image. Measured in a GPU image booted on NVIDIA
# HGX B300: nvidia-persistenced started
# at 83.2 s, before the nvidia module was loaded (83.9 s, by udev after
# switch_root: no nvidia module enters the initramfs), found no /dev/nvidia*,
# exited 1 and was never started again; nothing else creates the device nodes
# (udev did not), so the agent's NVML answered NVML_ERROR_DRIVER_NOT_LOADED at
# every attestation and the weights stayed locked. So persistenced loads
# the module itself before it starts and is restarted on failure, and the
# agent starts after it.
GPU_ORDER_DROPIN = """\
# Written by occam-image (GPU image): the agent starts after nvidia-persistenced,
# which creates the NVIDIA device nodes NVML opens.
[Unit]
After=nvidia-persistenced.service
Wants=nvidia-persistenced.service
"""
PERSISTENCED_DROPIN = """\
# Written by occam-image (GPU image): nvidia-persistenced loads the nvidia module
# before it starts (it found no /dev/nvidia* when it started first),
# and is started again when it fails. Its ExecStart is the QCOW2's.
[Unit]
StartLimitIntervalSec=0

[Service]
ExecStartPre=/sbin/modprobe nvidia
Restart=on-failure
RestartSec=5
"""
WEIGHTS_SCRIPT_PATH = "/usr/lib/occam-image/open-weights.sh"
WEIGHTS_UNIT_PATH = "/etc/systemd/system/occam-weights.service"
WEIGHTS_PATH_UNIT_PATH = "/etc/systemd/system/occam-weights.path"

# The opener of the weights volume, run by occam-weights.service in the
# running system once the agent has written the key (occam-weights.path).
# POSIX sh (Ubuntu's /bin/sh is dash). First use: a volume with no LUKS
# header is formatted HERE with the released key and integrity, as
# image-init.sh does for /data, so the key never exists outside this guest;
# a host that wipes the volume loses the weights, it never reads them. A
# cryptsetup that cannot read the device (isLuks other than 0 or 1) formats
# nothing. Every way out removes the key. Its behaviour is held by
# a test that runs this text with recording stubs.
WEIGHTS_OPEN_SCRIPT = """\
#!/bin/sh
# Written by occam-image (GPU image): opens the weights volume with the key
# the agent claimed for <image id>-weights, then removes the key.
KEY=/run/occam/secrets/weights
DEV=/dev/disk/by-id/virtio-occam-weights
NAME=occam-weights
MAPPER=/dev/mapper/occam-weights
MNT=/var/lib/occam-weights
WAIT=60

say() { echo "occam-weights: $*"; }
forget_key() { shred -u "$KEY" 2>/dev/null || rm -f "$KEY"; }

if [ -e "$MAPPER" ]; then
    forget_key
    say "already open: the key claimed again is removed"
    exit 0
fi
if [ ! -s "$KEY" ]; then
    rm -f "$KEY"
    say "FATAL: no key at $KEY: the agent has not been released <image id>-weights"
    exit 1
fi
i=0
while [ ! -e "$DEV" ]; do
    i=$((i + 1))
    if [ "$i" -gt "$WAIT" ]; then
        forget_key
        say "FATAL: no $DEV after $WAIT s: the weights disk is not attached (serial occam-weights)"
        exit 1
    fi
    sleep 1
done
cryptsetup isLuks "$DEV"
rc=$?
if [ "$rc" -eq 1 ]; then
    say "first use: $DEV has no LUKS header - formatting it with the released key"
    if ! cryptsetup luksFormat -q --type luks2 --integrity hmac-sha256 --key-file "$KEY" "$DEV"; then
        forget_key
        say "FATAL: luksFormat of the weights volume failed"
        exit 1
    fi
    first=yes
elif [ "$rc" -eq 0 ]; then
    first=no
else
    forget_key
    say "FATAL: cryptsetup could not read $DEV (isLuks exited $rc): nothing formatted"
    exit 1
fi
if ! cryptsetup open --key-file "$KEY" "$DEV" "$NAME"; then
    forget_key
    say "FATAL: the released key does not open the weights volume"
    exit 1
fi
if [ "$first" = yes ] && ! mke2fs -q -t ext4 -L occam-weights "$MAPPER"; then
    cryptsetup close "$NAME"
    forget_key
    say "FATAL: mke2fs of the weights volume failed"
    exit 1
fi
forget_key
if [ -e "$KEY" ]; then
    cryptsetup close "$NAME"
    say "FATAL: the key could not be removed from $KEY"
    exit 1
fi
mkdir -p "$MNT"
if ! mount "$MAPPER" "$MNT"; then
    cryptsetup close "$NAME"
    say "FATAL: the opened weights volume does not mount on $MNT"
    exit 1
fi
say "weights volume open on $MNT"
exit 0
"""

# Triggered whenever the key appears; the service exits after each run
# (RemainAfterExit=no), so that a key the agent claims again after a restart
# starts it again and is removed (the "already open" branch).
WEIGHTS_PATH_UNIT = """\
# Written by occam-image (GPU image): the weights key, written by the agent.
[Unit]
Description=oCCAM weights key released

[Path]
PathExists=/run/occam/secrets/weights
Unit=occam-weights.service

[Install]
WantedBy=multi-user.target
"""

WEIGHTS_UNIT = """\
# Written by occam-image (GPU image). A model server orders itself after this
# unit and requires it (After=, Requires=, WantedBy=occam-weights.service):
# it starts once the weights volume is open.
[Unit]
Description=oCCAM weights volume
After=occam-agent.service

[Service]
Type=oneshot
RemainAfterExit=no
ExecStart=/usr/lib/occam-image/open-weights.sh
StandardOutput=journal+console
StandardError=journal+console
SyslogLevel=notice
"""


# ---------------------------------------------------------------- the owner's weights volume
# The model owner delivers weights.img already
# sealed: `occam-image weights pack` (weights_pack below) writes the model's
# files into a reproducible ext4 filesystem F, its dm-verity hash tree T
# after it, and both inside LUKS2 under a key the owner makes. The image
# pins F's verity root hash and size in its root (WEIGHTS_ENV_PATH, under the
# root's own dm-verity, whose root hash is on the measured command line), and
# its opener opens LUKS2 with the released key, then dm-verity against the
# pinned root, read-only, and never formats. Taken only with
# `--weights-image`: without it a GPU image gets the empty volume of
# --weights-size, a sister path.
WEIGHTS_FORMAT = "occam-weights/v1"
WEIGHTS_ENV_PATH = "/etc/occam/weights.env"
WEIGHTS_CRYPT_NAME = "occam-weights-crypt"
# The pack's own record, beside the volume: <volume>.json; its key beside it
# too, <volume>.key (whole) or <volume>.held and <volume>.kept (split).
WEIGHTS_PACK_SUFFIXES = (".json", ".key", ".held", ".kept")

WEIGHTS_OWNER_OPEN_SCRIPT = """\
#!/bin/sh
# Written by occam-image: opens the weights volume its model owner
# sealed - LUKS2 with the key the agent claimed for <image id>-weights, then
# dm-verity against the root hash this image pins in /etc/occam/weights.env,
# read-only - then removes the key. It never formats: a volume without the
# owner's LUKS header, or whose blocks do not hash to the pinned root, is
# refused.
KEY=/run/occam/secrets/weights
DEV=/dev/disk/by-id/virtio-occam-weights
CONF=/etc/occam/weights.env
CRYPT=occam-weights-crypt
CRYPT_DEV=/dev/mapper/occam-weights-crypt
NAME=occam-weights
MAPPER=/dev/mapper/occam-weights
MNT=/var/lib/occam-weights
WAIT=60

say() { echo "occam-weights: $*"; }
forget_key() { shred -u "$KEY" 2>/dev/null || rm -f "$KEY"; }
fatal() { forget_key; say "FATAL: $*"; exit 1; }
# One value of the pinned configuration: set exactly once, read with sed,
# never sourced.
pinned() {
    n=$(grep -c "^$1=" "$CONF" 2>/dev/null)
    [ "$n" = 1 ] || return 1
    sed -n "s/^$1=//p" "$CONF"
}

if [ -e "$MAPPER" ]; then
    forget_key
    # Verified already (a run stopped before its mount, or the agent's
    # claim again): mounted, or mounted now, never left empty.
    if ! mountpoint -q "$MNT"; then
        mkdir -p "$MNT"
        if ! mount -o ro,nodev,nosuid,noexec "$MAPPER" "$MNT"; then
            say "FATAL: the verified weights volume does not mount on $MNT"
            exit 1
        fi
    fi
    say "already open: the key claimed again is removed"
    exit 0
fi
if [ ! -s "$KEY" ]; then
    rm -f "$KEY"
    say "FATAL: no key at $KEY: the agent has not been released <image id>-weights"
    exit 1
fi
ROOT_HASH=$(pinned WEIGHTS_ROOT_HASH) || fatal "$CONF does not set WEIGHTS_ROOT_HASH exactly once"
FS_SIZE=$(pinned WEIGHTS_FS_SIZE) || fatal "$CONF does not set WEIGHTS_FS_SIZE exactly once"
case "$ROOT_HASH" in
    ''|*[!0-9a-f]*) fatal "the pinned root hash is not lowercase hexadecimal" ;;
esac
[ "${#ROOT_HASH}" -eq 64 ] || fatal "the pinned root hash is not 64 hexadecimal characters"
case "$FS_SIZE" in
    ''|0*|*[!0-9]*) fatal "the pinned filesystem size is not a positive integer" ;;
esac
[ $((FS_SIZE % 4096)) -eq 0 ] || fatal "the pinned filesystem size is not a multiple of 4096"
i=0
while [ ! -e "$DEV" ]; do
    i=$((i + 1))
    if [ "$i" -gt "$WAIT" ]; then
        fatal "no $DEV after $WAIT s: the weights disk is not attached (serial occam-weights)"
    fi
    sleep 1
done
cryptsetup isLuks "$DEV"
rc=$?
if [ "$rc" -eq 1 ]; then
    fatal "$DEV has no LUKS header: this image opens the volume its model owner sealed and never formats one"
fi
[ "$rc" -eq 0 ] || fatal "cryptsetup could not read $DEV (isLuks exited $rc)"
# A LUKS mapping left by a run stopped before dm-verity: closed first.
if [ -e "$CRYPT_DEV" ]; then
    cryptsetup close "$CRYPT" || fatal "a stale $CRYPT_DEV could not be closed"
fi
if ! cryptsetup open --readonly --key-file "$KEY" "$DEV" "$CRYPT"; then
    fatal "the released key does not open the weights volume"
fi
forget_key
if [ -e "$KEY" ]; then
    cryptsetup close "$CRYPT"
    say "FATAL: the key could not be removed from $KEY"
    exit 1
fi
if ! veritysetup open "$CRYPT_DEV" "$NAME" "$CRYPT_DEV" "$ROOT_HASH" --hash-offset="$FS_SIZE"; then
    cryptsetup close "$CRYPT"
    say "FATAL: dm-verity refused the weights volume's hash tree under the pinned root hash $ROOT_HASH"
    exit 1
fi
# dm-verity checks a block when it is read: the first one, read here, holds
# the path from the pinned root to the data, so another volume is refused now
# and not at the model server's first read.
if ! dd if="$MAPPER" of=/dev/null bs=4096 count=1 2>/dev/null; then
    veritysetup close "$NAME"
    cryptsetup close "$CRYPT"
    say "FATAL: the weights volume does not verify against the pinned root hash $ROOT_HASH"
    exit 1
fi
mkdir -p "$MNT"
if ! mount -o ro,nodev,nosuid,noexec "$MAPPER" "$MNT"; then
    veritysetup close "$NAME"
    cryptsetup close "$CRYPT"
    say "FATAL: the verified weights volume does not mount on $MNT"
    exit 1
fi
say "weights volume open read-only on $MNT (root hash $ROOT_HASH)"
exit 0
"""


def render_weights_env(root_hash: str, fs_size: int) -> str:
    """/etc/occam/weights.env of an image whose weights volume its model
    owner sealed: the verity root hash and the size of F the opener
    holds the volume to. In the root, so under the root's dm-verity and its
    root hash on the measured command line: the measured configuration of the
    running system, where the volume is opened (node.env, the initramfs's,
    is gone by then and is not touched: its two frozen texts keep their
    bytes). Read by the opener with sed, never sourced."""
    if not re.fullmatch(r"[0-9a-f]{64}", root_hash or ""):
        raise BuildError(f"weights root hash {root_hash!r} is not 64 lowercase hex characters")
    if not isinstance(fs_size, int) or isinstance(fs_size, bool) or fs_size <= 0 or fs_size % BLOCK:
        raise BuildError(f"weights filesystem size {fs_size!r} is not a positive multiple of {BLOCK}")
    return ("# Written by occam-image: the model owner's weights volume this image opens.\n"
            "# Part of the verified root; read by open-weights.sh, never sourced.\n"
            f"WEIGHTS_FORMAT={WEIGHTS_FORMAT}\n"
            f"WEIGHTS_ROOT_HASH={root_hash}\n"
            f"WEIGHTS_FS_SIZE={fs_size}\n")


# ---------------------------------------------------------------- plain volumes
# For a customer whose data is public and held
# by its own application (a blockchain ledger) does not want /data's
# encryption and per-block integrity on it. `--plain-volume NAME=PATH:SIZE`
# gives the cVM a dedicated disk that is NOT encrypted and has NO integrity:
# the host reads it and changes it at will. What keeps the image's proof:
#   - the list (name, mount point) is in the verified root, so in the
#     measurement: the host cannot add a volume, move one, or have a
#     protected path served from a plain disk;
#   - a volume is mounted nodev,nosuid,noexec, on a path under PLAIN_ROOTS
#     that is none of the image's own: nothing of it is executed, and the
#     overlay of the root never lives there;
#   - a volume is mounted nosymfollow too, unless its entry ends with
#     `:follow-symlinks`: the host writes the filesystem, so a symbolic link
#     it plants there (towards a secret, towards a file of the root's
#     overlay) would send an application that follows links wherever the
#     host says. An application that keeps links of its own in its data
#     asks for the opt-out, per volume, and the choice is in the measured
#     root and in the image id. nosymfollow needs Linux 5.10 and util-linux
#     2.38 (Ubuntu 24.04 has both): an older `mount` package in the QCOW2 is
#     refused at build time, and a kernel that does not know the option
#     refuses the mount, so the volume is never mounted without it;
#   - a volume is found by its virtio serial, never by its position;
#   - it is formatted only when its first MiB reads whole and is zeros (the
#     builder's sparse file); a volume holding anything that is not ext4 is
#     refused, never formatted over. The new filesystem's root takes the
#     owner and the mode the mount point has in the image, so that an
#     application that does not run as root finds its directory as its
#     QCOW2 made it (first use only: afterwards the disk is the host's).
# What a plain volume cannot give, said in the script's own line at every
# boot: confidentiality, integrity, freshness. The application must verify
# what it reads there. The kernel parses an ext4 the host wrote: that
# exposure is the price of the mode.
# SEV-SNP only: a TD's devices are in its measured ACPI tables, and no TDX
# profile lists such a disk. Not with a GPU or a weights volume (not built).
PLAIN_MAX = 4
PLAIN_SERIAL_PREFIX = "occam-pv-"
# A virtio serial is cut at 20 bytes by QEMU: the prefix is 9, a name 11.
_PLAIN_NAME = re.compile(r"[a-z][a-z0-9]{0,10}")
_PLAIN_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
PLAIN_ROOTS = ("/srv/", "/mnt/", "/var/lib/")
# Paths of the image's own under PLAIN_ROOTS, which no plain volume covers.
PLAIN_RESERVED = ("/var/lib/occam", "/var/lib/occam-weights", "/var/lib/systemd", "/var/lib/dpkg",
                  "/var/lib/apt", "/var/lib/cloud")
PLAIN_MIN_SIZE = 16 * MIB
PLAIN_MOUNT_OPTIONS = "nodev,nosuid,noexec"
# The default: PLAIN_MOUNT_OPTIONS and no symbolic link followed.
PLAIN_NOSYMFOLLOW = "nosymfollow"
PLAIN_FOLLOW_OPTION = "follow-symlinks"
# util-linux's first release whose mount(8) knows nosymfollow.
PLAIN_NOSYMFOLLOW_UTIL_LINUX = (2, 38)


class PlainVolume(NamedTuple):
    """One --plain-volume: its name, mount point, size in bytes, and whether
    symbolic links on it are followed (False unless asked)."""
    name: str
    path: str
    size: int
    follow: bool = False


def plain_mount_options(follow: bool) -> str:
    """The mount options of a plain volume, the one text the list in the
    root, the manifest and the mounter's check hold."""
    return PLAIN_MOUNT_OPTIONS if follow else f"{PLAIN_MOUNT_OPTIONS},{PLAIN_NOSYMFOLLOW}"
PLAIN_CONF_PATH = "/etc/occam/plain-volumes.conf"
PLAIN_SCRIPT_PATH = "/usr/lib/occam-image/mount-plain-volume.sh"
PLAIN_UNIT_PATH = "/etc/systemd/system/occam-plain-volume@.service"

# Run by occam-plain-volume@NAME.service in the running system, as root.
# /bin/sh is dash on Ubuntu.
PLAIN_MOUNT_SCRIPT = """\
#!/bin/sh
# Written by occam-image: mounts one plain volume of this image. A plain
# volume is NOT encrypted and has NO integrity: the host reads and changes it.
NAME=$1
CONF=/etc/occam/plain-volumes.conf
BYID=/dev/disk/by-id
WAIT=60

say() { echo "occam-plain-volume: $*"; }

case "$NAME" in
    ''|*[!a-z0-9]*) say "FATAL: '$NAME' is not a plain volume's name"; exit 1 ;;
esac
LINE=$(sed -n "s|^$NAME \\(/[^ ]* [a-z,]*\\)\\$|\\1|p" "$CONF" 2>/dev/null | head -n 1)
if [ -z "$LINE" ]; then
    say "FATAL: $CONF lists no volume $NAME: this image was not built with it"
    exit 1
fi
MNT=${LINE%% *}
OPTS=${LINE#* }
case "$OPTS" in
    nodev,nosuid,noexec,nosymfollow|nodev,nosuid,noexec) ;;
    *) say "FATAL: $CONF gives volume $NAME the mount options '$OPTS', none of the two this image mounts with"; exit 1 ;;
esac
DEV=$BYID/virtio-occam-pv-$NAME
i=0
while [ ! -e "$DEV" ]; do
    i=$((i + 1))
    if [ "$i" -gt "$WAIT" ]; then
        say "FATAL: no $DEV after $WAIT s: the volume is not attached (serial occam-pv-$NAME)"
        exit 1
    fi
    sleep 1
done
if mountpoint -q "$MNT"; then
    say "volume $NAME already mounted on $MNT"
    exit 0
fi
TYPE=$(blkid -o value -s TYPE "$DEV" 2>/dev/null)
first=no
if [ -z "$TYPE" ]; then
    got=$(head -c 1048576 "$DEV" | wc -c)
    if [ "$got" -ne 1048576 ]; then
        say "FATAL: the first MiB of $DEV cannot be read ($got bytes): nothing formatted"
        exit 1
    fi
    used=$(head -c 1048576 "$DEV" | tr -d '\\000' | wc -c)
    if [ "$used" -ne 0 ]; then
        say "FATAL: $DEV holds data that is no filesystem: refused, never formatted over"
        exit 1
    fi
    OWNER=$(stat -c %u:%g "$MNT" 2>/dev/null)
    MODE=$(stat -c %a "$MNT" 2>/dev/null)
    case "$OWNER:$MODE" in
        *[!0-9:]*|:*|*::*|*:) say "FATAL: $MNT, the mount point of volume $NAME, cannot be read"; exit 1 ;;
    esac
    say "first use: $DEV is empty - formatting it (ext4, owner $OWNER and mode $MODE as $MNT has in the image)"
    if ! mke2fs -q -t ext4 -L "pv-$NAME" -E "root_owner=$OWNER" "$DEV"; then
        say "FATAL: mke2fs of volume $NAME failed"
        exit 1
    fi
    first=yes
elif [ "$TYPE" != ext4 ]; then
    say "FATAL: $DEV holds a $TYPE filesystem, not ext4: refused"
    exit 1
fi
if ! mount -t ext4 -o "$OPTS" "$DEV" "$MNT"; then
    say "FATAL: volume $NAME does not mount on $MNT with $OPTS (nosymfollow needs Linux 5.10 and util-linux 2.38)"
    exit 1
fi
if [ "$first" = yes ] && ! chmod "$MODE" "$MNT"; then
    say "FATAL: the mode $MODE could not be set on volume $NAME"
    exit 1
fi
say "volume $NAME mounted on $MNT ($OPTS): NOT encrypted, NO integrity - the host reads and changes it"
exit 0
"""

PLAIN_UNIT = """\
# Written by occam-image: one plain volume of this image (%i), a disk that is
# NOT encrypted and has NO integrity. An application that needs it orders
# itself After=occam-plain-volume@%i.service and Requires= it.
[Unit]
Description=oCCAM plain volume %i (not encrypted, no integrity)
After=local-fs.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/lib/occam-image/mount-plain-volume.sh %i
# Its lines on the serial console, the only window on a confidential VM:
# what was mounted and with which options, or why a volume was refused.
StandardOutput=journal+console
StandardError=journal+console
SyslogIdentifier=occam-plain-volume
SyslogLevel=notice

[Install]
WantedBy=multi-user.target
"""


def plain_volume_file(name: str) -> str:
    """The volume's file in out/, beside data.img."""
    return f"plain-{name}.img"


def parse_plain_volumes(entries) -> tuple:
    """--plain-volume NAME=PATH:SIZE[:follow-symlinks], repeatable: a tuple
    of PlainVolume sorted by name. NAME: a lowercase letter then lowercase
    letters and digits, 11 at most (its virtio serial is occam-pv-NAME, 20
    bytes at most). PATH: the mount point, absolute, under one of
    PLAIN_ROOTS, none of the image's own (PLAIN_RESERVED), no two volumes
    one inside the other. SIZE: as --data-size, PLAIN_MIN_SIZE at least.
    `:follow-symlinks`: this volume is mounted without nosymfollow."""
    out = []
    for raw in entries or []:
        name, eq, rest = str(raw).partition("=")
        fields = rest.split(":")
        if not eq or len(fields) not in (2, 3) or not fields[0]:
            raise BuildError(f"--plain-volume {raw!r}: NAME=PATH:SIZE[:{PLAIN_FOLLOW_OPTION}], e.g. "
                             "ledger=/var/lib/ledger:200G")
        path, size_text = fields[0], fields[1]
        if len(fields) == 3 and fields[2] != PLAIN_FOLLOW_OPTION:
            raise BuildError(f"--plain-volume {raw!r}: after the size, only :{PLAIN_FOLLOW_OPTION} (symbolic links "
                             "on the volume are followed; without it they are not)")
        follow = len(fields) == 3
        if not _PLAIN_NAME.fullmatch(name):
            raise BuildError(f"--plain-volume {raw!r}: the name is a lowercase letter then lowercase letters and "
                             "digits, 11 characters at most")
        parts = path.split("/")
        if (not path.startswith(PLAIN_ROOTS) or len(path) > 200
                or not all(_PLAIN_PART.fullmatch(c) and c not in (".", "..") for c in parts[1:])):
            raise BuildError(f"--plain-volume {raw!r}: the mount point is an absolute path below "
                             f"{', '.join(r.rstrip('/') for r in PLAIN_ROOTS)} (letters, digits, . _ -)")
        if any(path == r or path.startswith(r + "/") for r in PLAIN_RESERVED):
            raise BuildError(f"--plain-volume {raw!r}: {path} is the image's own: a plain volume there would let "
                             "the host supply what the system reads as its own state")
        size = parse_size(size_text)
        if size < PLAIN_MIN_SIZE:
            raise BuildError(f"--plain-volume {raw!r}: {PLAIN_MIN_SIZE // MIB}M at least")
        out.append(PlainVolume(name, path, size, follow))
    if len(out) > PLAIN_MAX:
        raise BuildError(f"--plain-volume: {PLAIN_MAX} volumes at most, got {len(out)}")
    names = [v.name for v in out]
    if len(set(names)) != len(names):
        raise BuildError("--plain-volume: a name given twice")
    for i, va in enumerate(out):
        for j, vb in enumerate(out):
            if i != j and (va.path == vb.path or vb.path.startswith(va.path + "/")):
                raise BuildError(f"--plain-volume: {vb.path} is {va.path} or inside it: two volumes on one tree")
    return tuple(sorted(out))


def check_plain_volumes(volumes, tee: str, gpu, weights_kind) -> None:
    """Where plain volumes are built: a SEV-SNP image without GPU or weights
    volume. A TD's devices are in its measured ACPI tables (RTMR0), and no
    TDX profile lists such a disk."""
    if not volumes:
        return
    if tee != "SEV_SNP":
        raise BuildError("--plain-volume is for a SEV-SNP profile: a TD's devices are in its measured ACPI tables, "
                         "and no TDX profile lists a plain volume's disk")
    if gpu or weights_kind is not None:
        raise BuildError("--plain-volume is refused with a GPU profile or a weights volume: not built yet")


def render_plain_volumes(volumes) -> str:
    """The build setting, as --plain-volume takes it, in the image id."""
    return ",".join(f"{v.name}={v.path}:{v.size}" + (f":{PLAIN_FOLLOW_OPTION}" if v.follow else "")
                    for v in volumes)


def render_plain_conf(volumes) -> str:
    """/etc/occam/plain-volumes.conf, in the verified root: `NAME PATH
    OPTIONS` per line. Read by mount-plain-volume.sh, never sourced."""
    return ("# Written by occam-image: this image's plain volumes (NOT encrypted, NO integrity).\n"
            "# Part of the verified root: NAME, its mount point, its mount options; read, never sourced.\n"
            + "".join(f"{v.name} {v.path} {plain_mount_options(v.follow)}\n" for v in volumes))


def plain_volumes_manifest(volumes) -> list:
    return [{"name": v.name, "path": v.path, "size": int(v.size), "file": plain_volume_file(v.name),
             "serial": PLAIN_SERIAL_PREFIX + v.name,
             "device": "/dev/disk/by-id/virtio-" + PLAIN_SERIAL_PREFIX + v.name,
             "mount_options": plain_mount_options(v.follow), "follow_symlinks": bool(v.follow),
             "encrypted": False, "integrity": False}
            for v in volumes]


def mount_package_version(stage: Path):
    """The version of the QCOW2's `mount` package (util-linux's mount(8)) as
    (major, minor), read from its dpkg status; None when it cannot be read."""
    try:
        text = (Path(stage) / "var" / "lib" / "dpkg" / "status").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    for block in text.split("\n\n"):
        if re.search(r"(?m)^Package: mount$", block) and re.search(r"(?m)^Status: .*\binstalled$", block):
            m = re.search(r"(?m)^Version: (?:\d+:)?(\d+)\.(\d+)", block)
            return (int(m.group(1)), int(m.group(2))) if m else None
    return None


# The GPUs' ready state: the agent runs as
# occam:occamgrp without CAP_SYS_ADMIN, and NVIDIA's driver refuses it the
# ready state (NVML_ERROR_NO_PERMISSION, observed on a TD with B300 GPUs). A root oneshot sets it on the agent's request. These three texts are
# the agent package's, byte for byte (a test holds them equal); the helper's path is the one the
# agent looks for.
GPU_READY_SCRIPT_PATH = "/usr/lib/occam/occam-gpu-ready"
GPU_READY_UNIT_PATH = "/etc/systemd/system/occam-gpu-ready.service"
GPU_READY_PATH_UNIT_PATH = "/etc/systemd/system/occam-gpu-ready.path"
GPU_READY_SCRIPT = r"""#!/bin/sh
# occam-gpu-ready - set the NVIDIA GPUs' confidential-computing ready state
# to accepting, on the oCCAM agent's request.
#
# Run as root by occam-gpu-ready.service, which occam-gpu-ready.path starts
# whenever the agent writes its request. The agent runs as occam:occamgrp
# with CAP_DAC_OVERRIDE alone, and NVIDIA's driver refuses it the ready
# state: observed in a TD on NVIDIA HGX B300,
# nvmlSystemSetConfComputeGpusReadyState answered NVML_ERROR_NO_PERMISSION.
# Read in NVIDIA's open kernel modules (open-gpu-kernel-modules, main at
# 615.78.08; 595.58.03 not read): the control behind it,
# NV_CONF_COMPUTE_CTRL_CMD_SYSTEM_SET_GPUS_STATE (0xcb330105), carries
# RMCTRL_FLAGS_PRIVILEGED (g_conf_compute_api_nvoc.c, flags 0x4u;
# rmapi/control.h), which a user-mode caller passes only at
# RS_PRIV_LEVEL_USER_ROOT (rmapi/control.c), given when osIsAdministrator()
# (unix escape.c), that is capable(CAP_SYS_ADMIN) (nv-linux.h, NV_IS_SUSER).
#
# What it does, and nothing else:
#   - reads the request, one line of 32 lowercase hex characters the agent
#     chose (anything else refused, nothing done), never through a link
#     (the directory resolved first, the file opened O_NOFOLLOW and
#     O_NONBLOCK by dd, at most 64 bytes);
#   - runs `nvidia-smi conf-compute -srs 1`: accepting, never 0
#     ("If the ready-state is set to 0 after attestation, the
#     driver fails to load"); no argument of the request reaches it;
#   - answers `<tag> ok` or `<tag> error: <nvidia-smi's output>`, the tag the
#     SHA-256 of the request's line in hex, never the line itself, in its own
#     directory, root's, written whole by a rename (the agent reads it
#     there; nothing is written, created or removed in the agent's
#     directory). The agent owns that directory and could race the checks
#     to have root read another file named `request`: root then reads at
#     most 64 bytes of it and publishes only their hash, never them.
#
# It decides nothing about attestation: the agent writes the request only
# after the first passing result that carried every GPU's evidence,
# and reads the state back through NVML itself. Root on the TD can always set
# the state by hand; this helper gives that one action to the occam user, and
# no other.
#
# The paths can be moved for the tests by
# the environment, which only the unit sets.
set -u

REQUEST=${OCCAM_GPU_READY_REQUEST:-/run/occam/gpu-ready/request}
RESULT_DIR=${OCCAM_GPU_READY_RESULT_DIR:-/run/occam-gpu-ready}
NVIDIA_SMI=${OCCAM_NVIDIA_SMI:-nvidia-smi}

say() { echo "occam-gpu-ready: $*"; }

# answer <id> <text>: the whole answer, or none (mktemp then rename).
answer() {
    tmp=$(mktemp "$RESULT_DIR/.result.XXXXXX") || { say "FATAL: cannot write in $RESULT_DIR"; exit 1; }
    if ! printf '%s %s\n' "$1" "$2" > "$tmp" || ! chmod 0644 "$tmp" || ! mv -f "$tmp" "$RESULT_DIR/result"; then
        rm -f "$tmp"
        say "FATAL: the answer could not be written to $RESULT_DIR/result"
        exit 1
    fi
}

dir=${REQUEST%/*}
if [ "$(readlink -f "$dir" 2>/dev/null)" != "$dir" ]; then
    say "the request's directory $dir is a link or is missing: refused, nothing done"
    exit 1
fi
if [ -L "$REQUEST" ] || [ ! -f "$REQUEST" ]; then
    say "no request at $REQUEST: nothing done"
    exit 0
fi
id=$(dd if="$REQUEST" bs=64 count=1 iflag=nofollow,nonblock status=none 2>/dev/null | head -n 1)
case "$id" in
    "" | *[!0-9a-f]*)
        say "the request is not 32 lowercase hex characters: refused, nothing done"
        exit 1
        ;;
esac
if [ "${#id}" -ne 32 ]; then
    say "the request is not 32 lowercase hex characters: refused, nothing done"
    exit 1
fi

tag=$(printf '%s' "$id" | sha256sum | cut -c1-64)
case "$tag" in
    *[!0-9a-f]* | "")
        say "FATAL: sha256sum gave no digest"
        exit 1
        ;;
esac

out=$("$NVIDIA_SMI" conf-compute -srs 1 2>&1)
rc=$?
if [ "$rc" -ne 0 ]; then
    line=$(printf '%s' "$out" | tr '\r\n' '  ' | cut -c1-300)
    answer "$tag" "error: nvidia-smi conf-compute -srs 1 exited $rc: $line"
    say "request $tag: nvidia-smi conf-compute -srs 1 exited $rc: $line"
    exit 1
fi
answer "$tag" ok
say "request $tag: the GPUs' ready state set to accepting (nvidia-smi conf-compute -srs 1)"
exit 0
"""
GPU_READY_UNIT = r"""# oCCAM: sets the NVIDIA GPUs' ready state to accepting, as
# root, when the agent asks (occam-gpu-ready.path). The control needs
# CAP_SYS_ADMIN, which the agent never holds (the script's header cites the
# driver's source). Two capabilities: CAP_SYS_ADMIN for the driver,
# CAP_DAC_OVERRIDE to read the request in the agent's 0700 directory. The
# agent reads NVML with CAP_DAC_OVERRIDE alone (observed), so
# nvidia-smi is not given more.
[Unit]
Description=oCCAM: set the NVIDIA GPUs' ready state on the agent's request
After=nvidia-persistenced.service
# A refusal exits 1; without this, five in ten seconds would leave the unit
# start-limited and every later request of the agent unanswered.
StartLimitIntervalSec=0

[Service]
Type=oneshot
ExecStart=/usr/lib/occam/occam-gpu-ready
TimeoutStartSec=60
RuntimeDirectory=occam-gpu-ready
RuntimeDirectoryMode=0755
RuntimeDirectoryPreserve=yes
CapabilityBoundingSet=CAP_SYS_ADMIN CAP_DAC_OVERRIDE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateNetwork=true
StandardOutput=journal+console
StandardError=journal+console
SyslogIdentifier=occam-gpu-ready
SyslogLevel=notice
"""
GPU_READY_PATH_UNIT = r"""# oCCAM: the agent's request to set the NVIDIA GPUs' ready
# state. The agent creates /run/occam/gpu-ready (0700, its own) and writes the
# request there after its first passing composite result; systemd watches the
# nearest existing parent until then. Enabled on a GPU machine only (a GPU
# image does it).
[Unit]
Description=oCCAM agent's request to set the NVIDIA GPUs' ready state

[Path]
PathChanged=/run/occam/gpu-ready/request
Unit=occam-gpu-ready.service

[Install]
WantedBy=multi-user.target
"""


class BuildError(Exception):
    """A step failed; the message names the step."""


def log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def step(msg: str) -> None:
    log("\n== " + msg)


class Runner:
    """Every external command goes through here, with check=True and the step
    named in the error. Tests replace it with a recording double."""

    def run(self, cmd, stepname, *, env=None, input_bytes=None, stdout_path=None, cwd=None):
        log("  $ " + shlex.join(str(c) for c in cmd))
        full_env = None
        if env:
            full_env = dict(os.environ)
            full_env.update(env)
        try:
            if stdout_path is not None:
                with open(stdout_path, "wb") as out:
                    proc = subprocess.run([str(c) for c in cmd], input=input_bytes, stdout=out,
                                          stderr=subprocess.PIPE, env=full_env, check=True, cwd=cwd)
                return ""
            proc = subprocess.run([str(c) for c in cmd], input=input_bytes, capture_output=True,
                                  env=full_env, check=True, cwd=cwd)
        except FileNotFoundError as e:
            raise BuildError(f"{stepname}: {cmd[0]} is not installed in the builder container") from e
        except subprocess.CalledProcessError as e:
            err = (e.stderr or b"").decode(errors="replace").strip()[-4000:]
            raise BuildError(f"{stepname}: `{shlex.join(str(c) for c in cmd)}` exited "
                             f"{e.returncode}\n{err}") from e
        return proc.stdout.decode(errors="replace")

    def pipe(self, cmd1, cmd2, stepname, *, input_bytes, stdout_path, cwd=None):
        """cmd1 | cmd2 > stdout_path, both checked."""
        log("  $ " + shlex.join(cmd1) + " | " + shlex.join(cmd2) + " > " + str(stdout_path))
        with open(stdout_path, "wb") as out:
            p1 = subprocess.Popen(cmd1, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, cwd=cwd)
            p2 = subprocess.Popen(cmd2, stdin=p1.stdout, stdout=out, stderr=subprocess.PIPE, cwd=cwd)
            p1.stdout.close()
            p1.stdin.write(input_bytes)
            p1.stdin.close()
            err2 = p2.stderr.read()
            p2.wait()
            err1 = p1.stderr.read()
            p1.wait()
        if p1.returncode != 0 or p2.returncode != 0:
            raise BuildError(f"{stepname}: {cmd1[0]} exited {p1.returncode}, {cmd2[0]} exited "
                             f"{p2.returncode}\n{err1.decode(errors='replace')}"
                             f"{err2.decode(errors='replace')}")


# ====================================================================== pure

def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4 * MIB), b""):
            h.update(chunk)
    return h.hexdigest()


def build_config_bytes(args) -> bytes:
    """Every build setting that changes the image other than the qcow2, the
    agent, the profile and the key mode, one `name=value` line each in a fixed
    order. Part of the image id: two images of one tenant
    that differed only in their network, overlay, control plane or releaser
    had the same id and so the same secret names, and the second register
    would have overwritten the first image's keys."""
    fields = (("cp", args.cp), ("region", args.region), ("tenant", args.tenant),
              ("net", args.net), ("overlay", args.overlay), ("data_size", args.data_size),
              ("share_releaser", args.share_releaser or ""), ("claim_tries", args.claim_tries),
              ("kernel_version", args.kernel_version or ""),
              # The application secrets' names and paths: they
              # are in the measured agent.env, so two images differing only in
              # them are two images. This change to build.py moved every
              # builder_digest, so every image id moved anyway.
              ("secrets", render_app_secrets(parse_app_secrets(getattr(args, "secret", None) or []))),
              # The builder itself, by content (builder_digest): a fixed
              # builder changes the image, so the same inputs through it must
              # not reuse the previous image's id, policy and secret names
              # Not the container's local image id: it changes at every
              # `docker build`, and two builds of one image would get two ids
              # and two measurements.
              ("builder", getattr(args, "builder_digest", "unknown")))
    text = "".join(f"{k}={v}\n" for k, v in fields)
    # A GPU image's weights volume size: two GPU images
    # differing only in it are two images. Written only when given, which
    # only a GPU profile allows (check_weights_size): the bytes of an image
    # without a GPU are what they were.
    weights_size = getattr(args, "weights_size", None)
    if weights_size:
        text += f"weights_size={weights_size}\n"
    # The owner's weights volume: its pinned root hash, and its LUKS2
    # header's digest, so that two packs of one model under two keys are two
    # images with two weights keys. Written only when given.
    weights_root_hash = getattr(args, "weights_root_hash", None)
    if weights_root_hash:
        text += f"weights_root_hash={weights_root_hash}\n"
        text += f"weights_header={getattr(args, 'weights_header_sha256', 'unknown')}\n"
        if getattr(args, "weights_cpu_dev", False):
            text += "weights_cpu_dev=1\n"
    # The application secrets' values given at
    # build, by their commitment under the short name (the stored name needs
    # the image id this derives), so that two builds differing only in a
    # value are two images. Written only when given.
    values = getattr(args, "secret_value", None)
    if values:
        parsed = parse_secret_values(values, parse_app_secrets(getattr(args, "secret", None) or []))
        text += "secret_values=" + ",".join(f"{n}={key_commitment(n, v)}" for n, v in sorted(parsed.items())) + "\n"
    # The plain volumes, written only when given.
    plain = parse_plain_volumes(getattr(args, "plain_volume", None))
    if plain:
        text += f"plain_volumes={render_plain_volumes(plain)}\n"
    # An image built for Nova is another image (its
    # node.env names the target). Written for that target only.
    if getattr(args, "target", None) == "nova":
        text += "target=nova\n"
    # The key mode okms: the customer's OKMS and its key, which
    # the measured environment names. Written in that mode only: the bytes of
    # every other mode are what they were.
    if getattr(args, "key_mode", None) == "okms":
        # The normalized URL, the one node.env and the manifest carry, so that
        # a trailing slash does not make a second image id for one measured
        # environment; a URL the rule refuses is hashed as given (the build
        # refuses it before the id is used).
        okms_url = getattr(args, "okms_url", None) or ""
        if okms_url and okms_release.url_problem(okms_url) is None:
            okms_url = okms_release.normalize_url(okms_url)
        text += f"okms_url={okms_url}\n"
        text += f"okms_key_id={getattr(args, 'okms_key_id', None) or ''}\n"
        # The measured trust anchors, by the SHA-256 of their
        # OCCAM_OKMS_CA line, only when a CA is given: another CA, another id.
        ca = getattr(args, "okms_ca_cert", None)
        if ca:
            try:
                digest = hashlib.sha256(okms_ca_line(ca).encode()).hexdigest()
            except BuildError:
                digest = "unreadable"  # the build refuses it before the id is used
            text += f"okms_ca_sha256={digest}\n"
    # The tenant key a split image's agent holds its uncommitted values to,
    # written in its measured agent.env. Only when given:
    # the bytes of every other build are what they were.
    split_signer = getattr(args, "split_signer", None)
    if split_signer:
        text += f"split_signer={split_signer}\n"
    return text.encode()


def builder_digest(files, base_digest: str, snapshot: str) -> str:
    """SHA-256 over the builder's own files (name, length, content, in the
    order given) and the container's two pins. What the image id needs to
    know of the builder: equal on every machine that builds the same builder,
    different as soon as one of its files or pins changes."""
    h = hashlib.sha256(b"occam-image/builder/v1\0")
    h.update(f"base={base_digest}\nsnapshot={snapshot}\n".encode())
    for f in files:
        data = Path(f).read_bytes()
        h.update(Path(f).name.encode() + b"\0" + len(data).to_bytes(8, "big") + data)
    return "sha256:" + h.hexdigest()


def builder_files(init_src: Path) -> list[Path]:
    """build.py, its four loaded modules and the guest init, as this run
    reads them (in the container: /opt/occam-image)."""
    return [Path(__file__).resolve(), Path(tdx_launch.__file__), Path(tdx_image.__file__),
            Path(tdx_measurement.__file__), Path(okms_release.__file__), Path(init_src)]


# The image key modes (`customer` added). whole: oCCAM stores each
# key whole (sealed under the tenant's OKMS key, which the operator can read);
# split: 2-of-2, oCCAM one share, the customer's releaser the other; customer:
# oCCAM stores NO value, the customer's releaser holds each key whole and
# releases it on a result it verified itself.
KEY_MODES = ("whole", "split", "customer")
# The modes whose keys a customer's releaser serves (OCCAM_SHARE_RELEASER_URL).
RELEASER_KEY_MODES = ("split", "customer")
# What node.env and agent.env of a `customer` image add: the agent asks the
# releaser alone (SECRET_SOURCE_VAR).
SECRET_SOURCE_RELEASER = "OCCAM_SECRET_SOURCE=releaser"
# The key mode `okms` (experimental, tested against a stand-in OKMS only):
# oCCAM stores nothing, each key
# travels in the image encrypted under the customer's OKMS key, and OKMS
# decrypts it only for an attested cVM, in HPKE to the key its result names.
# KEY_MODES keeps its three values on purpose: api-gw's test reads that line
# of occam/image.py as the modes the service knows, and occam.k8s's
# POOL_KEY_MODES is that tuple; IMAGE_KEY_MODES is what `build` accepts.
IMAGE_KEY_MODES = KEY_MODES + ("okms",)
# The modes in which oCCAM stores no value of the image.
NOTHING_STORED_KEY_MODES = ("customer", "okms")
# What node.env and agent.env of an `okms` image add, in this order, after
# OCCAM_SECRET_COMMITMENTS (the agent's config.rs and image-init.sh read
# these four literals).
SECRET_SOURCE_OKMS = "OCCAM_SECRET_SOURCE=okms"
OKMS_URL_VAR = "OCCAM_OKMS_URL"
OKMS_KEY_ID_VAR = "OCCAM_OKMS_KEY_ID"
OKMS_BLOBS_VAR = "OCCAM_OKMS_BLOBS"
# The trust anchors of the cVM's OKMS client: written right after OCCAM_OKMS_URL for
# an https OKMS, never for http; the agent trusts these and nothing else.
OKMS_CA_VAR = "OCCAM_OKMS_CA"
# The blob of each key, in keys/ (text, a newline, 0600).
OKMS_BLOB_SUFFIX = ".okms"

# A released key's commitment. A value released to
# a cVM is wrapped to the cVM's public key, which anyone can wrap to: the
# host, which carries the customer's releaser and can wipe a LUKS header,
# could impose its own /data key or its own application secret in the modes
# split and customer. So the builder writes, in the measured environment,
# SHA256("occam/key-commit/v1\0" || u32_be(len) || name || u32_be(len) ||
# value) of each value it knows, and the agent (occam_shared::key_commitment)
# and the initramfs (image-init.sh) refuse a value whose commitment differs.
# The one Python implementation (the SDK loads this file for it); held to
# shared vectors computed outside it.
KEY_COMMIT_DOMAIN = b"occam/key-commit/v1\0"
COMMITMENTS_VAR = "OCCAM_SECRET_COMMITMENTS"
UNCOMMITTED_VAR = "OCCAM_SECRETS_UNCOMMITTED"
_COMMITMENT_HEX = re.compile(r"[0-9a-f]{64}")
_COMMIT_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,191}")


def key_commitment(name: str, value: bytes) -> str:
    """The commitment of ``value`` under the stored name ``name``, 64
    lowercase hex characters."""
    n = name.encode("utf-8")
    v = bytes(value)
    return hashlib.sha256(KEY_COMMIT_DOMAIN + len(n).to_bytes(4, "big") + n
                          + len(v).to_bytes(4, "big") + v).hexdigest()


APP_SECRET_VALUE_MAX = 65536


def parse_secret_values(entries, app_secrets) -> dict:
    """``--secret-value NAME=FILE``: the value of an
    application secret of this build, read only to commit to it (the
    builder writes it nowhere; ``register`` stores it). NAME one of this
    build's ``--secret``, given once; FILE non-empty, at most
    APP_SECRET_VALUE_MAX bytes. By short name, the bytes."""
    names = {n for n, _, _ in app_secrets}
    out = {}
    for entry in entries or ():
        raw = str(entry)
        name, sep, path = raw.partition("=")
        if not sep or name not in names:
            raise BuildError(f"--secret-value {raw!r}: NAME=FILE, NAME one of this build's --secret")
        if name in out:
            raise BuildError(f"--secret-value {raw!r}: {name} is given twice")
        try:
            value = Path(path).read_bytes()
        except OSError as e:
            raise BuildError(f"--secret-value {raw!r}: {e}") from None
        if not value or len(value) > APP_SECRET_VALUE_MAX:
            raise BuildError(f"--secret-value {raw!r}: {len(value)} bytes, not 1 to {APP_SECRET_VALUE_MAX}")
        out[name] = value
    return out


def render_commitments(pairs) -> str:
    """``name=hex,name=hex`` in the order given: the value of
    OCCAM_SECRET_COMMITMENTS."""
    for name, hexa in pairs:
        if _COMMIT_NAME.fullmatch(name) is None or _COMMITMENT_HEX.fullmatch(hexa) is None:
            raise BuildError(f"commitment {name}={hexa}: not a stored name and 64 lowercase hex")
    return ",".join(f"{n}={h}" for n, h in pairs)


# A split value no commitment names (an application secret given no
# --secret-value), held to the tenant's signature. The operator holds one share and answers the release, and XOR
# carries no integrity, so it could change such a value. A split image built
# with --split-signer pins the RFC 7638 thumbprint of the tenant's policy key
# in its measured agent.env; its agent then takes an uncommitted value only
# as the envelope occam_shared::split_signature verifies, signed for its
# stored name by that key (`occam-image register` signs it). The names the
# Kubernetes and inference nodes already hold to the tenant's signature in
# their own format (k8s-join, k8s-net, ci-api-keys) do not require it.
SPLIT_SIGNER_VAR = "OCCAM_SPLIT_SIGNER"
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
SELF_SIGNED_APP_SECRETS = ("k8s-join", "k8s-net", "ci-api-keys")


def check_split_signer(key_mode: str, signer, uncommitted_names) -> None:
    """``--split-signer``: an RFC 7638 thumbprint, for the key mode split
    only; required there when a value no commitment names (other than the
    self-signed SELF_SIGNED_APP_SECRETS, by short name) is claimed."""
    if signer is not None:
        if key_mode != "split":
            raise BuildError(f"--split-signer is for --key-mode split only: a {key_mode} image's values are never "
                             "two shares")
        if _THUMBPRINT.fullmatch(str(signer)) is None:
            raise BuildError(f"--split-signer {signer!r}: the RFC 7638 thumbprint of your tenant's policy key, 43 "
                             "base64url characters (occam.tenant_signing.signer_thumbprint)")
        return
    needing = [n for n in uncommitted_names if n not in SELF_SIGNED_APP_SECRETS]
    if key_mode == "split" and needing:
        raise BuildError(f"--key-mode split with {', '.join(needing)} given no --secret-value: its value is split "
                         "after the build and no commitment can hold it, so the operator, who holds one share, could "
                         "change it. Give --split-signer THUMBPRINT (your tenant's policy key, which signs it at "
                         "register), or --secret-value NAME=FILE for each")


def check_key_mode(key_mode: str) -> str:
    if key_mode not in IMAGE_KEY_MODES:
        raise BuildError(f"key mode {key_mode!r} is not one of {', '.join(IMAGE_KEY_MODES)}")
    return key_mode


def check_key_mode_releaser(key_mode: str, share_releaser) -> None:
    """split and customer need the customer's releaser; whole and okms
    refuse one."""
    if key_mode == "okms" and share_releaser:
        raise BuildError("--key-mode okms is refused with --share-releaser: OKMS releases the keys, "
                         "no releaser holds one")
    if key_mode in RELEASER_KEY_MODES and not share_releaser:
        raise BuildError(f"--key-mode {key_mode} requires --share-releaser")
    if key_mode == "whole" and share_releaser:
        raise BuildError("--share-releaser is for --key-mode split or customer only")


def check_customer_mode(key_mode: str, gpu, weights_kind) -> None:
    """customer is for an image without GPU and without a
    weights volume: a GPU image's weights key is held to its GPUs' evidence by
    oCCAM's release condition 13, which a key oCCAM does not hold escapes,
    and that path is not built for the customer's releaser alone."""
    if key_mode != "customer":
        return
    if gpu is not None:
        raise BuildError("--key-mode customer is refused on a GPU profile: not built for a GPU image yet "
                         "(the weights key's GPU condition is oCCAM's release condition 13)")
    if weights_kind is not None:
        raise BuildError("--key-mode customer is refused with a weights volume: not built yet")


# The six options of the key mode `okms`, as argparse names them.
OKMS_OPTIONS = ("okms_url", "okms_key_id", "okms_client_cert", "okms_client_key", "okms_ca_cert",
                "okms_insecure_http")


def check_okms_mode(key_mode: str, gpu, weights_kind, *, share_releaser=None, okms_url=None, okms_key_id=None,
                    insecure_http=False, okms_options_given=False, secret_entries=(), secret_value_entries=(),
                    okms_client_cert=None, okms_client_key=None, okms_ca_cert=None):
    """The key mode `okms`: checked before anything is hashed.
    Its OKMS address and key id are required; a GPU profile, a weights
    volume and a releaser are refused; the URL is https unless
    ``--okms-insecure-http`` (a fake OKMS only: the build sends the keys
    there); every application secret's value is given at build (a value
    unknown at build has no blob and no commitment), each at most OKMS's
    cap; an https OKMS needs its CA (``--okms-ca-cert``, measured as
    OCCAM_OKMS_CA) and an http one refuses it. Any OKMS option
    under another mode is refused. Returns
    ``(normalized url, key id, {short name: value})`` in mode okms, None
    otherwise."""
    if key_mode != "okms":
        if okms_options_given:
            raise BuildError("--okms-url and --okms-key-id are for --key-mode okms only")
        return None
    if not okms_url or not okms_key_id:
        raise BuildError("--key-mode okms needs --okms-url and --okms-key-id: the customer's OKMS and the key "
                         "that encrypts this image's keys")
    if gpu is not None:
        raise BuildError("--key-mode okms is refused on a GPU profile: not built for a GPU image yet")
    if weights_kind is not None:
        raise BuildError("--key-mode okms is refused with a weights volume: not built yet")
    if share_releaser:
        raise BuildError("--key-mode okms is refused with --share-releaser: OKMS releases the keys, "
                         "no releaser holds one")
    problem = okms_release.url_problem(okms_url)
    if problem:
        raise BuildError(f"--okms-url: {problem}")
    problem = okms_release.key_id_problem(okms_key_id)
    if problem:
        raise BuildError(f"--okms-key-id: {problem}")
    url = okms_release.normalize_url(okms_url)
    if not url.startswith("https://") and not insecure_http:
        raise BuildError(f"--okms-url {okms_url} is not https: the build sends the keys to that address "
                         "(--okms-insecure-http for a fake OKMS only)")
    if url.startswith("https://") and not (okms_client_cert and okms_client_key):
        # The real encrypt is the owner's mTLS call (contract section 10):
        # refused here, before any key is drawn, rather than by OKMS after.
        # An http URL (--okms-insecure-http, a fake) needs neither.
        raise BuildError("--key-mode okms with an https OKMS needs --okms-client-cert and --okms-client-key: "
                         "OKMS's encrypt is the owner's mTLS call")
    # The measured trust anchor (the most robust option): the cVM
    # trusts the CA named here for its OKMS and never the public roots, so an
    # https OKMS needs it; an http one (a fake) has no TLS to anchor.
    if url.startswith("https://") and not okms_ca_cert:
        raise BuildError("--key-mode okms with an https OKMS needs --okms-ca-cert: the CA that issues the OKMS "
                         "server certificate (its root, or an intermediate to pin narrower), measured into the "
                         "image as the only one the cVM trusts for its OKMS")
    if not url.startswith("https://") and okms_ca_cert:
        raise BuildError("--okms-ca-cert is for an https OKMS: an http OKMS (a fake) has no TLS to anchor")
    app_secrets = parse_app_secrets(list(secret_entries))
    values = parse_secret_values(list(secret_value_entries), app_secrets)
    missing = [n for n, _, _ in app_secrets if n not in values]
    if missing:
        raise BuildError("--key-mode okms needs the value of every application secret at build "
                         f"(--secret-value NAME=FILE): missing {', '.join(missing)}")
    for n, _, _ in app_secrets:
        if len(values[n]) > okms_release.PLAINTEXT_MAX:
            raise BuildError(f"--key-mode okms: the value of {n} is {len(values[n])} bytes, OKMS encrypts at "
                             f"most {okms_release.PLAINTEXT_MAX}")
    return url, okms_key_id, values


def okms_ca_line(path) -> str:
    """The OCCAM_OKMS_CA value of the PEM file ``path`` (1 to 4
    certificates, each loaded by ``ssl``), or BuildError."""
    try:
        with open(path, encoding="ascii") as f:
            return okms_release.ca_line_of_pem(f.read())
    except (OSError, UnicodeDecodeError) as e:
        raise BuildError(f"--okms-ca-cert {path}: cannot be read ({e.__class__.__name__})") from None
    except okms_release.OkmsError as e:
        raise BuildError(f"--okms-ca-cert {path}: {e}") from None


def okms_encryptor(url: str, key_id: str, args):
    """The default encryptor of the key mode `okms`: the customer's OKMS,
    with the customer's client certificate, from inside the container.
    ``build(..., okms=...)`` replaces it in the tests (a fake, no network)."""
    try:
        client = okms_release.Client(url, key_id, client_cert=getattr(args, "okms_client_cert", None),
                                     client_key=getattr(args, "okms_client_key", None),
                                     ca_cert=getattr(args, "okms_ca_cert", None),
                                     insecure_http=bool(getattr(args, "okms_insecure_http", False)))
    except (okms_release.OkmsError, OSError) as e:
        raise BuildError(f"--key-mode okms: {e}") from None
    return client.encrypt


def okms_blobs(encrypt, values) -> dict:
    """``{stored name: blob}`` of ``values`` (``{stored name: bytes}``), in
    their order, each blob held to the blob rule. A failed encrypt stops the
    build (before anything is written); no value appears in an error."""
    out = {}
    for name, value in values.items():
        try:
            blob = encrypt(bytes(value))
        except okms_release.OkmsError as e:
            raise BuildError(f"--key-mode okms: encrypting {name} failed: {e}") from None
        problem = okms_release.blob_problem(blob)
        if problem:
            raise BuildError(f"--key-mode okms: the blob of {name} breaks the rule: {problem}")
        out[name] = blob
    return out


def render_okms_lines(okms, names) -> list:
    """The lines of an `okms` image's node.env or agent.env, for the stored
    ``names`` in order: OCCAM_OKMS_URL, OCCAM_OKMS_CA for an https OKMS
    (never for http), OCCAM_OKMS_KEY_ID, OCCAM_OKMS_BLOBS and
    OCCAM_SECRET_SOURCE=okms."""
    blobs = okms["blobs"]
    missing = [n for n in names if n not in blobs]
    if missing:
        raise BuildError(f"no OKMS blob for {', '.join(missing)}")
    ca = okms.get("ca")
    if ca is not None and okms_release.ca_line_problem(ca):
        raise BuildError(f"--okms-ca-cert: {okms_release.ca_line_problem(ca)}")
    if (ca is None) == okms["url"].startswith("https://"):
        raise BuildError("an https OKMS has its measured CA (OCCAM_OKMS_CA), an http one none")
    return [f"{OKMS_URL_VAR}={_no_newline('--okms-url', okms['url'])}",
            *([f"{OKMS_CA_VAR}={ca}"] if ca is not None else []),
            f"{OKMS_KEY_ID_VAR}={_no_newline('--okms-key-id', okms['key_id'])}",
            f"{OKMS_BLOBS_VAR}=" + render_okms_blobs_line(blobs, names),
            SECRET_SOURCE_OKMS]


def render_okms_blobs_line(blobs, names) -> str:
    """The OCCAM_OKMS_BLOBS value of ``names`` (stored names, in order), or
    BuildError: its 65536-character cap, a fact of the blobs OKMS answered
    that no option check can see, is refused as the builder's sentence and
    not as the SDK's OkmsError (a traceback out of main)."""
    try:
        return okms_release.render_blobs([(n, blobs[n]) for n in names])
    except okms_release.OkmsError as e:
        raise BuildError(f"--key-mode okms: {e}") from None


def derive_image_id(qcow2_sha256: str, agent_sha256: str, profile_bytes: bytes, key_mode: str,
                    config: bytes = b"") -> str:
    """First 12 hex of SHA-256(qcow2 sha256 ‖ agent sha256 ‖ profile bytes ‖ key mode ‖
    NUL ‖ config), the two digests as their 32 raw bytes, the key mode as
    ASCII, `config` from `build_config_bytes`. The CLI computes no id of its
    own: the builder is the one place it is derived."""
    check_key_mode(key_mode)
    material = (bytes.fromhex(qcow2_sha256) + bytes.fromhex(agent_sha256) + profile_bytes
                + key_mode.encode() + b"\0" + config)
    return hashlib.sha256(material).hexdigest()[:12]


def check_image_id(image_id: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{12}", image_id or ""):
        raise BuildError(f"--image-id {image_id!r} is not 12 lowercase hexadecimal characters")
    return image_id


def _derived(label: str, image_id: str) -> bytes:
    return hashlib.sha256(b"occam-image/" + label.encode() + b"/v1\0" + image_id.encode()).digest()


def derive_uuid(label: str, image_id: str) -> str:
    """A version-4-shaped UUID derived from the image id: fixed per image,
    different between images, as mkfs and veritysetup want."""
    return str(uuid.UUID(bytes=_derived(label, image_id)[:16], version=4))


def derive_identifiers(image_id: str) -> dict:
    return {
        "fs_uuid": derive_uuid("fs-uuid", image_id),
        "fs_hash_seed": derive_uuid("fs-hash-seed", image_id),
        "verity_uuid": derive_uuid("verity-uuid", image_id),
        "verity_salt": _derived("verity-salt", image_id).hex(),
        # The GPT of a Nova image's root disk (gpt_wrap): its disk GUID and
        # its one partition's, fixed per image so that two builds of one image
        # give the same bytes.
        "gpt_disk_guid": derive_uuid("gpt-disk-guid", image_id),
        "gpt_part_guid": derive_uuid("gpt-part-guid", image_id),
    }


def parse_size(text: str) -> int:
    m = re.fullmatch(r"(\d+)([KMGT]?)(i?B)?", text.strip(), re.IGNORECASE)
    if not m:
        raise BuildError(f"size {text!r} is not a number with an optional K, M, G or T suffix")
    mult = {"": 1, "K": 1024, "M": MIB, "G": 1024 * MIB, "T": 1024 * 1024 * MIB}[m.group(2).upper()]
    n = int(m.group(1)) * mult
    if n <= 0:
        raise BuildError(f"size {text!r} is zero")
    return n


def parse_net(text: str) -> str:
    """dhcp, or static:<a.b.c.d/n>,<gateway>,<dns> - the shapes image-init.sh accepts."""
    if text == "dhcp":
        return text
    if not text.startswith("static:"):
        raise BuildError(f"--net {text!r} is neither dhcp nor static:<cidr>,<gateway>,<dns>")
    fields = text[len("static:"):].split(",")
    if len(fields) != 3:
        raise BuildError(f"--net {text!r}: static takes exactly <cidr>,<gateway>,<dns>")
    cidr, gw, dns = fields
    try:
        if "/" not in cidr:
            raise ValueError("no /prefix")
        iface = ipaddress.IPv4Interface(cidr)
        if not 1 <= iface.network.prefixlen <= 32:
            raise ValueError("prefix")
        ipaddress.IPv4Address(gw)
        ipaddress.IPv4Address(dns)
    except ValueError as e:
        raise BuildError(f"--net {text!r}: {e}") from e
    return text


def _no_newline(name: str, value: str) -> str:
    if "\n" in value or "\r" in value:
        raise BuildError(f"{name} contains a line break")
    return value


def node_id(image_id: str, target: str | None = None) -> str:
    """The node id the measured environment names, without the instance
    suffix image-init.sh appends at every boot. ``target`` "nova"
: ``occam-nova-image-<id>``, which the listings
    show as the role cvm_nova_image (occam_shared::enclave_role's
    NOVA_IMAGE_HOST_PREFIX); any other target ``occam-image-<id>``, as
    every image built before. The default's literal stays written out: the
    agent's k8s_policy test reads it here."""
    if target == "nova":
        return f"{NOVA_NODE_PREFIX}-{image_id}"
    return f"occam-image-{image_id}"


# The launchers an image is built for. image-guest:
# image-guest.sh on an oCCAM SEV-SNP or TDX host, the default;
# nova: an OpenStack Nova direct kernel boot of the
# Glance images the manifest's `nova` names.
TARGETS = ("image-guest", "nova")
IMAGE_NODE_PREFIX = "occam-image"
NOVA_NODE_PREFIX = "occam-nova-image"
# Nova's metadata service, where a Nova image's /init reads the enrolment
# credential (the instance's user data); image-init.sh's CRED_URL default.
NOVA_USER_DATA_URL = "http://169.254.169.254/openstack/latest/user_data"


def check_target(target: str, *, tee: str, net: str, gpu, weights_kind, plain_volumes, overlay: str,
                 snp=None, nova_custom_cpu: bool = False) -> str:
    """The target, or BuildError with its reason. A Nova image is SEV-SNP
    (Nova's TDX launch measures its own ACPI tables, which no profile
    models), DHCP (Neutron gives the address), without GPU, weights volume
    or plain volumes (Nova gives one ephemeral disk, which is /data), and
    keeps its overlay on /data or tmpfs as any image.

    ``snp`` (the profile's): Nova's default CPU mode on the hosts it was
    read on is host-passthrough (`-cpu host`), whose save areas carry the
    host's own signature, so a Nova profile names ``vcpu_sig``. A profile
    naming ``vcpu_type`` (a QEMU model) builds an image every attestation
    under `-cpu host` refuses, with nothing saying why: refused unless
    ``nova_custom_cpu`` says the compute host runs Nova's `cpu_mode =
    custom` with exactly that model."""
    if target not in TARGETS:
        raise BuildError(f"--target {target!r} is neither image-guest nor nova")
    if target != "nova":
        return target
    if tee != "SEV_SNP":
        raise BuildError("--target nova is SEV-SNP only: Nova's TDX launch measures ACPI tables no profile models")
    if net != "dhcp":
        raise BuildError("--target nova needs --net dhcp: Neutron gives the cVM its address")
    if gpu or weights_kind:
        raise BuildError("--target nova is refused with a GPU profile or a weights volume: not built for Nova")
    if plain_volumes:
        raise BuildError("--target nova is refused with plain volumes: Nova gives one ephemeral disk, which is /data")
    if overlay not in ("data", "tmpfs"):
        raise BuildError(f"overlay {overlay!r} is neither data nor tmpfs")
    snp = snp or {}
    if snp.get("vcpu_sig") is None and not nova_custom_cpu:
        raise BuildError("--target nova with a profile naming snp.vcpu_type: Nova's guests run -cpu host, whose save "
                         "areas carry the host's own CPU signature, so every attestation would be refused. Use a "
                         "profile with snp.vcpu_sig (occam-image nova-profile --family F --model M --stepping S), or "
                         "--nova-custom-cpu when the compute host runs Nova's cpu_mode = custom with that model")
    if snp.get("vcpu_sig") is not None and nova_custom_cpu:
        raise BuildError("--nova-custom-cpu is for a profile naming snp.vcpu_type (Nova's cpu_mode = custom); this "
                         "profile names snp.vcpu_sig, the host-passthrough signature")
    return target


def nova_manifest(*, image_id: str, profile: dict, cmdline: str) -> dict:
    """The manifest's ``nova``: what the operator uploads to Glance and how
    Nova must launch it, every value the measurement depends on. Nova takes
    ``os_command_line`` as the whole command line of a kernel_id boot
    (nova/virt/libvirt/driver.py, _set_guest_for_inst_kernel) and turns
    kernelHashes on for it (_guest_configure_sev_mem_encryption)."""
    name = f"occam-nova-{image_id}"
    return {
        "glance": {
            "kernel": {"file": "vmlinuz", "name": f"{name}-kernel",
                       "disk_format": "aki", "container_format": "aki"},
            "ramdisk": {"file": "initrd.img", "name": f"{name}-ramdisk",
                        "disk_format": "ari", "container_format": "ari"},
            "root": {"file": "root.img", "name": name, "disk_format": "raw", "container_format": "bare"},
            "properties": {
                "os_command_line": cmdline,
                "hw_firmware_type": "uefi",
                "hw_machine_type": "q35",
                "hw_firmware_stateless": "true",
                "hw_disk_bus": "virtio",
                "hw_mem_encryption": "true",
                "hw_mem_encryption_model": "amd-sev-snp",
            },
        },
        "flavor": {
            "vcpus": int(profile["vcpus"]),
            "ephemeral_gb_min": 1,
            "swap": 0,
            "extra_specs": {"hw:mem_encryption": "true", "hw:mem_encryption_model": "amd-sev-snp"},
        },
        "data_disk": "the flavor's ephemeral disk (vdb), formatted LUKS2 by the cVM at its first boot; "
                     "data.img is not uploaded",
        "credential": f"the instance's user data, read at {NOVA_USER_DATA_URL}",
        "firmware_sha256": profile["ovmf"]["sha256"],
        # The CPU mode the compute host's Nova must run, which the
        # measurement assumes: host-passthrough (-cpu host) for vcpu_sig, or
        # cpu_mode = custom with the profile's model (--nova-custom-cpu).
        "cpu": ({"cpu_mode": "host-passthrough", "vcpu_sig": int(profile["snp"]["vcpu_sig"])}
                if profile["snp"].get("vcpu_sig") is not None
                else {"cpu_mode": "custom", "cpu_model": profile["snp"]["vcpu_type"]}),
    }


def secret_names(image_id: str, gpu: bool = False) -> dict:
    """The disk keys' stored names; a GPU image's weights key too,
    which the running system's agent claims, never the initramfs."""
    names = {"root": f"{image_id}-root", "data": f"{image_id}-data"}
    if gpu:
        names["weights"] = f"{image_id}-weights"
    return names


# Where the running system's agent writes an application secret. The agent's
# unit runs it under ProtectSystem=strict, and RuntimeDirectory=occam is the one
# place it may write (/run, a tmpfs); the directory, secrets included, goes when
# the agent stops, and comes back with the next claim.
APP_SECRET_DIR = "/run/occam/secrets/"
_APP_SECRET_PART = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# The disk keys' own suffixes: <id>-root, <id>-data and, during a rotation,
# <id>-data-next. An application secret named after one of them would be that
# key once prefixed with the image id.
DISK_KEY_SUFFIXES = ("root", "data", "data-next")
# A GPU image's own disk key besides them, <id>-weights. Refused as
# an application secret's name for a GPU image only: an image without a GPU
# has no weights key, and a manifest an earlier builder wrote with
# `--secret weights=...` must stay readable.
GPU_DISK_KEY_SUFFIXES = ("weights",)


def app_secret_name(image_id: str, name: str) -> str:
    """The secret the service stores and the agent claims: <image id>-NAME,
    as the disk keys are <id>-root and <id>-data. A stored secret is bound to
    one policy, and each image has its own (image-<id>): with one name for
    every image, registering a rebuilt image's value would bind it to the new
    image, and the cVMs of the old one would fail their claim at their next
    boot. Per image, two images run side by side."""
    return f"{image_id}-{name}"


def parse_app_secrets(entries, gpu: bool = False) -> tuple:
    """The application secrets the running system's agent claims once it has
    enrolled (`--secret NAME=PATH`, `NAME?=PATH` for one that may be absent),
    as (name, path, optional) in the order given.

    The syntax is the agent's own (its
    `parse_secrets`): one entry per --secret, so no comma; NAME and FILE of
    1 to 128 of A-Z a-z 0-9 . _ -, starting with a letter or a digit; PATH is
    APP_SECRET_DIR + FILE, no subdirectory. No name and no path twice, and no
    NAME that is a disk key's suffix (`app_secret_name` prefixes it): with
    ``gpu`` (a GPU image), `weights` too, and no PATH that is
    WEIGHTS_KEY, the weights key's file under another name (the agent would
    write both, the opener reading whichever came last). The one rule: the SDK's
    `occam-image build` loads this function to check the entries before it
    starts a container, and its manifest reader to check them
    again."""
    suffixes = DISK_KEY_SUFFIXES + (GPU_DISK_KEY_SUFFIXES if gpu else ())
    parsed, names, paths = [], set(), set()
    for entry in entries or ():
        raw = str(entry)
        if "," in raw or "\n" in raw or "\r" in raw:
            raise BuildError(f"--secret {raw!r}: one NAME=PATH per --secret, without a comma or a line break")
        name, sep, path = raw.partition("=")
        if not sep:
            raise BuildError(f"--secret {raw!r}: NAME=PATH, or NAME?=PATH for a secret that may be absent")
        optional = name.endswith("?")
        if optional:
            name = name[:-1]
        if _APP_SECRET_PART.fullmatch(name) is None:
            raise BuildError(f"--secret {raw!r}: the name is 1 to 128 of A-Z a-z 0-9 . _ -, starting with a "
                             "letter or a digit")
        if not path.startswith(APP_SECRET_DIR) or _APP_SECRET_PART.fullmatch(path[len(APP_SECRET_DIR):]) is None:
            raise BuildError(f"--secret {raw!r}: the path is {APP_SECRET_DIR}FILE, FILE 1 to 128 of A-Z a-z 0-9 . _ -, "
                             "no subdirectory: the agent writes only in its runtime directory")
        if name in names:
            raise BuildError(f"--secret {raw!r}: the name {name!r} is given twice")
        if path in paths:
            raise BuildError(f"--secret {raw!r}: the path {path} is given twice")
        if name in suffixes:
            raise BuildError(f"--secret {raw!r}: {name} is stored as <image id>-{name}, which is the name of one "
                             f"of the image's disk keys ({', '.join('<id>-' + s for s in suffixes)})")
        if gpu and path == WEIGHTS_KEY:
            raise BuildError(f"--secret {raw!r}: {WEIGHTS_KEY} is where the agent writes the weights volume's key "
                             "(<id>-weights) in a GPU image, which its opener reads: an application secret there "
                             "would open or format the weights volume")
        names.add(name)
        paths.add(path)
        parsed.append((name, path, optional))
    return tuple(parsed)


def render_app_secrets(app_secrets, image_id=None) -> str:
    """`name=path,name?=path`, in the order given: the entries as given (the
    image id's input, a log line), or with the image id OCCAM_SECRETS' value,
    each name the stored secret's (`app_secret_name`)."""
    return ",".join(f"{app_secret_name(image_id, n) if image_id else n}{'?' if o else ''}={p}"
                    for n, p, o in app_secrets)


def render_node_env(*, image_id, tee, key_mode, fs_size, overlay, net, claim_tries,
                    cp, region, tenant, has_ca, share_releaser) -> str:
    """/etc/occam/node.env of the initramfs, in the spec's order. Read by
    image-init.sh with sed, never sourced; each key written once.

    Its signature is frozen (tests hold its text byte for byte): it
    writes an image without a GPU, and delegates to render_node_env_gpu, the
    sister function that takes the GPU input."""
    return render_node_env_gpu(image_id=image_id, tee=tee, key_mode=key_mode, fs_size=fs_size, overlay=overlay,
                               net=net, claim_tries=claim_tries, cp=cp, region=region, tenant=tenant,
                               has_ca=has_ca, share_releaser=share_releaser, gpu=None)


def render_node_env_gpu(*, image_id, tee, key_mode, fs_size, overlay, net, claim_tries,
                        cp, region, tenant, has_ca, share_releaser, gpu, commitments=None, okms=None,
                        target=None) -> str:
    """render_node_env, with ``gpu``: None for an image without a
    GPU, whose text is render_node_env's byte for byte.

    ``target``: None or "image-guest" writes what it
    wrote before; "nova" adds ``TARGET=nova`` after CLAIM_TRIES and names
    the node ``occam-nova-image-<id>`` (node_id).

    ``okms`` (the key mode `okms`): ``{"url", "key_id",
    "blobs": {stored name: blob}}``, required in that mode and refused in
    every other: the four lines OCCAM_OKMS_URL, OCCAM_OKMS_KEY_ID,
    OCCAM_OKMS_BLOBS (the two disk keys) and OCCAM_SECRET_SOURCE=okms, right
    after OCCAM_SECRET_COMMITMENTS, which that mode requires. None writes
    what it wrote before.

    ``commitments``: ``{"root": hex, "data": hex}``,
    the commitments of the two disk keys under their stored names, written
    as OCCAM_SECRET_COMMITMENTS right after OCCAM_SECRETS. None (the frozen
    render_node_env) writes no line: the
    builder's ``build`` always passes them.

    ``gpu`` (a GPU profile's ``gpu_of``): OCCAM_TEE_TYPE is the
    composite type, ``<TEE>_WITH_NVIDIA_GPU``, followed by OCCAM_GPU_COUNT -
    the profile, measured, says the cVM has GPUs; the agent never detects one
. TEE stays the platform's, and OCCAM_SECRETS the two disk keys
    only: the initramfs never claims the weights key."""
    if tee not in ("SEV_SNP", "TDX"):
        raise BuildError(f"TEE {tee!r} is neither SEV_SNP nor TDX")
    check_key_mode(key_mode)
    if overlay not in ("data", "tmpfs"):
        raise BuildError(f"overlay {overlay!r} is neither data nor tmpfs")
    check_key_mode_releaser(key_mode, share_releaser)
    if (key_mode == "okms") != (okms is not None):
        raise BuildError("node.env names an OKMS in the key mode okms, and only then")
    if okms is not None and (gpu or commitments is None):
        raise BuildError("an okms image's node.env has no GPU and commits to both disk keys")
    if fs_size <= 0 or fs_size % BLOCK:
        raise BuildError(f"FS_SIZE {fs_size} is not a positive multiple of {BLOCK}")
    names = secret_names(image_id)
    lines = [
        f"IMAGE_ID={image_id}",
        f"TEE={tee}",
        f"KEY_MODE={key_mode}",
        f"FS_SIZE={fs_size}",
        f"OVERLAY={overlay}",
        f"NET={parse_net(net)}",
        f"CLAIM_TRIES={int(claim_tries)}",
        *(["TARGET=nova"] if target == "nova" else []),
        f"OCCAM_CP_ENDPOINT={_no_newline('--cp', cp)}",
        f"OCCAM_REGION={_no_newline('--region', region)}",
        f"OCCAM_TENANT_ID={_no_newline('--tenant', tenant)}",
        *_tee_type_lines(tee, gpu),
    ]
    if target not in (None, *TARGETS):
        raise BuildError(f"target {target!r} is neither image-guest nor nova")
    if has_ca:
        lines.append("OCCAM_CA_CERT_PATH=/etc/occam/ca.crt")
    lines.append(f"OCCAM_NODE_ID={node_id(image_id, target)}")
    lines.append(f"OCCAM_SECRETS={names['root']}=/run/occam-image/secrets/root,"
                 f"{names['data']}=/run/occam-image/secrets/data")
    if commitments is not None:
        if set(commitments) != {"root", "data"}:
            raise BuildError("node.env commits to exactly the two disk keys, root and data")
        lines.append(f"{COMMITMENTS_VAR}=" + render_commitments(
            [(names["root"], commitments["root"]), (names["data"], commitments["data"])]))
    if okms is not None:
        lines.extend(render_okms_lines(okms, [names["root"], names["data"]]))
    if key_mode in RELEASER_KEY_MODES:
        lines.append(f"OCCAM_SHARE_RELEASER_URL={_no_newline('--share-releaser', share_releaser)}")
    if key_mode == "customer":
        # The agent asks the releaser alone: oCCAM holds no value.
        lines.append(SECRET_SOURCE_RELEASER)
    return "\n".join(lines) + "\n"


def render_agent_env(*, image_id, tee, cp, region, tenant, has_ca, app_secrets=(), share_releaser=None,
                     gpu=None, weights=False, customer=False, commitments=None, okms=None,
                     target=None, split_signer=None) -> str:
    """/etc/occam/agent.env of the root: the running system's agent, which
    attests every minute after switch_root. With application secrets
 it also names them, OCCAM_SECRETS, and in split mode the
    customer's releaser, which serves their other share: a split-mode image's
    policy requires split secrets. Without them the file is what it was.

    ``gpu``: the composite type and OCCAM_GPU_COUNT, as in
    node.env, and the weights key first in OCCAM_SECRETS, written where the
    opener of the weights volume reads it (WEIGHTS_KEY): the running system's
    agent claims it, never the initramfs.

    ``weights`` (--weights-cpu-dev): a CPU image that opens an owner's
    weights volume names the weights key the same way, its type the CPU's.

    ``customer`` (the key mode `customer`): the application
    secrets come whole from the customer's releaser, never from oCCAM
    (OCCAM_SECRET_SOURCE=releaser); without them the file is unchanged.

    ``commitments``: by stored name, the
    commitment of each secret this file names that the build knows the
    value of (the weights key; an application secret given with
    ``--secret-value``); every other one it names is written in
    OCCAM_SECRETS_UNCOMMITTED, a value the host can substitute, said in the
    build's log. None (and no secret named) writes neither line.

    ``okms`` (the key mode `okms`): ``{"url", "key_id",
    "blobs": {stored name: blob}}``. With application secrets, every one is
    committed (none uncommitted) and the four OKMS lines follow
    OCCAM_SECRET_COMMITMENTS, the blobs in OCCAM_SECRETS' order; without
    any, the file is unchanged. No weights key, no releaser in that mode.

    ``split_signer``: the thumbprint of the tenant's policy
    key, written as OCCAM_SPLIT_SIGNER after the commitments, a split image's
    only, and only with secrets named; None writes what it wrote before."""
    if okms is not None and (gpu or weights or share_releaser or customer):
        raise BuildError("an okms image's agent.env has no GPU, no weights key and no releaser")
    lines = [
        "# Written by occam-image; part of the verified root.",
        f"OCCAM_CP_ENDPOINT={_no_newline('--cp', cp)}",
        f"OCCAM_REGION={_no_newline('--region', region)}",
        f"OCCAM_TENANT_ID={_no_newline('--tenant', tenant)}",
        *_tee_type_lines(tee, gpu),
        # A Nova image's node is occam-nova-image-<id>.
        f"OCCAM_NODE_ID={node_id(image_id, target)}",
    ]
    if has_ca:
        lines.append("OCCAM_CA_CERT_PATH=/etc/occam/ca.crt")
    claimed = ([f"{secret_names(image_id, gpu=True)['weights']}={WEIGHTS_KEY}"] if gpu or weights else []) + (
        [render_app_secrets(app_secrets, image_id)] if app_secrets else [])
    if claimed:
        lines.append(f"OCCAM_SECRETS={','.join(claimed)}")
        if commitments is not None:
            stored = ([secret_names(image_id, gpu=True)["weights"]] if gpu or weights else []) + [
                app_secret_name(image_id, n) for n, _, _ in app_secrets]
            unknown = set(commitments) - set(stored)
            if unknown:
                raise BuildError(f"a commitment names no secret of agent.env: {', '.join(sorted(unknown))}")
            committed = [(s, commitments[s]) for s in stored if s in commitments]
            uncommitted = [s for s in stored if s not in commitments]
            if okms is not None and uncommitted:
                raise BuildError(f"in the key mode okms every secret is committed: not {', '.join(uncommitted)}")
            if committed:
                lines.append(f"{COMMITMENTS_VAR}={render_commitments(committed)}")
            if uncommitted:
                lines.append(f"{UNCOMMITTED_VAR}={','.join(uncommitted)}")
        elif okms is not None:
            raise BuildError("in the key mode okms every secret is committed")
        if okms is not None:
            lines.extend(render_okms_lines(okms, [app_secret_name(image_id, n) for n, _, _ in app_secrets]))
        if split_signer is not None:
            if okms is not None or customer or not share_releaser or _THUMBPRINT.fullmatch(str(split_signer)) is None:
                raise BuildError("OCCAM_SPLIT_SIGNER is a split image's, a 43-character thumbprint")
            lines.append(f"{SPLIT_SIGNER_VAR}={split_signer}")
        if share_releaser:
            lines.append(f"OCCAM_SHARE_RELEASER_URL={_no_newline('--share-releaser', share_releaser)}")
        if customer:
            lines.append(SECRET_SOURCE_RELEASER)
    elif split_signer is not None:
        raise BuildError("OCCAM_SPLIT_SIGNER is written beside the secrets it holds: none is named")
    return "\n".join(lines) + "\n"


def _tee_type_lines(tee: str, gpu) -> list:
    """OCCAM_TEE_TYPE; with a GPU the composite type, in the
    service's spelling (SEV_SNP_WITH_NVIDIA_GPU,
    TDX_WITH_NVIDIA_GPU), then OCCAM_GPU_COUNT."""
    if not gpu:
        return [f"OCCAM_TEE_TYPE={tee}"]
    return [f"OCCAM_TEE_TYPE={tee}_WITH_NVIDIA_GPU", f"OCCAM_GPU_COUNT={int(gpu['count'])}"]


# systemd's own notices on the serial console: a unit that dies before its
# first line (a 2xx exit of the service manager) leaves nothing there
# otherwise. The first image's agent was killed that way at every start and
# the console showed only "Started occam-agent.service".
JOURNALD_DROPIN = """\
# Written by occam-image: the console is the only window on a confidential VM.
[Journal]
ForwardToConsole=yes
MaxLevelConsole=notice
"""


def render_networkd(net: str) -> str:
    """/etc/systemd/network/10-occam-image.network: the address the initramfs
    used, kept by the running system. Without it nothing configured the NIC
    after switch_root (the first image): the initramfs's address
    stayed, systemd-networkd-wait-online failed, systemd-resolved had no
    server, and the agent never reached the control plane. Matched on the
    driver, because the running system may rename eth0."""
    net = parse_net(net)
    lines = ["# Written by occam-image from the build's --net; part of the verified root.",
             "[Match]", "Driver=virtio_net", "", "[Network]"]
    if net == "dhcp":
        lines.append("DHCP=ipv4")
    else:
        cidr, gw, dns = net[len("static:"):].split(",")
        lines += [f"Address={cidr}", f"Gateway={gw}", f"DNS={dns}"]
    lines += ["LinkLocalAddressing=no", "IPv6AcceptRA=no"]
    return "\n".join(lines) + "\n"


def render_cmdline(root_hash: str, image_id: str, params=()) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", root_hash or ""):
        raise BuildError(f"root hash {root_hash!r} is not 64 lowercase hex characters")
    check_image_id(image_id)
    # A GPU profile's kernel parameters, after the line, each held
    # again to GPU_CMDLINE_ALLOWED here: whatever reaches this function, the
    # command line it writes is the frozen one plus admitted parameters only.
    for p in params:
        gpu_cmdline_problem(p, "the command line")
    # systemd.verity=no: the running system's systemd-veritysetup-generator
    # reads roothash= too and tried to set up its own /dev/mapper/root, which
    # failed on every boot ("Dependency failed for … Integrity Protection
    # Setup for root"). The root is image-init.sh's.
    return (f"console=ttyS0 rdinit=/init panic=-1 systemd.verity=no "
            f"roothash={root_hash} occam.image={image_id}") + "".join(" " + p for p in params)


def gpu_cmdline_problem(param, where: str) -> None:
    """Refuse a kernel parameter outside GPU_CMDLINE_ALLOWED."""
    if not isinstance(param, str) or not any(r.fullmatch(param) for r in GPU_CMDLINE_ALLOWED):
        raise BuildError(f"{where}: kernel parameter {param!r} is not one a GPU profile may add "
                         "(pci=realloc,nocrs, or swiotlb=<slabs>[,any|,force])")


def gpu_of(prof: dict):
    """A launch profile's GPUs: None without the key `gpu` (or with
    `gpu: null`), the cVM then has none; else the checked object
    {"count": N, "vfio": ["DDDD:BB:DD.F", ...], "kernel_params": [...]}:
    count 1 to GPU_MAX_COUNT, one distinct VFIO function per GPU,
    kernel_params from GPU_CMDLINE_ALLOWED, without a repeat. Any other key is
    refused. The SDK's validate_profile loads this function: one rule."""
    g = prof.get("gpu")
    if g is None:
        return None
    if not isinstance(g, dict):
        raise BuildError("gpu: an object {count, vfio, kernel_params}, or absent")
    extra = sorted(set(g) - {"count", "vfio", "kernel_params"})
    if extra:
        raise BuildError(f"gpu: unknown key(s) {', '.join(extra)}; a GPU profile has count, vfio and kernel_params")
    count = g.get("count")
    if not isinstance(count, int) or isinstance(count, bool) or not 1 <= count <= GPU_MAX_COUNT:
        raise BuildError(f"gpu.count {count!r}: an integer from 1 to {GPU_MAX_COUNT}")
    vfio = g.get("vfio")
    if not isinstance(vfio, list) or not all(isinstance(a, str) and _VFIO_ADDRESS.fullmatch(a) for a in vfio):
        raise BuildError(f"gpu.vfio {vfio!r}: a list of PCI functions DDDD:BB:DD.F, lowercase hex")
    if len(set(vfio)) != len(vfio):
        raise BuildError(f"gpu.vfio {vfio!r}: a PCI function is listed twice")
    if len(vfio) != count:
        raise BuildError(f"gpu.vfio lists {len(vfio)} PCI function(s) and gpu.count is {count}: one per GPU")
    params = g.get("kernel_params", [])
    if not isinstance(params, list):
        raise BuildError(f"gpu.kernel_params {params!r}: a list of kernel parameters")
    for p in params:
        gpu_cmdline_problem(p, "gpu.kernel_params")
    if len(set(params)) != len(params):
        raise BuildError(f"gpu.kernel_params {params!r}: a parameter is listed twice")
    return {"count": count, "vfio": list(vfio), "kernel_params": list(params)}


#: What a GPU image's root must hold for its agent to read its GPUs and set
#: their ready state: NVML, which the agent loads
#: (occam-nvml dlopens libnvidia-ml.so.1), nvidia-smi, which occam-gpu-ready
#: runs (`conf-compute -srs 1`), and nvidia-persistenced, which keeps the
#: SPDM session the evidence comes from (NVIDIA DU-12302-001 v7.1 p.29-30;
#: the agent's unit is ordered after it). The paths of Ubuntu's packages, as
#: measured in a TD on NVIDIA HGX B300.
GPU_DRIVER_FILES = ("usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1", "usr/bin/nvidia-smi", "usr/bin/nvidia-persistenced")


def gpu_driver_problem(root: Path, kver: str) -> str | None:
    """Why the root tree ``root`` cannot drive a GPU image's GPUs under the
    kernel ``kver``, or None. The image builder installs no NVIDIA
    driver: the customer's QCOW2 carries it (NVIDIA's open kernel module for
    the image's kernel, built by DKMS, and its user space). Built without
    it, a GPU image boots, opens its root and /data, and its agent never
    reads a GPU: the weights stay locked with nothing saying why until the
    first attestation fails in the cVM. Checked on paths only, a symbolic
    link counted as present (an absolute target names the cVM's root, not
    this tree)."""
    missing = [f"/{f}" for f in GPU_DRIVER_FILES if not os.path.lexists(root / f)]
    mods = root / "lib" / "modules" / kver
    has_module = mods.is_dir() and any(
        name == "nvidia.ko" or name.startswith("nvidia.ko.")
        for _, _, files in os.walk(mods) for name in files)
    if not has_module:
        missing.append(f"the nvidia kernel module for {kver} (lib/modules/{kver}/.../nvidia.ko*)")
    if not missing:
        return None
    return (f"a GPU image's QCOW2 must carry NVIDIA's driver for its kernel, and this one lacks "
            f"{', '.join(missing)}: install it in the QCOW2 first ("
            "linux-modules-extra, the driver pinned to the host's Fabric "
            "Manager version, nvidia-persistenced in UVM persistence mode), then build again")


def render_gpu_dropin(count: int) -> str:
    """occam-agent.service.d/10-occam-gpu.conf of a GPU image: the
    agent's unit, AGENT_UNIT, is not edited; this adds the NVML device nodes
    only - /dev/nvidiactl and one /dev/nvidiaN per GPU. The CUDA nodes
    (nvidia-uvm, nvidia-caps) are the model server's, not the agent's.
    MemoryDenyWriteExecute stays as the unit sets it: whether NVML runs
    under it is measured in phase 1."""
    lines = ["# Written by occam-image (GPU image): the NVML device nodes the agent reads, no other.",
             "[Service]", "DeviceAllow=/dev/nvidiactl rw"]
    lines += [f"DeviceAllow=/dev/nvidia{i} rw" for i in range(int(count))]
    return "\n".join(lines) + "\n"


def check_weights_size(gpu, text):
    """--weights-size: required with a GPU profile, refused without
    one; the size in bytes, or None without a GPU."""
    if gpu is None:
        if text:
            raise BuildError("--weights-size is for a GPU profile (one with a `gpu` key): this profile has no GPU")
        return None
    if not text:
        raise BuildError("a GPU profile needs --weights-size: the size of the weights volume (weights.img), "
                         "formatted by the cVM at its first use; or --weights-image with --weights-root-hash, "
                         "the volume its model owner sealed (occam-image weights pack)")
    return parse_size(text)


def read_weights_pack(image, root_hash: str, key_mode: str) -> dict:
    """The volume `occam-image weights pack` wrote, held to the root
    hash the owner gave and to the image's key mode, or BuildError. Returns
    {root_hash, fs_size, size, header_sha256, keys}: ``keys`` the owner's key
    files beside the volume this build copies into keys/ (whole:
    weights.key; split: weights.held, and weights.kept when the owner left
    it there). The one reading of the pack's record: the SDK loads this
    function to refuse before a container starts."""
    image = Path(image)
    if not re.fullmatch(r"[0-9a-f]{64}", root_hash or ""):
        raise BuildError(f"--weights-root-hash {root_hash!r}: 64 lowercase hex characters, the verity root hash "
                         "`occam-image weights pack` printed")
    if not image.is_file():
        raise BuildError(f"--weights-image {image}: no such file")
    rec_path = Path(str(image) + ".json")
    try:
        rec = json.loads(rec_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise BuildError(f"{rec_path}: the record `occam-image weights pack` writes beside the volume is "
                         f"unreadable: {e}") from None
    if not isinstance(rec, dict) or rec.get("format") != WEIGHTS_FORMAT:
        raise BuildError(f"{rec_path}: not a {WEIGHTS_FORMAT} record")
    if rec.get("root_hash") != root_hash:
        raise BuildError(f"--weights-root-hash {root_hash} is not the root hash of {image} "
                         f"({rec.get('root_hash')!r} in {rec_path.name}): the owner's volume and the pin differ")
    fs_size, tree_size, size = rec.get("fs_size"), rec.get("tree_size"), rec.get("size")
    for name, v in (("fs_size", fs_size), ("tree_size", tree_size), ("size", size)):
        if not isinstance(v, int) or isinstance(v, bool) or v <= 0:
            raise BuildError(f"{rec_path}: {name} {v!r} is not a positive integer")
    if fs_size % BLOCK:
        raise BuildError(f"{rec_path}: fs_size {fs_size} is not a multiple of {BLOCK}")
    if size < LUKS_HEADER_BYTES + fs_size + tree_size:
        raise BuildError(f"{rec_path}: a volume of {size} bytes cannot hold the LUKS2 header, F ({fs_size}) and "
                         f"its hash tree ({tree_size})")
    actual = image.stat().st_size
    if actual != size:
        raise BuildError(f"{image} has {actual} bytes, its record says {size}: not the volume that was packed")
    if rec.get("key_mode") != key_mode:
        raise BuildError(f"{image} was packed with --key-mode {rec.get('key_mode')!r} and this image is "
                         f"{key_mode}: the weights key is stored with the image's other keys, in one mode")
    beside = {s: Path(str(image) + s) for s in (".key", ".held", ".kept")}

    def share_ok(path):
        # A share as split_key writes it: base64url of 64 bytes, one line.
        try:
            text = path.read_text(encoding="ascii").strip()
            return len(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))) == 64
        except (ValueError, UnicodeDecodeError):
            return False

    if key_mode == "whole":
        if not beside[".key"].is_file():
            raise BuildError(f"no {beside['.key']}: a whole-key volume's key, stored as <image id>-weights")
        if beside[".key"].stat().st_size != 64:
            raise BuildError(f"{beside['.key']} is not 64 bytes: not the key `weights pack` wrote")
        keys = {"weights.key": beside[".key"]}
    else:
        if not beside[".held"].is_file():
            raise BuildError(f"no {beside['.held']}: the share of the volume's key oCCAM holds")
        keys = {"weights.held": beside[".held"]}
        if beside[".kept"].is_file():
            keys["weights.kept"] = beside[".kept"]
        for p in keys.values():
            if not share_ok(p):
                raise BuildError(f"{p} is not a share of a 64-byte key (base64url): not what `weights pack` wrote")
    with open(image, "rb") as f:
        header = hashlib.sha256(f.read(LUKS_HEADER_BYTES)).hexdigest()
    return {"root_hash": root_hash, "fs_size": fs_size, "size": size, "header_sha256": header, "keys": keys}


def check_weights_args(gpu, tee: str, key_mode: str, weights_size, weights_image, weights_root_hash,
                       cpu_dev: bool = False):
    """Which weights volume an image has: None, or ``"cvm"`` (the
    empty volume of --weights-size, formatted in the cVM), or
    ``"owner"`` (--weights-image and --weights-root-hash, the volume its
    model owner sealed). ``cpu_dev`` (--weights-cpu-dev): an owner's volume
    on a CPU profile, for development only - its key is released on a CPU
    result, which release condition 13 refuses for a GPU image, rightly;
    SEV-SNP and whole key only, and never on a GPU profile."""
    if bool(weights_image) != bool(weights_root_hash):
        raise BuildError("--weights-image and --weights-root-hash go together: the owner's volume and the verity "
                         "root hash it pins")
    if cpu_dev:
        if gpu is not None:
            raise BuildError("--weights-cpu-dev is refused on a GPU profile: a GPU image's weights key is released "
                             "only on its GPUs' evidence (release condition 13)")
        if not weights_image:
            raise BuildError("--weights-cpu-dev needs --weights-image and --weights-root-hash: it opens an owner's "
                             "volume in a CPU cVM, for development")
        if tee != "SEV_SNP":
            raise BuildError("--weights-cpu-dev is for a SEV-SNP profile: a TD's devices are in its measured ACPI "
                             "tables, and a TDX profile without GPUs lists no weights disk")
        if key_mode != "whole":
            raise BuildError("--weights-cpu-dev is for --key-mode whole: the development path has no releaser")
    if weights_image:
        if weights_size:
            raise BuildError("--weights-size is for the empty volume the cVM formats; with --weights-image the "
                             "volume is the owner's, of its own size")
        if gpu is None and not cpu_dev:
            raise BuildError("--weights-image on a profile without GPU needs --weights-cpu-dev: its weights key "
                             "would be released on a CPU result (development only)")
        return "owner"
    if gpu is not None or weights_size:
        check_weights_size(gpu, weights_size)
        return "cvm"
    return None


def render_manifest(*, image_id, container, profile, key_mode, root_hash, fs_size, builder="unknown",
                    kernel_version, kernel_sha256, initrd_sha256, cmdline, agent_sha256,
                    expected_measurement, changes, tdx=None, app_secrets=(), cp=None,
                    share_releaser_url=None, gpu=None, weights_size=None, weights_owner=None,
                    secret_commitments=None, uncommitted_secrets=None, plain_volumes=(), okms=None,
                    nova=None, split_signer=None) -> str:
    # weights_owner: {root_hash, fs_size, size, cpu_dev} of the volume
    # its model owner sealed, in place of weights_size.
    m = {
        # 2 for a GPU image: its weights key, and the key `weights`
        # below. A version-1 reader (occam-sdk 0.7.x) refuses it rather than
        # register the image without its weights key. 3 for a CPU image
        # that opens an owner's weights volume (--weights-cpu-dev, development
        # only): a reader of 1 and 2 refuses it rather than store its weights
        # key as a GPU image's.
        "version": 2 if gpu else (3 if weights_owner else 1),
        "image_id": image_id,
        "tool": TOOL_VERSION,
        "container": container,
        "builder": builder,
        "profile": profile,
        "key_mode": key_mode,
        # the control plane the image was built for (its --cp, the
        # agent's OCCAM_CP_ENDPOINT) and, split mode, the releaser address its
        # cVMs ask (--share-releaser; null in whole mode). Always present.
        # `verify --firmware` takes the control plane from here, `register`
        # refuses another one, and the releaser listens on this address by
        # default: each would be a flag the customer has to repeat, and gets wrong.
        "cp": cp,
        "share_releaser_url": share_releaser_url,
        "root_hash": root_hash,
        "fs_size": fs_size,
        "secrets": secret_names(image_id, gpu=bool(gpu) or bool(weights_owner)),
        # what the running system's agent claims besides the
        # disk keys; always present, empty when none. register stores their
        # values under "secret", never measured; the names and paths are.
        "app_secrets": [{"name": n, "secret": app_secret_name(image_id, n), "path": p, "optional": o}
                        for n, p, o in app_secrets],
        "kernel": {"version": kernel_version, "sha256": kernel_sha256},
        "initrd_sha256": initrd_sha256,
        "cmdline": cmdline,
        "agent_sha256": agent_sha256,
        "expected_measurement": expected_measurement,
        "changes": list(changes),
        # TDX: what /compute?tee_type=TDX takes besides the firmware, so that
        # `register` sends it without the files, and the four registers the
        # measurement is the digest of, to compare with a quote's. null for
        # SEV-SNP - the shape the CLI's validate_manifest reads.
        "tdx": None if tdx is None else {
            "kernel_authenticode_sha384": tdx["kernel_authenticode_sha384"],
            "initrd_sha384": tdx["initrd_sha384"],
            "registers": dict(tdx["registers"]),
        },
    }
    if weights_owner:
        if bool(weights_owner.get("cpu_dev")) == bool(gpu):
            raise BuildError("an owner's weights volume is a GPU image's, or a CPU image's under --weights-cpu-dev")
        # The owner's volume: its size, and what the image pins of it.
        m["weights"] = {"size": int(weights_owner["size"]), "serial": WEIGHTS_SERIAL, "device": WEIGHTS_DEVICE,
                        "mount": WEIGHTS_MOUNT, "source": "owner", "format": WEIGHTS_FORMAT,
                        "root_hash": weights_owner["root_hash"], "fs_size": int(weights_owner["fs_size"]),
                        "cpu_dev": bool(weights_owner.get("cpu_dev"))}
    elif gpu:
        if not isinstance(weights_size, int) or weights_size <= 0:
            raise BuildError(f"a GPU image's manifest needs the weights volume's size, got {weights_size!r}")
        # Last, so that every key a version-1 manifest has keeps its place.
        m["weights"] = {"size": int(weights_size), "serial": WEIGHTS_SERIAL, "device": WEIGHTS_DEVICE,
                        "mount": WEIGHTS_MOUNT}
    if secret_commitments is not None:
        # What the measured environment commits to,
        # by stored name, and the secrets it names without a commitment (a
        # value the host can substitute). `register` holds every value it
        # stores to its commitment. Absent from earlier builders' manifests.
        m["secret_commitments"] = dict(sorted(secret_commitments.items()))
        m["uncommitted_secrets"] = list(uncommitted_secrets or [])
    if split_signer is not None:
        # The tenant key its agent holds every uncommitted
        # value to; `register` signs each such value with it. Absent
        # otherwise.
        if key_mode != "split" or _THUMBPRINT.fullmatch(str(split_signer)) is None:
            raise BuildError("a manifest names a split signer for a split image only, a 43-character thumbprint")
        m["split_signer"] = split_signer
    if plain_volumes:
        # The disks the launcher attaches besides
        # data.img, NOT encrypted. Absent when the image has none.
        m["plain_volumes"] = plain_volumes_manifest(plain_volumes)
    if okms is not None:
        # The key mode okms: the customer's OKMS and its key,
        # which the measured environment names; the blobs are in keys/.
        # Absent in every other mode.
        if key_mode != "okms" or share_releaser_url is not None or gpu or weights_owner:
            raise BuildError("a manifest names an OKMS for an okms image without GPU, weights or releaser only")
        m["okms"] = {"url": okms["url"], "key_id": okms["key_id"]}
        if okms.get("ca") is not None:
            # The SHA-256 of the measured OCCAM_OKMS_CA line.
            m["okms"]["ca_sha256"] = hashlib.sha256(okms["ca"].encode()).hexdigest()
    elif key_mode == "okms":
        raise BuildError("an okms image's manifest names its OKMS")
    if nova is not None:
        # An image for OpenStack Nova: what Glance
        # takes and how Nova must launch it (nova_manifest). Absent for an
        # image-guest.sh image.
        if gpu or weights_owner or plain_volumes or profile.get("tee") != "SEV_SNP":
            raise BuildError("a Nova image's manifest is SEV-SNP, without GPU, weights or plain volumes")
        m["target"] = "nova"
        m["nova"] = nova
    return json.dumps(m, indent=2) + "\n"


def pack_weights_value(keys: dict):
    """The owner's weights key, whole, from the files ``read_weights_pack``
    found beside the volume: ``weights.key``, or the XOR of
    ``weights.held`` and ``weights.kept``; None when the kept share is not
    there (the owner kept it elsewhere), whose key is then not committed."""
    if "weights.key" in keys:
        return Path(keys["weights.key"]).read_bytes()
    if "weights.held" in keys and "weights.kept" in keys:
        def unb64u(p):
            text = Path(p).read_text(encoding="ascii").strip()
            return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
        held, kept = unb64u(keys["weights.held"]), unb64u(keys["weights.kept"])
        return bytes(a ^ b for a, b in zip(held, kept))
    return None


def b64u(raw: bytes) -> str:
    """The encoding of a share: urlsafe base64, padding stripped."""
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def split_key(secret: bytes, held: bytes | None = None) -> tuple[str, str]:
    """2-of-2 XOR split, as `occam-secret split` does it; returns the file
    texts (base64url + newline) of held (→ oCCAM) and kept (→ customer)."""
    if not secret:
        raise BuildError("refusing to split an empty secret")
    if held is None:
        held = secrets.token_bytes(len(secret))
    if len(held) != len(secret):
        raise BuildError("held share and secret differ in length")
    kept = bytes(a ^ b for a, b in zip(secret, held))
    if bytes(a ^ b for a, b in zip(held, kept)) != secret:
        raise BuildError("internal error: shares do not recombine")
    return b64u(held) + "\n", b64u(kept) + "\n"


def reduce_fstab(text: str) -> tuple[str, list[str]]:
    """Drop every line that mounts a block device of the customer's disk -
    LABEL=, UUID=, PARTUUID=, PARTLABEL= or /dev/… - which no longer exists:
    the root is the overlay /init mounts, and there is no ESP. Comments,
    blank lines and pseudo filesystems (tmpfs, a swap file…) are kept."""
    kept, dropped = [], []
    for line in text.splitlines():
        fields = line.split()
        if fields and not fields[0].startswith("#") and (
                re.match(r"(LABEL|UUID|PARTUUID|PARTLABEL)=", fields[0]) or fields[0].startswith("/dev/")):
            dropped.append(line)
            kept.append("# removed by occam-image: " + line)
        else:
            kept.append(line)
    return "\n".join(kept) + ("\n" if kept else ""), dropped


def _version_key(v: str):
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", v)]


def select_kernel(boot_names, module_dirs, wanted=None) -> str:
    """The newest vmlinuz-<ver> of /boot that has /lib/modules/<ver>, or `wanted`."""
    versions = sorted({n[len("vmlinuz-"):] for n in boot_names
                       if n.startswith("vmlinuz-") and not n.endswith((".old", ".bak"))},
                      key=_version_key)
    if wanted:
        if wanted not in versions:
            raise BuildError(f"--kernel-version {wanted}: no /boot/vmlinuz-{wanted} in the image "
                             f"(found: {', '.join(versions) or 'none'})")
        if wanted not in module_dirs:
            raise BuildError(f"--kernel-version {wanted}: no /lib/modules/{wanted} in the image")
        return wanted
    usable = [v for v in versions if v in module_dirs]
    if not usable:
        raise BuildError(f"no kernel with its modules in the image (vmlinuz: {versions}, "
                         f"modules: {sorted(module_dirs)})")
    return usable[-1]


def _modname(name: str) -> str:
    base = name.rsplit("/", 1)[-1]
    for suffix in (".zst", ".xz", ".gz"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
    if base.endswith(".ko"):
        base = base[:-3]
    return base.replace("-", "_")


def builtin_modules(modules_builtin_text: str) -> set[str]:
    return {_modname(line.strip()) for line in modules_builtin_text.splitlines() if line.strip()}


def modules_to_resolve(tee: str, builtin: set[str]) -> list[str]:
    if tee not in TEE_MODULES:
        raise BuildError(f"TEE {tee!r} has no module list")
    return [m for m in TEE_MODULES[tee] + BASE_MODULES if _modname(m) not in builtin]


def missing_modules(wanted, modules_dep_text: str) -> list[str]:
    """The wanted modules that no line of modules.dep provides, by name."""
    present = {_modname(line.split(":", 1)[0].strip())
               for line in modules_dep_text.splitlines() if ":" in line}
    return [m for m in wanted if _modname(m) not in present]


def modules_extra_package(kver: str) -> str:
    """Ubuntu's package for the modules its cloud kernel leaves out, for the
    image's exact kernel. On 24.04 the cloud image installs linux-modules
    only, and sev_guest lives in linux-modules-extra (as on
    6.8.0-142-generic)."""
    if not re.fullmatch(r"[0-9][0-9A-Za-z.+~-]*", kver):
        raise BuildError(f"kernel version {kver!r} does not name a package")
    return f"linux-modules-extra-{kver}"


def parse_show_depends(text: str) -> list[str]:
    """insmod paths of `modprobe --show-depends`, in order; `builtin` lines skipped."""
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "insmod":
            out.append(parts[1])
    return out


def module_file_name(path: str) -> str:
    base = path.rsplit("/", 1)[-1]
    for suffix in (".zst", ".xz", ".gz"):
        if base.endswith(suffix):
            return base[: -len(suffix)]
    return base


def parse_sfdisk_json(text: str) -> list[dict]:
    """Partitions of `sfdisk -J <raw>`: node, start and size in bytes."""
    try:
        table = json.loads(text)["partitiontable"]
    except (ValueError, KeyError) as e:
        raise BuildError(f"sfdisk -J printed no partition table: {e}") from e
    sector = int(table.get("sectorsize", 512))
    return [{"node": p["node"], "offset": int(p["start"]) * sector, "size": int(p["size"]) * sector}
            for p in table.get("partitions", [])]


def parse_blkid_export(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def choose_root_partition(parts: list[dict]) -> dict:
    """The partition labelled cloudimg-rootfs, else the largest ext4 one.
    Each part: node, size, and TYPE/LABEL from blkid (absent when unprobed)."""
    labelled = [p for p in parts if p.get("LABEL") == "cloudimg-rootfs"]
    if len(labelled) > 1:
        raise BuildError("two partitions are labelled cloudimg-rootfs: "
                         + ", ".join(p["node"] for p in labelled))
    if labelled:
        return labelled[0]
    ext4 = [p for p in parts if p.get("TYPE") == "ext4"]
    if not ext4:
        raise BuildError("no partition labelled cloudimg-rootfs and no ext4 partition: "
                         + ", ".join(f"{p['node']} ({p.get('TYPE', '?')})" for p in parts))
    ext4.sort(key=lambda p: p["size"], reverse=True)
    if len(ext4) > 1 and ext4[0]["size"] == ext4[1]["size"]:
        raise BuildError(f"two ext4 partitions of the same size ({ext4[0]['node']}, {ext4[1]['node']}): "
                         "label the root cloudimg-rootfs")
    return ext4[0]


def render_debugfs_script(paths) -> str:
    """One `sif` per inode field per path, then the superblock fields."""
    lines = []
    seen = set()
    for p in paths:
        if p in seen:
            continue
        seen.add(p)
        if '"' in p or "\n" in p:
            raise BuildError(f"path {p!r} cannot be quoted for debugfs")
        for f in DEBUGFS_INODE_FIELDS:
            lines.append(f'sif "{p}" {f} 0')
    for f in DEBUGFS_SUPER_FIELDS:
        lines.append(f"ssv {f} 0")
    return "\n".join(lines) + "\n"


def debugfs_errors(stderr: str) -> list[str]:
    return sorted({ln for ln in stderr.splitlines()
                   if re.search(r"invalid field|unknown|not found", ln, re.IGNORECASE)})


def parse_verity_root_hash(output: str) -> str:
    m = re.search(r"Root hash:\s*([0-9a-f]{64})\b", output)
    if not m:
        raise BuildError(f"veritysetup printed no root hash:\n{output}")
    return m.group(1)


def parse_ldd(text: str) -> list[str]:
    """Libraries of `ldd`: `x => /path (…)` and the loader's bare `/path (…)`."""
    libs = []
    for line in text.splitlines():
        line = line.strip()
        m = re.search(r"=>\s*(/\S+)", line)
        if m:
            libs.append(m.group(1))
        elif line.startswith("/"):
            libs.append(line.split()[0])
    return sorted(set(libs))


def fs_geometry(file_sizes, n_dirs: int, n_other: int) -> tuple[int, int]:
    """(size of F in bytes, inode count) for mkfs.ext4 -d of a tree.
    UNVERIFIED: the headroom (12 % + 64 MiB, 256-byte inodes, 10 % spare
    inodes) is a guess; a too-small F fails mkfs loudly, never silently."""
    data = sum(-(-s // BLOCK) * BLOCK for s in file_sizes) + n_dirs * BLOCK
    inodes = len(file_sizes) + n_dirs + n_other
    inode_count = inodes + inodes // 10 + 4096
    raw = data + inode_count * 256
    size = int(raw * 1.12) + 64 * MIB
    return -(-size // MIB) * MIB, inode_count


def add_system_account(passwd: str, group: str, shadow: str, gshadow: str | None,
                       user="occam", grp="occamgrp", home="/var/lib/occam"):
    """occam:occamgrp as `useradd --system` makes it (postinst), written
    directly so no date lands in shadow: the highest id free for both under
    1000. Returns (passwd, group, shadow, gshadow, uid, gid, created)."""
    def ids(text, col):
        out = {}
        for ln in text.splitlines():
            f = ln.split(":")
            if len(f) > col and f[col].isdigit():
                out[f[0]] = int(f[col])
        return out
    users, groups = ids(passwd, 2), ids(group, 2)
    if user in users and grp in groups:
        return passwd, group, shadow, gshadow, users[user], groups[grp], False
    if user in users or grp in groups:
        raise BuildError(f"the image has {user!r} or {grp!r} but not both; refusing to guess")
    used = set(users.values()) | set(groups.values())
    free = next((i for i in range(999, 99, -1) if i not in used), None)
    if free is None:
        raise BuildError("no system id free under 1000 for the occam account")

    def add(text, line):
        return text + ("" if text.endswith("\n") or not text else "\n") + line + "\n"
    passwd = add(passwd, f"{user}:x:{free}:{free}:oCCAM agent:{home}:/usr/sbin/nologin")
    group = add(group, f"{grp}:x:{free}:")
    shadow = add(shadow, f"{user}:!:::::::")
    if gshadow is not None:
        gshadow = add(gshadow, f"{grp}:!::")
    return passwd, group, shadow, gshadow, free, free, True


# ====================================================================== staging changes

class Changes:
    """Writes into the staging tree, and keeps it reproducible: every file or
    directory created or rewritten gets mtime 0, and every existing directory
    it touches gets its original times back. Records each change for the
    manifest."""

    def __init__(self, root: Path):
        self.root = root
        self.saved: dict[Path, tuple[int, int]] = {}
        self.new: list[Path] = []
        self.list: list[str] = []

    def p(self, rel: str) -> Path:
        return self.root / rel.lstrip("/")

    def _remember(self, path: Path):
        d = path.parent
        while True:
            if d.exists() and d not in self.saved:
                st = d.stat()
                self.saved[d] = (st.st_atime_ns, st.st_mtime_ns)
            if d == self.root or self.root not in d.parents:
                break
            d = d.parent

    def mkdir(self, rel, mode=0o755, uid=0, gid=0):
        path = self.p(rel)
        missing = []
        d = path
        while not d.exists():
            missing.append(d)
            d = d.parent
        self._remember(missing[-1] if missing else path)
        for d in reversed(missing):
            d.mkdir(mode=mode)
            os.chmod(d, mode)
            _chown(d, uid, gid)
            self.new.append(d)
        return path

    def write(self, rel, data, mode=0o644, uid=0, gid=0, note=None):
        path = self.p(rel)
        self.mkdir(posixpath.dirname(rel))
        self._remember(path)
        if isinstance(data, str):
            data = data.encode()
        existed = path.exists() or path.is_symlink()
        if path.is_symlink():
            path.unlink()
        if existed and not path.is_symlink() and path.exists():
            # Rewrite in place: owner and mode are the image's own.
            with open(path, "r+b") as f:
                f.truncate(0)
                f.write(data)
        else:
            with open(path, "wb") as f:
                f.write(data)
            os.chmod(path, mode)
            _chown(path, uid, gid)
        self.new.append(path)
        if note:
            self.list.append(note)
        return path

    def copy(self, rel, src, mode=0o755, uid=0, gid=0, note=None):
        with open(src, "rb") as f:
            return self.write(rel, f.read(), mode=mode, uid=uid, gid=gid, note=note)

    def symlink(self, rel, target, note=None):
        path = self.p(rel)
        self.mkdir(posixpath.dirname(rel))
        self._remember(path)
        if path.is_symlink() or path.exists():
            path.unlink()
        os.symlink(target, path)
        self.new.append(path)
        if note:
            self.list.append(note)

    def finish(self):
        for path in self.new:
            if path.exists() or path.is_symlink():
                zero_times(path)
        for d, (a, m) in self.saved.items():
            if d.exists() and d not in self.new:
                os.utime(d, ns=(a, m))


def _chown(path, uid, gid):
    if hasattr(os, "chown"):
        os.chown(path, uid, gid, follow_symlinks=False)


def clamp_build_mtimes(root: Path, since_ns: int) -> int:
    """mtime 0 for every path under `root` (root included, links themselves)
    whose mtime is at or after `since_ns`, the start of this build: what the
    builder made or touched outside `Changes` - depmod's modules.* and the
    directories it rewrote, a directory an extraction added entries to.
    The customer's own times, all earlier, are kept. Returns the count.

    Without it two builds of one image give the same id and
    initrd and two root hashes: those times are the build's clock."""
    n = 0
    for dirpath, dirnames, filenames in os.walk(root):
        for name in [None] + dirnames + filenames:
            path = dirpath if name is None else os.path.join(dirpath, name)
            if name is not None and name in dirnames and not os.path.islink(path):
                continue  # a real directory: os.walk visits it as its own dirpath
            st = os.lstat(path)
            if st.st_mtime_ns >= since_ns:
                zero_times(path)
                n += 1
    return n


def zero_times(path) -> None:
    """atime and mtime to the epoch, on the link itself where the OS can."""
    if os.utime in os.supports_follow_symlinks:
        os.utime(path, ns=(0, 0), follow_symlinks=False)
    elif not os.path.islink(path):
        os.utime(path, ns=(0, 0))


# ====================================================================== pipeline

def load_profile(path: Path) -> tuple[bytes, dict]:
    raw = path.read_bytes()
    try:
        prof = json.loads(raw)
    except ValueError as e:
        raise BuildError(f"--profile {path}: not JSON: {e}") from e
    if not isinstance(prof, dict) or prof.get("version") != 1:
        raise BuildError(f"--profile {path}: not a version-1 launch profile")
    if prof.get("tee") not in ("SEV_SNP", "TDX"):
        raise BuildError(f"--profile {path}: tee {prof.get('tee')!r} is neither SEV_SNP nor TDX")
    if not isinstance(prof.get("vcpus"), int) or prof["vcpus"] < 1:
        raise BuildError(f"--profile {path}: vcpus must be a positive integer")
    # A profile's GPUs, when it names any (absent: none); before the
    # TDX device list, which a GPU profile extends.
    try:
        gpu_of(prof)
    except BuildError as e:
        raise BuildError(f"--profile {path}: {e}") from None
    if not re.fullmatch(r"[0-9a-f]{64}", str((prof.get("ovmf") or {}).get("sha256", ""))):
        raise BuildError(f"--profile {path}: ovmf.sha256 must be 64 lowercase hex characters")
    if prof["tee"] == "SEV_SNP":
        problem = snp_cpu_problem(prof.get("snp") or {})
        if problem:
            raise BuildError(f"--profile {path}: {problem}")
    if prof["tee"] == "TDX":
        try:
            tdx_launch.parse_memory(str(prof.get("memory", "")))
        except ValueError as e:
            raise BuildError(f"--profile {path}: {e}") from e
        acpi = (prof.get("tdx") or {}).get("acpi") or {}
        for k in tdx_launch.ACPI_ORDER:
            if not re.fullmatch(r"[0-9a-f]{96}", str(acpi.get(k, ""))):
                raise BuildError(f"--profile {path}: tdx.acpi.{k} must be the blob's SHA-384, "
                                 "96 lowercase hex (generated on the TDX host by its operator)")
        # the digests must be those of an image's launch, the
        # enrolment credential's drive included, or the expected measurement
        # is one no launch of this image gives.
        problem = tdx_launch.image_launch_problem(prof)
        if problem:
            raise BuildError(f"--profile {path}: {problem}")
        problem = acpi_blob_problem(path, prof)
        if problem:
            raise BuildError(f"--profile {path}: {problem}")
    return raw, prof


# The ACPI blobs a TDX profile is published with (XCHECK-1), by tdx.acpi key:
# <the profile's directory>/acpi/<name>/, the names of tdx-acpi-tables.sh.
ACPI_BLOB_FILES = {"table_loader": "table-loader.bin", "rsdp": "rsdp.bin", "tables": "acpi-tables.bin"}


def acpi_blob_problem(path: Path, prof: dict) -> str | None:
    """A TDX profile may be published with its ACPI blobs beside it; when it
    is, all three are there and each hashes to its ``tdx.acpi`` digest, the
    digests being the authority. None when there are none, as before."""
    d = path.parent / "acpi" / str(prof.get("name", ""))
    if not d.is_dir():
        return None
    missing = [n for n in ACPI_BLOB_FILES.values() if not (d / n).is_file()]
    if missing:
        return f"{d} holds the ACPI blobs but not {', '.join(missing)}"
    acpi = (prof.get("tdx") or {}).get("acpi") or {}
    bad = [n for k, n in ACPI_BLOB_FILES.items() if hashlib.sha384((d / n).read_bytes()).hexdigest() != acpi.get(k)]
    if bad:
        return f"{d}: {', '.join(bad)} not the blob(s) the profile's tdx.acpi digests name"
    return None


def tdx_expected(prof: dict, fw: bytes, kernel: bytes, initrd_sha384_hex: str, cmdline: str) -> dict:
    """The TD measurement of a TDX image and what it is made of. MRTD, TD HOB
    and CFV from the firmware; RTMR0 from the profile's memory and ACPI
    digests (empty variable store); RTMR1 from the kernel; RTMR2 from the
    command line and the initrd."""
    acpi = {k: bytes.fromhex(prof["tdx"]["acpi"][k]) for k in tdx_launch.ACPI_ORDER}
    kernel_auth = tdx_image.authenticode_sha384(kernel)
    regs = tdx_launch.registers_from_firmware(
        fw, memory=prof["memory"], acpi_sha384=acpi, kernel_authenticode=kernel_auth,
        initrd_sha384=bytes.fromhex(initrd_sha384_hex), cmdline=cmdline)
    return {
        "measurement": tdx_measurement.td_measurement(regs["mrtd"], regs["rtmr0"], regs["rtmr1"], regs["rtmr2"]),
        "registers": {k: v.hex() for k, v in regs.items()},
        "kernel_authenticode_sha384": kernel_auth.hex(),
        "initrd_sha384": initrd_sha384_hex,
    }


def snp_cpu_problem(snp: dict) -> str | None:
    """An SEV-SNP profile names its vCPUs' signature once: ``vcpu_type``,
    QEMU's -cpu model, or ``vcpu_sig``, CPUID leaf 1
    EAX as an integer, for a launcher that runs ``-cpu host`` (Nova's
    host-passthrough): the save areas carry the host's own signature, which
    no model name gives. None when it does."""
    vt, sig = snp.get("vcpu_type"), snp.get("vcpu_sig")
    if (vt is None) == (sig is None):
        return "an SEV_SNP profile needs exactly one of snp.vcpu_type and snp.vcpu_sig"
    if vt is not None and not (isinstance(vt, str) and vt):
        return "snp.vcpu_type must be QEMU's -cpu model, a non-empty string"
    if sig is not None and (not isinstance(sig, int) or isinstance(sig, bool) or not 0 < sig < 2 ** 32):
        return "snp.vcpu_sig must be CPUID leaf 1 EAX, an integer from 1 to 2^32 - 1"
    return None


def snp_vcpu_option(snp: dict) -> str:
    """sev-snp-measure's option for the profile's vCPU signature. Its twin
    is the SDK's occam.image.snp_vcpu_option (the SDK runs sev-snp-measure
    itself in `verify`): change both."""
    if snp.get("vcpu_sig") is not None:
        return f"--vcpu-sig={int(snp['vcpu_sig'])}"
    return f"--vcpu-type={snp['vcpu_type']}"


def snp_measure_cmd(prof: dict, ovmf, kernel, initrd, cmdline) -> list[str]:
    snp = prof["snp"]
    cmd = ["sev-snp-measure", "--mode", "snp", f"--vcpus={prof['vcpus']}",
           snp_vcpu_option(snp), f"--ovmf={ovmf}",
           f"--kernel={kernel}", f"--initrd={initrd}", f"--append={cmdline}",
           "--output-format=hex"]
    feats = snp.get("sev_features", 1)
    if feats != 1:
        # The validated launches rely on the default 0x1.
        # UNVERIFIED: the option name --guest-features in sev-snp-measure 0.0.13.
        cmd.insert(-1, f"--guest-features={hex(int(feats))}")
    return cmd


class Mounts:
    """Loops, mounts and mappers to undo, in reverse order, whatever happens."""

    def __init__(self, runner):
        self.runner = runner
        self.undo: list[tuple[str, list[str]]] = []

    def push(self, what, cmd):
        self.undo.append((what, cmd))

    def pop_named(self, what):
        for i in range(len(self.undo) - 1, -1, -1):
            if self.undo[i][0] == what:
                _, cmd = self.undo.pop(i)
                self.runner.run(cmd, f"release {what}")
                return

    def close_all(self):
        while self.undo:
            what, cmd = self.undo.pop()
            try:
                self.runner.run(cmd, f"release {what}")
            except BuildError as e:
                log(f"  WARNING: could not release {what}: {e}")


def boot_partition(fstab_text: str, parts: list[dict]) -> dict | None:
    """The partition the image's own /etc/fstab mounts on /boot, matched by
    LABEL= or UUID= against blkid's probe; None when /boot is not separate.

    Ubuntu 24.04's current cloud image has one (ext4, label BOOT, partition
    16): its kernels live there and only their modules
    in the root, so a build reading the root alone finds modules and no vmlinuz."""
    for line in fstab_text.splitlines():
        f = line.split()
        if len(f) < 2 or f[0].startswith("#") or f[1] != "/boot":
            continue
        spec = f[0]
        for p in parts:
            if spec.startswith("LABEL=") and p.get("LABEL") == spec[6:]:
                return p
            if spec.startswith("UUID=") and p.get("UUID", "").lower() == spec[5:].lower():
                return p
        raise BuildError(f"/etc/fstab mounts {spec} on /boot and no partition of the image matches it")
    return None


def find_root_partition(runner, mounts, raw: Path) -> tuple[str, list[dict]]:
    step("Root partition")
    parts = parse_sfdisk_json(runner.run(["sfdisk", "-J", str(raw)], "read the partition table"))
    if not parts:
        raise BuildError("the image has no partition table entries")
    chosen_loop = None
    for p in parts:
        loop = runner.run(["losetup", "--find", "--show", "--read-only",
                           "--offset", str(p["offset"]), "--sizelimit", str(p["size"]), str(raw)],
                          f"loop device for {p['node']}").strip()
        mounts.push(f"loop {loop}", ["losetup", "-d", loop])
        p["loop"] = loop
        try:
            p.update(parse_blkid_export(runner.run(["blkid", "-p", "-o", "export", loop],
                                                   f"probe {p['node']}")))
        except BuildError:
            pass  # blkid exits 2 on a partition with no filesystem (BIOS boot)
        log(f"  {p['node']}: {p['size']} bytes, {p.get('TYPE', '-')}, label {p.get('LABEL', '-')}")
    chosen = choose_root_partition(parts)
    chosen_loop = chosen["loop"]
    log(f"  root: {chosen['node']} ({chosen_loop})")
    return chosen_loop, parts


def tree_inventory(root: Path):
    sizes, dirs, other, seen = [], 0, 0, set()
    rel_paths = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames.sort()
        dirs += 1
        rel_dir = "/" + os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel_dir = "/" if rel_dir == "/." else rel_dir
        rel_paths.append(rel_dir)
        for name in sorted(filenames) + [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]:
            full = os.path.join(dirpath, name)
            rel_paths.append((rel_dir.rstrip("/") + "/" + name))
            st = os.lstat(full)
            if (st.st_dev, st.st_ino) in seen:
                continue
            seen.add((st.st_dev, st.st_ino))
            if os.path.isfile(full) and not os.path.islink(full):
                sizes.append(st.st_size)
            else:
                other += 1
    return sizes, dirs, other, rel_paths


def apply_changes(stage: Path, *, image_id, tee, cp, region, tenant, ca_cert, agent, net="dhcp",
                  app_secrets=(), share_releaser=None, gpu=None, weights=None, customer=False,
                  commitments=None, plain_volumes=(), okms=None, target=None, split_signer=None) -> list[str]:
    # weights: {root_hash, fs_size, cpu_dev} of the volume its model
    # owner sealed, opened read-only against that pin; None for the empty
    # volume of a GPU image without --weights-image, or no volume.
    step("Changes to the root")
    if weights is not None:
        # The owner's volume is opened in the running system with cryptsetup
        # and veritysetup (Ubuntu's cryptsetup-bin carries both); never
        # formatted, so no mke2fs.
        missing = [t for t in ("cryptsetup", "veritysetup")
                   if not any(os.path.lexists(stage / d / t) for d in ("usr/sbin", "usr/bin", "sbin", "bin"))]
        if missing:
            raise BuildError(f"this image opens its model owner's weights volume in the running system with "
                             f"cryptsetup and veritysetup, and the image has no {' nor '.join(missing)}: install "
                             "cryptsetup-bin in the QCOW2")
    elif gpu:
        # The weights volume is opened in the running system (open-weights.sh),
        # where the initramfs's cryptsetup and mke2fs no longer are: the
        # customer's root must carry its own, or every boot would stop there.
        missing = [t for t in ("cryptsetup", "mke2fs")
                   if not any(os.path.lexists(stage / d / t) for d in ("usr/sbin", "usr/bin", "sbin", "bin"))]
        if missing:
            raise BuildError(f"a GPU image opens its weights volume in the running system with cryptsetup and "
                             f"mke2fs, and the image has no {' nor '.join(missing)}: install cryptsetup-bin and "
                             "e2fsprogs in the QCOW2")
    if plain_volumes:
        # A plain volume is formatted and mounted in the running system.
        missing = [t for t in ("mke2fs", "blkid", "mountpoint", "stat")
                   if not any(os.path.lexists(stage / d / t) for d in ("usr/sbin", "usr/bin", "sbin", "bin"))]
        if missing:
            raise BuildError(f"an image with a plain volume formats and mounts it in the running system, and the "
                             f"image has no {' nor '.join(missing)}: install e2fsprogs, util-linux and coreutils in the QCOW2")
        if not all(v.follow for v in plain_volumes):
            have = mount_package_version(stage)
            if have is not None and have < PLAIN_NOSYMFOLLOW_UTIL_LINUX:
                raise BuildError(f"a plain volume is mounted nosymfollow, which the QCOW2's mount "
                                 f"{have[0]}.{have[1]} does not know (util-linux "
                                 f"{PLAIN_NOSYMFOLLOW_UTIL_LINUX[0]}.{PLAIN_NOSYMFOLLOW_UTIL_LINUX[1]} and Linux 5.10, "
                                 f"Ubuntu 24.04): use a newer base, or end the volume with :{PLAIN_FOLLOW_OPTION}")
        for path in (v.path for v in plain_volumes):
            at = stage / path.lstrip("/")
            if os.path.lexists(at) and (os.path.islink(at) or not os.path.isdir(at) or os.listdir(at)):
                raise BuildError(f"--plain-volume: {path} exists in the QCOW2 and is not an empty directory: the "
                                 "volume would hide what the image holds there")
            parent = at.parent
            while parent != stage:
                if os.path.islink(parent):
                    raise BuildError(f"--plain-volume: {path} passes through a symbolic link of the QCOW2")
                parent = parent.parent
    ch = Changes(stage)
    fstab = ch.p("/etc/fstab")
    if fstab.exists():
        new, dropped = reduce_fstab(fstab.read_text())
        ch.write("/etc/fstab", new, note=f"/etc/fstab reduced: {len(dropped)} block-device line(s) removed")
    ch.write("/etc/growroot-disabled", "", note="/etc/growroot-disabled created (cloud-initramfs-growroot)")
    if ch.p("/etc/cloud").is_dir():
        ch.write("/etc/cloud/cloud.cfg.d/99-occam-image.cfg", CLOUD_CFG_DROPIN,
                 note="cloud-init growpart and resize_rootfs disabled")
    conf = ch.p("/etc/initramfs-tools/update-initramfs.conf")
    if conf.exists():
        text = conf.read_text()
        new = re.sub(r"(?m)^update_initramfs=.*$", "update_initramfs=no", text)
        if "update_initramfs=no" not in new:
            new += "update_initramfs=no\n"
        ch.write("/etc/initramfs-tools/update-initramfs.conf", new,
                 note="update-initramfs disabled (update_initramfs=no)")
    # cloud-init would run, as root and after switch_root, the user-data
    # and metadata the HOST serves (a NoCloud drive, 169.254.169.254): an SSH
    # key, a password, a runcmd, in a VM the measurement says is the
    # customer's. A confidential VM takes no
    # configuration from its host; the customer's belongs in the QCOW2.
    ch.write("/etc/cloud/cloud-init.disabled",
             "Written by occam-image: a confidential VM takes no user-data or metadata from its host.\n",
             note="cloud-init disabled (/etc/cloud/cloud-init.disabled): the host's user-data is not run")
    # The consoles are the host's: a login prompt there is a way in for
    # whoever holds the host, with any password the customer's image has.
    for unit in ("serial-getty@ttyS0.service", "getty@tty1.service"):
        ch.symlink(f"/etc/systemd/system/{unit}", "/dev/null")
    ch.list.append("login consoles masked (serial-getty@ttyS0, getty@tty1): the console is the host's")
    ch.write("/etc/systemd/journald.conf.d/10-occam-image.conf", JOURNALD_DROPIN,
             note="journald forwards notices to the serial console")
    ch.write("/etc/systemd/network/10-occam-image.network", render_networkd(net),
             note=f"/etc/systemd/network/10-occam-image.network written ({net.split(':', 1)[0]}, as the initramfs)")
    ch.write("/etc/apt/preferences.d/occam-image-no-kernel", APT_NO_KERNEL,
             note="kernel packages pinned away (/etc/apt/preferences.d/occam-image-no-kernel)")

    files = {n: ch.p(f"/etc/{n}") for n in ("passwd", "group", "shadow", "gshadow")}
    for n in ("passwd", "group", "shadow"):
        if not files[n].exists():
            raise BuildError(f"the image has no /etc/{n}")
    gsh = files["gshadow"].read_text() if files["gshadow"].exists() else None
    pw, gr, sh, gs, uid, gid, created = add_system_account(
        files["passwd"].read_text(), files["group"].read_text(), files["shadow"].read_text(), gsh)
    if created:
        ch.write("/etc/passwd", pw)
        ch.write("/etc/group", gr)
        ch.write("/etc/shadow", sh)
        if gs is not None:
            ch.write("/etc/gshadow", gs)
        ch.list.append(f"account occam:occamgrp added ({uid}:{gid}, nologin)")
    ch.mkdir("/var/lib/occam", mode=0o750, uid=uid, gid=gid)
    ch.mkdir("/etc/occam", mode=0o750, uid=uid, gid=gid)

    ch.copy("/usr/bin/occam-agent", agent, mode=0o755, note="/usr/bin/occam-agent installed")
    ch.write("/etc/systemd/system/occam-agent.service", AGENT_UNIT,
             note="occam-agent.service installed and enabled")
    ch.symlink("/etc/systemd/system/multi-user.target.wants/occam-agent.service",
               "/etc/systemd/system/occam-agent.service")
    secrets_note = (f" (application secrets for the running agent: "
                    f"{', '.join(app_secret_name(image_id, n) + ('?' if o else '') for n, _, o in app_secrets)})"
                    if app_secrets else "")
    ch.write("/etc/occam/agent.env",
             render_agent_env(image_id=image_id, tee=tee, cp=cp, region=region, tenant=tenant,
                              has_ca=ca_cert is not None, app_secrets=app_secrets, share_releaser=share_releaser,
                              gpu=gpu, weights=weights is not None, customer=customer,
                              commitments=commitments, okms=okms, target=target,
                              split_signer=split_signer),
             mode=0o640, uid=0, gid=gid, note="/etc/occam/agent.env written" + secrets_note)
    if gpu or weights is not None:
        # The agent's NVML nodes by a drop-in (AGENT_UNIT is not
        # edited), and the opener of the weights volume, started whenever the
        # agent writes the weights key. In this order for a GPU image.
        if gpu:
            ch.write(GPU_DROPIN_PATH, render_gpu_dropin(gpu["count"]),
                     note=f"{GPU_DROPIN_PATH} written: the agent may open /dev/nvidiactl and "
                          f"/dev/nvidia0 to /dev/nvidia{gpu['count'] - 1}")
            ch.write(GPU_ORDER_DROPIN_PATH, GPU_ORDER_DROPIN,
                     note=f"{GPU_ORDER_DROPIN_PATH} written: the agent starts after nvidia-persistenced")
            ch.write(PERSISTENCED_DROPIN_PATH, PERSISTENCED_DROPIN,
                     note=f"{PERSISTENCED_DROPIN_PATH} written: nvidia-persistenced loads the nvidia module "
                          "first and is restarted on failure")
        if weights is None:
            ch.write(WEIGHTS_SCRIPT_PATH, WEIGHTS_OPEN_SCRIPT, mode=0o755,
                     note=f"{WEIGHTS_SCRIPT_PATH} installed: opens the weights volume ({WEIGHTS_DEVICE})")
        else:
            # The owner's volume, opened read-only against the pin.
            ch.write(WEIGHTS_SCRIPT_PATH, WEIGHTS_OWNER_OPEN_SCRIPT, mode=0o755,
                     note=f"{WEIGHTS_SCRIPT_PATH} installed: opens the model owner's weights volume "
                          f"({WEIGHTS_DEVICE}) read-only, LUKS2 then dm-verity, never formats it")
            ch.write(WEIGHTS_ENV_PATH, render_weights_env(weights["root_hash"], int(weights["fs_size"])),
                     mode=0o644, note=f"{WEIGHTS_ENV_PATH} written: the weights volume pinned to verity root "
                                      f"{weights['root_hash']}"
                                      + (" (--weights-cpu-dev: development only, released on a CPU result)"
                                         if weights.get("cpu_dev") else ""))
        ch.write(WEIGHTS_UNIT_PATH, WEIGHTS_UNIT, note=f"{WEIGHTS_UNIT_PATH} installed")
        ch.write(WEIGHTS_PATH_UNIT_PATH, WEIGHTS_PATH_UNIT,
                 note=f"{WEIGHTS_PATH_UNIT_PATH} installed and enabled: started when the agent writes {WEIGHTS_KEY}")
        ch.symlink("/etc/systemd/system/multi-user.target.wants/occam-weights.path", WEIGHTS_PATH_UNIT_PATH)
        if gpu:
            # The root helper that sets the GPUs' ready state on the
            # agent's request, its path unit enabled.
            ch.write(GPU_READY_SCRIPT_PATH, GPU_READY_SCRIPT, mode=0o755,
                     note=f"{GPU_READY_SCRIPT_PATH} installed: sets the GPUs' ready state on the agent's request")
            ch.write(GPU_READY_UNIT_PATH, GPU_READY_UNIT, note=f"{GPU_READY_UNIT_PATH} installed")
            ch.write(GPU_READY_PATH_UNIT_PATH, GPU_READY_PATH_UNIT,
                     note=f"{GPU_READY_PATH_UNIT_PATH} installed and enabled: started when the agent asks")
            ch.symlink("/etc/systemd/system/multi-user.target.wants/occam-gpu-ready.path", GPU_READY_PATH_UNIT_PATH)
        ch.mkdir(WEIGHTS_MOUNT, mode=0o755)
        ch.list.append(f"{WEIGHTS_MOUNT} created: the weights volume's mount point")
    if plain_volumes:
        ch.write(PLAIN_SCRIPT_PATH, PLAIN_MOUNT_SCRIPT, mode=0o755,
                 note=f"{PLAIN_SCRIPT_PATH} installed: formats (first use) and mounts a plain volume")
        ch.write(PLAIN_UNIT_PATH, PLAIN_UNIT, note=f"{PLAIN_UNIT_PATH} installed")
        ch.write(PLAIN_CONF_PATH, render_plain_conf(plain_volumes), mode=0o644,
                 note=f"{PLAIN_CONF_PATH} written: " + ", ".join(f"{v.name} on {v.path}" for v in plain_volumes))
        if not all(v.follow for v in plain_volumes) and mount_package_version(stage) is None:
            ch.list.append("the version of the image's mount package could not be read: nosymfollow needs "
                           "util-linux 2.38, and a mount that does not know it leaves the volume unmounted")
        for v in plain_volumes:
            ch.symlink(f"/etc/systemd/system/multi-user.target.wants/occam-plain-volume@{v.name}.service",
                       PLAIN_UNIT_PATH)
            ch.mkdir(v.path, mode=0o755)
            ch.list.append(f"plain volume {v.name}: {v.path} created, mounted {plain_mount_options(v.follow)} "
                           f"from the disk of serial {PLAIN_SERIAL_PREFIX}{v.name}; NOT encrypted, NO integrity"
                           + ("; symbolic links FOLLOWED, as asked" if v.follow else ""))
    if ca_cert is not None:
        ch.copy("/etc/occam/ca.crt", ca_cert, mode=0o644, note="/etc/occam/ca.crt installed")
    ch.write("/etc/occam/image-id", image_id + "\n", note="/etc/occam/image-id written")
    ch.finish()
    for c in ch.list:
        log("  " + c)
    return ch.list


def build_root_fs(runner, stage: Path, fs_path: Path, ids: dict) -> int:
    step("Root filesystem F (mkfs.ext4 -d, reproducible)")
    sizes, n_dirs, n_other, rel_paths = tree_inventory(stage)
    fs_size, inodes = fs_geometry(sizes, n_dirs, n_other)
    log(f"  {len(sizes)} files, {n_dirs} directories, {n_other} other; F = {fs_size} bytes, {inodes} inodes")
    with open(fs_path, "wb") as f:
        f.truncate(fs_size)
    env = {"E2FSPROGS_FAKE_TIME": "1", "SOURCE_DATE_EPOCH": "0"}
    runner.run(["mkfs.ext4", "-q", "-F", "-b", str(BLOCK), "-N", str(inodes), "-d", str(stage),
                "-L", "occam-root", "-U", ids["fs_uuid"],
                "-E", f"hash_seed={ids['fs_hash_seed']},root_owner=0:0",
                "-O", "^has_journal", "-m", "0", str(fs_path)],
               "mkfs.ext4 of the root (is F large enough? see fs_geometry)", env=env)
    script = fs_path.with_suffix(".debugfs")
    script.write_text(render_debugfs_script(["/", "/lost+found"] + [p for p in rel_paths if p != "/"]))
    log(f"  debugfs: zeroing {', '.join(DEBUGFS_INODE_FIELDS)} on {len(rel_paths)} paths")
    try:
        proc = subprocess.run(["debugfs", "-w", "-f", str(script), str(fs_path)],
                              capture_output=True, env={**os.environ, **env}, check=True)
    except subprocess.CalledProcessError as e:
        raise BuildError(f"debugfs could not normalise the image's times:\n"
                         f"{e.stderr.decode(errors='replace')[-4000:]}") from e
    bad = debugfs_errors(proc.stderr.decode(errors="replace"))
    if bad:
        raise BuildError("debugfs refused some time fields:\n" + "\n".join(bad[:5]))
    script.unlink()
    return fs_size


def verity_format(runner, fs_path: Path, tree_path: Path, ids: dict) -> str:
    step("dm-verity hash tree T")
    out = runner.run(["veritysetup", "format", "--hash=sha256",
                      f"--data-block-size={BLOCK}", f"--hash-block-size={BLOCK}",
                      f"--salt={ids['verity_salt']}", f"--uuid={ids['verity_uuid']}",
                      str(fs_path), str(tree_path)], "veritysetup format")
    root_hash = parse_verity_root_hash(out)
    log(f"  root hash {root_hash}")
    return root_hash


def luks_root(runner, mounts, root_img: Path, key_file: Path, fs_path: Path, tree_path: Path,
              fs_size: int, root_hash: str, image_id: str, what: str = "root.img"):
    step(f"LUKS2 container {what} = LUKS(F ‖ T)")
    tree_size = tree_path.stat().st_size
    payload = -(-(fs_size + tree_size) // MIB) * MIB
    with open(root_img, "wb") as f:
        f.truncate(LUKS_HEADER_BYTES + payload)
    # pbkdf2 with 1000 iterations: the key is 64 random bytes, there is nothing
    # to stretch, and argon2 would need its memory inside the guest's initramfs.
    runner.run(["cryptsetup", "luksFormat", "--batch-mode", "--type", "luks2",
                "--cipher", "aes-xts-plain64", "--key-size", "512", "--hash", "sha256",
                "--sector-size", str(BLOCK), "--offset", str(LUKS_DATA_OFFSET_SECTORS),
                "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
                "--key-file", str(key_file), str(root_img)], f"cryptsetup luksFormat {what}")
    # A per-run suffix: /dev/mapper is the host's, and a run killed before
    # its `finally` (SIGKILL, OOM) leaves its mapper open there; the next
    # build of the same image must not collide with it.
    # Such a leftover is removed by hand: `dmsetup remove
    # occam-build-<id>-<suffix>` and `losetup -d`.
    mapper = f"occam-build-{image_id}-{secrets.token_hex(3)}"
    runner.run(["cryptsetup", "open", "--key-file", str(key_file), str(root_img), mapper],
               f"cryptsetup open {what}")
    mounts.push(f"mapper {mapper}", ["cryptsetup", "close", mapper])
    dev = f"/dev/mapper/{mapper}"
    avail = int(runner.run(["blockdev", "--getsize64", dev], "size of the opened root").strip())
    if avail < fs_size + tree_size:
        raise BuildError(f"the opened container holds {avail} bytes, F ‖ T is {fs_size + tree_size}")
    runner.run(["dd", f"if={fs_path}", f"of={dev}", "bs=4M", "conv=fsync,notrunc", "status=none"],
               "write F into the container")
    runner.run(["dd", f"if={tree_path}", f"of={dev}", "bs=4M", f"seek={fs_size}",
                "oflag=seek_bytes", "conv=fsync,notrunc", "status=none"],
               "write T after F")
    # What the guest will run, here first: the container decrypts to a root
    # whose hash tree at FS_SIZE verifies against the root hash.
    runner.run(["veritysetup", "verify", dev, dev, root_hash, f"--hash-offset={fs_size}"],
               "veritysetup verify through the container")
    mounts.pop_named(f"mapper {mapper}")
    log(f"  {what} {root_img.stat().st_size} bytes: header {LUKS_HEADER_BYTES}, F {fs_size}, T {tree_size}")


# A Nova image's root disk (section 3b). Nova launches no disk image that starts with a LUKS header:
# oslo.utils' format inspector refuses LUKS2 (Glance and Nova's image cache),
# Nova's deep inspection refuses a LUKS1 image declared raw, and once that is
# passed Nova's `qemu-img info` detects `luks` and refuses it as not the
# declared format (nova/virt/images.py), all observed on a Nova compute host.
# A raw disk image detected as GPT is admitted ("legacy whole disk"), and
# qemu-img reads it as raw. So root.img is a GPT disk whose ONE partition
# holds the LUKS2 container, built exactly as image-guest.sh's root.img is:
# the partition starts at sector 2048 (1 MiB), covers the container exactly,
# and 1 MiB follows it for the backup GPT. The disk and partition GUIDs come
# from the image id (derive_identifiers), the type is Linux filesystem data.
# The /init opens /dev/vda1 and refuses a disk with any other partition
# (image-init.sh, root-device).
NOVA_ROOT_CONTAINER = "root.luks"
GPT_SECTOR = 512
GPT_START_SECTOR = 2048
GPT_START_BYTES = GPT_START_SECTOR * GPT_SECTOR
GPT_TAIL_BYTES = MIB
GPT_BACKUP_SECTORS = 33          # the backup header and its 128-entry array
GPT_PART_TYPE = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"   # Linux filesystem data
LUKS_MAGIC = b"LUKS\xba\xbe"


def gpt_layout(container_bytes: int, ids: dict) -> dict:
    """The GPT of a Nova root disk holding a container of ``container_bytes``
    (a multiple of 1 MiB, as luks_root writes it)."""
    if container_bytes <= 0 or container_bytes % MIB:
        raise BuildError(f"the root container is {container_bytes} bytes, not a positive multiple of 1 MiB")
    total = GPT_START_BYTES + container_bytes + GPT_TAIL_BYTES
    return {"disk_bytes": total, "start": GPT_START_SECTOR, "size": container_bytes // GPT_SECTOR,
            "last_lba": total // GPT_SECTOR - GPT_BACKUP_SECTORS - 1,
            "type": GPT_PART_TYPE, "disk_guid": ids["gpt_disk_guid"].upper(),
            "part_guid": ids["gpt_part_guid"].upper()}


def sfdisk_script(layout: dict) -> str:
    return (f"label: gpt\nlabel-id: {layout['disk_guid']}\nunit: sectors\n"
            f"first-lba: {layout['start']}\nlast-lba: {layout['last_lba']}\n\n"
            f"start={layout['start']}, size={layout['size']}, type={layout['type']}, uuid={layout['part_guid']}\n")


def gpt_table_problem(sfdisk_json: str, layout: dict) -> str | None:
    """None when `sfdisk --json` of the disk reads back exactly ``layout``:
    a GPT, its disk GUID, one partition at its start, of its size, type and
    GUID. Else what differs."""
    try:
        pt = json.loads(sfdisk_json)["partitiontable"]
    except (ValueError, KeyError, TypeError):
        return "sfdisk --json gave no partition table"
    if not isinstance(pt, dict) or pt.get("label") != "gpt":
        return f"the label is {pt.get('label') if isinstance(pt, dict) else pt!r}, not gpt"
    if str(pt.get("id", "")).upper() != layout["disk_guid"]:
        return f"the disk GUID is {pt.get('id')!r}, not {layout['disk_guid']}"
    if pt.get("sectorsize", GPT_SECTOR) != GPT_SECTOR:
        return f"the sector size is {pt.get('sectorsize')!r}, not {GPT_SECTOR}"
    parts = pt.get("partitions")
    if not isinstance(parts, list) or len(parts) != 1:
        return f"{len(parts) if isinstance(parts, list) else 'no'} partitions, not exactly one"
    p = parts[0]
    for key, want in (("start", layout["start"]), ("size", layout["size"])):
        if p.get(key) != want:
            return f"the partition's {key} is {p.get(key)!r}, not {want}"
    if str(p.get("type", "")).upper() != layout["type"]:
        return f"the partition's type is {p.get('type')!r}, not {layout['type']}"
    if str(p.get("uuid", "")).upper() != layout["part_guid"]:
        return f"the partition's GUID is {p.get('uuid')!r}, not {layout['part_guid']}"
    return None


def copy_sparse(src: Path, dst: Path, offset: int, chunk: int = 4 * MIB) -> None:
    """``src`` into ``dst`` at ``offset``, without writing its zero chunks
    (dst is a sparse file of zeros there already), dst's size unchanged."""
    with open(src, "rb") as fi, open(dst, "r+b") as fo:
        pos = offset
        while True:
            buf = fi.read(chunk)
            if not buf:
                break
            if buf.count(0) != len(buf):
                fo.seek(pos)
                fo.write(buf)
            pos += len(buf)
        fo.flush()
        os.fsync(fo.fileno())


def gpt_wrap(runner, container: Path, disk: Path, ids: dict) -> dict:
    """``disk``: a GPT disk whose one partition is ``container``, read back
    before it is declared done."""
    step(f"GPT disk {disk.name}: one partition at sector {GPT_START_SECTOR} holding {container.name}")
    with open(container, "rb") as f:
        magic = f.read(len(LUKS_MAGIC))
    if magic != LUKS_MAGIC:
        raise BuildError(f"{container.name} does not start with a LUKS header")
    layout = gpt_layout(container.stat().st_size, ids)
    with open(disk, "wb") as f:
        f.truncate(layout["disk_bytes"])
    runner.run(["sfdisk", "--quiet", str(disk)], f"sfdisk {disk.name}",
               input_bytes=sfdisk_script(layout).encode())
    copy_sparse(container, disk, GPT_START_BYTES)
    problem = gpt_table_problem(runner.run(["sfdisk", "--json", str(disk)], f"sfdisk --json {disk.name}"), layout)
    if problem:
        raise BuildError(f"{disk.name}'s partition table read back wrong: {problem}")
    if disk.stat().st_size != layout["disk_bytes"]:
        raise BuildError(f"{disk.name} is {disk.stat().st_size} bytes, not {layout['disk_bytes']}")
    with open(disk, "rb") as f:
        f.seek(GPT_SECTOR)
        efi = f.read(8)
        f.seek(GPT_START_BYTES)
        head = f.read(len(LUKS_MAGIC))
    if efi != b"EFI PART" or head != LUKS_MAGIC:
        raise BuildError(f"{disk.name}: no GPT header at sector 1 or no LUKS header at its partition's start")
    log(f"  {disk.name} {layout['disk_bytes']} bytes: GPT {layout['disk_guid']}, partition 1 at sector "
        f"{layout['start']}, {layout['size']} sectors, {layout['part_guid']}")
    return layout


def carry(runner, initrd: Path, binary: str, target: str):
    dst = initrd / target.lstrip("/")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(binary, dst)
    os.chmod(dst, 0o755)
    try:
        out = runner.run(["ldd", binary], f"libraries of {binary}")
    except BuildError:
        return  # static: ldd says "not a dynamic executable" and exits 1
    for lib in parse_ldd(out):
        ld = initrd / lib.lstrip("/")
        if not ld.exists():
            ld.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(lib, ld)  # follows symlinks, like cp -L


# apt's own lines when the package is not in the indexes it read (apt 2.x,
# `apt-get download` of a name the snapshot lacks).
APT_PACKAGE_ABSENT = ("Unable to locate package", "has no installation candidate",
                      "Can't find a source to download version", "No packages found")
# apt's lines when the snapshot could not be reached or answered with a fault
# (`Connection timed out` to snapshot.ubuntu.com, which would otherwise be
# reported as a package missing for the kernel).
APT_NETWORK_FAULT = ("Connection timed out", "Could not connect", "Failed to fetch",
                     "Temporary failure resolving", "Could not resolve", "Connection failed",
                     "Unable to connect", "502 ", "503 ", "504 ", "Connection reset")
DOWNLOAD_ATTEMPTS = 3
DOWNLOAD_RETRY_WAIT_SECS = 20
# snapshot.ubuntu.com can answer 500, 502 and 503 for hours, or stop
# answering mid-transfer: `apt-get update`
# failed on the first index or waited with no end, the build with it. Each
# request now gives up after APT_TIMEOUT_SECS without a byte (apt's Timeout is
# the connect and the read wait alike), and the update is retried on a network
# fault as the download is, its waits longer: an outage there lasts minutes.
APT_TIMEOUT_SECS = 60
APT_NETWORK_OPTIONS = ("-o", f"Acquire::http::Timeout={APT_TIMEOUT_SECS}",
                       "-o", f"Acquire::https::Timeout={APT_TIMEOUT_SECS}")
UPDATE_ATTEMPTS = 5
UPDATE_RETRY_WAIT_SECS = 60
UPDATE_FAILED = ("apt-get update against the pinned snapshot: an index was not fetched "
                 "(snapshot.ubuntu.com unreachable or failing); nothing is known about its packages, run again later")


def apt_download_fault(text: str) -> str:
    """`network`, `absent` or `other`: what an `apt-get download` failure says.
    A line saying the package is absent wins over a network line, since apt
    reports both when one index fetch failed and the package is not in the
    others; an unread index is what `--error-on=any` refuses before this."""
    if any(s in text for s in APT_PACKAGE_ABSENT):
        return "absent"
    if any(s in text for s in APT_NETWORK_FAULT):
        return "network"
    return "other"


def download_modules_extra(runner, pkg: str, kver: str, dl: Path, *, sleep=time.sleep) -> None:
    """`apt-get download pkg` into dl, retried on a network fault only, each
    failure said for what it is: the snapshot unreachable is never reported
    as a package the snapshot lacks."""
    for attempt in range(1, DOWNLOAD_ATTEMPTS + 1):
        try:
            runner.run(["apt-get", "download", "-q", *APT_NETWORK_OPTIONS, pkg], f"apt-get download {pkg}", cwd=dl)
            return
        except BuildError as e:
            fault = apt_download_fault(str(e))
            if fault == "absent":
                raise BuildError(
                    f"download {pkg}: the pinned snapshot has no package for the image's kernel {kver} "
                    f"(pass --kernel-version for one it has, or install {pkg} in the image)\n{e}") from e
            if fault == "network" and attempt < DOWNLOAD_ATTEMPTS:
                log(f"  snapshot.ubuntu.com not reached (attempt {attempt} of {DOWNLOAD_ATTEMPTS}), "
                    f"again in {DOWNLOAD_RETRY_WAIT_SECS} s")
                sleep(DOWNLOAD_RETRY_WAIT_SECS)
                continue
            if fault == "network":
                raise BuildError(
                    f"download {pkg}: the pinned snapshot (snapshot.ubuntu.com) was not reached after "
                    f"{DOWNLOAD_ATTEMPTS} attempts; nothing is known about the package, run again later\n{e}") from e
            raise BuildError(f"download {pkg}: apt-get failed for a reason it did not name as a missing "
                             f"package nor a network fault; read its output\n{e}") from e


def update_snapshot_index(runner, *, sleep=time.sleep) -> None:
    """`apt-get update` against the pinned snapshot, every index required
    (`--error-on=any`), retried on a network fault only, then refused with
    UPDATE_FAILED: an index never read is never taken for a package missing."""
    for attempt in range(1, UPDATE_ATTEMPTS + 1):
        try:
            runner.run(["apt-get", "update", "-q", "--error-on=any", *APT_NETWORK_OPTIONS], UPDATE_FAILED)
            return
        except BuildError as e:
            if apt_download_fault(str(e)) == "network" and attempt < UPDATE_ATTEMPTS:
                log(f"  snapshot.ubuntu.com failing (attempt {attempt} of {UPDATE_ATTEMPTS}), "
                    f"again in {UPDATE_RETRY_WAIT_SECS} s")
                sleep(UPDATE_RETRY_WAIT_SECS)
                continue
            raise


def add_modules_extra(runner, stage: Path, kver: str, work: Path, missing: list[str]) -> list[str]:
    """Add the image kernel's linux-modules-extra from the pinned snapshot
    (apt checks the snapshot's signed Release and the package's hash), into
    /lib/modules/<kver> of the root, then depmod. Only the modules tree is
    copied: extracting the package over the root would replace its /lib
    symlink with a directory. dpkg's database is not told, and the kernel
    packages are held anyway (apply_changes)."""
    pkg = modules_extra_package(kver)
    step(f"{pkg}, from the pinned snapshot: the image's kernel lacks {', '.join(missing)}")
    dl = work / "modules-extra"
    dl.mkdir()
    # --error-on=any: apt-get update exits 0 when every index fails to download
    # (snapshot.ubuntu.com answering 502), and the download
    # below then reported a package missing from a snapshot nobody had read.
    update_snapshot_index(runner)
    download_modules_extra(runner, pkg, kver, dl)
    debs = sorted(dl.glob(f"{pkg}_*.deb"))
    if len(debs) != 1:
        raise BuildError(f"apt-get download {pkg} left {len(debs)} packages, expected one")
    deb = debs[0]
    sha = sha256_file(deb)
    version = runner.run(["dpkg-deb", "-f", str(deb), "Version"], f"read the version of {deb.name}").strip()
    x = dl / "x"
    runner.run(["dpkg-deb", "-x", str(deb), str(x)], f"extract {deb.name}")
    src = next((p for p in (x / "lib" / "modules" / kver, x / "usr" / "lib" / "modules" / kver) if p.is_dir()), None)
    if src is None:
        raise BuildError(f"{deb.name} has no lib/modules/{kver}")
    runner.run(["cp", "-a", "--preserve=all", f"{src}/.", f"{stage}/lib/modules/{kver}/"],
               f"copy the modules of {deb.name} into the root")
    runner.run(["depmod", "-b", str(stage), kver], f"depmod {kver} in the root")
    log(f"  {pkg} {version} sha256 {sha}")
    return [f"{pkg} {version} (sha256 {sha}) added to /lib/modules/{kver} from the pinned snapshot, "
            f"for {', '.join(missing)}; not registered with dpkg"]


def collect_modules(runner, stage: Path, kver: str, tee: str, initrd: Path,
                    work: Path) -> tuple[list[str], list[str]]:
    """The initramfs's modules and their load order, plus the changes made to
    the root to find them."""
    step(f"Modules of {kver}, from the image")
    moddir = stage / "lib" / "modules" / kver
    if not (moddir / "modules.dep").exists():
        raise BuildError(f"/lib/modules/{kver} has no modules.dep: the image's kernel package is incomplete")
    builtin_file = moddir / "modules.builtin"
    builtin = builtin_modules(builtin_file.read_text()) if builtin_file.exists() else set()
    wanted = modules_to_resolve(tee, builtin)
    log(f"  builtin, skipped: {sorted(set(_modname(m) for m in TEE_MODULES[tee] + BASE_MODULES) & builtin)}")
    notes: list[str] = []
    missing = missing_modules(wanted, (moddir / "modules.dep").read_text())
    if missing:
        notes = add_modules_extra(runner, stage, kver, work, missing)
        still = missing_modules(wanted, (moddir / "modules.dep").read_text())
        if still:
            raise BuildError(f"{', '.join(still)} in neither the image's kernel nor "
                             f"{modules_extra_package(kver)}: this kernel cannot run the guest")
    order: list[str] = []
    outdir = initrd / "lib" / "modules-occam"
    outdir.mkdir(parents=True, exist_ok=True)
    for m in wanted:
        # One module per call: modprobe takes later arguments as parameters
        # of the first (faa8b8d).
        out = runner.run(["modprobe", "-d", str(stage), "-S", kver, "--show-depends", m],
                         f"resolve module {m} in /lib/modules/{kver} (linux-modules-extra missing?)")
        for path in parse_show_depends(out):
            src = Path(path)
            if not src.exists():
                src = stage / path.lstrip("/")
            name = module_file_name(path)
            entry = f"/lib/modules-occam/{name}"
            if entry in order:
                continue
            dst = outdir / name
            if path.endswith(".zst"):
                runner.run(["zstd", "-d", "-q", "-f", "-o", str(dst), str(src)], f"decompress {name}")
            elif path.endswith(".xz"):
                runner.run(["xz", "-d", "-c", str(src)], f"decompress {name}", stdout_path=dst)
            elif path.endswith(".gz"):
                runner.run(["gzip", "-d", "-c", str(src)], f"decompress {name}", stdout_path=dst)
            else:
                shutil.copy(src, dst)
            if not dst.exists() or dst.stat().st_size == 0:
                raise BuildError(f"module {path} came out empty")
            order.append(entry)
    log(f"  {len(order)} modules: {' '.join(e.rsplit('/', 1)[-1] for e in order)}")
    return order, notes


def build_initrd(runner, initrd: Path, out_path: Path, *, agent, init_src, node_env, ca_cert,
                 modules_order, net):
    step("The measured initramfs")
    for d in ("bin", "sbin", "etc/occam", "proc", "sys", "dev", "run", "tmp",
              "usr/bin", "usr/sbin", "lib/modules-occam"):
        (initrd / d).mkdir(parents=True, exist_ok=True)
    try:
        runner.run(["ldd", BUSYBOX], "busybox is static")
        raise BuildError(f"{BUSYBOX} is dynamically linked: busybox-static is required")
    except BuildError as e:
        if "dynamically linked" in str(e):
            raise
    shutil.copy(BUSYBOX, initrd / "bin" / "busybox")
    os.chmod(initrd / "bin" / "busybox", 0o755)
    carry(runner, initrd, str(agent), "/usr/bin/occam-agent")
    for t in ("cryptsetup", "veritysetup", "mke2fs"):
        exe = shutil.which(t) or f"/usr/sbin/{t}"
        carry(runner, initrd, exe, f"/usr/sbin/{t}")
    if Path("/etc/mke2fs.conf").exists():
        shutil.copy("/etc/mke2fs.conf", initrd / "etc" / "mke2fs.conf")
    shutil.copy(init_src, initrd / "init")
    os.chmod(initrd / "init", 0o755)
    (initrd / "etc" / "nsswitch.conf").write_text("hosts: files dns\n")
    (initrd / "etc" / "hosts").write_text("127.0.0.1 localhost\n")
    (initrd / "etc" / "occam" / "node.env").write_text(node_env)
    (initrd / "etc" / "occam" / "modules.order").write_text("".join(m + "\n" for m in modules_order))
    if ca_cert is not None:
        shutil.copy(ca_cert, initrd / "etc" / "occam" / "ca.crt")
        os.chmod(initrd / "etc" / "occam" / "ca.crt", 0o644)
    if net == "dhcp":
        (initrd / "etc" / "occam" / "udhcpc.script").write_text(UDHCPC_SCRIPT)
        os.chmod(initrd / "etc" / "occam" / "udhcpc.script", 0o755)

    help_text = subprocess.run(["cpio", "--help"], capture_output=True, text=True).stdout
    if "--reproducible" not in help_text:
        raise BuildError("this cpio has no --reproducible (GNU cpio 2.13 or later is needed)")
    names = []
    for dirpath, dirnames, filenames in os.walk(initrd):
        for n in dirnames + filenames:
            full = os.path.join(dirpath, n)
            zero_times(full)
            names.append(os.path.relpath(full, initrd).replace(os.sep, "/"))
    os.utime(initrd, ns=(0, 0))
    names.sort(key=lambda s: s.encode())  # LC_ALL=C sort
    runner.pipe(["cpio", "-o", "-H", "newc", "--quiet", "--owner=0:0", "--reproducible"],
                ["gzip", "-9n"], "cpio | gzip of the initramfs",
                input_bytes="".join(n + "\n" for n in names).encode(), stdout_path=out_path, cwd=initrd)
    log(f"  initrd.img {out_path.stat().st_size} bytes")


def check_busybox_wget(runner) -> None:
    """A Nova image's /init reads its credential with busybox's wget
    (block credential-metadata of image-init.sh): its applet list must name
    it, or BuildError."""
    listing = runner.run([BUSYBOX, "--list"], "busybox --list")
    if "wget" not in listing.split():
        raise BuildError(f"{BUSYBOX} has no wget applet: a Nova image's /init reads its enrolment credential "
                         "from the metadata service with it")


def write_private(path: Path, data):
    if isinstance(data, str):
        data = data.encode()
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def build(args, runner=None, okms=None) -> None:
    """``okms`` (the key mode `okms`): the encryptor, ``plaintext -> blob``;
    None takes the customer's OKMS (``okms_encryptor``). The tests pass a
    fake's, so that the four modes build without a network."""
    runner = runner or Runner()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    plain = parse_plain_volumes(getattr(args, "plain_volume", None))
    for name in ("vmlinuz", "initrd.img", "cmdline", "root.img", "data.img", "weights.img", "manifest.json",
                 "keys") + tuple(plain_volume_file(v.name) for v in plain):
        if (out / name).exists():
            raise BuildError(f"{out / name} exists: build into an empty directory")

    profile_bytes, prof = load_profile(Path(args.profile))
    tee = prof["tee"]
    gpu = gpu_of(prof)
    # The key mode okms, before the weights checks, so that a
    # weights option in that mode gets that mode's sentence.
    okms_conf = check_okms_mode(
        args.key_mode, gpu,
        "given" if any((getattr(args, "weights_size", None), getattr(args, "weights_image", None),
                        getattr(args, "weights_root_hash", None), getattr(args, "weights_cpu_dev", False))) else None,
        share_releaser=args.share_releaser, okms_url=getattr(args, "okms_url", None),
        okms_key_id=getattr(args, "okms_key_id", None),
        insecure_http=bool(getattr(args, "okms_insecure_http", False)),
        okms_options_given=any(getattr(args, o, None) for o in OKMS_OPTIONS),
        secret_entries=getattr(args, "secret", None) or (),
        secret_value_entries=getattr(args, "secret_value", None) or (),
        okms_client_cert=getattr(args, "okms_client_cert", None),
        okms_client_key=getattr(args, "okms_client_key", None),
        okms_ca_cert=getattr(args, "okms_ca_cert", None))
    # The measured trust anchors, read and checked now, before
    # any key is drawn: a CA file the builder cannot read stops the build.
    okms_ca = None
    if okms_conf is not None and okms_conf[0].startswith("https://"):
        okms_ca = okms_ca_line(args.okms_ca_cert)
    # The weights volume (the empty one, or its model owner's), checked
    # before anything is hashed or written.
    weights_kind = check_weights_args(gpu, tee, args.key_mode, getattr(args, "weights_size", None),
                                      getattr(args, "weights_image", None), getattr(args, "weights_root_hash", None),
                                      getattr(args, "weights_cpu_dev", False))
    weights_size = check_weights_size(gpu, args.weights_size) if weights_kind == "cvm" else None
    pack = owner = None
    if weights_kind == "owner":
        pack = read_weights_pack(args.weights_image, args.weights_root_hash, args.key_mode)
        args.weights_header_sha256 = pack["header_sha256"]
        owner = {"root_hash": pack["root_hash"], "fs_size": pack["fs_size"], "size": pack["size"],
                 "cpu_dev": bool(getattr(args, "weights_cpu_dev", False))}
    has_weights = weights_kind is not None
    net = parse_net(args.net)
    data_size = parse_size(args.data_size)
    check_key_mode(args.key_mode)
    check_key_mode_releaser(args.key_mode, args.share_releaser)
    check_customer_mode(args.key_mode, gpu, weights_kind)
    check_plain_volumes(plain, tee, gpu, weights_kind)
    target = check_target(getattr(args, "target", None) or "image-guest", tee=tee, net=net, gpu=gpu,
                          weights_kind=weights_kind, plain_volumes=plain, overlay=args.overlay,
                          snp=prof.get("snp"), nova_custom_cpu=bool(getattr(args, "nova_custom_cpu", False)))
    nova_target = target if target == "nova" else None
    parse_app_secrets(args.secret, gpu=has_weights)   # its syntax, before anything is hashed
    if not args.ovmf:
        raise BuildError("--ovmf is required: the expected measurement covers the profile's firmware")
    ovmf_sha = sha256_file(args.ovmf)
    if ovmf_sha != prof["ovmf"]["sha256"]:
        raise BuildError(f"--ovmf {args.ovmf} has SHA-256 {ovmf_sha}, the profile names "
                         f"{prof['ovmf']['sha256']}")
    init_src = Path(args.init)
    if not init_src.is_file():
        raise BuildError(f"no guest init at {init_src}")

    step("Inputs")
    # Anything under the staging tree with an mtime from here on is the
    # builder's (clamp_build_mtimes); one second back absorbs a coarse clock.
    build_start_ns = time.time_ns() - 1_000_000_000
    args.builder_digest = builder_digest(builder_files(init_src),
                                         os.environ.get("OCCAM_IMAGE_BASE_DIGEST", "unset"),
                                         os.environ.get("OCCAM_IMAGE_SNAPSHOT", "unset"))
    log(f"  builder {args.builder_digest}")
    qcow2_sha = sha256_file(args.qcow2)
    agent_sha = sha256_file(args.agent)
    image_id = check_image_id(args.image_id) if args.image_id else \
        derive_image_id(qcow2_sha, agent_sha, profile_bytes, args.key_mode, build_config_bytes(args))
    ids = derive_identifiers(image_id)
    log(f"  qcow2 {qcow2_sha}\n  agent {agent_sha}\n  image id {image_id} ({tee}, {args.key_mode})")
    if gpu:
        log(f"  GPU image: {gpu['count']} VFIO function(s) {' '.join(gpu['vfio'])}, type {tee}_WITH_NVIDIA_GPU, "
            + (f"weights volume {weights_size} bytes" if owner is None else "the model owner's weights volume"))
    if owner is not None:
        log(f"  weights volume {args.weights_image}: the model owner's, {owner['size']} bytes, verity root "
            f"{owner['root_hash']}, F {owner['fs_size']} bytes")
        if owner["cpu_dev"]:
            log("  WARNING --weights-cpu-dev: a CPU image whose weights key is released on a CPU result, without "
                "GPU evidence. Development only: never a model whose owner requires its GPUs' evidence")
    for v in plain:
        log(f"  plain volume {v.name}: {v.size} bytes on {v.path}, NOT encrypted, NO integrity (the host reads "
            "and changes it)" + ("; symbolic links FOLLOWED" if v.follow else "; no symbolic link followed"))
    app_secrets = parse_app_secrets(args.secret, gpu=has_weights)
    if app_secrets:
        log(f"  application secrets {render_app_secrets(app_secrets, image_id)}")
    app_commitments = {n: key_commitment(app_secret_name(image_id, n), v) for n, v in
                       parse_secret_values(getattr(args, "secret_value", None), app_secrets).items()}

    # The keys, drawn before anything is written: their
    # commitments go into the measured agent.env (the weights key) and
    # node.env (root, data).
    k_root, k_data = secrets.token_bytes(64), secrets.token_bytes(64)
    # A GPU image's weights key, treated as K_data: its volume
    # is formatted by the cVM, at its first use, never here. The owner's
    # volume comes with its own key, copied below.
    k_weights = secrets.token_bytes(64) if weights_kind == "cvm" else None
    names = secret_names(image_id, gpu=True)
    agent_commitments = {app_secret_name(image_id, n): c for n, c in app_commitments.items()}
    weights_value = k_weights if k_weights is not None else (
        pack_weights_value(pack["keys"]) if pack is not None else None)
    if weights_value is not None:
        agent_commitments[names["weights"]] = key_commitment(names["weights"], weights_value)
    del weights_value
    disk_commitments = {"root": key_commitment(names["root"], k_root),
                        "data": key_commitment(names["data"], k_data)}
    uncommitted = [app_secret_name(image_id, n) for n, _, _ in app_secrets if n not in app_commitments]
    if has_weights and names["weights"] not in agent_commitments:
        uncommitted.append(names["weights"])
    log("  commitments: " + ", ".join(sorted(list(disk_commitments) + list(agent_commitments))))
    split_signer = getattr(args, "split_signer", None)
    # The owner's weights key kept elsewhere is not among them: the image
    # pins its volume's verity root, so a substituted key opens nothing.
    check_split_signer(args.key_mode, split_signer, [n for n, _, _ in app_secrets if n not in app_commitments])
    if split_signer is not None and all(n in app_commitments for n, _, _ in app_secrets):
        raise BuildError("--split-signer with every application secret committed: nothing for it to hold (drop it)")
    if split_signer is not None:
        log(f"  split signer {split_signer}: every value no commitment names is taken only signed by this key "
            "(occam-image register signs it)")
    if uncommitted and split_signer is None:
        log(f"  WARNING no commitment for {', '.join(uncommitted)}: its value was not given at build time, so "
            "a host that carries the releaser's answers can substitute it (give --secret-value at build)")

    # The key mode okms: every value encrypted by the customer's
    # OKMS now, before the work directory and the root (agent.env, in the
    # root, carries the application secrets' blobs). A failed encrypt stops
    # the build with nothing written.
    okms_env = None
    if okms_conf is not None:
        okms_url, okms_key_id, okms_values = okms_conf
        if uncommitted:
            raise BuildError(f"--key-mode okms: no commitment for {', '.join(uncommitted)}")
        encrypt = okms if okms is not None else okms_encryptor(okms_url, okms_key_id, args)
        to_encrypt = {names["root"]: k_root, names["data"]: k_data}
        to_encrypt.update({app_secret_name(image_id, n): okms_values[n] for n, _, _ in app_secrets})
        step(f"OKMS: {len(to_encrypt)} value(s) encrypted by {okms_url} under key {okms_key_id}")
        okms_env = {"url": okms_url, "key_id": okms_key_id, "blobs": okms_blobs(encrypt, to_encrypt), "ca": okms_ca}
        del to_encrypt, okms_values
        # Both OCCAM_OKMS_BLOBS lines rendered once now, before the work
        # directory: a line past its cap (many or large blobs) stops the build
        # here with nothing written, not in apply_changes after the root copy.
        render_okms_blobs_line(okms_env["blobs"], [names["root"], names["data"]])
        if app_secrets:
            render_okms_blobs_line(okms_env["blobs"], [app_secret_name(image_id, n) for n, _, _ in app_secrets])
        log("  blobs: " + ", ".join(okms_env["blobs"]))

    work = out / f".occam-work-{image_id}"
    mounts = Mounts(runner)
    try:
        work.mkdir()
        raw = work / "source.raw"
        step("qemu-img convert -O raw")
        runner.run(["qemu-img", "convert", "-O", "raw", str(args.qcow2), str(raw)], "qemu-img convert")
        loop, parts = find_root_partition(runner, mounts, raw)
        src_mnt = work / "src"
        src_mnt.mkdir()
        runner.run(["mount", "-t", "ext4", "-o", "ro,noload", loop, str(src_mnt)], "mount the root read-only")
        mounts.push("source mount", ["umount", str(src_mnt)])
        st = os.statvfs(src_mnt)
        used = (st.f_blocks - st.f_bfree) * st.f_frsize

        # tmpfs: mkfs -d walks the tree in readdir
        # order, which on ext4 follows each directory's hash seed and on tmpfs
        # is fixed. It holds the staging tree and then F, at once.
        # UNVERIFIED: the size bound, and that the container's memory limit allows it.
        tmp = work / "tmpfs"
        tmp.mkdir()
        tmpfs_size = int(used * 2.5) + 1024 * MIB
        runner.run(["mount", "-t", "tmpfs", "-o", f"size={tmpfs_size},mode=0700", "occam-image", str(tmp)],
                   "mount the staging tmpfs")
        mounts.push("staging tmpfs", ["umount", str(tmp)])
        stage = tmp / "stage"
        stage.mkdir()
        os.chmod(stage, 0o755)

        step("Copy the root into the staging tree")
        # UNVERIFIED: that cp -a --preserve=all keeps security.capability
        # through tmpfs (it reports no failure to preserve xattrs by default).
        runner.run(["cp", "-a", "--preserve=all", f"{src_mnt}/.", f"{stage}/"], "cp -a of the root")
        st_src = src_mnt.stat()
        os.utime(stage, ns=(st_src.st_atime_ns, st_src.st_mtime_ns))
        mounts.pop_named("source mount")

        # A separate /boot (the image's own fstab says so) is copied into the
        # root's /boot: the kernel comes from there, and the verity root then
        # carries the kernel it was built with.
        fstab_src = stage / "etc" / "fstab"
        bootp = boot_partition(fstab_src.read_text() if fstab_src.exists() else "", parts)
        boot_note = []
        if bootp is not None:
            step(f"Copy /boot from {bootp['node']} (label {bootp.get('LABEL', '-')})")
            boot_mnt = work / "boot"
            boot_mnt.mkdir()
            runner.run(["mount", "-t", bootp.get("TYPE", "ext4"), "-o", "ro,noload", bootp["loop"], str(boot_mnt)],
                       "mount /boot read-only")
            mounts.push("boot mount", ["umount", str(boot_mnt)])
            (stage / "boot").mkdir(exist_ok=True)
            runner.run(["cp", "-a", "--preserve=all", f"{boot_mnt}/.", f"{stage}/boot/"], "cp -a of /boot")
            mounts.pop_named("boot mount")
            # The partition's number, not the builder's work path (the manifest
            # is read by the customer, and the path names a temporary file).
            pnum = re.search(r"(\d+)$", bootp["node"])
            boot_note = [f"/boot copied in from its own partition "
                         f"({'partition ' + pnum.group(1) if pnum else 'separate'}, label {bootp.get('LABEL', '-')})"]

        changes = boot_note + apply_changes(stage, image_id=image_id, tee=tee, cp=args.cp, region=args.region,
                                            tenant=args.tenant, ca_cert=args.ca_cert, agent=args.agent,
                                            net=args.net, app_secrets=app_secrets,
                                            share_releaser=args.share_releaser, gpu=gpu, weights=owner,
                                            customer=args.key_mode == "customer",
                                            commitments=agent_commitments, plain_volumes=plain,
                                            okms=okms_env, target=nova_target, split_signer=split_signer)

        step("Kernel")
        boot = stage / "boot"
        kver = select_kernel(os.listdir(boot) if boot.is_dir() else [],
                             set(os.listdir(stage / "lib" / "modules")) if (stage / "lib" / "modules").is_dir() else set(),
                             args.kernel_version)
        shutil.copy(boot / f"vmlinuz-{kver}", out / "vmlinuz")
        kernel_sha = sha256_file(out / "vmlinuz")
        log(f"  {kver} {kernel_sha}")
        if gpu:
            # A GPU image whose root cannot drive its GPUs is refused
            # here, before its keys exist.
            why = gpu_driver_problem(stage, kver)
            if why:
                raise BuildError(why)
            log(f"  NVIDIA driver present for {kver} (NVML, nvidia-smi, nvidia-persistenced, nvidia.ko)")
        changes = changes + [f"kernel {kver} taken from /boot (not changed in the root)"]

        initrd = tmp / "initrd"
        initrd.mkdir()
        modules_order, module_notes = collect_modules(runner, stage, kver, tee, initrd, tmp)
        changes = changes + module_notes

        fs_path = tmp / "root.fs"
        clamped = clamp_build_mtimes(stage, build_start_ns)
        log(f"  {clamped} path(s) made or touched by this build: mtime 0")
        fs_size = build_root_fs(runner, stage, fs_path, ids)
        shutil.rmtree(stage)  # the plaintext tree is no longer needed; F is
        tree_path = tmp / "root.verity"
        root_hash = verity_format(runner, fs_path, tree_path, ids)

        step("Keys")
        # Drawn with their commitments, before the root was written.
        keys = out / "keys"
        keys.mkdir(mode=0o700)
        os.chmod(keys, 0o700)
        key_file = tmp / "root.key"
        write_private(key_file, k_root)
        disk_keys = (("root", k_root), ("data", k_data)) + ((("weights", k_weights),) if k_weights else ())
        if args.key_mode == "whole":
            for name, k in disk_keys:
                write_private(keys / f"{name}.key", k)
        elif args.key_mode == "customer":
            # The whole key, for the customer's releaser alone, in the text a
            # kept share has (base64url and a newline), so that the releaser
            # serves it as it serves a share; nothing for oCCAM.
            for name, k in disk_keys:
                write_private(keys / f"{name}.kept", b64u(k) + "\n")
        elif args.key_mode == "okms":
            # Each key's blob only, never the key: <k>.okms for
            # the disk keys, <NAME>.okms for each application secret.
            for name in ("root", "data"):
                write_private(keys / f"{name}{OKMS_BLOB_SUFFIX}", okms_env["blobs"][names[name]] + "\n")
            for n, _, _ in app_secrets:
                write_private(keys / f"{n}{OKMS_BLOB_SUFFIX}", okms_env["blobs"][app_secret_name(image_id, n)] + "\n")
        else:
            for name, k in disk_keys:
                held, kept = split_key(k)
                write_private(keys / f"{name}.held", held)
                write_private(keys / f"{name}.kept", kept)
        del k_data, k_weights, disk_keys
        if pack is not None:
            # The owner's key, as `weights pack` wrote it: the same files and
            # encodings the builder's own keys have (raw 64 bytes whole,
            # base64url shares split).
            for name, src in pack["keys"].items():
                write_private(keys / name, Path(src).read_bytes())
        log(f"  {args.key_mode}: " + ", ".join(sorted(os.listdir(keys))))

        if nova_target:
            # Nova launches no disk image that starts with a LUKS header: the
            # container goes into the one partition of a GPT disk (gpt_wrap).
            luks_root(runner, mounts, out / NOVA_ROOT_CONTAINER, key_file, fs_path, tree_path, fs_size,
                      root_hash, image_id, what=NOVA_ROOT_CONTAINER)
            gpt_wrap(runner, out / NOVA_ROOT_CONTAINER, out / "root.img", ids)
            (out / NOVA_ROOT_CONTAINER).unlink()
        else:
            luks_root(runner, mounts, out / "root.img", key_file, fs_path, tree_path, fs_size, root_hash, image_id)
        key_file.unlink()
        del k_root
        fs_path.unlink()
        tree_path.unlink()

        step("data.img (sparse; formatted by the VM at first boot)")
        with open(out / "data.img", "wb") as f:
            f.truncate(data_size)
        if weights_kind == "cvm":
            step("weights.img (sparse; formatted by the cVM at its first use, opened by occam-weights.service)")
            with open(out / "weights.img", "wb") as f:
                f.truncate(weights_size)
        elif weights_kind == "owner":
            step("weights.img: the model owner's volume, copied as packed (sealed; opened read-only in the cVM)")
            shutil.copyfile(args.weights_image, out / "weights.img")
            if (out / "weights.img").stat().st_size != owner["size"]:
                raise BuildError(f"the copy of {args.weights_image} is not {owner['size']} bytes")

        for v in plain:
            step(f"{plain_volume_file(v.name)} (sparse, NOT encrypted; formatted by the cVM at its first use)")
            with open(out / plain_volume_file(v.name), "wb") as f:
                f.truncate(v.size)

        cmdline = render_cmdline(root_hash, image_id, gpu["kernel_params"] if gpu else ())
        node_env = render_node_env_gpu(image_id=image_id, tee=tee, key_mode=args.key_mode, fs_size=fs_size,
                                       overlay=args.overlay, net=net, claim_tries=args.claim_tries,
                                       cp=args.cp, region=args.region, tenant=args.tenant,
                                       has_ca=args.ca_cert is not None, share_releaser=args.share_releaser, gpu=gpu,
                                       commitments=disk_commitments, okms=okms_env, target=nova_target)
        if nova_target:
            # The /init reads the credential with busybox's wget: refused
            # here when this busybox has none, not at the cVM's first boot.
            check_busybox_wget(runner)
        build_initrd(runner, initrd, out / "initrd.img", agent=args.agent, init_src=init_src,
                     node_env=node_env, ca_cert=args.ca_cert, modules_order=modules_order, net=net)
        initrd_sha = sha256_file(out / "initrd.img")
        (out / "cmdline").write_text(cmdline)

        step("Expected measurement")
        tdx = None
        if tee == "SEV_SNP":
            measurement = runner.run(snp_measure_cmd(prof, args.ovmf, out / "vmlinuz", out / "initrd.img",
                                                     cmdline), "sev-snp-measure").strip().lower()
            if not re.fullmatch(r"[0-9a-f]{96}", measurement):
                raise BuildError(f"sev-snp-measure printed {measurement!r}, not 96 hex characters")
        else:
            try:
                tdx = tdx_expected(prof, Path(args.ovmf).read_bytes(), (out / "vmlinuz").read_bytes(),
                                   tdx_image.initrd_sha384(out / "initrd.img"), cmdline)
            except ValueError as e:
                raise BuildError(f"TD measurement: {e}") from e
            measurement = tdx["measurement"]
            for k, v in tdx["registers"].items():
                log(f"  {k.upper():6} {v}")
        log(f"  measurement {measurement}")

        (out / "manifest.json").write_text(render_manifest(
            image_id=image_id, container=args.container_digest, builder=args.builder_digest,
            profile=prof, key_mode=args.key_mode,
            root_hash=root_hash, fs_size=fs_size, kernel_version=kver, kernel_sha256=kernel_sha,
            initrd_sha256=initrd_sha, cmdline=cmdline, agent_sha256=agent_sha,
            expected_measurement=measurement, changes=changes, tdx=tdx, app_secrets=app_secrets,
            cp=args.cp, share_releaser_url=args.share_releaser, gpu=gpu, weights_size=weights_size,
            weights_owner=owner,
            secret_commitments={**{names[k]: v for k, v in disk_commitments.items()}, **agent_commitments},
            uncommitted_secrets=uncommitted, plain_volumes=plain, okms=okms_env, split_signer=split_signer,
            nova=nova_manifest(image_id=image_id, profile=prof, cmdline=cmdline) if nova_target else None))
    finally:
        mounts.close_all()
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)

    step("Owner of the outputs")
    for name in ("vmlinuz", "initrd.img", "cmdline", "root.img", "data.img", "manifest.json") + (
            ("weights.img",) if has_weights else ()) + tuple(plain_volume_file(v.name) for v in plain):
        os.chmod(out / name, 0o644)
    if args.uid is not None:
        gid = args.gid if args.gid is not None else args.uid
        for p in [out] + sorted(out.iterdir()) + sorted((out / "keys").iterdir()):
            os.chown(p, args.uid, gid)
    log(f"\nBuilt image {image_id} into {out}\n  root hash {root_hash}\n  cmdline   {cmdline}\n"
        f"  measurement {measurement}")
    if nova_target:
        log("  target nova: upload vmlinuz, initrd.img and root.img to Glance as the manifest's `nova` says "
            "(data.img is not used: the flavor's ephemeral disk is /data)")


# ====================================================================== weights pack
# `occam-image weights pack`, the model owner's tool: run in this container
# on the owner's machine (`build.py weights-pack`).
#
# What is reproducible: F (the filesystem of the model's files) and T (its
# hash tree), so the verity root hash the image pins - two packs of one
# directory give one root hash. What is not: the LUKS2 layer (its salts, its
# volume key and the key the owner makes are random), and need not be: the
# pin is on the plaintext. Not mkfs.ext4 -d: it adds a directory's entries in
# readdir order, which on the owner's disk follows that directory's hash
# seed, and a model is too large for the tmpfs the root is staged on. F is
# made empty, then filled by debugfs in the sorted order of the model's
# paths, every owner 0:0, every mode 0444 (files) or 0555 (directories),
# every time 0, the identifiers derived from the model's content.

WEIGHTS_FILE_MODE = 0o100444
WEIGHTS_DIR_MODE = 0o040555
WEIGHTS_TIME_FIELDS = ("atime", "mtime", "ctime", "crtime", "atime_extra", "mtime_extra", "ctime_extra", "crtime_extra")
# Characters debugfs cannot take inside its double quotes.
_PACK_UNQUOTABLE = re.compile(r'["\\\x00-\x1f\x7f]')


def model_tree(model_dir) -> list[dict]:
    """Every entry under ``model_dir``, ``{rel, kind, size, src}``, sorted by
    the UTF-8 bytes of ``rel`` (``/a``, ``/a/b``): directories and regular
    files only. A symbolic link, a device, a FIFO or a socket is refused: a
    model is data, and a link would pack what it names on the owner's
    machine. So is a path debugfs cannot quote, and a tree with no file."""
    root = Path(model_dir)
    if not root.is_dir():
        raise BuildError(f"--model-dir {model_dir}: not a directory")
    entries = []

    def unreadable(err):
        # os.walk skips a directory it cannot list: the pack would succeed
        # without those files.
        raise BuildError(f"{err.filename}: cannot be read ({err.strerror}): the pack would miss its files")

    for dirpath, dirnames, filenames in os.walk(root, onerror=unreadable):
        for name in dirnames + filenames:
            path = Path(dirpath) / name
            rel = "/" + path.relative_to(root).as_posix()
            if _PACK_UNQUOTABLE.search(rel) or _PACK_UNQUOTABLE.search(path.as_posix()):
                raise BuildError(f"{path}: a quote, a backslash or a control character in a path cannot be packed")
            st = os.lstat(path)
            if stat_module.S_ISDIR(st.st_mode):
                entries.append({"rel": rel, "kind": "dir", "size": 0, "src": path.as_posix()})
            elif stat_module.S_ISREG(st.st_mode):
                entries.append({"rel": rel, "kind": "file", "size": st.st_size, "src": path.as_posix()})
            else:
                raise BuildError(f"{path}: neither a regular file nor a directory (a symbolic link, a device, a "
                                 "FIFO or a socket): a model directory is packed as data only")
    if not any(e["kind"] == "file" for e in entries):
        raise BuildError(f"--model-dir {model_dir}: no file to pack")
    return sorted(entries, key=lambda e: e["rel"].encode())


def model_tree_digest(entries) -> str:
    """SHA-256 over the tree as packed: per entry, in order, its kind, its
    path, its size and (a file) its content's SHA-256 (``entry["sha256"]``).
    What the volume's identifiers are derived from, and the record's
    ``tree_sha256``: the same files give the same digest anywhere."""
    h = hashlib.sha256(b"occam-weights/tree/v1\0")
    for e in entries:
        h.update(e["kind"].encode() + b"\0" + e["rel"].encode() + b"\0" + int(e["size"]).to_bytes(8, "big"))
        if e["kind"] == "file":
            h.update(bytes.fromhex(e["sha256"]))
    return h.hexdigest()


def weights_identifiers(tree_sha256: str) -> dict:
    """F's UUID and hash seed, T's UUID and salt, derived from the tree's
    digest as an image's are from its id: fixed per model, different between
    models."""
    return {
        "fs_uuid": derive_uuid("weights-fs-uuid", tree_sha256),
        "fs_hash_seed": derive_uuid("weights-fs-hash-seed", tree_sha256),
        "verity_uuid": derive_uuid("weights-verity-uuid", tree_sha256),
        "verity_salt": _derived("weights-verity-salt", tree_sha256).hex(),
    }


def render_weights_debugfs_script(entries) -> str:
    """The debugfs commands that fill an empty F with ``entries``, in their
    order: ``cd`` into the parent, then ``mkdir`` a directory or ``write`` a
    file (both make their entry in debugfs's current directory), then every
    inode field this pack
    fixes (mode, owner 0:0, every time 0), then the root's and lost+found's
    times and the superblock's."""
    lines = []
    for e in entries:
        q = e["rel"]
        if _PACK_UNQUOTABLE.search(q) or _PACK_UNQUOTABLE.search(e["src"]):
            raise BuildError(f"path {q!r} cannot be quoted for debugfs")
        parent, name = posixpath.split(q)
        # Into the parent first, for both: debugfs's mkdir reads "/x" as x in
        # its current directory (e2fsprogs 1.47.0, measured:
        # /tokenizer made under /shards).
        lines.append(f'cd "{parent}"')
        if e["kind"] == "dir":
            lines.append(f'mkdir "{name}"')
            mode = WEIGHTS_DIR_MODE
        else:
            lines.append(f'write "{e["src"]}" "{name}"')
            mode = WEIGHTS_FILE_MODE
        lines.append(f'sif "{q}" mode 0{mode:o}')
        lines.append(f'sif "{q}" uid 0')
        lines.append(f'sif "{q}" gid 0')
        for f in WEIGHTS_TIME_FIELDS:
            lines.append(f'sif "{q}" {f} 0')
    lines.append('cd "/"')
    for q in ("/", "/lost+found"):
        for f in WEIGHTS_TIME_FIELDS:
            lines.append(f'sif "{q}" {f} 0')
    for f in DEBUGFS_SUPER_FIELDS:
        lines.append(f"ssv {f} 0")
    return "\n".join(lines) + "\n"


def weights_debugfs_errors(stderr: str) -> list[str]:
    """Every line debugfs wrote to stderr but its banner (``debugfs 1.47.0
    (5-Feb-2023)``): a write that failed says so there and exits 0."""
    return [ln for ln in stderr.splitlines() if ln.strip() and not re.match(r"debugfs \d", ln)]


def render_weights_record(*, root_hash, fs_size, tree_size, size, key_mode, entries, tree_sha256, ids,
                          container="unknown") -> str:
    """``<volume>.json``, the pack's record: what `occam-image build` reads
    (read_weights_pack) and the owner keeps."""
    rec = {
        "format": WEIGHTS_FORMAT,
        "tool": TOOL_VERSION,
        "container": container,
        "root_hash": root_hash,
        "fs_size": int(fs_size),
        "tree_size": int(tree_size),
        "size": int(size),
        "luks": {"data_offset": LUKS_HEADER_BYTES, "cipher": "aes-xts-plain64", "key_size": 512,
                 "sector_size": BLOCK},
        "verity": {"hash": "sha256", "data_block_size": BLOCK, "hash_block_size": BLOCK,
                   "salt": ids["verity_salt"], "uuid": ids["verity_uuid"], "hash_offset": int(fs_size)},
        "key_mode": key_mode,
        "files": sum(1 for e in entries if e["kind"] == "file"),
        "bytes": sum(int(e["size"]) for e in entries if e["kind"] == "file"),
        "tree_sha256": tree_sha256,
    }
    return json.dumps(rec, indent=2) + "\n"


def weights_pack(args, runner=None) -> dict:
    runner = runner or Runner()
    out = Path(args.out)
    outputs = [out] + [Path(str(out) + s) for s in WEIGHTS_PACK_SUFFIXES]
    for p in outputs:
        if p.exists():
            raise BuildError(f"{p} exists: pack into a new name")
    if not out.parent.is_dir():
        raise BuildError(f"{out.parent}: no such directory")
    step("Model files")
    entries = model_tree(args.model_dir)
    for e in entries:
        if e["kind"] == "file":
            e["sha256"] = sha256_file(e["src"])
    tree_sha = model_tree_digest(entries)
    ids = weights_identifiers(tree_sha)
    files = [e for e in entries if e["kind"] == "file"]
    n_dirs = 1 + sum(1 for e in entries if e["kind"] == "dir")
    fs_size, inodes = fs_geometry([e["size"] for e in files], n_dirs, 0)
    log(f"  {len(files)} files, {sum(e['size'] for e in files)} bytes, {n_dirs} directories; tree {tree_sha}")
    log(f"  F = {fs_size} bytes, {inodes} inodes")

    work = out.parent / f".occam-weights-work-{secrets.token_hex(4)}"
    mounts = Mounts(runner)
    made = []
    try:
        work.mkdir(mode=0o700)
        fs_path = work / "weights.fs"
        with open(fs_path, "wb") as f:
            f.truncate(fs_size)
        step("Filesystem F (mkfs.ext4 empty, then debugfs in sorted order, reproducible)")
        env = {"E2FSPROGS_FAKE_TIME": "1", "SOURCE_DATE_EPOCH": "0"}
        runner.run(["mkfs.ext4", "-q", "-F", "-b", str(BLOCK), "-N", str(inodes),
                    "-L", "occam-weights", "-U", ids["fs_uuid"],
                    "-E", f"hash_seed={ids['fs_hash_seed']},root_owner=0:0",
                    "-O", "^has_journal", "-m", "0", str(fs_path)],
                   "mkfs.ext4 of the weights (is F large enough? see fs_geometry)", env=env)
        script = work / "pack.debugfs"
        script.write_text(render_weights_debugfs_script(entries))
        try:
            proc = subprocess.run(["debugfs", "-w", "-f", str(script), str(fs_path)],
                                  capture_output=True, env={**os.environ, **env}, check=True)
        except subprocess.CalledProcessError as e:
            raise BuildError(f"debugfs could not fill the weights filesystem:\n"
                             f"{e.stderr.decode(errors='replace')[-4000:]}") from e
        bad = weights_debugfs_errors(proc.stderr.decode(errors="replace"))
        if bad:
            raise BuildError("debugfs refused part of the model:\n" + "\n".join(bad[:10]))
        runner.run(["e2fsck", "-fn", str(fs_path)], "e2fsck -fn of F (the filled filesystem is consistent)")
        tree_path = work / "weights.verity"
        root_hash = verity_format(runner, fs_path, tree_path, ids)
        tree_size = tree_path.stat().st_size

        step("The volume's key and LUKS2")
        key = secrets.token_bytes(64)
        key_file = work / "weights.key"
        write_private(key_file, key)
        made.append(out)
        luks_root(runner, mounts, out, key_file, fs_path, tree_path, fs_size, root_hash, "weights", what=out.name)
        key_file.unlink()
        if args.key_mode == "whole":
            made.append(Path(str(out) + ".key"))
            write_private(made[-1], key)
        else:
            held, kept = split_key(key)
            made += [Path(str(out) + ".held"), Path(str(out) + ".kept")]
            write_private(made[-2], held)
            write_private(made[-1], kept)
        del key
        made.append(Path(str(out) + ".json"))
        record = render_weights_record(root_hash=root_hash, fs_size=fs_size, tree_size=tree_size,
                                       size=out.stat().st_size, key_mode=args.key_mode, entries=entries,
                                       tree_sha256=tree_sha, ids=ids, container=args.container_digest)
        made[-1].write_text(record)
    except BaseException:
        for p in made:
            if p.exists():
                p.unlink()
        raise
    finally:
        mounts.close_all()
        if work.exists():
            shutil.rmtree(work, ignore_errors=True)
    os.chmod(out, 0o644)
    os.chmod(Path(str(out) + ".json"), 0o644)
    if args.uid is not None:
        gid = args.gid if args.gid is not None else args.uid
        for p in made:
            os.chown(p, args.uid, gid)
    log(f"\nPacked {len(files)} files into {out}\n  verity root hash {root_hash}\n  F {fs_size} bytes, "
        f"T {tree_size} bytes, volume {out.stat().st_size} bytes, key mode {args.key_mode}")
    return json.loads(record)


def pack_parse_args(argv=None):
    ap = argparse.ArgumentParser(prog="build.py weights-pack",
                                 description="occam-image weights pack (runs in the builder container)")
    ap.add_argument("--model-dir", required=True, help="the model's files (regular files and directories only)")
    ap.add_argument("--out", required=True, help="the volume to write, e.g. /out/weights.img; its record "
                                                 "(.json) and key (.key, or .held and .kept) beside it")
    ap.add_argument("--key-mode", default="split", choices=("whole", "split"))
    ap.add_argument("--container-digest", default=os.environ.get("OCCAM_IMAGE_CONTAINER_DIGEST", "unknown"))
    ap.add_argument("--uid", type=int, default=None)
    ap.add_argument("--gid", type=int, default=None)
    return ap.parse_args(argv)


def parse_args(argv=None):
    ap = argparse.ArgumentParser(description="occam-image builder (runs in the builder container)")
    ap.add_argument("--qcow2", required=True)
    ap.add_argument("--profile", required=True, help="launch profile JSON (version 1)")
    ap.add_argument("--key-mode", required=True, choices=IMAGE_KEY_MODES)
    ap.add_argument("--okms-url", default=None,
                    help="--key-mode okms: the customer's OKMS, https://<region>.okms.ovh.net/api/<okms id>")
    ap.add_argument("--okms-key-id", default=None,
                    help="--key-mode okms: the OKMS key (a lowercase UUID) that encrypts this image's keys")
    ap.add_argument("--okms-client-cert", default=None, help="--key-mode okms: the owner's OKMS client certificate "
                                                               "(mounted read only, /okms/client.crt)")
    ap.add_argument("--okms-client-key", default=None, help="--key-mode okms: its private key (/okms/client.key)")
    ap.add_argument("--okms-ca-cert", default=None,
                    help="--key-mode okms, required for an https OKMS: the CA (PEM, 1 to 4 certificates) that issues "
                         "the OKMS server certificate (/okms/ca.crt); measured into the image as the only CA the cVM "
                         "trusts for its OKMS, and the only one the build trusts")
    ap.add_argument("--okms-insecure-http", action="store_true",
                    help="--key-mode okms: admit an http OKMS URL, for a fake OKMS only")
    ap.add_argument("--cp", required=True, help="control plane endpoint, https://…")
    ap.add_argument("--region", required=True)
    ap.add_argument("--tenant", required=True)
    ap.add_argument("--ca-cert", default=None)
    ap.add_argument("--agent", required=True, help="the occam-agent binary")
    ap.add_argument("--image-id", default=None)
    ap.add_argument("--data-size", default="4G")
    ap.add_argument("--weights-size", default=None,
                    help="a GPU profile only, and required with one: the size of weights.img, the volume the "
                         "cVM formats at its first use and opens once its agent is released <image id>-weights")
    ap.add_argument("--weights-image", default=None,
                    help="the weights volume its model owner sealed (occam-image weights pack), with its "
                         "record and key beside it; in place of --weights-size")
    ap.add_argument("--weights-root-hash", default=None,
                    help="the volume's verity root hash, pinned in the image's verified root")
    ap.add_argument("--weights-cpu-dev", action="store_true",
                    help="development only: an owner's volume in a SEV-SNP CPU image (whole key), its key "
                         "released on a CPU result; refused on a GPU profile")
    ap.add_argument("--plain-volume", action="append", default=[], metavar="NAME=PATH:SIZE[:follow-symlinks]",
                    help="a dedicated disk mounted on PATH (under /srv, /mnt or /var/lib) that is NOT encrypted "
                         "and has NO integrity, for public data the application verifies itself; no symbolic "
                         "link on it is followed unless the entry ends with :follow-symlinks; SEV-SNP only; "
                         f"repeatable, {PLAIN_MAX} at most")
    ap.add_argument("--overlay", default="data", choices=("data", "tmpfs"))
    ap.add_argument("--target", default="image-guest", choices=TARGETS,
                    help="image-guest (default): launched by image-guest.sh on an oCCAM host; nova: an OpenStack "
                         "Nova direct kernel boot (SEV-SNP, DHCP), its credential from Nova's metadata service")
    ap.add_argument("--nova-custom-cpu", action="store_true",
                    help="--target nova with a profile naming snp.vcpu_type: the compute host runs Nova's "
                         "cpu_mode = custom with that model (recorded in the manifest's nova.cpu)")
    ap.add_argument("--net", default="dhcp")
    ap.add_argument("--share-releaser", default=None)
    ap.add_argument("--secret", action="append", default=[], metavar="NAME=PATH",
                    help="an application secret the running system's agent claims once enrolled, written to "
                         "PATH under /run/occam/secrets/ (NAME?=PATH when it may be absent); repeatable")
    ap.add_argument("--secret-value", action="append", default=[], metavar="NAME=FILE",
                    help="the value of an application secret given with --secret, read only to measure its "
                         "commitment; written nowhere; repeatable")
    ap.add_argument("--split-signer", default=None, metavar="THUMBPRINT",
                    help="--key-mode split: the RFC 7638 thumbprint of the tenant's policy key, measured as "
                         "OCCAM_SPLIT_SIGNER; the agent takes a value no commitment names only signed by it "
                         "(register signs it). Required in that mode when such a value is claimed")
    ap.add_argument("--kernel-version", default=None)
    ap.add_argument("--ovmf", default=None,
                    help="the profile's firmware (its SHA-256 is checked), for the expected measurement")
    ap.add_argument("--claim-tries", type=int, default=5)
    ap.add_argument("--init", default=str(INIT_SOURCE))
    ap.add_argument("--out", default="/out")
    ap.add_argument("--container-digest", default=os.environ.get("OCCAM_IMAGE_CONTAINER_DIGEST", "unknown"),
                    help="the builder image digest, recorded in the manifest (the CLI passes it)")
    ap.add_argument("--uid", type=int, default=None)
    ap.add_argument("--gid", type=int, default=None)
    args = ap.parse_args(argv)
    if not 1 <= args.claim_tries <= 999:
        ap.error("--claim-tries must be 1 to 999")
    return args


def _terminate(signum, _frame):
    # docker stop sends SIGTERM: raise, so build()'s `finally` closes the
    # mapper, detaches the loops and unmounts before the container goes.
    raise BuildError(f"stopped by signal {signum}: mounts, mapper and loop devices released")


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # `weights-pack`: the model owner's tool, in the same container.
    pack = bool(argv) and argv[0] == "weights-pack"
    args = pack_parse_args(argv[1:]) if pack else parse_args(argv)
    started = time.monotonic()
    signal.signal(signal.SIGTERM, _terminate)
    try:
        weights_pack(args) if pack else build(args)
    except BuildError as e:
        log(f"\nFAILED: {e}")
        return 1
    except OSError as e:
        # A leftover of a killed run, a full disk, a missing device: said in
        # one line, not as a traceback.
        log(f"\nFAILED: {e.__class__.__name__}: {e}")
        return 1
    log(f"done in {time.monotonic() - started:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
