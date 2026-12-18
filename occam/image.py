"""``occam-image``: build, register and verify a cVM (Confidential VM) image.

The contract is the image builder's architecture (its interfaces between
the components, keys, policy and launch profiles). SEV-SNP and TDX alike;
a TDX registration sends ``root_hash`` to ``/compute?tee_type=TDX`` (a service
that does not read it answers 400). Two builds of one image are identical
(builder, image id, root hash, initrd, measurement).

Five commands::

    occam-image build    --qcow2 app.qcow2 --profile snp-epyc-v4-2c-2g --key-mode split|whole \\
                         --cp https://<control plane> --tenant <uuid> --region <region> \\
                         --agent <occam-agent> --out out/ [--share-releaser-url URL]
    occam-image register out/ --cp … --client-secret-file … --key tenant.pem --policies policies.json \\
                         --ovmf <the profile's OVMF>
    occam-image verify   out/ [--ovmf <the profile's OVMF>]

``--firmware [REF]`` replaces ``--ovmf`` in ``build``,
``register`` and ``verify``: the profile's firmware - or REF, a published name
or SHA-256 - taken from the control plane's ``GET /.well-known/firmware``,
verified by its SHA-256 and cached (:mod:`occam.firmware`).
``--ca-cert FILE`` reaches a control plane whose TLS certificate a private
CA issued, in ``build``, ``verify``, ``register`` and ``releaser``
(``--insecure`` sends the client secret to whoever answers).
``--insecure`` and ``--ca-cert`` together are refused.
    occam-image releaser out/ --decision-plane-measurement <96 hex> [--listen ADDR:PORT] [--print-systemd-unit]
    occam-image profiles

- ``build`` runs the pinned builder container (``occam-image-builder:<tool
  version>``, ``--privileged``: LUKS needs device-mapper) over the customer's
  QCOW2. It only assembles and prints the ``docker`` command; the
  transformation is the container's.
- ``register`` has the **service** compute the measurement from the outputs
  (``/compute``, ``source = build``) and refuses a value other than the one
  the builder expected; creates the image's policy ``image-<id>``
  (``require_measured_root``, ``require_split_secret`` per key mode), adds it
  to the tenant's own policy file and re-signs the set (and the whitelist when
  gate 2 is required); then
  uploads the two disk secrets and shreds the files it uploaded, each read
  back first. A GPU image (manifest version 2):
  its policy names the composite type with a GPU part that constrains
  without requiring, and its weights key is stored first with
  ``require_gpu_evidence`` (the two-step release), deleted again if the
  service does not hold that requirement on reading it back; an
  ``image-<id>`` already in the policy file is held to that shape before
  anything is written (:func:`image_policy_problem`). It reads
  neither ``root.img`` nor ``data.img`` and does not require them; ``--kept-elsewhere`` registers a split image on a machine
  that does not hold the customer's shares.
- ``verify`` recomputes what the outputs let it recompute locally.
- ``releaser`` runs :mod:`occam.share_releaser` for a split-mode image
  from ``out/registration.json``, which ``register`` writes; a GPU image's
  weights share only on a result whose GPUs the service verified (``--require-gpu``;
  ``--gpu-hwmodel`` pins the chip); ``--min-snp-tcb`` hands the tenant's
  SEV-SNP TCB floor to it.
- ``profiles`` lists the launch profiles.

An SDK installed with pip carries the builder, the guest init and the
profiles as package data (``occam/_image_assets``, generated from the
source repository); a checkout of the source repository is used instead
when there is one, and the log says which.

Nothing here is required: every step is a documented transformation.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import shlex
import shutil
import ssl
import subprocess
import sys
import tempfile
import urllib.parse
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import _cli, okms_release, secret_split
from ._files import write_text_atomic
from .client import VMM_CLOUD_HYPERVISOR, VMM_QEMU
from .errors import ApiError, OccamError

#: The tool's version: the builder container's tag, and ``manifest.tool``.
TOOL_VERSION = "0.4.1"
CONTAINER_REPO = "occam-image-builder"
CONTAINER_IMAGE = f"{CONTAINER_REPO}:{TOOL_VERSION}"

MANIFEST_VERSION = 1
#: The manifest versions this tool reads: 2 is a GPU
#: image's (a profile with ``gpu``, the weights key, the key ``weights``);
#: 3 a SEV-SNP CPU image that opens its model owner's
#: weights volume, built with ``--weights-cpu-dev`` (development only: its
#: weights key is stored without ``require_gpu_evidence``).
MANIFEST_VERSIONS = (1, 2, 3)
#: The most plain volumes an image has, the builder's PLAIN_MAX.
PLAIN_VOLUMES_MAX = 4
#: What every plain volume is mounted with; `,nosymfollow` too unless the
#: volume was built with `:follow-symlinks` (the builder's rule).
PLAIN_MOUNT_OPTIONS = "nodev,nosuid,noexec"
#: The record ``occam-image weights pack`` writes beside its volume.
WEIGHTS_FORMAT = "occam-weights/v1"
#: A version-3 image's weights key, said at every registration.
WEIGHTS_CPU_DEV_WARNING = (
    "WARNING --weights-cpu-dev: {name} is stored WITHOUT require_gpu_evidence: the service releases it on a CPU "
    "result. Development only - a model whose owner requires its GPUs' evidence goes in a GPU image")
#: A GPU image's weights key (``<id>-weights``) is stored with
#: ``require_gpu_evidence`` and read back before its file is shredded (the
#: two-step release): what a service that ignores the field answers.
WEIGHTS_REQUIREMENT_NOT_HELD = (
    "the service holds {name} without require_gpu_evidence: it predates the two-step release and "
    "would release the weights key on the CPU-only result of the image's initramfs. The secret was deleted "
    "again and {path} was not shredded; register this image against a service that holds require_gpu_evidence")
#: A ``tdx.devices`` entry: the plain shape, or a GPU's VFIO function on its
#: root port through iommufd - the shapes image-guest.sh launches.
_TDX_DEVICE = re.compile(r"[A-Za-z0-9_.,=-]+"
                         r"|vfio-pci,host=[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7],bus=pci\.[0-9]+,iommufd=iommufd0")
PROFILE_VERSION = 1
TEES = ("SEV_SNP", "TDX")
#: The image key modes. whole: oCCAM stores each
#: key whole, sealed under the tenant's OKMS key, which the operator can read;
#: split: 2-of-2, oCCAM one share and the customer's releaser the other;
#: customer: oCCAM stores NO value, the customer's releaser holds each key
#: whole and releases it on a result it verified itself.
KEY_MODES = ("whole", "split", "customer")
#: The modes in which oCCAM stores a value or a share: the weights volume
#: (``weights pack``) offers these only, ``customer`` not being built there
#: (``occam-k8s`` offers every mode: ``occam.k8s.POOL_KEY_MODES``).
STORED_KEY_MODES = ("whole", "split")
#: The modes whose keys the customer's releaser serves (``keys/*.kept``).
RELEASER_KEY_MODES = ("split", "customer")
#: Every mode ``occam-image build`` accepts: ``KEY_MODES`` and
#: ``okms``, in which oCCAM stores nothing and the customer's OKMS releases
#: each key, encrypted in the image, to an attested cVM. ``KEY_MODES`` keeps
#: its three values: the service's test reads its
#: line as the modes the service knows, and ``occam.k8s.POOL_KEY_MODES`` is
#: that tuple, so no Kubernetes pool is offered ``okms``.
IMAGE_KEY_MODES = KEY_MODES + ("okms",)
#: The modes in which oCCAM stores no value of the image.
NOTHING_STORED_KEY_MODES = ("customer", "okms")
#: The six options of the key mode ``okms`` and the paths the builder
#: container sees the credentials at (mounted read only).
OKMS_CONTAINER_CERT = "/okms/client.crt"
OKMS_CONTAINER_KEY = "/okms/client.key"
OKMS_CONTAINER_CA = "/okms/ca.crt"
#: Where ``register`` writes the OKMS key policy to set.
OKMS_POLICY_FILE = "okms-policy.json"
#: A key's blob in ``keys/`` (the builder's OKMS_BLOB_SUFFIX).
OKMS_BLOB_SUFFIX = ".okms"
#: The six options of the key mode ``okms`` (``occam-image build``'s and the
#: builder's), as argparse names them.
OKMS_OPTIONS = ("okms_url", "okms_key_id", "okms_client_cert", "okms_client_key", "okms_ca_cert",
                "okms_insecure_http")
#: The flag without which ``--key-mode whole`` is refused: a key stored whole is sealed under the
#: tenant's OKMS key, which OKMS opens for its client certificate without any
#: attestation, and that certificate is on the control plane's host.
ACK_OPERATOR_ACCESS = "--acknowledge-operator-access"
WHOLE_MODE_NOTICE = ("in whole mode oCCAM stores each key whole, sealed under your OKMS key, which the operator of "
                     "the control plane can open without any attestation: the enclave protects the verdict, not "
                     "these keys")


__all__ = [
    "ImageError",
    "build",
    "list_profiles",
    "load_manifest",
    "main",
    "read_profile",
    "register",
    "releaser",
]


def key_mode_refusal(key_mode: str, acknowledged: bool) -> str | None:
    """Why a build in ``key_mode`` is refused, or None: whole mode only with
    the acknowledgement, the acknowledgement only with whole mode. The one
    rule ``occam-image build`` and ``occam-k8s node-image build`` apply."""
    if key_mode == "whole" and not acknowledged:
        return (f"--key-mode whole needs {ACK_OPERATOR_ACCESS}: {WHOLE_MODE_NOTICE}. Use --key-mode split to keep "
                "the keys from the operator, or pass the flag to accept it")
    if key_mode != "whole" and acknowledged:
        return f"{ACK_OPERATOR_ACCESS} is for --key-mode whole only: the other modes keep no whole key with oCCAM"
    return None
#: ``K_root`` and ``K_data``: 64 random bytes each (the contract's ``*.key``).
KEY_LEN = 64
#: The files every build writes into ``--out``, keys aside.
IMAGE_FILES = ("vmlinuz", "initrd.img", "cmdline", "root.img", "data.img", "manifest.json")
#: Where the root container starts in a Nova image's root.img: its one GPT
#: partition, at sector 2048 (the builder's ``GPT_START_BYTES``).
NOVA_ROOT_PARTITION_START = 2048 * 512
#: The ones ``register`` reads: the manifest and the
#: measurement's inputs. Never ``root.img`` or ``data.img``, whose root hash
#: the manifest carries: they need not travel to the machine that registers.
REGISTER_FILES = ("vmlinuz", "initrd.img", "cmdline", "manifest.json")
#: The TDX digests the builder records in ``manifest.tdx`` (96 hex each).
TDX_MANIFEST_KEYS = ("kernel_authenticode_sha384", "initrd_sha384")
#: A profile's ``tdx.acpi`` keys, and the ``/compute`` parameter each one is.
ACPI_PARAMS = {"table_loader": "acpi_table_loader_sha384", "rsdp": "acpi_rsdp_sha384",
               "tables": "acpi_tables_sha384"}

# parents[3] of this file is the source repository's root when the SDK runs
# from a checkout of it.
_REPO = pathlib.Path(__file__).resolve().parents[3]
#: The builder, the guest scripts and the launch profiles, shipped in the
#: wheel for an SDK installed with pip and no checkout. Generated from the
#: source repository, and held there to the source's bytes.
_PACKAGED = pathlib.Path(__file__).resolve().parent / "_image_assets"
#: The builder's files: the three of the
#: ``docker build`` context, and the pins the CLI passes as build arguments.
BUILDER_FILES = ("Dockerfile", "build.py", "tdx_launch.py", "pins.env")
#: The image scripts: the guest init (required; the Dockerfile
#: COPYs it) and the host launcher (copied when present).
GUEST_FILES = ("image-init.sh", "image-guest.sh")
#: The SDK's own modules the Dockerfile COPYs, unchanged (one implementation).
SDK_CONTEXT_MODULES = ("tdx_image.py", "tdx_measurement.py", "okms_release.py")
REGISTRATION_VERSION = 1
#: The share releaser's port by convention, and its own default address.
RELEASER_LISTEN = "127.0.0.1:8099"
#: What register prints for the releaser's address. The address the cVMs reach
#: is the --share-releaser-url the image was built with, measured into it and
#: not recorded in manifest.json; a port printed here would be copied, right
#: or wrong, by whoever starts the releaser. When
#: the manifest records the URL, register prints where the releaser listens
#: for it instead (listen_of: 127.0.0.1:<port> for http://10.0.2.2:<port>).
RELEASER_LISTEN_HINT = "<host:port of the --share-releaser-url given to build>"
#: The gateway of QEMU's user networking (slirp): a guest launched with
#: ``-netdev user``, as image-guest.sh launches a TD, reaches this host's
#: 127.0.0.1 at that address, which no interface of the host carries.
QEMU_USER_NET_GATEWAY = "10.0.2.2"
#: Where this host receives what a guest on QEMU user networking sends to
#: QEMU_USER_NET_GATEWAY.
HOST_LOOPBACK = "127.0.0.1"


class ImageError(OccamError):
    """A refusal of ``occam-image``, with its reason."""


# ── validation ─────────────────────────────────────────────────────────────


def _is_hex(value: Any, n: int) -> bool:
    return isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{n}}}", value) is not None


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise ImageError(msg)


def validate_profile(p: Any) -> dict[str, Any]:
    """A launch profile (version 1), or :class:`ImageError` naming the field."""
    _require(isinstance(p, dict), "the profile is not a JSON object")
    _require(p.get("version") == PROFILE_VERSION, f"profile version {p.get('version')!r}: this tool reads {PROFILE_VERSION}")
    _require(isinstance(p.get("name"), str) and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", p["name"]) is not None,
             f"profile name {p.get('name')!r}: lowercase letters, digits, '.' and '-'")
    _require(p.get("tee") in TEES, f"profile tee {p.get('tee')!r}: one of {', '.join(TEES)}")
    ovmf = p.get("ovmf")
    _require(isinstance(ovmf, dict), "profile ovmf: an object {sha256, source}")
    sha = ovmf.get("sha256")
    _require(_is_hex(sha, 64), f"profile ovmf.sha256 {sha!r}: 64 lowercase hex")
    _require(isinstance(ovmf.get("source"), str) and bool(ovmf["source"]), "profile ovmf.source: how to obtain the firmware")
    _require(isinstance(p.get("vcpus"), int) and not isinstance(p["vcpus"], bool) and p["vcpus"] > 0,
             f"profile vcpus {p.get('vcpus')!r}: a positive integer")
    _require(isinstance(p.get("memory"), str) and re.fullmatch(r"[1-9][0-9]*[MG]", p["memory"]) is not None,
             f"profile memory {p.get('memory')!r}: QEMU's -m with its unit, e.g. 2G")
    if p["tee"] == "SEV_SNP" and isinstance(p.get("snp"), dict) and p["snp"].get("vmm") is not None:
        # A Cloud Hypervisor launch of an IGVM stage0 (profile_vmm): no CPU
        # model or signature (its save areas carry rdx 0, none enters the
        # measurement), buildigvm's SEV features, no GPU.
        snp = p["snp"]
        _require(snp["vmm"] == VMM_CLOUD_HYPERVISOR,
                 f"profile snp.vmm {snp['vmm']!r}: {VMM_CLOUD_HYPERVISOR}, or no vmm for QEMU")
        _require(snp.get("vcpu_type") is None and snp.get("vcpu_sig") is None,
                 "profile snp: a cloud-hypervisor profile names neither vcpu_type nor vcpu_sig (its save areas "
                 "carry rdx 0: no CPU signature enters its measurement)")
        _require(snp.get("sev_features") == 1 and not isinstance(snp.get("sev_features"), bool),
                 "profile snp.sev_features: 1 for a cloud-hypervisor profile (buildigvm's value)")
        _require(p.get("gpu") is None, "a cloud-hypervisor profile names no GPU")
        _require(p.get("tdx") is None, "a SEV_SNP profile has tdx: null")
    elif p["tee"] == "SEV_SNP":
        snp = p.get("snp")
        _require(isinstance(snp, dict), "a SEV_SNP profile needs snp {vcpu_type or vcpu_sig, sev_features}")
        # Exactly one of the two: a QEMU model name, or the CPU signature
        # itself for a launcher that runs -cpu host (OpenStack Nova). A key
        # set to null counts as absent, as the builder reads it
        # (build.py snp_cpu_problem).
        _require((snp.get("vcpu_type") is None) != (snp.get("vcpu_sig") is None),
                 "profile snp: exactly one of vcpu_type (QEMU's -cpu model) and vcpu_sig (CPUID leaf 1 EAX)")
        if snp.get("vcpu_type") is not None:
            _require(isinstance(snp.get("vcpu_type"), str) and bool(snp["vcpu_type"]), "profile snp.vcpu_type: QEMU's -cpu model")
        else:
            sig = snp["vcpu_sig"]
            _require(isinstance(sig, int) and not isinstance(sig, bool) and 0 < sig < 2 ** 32,
                     f"profile snp.vcpu_sig {sig!r}: CPUID leaf 1 EAX, an integer from 1 to 2^32 - 1")
        _require(isinstance(snp.get("sev_features"), int) and not isinstance(snp["sev_features"], bool)
                 and snp["sev_features"] >= 0, "profile snp.sev_features: a non-negative integer")
        _require(p.get("tdx") is None, "a SEV_SNP profile has tdx: null")
    else:
        tdx = p.get("tdx")
        _require(isinstance(tdx, dict), "a TDX profile needs tdx {qemu, acpi}")
        _require(isinstance(tdx.get("qemu"), str) and bool(tdx["qemu"]), "profile tdx.qemu: the QEMU package version")
        acpi = tdx.get("acpi")
        _require(isinstance(acpi, dict), "profile tdx.acpi: {table_loader, rsdp, tables}")
        for k in ("table_loader", "rsdp", "tables"):
            _require(_is_hex(acpi.get(k), 96), f"profile tdx.acpi.{k}: 96 lowercase hex (SHA-384)")
        # The devices those digests were generated with, in -device order.
        # Optional here, so that `profiles` lists a profile generated
        # without it; build, register and verify refuse one that is not
        # an image's launch (tdx_launch_problem).
        devices = tdx.get("devices")
        _require(devices is None or (isinstance(devices, list) and all(
            isinstance(d, str) and _TDX_DEVICE.fullmatch(d) is not None for d in devices)),
            "profile tdx.devices: the QEMU -device arguments its ACPI digests were generated with, in order")
        _require(p.get("snp") is None, "a TDX profile has snp: null")
    if p.get("gpu") is not None:
        profile_gpu(p)
    return p


def profile_gpu(p: dict[str, Any], sources: ImageSources | None = None) -> dict[str, Any] | None:
    """A profile's GPUs: None without the key ``gpu``, else the
    checked ``{count, vfio, kernel_params}``, by the builder's own rule
    (``build.py`` ``gpu_of``, loaded as for an application secret): one rule,
    the one the image is built with. :class:`ImageError` names the field."""
    if p.get("gpu") is None:
        return None
    bld = load_builder(sources)
    try:
        return bld.gpu_of(p)
    except bld.BuildError as e:
        raise ImageError(f"profile {e}") from None


def tdx_launch_problem(profile: dict[str, Any]) -> str | None:
    """Why a TDX profile cannot launch an image, or None.

    A TD measures its device list through the ACPI tables in RTMR0, and an
    image's TD has one list since the enrolment credential's drive is
    attached at every TDX launch: the profile's ACPI digests hold for that
    list or for no launch of an image. The builder's
    ``tdx_launch.image_launch_problem`` answers, the one reading of it that
    the builder, ``image-guest.sh`` (its shell counterpart, held to it by
    its own tests) and this module share.
    None for a SEV-SNP profile: SEV-SNP measures no device.
    """
    if profile.get("tee") != "TDX":
        return None
    return load_tdx_launch().image_launch_problem(profile)


def cmdline_problems(cmdline: str, root_hash: str, image_id: str) -> list[str]:
    """What is wrong with a measured command line, if anything.

    It must carry exactly one ``roothash=`` token, equal to the manifest's,
    and exactly one ``occam.image=<id>``. The service checks the first itself
    (``occam_shared::measured_root``); this is the local reading of the same
    rule, so ``verify`` can say it before anything is uploaded.
    """
    out = []
    toks = cmdline.split()
    rh = [t[len("roothash="):] for t in toks if t.startswith("roothash=")]
    if len(rh) != 1:
        out.append(f"the command line carries {len(rh)} roothash= token(s), not exactly one")
    elif rh[0] != root_hash:
        out.append(f"roothash={rh[0][:16]}… on the command line, the manifest says {root_hash[:16]}…")
    ids = [t[len("occam.image="):] for t in toks if t.startswith("occam.image=")]
    if len(ids) != 1:
        out.append(f"the command line carries {len(ids)} occam.image= token(s), not exactly one")
    elif ids[0] != image_id:
        out.append(f"occam.image={ids[0]} on the command line, the manifest says {image_id}")
    return out


def validate_manifest(m: Any) -> dict[str, Any]:
    """``manifest.json`` (version 1), or :class:`ImageError` naming the field."""
    _require(isinstance(m, dict), "manifest.json is not a JSON object")
    _require(m.get("version") in MANIFEST_VERSIONS,
             f"manifest version {m.get('version')!r}: this tool reads {', '.join(map(str, MANIFEST_VERSIONS))}")
    iid = m.get("image_id")
    _require(_is_hex(iid, 12), f"manifest image_id {iid!r}: 12 lowercase hex")
    _require(isinstance(m.get("tool"), str) and m["tool"].startswith("occam-image "),
             f"manifest tool {m.get('tool')!r}: 'occam-image <version>'")
    _require(isinstance(m.get("container"), str) and bool(m["container"]), "manifest container: the builder image's digest")
    try:
        validate_profile(m.get("profile"))
    except ImageError as e:
        raise ImageError(f"manifest profile: {e}") from None
    _require(m.get("key_mode") in IMAGE_KEY_MODES,
             f"manifest key_mode {m.get('key_mode')!r}: {', '.join(IMAGE_KEY_MODES)}")
    _require(_is_hex(m.get("root_hash"), 64), f"manifest root_hash: 64 lowercase hex, got {str(m.get('root_hash'))[:80]!r}")
    _require(isinstance(m.get("fs_size"), int) and not isinstance(m["fs_size"], bool) and m["fs_size"] > 0,
             f"manifest fs_size {m.get('fs_size')!r}: the size of F in bytes")
    # Version 2 is a GPU image's, and only a GPU image is version 2 - its
    # profile names its GPUs, its secrets the weights key.
    # 3: a SEV-SNP whole-key CPU image with its owner's weights volume.
    gpu = m["profile"].get("gpu") is not None
    if m["version"] == 3:
        _require(not gpu and m["profile"]["tee"] == "SEV_SNP" and m.get("key_mode") == "whole",
                 "manifest version 3 (--weights-cpu-dev): a SEV-SNP whole-key image without GPU")
    else:
        _require(gpu == (m["version"] == 2),
                 f"manifest version {m['version']} with a profile that {'names' if gpu else 'names no'} GPU: "
                 "a GPU image's manifest is version 2, any other version 1 (or 3 under --weights-cpu-dev)")
    want = {"root": f"{iid}-root", "data": f"{iid}-data"}
    if m["version"] in (2, 3):
        want["weights"] = f"{iid}-weights"
        w = m.get("weights")
        base = {"size", "serial", "device", "mount"}
        owner = {"source", "format", "root_hash", "fs_size", "cpu_dev"}
        _require(isinstance(w, dict) and set(w) in (base, base | owner)
                 and isinstance(w["size"], int) and not isinstance(w["size"], bool) and w["size"] > 0
                 and all(isinstance(w[k], str) and bool(w[k]) for k in ("serial", "device", "mount")),
                 f"manifest weights {w!r}: {{size (bytes, positive), serial, device, mount}}, and an owner's "
                 "volume's source, format, root_hash, fs_size and cpu_dev")
        if set(w) != base:
            _require(w["source"] == "owner" and w["format"] == WEIGHTS_FORMAT and _is_hex(w["root_hash"], 64)
                     and isinstance(w["fs_size"], int) and not isinstance(w["fs_size"], bool)
                     and w["fs_size"] > 0 and w["fs_size"] % 4096 == 0 and w["cpu_dev"] is (m["version"] == 3),
                     f"manifest weights {w!r}: an owner's volume (source owner, format {WEIGHTS_FORMAT}, root_hash "
                     "64 lowercase hex, fs_size a multiple of 4096, cpu_dev true exactly in version 3)")
        else:
            _require(m["version"] == 2, "manifest weights: a version-3 image's volume is its owner's")
    else:
        _require("weights" not in m, "manifest weights: a GPU image's (version 2), or version 3's, only")
    # The key mode customer, built for an image without GPU or
    # weights volume only, and always with the releaser that holds its keys.
    if m["key_mode"] == "customer":
        _require(m["version"] == 1 and m.get("share_releaser_url"),
                 "manifest key_mode customer: an image without GPU or weights volume (version 1), with the "
                 "share_releaser_url of the releaser that holds its keys")
    # The key mode okms, for an image without GPU or weights
    # volume, without releaser, naming its OKMS and its key; every secret
    # committed (the agent refuses an uncommitted one in that mode).
    if m["key_mode"] == "okms":
        o = m.get("okms")
        _require(m["version"] == 1 and m.get("share_releaser_url") is None,
                 "manifest key_mode okms: an image without GPU or weights volume (version 1), without releaser "
                 "(share_releaser_url null)")
        # ca_sha256: the SHA-256 of the measured OCCAM_OKMS_CA
        # line, present exactly for an https OKMS.
        https = isinstance(o, dict) and isinstance(o.get("url"), str) and o["url"].startswith("https://")
        _require(isinstance(o, dict) and set(o) == ({"url", "key_id", "ca_sha256"} if https else {"url", "key_id"})
                 and okms_release.url_problem(o["url"]) is None and o["url"] == o["url"].rstrip("/")
                 and okms_release.key_id_problem(o["key_id"]) is None
                 and (not https or (isinstance(o["ca_sha256"], str) and re.fullmatch(r"[0-9a-f]{64}", o["ca_sha256"]))),
                 f"manifest okms {o!r}: {{url (the OKMS, trailing slashes trimmed), key_id (a lowercase UUID), "
                 "ca_sha256 (64 lowercase hex, an https OKMS's measured CA, and only then)}}")
        _require(isinstance(m.get("secret_commitments"), dict) and m.get("uncommitted_secrets") == [],
                 "manifest key_mode okms: every secret committed (secret_commitments, uncommitted_secrets [])")
    else:
        _require("okms" not in m, "manifest okms: a key mode okms image's only")
    _require(m.get("secrets") == want, f"manifest secrets {m.get('secrets')!r}: must be {want}")
    k = m.get("kernel")
    _require(isinstance(k, dict) and isinstance(k.get("version"), str) and bool(k["version"]) and _is_hex(k.get("sha256"), 64),
             "manifest kernel: {version, sha256 (64 lowercase hex)}")
    _require(_is_hex(m.get("initrd_sha256"), 64), "manifest initrd_sha256: 64 lowercase hex")
    _require(_is_hex(m.get("agent_sha256"), 64), "manifest agent_sha256: 64 lowercase hex")
    if m["profile"]["tee"] == "TDX":
        t = m.get("tdx")
        _require(isinstance(t, dict) and all(_is_hex(t.get(k), 96) for k in TDX_MANIFEST_KEYS),
                 "manifest tdx: {kernel_authenticode_sha384, initrd_sha384}, 96 lowercase hex each, for a TDX profile")
    else:
        _require(m.get("tdx") is None, "manifest tdx: null for a SEV_SNP profile")
    _require(isinstance(m.get("cmdline"), str) and bool(m["cmdline"]) and "\n" not in m["cmdline"],
             "manifest cmdline: one line")
    problems = cmdline_problems(m["cmdline"], m["root_hash"], iid)
    _require(not problems, "manifest cmdline: " + "; ".join(problems))
    em = m.get("expected_measurement")
    _require(em is None or _is_hex(em, 96), f"manifest expected_measurement: 96 lowercase hex or null, got {str(em)[:100]!r}")
    _require(isinstance(m.get("changes"), list) and all(isinstance(c, str) for c in m["changes"]),
             "manifest changes: a list of strings")
    # The control plane and the releaser address the image was built for,
    # absent from an earlier builder's manifest (None then).
    cp = m.get("cp")
    _require(cp is None or (isinstance(cp, str) and cp.startswith("https://") and len(cp) > len("https://")),
             f"manifest cp {cp!r}: the control plane's https:// URL")
    url = m.get("share_releaser_url")
    if m["key_mode"] == "whole":
        _require(url is None, f"manifest share_releaser_url {url!r}: null for a whole-key image")
    elif m["key_mode"] == "okms":
        _require(url is None, f"manifest share_releaser_url {url!r}: null for an okms image")
    else:
        _require(url is None or (isinstance(url, str) and urllib.parse.urlsplit(url).scheme in ("http", "https")
                                 and bool(urllib.parse.urlsplit(url).hostname)),
                 f"manifest share_releaser_url {url!r}: the releaser's http:// URL")
    # Absent from the manifests of earlier builders, which had none.
    apps = m.get("app_secrets", [])
    _require(isinstance(apps, list) and all(
        isinstance(s, dict) and set(s) == {"name", "secret", "path", "optional"} and isinstance(s["name"], str)
        and isinstance(s["path"], str) and isinstance(s["optional"], bool) for s in apps),
        "manifest app_secrets: a list of {name, secret, path, optional}")
    for s in apps:
        _require(s["secret"] == f"{iid}-{s['name']}",
                 f"manifest app_secrets: {s['name']!r} is stored as {iid}-{s['name']}, not {s['secret']!r}")
    if apps:
        try:
            check_app_secrets([app_secret_entry(s) for s in apps], gpu=has_weights(m))
        except ImageError as e:
            raise ImageError(f"manifest app_secrets: {e}") from None
    # Absent from the manifests of earlier builders.
    if "secret_commitments" in m or "uncommitted_secrets" in m:
        sc, un = m.get("secret_commitments"), m.get("uncommitted_secrets")
        _require(isinstance(sc, dict) and all(isinstance(k, str) and k.startswith(f"{iid}-") and _is_hex(v, 64)
                                              for k, v in sc.items())
                 and {f"{iid}-root", f"{iid}-data"} <= set(sc),
                 "manifest secret_commitments: {<image id>-name: 64 lowercase hex}, the two disk keys among them")
        _require(isinstance(un, list) and all(isinstance(s, str) and s.startswith(f"{iid}-") for s in un)
                 and not set(un) & set(sc),
                 "manifest uncommitted_secrets: a list of <image id>-name, none of them committed")
    # The tenant key a split image's agent holds every
    # uncommitted value to. Absent from every other manifest.
    if "split_signer" in m:
        _require(m["key_mode"] == "split" and isinstance(m["split_signer"], str)
                 and re.fullmatch(r"[A-Za-z0-9_-]{43}", m["split_signer"]) is not None,
                 f"manifest split_signer {m['split_signer']!r}: a split image's RFC 7638 thumbprint, 43 base64url "
                 "characters")
    # Absent when the image has no plain volume. The
    # disks the launcher attaches besides data.img, NOT encrypted, of a
    # SEV-SNP image without GPU or weights volume.
    if "plain_volumes" in m:
        pv = m["plain_volumes"]
        keys = {"name", "path", "size", "file", "serial", "device", "mount_options", "follow_symlinks",
                "encrypted", "integrity"}
        _require(isinstance(pv, list) and 1 <= len(pv) <= PLAIN_VOLUMES_MAX and m["version"] == 1
                 and m["profile"]["tee"] == "SEV_SNP",
                 f"manifest plain_volumes: 1 to {PLAIN_VOLUMES_MAX} volumes of a SEV-SNP image without GPU or "
                 "weights volume (version 1)")
        for v in pv:
            _require(isinstance(v, dict) and set(v) == keys and isinstance(v["name"], str)
                     and re.fullmatch(r"[a-z][a-z0-9]{0,10}", v["name"]) is not None
                     and v["file"] == plain_volume_file(v["name"]) and v["serial"] == f"occam-pv-{v['name']}"
                     and v["device"] == f"/dev/disk/by-id/virtio-occam-pv-{v['name']}"
                     and isinstance(v["path"], str) and v["path"].startswith("/")
                     and isinstance(v["size"], int) and not isinstance(v["size"], bool) and v["size"] > 0
                     and isinstance(v["follow_symlinks"], bool)
                     and v["mount_options"] == PLAIN_MOUNT_OPTIONS + ("" if v["follow_symlinks"] else ",nosymfollow")
                     and v["encrypted"] is False and v["integrity"] is False,
                     f"manifest plain_volumes: {v!r} is not {{name, path, size, file plain-<name>.img, serial "
                     "occam-pv-<name>, device, follow_symlinks, mount_options nodev,nosuid,noexec (and "
                     "nosymfollow unless follow_symlinks), encrypted false, integrity false}")
        _require(len({v["name"] for v in pv}) == len(pv) and len({v["path"] for v in pv}) == len(pv),
                 "manifest plain_volumes: a name or a mount point twice")
    # An image built for OpenStack Nova (--target nova): absent otherwise.
    # Nova takes os_command_line as the whole measured command line, so it
    # must be the manifest's, and the flavor's vCPUs the profile's.
    if "target" in m or "nova" in m:
        nv = m.get("nova")
        props = (((nv or {}).get("glance") or {}).get("properties") or {}) if isinstance(nv, dict) else {}
        _require(m.get("target") == "nova" and isinstance(nv, dict) and m["version"] == 1
                 and m["profile"]["tee"] == "SEV_SNP" and "plain_volumes" not in m,
                 "manifest target: nova, with its `nova` block, for a SEV-SNP image without GPU, weights or plain "
                 "volumes (version 1)")
        _require(props.get("os_command_line") == m["cmdline"],
                 "manifest nova.glance.properties.os_command_line: Nova's whole command line, the manifest's cmdline")
        _require(isinstance(nv.get("flavor"), dict) and nv["flavor"].get("vcpus") == m["profile"]["vcpus"],
                 "manifest nova.flavor.vcpus: the profile's vcpus, each one a save area of the measurement")
        _require(nv.get("firmware_sha256") == m["profile"]["ovmf"]["sha256"],
                 "manifest nova.firmware_sha256: the profile's firmware")
    return m


def _cp_key(url: str) -> tuple[str, str, str]:
    u = urllib.parse.urlsplit(url.strip())
    return u.scheme.lower(), u.netloc.lower(), u.path.rstrip("/")


def check_cp(m: dict[str, Any], cp: str | None) -> str | None:
    """The control plane for this image: ``cp`` when given, refused unless it
    is the one the image was built for (the manifest's ``cp``);
    else the manifest's, ``None`` for an earlier builder's manifest. The
    image's agent enrols there, and the address is in its measurement."""
    built = m.get("cp")
    if cp is None:
        return built
    if built is not None and _cp_key(cp) != _cp_key(built):
        raise ImageError(f"{_cli.option_source(cp, '--cp')} {cp} is not the control plane image {m['image_id']} was built for ({built}): its "
                         "agent enrols and attests there, and its measurement covers that address. Nothing was done")
    return cp


def host_side_address(host: str) -> str:
    """The address of THIS host where a cVM's requests to ``host`` arrive:
    HOST_LOOPBACK for QEMU_USER_NET_GATEWAY (a TD of image-guest.sh, on QEMU
    user networking, reaches this host's loopback there),
    else ``host`` itself. The one rule; every caller reads it here."""
    return HOST_LOOPBACK if host == QEMU_USER_NET_GATEWAY else host


def _on_user_network(url: str | None) -> bool:
    """Whether ``url`` is an ``http://`` URL whose host this host serves
    elsewhere (host_side_address): QEMU user networking's gateway."""
    if not url:
        return False
    u = urllib.parse.urlsplit(url)
    return u.scheme == "http" and bool(u.hostname) and host_side_address(u.hostname) != u.hostname


def listen_of(url: str) -> str:
    """``ADDRESS:PORT`` where a releaser listens to be reached at ``url``, an
    image's ``--share-releaser-url``: its host as this host receives it
    (host_side_address: 127.0.0.1:<port> for http://10.0.2.2:<port>), and its
    port (80 when it names none). The releaser serves plain HTTP: an
    ``https://`` URL is a proxy in front of it, whose address this cannot
    know."""
    u = urllib.parse.urlsplit(url)
    try:
        port = u.port
    except ValueError:
        raise ImageError(f"share releaser URL {url!r}: its port is not a number") from None
    host = u.hostname
    if u.scheme != "http" or not host:
        raise ImageError(f"share releaser URL {url!r}: http://HOST[:PORT], which the releaser listens on")
    host = host_side_address(host)
    port = port or 80
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def releaser_listen(m: dict[str, Any] | None, fallback: str) -> str:
    """Where the releaser of image ``m`` listens unless told otherwise: the
    host and port of its ``share_releaser_url`` when the manifest records an
    ``http://`` one, 127.0.0.1:<port> when that host is
    10.0.2.2, QEMU user networking's gateway, else
    ``fallback``."""
    url = (m or {}).get("share_releaser_url")
    if url and urllib.parse.urlsplit(url).scheme == "http":
        return listen_of(url)
    return fallback


def loopback_warning(listen: str, m: dict[str, Any] | None) -> str | None:
    """The warning ``occam-image releaser`` prints when it listens on this
    host's loopback, or ``None``. No warning off the loopback, nor where a TD
    on QEMU user networking's requests arrive on this host: an image built
    with http://10.0.2.2:<port> asks 127.0.0.1:<port> here (host_side_address).
    Only that exception: an image built with a loopback URL
    of its own (http://127.0.0.1:<port>, http://localhost:<port>) is warned
    about even when --listen is that address, since a cVM reaches its own
    loopback there, never this host."""
    host = listen.rpartition(":")[0].strip("[]")
    if not (host.startswith("127.") or host in ("localhost", "::1")):
        return None
    url = (m or {}).get("share_releaser_url")
    try:
        # An image's URL whose port is unreadable: an explicit --listen is
        # still accepted, and warned about without a URL.
        served = releaser_listen(m, "")
    except ImageError:
        served = ""
    if served == listen and _on_user_network(url):
        return None
    if served == listen:
        return (f"--listen {listen} is this host's loopback, which no cVM of this image reaches: it was built "
                f"with --share-releaser-url {url}, a loopback a cVM resolves to itself, never to this host (only "
                "QEMU user networking's http://10.0.2.2:<port> arrives here, at 127.0.0.1:<port>); build the "
                "image again with the address of this host its cVMs reach")
    if served:
        return (f"--listen {listen} is this host's loopback, which no cVM of this image reaches: they ask {url}, "
                f"served on this host at {served}")
    return (f"--listen {listen} is this host's loopback, which no cVM reaches unless it runs on QEMU user "
            "networking (a TD of image-guest.sh, its image built with --share-releaser-url "
            "http://10.0.2.2:<port>, served here at 127.0.0.1:<port>): listen on the host:port of the "
            "--share-releaser-url the image was built with")


def load_manifest(out: str | os.PathLike[str]) -> dict[str, Any]:
    path = pathlib.Path(out) / "manifest.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except OSError as e:
        raise ImageError(f"cannot read {path}: {e}") from None
    except json.JSONDecodeError as e:
        raise ImageError(f"{path} is not JSON: {e}") from None
    return validate_manifest(doc)


def has_weights(m: dict[str, Any]) -> bool:
    """Whether the image of manifest ``m`` has a weights volume and key: a
    GPU image (version 2), or a version-3 image (--weights-cpu-dev)."""
    return m.get("version") in (2, 3)


def weights_owner(m: dict[str, Any]) -> bool:
    """Whether its weights volume is the one its model owner sealed."""
    return has_weights(m) and (m.get("weights") or {}).get("source") == "owner"


def plain_volume_file(name: str) -> str:
    """A plain volume's file in ``--out``, the builder's name."""
    return f"plain-{name}.img"


def plain_volumes(m: dict[str, Any]) -> list[dict[str, Any]]:
    """The plain volumes of manifest ``m``: disks
    that are NOT encrypted and have NO integrity; empty for most images."""
    return list(m.get("plain_volumes") or [])


def image_files(m: dict[str, Any]) -> tuple[str, ...]:
    """The files a build of ``m`` wrote into ``--out``, keys aside: a GPU
    image's (version 2) has its weights volume too, and a version 3's; an
    image with plain volumes, each volume's file."""
    return (IMAGE_FILES + (("weights.img",) if has_weights(m) else ())
            + tuple(v["file"] for v in plain_volumes(m)))


def output_problems(out: str | os.PathLike[str], m: dict[str, Any],
                    files: Sequence[str] | None = None) -> list[str]:
    """The image files ``--out`` must hold (keys aside), and ``cmdline`` = the
    manifest's. ``files``: every file a build writes, or
    :data:`REGISTER_FILES` for ``register``."""
    out = pathlib.Path(out)
    files = image_files(m) if files is None else files
    probs = [f"{out / f} is missing" for f in files if not (out / f).is_file()]
    if (out / "cmdline").is_file():
        text = (out / "cmdline").read_bytes().decode("utf-8", errors="replace")
        if text.endswith("\n"):
            probs.append(f"{out / 'cmdline'} ends with a newline: the contract writes one line with none")
        if text.rstrip("\n") != m["cmdline"]:
            probs.append(f"{out / 'cmdline'} differs from the manifest's cmdline")
    return probs


def key_paths(out: str | os.PathLike[str], key_mode: str, gpu: bool = False) -> dict[str, dict[str, pathlib.Path]]:
    """Per secret (``root``, ``data``, and a GPU image's ``weights``):
    ``upload`` - the file sent to oCCAM - and, in split mode,
    ``kept`` - the customer's share, which stays."""
    keys = pathlib.Path(out) / "keys"
    which = ("root", "data", "weights") if gpu else ("root", "data")
    if key_mode == "whole":
        return {w: {"upload": keys / f"{w}.key"} for w in which}
    if key_mode == "customer":
        # Nothing is sent to oCCAM: the whole key is the customer's.
        return {w: {"kept": keys / f"{w}.kept"} for w in which}
    if key_mode == "okms":
        # Nothing is sent to oCCAM and nothing is kept: the
        # blob, which the customer's OKMS alone opens, travels in the image.
        return {w: {"okms": keys / f"{w}{OKMS_BLOB_SUFFIX}"} for w in which}
    return {w: {"upload": keys / f"{w}.held", "kept": keys / f"{w}.kept"} for w in which}


def secret_value(path: pathlib.Path, key_mode: str) -> str:
    """The ``value_b64`` (base64url, unpadded) to upload from a key file.

    whole: ``*.key`` holds the 64 raw bytes, encoded here. split: ``*.held``
    holds the share already in base64url (:mod:`occam.secret_split`'s form),
    decoded and re-encoded so that a wrong length is refused here and not
    discovered at the first boot.
    """
    if key_mode == "whole":
        raw = path.read_bytes()
    else:
        lines = path.read_text(encoding="utf-8").splitlines()
        if not lines or not lines[0].strip():
            raise ImageError(f"{path} is empty")
        try:
            raw = secret_split.unb64u(lines[0])
        except ValueError as e:
            raise ImageError(f"{path} is not base64url: {e}") from None
    if len(raw) != KEY_LEN:
        raise ImageError(f"{path} holds {len(raw)} bytes, not {KEY_LEN}")
    return secret_split.b64u(raw)


def shred(path: str | os.PathLike[str]) -> None:
    """Overwrite a file once with random bytes, flush it to disk, and unlink it.

    What this does not do: on a copy-on-write or journalled filesystem, or an
    SSD, the old blocks may survive the overwrite. ``out/keys`` belongs on a
    disk the customer controls, or a tmpfs.
    """
    p = pathlib.Path(path)
    if not p.exists():
        return
    size = p.stat().st_size
    with open(p, "r+b") as fh:
        fh.write(os.urandom(size))
        fh.flush()
        os.fsync(fh.fileno())
    p.unlink()


def sha256_file(path: str | os.PathLike[str]) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class ImageSources:
    """Where the builder, the guest scripts and the profiles are read from:
    a checkout of the repository when there is one, else the copy packaged
    in the SDK (``occam/_image_assets``, generated from that checkout)."""

    kind: str                 # "checkout" or "packaged"
    root: pathlib.Path
    builder: pathlib.Path     # BUILDER_FILES
    guest: pathlib.Path       # GUEST_FILES
    profiles: pathlib.Path    # <name>.json
    sdk: pathlib.Path         # SDK_CONTEXT_MODULES

    def describe(self) -> str:
        if self.kind == "checkout":
            return f"the checkout at {self.root}"
        return f"the copy packaged in ovhcloud-occam {_sdk_version()} ({self.root})"


def _sdk_version() -> str:
    try:
        from importlib.metadata import PackageNotFoundError, version
        return version("ovhcloud-occam")
    except (ImportError, PackageNotFoundError):
        return "(not installed)"


def image_sources(repo: pathlib.Path | None = None, packaged: pathlib.Path | None = None) -> ImageSources:
    """The source checkout's files when ``repo`` (default: the checkout this
    file sits in, if any) is one, else the packaged copy."""
    repo = _REPO if repo is None else repo
    packaged = _PACKAGED if packaged is None else packaged
    if (repo / "deployment" / "image" / "builder" / "Dockerfile").is_file():
        return ImageSources("checkout", repo, repo / "deployment" / "image" / "builder", repo / "deployment" / "image",
                            repo / "deployment" / "profiles", repo / "clients" / "occam-sdk-python" / "occam")
    if (packaged / "builder" / "Dockerfile").is_file():
        return ImageSources("packaged", packaged, packaged / "builder", packaged, packaged / "profiles",
                            pathlib.Path(__file__).resolve().parent)
    raise ImageError(f"no builder: neither a checkout ({repo / 'deployment' / 'image' / 'builder'}) nor the copy "
                     f"packaged in the SDK ({packaged}); reinstall occam-sdk, or load {CONTAINER_IMAGE} built elsewhere")


def profile_path(ref: str, sources: ImageSources | None = None) -> pathlib.Path:
    """A profile file: ``ref`` itself when it is a file, else ``<ref>.json``
    among the profiles of :func:`image_sources`."""
    path = pathlib.Path(ref)
    if path.is_file():
        return path
    if re.fullmatch(r"[a-z0-9][a-z0-9.-]*", ref) is None:
        raise ImageError(f"no profile {ref!r}: not a file, and not a profile name (lowercase letters, digits, '.', '-')")
    src = sources or image_sources()
    named = src.profiles / f"{ref}.json"
    if not named.is_file():
        known = ", ".join(sorted(p.stem for p in src.profiles.glob("*.json"))) or "none"
        raise ImageError(f"no profile {ref!r}: neither a file nor a profile of {src.describe()} (known: {known})")
    return named


def read_profile(ref: str, sources: ImageSources | None = None) -> dict[str, Any]:
    """A profile by path, or by name from the source checkout's launch profiles
    or, with no checkout, the SDK's packaged copy of it."""
    path = profile_path(ref, sources)
    try:
        p = validate_profile(json.loads(path.read_text(encoding="utf-8")))
    except json.JSONDecodeError as e:
        raise ImageError(f"{path} is not JSON: {e}") from None
    problem = acpi_blob_problem(path, p)
    _require(problem is None, f"profile {path}: {problem}")
    return p


def acpi_blob_problem(path: pathlib.Path, p: dict[str, Any]) -> str | None:
    """A TDX profile may be published with its ACPI blobs, in
    ``<its directory>/acpi/<name>/``; when it is, all three are there and
    each hashes to its ``tdx.acpi`` digest (the digests are the authority).
    None for a profile without them, and for any other TEE. The builder's
    twin is ``build.py``'s ``acpi_blob_problem``."""
    from . import tdx_xcheck
    if p.get("tee") != "TDX":
        return None
    d = path.parent / "acpi" / p["name"]
    if not d.is_dir():
        return None
    missing = [n for n in tdx_xcheck.ACPI_BLOBS.values() if not (d / n).is_file()]
    if missing:
        return f"{d} holds the ACPI blobs but not {', '.join(missing)}"
    probs = tdx_xcheck.blob_problems(d, p)
    return "; ".join(probs) if probs else None


def list_profiles(sources: ImageSources | None = None) -> list[dict[str, Any]]:
    """Every profile of :func:`image_sources`, validated, by name."""
    src = sources or image_sources()
    return [read_profile(str(p)) for p in sorted(src.profiles.glob("*.json"))]


# ── build ───────────────────────────────────────────────────────────────────


def _uid_gid(uid: int | None, gid: int | None) -> tuple[int, int]:
    if uid is None:
        if not hasattr(os, "getuid"):
            raise ImageError("no POSIX uid on this machine: pass --uid and --gid (the owner of --out's files)")
        uid = os.getuid()
    if gid is None:
        if not hasattr(os, "getgid"):
            raise ImageError("no POSIX gid on this machine: pass --gid")
        gid = os.getgid()
    return uid, gid


def docker_run_command(
    *,
    qcow2: str | os.PathLike[str],
    profile: str | os.PathLike[str],
    agent: str | os.PathLike[str],
    ovmf: str | os.PathLike[str],
    out: str | os.PathLike[str],
    key_mode: str,
    cp: str,
    tenant: str,
    region: str,
    uid: int,
    gid: int,
    container_digest: str,
    image: str = CONTAINER_IMAGE,
    data_size: str = "4G",
    ca_cert: str | os.PathLike[str] | None = None,
    share_releaser_url: str | None = None,
    kernel_version: str | None = None,
    image_id: str | None = None,
    net: str = "dhcp",
    ephemeral: bool = False,
    docker: str = "docker",
    secrets: Sequence[str] = (),
    weights_size: str | None = None,
    weights_image: str | os.PathLike[str] | None = None,
    weights_root_hash: str | None = None,
    weights_cpu_dev: bool = False,
    secret_values: dict[str, str | os.PathLike[str]] | None = None,
    plain_volumes: Sequence[str] = (),
    target: str = "image-guest",
    nova_custom_cpu: bool = False,
    okms_url: str | None = None,
    okms_key_id: str | None = None,
    okms_client_cert: str | os.PathLike[str] | None = None,
    okms_client_key: str | os.PathLike[str] | None = None,
    okms_ca_cert: str | os.PathLike[str] | None = None,
    okms_insecure_http: bool = False,
    split_signer: str | None = None,
) -> list[str]:
    """The ``docker run`` that builds the image, as an argument list.

    ``split_signer``: the RFC 7638 thumbprint of the
    tenant's policy key, handed to the builder as ``--split-signer``; None
    (the default) gives the command it gave before.

    ``okms_*`` (the key mode ``okms``): the customer's OKMS and
    its key, and the owner's client certificate, its key and the OKMS's CA,
    each mounted read-only (``/okms/client.crt``, ``/okms/client.key``,
    ``/okms/ca.crt``). The builder needs the network to reach the OKMS. None
    of them given (every other mode), the command is what it was.

    ``plain_volumes``: ``NAME=PATH:SIZE`` entries,
    each a dedicated disk that is NOT encrypted, handed to the builder as
    given.

    ``secret_values``: by application secret's
    name, the file of its value, each mounted read-only at
    ``/secret-values/NAME``: the builder measures its commitment and writes
    the value nowhere.

    Mounts: the QCOW2's directory read-only at ``/in``, ``--out`` at ``/out``,
    ``/dev`` (losetup and device-mapper), the profile at ``/profile.json``, the
    agent at ``/agent/occam-agent``, the profile's firmware at ``/ovmf.fd`` (the
    builder checks its SHA-256 and computes the expected measurement with it)
    and the CA certificate at ``/ca.crt``, each read-only. The arguments after
    the image are those of the builder's ``build.py`` parser, held to it by
    the SDK's tests (``--share-releaser``,
    ``--overlay tmpfs``, ``--container-digest`` among them).

    ``weights_image``: the directory of the owner's volume, its
    record and its key beside it, read-only at ``/weights``.
    """
    q = pathlib.Path(qcow2).resolve()
    cmd = [docker, "run", "--rm", "--privileged",
           "-v", f"{q.parent}:/in:ro",
           "-v", f"{pathlib.Path(out).resolve()}:/out",
           "-v", "/dev:/dev",
           "-v", f"{pathlib.Path(profile).resolve()}:/profile.json:ro",
           "-v", f"{pathlib.Path(agent).resolve()}:/agent/occam-agent:ro",
           "-v", f"{pathlib.Path(ovmf).resolve()}:/ovmf.fd:ro"]
    if ca_cert is not None:
        cmd += ["-v", f"{pathlib.Path(ca_cert).resolve()}:/ca.crt:ro"]
    if weights_image is not None:
        w = pathlib.Path(weights_image).resolve()
        cmd += ["-v", f"{w.parent}:/weights:ro"]
    for name, path in sorted((secret_values or {}).items()):
        cmd += ["-v", f"{pathlib.Path(path).resolve()}:/secret-values/{name}:ro"]
    okms_files = ((okms_client_cert, OKMS_CONTAINER_CERT, "--okms-client-cert"),
                  (okms_client_key, OKMS_CONTAINER_KEY, "--okms-client-key"),
                  (okms_ca_cert, OKMS_CONTAINER_CA, "--okms-ca-cert"))
    for path, at, _flag in okms_files:
        if path is not None:
            cmd += ["-v", f"{pathlib.Path(path).resolve()}:{at}:ro"]
    cmd.append(image)
    cmd += ["--qcow2", f"/in/{q.name}", "--profile", "/profile.json", "--agent", "/agent/occam-agent",
            "--ovmf", "/ovmf.fd",
            "--key-mode", key_mode, "--cp", cp, "--tenant", tenant, "--region", region,
            "--out", "/out", "--uid", str(uid), "--gid", str(gid), "--data-size", data_size,
            "--net", net, "--container-digest", container_digest]
    if ca_cert is not None:
        cmd += ["--ca-cert", "/ca.crt"]
    if share_releaser_url is not None:
        cmd += ["--share-releaser", share_releaser_url]
    if kernel_version is not None:
        cmd += ["--kernel-version", kernel_version]
    if image_id is not None:
        cmd += ["--image-id", image_id]
    if ephemeral:
        cmd += ["--overlay", "tmpfs"]
    for s in secrets:
        cmd += ["--secret", s]
    for name in sorted(secret_values or {}):
        cmd += ["--secret-value", f"{name}=/secret-values/{name}"]
    if weights_size is not None:
        cmd += ["--weights-size", weights_size]
    if weights_image is not None:
        cmd += ["--weights-image", f"/weights/{pathlib.Path(weights_image).resolve().name}",
                "--weights-root-hash", str(weights_root_hash)]
    if weights_cpu_dev:
        cmd += ["--weights-cpu-dev"]
    for v in plain_volumes:
        cmd += ["--plain-volume", v]
    if target != "image-guest":
        # Only when not the default: the command line of every other build
        # is what it was.
        cmd += ["--target", target]
    if nova_custom_cpu:
        cmd += ["--nova-custom-cpu"]
    if split_signer is not None:
        cmd += ["--split-signer", split_signer]
    if okms_url is not None:
        cmd += ["--okms-url", okms_url]
    if okms_key_id is not None:
        cmd += ["--okms-key-id", okms_key_id]
    for path, at, flag in okms_files:
        if path is not None:
            cmd += [flag, at]
    if okms_insecure_http:
        cmd += ["--okms-insecure-http"]
    return cmd


def stage_build_context(dest: str | os.PathLike[str], repo: pathlib.Path | None = None,
                        packaged: pathlib.Path | None = None, sources: ImageSources | None = None) -> pathlib.Path:
    """Copy the builder's files (Dockerfile, ``build.py``, ``tdx_launch.py``),
    the guest scripts (``image-init.sh``, ``image-guest.sh`` when present) and
    the two SDK modules the Dockerfile COPYs into ``dest``, the ``docker
    build`` context - from a checkout when there is one, else from the copy
    packaged in the SDK (:func:`image_sources`)."""
    src = sources or image_sources(repo, packaged)
    dest = pathlib.Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    for name in ("Dockerfile", "build.py", "tdx_launch.py"):
        if not (src.builder / name).is_file():
            raise ImageError(f"no {src.builder / name} in {src.describe()}: the builder is incomplete")
        shutil.copy2(src.builder / name, dest / name)
    # What the Dockerfile COPYs from the context root besides the builder's
    # own files: the guest init, and the two SDK modules the TDX measurement
    # uses, unchanged (one implementation, not a copy).
    if not (src.guest / "image-init.sh").is_file():
        raise ImageError(f"no {src.guest / 'image-init.sh'}: the guest init goes into every image")
    for name in GUEST_FILES:
        if (src.guest / name).is_file():
            shutil.copy2(src.guest / name, dest / name)
    for name in SDK_CONTEXT_MODULES:
        shutil.copy2(src.sdk / name, dest / name)
    return dest


#: The builder is built without BuildKit's default attestations: each build
#: adds a provenance manifest of its own, so the image's id (with the
#: containerd image store, the manifest list's digest, which ``--container-digest``
#: records in the image) moved at every build of identical layers and
#: configuration, and two builds of one recipe never had one measurement.
#: Without them the id is the manifest's, a function of the layers and the
#: configuration. The legacy builder ignores the variable.
BUILDER_BUILD_ENV = {"BUILDX_NO_DEFAULT_ATTESTATIONS": "1"}


def builder_build_env() -> dict[str, str]:
    """The environment of the builder's ``docker build``: this process's,
    with :data:`BUILDER_BUILD_ENV` over it."""
    return {**os.environ, **BUILDER_BUILD_ENV}


def _builder_build_line(cmd: list[str]) -> str:
    return " ".join(f"{k}={v}" for k, v in BUILDER_BUILD_ENV.items()) + " " + shlex.join(cmd)


def _pin_args(sources: ImageSources | None = None) -> list[str]:
    p = build_pins(sources=sources)
    return ["--build-arg", f"BASE_DIGEST={p['BASE_DIGEST']}", "--build-arg", f"SNAPSHOT={p['SNAPSHOT']}"]


def build_pins(repo: pathlib.Path | None = None, sources: ImageSources | None = None) -> dict[str, str]:
    """The builder's ``pins.env`` (from a source checkout, or its packaged copy), parsed
    (never sourced): the base image digest and the package snapshot every
    build of the container uses."""
    f = (sources or image_sources(repo)).builder / "pins.env"
    pins = {}
    for line in f.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            pins[k.strip()] = v.strip()
    for k in ("BASE_DIGEST", "SNAPSHOT"):
        if not pins.get(k):
            raise ImageError(f"{f}: no {k}")
    return pins


def check_docker(docker: str, run: Callable[..., Any] = subprocess.run) -> None:
    """Refuse a ``--docker`` that is not on PATH, before the first call to
    it, in a sentence rather than a ``FileNotFoundError``. Only for the real
    ``subprocess.run``: a test's ``run`` stands in for Docker itself."""
    if run is subprocess.run and shutil.which(docker) is None:
        raise ImageError(f"{docker} not found on PATH: install Docker or pass --docker")


#: What Docker's client writes when it cannot reach its daemon (not running,
#: or the socket not readable by this user).
_DOCKER_UNREACHABLE = re.compile(r"cannot connect|permission denied|error during connect|daemon running|"
                                 r"connection refused|dial unix|docker_engine", re.I)


def container_digest(inspect: Sequence[str], image: str, run: Callable[..., Any] = subprocess.run) -> str:
    """The builder container's id, by ``docker image inspect``. A failure
    names Docker's own words, and says whether Docker could not be reached
    at all or has no such image."""
    r = run(list(inspect), check=False, capture_output=True, text=True)
    digest = (r.stdout or "").strip()
    if r.returncode == 0 and digest:
        return digest
    err = " ".join(str(getattr(r, "stderr", "") or "").split())[:400]
    said = f" ({inspect[0]} said: {err})" if err else ""
    if err and "no such image" not in err.lower() and _DOCKER_UNREACHABLE.search(err):
        raise ImageError(f"Docker is not running or not reachable{said}: start it, or check that this user may "
                         "use it")
    raise ImageError(f"no container image {image}: build it with --build-container, or load it{said}")


def build(a: argparse.Namespace, *, run: Callable[..., Any] = subprocess.run, log: Callable[[str], None] = print) -> int:
    sources = None if pathlib.Path(a.profile).is_file() and not a.build_container else image_sources()
    ppath = profile_path(a.profile, sources)
    profile = read_profile(str(ppath))
    if profile_vmm(profile) == VMM_CLOUD_HYPERVISOR:
        # The builder computes the expected measurement with sev-snp-measure,
        # which models QEMU: no image is built under this profile (yet). The
        # service computes a Cloud Hypervisor launch, from an image built
        # under a QEMU profile.
        raise ImageError(f"profile {profile['name']} is a Cloud Hypervisor launch: the builder computes QEMU "
                         "measurements only. Build under a QEMU SEV-SNP profile with the same vCPUs, then have the "
                         "service compute its Cloud Hypervisor launch (OccamClient.compute_measurement(..., "
                         "vmm=\"cloud-hypervisor\"), or examples/onboard_tenant.py --vmm cloud-hypervisor)")
    # The builder refuses it too; said here before a container is built.
    problem = tdx_launch_problem(profile)
    if problem:
        raise ImageError(problem)
    refusal = key_mode_refusal(a.key_mode, getattr(a, "acknowledge_operator_access", False))
    if refusal:
        raise ImageError(refusal)
    # The key mode okms: the builder's own rule, before a
    # container is built or started, its sentences said here.
    okms_options = {o: getattr(a, o, None) for o in OKMS_OPTIONS}
    if a.key_mode == "okms" or any(okms_options.values()):
        # The pair first, so that one file without the other gets this
        # sentence rather than the builder's "needs both" for an https OKMS.
        if (okms_options["okms_client_cert"] is None) != (okms_options["okms_client_key"] is None):
            raise ImageError("--okms-client-cert and --okms-client-key go together: the owner's OKMS client "
                             "certificate and its key")
        bld = load_builder(sources)
        try:
            bld.check_okms_mode(
                a.key_mode, profile.get("gpu"),
                "given" if any((getattr(a, "weights_size", None), getattr(a, "weights_image", None),
                                getattr(a, "weights_root_hash", None), getattr(a, "weights_cpu_dev", False))) else None,
                share_releaser=a.share_releaser_url, okms_url=okms_options["okms_url"],
                okms_key_id=okms_options["okms_key_id"], insecure_http=bool(okms_options["okms_insecure_http"]),
                okms_options_given=any(okms_options.values()),
                secret_entries=getattr(a, "secret", None) or (),
                secret_value_entries=getattr(a, "secret_value", None) or (),
                okms_client_cert=okms_options["okms_client_cert"], okms_client_key=okms_options["okms_client_key"],
                okms_ca_cert=okms_options["okms_ca_cert"])
        except bld.BuildError as e:
            raise ImageError(str(e)) from None
        if not a.dry_run:
            for o in ("okms_client_cert", "okms_client_key", "okms_ca_cert"):
                if okms_options[o] is not None and not pathlib.Path(okms_options[o]).is_file():
                    raise ImageError(f"--{o.replace('_', '-')} {okms_options[o]}: no such file")
    # The launcher: image-guest.sh (default) or OpenStack Nova, by the
    # builder's own rule, before a container is built or started.
    target = getattr(a, "target", None) or "image-guest"
    if target != "image-guest":
        bld = load_builder(sources)
        try:
            bld.check_target(target, tee=profile["tee"], net=bld.parse_net(a.net), gpu=profile.get("gpu"),
                             weights_kind="given" if any((getattr(a, "weights_size", None),
                                                          getattr(a, "weights_image", None),
                                                          getattr(a, "weights_root_hash", None),
                                                          getattr(a, "weights_cpu_dev", False))) else None,
                             plain_volumes=tuple(getattr(a, "plain_volume", None) or ()),
                             overlay="tmpfs" if a.ephemeral else "data", snp=profile.get("snp"),
                             nova_custom_cpu=bool(getattr(a, "nova_custom_cpu", False)))
        except bld.BuildError as e:
            raise ImageError(str(e)) from None
    if a.key_mode == "split" and not a.share_releaser_url:
        raise ImageError("--key-mode split needs --share-releaser-url: the cVM asks the customer's share releaser "
                         "for the other half of each key")
    if a.key_mode == "customer" and not a.share_releaser_url:
        raise ImageError("--key-mode customer needs --share-releaser-url: the customer's releaser holds each key "
                         "whole, and oCCAM none")
    if a.key_mode == "whole" and a.share_releaser_url:
        raise ImageError("--share-releaser-url is a split-mode setting (and a customer one): in whole mode oCCAM releases each "
                         "key whole")
    if a.key_mode == "customer" and profile.get("gpu") is not None:
        raise ImageError("--key-mode customer is refused on a GPU profile: not built for a GPU image yet (its "
                         "weights key's GPU condition is oCCAM's release condition 13)")
    try:
        uuid.UUID(a.tenant)
    except ValueError:
        raise ImageError(f"--tenant {a.tenant!r} is not a UUID") from None
    if not a.cp.startswith("https://"):
        raise ImageError(f"--cp {a.cp!r}: the control plane's https:// URL")
    if a.image_id is not None and not _is_hex(a.image_id, 12):
        raise ImageError(f"--image-id {a.image_id!r}: 12 lowercase hex")
    # A GPU profile needs --weights-size, any other refuses it - the
    # builder's own rule, before a container - or --weights-image and
    # --weights-root-hash, the volume
    # its model owner sealed, read by the builder's own reader.
    weights_size = getattr(a, "weights_size", None)
    weights_image = getattr(a, "weights_image", None)
    weights_root_hash = getattr(a, "weights_root_hash", None)
    weights_cpu_dev = bool(getattr(a, "weights_cpu_dev", False))
    gpu = profile_gpu(profile, sources)
    if weights_image and pathlib.Path(weights_image).is_symlink():
        # The container sees the link's target directory, where the record
        # and the key checked here beside the link may not be.
        raise ImageError(f"--weights-image {weights_image} is a symbolic link: give the volume's own path")
    weights_kind = None
    if gpu is not None or weights_size is not None or weights_image or weights_root_hash or weights_cpu_dev:
        bld = load_builder(sources)
        try:
            weights_kind = bld.check_weights_args(gpu, profile["tee"], a.key_mode, weights_size, weights_image,
                                                  weights_root_hash, weights_cpu_dev)
            if weights_kind == "owner":
                pack = bld.read_weights_pack(weights_image, weights_root_hash, a.key_mode)
                log(f"[occam-image] weights volume {weights_image}: the model owner's, {pack['size']} bytes, "
                    f"verity root {pack['root_hash']}, keys beside it {', '.join(sorted(pack['keys']))}")
        except bld.BuildError as e:
            raise ImageError(str(e)) from None
        if weights_cpu_dev:
            log("[occam-image] WARNING --weights-cpu-dev: a CPU image whose weights key will be released on a CPU "
                "result. Development only")
    # The application secrets, by the rule of the builder that writes them
    # into the image, before a container is built or started (a GPU image's:
    # `weights` is its weights key's name).
    app_secrets = check_app_secrets(getattr(a, "secret", None), gpu=weights_kind is not None, sources=sources)
    secret_values = build_secret_values(app_secrets, getattr(a, "secret_value", None), sources=sources)
    # A split value no commitment names is held to the
    # tenant's signature, by the builder's own rule, before a container runs.
    split_signer = getattr(a, "split_signer", None)
    if split_signer is not None or (a.key_mode == "split" and app_secrets):
        bld = load_builder(sources)
        try:
            bld.check_split_signer(a.key_mode, split_signer, [n for n, _, _ in app_secrets if n not in secret_values])
        except bld.BuildError as e:
            raise ImageError(str(e)) from None
    # The plain volumes, by the builder's own rules,
    # before a container is built or started.
    plain = list(getattr(a, "plain_volume", None) or [])
    if plain:
        bld = load_builder(sources)
        try:
            parsed = bld.parse_plain_volumes(plain)
            bld.check_plain_volumes(parsed, profile["tee"], gpu, weights_kind)
        except bld.BuildError as e:
            raise ImageError(str(e)) from None
        for v in parsed:
            log(f"[occam-image] WARNING plain volume {v.name} ({v.size} bytes on {v.path}): NOT encrypted, NO "
                "integrity. The host reads and changes it: only for data your application verifies itself"
                + (". Symbolic links on it are FOLLOWED (:follow-symlinks): the host can plant one towards any "
                   "path of the cVM" if v.follow else ""))
    if not a.dry_run:
        for what, p in (("--qcow2", a.qcow2), ("--agent", a.agent)) + ((("--ca-cert", a.ca_cert),) if a.ca_cert else ()):
            if not pathlib.Path(p).is_file():
                raise ImageError(f"{what} {p}: no such file")
    # --firmware: the profile's firmware from the control plane, verified by
    # hashing; or --ovmf FILE. One of the two.
    resolve_firmware_arg(a, profile, log)
    uid, gid = _uid_gid(a.uid, a.gid)
    image = a.container_image or CONTAINER_IMAGE
    log(f"[occam-image] profile {profile['name']} ({profile['tee']}) from {ppath}, key mode {a.key_mode}, "
        f"container {image}")
    if a.key_mode == "whole":
        log(f"[occam-image] acknowledged: {WHOLE_MODE_NOTICE}")

    if not a.dry_run:
        check_docker(a.docker, run)
    if a.build_container:
        src = sources or image_sources()
        log(f"[occam-image] builder context from {src.describe()}")
        if a.dry_run:
            log("[occam-image] would stage the builder and image-init.sh, then: "
                + _builder_build_line([a.docker, "build", "-t", image, *_pin_args(src), "<staged context>"]))
        else:
            with tempfile.TemporaryDirectory(prefix="occam-image-ctx-") as ctx:
                stage_build_context(ctx, sources=src)
                cmd = [a.docker, "build", "-t", image, *_pin_args(src), ctx]
                log("[occam-image] " + _builder_build_line(cmd))
                if run(cmd, check=False, env=builder_build_env()).returncode != 0:
                    raise ImageError("docker build failed (its output is above)")

    inspect = [a.docker, "image", "inspect", "--format", "{{.Id}}", image]
    if a.dry_run:
        digest = "<" + shlex.join(inspect) + ">"
    else:
        digest = container_digest(inspect, image, run)
        pathlib.Path(a.out).mkdir(parents=True, exist_ok=True)

    cmd = docker_run_command(
        qcow2=a.qcow2, profile=ppath, agent=a.agent, ovmf=a.ovmf, out=a.out, key_mode=a.key_mode, cp=a.cp,
        tenant=a.tenant, region=a.region, uid=uid, gid=gid, container_digest=digest, image=image,
        data_size=a.data_size, ca_cert=a.ca_cert, share_releaser_url=a.share_releaser_url,
        kernel_version=a.kernel_version, image_id=a.image_id, net=a.net, ephemeral=a.ephemeral, docker=a.docker,
        secrets=[app_secret_entry({"name": n, "path": p, "optional": o}) for n, p, o in app_secrets],
        weights_size=weights_size, weights_image=weights_image, weights_root_hash=weights_root_hash,
        weights_cpu_dev=weights_cpu_dev, secret_values=secret_values, plain_volumes=plain,
        target=target, nova_custom_cpu=bool(getattr(a, "nova_custom_cpu", False)), split_signer=split_signer,
        **{o: v for o, v in okms_options.items() if v})
    log(shlex.join(cmd))
    if a.dry_run:
        return 0
    rc = run(cmd, check=False).returncode
    if rc != 0:
        raise ImageError(f"the builder exited {rc} (its output is above); nothing in {a.out} is to be trusted")
    m = load_manifest(a.out)
    log(f"[occam-image] built image {m['image_id']}, root hash {m['root_hash'][:16]}…, expected measurement "
        f"{(m['expected_measurement'] or 'none')[:16]}…; next: occam-image verify {a.out}, then register")
    return 0


# ── weights pack ───────────────────────────────────────────────────────────


def weights_pack_command(*, model_dir: str | os.PathLike[str], out: str | os.PathLike[str], key_mode: str,
                         uid: int, gid: int, container_digest: str, image: str = CONTAINER_IMAGE,
                         docker: str = "docker") -> list[str]:
    """The ``docker run`` of ``build.py weights-pack``, as an argument list:
    the model directory read-only at ``/model``, the volume's directory at
    ``/out``, ``/dev`` (losetup and device-mapper, as a build)."""
    o = pathlib.Path(out).resolve()
    return [docker, "run", "--rm", "--privileged",
            "-v", f"{pathlib.Path(model_dir).resolve()}:/model:ro",
            "-v", f"{o.parent}:/out",
            "-v", "/dev:/dev",
            image, "weights-pack", "--model-dir", "/model", "--out", f"/out/{o.name}", "--key-mode", key_mode,
            "--uid", str(uid), "--gid", str(gid), "--container-digest", container_digest]


def weights_key_handling(rec: dict[str, Any], out: str | os.PathLike[str]) -> list[str]:
    """What the owner does with the volume and its key, printed by ``weights
    pack``: the pin, and the key's way into the image's registration."""
    o = pathlib.Path(out)
    lines = [f"verity root hash {rec['root_hash']} (give it to whoever builds the image, out of band: "
             f"occam-image build ... --weights-image {o} --weights-root-hash {rec['root_hash']})"]
    if rec["key_mode"] == "whole":
        lines.append(f"key {o}.key (64 bytes): `occam-image register` stores it as <image id>-weights with "
                     "require_gpu_evidence (released only on the GPUs' evidence, release condition 13), then "
                     "shreds the image's copy; keep yours offline if the volume must outlive the registration")
    else:
        lines.append(f"key in two shares: {o}.held is oCCAM's (`occam-image register` stores it as <image id>-"
                     f"weights with require_gpu_evidence); {o}.kept is YOURS. A cVM asks ONE share releaser, the "
                     "image's --share-releaser-url, for every share: whoever runs it (`occam-image releaser`, "
                     "which serves it with --require-gpu <GPUs> --gpu-share <image id>-weights) needs "
                     f"{o}.kept in its OUT/keys/weights.kept - run it yourself with the image's other .kept "
                     "files, or hand yours to whoever runs it")
    lines.append(f"the volume {o} ({rec['size']} bytes) is sealed: it travels to the host encrypted, "
                 "and the image opens it read-only, LUKS2 then dm-verity against that root hash")
    return lines


def weights_pack(a: argparse.Namespace, *, run: Callable[..., Any] = subprocess.run,
                 log: Callable[[str], None] = print) -> int:
    """``occam-image weights pack``: the model owner's
    tool. Runs the builder container's ``weights-pack`` over ``--model-dir``,
    then prints the root hash and the key's handling."""
    model = pathlib.Path(a.model_dir)
    out = pathlib.Path(a.out)
    if not a.dry_run:
        if not model.is_dir():
            raise ImageError(f"--model-dir {model}: not a directory")
        for p in [out] + [pathlib.Path(str(out) + s) for s in (".json", ".key", ".held", ".kept")]:
            if p.exists():
                raise ImageError(f"{p} exists: pack into a new name")
        if not out.resolve().parent.is_dir():
            raise ImageError(f"{out.resolve().parent}: no such directory")
    uid, gid = _uid_gid(a.uid, a.gid)
    image = a.container_image or CONTAINER_IMAGE
    if not a.dry_run:
        check_docker(a.docker, run)
    if a.build_container:
        src = image_sources()
        log(f"[occam-image] builder context from {src.describe()}")
        if a.dry_run:
            log("[occam-image] would stage the builder, then: "
                + _builder_build_line([a.docker, "build", "-t", image, *_pin_args(src), "<staged context>"]))
        else:
            with tempfile.TemporaryDirectory(prefix="occam-image-ctx-") as ctx:
                stage_build_context(ctx, sources=src)
                cmd = [a.docker, "build", "-t", image, *_pin_args(src), ctx]
                log("[occam-image] " + _builder_build_line(cmd))
                if run(cmd, check=False, env=builder_build_env()).returncode != 0:
                    raise ImageError("docker build failed (its output is above)")
    inspect = [a.docker, "image", "inspect", "--format", "{{.Id}}", image]
    if a.dry_run:
        digest = "<" + shlex.join(inspect) + ">"
    else:
        digest = container_digest(inspect, image, run)
    cmd = weights_pack_command(model_dir=model, out=out, key_mode=a.key_mode, uid=uid, gid=gid,
                               container_digest=digest, image=image, docker=a.docker)
    log(shlex.join(cmd))
    if a.dry_run:
        return 0
    rc = run(cmd, check=False).returncode
    if rc != 0:
        raise ImageError(f"weights pack exited {rc} (its output is above); nothing at {out} is to be trusted")
    try:
        rec = json.loads(pathlib.Path(str(out) + ".json").read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ImageError(f"{out}.json: {e}") from None
    if not isinstance(rec, dict) or rec.get("format") != WEIGHTS_FORMAT or not _is_hex(rec.get("root_hash"), 64):
        raise ImageError(f"{out}.json is not a {WEIGHTS_FORMAT} record")
    for line in weights_key_handling(rec, out):
        log(f"[occam-image] {line}")
    return 0


# ── register ────────────────────────────────────────────────────────────────


def policy_name(image_id: str) -> str:
    return f"image-{image_id}"


def image_policy(m: dict[str, Any], measurement: str, tcb_policy: str = "standard") -> dict[str, Any]:
    """The image's policy definition, in the tenant file's form.

    A GPU image's (manifest version 2): the composite type
    (``<TEE>_WITH_NVIDIA_GPU``) and a GPU part that constrains without
    requiring (``required`` false, the service's ``gpu_constrained``), its
    ``min_count`` the profile's GPU count. It admits the CPU-only result of
    the image's initramfs, which unlocks the root and ``/data``; the weights
    key requires the GPUs at its release (``require_gpu_evidence``, release
    condition 13, which holds this minimum), and the customer's releaser
    holds them for its share (``--require-gpu``). An image without a GPU:
    unchanged, byte for byte.
    """
    pol: dict[str, Any] = {
        "name": policy_name(m["image_id"]), "tee_types": [m["profile"]["tee"]],
        "mrenclave_whitelist": [measurement], "mrsigner_whitelist": [], "min_isvsvn": 0,
        # customer and okms: oCCAM stores no value
        # of the image, and a whole value stored under its policy by mistake
        # is refused.
        "tcb_policy": tcb_policy,
        "require_split_secret": m["key_mode"] in RELEASER_KEY_MODES or m["key_mode"] in NOTHING_STORED_KEY_MODES,
        "require_measured_root": True, "attestation_ttl_secs": 3600, "cert_ttl_secs": 14400, "gpu": None,
    }
    if m.get("version") == 2:
        pol["tee_types"] = [f"{m['profile']['tee']}_WITH_NVIDIA_GPU"]
        pol["gpu"] = {
            "required": False, "allowed_models": [], "cc_mode_required": True, "min_driver_version": None,
            "allowed_firmware_versions": [], "isolation_modes": [], "co_attestation_required": True,
            "spdm_required": True, "min_count": int(m["profile"]["gpu"]["count"]), "dev_mode_refused": True,
        }
    return pol


def image_policy_problem(m: dict[str, Any], pol: dict[str, Any]) -> str | None:
    """What is wrong with ``pol``, the policy ``image-<id>`` already in the
    customer's file, for the image of manifest ``m``; ``None`` when nothing is.

    A GPU image (manifest version 2) needs the shape :func:`image_policy`
    writes: the composite type alone, a GPU part that constrains without
    requiring, and ``min_count`` the profile's GPU count. Compared on its
    measurements only, three shapes would register silently that no cVM of
    the image survives - the GPUs required (the initramfs attests without
    them and is refused, the root never opens), another TEE type (the agent
    declares the composite and is refused), another count (fewer weakens
    release condition 13, the only guard of a whole weights key; more locks
    the weights forever). The rest of the GPU part (``cc_mode_required``,
    ``dev_mode_refused``, the models) stays the customer's choice. An image
    without a GPU: ``None`` whatever the policy, unchanged.
    """
    if m.get("version") != 2:
        return None
    want = f"{m['profile']['tee']}_WITH_NVIDIA_GPU"
    n = int(m["profile"]["gpu"]["count"])
    tee_types = pol.get("tee_types")
    if tee_types != [want]:
        return f"names tee_types {tee_types!r}: a GPU image's agent declares {want} alone"
    part = pol.get("gpu")
    if not isinstance(part, dict):
        return "has no GPU part: a GPU image's policy constrains its GPUs (gpu_constrained)"
    if part.get("required", True) is not False:
        return ("requires the GPUs (gpu.required): the image's initramfs attests without them, a policy "
                "requiring them refuses it and the root never opens")
    v = part.get("min_count")
    if not isinstance(v, int) or isinstance(v, bool) or v != n:
        return (f"has gpu.min_count {v!r}: the profile has {n} GPUs; fewer weakens release condition 13, the "
                "only guard of a whole weights key, more locks the weights forever")
    return None


def audience_for(cp: str) -> str:
    """The ``aud`` of the results a cVM of the image presents: ``<cp>/api``."""
    return cp.rstrip("/") + "/api"


def releaser_command(*, domain: str, tenant: str, measurement: str, signer: str, epoch: int,
                     m: dict[str, Any], out: str | os.PathLike[str], listen: str = RELEASER_LISTEN_HINT,
                     ca_cert: str | os.PathLike[str] | None = None) -> str:
    """The share releaser's command line for a split-mode image, to read
    (``occam-image releaser OUT`` runs the same from ``registration.json``)."""
    keys = pathlib.Path(out) / "keys"
    return " \\\n    ".join([
        "occam-share-releaser",
        f"--signer-evidence https://{domain}/.well-known/signer-evidence",
        *([f"--ca-cert {pathlib.Path(ca_cert).as_posix()}"] if ca_cert is not None else []),
        "--decision-plane-measurement <96 hex: the decision plane's measurement, which you pinned>",
        f"--audience {audience_for('https://' + domain)} --tenant {tenant}",
        f"--measurement {measurement}",
        f"--policy-signer {signer} --min-set-epoch {epoch}",
        *(["--customer-keys"] if m["key_mode"] == "customer" else []),
        f"--share {m['secrets']['root']}={(keys / 'root.kept').as_posix()}",
        f"--share {m['secrets']['data']}={(keys / 'data.kept').as_posix()}",
        *(f"--share {s['secret']}={(keys / (s['name'] + '.kept')).as_posix()}" for s in m.get("app_secrets", [])
          if not s["optional"] or (keys / f"{s['name']}.kept").is_file()),
        # A GPU image: its weights share, only on a result whose
        # GPUs the service verified, as many as the profile's.
        *([f"--share {m['secrets']['weights']}={(keys / 'weights.kept').as_posix()}",
           f"--require-gpu {m['profile']['gpu']['count']} --gpu-share {m['secrets']['weights']}"]
          if m.get("version") == 2 else []),
        f"--listen {listen}",
    ])


def check_ovmf(ovmf: str | os.PathLike[str] | None, profile: dict[str, Any]) -> str:
    """The firmware's SHA-256, refused unless it is the profile's."""
    if ovmf is None or not pathlib.Path(ovmf).is_file():
        raise ImageError(f"--ovmf {ovmf}: the firmware of profile {profile['name']} ({profile['ovmf']['source']}); "
                         "or --firmware, to take it from the control plane")
    got = sha256_file(ovmf)
    if got != profile["ovmf"]["sha256"]:
        raise ImageError(f"--ovmf has sha256 {got}, profile {profile['name']} names {profile['ovmf']['sha256']}: "
                         "a measurement over another firmware is another measurement")
    return got


#: ``--firmware`` given no value: the profile's own firmware, by the SHA-256 it names.
PROFILE_FIRMWARE = "profile"


def firmware_from_cp(cp: str, ref: str, profile: dict[str, Any], *, context: ssl.SSLContext | None = None,
                     cache: str | os.PathLike[str] | None = None, allow_http: bool = False,
                     log: Callable[[str], None] = print) -> pathlib.Path:
    """The firmware ``--firmware`` names, from the control plane, as a local file.

    ``ref`` is :data:`PROFILE_FIRMWARE` - the SHA-256 the profile names - or
    a published name or SHA-256. :func:`occam.firmware.cached_firmware`
    fetches it from ``GET /.well-known/firmware/{sha256}`` (public), verifies
    it by hashing and caches it under its hash; :func:`check_ovmf` then holds
    it to the profile, so a published firmware that is not the profile's is
    refused like a local one.
    """
    from . import firmware

    want = profile["ovmf"]["sha256"] if ref == PROFILE_FIRMWARE else ref
    try:
        path, entry = firmware.cached_firmware(cp, want, cache=cache, context=context, allow_http=allow_http)
    except firmware.FirmwareError as e:
        raise ImageError(f"--firmware {ref}: {e}") from None
    check_ovmf(path, profile)
    how = ("from the cache, hashed again" if entry is None
           else f"{entry['name']}, fetched from {cp} and verified by its SHA-256")
    log(f"[occam-image] firmware {path}: the profile's ({profile['ovmf']['sha256'][:16]}…), {how}")
    return path


def _tls(a: argparse.Namespace) -> ssl.SSLContext | None:
    """The TLS context ``--insecure`` or ``--ca-cert`` asks for, or the default.

    Both together are refused (neither silently wins over the other), and an
    unreadable CA file is named rather than reported as a bare ``[Errno 2]``."""
    insecure, ca_cert = getattr(a, "insecure", False), getattr(a, "ca_cert", None)
    if insecure and ca_cert:
        raise ImageError(_cli.INSECURE_AND_CA_CERT)
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_cert:
        try:
            return ssl.create_default_context(cafile=ca_cert)
        except OSError as e:  # a missing file, or one with no certificate (ssl.SSLError)
            raise ImageError(f"--ca-cert {ca_cert}: not a readable PEM CA certificate: {e}") from None
    return None


def resolve_firmware_arg(a: argparse.Namespace, profile: dict[str, Any],
                         log: Callable[[str], None] = print) -> None:
    """Turn ``--firmware [REF]`` into ``a.ovmf``, a verified local file; one of the two is required."""
    if getattr(a, "firmware", None) is None:
        if not getattr(a, "ovmf", None):
            raise ImageError(f"--ovmf FILE or --firmware [REF]: the firmware of profile {profile['name']}")
        return
    if getattr(a, "ovmf", None):
        raise ImageError("--ovmf and --firmware: give one or the other")
    if not getattr(a, "cp", None):
        raise ImageError("--firmware takes the firmware from the control plane: give --cp")
    if getattr(a, "dry_run", False):
        want = profile["ovmf"]["sha256"] if a.firmware == PROFILE_FIRMWARE else a.firmware
        from . import firmware
        a.ovmf = str(firmware.default_cache_dir() / f"{want}.fd")
        log(f"[occam-image] would fetch firmware {want} from {a.cp} into {a.ovmf}, verified by its SHA-256")
        return
    a.ovmf = str(firmware_from_cp(a.cp, a.firmware, profile, context=_tls(a), log=log))


def tdx_image_inputs(out: str | os.PathLike[str], m: dict[str, Any]) -> dict[str, Any]:
    """The ``image=`` dict of ``compute_measurement(tee_type="TDX")``: memory and
    ACPI digests from the profile, the kernel's Authenticode SHA-384 and the
    initrd's SHA-384 from the manifest - recomputed here from ``out/`` and
    refused if they differ - the command line, and the firmware's SHA-256."""
    from . import tdx_image
    out = pathlib.Path(out)
    p = m["profile"]
    got = {"kernel_authenticode_sha384": tdx_image.kernel_authenticode_sha384(out / "vmlinuz"),
           "initrd_sha384": tdx_image.initrd_sha384(out / "initrd.img")}
    for k, v in got.items():
        if v != m["tdx"][k]:
            raise ImageError(f"{k} of {out} is {v[:16]}…, the manifest says {m['tdx'][k][:16]}…")
    return {"version": tdx_image.IMAGE_FILE_VERSION, "memory": p["memory"], "cmdline": m["cmdline"], **got,
            **{param: p["tdx"]["acpi"][k] for k, param in ACPI_PARAMS.items()},
            "ovmf_sha256": p["ovmf"]["sha256"]}


#: What finishes a registration stopped with the tenant's set or whitelist
#: changed and not signed (said by :class:`occam.errors.SignatureNotConfirmed`).
REGISTER_AGAIN = ("run `occam-image register` again with the same arguments: it writes nothing twice and signs "
                  "what the service holds")


def _sign_whitelist_if_required(api: Any, tenant_id: str | None, tenant: str, key: Any, log: Callable[[str], None]) -> None:
    from . import tenant_signing as ts
    st = api.get_whitelist_signature(tenant_id)
    if not st.get("require_signed_whitelist"):
        log("gate 2 is not required for this tenant: the whitelist needs no new signature")
        return
    if st.get("signature_matches_current_set"):
        log("the signed whitelist already covers the current rows")
        return
    rows = api.list_measurements(tenant_id)
    epoch = int(st.get("set_epoch", 0)) + 1
    api.submit_whitelist_signature_confirmed(
        epoch, ts.sign_whitelist(key, tenant, epoch, [r["mrenclave"] for r in rows]), tenant_id=tenant_id,
        remedy=REGISTER_AGAIN, log=log)
    log(f"gate 2: whitelist re-signed at epoch {epoch} over {len(rows)} measurement(s)")


def register(
    out: str | os.PathLike[str],
    api: Any,
    key: Any,
    policies_file: str | os.PathLike[str],
    *,
    ovmf: str | os.PathLike[str] | None,
    tenant_id: str | None = None,
    tcb_policy: str = "standard",
    domain: str | None = None,
    listen: str | None = None,
    log: Callable[[str], None] = print,
    replace_secrets: bool = False,
    secret_values: Sequence[str] = (),
    kept_elsewhere: bool = False,
    ca_cert: str | os.PathLike[str] | None = None,
    weights_cpu_dev: bool = False,
    ci_api_keys_unsigned: bool = False,
    okms_min_snp_tcb: str | None = None,
) -> dict[str, Any]:
    """Register a built image with the service: measurement, policy, secrets.

    An okms image: nothing is stored, a stale ``<id>-*`` secret is refused as for a
    customer image, ``secret_values`` and ``kept_elsewhere`` are refused
    (its values were given at build), the key mode ``okms`` is declared when
    the service knows it, and the OKMS key policy to set on the customer's
    key is written to ``OUT/okms-policy.json`` and printed,
    filled with the measurement the service computed, the tenant, the
    issuer of the results and, on SEV-SNP, ``okms_min_snp_tcb``
    (``bl,tee,snp,ucode[,fmc]``) when given.

    ``secret_values``' ``ci-api-keys`` (the inference gateway's API key list)
    is signed with ``key`` for this image
    (:func:`occam.ci_api_keys.sign`) before it is stored or split, at an
    epoch above the last ``registration.json`` records: an inference image
    built with ``--policy-signer`` takes the list only so signed.
    ``ci_api_keys_unsigned`` stores it as given, for an inference image built
    without a signed list, whose agent would hand the envelope to the gateway as the
    list (refused whole, no request served).

    In the order that refuses least:
    every local check and the tenant key's identity before any call that
    writes; the service's measurement compared with the builder's before any
    signature; the secrets last, each file shredded once the service holds it.

    ``tenant_id`` only for an administrator acting on a tenant; the
    signatures cover the tenant the service names. Returns ``image_id``,
    ``measurement``, ``policy_id``, ``set_epoch`` and, in split mode,
    ``releaser`` (the command line).

    ``secret_values`` (``NAME=FILE``): the values of the image's
    application secrets (``build --secret``), stored bound to the image's
    policy with its disk keys; in split mode as a share, the other one
    written to ``OUT/keys/NAME.kept``. FILE is the customer's and is not
    shredded.

    It reads ``manifest.json``, ``cmdline``, ``vmlinuz``, ``initrd.img`` and
    the key files it uploads, never ``root.img`` or ``data.img``, which need
    not be copied to the machine that registers. ``kept_elsewhere``, split mode only:
    the customer's shares (``keys/*.kept``) stay on the machine that built the
    image and runs its releaser, and are not checked here - said in the log,
    with what to carry back there.

    ``ca_cert``: the CA ``api`` reaches the control
    plane through, named in the releaser commands this prints. ``api``
    itself is the caller's: ``OccamClient(…, ca_cert=…)``.

    ``weights_cpu_dev`` (``--weights-cpu-dev``): required
    for a version-3 image and refused for any other, a GPU image's above
    all: its weights key is stored without ``require_gpu_evidence``, so the
    service releases it on a CPU result, and the log says so. Development
    only, to observe an owner's volume opened in a SEV-SNP cVM.
    """
    from . import tenant_signing as ts

    out = pathlib.Path(out)
    m = load_manifest(out)
    gpu = has_weights(m)
    if weights_cpu_dev and m["version"] != 3:
        raise ImageError(("--weights-cpu-dev is refused on a GPU image: its weights key is released only on its "
                          "GPUs' evidence (release condition 13)") if m["version"] == 2 else
                         f"--weights-cpu-dev: image {m['image_id']} has no weights volume of its owner's built with "
                         "--weights-cpu-dev. Nothing was written")
    if m["version"] == 3 and not weights_cpu_dev:
        raise ImageError(f"image {m['image_id']} was built with --weights-cpu-dev: its weights key would be stored "
                         "without require_gpu_evidence and released on a CPU result. Say so with "
                         "--weights-cpu-dev (development only). Nothing was written")
    probs = output_problems(out, m, REGISTER_FILES)
    if probs:
        raise ImageError("; ".join(probs))
    if m["key_mode"] == "okms":
        # An okms image keeps no key anywhere but in its blobs,
        # and its values were given at build (each has its blob and its
        # measured commitment in the image).
        if kept_elsewhere:
            raise ImageError(f"--kept-elsewhere is for a split-key image: image {m['image_id']} is an okms image, "
                             "which keeps no key (its blobs travel in the image). Nothing was written")
        if secret_values:
            raise ImageError(f"--secret-value is refused for image {m['image_id']}, an okms image: its values were "
                             "given at build and travel encrypted in the image, under their measured commitments "
                             "(rebuild the image to change one). Nothing was written")
        if okms_min_snp_tcb is not None:
            try:
                okms_release.key_policy("https://floor.check/api", "t", "ab" * 48, m["profile"]["tee"],
                                        snp_tcb_floor=okms_min_snp_tcb)
            except okms_release.OkmsError as e:
                raise ImageError(f"--okms-min-snp-tcb {okms_min_snp_tcb!r}: {e}. Nothing was written") from None
    elif okms_min_snp_tcb is not None:
        raise ImageError("--okms-min-snp-tcb is for an okms image. Nothing was written")
    if kept_elsewhere and m["key_mode"] not in RELEASER_KEY_MODES:
        raise ImageError(f"--kept-elsewhere is for a split-key image: image {m['image_id']} is whole-key, and none "
                         "of its keys is kept (a customer-key image keeps them too). Nothing was written")
    if domain is not None:
        check_cp(m, f"https://{domain}")
    if listen is None:
        # What the printed releaser command listens on: the image's own
        # --share-releaser-url, 127.0.0.1:<port> for
        # http://10.0.2.2:<port>, else a placeholder.
        listen = releaser_listen(m, RELEASER_LISTEN_HINT)
    profile = m["profile"]
    # A TDX image built under a profile whose ACPI digests are not
    # an image launch's has a measurement no launch by image-guest.sh gives.
    problem = tdx_launch_problem(profile)
    if problem:
        raise ImageError(f"{problem}. Nothing was written")
    check_ovmf(ovmf, profile)
    tdx_inputs = tdx_image_inputs(out, m) if profile["tee"] == "TDX" else None
    # A GPU image's weights key too: stored first, with its GPU
    # requirement, and read back before its file is shredded.
    keys = key_paths(out, m["key_mode"], gpu=gpu)
    _check_kept(keys, kept_elsewhere, log)
    pname = policy_name(m["image_id"])
    app_values = app_secret_values(m, secret_values)
    held_to_commitments(m, app_values)
    # The API key list signed by the tenant for this image before
    # anything is written, at an epoch above the last registration.json
    # records (the time in milliseconds otherwise).
    signed_epochs = _previous_signed_epochs(out)
    signed_values: dict[str, bytes] = {}
    if CI_API_KEYS_SECRET in app_values and not ci_api_keys_unsigned:
        from . import ci_api_keys
        stored_ci = f"{m['image_id']}-{CI_API_KEYS_SECRET}"
        try:
            signed_values[CI_API_KEYS_SECRET], signed_epochs[stored_ci] = ci_api_keys.sign(
                key, m["image_id"], app_values[CI_API_KEYS_SECRET].read_bytes(), last_epoch=signed_epochs.get(stored_ci))
        except ValueError as e:
            raise ImageError(f"--secret-value {CI_API_KEYS_SECRET}={app_values[CI_API_KEYS_SECRET]}: {e}. "
                             "Nothing was written") from None
        log(f"secret {stored_ci!r}: the API key list signed by your tenant key for image {m['image_id']} at epoch "
            f"{signed_epochs[stored_ci]}")
    # An image built with --split-signer takes a value no
    # commitment names only signed by that key for its stored name; each
    # such value is signed here, before anything is written.
    _sign_split_values(m, key, app_values, signed_values, signed_epochs, log)

    # Who signs, before anything is written.
    state = api.get_policy_signature(tenant_id)
    if not state.get("signer"):
        raise ImageError("signed policies are not on for this tenant: run examples/onboard_tenant.py "
                         "(or occam.enable_signed_policies) first; a new tenant whose first workload is "
                         "this image signs the image's own policy, occam.image.image_policy(manifest, "
                         "manifest['expected_measurement']), with occam.enable_signed_policies (kit "
                         "chapter 10, step 2b)")
    me = ts.signer_thumbprint(key)
    if state["signer"] != me:
        raise ImageError(f"the tenant's key is {state['signer']}, --key is {me}")
    tenant = state["tenant_id"]
    # Another build of this image id already registered: its keys are the
    # only ones its cVMs open with, and a cVM's /data formatted under them is
    # lost with them. The service stores a secret with an upsert, so this is
    # the one place that can refuse, before anything is written.
    held = {s["name"] for s in api.list_secrets(tenant_id)}
    if m["key_mode"] == "customer":
        # The service never holds a customer image's value; a
        # required secret is set when its whole value is already in
        # keys/NAME.kept (or, --kept-elsewhere, on the releaser's machine,
        # which occam-image releaser checks at its start).
        unset = [] if kept_elsewhere else [
            s["name"] for s in m.get("app_secrets", [])
            if not s["optional"] and s["name"] not in app_values and not (out / "keys" / f"{s['name']}.kept").is_file()]
        if unset:
            raise ImageError(f"image {m['image_id']}'s agent claims {', '.join(m['image_id'] + '-' + n for n in unset)} "
                             f"from your releaser at every boot and no keys/NAME.kept holds a value: give "
                             f"--secret-value NAME=FILE for each ({', '.join(unset)}), or mark it NAME?= at build. "
                             "Nothing was written")
    unset = [s["name"] for s in m.get("app_secrets", [])
             if m["key_mode"] not in NOTHING_STORED_KEY_MODES
             and not s["optional"] and s["name"] not in app_values and s["secret"] not in held]
    if unset:
        raise ImageError(f"image {m['image_id']}'s agent claims {', '.join(m['image_id'] + '-' + n for n in unset)} "
                         f"at every boot and the service holds no value: give --secret-value NAME=FILE for each "
                         f"({', '.join(unset)}), or mark it NAME?= at build. Nothing was written")
    if m["key_mode"] in NOTHING_STORED_KEY_MODES:
        # oCCAM holds no value of a customer image (nor of an okms image).
        # A secret of its names already
        # stored is one the operator can read and the cVM never asks:
        # refused, never left beside the image.
        stale = sorted(n for n in held if n.startswith(f"{m['image_id']}-"))
        if stale:
            what = "a customer-key image" if m["key_mode"] == "customer" else "an okms image"
            raise ImageError(f"the service holds {', '.join(stale)}: image {m['image_id']} is {what}, "
                             "whose keys oCCAM never holds. Delete them (OccamClient.delete_secret) first. "
                             "Nothing was written")
    clash = [m["secrets"][w] for w in keys
             if "upload" in keys[w] and keys[w]["upload"].is_file() and m["secrets"][w] in held]
    if clash and not replace_secrets:
        raise ImageError(f"the service already holds {', '.join(clash)}: another build of image {m['image_id']} "
                         "was registered, and the cVMs booted from it open their disks with its keys only. Replacing "
                         "them locks those cVMs out and loses their /data. Build this one under another --image-id, "
                         "or pass --replace-secrets if no cVM of the earlier build must ever boot again. "
                         "Nothing was written")
    if clash:
        log(f"--replace-secrets: {', '.join(clash)} will be REPLACED; cVMs of the earlier build will not open again")
    doc = json.loads(pathlib.Path(policies_file).read_text(encoding="utf-8"))
    pols = doc if isinstance(doc, list) else doc["policies"]
    stored_names = {e["name"] for e in state.get("policies", [])}
    unknown = {x["name"] for x in pols} - stored_names - {pname}
    if unknown:
        raise ImageError(f"your definition file names policies the service does not hold: {sorted(unknown)}")
    mine = next((x for x in pols if x["name"] == pname), None)
    # A GPU image's policy already in the file, held to its shape before
    # anything is written: compared on its measurements only, a policy
    # requiring the GPUs or of another count would register silently.
    if mine is not None:
        problem = image_policy_problem(m, mine)
        if problem:
            raise ImageError(f"policy {pname!r} in your file {problem}: write occam.image.image_policy(manifest, "
                             "measurement) in its place. Nothing was written")

    # 1. The service computes the measurement.
    if tdx_inputs is not None:
        computed = api.compute_measurement(ovmf, tee_type="TDX", image=tdx_inputs, root_hash=m["root_hash"],
                                           tenant_id=tenant_id)
    else:
        computed = api.compute_measurement(
            ovmf, vcpus=profile["vcpus"], **snp_cpu_kwargs(profile["snp"]), kernel=out / "vmlinuz",
            initrd=out / "initrd.img", cmdline=m["cmdline"], sev_features=profile["snp"]["sev_features"],
            tenant_id=tenant_id, root_hash=m["root_hash"])
    meas = str(computed.get("mrenclave", "")).lower()
    if not _is_hex(meas, 96) or str(computed.get("digest_full", meas)).lower() != meas:
        raise ImageError(f"the service answered mrenclave {computed.get('mrenclave')!r}, digest_full "
                         f"{computed.get('digest_full')!r}: not one 96-hex launch digest. Nothing signed")
    removal = (f"the compute call approved it (added={computed.get('added')}); remove it with "
               f"OccamClient.remove_measurement('{meas}') unless it is wanted")
    if m["expected_measurement"] is not None and meas != m["expected_measurement"]:
        raise ImageError(f"the service computed {meas}, the builder expected {m['expected_measurement']}: two "
                         f"implementations disagree, so neither is trusted - no signature, no policy, no secret. "
                         f"{removal}")
    if m["expected_measurement"] is None:
        log("WARNING: the manifest names no expected measurement: the service's value is registered unchecked")
    else:
        log(f"the service computed the builder's {meas[:16]}… (covers {computed.get('covers', '?')})")
    if computed.get("root_hash") != m["root_hash"]:
        raise ImageError(f"the service did not record the root hash {m['root_hash'][:16]}… (answered "
                         f"root_hash={computed.get('root_hash')!r}); the image's policy requires it. {removal}")
    _sign_whitelist_if_required(api, tenant_id, tenant, key, log)

    # 2. The image's policy, in the tenant's file, signed.
    if mine is None:
        mine = image_policy(m, meas, tcb_policy)
        pols.append(mine)
    elif [x.lower() for x in mine["mrenclave_whitelist"]] != [meas]:
        raise ImageError(f"policy {pname!r} exists in your file with other measurements "
                         f"({', '.join(x[:16] + '…' for x in mine['mrenclave_whitelist'])}): the same image id built "
                         "twice must give the same measurement - compare the two builds")
    stored_digests = {e["name"]: e["digest"] for e in state.get("policies", [])}
    if (pname in stored_digests and stored_digests[pname] == ts.policy_digest(mine)
            and state.get("signature_matches_current_set")):
        # A second run over a registered image rewrites nothing and re-signs
        # nothing.
        epoch = int(state["set_epoch"])
        log(f"policy {pname!r} already stored as in your file and the set signed (epoch {epoch}): nothing to sign")
        policy_id = next(e for e in api.list_policies(tenant_id) if e["name"] == pname)["id"]
        _declare_key_mode(api, policy_id, m, log)
        return _store_secrets(out, api, m, keys, pname, epoch, state, tenant_id, domain, listen, log,
                              policy_id, meas,
                              app_values, kept_elsewhere=kept_elsewhere, ca_cert=ca_cert,
                          signed_values=signed_values, signed_epochs=signed_epochs,
                          okms_min_snp_tcb=okms_min_snp_tcb)
    body = ts.create_policy_body(mine, tenant_id=tenant_id)
    # Signed below: the service refuses an unsigned change otherwise (409).
    # The key mode is declared right after the write, before the
    # signature: any principal of the tenant may
    # declare a mode, so the window between the policy's creation and this
    # declaration is kept as short as the API allows, and a mode another
    # caller declared first stops the run there, said, before anything else.
    if pname in stored_names:
        existing = next(e for e in api.list_policies(tenant_id) if e["name"] == pname)
        # Before the rewrite: a policy already declared in another mode
        # stops the run with nothing written.
        _refuse_another_key_mode(api, existing["id"], m)
        api.update_policy(existing["id"], body, acknowledge_unsigned=True)
        written_id = existing["id"]
    else:
        created = api.create_policy(body, acknowledge_unsigned=True)
        written_id = created.get("id") if isinstance(created, dict) else None
        if not written_id:
            written_id = next(e for e in api.list_policies(tenant_id) if e["name"] == pname)["id"]
    log(f"policy {pname!r} written - the tenant's set matches no signature until it is re-signed")
    _declare_key_mode(api, written_id, m, log)
    # Whole or not at all: the tenant's only record of what it signs.
    write_text_atomic(policies_file, json.dumps(doc, indent=2) + "\n")
    signed = ts.policy_digests(pols)
    stored = {e["name"]: e["digest"] for e in api.get_policy_signature(tenant_id)["policies"]}
    if signed != stored:
        raise ImageError(f"the service stores policies whose digests differ from your file's: nothing signed. "
                         f"Compare {policies_file} with GET /policies/{{id}}")
    epoch = int(state["set_epoch"]) + 1
    api.submit_policy_signature_confirmed(epoch, ts.sign_policy_set(key, tenant, epoch, pols), tenant_id=tenant_id,
                                          remedy=REGISTER_AGAIN, log=log)
    log(f"policy set re-signed at epoch {epoch}")
    policy_id = next(e for e in api.list_policies(tenant_id) if e["name"] == pname)["id"]
    if policy_id != written_id:
        raise ImageError(f"{pname} is policy {policy_id} after the signature, {written_id} when it was written: "
                         "another caller replaced it meanwhile. No secret was stored")
    return _store_secrets(out, api, m, keys, pname, epoch, state, tenant_id, domain, listen, log, policy_id, meas,
                          app_values, kept_elsewhere=kept_elsewhere, ca_cert=ca_cert,
                          signed_values=signed_values, signed_epochs=signed_epochs,
                          okms_min_snp_tcb=okms_min_snp_tcb)


def _another_mode_message(pname: str, held: str, mode: str) -> str:
    return (f"{pname} is declared in the {held} key mode, this image is {mode}: an image id built twice in two "
            "modes, or a mode another caller of your tenant declared. Nothing was stored. If the declaration is "
            "wrong and the policy holds no secret, supersede it: OccamClient.supersede_policy_key_mode(policy_id, "
            f"{mode!r}, reason)")


def _refuse_another_key_mode(api: Any, policy_id: str, m: dict[str, Any]) -> None:
    """Before the image's policy is rewritten: another key mode in force on it
    stops the run with nothing written. A service without the route, or a client without the method, is
    left to :func:`_declare_key_mode`, which says so."""
    get = getattr(api, "get_policy_key_mode", None)
    if get is None:
        return
    try:
        held = (get(policy_id) or {}).get("key_mode")
    except ApiError as e:
        if e.status == 404 and not e.error_code:
            return
        raise ImageError(f"the service refused to read the key mode of {policy_name(m['image_id'])}: {e}. "
                         "Nothing was written") from None
    if held is not None and held != m["key_mode"]:
        raise ImageError(_another_mode_message(policy_name(m["image_id"]), held, m["key_mode"])
                         .replace("Nothing was stored", "Nothing was written"))


def _unknown_mode_refusal(e: ApiError, mode: str) -> bool:
    """Whether a 400 is api-gw's refusal of a key mode it does not know, in
    rest::key_mode's words: ``key_mode "<mode>": whole, split or customer``."""
    message = e.message if isinstance(e.message, str) else ""
    return f'key_mode "{mode}"' in message and "whole, split or customer" in message


def _declare_key_mode(api: Any, policy_id: str, m: dict[str, Any], log: Callable[[str], None]) -> None:
    """Declare the image's key mode on its policy, before any secret is
    stored: ``GET`` then, when nothing is declared, ``PUT /api/v1/policies/{id}/key-mode``. Declared, not
    attested; the service then refuses a secret under a ``customer`` image's policy. A service without
    the route (a 404 with no oCCAM error code: axum's own, for a path no route matches) is said and
    passed: the mode stays unknown to it. A 404 that carries an error code is the service's own answer
    (its ``Policy not found``, ``OCCAM_ERR_009``) and stops the run, as every other refusal does. Another
    mode already declared stops the run before any secret is stored."""
    get, declare = getattr(api, "get_policy_key_mode", None), getattr(api, "declare_policy_key_mode", None)
    pname, mode = policy_name(m["image_id"]), m["key_mode"]
    if get is None or declare is None:
        log("this client cannot declare the image's key mode: the service does not know it")
        return
    try:
        held = (get(policy_id) or {}).get("key_mode")
        if held == mode:
            log(f"key mode {mode} already declared on {pname}")
            return
        if held is not None:
            raise ImageError(_another_mode_message(pname, held, mode))
        answer = declare(policy_id, mode) or {}
        # A declaration that raced ours: the service answers the mode in
        # force; another one stops the run.
        if answer.get("key_mode") not in (None, mode):
            raise ImageError(_another_mode_message(pname, str(answer.get("key_mode")), mode))
    except ApiError as e:
        if e.status == 404 and not e.error_code:
            log(f"WARNING: the service has no key-mode route (an older service): the {mode} key mode "
                "of this image is not recorded there")
            return
        if mode == "okms" and e.status == 400 and _unknown_mode_refusal(e, mode):
            # A service may not know the mode okms. Its 400 for
            # a mode it does not know (key_mode.rs: 'key_mode "okms": whole,
            # split or customer') is said and passed; any other 400 and a 409
            # (another mode declared) still stop the run.
            log(f"WARNING: this control plane does not know the key mode okms yet: not declared on {pname} "
                f"(the service answered {e.status}); the image's policy requires split secrets, so the service "
                "refuses a whole value under it")
            return
        raise ImageError(f"the service refused to record key mode {mode} on {pname}: {e}. "
                         "No secret was stored") from None
    log(f"key mode {mode} declared on {pname}: declared, not attested")


def _check_kept(keys: dict[str, dict[str, pathlib.Path]], kept_elsewhere: bool, log: Callable[[str], None]) -> None:
    """Split mode, before anything is written: the customer's half of each
    share ``register`` is about to upload, without which the share it stores
    opens nothing; checked before the image's policy is written and the set
    re-signed. ``kept_elsewhere``:
    the halves stay on the machine that built the image, where its releaser
    runs - not checked, and said so."""
    if not any("kept" in k for k in keys.values()):
        return
    if kept_elsewhere:
        log("--kept-elsewhere: keys/*.kept not checked here - they must be beside the share releaser, on the "
            "machine that built the image, or the shares stored now open nothing")
        return
    # A customer image uploads nothing: each .kept is the whole
    # key, and every one must be there.
    absent = [k["kept"] for k in keys.values()
              if ("upload" not in k or k["upload"].is_file()) and not k["kept"].is_file()]
    if absent:
        missing = "; ".join(f"{p} is missing" for p in absent)
        raise ImageError(f"{missing}: a stored share whose other half is gone opens nothing. If your shares are "
                         "kept on the machine that built the image, where its releaser runs, pass --kept-elsewhere. "
                         "Nothing was written")


def app_secret_values(m: dict[str, Any], entries: Sequence[str] | None) -> dict[str, pathlib.Path]:
    """``--secret-value NAME=FILE`` entries, by name: each NAME one of the
    image's application secrets (its manifest's ``app_secrets``), each FILE
    non-empty and at most :data:`APP_SECRET_VALUE_MAX` bytes. Read here,
    before anything is written."""
    known = {s["name"] for s in m.get("app_secrets", [])}
    values: dict[str, pathlib.Path] = {}
    for e in entries or ():
        name, sep, f = str(e).partition("=")
        if not sep or not name or not f:
            raise ImageError(f"--secret-value {e!r}: NAME=FILE. Nothing was written")
        if name not in known:
            raise ImageError(f"--secret-value {e!r}: image {m['image_id']} claims no application secret {name!r} "
                             f"(built with --secret {', '.join(sorted(known)) or 'none'}). Nothing was written")
        if name in values:
            raise ImageError(f"--secret-value {e!r}: {name} is given twice. Nothing was written")
        path = pathlib.Path(f)
        if not path.is_file():
            raise ImageError(f"--secret-value {e!r}: no such file. Nothing was written")
        size = path.stat().st_size
        if size == 0:
            raise ImageError(f"--secret-value {e!r}: the file is empty. Nothing was written")
        if size > APP_SECRET_VALUE_MAX:
            raise ImageError(f"--secret-value {e!r}: {size} bytes, more than {APP_SECRET_VALUE_MAX}. "
                             "Nothing was written")
        values[name] = path
    return values


def _read_back(api: Any, tenant_id: str | None, name: str, policy_id: str, *, gpu: bool,
               path: pathlib.Path) -> None:
    """The secret ``name`` as the service now lists it, held to what was
    stored, before the local key file is shredded: under the
    image's policy, and requiring GPU evidence exactly when ``gpu`` (the
    weights key of a GPU image). A weights key the service holds without the
    requirement (a service that ignores the field) is
    deleted again, so that no CPU-only result can release it."""
    row = next((s for s in api.list_secrets(tenant_id) if s.get("name") == name), None)
    if row is None or str(row.get("policy_id")) != str(policy_id):
        raise ImageError(f"read back after storing it, the service lists {name!r} "
                         f"{'nowhere' if row is None else 'under policy ' + str(row.get('policy_id'))}, not under "
                         f"{policy_id}: {path} was not shredded")
    held = row.get("require_gpu_evidence")
    if gpu and held is not True:
        api.delete_secret(name, tenant_id=tenant_id)
        raise ImageError(WEIGHTS_REQUIREMENT_NOT_HELD.format(name=repr(name), path=path))
    if not gpu and held not in (None, False):
        raise ImageError(f"read back, {name!r} requires GPU evidence, which this image's disk key must not: "
                         f"the image's initramfs could never unlock it. {path} was not shredded")


def _write_private_text(path: pathlib.Path, text: str) -> None:
    """``text`` into ``path``, mode 0600 from its creation (replaced if present).

    Written whole to a new file ``mkstemp`` creates beside it (``O_EXCL``, a
    random name, 0600), then renamed over ``path``: a file that already exists
    with a wider mode is never written through, and a symbolic link at
    ``path`` is refused rather than followed."""
    path = pathlib.Path(path)
    if path.is_symlink():
        raise ImageError(f"{path} is a symbolic link: refused (a secret is written to a real path only)")
    text.encode("ascii")  # a share or a key is ASCII; anything else is a defect, raised here
    write_text_atomic(path, text, mode=0o600)


def _store_secrets(out: pathlib.Path, api: Any, m: dict[str, Any], keys: dict[str, dict[str, pathlib.Path]],
                   pname: str, epoch: int, state: dict[str, Any], tenant_id: str | None, domain: str | None,
                   listen: str, log: Callable[[str], None], policy_id: str, meas: str,
                   app_values: dict[str, pathlib.Path] | None = None, *,
                   kept_elsewhere: bool = False,
                   ca_cert: str | os.PathLike[str] | None = None,
                   signed_values: dict[str, bytes] | None = None,
                   signed_epochs: dict[str, int] | None = None,
                   okms_min_snp_tcb: str | None = None) -> dict[str, Any]:
    """Step 3 of ``register``: the secrets; each uploaded file shredded once stored
    and read back.

    A GPU image's weights key first (the two-step release), stored
    with ``require_gpu_evidence``: a service that does not hold the
    requirement on reading it back (one that ignores the field) has the
    secret deleted again, and nothing local is shredded. Every
    disk key is read back - its row, under the image's policy - before its
    file is shredded."""
    tenant = state["tenant_id"]
    # 3. The secrets; each uploaded file shredded once stored.
    held = {s["name"]: s for s in api.list_secrets(tenant_id)}
    if m["key_mode"] == "customer":
        # Nothing is stored; the keys stay the customer's, whole.
        log(f"key mode customer: oCCAM stores no key of image {m['image_id']}; "
            f"{', '.join(str(k['kept']) for k in keys.values())} are yours, for your releaser only")
    if m["key_mode"] == "okms":
        # Nothing is stored; each key travels in the image,
        # encrypted under the customer's OKMS key.
        log(f"key mode okms: oCCAM stores no key of image {m['image_id']}; its blobs travel in the image and "
            f"your OKMS ({m['okms']['url']}, key {m['okms']['key_id']}) releases them to an attested cVM only")
    for which in sorted((w for w in keys if "upload" in keys[w]), key=lambda w: w != "weights"):
        name = m["secrets"][which]
        up = keys[which]["upload"]
        # A GPU image's weights key requires its GPUs' evidence; a version-3
        # image's (--weights-cpu-dev) does not, and is said.
        gpu = which == "weights" and m["version"] == 2
        if which == "weights" and m["version"] == 3:
            log(WEIGHTS_CPU_DEV_WARNING.format(name=repr(name)))
        if not up.is_file():
            if name in held:
                if gpu and held[name].get("require_gpu_evidence") is not True:
                    raise ImageError(f"the service holds {name!r} without require_gpu_evidence and {up} is gone: "
                                     "the weights key would be released on a CPU-only result. Delete the secret "
                                     "and rebuild the image")
                log(f"secret {name!r} already stored and {up.name} already shredded")
                continue
            raise ImageError(f"{up} is missing and the service holds no {name!r}: the key is lost - rebuild")
        # Its kept half: checked by _check_kept, before anything was written.
        # A whole image's keys are stored whole: its build was acknowledged
        # (key_mode_refusal), and the service requires it said.
        api.put_secret(name, secret_value(up, m["key_mode"]), policy_id, is_share=m["key_mode"] == "split",
                       tenant_id=tenant_id, require_gpu_evidence=True if gpu else None,
                       acknowledge_operator_access=m["key_mode"] != "split")
        _read_back(api, tenant_id, name, policy_id, gpu=gpu, path=up)
        shred(up)
        log(f"secret {name!r} stored ({'share' if m['key_mode'] == 'split' else 'whole'}"
            f"{', GPU evidence required' if gpu else ''}), bound to {pname!r}, read back; {up} shredded")
    held_names = set(held)
    # The application secrets' values, bound to the same policy,
    # each under the image's own name, <id>-NAME (the manifest's "secret"): a
    # rebuilt image's value never rebinds the cVMs of this one. One the
    # service already holds is a rotation: the value is replaced, and reaches
    # a running cVM at its next boot. Split: the customer's share is written
    # beside the disk keys' first and renamed into place only once the
    # service holds the other one, so that a refused upload leaves no share
    # that matches nothing.
    stored = {s["name"]: s["secret"] for s in m.get("app_secrets", [])}
    written: list[pathlib.Path] = []
    for name, path in (app_values or {}).items():
        secret = stored[name]
        verb = "rotated (the value it held replaced)" if secret in held_names else "stored"
        # The API key list as the tenant signed it, in register.
        value = (signed_values or {}).get(name) or path.read_bytes()
        if m["key_mode"] == "customer":
            # The whole value, for the customer's releaser alone,
            # in a kept share's text; nothing sent to the service.
            kept = out / "keys" / f"{name}.kept"
            tmp = kept.with_name(kept.name + ".tmp")
            _write_private_text(tmp, secret_split.b64u(value) + "\n")
            os.replace(tmp, kept)
            written.append(kept)
            log(f"secret {secret!r}: not stored by oCCAM (customer key mode); its whole value is {kept}, for your "
                f"releaser; {path} is yours: not shredded")
        elif m["key_mode"] == "split":
            shares = secret_split.split(value)
            kept = out / "keys" / f"{name}.kept"
            tmp = kept.with_name(kept.name + ".tmp")
            _write_private_text(tmp, shares.kept_b64 + "\n")
            try:
                api.put_secret(secret, shares.held_b64, policy_id, is_share=True, tenant_id=tenant_id)
            except BaseException:
                tmp.unlink(missing_ok=True)
                raise
            os.replace(tmp, kept)
            written.append(kept)
            log(f"secret {secret!r} {verb} (share), bound to {pname!r}; your share is {kept}; "
                f"{path} is yours: not shredded")
        else:
            api.put_secret(secret, secret_split.b64u(value), policy_id, tenant_id=tenant_id,
                           acknowledge_operator_access=True)
            log(f"secret {secret!r} {verb} (whole), bound to {pname!r}; {path} is yours: not shredded")

    result: dict[str, Any] = {"image_id": m["image_id"], "measurement": meas, "policy_id": policy_id,
                              "set_epoch": epoch}
    reg = registration_doc(m, tenant=tenant, cp=f"https://{domain}" if domain else None, measurement=meas,
                           policy_signer=state["signer"], min_set_epoch=epoch)
    if signed_epochs:
        reg[SIGNED_SECRETS] = dict(sorted(signed_epochs.items()))
    result["registration"] = write_registration(out, reg)
    log(f"wrote {result['registration']} (what `occam-image releaser` reads)")
    if m["key_mode"] == "okms":
        result["okms_policy"] = _write_okms_policy(out, m, tenant=tenant, measurement=meas,
                                                   cp=f"https://{domain}" if domain else m.get("cp"),
                                                   snp_tcb_floor=okms_min_snp_tcb, log=log)
    if kept_elsewhere:
        carry = ", ".join(str(p) for p in (result["registration"], *written))
        shares = ", ".join(f"{w}.kept" for w in keys)
        log(f"--kept-elsewhere: carry {carry} to the machine that keeps {shares}, into its OUT "
            "(a .kept into OUT/keys/), and run the releaser there")
    if m["key_mode"] in RELEASER_KEY_MODES:
        result["releaser"] = releaser_command(domain=domain or "<control plane>", tenant=tenant, measurement=meas,
                                              signer=state["signer"], epoch=epoch, m=m, out=out, listen=listen,
                                              ca_cert=ca_cert)
        tls = f" --ca-cert {pathlib.Path(ca_cert).as_posix()}" if ca_cert is not None else ""
        log("Start the share releaser for this image (it verifies the decision plane itself):")
        log(f"  occam-image releaser {out} --decision-plane-measurement <96 hex> --listen {listen}{tls}")
        if _on_user_network(m.get("share_releaser_url")) and listen == releaser_listen(m, RELEASER_LISTEN_HINT):
            # The address printed is the image's own, as
            # this host receives it; said, since the URL names another.
            log(f"(the image's --share-releaser-url is QEMU user networking's gateway, {m['share_releaser_url']}: "
                "run the releaser on the host that launches its TDs, which they reach at its loopback)")
        log("or, the same by hand:")
        log("  " + result["releaser"])
    return result


OKMS_ONE_KEY_PER_IMAGE = (
    "use this OKMS key for this image only: a blob is public (it is in the image), and a key whose policy lists "
    "two images' measurements lets each image have OKMS decrypt the other's blobs")


def _write_okms_policy(out: pathlib.Path, m: dict[str, Any], *, tenant: str, measurement: str, cp: str | None,
                       snp_tcb_floor: str | None, log: Callable[[str], None]) -> pathlib.Path:
    """``OUT/okms-policy.json``: the policy to set on the customer's OKMS key
    (``occam.okms_release.key_policy``'s grammar), filled with
    the measurement the service computed, the tenant, the issuer of the
    results (``<cp>/api``) and, on SEV-SNP, the TCB floor when given;
    written 0644 and printed, with the one-key-per-image warning."""
    authority = audience_for(cp) if cp else "<the control plane's issuer, https://<domain>/api>"
    policy = okms_release.key_policy(authority, tenant, measurement, m["profile"]["tee"], snp_tcb_floor=snp_tcb_floor)
    path = out / OKMS_POLICY_FILE
    write_text_atomic(path, json.dumps(policy, indent=2) + "\n")
    log(f"wrote {path}: the policy to set on your OKMS key {m['okms']['key_id']} ({m['okms']['url']}), so that it "
        f"decrypts this image's blobs for an attested cVM of measurement {measurement[:16]}… only:")
    for line in json.dumps(policy, indent=2).splitlines():
        log("  " + line)
    log(f"WARNING: {OKMS_ONE_KEY_PER_IMAGE}")
    if snp_tcb_floor is None and m["profile"]["tee"] == "SEV_SNP":
        log("(no SEV-SNP TCB floor in it: --okms-min-snp-tcb bl,tee,snp,ucode adds one)")
    return path


# ── registration.json and the share releaser ────────────────────────────────


def registration_doc(m: dict[str, Any], *, tenant: str, cp: str | None, measurement: str, policy_signer: str,
                     min_set_epoch: int, now: datetime.datetime | None = None) -> dict[str, Any]:
    """``registration.json`` (version 1): what ``register`` established and the
    share releaser needs, so that nobody copies it from a log. A GPU image's
    carries ``gpu_count``, the GPUs its releaser requires for the
    weights share, and its ``secrets`` the weights key; an older SDK refuses
    such a file on its secrets."""
    when = (now or datetime.datetime.now(datetime.timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc = {"version": REGISTRATION_VERSION, "image_id": m["image_id"], "tenant": tenant, "cp": cp,
           "audience": audience_for(cp) if cp else None, "measurement": measurement,
           "policy_signer": policy_signer, "min_set_epoch": int(min_set_epoch),
           "secrets": dict(m["secrets"]), "key_mode": m["key_mode"], "registered_at": when,
           # The releaser serves their shares in split mode.
           "app_secrets": [{"name": s["name"], "secret": s["secret"], "optional": s["optional"]}
                           for s in m.get("app_secrets", [])]}
    if m.get("key_mode") == "okms":
        # The customer's OKMS and its key, as the image names them.
        doc["okms"] = {"url": m["okms"]["url"], "key_id": m["okms"]["key_id"]}
    if m.get("version") == 2:
        doc["gpu_count"] = int(m["profile"]["gpu"]["count"])
    elif m.get("version") == 3:
        # The weights key, stored without require_gpu_evidence.
        doc["weights_cpu_dev"] = True
    return doc


#: The application secret that is the inference gateway's API key list,
#: signed by ``register``.
CI_API_KEYS_SECRET = "ci-api-keys"
#: ``registration.json``'s record of the last epoch each signed secret was
#: signed at, so that the next ``register`` signs above it.
SIGNED_SECRETS = "signed_secrets"


def _previous_signed_epochs(out: str | os.PathLike[str]) -> dict[str, int]:
    """The ``signed_secrets`` of an earlier ``registration.json``, or none."""
    path = pathlib.Path(out) / "registration.json"
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    got = doc.get(SIGNED_SECRETS) if isinstance(doc, dict) else None
    if not isinstance(got, dict):
        return {}
    return {k: v for k, v in got.items() if isinstance(k, str) and isinstance(v, int) and not isinstance(v, bool)
            and v >= 1}


def _sign_split_values(m: dict[str, Any], key: Any, app_values: dict[str, pathlib.Path],
                       signed_values: dict[str, bytes], signed_epochs: dict[str, int],
                       log: Callable[[str], None]) -> None:
    """On an image whose manifest names a ``split_signer``,
    every application secret value given that no commitment names is signed
    with ``key`` for its stored name (:func:`occam.split_signature.sign`), at
    an epoch above the last ``registration.json`` records; the join and
    network secrets and an API key list already signed in their own format
    are not. :class:`ImageError` when ``key`` is not the key the image pins,
    or a value is too long to sign and split, before anything is written."""
    from . import k8s_secret_signature as kss
    from . import split_signature as sps
    from . import tenant_signing as ts

    signer = m.get("split_signer")
    if signer is None or not app_values:
        return
    if ts.signer_thumbprint(key) != signer:
        raise ImageError(f"image {m['image_id']} pins the split signer {signer} and --key is "
                         f"{ts.signer_thumbprint(key)}: its cVMs would refuse every value signed by it. "
                         "Nothing was written")
    committed = set(m.get("secret_commitments") or {})
    for name, path in sorted(app_values.items()):
        stored = f"{m['image_id']}-{name}"
        if stored in committed or name in ("k8s-join", "k8s-net") or name in signed_values:
            continue
        try:
            epoch = kss.next_epoch(signed_epochs.get(stored))
            signed_values[name] = sps.sign(key, stored, epoch, path.read_bytes())
        except ValueError as e:
            raise ImageError(f"--secret-value {name}={path}: {e}. Nothing was written") from None
        signed_epochs[stored] = epoch
        log(f"secret {stored!r}: signed by your tenant key for its name at epoch {epoch} (the image pins it)")


def write_registration(out: str | os.PathLike[str], doc: dict[str, Any]) -> pathlib.Path:
    """Write ``out/registration.json`` (replaced atomically)."""
    path = pathlib.Path(out) / "registration.json"
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def validate_registration(r: Any) -> dict[str, Any]:
    """``registration.json`` (version 1), or :class:`ImageError` naming the field."""
    _require(isinstance(r, dict), "registration.json is not a JSON object")
    _require(r.get("version") == REGISTRATION_VERSION,
             f"registration version {r.get('version')!r}: this tool reads {REGISTRATION_VERSION}")
    iid = r.get("image_id")
    _require(_is_hex(iid, 12), f"registration image_id {iid!r}: 12 lowercase hex")
    try:
        uuid.UUID(str(r.get("tenant")))
    except ValueError:
        raise ImageError(f"registration tenant {r.get('tenant')!r}: a UUID") from None
    cp = r.get("cp")
    _require(isinstance(cp, str) and cp.startswith("https://") and len(cp) > len("https://"),
             f"registration cp {cp!r}: the control plane's https:// URL (register was run without --cp?)")
    _require(r.get("audience") == audience_for(cp), f"registration audience {r.get('audience')!r}: {audience_for(cp)!r}")
    _require(_is_hex(r.get("measurement"), 96), "registration measurement: 96 lowercase hex")
    _require(isinstance(r.get("policy_signer"), str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", r["policy_signer"]) is not None,
             f"registration policy_signer {r.get('policy_signer')!r}: an RFC 7638 thumbprint (43 base64url)")
    _require(isinstance(r.get("min_set_epoch"), int) and not isinstance(r["min_set_epoch"], bool)
             and r["min_set_epoch"] >= 1, f"registration min_set_epoch {r.get('min_set_epoch')!r}: a positive integer")
    want = {"root": f"{iid}-root", "data": f"{iid}-data"}
    # A GPU image's: the weights key, and the GPUs its releaser
    # requires for that share, 1 to 16; both or neither.
    gpu = "gpu_count" in r
    # A version-3 image's weights key, without GPUs; never both.
    cpu_dev = "weights_cpu_dev" in r
    _require(not cpu_dev or (r["weights_cpu_dev"] is True and not gpu),
             "registration weights_cpu_dev: true, and never beside gpu_count")
    if cpu_dev:
        want["weights"] = f"{iid}-weights"
    if gpu:
        want["weights"] = f"{iid}-weights"
        n = r["gpu_count"]
        _require(isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 16,
                 f"registration gpu_count {n!r}: the image's GPUs, an integer from 1 to 16")
    _require(r.get("secrets") == want, f"registration secrets {r.get('secrets')!r}: must be {want}"
             + ("" if gpu else " (a weights key comes with gpu_count, a GPU image's)"))
    _require(r.get("key_mode") in IMAGE_KEY_MODES,
             f"registration key_mode {r.get('key_mode')!r}: {', '.join(IMAGE_KEY_MODES)}")
    _require(r.get("key_mode") != "customer" or not (gpu or cpu_dev),
             "registration key_mode customer: an image without GPU or weights volume")
    if r.get("key_mode") == "okms":
        o = r.get("okms")
        _require(not (gpu or cpu_dev) and isinstance(o, dict) and set(o) == {"url", "key_id"}
                 and okms_release.url_problem(o["url"]) is None and okms_release.key_id_problem(o["key_id"]) is None,
                 "registration key_mode okms: an image without GPU or weights volume, and okms {url, key_id}")
    else:
        _require("okms" not in r, "registration okms: an okms image's only")
    _require(isinstance(r.get("registered_at"), str) and bool(r["registered_at"]), "registration registered_at: a date")
    apps = r.get("app_secrets", [])
    _require(isinstance(apps, list) and all(
        isinstance(s, dict) and set(s) == {"name", "secret", "optional"} and isinstance(s["name"], str)
        and bool(s["name"]) and isinstance(s["optional"], bool) and s["secret"] == f"{iid}-{s['name']}"
        for s in apps),
        "registration app_secrets: a list of {name, secret (<image id>-name), optional}")
    return r


def load_registration(out: str | os.PathLike[str]) -> dict[str, Any]:
    path = pathlib.Path(out) / "registration.json"
    if not path.is_file():
        raise ImageError(f"no {path}: run `occam-image register {out} …` first (it writes the file once the "
                         "service holds the image's policy and secrets)")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise ImageError(f"cannot read {path}: {e}") from None
    return validate_registration(doc)


def _listen_arg(value: str) -> str:
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ImageError(f"--listen {value!r}: ADDRESS:PORT, e.g. 192.0.2.1:8099")
    return value


def _release_log_arg(release_log: str | os.PathLike[str]) -> str:
    """``--release-log``'s value: an https address (the published copy)
    as given, a directory made absolute."""
    if isinstance(release_log, str) and release_log.startswith("https://"):
        return release_log
    return str(pathlib.Path(release_log).resolve())


def _dp_trust_args(min_index: int, max_age: float | None, dp_floor: str | None) -> list[str]:
    """The share releaser's optional release-log options, each only when
    given: a list without them is unchanged."""
    out: list[str] = []
    if min_index:
        out += ["--release-log-min-index", str(min_index)]
    if max_age is not None:
        out += ["--max-statement-age", f"{max_age:g}"]
    if dp_floor is not None:
        out += ["--min-dp-snp-tcb", dp_floor]
    return out


def _posture_args(show: bool, refuse: Sequence[str], require: str | None) -> list[str]:
    """The share releaser's options on the platform's posture against the
    security bulletins, in a fixed order."""
    out = ["--show-advisories"] if show else []
    for aid in refuse:
        out += ["--refuse-advisory", aid]
    if require is not None:
        out += ["--require-posture", require]
    return out


def releaser_argv(out: str | os.PathLike[str], reg: dict[str, Any], decision_plane_measurements: Sequence[str],
                  listen: str = RELEASER_LISTEN, ca_cert: str | os.PathLike[str] | None = None,
                  gpu_hwmodels: Sequence[str] = (), min_snp_tcb: str | None = None,
                  release_keys: Sequence[str | os.PathLike[str]] = (),
                  release_statements: str | os.PathLike[str] | None = None,
                  release_log: str | os.PathLike[str] | None = None,
                  min_statement_age: float = 0,
                  release_log_state: str | os.PathLike[str] | None = None,
                  release_log_min_index: int = 0, max_statement_age: float | None = None,
                  min_dp_snp_tcb: str | None = None, show_advisories: bool = False,
                  refuse_advisories: Sequence[str] = (), require_posture: str | None = None) -> list[str]:
    """The ``occam.share_releaser.main`` argument list for a registered
    split-mode image: the evidence of ``reg['cp']``, fetched through
    ``ca_cert`` when given, the decision-plane
    measurements given, the image's audience, tenant and measurement, the
    tenant's policy key at the registration's epoch or newer, the two kept
    shares, and the address. A GPU image's (``gpu_count``): its
    weights share too, served only with ``--require-gpu <gpu_count>
    --gpu-share <id>-weights`` (each ``gpu_hwmodels`` as ``--gpu-hwmodel``),
    so that a CPU-only result unlocks the root and data shares and never the
    weights. With ``min_snp_tcb``, the tenant's SEV-SNP TCB floor as
    ``--min-snp-tcb``; without it no floor is passed. With ``release_keys``
    and ``release_statements``, each key as ``--release-key`` and the statements as
    ``--release-statements``, absolute paths: the decision-plane measurements
    the release key's statements name, beside or instead of those given. With
    ``release_log`` the statements are
    read from the release log, ``--release-log``, ``min_statement_age``
    (days, 0 off) is ``--min-statement-age`` and ``release_log_state`` the
    releaser's ``--release-log-state`` file. ``show_advisories``,
    ``refuse_advisories`` and ``require_posture`` are ``--show-advisories``,
    each ``--refuse-advisory`` and ``--require-posture``: the platform's
    posture against the security bulletins."""
    keys = pathlib.Path(out).resolve() / "keys"
    argv = ["--signer-evidence", reg["cp"].rstrip("/") + "/.well-known/signer-evidence"]
    if ca_cert is not None:
        argv += ["--ca-cert", str(pathlib.Path(ca_cert).resolve())]
    for d in decision_plane_measurements:
        argv += ["--decision-plane-measurement", d]
    for k in release_keys:
        argv += ["--release-key", str(pathlib.Path(k).resolve())]
    if release_statements is not None:
        argv += ["--release-statements", str(pathlib.Path(release_statements).resolve())]
    if release_log is not None:
        argv += ["--release-log", _release_log_arg(release_log)]
    if min_statement_age:
        argv += ["--min-statement-age", f"{min_statement_age:g}"]
    if release_log_state is not None:
        argv += ["--release-log-state", str(pathlib.Path(release_log_state).resolve())]
    argv += _dp_trust_args(release_log_min_index, max_statement_age, min_dp_snp_tcb)
    argv += ["--audience", reg["audience"], "--tenant", reg["tenant"], "--measurement", reg["measurement"],
             "--policy-signer", reg["policy_signer"], "--min-set-epoch", str(reg["min_set_epoch"])]
    # A customer image's files are whole keys; the releaser then requires
    # the tenant, the measurement and the policy signer given above (its
    # only gate).
    if reg["key_mode"] == "customer":
        argv += ["--customer-keys"]
    argv += ["--share", f"{reg['secrets']['root']}={keys / 'root.kept'}",
             "--share", f"{reg['secrets']['data']}={keys / 'data.kept'}"]
    # The application secrets' shares; an optional one only
    # when its value was registered (its share is there).
    for s in reg.get("app_secrets", []):
        if not s["optional"] or (keys / f"{s['name']}.kept").is_file():
            argv += ["--share", f"{s['secret']}={keys / (s['name'] + '.kept')}"]
    if "gpu_count" in reg:
        weights = reg["secrets"]["weights"]
        argv += ["--share", f"{weights}={keys / 'weights.kept'}",
                 "--require-gpu", str(reg["gpu_count"]), "--gpu-share", weights]
        for h in gpu_hwmodels:
            argv += ["--gpu-hwmodel", h]
    if min_snp_tcb is not None:
        argv += ["--min-snp-tcb", min_snp_tcb]
    argv += _posture_args(show_advisories, refuse_advisories, require_posture)
    argv += ["--listen", listen]
    return argv


def tofu_decision_plane_measurement(cp: str, *, fetch: Callable[[str], bytes] | None = None,
                                    context: ssl.SSLContext | None = None) -> str:
    """The decision plane's measurement, learned from ``cp`` - TRUST ON FIRST USE.

    Fetches ``<cp>/.well-known/signer-evidence`` (through ``context``, the
    ``--ca-cert`` of a control plane under a private CA),
    reads the measurement once
    AMD's chain and the report's signature hold
    (:func:`occam.signer_evidence.evidence_measurement`), then runs the whole
    :func:`~occam.signer_evidence.verify_signer_evidence` with it (no DEBUG,
    no MIGRATE_MA, the key bound, the kid its thumbprint). What it cannot
    check is that this measurement is a build you accept: it is whatever the
    operator's decision plane runs now. Pinning a value you reproduced, or
    one published out of band, is the secure choice.
    """
    from . import signer_evidence as se
    from .errors import VerificationError
    from .verify import _require_https
    # Refused before anything is fetched, and said as a transport refusal,
    # not "does not verify": over plain http anyone on the path
    # can serve the genuine evidence of ANOTHER SEV-SNP guest, which verifies
    # against AMD's root, and trust on first use would then pin its
    # measurement. With a pinned measurement the transport adds nothing; here
    # it is the only thing that says whose decision plane answered.
    try:
        _require_https(cp, False)
    except VerificationError:
        raise ImageError(f"--decision-plane-measurement-from-cp: {cp!r} is not https; trust on first use over "
                         "plain http would pin whatever measurement anyone on the path serves. Pass "
                         "--decision-plane-measurement <96 hex> instead") from None
    try:
        evidence = fetch(cp) if fetch is not None else se.fetch_signer_evidence(cp, context=context)
        meas = se.evidence_measurement(evidence)
        se.verify_signer_evidence(evidence, trusted_measurements=[meas])
    except (VerificationError, OSError, ValueError) as e:
        raise ImageError(f"the decision plane's evidence at {cp} does not verify: {e}") from None
    return meas.hex()


def systemd_unit(out: str | os.PathLike[str], reg: dict[str, Any], decision_plane_measurements: Sequence[str],
                 listen: str, python: str | None = None, ca_cert: str | os.PathLike[str] | None = None,
                 gpu_hwmodels: Sequence[str] = (), min_snp_tcb: str | None = None,
                 release_keys: Sequence[str | os.PathLike[str]] = (),
                 release_statements: str | os.PathLike[str] | None = None,
                 release_log: str | os.PathLike[str] | None = None,
                 min_statement_age: float = 0,
                 release_log_state: str | os.PathLike[str] | None = None,
                 release_log_min_index: int = 0, max_statement_age: float | None = None,
                 min_dp_snp_tcb: str | None = None, show_advisories: bool = False,
                 refuse_advisories: Sequence[str] = (), require_posture: str | None = None) -> str:
    """A unit that runs ``occam-image releaser`` for this image, the
    measurements pinned (a unit never learns them on first use), and the
    control plane's CA when one was given (an absolute path: a unit runs
    from ``/``). A GPU image's GPU requirement comes from its
    ``registration.json``, which the command reads; the chip names pinned
    with ``--gpu-hwmodel`` are carried here, and so is the tenant's
    SEV-SNP TCB floor, ``--min-snp-tcb``, and the release keys and
    statements, absolute paths. With ``release_log_state`` the unit makes
    the state file's directory writable (``ReadWritePaths=``): under
    ``ProtectSystem=strict`` it would be read-only, the state never
    written, and every measurement refused. A state file inside OUT, which
    the unit keeps read-only, is refused."""
    out_abs = pathlib.Path(out).resolve()
    state_dir = None
    if release_log_state is not None:
        state_abs = pathlib.Path(release_log_state).resolve()
        if state_abs == out_abs or out_abs in state_abs.parents:
            raise ImageError(f"--release-log-state {state_abs}: inside {out_abs}, which the unit keeps read-only "
                             "(ReadOnlyPaths=): the state could never be written and every measurement would be "
                             "refused; put it outside, /var/lib/occam-share-releaser/ for instance")
        state_dir = state_abs.parent
    args = [python or sys.executable, "-m", "occam.image", "releaser", str(out_abs)]
    for d in decision_plane_measurements:
        args += ["--decision-plane-measurement", d]
    for k in release_keys:
        args += ["--release-key", str(pathlib.Path(k).resolve())]
    if release_statements is not None:
        args += ["--release-statements", str(pathlib.Path(release_statements).resolve())]
    if release_log is not None:
        args += ["--release-log", _release_log_arg(release_log)]
    if min_statement_age:
        args += ["--min-statement-age", f"{min_statement_age:g}"]
    if release_log_state is not None:
        args += ["--release-log-state", str(pathlib.Path(release_log_state).resolve())]
    args += _dp_trust_args(release_log_min_index, max_statement_age, min_dp_snp_tcb)
    if ca_cert is not None:
        args += ["--ca-cert", str(pathlib.Path(ca_cert).resolve())]
    for h in gpu_hwmodels:
        args += ["--gpu-hwmodel", h]
    if min_snp_tcb is not None:
        args += ["--min-snp-tcb", min_snp_tcb]
    args += _posture_args(show_advisories, refuse_advisories, require_posture)
    args += ["--listen", listen]

    def q(a: str) -> str:
        if re.fullmatch(r"[A-Za-z0-9_./:=@+,-]+", a):
            return a
        return '"' + a.replace("\\", "\\\\").replace('"', '\\"') + '"'

    return "\n".join([
        f"# occam-image releaser for image {reg['image_id']} (tenant {reg['tenant']}), written by occam-image",
        "# Install: save as /etc/systemd/system/occam-share-releaser-" + reg["image_id"] + ".service,",
        "# set User= to the owner of " + str(out_abs / "keys") + ", then systemctl daemon-reload &&",
        "# systemctl enable --now occam-share-releaser-" + reg["image_id"],
        "[Unit]",
        f"Description=oCCAM share releaser for image {reg['image_id']}",
        "Wants=network-online.target",
        "After=network-online.target",
        "",
        "[Service]",
        "Type=simple",
        "ExecStart=" + " ".join(q(a) for a in args),
        "Restart=on-failure",
        "RestartSec=5",
        "#User=",
        "NoNewPrivileges=yes",
        "PrivateTmp=yes",
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        f"ReadOnlyPaths={q(str(out_abs))}",
        *([f"# The release log's state is written in {state_dir}: create it, owned by User=, before starting.",
           f"ReadWritePaths={q(str(state_dir))}"] if state_dir is not None else []),
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "",
    ])


def releaser(a: argparse.Namespace, *, run_main: Callable[[list[str]], Any] | None = None,
             fetch: Callable[[str], bytes] | None = None, log: Callable[[str], None] = print) -> int:
    """``occam-image releaser OUT``: the share releaser of a registered
    split-mode image, in the foreground (or its systemd unit)."""
    out = pathlib.Path(a.out)
    reg = load_registration(out)
    m = None
    if reg["key_mode"] == "whole":
        raise ImageError(f"image {reg['image_id']} is a whole-key image: oCCAM releases each key whole to the "
                         "attested cVM, there is no customer share to serve and no releaser to run")
    if reg["key_mode"] == "okms":
        raise ImageError(f"image {reg['image_id']} is an okms image: OKMS releases its keys: there is no releaser "
                         "to run")
    if (out / "manifest.json").is_file():
        m = load_manifest(out)
        if (m["image_id"], m["key_mode"]) != (reg["image_id"], reg["key_mode"]):
            raise ImageError(f"{out / 'registration.json'} is for image {reg['image_id']} ({reg['key_mode']}), "
                             f"manifest.json for {m['image_id']} ({m['key_mode']})")
    # A GPU image's weights share too, served on GPU evidence only.
    for which in ("root", "data", "weights") if "gpu_count" in reg else ("root", "data"):
        kept = out / "keys" / f"{which}.kept"
        if not kept.is_file():
            raise ImageError(f"{kept} is missing: without the customer's share of {reg['secrets'][which]} the "
                             "cVMs of this image cannot open their disk")
    hwmodels = list(getattr(a, "gpu_hwmodel", None) or [])
    if hwmodels and "gpu_count" not in reg:
        raise ImageError(f"--gpu-hwmodel: image {reg['image_id']} has no GPU (its registration names no gpu_count)")
    # The tenant's SEV-SNP TCB floor, read here
    # so that a malformed one, or one on a TDX image, is refused before
    # anything is fetched. Without manifest.json the image's TEE is not known
    # here and the floor is handed on: the releaser holds SEV-SNP results to
    # it and lets a TDX result pass.
    min_snp_tcb = getattr(a, "min_snp_tcb", None)
    if min_snp_tcb is not None:
        from .verify import parse_snp_tcb_floor
        try:
            floor = parse_snp_tcb_floor(min_snp_tcb)
        except ValueError:
            raise ImageError(f"--min-snp-tcb {min_snp_tcb!r}: bl,tee,snp,ucode[,fmc], each an integer "
                             "from 0 to 255") from None
        if m is not None and m["profile"]["tee"] == "TDX":
            raise ImageError(f"--min-snp-tcb: image {reg['image_id']} is a TDX image (profile "
                             f"{m['profile']['name']}): a SEV-SNP floor would hold none of its results")
        min_snp_tcb = ",".join(str(v) for v in floor.values())
    for s in reg.get("app_secrets", []):
        kept = out / "keys" / f"{s['name']}.kept"
        if not s["optional"] and not kept.is_file():
            raise ImageError(f"{kept} is missing: without the customer's share of {s['secret']} the agent of every "
                             "cVM of this image stops at its claim (register it with --secret-value)")
    # A control plane under a private CA. Read here, so
    # that an unreadable file is named before anything is fetched or started.
    context = _tls(a)
    ca_cert = getattr(a, "ca_cert", None)
    if a.listen is not None:
        listen = _listen_arg(a.listen)
    else:
        # The address the image's cVMs ask, from its manifest.
        listen = releaser_listen(m, RELEASER_LISTEN)
        url = (m or {}).get("share_releaser_url")
        if _on_user_network(url):
            # A TD on QEMU user networking asks the gateway,
            # which no interface of this host carries; it arrives here.
            log(f"[occam-image] listening on {listen}, this host's loopback, where QEMU user networking delivers "
                f"the image's --share-releaser-url ({url}): run this releaser on the host that launches the "
                "image's TDs; --listen to change it")
        elif url and urllib.parse.urlsplit(url).scheme == "http":
            log(f"[occam-image] listening on {listen}, the image's --share-releaser-url ({url}); "
                "--listen to change it (behind NAT, 0.0.0.0:<port>)")
        elif url:
            log(f"[occam-image] the image's releaser URL is {url}: a proxy in front of this releaser, whose "
                "address is not known here; pass --listen with the address the proxy forwards to")
    warning = loopback_warning(listen, m)
    if warning:
        log(f"[occam-image] WARNING: {warning}")
    dps: list[str] = []
    for d in a.decision_plane_measurement:
        v = d.strip().lower()
        if not _is_hex(v, 96):
            raise ImageError(f"--decision-plane-measurement {d!r}: 96 hex (48 bytes)")
        if v not in dps:
            dps.append(v)
    if a.decision_plane_measurement_from_cp and reg["key_mode"] == "customer":
        # In the customer key mode this pin is all that stands
        # between the operator and the whole keys; trust on first use would
        # pin whatever decision plane the operator runs now.
        raise ImageError(f"--decision-plane-measurement-from-cp is refused for image {reg['image_id']}, a "
                         "customer-key image: its releaser holds the whole keys and the decision plane's "
                         "measurement is the only thing between the operator and them. Pin a value you "
                         "reproduced (--decision-plane-measurement) or use --release-key with "
                         "--release-statements")
    if a.decision_plane_measurement_from_cp:
        log(f"[occam-image] --decision-plane-measurement-from-cp: TRUST ON FIRST USE of {reg['cp']}'s current "
            "decision plane. Its evidence is checked against AMD's root, but the measurement is whatever the "
            "operator runs now, not a value you reproduced or pinned.")
        v = tofu_decision_plane_measurement(reg["cp"], fetch=fetch, context=context)
        log(f"[occam-image] the decision plane at {reg['cp']} proves measurement {v}; pin it: "
            f"--decision-plane-measurement {v}")
        if v not in dps:
            dps.append(v)
    # Release statements, the share releaser's rules.
    release_keys = list(getattr(a, "release_key", None) or [])
    release_statements = getattr(a, "release_statements", None)
    # The release log, the share releaser's rules.
    release_log = getattr(a, "release_log", None)
    min_statement_age = getattr(a, "min_statement_age", 0) or 0
    release_log_state = getattr(a, "release_log_state", None)
    if release_statements and release_log:
        raise ImageError("--release-statements and --release-log are two sources of the same statements: give one")
    if min_statement_age and not release_log:
        raise ImageError("--min-statement-age needs --release-log: only the log says since when a statement is "
                         "published")
    if release_log_state and not release_log:
        raise ImageError("--release-log-state needs --release-log")
    # The release log's optional checks, the share releaser's rules.
    release_log_min_index = getattr(a, "release_log_min_index", 0) or 0
    max_statement_age = getattr(a, "max_statement_age", None)
    if release_log_min_index and not (release_log and release_log_state):
        raise ImageError("--release-log-min-index needs --release-log and --release-log-state FILE: the floor "
                         "is kept there so that it only moves forward")
    if max_statement_age is not None and not release_log:
        raise ImageError("--max-statement-age needs --release-log")
    min_dp_snp_tcb = getattr(a, "min_dp_snp_tcb", None)
    if min_dp_snp_tcb is not None:
        from .verify import parse_snp_tcb_floor
        try:
            min_dp_snp_tcb = ",".join(str(v) for v in parse_snp_tcb_floor(min_dp_snp_tcb).values())
        except ValueError:
            raise ImageError(f"--min-dp-snp-tcb {min_dp_snp_tcb!r}: bl,tee,snp,ucode[,fmc], each an integer "
                             "from 0 to 255") from None
    else:
        log("[occam-image] WARNING: no --min-dp-snp-tcb: the decision plane's own SEV-SNP TCB is held to no "
            "floor of yours")
    if min_statement_age and not release_log_state:
        raise ImageError("--min-statement-age needs --release-log-state FILE: the age counts from when the "
                         "releaser first saw a statement, which only that file remembers; a head's issued_at "
                         "alone is the release key holder's word")
    # A directory, or the https address of the log's published copy, which
    # _release_log_arg hands on unchanged.
    if release_log and not str(release_log).startswith("https://") and not pathlib.Path(release_log).is_dir():
        raise ImageError(f"--release-log {release_log}: not a directory, nor an https address")
    if bool(release_keys) != bool(release_statements or release_log):
        raise ImageError("--release-key and --release-statements go together: the key verifies the statements, "
                         "the statements name the decision-plane measurements the key's holder released (or "
                         "--release-key with --release-log)")
    if release_keys:
        from .release_statement import load_public_key
        for k in release_keys:
            try:
                load_public_key(pathlib.Path(k).read_bytes())
            except (OSError, ValueError) as e:
                raise ImageError(f"--release-key {k}: {e}") from None
        if release_statements and not pathlib.Path(release_statements).exists():
            raise ImageError(f"--release-statements {release_statements}: no such file or directory")
    if not dps and not release_keys:
        raise ImageError("no decision-plane measurement: pass --decision-plane-measurement <96 hex> (the value the "
                         "operator publishes, pinned), --release-key with --release-statements (the release "
                         "statements the operator signs offline), or --decision-plane-measurement-from-cp "
                         "(trust on first use)")
    show_advisories = bool(getattr(a, "show_advisories", False))
    refuse_advisories = list(dict.fromkeys(getattr(a, "refuse_advisory", None) or []))
    require_posture = getattr(a, "require_posture", None)
    if require_posture not in (None, "current"):
        raise ImageError(f"--require-posture {require_posture!r}: current is the one requirement")
    for aid in refuse_advisories:
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", aid):
            raise ImageError(f"--refuse-advisory {aid!r}: an advisory identifier, AMD-SB-3059 for instance")
    if a.print_systemd_unit:
        print(systemd_unit(out, reg, dps, listen, ca_cert=ca_cert, gpu_hwmodels=hwmodels,
                           min_snp_tcb=min_snp_tcb, release_keys=release_keys,
                           release_statements=release_statements, release_log=release_log,
                           min_statement_age=min_statement_age, release_log_state=release_log_state,
                           release_log_min_index=release_log_min_index, max_statement_age=max_statement_age,
                           min_dp_snp_tcb=min_dp_snp_tcb, show_advisories=show_advisories,
                           refuse_advisories=refuse_advisories, require_posture=require_posture), end="")
        return 0
    argv = releaser_argv(out, reg, dps, listen, ca_cert=ca_cert, gpu_hwmodels=hwmodels, min_snp_tcb=min_snp_tcb,
                         release_keys=release_keys, release_statements=release_statements,
                         release_log=release_log, min_statement_age=min_statement_age,
                         release_log_state=release_log_state, release_log_min_index=release_log_min_index,
                         max_statement_age=max_statement_age, min_dp_snp_tcb=min_dp_snp_tcb,
                         show_advisories=show_advisories, refuse_advisories=refuse_advisories,
                         require_posture=require_posture)
    log("[occam-image] occam-share-releaser " + shlex.join(argv))
    if run_main is None:
        from .share_releaser import main as run_main
    run_main(argv)
    return 0


# ── verify ──────────────────────────────────────────────────────────────────


def vcpu_sig(family: int, model: int, stepping: int) -> int:
    """CPUID leaf 1 EAX of a processor of ``family``, ``model`` and
    ``stepping`` (the decimal values ``/proc/cpuinfo`` prints): the
    signature a guest started with ``-cpu host`` carries in its save areas,
    as ``occam_shared::snp_vmsa::cpu_sig`` and sev-snp-measure compute it.
    The Rust is the reference; the vectors (26, 2, 1) = 0x00B00F21,
    (23, 1, 2) = 0x00800F12 and (25, 17, 0) = 0x00A10F10 hold this copy, the
    service's and the host script's."""
    for name, v, top in (("family", family, 0xFF + 0xF), ("model", model, 0xFF), ("stepping", stepping, 0xF)):
        if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= top:
            raise ImageError(f"{name} {v!r}: an integer from 0 to {top}")
    if family < 1:
        raise ImageError("family 0: no x86 processor reports it")
    fam_low, fam_high = (0xF, family - 0xF) if family > 0xF else (family, 0)
    return (fam_high << 20) | ((model >> 4) << 16) | (fam_low << 8) | ((model & 0xF) << 4) | stepping


def profile_vmm(profile: dict[str, Any]) -> str:
    """The launcher a SEV-SNP profile describes: ``qemu`` (no ``snp.vmm``),
    or ``cloud-hypervisor`` (Cloud Hypervisor v55.0 and an IGVM file
    buildigvm made of the profile's firmware, Oak's stage0; its measurement
    computed by the service alone, ``/compute?vmm=cloud-hypervisor``)."""
    return (profile.get("snp") or {}).get("vmm") or VMM_QEMU


def snp_cpu_kwargs(snp: dict[str, Any]) -> dict[str, Any]:
    """The vCPU argument of ``compute_measurement`` for a profile's ``snp``:
    for a Cloud Hypervisor profile the launcher instead, no CPU argument
    (none enters that measurement)."""
    if snp.get("vmm") == VMM_CLOUD_HYPERVISOR:
        return {"vmm": VMM_CLOUD_HYPERVISOR}
    if snp.get("vcpu_sig") is not None:
        return {"vcpu_sig": int(snp["vcpu_sig"])}
    return {"vcpu_type": snp["vcpu_type"]}


def snp_vcpu_option(snp: dict[str, Any]) -> str:
    """sev-snp-measure's option for a profile's vCPU signature; the twin of
    the builder's ``snp_vcpu_option``, which writes the expected measurement
    (change both)."""
    if snp.get("vcpu_sig") is not None:
        return f"--vcpu-sig={int(snp['vcpu_sig'])}"
    return f"--vcpu-type={snp['vcpu_type']}"


def nova_profile(*, name: str, vcpus: int, memory: str, family: int, model: int, stepping: int,
                 ovmf_sha256: str = "9bc9ce1f1ad3769325f6fead0d391be002708e3353e01b3b3a886925232c28e6",
                 ovmf_source: str = "the control plane's published firmware "
                                    "amdsev-release-556dcfb466-9bc9ce1f (AMD's AMDSEV OVMF recipe, "
                                    "RELEASE, edk2-stable202611)") -> dict[str, Any]:
    """A SEV-SNP launch profile for an OpenStack Nova compute host: the
    flavor's ``vcpus``, the host's ``-cpu host`` signature (``vcpu_sig`` from
    its family, model and stepping) and the AmdSev firmware, which a Nova
    kernel-hashes guest needs. Validated before it is returned."""
    p = {"version": PROFILE_VERSION, "name": name, "tee": "SEV_SNP",
         "ovmf": {"sha256": ovmf_sha256, "source": ovmf_source},
         "vcpus": vcpus, "memory": memory,
         "snp": {"vcpu_sig": vcpu_sig(family, model, stepping), "sev_features": 1}, "tdx": None,
         "qemu_args_hint": "OpenStack Nova (libvirt) with -cpu host and kernel-hashes on: a Glance image with "
                           "kernel_id, ramdisk_id and os_command_line, the flavor's vCPUs, the AmdSev firmware "
                           "on the compute host"}
    return validate_profile(p)


def nova_commands(m: dict[str, Any], *, flavor: str = "<flavor>", network: str = "<network>",
                  server: str = "<server name>", credential: str = "enrolment.credential") -> str:
    """The shell script that uploads an image built ``--target nova`` to
    Glance and launches one cVM from it, to run where the OpenStack
    credentials are, beside ``vmlinuz``, ``initrd.img`` and ``root.img``
    (never ``keys/``). Every value comes from the manifest: Nova takes
    ``os_command_line`` as the whole measured command line."""
    validate_manifest(m)
    _require(m.get("target") == "nova", "this image was not built with --target nova")
    g = m["nova"]["glance"]
    q = shlex.quote
    props = " ".join(f"--property {k}={q(str(v))}" for k, v in g["properties"].items())
    lines = [
        "#!/bin/sh",
        f"# occam-image {m['image_id']} for OpenStack Nova: upload, then one cVM. Run where the OpenStack",
        "# credentials are, beside vmlinuz, initrd.img and root.img. The flavor needs an ephemeral disk",
        f"# (/data) and {m['nova']['flavor']['vcpus']} vCPU(s); the compute host the AmdSev firmware.",
        "# WARNING: a config drive in vfat (config_drive_format = vfat) on a flavor without an",
        "# ephemeral disk would be the guest's vdb, which the cVM formats as /data: keep iso9660 or none.",
        "# The network needs DHCP and a router: the /init reads the credential from the metadata",
        "# service through the default route (a classless static route, DHCP option 121, is not read).",
        f"# Nova's CPU mode must be {m['nova']['cpu']['cpu_mode']}, as the measurement assumes.",
        "set -eu",
        f"K=$(openstack image create --disk-format {g['kernel']['disk_format']} --container-format "
        f"{g['kernel']['container_format']} --file {g['kernel']['file']} -f value -c id {q(g['kernel']['name'])})",
        f"R=$(openstack image create --disk-format {g['ramdisk']['disk_format']} --container-format "
        f"{g['ramdisk']['container_format']} --file {g['ramdisk']['file']} -f value -c id {q(g['ramdisk']['name'])})",
        f"openstack image create --disk-format {g['root']['disk_format']} --container-format "
        f"{g['root']['container_format']} --file {g['root']['file']} --property kernel_id=\"$K\" "
        f"--property ramdisk_id=\"$R\" {props} {q(g['root']['name'])}",
        f"openstack server create --flavor {q(flavor)} --image {q(g['root']['name'])} --network {q(network)} "
        f"--user-data {q(credential)} {q(server)}",
    ]
    return "\n".join(lines) + "\n"


def sev_snp_measure_command(python: str | None = None) -> list[str] | None:
    """How to run ``sev-snp-measure`` here, or ``None``: the console script
    beside the running interpreter first (a venv's ``bin/``, which need not be
    on PATH), then PATH.

    No ``python -m`` fallback: sev-snp-measure ships no module runnable that
    way (``sevsnpmeasure.sev_snp_measure`` does not exist)."""
    here = pathlib.Path(python or sys.executable).parent
    for name in ("sev-snp-measure", "sev-snp-measure.exe"):
        cand = here / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return [str(cand)]
    exe = shutil.which("sev-snp-measure")
    return [exe] if exe else None


def snp_measure(base: list[str], ovmf: str | os.PathLike[str], out: pathlib.Path, m: dict[str, Any],
                run: Callable[..., Any] = subprocess.run) -> str:
    """The launch digest ``sev-snp-measure`` computes for the outputs (96 hex)."""
    p = m["profile"]
    cmd = base + ["--mode", "snp", f"--vcpus={p['vcpus']}", snp_vcpu_option(p["snp"]),
                  f"--ovmf={ovmf}", f"--kernel={out / 'vmlinuz'}", f"--initrd={out / 'initrd.img'}",
                  f"--append={m['cmdline']}", "--output-format=hex"]
    if p["snp"]["sev_features"] != 1:
        # UNVERIFIED: sev-snp-measure's flag for SEV_FEATURES (its default is 0x1).
        cmd.append(f"--guest-features={hex(p['snp']['sev_features'])}")
    r = run(cmd, check=False, capture_output=True, text=True)
    if r.returncode != 0:
        raise ImageError(f"sev-snp-measure exited {r.returncode}: {(r.stderr or '').strip()[:400]}")
    found = re.findall(r"[0-9a-f]{96}", r.stdout or "")
    if not found:
        raise ImageError(f"sev-snp-measure printed no 96-hex digest: {(r.stdout or '').strip()[:200]}")
    return found[0]


def load_builder(sources: ImageSources | None = None) -> Any:
    """The builder's ``build.py``: the checkout's when there is one, else the
    copy packaged in this SDK - the same resolution as the builder context.
    The CLI asks it for the rule of an application secret
    (``parse_app_secrets``) before it starts a container, so the
    entries are checked by the code that writes them into the image."""
    src = sources or image_sources()
    path = src.builder / "build.py"
    if not path.is_file():
        raise ImageError(f"no {path} in {src.describe()}: the builder is incomplete")
    spec = importlib.util.spec_from_file_location("occam_image_builder", path)
    if spec is None or spec.loader is None:
        raise ImageError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(mod)
    except ImportError as e:
        raise ImageError(f"cannot load {path}: {e}") from None
    return mod


def check_app_secrets(entries: Sequence[str] | None, *, gpu: bool = False,
                      sources: ImageSources | None = None) -> tuple[tuple[str, str, bool], ...]:
    """``--secret`` entries as (name, path, optional), by the builder's own
    rule (``build.py`` ``parse_app_secrets``), or :class:`ImageError` with its
    message. ``gpu``: a GPU image's, whose ``weights`` is a disk
    key's name. Nothing to check, nothing loaded."""
    if not entries:
        return ()
    bld = load_builder(sources)
    try:
        return tuple(bld.parse_app_secrets(list(entries), gpu=gpu))
    except bld.BuildError as e:
        raise ImageError(str(e)) from None


def build_secret_values(app_secrets: Sequence[tuple[str, str, bool]], entries: Sequence[str] | None, *,
                        sources: ImageSources | None = None) -> dict[str, pathlib.Path]:
    """``build --secret-value NAME=FILE``, by name,
    checked by the builder's own rule (``parse_secret_values``) on this
    machine before a container starts: each NAME one of the build's
    ``--secret``, each FILE 1 to 64 KiB. Nothing given, nothing loaded."""
    if not entries:
        return {}
    bld = load_builder(sources)
    try:
        bld.parse_secret_values(list(entries), app_secrets)
    except bld.BuildError as e:
        raise ImageError(str(e)) from None
    return {e.partition("=")[0]: pathlib.Path(e.partition("=")[2]) for e in entries}


def held_to_commitments(m: dict[str, Any], values: dict[str, pathlib.Path], *,
                        sources: ImageSources | None = None) -> None:
    """``register --secret-value`` held to the commitments the image measured:
    a value whose commitment is not the manifest's would be
    refused by every cVM of the image, so it is refused here, before anything
    is written. A secret the manifest lists uncommitted, and a manifest of an
    earlier builder, which has none, are not checked."""
    commitments = m.get("secret_commitments") or {}
    if not values or not commitments:
        return
    bld = load_builder(sources)
    for name, path in values.items():
        stored = f"{m['image_id']}-{name}"
        want = commitments.get(stored)
        if want is not None and bld.key_commitment(stored, path.read_bytes()) != want:
            raise ImageError(f"--secret-value {name}={path}: not the value image {m['image_id']} was built with "
                             f"(its commitment differs from the manifest's {stored}): every cVM of the image would "
                             "refuse it. Nothing was written")


def app_secret_entry(s: dict[str, Any]) -> str:
    """A manifest's ``app_secrets`` item as the ``--secret`` it was built from
    (NAME, not the stored ``secret``: the builder prefixes it)."""
    return f"{s['name']}{'?' if s['optional'] else ''}={s['path']}"


#: The largest application secret ``register --secret-value`` sends. The
#: service has no limit of its own on a stored value; what bounds it is
#: api-gw's 256 KiB body limit on ``/api/v1`` (the value travels in base64url
#: inside JSON), and ``occam.secret_split`` splits at most 64 KiB.
APP_SECRET_VALUE_MAX = secret_split.MAX_SECRET_LEN


def load_tdx_launch() -> Any:
    """The builder's TD register computation, ``tdx_launch.py``: the
    checkout's when there is one, else the copy packaged in this SDK - the
    same resolution as the builder context. The same code the builder ran, so
    a match proves the outputs are what the manifest says; the independent
    reading is the service's Rust ``/compute?tee_type=TDX``, which ``register``
    holds the builder's value to."""
    for path in (_REPO / "deployment" / "image" / "builder" / "tdx_launch.py",
                 _PACKAGED / "builder" / "tdx_launch.py"):
        if path.is_file():
            spec = importlib.util.spec_from_file_location("occam_tdx_launch", path)
            if spec is None or spec.loader is None:
                raise ImageError(f"cannot load {path}")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            return mod
    raise ImageError("tdx_launch.py is neither in a checkout nor packaged in this SDK")


def tdx_registers(ovmf: str | os.PathLike[str], out: pathlib.Path, m: dict[str, Any],
                  tl: Any = None) -> dict[str, str]:
    """MRTD and RTMR0 to RTMR2 (lower-case hex) of the outputs under the
    profile, as the builder's ``tdx_expected`` computes them: MRTD, the TD HOB
    and the CFV from the firmware, RTMR0 from the profile's memory and its
    three ACPI digests (empty variable store), RTMR1 from the kernel's
    Authenticode, RTMR2 from the command line and the initrd. It uses the
    builder's own code, packaged in the SDK, so it runs without a checkout
    and is not a second Python reading of RTMR0 beside the builder's."""
    from . import tdx_image
    tl = tl or load_tdx_launch()
    p = m["profile"]
    acpi = {k: bytes.fromhex(p["tdx"]["acpi"][k]) for k in tl.ACPI_ORDER}
    regs = tl.registers_from_firmware(
        pathlib.Path(ovmf).read_bytes(), memory=p["memory"], acpi_sha384=acpi,
        kernel_authenticode=bytes.fromhex(tdx_image.kernel_authenticode_sha384(out / "vmlinuz")),
        initrd_sha384=bytes.fromhex(tdx_image.initrd_sha384(out / "initrd.img")), cmdline=m["cmdline"])
    return {k: regs[k].hex() for k in ("mrtd", "rtmr0", "rtmr1", "rtmr2")}


def tdx_measure(ovmf: str | os.PathLike[str], out: pathlib.Path, m: dict[str, Any], tl: Any = None) -> str:
    """The TD measurement (96 hex) of the outputs under the profile, composed
    from :func:`tdx_registers`."""
    from . import tdx_measurement
    regs = tdx_registers(ovmf, out, m, tl)
    return tdx_measurement.td_measurement(regs["mrtd"], regs["rtmr0"], regs["rtmr1"], regs["rtmr2"])


def acpi_blob_roots() -> list[pathlib.Path]:
    """Where a TDX profile's ACPI blobs are published, under
    ``acpi/<profile name>/``: the checkout's profiles, else the copy packaged
    in this SDK."""
    return [_REPO / "deployment" / "profiles", _PACKAGED / "profiles"]


def tdx_independent(ovmf: str | os.PathLike[str], out: pathlib.Path, m: dict[str, Any], *,
                    tool: str | None, ours: Mapping[str, str] | None = None, tl: Any = None,
                    run: Callable[..., Any] = subprocess.run,
                    roots: list[pathlib.Path] | None = None) -> list[tuple[str, str, str]]:
    """The TD's registers recomputed by virtee's ``tdx-measure`` and compared
    with oCCAM's, register by register, then the TD measurement composed
    from the tool's registers against the manifest's (``occam.tdx_xcheck``).

    Without the profile's ACPI blobs, RTMR0 and the TD measurement are a SKIP
    (the tool is given stand-in blobs for MRTD, which does not depend on
    them); without the tool, everything is."""
    from . import tdx_xcheck as tx
    p = m["profile"]
    head = f"tdx-measure {tx.TDX_MEASURE_REV[:12]}, {tx.TDX_MEASURE_REPO}"
    if tool is None:
        return [("SKIP", "independent recomputation (tdx-measure)",
                 f"tdx-measure is not installed: {tx.install_command()}, or give --tdx-measure PATH")]
    ovmf_v, qemu_v = tx.ovmf_version(p), tx.qemu_version(p)
    if ovmf_v is None or qemu_v is None:
        return [("SKIP", "independent recomputation (tdx-measure)",
                 f"profile {p['name']} names no " + ("OVMF package version in ovmf.source" if ovmf_v is None
                                                      else "QEMU version in tdx.qemu"))]
    res: list[tuple[str, str, str]] = [("PASS", "independent recomputation (tdx-measure)",
                                        f"{head}, QEMU {qemu_v}, OVMF {ovmf_v}")]
    blobs = tx.acpi_blobs(p["name"], roots if roots is not None else acpi_blob_roots())
    rtmr0_why = ""
    if blobs is not None:
        probs = tx.blob_problems(blobs, p)
        if probs:
            return res + [("FAIL", "ACPI blobs = profile's tdx.acpi", "; ".join(probs))]
        res.append(("PASS", "ACPI blobs = profile's tdx.acpi", str(blobs)))
    else:
        rtmr0_why = f"profile {p['name']} is published without its ACPI blobs: RTMR0 cannot be recomputed"
    if ours is None:
        ours = tdx_registers(ovmf, out, m, tl)
    with tempfile.TemporaryDirectory(prefix="occam-acpi-") as tmp:
        if blobs is None:
            blobs = pathlib.Path(tmp)
            for name in tx.ACPI_BLOBS.values():
                (blobs / name).write_bytes(b"stand-in: no ACPI blob published for this profile")
        meta = tx.metadata(profile=p, ovmf=pathlib.Path(ovmf).resolve(), blobs=blobs.resolve(),
                           kernel=(out / "vmlinuz").resolve(), initrd=(out / "initrd.img").resolve(),
                           cmdline=m["cmdline"])
        try:
            theirs = tx.run_tool(meta, lambda path: tx.command(tool, path, qemu=qemu_v, ovmf=ovmf_v), run=run)
        except tx.XcheckError as e:
            return res + [("FAIL", "independent recomputation (tdx-measure)", str(e))]
    return res + tx.compare(ours, theirs, rtmr0_known=not rtmr0_why, expected=m["expected_measurement"],
                            rtmr0_why=rtmr0_why)


def verify(out: str | os.PathLike[str], *, ovmf: str | os.PathLike[str] | None = None,
           measure: Callable[..., str] | None = None, measure_cmd: list[str] | None = None,
           independent: bool = False, tdx_tool: str | None = None,
           tdx_run: Callable[..., Any] = subprocess.run) -> list[tuple[str, str, str]]:
    """``(status, check, detail)`` per check; status is PASS, FAIL, WARN or SKIP.

    The expected measurement is recomputed with ``sev-snp-measure`` (SEV-SNP)
    or the builder's ``tdx_launch`` (TDX, packaged in the SDK) when ``ovmf`` is the
    profile's firmware. ``measure(ovmf, out, manifest)`` and ``measure_cmd``
    replace them (tests).

    ``independent``: SEV-SNP's ``sev-snp-measure`` is already a tool oCCAM
    did not write, and is labelled so; for TDX, virtee's ``tdx-measure``
    (``tdx_tool``, else on PATH) recomputes the four registers, compared with
    oCCAM's one by one (:func:`tdx_independent`; ``tdx_run`` replaces its
    process runner in tests).
    """
    out = pathlib.Path(out)
    res: list[tuple[str, str, str]] = []

    def add(ok: bool, name: str, detail: str = "") -> None:
        res.append(("PASS" if ok else "FAIL", name, detail))

    try:
        m = load_manifest(out)
    except ImageError as e:
        return [("FAIL", "manifest.json", str(e))]
    add(True, "manifest.json", f"image {m['image_id']}, {m['profile']['name']}, key mode {m['key_mode']}")
    probs = output_problems(out, m)
    add(not probs, "image files", "; ".join(probs))
    if (out / "vmlinuz").is_file():
        got = sha256_file(out / "vmlinuz")
        add(got == m["kernel"]["sha256"], "vmlinuz sha256", got)
    if (out / "initrd.img").is_file():
        got = sha256_file(out / "initrd.img")
        add(got == m["initrd_sha256"], "initrd.img sha256", got)
    if (out / "cmdline").is_file():
        text = (out / "cmdline").read_bytes().decode("utf-8", errors="replace").rstrip("\n")
        cp = cmdline_problems(text, m["root_hash"], m["image_id"])
        add(not cp, "cmdline roothash= and occam.image=", "; ".join(cp))
    if (out / "root.img").is_file():
        size = (out / "root.img").stat().st_size
        add(size > m["fs_size"], "root.img holds more than F", f"{size} bytes, F is {m['fs_size']}")
        if m.get("target") == "nova":
            # Nova launches no disk image that starts with a LUKS header: a
            # Nova image's root.img is a GPT disk whose one partition, at
            # sector 2048, holds the LUKS2 container.
            luks = b"LUKS\xba\xbe"
            with open(out / "root.img", "rb") as fh:
                lead = fh.read(len(luks))
                fh.seek(512)
                gpt = fh.read(8) == b"EFI PART"
                fh.seek(NOVA_ROOT_PARTITION_START)
                part = fh.read(len(luks)) == luks
            bare = lead == luks
            add(gpt and part and not bare,
                "root.img is a GPT disk, its partition at sector 2048 a LUKS container (Nova)",
                f"GPT header {'found' if gpt else 'missing'}, LUKS at 1 MiB {'found' if part else 'missing'}"
                + (", LUKS at byte 0: a bare container, which Nova refuses" if bare else ""))
    gpu = has_weights(m)
    if gpu and (out / "weights.img").is_file():
        size = (out / "weights.img").stat().st_size
        add(size == m["weights"]["size"], "weights.img size", f"{size} bytes, the manifest says {m['weights']['size']}")
        if weights_owner(m):
            # The owner's volume, sealed; its content is checked in the
            # cVM against the pinned root hash, which needs the key.
            with open(out / "weights.img", "rb") as fh:
                magic = fh.read(6)
            add(magic == b"LUKS\xba\xbe", "weights.img is a LUKS volume (the owner's, sealed)",
                f"verity root pinned {m['weights']['root_hash']}"
                + (" - --weights-cpu-dev: released on a CPU result" if m["weights"]["cpu_dev"] else ""))
    kp = key_paths(out, m["key_mode"], gpu=gpu)
    kept = [str(v["kept"]) for v in kp.values() if "kept" in v and not v["kept"].is_file()]
    if kept:
        res.append(("FAIL", "kept shares", "missing: " + ", ".join(kept)))
    elif m["key_mode"] == "split":
        add(True, "kept shares", "root.kept, data.kept and weights.kept present" if gpu
            else "root.kept and data.kept present")
    elif m["key_mode"] == "customer":
        add(True, "customer keys", "root.kept and data.kept present: the whole keys, for your releaser; oCCAM "
            "holds none")
    if m["key_mode"] == "okms":
        # An okms image's keys/ holds each key's blob and no key
        # in the clear (a .key, .held or .kept there is a key out of OKMS).
        keys_dir = out / "keys"
        clear = sorted(p.name for p in keys_dir.iterdir()
                       if p.suffix in (".key", ".held", ".kept")) if keys_dir.is_dir() else []
        add(not clear, "no key in the clear (okms)",
            ("found " + ", ".join(clear) + ": a key outside OKMS") if clear else "no .key, .held or .kept")
        want = ["root", "data"] + [s["name"] for s in m.get("app_secrets", [])]
        bad = [f"{w}{OKMS_BLOB_SUFFIX}" for w in want
               if not (keys_dir / f"{w}{OKMS_BLOB_SUFFIX}").is_file()
               or okms_release.blob_problem((keys_dir / f"{w}{OKMS_BLOB_SUFFIX}").read_text(encoding="ascii",
                                                                                     errors="replace").strip())]
        add(not bad, "OKMS blobs", ("missing or malformed: " + ", ".join(bad)) if bad else
            f"{', '.join(w + OKMS_BLOB_SUFFIX for w in want)}, for {m['okms']['url']} key {m['okms']['key_id']}")

    p = m["profile"]
    if p["tee"] == "TDX":
        from . import tdx_image
        try:
            problem = tdx_launch_problem(p)
        except ImageError as e:
            problem = str(e)
        add(problem is None, "profile's ACPI digests are an image launch's (tdx.devices)", problem or
            " ".join(p["tdx"]["devices"]))
        for k, fn, f in (("kernel_authenticode_sha384", tdx_image.kernel_authenticode_sha384, "vmlinuz"),
                         ("initrd_sha384", tdx_image.initrd_sha384, "initrd.img")):
            if (out / f).is_file():
                try:
                    got = fn(out / f)
                except ValueError as e:
                    res.append(("FAIL", f"{f} {k}", str(e)))
                    continue
                add(got == m["tdx"][k], f"{f} {k}", got)
    if ovmf is None:
        res.append(("SKIP", "expected measurement", "no --ovmf"))
        return res
    got = sha256_file(ovmf)
    add(got == p["ovmf"]["sha256"], "OVMF sha256 = profile", got)
    if got != p["ovmf"]["sha256"]:
        return res
    ours: dict[str, str] = {}
    if p["tee"] == "TDX":
        tool = "tdx_launch (the builder's)"

        def compute(o: Any, d: pathlib.Path, mm: dict[str, Any]) -> str:
            if measure is not None:
                return measure(o, d, mm)
            from . import tdx_measurement
            ours.update(tdx_registers(o, d, mm))
            return tdx_measurement.td_measurement(*(ours[k] for k in ("mrtd", "rtmr0", "rtmr1", "rtmr2")))
    elif profile_vmm(p) == VMM_CLOUD_HYPERVISOR and measure is None:
        res.append(("SKIP", "expected measurement", "a Cloud Hypervisor launch: computed by the service only "
                    "(/compute?vmm=cloud-hypervisor), sev-snp-measure models QEMU"))
        return res
    else:
        tool = "sev-snp-measure, independent of oCCAM's code" if independent else "sev-snp-measure"
        base = measure_cmd if measure_cmd is not None else sev_snp_measure_command()
        if measure is None and base is None:
            res.append(("SKIP", "expected measurement",
                        "sev-snp-measure is not installed: pip install 'ovhcloud-occam[image]' to recompute it here"))
            return res
        compute = measure or (lambda o, d, mm: snp_measure(base or [], o, d, mm))
    try:
        value = compute(ovmf, out, m)
    except (ImageError, ValueError, OSError) as e:
        res.append(("FAIL", "expected measurement", f"{tool}: {e}"))
        return res
    if m["expected_measurement"] is None:
        res.append(("WARN", "expected measurement", f"{tool} gives {value}; the manifest names none"))
    else:
        add(value == m["expected_measurement"], f"expected measurement ({tool})", value)
    if independent and p["tee"] == "TDX":
        res += tdx_independent(ovmf, out, m, tool=tdx_tool, ours=ours or None, run=tdx_run)
    return res


# ── command line ────────────────────────────────────────────────────────────


def _first_line(path: str, what: str) -> str:
    try:
        lines = pathlib.Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as e:
        raise ImageError(f"cannot read {what} {path}: {e}") from None
    if not lines or not lines[0]:
        raise ImageError(f"{what} {path} is empty")
    return lines[0]


def _min_statement_age(text: str) -> float:
    """``--min-statement-age``, bounded by the share releaser's own rule
    (0 to 365 days), so that ``--print-systemd-unit`` never writes a unit
    the releaser refuses at start."""
    from .share_releaser import min_statement_age_arg
    return min_statement_age_arg(text)


def _max_statement_age(text: str) -> float:
    """``--max-statement-age``, the share releaser's rule (1 to 3650 days)."""
    from .share_releaser import max_statement_age_arg
    return max_statement_age_arg(text)


def _min_index(text: str) -> int:
    """``--release-log-min-index``, the share releaser's rule."""
    from .share_releaser import min_index_arg
    return min_index_arg(text)


def _parser() -> argparse.ArgumentParser:
    from .client import SIGNATURE_RETRIES  # noqa: PLC0415 - the client is loaded where it is used
    ap = argparse.ArgumentParser(prog="occam-image", description=__doc__.split("\n")[0])
    ap.add_argument("--version", action="version",
                    version=f"occam-image {_cli._version()} (builder {TOOL_VERSION})",  # noqa: SLF001
                    help="print the SDK's version and the image builder's, and exit")
    sub = ap.add_subparsers(dest="command", required=True)

    b = sub.add_parser("build", help="run the builder container over a QCOW2")
    g_in = b.add_argument_group("what goes in the image")
    g_cp = b.add_argument_group("the control plane it enrols with")
    g_keys = b.add_argument_group("keys and secrets")
    g_fw = b.add_argument_group("firmware (one of)")
    g_disk = b.add_argument_group("disks, network and kernel")
    g_gpu = b.add_argument_group("model weights (GPU profiles)")
    g_nova = b.add_argument_group("OpenStack Nova")
    g_okms = b.add_argument_group(
        "key mode okms (EXPERIMENTAL)",
        "Built and tested against a test OKMS only, never run against an OVHcloud OKMS: do not rely on it yet.")
    g_ctr = b.add_argument_group("the builder container")
    g_out = b.add_argument_group("output")
    g_in.add_argument("--qcow2", required=True, help="the QCOW2 to convert (read-only: the builder works on a copy)")
    g_in.add_argument("--profile", required=True, help="a profile file, or a name (occam-image profiles lists them)")
    g_keys.add_argument("--key-mode", required=True, choices=IMAGE_KEY_MODES,
                   help="where the image's keys are kept: whole (oCCAM stores them, with "
                        f"{ACK_OPERATOR_ACCESS}), split (2-of-2: a share with oCCAM, a share with your "
                        "releaser), customer (oCCAM stores nothing; your releaser holds the keys whole) or okms, EXPERIMENTAL "
                        "(never run against an OVHcloud OKMS; oCCAM stores nothing, the keys travel in the image "
                        "encrypted under your OKMS key, which releases them to an attested cVM; needs "
                        "--build-container)")
    g_okms.add_argument("--okms-url", help="--key-mode okms: your OKMS, https://<region>.okms.ovh.net/api/<okms id>")
    g_okms.add_argument("--okms-key-id", help="--key-mode okms: the OKMS key (a lowercase UUID) that encrypts the "
                                         "image's keys; one key per image")
    g_okms.add_argument("--okms-client-cert", help="--key-mode okms: your OKMS client certificate (mounted read only)")
    g_okms.add_argument("--okms-client-key", help="--key-mode okms: its private key (mounted read only)")
    g_okms.add_argument("--okms-ca-cert",
                   help="--key-mode okms, required for an https OKMS: the CA (PEM) that issues your OKMS's "
                        "server certificate, the only one the build and the cVM trust for it")
    g_okms.add_argument("--okms-insecure-http", action="store_true",
                   help="--key-mode okms: admit an http --okms-url, for testing only")
    _cli.cp_option(g_cp, required=True, help="the control plane's https:// URL")
    g_cp.add_argument("--tenant", required=True, help="the tenant's UUID")
    g_cp.add_argument("--region", required=True, help="OCCAM_REGION of the control plane, e.g. eu-west-gra")
    g_in.add_argument("--agent", required=True, help="the occam-agent binary the control plane's package carries")
    g_fw.add_argument("--ovmf", help="the profile's firmware: the builder checks its SHA-256 and "
                                  "computes the expected measurement with it (or --firmware)")
    g_fw.add_argument("--firmware", nargs="?", const=PROFILE_FIRMWARE, metavar="REF",
                   help="instead of --ovmf: take the firmware from --cp (GET /.well-known/firmware), the "
                        "profile's by default, or REF (a published name or SHA-256); verified by its SHA-256 "
                        "and cached in ~/.cache/occam/firmware")
    g_out.add_argument("--out", required=True, help="the output directory: the image, its manifest.json and keys/")
    g_cp.add_argument("--ca-cert", help="the control plane's CA certificate, if not publicly trusted")
    g_keys.add_argument("--share-releaser-url", help="split mode: the customer's share releaser, as the cVM reaches it")
    g_keys.add_argument(ACK_OPERATOR_ACCESS, action="store_true",
                   help="required with --key-mode whole: you accept that the control plane's operator can open "
                        "the keys stored whole, without any attestation")
    g_disk.add_argument("--data-size", default="4G", help="the size of data.img, the /data volume (default: %(default)s)")
    g_disk.add_argument("--plain-volume", action="append", default=[], metavar="NAME=PATH:SIZE[:follow-symlinks]",
                   help="a dedicated disk mounted on PATH (under /srv, /mnt or /var/lib) that is NOT encrypted and "
                        "has NO integrity: the host reads and changes it. For public data your application "
                        "verifies itself (a ledger, a cache), spared /data's encryption. Mounted nodev, nosuid, "
                        "noexec and nosymfollow (no symbolic link on it is followed; end the entry with "
                        ":follow-symlinks if your application keeps links in its data, and then never trust "
                        "where one leads); SEV-SNP profiles only; repeatable, 4 at most. "
                        "e.g. ledger=/var/lib/ledger:200G")
    g_gpu.add_argument("--weights-size", default=None,
                   help="a GPU profile only (one with `gpu`), and required with one: the size of "
                        "weights.img, the weights volume the cVM formats at its first use")
    g_gpu.add_argument("--weights-image", metavar="FILE",
                   help="the weights volume its model owner sealed (occam-image weights pack), its record "
                        "FILE.json and key (FILE.key, or FILE.held and FILE.kept) beside it; in place of "
                        "--weights-size. The image pins its verity root hash and opens it read-only")
    g_gpu.add_argument("--weights-root-hash", metavar="HEX",
                   help="with --weights-image: the verity root hash the owner gave you (out of band), "
                        "held to the volume's record")
    g_gpu.add_argument("--weights-cpu-dev", action="store_true",
                   help="development only: --weights-image on a SEV-SNP profile without GPU, whole key; the "
                        "weights key is released on a CPU result. Refused on a GPU profile")
    g_disk.add_argument("--kernel-version", help="default: the newest /boot/vmlinuz-* of the image")
    g_disk.add_argument("--image-id", help="12 lowercase hex; default: chosen by the builder")
    g_disk.add_argument("--net", default="dhcp", help="dhcp, or static:<cidr>,<gateway>,<dns>")
    g_disk.add_argument("--ephemeral", action="store_true", help="the overlay's upper layer on tmpfs, not /data")
    g_nova.add_argument("--target", default="image-guest", choices=("image-guest", "nova"),
                   help="image-guest (default): launched by image-guest.sh; nova: an OpenStack Nova direct kernel "
                        "boot (SEV-SNP, --net dhcp), its manifest naming the Glance images and properties, its "
                        "enrolment credential the instance's user data")
    g_nova.add_argument("--nova-custom-cpu", action="store_true",
                   help="--target nova with a profile naming snp.vcpu_type: the compute host runs Nova's "
                        "cpu_mode = custom with that model; without it such a profile is refused (Nova's default "
                        "-cpu host needs a profile with snp.vcpu_sig: occam-image nova-profile)")
    g_ctr.add_argument("--build-container", action="store_true", help="docker build the builder first (from a checkout, else the SDK's packaged copy)")
    g_ctr.add_argument("--container-image", help=f"default {CONTAINER_IMAGE}")
    g_ctr.add_argument("--docker", default="docker", help="the docker command (default: %(default)s)")
    g_out.add_argument("--uid", type=int, help="owner of the outputs (default: yours)")
    g_out.add_argument("--gid", type=int, help="group of the outputs (default: yours)")
    g_out.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    g_keys.add_argument("--secret", action="append", default=[], metavar="NAME=PATH",
                   help="an application secret the running system's agent claims once enrolled and "
                        "writes to PATH, under /run/occam/secrets/ (NAME?=PATH when it may be absent); repeatable. "
                        "The names and paths are measured; register --secret-value stores the values")
    g_keys.add_argument("--secret-value", action="append", default=[], metavar="NAME=FILE",
                   help="the value of an application secret given with --secret, read "
                        "here: its commitment is measured, so the cVM refuses any other value (one a host "
                        "substituted). Mounted read-only into the builder container, which writes it nowhere. Give "
                        "the same FILE to register. Without it the secret is measured as uncommitted, a value "
                        "the host can substitute")
    g_keys.add_argument("--split-signer", metavar="THUMBPRINT",
                   help="--key-mode split: the RFC 7638 thumbprint of your tenant's policy key (occam-keys show), "
                        "measured as OCCAM_SPLIT_SIGNER. The cVM then takes an application secret given no "
                        "--secret-value only signed by that key for its name, which register does; the operator, "
                        "who holds one share, can no longer change it. Required in that mode for such a secret")

    r = sub.add_parser("register", help="register a built image with the control plane")
    r.add_argument("out", help="the directory occam-image build wrote (its --out)")
    _cli.cp_option(r, required=True, help="the control plane's https:// URL: the one the image was built "
                                           "for (manifest.json), another is refused")
    r.add_argument("--client-secret-file", required=True, help="the tenant's OAuth client secret, first line")
    _cli.require_client_id(r)
    r.add_argument("--tenant-id", "--tenant", dest="tenant_id", help="only for an administrator acting on a tenant")
    r.add_argument("--key", required=True, help="the tenant key (PEM)")
    r.add_argument("--key-password-file", help="its password, first line")
    r.add_argument("--policies", required=True, help="your policy definitions file (the kit's policies.json)")
    r.add_argument("--ovmf", help="the profile's firmware (or --firmware)")
    r.add_argument("--firmware", nargs="?", const=PROFILE_FIRMWARE, metavar="REF",
                   help="instead of --ovmf: the profile's firmware from --cp, verified by its SHA-256")
    r.add_argument("--tcb-policy", default="standard", choices=["permissive", "standard", "strict"],
                   help="the tcb_policy of the image's policy when register writes it (default: %(default)s)")
    r.add_argument("--listen", default=None,
                   help="the share releaser's --listen, for the printed command; default: the host and port of "
                        "the image's --share-releaser-url (manifest.json), 127.0.0.1:<port> when that host is "
                        "10.0.2.2, QEMU user networking's gateway")
    r.add_argument("--ca-cert", metavar="FILE",
                   help="the control plane's CA certificate (PEM), if a private CA issued its TLS certificate: "
                        "the token request, every call and --firmware go through it")
    r.add_argument("--insecure", action="store_true", help="skip TLS verification (testing only)")
    r.add_argument("--retries", type=int, default=SIGNATURE_RETRIES, choices=range(0, 11), metavar="N",
                   help="send a request again up to N times (0 to 10) on no answer or a 502, 503 or 504, never "
                        "on a 4xx; a signature is read back before it is sent again, at the same epoch "
                        "(default %(default)s, about a minute; 0 turns it off)")
    r.add_argument("--replace-secrets", action="store_true",
                   help="replace the keys of an earlier build of the same image id (its cVMs will not open again)")
    r.add_argument("--kept-elsewhere", action="store_true",
                   help="split or customer mode: your keys (OUT/keys/*.kept, shares or whole keys) stay on the "
                        "machine that built the image and runs its releaser, and are not checked here (said in "
                        "the log). OUT here needs only "
                        "manifest.json, cmdline, vmlinuz, initrd.img and keys/*.held; carry registration.json "
                        "back")
    r.add_argument("--credential-out", metavar="FILE",
                   help="also issue an enrolment credential scoped to the image's measurement, "
                        "written to FILE (0600) - image-guest.sh --enrolment-credential FILE attaches it "
                        "(SEV-SNP, and TDX on a profile generated for the credential's drive)")
    r.add_argument("--credential-lifetime", default="30d", help="with --credential-out (365d at most)")
    r.add_argument("--secret-value", action="append", default=[], metavar="NAME=FILE",
                   help="the value of an application secret the image was built with (--secret), "
                        "stored bound to the image's policy (split mode: a share, the other written to "
                        "OUT/keys/NAME.kept); repeatable. FILE is yours and is not shredded")
    r.add_argument("--ci-api-keys-unsigned", action="store_true",
                   help="store --secret-value ci-api-keys=FILE as given, unsigned: only for an inference "
                        "image built before --policy-signer, whose agent takes the list as is")
    r.add_argument("--weights-cpu-dev", action="store_true",
                   help="development only: a version-3 image's weights key (built with --weights-cpu-dev), "
                        "stored WITHOUT require_gpu_evidence; required for one, refused for a GPU image")
    r.add_argument("--okms-min-snp-tcb", default=None, metavar="BL,TEE,SNP,UCODE[,FMC]",
                   help="an okms image (SEV-SNP): the committed TCB floor written into OUT/okms-policy.json, the "
                        "policy to set on your OKMS key")
    r.add_argument("--credential-max-nodes", type=int, default=None,
                   help="with --credential-out: distinct VMs it admits - each boot of an image is a new node "
                        "(its id is drawn per boot); default no bound")

    pr = sub.add_parser("profiles", help="list the launch profiles (the checkout's, else the SDK's packaged copy)")
    pr.add_argument("--json", action="store_true", help="print the profiles as a JSON list")

    np_ = sub.add_parser("nova-profile",
                         help="write a SEV-SNP profile for an OpenStack Nova compute host (-cpu host)")
    np_.add_argument("--name", required=True, help="the profile's name, e.g. snp-nova-epyc9135-2c-2g")
    np_.add_argument("--vcpus", type=int, required=True, help="the flavor's vCPUs")
    np_.add_argument("--memory", required=True, help="the flavor's memory with its unit, e.g. 2G (not measured)")
    np_.add_argument("--family", type=int, required=True, help="'cpu family' of the compute host's /proc/cpuinfo")
    np_.add_argument("--model", type=int, required=True, help="'model' of the compute host's /proc/cpuinfo")
    np_.add_argument("--stepping", type=int, required=True, help="'stepping' of the compute host's /proc/cpuinfo")
    np_.add_argument("--out", required=True, help="the profile file to write (must not exist)")

    nc = sub.add_parser("nova-commands",
                        help="print the shell script that uploads an image built --target nova and launches a cVM")
    nc.add_argument("out", help="the build's output directory (its manifest.json)")
    nc.add_argument("--flavor", default="<flavor>", help="the flavor: its vCPUs the profile's, an ephemeral disk")
    nc.add_argument("--network", default="<network>", help="the Neutron network (DHCP, a router for metadata)")
    nc.add_argument("--server", default="<server name>", help="the server's name")
    nc.add_argument("--credential", default="enrolment.credential",
                    help="the enrolment credential file, handed as the instance's user data")

    w = sub.add_parser("weights", help="the model owner's weights volume")
    wsub = w.add_subparsers(dest="weights_command", required=True)
    wp = wsub.add_parser(
        "pack", help="seal a model directory into a weights volume: dm-verity inside LUKS2 (in the builder container)",
        description="Run on the model owner's machine. Writes OUT (the volume), OUT.json (its record) and its key "
                    "(OUT.key, or OUT.held and OUT.kept), and prints the verity root hash an image pins.")
    wp.add_argument("--model-dir", required=True, help="the model's files: regular files and directories only")
    wp.add_argument("--out", required=True, help="the volume to write, e.g. weights.img (nothing may exist there)")
    wp.add_argument("--key-mode", default="split", choices=STORED_KEY_MODES,
                    help="split (default): 2-of-2, OUT.held for oCCAM and OUT.kept for you; whole: OUT.key, "
                         "stored whole by oCCAM. The image that opens it is built in the same mode")
    wp.add_argument("--build-container", action="store_true",
                    help="docker build the builder first (from a checkout, else the SDK's packaged copy)")
    wp.add_argument("--container-image", help=f"default {CONTAINER_IMAGE}")
    wp.add_argument("--docker", default="docker", help="the docker command (default: %(default)s)")
    wp.add_argument("--uid", type=int, help="owner of the outputs (default: yours)")
    wp.add_argument("--gid", type=int, help="group of the outputs (default: yours)")
    wp.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")

    rl = sub.add_parser(
        "releaser", help="run the share releaser of a registered split-mode image (reads OUT/registration.json)",
        description="Run the releaser of a split-mode or customer-key image registered with `occam-image "
                    "register` (OUT/registration.json, OUT/keys/*.kept: your shares in split mode, the whole keys "
                    "in customer mode, of which oCCAM holds nothing), in the foreground, or print a systemd unit "
                    "for it.")
    # Its manifest.json, when beside registration.json, gives the default --listen.
    rl.add_argument("out", help="the registered image's directory (registration.json, keys/*.kept)")
    rl.add_argument("--decision-plane-measurement", action="append", default=[], metavar="HEX96",
                    help="the decision plane's 48-byte measurement you accept, 96 hex (repeatable); every "
                         "decision-plane instance has the same one. Pinning the value the "
                         "operator publishes, or one you reproduced, is the secure choice")
    rl.add_argument("--release-key", action="append", default=[], metavar="FILE",
                    help="a release key's public half (PEM, P-256; repeatable): accept every decision-plane "
                         "measurement a release statement it signed names, so that a deployment of oCCAM needs "
                         "no re-pinning (occam.release_statement; needs --release-statements)")
    rl.add_argument("--release-statements", metavar="PATH",
                    help="a release statement, or a directory of *.dsse.json, read again at every evidence "
                         "refresh (needs --release-key)")
    rl.add_argument("--release-log", metavar="DIR|URL",
                    help="the release log (occam.release_log), a directory or the https address of its published "
                         "copy (the discovery document's release_log), in place of --release-statements: a statement "
                         "accepted only once published under a signed head (needs --release-key)")
    rl.add_argument("--min-statement-age", type=_min_statement_age, default=0, metavar="DAYS",
                    help="with --release-log: accept a decision-plane measurement only once its statement has "
                         "been in the log this many days, 0 to 365, counted from the later of its head's "
                         "issued_at and the releaser's first sight of it (needs --release-log-state; default "
                         "0, off)")
    rl.add_argument("--release-log-state", metavar="FILE",
                    help="with --release-log: the releaser's file keeping its first sight of each statement "
                         "and the newest head it accepted (required with --min-statement-age)")
    rl.add_argument("--release-log-min-index", type=_min_index, default=0, metavar="N",
                    help="with --release-log and --release-log-state: accept no log entry below index N, kept in "
                         "the state so that it only moves forward (default 0)")
    rl.add_argument("--max-statement-age", type=_max_statement_age, default=None, metavar="DAYS",
                    help="with --release-log: accept no statement whose first head is older than DAYS (1 to 3650; "
                         "default: no limit)")
    rl.add_argument("--min-dp-snp-tcb", metavar="BL,TEE,SNP,UCODE[,FMC]", default=None,
                    help="hold the decision plane's own SEV-SNP evidence to this TCB floor (its committed and "
                         "launch levels and its VCEK's), every measurement pinned or named by a statement")
    rl.add_argument("--decision-plane-measurement-from-cp", action="store_true",
                    help="TRUST ON FIRST USE: fetch <cp>/.well-known/signer-evidence, verify it against AMD's "
                         "root (occam.signer_evidence) and accept the measurement it proves. This trusts the "
                         "operator's CURRENT decision plane, whatever build it is; prefer pinning")
    rl.add_argument("--listen", default=None,
                    help="ADDRESS:PORT the cVMs reach; default: the host and port of the image's "
                         "--share-releaser-url (manifest.json), 127.0.0.1:<port> when that host is 10.0.2.2, "
                         f"QEMU user networking's gateway, else {RELEASER_LISTEN}")
    rl.add_argument("--print-systemd-unit", action="store_true",
                    help="print a systemd unit running this releaser, the measurements pinned, and exit")
    rl.add_argument("--ca-cert", metavar="FILE",
                    help="the control plane's CA certificate (PEM), if a private CA issued its TLS certificate: "
                         "the decision plane's evidence is fetched through it, by the releaser and by "
                         "--decision-plane-measurement-from-cp")
    rl.add_argument("--gpu-hwmodel", action="append", default=[], metavar="H",
                    help="a GPU image: a chip name its weights share requires, NRAS's hwmodel compared exactly "
                         "(repeatable; GB100 in NVIDIA's published Blackwell vectors; "
                         "pin one only once read from your own GPUs); none accepts any chip")
    rl.add_argument("--min-snp-tcb", metavar="BL,TEE,SNP,UCODE[,FMC]", default=None,
                    help="a SEV-SNP image: the share releaser answers its shares only on a result whose "
                         "committed TCB (cpu_claims.snp_tcb.committed) and, when the result names it, the "
                         "TCB of the key that signed (snp_tcb.signing) meet this floor, component by "
                         "component (occam.verify.require_snp_tcb); refused for a TDX image. Without "
                         "manifest.json beside registration.json the image's TEE is not known and the floor "
                         "is handed on, a TDX result passing it")
    rl.add_argument("--show-advisories", action="store_true",
                    help="the share releaser prints each verified result's security advisories (the platform's "
                         "posture against oCCAM's bulletin baseline, occam.tcb_posture); refuses nothing")
    rl.add_argument("--refuse-advisory", action="append", default=[], metavar="ID",
                    help="the share releaser answers the image's shares only on a result whose platform meets "
                         "this security bulletin (AMD-SB-3059 for instance; repeatable): "
                         "occam.verify.require_tcb_posture")
    rl.add_argument("--require-posture", choices=["current"], default=None,
                    help="current: the share releaser answers only a platform current on every bulletin of the "
                         "baseline; unknown (a generation a bulletin gives no value for) is refused")

    v = sub.add_parser("verify", help="recompute what can be recomputed from the outputs")
    v.add_argument("out", help="the directory occam-image build wrote (its --out)")
    v.add_argument("--ovmf", help="the profile's firmware, to recompute the measurement "
                                  "(sev-snp-measure for SEV-SNP, the builder's tdx_launch for TDX)")
    v.add_argument("--firmware", nargs="?", const=PROFILE_FIRMWARE, metavar="REF",
                   help="instead of --ovmf: the profile's firmware from --cp, verified by its SHA-256")
    _cli.cp_option(v, help="with --firmware: the control plane's https:// URL")
    v.add_argument("--ca-cert", help="with --firmware: the control plane's CA certificate, if not publicly trusted")
    v.add_argument("--insecure", action="store_true", help="with --firmware: skip TLS verification (testing only)")
    v.add_argument("--independent", action="store_true",
                   help="also recompute the measurement with a tool oCCAM did not write: virtee's tdx-measure "
                        "for TDX, register by register (sev-snp-measure is already one for SEV-SNP)")
    v.add_argument("--tdx-measure", metavar="PATH",
                   help="with --independent: the tdx-measure binary, if not on PATH")
    v.add_argument("--json", action="store_true",
                   help="print the checks as a JSON list of {status, name, detail} (the exit code unchanged)")
    return _cli.finish(ap, "occam-image", description="Build, register and verify a cVM (Confidential VM) "
                       "image, recompute its launch measurement, and run its key releaser.")


def credential_lifetime_secs(text: str) -> int:
    """``--credential-lifetime`` in seconds, refused before anything is sent:
    a bad value found only once the image is registered would leave the image
    registered and no credential issued."""
    from . import credential_cli, enrolment_credential
    try:
        secs = credential_cli.parse_lifetime(text)
    except argparse.ArgumentTypeError as e:
        raise ImageError(f"--credential-lifetime: {e}") from None
    if not 0 < secs <= enrolment_credential.MAX_LIFETIME_SECS:
        raise ImageError(f"--credential-lifetime {text!r}: from 1s to 365d")
    return secs


def issue_image_credential(api: Any, key: Any, a: Any, measurement: str, manifest: dict[str, Any]) -> None:
    """An enrolment credential for this image: scoped to its
    measurement, signed with the tenant key, written to ``--credential-out``."""
    from . import enrolment_credential
    tenant = api.get_policy_signature(a.tenant_id)["tenant_id"]
    issued = api.issue_enrolment_credential(
        tenant_id=tenant,
        lifetime_secs=credential_lifetime_secs(a.credential_lifetime),
        max_nodes=a.credential_max_nodes,
        measurements=[measurement],
        label=f"image {manifest['image_id']}",
        tenant_key=key,
    )
    enrolment_credential.write_credential_file(a.credential_out, issued)
    print(f"[occam-image] enrolment credential {issued.credential_id} for {measurement[:16]}…, "
          f"written to {a.credential_out}: image-guest.sh OUT --enrolment-credential {a.credential_out}", flush=True)
    print(credential_expiry_notice(issued.expires_at, a.credential_out), flush=True)


def credential_expiry_notice(expires_at: int, credential_file: str) -> str:
    """What ``register --credential-out`` says of the credential's expiry:
    each boot of the image enrols as a new node, so a boot after it is
    refused, and how to renew it before then."""
    when = datetime.datetime.fromtimestamp(int(expires_at), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return (f"[occam-image] the credential expires {when}: a boot or reboot of this image after that date is "
            f"refused (OCCAM_ERR_018, exit 79) and the VM does not come up. Renew it before then: "
            f"occam-credential renew --credential {credential_file} --key <tenant.pem> --expires 30d "
            f"--keep-previous (same scope, no rebuild), replace the file the host attaches (the credentials disk, "
            f"or the instance's user data), then occam-credential revoke the previous one; "
            "occam-doctor warns 14 days ahead.")


def _log_flushed(line: str) -> None:
    """``print`` that flushes, which ``main`` hands ``build`` and ``releaser``:
    their lines reach a file, a pipe or systemd's journal when they are
    written, not when the process exits. With plain ``print`` they stay in a
    block buffer, and under nohup the releaser's pin and its loopback warning
    would never reach its log before it is killed."""
    print(line, flush=True)


def _log_stderr(line: str) -> None:
    """``_log_flushed`` on stderr, for ``releaser --print-systemd-unit``, whose
    stdout is the unit itself."""
    print(line, file=sys.stderr, flush=True)


@_cli.interruptible
def main(argv: Sequence[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    _cli.say_env_defaults(a)
    try:
        if getattr(a, "insecure", False) and getattr(a, "ca_cert", None):
            raise ImageError(_cli.INSECURE_AND_CA_CERT)   # before the warning: a refused command does not warn
        _cli.warn_insecure(a)
        if a.command == "build":
            return build(a, log=_log_flushed)
        if a.command == "weights":
            return weights_pack(a, log=_log_flushed)
        if a.command == "profiles":
            src = image_sources()
            if a.json:
                # The profiles as read, each TDX one with what the text
                # listing says of its ACPI digests (null: an image launch).
                print(json.dumps([{**p, "tdx_launch_problem": tdx_launch_problem(p)} if p["tee"] == "TDX" else p
                                  for p in list_profiles(src)], indent=2))
                return 0
            print(f"profiles of {src.describe()}:")
            for p in list_profiles(src):
                print(f"{p['name']}  {p['tee']}  {p['vcpus']} vCPU  {p['memory']}  firmware sha256 "
                      f"{p['ovmf']['sha256']}\n    firmware from: {p['ovmf']['source']}")
                if p.get("gpu") is not None:
                    print(f"    gpu: {len(p['gpu']['vfio'])} functions {' '.join(p['gpu']['vfio'])} "
                          "(a GPU image: --weights-image and --weights-root-hash, or --weights-size)")
                if p["tee"] == "TDX":
                    problem = tdx_launch_problem(p)
                    print(f"    images: {'REFUSED - ' + problem if problem else 'its ACPI digests are an image launch'}")
            return 0
        if a.command == "nova-profile":
            p = nova_profile(name=a.name, vcpus=a.vcpus, memory=a.memory, family=a.family, model=a.model,
                             stepping=a.stepping)
            dest = pathlib.Path(a.out)
            if dest.exists():
                raise ImageError(f"{dest} exists: write the profile to a new file")
            dest.write_text(json.dumps(p, indent=2) + "\n", encoding="utf-8")
            print(f"[occam-image] wrote {dest}: {p['vcpus']} vCPU, vcpu_sig {p['snp']['vcpu_sig']:#010x} "
                  f"(family {a.family}, model {a.model}, stepping {a.stepping}), firmware sha256 "
                  f"{p['ovmf']['sha256']}")
            return 0
        if a.command == "nova-commands":
            sys.stdout.write(nova_commands(load_manifest(a.out), flavor=a.flavor, network=a.network,
                                           server=a.server, credential=a.credential))
            return 0
        if a.command == "releaser":
            # `--print-systemd-unit > f.service` must hold the unit alone: the
            # releaser's own lines (where it listens, a loopback warning, a
            # trust on first use) go to stderr.
            return releaser(a, log=_log_stderr if a.print_systemd_unit else _log_flushed)
        if a.command == "verify":
            if a.firmware is not None:
                vm = load_manifest(a.out)
                # The control plane the image was built for, when
                # --cp is not given; another one is refused.
                a.cp = check_cp(vm, a.cp)
                # With --json, stdout holds the JSON alone: the firmware's lines go to stderr.
                resolve_firmware_arg(a, vm["profile"], log=_log_stderr if a.json else _log_flushed)
            tdx_tool = None
            if a.independent:
                from . import tdx_xcheck
                try:
                    tdx_tool = tdx_xcheck.find_tool(a.tdx_measure)
                except tdx_xcheck.XcheckError as e:
                    raise ImageError(str(e)) from None
            elif a.tdx_measure:
                raise ImageError("--tdx-measure goes with --independent")
            extra = {"independent": True, "tdx_tool": tdx_tool} if a.independent else {}
            res = verify(a.out, ovmf=a.ovmf, **extra)
            if a.json:
                print(json.dumps([{"status": st, "name": n, "detail": d} for st, n, d in res], indent=2))
                return 1 if any(st == "FAIL" for st, _, _ in res) else 0
            for status, name, detail in res:
                print(f"{status:4}  {name}" + (f"  - {detail}" if detail else ""))
            fails = sum(1 for s, _, _ in res if s == "FAIL")
            print(f"{sum(1 for s, _, _ in res if s == 'PASS')} PASS, {fails} FAIL")
            return 1 if fails else 0
        from . import tenant_signing as ts
        from .client import OccamClient
        check_cp(load_manifest(a.out), a.cp)   # before a secret is read or a request sent
        # A GPU image (manifest version 2) is accepted: its weights key is
        # stored with require_gpu_evidence and read back before any shred.
        _tls(a)   # likewise: --insecure with --ca-cert, or a CA file that cannot be read
        if a.credential_out:
            credential_lifetime_secs(a.credential_lifetime)   # likewise, not once the image is registered
        secret = _first_line(a.client_secret_file, "--client-secret-file")
        password = _first_line(a.key_password_file, "--key-password-file").encode() if a.key_password_file else None
        try:
            key = ts.load_key_file(a.key, password)
        except (TypeError, ValueError) as e:
            raise ImageError(f"cannot load the tenant key {a.key}: {e}") from None
        api = OccamClient(a.cp, client_id=a.client_id, client_secret=secret, verify_tls=not a.insecure,
                          ca_cert=a.ca_cert, retries=a.retries)
        api.authenticate()
        resolve_firmware_arg(a, load_manifest(a.out)["profile"], log=lambda s: print(s, flush=True))
        res = register(a.out, api, key, a.policies, ovmf=a.ovmf, tenant_id=a.tenant_id, tcb_policy=a.tcb_policy,
                       domain=urllib.parse.urlsplit(a.cp).netloc, listen=a.listen,
                       log=lambda s: print(f"[occam-image] {s}", flush=True), replace_secrets=a.replace_secrets,
                       secret_values=a.secret_value, kept_elsewhere=a.kept_elsewhere, ca_cert=a.ca_cert,
                       ci_api_keys_unsigned=getattr(a, "ci_api_keys_unsigned", False),
                       weights_cpu_dev=a.weights_cpu_dev,
                       okms_min_snp_tcb=getattr(a, "okms_min_snp_tcb", None))
        if a.credential_out:
            issue_image_credential(api, key, a, res["measurement"], load_manifest(pathlib.Path(a.out)))
        return 0
    except ApiError as e:
        print(f"[occam-image] STOPPED: {e.method} {e.path} answered {e.status}: {str(e.message)[:600]}", file=sys.stderr)
        return 1
    except (OccamError, OSError, ValueError) as e:
        print(f"[occam-image] STOPPED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
