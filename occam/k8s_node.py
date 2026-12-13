"""The k8s-node recipe: a confidential Kubernetes node's files applied to the
customer's QCOW2.

The node is the enclave, an oCCAM cVM enrolled like any other, and the
Kubernetes server is outside every enclave and not trusted. The recipe is
applied by ``virt-customize`` to a COPY of the customer's QCOW2, the reference
base by default (the Ubuntu 24.04 cloud QCOW2 pinned by SHA-256), or a base of
the customer's own given by its path AND its SHA-256, compared before any
modification. Then the unchanged ``occam-image build`` (``build.py`` is not
touched: no other image's id or measurement moves) builds the node image from
it, with the arguments the manifest names, ``--secret
k8s-join=/run/occam/secrets/k8s-join --secret
k8s-net=/run/occam/secrets/k8s-net``.

What it writes (the recipe's files, packaged in this SDK as
``occam/_k8s_node/``):

- k3s v1.37.1+k3s1 and its air-gap images, both pinned by SHA-256 (k3s,
  pause, the CNI);
- ``/etc/occam-k8s/k3s-agent.yaml`` (the oCCAM label and taint, the kubelet's
  debug handlers off) and ``/etc/occam-k8s/k8s-node.env`` (the role: agent
  only), never the builder's ``node.env``;
- ``occam-k3s-agent.service``, after and bound to ``occam-agent.service``,
  started by ``occam-k3s-agent.path`` only once the agent has written the join
  secret, through ``/usr/lib/occam-k8s/k8s_join.py exec-k3s``, the bytes of
  :mod:`occam.k8s_join`;
- ``occam-k8s-fence.service`` and its script, the local fence: no pod
  outlives the agent;
- ``occam-k8s-storage.service`` and its script: containerd's root
  bind-mounted from the image's ``/data`` volume (ext4) before k3s starts,
  since k3s refuses its overlayfs snapshotter on the image's overlay root
  (``pkg/agent/config/config_linux.go:24-28`` at v1.37.1+k3s1);
- the agent's drop-in turning its workload socket on for the group
  ``occam-k8s``, never ``occamgrp``, and its WireGuard admission socket
  (``/run/occam/k8s-wg.sock``);
- ``/usr/lib/occam-k8s/occam-k8s-wg``, the oCCAM binary that keeps the node's
  WireGuard mesh to the peers its agent admitted on their EAT and loads the
  node's egress rules, given with ``--occam-k8s-wg`` and held to
  :data:`OCCAM_K8S_WG` (built reproducibly from the SDK's tag, no
  download), and its two units,
  ``occam-k8s-net.service`` (before k3s, which requires it) and
  ``occam-k8s-wg.service``; ``k3s-agent.yaml`` then names ``occam-wg0`` and
  the flannel configuration the first one writes (host-gw over the mesh,
  never flannel's own WireGuard, whose keys come from the Kubernetes API).
  The node image takes a second application secret, ``k8s-net``
  (:func:`occam_image_build_args`).
- ``/etc/occam-k8s/k8s-policy.env`` and the agent's drop-in that reads it:
  the node's pin of the tenant's policy key (``--policy-signer``, its RFC 7638
  thumbprint, required) and the lowest policy-set epoch it accepts
  (``--policy-min-epoch``): the node enforces the allowlist the tenant signs
  into the image's policy (``occam-k8s allowlist set``), which the agent
  verifies under that key before the NRI plugin loads it. The same pin
  authenticates the node's join and network secrets, which the agent takes
  only signed by that key for the image (:mod:`occam.k8s_secret_signature`),
  above a floor it keeps on the node's ``/data``.
- the node's hardening: the NRI plugin ``occam-nri`` (``--nri``, held to
  :data:`OCCAM_NRI`, the binary built reproducibly from the SDK's tag) at ``/usr/lib/occam-k8s/nri-plugins/99-occam-nri`` and
  an optional root allowlist (``--allowlist``, checked first by the plugin's
  own loader, ``occam-nri check-allowlist``) at
  ``/etc/occam-k8s/k8s-allowlist.json``; every node is pinned, so the agent's
  decision governs and the root allowlist is never required. On the k3s this
  recipe pins, the plugin reads a container's image digest from the CRI
  image-name annotation, so a pod must name its image by digest;
  ``occam-runc``, the runc containerd's runc runtime is given, which refuses
  every ``runc exec`` (exec probes, exec lifecycle hooks, ``kubectl exec``
  and ``cp``) and runs k3s's own runc for the rest; containerd's drop-in
  ``50-occam-k8s.toml`` naming it and requiring the plugin through NRI's
  default validator; the module latch, ``kernel.modules_disabled=1`` before
  k3s starts, its modules loaded first from ``modules.conf``. The kubelet's
  debug handlers stay off by ``k3s-agent.yaml``. The kernel's PCI hotplug
  options are read from the QCOW2's ``/boot/config-*`` and recorded in the
  manifest, never refused.
- ``/usr/lib/occam-k8s/occam-csi-provider``, the Secrets Store CSI provider
  ``occam`` (``--csi-provider``, held to :data:`OCCAM_CSI_PROVIDER`, built
  reproducibly from the SDK's tag, no download; measured with the root), its unit
  ``occam-k8s-csi-provider.service`` (a dynamic user in the group
  ``occam-csi`` alone, no network, no capability, bound to the agent) and
  the agent's drop-in ``52-occam-k8s-csi-socket.conf`` turning its CSI
  socket on for that group; the fence unmounts the pods' secret volumes
  after the pods.
- ``/usr/lib/occam-k8s/occam-csi-driver``, the oCCAM node CSI driver
  ``secrets.occam.ovhcloud.com`` (``--csi-driver``, held to
  :data:`OCCAM_CSI_DRIVER`, built reproducibly from the SDK's tag, no
  download; measured with the root), and its unit
  ``occam-k8s-csi-driver.service`` (root with ``CAP_SYS_ADMIN`` and
  ``CAP_DAC_OVERRIDE`` only, no network, no mount namespace of its own, bound
  to the agent, wanted by and ordered before k3s): the kubelet's CSI node
  service for a pod's inline secret volume, registered by the driver itself
  on ``/var/lib/kubelet/plugins_registry``, which asks the provider above,
  mounts a read-only tmpfs and unmounts it when the pod stops; it reads no
  Kubernetes API and writes no API object (it replaces the upstream Secrets
  Store CSI driver, whose ``secretObjects`` synchronisation no flag turns
  off). The cluster's ``CSIDriver`` object is the customer's to apply
  (``occam-k8s csi-driver manifest``).
- the join held by the node: the agent's drop-in
  ``53-occam-k8s-refresh.conf`` (the join secret and the network secret
  claimed again every hour, ``OCCAM_REFRESH_SECRETS``, so that a rotated
  token reaches a running node), ``occam-k8s-ca-check.path`` and
  ``.service`` (the ``server-ca.crt`` k3s writes held to the cluster CA the
  join secret pins, ``k8s_join.py ca-check``), ``occam-k8s-refuse.service``
  (a refusal of trust: the fence's ``refuse`` mode, k3s and every pod
  stopped) and ``occam-k8s-net-refresh.path`` and ``.service``
  (``occam-k8s-wg`` restarted on a new network secret). None is enabled:
  each is wanted by the unit it serves.
- optionally, the customer's own workload images (``--workload-images``, an
  OCI image layout archive, checked by :func:`check_workload_images`, not
  pinned) at ``/var/lib/rancher/k3s/agent/images/occam-workload-images.tar``,
  which k3s imports at its start: the measured root then holds the images a
  pod names by digest, with no registry to reach.

Each file is read back from the QCOW2 (``guestfish --ro`` ``tar-out`` with
numeric owners) and held to the bytes, mode and owner sent; the group, the
enabling link, ``/etc/machine-id`` (the base's, kept) and the removed random
seed too. A failure deletes the output. Reproducible in its files and its
manifest (``<out>.k8s-node.json``, no date), not in the QCOW2's bytes:
``virt-customize`` writes ext4 times no option fixes, so two runs give two
QCOW2s, two image ids and two measurements; reproducibility is held on
``occam-image build`` of ONE recipe output.

Runs on Linux with ``libguestfs-tools``.

    python -m occam.k8s_node apply --out node.qcow2 --nri occam-nri [--allowlist k8s-allowlist.json]
        --occam-k8s-wg FILE --csi-provider FILE --csi-driver FILE [--qcow2 base.qcow2 --qcow2-sha256 HEX]
        [--k3s FILE --k3s-images FILE] [--cache DIR] [--dry-run]
        --policy-signer THUMBPRINT [--policy-min-epoch N] [--workload-images OCI-ARCHIVE]
    python -m occam.k8s_node pins
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import __version__ as SDK_VERSION
from . import k8s_join
from . import _https
from .errors import OccamError

PROG = "python -m occam.k8s_node"
RECIPE = "occam-k8s-node/1"


__all__ = [
    "K8sNodeError",
    "apply",
    "main",
    "recipe_files",
]


class K8sNodeError(OccamError):
    """The recipe refused, or a step of it failed; the output is not left."""


@dataclass(frozen=True)
class Pin:
    """A file fetched by URL and held to its SHA-256 (and size, when known)."""

    name: str
    url: str
    sha256: str
    size: int | None


#: The control plane's own k3s is pinned to the same version.
K3S_VERSION = "v1.37.2+k3s1"
# The two k3s pins (v1.37.2+k3s1, for its supervisor router that refuses
# anonymous access and its CA hash validation), from three sources that agree: the release's
# sha256sum-amd64.txt (itself
# 7e877d2b7f7382ec8beda56492ecccc439a053839c54609bf393f1280d6dc1b8, GitHub's
# digest of that asset and the bytes), GitHub's API asset digests (the
# release, not a pre-release) and the bytes
# downloaded and hashed. k3s publishes NO signature: TLS to github.com is the
# only authentication of these values, which is why they are pinned here and
# a file given with --k3s or --k3s-images is held to them too. The images
# archive holds the 8 images of k3s-images.txt (its sha256 15b696115bae3642
# 056cef479bf5bfe758a13eaf54b925662f0560758b7c393d), rancher/mirrored-pause
# 3.10.2 among them, busybox 1.37.0 at the same index digest as before.
K3S_BINARY = Pin("k3s", "https://github.com/k3s-io/k3s/releases/download/v1.37.2%2Bk3s1/k3s",
                 "265b3ee6a3198ef14033c63ef46cbb32370d83795199fb6d1b01f21575eddbda", 81678498)
K3S_IMAGES = Pin("k3s-airgap-images-amd64.tar",
                 "https://github.com/k3s-io/k3s/releases/download/v1.37.2%2Bk3s1/k3s-airgap-images-amd64.tar",
                 "98edf22b01e7237b122cc78c7cd560001491678a1ff18a7af654f1461bd30a53", 199446528)
# The reference base, its SHA-256 read from Ubuntu's SHA256SUMS (release
# 20261017, equal to the 621284352 bytes downloaded). Its kernel, 6.8.0-147,
# is in the image builder's apt snapshot only from 20261015 on (the builder's
# pins.env SNAPSHOT): an older snapshot has no linux-modules-extra for it.
BASE = Pin("ubuntu-24.04-server-cloudimg-amd64-20261017.img",
           "https://cloud-images.ubuntu.com/releases/noble/release-20261017/ubuntu-24.04-server-cloudimg-amd64.img",
           "04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94", None)

# The oCCAM binaries of the recipe, each built reproducibly from the SDK's
# tag (go1.26.11, CGO_ENABLED=0, -trimpath, no VCS
# stamp, no build id) and given on the command line, held to its pin here:
# occam-k8s-wg (--occam-k8s-wg), the Secrets Store CSI provider
# occam-csi-provider (--csi-provider, a command of the occam-nri module), the
# NRI plugin occam-nri (--nri) and the oCCAM node CSI driver occam-csi-driver
# (--csi-driver, another command of that module). No URL: the control plane does
# not serve them. NODE_BINARY_SOURCES is the digest of each module's sources
# (go.mod, go.sum, every non-test .go file, CRLF read as LF), held to the tree
# by test_node_binary_pins_are_current, so a change to a binary's code
# without --write fails the SDK's tests.
# The source repository's build tool rebuilds and compares.
# BEGIN node binaries (written by build-k8s-node-binaries.py --write, the source repository's build tool; never by hand)
NODE_BINARIES_GO = "go1.27.5"
OCCAM_K8S_WG = Pin("occam-k8s-wg", "",
                   "7cf7dcb4790a2966ec86335b5218b13a7216d695bc1fe1ad96545455cc8f79ab", 7553148)
OCCAM_CSI_PROVIDER = Pin("occam-csi-provider", "",
                         "846ed194c8d50e13cdf4d04b03399ea2bbf7e5fc3eca8221551f692f21eeb4b9", 12324988)
OCCAM_NRI = Pin("occam-nri", "",
                "e0a510e61d93a97b4d7b9a112bd39ce2ff5c69d80470d2d1d8d729096f20938a", 6402172)
OCCAM_CSI_DRIVER = Pin("occam-csi-driver", "",
                       "4e90f663943a4aa02bfdb4c4fb13d01ea9ec5990f0437c14cbc63aa61f964ad5", 12103804)
NODE_BINARY_SOURCES = {
    "occam-k8s-wg": "9942a8418dd99090046aedf698f39a76e5fd9aa8215d13dd4bbe3a9d778fe9d0",
    "occam-csi-provider": "8ef8a38175632ea9a138382645090c1b55546a1cf5636176ed0435155075ca37",
    "occam-nri": "8ef8a38175632ea9a138382645090c1b55546a1cf5636176ed0435155075ca37",
    "occam-csi-driver": "8ef8a38175632ea9a138382645090c1b55546a1cf5636176ed0435155075ca37",
}
# END node binaries
WG_PATH = "/usr/lib/occam-k8s/occam-k8s-wg"

JOIN_SECRET_NAME = "k8s-join"
JOIN_SECRET_PATH = k8s_join.JOIN_PATH
#: The network secret: the node's pins for its WireGuard mesh and
#: its egress rules, ``OCCAM-K8S-NET/1`` (:mod:`occam.k8s_join`).
NET_SECRET_NAME = "k8s-net"
NET_SECRET_PATH = k8s_join.NET_PATH
NODE_GROUP = "occam-k8s"
#: A convenience for a workload's nodeSelector and toleration,
#: never an attestation: the untrusted server can label any node so.
NODE_LABEL = "occam.ovhcloud.com/node=occam"
NODE_TAINT = NODE_LABEL + ":NoSchedule"
ASSETS = Path(__file__).resolve().parent / "_k8s_node"
DEFAULT_CACHE = Path.home() / ".cache" / "occam-k8s"

UNIT_DIR = "/etc/systemd/system"
DROPIN_DIR = UNIT_DIR + "/occam-agent.service.d"
WANTS_DIR = UNIT_DIR + "/multi-user.target.wants"
IMAGES_DIR = "/var/lib/rancher/k3s/agent/images"
#: containerd's drop-ins: k3s's config-v3.toml imports ``*.toml`` there
#: (pkg/agent/templates/templates.go:184 at v1.37.1+k3s1).
CONTAINERD_DROPIN_DIR = "/var/lib/rancher/k3s/agent/etc/containerd/config-v3.toml.d"
#: The runc containerd's runc runtime is given (``50-occam-k8s.toml``):
#: refuses ``runc exec``, runs k3s's own runc otherwise.
RUNC_WRAPPER = "/usr/lib/occam-k8s/occam-runc"
#: NRI's plugin_path (``50-occam-k8s.toml``), and the plugin in it under
#: ``<idx>-<name>``, the name NRI starts it under: ``99-occam-nri``, the
#: plugin's ``plugin.Idx`` and ``plugin.Name`` (a test reads both).
NRI_PLUGIN_DIR = "/usr/lib/occam-k8s/nri-plugins"
NRI_PLUGIN = NRI_PLUGIN_DIR + "/99-occam-nri"
#: The plugin's ``allowlist.DefaultPath`` (a test reads it), under the
#: recipe's own directory: ``/etc/occam`` belongs to the image builder, which
#: never re-owns it once it exists.
ALLOWLIST_PATH = "/etc/occam-k8s/k8s-allowlist.json"
#: The plugin's ``allowlist.MaxBytes``: a larger file is refused before the
#: plugin is even asked.
ALLOWLIST_MAX_BYTES = 1 << 20
#: Seconds ``occam-nri check-allowlist`` is given: it loads one file of at
#: most 1 MiB. An older occam-nri without that mode starts the plugin
#: instead, which never returns.
CHECK_ALLOWLIST_TIMEOUT = 60
MODULES_LIST = "/etc/occam-k8s/modules.conf"
#: The files the customer gives, first in :func:`recipe_files`: k3s, its
#: images, occam-k8s-wg, the CSI provider, the NRI plugin, the CSI driver (the
#: :data:`PINNED_FILES`) and its allowlist, when one is given (optional on
#: a node that pins a tenant policy key). The packaged files
#: follow: :func:`given_count`.
GIVEN_FILES = 7
#: The kernel's options the manifest records (the kernel is the base's):
#: read from ``/boot/config-*``, never refused.
KERNEL_OPTIONS = ("CONFIG_HOTPLUG_PCI", "CONFIG_HOTPLUG_PCI_PCIE", "CONFIG_HOTPLUG_PCI_ACPI", "CONFIG_MODULES",
                  "CONFIG_MODULE_SIG_FORCE")
#: The directories that hold the recipe's files and nothing else: a file read
#: back there that the recipe did not send is refused.
OWN_DIRS = ("/etc/occam-k8s", "/usr/lib/occam-k8s", CONTAINERD_DROPIN_DIR)
RANDOM_SEED = "/var/lib/systemd/random-seed"
MACHINE_ID = "/etc/machine-id"
GROUPADD = f"getent group {NODE_GROUP} >/dev/null || groupadd --system {NODE_GROUP}"
#: The node's pin of the tenant's policy key, and the agent's
#: drop-in that reads it.
POLICY_ENV = "/etc/occam-k8s/k8s-policy.env"
POLICY_DROPIN = f"{DROPIN_DIR}/51-occam-k8s-policy.conf"
# The two names below are environment variable names, not secrets (a
# scanner reads `_KEY = "..."` as one).
POLICY_SIGNER_KEY = "OCCAM_K8S_POLICY_SIGNER"  # gitleaks:allow
POLICY_MIN_EPOCH_KEY = "OCCAM_K8S_POLICY_MIN_EPOCH"  # gitleaks:allow
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")


#: Why a node image needs ``--policy-signer``.
POLICY_SIGNER_REQUIRED = (
    "--policy-signer THUMBPRINT is required: the node's join and network secrets are taken only "
    "signed by the tenant key the node pins, so a node without a pin would take neither. Give the RFC 7638 "
    "thumbprint of your tenant key (occam.tenant_signing.signer_thumbprint), the key occam-k8s register, join "
    "rotate and net set sign with")


#: The node's floor for the decision plane's own SEV-SNP TCB: read by the
#: oCCAM agent (``config.rs``,
#: ``DP_SNP_MIN_TCB_VAR``) through the same EnvironmentFile, and applied to
#: the signer evidence it verifies a WireGuard peer's EAT with.
DP_SNP_TCB_KEY = "OCCAM_DP_SNP_MIN_TCB"


def dp_snp_tcb_line(floor: str | None) -> str:
    """The canonical ``bl,tee,snp,ucode[,fmc]`` of ``--dp-snp-tcb-floor``,
    or ``""`` for none; :class:`K8sNodeError` when it does not parse
    (:func:`occam.verify.parse_snp_tcb_floor`, the rule of the agent's
    ``TcbLevel::parse``), before anything is written."""
    if floor is None:
        return ""
    from .verify import _tcb_text, parse_snp_tcb_floor
    try:
        return _tcb_text(parse_snp_tcb_floor(floor))
    except ValueError as e:
        raise K8sNodeError(f"--dp-snp-tcb-floor: {e}") from e


def render_policy_env(signer: str | None, min_epoch: int = 0, dp_snp_tcb: str | None = None) -> bytes:
    """The bytes of ``/etc/occam-k8s/k8s-policy.env``: the packaged file's
    comment, then the signer (empty for none) and the minimum epoch, then,
    only when ``dp_snp_tcb`` is given, the node's floor for the
    decision plane's SEV-SNP TCB as ``OCCAM_DP_SNP_MIN_TCB=bl,tee,snp,ucode[,fmc]``:
    a node built without one keeps the bytes it had.

    :class:`K8sNodeError` for a signer that is not an RFC 7638 thumbprint (43
    base64url characters, what :func:`occam.tenant_signing.signer_thumbprint`
    gives), a minimum epoch that is not an integer of at least 0, or a floor
    that does not parse, before anything is written.
    """
    if signer is not None and _THUMBPRINT.fullmatch(signer) is None:
        raise K8sNodeError(f"--policy-signer {signer!r}: an RFC 7638 thumbprint, 43 base64url characters "
                           "(occam.tenant_signing.signer_thumbprint of your tenant key)")
    if isinstance(min_epoch, bool) or not isinstance(min_epoch, int) or min_epoch < 0:
        raise K8sNodeError(f"--policy-min-epoch {min_epoch!r}: an integer of at least 0")
    floor = dp_snp_tcb_line(dp_snp_tcb)
    text = (ASSETS / "k8s-policy.env").read_bytes().decode("utf-8")
    default = f"\n{POLICY_SIGNER_KEY}=\n{POLICY_MIN_EPOCH_KEY}=0\n"
    if not text.endswith(default):
        raise K8sNodeError("occam/_k8s_node/k8s-policy.env does not end with its two default lines")
    tail = f"\n{POLICY_SIGNER_KEY}={signer or ''}\n{POLICY_MIN_EPOCH_KEY}={min_epoch}\n"
    if floor:
        tail += f"{DP_SNP_TCB_KEY}={floor}\n"
    return (text[: -len(default)] + tail).encode("utf-8")


#: The group of the agent's CSI socket and of the CSI provider's unit:
#: only the provider joins it.
CSI_GROUP = "occam-csi"
CSI_GROUPADD = f"getent group {CSI_GROUP} >/dev/null || groupadd --system {CSI_GROUP}"
#: Where the recipe puts the CSI provider, and the placeholder a dry run names.
CSI_PROVIDER_PATH = "/usr/lib/occam-k8s/occam-csi-provider"
CSI_PROVIDER_PLACEHOLDER = Path("<occam-csi-provider>")
#: Where the recipe puts the oCCAM node CSI driver, the placeholder a
#: dry run names, and its CSI name, the Go driver's ``csidriver.Name`` (a test
#: reads it): a pod's inline volume names it in ``csi.driver``.
CSI_DRIVER_PATH = "/usr/lib/occam-k8s/occam-csi-driver"
CSI_DRIVER_PLACEHOLDER = Path("<occam-csi-driver>")
CSI_DRIVER_NAME = "secrets.occam.ovhcloud.com"
#: Where the recipe puts the customer's own workload images
#: (``--workload-images``): an OCI image layout archive in k3s's air-gap
#: images directory, which k3s imports at every start
#: (``pkg/agent/containerd/containerd.go`` of v1.37.1+k3s1), tagging each
#: image ``<name>@<digest of its index.json entry>``.
#: Not pinned by the SDK: the customer's file, held to the hash read before the
#: upload, recorded in the manifest, and in the node's measured root.
WORKLOAD_IMAGES_PATH = IMAGES_DIR + "/occam-workload-images.tar"
#: The largest workload images archive the recipe takes.
WORKLOAD_IMAGES_MAX_BYTES = 512 << 20
_WORKLOAD_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


@dataclass(frozen=True)
class NodeFile:
    """One file the recipe writes: its path in the node, its local source and
    its mode (owner root:root)."""

    path: str
    source: Path
    mode: int


#: How many of :func:`recipe_files`' first files are pinned binaries given
#: or downloaded (k3s, its images, occam-k8s-wg, occam-csi-provider, the
#: NRI plugin, occam-csi-driver); the
#: allowlist follows when one is given, not pinned, then the SDK's files.
PINNED_FILES = 6


def given_count(allowlist: Path | None) -> int:
    """How many of :func:`recipe_files`' first files the customer gives or
    the recipe downloads: :data:`GIVEN_FILES` with an allowlist, one fewer
    without."""
    return GIVEN_FILES if allowlist is not None else GIVEN_FILES - 1


def recipe_files(k3s: Path, images: Path, wg: Path, provider: Path, nri: Path,
                 allowlist: Path | None, policy_env: Path | None = None, *,
                 driver: Path, workload_images: Path | None = None) -> tuple[NodeFile, ...]:
    """Every file the recipe writes, in the order it uploads them: the
    :data:`PINNED_FILES` pinned binaries first (k3s, its images,
    occam-k8s-wg, ``provider`` the Secrets Store CSI provider, the
    NRI plugin, ``driver`` the oCCAM node CSI driver), then the allowlist the customer gives when there is one
    (:func:`given_count` in all), then the packaged ones.

    ``allowlist``: ``None`` on a node that pins a tenant policy key and is
    given no allowlist of its root: the plugin then enforces the
    allowlist the agent's decision names and refuses every
    container until it has one.

    ``policy_env``: the rendered ``k8s-policy.env`` (:func:`render_policy_env`),
    the packaged unpinned one when ``None``.

    ``driver``: keyword-only and required, so that a positional call
    ``(k3s, images, wg, provider, nri, allowlist, policy_env=None)`` without
    it fails with a ``TypeError`` naming ``driver`` instead of taking its
    allowlist for the driver's binary.

    ``workload_images``: keyword-only and optional, the customer's OCI image
    layout archive (:func:`check_workload_images`), written LAST at :data:`WORKLOAD_IMAGES_PATH`, so that every other file
    keeps its position and :data:`PINNED_FILES`, :data:`GIVEN_FILES` and
    :func:`given_count` keep their values; without it, no workload image is
    written and no node measurement moves."""
    workload = (NodeFile(WORKLOAD_IMAGES_PATH, Path(workload_images), 0o644),) if workload_images is not None else ()
    given = (NodeFile(ALLOWLIST_PATH, Path(allowlist), 0o644),) if allowlist is not None else ()
    return (
        NodeFile("/usr/local/bin/k3s", Path(k3s), 0o755),
        NodeFile(f"{IMAGES_DIR}/{K3S_IMAGES.name}", Path(images), 0o644),
        NodeFile(WG_PATH, Path(wg), 0o755),
        NodeFile(CSI_PROVIDER_PATH, Path(provider), 0o755),
        NodeFile(NRI_PLUGIN, Path(nri), 0o755),
        NodeFile(CSI_DRIVER_PATH, Path(driver), 0o755),
        *given,
        NodeFile("/etc/occam-k8s/k3s-agent.yaml", ASSETS / "k3s-agent.yaml", 0o644),
        NodeFile("/etc/occam-k8s/k8s-node.env", ASSETS / "k8s-node.env", 0o644),
        NodeFile("/usr/lib/occam-k8s/k8s_join.py", Path(k8s_join.__file__).resolve(), 0o644),
        NodeFile("/usr/lib/occam-k8s/occam-k8s-fence.sh", ASSETS / "occam-k8s-fence.sh", 0o755),
        NodeFile("/usr/lib/occam-k8s/occam-k8s-storage.sh", ASSETS / "occam-k8s-storage.sh", 0o755),
        NodeFile("/usr/lib/occam-k8s/occam-k8s-cri-reader.py", ASSETS / "occam-k8s-cri-reader.py", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k3s-agent.service", ASSETS / "occam-k3s-agent.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k3s-agent.path", ASSETS / "occam-k3s-agent.path", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-fence.service", ASSETS / "occam-k8s-fence.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-storage.service", ASSETS / "occam-k8s-storage.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-cri-reader.service", ASSETS / "occam-k8s-cri-reader.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-net.service", ASSETS / "occam-k8s-net.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-wg.service", ASSETS / "occam-k8s-wg.service", 0o644),
        NodeFile(f"{DROPIN_DIR}/50-occam-k8s-socket.conf", ASSETS / "50-occam-k8s-socket.conf", 0o644),
        NodeFile(f"{DROPIN_DIR}/51-occam-k8s-pod-socket.conf", ASSETS / "51-occam-k8s-pod-socket.conf", 0o644),
        NodeFile(POLICY_ENV, Path(policy_env) if policy_env is not None else ASSETS / "k8s-policy.env", 0o644),
        NodeFile(POLICY_DROPIN, ASSETS / "51-occam-k8s-policy.conf", 0o644),
        NodeFile(RUNC_WRAPPER, ASSETS / "occam-runc", 0o755),
        NodeFile(f"{CONTAINERD_DROPIN_DIR}/50-occam-k8s.toml", ASSETS / "50-occam-k8s.toml", 0o644),
        NodeFile(MODULES_LIST, ASSETS / "modules.conf", 0o644),
        NodeFile("/usr/lib/occam-k8s/occam-k8s-modules-latch.sh", ASSETS / "occam-k8s-modules-latch.sh", 0o755),
        NodeFile(f"{UNIT_DIR}/occam-k8s-modules-latch.service", ASSETS / "occam-k8s-modules-latch.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-csi-provider.service", ASSETS / "occam-k8s-csi-provider.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-csi-driver.service", ASSETS / "occam-k8s-csi-driver.service", 0o644),
        NodeFile(f"{DROPIN_DIR}/52-occam-k8s-csi-socket.conf", ASSETS / "52-occam-k8s-csi-socket.conf", 0o644),
        # The secrets claimed again, the server's CA held, a refusal
        # of trust, the network secret taken in a running node.
        NodeFile(f"{DROPIN_DIR}/53-occam-k8s-refresh.conf", ASSETS / "53-occam-k8s-refresh.conf", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-ca-check.path", ASSETS / "occam-k8s-ca-check.path", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-ca-check.service", ASSETS / "occam-k8s-ca-check.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-refuse.service", ASSETS / "occam-k8s-refuse.service", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-net-refresh.path", ASSETS / "occam-k8s-net-refresh.path", 0o644),
        NodeFile(f"{UNIT_DIR}/occam-k8s-net-refresh.service", ASSETS / "occam-k8s-net-refresh.service", 0o644),
        *workload,
    )


#: (link, target): the .path unit enabled; the service, the fence, the
#: storage step and the network are not (the .path starts the service, which
#: requires the three and wants occam-k8s-wg.service).
ENABLE_LINKS = ((f"{WANTS_DIR}/occam-k3s-agent.path", f"{UNIT_DIR}/occam-k3s-agent.path"),)

#: The directories read back whole (``tar-out``), each covering some of the
#: recipe's files.
READBACK_DIRS = ("/usr/local/bin", IMAGES_DIR, "/etc/occam-k8s", "/usr/lib/occam-k8s", UNIT_DIR,
                 CONTAINERD_DROPIN_DIR)

#: What the base must have (True) or must not have (False) before the recipe,
#: in the order the preflight asks them. A question is ``(op, path, want,
#: why)``, or ``(op, path, want, why, optargs)`` with guestfish's optional
#: arguments, each its own argument. ``is-file`` answers on ``lstat`` unless
#: given ``followsymlinks:true``: ``/usr/bin/python3`` is a symbolic link to
#: ``python3.12`` on Ubuntu 24.04 (as on Debian and Fedora), so it is asked
#: through the link, and a link that ends nowhere is refused. libguestfs's
#: ``is_file`` documentation.
PREFLIGHT = (
    ("is-file", "/usr/bin/python3", True, "no /usr/bin/python3: exec-k3s runs under the base's Python 3",
     ("followsymlinks:true",)),
    # occam-k8s-wg runs both (nftables 1.0.9 and iproute2 6.1.0 are in the
    # reference base's manifest, release-20261017 as in release-20260926; their paths are those of
    # Ubuntu noble's file lists).
    ("is-file", "/usr/sbin/nft", True, "no /usr/sbin/nft: the egress rules", ("followsymlinks:true",)),
    ("is-file", "/sbin/ip", True, "no /sbin/ip: occam-k8s-wg's interface (iproute2)", ("followsymlinks:true",)),
    ("is-file", MACHINE_ID, True, "no /etc/machine-id: the base's is kept as it is, and there is none"),
    ("is-file", "/usr/local/bin/k3s", False, "/usr/local/bin/k3s already there: a k3s the recipe did not pin"),
    ("is-dir", "/etc/rancher", False, "/etc/rancher already there: a Kubernetes configuration the recipe did not write"),
    ("is-dir", "/var/lib/rancher", False, "/var/lib/rancher already there: a Kubernetes state the recipe did not write"),
    ("is-dir", "/etc/occam-k8s", False, "/etc/occam-k8s already there: the recipe was applied to this base already"),
    ("is-dir", "/usr/lib/occam-k8s", False, "/usr/lib/occam-k8s already there: the recipe was applied to this base already"),
    ("is-file", f"{UNIT_DIR}/occam-k3s-agent.service", False, "occam-k3s-agent.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k3s-agent.path", False, "occam-k3s-agent.path already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-fence.service", False, "occam-k8s-fence.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-storage.service", False, "occam-k8s-storage.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-cri-reader.service", False, "occam-k8s-cri-reader.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-net.service", False, "occam-k8s-net.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-wg.service", False, "occam-k8s-wg.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-modules-latch.service", False,
     "occam-k8s-modules-latch.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-csi-provider.service", False, "occam-k8s-csi-provider.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-csi-driver.service", False, "occam-k8s-csi-driver.service already there"),
    # The join's units.
    ("is-file", f"{UNIT_DIR}/occam-k8s-ca-check.path", False, "occam-k8s-ca-check.path already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-ca-check.service", False, "occam-k8s-ca-check.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-refuse.service", False, "occam-k8s-refuse.service already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-net-refresh.path", False, "occam-k8s-net-refresh.path already there"),
    ("is-file", f"{UNIT_DIR}/occam-k8s-net-refresh.service", False, "occam-k8s-net-refresh.service already there"),
    ("is-dir", DROPIN_DIR, False, "occam-agent.service.d already there: a drop-in the recipe did not write"),
)


def occam_image_build_args() -> list[str]:
    """The arguments the node image needs from ``occam-image build``: the
    join secret and the network secret, as application
    secrets, each checked by the builder's own rule."""
    return ["--secret", f"{JOIN_SECRET_NAME}={JOIN_SECRET_PATH}",
            "--secret", f"{NET_SECRET_NAME}={NET_SECRET_PATH}"]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_pinned(path: Path, pin: Pin) -> str:
    """``path``'s SHA-256 when it is ``pin``'s file, else :class:`K8sNodeError`
    naming the file, the value expected and the value read."""
    path = Path(path)
    if not path.is_file():
        raise K8sNodeError(f"{pin.name}: {path} is not a file")
    if pin.size is not None and path.stat().st_size != pin.size:
        raise K8sNodeError(f"{pin.name}: {path} is {path.stat().st_size} bytes, the pin {pin.size}: not the "
                           f"pinned file")
    got = sha256_file(path)
    if got != pin.sha256:
        raise K8sNodeError(f"{pin.name}: {path} has SHA-256 {got}, the pin is {pin.sha256}: not the pinned file")
    return got


def _urlopen_fetch(url: str, dest: Path) -> None:
    with _https.open_request(url, timeout=120) as r, open(dest, "wb") as f:  # https only; held to its pin after
        shutil.copyfileobj(r, f, 1 << 20)


def fetch_pinned(pin: Pin, cache: Path, *, fetch: Callable[[str, Path], None] = _urlopen_fetch) -> Path:
    """``pin``'s file in ``cache``, downloaded when absent and checked either
    way; a download that is not the pin is removed.

    A cached file of the same name that is not the pin (another version, left
    when the pin moved) is removed and downloaded again, said on stderr; the cache is
    never trusted, the new download is held to the pin like any other."""
    cache.mkdir(parents=True, exist_ok=True)
    dest = cache / pin.name
    if dest.exists():
        try:
            check_pinned(dest, pin)
            return dest
        except K8sNodeError as stale:
            print(f"{pin.name}: the cached file is not the pin, downloaded again ({stale})", file=sys.stderr)
            dest.unlink()
    part = cache / (pin.name + ".part")
    fetch(pin.url, part)
    try:
        check_pinned(part, pin)
    except K8sNodeError:
        part.unlink(missing_ok=True)
        raise
    os.replace(part, dest)
    return dest


def preflight_argv(qcow2: Path, workdir: Path) -> list[str]:
    argv = ["guestfish", "--ro", "-a", str(qcow2), "-i"]
    for op, path, *rest in PREFLIGHT:
        argv += [op, path, *(rest[2] if len(rest) > 2 else ()), ":"]
    argv += ["download", MACHINE_ID, str(workdir / "machine-id.before")]
    return argv


def parse_preflight(stdout: str) -> list[str]:
    """The refusals the preflight's answers give (one ``true``/``false`` line
    per question, in order)."""
    answers = [ln.strip() for ln in stdout.splitlines() if ln.strip() in ("true", "false")]
    if len(answers) < len(PREFLIGHT):
        return [f"the preflight answered {len(answers)} of {len(PREFLIGHT)} questions"]
    return [q[3] for q, got in zip(PREFLIGHT, answers) if (got == "true") != q[2]]


def customize_argv(qcow2: Path, files: tuple[NodeFile, ...], *, truncate_machine_id: bool) -> list[str]:
    """``virt-customize``'s command line, its operations in the order they
    run: the group, the directories, each file uploaded then given its mode,
    the owners, the enabling link, the random seed removed."""
    argv = ["virt-customize", "-a", str(qcow2), "--no-network", "--run-command", GROUPADD,
            "--run-command", CSI_GROUPADD]
    dirs: list[str] = []
    for f in files:
        d = f.path.rsplit("/", 1)[0]
        if d not in dirs:
            dirs.append(d)
    for link, _ in ENABLE_LINKS:
        d = link.rsplit("/", 1)[0]
        if d not in dirs:
            dirs.append(d)
    for d in dirs:
        argv += ["--mkdir", d]
    for f in files:
        argv += ["--upload", f"{f.source}:{f.path}", "--chmod", f"{f.mode:04o}:{f.path}"]
    argv += ["--run-command", "chown 0:0 " + " ".join(f.path for f in files)]
    for link, target in ENABLE_LINKS:
        argv += ["--link", f"{target}:{link}"]
    argv += ["--delete", RANDOM_SEED]
    if truncate_machine_id:
        argv += ["--truncate", MACHINE_ID]
    return argv


def readback_argv(qcow2: Path, workdir: Path) -> list[str]:
    argv = ["guestfish", "--ro", "-a", str(qcow2), "-i"]
    for i, d in enumerate(READBACK_DIRS):
        argv += ["tar-out", d, str(workdir / f"readback-{i}.tar"), "numericowner:true", ":"]
    argv += ["download", "/etc/group", str(workdir / "group"), ":",
             "download", MACHINE_ID, str(workdir / "machine-id.after"), ":",
             "is-file", RANDOM_SEED]
    return argv


def _tar_entries(workdir: Path) -> dict[str, tuple[tarfile.TarInfo, bytes | None]]:
    """Every entry of the read-back archives by its absolute path in the
    node, with its bytes when it is a regular file."""
    out: dict[str, tuple[tarfile.TarInfo, bytes | None]] = {}
    for i, d in enumerate(READBACK_DIRS):
        p = workdir / f"readback-{i}.tar"
        if not p.is_file():
            raise K8sNodeError(f"read back: no archive of {d}")
        with tarfile.open(p) as t:
            for m in t.getmembers():
                name = m.name[2:] if m.name.startswith("./") else m.name
                name = name.strip("/")
                full = d if name in ("", ".") else f"{d}/{name}"
                data = t.extractfile(m).read() if m.isreg() else None
                out[full] = (m, data)
    return out


def check_readback(workdir: Path, files: tuple[NodeFile, ...], expected: dict[str, str], *,
                   machine_id_before: bytes, random_seed_answer: str) -> tuple[list[str], int | None]:
    """The problems of the read-back (each naming its path), and the group's
    id as read. ``expected``: each file's SHA-256 by its path in the node,
    computed before the upload."""
    problems: list[str] = []
    entries = _tar_entries(workdir)
    for f in files:
        got = entries.get(f.path)
        if got is None:
            problems.append(f"{f.path}: not in the QCOW2")
            continue
        m, data = got
        if not m.isreg():
            problems.append(f"{f.path}: not a regular file")
            continue
        if hashlib.sha256(data).hexdigest() != expected.get(f.path):
            problems.append(f"{f.path}: not the bytes sent")
        if m.mode & 0o7777 != f.mode:
            problems.append(f"{f.path}: mode {m.mode & 0o7777:04o}, not {f.mode:04o}")
        if (m.uid, m.gid) != (0, 0):
            problems.append(f"{f.path}: owner {m.uid}:{m.gid}, not 0:0")
    for link, target in ENABLE_LINKS:
        got = entries.get(link)
        if got is None or not got[0].issym():
            problems.append(f"{link}: not a symbolic link")
        elif got[0].linkname != target:
            problems.append(f"{link}: points to {got[0].linkname}, not {target}")
    sent = {f.path for f in files}
    # A directory between an own directory and a file it holds is the
    # recipe's too (/usr/lib/occam-k8s/nri-plugins); any other entry is not.
    parents = {p.rsplit("/", i)[0] for p in sent for i in range(1, p.count("/"))}
    for d in OWN_DIRS:
        for path, (m, _) in entries.items():
            if m.isdir() and path in parents:
                continue
            if path.startswith(d + "/") and path not in sent:
                problems.append(f"{path}: in {d}, not sent by the recipe")
    gid = group_gid(workdir, NODE_GROUP, problems)
    group_gid(workdir, CSI_GROUP, problems)
    after = workdir / "machine-id.after"
    if not after.is_file() or after.read_bytes() != machine_id_before:
        problems.append(f"{MACHINE_ID}: not the base's (every boot of the node would share virt-customize's)")
    if random_seed_answer != "false":
        problems.append(f"{RANDOM_SEED}: left in the QCOW2 (answered {random_seed_answer!r})")
    return problems, gid


def group_gid(workdir: Path, name: str, problems: list[str]) -> int | None:
    """The numeric id of the group ``name`` in the read-back ``/etc/group``,
    a problem appended when there is not exactly one line for it, or no id."""
    group = (workdir / "group").read_text(encoding="utf-8", errors="replace") if (workdir / "group").is_file() else ""
    lines = [ln for ln in group.splitlines() if ln.startswith(f"{name}:")]
    if len(lines) != 1:
        problems.append(f"/etc/group: {len(lines)} lines for {name}, not one")
        return None
    parts = lines[0].split(":")
    gid = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
    if gid is None:
        problems.append(f"/etc/group: {name} has no numeric id")
    return gid


def _run(run: Callable[..., Any], argv: list[str], what: str, *, env: dict[str, str] | None = None) -> str:
    p = run(argv, env=env, capture_output=True, text=True)
    if p.returncode != 0:
        tail = (p.stderr or p.stdout or "").strip().splitlines()[-5:]
        raise K8sNodeError(f"{what}: {argv[0]} exited {p.returncode}: " + " | ".join(tail))
    return p.stdout or ""


def _base(a: argparse.Namespace, fetch: Callable[[str, Path], None]) -> tuple[Path, str, bool]:
    """The base QCOW2, the SHA-256 it must have, and whether it is the
    reference base."""
    if a.qcow2 is not None:
        if not a.qcow2_sha256:
            raise K8sNodeError("--qcow2 needs --qcow2-sha256: a base of yours is held to the SHA-256 you give, "
                               "compared before any modification")
        want = a.qcow2_sha256.lower()
        if re.fullmatch(r"[0-9a-f]{64}", want) is None:
            raise K8sNodeError(f"--qcow2-sha256 {a.qcow2_sha256!r}: 64 hexadecimal characters")
        if not Path(a.qcow2).is_file():
            raise K8sNodeError(f"--qcow2 {a.qcow2}: not a file")
        return Path(a.qcow2), want, False
    if a.qcow2_sha256:
        raise K8sNodeError("--qcow2-sha256 without --qcow2: the reference base has its own pin")
    return fetch_pinned(BASE, Path(a.cache), fetch=fetch), BASE.sha256, True


def _k3s_files(a: argparse.Namespace, fetch: Callable[[str, Path], None]) -> tuple[Path, Path, dict[str, str]]:
    src: dict[str, str] = {}
    paths: list[Path] = []
    for given, pin in ((a.k3s, K3S_BINARY), (a.k3s_images, K3S_IMAGES)):
        if given is not None:
            check_pinned(Path(given), pin)
            paths.append(Path(given))
            src[pin.name] = "given"
        else:
            paths.append(fetch_pinned(pin, Path(a.cache), fetch=fetch))
            src[pin.name] = "downloaded"
    return paths[0], paths[1], src


def _check_elf_x86_64(path: Path) -> None:
    """``path`` is a 64-bit little-endian ELF for x86-64 (``e_machine``
    0x3E), the node's architecture: another file is refused before it is
    run or copied."""
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        raise K8sNodeError(f"--nri {path}: not an ELF executable (build occam-nri for linux/amd64)")
    if head[4] != 2 or head[5] != 1 or int.from_bytes(head[18:20], "little") != 0x3E:
        raise K8sNodeError(f"--nri {path}: an ELF, but not 64-bit little-endian x86-64 (build occam-nri for "
                           "linux/amd64)")


def check_workload_images(path: Path) -> list[dict[str, str]]:
    """The images an OCI image layout archive given with ``--workload-images``
    names, ``[{"name", "digest"}]`` in its ``index.json``'s order; checked
    before anything is copied: a regular file of at most
    :data:`WORKLOAD_IMAGES_MAX_BYTES`, a tar holding ``oci-layout`` and
    ``index.json``, every manifest entry of the index carrying a string
    ``io.containerd.image.name`` annotation (the name k3s imports it under)
    and a ``sha256:`` digest of 64 lowercase hexadecimal characters, at least
    one entry. :class:`K8sNodeError` otherwise, naming --workload-images.

    Not checked: that the blobs the index names are in the archive or hash to
    their digests, the platform, what the images run. containerd checks the
    blobs when it imports the archive in the node; what a container may run
    is the allowlist's, which admits an image by the digest named here."""
    path = Path(path)
    if not path.is_file():
        raise K8sNodeError(f"--workload-images {path}: not a file")
    size = path.stat().st_size
    if size > WORKLOAD_IMAGES_MAX_BYTES:
        raise K8sNodeError(f"--workload-images {path}: {size} bytes, more than the {WORKLOAD_IMAGES_MAX_BYTES} the "
                           "recipe takes")
    try:
        with tarfile.open(path) as t:
            members = {m.name[2:] if m.name.startswith("./") else m.name: m for m in t.getmembers() if m.isreg()}
            if "oci-layout" not in members or "index.json" not in members:
                raise K8sNodeError(f"--workload-images {path}: not an OCI image layout (no oci-layout or index.json "
                                   "at its top): k3s would name its images otherwise")
            f = t.extractfile(members["index.json"])
            raw = f.read() if f is not None else b""
    except tarfile.TarError as e:
        raise K8sNodeError(f"--workload-images {path}: not a tar ({e})") from None
    try:
        index = json.loads(raw)
    except ValueError:
        raise K8sNodeError(f"--workload-images {path}: its index.json is not JSON") from None
    entries = index.get("manifests") if isinstance(index, dict) else None
    if not isinstance(entries, list) or not entries:
        raise K8sNodeError(f"--workload-images {path}: its index.json lists no image")
    images: list[dict[str, str]] = []
    for e in entries:
        e = e if isinstance(e, dict) else {}
        notes = e.get("annotations")
        name = notes.get("io.containerd.image.name") if isinstance(notes, dict) else None
        digest = e.get("digest")
        if not isinstance(name, str) or not name:
            raise K8sNodeError(f"--workload-images {path}: an index.json entry without an io.containerd.image.name "
                               "annotation: k3s would import it under no name")
        if not isinstance(digest, str) or _WORKLOAD_DIGEST.fullmatch(digest) is None:
            raise K8sNodeError(f"--workload-images {path}: the entry {name!r} has no sha256 digest of 64 lowercase "
                               "hexadecimal characters")
        images.append({"name": name, "digest": digest})
    return images


def check_allowlist_argv(nri: Path, allowlist: Path) -> list[str]:
    """The plugin's own loader on the allowlist: ``occam-nri check-allowlist``
    prints ``ok <sha256 of the file>`` for a file it loads, and refuses
    (exit 1, the loader's reason on stderr) one it would refuse at start."""
    return [str(nri), "check-allowlist", str(allowlist)]


def _given_nri(a: argparse.Namespace, run: Callable[..., Any]) -> tuple[Path, Path | None, str, str | None]:
    """The NRI plugin and its allowlist the customer gives, checked: the
    plugin an x86-64 ELF held to :data:`OCCAM_NRI` before it is run,
    the allowlist at most :data:`ALLOWLIST_MAX_BYTES` and loaded by that very
    plugin (its ``check-allowlist`` mode, run here, never in the node), which
    must answer the file's own SHA-256. Returns both paths and both SHA-256
    values; without ``--allowlist`` (a node that pins a tenant policy key,
    checked by :func:`apply`), the allowlist's are ``None`` and the plugin is
    not run."""
    nri = Path(a.nri)
    allowlist = Path(a.allowlist) if a.allowlist else None
    if not nri.is_file():
        raise K8sNodeError(f"--nri {nri}: not a file")
    if allowlist is not None and not allowlist.is_file():
        raise K8sNodeError(f"--allowlist {allowlist}: not a file")
    _check_elf_x86_64(nri)
    # The pin before the plugin is run on this machine: an executable that is
    # not the SDK's is never started.
    nri_sha = check_pinned(nri, OCCAM_NRI)
    if allowlist is None:
        return nri, None, nri_sha, None
    size = allowlist.stat().st_size
    if size > ALLOWLIST_MAX_BYTES:
        raise K8sNodeError(f"--allowlist {allowlist}: {size} bytes, more than the plugin's {ALLOWLIST_MAX_BYTES}")
    al_sha = sha256_file(allowlist)
    try:
        p = run(check_allowlist_argv(nri, allowlist), env=None, capture_output=True, text=True,
                timeout=CHECK_ALLOWLIST_TIMEOUT)
    except subprocess.TimeoutExpired as e:
        raise K8sNodeError(f"--nri {nri}: check-allowlist did not answer within {CHECK_ALLOWLIST_TIMEOUT} s: "
                           "not an occam-nri that offers check-allowlist (an older one starts the plugin)") from e
    except OSError as e:
        raise K8sNodeError(f"--nri {nri}: not runnable here ({e}): build occam-nri for this machine's "
                           "linux/amd64 and give it the executable bit") from e
    if p.returncode != 0:
        why = " | ".join((p.stderr or "").strip().splitlines()[-5:]) or f"exit {p.returncode}"
        raise K8sNodeError(f"--allowlist {allowlist}: refused by the plugin's own loader: {why}")
    if (p.stdout or "") != f"ok {al_sha}\n":
        raise K8sNodeError(f"--allowlist {allowlist}: the plugin answered {(p.stdout or '').strip()!r}, not "
                           f"'ok {al_sha}': not the file it was given, or not occam-nri")
    return nri, allowlist, nri_sha, al_sha


def kernel_configs_argv(qcow2: Path) -> list[str]:
    return ["guestfish", "--ro", "-a", str(qcow2), "-i", "glob-expand", "/boot/config-*"]


def kernel_downloads_argv(qcow2: Path, paths: list[str], workdir: Path) -> list[str]:
    argv = ["guestfish", "--ro", "-a", str(qcow2), "-i"]
    for i, p in enumerate(paths):
        if i:
            argv.append(":")
        argv += ["download", p, str(workdir / f"kernel-config-{i}")]
    return argv


def parse_kernel_config(text: str) -> dict[str, str | None]:
    """:data:`KERNEL_OPTIONS` as a kernel's ``.config`` gives them: ``y``,
    ``m``, ``n`` for ``# CONFIG_X is not set``, the value as written for any
    other, ``None`` when the file does not name it."""
    out: dict[str, str | None] = dict.fromkeys(KERNEL_OPTIONS)
    for line in text.splitlines():
        line = line.strip()
        m = re.fullmatch(r"# (CONFIG_[A-Z0-9_]+) is not set", line)
        if m and m.group(1) in out:
            out[m.group(1)] = "n"
            continue
        name, sep, value = line.partition("=")
        if sep and name in out:
            out[name] = value
    return out


def read_kernel_configs(run: Callable[..., Any], qcow2: Path, workdir: Path, env: dict[str, str],
                        log: Callable[[str], None]) -> dict[str, dict[str, str | None]]:
    """Each ``/boot/config-*`` of the QCOW2, by its name, read by
    :func:`parse_kernel_config` (the kernel is the base's; recorded, never
    refused)."""
    listed = _run(run, kernel_configs_argv(qcow2), "kernel configuration", env=env)
    paths = sorted({ln.strip() for ln in listed.splitlines() if ln.strip().startswith("/boot/config-")})
    if not paths:
        log("kernel: no /boot/config-* in the QCOW2: its PCI hotplug is not recorded")
        return {}
    _run(run, kernel_downloads_argv(qcow2, paths, workdir), "kernel configuration", env=env)
    out: dict[str, dict[str, str | None]] = {}
    for i, p in enumerate(paths):
        f = workdir / f"kernel-config-{i}"
        if not f.is_file():
            raise K8sNodeError(f"kernel configuration: {p} listed, not read")
        opts = parse_kernel_config(f.read_text(encoding="utf-8", errors="replace"))
        name = p.rsplit("/", 1)[1]
        out[name] = opts
        if opts["CONFIG_HOTPLUG_PCI"] in ("y", "m"):
            log(f"WARNING: {name} has CONFIG_HOTPLUG_PCI={opts['CONFIG_HOTPLUG_PCI']}: PCI "
                "hotplug is in this kernel (the base's); recorded in the manifest, not refused")
        else:
            log(f"kernel: {name}, CONFIG_HOTPLUG_PCI={opts['CONFIG_HOTPLUG_PCI']}")
    return out


def manifest_path(out: Path) -> Path:
    return out.with_name(out.name + ".k8s-node.json")


def apply(a: argparse.Namespace, *, run: Callable[..., Any] = subprocess.run,
          fetch: Callable[[str, Path], None] = _urlopen_fetch,
          which: Callable[[str], str | None] = shutil.which,
          log: Callable[[str], None] = print) -> dict[str, Any]:
    """Apply the recipe to a copy of the base at ``a.out`` and write its
    manifest; :class:`K8sNodeError` on any refusal or failure, the output
    removed."""
    out = Path(a.out)
    if out.exists() or manifest_path(out).exists():
        raise K8sNodeError(f"{out} (or its manifest) already exists: the recipe writes a new file")
    signer = getattr(a, "policy_signer", None)
    min_epoch = getattr(a, "policy_min_epoch", 0)
    if not signer:
        # The pin is what authenticates the node's
        # join and network secrets; a node without one takes neither.
        raise K8sNodeError(POLICY_SIGNER_REQUIRED)
    dp_floor = getattr(a, "dp_snp_tcb_floor", None)
    policy_bytes = render_policy_env(signer, min_epoch, dp_floor)
    if dp_floor is None:
        log("WARNING: no --dp-snp-tcb-floor: the node's agent will hold the decision plane's signer evidence to no "
            "SEV-SNP TCB floor")
    if a.dry_run:
        nri = Path(a.nri or "<occam-nri>")
        allowlist = Path(a.allowlist) if a.allowlist else None
        files = recipe_files(Path(a.k3s or "<k3s>"), Path(a.k3s_images or "<k3s-airgap-images-amd64.tar>"),
                             Path(a.occam_k8s_wg or "<occam-k8s-wg>"),
                             Path(a.csi_provider) if a.csi_provider else CSI_PROVIDER_PLACEHOLDER, nri,
                             allowlist, Path("<k8s-policy.env>"),
                             driver=Path(a.csi_driver) if getattr(a, "csi_driver", None) else CSI_DRIVER_PLACEHOLDER,
                             workload_images=(Path(a.workload_images) if getattr(a, "workload_images", None)
                                              else None))
        tmp = Path("<workdir>")
        checks = [check_allowlist_argv(nri, allowlist)] if allowlist is not None else []
        for argv in (*checks, preflight_argv(out, tmp),
                     customize_argv(out, files, truncate_machine_id=False), readback_argv(out, tmp),
                     kernel_configs_argv(out)):
            log("+ " + " ".join(argv))
        log("(dry run: nothing fetched, copied or changed)")
        return {"dry_run": True}
    if not a.nri:
        raise K8sNodeError("--nri FILE is required: a node runs no container without the NRI plugin occam-nri, "
                           "the binary built reproducibly from the SDK's tag, held to the pin "
                           f"{OCCAM_NRI.sha256}")
    missing = [t for t in ("virt-customize", "guestfish") if which(t) is None]
    if missing:
        raise K8sNodeError(f"{', '.join(missing)} not found: install libguestfs-tools (Linux only)")
    for entry in occam_image_build_args()[1::2]:
        _check_app_secret(entry)
    if not a.occam_k8s_wg:
        raise K8sNodeError("--occam-k8s-wg FILE is required: the binary built reproducibly "
                           f"from the SDK's tag, held to the pin {OCCAM_K8S_WG.sha256}")
    wg = Path(a.occam_k8s_wg)
    check_pinned(wg, OCCAM_K8S_WG)
    if not a.csi_provider:
        raise K8sNodeError("--csi-provider FILE is required: the Secrets Store CSI provider occam, which "
                           "is built reproducibly from the SDK's tag, "
                           f"held to the pin {OCCAM_CSI_PROVIDER.sha256}")
    provider = Path(a.csi_provider)
    check_pinned(provider, OCCAM_CSI_PROVIDER)
    if not getattr(a, "csi_driver", None):
        raise K8sNodeError("--csi-driver FILE is required: the oCCAM node CSI driver secrets.occam.ovhcloud.com, "
                           "which is built reproducibly from the "
                           f"SDK's tag, held to the pin {OCCAM_CSI_DRIVER.sha256}")
    driver = Path(a.csi_driver)
    check_pinned(driver, OCCAM_CSI_DRIVER)
    workload = Path(a.workload_images) if getattr(a, "workload_images", None) else None
    workload_images = check_workload_images(workload) if workload is not None else None
    nri, allowlist, nri_sha, al_sha = _given_nri(a, run)
    if al_sha is not None:
        log(f"occam-nri check-allowlist: ok {al_sha[:16]}... (the plugin {nri_sha[:16]}..., its pin)")
    else:
        log(f"no root allowlist: the node pins policy key {signer} and enforces the allowlist the agent's "
            f"decision names; the plugin {nri_sha[:16]}..., its pin")
    base, want, reference = _base(a, fetch)
    k3s, images, k3s_src = _k3s_files(a, fetch)
    # The pin rendered into a directory of this run, removed at the
    # end whatever happens; uploaded, read back and hashed like every file.
    policy_dir = Path(tempfile.mkdtemp(prefix="occam-k8s-policy-"))
    policy_env = policy_dir / "k8s-policy.env"
    policy_env.write_bytes(policy_bytes)
    files = recipe_files(k3s, images, wg, provider, nri, allowlist, policy_env, driver=driver,
                         workload_images=workload)
    for f in files:
        if not f.source.is_file():
            shutil.rmtree(policy_dir, ignore_errors=True)
            raise K8sNodeError(f"{f.source}: missing from the SDK's package data (occam/_k8s_node)")
    # Each source hashed once, before the upload: the read-back is held to
    # these values, the k3s files' being their pins (a file swapped after its
    # check would be read back as another hash, never accepted).
    expected = {f.path: sha256_file(f.source) for f in files}
    for f, pin in zip(files[:PINNED_FILES], (K3S_BINARY, K3S_IMAGES, OCCAM_K8S_WG, OCCAM_CSI_PROVIDER, OCCAM_NRI,
                                             OCCAM_CSI_DRIVER), strict=True):
        if expected[f.path] != pin.sha256:
            shutil.rmtree(policy_dir, ignore_errors=True)
            raise K8sNodeError(f"{f.source}: changed since it was checked against its pin")
    if al_sha is not None and expected[ALLOWLIST_PATH] != al_sha:
        shutil.rmtree(policy_dir, ignore_errors=True)
        raise K8sNodeError(f"{allowlist}: changed since the plugin checked it")
    env = dict(os.environ, LIBGUESTFS_BACKEND="direct")
    out.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(base, out)
    try:
        got = sha256_file(out)
        if got != want:
            raise K8sNodeError(f"the base {base} has SHA-256 {got}, not {want}: refused before any modification")
        log(f"base {base} = {want[:16]}... ({'the reference base' if reference else 'yours'})")
        with tempfile.TemporaryDirectory(prefix="occam-k8s-node-") as tmp:
            work = Path(tmp)
            pf = run(preflight_argv(out, work), env=env, capture_output=True, text=True)
            refusals = parse_preflight(pf.stdout or "")
            if refusals:
                raise K8sNodeError("the base is refused: " + "; ".join(refusals))
            if pf.returncode != 0:
                raise K8sNodeError(f"preflight: guestfish exited {pf.returncode}: {(pf.stderr or '').strip()}")
            before = (work / "machine-id.before").read_bytes()
            truncate = before.strip() == b""
            log("preflight: the base has python3 and no k3s, rancher or recipe file")
            _run(run, customize_argv(out, files, truncate_machine_id=truncate), "virt-customize", env=env)
            log(f"virt-customize: {len(files)} files, the groups {NODE_GROUP} and {CSI_GROUP}, the .path enabled")
            rb = _run(run, readback_argv(out, work), "read back", env=env)
            answers = [ln.strip() for ln in rb.splitlines() if ln.strip()]
            problems, gid = check_readback(work, files, expected, machine_id_before=before,
                                           random_seed_answer=answers[-1] if answers else "")
            if problems:
                raise K8sNodeError("read back from the QCOW2: " + "; ".join(problems))
            csi_gid = group_gid(work, CSI_GROUP, [])
            log("read back: every file's bytes, mode and owner, the link, the groups, machine-id, random seed")
            kernels = read_kernel_configs(run, out, work, env, log)
        manifest = {
            "recipe": RECIPE,
            "sdk_version": SDK_VERSION,
            "base": {"sha256": want, "reference": reference, **({"url": BASE.url} if reference else {})},
            "output_sha256": sha256_file(out),
            "k3s": {
                "version": K3S_VERSION,
                "binary": {"url": K3S_BINARY.url, "sha256": K3S_BINARY.sha256, "size": K3S_BINARY.size,
                           "source": k3s_src[K3S_BINARY.name]},
                "images": {"url": K3S_IMAGES.url, "sha256": K3S_IMAGES.sha256, "size": K3S_IMAGES.size,
                           "source": k3s_src[K3S_IMAGES.name]},
            },
            "occam_k8s_wg": {"sha256": OCCAM_K8S_WG.sha256, "size": OCCAM_K8S_WG.size, "source": "given"},
            "occam_nri": {"sha256": OCCAM_NRI.sha256, "size": OCCAM_NRI.size, "source": "given",
                          "source_sha256": NODE_BINARY_SOURCES[OCCAM_NRI.name], "go": NODE_BINARIES_GO},
            "files": [{"path": f.path, "sha256": expected[f.path], "mode": f"{f.mode:04o}", "uid": 0, "gid": 0}
                      for f in files],
            "links": [{"link": link, "target": target} for link, target in ENABLE_LINKS],
            "nri": {"plugin_sha256": nri_sha, "allowlist_sha256": al_sha,
                    "check": "ok" if al_sha is not None else "no root allowlist: the agent's decision governs"},
            "kernel_configs": kernels,
            "group": {"name": NODE_GROUP, "gid": gid},
            "csi_group": {"name": CSI_GROUP, "gid": csi_gid},
            "csi_provider": {"path": CSI_PROVIDER_PATH, "sha256": OCCAM_CSI_PROVIDER.sha256,
                             "size": OCCAM_CSI_PROVIDER.size, "source": "given"},
            "csi_driver": {"path": CSI_DRIVER_PATH, "sha256": OCCAM_CSI_DRIVER.sha256,
                           "size": OCCAM_CSI_DRIVER.size, "source": "given", "name": CSI_DRIVER_NAME},
            "machine_id": "truncated" if truncate else "kept",
            "node_label": NODE_LABEL,
            "node_taint": NODE_TAINT,
            "occam_image_build_args": occam_image_build_args(),
            "policy": {"signer": signer, "min_epoch": min_epoch},
            "dp_snp_tcb_floor": dp_snp_tcb_line(dp_floor) or None,
            "workload_images": ({"path": WORKLOAD_IMAGES_PATH, "sha256": expected[WORKLOAD_IMAGES_PATH],
                                 "size": workload.stat().st_size, "images": workload_images}
                                if workload is not None else None),
        }
        manifest_path(out).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except BaseException:
        out.unlink(missing_ok=True)
        manifest_path(out).unlink(missing_ok=True)
        raise
    finally:
        shutil.rmtree(policy_dir, ignore_errors=True)
    log(f"wrote {out} and {manifest_path(out).name}")
    log(f"next: occam-image build --qcow2 {out} ... {' '.join(occam_image_build_args())}")
    return manifest


def _check_app_secret(entry: str) -> None:
    """The join secret's entry, held to the builder's own rule
    (``occam.image.check_app_secrets``, ``build.py`` ``parse_app_secrets``)."""
    from . import image  # noqa: PLC0415 - occam.image is heavy and loads the builder

    try:
        image.check_app_secrets([entry])
    except image.ImageError as e:
        raise K8sNodeError(f"--secret {entry}: {e}") from None


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=PROG, description="The k8s-node recipe: a confidential Kubernetes "
                                                      "node's files applied to a copy of a QCOW2.")
    sub = p.add_subparsers(dest="cmd", required=True)
    ap = sub.add_parser("apply", help="apply the recipe to a copy of the base")
    ap.add_argument("--out", required=True, help="the QCOW2 to write (must not exist)")
    ap.add_argument("--qcow2", help="a base of yours (default: the reference Ubuntu 24.04 base, downloaded)")
    ap.add_argument("--qcow2-sha256", help="the SHA-256 your base must have (required with --qcow2)")
    ap.add_argument("--k3s", help="a local k3s binary, held to the pin")
    ap.add_argument("--k3s-images", help="a local k3s-airgap-images-amd64.tar, held to the pin")
    ap.add_argument("--occam-k8s-wg", help="occam-k8s-wg as built reproducibly from the "
                    "SDK's tag, held to the pin (required but with --dry-run)")
    ap.add_argument("--nri", help="the NRI plugin occam-nri as built reproducibly from the "
                                  "SDK's tag, held to the pin (required)")
    ap.add_argument("--allowlist", help="the node's root allowlist (occam-k8s-allowlist/v1), checked by that plugin "
                                        "(optional: the allowlist the tenant signs governs a node)")
    ap.add_argument("--csi-provider", help="the Secrets Store CSI provider occam as "
                                          "built reproducibly "
                                          "from the SDK's tag, held to the pin (required but with --dry-run)")
    ap.add_argument("--csi-driver", help="the oCCAM node CSI driver secrets.occam.ovhcloud.com as "
                                        "built reproducibly "
                                        "from the SDK's tag, held to the pin (required but with --dry-run)")
    ap.add_argument("--workload-images", help="an OCI image layout archive of your own images, put in the node's "
                                             "measured root for k3s to import (optional; not pinned: held to its "
                                             "hash, recorded in the manifest)")
    ap.add_argument("--cache", default=str(DEFAULT_CACHE), help="where downloads are kept (default %(default)s)")
    ap.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    ap.add_argument("--policy-signer", help="pin the tenant's policy key by its RFC 7638 thumbprint (required): "
                                            "the node enforces the allowlist the tenant signs into the "
                                            "image's policy and takes its join and network secrets only "
                                            "signed by that key")
    ap.add_argument("--policy-min-epoch", type=int, default=0,
                    help="the lowest policy-set epoch the node accepts (default 0; the epoch in force is a good value)")
    ap.add_argument("--dp-snp-tcb-floor", metavar="BL,TEE,SNP,UCODE[,FMC]",
                    help="the node's floor for the decision plane's own SEV-SNP TCB, written in the "
                         "measured k8s-policy.env as OCCAM_DP_SNP_MIN_TCB: the agent holds the signer evidence it "
                         "verifies WireGuard peers with to it (optional; without it, no TCB floor, said)")
    sub.add_parser("pins", help="print the pinned files")
    return p


def main(argv: list[str] | None = None) -> int:
    try:
        a = _parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0) if isinstance(e.code, int) else 2
    if a.cmd == "pins":
        for pin in (K3S_BINARY, K3S_IMAGES, OCCAM_K8S_WG, OCCAM_CSI_PROVIDER, OCCAM_NRI, OCCAM_CSI_DRIVER, BASE):
            url = pin.url or "(built reproducibly from the SDK's source tag, released beside its wheel)"
            print(f"{pin.sha256}  {pin.name}  {pin.size if pin.size is not None else '-'}  {url}")
        return 0
    try:
        apply(a)
    except K8sNodeError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
