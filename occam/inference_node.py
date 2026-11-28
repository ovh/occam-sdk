"""The inference recipe: a confidential inference image's files applied to
the customer's QCOW2.

Confidential inference: a client's
prompts reach the VM encrypted end to end (Oblivious HTTP, RFC 9458) to an HPKE
key born in the gateway of an attested cVM; its local proxy
(``occam-ci-proxy``) verifies the VM before any byte leaves. This
recipe puts what serves them into the image, the k8s-node recipe's way
(:mod:`occam.k8s_node`): applied by ``virt-customize`` to a COPY of a base
QCOW2 (the reference Ubuntu 24.04 base pinned by SHA-256, the k8s-node
recipe's, or a base of the customer's own given with its
SHA-256, compared before any modification), each file read back and held to
its bytes, mode and owner, then the unchanged ``occam-image build``
(``build.py`` is not touched: no other image's id or measurement moves) with
the owner's weights volume (``--weights-image``, ``--weights-root-hash``)
and, for the CPU profile of development, ``--weights-cpu-dev``.

What it writes (the recipe's files, packaged in this SDK as
``occam/_inference_node/``):

- ``/usr/lib/occam-ci/occam-ci-gateway``, the gateway
  (``occam-ci-gateway``), given with ``--gateway`` and held to
  :data:`OCCAM_CI_GATEWAY`, the binary built reproducibly from the source
  commit the pin names (no download);
- ``/usr/lib/occam-ci/llama/``: llama.cpp's ``llama-server`` for development
  on a CPU (the CPU profile), from the release
  :data:`LLAMA_RELEASE`'s Ubuntu x64 archive pinned by SHA-256
  (:data:`LLAMA_TARBALL`), each file taken out of it held to its own pin
  (:data:`LLAMA_FILES`: the server, the five libraries it needs, the CPU
  backends it chooses from at start, the licence), every shared object found
  by the ``$ORIGIN`` run path the release builds with; and
  ``libgomp.so.1``, which those libraries need and the reference base lacks
  (its manifest of release-20261017, like release-20260926's, lists no
  ``libgomp1``), taken out of
  Ubuntu noble's own ``libgomp1`` package pinned by SHA-256
  (:data:`LIBGOMP_DEB`, the value noble-updates' signed index gives);
- ``occam-ci-server.service`` (the server on ``127.0.0.1:8000`` only, after
  and requiring the weights volume's ``occam-weights.service``, wanted by
  it, the mount checked before it starts, bound to ``occam-agent.service``,
  logs without content) and ``/etc/occam-ci/server.env`` (``--model``, the GGUF
  file on the weights volume; ``--model-alias``; ``--ctx-size``);
- ``occam-ci-gateway.service`` (after and wanted by the server, bound to the
  agent, in the group ``occam-ci``) and ``/etc/occam-ci/gateway.env``
  (``0.0.0.0:8130``, the upstream ``http://127.0.0.1:8000``, the agent's
  socket, ``--trusted-proxy``);
- the agent's drop-in ``50-occam-ci-socket.conf`` turning its workload socket
  on for the group ``occam-ci`` alone (never ``occamgrp``);
- the API keys the gateway checks itself:
  ``OCCAM_CI_API_KEYS`` in ``gateway.env`` (the list's copy, or ``off`` with
  ``--no-api-keys``, a public demonstration only),
  ``occam-ci-api-keys.service``, ``.path`` and
  ``/usr/lib/occam-ci/occam-ci-api-keys.sh`` (the list the agent claims, an
  application secret ``ci-api-keys``, copied root:occam-ci 0440 to
  ``/run/occam-ci/api-keys`` at the gateway's start and on every change), and
  the agent's drop-in ``51-occam-ci-api-keys.conf`` refreshing the secret
  hourly (left out with ``--no-api-keys``); the image is then built with
  ``--secret ci-api-keys=/run/occam/secrets/ci-api-keys`` and registered with
  the list (:mod:`occam.ci_api_keys`);
- the two links that start them: ``occam-weights.service.wants/`` and
  ``occam-ci-server.service.wants/``. Nothing is wanted by
  ``multi-user.target``: no model, no server; no server, no gateway.

Reproducible in its files and its manifest (``<out>.inference-node.json``, no
date), not in the QCOW2's bytes (``virt-customize`` writes ext4 times), as the
k8s-node recipe. Runs on Linux with ``libguestfs-tools`` and ``dpkg-deb``.

The GPU variant: ``apply --gpu``
writes the same gateway, its environment, the agent's drop-in and the two
links, and in place of llama.cpp **vLLM** on the GPUs:

- ``/usr/lib/occam-ci/vllm/``, a vLLM tree given with ``--vllm-tree`` (a tar
  archive whose ``bin/vllm`` starts the server), held to the SHA-256 given with
  ``--vllm-tree-sha256`` (as a base of the customer's own is), every member
  checked before it is written (no absolute or ``..`` name, no device, no hard
  link, no set-id bit, owner root, no path through a link of the tree) and read
  back member by member. The SDK pins no vLLM: the tree is the caller's;
- ``occam-ci-server.service`` from ``occam-ci-server-gpu.service`` (vLLM on
  ``127.0.0.1:8000``, ``VLLM_USE_V2_MODEL_RUNNER=0``, tensor parallel over the
  profile's GPU count, started after the weights volume and once the GPUs'
  ready state is set, its log without content) and its drop-in
  ``10-occam-gpu-devices.conf`` (one ``/dev/nvidiaN`` per GPU);
- ``/etc/occam-ci/vllm.env`` (the model directory, its alias, the context
  length, the tensor-parallel size read from ``--profile``).

The GPU variant runs on Linux with ``libguestfs-tools`` (no ``dpkg-deb``).

    python -m occam.inference_node apply --out inference.qcow2 --gateway occam-ci-gateway --model MODEL.gguf
        [--model-alias NAME] [--ctx-size N] [--trusted-proxy CIDR ...] [--qcow2 base.qcow2 --qcow2-sha256 HEX]
        [--llama-tarball FILE] [--libgomp-deb FILE] [--cache DIR] [--dry-run]
    python -m occam.inference_node apply --gpu --profile PROFILE --out inference.qcow2 --gateway occam-ci-gateway
        --vllm-tree vllm.tar --vllm-tree-sha256 HEX --model MODEL_DIR [--model-alias NAME] [--max-model-len N]
        [--trusted-proxy CIDR ...] --qcow2 base.qcow2 --qcow2-sha256 HEX [--dry-run]
    python -m occam.inference_node pins
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from . import __version__ as SDK_VERSION
from .errors import OccamError
from .k8s_node import BASE, Pin, _urlopen_fetch

PROG = "python -m occam.inference_node"
RECIPE = "occam-inference-node/1"


__all__ = [
    "InferenceNodeError",
    "apply",
    "apply_gpu",
    "main",
]


class InferenceNodeError(OccamError):
    """The recipe refused, or a step of it failed; the output is not left."""


# The gateway, built reproducibly from the source commit below
# (Rust 1.100.0, cargo build --release --locked -p occam-ci-gateway, the source,
# target and cargo directories remapped, sources from `git archive` of the
# commit) and given on the command line, held to its pin here. No URL: nothing
# serves it. CI_GATEWAY_SOURCES digests the git trees of the build's inputs at
# that commit (Cargo.toml, Cargo.lock, the gateway's crate and the shared
# crate); the source repository's build tool says whether the tree's are
# still the pin's.
# BEGIN ci gateway (written by build-ci-gateway.py --write, the source repository's build tool; never by hand)
CI_GATEWAY_COMMIT = "885f91fa74f1f1c19f69f629e0ab1113c17c202e"
CI_GATEWAY_SOURCES = "a7554074de586c094663fdbd59bdd192d0ea88b91894a300d0b357ff5c225665"
CI_GATEWAY_RUSTC = "rustc 1.100.0 (0ef1bc386 2026-11-09)"
OCCAM_CI_GATEWAY = Pin("occam-ci-gateway", "",
                       "4fdd56739c58a90549e31a484b7241377e11953b7b83a9990914aa08204e6006", 12228008)
# END ci gateway

#: llama.cpp's release build: b12774, the build llama.cpp's release v1.1.0
#: (its ``nightly-tag.txt``) names, the newest release that is not
#: a pre-release (every ``b<N>`` build is one). Its commit is the tag's on
#: GitHub (``git ls-remote``) and the one its libraries carry.
LLAMA_RELEASE = "b12774"
LLAMA_COMMIT = "171527522610996f5f0acf12334e185156ca8f44"
# The release's asset digest on GitHub, which the downloaded bytes hash to.
# llama.cpp publishes no
# signature: TLS to github.com is the only authentication of this value, which
# is why it is pinned here and a file given with --llama-tarball is held to it.
LLAMA_TARBALL = Pin("llama-b12774-bin-ubuntu-x64.tar.gz",
                    "https://github.com/ggml-org/llama.cpp/releases/download/b12774/llama-b12774-bin-ubuntu-x64.tar.gz",
                    "ab5837cca2317cfb7ecb5f85b550934e7355cd9df74cdde6e106581457034dbb", 23454685)
LLAMA_PREFIX = "llama-b12774/"


@dataclass(frozen=True)
class LlamaFile:
    """A file taken out of the llama.cpp archive: its name in the image (the
    name the dynamic linker asks for, a library's SONAME), the archive member
    it is read from (a symbolic link there is followed inside the archive),
    its SHA-256 and its mode."""

    name: str
    member: str
    sha256: str
    mode: int


# Each read from the pinned archive. The server needs
# libllama-server-impl.so, which needs the four others by SONAME (readelf -d;
# since llama.cpp 1.1.0 every SONAME ends .so.1, each a link in the archive to
# its .so.1.1.x file); every one carries RUNPATH $ORIGIN, so they are found
# beside it. ggml chooses at start among the CPU backends beside the
# executable (libggml-cpu-*.so), the best its processor runs: all are kept.
# libggml-rpc.so and the other programs of the archive are left out.
LLAMA_FILES: tuple[LlamaFile, ...] = (
    LlamaFile("llama-server", "llama-server", "2e383eede72501203426da5e447e11eedce0b405dce47a9a9bd9ba2e820645d1", 0o755),
    LlamaFile("libllama-server-impl.so", "libllama-server-impl.so",
              "f7cdfa1d3b27e910380cd1be4955aa4418ce3abfeab689563b8ca007a0e94d91", 0o644),
    LlamaFile("libllama-common.so.1", "libllama-common.so.1",
              "7c8ce0aec6c2e220ea7e9f40022e161f29858bf39ad9ef2bfaf81e05de42db86", 0o644),
    LlamaFile("libmtmd.so.1", "libmtmd.so.1", "3a536b3c07803784dce43d863a5de15e96bd25bbcd3a5ba3d3062516947fd3f2", 0o644),
    LlamaFile("libllama.so.1", "libllama.so.1", "c42270c52e5bf22757d57fccdab25a48b0c5af794daf459bc40420505a4a5586", 0o644),
    LlamaFile("libggml.so.1", "libggml.so.1", "405441c70127eb7fbf000ee9681a8ef9e4a540f151bed57d1475b8115b6b46d4", 0o644),
    LlamaFile("libggml-base.so.1", "libggml-base.so.1",
              "a2aecea90402312f8b5e591956aa6bbbebc6c43890e87e6fd52970e9876e018b", 0o644),
    *(LlamaFile(f"libggml-cpu-{v}.so", f"libggml-cpu-{v}.so", sha, 0o644) for v, sha in (
        ("alderlake", "94b78c44f27dc1378841f3a4deebc60205d9a3e0d7055e07442af7a3c2dfe7bc"),
        ("cannonlake", "422886d71f730337b226ace6056e9d41ab29d667ed69af35c01c1e47ee2aac15"),
        ("cascadelake", "bbad782c3661daac7be06e4ffeef86ed5d384cd9d9eca5f1f277cdb1ffdc5810"),
        ("cooperlake", "f80ff0453cb0dc80a77d383cc19ce0ba557c3886c93a0d41138159f6ed5a50f9"),
        ("haswell", "fea77dc6046a9483564676be2f0622c9e58be432a8dc180d371ba3fda030fdec"),
        ("icelake", "a714acc5a81fa7f396a6c35fd0fdecdc11e28012a773752299bebff4c4d93fa5"),
        ("ivybridge", "a3b2e2990d18d9e532a807ececf4ccc9cffa761c623583f091828a474f9c91f7"),
        ("piledriver", "776ed2a11eba03af8708711560b8712aee1ac670f2f1b8952682d696f2da1a14"),
        ("sandybridge", "ca05e67b6c72d5abcd162d5f79dd5bbe9067cdb1f198f264086ee7d040071f57"),
        ("sapphirerapids", "34e69226c148cd271593979cf8a08485ab7b01b8cd5b5b1baaefec852e1c2749"),
        ("skylakex", "6f842f0163648e85d2ea5bcbe4177a50149e7811b233570e942a88a40f328681"),
        ("sse42", "7771bb528a94f55f47083bf142eb4a5699bc3f2b581c288e9eaac62d13af55ae"),
        ("x64", "fdfd058929d6719bf21a1e8c111feda5ac4ff5596527e63645d6cd5dc8564599"),
        ("zen4", "02b022155d1c38aeeddca5ffa02b710c7f03b1a15ac886b499970352f781d3c3"),
    )),
    LlamaFile("LICENSE", "LICENSE", "94f29bbed6a22c35b992c5c6ebf0e7c92f13b836b90f36f461c9cf2f0f1d010d", 0o644),
)

# Ubuntu noble's libgomp1, the version of the base's own GCC runtime
# (libgcc-s1 and libstdc++6 14.2.0-4ubuntu2~24.04.1 in the reference base's
# manifest). The value is the one noble-updates' Packages index gives (the
# index is signed through the archive's InRelease), which the package's bytes
# hash to. Only its libgomp.so.1.0.0 is taken, by dpkg-deb on the machine that
# applies the recipe, held to LIBGOMP_SHA256.
LIBGOMP_DEB = Pin("libgomp1_14.2.0-4ubuntu2~24.04.1_amd64.deb",
                  "http://archive.ubuntu.com/ubuntu/pool/main/g/gcc-14/libgomp1_14.2.0-4ubuntu2~24.04.1_amd64.deb",
                  "e8a95ec58125b4933597f30ff56c2ae10edf90f287262e366d4b6edea3019144", 148062)
LIBGOMP_MEMBER = "usr/lib/x86_64-linux-gnu/libgomp.so.1.0.0"
LIBGOMP_SHA256 = "135f3c8f006d2fe5e68e51281c7974cb991a03de3bfb3593d68d174dfcf854d1"

CI_DIR = "/usr/lib/occam-ci"
LLAMA_DIR = CI_DIR + "/llama"
GATEWAY_PATH = CI_DIR + "/occam-ci-gateway"
ETC_DIR = "/etc/occam-ci"
GATEWAY_ENV = ETC_DIR + "/gateway.env"
SERVER_ENV = ETC_DIR + "/server.env"
UNIT_DIR = "/etc/systemd/system"
DROPIN_DIR = UNIT_DIR + "/occam-agent.service.d"
SERVER_UNIT = "occam-ci-server.service"
GATEWAY_UNIT = "occam-ci-gateway.service"
#: The weights volume's units and mount (the image builder's
#: ``WEIGHTS_UNIT_PATH``, ``WEIGHTS_MOUNT``; a test reads both).
WEIGHTS_UNIT = "occam-weights.service"
WEIGHTS_MOUNT = "/var/lib/occam-weights"
#: The API key list, an application secret the agent claims at
#: ``API_KEYS_SECRET_PATH`` and refreshes hourly
#: (``51-occam-ci-api-keys.conf``), copied for the gateway's group to
#: :data:`API_KEYS_COPY` (``occam-ci-api-keys.service``, ``.path`` and
#: ``occam-ci-api-keys.sh``). The gateway's ``api_keys::DEFAULT_PATH`` is
#: the copy's path (a test reads it).
API_KEYS_SECRET = "ci-api-keys"
API_KEYS_SECRET_PATH = "/run/occam/secrets/ci-api-keys"
API_KEYS_COPY = "/run/occam-ci/api-keys"
API_KEYS_UNIT = "occam-ci-api-keys.service"
API_KEYS_PATH_UNIT = "occam-ci-api-keys.path"
API_KEYS_SCRIPT = CI_DIR + "/occam-ci-api-keys.sh"
API_KEYS_DROPIN = "51-occam-ci-api-keys.conf"
#: The image's pin of the tenant's policy key, which
#: the agent holds the API key list to (``--policy-signer``), the drop-in that
#: reads it and gives the list's floor its directory on ``/data``.
POLICY_ENV = ETC_DIR + "/ci-policy.env"
POLICY_DROPIN = "52-occam-ci-policy.conf"
POLICY_SIGNER_KEY = "OCCAM_CI_POLICY_SIGNER"
POLICY_SIGNER_REQUIRED = (
    "--policy-signer THUMBPRINT is required with API keys: the agent takes the API key list only "
    "signed by the tenant key the image pins, so that the host cannot impose its own list. Give the RFC 7638 "
    "thumbprint of your tenant key (occam.tenant_signing.signer_thumbprint), the key occam-image register signs "
    "the list with; or --no-api-keys for a public demonstration")
_THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
CI_GROUP = "occam-ci"
GROUPADD = f"getent group {CI_GROUP} >/dev/null || groupadd --system {CI_GROUP}"
#: Where the gateway listens (the ingress's backend), and where the server
#: listens (the gateway's upstream, the loopback address only).
GATEWAY_LISTEN = "0.0.0.0:8130"
GATEWAY_PORT = 8130
SERVER_UPSTREAM = "http://127.0.0.1:8000"
ASSETS = Path(__file__).resolve().parent / "_inference_node"
DEFAULT_CACHE = Path.home() / ".cache" / "occam-ci"

#: (link, target): the server wanted by the weights volume's opener, the
#: gateway by the server.
ENABLE_LINKS = (
    (f"{UNIT_DIR}/{WEIGHTS_UNIT}.wants/{SERVER_UNIT}", f"{UNIT_DIR}/{SERVER_UNIT}"),
    (f"{UNIT_DIR}/{SERVER_UNIT}.wants/{GATEWAY_UNIT}", f"{UNIT_DIR}/{GATEWAY_UNIT}"),
)
#: The directories read back whole (``tar-out``).
READBACK_DIRS = (CI_DIR, ETC_DIR, UNIT_DIR)
#: The directories that hold the recipe's files and nothing else.
OWN_DIRS = (CI_DIR, ETC_DIR)
RANDOM_SEED = "/var/lib/systemd/random-seed"
MACHINE_ID = "/etc/machine-id"
_LIB = "/usr/lib/x86_64-linux-gnu"

#: What the base must have (True) or must not have (False) before the recipe:
#: ``(op, path, want, why[, optargs])``, as :data:`occam.k8s_node.PREFLIGHT`.
#: The libraries are those the pinned llama-server needs from the system
#: (``ldd``), each in the reference base's manifest of
#: release-20261017, as of release-20260926 (libssl3t64, libstdc++6,
#: libgcc-s1); cryptsetup and
#: veritysetup are the weights opener's (cryptsetup-bin there too).
PREFLIGHT = (
    ("is-file", "/usr/bin/mountpoint", True, "no /usr/bin/mountpoint: the server's unit checks the weights mount",
     ("followsymlinks:true",)),
    ("is-file", "/usr/sbin/cryptsetup", True, "no /usr/sbin/cryptsetup: the weights volume's opener",
     ("followsymlinks:true",)),
    ("is-file", "/usr/sbin/veritysetup", True, "no /usr/sbin/veritysetup: the weights volume's opener",
     ("followsymlinks:true",)),
    ("is-file", f"{_LIB}/libssl.so.3", True, "no libssl.so.3: llama-server needs it", ("followsymlinks:true",)),
    ("is-file", f"{_LIB}/libcrypto.so.3", True, "no libcrypto.so.3: llama-server needs it", ("followsymlinks:true",)),
    ("is-file", f"{_LIB}/libstdc++.so.6", True, "no libstdc++.so.6: llama-server needs it", ("followsymlinks:true",)),
    ("is-file", f"{_LIB}/libgcc_s.so.1", True, "no libgcc_s.so.1: llama-server needs it", ("followsymlinks:true",)),
    ("is-file", MACHINE_ID, True, "no /etc/machine-id: the base's is kept as it is, and there is none"),
    ("is-dir", CI_DIR, False, f"{CI_DIR} already there: the recipe was applied to this base already"),
    ("is-dir", ETC_DIR, False, f"{ETC_DIR} already there: the recipe was applied to this base already"),
    ("is-file", f"{UNIT_DIR}/{SERVER_UNIT}", False, f"{SERVER_UNIT} already there"),
    ("is-file", f"{UNIT_DIR}/{GATEWAY_UNIT}", False, f"{GATEWAY_UNIT} already there"),
    ("is-file", f"{UNIT_DIR}/{API_KEYS_UNIT}", False, f"{API_KEYS_UNIT} already there"),
    ("is-file", f"{UNIT_DIR}/{API_KEYS_PATH_UNIT}", False, f"{API_KEYS_PATH_UNIT} already there"),
    ("is-dir", f"{UNIT_DIR}/{WEIGHTS_UNIT}.wants", False, f"{WEIGHTS_UNIT}.wants already there"),
    ("is-dir", f"{UNIT_DIR}/{SERVER_UNIT}.wants", False, f"{SERVER_UNIT}.wants already there"),
    ("is-dir", DROPIN_DIR, False, "occam-agent.service.d already there: a drop-in the recipe did not write"),
)

_MODEL = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*\.gguf")
_ALIAS = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:-]{0,63}")
CTX_MIN, CTX_MAX, CTX_DEFAULT = 256, 32768, 2048
MAX_TRUSTED_PROXIES = 16


@dataclass(frozen=True)
class NodeFile:
    """One file the recipe writes: its path in the image, its local source,
    its mode (owner root:root) and the SHA-256 it must have (``None``: the
    source's own, a file the recipe rendered or packaged)."""

    path: str
    source: Path
    mode: int
    pin: str | None = None


# -- the inputs ------------------------------------------------------------------


def check_model(model: str) -> str:
    """The model's path inside the weights volume: relative, ``.gguf``, no
    component starting with a dot or a dash, letters, digits, ``._-`` only (the
    characters ``occam-image weights pack`` keeps and systemd expands as
    written), at most 255 characters."""
    if not isinstance(model, str) or len(model) > 255 or _MODEL.fullmatch(model) is None:
        raise InferenceNodeError(f"--model {model!r}: a .gguf file's path inside the weights volume, relative, "
                                 "letters, digits, '.', '_', '-' and '/' only, no component starting with '.' or '-'")
    return model


def check_alias(alias: str) -> str:
    if not isinstance(alias, str) or _ALIAS.fullmatch(alias) is None:
        raise InferenceNodeError(f"--model-alias {alias!r}: 1 to 64 letters, digits, '.', '_', ':' or '-', a letter "
                                 "or digit first")
    return alias


def check_ctx(ctx: int) -> int:
    if isinstance(ctx, bool) or not isinstance(ctx, int) or not CTX_MIN <= ctx <= CTX_MAX:
        raise InferenceNodeError(f"--ctx-size {ctx!r}: an integer from {CTX_MIN} to {CTX_MAX}")
    return ctx


def check_trusted_proxies(values: list[str]) -> list[str]:
    """Each an address or a CIDR block, written back in its network form
    (``192.0.2.1/32``), the gateway's ``Cidr::parse`` reads; at most
    :data:`MAX_TRUSTED_PROXIES`, none twice."""
    out: list[str] = []
    if len(values) > MAX_TRUSTED_PROXIES:
        raise InferenceNodeError(f"--trusted-proxy: at most {MAX_TRUSTED_PROXIES}")
    for v in values:
        try:
            net = ipaddress.ip_network(str(v).strip(), strict=False)
        except ValueError:
            raise InferenceNodeError(f"--trusted-proxy {v!r}: an address or a CIDR block") from None
        if str(net) in out:
            raise InferenceNodeError(f"--trusted-proxy {v!r}: given twice")
        out.append(str(net))
    return out


def _render(name: str, defaults: list[str], values: list[str]) -> bytes:
    """The packaged ``name`` with its last ``len(defaults)`` lines, which must
    be ``defaults``, replaced by ``values``."""
    text = (ASSETS / name).read_bytes().decode("utf-8")
    tail = "\n" + "\n".join(defaults) + "\n"
    if not text.endswith(tail):
        raise InferenceNodeError(f"occam/_inference_node/{name} does not end with its default lines")
    return (text[: -len(tail)] + "\n" + "\n".join(values) + "\n").encode("utf-8")


def render_gateway_env(trusted_proxies: list[str], *, api_keys: bool = True) -> bytes:
    """``/etc/occam-ci/gateway.env``: the packaged file, its last two lines
    the API key list (:data:`API_KEYS_COPY`, or ``off`` when
    ``api_keys`` is false) and the trusted proxies
    (:func:`check_trusted_proxies`)."""
    proxies = check_trusted_proxies(trusted_proxies)
    keys = API_KEYS_COPY if api_keys else "off"
    return _render("gateway.env", [f"OCCAM_CI_API_KEYS={API_KEYS_COPY}", "OCCAM_CI_TRUSTED_PROXIES="],
                   [f"OCCAM_CI_API_KEYS={keys}", f"OCCAM_CI_TRUSTED_PROXIES={','.join(proxies)}"])


def render_policy_env(signer: str) -> bytes:
    """``/etc/occam-ci/ci-policy.env``: the packaged file, its last line the
    pinned thumbprint. :class:`InferenceNodeError` for a signer
    that is not an RFC 7638 thumbprint, before anything is written."""
    if not isinstance(signer, str) or _THUMBPRINT.fullmatch(signer) is None:
        raise InferenceNodeError(f"--policy-signer {signer!r}: an RFC 7638 thumbprint, 43 base64url characters "
                                 "(occam.tenant_signing.signer_thumbprint of your tenant key)")
    return _render("ci-policy.env", [f"{POLICY_SIGNER_KEY}="], [f"{POLICY_SIGNER_KEY}={signer}"])


def render_server_env(model: str, alias: str, ctx: int) -> bytes:
    """``/etc/occam-ci/server.env``: the model's absolute path on the weights
    mount, its alias and the context size."""
    model, alias, ctx = check_model(model), check_alias(alias), check_ctx(ctx)
    return _render("server.env", ["OCCAM_CI_MODEL=", "OCCAM_CI_MODEL_ALIAS=", f"OCCAM_CI_CTX_SIZE={CTX_DEFAULT}"],
                   [f"OCCAM_CI_MODEL={WEIGHTS_MOUNT}/{model}", f"OCCAM_CI_MODEL_ALIAS={alias}",
                    f"OCCAM_CI_CTX_SIZE={ctx}"])


def default_alias(model: str) -> str:
    """The model file's name without ``.gguf``, cut to an alias's 64."""
    stem = model.rsplit("/", 1)[-1][: -len(".gguf")]
    alias = re.sub(r"[^A-Za-z0-9._:-]", "-", stem)[:64]
    return alias if _ALIAS.fullmatch(alias) else "model"


# -- the pinned files ------------------------------------------------------------


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def check_pinned(path: Path, pin: Pin, flag: str) -> str:
    """``path``'s SHA-256 when it is ``pin``'s file, else
    :class:`InferenceNodeError` naming the option, the value expected and the
    value read."""
    path = Path(path)
    if not path.is_file():
        raise InferenceNodeError(f"{flag} {path}: not a file")
    if pin.size is not None and path.stat().st_size != pin.size:
        raise InferenceNodeError(f"{flag} {path}: {path.stat().st_size} bytes, the pin {pin.size}: not the pinned file")
    got = sha256_file(path)
    if got != pin.sha256:
        raise InferenceNodeError(f"{flag} {path}: SHA-256 {got}, the pin {pin.sha256}: not the pinned file")
    return got


def fetch_pinned(pin: Pin, cache: Path, flag: str, *, fetch: Callable[[str, Path], None]) -> Path:
    """``pin``'s file in ``cache``, downloaded when absent and checked either
    way; a download that is not the pin is removed."""
    cache.mkdir(parents=True, exist_ok=True)
    dest = cache / pin.name
    if dest.exists():
        check_pinned(dest, pin, flag)
        return dest
    part = cache / (pin.name + ".part")
    fetch(pin.url, part)
    try:
        check_pinned(part, pin, flag)
    except InferenceNodeError:
        part.unlink(missing_ok=True)
        raise
    os.replace(part, dest)
    return dest


def check_gateway(path: Path) -> str:
    """The gateway given with ``--gateway``: an x86-64 ELF, then
    :data:`OCCAM_CI_GATEWAY`'s bytes."""
    path = Path(path)
    if not path.is_file():
        raise InferenceNodeError(f"--gateway {path}: not a file")
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1 \
            or int.from_bytes(head[18:20], "little") != 0x3E:
        raise InferenceNodeError(f"--gateway {path}: not a 64-bit little-endian x86-64 ELF (the gateway is "
                                 "a Linux binary, built reproducibly from the pinned commit)")
    return check_pinned(path, OCCAM_CI_GATEWAY, "--gateway")


def extract_llama(tarball: Path, dest: Path) -> dict[str, Path]:
    """Each of :data:`LLAMA_FILES` taken out of the pinned archive into
    ``dest`` under its name, a symbolic link followed inside the archive's
    directory (at most four hops), each held to its own SHA-256: a member
    missing, a link leaving the directory or a byte that is not the pin's
    refuses the archive."""
    out: dict[str, Path] = {}
    try:
        with tarfile.open(tarball, "r:gz") as t:
            members = {m.name: m for m in t.getmembers()}
            for f in LLAMA_FILES:
                name = LLAMA_PREFIX + f.member
                for _ in range(5):
                    m = members.get(name)
                    if m is None or not m.issym():
                        break
                    target = m.linkname
                    if "/" in target or target in ("", ".", ".."):
                        raise InferenceNodeError(f"{tarball}: {name} links to {target!r}, outside its directory")
                    name = LLAMA_PREFIX + target
                if m is None or not m.isreg():
                    raise InferenceNodeError(f"{tarball}: no regular file for {f.member} (read {name})")
                fh = t.extractfile(m)
                data = fh.read() if fh is not None else b""
                got = hashlib.sha256(data).hexdigest()
                if got != f.sha256:
                    raise InferenceNodeError(f"{tarball}: {f.member} has SHA-256 {got}, the pin {f.sha256}")
                (dest / f.name).write_bytes(data)
                out[f.name] = dest / f.name
    except (tarfile.TarError, OSError, EOFError) as e:
        raise InferenceNodeError(f"{tarball}: not the llama.cpp archive ({e})") from None
    return out


def extract_libgomp(run: Callable[..., Any], deb: Path, workdir: Path) -> Path:
    """``libgomp.so.1.0.0`` of the pinned package, by ``dpkg-deb -x`` on this
    machine (the package's data is zstd-compressed), held to
    :data:`LIBGOMP_SHA256`, copied as ``workdir/libgomp.so.1`` (its SONAME)."""
    tree = workdir / "libgomp1"
    tree.mkdir()
    _run(run, ["dpkg-deb", "-x", str(deb), str(tree)], "dpkg-deb")
    so = tree / LIBGOMP_MEMBER
    if not so.is_file():
        raise InferenceNodeError(f"{deb}: no {LIBGOMP_MEMBER} in the package")
    got = sha256_file(so)
    if got != LIBGOMP_SHA256:
        raise InferenceNodeError(f"{deb}: {LIBGOMP_MEMBER} has SHA-256 {got}, the pin {LIBGOMP_SHA256}")
    dest = workdir / "libgomp.so.1"
    shutil.copyfile(so, dest)
    return dest


# -- the recipe -------------------------------------------------------------------


def recipe_files(gateway: Path, llama: dict[str, Path], libgomp: Path, gateway_env: Path,
                 server_env: Path, *, api_keys: bool = True,
                 policy_env: Path | None = None) -> tuple[NodeFile, ...]:
    """Every file the recipe writes, in the order it uploads them: the
    gateway, llama.cpp's files, libgomp, the two rendered environment files,
    then the packaged units, script and drop-ins (the API key list's copy always,
    the agent's refresh of the list only when ``api_keys``, and then the
    tenant key's pin ``policy_env``, :func:`render_policy_env`'s, and the
    drop-in that reads it). ``llama``: the files
    :func:`extract_llama` wrote, by name."""
    if api_keys and policy_env is None:
        raise InferenceNodeError(POLICY_SIGNER_REQUIRED)
    return (
        NodeFile(GATEWAY_PATH, Path(gateway), 0o755, OCCAM_CI_GATEWAY.sha256),
        *(NodeFile(f"{LLAMA_DIR}/{f.name}", Path(llama[f.name]), f.mode, f.sha256) for f in LLAMA_FILES),
        NodeFile(f"{LLAMA_DIR}/libgomp.so.1", Path(libgomp), 0o644, LIBGOMP_SHA256),
        NodeFile(GATEWAY_ENV, Path(gateway_env), 0o644),
        NodeFile(SERVER_ENV, Path(server_env), 0o644),
        NodeFile(f"{UNIT_DIR}/{SERVER_UNIT}", ASSETS / SERVER_UNIT, 0o644),
        NodeFile(f"{UNIT_DIR}/{GATEWAY_UNIT}", ASSETS / GATEWAY_UNIT, 0o644),
        NodeFile(API_KEYS_SCRIPT, ASSETS / "occam-ci-api-keys.sh", 0o755),
        NodeFile(f"{UNIT_DIR}/{API_KEYS_UNIT}", ASSETS / API_KEYS_UNIT, 0o644),
        NodeFile(f"{UNIT_DIR}/{API_KEYS_PATH_UNIT}", ASSETS / API_KEYS_PATH_UNIT, 0o644),
        NodeFile(f"{DROPIN_DIR}/50-occam-ci-socket.conf", ASSETS / "50-occam-ci-socket.conf", 0o644),
        *((NodeFile(f"{DROPIN_DIR}/{API_KEYS_DROPIN}", ASSETS / API_KEYS_DROPIN, 0o644),
           NodeFile(POLICY_ENV, Path(policy_env), 0o644),
           NodeFile(f"{DROPIN_DIR}/{POLICY_DROPIN}", ASSETS / POLICY_DROPIN, 0o644)) if api_keys else ()),
    )


def preflight_argv(qcow2: Path, workdir: Path, questions: tuple = PREFLIGHT) -> list[str]:
    argv = ["guestfish", "--ro", "-a", str(qcow2), "-i"]
    for op, path, *rest in questions:
        argv += [op, path, *(rest[2] if len(rest) > 2 else ()), ":"]
    argv += ["download", MACHINE_ID, str(workdir / "machine-id.before")]
    return argv


def parse_preflight(stdout: str, questions: tuple = PREFLIGHT) -> list[str]:
    """The refusals the preflight's answers give (one ``true``/``false`` line
    per question, in order)."""
    answers = [ln.strip() for ln in stdout.splitlines() if ln.strip() in ("true", "false")]
    if len(answers) < len(questions):
        return [f"the preflight answered {len(answers)} of {len(questions)} questions"]
    return [q[3] for q, got in zip(questions, answers) if (got == "true") != q[2]]


def customize_argv(qcow2: Path, files: tuple[NodeFile, ...], *, truncate_machine_id: bool,
                   extra_dirs: tuple[str, ...] = ()) -> list[str]:
    """``virt-customize``'s command line: the group, the directories, each
    file uploaded then given its mode, the owners, the two links, the random
    seed removed."""
    argv = ["virt-customize", "-a", str(qcow2), "--no-network", "--run-command", GROUPADD]
    dirs: list[str] = []
    for p in [f.path for f in files] + [link for link, _ in ENABLE_LINKS]:
        d = p.rsplit("/", 1)[0]
        if d not in dirs:
            dirs.append(d)
    dirs += [d for d in extra_dirs if d not in dirs]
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
    out: dict[str, tuple[tarfile.TarInfo, bytes | None]] = {}
    for i, d in enumerate(READBACK_DIRS):
        p = workdir / f"readback-{i}.tar"
        if not p.is_file():
            raise InferenceNodeError(f"read back: no archive of {d}")
        with tarfile.open(p) as t:
            for m in t.getmembers():
                name = m.name[2:] if m.name.startswith("./") else m.name
                name = name.strip("/")
                full = d if name in ("", ".") else f"{d}/{name}"
                fh = t.extractfile(m) if m.isreg() else None
                out[full] = (m, fh.read() if fh is not None else None)
    return out


def check_readback(workdir: Path, files: tuple[NodeFile, ...], expected: dict[str, str], *,
                   machine_id_before: bytes, random_seed_answer: str, own_dirs: tuple[str, ...] = OWN_DIRS,
                   tree: dict[str, tuple] | None = None) -> tuple[list[str], int | None]:
    """The problems of the read-back (each naming its path), and the group's
    id as read. ``expected``: each file's SHA-256 by its path in the image.
    ``tree`` (the GPU variant): the vLLM tree's listing
    (:func:`check_vllm_tree`), compared member by member under
    :data:`VLLM_DIR`, nothing more and nothing less."""
    problems: list[str] = []
    entries = _tar_entries(workdir)
    if tree is not None:
        problems += _tree_problems(entries, tree)
    for f in files:
        got = entries.get(f.path)
        if got is None:
            problems.append(f"{f.path}: not in the QCOW2")
            continue
        m, data = got
        if not m.isreg() or data is None:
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
    parents = {p.rsplit("/", i)[0] for p in sent for i in range(1, p.count("/"))}
    for d in own_dirs:
        for path, (m, _) in entries.items():
            if m.isdir() and path in parents:
                continue
            if tree is not None and (path == VLLM_DIR or path.startswith(VLLM_DIR + "/")):
                continue
            if path.startswith(d + "/") and path not in sent:
                problems.append(f"{path}: in {d}, not sent by the recipe")
    wants = {link.rsplit("/", 1)[0] for link, _ in ENABLE_LINKS}
    for path, (m, _) in entries.items():
        if path.rsplit("/", 1)[0] in wants and path not in {link for link, _ in ENABLE_LINKS}:
            problems.append(f"{path}: in {path.rsplit('/', 1)[0]}, not linked by the recipe")
    group = (workdir / "group").read_text(encoding="utf-8", errors="replace") if (workdir / "group").is_file() else ""
    lines = [ln for ln in group.splitlines() if ln.startswith(f"{CI_GROUP}:")]
    gid = None
    if len(lines) != 1:
        problems.append(f"/etc/group: {len(lines)} lines for {CI_GROUP}, not one")
    else:
        parts = lines[0].split(":")
        gid = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
        if gid is None:
            problems.append(f"/etc/group: {CI_GROUP} has no numeric id")
    after = workdir / "machine-id.after"
    if not after.is_file() or after.read_bytes() != machine_id_before:
        problems.append(f"{MACHINE_ID}: not the base's (every boot of the image would share virt-customize's)")
    if random_seed_answer != "false":
        problems.append(f"{RANDOM_SEED}: left in the QCOW2 (answered {random_seed_answer!r})")
    return problems, gid


def _run(run: Callable[..., Any], argv: list[str], what: str, *, env: dict[str, str] | None = None) -> str:
    p = run(argv, env=env, capture_output=True, text=True)
    if p.returncode != 0:
        tail = (p.stderr or p.stdout or "").strip().splitlines()[-5:]
        raise InferenceNodeError(f"{what}: {argv[0]} exited {p.returncode}: " + " | ".join(tail))
    return p.stdout or ""


def _base(a: argparse.Namespace, fetch: Callable[[str, Path], None]) -> tuple[Path, str, bool]:
    if a.qcow2 is not None:
        if not a.qcow2_sha256:
            raise InferenceNodeError("--qcow2 needs --qcow2-sha256: a base of yours is held to the SHA-256 you give, "
                                     "compared before any modification")
        want = a.qcow2_sha256.lower()
        if re.fullmatch(r"[0-9a-f]{64}", want) is None:
            raise InferenceNodeError(f"--qcow2-sha256 {a.qcow2_sha256!r}: 64 hexadecimal characters")
        if not Path(a.qcow2).is_file():
            raise InferenceNodeError(f"--qcow2 {a.qcow2}: not a file")
        return Path(a.qcow2), want, False
    if a.qcow2_sha256:
        raise InferenceNodeError("--qcow2-sha256 without --qcow2: the reference base has its own pin")
    return fetch_pinned(BASE, Path(a.cache), "the reference base", fetch=fetch), BASE.sha256, True


def manifest_path(out: Path) -> Path:
    return out.with_name(out.name + ".inference-node.json")


def occam_image_build_hint(out: Path, *, api_keys: bool = True) -> str:
    keys = (f" --secret {API_KEYS_SECRET}={API_KEYS_SECRET_PATH} (then occam-image register --secret-value "
            f"{API_KEYS_SECRET}=<the list of python -m occam.ci_api_keys>)" if api_keys else
            " (no API key checked: --no-api-keys)")
    return (f"occam-image build --qcow2 {out} --weights-image <weights.img> --weights-root-hash <its root hash>"
            f"{keys} ... (and --weights-cpu-dev --key-mode whole --acknowledge-operator-access on a SEV-SNP profile without GPU)")


def apply(a: argparse.Namespace, *, run: Callable[..., Any] = subprocess.run,
          fetch: Callable[[str, Path], None] = _urlopen_fetch,
          which: Callable[[str], str | None] = shutil.which,
          log: Callable[[str], None] = print) -> dict[str, Any]:
    """Apply the recipe to a copy of the base at ``a.out`` and write its
    manifest; :class:`InferenceNodeError` on any refusal or failure, the
    output removed. With ``a.gpu``, the GPU variant (:func:`apply_gpu`)."""
    if getattr(a, "gpu", False):
        return apply_gpu(a, run=run, which=which, log=log)
    for flag, value in (("--profile", getattr(a, "profile", None)), ("--vllm-tree", getattr(a, "vllm_tree", None)),
                        ("--vllm-tree-sha256", getattr(a, "vllm_tree_sha256", None)),
                        ("--max-model-len", getattr(a, "max_model_len", MAX_MODEL_LEN_DEFAULT)
                         != MAX_MODEL_LEN_DEFAULT)):
        if value:
            raise InferenceNodeError(f"{flag} is the GPU recipe's (--gpu)")
    out = Path(a.out)
    if out.exists() or manifest_path(out).exists():
        raise InferenceNodeError(f"{out} (or its manifest) already exists: the recipe writes a new file")
    model = check_model(a.model)
    alias = check_alias(a.model_alias) if a.model_alias else default_alias(model)
    ctx = check_ctx(a.ctx_size)
    proxies = check_trusted_proxies(list(a.trusted_proxy or []))
    api_keys = not getattr(a, "no_api_keys", False)
    signer = getattr(a, "policy_signer", None)
    if api_keys and not signer:
        raise InferenceNodeError(POLICY_SIGNER_REQUIRED)
    if not api_keys and signer:
        raise InferenceNodeError("--policy-signer with --no-api-keys: the pin holds the API key list, and there is none")
    policy_bytes = render_policy_env(signer) if api_keys else None
    gateway_bytes = render_gateway_env(proxies, api_keys=api_keys)
    server_bytes = render_server_env(model, alias, ctx)
    if a.dry_run:
        placeholder = {f.name: Path(f"<{f.name}>") for f in LLAMA_FILES}
        files = recipe_files(Path(a.gateway or "<occam-ci-gateway>"), placeholder, Path("<libgomp.so.1>"),
                             Path("<gateway.env>"), Path("<server.env>"), api_keys=api_keys,
                             policy_env=Path("<ci-policy.env>") if api_keys else None)
        tmp = Path("<workdir>")
        for argv in (["dpkg-deb", "-x", "<libgomp1.deb>", "<workdir>/libgomp1"], preflight_argv(out, tmp),
                     customize_argv(out, files, truncate_machine_id=False), readback_argv(out, tmp)):
            log("+ " + " ".join(argv))
        log("(dry run: nothing fetched, copied or changed)")
        return {"dry_run": True}
    if not a.gateway:
        raise InferenceNodeError("--gateway FILE is required: the gateway built reproducibly from the source "
                                 f"commit {CI_GATEWAY_COMMIT[:12]}, held to the pin {OCCAM_CI_GATEWAY.sha256}")
    missing = [t for t in ("virt-customize", "guestfish", "dpkg-deb") if which(t) is None]
    if missing:
        raise InferenceNodeError(f"{', '.join(missing)} not found: install libguestfs-tools (Linux only) and dpkg")
    gateway = Path(a.gateway)
    check_gateway(gateway)
    sources = {}
    if a.llama_tarball:
        check_pinned(Path(a.llama_tarball), LLAMA_TARBALL, "--llama-tarball")
        tarball, sources["llama"] = Path(a.llama_tarball), "given"
    else:
        tarball, sources["llama"] = fetch_pinned(LLAMA_TARBALL, Path(a.cache), "llama.cpp", fetch=fetch), "downloaded"
    if a.libgomp_deb:
        check_pinned(Path(a.libgomp_deb), LIBGOMP_DEB, "--libgomp-deb")
        deb, sources["libgomp"] = Path(a.libgomp_deb), "given"
    else:
        deb, sources["libgomp"] = fetch_pinned(LIBGOMP_DEB, Path(a.cache), "libgomp1", fetch=fetch), "downloaded"
    base, want, reference = _base(a, fetch)
    with tempfile.TemporaryDirectory(prefix="occam-inference-node-") as stage_dir:
        stage = Path(stage_dir)
        (stage / "llama").mkdir()
        llama = extract_llama(tarball, stage / "llama")
        libgomp = extract_libgomp(run, deb, stage)
        (stage / "gateway.env").write_bytes(gateway_bytes)
        (stage / "server.env").write_bytes(server_bytes)
        if policy_bytes is not None:
            (stage / "ci-policy.env").write_bytes(policy_bytes)
        files = recipe_files(gateway, llama, libgomp, stage / "gateway.env", stage / "server.env", api_keys=api_keys,
                             policy_env=stage / "ci-policy.env" if api_keys else None)
        for f in files:
            if not f.source.is_file():
                raise InferenceNodeError(f"{f.source}: missing from the SDK's package data (occam/_inference_node)")
        # Each source hashed once, before the upload; a pinned file held to its
        # pin again (one swapped after its check is refused, never uploaded).
        expected = {f.path: sha256_file(f.source) for f in files}
        for f in files:
            if f.pin is not None and expected[f.path] != f.pin:
                raise InferenceNodeError(f"{f.source}: changed since it was checked against its pin")
        env = dict(os.environ, LIBGUESTFS_BACKEND="direct")
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base, out)
        try:
            got = sha256_file(out)
            if got != want:
                raise InferenceNodeError(f"the base {base} has SHA-256 {got}, not {want}: refused before any "
                                         "modification")
            log(f"base {base} = {want[:16]}... ({'the reference base' if reference else 'yours'})")
            work = stage / "work"
            work.mkdir()
            pf = run(preflight_argv(out, work), env=env, capture_output=True, text=True)
            refusals = parse_preflight(pf.stdout or "")
            if refusals:
                raise InferenceNodeError("the base is refused: " + "; ".join(refusals))
            if pf.returncode != 0:
                raise InferenceNodeError(f"preflight: guestfish exited {pf.returncode}: {(pf.stderr or '').strip()}")
            before = (work / "machine-id.before").read_bytes()
            truncate = before.strip() == b""
            log("preflight: the base has the libraries llama-server needs, cryptsetup, and no recipe file")
            _run(run, customize_argv(out, files, truncate_machine_id=truncate), "virt-customize", env=env)
            log(f"virt-customize: {len(files)} files, the group {CI_GROUP}, the two links")
            rb = _run(run, readback_argv(out, work), "read back", env=env)
            answers = [ln.strip() for ln in rb.splitlines() if ln.strip()]
            problems, gid = check_readback(work, files, expected, machine_id_before=before,
                                           random_seed_answer=answers[-1] if answers else "")
            if problems:
                raise InferenceNodeError("read back from the QCOW2: " + "; ".join(problems))
            log("read back: every file's bytes, mode and owner, the links, the group, machine-id, random seed")
            manifest = {
                "recipe": RECIPE,
                "sdk_version": SDK_VERSION,
                "base": {"sha256": want, "reference": reference, **({"url": BASE.url} if reference else {})},
                "output_sha256": sha256_file(out),
                "gateway": {"path": GATEWAY_PATH, "sha256": OCCAM_CI_GATEWAY.sha256, "size": OCCAM_CI_GATEWAY.size,
                            "commit": CI_GATEWAY_COMMIT, "sources": CI_GATEWAY_SOURCES, "rustc": CI_GATEWAY_RUSTC,
                            "source": "given", "listen": GATEWAY_LISTEN, "trusted_proxies": proxies,
                            "api_keys": ({"required": True, "list": API_KEYS_COPY, "secret": API_KEYS_SECRET,
                                          "secret_path": API_KEYS_SECRET_PATH, "refresh_secs": 3600,
                                          "signed_by": signer}
                                         if api_keys else {"required": False})},
                "server": {"name": "llama-server", "release": LLAMA_RELEASE, "commit": LLAMA_COMMIT,
                           "archive": {"url": LLAMA_TARBALL.url, "sha256": LLAMA_TARBALL.sha256,
                                       "size": LLAMA_TARBALL.size, "source": sources["llama"]},
                           "libgomp": {"package": LIBGOMP_DEB.name, "url": LIBGOMP_DEB.url,
                                       "sha256": LIBGOMP_DEB.sha256, "so_sha256": LIBGOMP_SHA256,
                                       "source": sources["libgomp"]},
                           "upstream": SERVER_UPSTREAM,
                           "model": f"{WEIGHTS_MOUNT}/{model}", "alias": alias, "ctx_size": ctx},
                "files": [{"path": f.path, "sha256": expected[f.path], "mode": f"{f.mode:04o}", "uid": 0, "gid": 0}
                          for f in files],
                "links": [{"link": link, "target": target} for link, target in ENABLE_LINKS],
                "group": {"name": CI_GROUP, "gid": gid},
                "machine_id": "truncated" if truncate else "kept",
                "occam_image_build": {"requires": ["--weights-image", "--weights-root-hash",
                                                   *([f"--secret {API_KEYS_SECRET}={API_KEYS_SECRET_PATH}"]
                                                     if api_keys else [])],
                                      "cpu_development": ["--weights-cpu-dev", "--key-mode whole", "--acknowledge-operator-access"]},
                **({"occam_image_register": {"requires": [f"--secret-value {API_KEYS_SECRET}=<the list, "
                                                          "python -m occam.ci_api_keys>"]}} if api_keys else {}),
            }
            manifest_path(out).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except BaseException:
            out.unlink(missing_ok=True)
            manifest_path(out).unlink(missing_ok=True)
            raise
    log(f"wrote {out} and {manifest_path(out).name}")
    log("next: " + occam_image_build_hint(out, api_keys=api_keys))
    return manifest


# -- the GPU variant -----------------------------------------------------------

RECIPE_GPU = "occam-inference-node-gpu/1"
#: Where the vLLM tree is written, and the program the server's unit starts.
VLLM_DIR = CI_DIR + "/vllm"
VLLM_ENTRY_REL = "bin/vllm"
VLLM_ENV = ETC_DIR + "/vllm.env"
#: The packaged unit installed as :data:`SERVER_UNIT`: the gateway's unit and
#: the ``.wants`` links name the server by that name, CPU or GPU.
SERVER_GPU_SOURCE = "occam-ci-server-gpu.service"
SERVER_DROPIN_DIR = f"{UNIT_DIR}/{SERVER_UNIT}.d"
#: The oneshot that makes the CUDA unified memory nodes as root before the
#: server starts (its DeviceAllow= paths are resolved at its start).
CUDA_NODES_UNIT = "occam-ci-cuda-nodes.service"
GPU_DEVICES_DROPIN = SERVER_DROPIN_DIR + "/10-occam-gpu-devices.conf"
#: The ready-state helper's answer (the builder's GPU_READY_UNIT,
#: ``RuntimeDirectory=occam-gpu-ready``; the agent's gpu_ready.rs RESULT).
GPU_READY_RESULT = "/run/occam-gpu-ready/result"
OWN_DIRS_GPU = (CI_DIR, ETC_DIR, SERVER_DROPIN_DIR)
MAX_MODEL_LEN_MIN, MAX_MODEL_LEN_MAX, MAX_MODEL_LEN_DEFAULT = 256, 262144, 32768
#: At most this many members in a vLLM tree (a vLLM 0.29 environment holds
#: tens of thousands of files; this bounds a hostile archive, not a real one).
VLLM_TREE_MAX_MEMBERS = 400000
GPU_MAX = 16
_MODEL_DIR = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*(/[A-Za-z0-9_][A-Za-z0-9._-]*)*")
_ABS_PATH = re.compile(r"/[A-Za-z0-9._+-]+(/[A-Za-z0-9._+-]+)*")

#: What a GPU base must have (True) or must not have (False): the NVIDIA
#: driver the preparation TD installed (the builder refuses a GPU image
#: without it too), what the server's unit runs
#: before vLLM, the weights opener's tools, and no file of the recipe. The
#: interpreter the tree's ``bin/vllm`` names, when outside the tree, is asked
#: after these (:func:`gpu_preflight`).
PREFLIGHT_GPU = (
    ("is-file", "/usr/bin/mountpoint", True, "no /usr/bin/mountpoint: the server's unit checks the weights mount",
     ("followsymlinks:true",)),
    ("is-file", "/usr/bin/grep", True, "no /usr/bin/grep: the server's unit reads the GPUs' ready state with it",
     ("followsymlinks:true",)),
    ("is-file", "/usr/sbin/cryptsetup", True, "no /usr/sbin/cryptsetup: the weights volume's opener",
     ("followsymlinks:true",)),
    ("is-file", "/usr/sbin/veritysetup", True, "no /usr/sbin/veritysetup: the weights volume's opener",
     ("followsymlinks:true",)),
    ("is-file", "/usr/bin/nvidia-smi", True, "no /usr/bin/nvidia-smi: the base carries no NVIDIA driver (install "
     "NVIDIA's data-center driver in your base first)", ("followsymlinks:true",)),
    ("is-file", "/usr/bin/nvidia-modprobe", True, "no /usr/bin/nvidia-modprobe: the server's unit makes the CUDA "
     "unified memory device nodes with it", ("followsymlinks:true",)),
    ("is-file", f"{_LIB}/libcuda.so.1", True, "no libcuda.so.1: CUDA's driver library, which vLLM loads",
     ("followsymlinks:true",)),
    ("is-file", MACHINE_ID, True, "no /etc/machine-id: the base's is kept as it is, and there is none"),
    ("is-dir", CI_DIR, False, f"{CI_DIR} already there: the recipe was applied to this base already"),
    ("is-dir", ETC_DIR, False, f"{ETC_DIR} already there: the recipe was applied to this base already"),
    ("is-file", f"{UNIT_DIR}/{SERVER_UNIT}", False, f"{SERVER_UNIT} already there"),
    ("is-file", f"{UNIT_DIR}/{GATEWAY_UNIT}", False, f"{GATEWAY_UNIT} already there"),
    ("is-dir", SERVER_DROPIN_DIR, False, f"{SERVER_UNIT}.d already there"),
    ("is-file", f"{UNIT_DIR}/{CUDA_NODES_UNIT}", False, f"{CUDA_NODES_UNIT} already there"),
    ("is-dir", f"{UNIT_DIR}/{WEIGHTS_UNIT}.wants", False, f"{WEIGHTS_UNIT}.wants already there"),
    ("is-dir", f"{UNIT_DIR}/{SERVER_UNIT}.wants", False, f"{SERVER_UNIT}.wants already there"),
    PREFLIGHT[-1],  # the agent's drop-in directory, as the CPU recipe asks it
)


def check_model_dir(model: str) -> str:
    """vLLM's model, a directory of the weights volume in Hugging Face's
    layout: relative, letters, digits, ``._-`` and ``/``, no component
    starting with a dot or a dash, at most 255 characters."""
    if not isinstance(model, str) or len(model) > 255 or _MODEL_DIR.fullmatch(model) is None:
        raise InferenceNodeError(f"--model {model!r}: the model's directory inside the weights volume, relative, "
                                 "letters, digits, '.', '_', '-' and '/' only, no component starting with '.' or '-'")
    return model


def check_max_model_len(n: int) -> int:
    if isinstance(n, bool) or not isinstance(n, int) or not MAX_MODEL_LEN_MIN <= n <= MAX_MODEL_LEN_MAX:
        raise InferenceNodeError(f"--max-model-len {n!r}: an integer from {MAX_MODEL_LEN_MIN} to {MAX_MODEL_LEN_MAX}")
    return n


def gpu_count_of_profile(ref: str) -> tuple[str, int]:
    """The launch profile's name and GPU count, by the image builder's own
    reading (:func:`occam.image.read_profile`, ``profile_gpu``): the tensor
    parallel size is the count the image is built and launched with, never a
    second number. A profile without GPUs is refused."""
    from . import image  # the builder is loaded only for the GPU variant
    try:
        p = image.read_profile(ref)
        gpu = image.profile_gpu(p)
    except image.ImageError as e:
        raise InferenceNodeError(f"--profile {ref}: {e}") from None
    if gpu is None:
        raise InferenceNodeError(f"--profile {ref}: the profile {p['name']} has no GPU: the GPU recipe serves on the "
                                 "image's GPUs (use the CPU recipe without --gpu)")
    count = gpu["count"]
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= GPU_MAX:
        raise InferenceNodeError(f"--profile {ref}: GPU count {count!r}, not 1 to {GPU_MAX}")
    return p["name"], count


def render_vllm_env(model: str, alias: str, max_len: int, tensor_parallel: int) -> bytes:
    """``/etc/occam-ci/vllm.env``: the model's directory on the weights mount,
    its alias, the context length and the tensor-parallel size."""
    model, alias, max_len = check_model_dir(model), check_alias(alias), check_max_model_len(max_len)
    if isinstance(tensor_parallel, bool) or not isinstance(tensor_parallel, int) or not 1 <= tensor_parallel <= GPU_MAX:
        raise InferenceNodeError(f"tensor parallel {tensor_parallel!r}: 1 to {GPU_MAX}")
    return _render("vllm.env", ["OCCAM_CI_MODEL=", "OCCAM_CI_MODEL_ALIAS=",
                                f"OCCAM_CI_MAX_MODEL_LEN={MAX_MODEL_LEN_DEFAULT}", "OCCAM_CI_TENSOR_PARALLEL="],
                   [f"OCCAM_CI_MODEL={WEIGHTS_MOUNT}/{model}", f"OCCAM_CI_MODEL_ALIAS={alias}",
                    f"OCCAM_CI_MAX_MODEL_LEN={max_len}", f"OCCAM_CI_TENSOR_PARALLEL={tensor_parallel}"])


def render_gpu_devices_dropin(count: int) -> bytes:
    """``occam-ci-server.service.d/10-occam-gpu-devices.conf``: one
    ``/dev/nvidiaN`` per GPU of the profile, beside the unit's control and
    unified memory nodes; no other device."""
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= GPU_MAX:
        raise InferenceNodeError(f"GPU count {count!r}: 1 to {GPU_MAX}")
    lines = ["# Written by occam.inference_node apply --gpu: the GPUs of the launch profile, one",
             "# device node each, for vLLM. Measured with the image.", "[Service]"]
    lines += [f"DeviceAllow=/dev/nvidia{i} rw" for i in range(count)]
    return ("\n".join(lines) + "\n").encode("ascii")


def _member_name(raw: str) -> str | None:
    """A tar member's name relative to the tree: ``None`` for the tree's own
    directory (``.``), else the name without ``./`` or a trailing ``/``;
    :class:`InferenceNodeError` for an absolute name, ``..``, an empty or a
    ``.`` component, a backslash or a control character."""
    name = raw[2:] if raw.startswith("./") else raw
    name = name.rstrip("/")
    if name in ("", "."):
        return None
    parts = name.split("/")
    if raw.startswith("/") or "\\" in name or any(ord(c) < 0x20 or c == "\x7f" for c in name) \
            or any(p in ("", ".", "..") for p in parts):
        raise InferenceNodeError(f"--vllm-tree: member {raw!r}: not a plain relative name (absolute, '..', an empty "
                                 "component, a backslash or a control character)")
    return name


def check_vllm_tree(path: Path, want: str) -> tuple[dict[str, tuple], bool, str | None]:
    """The vLLM tree given with ``--vllm-tree``, held to the SHA-256 given with
    ``--vllm-tree-sha256``, then read member by member before anything is
    written: regular files, directories and symbolic links only (no device, no
    FIFO, no hard link), owner 0:0, no set-id or sticky bit, nothing writable
    by others, no name twice, no member under a link of the tree, no relative
    link leaving the tree, at most :data:`VLLM_TREE_MAX_MEMBERS` members, and
    an executable ``bin/vllm`` whose interpreter (a ``#!`` line) is found.

    Returns the listing (``{name: (kind, mode, uid, gid, sha256 or link
    target)}``, kind ``f``, ``d`` or ``l``), whether the archive is gzip, and
    the interpreter outside the tree the base must have (``None`` when
    ``bin/vllm`` is an ELF or its interpreter is in the tree)."""
    path = Path(path)
    if not path.is_file():
        raise InferenceNodeError(f"--vllm-tree {path}: not a file")
    want = (want or "").lower()
    if re.fullmatch(r"[0-9a-f]{64}", want) is None:
        raise InferenceNodeError(f"--vllm-tree-sha256 {want!r}: 64 hexadecimal characters")
    got = sha256_file(path)
    if got != want:
        raise InferenceNodeError(f"--vllm-tree {path}: SHA-256 {got}, not {want}: not the tree you named")
    with open(path, "rb") as f:
        gz = f.read(2) == b"\x1f\x8b"
    listing: dict[str, tuple] = {}
    links: set[str] = set()
    head = b""
    try:
        with tarfile.open(path, "r:gz" if gz else "r:") as t:
            for m in t:
                name = _member_name(m.name)
                if name is None:
                    if not m.isdir():
                        raise InferenceNodeError(f"--vllm-tree: the tree's own entry {m.name!r} is not a directory")
                    continue
                if len(listing) >= VLLM_TREE_MAX_MEMBERS:
                    raise InferenceNodeError(f"--vllm-tree: more than {VLLM_TREE_MAX_MEMBERS} members")
                if name in listing:
                    raise InferenceNodeError(f"--vllm-tree: {name} twice in the archive")
                parts = name.split("/")
                for i in range(1, len(parts)):
                    if "/".join(parts[:i]) in links:
                        raise InferenceNodeError(f"--vllm-tree: {name} is under the link {'/'.join(parts[:i])}")
                if len(parts) > 1 and listing.get("/".join(parts[:-1]), ("",))[0] != "d":
                    raise InferenceNodeError(f"--vllm-tree: {name} comes before its directory "
                                             f"{'/'.join(parts[:-1])} (archive the tree with `tar -C DIR -cf FILE .`)")
                if (m.uid, m.gid) != (0, 0):
                    raise InferenceNodeError(f"--vllm-tree: {name} is owned by {m.uid}:{m.gid}, not 0:0")
                mode = m.mode & 0o7777
                if mode & 0o7000:
                    raise InferenceNodeError(f"--vllm-tree: {name} has mode {mode:04o}: no set-id or sticky bit")
                if m.isreg():
                    if mode & 0o002:
                        raise InferenceNodeError(f"--vllm-tree: {name} is writable by others ({mode:04o})")
                    fh = t.extractfile(m)
                    h = hashlib.sha256()
                    first = True
                    for chunk in iter(lambda: fh.read(1 << 20), b"") if fh is not None else ():
                        if first and name == VLLM_ENTRY_REL:
                            head = chunk[:256]
                        first = False
                        h.update(chunk)
                    listing[name] = ("f", mode, 0, 0, h.hexdigest())
                elif m.isdir():
                    if mode & 0o002:
                        raise InferenceNodeError(f"--vllm-tree: {name} is writable by others ({mode:04o})")
                    listing[name] = ("d", mode, 0, 0, "")
                elif m.issym():
                    target = m.linkname
                    if not target or "\0" in target:
                        raise InferenceNodeError(f"--vllm-tree: {name} links to nothing")
                    if not target.startswith("/"):
                        resolved = os.path.normpath(os.path.join(os.path.dirname(name) or ".", target))
                        resolved = resolved.replace("\\", "/")
                        if resolved == ".." or resolved.startswith("../"):
                            raise InferenceNodeError(f"--vllm-tree: {name} links to {target!r}, outside the tree")
                    links.add(name)
                    listing[name] = ("l", mode, 0, 0, target)
                else:
                    raise InferenceNodeError(f"--vllm-tree: {name} is not a regular file, a directory or a symbolic "
                                             "link (a device, a FIFO or a hard link)")
    except (tarfile.TarError, OSError, EOFError) as e:
        raise InferenceNodeError(f"--vllm-tree {path}: not a tar archive ({e})") from None
    entry = listing.get(VLLM_ENTRY_REL)
    if entry is None or entry[0] != "f" or not entry[1] & 0o111:
        raise InferenceNodeError(f"--vllm-tree: no executable {VLLM_ENTRY_REL}: the server's unit starts "
                                 f"{VLLM_DIR}/{VLLM_ENTRY_REL}")
    return listing, gz, _interpreter(listing, head)


def _interpreter(listing: dict[str, tuple], head: bytes) -> str | None:
    """The interpreter ``bin/vllm`` needs outside the tree, or ``None``: an
    ELF needs none here (its libraries are vLLM's own business), a ``#!`` line's
    program is followed through the tree's links (at most 8) to a regular
    executable file of the tree or to an absolute path outside it."""
    if head.startswith(b"\x7fELF"):
        return None
    if not head.startswith(b"#!"):
        raise InferenceNodeError(f"--vllm-tree: {VLLM_ENTRY_REL} is neither an ELF nor a '#!' script")
    words = head[2:].split(b"\n", 1)[0].split()
    if not words:
        raise InferenceNodeError(f"--vllm-tree: {VLLM_ENTRY_REL}'s '#!' line names no program")
    target = words[0].decode("utf-8", "replace")
    for _ in range(9):
        if _ABS_PATH.fullmatch(target) is None:
            raise InferenceNodeError(f"--vllm-tree: {VLLM_ENTRY_REL}'s interpreter {target!r} is not a plain "
                                     "absolute path")
        if not target.startswith(VLLM_DIR + "/"):
            return target
        rel = target[len(VLLM_DIR) + 1:]
        node = listing.get(rel)
        if node is None:
            raise InferenceNodeError(f"--vllm-tree: {VLLM_ENTRY_REL}'s interpreter {target} is not in the tree")
        if node[0] == "f":
            if not node[1] & 0o111:
                raise InferenceNodeError(f"--vllm-tree: {VLLM_ENTRY_REL}'s interpreter {target} is not executable")
            return None
        if node[0] == "d":
            raise InferenceNodeError(f"--vllm-tree: {VLLM_ENTRY_REL}'s interpreter {target} is a directory")
        link = node[4]
        target = link if link.startswith("/") else os.path.normpath(
            os.path.join(VLLM_DIR, os.path.dirname(rel), link)).replace("\\", "/")
    raise InferenceNodeError(f"--vllm-tree: {VLLM_ENTRY_REL}'s interpreter: more than 8 links")


def tree_digest(listing: dict[str, tuple]) -> str:
    """One SHA-256 of the tree as it must be in the image (each member's
    name, kind, mode, owner and content or target), for the manifest."""
    doc = json.dumps([[k, *listing[k]] for k in sorted(listing)], separators=(",", ":"))
    return hashlib.sha256(doc.encode("utf-8")).hexdigest()


def _tree_problems(entries: dict[str, tuple[tarfile.TarInfo, bytes | None]], tree: dict[str, tuple]) -> list[str]:
    problems: list[str] = []
    top = entries.get(VLLM_DIR)
    if top is None or not top[0].isdir():
        return [f"{VLLM_DIR}: not a directory in the QCOW2"]
    for rel, (kind, mode, uid, gid, val) in sorted(tree.items()):
        full = f"{VLLM_DIR}/{rel}"
        got = entries.get(full)
        if got is None:
            problems.append(f"{full}: not in the QCOW2")
            continue
        m, data = got
        k = "f" if m.isreg() else "d" if m.isdir() else "l" if m.issym() else "?"
        if k != kind:
            problems.append(f"{full}: kind {k}, not {kind}")
            continue
        if kind == "f" and (data is None or hashlib.sha256(data).hexdigest() != val):
            problems.append(f"{full}: not the bytes of the tree")
        if kind == "l" and m.linkname != val:
            problems.append(f"{full}: links to {m.linkname}, not {val}")
        if kind != "l" and m.mode & 0o7777 != mode:
            problems.append(f"{full}: mode {m.mode & 0o7777:04o}, not {mode:04o}")
        if (m.uid, m.gid) != (uid, gid):
            problems.append(f"{full}: owner {m.uid}:{m.gid}, not {uid}:{gid}")
    for full in sorted(entries):
        if full.startswith(VLLM_DIR + "/") and full[len(VLLM_DIR) + 1:] not in tree:
            problems.append(f"{full}: in {VLLM_DIR}, not in the tree")
    return problems


def gpu_preflight(interpreter: str | None) -> tuple:
    """:data:`PREFLIGHT_GPU`, then the tree's interpreter outside the tree."""
    if interpreter is None:
        return PREFLIGHT_GPU
    return (*PREFLIGHT_GPU, ("is-file", interpreter, True, f"no {interpreter}: the interpreter {VLLM_ENTRY_REL} of "
                             "the vLLM tree names", ("followsymlinks:true",)))


def recipe_files_gpu(gateway: Path, gateway_env: Path, vllm_env: Path, devices: Path) -> tuple[NodeFile, ...]:
    """Every file the GPU variant uploads (the vLLM tree is written apart, by
    :func:`tar_in_argv`): the gateway, the two rendered environment files, the
    server's unit (``occam-ci-server-gpu.service`` installed as
    ``occam-ci-server.service``) and its devices drop-in, the CUDA nodes'
    oneshot it requires, the gateway's unit, the agent's drop-in."""
    return (
        NodeFile(GATEWAY_PATH, Path(gateway), 0o755, OCCAM_CI_GATEWAY.sha256),
        NodeFile(GATEWAY_ENV, Path(gateway_env), 0o644),
        NodeFile(VLLM_ENV, Path(vllm_env), 0o644),
        NodeFile(f"{UNIT_DIR}/{SERVER_UNIT}", ASSETS / SERVER_GPU_SOURCE, 0o644),
        NodeFile(GPU_DEVICES_DROPIN, Path(devices), 0o644),
        NodeFile(f"{UNIT_DIR}/{CUDA_NODES_UNIT}", ASSETS / CUDA_NODES_UNIT, 0o644),
        NodeFile(f"{UNIT_DIR}/{GATEWAY_UNIT}", ASSETS / GATEWAY_UNIT, 0o644),
        NodeFile(f"{DROPIN_DIR}/50-occam-ci-socket.conf", ASSETS / "50-occam-ci-socket.conf", 0o644),
    )


def tar_in_argv(qcow2: Path, tree: Path, gz: bool) -> list[str]:
    """``guestfish`` (read-write, the one write the recipe makes outside
    ``virt-customize``): the checked archive extracted into :data:`VLLM_DIR`,
    which ``virt-customize`` made empty. libguestfs extracts as root inside its
    appliance, the members' numeric owners kept (all 0:0, checked)."""
    return ["guestfish", "-a", str(qcow2), "-i", "tar-in", str(tree), VLLM_DIR, *(["compress:gzip"] if gz else [])]


def occam_image_build_hint_gpu(out: Path, profile: str) -> str:
    return (f"occam-image build --qcow2 {out} --profile {profile} --weights-image <weights.img> "
            "--weights-root-hash <its root hash> ... (the owner's sealed volume, no --weights-cpu-dev)")


def apply_gpu(a: argparse.Namespace, *, run: Callable[..., Any] = subprocess.run,
              which: Callable[[str], str | None] = shutil.which,
              log: Callable[[str], None] = print) -> dict[str, Any]:
    """The GPU variant: the gateway and vLLM applied to a copy of the
    customer's prepared GPU base, its manifest written;
    :class:`InferenceNodeError` on any refusal or failure, the output
    removed."""
    out = Path(a.out)
    if out.exists() or manifest_path(out).exists():
        raise InferenceNodeError(f"{out} (or its manifest) already exists: the recipe writes a new file")
    for flag, value in (("--ctx-size", a.ctx_size != CTX_DEFAULT), ("--llama-tarball", a.llama_tarball),
                        ("--libgomp-deb", a.libgomp_deb)):
        if value:
            raise InferenceNodeError(f"{flag} is the CPU recipe's: vLLM on the GPUs takes --max-model-len")
    if not a.profile:
        raise InferenceNodeError("--gpu needs --profile: the launch profile the image is built with, whose GPU count "
                                 "is vLLM's tensor-parallel size")
    if not a.qcow2:
        raise InferenceNodeError("--gpu needs --qcow2 and --qcow2-sha256: a base prepared with the NVIDIA driver "
                                 "(nvidia-smi, nvidia-modprobe, libcuda.so.1); the reference base has none")
    model = check_model_dir(a.model)
    alias = check_alias(a.model_alias) if a.model_alias else check_alias(
        re.sub(r"[^A-Za-z0-9._:-]", "-", model.rsplit("/", 1)[-1])[:64])
    max_len = check_max_model_len(a.max_model_len)
    proxies = check_trusted_proxies(list(a.trusted_proxy or []))
    profile, count = gpu_count_of_profile(a.profile)
    gateway_bytes = render_gateway_env(proxies)
    vllm_bytes = render_vllm_env(model, alias, max_len, count)
    devices_bytes = render_gpu_devices_dropin(count)
    if a.dry_run:
        files = recipe_files_gpu(Path(a.gateway or "<occam-ci-gateway>"), Path("<gateway.env>"),
                                 Path("<vllm.env>"), Path("<10-occam-gpu-devices.conf>"))
        tmp = Path("<workdir>")
        for argv in (preflight_argv(out, tmp, gpu_preflight("<the tree's interpreter>")),
                     customize_argv(out, files, truncate_machine_id=False, extra_dirs=(VLLM_DIR,)),
                     tar_in_argv(out, Path(a.vllm_tree or "<vllm tree>"), False), readback_argv(out, tmp)):
            log("+ " + " ".join(argv))
        log(f"(dry run: nothing copied or changed; profile {profile}, {count} GPU, tensor parallel {count})")
        return {"dry_run": True}
    if not a.gateway:
        raise InferenceNodeError("--gateway FILE is required: the gateway built reproducibly from the source "
                                 f"commit {CI_GATEWAY_COMMIT[:12]}, held to the pin {OCCAM_CI_GATEWAY.sha256}")
    if not a.vllm_tree or not a.vllm_tree_sha256:
        raise InferenceNodeError("--gpu needs --vllm-tree FILE and --vllm-tree-sha256 HEX: the vLLM tree, held to "
                                 "the SHA-256 you give (the SDK pins no vLLM: the tree is yours)")
    missing = [t for t in ("virt-customize", "guestfish") if which(t) is None]
    if missing:
        raise InferenceNodeError(f"{', '.join(missing)} not found: install libguestfs-tools (Linux only)")
    gateway = Path(a.gateway)
    check_gateway(gateway)
    tree_path = Path(a.vllm_tree)
    listing, gz, interpreter = check_vllm_tree(tree_path, a.vllm_tree_sha256)
    tree_sha = a.vllm_tree_sha256.lower()
    log(f"vLLM tree {tree_path} = {tree_sha[:16]}...: {len(listing)} members checked"
        + (f", its interpreter {interpreter} asked of the base" if interpreter else ""))
    base, want, _ = _base(a, lambda url, dest: None)
    questions = gpu_preflight(interpreter)
    with tempfile.TemporaryDirectory(prefix="occam-inference-node-gpu-") as stage_dir:
        stage = Path(stage_dir)
        (stage / "gateway.env").write_bytes(gateway_bytes)
        (stage / "vllm.env").write_bytes(vllm_bytes)
        (stage / "10-occam-gpu-devices.conf").write_bytes(devices_bytes)
        files = recipe_files_gpu(gateway, stage / "gateway.env", stage / "vllm.env",
                                 stage / "10-occam-gpu-devices.conf")
        for f in files:
            if not f.source.is_file():
                raise InferenceNodeError(f"{f.source}: missing from the SDK's package data (occam/_inference_node)")
        expected = {f.path: sha256_file(f.source) for f in files}
        for f in files:
            if f.pin is not None and expected[f.path] != f.pin:
                raise InferenceNodeError(f"{f.source}: changed since it was checked against its pin")
        env = dict(os.environ, LIBGUESTFS_BACKEND="direct")
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(base, out)
        try:
            base_got = sha256_file(out)
            if base_got != want:
                raise InferenceNodeError(f"the base {base} has SHA-256 {base_got}, not {want}: refused before any "
                                         "modification")
            log(f"base {base} = {want[:16]}... (yours, prepared with the NVIDIA driver)")
            work = stage / "work"
            work.mkdir()
            pf = run(preflight_argv(out, work, questions), env=env, capture_output=True, text=True)
            refusals = parse_preflight(pf.stdout or "", questions)
            if refusals:
                raise InferenceNodeError("the base is refused: " + "; ".join(refusals))
            if pf.returncode != 0:
                raise InferenceNodeError(f"preflight: guestfish exited {pf.returncode}: {(pf.stderr or '').strip()}")
            before = (work / "machine-id.before").read_bytes()
            truncate = before.strip() == b""
            log("preflight: the base has the NVIDIA driver, nvidia-modprobe, CUDA's library, cryptsetup, the "
                "tree's interpreter, and no recipe file")
            _run(run, customize_argv(out, files, truncate_machine_id=truncate, extra_dirs=(VLLM_DIR,)),
                 "virt-customize", env=env)
            log(f"virt-customize: {len(files)} files, the group {CI_GROUP}, the two links")
            # The tree checked again just before it is written: a file
            # swapped after its check is refused, never extracted.
            if sha256_file(tree_path) != tree_sha:
                raise InferenceNodeError(f"{tree_path}: changed since it was checked")
            _run(run, tar_in_argv(out, tree_path, gz), "tar-in", env=env)
            log(f"guestfish tar-in: the vLLM tree into {VLLM_DIR}")
            rb = _run(run, readback_argv(out, work), "read back", env=env)
            answers = [ln.strip() for ln in rb.splitlines() if ln.strip()]
            problems, gid = check_readback(work, files, expected, machine_id_before=before,
                                           random_seed_answer=answers[-1] if answers else "",
                                           own_dirs=OWN_DIRS_GPU, tree=listing)
            if problems:
                raise InferenceNodeError("read back from the QCOW2: " + "; ".join(problems[:20])
                                         + (f"; and {len(problems) - 20} more" if len(problems) > 20 else ""))
            log("read back: every file's and every tree member's bytes, mode and owner, the links, the group, "
                "machine-id, random seed")
            manifest = {
                "recipe": RECIPE_GPU,
                "sdk_version": SDK_VERSION,
                "base": {"sha256": want, "reference": False},
                "output_sha256": sha256_file(out),
                "profile": {"name": profile, "gpu_count": count},
                "gateway": {"path": GATEWAY_PATH, "sha256": OCCAM_CI_GATEWAY.sha256, "size": OCCAM_CI_GATEWAY.size,
                            "commit": CI_GATEWAY_COMMIT, "sources": CI_GATEWAY_SOURCES, "rustc": CI_GATEWAY_RUSTC,
                            "source": "given", "listen": GATEWAY_LISTEN, "trusted_proxies": proxies},
                "server": {"name": "vllm", "path": f"{VLLM_DIR}/{VLLM_ENTRY_REL}",
                           "tree": {"sha256": tree_sha, "members": len(listing), "digest": tree_digest(listing),
                                    "interpreter": interpreter, "pinned_by_sdk": False},
                           "upstream": SERVER_UPSTREAM, "model": f"{WEIGHTS_MOUNT}/{model}", "alias": alias,
                           "max_model_len": max_len, "tensor_parallel": count,
                           "environment": ["VLLM_USE_V2_MODEL_RUNNER=0"]},
                "files": [{"path": f.path, "sha256": expected[f.path], "mode": f"{f.mode:04o}", "uid": 0, "gid": 0}
                          for f in files],
                "links": [{"link": link, "target": target} for link, target in ENABLE_LINKS],
                "group": {"name": CI_GROUP, "gid": gid},
                "machine_id": "truncated" if truncate else "kept",
                "occam_image_build": {"requires": ["--profile", "--weights-image", "--weights-root-hash"],
                                      "profile": profile},
            }
            manifest_path(out).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except BaseException:
            out.unlink(missing_ok=True)
            manifest_path(out).unlink(missing_ok=True)
            raise
    log(f"wrote {out} and {manifest_path(out).name}")
    log("next: " + occam_image_build_hint_gpu(out, profile))
    return manifest


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=PROG, description="The inference recipe: the confidential inference "
                                                      "gateway and a CPU inference server applied to a copy of a "
                                                      "QCOW2.")
    sub = p.add_subparsers(dest="cmd", required=True)
    ap = sub.add_parser("apply", help="apply the recipe to a copy of the base")
    ap.add_argument("--out", required=True, help="the QCOW2 to write (must not exist)")
    ap.add_argument("--gateway", help="occam-ci-gateway built reproducibly from the pinned commit, held to the pin "
                                      "(required but with --dry-run)")
    ap.add_argument("--model", required=True, help="the GGUF file's path inside the weights volume, e.g. "
                                                   "qwen2.5-0.5b-instruct-q4_k_m.gguf")
    ap.add_argument("--model-alias", help="the name GET /v1/models answers (default: the file's name)")
    ap.add_argument("--ctx-size", type=int, default=CTX_DEFAULT, help=f"the context size (default {CTX_DEFAULT})")
    ap.add_argument("--trusted-proxy", action="append", default=[], metavar="CIDR",
                    help="an address whose X-Forwarded-For the gateway believes, the ingress's (repeatable)")
    ap.add_argument("--policy-signer", metavar="THUMBPRINT",
                    help="pin the tenant's policy key by its RFC 7638 thumbprint (required with API keys): "
                         "the agent takes the API key list only signed by it")
    ap.add_argument("--no-api-keys", action="store_true",
                    help="the gateway checks no API key (OCCAM_CI_API_KEYS=off): a public demonstration only; by "
                         "default every request needs a key on the list stored as the image's secret ci-api-keys")
    ap.add_argument("--qcow2", help="a base of yours (default: the reference Ubuntu 24.04 base, downloaded)")
    ap.add_argument("--qcow2-sha256", help="the SHA-256 your base must have (required with --qcow2)")
    ap.add_argument("--llama-tarball", help=f"a local {LLAMA_TARBALL.name}, held to the pin")
    ap.add_argument("--libgomp-deb", help=f"a local {LIBGOMP_DEB.name}, held to the pin")
    ap.add_argument("--cache", default=str(DEFAULT_CACHE), help="where downloads are kept (default %(default)s)")
    ap.add_argument("--dry-run", action="store_true", help="print the commands, run nothing")
    gp = ap.add_argument_group("the GPU variant: vLLM on the image's GPUs")
    gp.add_argument("--gpu", action="store_true", help="vLLM on the GPUs in place of the CPU server (--model is then "
                                                       "a directory of the weights volume)")
    gp.add_argument("--profile", help="the GPU launch profile the image is built with (its GPU count is the "
                                      "tensor-parallel size)")
    gp.add_argument("--vllm-tree", help="a tar archive of the vLLM tree written to /usr/lib/occam-ci/vllm "
                                        "(bin/vllm starts the server)")
    gp.add_argument("--vllm-tree-sha256", help="the SHA-256 the archive must have")
    gp.add_argument("--max-model-len", type=int, default=MAX_MODEL_LEN_DEFAULT,
                    help=f"vLLM's context length (default {MAX_MODEL_LEN_DEFAULT})")
    sub.add_parser("pins", help="print the pinned files")
    return p


def main(argv: list[str] | None = None) -> int:
    try:
        a = _parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code or 0) if isinstance(e.code, int) else 2
    if a.cmd == "pins":
        for pin in (OCCAM_CI_GATEWAY, LLAMA_TARBALL, LIBGOMP_DEB, BASE):
            url = pin.url or f"(built reproducibly from commit {CI_GATEWAY_COMMIT[:12]}; no download)"
            print(f"{pin.sha256}  {pin.name}  {pin.size if pin.size is not None else '-'}  {url}")
        for f in LLAMA_FILES:
            print(f"{f.sha256}  {LLAMA_DIR}/{f.name}  (in {LLAMA_TARBALL.name})")
        print(f"{LIBGOMP_SHA256}  {LLAMA_DIR}/libgomp.so.1  (in {LIBGOMP_DEB.name})")
        print(f"(none)  {VLLM_DIR}  (the GPU variant's vLLM tree: given with --vllm-tree and its SHA-256, not "
              "pinned by the SDK: the tree is yours)")
        return 0
    try:
        apply(a)
    except InferenceNodeError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
