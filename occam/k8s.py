"""``occam-k8s``: a pool of confidential Kubernetes nodes, built, registered,
launched, listed and removed through oCCAM (cK8S).

The node is the enclave, an oCCAM cVM enrolled like any other, and a pod gets
an attested identity from its node's agent; the **Kubernetes server is outside
every enclave and not trusted**: every guarantee is held in the node or by the
Relying Party, never by the Kubernetes API. One tenant per pool. Intel TDX and
AMD SEV-SNP nodes alike; the oCCAM control plane stays SEV-SNP and attests
both.

    occam-k8s node-image build --pool DIR --profile P --key-mode whole|split|customer [--acknowledge-operator-access] \\
        --policy-signer THUMBPRINT \\
        [--share-releaser-url URL] --cp URL --tenant UUID \\
        --region R --agent FILE (--ovmf FILE | --firmware [REF]) --nri FILE [--allowlist FILE] \\
        --csi-provider FILE --csi-driver FILE \\
        [--qcow2 FILE --qcow2-sha256 HEX] ...
    occam-k8s register --pool DIR --client-secret-file F --key tenant.pem --policies policies.json \\
        (--ovmf FILE | --firmware [REF]) --join-server FILE --join-token FILE --join-ca FILE
    occam-k8s credential issue --pool DIR --nodes N --lifetime 30d --key tenant.pem --client-secret-file F
    occam-k8s credential revoke --pool DIR [--id ID] [--revoke-enclaves] --client-secret-file F
    occam-k8s node add --pool DIR --count N --host root@HOST|local --host-image-dir PATH --image-guest PATH \\
        --ovmf PATH [--bridge BR] --client-secret-file F
    occam-k8s node remove --pool DIR (NODE | --slot N) --client-secret-file F [--keep-instance] [--forget] \\
        [--revoke-credential-if-empty]
    occam-k8s status --pool DIR --client-secret-file F [--kubectl kubectl --kubeconfig F] [--json]
    occam-k8s allowlist set --pool DIR (--allowlist FILE | --clear) --policies policies.json \\
        --key tenant.pem --client-secret-file F
    occam-k8s pod-secret put --pool DIR --name NAME --file FILE [--replace] --key tenant.pem \\
        --client-secret-file F
    occam-k8s pod-secret delete --pool DIR --name NAME --client-secret-file F
    occam-k8s pod-secret list --pool DIR --client-secret-file F
    occam-k8s csi-driver manifest
    occam-k8s join rotate --pool DIR --join-server F --join-token F --join-ca F [--releaser-stopped] \\
        --key tenant.pem --client-secret-file F
    occam-k8s join status --pool DIR --client-secret-file F [--json]
    occam-k8s net set --pool DIR --decision-plane-measurement HEX96 [--peer-measurement HEX96 ...] \\
        [--peer-without-psk HEX96 ...] [--wg-psk-from POOL] [--rotate-wg-psk] \\
        [--cluster-cidr CIDR] [--egress-registry HOST ...] [--releaser-stopped] --key tenant.pem \\
        --client-secret-file F
    occam-k8s declare-kubernetes --pool DIR --client-secret-file F

It reuses :mod:`occam.image` (``build``, ``verify``, ``register``) and
:mod:`occam.enrolment_credential` as libraries, and the k8s-node recipe
(:mod:`occam.k8s_node`); ``occam-image`` is unchanged. It calls only the
service's existing, audited routes.

What each command holds:

- ``node-image build``: the recipe on a copy of the customer's QCOW2 (the
  reference base by default), the NRI plugin ``occam-nri`` and its allowlist
  included (``--nri``, required and held to the SDK's pin of the binary
  built reproducibly from the SDK's tag;
  ``--allowlist``, optional since every node pins the tenant's policy key
  with the required ``--policy-signer``, checked by that plugin's own loader
  before anything is copied), the CSI provider (``--csi-provider FILE``,
  held to its pin) and the oCCAM node CSI driver (``--csi-driver FILE``,
  held to its pin), then ``occam-image build``
  with the join secret as the image's one application secret, then
  ``occam-image verify``, 0 FAIL or no pool.
- ``register``: ``occam-image
  register``, and ``<id>-k8s-join`` stored from three FILES the customer gives
  (the server's address, the node token, the cluster CA), never from the
  command line, whole or a 2-of-2 share as the image's keys are, read back
  before the temporary copy is shredded. The token's CA hash is held to the
  CA file first (:func:`token_ca_hash_problem`): a necessary condition, an early refusal, not a
  guarantee; k3s compares.
- ``credential issue|revoke``: an enrolment credential scoped to
  the image's measurement and N nodes. Each boot of a node is a new node: N
  boots use it up.
- ``node add``: N instances on the customer's VM host, over SSH
  in BatchMode (:mod:`occam.k8s_host`), or on this machine with ``--host
  local`` (the VM host is the machine occam-k8s runs on, no SSH), each its
  own directory, tap and MAC,
  waited ``verified`` in oCCAM, each recorded with the host it was launched
  on; a failed launch cleaned up on the host at once, a node not verified in
  time recorded ``unverified``; a split image whose releaser URL no node on a
  tap reaches (QEMU user networking's 10.0.2.2, a loopback) refused first.
- ``node remove``: the instance's
  host record, read from ``pool.json``, checked again first, and its
  directory and tap derived again from its slot, never read; then the node's
  enclave revoked (its agent exits, the node's local fence stops its pods;
  the revocation controller asks the server to cordon and drain), then its
  instance stopped on the host its record names (by ``--slot`` for an
  instance oCCAM lists no enclave of, nothing revoked; ``--forget`` when that
  host no longer holds it); the credential offered for revocation when the
  pool empties.
- ``status``: the pool's nodes as oCCAM lists them;
  what the Kubernetes API declares only with ``--kubectl``, under the label
  :data:`DECLARED`, and never in a decision or the exit code.
- ``allowlist set``: the Kubernetes allowlist
  the tenant signs into the image's policy ``image-<id>``, in its canonical
  form, the set re-signed at the next epoch after the stored digests are
  compared with the file's; ``--clear`` takes it out. Only for a pool whose
  nodes pin the tenant's key (``node-image build --policy-signer``): a node
  that pins none never reads it. ``register --allowlist FILE`` does the same
  right after the registration.
- ``pod-secret put|delete|list``: a pod's secret, stored
  by the service under ``<image id>-pod-<NAME>`` (:func:`pod_secret_name`,
  the independent half of ``occam_shared::k8s_pod_secret::stored_name``),
  under the pool's image policy, whole or, for a split image, a 2-of-2 share
  whose other half is written to ``image/keys/pod-<NAME>.kept`` only once the
  service holds its own, read back; the releaser's ``--share`` line printed.
  A split one that exists is replaced only with ``--replace``, which says to
  restart the pool's releaser (:data:`REPLACE_WHY`).
  A node releases it only to a pod whose secret volume of the measured
  allowlist names it (the node's CSI socket, the CSI provider). Stored
  per image: a new image needs its pod secrets stored again. The value
  stored is the envelope the tenant's policy key signs
  (``--key``) for the pool's image as ``pod-<NAME>``, at an epoch above the
  last this pool signed for that name, so ``--replace`` raises it; a node
  takes the pod secret only so signed and refuses an epoch below the highest
  it accepted for that name (the replay of a replaced value's kept share).
  A pool whose nodes do not take signed pod secrets (no
  ``image.pod_secrets_signed`` in ``pool.json``), and would hand a pod the
  envelope, is refused unless ``--legacy-unsigned`` (the value stored
  unsigned while the pool is replaced).
- ``csi-driver manifest``: prints the cluster's ``CSIDriver``
  object of the oCCAM node CSI driver ``secrets.occam.ovhcloud.com``
  (:func:`csi_driver_object`), which the customer applies with ``kubectl
  apply -f -``; it calls nothing, and no command of this SDK writes to the
  Kubernetes API. The object is the untrusted server's: each
  change it could make to a field only refuses mounts (the function's
  documentation says how).

- ``join rotate`` and ``join status``: a
  new join token stored as ``<id>-k8s-join`` without a new image
  (:func:`rotate_join`), the cluster CA held to the one ``register`` recorded
  (another CA is another cluster: refused), whole or a 2-of-2 share
  (:data:`JOIN_REPLACE_WHY`), read back; each running node takes it at its
  next claim (the recipe's ``53-occam-k8s-refresh.conf``, hourly) and uses it
  at k3s's next start. ``join status`` (:func:`join_status`) says, per live
  node, whether its newest release of the secret is after the stored value,
  as the service's audit records it, not the node's file. The server's side
  is the tenant's: ``k3s token rotate --new-token`` there first, which
  refuses the old token from then on (k3s's own rule, which this command
  cannot check).

- The key mode ``customer``: ``node-image build --key-mode
  customer --share-releaser-url URL`` builds a node image whose agent claims
  EVERY secret (the disk keys, ``k8s-join``, ``k8s-net``) from the
  customer's releaser alone (``OCCAM_SECRET_SOURCE=releaser``, the hourly
  refresh included: one claim loop in the agent, ``claim_secrets_with``);
  ``register`` stores nothing on oCCAM: the join and network secrets are
  written whole to ``image/keys/k8s-join.kept`` and ``k8s-net.kept`` (0600)
  for the pool's releaser (``occam-image releaser <pool>/image ...``, which
  passes ``--customer-keys --tenant --measurement --policy-signer``), and the
  image's policy is declared ``customer``, so the service refuses any secret
  under it. ``join rotate`` and ``net set`` write the kept files and ask for
  the releaser's restart (:data:`CUSTOMER_RESTART_WHY`; no
  ``--releaser-stopped``: a whole value is never combined with another);
  ``join status`` has no record to read (oCCAM sees no release: the
  releaser's journal is the record); ``pod-secret put`` is refused (v1).
  :data:`CUSTOMER_HELD`.

- Signed join and network secrets: ``register``, ``join rotate`` and ``net set`` sign
  each value with the tenant's policy key (``--key``, the key the nodes pin
  by ``node-image build --policy-signer``, required) for the pool's image
  (:func:`sign_pool_secret`, :mod:`occam.k8s_secret_signature`), at an epoch
  above the last this pool signed (``pool.json``'s ``signed_secrets``);
  a node takes either value only so signed and refuses an epoch below the
  highest it accepted. A pool whose nodes pin no key is refused: build a new
  pool and ``upgrade`` to it.

- The mesh's WireGuard preshared keys: a pool built since
  (``pool.json``'s ``image.wg_psk``) stores an ``OCCAM-K8S-NET/2`` network
  secret, which carries 1 or 2 roots (:func:`wg_psk_for`), kept here in
  ``image/keys/wg-psk.json`` (0600); each pair of nodes derives its key from
  the root in use (``occam-k8s-wg``'s ``internal/wgpsk``). Every pool of a
  cluster carries the same roots (``--wg-psk-from``); ``net set
  --rotate-wg-psk`` adds one, in use two hours later. A pool built before
  reads ``OCCAM-K8S-NET/1`` and gets it still; a node built since refuses it.
  While ``upgrade`` replaces such a pool, the new pool names the old
  measurement with ``--peer-without-psk``, and :func:`wg_psk_upgrade_problem`
  refuses an upgrade whose two pools would not peer.
"""

from __future__ import annotations

import argparse
import base64
import dataclasses
import datetime
import hashlib
import json
import os
import pathlib
import re
import sys
import time
import urllib.parse
from collections.abc import Callable, Collection, Sequence
from typing import Any

from . import _cli
from . import enrolment_credential
from . import image
from . import k8s_controller
from . import k8s_host
from . import k8s_join
from . import k8s_node
from .errors import ApiError, NotFound, OccamError

PROG = "occam-k8s"

#: What ``occam-k8s --help`` says first.
DESCRIPTION = ("A pool of confidential Kubernetes nodes, built, registered, launched, listed and removed through "
               "oCCAM: each node an attested cVM, the Kubernetes server outside every enclave and not trusted.")
POOL_FILE = "pool.json"
POOL_KIND = "occam-k8s-pool"
POOL_VERSION = 1
RECIPE_QCOW2 = "node.qcow2"
IMAGE_SUBDIR = "image"
CRED_SUBDIR = "credentials"
JOIN_TMP = ".k8s-join.value"
JOIN_NAME = k8s_node.JOIN_SECRET_NAME
#: The network secret: its temporary copy and its name.
NET_TMP = ".k8s-net.value"
NET_NAME = k8s_node.NET_SECRET_NAME
#: k3s's own default pod network (``--cluster-cidr``, pkg/cli/cmds/server.go
#: at v1.37.1+k3s1): the network secret's when ``--cluster-cidr`` is not given.
DEFAULT_CLUSTER_CIDR = "10.42.0.0/16"
#: The label every value read from the Kubernetes API carries.
DECLARED = "declared by the Kubernetes server, not attested"
#: What the measurement column says it is.
MEASUREMENT_SOURCE = "as oCCAM's newest passed result names it, its signature not verified here"
#: What a removal does not prevent, said by ``node remove`` and the documentation.
REV03 = ("a node removed does not come back on its own: its agent is refused (OCCAM_ERR_010) and exits 79. "
         "But a new boot of the image draws a new node id, which a credential with room admits: to keep the "
         "image out, revoke its credentials (occam-k8s credential revoke) and withdraw its measurement "
         "(withdraw_measurement.py --revoke-stale --retire-emptied)")
WAIT_POLL_SECS = 10
#: The key modes of a pool: the image builder's own (:data:`occam.image.KEY_MODES`).
POOL_KEY_MODES = image.KEY_MODES
#: What a customer-mode pool's secrets are, said wherever one is written or
#: asked for.
CUSTOMER_HELD = ("key mode customer: oCCAM stores no secret of this pool; the pool's releaser holds each one whole "
                 "(image/keys/*.kept) and decides each release itself, on a result it verifies")
#: Why a customer-mode pool's releaser is restarted after a kept file changes:
#: ``occam-share-releaser`` reads its ``--share`` files only when it starts
#: (``share_releaser.main``) and serves the previous value until then.
CUSTOMER_RESTART_WHY = ("the pool's releaser reads its --share files only when it starts: restart it now "
                        "(systemctl restart its unit, or occam-image releaser again) for the nodes to get the new "
                        "value at their next claim; until then it serves the previous one")
#: What ``join status`` says of a customer-mode pool.
CUSTOMER_NO_RELEASE_RECORD = ("not available in the key mode customer: oCCAM releases no secret of this pool, so its "
                              "audit records none; the pool's releaser's journal is the record of each release "
                              "(journalctl -u <its unit>)")


__all__ = [
    "K8sError",
    "main",
]


def is_customer(doc: dict[str, Any]) -> bool:
    """Whether the pool ``doc`` is in the key mode ``customer``."""
    return doc["image"]["key_mode"] == "customer"


def write_kept_whole(out: pathlib.Path, short: str, value: bytes) -> pathlib.Path:
    """``value`` written whole to ``out/keys/<short>.kept`` (0600, base64url
    and a newline, a kept share's text, as ``occam.image.register`` writes a
    customer image's application secret), beside then renamed over: a
    customer-mode pool's join or network secret. Returns the path."""
    from . import secret_split  # noqa: PLC0415

    kept = out / "keys" / f"{short}.kept"
    kept.parent.mkdir(parents=True, exist_ok=True)
    tmp = kept.with_name(kept.name + ".tmp")
    image._write_private_text(tmp, secret_split.b64u(value) + "\n")
    os.replace(tmp, kept)
    return kept


def kept_whole_problem(out: pathlib.Path, short: str, want: bytes | None) -> str | None:
    """Why ``out/keys/<short>.kept`` is not a customer-mode pool's whole value
    (``want`` when given, else any value), or None: what ``register``
    checks after ``occam.image.register`` wrote it, before its temporary copy
    is shredded, in place of the service's read back."""
    from . import secret_split  # noqa: PLC0415

    kept = out / "keys" / f"{short}.kept"
    if not kept.is_file():
        return f"{kept} is missing: the pool's releaser would have no {short} to hand its nodes"
    try:
        got = secret_split.unb64u(kept.read_text(encoding="ascii").strip())
    except (OSError, UnicodeDecodeError, ValueError) as e:
        return f"{kept} does not read as a whole value ({type(e).__name__})"
    if not got:
        return f"{kept} is empty"
    if want is not None and got != want:
        return f"{kept} does not hold the value given: the releaser would hand the nodes another one"
    return None


class K8sError(OccamError):
    """A refusal of ``occam-k8s``, with its reason."""


def _say(line: str) -> None:
    print(f"[{PROG}] {line}", flush=True)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ── the pool ────────────────────────────────────────────────────────────────


def _mkdir_private(path: pathlib.Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass


def _need(cond: bool, msg: str) -> None:
    if not cond:
        raise K8sError(f"pool.json: {msg}")


def validate_pool(doc: Any) -> dict[str, Any]:
    """``pool.json`` (version 1), or :class:`K8sError` naming the field. It
    holds no secret, and nothing in it is a guarantee: ``status`` reads
    oCCAM again."""
    _need(isinstance(doc, dict), "not a JSON object")
    _need(doc.get("kind") == POOL_KIND, f"kind {doc.get('kind')!r}, not {POOL_KIND}")
    _need(doc.get("version") == POOL_VERSION, f"version {doc.get('version')!r}: this tool reads {POOL_VERSION}")
    img = doc.get("image")
    _need(isinstance(img, dict), "image: an object")
    _need(isinstance(img.get("id"), str) and re.fullmatch(r"[0-9a-f]{12}", img["id"]) is not None,
          f"image.id {img.get('id')!r}: 12 lowercase hex")
    _need(img.get("dir") == IMAGE_SUBDIR, f"image.dir {img.get('dir')!r}: {IMAGE_SUBDIR}")
    _need(img.get("tee") in k8s_host.TEES, f"image.tee {img.get('tee')!r}")
    _need(img.get("key_mode") in POOL_KEY_MODES, f"image.key_mode {img.get('key_mode')!r}")
    _need(isinstance(img.get("net"), str) and bool(img["net"]), "image.net: the --net the image was built with")
    # The node's pin of the tenant's policy key; absent, the pool reads as
    # unpinned.
    signer = img.get("policy_signer")
    _need(signer is None or (isinstance(signer, str) and re.fullmatch(r"[A-Za-z0-9_-]{43}", signer) is not None),
          f"image.policy_signer {signer!r}: null or an RFC 7638 thumbprint")
    min_epoch = img.get("policy_min_epoch", 0)
    _need(isinstance(min_epoch, int) and not isinstance(min_epoch, bool) and min_epoch >= 0,
          f"image.policy_min_epoch {min_epoch!r}: an integer of at least 0")
    reg = doc.get("registered")
    _need(reg is None or (isinstance(reg, dict) and isinstance(reg.get("measurement"), str)
                          and isinstance(reg.get("policy_id"), str)), "registered: null or {measurement, policy_id, ...}")
    # The CA hash of the token register stored (absent in a pool registered
    # without the join files).
    _need(reg is None or reg.get("join_ca_hash") is None
          or (isinstance(reg["join_ca_hash"], str) and re.fullmatch(r"[0-9a-f]{64}", reg["join_ca_hash"]) is not None),
          "registered.join_ca_hash: 64 lowercase hex, the CA hash of the stored token")
    # The identity of the stored join secret's CA (k8s_join.ca_digest), the
    # node's own rule (may be absent).
    _need(reg is None or reg.get("join_ca_digest") is None
          or (isinstance(reg["join_ca_digest"], str)
              and re.fullmatch(r"[0-9a-f]{64}", reg["join_ca_digest"]) is not None),
          "registered.join_ca_digest: 64 lowercase hex, the identity of the stored join secret's CA")
    # When the join token was last rotated (absent: never).
    _need(reg is None or reg.get("join_rotated_at") is None or _is_utc_time(reg["join_rotated_at"]),
          "registered.join_rotated_at: null or an ISO 8601 UTC time")
    # What the network secret last stored holds (may be absent): a record,
    # never what a node holds.
    net = None if reg is None else reg.get("net")
    _need(net is None or (isinstance(net, dict)
                          and all(isinstance(net.get(k), list) and all(isinstance(x, str) for x in net[k])
                                  for k in ("decision_plane", "peers", "registries"))
                          and isinstance(net.get("cluster_cidr"), str) and _is_utc_time(net.get("stored_at"))),
          "registered.net: null or {decision_plane, peers, cluster_cidr, registries, stored_at}")
    # The last epoch each signed secret was signed at (a pod secret's
    # included, pod-<NAME>).
    from . import k8s_secret_signature as kss  # noqa: PLC0415

    signed = doc.get(SIGNED_SECRETS)
    _need(signed is None or (isinstance(signed, dict) and all(isinstance(k, str) and kss.is_kind(k) for k in signed)
                             and all(isinstance(v, int) and not isinstance(v, bool) and 1 <= v <= 2**63 - 1
                                     for v in signed.values())),
          f"{SIGNED_SECRETS}: null or {{k8s-join, k8s-net, pod-<NAME>}} epochs, 1 to 2^63 - 1")
    # Whether the pool's nodes take a pod secret only signed.
    _need(isinstance(img.get(POD_SECRETS_SIGNED, False), bool), f"image.{POD_SECRETS_SIGNED}: a boolean")
    # Whether the pool's nodes require a WireGuard preshared key root.
    _need(isinstance(img.get(WG_PSK, False), bool), f"image.{WG_PSK}: a boolean")
    creds = doc.get("credentials")
    _need(isinstance(creds, list) and all(isinstance(c, dict) and isinstance(c.get("id"), str) for c in creds),
          "credentials: a list of {id, file, max_nodes, expires_at, revoked}")
    insts = doc.get("instances")
    _need(isinstance(insts, list) and all(isinstance(i, dict) and isinstance(i.get("slot"), int)
                                          and isinstance(i.get("host"), dict) for i in insts),
          "instances: a list of {slot, dir, tap, mac, node, host, ...}, each naming the host it was launched on")
    if "upgrade" in doc:
        # The state of occam-k8s upgrade, in the replaced pool's file.
        from . import k8s_upgrade  # noqa: PLC0415 - k8s_upgrade imports this module

        k8s_upgrade.validate_upgrade_state(doc["upgrade"])
    return doc


def _is_utc_time(value: Any) -> bool:
    if not isinstance(value, str) or not value.endswith("Z"):
        return False
    try:
        datetime.datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return False
    return True


def new_pool(m: dict[str, Any], *, net: str, tenant: str, recipe_manifest_sha256: str | None,
             policy_signer: str | None = None, policy_min_epoch: int = 0) -> dict[str, Any]:
    return {
        "kind": POOL_KIND, "version": POOL_VERSION,
        "image": {"id": m["image_id"], "dir": IMAGE_SUBDIR, "tee": m["profile"]["tee"],
                  "profile": m["profile"]["name"], "key_mode": m["key_mode"], "net": net, "cp": m.get("cp"),
                  "tenant": tenant, "expected_measurement": m.get("expected_measurement"),
                  "recipe_manifest_sha256": recipe_manifest_sha256,
                  "policy_signer": policy_signer, "policy_min_epoch": policy_min_epoch,
                  POD_SECRETS_SIGNED: True, WG_PSK: True},
        "registered": None, "credentials": [], "instances": [],
    }


def load_pool(pool: str | os.PathLike[str]) -> dict[str, Any]:
    path = pathlib.Path(pool) / POOL_FILE
    if not path.is_file():
        raise K8sError(f"no {path}: run `{PROG} node-image build --pool {pool} ...` first")
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as e:
        raise K8sError(f"cannot read {path}: {e}") from None
    return validate_pool(doc)


def save_pool(pool: str | os.PathLike[str], doc: dict[str, Any]) -> pathlib.Path:
    """``pool.json``, written beside then renamed over (never half-written)."""
    validate_pool(doc)
    d = pathlib.Path(pool)
    _mkdir_private(d)
    path = d / POOL_FILE
    tmp = d / (POOL_FILE + ".new")
    tmp.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def pool_image_problem(m: dict[str, Any]) -> str | None:
    """Why a built image is not a pool's node image, or None: a CPU image
    (manifest version 1: a GPU node is not supported) whose application secrets
    are the join secret then the network secret, both required, at the paths the recipe's
    units read."""
    if m.get("version") != 1:
        return (f"manifest version {m.get('version')}: a GPU image; a GPU node is not supported "
                "yet")
    want = [{"name": JOIN_NAME, "secret": f"{m['image_id']}-{JOIN_NAME}", "path": k8s_join.JOIN_PATH,
             "optional": False},
            {"name": NET_NAME, "secret": f"{m['image_id']}-{NET_NAME}", "path": k8s_join.NET_PATH,
             "optional": False}]
    got = m.get("app_secrets", [])
    if got != want:
        return (f"its application secrets are {got!r}: a node image claims exactly {want!r} "
                f"(occam-image build {' '.join(k8s_node.occam_image_build_args())})")
    return None


def node_pattern(image_id: str) -> re.Pattern[str]:
    """The node names of the pool's image: ``occam-image-<id>-<8 hex>``."""
    if re.fullmatch(r"[0-9a-f]{12}", image_id) is None:
        raise K8sError(f"image id {image_id!r}: 12 lowercase hex")
    return re.compile(f"occam-image-{image_id}-[0-9a-f]{{8}}")


def _image_dir(pool: str | os.PathLike[str]) -> pathlib.Path:
    return pathlib.Path(pool) / IMAGE_SUBDIR


# ── the join files ──────────────────────────────────────────────────────────

_PEM_CERT = re.compile(rb"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def _pem_certificates(ca_raw: bytes) -> list[bytes]:
    """The DER of each PEM CERTIFICATE block, in order; a block whose body is
    not base64 is left out (it gives no candidate)."""
    out = []
    for body in _PEM_CERT.findall(ca_raw):
        try:
            out.append(base64.b64decode(b"".join(body.split()), validate=True))
        except ValueError:
            continue
    return out


def token_ca_hash_problem(token: str, ca_raw: bytes) -> str | None:
    """Why the node token's CA hash cannot be the CA file's, or None.

    k3s's secure token is ``K10<sha256 hex>::<credentials>``
    (``pkg/clientaccess/token.go:29-30`` and ``:213-244`` at v1.37.1+k3s1);
    the hash is ``hashCA`` of the CA bundle the server serves at
    ``/cacerts`` (``:160-196``): with one certificate, SHA-256 of the
    bundle's raw bytes; with several, SHA-256 of the DER of the root of
    certs[0]'s chain, found among those of certs[1:] with the keyCertSign
    key usage only, and the raw bytes' SHA-256
    when no chain is built; ``validateCACerts`` (``:155-158``) compares. This
    is not a second reading of Go's chain building: it is a necessary
    condition (the keyCertSign filter narrows what k3s accepts, so a hash
    this admits and k3s refuses is refused at the join). The hash must be SHA-256 of the file's raw bytes or of the
    DER of one of its certificates after the first; any other hash names
    another cluster's CA, and the pair is refused before anything is sent.
    k3s compares the hash itself at the join; this is an early refusal, not
    a guarantee. No option overrides it.
    """
    m = re.fullmatch(k8s_join.TOKEN_RE, token)
    if m is None:
        return "the token is not k3s's secure form K10<64 lowercase hex>::<credentials> (the CA hash is required)"
    want = token[3:3 + 64]
    candidates = {hashlib.sha256(ca_raw).hexdigest()}
    candidates.update(hashlib.sha256(der).hexdigest() for der in _pem_certificates(ca_raw)[1:])
    if want not in candidates:
        return ("the token's CA hash is neither the SHA-256 of the CA file's bytes nor that of one of its "
                "certificates after the first: the token and the CA are not of the same cluster (take both "
                "from one server: /var/lib/rancher/k3s/server/node-token and .../server/tls/server-ca.crt)")
    return None


def _one_line(path: pathlib.Path, what: str) -> str:
    try:
        text = path.read_text(encoding="ascii")
    except (OSError, UnicodeDecodeError) as e:
        raise K8sError(f"{what} {path}: cannot read it as ASCII text ({type(e).__name__})") from None
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if len(lines) != 1:
        raise K8sError(f"{what} {path}: one line, not {len(lines)}")
    return lines[0]


def read_join_files(server_path: str | os.PathLike[str], token_path: str | os.PathLike[str],
                    ca_path: str | os.PathLike[str]) -> bytes:
    """The join secret's bytes (:func:`occam.k8s_join.render`) from the
    customer's three files, checked before any request. A message names the
    file, never the token."""
    server_f, token_f, ca_f = pathlib.Path(server_path), pathlib.Path(token_path), pathlib.Path(ca_path)
    try:
        st = os.stat(token_f)
    except OSError as e:
        raise K8sError(f"--join-token {token_f}: {e.strerror}") from None
    if os.name == "posix" and st.st_mode & 0o077:
        raise K8sError(f"--join-token {token_f} is readable by its group or others (mode {st.st_mode & 0o777:o}): "
                       "chmod 600 it")
    server = _one_line(server_f, "--join-server")
    token = _one_line(token_f, "--join-token")
    try:
        ca_raw = ca_f.read_bytes()
    except OSError as e:
        raise K8sError(f"--join-ca {ca_f}: {e.strerror}") from None
    if not ca_raw:
        raise K8sError(f"--join-ca {ca_f} is empty")
    if len(ca_raw) > k8s_join.MAX_BYTES:
        raise K8sError(f"--join-ca {ca_f}: {len(ca_raw)} bytes, more than {k8s_join.MAX_BYTES}")
    problem = token_ca_hash_problem(token, ca_raw)
    if problem:
        raise K8sError(f"--join-token {token_f} and --join-ca {ca_f}: {problem}. Nothing was sent")
    try:
        return k8s_join.render(server, token, ca_raw)
    except (k8s_join.JoinRefused, UnicodeDecodeError) as e:
        raise K8sError(f"the join secret from {server_f}, {token_f} and {ca_f} is refused: {e}. "
                       "Nothing was sent") from None


def join_ca_hash(join: bytes) -> str:
    """The CA hash of the token a join secret carries (64 lowercase hex):
    what ``register`` records in ``pool.json`` (``registered.join_ca_hash``)
    and ``upgrade`` compares between two pools. A public CA's hash,
    not a secret."""
    return k8s_join.parse(join).token[3:3 + 64]


def join_ca_identity(join: bytes) -> str:
    """The identity of a join secret's cluster CA, :func:`occam.k8s_join.ca_digest`
    of its certificates (64 lowercase hex): the rule the node holds a
    refreshed join secret to (``join-ca-changed``), which ``register`` and
    ``join rotate`` record in ``pool.json`` (``registered.join_ca_digest``).
    A public CA's digest, not a secret."""
    return k8s_join.ca_digest(k8s_join.parse(join).ca_pem)


def join_ca_problem(reg: dict[str, Any] | None, join: bytes) -> str | None:
    """Why ``join`` cannot replace the join secret of a pool registered as
    ``reg``, or None: the token names another CA than the one recorded
    (``join_ca_hash``), or its CA's certificates are not the ones recorded
    (``join_ca_digest``, the node's rule: a bundle of several certificates
    may keep the token's hash while it changes, and a node then refuses the
    new one and fences). Nothing recorded, nothing compared."""
    if reg is None:
        return None
    old_hash, old_digest = reg.get("join_ca_hash"), reg.get("join_ca_digest")
    new_hash, new_digest = join_ca_hash(join), join_ca_identity(join)
    if old_hash is not None and new_hash != old_hash:
        return (f"the new token names another cluster CA ({new_hash[:16]}...) than the one registered "
                f"({old_hash[:16]}...): another CA is another cluster, and a node pins its CA for the agent's life. "
                "Rotate the token on the same server, or build a new pool")
    if old_digest is not None and new_digest != old_digest:
        return (f"the new CA file's certificates ({new_digest[:16]}...) are not the ones registered "
                f"({old_digest[:16]}...), though the token's CA hash is the same: a node compares the "
                "certificates themselves, in order, and would refuse the new join secret at k3s's next start and "
                "fence (join-ca-changed). Give the CA file registered, byte for byte or certificate for "
                "certificate, or build a new pool")
    return None


def _secret_row(api: Any, tenant_id: str | None, name: str) -> dict[str, Any] | None:
    return next((s for s in api.list_secrets(tenant_id) if s.get("name") == name), None)


def join_read_back(api: Any, tenant_id: str | None, name: str, policy_id: str, before_updated_at: str | None,
                   path: pathlib.Path, *, key_mode: str, out: pathlib.Path, short: str = JOIN_NAME,
                   source: str = "your three join files remain the source") -> None:
    """``<id>-k8s-join`` (or, ``short`` ``k8s-net``, the network secret) as the service now lists it, before the temporary copy is
    shredded: present, rewritten when it existed (its ``updated_at`` moved),
    under the image's policy and requiring no GPU evidence
    (:func:`occam.image._read_back`); in split mode, the customer's share
    beside the image's keys."""
    row = _secret_row(api, tenant_id, name)
    if row is None:
        raise K8sError(f"read back after storing it, the service lists no {name!r}")
    if before_updated_at is not None and row.get("updated_at") == before_updated_at:
        raise K8sError(f"read back, {name!r} was last written at {before_updated_at}, before this run: the service "
                       "did not take the new value")
    try:
        image._read_back(api, tenant_id, name, policy_id, gpu=False, path=path)
    except image.ImageError as e:
        raise K8sError(f"{e} (occam-k8s shreds its temporary copy anyway: {source})") from None
    if key_mode == "split":
        kept = out / "keys" / f"{short}.kept"
        if not kept.is_file():
            raise K8sError(f"split mode: {kept}, your share of {name!r}, is missing")


# ── node-image build ────────────────────────────────────────────────────────


def _recipe_ns(a: argparse.Namespace, pool: pathlib.Path) -> argparse.Namespace:
    argv = ["apply", "--out", str(pool / RECIPE_QCOW2), "--cache", a.cache]
    for opt, val in (("--qcow2", a.qcow2), ("--qcow2-sha256", a.qcow2_sha256), ("--k3s", a.k3s),
                     ("--k3s-images", a.k3s_images), ("--occam-k8s-wg", a.occam_k8s_wg),
                     ("--nri", a.nri), ("--allowlist", a.allowlist), ("--csi-provider", a.csi_provider),
                     ("--csi-driver", a.csi_driver), ("--workload-images", getattr(a, "workload_images", None))):
        if val is not None:
            argv += [opt, val]
    if a.policy_signer is not None:
        argv += ["--policy-signer", a.policy_signer]
    argv += ["--policy-min-epoch", str(a.policy_min_epoch)]
    if getattr(a, "dp_snp_tcb_floor", None) is not None:
        argv += ["--dp-snp-tcb-floor", a.dp_snp_tcb_floor]
    if a.dry_run:
        argv.append("--dry-run")
    return k8s_node._parser().parse_args(argv)


def _build_ns(a: argparse.Namespace, pool: pathlib.Path) -> argparse.Namespace:
    argv = ["build", "--qcow2", str(pool / RECIPE_QCOW2), "--out", str(pool / IMAGE_SUBDIR),
            "--profile", a.profile, "--key-mode", a.key_mode, "--cp", a.cp, "--tenant", a.tenant,
            "--region", a.region, "--agent", a.agent, "--net", a.net, "--data-size", a.data_size,
            "--docker", a.docker]
    for opt, val in (("--ovmf", a.ovmf), ("--share-releaser-url", a.share_releaser_url),
                     ("--image-id", a.image_id), ("--container-image", a.container_image), ("--ca-cert", a.ca_cert)):
        if val is not None:
            argv += [opt, val]
    if a.firmware is not None:
        argv += ["--firmware", a.firmware]
    if a.build_container:
        argv.append("--build-container")
    if a.acknowledge_operator_access:
        argv.append(image.ACK_OPERATOR_ACCESS)
    if a.dry_run:
        argv.append("--dry-run")
    argv += k8s_node.occam_image_build_args()
    return image._parser().parse_args(argv)


def cmd_node_image_build(a: argparse.Namespace, *, apply: Callable[..., Any] | None = None,
                         build: Callable[..., Any] | None = None, verify: Callable[..., Any] | None = None,
                         log: Callable[[str], None] = _say) -> int:
    apply = apply or k8s_node.apply
    build = build or image.build
    verify = verify or image.verify
    refusal = image.key_mode_refusal(a.key_mode, a.acknowledge_operator_access)
    if refusal:     # before the recipe, which takes minutes
        raise K8sError(refusal + ". Nothing was done")
    if not a.policy_signer:
        # The recipe refuses it too, after the copy.
        raise K8sError(k8s_node.POLICY_SIGNER_REQUIRED + ". Nothing was done")
    try:    # a malformed floor refused before the pool exists
        k8s_node.dp_snp_tcb_line(getattr(a, "dp_snp_tcb_floor", None))
    except k8s_node.K8sNodeError as e:
        raise K8sError(f"{e}. Nothing was done") from e
    if a.key_mode == "customer" and not a.share_releaser_url:
        # occam-image build refuses it too, but after the recipe.
        raise K8sError("--key-mode customer needs --share-releaser-url: the pool's releaser, as its nodes reach "
                       "it, holds every secret of the pool whole and is the only source of them. Nothing was done")
    if a.key_mode == "customer":
        unreachable = _releaser_unreachable_from_a_tap({"key_mode": a.key_mode,
                                                        "share_releaser_url": a.share_releaser_url})
        if unreachable:
            raise K8sError(unreachable.replace("Build the image again with", "Give") + ". Nothing was done")
    pool = pathlib.Path(a.pool)
    sources = None if pathlib.Path(a.profile).is_file() else image.image_sources()
    profile = image.read_profile(str(image.profile_path(a.profile, sources)))
    if image.profile_gpu(profile, sources) is not None:
        raise K8sError(f"profile {profile['name']} names GPUs: a GPU node is not supported yet. "
                       "Nothing was done")
    if (pool / POOL_FILE).exists():
        raise K8sError(f"{pool / POOL_FILE} exists: a pool is built once; give another --pool")
    _mkdir_private(pool)
    log(f"the k8s-node recipe on {'your base ' + a.qcow2 if a.qcow2 else 'the reference base'} -> "
        f"{pool / RECIPE_QCOW2}")
    rec = apply(_recipe_ns(a, pool), log=lambda s: log(f"recipe: {s}"))
    bns = _build_ns(a, pool)
    log(f"occam-image build into {pool / IMAGE_SUBDIR}, with {' '.join(k8s_node.occam_image_build_args())}")
    build(bns, log=lambda s: log(f"occam-image: {s}"))
    if a.dry_run:
        log("(dry run: nothing built, nothing verified, no pool.json)")
        return 0
    out = pool / IMAGE_SUBDIR
    m = image.load_manifest(out)
    problem = pool_image_problem(m)
    if problem:
        raise K8sError(f"the image built in {out} is not a node image: {problem}")
    res = verify(out, ovmf=bns.ovmf)
    for status, name, detail in res:
        log(f"verify {status:4}  {name}" + (f"  - {detail}" if detail else ""))
    fails = [r for r in res if r[0] == "FAIL"]
    if fails:
        raise K8sError(f"occam-image verify: {len(fails)} FAIL ({fails[0][1]}): no pool.json written")
    if any(s == "SKIP" and n == "expected measurement" for s, n, _ in res):
        log("WARNING: the expected measurement was not recomputed here (a pool wants verify 0 FAIL with it): "
            "pip install 'ovhcloud-occam[image]', then occam-image verify " + str(out))
    rmanifest = k8s_node.manifest_path(pool / RECIPE_QCOW2)
    rsha = image.sha256_file(rmanifest) if rmanifest.is_file() else None
    doc = new_pool(m, net=a.net, tenant=a.tenant, recipe_manifest_sha256=rsha,
                   policy_signer=a.policy_signer, policy_min_epoch=a.policy_min_epoch)
    save_pool(pool, doc)
    log(f"pool {pool}: image {m['image_id']} ({m['profile']['tee']}, {m['key_mode']}), recipe "
        f"{(rec or {}).get('recipe', k8s_node.RECIPE)}; next: {PROG} register --pool {pool} ...")
    return 0


# ── the service ─────────────────────────────────────────────────────────────


def _client(a: argparse.Namespace, cp: str) -> Any:
    from .client import SIGNATURE_RETRIES, OccamClient  # noqa: PLC0415

    image._tls(a)
    secret = image._first_line(a.client_secret_file, "--client-secret-file")
    api = OccamClient(cp, client_id=a.client_id, client_secret=secret, verify_tls=not a.insecure,
                      ca_cert=a.ca_cert, retries=getattr(a, "retries", SIGNATURE_RETRIES))
    api.authenticate()
    return api


def _pool_cp(doc: dict[str, Any]) -> str:
    cp = doc["image"].get("cp")
    if not cp:
        raise K8sError("the pool's image names no control plane (its manifest has no cp): rebuild it")
    return cp


def _load_key(a: argparse.Namespace) -> Any:
    from . import tenant_signing as ts  # noqa: PLC0415

    password = image._first_line(a.key_password_file, "--key-password-file").encode() if a.key_password_file else None
    try:
        return ts.load_key_file(a.key, password)
    except (TypeError, ValueError) as e:
        raise K8sError(f"cannot load the tenant key {a.key}: {e}") from None


#: Where ``pool.json`` records the last epoch each signed secret was signed
#: at: ``{"k8s-join": N, "k8s-net": N, "pod-<NAME>": N}``, a record of this
#: tool, never what a node holds.
SIGNED_SECRETS = "signed_secrets"

#: The ``pool.json`` flag (``image.pod_secrets_signed``) of a pool whose nodes
#: take a pod secret only signed: absent in a pool whose nodes take it
#: unsigned.
POD_SECRETS_SIGNED = "pod_secrets_signed"


def sign_pool_secret(doc: dict[str, Any], short: str, payload: bytes, key: Any) -> bytes:
    """``payload`` (the join or network secret's bytes, or a pod secret's)
    signed by the tenant's policy key ``key`` for the pool's image as
    ``short`` (``k8s-join``, ``k8s-net`` or ``pod-<NAME>``), at an
    epoch above the last this pool signed for it
    (:func:`occam.k8s_secret_signature.next_epoch`), recorded in ``doc``
    (:data:`SIGNED_SECRETS`, saved by the caller with the rest): the value to
    store, or to write for a customer-mode pool's releaser. A node takes a join or network secret only so signed, by
    the key it pins (``node-image build --policy-signer``), for its image,
    at an epoch not below the highest it accepted.

    :class:`K8sError` before anything is sent: a pool whose nodes pin no key
    (its nodes cannot verify the signature, and a pinned node refuses an
    unsigned value), or a key that is not the
    one they pin (they would refuse what it signs)."""
    from . import k8s_secret_signature as kss  # noqa: PLC0415
    from . import tenant_signing as ts  # noqa: PLC0415

    signer = doc["image"].get("policy_signer")
    if not signer:
        raise K8sError(f"the pool's nodes pin no tenant policy key (node-image build without --policy-signer, an "
                       f"older pool): its {short} cannot be signed for them, and a node built since takes it only "
                       f"signed. Build a new pool with --policy-signer and move to it ({PROG} upgrade). Nothing was "
                       "sent")
    got = ts.signer_thumbprint(key)
    if got != signer:
        raise K8sError(f"--key is key {got}, not the one the pool's nodes pin ({signer}): they would refuse the "
                       f"{short} it signs. Give the tenant key the pool was built for. Nothing was sent")
    epoch = kss.next_epoch((doc.get(SIGNED_SECRETS) or {}).get(short))
    signed = kss.sign(key, doc["image"]["id"], short, epoch, payload)
    doc.setdefault(SIGNED_SECRETS, {})[short] = epoch
    return signed


# ── register ────────────────────────────────────────────────────────────────


def _join_args(a: argparse.Namespace) -> tuple[str, str, str] | None:
    given = [a.join_server, a.join_token, a.join_ca]
    if all(g is None for g in given):
        return None
    if any(g is None for g in given):
        raise K8sError("--join-server, --join-token and --join-ca: the three, or none (to keep what the service "
                       "holds). Nothing was done")
    return a.join_server, a.join_token, a.join_ca


#: The ``pool.json`` flag (``image.wg_psk``) of a pool whose nodes require a
#: WireGuard preshared key root in their network secret (``OCCAM-K8S-NET/2``):
#: absent in a pool built before, whose nodes read
#: ``OCCAM-K8S-NET/1`` only.
WG_PSK = "wg_psk"
#: The pool's preshared key roots, under the image's keys (0600): this
#: tool's copy, which every later ``net set`` renders again. Secret: whoever
#: holds it derives every pair's key of the cluster.
WG_PSK_FILE = "wg-psk.json"
#: How far ahead ``net set --rotate-wg-psk`` starts the new root: every node
#: claims the network secret again within :data:`JOIN_REFRESH_SECS`, so
#: every node holds the new root before any uses it.
WG_PSK_LEAD_SECS = 2 * 3600


@dataclasses.dataclass(frozen=True)
class WgPsk:
    """The preshared key lines of a network secret: the roots (1 or 2) and the
    peer measurements set without a key."""

    roots: tuple[k8s_join.WgPskRoot, ...]
    without: tuple[str, ...] = ()


def wg_psk_path(pool: pathlib.Path) -> pathlib.Path:
    return _image_dir(pool) / "keys" / WG_PSK_FILE


def load_wg_psk(path: pathlib.Path) -> tuple[k8s_join.WgPskRoot, ...] | None:
    """The roots kept at ``path``, or None when there is no file;
    :class:`K8sError` when it does not read."""
    if not path.is_file():
        return None
    try:
        doc = json.loads(path.read_text(encoding="ascii"))
        roots = tuple(k8s_join.parse_wg_psk(f"{r['epoch']} {r['from']} {r['root']}") for r in doc["roots"])
        k8s_join._check_wg_psk([r.line() for r in roots])
    except (OSError, ValueError, KeyError, TypeError, k8s_join.NetRefused) as e:
        raise K8sError(f"{path} does not read as the pool's WireGuard preshared key roots ({e}). Nothing was sent") \
            from None
    return roots


def save_wg_psk(pool: pathlib.Path, roots: tuple[k8s_join.WgPskRoot, ...]) -> pathlib.Path:
    """``roots`` written to the pool's :data:`WG_PSK_FILE` (0600), beside then
    renamed over: before the network secret that carries them is sent, so the
    tool never loses a root a node holds."""
    path = wg_psk_path(pool)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    doc = {"roots": [{"epoch": r.epoch, "from": r.start, "root": r.root.hex()} for r in roots]}
    image._write_private_text(tmp, json.dumps(doc, sort_keys=True) + "\n")
    os.replace(tmp, path)
    return path


def wg_psk_for(pool: pathlib.Path, doc: dict[str, Any], a: argparse.Namespace, *,
               now: float | None = None, urandom: Callable[[int], bytes] = os.urandom,
               log: Callable[[str], None] = _say) -> WgPsk | None:
    """The preshared key lines of the network secret ``register`` or ``net
    set`` is about to render, or None for a pool built before
    the preshared keys (its nodes read ``OCCAM-K8S-NET/1``; the options are refused there).
    Nothing is written: :func:`save_wg_psk` after the secret rendered.

    The roots: ``--wg-psk-from POOL``'s (another pool of the same cluster: a
    pair of nodes of two pools derives its key from the same root, so every
    pool of a cluster carries the same roots), else this pool's file, else
    one new root (32 bytes of ``os.urandom``, epoch 1, from now) when the pool
    has never stored one. A root whose successor's ``from`` has passed is
    dropped. ``--rotate-wg-psk`` adds a new root from
    :data:`WG_PSK_LEAD_SECS` ahead (refused while one is still ahead): give
    the same rotated file to the other pools of the cluster with
    ``--wg-psk-from`` before that time."""
    without = tuple(x.lower() for x in (getattr(a, "peer_without_psk", None) or []))
    rotate = bool(getattr(a, "rotate_wg_psk", False))
    source = getattr(a, "wg_psk_from", None)
    if not doc["image"].get(WG_PSK):
        if without or rotate or source:
            raise K8sError("--peer-without-psk, --rotate-wg-psk and --wg-psk-from are for a pool built with the preshared keys "
                           "(its nodes require a WireGuard preshared key); this pool's nodes read none. Build a new "
                           f"pool and move to it ({PROG} upgrade). Nothing was sent")
        return None
    t = int(time.time() if now is None else now)
    mine = wg_psk_path(pool)
    if source:
        roots = load_wg_psk(wg_psk_path(pathlib.Path(source)))
        if roots is None:
            raise K8sError(f"--wg-psk-from {source}: no {wg_psk_path(pathlib.Path(source))}. Nothing was sent")
        held = load_wg_psk(mine)
        if held is not None and held != roots:
            log(f"the pool's WireGuard preshared key roots replaced by {source}'s: a node of this pool and a node "
                "still on the old roots have no session until both claimed the new network secret")
    else:
        roots = load_wg_psk(mine)
    if roots is None:
        recorded = ((doc.get("registered") or {}).get("net") or {}).get("wg_psk")
        if recorded:
            raise K8sError(f"{mine} is missing while the network secret last stored carries roots (epochs "
                           f"{', '.join(str(r['epoch']) for r in recorded)}): a new root would cut every link of "
                           "the mesh until every node claimed it. Restore the file, or give --wg-psk-from another "
                           "pool of the cluster. Nothing was sent")
        roots = (k8s_join.WgPskRoot(1, t, urandom(32)),)
        log(f"a new WireGuard preshared key root (epoch 1), kept in {mine} (0600): every pool of this cluster "
            f"carries it (--wg-psk-from {pool})")
    while len(roots) > 1 and roots[1].start <= t:
        roots = roots[1:]
    if rotate:
        if roots[-1].start > t:
            raise K8sError(f"a root (epoch {roots[-1].epoch}) is already ahead, from {_utc(roots[-1].start)}: rotate "
                           "again once it is in use. Nothing was sent")
        new = k8s_join.WgPskRoot(roots[-1].epoch + 1, t + WG_PSK_LEAD_SECS, urandom(32))
        roots = (*roots, new)
        log(f"a new WireGuard preshared key root (epoch {new.epoch}) in use from {_utc(new.start)}: give it to the "
            "cluster's other pools before then (net set --wg-psk-from)")
    return WgPsk(roots=tuple(roots), without=without)


def wg_psk_upgrade_problem(old_pool: pathlib.Path, old: dict[str, Any], new_pool: pathlib.Path,
                           new: dict[str, Any]) -> str | None:
    """Why the nodes of ``new`` would have no WireGuard session with those of
    ``old`` while ``occam-k8s upgrade`` replaces one by the other, or None:
    a new pool built before the preshared keys has nothing to agree on; one built
    since needs, against an old pool built since too, the same roots in both
    pools' files, and against an old pool built before, the old measurement
    among its ``peers_without_psk`` (its nodes have no preshared key)."""
    if not new["image"].get(WG_PSK):
        return None
    rec = ((new.get("registered") or {}).get("net") or {})
    if not rec.get("wg_psk"):
        return (f"the new pool's network secret carries no WireGuard preshared key root as {new_pool}/{POOL_FILE} "
                f"records it: store it again ({PROG} net set --pool {new_pool} ...)")
    if old["image"].get(WG_PSK):
        mine, theirs = load_wg_psk(wg_psk_path(old_pool)), load_wg_psk(wg_psk_path(new_pool))
        if mine is None or theirs is None or mine != theirs:
            return (f"the two pools do not carry the same WireGuard preshared key roots ({wg_psk_path(old_pool)}, "
                    f"{wg_psk_path(new_pool)}): a new node and an old one would have no session. Run `{PROG} net set "
                    f"--pool {new_pool} ... --wg-psk-from {old_pool}` and let the new nodes claim it")
        return None
    old_m = old["registered"]["measurement"].lower()
    if old_m not in (rec.get("peers_without_psk") or []):
        return (f"the old pool's nodes have no WireGuard preshared key (built before the preshared keys) and the new pool's "
                f"network secret does not name their measurement {old_m[:16]}... without one: run `{PROG} net set "
                f"--pool {new_pool} ... --peer-measurement {old_m} --peer-without-psk {old_m}` first")
    return None


def _utc(ts: int) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def net_secret(m: dict[str, Any], a: argparse.Namespace, psk: WgPsk | None = None) -> bytes | None:
    """The network secret's bytes (:func:`occam.k8s_join.render_net`) from
    ``register``'s options, checked before any request, or None when no
    ``--decision-plane-measurement`` is given (the service's value is kept).
    With ``psk`` (:func:`wg_psk_for`), ``OCCAM-K8S-NET/2``, its preshared key
    lines included; without, ``OCCAM-K8S-NET/1`` (a pool built before the preshared keys).

    The peers a node admits: the image's own expected measurement, always
    first, then each ``--peer-measurement``. The decision-plane measurements
    are the ones whose signer evidence a node accepts: every deployment of
    oCCAM moves that measurement, and a node then refuses its peers' new EATs
    until this secret is stored again with the new value and claimed again
    by the node, or the node is replaced."""
    dps = [d.lower() for d in (a.decision_plane_measurement or [])]
    if not dps:
        if (a.peer_measurement or a.egress_registry or a.cluster_cidr is not None
                or getattr(a, "peer_without_psk", None) or getattr(a, "rotate_wg_psk", False)
                or getattr(a, "wg_psk_from", None)):
            raise K8sError("--peer-measurement, --peer-without-psk, --cluster-cidr, --egress-registry, "
                           "--rotate-wg-psk and --wg-psk-from write the network secret, which needs "
                           "--decision-plane-measurement. Nothing was sent")
        return None
    em = m.get("expected_measurement")
    if em is None:
        raise K8sError("the image's manifest names no expected measurement: a node admits its peers by it. "
                       "Nothing was sent")
    peers = [em] + [x.lower() for x in (a.peer_measurement or [])]
    try:
        return k8s_join.render_net(dps, peers, a.cluster_cidr or DEFAULT_CLUSTER_CIDR, list(a.egress_registry or []),
                                   wg_psk=None if psk is None else psk.roots,
                                   peers_without_psk=() if psk is None else psk.without)
    except k8s_join.NetRefused as e:
        raise K8sError(f"the network secret is refused: {e}. Nothing was sent") from None


def net_record(net: bytes) -> dict[str, Any]:
    """What ``pool.json`` records of a network secret just stored
    (``registered.net``): its pins as :func:`occam.k8s_join.parse_net`
    reads them back from the very bytes stored, and when. A public record
    (measurements, a network, registries), never what a node holds: a node
    takes a new value at its next claim. Of the preshared key roots
    (``OCCAM-K8S-NET/2``), their epochs and starts only, never a root."""
    parsed = k8s_join.parse_net(net)
    rec: dict[str, Any] = {"decision_plane": list(parsed.decision_plane), "peers": list(parsed.peers),
                           "cluster_cidr": parsed.cluster_cidr, "registries": list(parsed.registries),
                           "stored_at": _now()}
    if parsed.version == 2:
        rec["wg_psk"] = [{"epoch": r.epoch, "from": r.start}
                         for r in (k8s_join.parse_wg_psk(v) for v in parsed.wg_psk)]
        rec["peers_without_psk"] = list(parsed.peers_without_psk)
    return rec


def _write_tmp(path: pathlib.Path, data: bytes, log: Callable[[str], None]) -> None:
    if path.exists():
        log(f"{path} was left by an earlier run: shredded first")
        image.shred(path)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def cmd_register(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    out = _image_dir(pool)
    m = image.load_manifest(out)
    problem = pool_image_problem(m)
    if problem:
        raise K8sError(f"{out} is not a node image: {problem}")
    cp = _pool_cp(doc)
    image.check_cp(m, cp)
    files = _join_args(a)
    join = read_join_files(*files) if files else None   # before any request
    if join is not None:
        # A pool registered already: its running nodes take this join secret
        # at their next claim, so the rule of `join rotate` holds.
        problem = join_ca_problem(doc.get("registered"), join)
        if problem:
            raise K8sError(f"{problem}. Nothing was sent")
    psk = wg_psk_for(pool, doc, a, log=log) if a.decision_plane_measurement else None
    net = net_secret(m, a, psk)                          # before any request
    allowlist = _allowlist_arg(doc, a.allowlist, clear=False) if a.allowlist else None   # before any request too
    key = _load_key(a)
    if psk is not None:
        save_wg_psk(pool, psk.roots)                     # kept before the secret that carries them is sent
    # Each value signed by the key the pool's nodes pin, before
    # any request; `join` and `net` stay the payloads, which pool.json's
    # records read.
    join_signed = sign_pool_secret(doc, JOIN_NAME, join, key) if join is not None else None
    net_signed = sign_pool_secret(doc, NET_NAME, net, key) if net is not None else None
    api = api if api is not None else _client(a, cp)
    fw = argparse.Namespace(ovmf=a.ovmf, firmware=a.firmware, cp=cp, dry_run=False, insecure=a.insecure,
                            ca_cert=a.ca_cert)
    image.resolve_firmware_arg(fw, m["profile"], log)
    ovmf = fw.ovmf
    name = f"{m['image_id']}-{JOIN_NAME}"
    before = None
    tmp = pool / JOIN_TMP
    values: list[str] = []
    net_name = f"{m['image_id']}-{NET_NAME}"
    ntmp = pool / NET_TMP
    nbefore = None
    customer = is_customer(doc)
    if customer:
        # Customer mode: nothing of the pool on oCCAM; image.register writes each
        # value whole to keys/NAME.kept, checked below in place of a read back.
        for short, given in ((JOIN_NAME, join), (NET_NAME, net)):
            if given is None and kept_whole_problem(out, short, None) is not None:
                raise K8sError(f"key mode customer: no {out / 'keys' / (short + '.kept')} and no value given: "
                               + ("give --join-server, --join-token and --join-ca" if short == JOIN_NAME else
                                  "give --decision-plane-measurement (the decision plane's measurement, whose "
                                  "signer evidence a node accepts for its peers' EATs)")
                               + ". Nothing was written")
    elif net is None and _secret_row(api, a.tenant_id, net_name) is None:
        raise K8sError(f"the service holds no {net_name!r}: give --decision-plane-measurement (the decision "
                       "plane's measurement, whose signer evidence a node accepts for its peers' EATs). "
                       "Nothing was written")
    if join is not None:
        row = None if customer else _secret_row(api, a.tenant_id, name)
        before = row.get("updated_at") if row else None
        _write_tmp(tmp, join_signed, log)
        values = [f"{JOIN_NAME}={tmp}"]
    if net is not None:
        nrow = None if customer else _secret_row(api, a.tenant_id, net_name)
        nbefore = nrow.get("updated_at") if nrow else None
        _write_tmp(ntmp, net_signed, log)
        values.append(f"{NET_NAME}={ntmp}")
    try:
        res = image.register(out, api, key, a.policies, ovmf=ovmf, tenant_id=a.tenant_id, tcb_policy=a.tcb_policy,
                             domain=urllib.parse.urlsplit(cp).netloc, listen=a.listen,
                             log=lambda s: log(f"occam-image: {s}"), replace_secrets=a.replace_secrets,
                             secret_values=values, kept_elsewhere=a.kept_elsewhere, ca_cert=a.ca_cert)
        if customer:
            # The kept files image.register wrote, held to the values
            # given (or present when none was), before the copies are shredded.
            for short, given in ((JOIN_NAME, join_signed), (NET_NAME, net_signed)):
                problem = kept_whole_problem(out, short, given)
                if problem:
                    raise K8sError(f"key mode customer: {problem} (occam-k8s shreds its temporary copy anyway)")
                if given is not None:
                    log(f"{m['image_id']}-{short} not stored by oCCAM (key mode customer): written whole to "
                        f"{out / 'keys' / (short + '.kept')} for the pool's releaser, read back")
            if join is not None or net is not None:
                log(CUSTOMER_RESTART_WHY)
        elif join is not None:
            join_read_back(api, a.tenant_id, name, res["policy_id"], before, tmp, key_mode=m["key_mode"], out=out)
            log(f"{name!r} stored ({'a share, yours in ' + str(out / 'keys' / (JOIN_NAME + '.kept')) if m['key_mode'] == 'split' else 'whole'}), "
                "bound to the image's policy, read back")
        elif _secret_row(api, a.tenant_id, name) is None:
            raise K8sError(f"the service holds no {name!r}: give --join-server, --join-token and --join-ca")
        if net is not None and not customer:
            join_read_back(api, a.tenant_id, net_name, res["policy_id"], nbefore, ntmp, key_mode=m["key_mode"],
                           out=out, short=NET_NAME, source="the network secret is rendered from your options")
            log(f"{net_name!r} stored ({'a share, yours in ' + str(out / 'keys' / (NET_NAME + '.kept')) if m['key_mode'] == 'split' else 'whole'}): "
                f"{len(a.decision_plane_measurement)} decision-plane measurement(s), "
                f"{1 + len(a.peer_measurement or [])} peer measurement(s), read back; a running node reads it at "
                "its next claim")
    finally:
        if join is not None:
            image.shred(tmp)
            log(f"{tmp} (occam-k8s's temporary copy, not yours) shredded; your three join files are untouched")
        if net is not None:
            image.shred(ntmp)
            log(f"{ntmp} (occam-k8s's temporary copy of the network secret) shredded")
    prev = doc.get("registered") or {}
    ca_hash = join_ca_hash(join) if join is not None else prev.get("join_ca_hash")
    ca_digest = join_ca_identity(join) if join is not None else prev.get("join_ca_digest")
    # A join secret stored again over a registered pool's is a rotation for
    # its running nodes; otherwise the last rotation's time is kept.
    rotated_at = _now() if join is not None and doc.get("registered") is not None else prev.get("join_rotated_at")
    doc["registered"] = {"measurement": res["measurement"], "policy_id": str(res["policy_id"]),
                         "set_epoch": int(res["set_epoch"]), "join_stored": True, "net_stored": True,
                         "registered_at": _now(), "join_ca_hash": ca_hash, "join_ca_digest": ca_digest,
                         "join_rotated_at": rotated_at,
                         "net": net_record(net) if net is not None else prev.get("net"),
                         # Where the pool's secrets are (this tool's record, not an attestation).
                         "secrets_held_by": "releaser" if customer else "occam"}
    save_pool(pool, doc)
    log(f"pool {pool}: image {m['image_id']} registered ({res['measurement'][:16]}...); next: {PROG} credential "
        f"issue --pool {pool} --nodes N --lifetime 30d ...")
    declare_kubernetes(api, str(res["policy_id"]), m["image_id"], pool, log=log)
    if allowlist is not None:
        allowlist_set(pool, doc, api, key, a.policies, allowlist, tenant_id=a.tenant_id, log=log)
    return 0


# ── what the pool's image is ─────────────────────────────────────────────────


def declare_kubernetes(api: Any, policy_id: str, image_id: str, pool: pathlib.Path, *,
                       log: Callable[[str], None] = _say) -> bool:
    """Declare the pool's image policy ``image-<id>`` an image of
    Kubernetes nodes (``PUT /api/v1/policies/{id}/image-kind``), once:
    ``GET`` first, nothing sent when it is declared already.

    The enclave and attestation listings derive each enclave's role; a node
    of a pool in the customer key mode, whose join secret oCCAM does not
    store, is listed as a cVM unless the image's policy carries this
    declaration. Declared, not attested: a label, nothing is decided on it.
    ``True`` when the service holds the declaration; ``False`` on a service
    without the image-kind route (axum's own 404 for a path no route matches,
    said).
    Any other refusal raises :class:`K8sError`."""
    pname = image.policy_name(image_id)
    try:
        held = (api.get_policy_image_kind(policy_id) or {}).get("kind")
        if held == "k8s_node":
            log(f"{pname} already declared an image of Kubernetes nodes")
            return True
        answer = api.declare_policy_image_kind(policy_id, "k8s_node") or {}
    except ApiError as e:
        if e.status == 404 and not e.error_code:
            log(f"WARNING: the service has no image-kind route (an older service): its listings show this "
                f"pool's nodes as Kubernetes nodes only while it stores {image_id}-{JOIN_NAME}. Run `{PROG} "
                f"declare-kubernetes --pool {pool} ...` once it is upgraded")
            return False
        raise K8sError(f"the service refused to declare {pname} an image of Kubernetes nodes: {e}. Run `{PROG} "
                       f"declare-kubernetes --pool {pool} ...` again; the pool's registration is kept") from None
    if answer.get("kind") != "k8s_node":
        raise K8sError(f"the service answered kind {answer.get('kind')!r} for {pname}, not k8s_node")
    log(f"{pname} declared an image of Kubernetes nodes: the listings show its nodes as such (declared, not "
        "attested)")
    return True


def cmd_declare_kubernetes(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    """``declare-kubernetes --pool DIR``: the declaration of a pool
    registered without it (``register`` makes it). Idempotent."""
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    reg = doc.get("registered")
    if reg is None:
        raise K8sError(f"the pool's image is not registered: `{PROG} register --pool {pool} ...` declares it. "
                       "Nothing was sent")
    api = api if api is not None else _client(a, _pool_cp(doc))
    return 0 if declare_kubernetes(api, reg["policy_id"], doc["image"]["id"], pool, log=log) else 1


# ── allowlist ────────────────────────────────────────────────────────────────

#: The NRI plugin's JSON Schema of an allowlist, a byte-identical copy of
#: the plugin's own schema (a test holds the two), read
#: as it is: the format's rules are not restated here.
ALLOWLIST_SCHEMA_FILE = pathlib.Path(__file__).parent / "_k8s_schema" / "allowlist.schema.json"

# The keywords that carry no rule.
_SCHEMA_ANNOTATIONS = frozenset({"description", "title", "$schema", "$id", "$defs"})
#: The keywords that carry a rule this reader applies (``maxItems`` and
#: ``uniqueItems`` for the secret volumes).
_SCHEMA_RULES = frozenset({
    "$ref", "type", "const", "enum", "pattern", "minimum", "maximum", "minItems", "maxItems", "uniqueItems",
    "items", "properties", "additionalProperties", "required"})
_SCHEMA_TYPES: dict[str, Callable[[Any], bool]] = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


def _schema_problem(v: Any, node: dict[str, Any], root: dict[str, Any], at: str) -> str | None:
    """The first rule of ``node`` (a JSON Schema 2020-12 subschema) that ``v``
    breaks, or ``None``. Only the keywords the plugin's schema uses are read;
    any other is refused, so that a schema grown a keyword this reader does
    not apply stops a signature instead of passing unchecked."""
    unknown = set(node) - _SCHEMA_ANNOTATIONS - _SCHEMA_RULES
    if unknown:
        raise K8sError(f"{ALLOWLIST_SCHEMA_FILE}: keyword(s) {sorted(unknown)} this SDK does not apply: "
                       "update occam-sdk. Nothing was sent")
    if "$ref" in node:
        ref = node["$ref"]
        if not ref.startswith("#/$defs/") or ref[len("#/$defs/"):] not in root.get("$defs", {}):
            raise K8sError(f"{ALLOWLIST_SCHEMA_FILE}: reference {ref!r} not under #/$defs. Nothing was sent")
        problem = _schema_problem(v, root["$defs"][ref[len("#/$defs/"):]], root, at)
        if problem:
            return problem
    if "type" in node:
        types = node["type"] if isinstance(node["type"], list) else [node["type"]]
        if not any(_SCHEMA_TYPES[t](v) for t in types):
            return f"{at} is not of type {' or '.join(types)}"
    if "const" in node and v != node["const"]:
        return f"{at} is not {node['const']!r}"
    if "enum" in node and v not in node["enum"]:
        return f"{at} is not one of {node['enum']}"
    if isinstance(v, str) and "pattern" in node and not re.search(node["pattern"], v):
        return f"{at} {v!r} does not match {node['pattern']!r}"
    if isinstance(v, int) and not isinstance(v, bool):
        if "minimum" in node and v < node["minimum"]:
            return f"{at} {v} is below {node['minimum']}"
        if "maximum" in node and v > node["maximum"]:
            return f"{at} {v} is above {node['maximum']}"
    if isinstance(v, list):
        if "minItems" in node and len(v) < node["minItems"]:
            return f"{at} holds fewer than {node['minItems']} item(s)"
        if "maxItems" in node and len(v) > node["maxItems"]:
            return f"{at} holds more than {node['maxItems']} item(s)"
        if node.get("uniqueItems") is True:
            seen: set[str] = set()
            for x in v:
                k = json.dumps(x, sort_keys=True)
                if k in seen:
                    return f"{at} holds the item {x!r} twice"
                seen.add(k)
        if "items" in node:
            for i, x in enumerate(v):
                problem = _schema_problem(x, node["items"], root, f"{at}[{i}]")
                if problem:
                    return problem
    if isinstance(v, dict):
        for k in node.get("required", []):
            if k not in v:
                return f"{at} lacks the key {k!r}"
        props = node.get("properties", {})
        extra = node.get("additionalProperties", True)
        for k, x in v.items():
            if k in props:
                problem = _schema_problem(x, props[k], root, f"{at}.{k}")
            elif extra is False:
                problem = f"{at} has the key {k!r}, which the node's plugin does not know"
            elif isinstance(extra, dict):
                problem = _schema_problem(x, extra, root, f"{at}.{k}")
            else:
                problem = None
            if problem:
                return problem
    return None


def allowlist_schema_problem(allowlist: Any) -> str | None:
    """Why the node's NRI plugin would refuse to load ``allowlist``, by its
    own JSON Schema (:data:`ALLOWLIST_SCHEMA_FILE`, read as it is), or
    ``None``. The service and the agent check only an allowlist's size and
    ``schema`` key; a signed allowlist the plugin cannot load makes every node
    of the pool refuse every new container, so it is refused
    here, before it is signed. The schema does not hold every rule the
    plugin's loader holds (an entry's id unique, for one); those are refused
    on the node."""
    root = json.loads(ALLOWLIST_SCHEMA_FILE.read_text(encoding="utf-8"))
    return _schema_problem(allowlist, root, root, "$")


def _allowlist_arg(doc: dict[str, Any], path: str | None, *, clear: bool) -> dict[str, Any] | None:
    """The allowlist a command sets (``None`` with ``--clear``), read and
    checked before any request; refused for a pool whose nodes pin no
    signer: they would never read it."""
    from . import tenant_signing as ts  # noqa: PLC0415

    if not doc["image"].get("policy_signer"):
        raise K8sError("the pool's nodes pin no policy key (node-image build without --policy-signer): they "
                       "enforce their measured root's allowlist and never read a signed one. Rebuild the node "
                       "image with --policy-signer <your key's thumbprint>. Nothing was sent")
    if clear:
        return None
    try:
        allowlist = ts.read_k8s_allowlist(path)
    except (OSError, ValueError) as e:
        raise K8sError(f"--allowlist {path}: {e}. Nothing was sent") from None
    problem = allowlist_schema_problem(allowlist)
    if problem:
        raise K8sError(f"--allowlist {path}: {problem}: the pool's nodes could not load it (their NRI plugin's "
                       "schema, packaged in this SDK). Nothing was sent")
    return allowlist


def allowlist_set(pool: pathlib.Path, doc: dict[str, Any], api: Any, key: Any, policies_file: str,
                  allowlist: dict[str, Any] | None, *, tenant_id: str | None,
                  log: Callable[[str], None] = _say) -> int:
    """Set (or, ``None``, clear) the Kubernetes allowlist of the image's
    policy, in the tenant's file and in the service, then re-sign the set at
    the next epoch: the stored digests compared with the file's first, a
    difference stopping before anything is signed. Returns the new epoch."""
    from . import tenant_signing as ts  # noqa: PLC0415

    if allowlist is not None:
        problem = allowlist_schema_problem(allowlist)
        if problem:
            raise K8sError(f"the allowlist: {problem}: the pool's nodes could not load it. Nothing was sent")
    name = image.policy_name(doc["image"]["id"])
    path = pathlib.Path(policies_file)
    try:
        defs = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise K8sError(f"--policies {path}: {e}. Nothing was sent") from None
    pols = defs if isinstance(defs, list) else defs["policies"]
    mine = next((p for p in pols if p.get("name") == name), None)
    if mine is None:
        raise K8sError(f"{path} holds no policy {name!r}: register the image first ({PROG} register). "
                       "Nothing was sent")
    state = api.get_policy_signature(tenant_id)
    me = ts.signer_thumbprint(key)
    if state.get("signer") != me or doc["image"].get("policy_signer") != me:
        raise K8sError(f"the tenant's key is {state.get('signer')}, the pool's nodes pin "
                       f"{doc['image'].get('policy_signer')}, --key is {me}: the three must be one. Nothing was sent")
    if allowlist is None:
        mine.pop("k8s_allowlist", None)
    else:
        mine["k8s_allowlist"] = allowlist
    existing = next((e for e in api.list_policies(tenant_id) if e["name"] == name), None)
    if existing is None:
        raise K8sError(f"the service holds no policy {name!r}: register the image first. Nothing was sent")
    api.update_policy(existing["id"], ts.create_policy_body(mine, tenant_id=tenant_id), acknowledge_unsigned=True)
    path.write_text(json.dumps(defs, indent=2) + "\n", encoding="utf-8")
    signed = ts.policy_digests(pols)
    stored = {e["name"]: e["digest"] for e in api.get_policy_signature(tenant_id)["policies"]}
    if signed != stored:
        raise K8sError(f"the service stores policies whose digests differ from your file's: nothing signed. "
                       f"Compare {path} with GET /policies/{{id}}")
    epoch = int(state["set_epoch"]) + 1
    api.submit_policy_signature_confirmed(
        epoch, ts.sign_policy_set(key, state["tenant_id"], epoch, pols), tenant_id=tenant_id, log=log,
        remedy=f"run `{PROG} allowlist set` again with the same arguments: it signs the set the service holds")
    if allowlist is None:
        log(f"policy {name!r}: Kubernetes allowlist cleared, set re-signed at epoch {epoch}: the nodes enforce "
            "their measured root's allowlist, by their agent's decision")
    else:
        sha = hashlib.sha256(ts.canonical_k8s_allowlist(allowlist)).hexdigest()
        log(f"policy {name!r}: Kubernetes allowlist {sha} signed at epoch {epoch}; each node's agent loads it at "
            "its next heartbeat")
    if doc.get("registered") is not None:
        doc["registered"]["set_epoch"] = epoch
        save_pool(pool, doc)
    return epoch


def cmd_allowlist_set(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    if bool(a.allowlist) == bool(a.clear):
        raise K8sError("--allowlist FILE or --clear, one of the two. Nothing was sent")
    allowlist = _allowlist_arg(doc, a.allowlist, clear=a.clear)
    key = _load_key(a)
    api = api if api is not None else _client(a, _pool_cp(doc))
    allowlist_set(pool, doc, api, key, a.policies, allowlist, tenant_id=a.tenant_id, log=log)
    return 0


# ── credential ──────────────────────────────────────────────────────────────


def _registration(pool: pathlib.Path, doc: dict[str, Any]) -> dict[str, Any]:
    if doc.get("registered") is None:
        raise K8sError(f"the pool's image is not registered: run `{PROG} register --pool {pool} ...` first")
    return image.load_registration(_image_dir(pool))


def cmd_credential_issue(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    reg = _registration(pool, doc)
    if a.nodes < 1:
        raise K8sError(f"--nodes {a.nodes}: at least 1. Nothing was sent")
    try:
        secs = image.credential_lifetime_secs(a.lifetime)
    except image.ImageError as e:
        raise K8sError(f"{e}. Nothing was sent") from None
    key = _load_key(a)
    api = api if api is not None else _client(a, _pool_cp(doc))
    issued = api.issue_enrolment_credential(tenant_id=reg["tenant"], lifetime_secs=secs, max_nodes=a.nodes,
                                            measurements=[reg["measurement"]],
                                            label=f"k8s pool image {reg['image_id']}", tenant_key=key)
    if a.out:
        path = pathlib.Path(a.out)
    else:
        d = pool / CRED_SUBDIR
        _mkdir_private(d)
        path = d / f"{issued.credential_id}.credential"
    try:
        enrolment_credential.write_credential_file(path, issued)
    except OSError as e:
        raise K8sError(f"credential {issued.credential_id} is registered and could not be written to {path}: {e}; "
                       f"revoke it ({PROG} credential revoke --pool {pool} --id {issued.credential_id})") from None
    doc["credentials"].append({"id": str(issued.credential_id), "file": str(path), "max_nodes": a.nodes,
                               "expires_at": issued.expires_at, "revoked": False})
    save_pool(pool, doc)
    log(f"credential {issued.credential_id}: {a.nodes} node(s) of measurement {reg['measurement'][:16]}..., "
        f"written to {path} (0600). Each boot of a node is a new node: {a.nodes} boot(s) use it up")
    return 0


def _current_credential(doc: dict[str, Any]) -> dict[str, Any] | None:
    live = [c for c in doc["credentials"] if not c.get("revoked")]
    return live[-1] if live else None


def cmd_credential_revoke(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    if a.id is not None:
        cred = next((c for c in doc["credentials"] if c["id"] == a.id), None)
        if cred is None:
            raise K8sError(f"credential {a.id} is not this pool's: revoke it with occam-credential revoke. "
                           "Nothing was sent")
    else:
        cred = _current_credential(doc)
        if cred is None:
            raise K8sError("the pool holds no credential that is not revoked. Nothing was sent")
    api = api if api is not None else _client(a, _pool_cp(doc))
    res = api.revoke_enrolment_credential(cred["id"], revoke_enclaves=a.revoke_enclaves)
    cred["revoked"] = True
    save_pool(pool, doc)
    log(f"credential {cred['id']} revoked" + (f", {res.get('enclaves_revoked', 0)} enclave(s) it admitted revoked"
                                              if a.revoke_enclaves else ": the nodes it admitted keep running"))
    return 0


# ── status ──────────────────────────────────────────────────────────────────


def _pool_enclaves(api: Any, tenant_id: str | None, image_id: str) -> list[dict[str, Any]]:
    pat = node_pattern(image_id)
    out = []
    for e in api.list_enclaves(tenant_id=tenant_id):
        try:
            node = k8s_controller.agent_node_id(str(e.get("node_id") or ""))
        except ValueError:
            continue
        if pat.fullmatch(node):
            out.append(dict(e, _node=node))
    return out


#: The history read a page at a time by ``status`` (the service's ceiling).
_HISTORY_PAGE = 100


#: How many pages ``status`` reads per node before it stops looking: the
#: newest 1000 records, about 16 hours of a node attesting once a minute.
#: Each page is a request, and the service's budget is per OAuth client: a
#: node that never passed, with a month of records, would otherwise cost
#: hundreds of requests on every ``status``.
_HISTORY_PAGES = 10


def _newest_passed_within(api: Any, enclave_id: str) -> tuple[dict[str, Any] | None, int, bool]:
    """``(record, read, whole)``: the enclave's newest passing attestation
    among its newest ``_HISTORY_PAGES`` pages (``None`` when none passed
    there), how many records were read, and whether that was its whole
    history. Read a page at a time, newest first, until one passed: never
    the first page only, since a node whose last records failed passed
    before them, and never past the bound."""
    offset = 0
    for _page in range(_HISTORY_PAGES):
        page = api.enclave_history(enclave_id, limit=_HISTORY_PAGE, offset=offset)
        offset += len(page)
        passed = [h for h in page if h.get("passed") is True]
        if passed:
            return max(passed, key=lambda h: str(h.get("created_at") or h.get("timestamp") or "")), offset, False
        if len(page) < _HISTORY_PAGE:
            return None, offset, True
    return None, offset, False


def _newest_passed(api: Any, enclave_id: str) -> dict[str, Any] | None:
    """:func:`_newest_passed_within`'s record alone."""
    return _newest_passed_within(api, enclave_id)[0]


def _no_pass_detail(read: int, whole: bool) -> str:
    """What ``status`` says of a node with no passing attestation found:
    none at all, or none among the newest records it read."""
    if whole:
        return "no passed attestation"
    return (f"no passed attestation in the newest {read} records (older ones not read: "
            f"OccamClient.enclave_history reads them all)")


def _measurement(api: Any, enclave_id: str, registered: str | None) -> dict[str, Any]:
    newest, read, whole = _newest_passed_within(api, enclave_id)
    if newest is None:
        return {"value": None, "source": MEASUREMENT_SOURCE, "compared": "none",
                "detail": _no_pass_detail(read, whole)}
    try:
        claims = k8s_controller.token_claims(api.get_attestation_jwt(str(newest["id"])))
    except (NotFound, ValueError) as e:
        return {"value": None, "source": MEASUREMENT_SOURCE, "compared": "none", "detail": str(e)[:200]}
    cpu = claims.get("cpu_claims") if isinstance(claims.get("cpu_claims"), dict) else {}
    value = cpu.get("measurement") if isinstance(cpu.get("measurement"), str) else None
    compared = "none" if value is None else ("registered" if registered and value.lower() == registered.lower()
                                             else "OTHER")
    return {"value": value, "source": MEASUREMENT_SOURCE, "compared": compared, "attestation_id": str(newest["id"])}


def upgrade_summary(doc: dict[str, Any]) -> dict[str, Any] | None:
    """The pool's ``upgrade`` as ``pool.json`` records it: this
    tool's own state, read locally, not an attestation; None without one."""
    up = doc.get("upgrade")
    if up is None:
        return None
    steps = up["steps"]
    left = [st["phase"] for st in steps if st["phase"] != "old_removed"]
    return {"to": up["to"], "to_image": up["to_image"], "replaced": len(steps) - len(left), "of": len(steps),
            "step": left[0] if left else ("done" if up["done_at"] else "the end"),
            "old_credentials_revoked": up["old_credentials_revoked"], "withdrawn_at": up["withdrawn_at"],
            "done_at": up["done_at"], "source": "pool.json, this tool's state, not an attestation"}


def collect_status(pool: pathlib.Path, doc: dict[str, Any], api: Any, tenant_id: str | None,
                   kube: k8s_controller.Kubectl | None) -> dict[str, Any]:
    """The pool as oCCAM lists it; with ``kube``, what the Kubernetes API
    declares, apart and labelled :data:`DECLARED`."""
    image_id = doc["image"]["id"]
    registered = (doc.get("registered") or {}).get("measurement")
    revs = api.list_revocations(tenant_id)
    nodes = []
    for e in _pool_enclaves(api, tenant_id, image_id):
        eid = str(e["id"])
        nodes.append({
            "node": e["_node"], "enclave_id": eid, "status": e.get("status"),
            "last_attestation": e.get("last_attestation"), "tcb_status": e.get("tcb_status"),
            "measurement": _measurement(api, eid, registered),
            "revocations": [{"reason": r.get("reason"), "revoked_at": r.get("revoked_at")}
                            for r in revs if str(r.get("enclave_id")) == eid and r.get("jti") is None],
        })
    ids = {c["id"] for c in doc["credentials"]}
    creds = [{k: c.get(k) for k in ("id", "status", "nodes_admitted", "max_nodes", "expires_at", "revoked_at")}
             for c in api.list_enrolment_credentials(tenant_id) if str(c.get("id")) in ids]
    out: dict[str, Any] = {"pool": str(pool), "image": image_id, "tee": doc["image"]["tee"],
                           "key_mode": doc["image"]["key_mode"],
                           "registered_measurement": registered, "nodes": nodes, "credentials": creds,
                           "kubernetes": None, "upgrade": upgrade_summary(doc)}
    if kube is not None:
        declared: dict[str, Any] = {"label": DECLARED, "error": None, "nodes": [], "declared_only": [],
                                    "other_images": []}
        try:
            listed = kube.nodes(k8s_node.NODE_LABEL)
        except (k8s_controller.KubernetesError, OSError) as e:
            declared["error"] = str(e)[:300]
            listed = []
        by_name = {n["name"]: n for n in listed}
        for n in nodes:
            n["declared_by_kubernetes_server"] = by_name.get(n["node"])
        live = {n["node"] for n in nodes if n["status"] != "revoked"}
        declared["nodes"] = listed
        # Only this pool's image's names are this pool's to account for: a
        # cluster joined by two pools (SEV-SNP and TDX) lists the other pool's
        # nodes too, which no enclave of this pool is: not flagged.
        mine = f"occam-image-{image_id}-"
        declared["declared_only"] = sorted(name for name in by_name if name not in live and name.startswith(mine))
        declared["other_images"] = sorted(name for name in by_name if not name.startswith(mine))
        out["kubernetes"] = declared
    return out


def render_status(st: dict[str, Any]) -> list[str]:
    lines = [f"pool {st['pool']}: image {st['image']} ({st['tee']}), registered measurement "
             f"{(st['registered_measurement'] or 'none')[:16]}...",
             f"nodes, as oCCAM lists them ({len(st['nodes'])}):"]
    if st.get("key_mode") == "customer":
        lines.insert(1, f"  {CUSTOMER_HELD} (the mode declared at build, not attested)")
    for n in st["nodes"]:
        m = n["measurement"]
        lines.append(f"  {n['node']}  enclave {n['enclave_id']}  {n['status']}  last attestation "
                     f"{n['last_attestation'] or 'none'}  tcb {n['tcb_status']}  measurement "
                     f"{(m['value'] or 'none')[:16]}... ({m['compared']})")
        for r in n["revocations"]:
            lines.append(f"      revoked {r['revoked_at']} ({r['reason']})")
    lines.append(f"  (measurement {MEASUREMENT_SOURCE}; a Relying Party verifies a result with occam.verify)")
    lines.append(f"credentials of the pool ({len(st['credentials'])}):")
    for c in st["credentials"]:
        lines.append(f"  {c['id']}  {c['status']}  {c['nodes_admitted']}/{c['max_nodes']} node(s)  expires "
                     f"{c['expires_at']}")
    u = st.get("upgrade")
    if u is not None:
        lines.append(f"upgrade to {u['to_image']} ({u['to']}): {u['replaced']} of {u['of']} replaced, step "
                     f"{u['step']}; old credentials revoked: {'yes' if u['old_credentials_revoked'] else 'no'}; "
                     f"measurement withdrawn: {u['withdrawn_at'] or 'no'}; done {u['done_at'] or 'no'} "
                     f"({u['source']})")
    k = st.get("kubernetes")
    if k is not None:
        lines.append(f"Kubernetes ({DECLARED}):")
        if k["error"]:
            lines.append(f"  [{DECLARED}] could not be read: {k['error']}")
        for n in k["nodes"]:
            lines.append(f"  [{DECLARED}] {n['name']}  Ready={n['ready']}  unschedulable={n['unschedulable']}  "
                         f"kubelet={n['kubelet_version']}")
        for name in k["declared_only"]:
            lines.append(f"  [{DECLARED}] {name}: carries the oCCAM label, and no live enclave of this pool is that "
                         "node")
        for name in k.get("other_images", []):
            lines.append(f"  [{DECLARED}] {name}: another image's node, not this pool's")
    return lines


def cmd_status(a: argparse.Namespace, *, api: Any = None, kubectl_argv: Sequence[str] | None = None,
               out: Callable[[str], None] = print) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    api = api if api is not None else _client(a, _pool_cp(doc))
    kube = None
    if a.kubectl:
        kube = k8s_controller.Kubectl(kubectl_argv or (a.kubectl,), kubeconfig=a.kubeconfig, context=a.context,
                                      log=lambda s: None)
    st = collect_status(pool, doc, api, a.tenant_id, kube)
    if a.json:
        out(json.dumps(st, indent=2, sort_keys=True))
    else:
        for line in render_status(st):
            out(line)
    return 0


# ── node add / node remove ──────────────────────────────────────────────────


def _host_config(a: argparse.Namespace, doc: dict[str, Any]) -> k8s_host.HostConfig:
    inst = a.host_instances_dir or (a.host_image_dir.rstrip("/") + "-instances")
    try:
        return k8s_host.HostConfig(ssh=a.host, image_dir=a.host_image_dir.rstrip("/") or "/", instances_dir=inst,
                                   image_guest=a.image_guest, ovmf=a.ovmf, tee=doc["image"]["tee"],
                                   bridge=a.bridge).checked()
    except k8s_host.HostError as e:
        raise K8sError(f"{e}. Nothing was done") from None


def _live_instances(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [i for i in doc["instances"] if i.get("removed_at") is None and i.get("state") != "failed"]


def _free_slots(doc: dict[str, Any], n: int, skip: Callable[[int], bool] | None = None) -> list[int]:
    used = {i["slot"] for i in doc["instances"] if i.get("removed_at") is None or i.get("kept")}
    free = [s for s in range(k8s_host.SLOT_MAX + 1) if s not in used and not (skip is not None and skip(s))]
    if len(free) < n:
        raise K8sError(f"{n} node(s) asked, {len(free)} slot(s) free (0 to {k8s_host.SLOT_MAX})")
    return free[:n]


def slot_plan(doc: dict[str, Any], n: int, image_id: str, *, avoid_taps: frozenset[str] | set[str] = frozenset(),
              avoid_macs: frozenset[str] | set[str] = frozenset()) -> list[tuple[int, str, str]]:
    """The slots, taps and MACs of ``n`` new instances of the pool ``doc``:
    the first free slots, a slot whose tap or MAC is in ``avoid_taps`` or
    ``avoid_macs`` (another pool's live instances on the same host, which
    ``upgrade`` passes: two image ids whose first 6 hex are equal give equal
    taps) skipped, not refused; a MAC another live instance of this pool
    holds refused (``Nothing was done``)."""
    def avoided(s: int) -> bool:
        return k8s_host.tap_name(image_id, s) in avoid_taps or k8s_host.mac_address(image_id, s) in avoid_macs

    slots = _free_slots(doc, n, avoided if avoid_taps or avoid_macs else None)
    macs = {i.get("mac") for i in doc["instances"] if i.get("removed_at") is None}
    plan = []
    for s in slots:
        mac = k8s_host.mac_address(image_id, s)
        if mac in macs:
            raise K8sError(f"slot {s}'s MAC {mac} is another live instance's. Nothing was done")
        macs.add(mac)
        plan.append((s, k8s_host.tap_name(image_id, s), mac))
    return plan


def _credential_for_add(a: argparse.Namespace, doc: dict[str, Any]) -> tuple[str, bytes]:
    if a.credential:
        path = pathlib.Path(a.credential)
    else:
        cur = _current_credential(doc)
        if cur is None:
            raise K8sError(f"the pool holds no credential: {PROG} credential issue --pool ... --nodes N first. "
                           "Nothing was done")
        path = pathlib.Path(cur["file"])
    try:
        meta = enrolment_credential.read_meta(path)
        data = path.read_bytes()
    except OSError as e:
        raise K8sError(f"the credential {path} (and its .meta): {e}. Nothing was done") from None
    cid = meta.get("credential_id")
    if not cid:
        raise K8sError(f"{path}.meta names no credential_id. Nothing was done")
    return cid, data


def _discard_failed_launch(cfg: k8s_host.HostConfig, ssh: k8s_host.Ssh, slot: int, tap: str, out: str,
                           log: Callable[[str], None]) -> str | None:
    """What a failed launch left on the host, removed: its instance stopped and
    its directory and tap deleted when the launch made them, else the
    credential's stage shredded. The time to record as ``removed_at``, or None
    when the instance it made could not be stopped (``node remove --slot``)."""
    if not k8s_host.launch_created(out, cfg, slot):
        rc, o = ssh.run(cfg.ssh, f"discard-{slot:03d}", k8s_host.discard_stage_script(cfg, slot))
        if rc != 0:
            log(f"instance {slot:03d} made nothing on {cfg.ssh}; shredding its credential's stage "
                f"{cfg.stage_path(slot)} failed (ssh exited {rc}: {o.strip()[-200:]}): shred it there")
        return _now()
    rc, o = ssh.run(cfg.ssh, f"stop-{slot:03d}",
                    k8s_host.stop_script(cfg, cfg.instance_dir(slot), False, tap=tap))
    if rc != 0:
        log(f"stopping the failed instance {cfg.instance_dir(slot)} on {cfg.ssh} failed (ssh exited {rc}: "
            f"{o.strip()[-200:]})")
        return None
    return _now()


def _releaser_unreachable_from_a_tap(m: dict[str, Any]) -> str | None:
    """Why the share releaser of a split or customer image ``m`` is out of reach
    of a node node add launches, or None. Every node is on a tap (a SEV-SNP cVM's on
    br-snp, a TD's on ``--bridge``), never on QEMU user networking, so an image
    built with that network's gateway, http://10.0.2.2:<port> (the host's
    address for a TD on image-guest.sh's default network), or with a loopback, which a guest resolves to itself, never
    reaches its releaser: its disks would stay locked whatever its measurement."""
    url = m.get("share_releaser_url")
    if m.get("key_mode") not in image.RELEASER_KEY_MODES or not url:
        return None
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host == image.QEMU_USER_NET_GATEWAY:
        why = "QEMU user networking's gateway, which a guest on a tap does not have"
    elif host.startswith("127.") or host in ("localhost", "::1"):
        why = "a loopback, which a guest resolves to itself"
    else:
        return None
    return (f"the image was built with --share-releaser-url {url}, {why}: unreachable from a tap, where node add "
            "launches every node, so its disks would stay locked. Build the image again with the address of the "
            "host's bridge its nodes reach (the address of the bridge their taps are on, for example "
            "http://192.0.2.1:8099)")


def check_credential_room(api: Any, tenant_id: str | None, cid: str, count: int) -> None:
    """The credential ``cid`` as oCCAM lists it: active, not revoked, with room
    for ``count`` more nodes (each boot is a new node), else :class:`K8sError`
    (``Nothing was done``). ``node add`` and ``upgrade`` ask it before any
    launch."""
    row = next((c for c in api.list_enrolment_credentials(tenant_id) if str(c.get("id")) == cid), None)
    if row is None:
        raise K8sError(f"the service lists no credential {cid}. Nothing was done")
    if row.get("status") != "active" or row.get("revoked_at"):
        raise K8sError(f"credential {cid} is {row.get('status')}: it admits no new node. {PROG} credential "
                       "issue first. Nothing was done")
    if row.get("max_nodes") is not None and int(row.get("nodes_admitted") or 0) + count > int(row["max_nodes"]):
        raise K8sError(f"credential {cid} has admitted {row.get('nodes_admitted')} of its {row['max_nodes']} "
                       f"node(s): no room for {count} more (each boot is a new node). Nothing was done")


def node_add_refusal(doc: dict[str, Any], m: dict[str, Any], count: int) -> str | None:
    """Why ``count`` more nodes of the pool ``doc`` (its image's manifest
    ``m``) cannot be launched, or None: a measured static address shared, or
    a split or customer image's releaser out of reach of a tap."""
    if doc["image"]["net"].startswith("static:") and len(_live_instances(doc)) + count > 1:
        return (f"the image was built with --net {doc['image']['net']}: its address is measured, so every node "
                "of it would carry the same one. One node only; build with --net dhcp for a pool")
    unreachable = _releaser_unreachable_from_a_tap(m)
    if unreachable:
        return unreachable
    return None


def launch_notes(doc: dict[str, Any], cfg: k8s_host.HostConfig, pool: pathlib.Path,
                 log: Callable[[str], None]) -> None:
    """What a launch of the pool's nodes does not verify, or leaves to the
    customer, said before it."""
    if doc["image"]["tee"] == "TDX":
        log("Intel TDX: each TD on a tap of bridge " + str(cfg.bridge) + " (image-guest.sh GUEST_NET=tap): only "
            "QEMU's netdev backend changes, the -device list and the profile's tdx.devices do not. The TD "
            "measurement (MRTD, RTMR0 to RTMR2) was checked unchanged under it for the profile "
            "tdx-u2510-4c-8g, on one host (the SDK guide, 11-kubernetes-nodes.md): check another profile "
            "or host before relying on it. A TD whose bridge gives it no DHCP or no route to the service is "
            "refused its keys whatever its measurement")
    if doc["image"]["key_mode"] == "split":
        log(f"a split-key image: its nodes open their disks only while the share releaser runs (occam-image "
            f"releaser {_image_dir(pool)} --decision-plane-measurement <96 hex>); not started here")
    elif is_customer(doc):
        log(f"a customer-key image: its nodes open their disks, join and admit their peers only while the pool's "
            f"releaser runs (occam-image releaser {_image_dir(pool)} --release-key K --release-log L, or "
            f"--decision-plane-measurement <96 hex>); {CUSTOMER_HELD}; not started here")


def host_preflight(cfg: k8s_host.HostConfig, ssh: k8s_host.Ssh, pool: pathlib.Path, m: dict[str, Any], *,
                   dry_run: bool, log: Callable[[str], None]) -> None:
    """The host's preflight (:func:`occam.k8s_host.preflight_script`) for the
    pool's image, or :class:`K8sError` (``Nothing was launched``)."""
    manifest_sha = image.sha256_file(_image_dir(pool) / "manifest.json")
    rc, out = ssh.run(cfg.ssh, "preflight", k8s_host.preflight_script(cfg, manifest_sha, m["profile"]["ovmf"]["sha256"]))
    if not dry_run:
        last = [ln for ln in out.splitlines() if ln.startswith("occam-k8s-preflight:")]
        if rc != 0 or not last or last[-1] != k8s_host.PREFLIGHT_OK:
            raise K8sError(f"the host refused: {last[-1] if last else out.strip()[-300:] or 'ssh exited ' + str(rc)}. "
                           "Nothing was launched")


def launch_instance(pool: pathlib.Path, doc: dict[str, Any], cfg: k8s_host.HostConfig, ssh: k8s_host.Ssh, *,
                    slot: int, tap: str, mac: str, cid: str, cred_bytes: bytes, image_id: str, dry_run: bool,
                    log: Callable[[str], None], taken: Collection[str] = ()) -> dict[str, Any] | None:
    """One instance of the pool launched on the host ``cfg``: the credential
    staged, the launch script run, the node line read; its record added to
    ``pool.json`` (``state`` ``launched``) and returned, None in a dry run. A
    failed launch is cleaned up on the host at once, recorded ``failed``, and
    raised (:class:`K8sError`). A node line naming a node the pool already
    holds live, or one of ``taken``, is such a failure: the host is not trusted, and a repeated name would have a
    second instance read ``verified`` on the first one's enclave."""
    inst = cfg.instance_dir(slot)
    held = {i.get("node") for i in _live_instances(doc)} | set(taken)
    ssh.put(cfg.ssh, cfg.stage_path(slot), cred_bytes)
    rc, out = ssh.run(cfg.ssh, f"launch-{slot:03d}", k8s_host.launch_script(cfg, slot, tap, mac, image_id))
    if dry_run:
        return None
    node = k8s_host.parse_node_line(out, image_id)
    # Each instance names the host it runs on: node remove stops it there,
    # whatever host a later node add names.
    rec = {"slot": slot, "dir": inst, "tap": tap, "mac": mac, "node": node, "host": cfg.record(),
           "launched_at": _now(), "removed_at": None, "kept": False, "credential": cid, "state": "launched"}
    doc["instances"].append(rec)
    repeated = node is not None and node in held
    if rc != 0 or node is None or repeated:
        why = (f"did not reach switch_root (image-guest.sh exited {rc}: "
               f"{' | '.join(out.strip().splitlines()[-3:])})" if rc != 0
               else "printed no 'occam-init: node' line" if node is None
               else f"printed the node line of {node}, a node this pool already holds: never taken for a new node "
                    "(a host repeating a name, or a line read twice)")
        if repeated:
            rec["node"] = None
        rec["state"] = "failed"
        rec["removed_at"] = _discard_failed_launch(cfg, ssh, slot, tap, out, log)
        save_pool(pool, doc)
        left = ("stopped and removed from the host, its slot free" if rec["removed_at"] else
                f"NOT cleaned up on {cfg.ssh}: {PROG} node remove --pool {pool} --slot {slot}")
        raise K8sError(f"instance {slot:03d} ({inst}) {why}; recorded as failed, {left}. "
                       "Stopped: no further node launched")
    save_pool(pool, doc)
    log(f"instance {slot:03d}: node {node} launched (tap {tap}, MAC {mac}); waiting for oCCAM to say verified")
    return rec


def wait_verified(api: Any, tenant_id: str | None, image_id: str, node: str, wait_secs: float, *,
                  sleep: Callable[[float], None], clock: Callable[[], float]) -> tuple[bool, list[str]]:
    """Whether oCCAM lists an enclave of ``node`` ``verified`` within
    ``wait_secs`` (asked every :data:`WAIT_POLL_SECS`), and the statuses it
    listed last."""
    deadline = clock() + wait_secs
    while True:
        hit = [e for e in _pool_enclaves(api, tenant_id, image_id) if e["_node"] == node]
        if any(e.get("status") == "verified" for e in hit):
            return True, [str(e.get("status")) for e in hit]
        if clock() >= deadline:
            return False, [str(e.get("status")) for e in hit]
        sleep(WAIT_POLL_SECS)


def cmd_node_add(a: argparse.Namespace, *, api: Any = None, ssh: k8s_host.Ssh | None = None,
                 sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic,
                 log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    up = doc.get("upgrade")
    if up is not None:
        raise K8sError(f"pool {pool} is being upgraded (or was upgraded) to image {up['to_image']} in {up['to']}: "
                       "add nodes to that pool. Nothing was done")
    _registration(pool, doc)
    image_id = doc["image"]["id"]
    if a.count < 1:
        raise K8sError(f"--count {a.count}: at least 1. Nothing was done")
    cfg = _host_config(a, doc)
    m = image.load_manifest(_image_dir(pool))
    refusal = node_add_refusal(doc, m, a.count)
    if refusal:
        raise K8sError(refusal + ". Nothing was done")
    _free_slots(doc, a.count)
    cid, cred_bytes = _credential_for_add(a, doc)
    if a.dry_run:
        log(f"dry run: credential {cid}'s room not asked of oCCAM")
    else:
        api = api if api is not None else _client(a, _pool_cp(doc))
        check_credential_room(api, a.tenant_id, cid, a.count)
    plan = slot_plan(doc, a.count, image_id)
    ssh = ssh or k8s_host.Ssh(dry_run=a.dry_run, log=log)
    launch_notes(doc, cfg, pool, log)
    host_preflight(cfg, ssh, pool, m, dry_run=a.dry_run, log=log)
    for slot, tap, mac in plan:
        rec = launch_instance(pool, doc, cfg, ssh, slot=slot, tap=tap, mac=mac, cid=cid, cred_bytes=cred_bytes,
                              image_id=image_id, dry_run=a.dry_run, log=log)
        if rec is None:
            continue
        node = rec["node"]
        verified, seen = wait_verified(api, a.tenant_id, image_id, node, a.wait_secs, sleep=sleep, clock=clock)
        if not verified:
            rec["state"] = "unverified"
            save_pool(pool, doc)
            raise K8sError(f"node {node}: oCCAM lists it {', '.join(seen) or 'nowhere'} after {a.wait_secs} s, "
                           f"not verified. The node stays launched ({rec['dir']}): {PROG} status --pool {pool} "
                           f"shows it later, {PROG} node remove --pool {pool} --slot {slot} stops it")
        rec["state"] = "verified"
        save_pool(pool, doc)
        log(f"node {node}: verified in oCCAM")
    if a.dry_run:
        log("(dry run: nothing written, nothing launched)")
        return 0
    save_pool(pool, doc)
    log(f"{len(plan)} node(s) launched and verified. Their join to the k3s server is not "
        f"verified here; {PROG} status --pool {pool} --kubectl kubectl shows what the server declares")
    return 0


def _instance_place(cfg: k8s_host.HostConfig, image_id: str, inst: dict[str, Any]) -> tuple[str, str]:
    """The directory and tap of an instance of ``pool.json``, derived from its
    slot on the host ``cfg`` (as node add made them); a record whose ``dir``
    or ``tap`` differs is refused (:class:`occam.k8s_host.HostError`)."""
    slot = inst.get("slot")
    if type(slot) is not int or not 0 <= slot <= k8s_host.SLOT_MAX:
        raise k8s_host.HostError(f"slot {slot!r}: an integer, 0 to {k8s_host.SLOT_MAX}")
    want_dir, want_tap = cfg.instance_dir(slot), k8s_host.tap_name(image_id, slot)
    if inst.get("dir") != want_dir:
        raise k8s_host.HostError(f"its directory {inst.get('dir')!r} is not slot {slot}'s on that host ({want_dir})")
    if inst.get("tap") != want_tap:
        raise k8s_host.HostError(f"its tap {inst.get('tap')!r} is not slot {slot}'s ({want_tap})")
    return want_dir, want_tap


def instance_host(pool: pathlib.Path, doc: dict[str, Any], inst: dict[str, Any]) -> tuple[k8s_host.HostConfig, str,
                                                                                         str]:
    """The host an instance of ``pool.json`` was launched on, from its own
    record, checked again, and its directory and tap derived again from its
    slot, never read: ``pool.json`` is a local file, and a host record edited
    there is refused (:class:`K8sError`, ``Nothing was done``), never quoted
    and run. An edited dir or tap would stop and remove another instance, or
    delete another interface, as root on that host."""
    image_id = doc["image"]["id"]
    try:
        cfg = k8s_host.HostConfig.from_record(inst["host"], doc["image"]["tee"])
        inst_dir, inst_tap = _instance_place(cfg, image_id, inst)
    except k8s_host.HostError as e:
        slot = inst.get("slot")
        label = format(slot, "03d") if type(slot) is int else repr(slot)
        raise K8sError(f"instance {label} in {pool / POOL_FILE}: {e}. Nothing was done") from None
    return cfg, inst_dir, inst_tap


def remove_instance(pool: pathlib.Path, doc: dict[str, Any], inst: dict[str, Any] | None,
                    cfg: k8s_host.HostConfig | None, inst_dir: str | None, inst_tap: str | None, api: Any,
                    ssh: k8s_host.Ssh | None, *, tenant_id: str | None, name: str | None, keep: bool, forget: bool,
                    log: Callable[[str], None]) -> None:
    """The node ``name``'s enclave revoked when oCCAM lists one (an enclave
    already revoked said so, not asked again), then its instance ``inst``
    stopped on the host ``cfg`` its record names (:func:`instance_host`),
    ``removed_at`` recorded once the host stopped it; ``forget`` records it
    removed without touching the host. A failed stop raises
    (:class:`K8sError`) with the instance still recorded on its host."""
    image_id = doc["image"]["id"]
    mine = [e for e in _pool_enclaves(api, tenant_id, image_id) if e["_node"] == name] if name else []
    if not mine and inst is None:
        raise K8sError(f"oCCAM lists no enclave of node {name}, and no instance of the pool is it. Nothing was done")
    if not mine:
        log(f"oCCAM lists no enclave of {name or 'slot ' + format(inst['slot'], '03d')}: nothing to revoke (a node "
            "refused at enrolment, or never seen by oCCAM); its instance is stopped all the same")
    for e in mine:
        if e.get("status") == "revoked":
            log(f"enclave {e['id']} of {name} already revoked")
            continue
        api.revoke_enclave(str(e["id"]), "admin_revoked")
        log(f"enclave {e['id']} of {name} revoked: its agent is refused and exits, its local fence stops the "
            "pods; occam-k8s-controller asks the Kubernetes server to cordon and drain the node")
    if inst is not None and cfg is not None and inst_dir is not None and inst_tap is not None:
        if forget:
            log(f"--forget: nothing done on {cfg.ssh}; the instance {inst_dir}, its tap {inst_tap} and any "
                "QEMU of it there are yours to stop")
        else:
            ssh = ssh or k8s_host.Ssh(log=log)
            rc, out = ssh.run(cfg.ssh, f"stop-{inst['slot']:03d}",
                              k8s_host.stop_script(cfg, inst_dir, keep, tap=inst_tap))
            if rc != 0:
                raise K8sError(("the node's enclave is revoked; " if mine else "")
                               + f"stopping {inst_dir} on {cfg.ssh} failed (ssh exited {rc}: {out.strip()[-200:]}). "
                               f"If it is gone from that host: {PROG} node remove --pool {pool} --slot {inst['slot']} "
                               "--forget")
        inst["removed_at"] = _now()
        inst["kept"] = bool(keep) and not forget
        save_pool(pool, doc)
        if not forget:
            log(f"instance {inst_dir} on {cfg.ssh} stopped" + (" and kept" if keep else
                                                               " and removed (its data.img was under the "
                                                               "image's shared key <id>-data)"))
    else:
        log(f"{name} was not launched by this pool's node add: nothing stopped on a host")


def cmd_node_remove(a: argparse.Namespace, *, api: Any = None, ssh: k8s_host.Ssh | None = None,
                    isatty: Callable[[], bool] | None = None, ask: Callable[[str], str] = input,
                    log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    image_id = doc["image"]["id"]
    if (a.node is None) == (a.slot is None):
        raise K8sError("name the node (NODE) or its instance (--slot N), one of the two. Nothing was done")
    on_host = [i for i in doc["instances"] if i.get("removed_at") is None]
    if a.slot is not None:
        inst = next((i for i in on_host if i["slot"] == a.slot), None)
        if inst is None:
            raise K8sError(f"the pool has no instance in slot {a.slot} left on a host. Nothing was done")
        name = inst.get("node")
    else:
        if node_pattern(image_id).fullmatch(a.node or "") is None:
            raise K8sError(f"{a.node!r} is not a node of this pool (occam-image-{image_id}-<8 hex>). Nothing was done")
        name = a.node
        inst = next((i for i in on_host if i.get("node") == name), None)
    cfg = inst_dir = inst_tap = None
    if inst is not None:
        # Checked again before anything is revoked or run (instance_host).
        cfg, inst_dir, inst_tap = instance_host(pool, doc, inst)
    api = api if api is not None else _client(a, _pool_cp(doc))
    remove_instance(pool, doc, inst, cfg, inst_dir, inst_tap, api, ssh, tenant_id=a.tenant_id, name=name,
                    keep=a.keep_instance, forget=a.forget, log=log)
    live = [e for e in _pool_enclaves(api, a.tenant_id, image_id) if e.get("status") != "revoked"]
    if not live:
        creds = [c for c in doc["credentials"] if not c.get("revoked")]
        if creds:
            interactive = isatty() if isatty is not None else sys.stdin.isatty()
            yes = bool(a.revoke_credential_if_empty)
            if not yes and interactive:
                yes = ask(f"the pool has no live node: revoke its credential(s) {', '.join(c['id'] for c in creds)}? "
                          "[y/N] ").strip().lower() in ("y", "yes")
            if yes:
                for c in creds:
                    api.revoke_enrolment_credential(c["id"])
                    c["revoked"] = True
                    log(f"credential {c['id']} revoked")
                save_pool(pool, doc)
            else:
                for c in creds:
                    log(f"the pool has no live node: to revoke its credential, {PROG} credential revoke --pool "
                        f"{pool} --id {c['id']}")
    log(REV03)
    return 0


# ── pod secrets ─────────────────────────────────────────────────────────────

#: Between the image id and a pod secret's name
#: (``occam_shared::k8s_pod_secret::POD_INFIX``).
POD_INFIX = "-pod-"
_POD_SECRET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_IMAGE_ID = re.compile(r"[0-9a-f]{12}")


def pod_secret_name(image_id: str, name: str) -> str:
    """The name the service stores the pod secret ``name`` of the image
    ``image_id`` under: ``<image id>-pod-<name>``, the image id 12 lowercase
    hexadecimal characters and the name the builder's rule for an application
    secret, ASCII (the independent half of
    ``occam_shared::k8s_pod_secret::stored_name``, both held to
    ``k8s_pod_secret_names.json``). :class:`K8sError` otherwise."""
    if _IMAGE_ID.fullmatch(image_id or "") is None:
        raise K8sError(f"image id {image_id!r}: 12 lowercase hexadecimal characters")
    if not name.isascii() or _POD_SECRET_NAME.fullmatch(name) is None:
        raise K8sError(f"pod secret name {name!r}: [A-Za-z0-9][A-Za-z0-9._-]{{0,127}}")
    return image_id + POD_INFIX + name


def _pod_secret_target(a: argparse.Namespace) -> tuple[pathlib.Path, dict[str, Any], str]:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    if doc.get("registered") is None:
        raise K8sError(f"the pool's image is not registered: run `{PROG} register --pool {pool} ...` first")
    return pool, doc, pod_secret_name(doc["image"]["id"], a.name)


#: Why ``pod-secret put`` is refused for a customer-mode pool:
#: oCCAM may store no secret of such a pool (its image's policy is declared
#: ``customer``, so the service refuses one), and holding a pod's secret at
#: the pool's releaser (``image/keys/pod-<NAME>.kept``) is not built.
CUSTOMER_POD_SECRETS = ("key mode customer: oCCAM stores no secret of this pool, and a pod's secret held by the "
                        "pool's releaser is not built in this version (refused, not stored elsewhere): give the pod "
                        "its secret from your own workload, or build the pool split")


#: Why a split pod secret is not replaced in silence: ``occam-share-releaser`` reads its ``--share`` files only when
#: it starts (``share_releaser.py``), and the agent combines the two shares
#: by XOR with no integrity check (``occam_shared::secret_split::combine``).
REPLACE_WHY = ("the pool's releaser reads its --share files only when it starts, so until it restarts it serves "
               "the old share, and a node mounting the secret combines it with the service's new one into wrong "
               "bytes, with no error.")


def split_secret_exists(api: Any, tenant_id: str | None, stored: str, kept: pathlib.Path) -> bool:
    """Whether a split pod secret ``stored`` exists already: its share of
    yours is on disk, or the service lists the name (the listing carries no
    value)."""
    if kept.is_file():
        return True
    return any(s.get("name") == stored for s in api.list_secrets(tenant_id))


#: Why a pool whose nodes take pod secrets unsigned is refused a signed one:
#: its nodes' agents return what they are released to the pod, unchecked.
POD_LEGACY_WHY = ("its nodes (built before pod secrets were signed) take a pod secret unsigned and would hand the pod "
                  "the signed envelope in place of its value")


def pod_secret_value(doc: dict[str, Any], name: str, value: bytes, *, key: Any, legacy_unsigned: bool,
                     log: Callable[[str], None] = _say) -> bytes:
    """What ``pod-secret put`` stores for the pod secret ``name``: ``value`` signed by the tenant's policy key ``key`` for the
    pool's image as ``pod-<name>`` at an epoch above the last this pool
    signed for that name (:func:`sign_pool_secret`, recorded in ``doc``), so
    a replacement raises it and a node refuses the replay of an older value;
    or, with ``legacy_unsigned``, ``value`` itself, for a pool whose nodes take
    it unsigned. :class:`K8sError` before anything is sent: a signed value for
    such a pool, ``legacy_unsigned`` for a pool whose nodes take it only
    signed, no key, or an envelope longer than a secret may be."""
    from . import k8s_secret_signature as kss  # noqa: PLC0415
    from . import secret_split  # noqa: PLC0415

    signs = bool(doc["image"].get(POD_SECRETS_SIGNED))
    if legacy_unsigned:
        if signs:
            raise K8sError("--legacy-unsigned is for a pool whose nodes take pod secrets unsigned (no image.pod_secrets_signed in "
                           "pool.json); this pool's nodes take a pod secret only signed. Nothing was sent")
        log(f"WARNING pod secret {name!r} written UNSIGNED (--legacy-unsigned): the pool's nodes take it as "
            "released and were never protected against a substituted or replayed value; replace the pool "
            f"({PROG} upgrade)")
        return value
    if not signs:
        raise K8sError(f"the pool was built before pod secrets were signed: {POD_LEGACY_WHY}. Build a new pool and move to it "
                       f"({PROG} upgrade), or, while it is replaced, store the value unsigned with "
                       "--legacy-unsigned. Nothing was sent")
    if key is None:
        raise K8sError("--key: the tenant key the pool's nodes pin, which signs the pod secret. "
                       "Nothing was sent")
    if len(value) > kss.MAX_PAYLOAD_BYTES:
        raise K8sError(f"the value is {len(value)} bytes, a signed secret's payload at most "
                       f"{kss.MAX_PAYLOAD_BYTES}. Nothing was sent")
    signed = sign_pool_secret(doc, kss.pod_kind(name), value, key)
    if len(signed) > secret_split.MAX_SECRET_LEN:
        raise K8sError(f"signed, the value is {len(signed)} bytes, a secret at most {secret_split.MAX_SECRET_LEN} "
                       "(the envelope carries the value in base64url): store a shorter one. Nothing was sent")
    return signed


def cmd_pod_secret_put(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    """Store a pod's secret: signed by the tenant's key, whole, or
    a share whose other half is written beside the image's keys only once the
    service holds its own; read back."""
    from . import secret_split  # noqa: PLC0415

    pool, doc, stored = _pod_secret_target(a)
    if is_customer(doc):
        raise K8sError(f"{stored!r}: {CUSTOMER_POD_SECRETS}. Nothing was sent")
    path = pathlib.Path(a.file)
    value = path.read_bytes() if path.is_file() else b""
    if not value or len(value) > secret_split.MAX_SECRET_LEN:
        raise K8sError(f"--file {path}: 1 to {secret_split.MAX_SECRET_LEN} bytes. Nothing was sent")
    legacy = bool(getattr(a, "legacy_unsigned", False))
    key = _load_key(a) if getattr(a, "key", None) and not legacy else None
    value = pod_secret_value(doc, a.name, value, key=key, legacy_unsigned=legacy, log=log)
    if not legacy:
        # The epoch is recorded before anything is sent: a store that fails
        # leaves it above the last one stored, never below.
        save_pool(pool, doc)
    policy_id = doc["registered"]["policy_id"]
    api = api if api is not None else _client(a, _pool_cp(doc))
    replacing = False
    if doc["image"]["key_mode"] == "split":
        kept = _image_dir(pool) / "keys" / f"pod-{a.name}.kept"
        replacing = split_secret_exists(api, a.tenant_id, stored, kept)
        if replacing and not a.replace:
            raise K8sError(f"{stored!r} exists (split mode): {REPLACE_WHY} Stop the pool's releaser, run "
                           f"`{PROG} pod-secret put ... --replace`, then start the releaser again. Nothing was sent")
        if replacing:
            log(f"replacing {stored!r} (split mode): {REPLACE_WHY} Restart the pool's releaser once this command "
                "ends (stop it now to make such a mount fail instead)")
        shares = secret_split.split(value)
        tmp = kept.with_name(kept.name + ".tmp")
        kept.parent.mkdir(parents=True, exist_ok=True)
        image._write_private_text(tmp, shares.kept_b64 + "\n")
        try:
            api.put_secret(stored, shares.held_b64, policy_id, is_share=True, tenant_id=a.tenant_id)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, kept)
        mode = f"a share; yours in {kept}"
    else:
        # Whole mode: the build was acknowledged (key_mode_refusal), so is the store.
        api.put_secret(stored, secret_split.b64u(value), policy_id, tenant_id=a.tenant_id,
                       acknowledge_operator_access=True)
        kept = None
        mode = "whole"
    try:
        image._read_back(api, a.tenant_id, stored, policy_id, gpu=False, path=path)
    except image.ImageError as e:
        raise K8sError(str(e)) from None
    signed_note = "unsigned" if legacy else f"signed at epoch {doc[SIGNED_SECRETS][f'pod-{a.name}']}"
    log(f"{stored!r} stored ({mode}, {signed_note}), bound to the pool's image policy, read back; {path} is yours: "
        "not shredded")
    if kept is not None:
        log(f"add to the releaser of this pool: --share {stored}={kept.as_posix()}")
    if replacing:
        log(f"restart the releaser of this pool now: it read the previous {kept.name} when it started")
    log(f"a node releases it only to a pod whose secret volume of the node's allowlist names {a.name!r}")
    return 0


def cmd_pod_secret_delete(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool, doc, stored = _pod_secret_target(a)
    if is_customer(doc):
        raise K8sError(f"{stored!r}: {CUSTOMER_POD_SECRETS}: there is none to delete. Nothing was sent")
    api = api if api is not None else _client(a, _pool_cp(doc))
    try:
        api.delete_secret(stored, tenant_id=a.tenant_id)
    except NotFound:
        # A DELETE the client sent again after a 502, 503 or 504 whose first
        # one landed; or a name already deleted. Either way it is gone.
        log(f"{stored!r} is not stored (already deleted)")
    else:
        log(f"{stored!r} deleted: a pod mounting it is refused at its next mount")
    kept = _image_dir(pool) / "keys" / f"pod-{a.name}.kept"
    if kept.is_file():
        log(f"your share {kept} is left: delete it, and its --share line from the releaser")
    return 0


def cmd_pod_secret_list(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    prefix = doc["image"]["id"] + POD_INFIX
    api = api if api is not None else _client(a, _pool_cp(doc))
    rows = sorted((s for s in api.list_secrets(a.tenant_id) if str(s.get("name", "")).startswith(prefix)),
                  key=lambda s: s["name"])
    for s in rows:
        log(f"{s['name']}  policy {s.get('policy_id')}  {'share' if s.get('is_share') else 'whole'}  "
            f"updated {s.get('updated_at')}")
    log(f"{len(rows)} pod secret(s) of image {doc['image']['id']} (no value is ever listed)")
    if is_customer(doc):
        log(CUSTOMER_POD_SECRETS)
    return 0


# ── csi-driver manifest ─────────────────────────────────────────────────────


def csi_driver_object() -> dict[str, Any]:
    """The cluster's ``CSIDriver`` object of the oCCAM node CSI driver
    (:data:`occam.k8s_node.CSI_DRIVER_NAME`), which the kubelet reads before it
    mounts an inline volume of it (Kubernetes v1.37.1,
    ``pkg/volume/csi/csi_mounter.go:536-564``: without an object listing
    ``Ephemeral`` the kubelet refuses the volume).

    It is an object of the untrusted Kubernetes server, applied by the
    customer with ``kubectl apply -f -``; no command of this SDK writes it.
    Whatever the server makes of a field, no change releases a secret the
    node would not: ``podInfoOnMount`` false makes the kubelet add no pod
    keys (``csi_mounter.go:228-235``), so a pod whose ``volumeAttributes``
    lack them is refused by the provider, and one whose attributes the
    server wrote them into (Kubernetes validates no attribute key,
    ``validateCSIVolumeSource``) is mounted on keys the server declared, the
    pod UID still held to the kubelet's target path;
    ``Ephemeral`` removed makes the kubelet refuse the
    volume; ``tokenRequests`` put the kubelet's
    ``csi.storage.k8s.io/serviceAccount.tokens`` among the attributes or the
    secrets, which the driver refuses by name; ``requiresRepublish`` makes the
    kubelet publish again, which the driver answers without doing anything;
    ``fsGroupPolicy`` ``File`` applies nothing to a read-only volume
    (``csi_mounter.go:474-475``), and the tmpfs is read-only anyway;
    ``seLinuxMount`` true can hand the driver a ``context=`` mount option on
    a host that runs SELinux (``csi_mounter.go:264-274``), which it refuses.
    ``attachRequired`` concerns persistent volumes, which the driver does not
    serve.
    """
    return {
        "apiVersion": "storage.k8s.io/v1",
        "kind": "CSIDriver",
        "metadata": {"name": k8s_node.CSI_DRIVER_NAME},
        "spec": {
            "attachRequired": False,
            "podInfoOnMount": True,
            "volumeLifecycleModes": ["Ephemeral"],
            "fsGroupPolicy": "None",
            "requiresRepublish": False,
            "storageCapacity": False,
            "seLinuxMount": False,
        },
    }


def cmd_csi_driver_manifest(a: argparse.Namespace, *, out: Callable[[str], None] = print) -> int:
    """Print :func:`csi_driver_object` as JSON, sorted keys, two spaces."""
    del a
    out(json.dumps(csi_driver_object(), indent=2, sort_keys=True))
    return 0


# ── join rotate, join status ────────────────────────────────────────────────

#: Why a split join secret is replaced only with the pool's releaser stopped
#: (on the model of :data:`REPLACE_WHY`): it reads its ``--share``
#: files when it starts, and a node that claims while it still serves the old
#: share combines it with the service's new one by XOR, with no integrity
#: check, into bytes ``k8s_join.py exec-k3s`` refuses at k3s's next start.
JOIN_REPLACE_WHY = ("the pool's releaser reads its --share files only when it starts, so until it restarts it "
                    "serves the old share of <id>-k8s-join, and a node claiming meanwhile combines it with the "
                    "service's new one into a join secret k3s's start refuses.")
#: What ``join status`` reads, said beside every row.
JOIN_STATUS_SOURCE = "as the service's audit records the release, not the node's file"
#: When a running node takes a rotated join secret: the recipe's
#: ``53-occam-k8s-refresh.conf``.
JOIN_REFRESH_SECS = 3600


def rotate_join(pool: pathlib.Path, doc: dict[str, Any], api: Any, join: bytes, *, key: Any, tenant_id: str | None,
                releaser_stopped: bool, log: Callable[[str], None] = _say) -> dict[str, Any]:
    """Store ``join`` (:func:`occam.k8s_join.render`'s bytes) as the pool's
    ``<id>-k8s-join``, replacing the one ``register`` stored, without a new
    image; refused before anything is sent when the pool is not
    registered, the service holds no join secret yet, the join secret's CA is
    not the one ``register`` recorded (:func:`join_ca_problem`: the token's
    hash, then the certificates, the node's own rule), or, for a split image,
    the releaser is not declared stopped. Read back. Returns the
    secret's row as the service lists it after the store."""
    from . import secret_split  # noqa: PLC0415

    reg = doc.get("registered")
    if reg is None:
        raise K8sError(f"the pool's image is not registered: run `{PROG} register --pool {pool} ...` first. "
                       "Nothing was sent")
    image_id = doc["image"]["id"]
    name = f"{image_id}-{JOIN_NAME}"
    new_hash, new_digest = join_ca_hash(join), join_ca_identity(join)
    old_hash, old_digest = reg.get("join_ca_hash"), reg.get("join_ca_digest")
    problem = join_ca_problem(reg, join)
    if problem:
        raise K8sError(f"{problem}. Nothing was sent")
    signed = sign_pool_secret(doc, JOIN_NAME, join, key)   # signed before anything is sent
    out = _image_dir(pool)
    if is_customer(doc):
        return _rotate_join_customer(pool, doc, join, signed, log=log)
    split = doc["image"]["key_mode"] == "split"
    if split and not releaser_stopped:
        raise K8sError(f"{name!r} is a 2-of-2 secret: {JOIN_REPLACE_WHY} Stop the pool's releaser, run "
                       f"`{PROG} join rotate ... --releaser-stopped`, then start it again. Nothing was sent")
    row = _secret_row(api, tenant_id, name)
    if row is None:
        raise K8sError(f"the service holds no {name!r}: store the first one with `{PROG} register ... "
                       "--join-server --join-token --join-ca`. Nothing was sent")
    before = row.get("updated_at")
    policy_id = reg["policy_id"]
    if split:
        shares = secret_split.split(signed)
        kept = out / "keys" / f"{JOIN_NAME}.kept"
        tmp = kept.with_name(kept.name + ".tmp")
        kept.parent.mkdir(parents=True, exist_ok=True)
        image._write_private_text(tmp, shares.kept_b64 + "\n")
        try:
            api.put_secret(name, shares.held_b64, policy_id, is_share=True, tenant_id=tenant_id)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, kept)
    else:
        # Whole mode: the build was acknowledged (key_mode_refusal), so is the store.
        api.put_secret(name, secret_split.b64u(signed), policy_id, tenant_id=tenant_id,
                       acknowledge_operator_access=True)
    after = _secret_row(api, tenant_id, name)
    if after is None:
        raise K8sError(f"read back after storing it, the service lists no {name!r}")
    if before is not None and after.get("updated_at") == before:
        raise K8sError(f"read back, {name!r} was last written at {before}, before this run: the service did not "
                       "take the new value")
    if str(after.get("policy_id")) != str(policy_id):
        raise K8sError(f"read back, {name!r} is under policy {after.get('policy_id')}, not the image's {policy_id}")
    if after.get("require_gpu_evidence") not in (None, False):
        raise K8sError(f"read back, {name!r} requires GPU evidence, which no node of this pool presents")
    if old_hash is None:
        log(f"no CA hash was recorded at registration: {new_hash[:16]}... recorded now")
    if old_digest is None:
        log(f"no CA digest was recorded at registration: {new_digest[:16]}... recorded now; a node running "
            "since before this run still holds its own pin")
    reg["join_ca_hash"] = new_hash
    reg["join_ca_digest"] = new_digest
    reg["join_rotated_at"] = _now()
    save_pool(pool, doc)
    log(f"{name!r} stored ({'a share, yours in ' + str(out / 'keys' / (JOIN_NAME + '.kept')) if split else 'whole'}), "
        "bound to the image's policy, read back; the token is never printed")
    log(f"each running node takes it at its next claim, within {JOIN_REFRESH_SECS} s (the recipe's "
        "53-occam-k8s-refresh.conf), and uses it at k3s's next start; a node starting from now on takes it at "
        "once. The old token is refused once the server rotated it (`k3s token rotate --new-token` on the "
        "server, first): that is the server's rule, which this command cannot check")
    if split:
        log("start the pool's releaser again now: it reads the new share when it starts")
    return after


def _rotate_join_customer(pool: pathlib.Path, doc: dict[str, Any], join: bytes, signed: bytes, *,
                          log: Callable[[str], None]) -> dict[str, Any]:
    """:func:`rotate_join` for a customer-mode pool: the new join
    secret written whole to ``image/keys/k8s-join.kept`` for the pool's
    releaser, nothing sent to oCCAM; refused when ``register`` wrote none
    (the pool is not registered as a customer one). The CA rule is the same
    (checked by the caller). Returns what was written."""
    reg = doc["registered"]
    out = _image_dir(pool)
    name = f"{doc['image']['id']}-{JOIN_NAME}"
    if kept_whole_problem(out, JOIN_NAME, None) is not None:
        raise K8sError(f"key mode customer: {out / 'keys' / (JOIN_NAME + '.kept')} holds no join secret: store the "
                       f"first one with `{PROG} register ... --join-server --join-token --join-ca`. Nothing was "
                       "written")
    kept = write_kept_whole(out, JOIN_NAME, signed)
    problem = kept_whole_problem(out, JOIN_NAME, signed)
    if problem:
        raise K8sError(f"key mode customer: {problem}")
    reg["join_ca_hash"], reg["join_ca_digest"] = join_ca_hash(join), join_ca_identity(join)
    reg["join_rotated_at"] = _now()
    save_pool(pool, doc)
    log(f"{name!r} not stored by oCCAM (key mode customer): written whole to {kept}, read back; the token is "
        "never printed")
    log(CUSTOMER_RESTART_WHY)
    log(f"each running node takes it at its next claim from the releaser once it restarted, within "
        f"{JOIN_REFRESH_SECS} s (the recipe's 53-occam-k8s-refresh.conf), and uses it at k3s's next start. The old "
        "token is refused once the server rotated it (`k3s token rotate --new-token` on the server, first): that "
        "is the server's rule, which this command cannot check")
    return {"name": name, "kept": str(kept), "held_by": "releaser"}


def cmd_join_rotate(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    join = read_join_files(a.join_server, a.join_token, a.join_ca)   # before any request
    key = _load_key(a)
    if is_customer(doc):
        rotate_join(pool, doc, None, join, key=key, tenant_id=a.tenant_id, releaser_stopped=a.releaser_stopped,
                    log=log)
        return 0
    api = api if api is not None else _client(a, _pool_cp(doc))
    rotate_join(pool, doc, api, join, key=key, tenant_id=a.tenant_id, releaser_stopped=a.releaser_stopped, log=log)
    return 0


def _when(value: Any) -> datetime.datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        t = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t if t.tzinfo else t.replace(tzinfo=datetime.timezone.utc)


def release_details_text(details: Any) -> str | None:
    """The plaintext of a ``secret.released`` entry's details as
    ``GET /api/v1/audit`` lists them, or None: api-gw's
    ``release_audit_details`` (``name:<name> policy:<id> ...``) is not JSON,
    so audit-svc lists it as the base64url, without padding, of its bytes
    (``audit_log.rs``, ``listed_details``). Anything else (JSON, a text that is
    not strict base64url, bytes that are not UTF-8) is None: it is not a
    release's details."""
    if not isinstance(details, str) or not details or re.fullmatch(r"[A-Za-z0-9_-]+", details) is None:
        return None
    try:
        raw = base64.b64decode(details + "=" * (-len(details) % 4), altchars=b"-_", validate=True)
        return raw.decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None


def join_status(api: Any, tenant_id: str | None, image_id: str, stored_updated_at: str | None) -> list[dict[str, Any]]:
    """Per live node of the pool (an enclave of the image's node pattern,
    not revoked), its newest release of ``<image id>-k8s-join``, as the
    service's audit records it (``secret.released``, its details, read with
    :func:`release_details_text`, naming the secret exactly): ``current`` when it is after the stored value's
    ``updated_at``, ``before-rotation`` when it is not, ``never`` when there is
    none. What the node's file holds is not read: a release recorded is a
    value handed over, the node's write of it is the agent's."""
    name = f"{image_id}-{JOIN_NAME}"
    stored = _when(stored_updated_at)
    rows = []
    for e in _pool_enclaves(api, tenant_id, image_id):
        if e.get("status") == "revoked":
            continue
        releases = [r for r in api.list_audit(tenant_id=tenant_id, action="secret.released", enclave_id=str(e["id"]))
                    if (release_details_text(r.get("details")) or "").startswith(f"name:{name} ")]
        newest = max(releases, key=lambda r: _when(r.get("timestamp")) or datetime.datetime.min.replace(
            tzinfo=datetime.timezone.utc), default=None)
        at = _when(newest.get("timestamp")) if newest else None
        if newest is None:
            state = "never"
        elif stored is not None and at is not None and at > stored:
            state = "current"
        else:
            state = "before-rotation"
        rows.append({"node": e["_node"], "enclave_id": str(e["id"]), "state": state,
                     "released_at": newest.get("timestamp") if newest else None, "source": JOIN_STATUS_SOURCE})
    return rows


def cmd_join_status(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    if doc.get("registered") is None:
        raise K8sError(f"the pool's image is not registered: run `{PROG} register --pool {pool} ...` first")
    if is_customer(doc):
        # No release of this pool passes through oCCAM: nothing to
        # read, and nothing guessed. Exit 0: not a failure of the pool.
        if a.json:
            print(json.dumps({"key_mode": "customer", "nodes": None, "note": CUSTOMER_NO_RELEASE_RECORD,
                              "join_rotated_at": doc["registered"].get("join_rotated_at")}, indent=2, sort_keys=True))
        else:
            log(f"{doc['image']['id']}-{JOIN_NAME}: {CUSTOMER_NO_RELEASE_RECORD}; last rotated "
                f"{doc['registered'].get('join_rotated_at') or 'never (the value of register)'} (pool.json)")
        return 0
    api = api if api is not None else _client(a, _pool_cp(doc))
    image_id = doc["image"]["id"]
    row = _secret_row(api, a.tenant_id, f"{image_id}-{JOIN_NAME}")
    if row is None:
        raise K8sError(f"the service holds no {image_id}-{JOIN_NAME!r}")
    rows = join_status(api, a.tenant_id, image_id, row.get("updated_at"))
    if a.json:
        print(json.dumps({"secret_updated_at": row.get("updated_at"), "nodes": rows}, indent=2, sort_keys=True))
        return 0
    log(f"{image_id}-{JOIN_NAME} stored at {row.get('updated_at')} ({JOIN_STATUS_SOURCE})")
    for r in rows:
        log(f"  {r['node']}  {r['state']}  last released {r['released_at'] or '-'}")
    log(f"{len(rows)} live node(s); a node takes a new value within {JOIN_REFRESH_SECS} s of its store")
    return 0


# ── net set ─────────────────────────────────────────────────────────────────


def set_net(pool: pathlib.Path, doc: dict[str, Any], api: Any, net: bytes, *, key: Any, tenant_id: str | None,
            releaser_stopped: bool, legacy_unsigned: bool = False,
            log: Callable[[str], None] = _say) -> dict[str, Any]:
    """Store ``net`` (:func:`occam.k8s_join.render_net`'s bytes, its first
    peer the image's own measurement: :func:`net_secret`) as the pool's
    ``<id>-k8s-net`` again, without a new image and without registering the
    image again (which re-signs the tenant's set): the narrow way to add a
    peer measurement (another pool of the same cluster) or a new
    decision-plane measurement after a deployment of oCCAM. Refused before
    anything is sent when the pool is not registered, the service holds no
    network secret yet, or, for a split image, the releaser is not declared
    stopped. Read back; the record ``registered.net`` written after. Returns
    the secret's row as the service lists it after the store. A running node
    takes it at its next claim, within :data:`JOIN_REFRESH_SECS`, and
    ``occam-k8s-net-refresh.path`` restarts its ``occam-k8s-wg``, whose
    ``peer=`` and ``decision-plane=`` lines apply at once (its
    ``cluster-cidr=`` and ``registry=`` lines at the agent's next start).

    ``legacy_unsigned``: a pool whose nodes pin no tenant key gets the network secret unsigned, as its nodes
    read it, while it is being replaced (``occam-k8s upgrade``, the peers of
    the new pool added to it); refused on a pool whose nodes pin a key, which
    takes a network secret only signed. Its nodes were never protected
    against a substituted value: this lowers nothing, and says so."""
    from . import secret_split  # noqa: PLC0415

    reg = doc.get("registered")
    if reg is None:
        raise K8sError(f"the pool's image is not registered: run `{PROG} register --pool {pool} ...` first. "
                       "Nothing was sent")
    image_id = doc["image"]["id"]
    secret_name = f"{image_id}-{NET_NAME}"
    if legacy_unsigned:
        if doc["image"].get("policy_signer"):
            raise K8sError("--legacy-unsigned is for a pool whose nodes pin no tenant policy key (an older "
                           "pool); this pool's nodes pin one and take the network secret only signed. "
                           "Nothing was sent")
        log(f"WARNING {secret_name!r} written UNSIGNED (--legacy-unsigned): the pool's nodes pin no tenant key and "
            "were never protected against a substituted network secret; replace the pool (occam-k8s upgrade)")
        signed = net
    else:
        signed = sign_pool_secret(doc, NET_NAME, net, key)  # signed before anything is sent
    if is_customer(doc):
        return _set_net_customer(pool, doc, net, signed, log=log)
    split = doc["image"]["key_mode"] == "split"
    if not releaser_stopped and split:
        raise K8sError(f"{secret_name!r} is a 2-of-2 secret: the pool's releaser reads its shares when it starts and "
                       "would combine the old one with the service's new one. Stop the pool's releaser, run "
                       f"`{PROG} net set ... --releaser-stopped`, then start it again. Nothing was sent")
    row = _secret_row(api, tenant_id, secret_name)
    if row is None:
        raise K8sError(f"the service holds no {secret_name!r}: store the first one with `{PROG} register ... "
                       "--decision-plane-measurement`. Nothing was sent")
    stored_at = row.get("updated_at")
    policy_id = reg["policy_id"]
    out = _image_dir(pool)
    if split:
        shares = secret_split.split(signed)
        kept = out / "keys" / f"{NET_NAME}.kept"
        tmp = kept.with_name(kept.name + ".tmp")
        kept.parent.mkdir(parents=True, exist_ok=True)
        image._write_private_text(tmp, shares.kept_b64 + "\n")
        try:
            api.put_secret(secret_name, shares.held_b64, policy_id, is_share=True, tenant_id=tenant_id)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        os.replace(tmp, kept)
    else:
        # Whole mode: the build was acknowledged (key_mode_refusal), so is the store.
        api.put_secret(secret_name, secret_split.b64u(signed), policy_id, tenant_id=tenant_id,
                       acknowledge_operator_access=True)
    after = _secret_row(api, tenant_id, secret_name)
    if after is None:
        raise K8sError(f"read back after storing it, the service lists no {secret_name!r}")
    if stored_at is not None and after.get("updated_at") == stored_at:
        raise K8sError(f"read back, {secret_name!r} was last written at {stored_at}, before this run: the service did not "
                       "take the new value")
    if str(after.get("policy_id")) != str(policy_id):
        raise K8sError(f"read back, {secret_name!r} is under policy {after.get('policy_id')}, not the image's {policy_id}")
    if after.get("require_gpu_evidence") not in (None, False):
        raise K8sError(f"read back, {secret_name!r} requires GPU evidence, which no node of this pool presents")
    reg["net"] = net_record(net)
    save_pool(pool, doc)
    rec = reg["net"]
    log(f"{secret_name!r} stored ({'a share, yours in ' + str(out / 'keys' / (NET_NAME + '.kept')) if split else 'whole'}), "
        f"bound to the image's policy, read back: {len(rec['decision_plane'])} decision-plane measurement(s), "
        f"{len(rec['peers'])} peer measurement(s), cluster {rec['cluster_cidr']}, "
        f"{len(rec['registries'])} registry(ies)")
    log(f"each running node takes it at its next claim, within {JOIN_REFRESH_SECS} s (the recipe's "
        "53-occam-k8s-refresh.conf), or at once when its agent restarts; occam-k8s-net-refresh.path then "
        "restarts occam-k8s-wg, which admits its peers again by the new peer= lines")
    if split:
        log("start the pool's releaser again now: it reads the new share when it starts")
    return after


def _set_net_customer(pool: pathlib.Path, doc: dict[str, Any], net: bytes, signed: bytes, *,
                      log: Callable[[str], None]) -> dict[str, Any]:
    """:func:`set_net` for a customer-mode pool: written whole to
    ``image/keys/k8s-net.kept`` for the pool's releaser, nothing sent to
    oCCAM, the record ``registered.net`` written after; refused when
    ``register`` wrote none."""
    reg = doc["registered"]
    out = _image_dir(pool)
    name = f"{doc['image']['id']}-{NET_NAME}"
    if kept_whole_problem(out, NET_NAME, None) is not None:
        raise K8sError(f"key mode customer: {out / 'keys' / (NET_NAME + '.kept')} holds no network secret: store the "
                       f"first one with `{PROG} register ... --decision-plane-measurement`. Nothing was written")
    kept = write_kept_whole(out, NET_NAME, signed)
    problem = kept_whole_problem(out, NET_NAME, signed)
    if problem:
        raise K8sError(f"key mode customer: {problem}")
    reg["net"] = net_record(net)
    save_pool(pool, doc)
    rec = reg["net"]
    log(f"{name!r} not stored by oCCAM (key mode customer): written whole to {kept}, read back: "
        f"{len(rec['decision_plane'])} decision-plane measurement(s), {len(rec['peers'])} peer measurement(s), "
        f"cluster {rec['cluster_cidr']}, {len(rec['registries'])} registry(ies)")
    log(CUSTOMER_RESTART_WHY)
    log(f"each running node takes it at its next claim from the releaser once it restarted, within "
        f"{JOIN_REFRESH_SECS} s, or at once when its agent restarts; occam-k8s-net-refresh.path then restarts "
        "occam-k8s-wg, which admits its peers again by the new peer= lines")
    return {"name": name, "kept": str(kept), "held_by": "releaser"}


def cmd_net_set(a: argparse.Namespace, *, api: Any = None, log: Callable[[str], None] = _say) -> int:
    pool = pathlib.Path(a.pool)
    doc = load_pool(pool)
    m = image.load_manifest(_image_dir(pool))
    rec = (doc.get("registered") or {}).get("net") or {}
    # The network lines a running node keeps until its agent restarts are
    # taken from the record when not given, so that adding a peer does not
    # move them by accident.
    if a.cluster_cidr is None and rec.get("cluster_cidr"):
        a.cluster_cidr = rec["cluster_cidr"]
    if a.egress_registry is None and rec.get("registries"):
        a.egress_registry = list(rec["registries"])
    # The peers set without a preshared key too, those still among
    # the peers given: dropping the old pool's --peer-measurement drops it.
    if getattr(a, "peer_without_psk", None) is None and rec.get("peers_without_psk"):
        given = {x.lower() for x in (a.peer_measurement or [])}
        a.peer_without_psk = [x for x in rec["peers_without_psk"] if x in given]
    psk = wg_psk_for(pool, doc, a, log=log) if a.decision_plane_measurement else None
    net = net_secret(m, a, psk)                          # before any request
    if net is None:
        raise K8sError("give --decision-plane-measurement: the network secret names the decision plane's "
                       "measurements. Nothing was sent")
    key = _load_key(a)
    if psk is not None:
        save_wg_psk(pool, psk.roots)                     # kept before the secret that carries them is sent
    if is_customer(doc):
        if doc.get("registered") is None:
            raise K8sError(f"the pool's image is not registered: run `{PROG} register --pool {pool} ...` first. "
                           "Nothing was written")
        set_net(pool, doc, None, net, key=key, tenant_id=a.tenant_id, releaser_stopped=a.releaser_stopped,
                legacy_unsigned=a.legacy_unsigned, log=log)
        return 0
    api = api if api is not None else _client(a, _pool_cp(doc))
    set_net(pool, doc, api, net, key=key, tenant_id=a.tenant_id, releaser_stopped=a.releaser_stopped,
            legacy_unsigned=a.legacy_unsigned, log=log)
    return 0


# ── the command line ────────────────────────────────────────────────────────


#: ``--pool`` of every command but ``node-image build``, which creates it.
_POOL_HELP = "the pool's directory, as node-image build made it (it holds pool.json)"


def _auth(p: argparse.ArgumentParser) -> None:
    from .client import SIGNATURE_RETRIES  # noqa: PLC0415 - the client is loaded where it is used
    p.add_argument("--client-secret-file", required=True, help="the tenant's client secret, first line")
    _cli.require_client_id(p)
    p.add_argument("--tenant-id", "--tenant", dest="tenant_id", help="only for an administrator acting on a tenant")
    p.add_argument("--ca-cert", metavar="FILE", help="the control plane's CA certificate, if a private CA issued it")
    p.add_argument("--insecure", action="store_true", help="skip TLS verification (testing only)")
    p.add_argument("--retries", type=int, default=SIGNATURE_RETRIES, choices=range(0, 11), metavar="N",
                   help="send a request again up to N times (0 to 10) on no answer or a 502, 503 or 504, never "
                        "on a 4xx; a signature is read back before it is sent again, at the same epoch "
                        "(default %(default)s, about a minute; 0 turns it off)")


def _wg_psk_args(p: argparse.ArgumentParser) -> None:
    """The preshared key options of the network secret."""
    p.add_argument("--peer-without-psk", action="append", metavar="HEX96",
                   help="a --peer-measurement whose nodes have no WireGuard preshared key (a pool built before "
                   "the preshared keys, while it is upgraded): set without one, X25519 only (0 to 15; net set keeps the "
                   "recorded ones still among the peers)")
    p.add_argument("--wg-psk-from", metavar="POOL",
                   help="take the WireGuard preshared key roots of another pool of the same cluster (its "
                   f"image/keys/{WG_PSK_FILE}): every pool of a cluster carries the same roots")
    p.add_argument("--rotate-wg-psk", action="store_true",
                   help=f"add a new WireGuard preshared key root, in use {WG_PSK_LEAD_SECS // 3600} hours from now "
                   "(every node claims it before); then give it to the cluster's other pools (--wg-psk-from)")


def _key(p: argparse.ArgumentParser) -> None:
    p.add_argument("--key", required=True, help="the tenant key (PEM): the policy key the pool's nodes pin")
    p.add_argument("--key-password-file", help="its password, first line")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog=PROG, description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="group", required=True)

    ni = sub.add_parser("node-image", help="the node image").add_subparsers(dest="command", required=True)
    b = ni.add_parser("build", help="the k8s-node recipe on a QCOW2, then occam-image build and verify")
    b.add_argument("--pool", required=True, help="the pool's directory (created; must hold no pool.json)")
    b.add_argument("--qcow2", help="a base of yours (default: the reference Ubuntu 24.04 base)")
    b.add_argument("--qcow2-sha256", help="its SHA-256 (required with --qcow2)")
    b.add_argument("--k3s", help="a local k3s binary, held to the pin")
    b.add_argument("--k3s-images", help="a local k3s-airgap-images-amd64.tar, held to the pin")
    b.add_argument("--occam-k8s-wg", metavar="FILE", help="occam-k8s-wg as built reproducibly "
                   "from the SDK's tag, held to the pin (required but with --dry-run)")
    b.add_argument("--nri", required=True,
                   help="the NRI plugin occam-nri as built reproducibly from the SDK's tag, "
                        "held to the SDK's pin")
    b.add_argument("--allowlist",
                   help="the node's root allowlist (occam-k8s-allowlist/v1), checked by that plugin before the "
                        "recipe; optional: the allowlist you sign into the image's policy governs a node")
    b.add_argument("--csi-provider", metavar="FILE", help="the Secrets Store CSI provider occam as "
                   "built reproducibly from the SDK's tag, held "
                   "to the pin (required but with --dry-run)")
    b.add_argument("--csi-driver", metavar="FILE", help="the oCCAM node CSI driver secrets.occam.ovhcloud.com "
                   "as built reproducibly from the SDK's "
                   "tag, held to the pin (required but with --dry-run)")
    b.add_argument("--workload-images", metavar="FILE", help="an OCI image layout archive of your own images, put in "
                   "the node's measured root for k3s to import (optional; not pinned: held to its hash, "
                   "recorded in the recipe's manifest)")
    b.add_argument("--cache", default=str(k8s_node.DEFAULT_CACHE),
                   help="where the recipe keeps its downloads, the base and k3s (default: %(default)s)")
    b.add_argument("--profile", required=True,
                   help="the launch profile, a file or a name (occam-image profiles lists them); one naming "
                        "GPUs is refused")
    b.add_argument("--key-mode", required=True, choices=POOL_KEY_MODES,
                   help="whole (with --acknowledge-operator-access), split, or customer (oCCAM stores no "
                        "secret of the pool; needs --share-releaser-url)")
    _cli.cp_option(b, required=True, help="the control plane's https:// URL, measured into the image")
    b.add_argument("--tenant", required=True, help="the tenant's UUID, measured into the image")
    b.add_argument("--region", required=True, help="OCCAM_REGION of the control plane, e.g. eu-west-gra")
    b.add_argument("--agent", required=True, help="the occam-agent binary the control plane's package carries")
    b.add_argument("--ovmf", help="the profile's firmware, a local file (or --firmware)")
    b.add_argument("--firmware", nargs="?", const=image.PROFILE_FIRMWARE, metavar="REF",
                   help="instead of --ovmf: the firmware fetched from --cp and verified by its SHA-256, the "
                        "profile's by default, or REF (a published name or SHA-256)")
    b.add_argument("--share-releaser-url", help="split or customer: the pool's releaser, as its nodes reach it on "
                   "their tap: the address of the host's bridge the taps are on, for example "
                   "http://192.0.2.1:8099")
    b.add_argument(image.ACK_OPERATOR_ACCESS, action="store_true",
                   help="required with --key-mode whole: the operator can open keys stored whole")
    b.add_argument("--net", default="dhcp", help="dhcp (a pool), or static:<cidr>,<gw>,<dns> (one node)")
    b.add_argument("--data-size", default="4G", help="the size of each node's /data volume (default: %(default)s)")
    b.add_argument("--image-id", help="12 lowercase hex; default: chosen by the builder")
    b.add_argument("--build-container", action="store_true",
                   help="docker build the builder container first (from a checkout, else the SDK's packaged copy)")
    b.add_argument("--container-image", help="the builder container to run (default: occam-image's)")
    b.add_argument("--docker", default="docker", help="the docker command (default: %(default)s)")
    b.add_argument("--ca-cert", help="the control plane's CA certificate, if a private CA issued it: carried "
                   "into the image and used by --firmware")
    b.add_argument("--dry-run", action="store_true",
                   help="print the recipe's and the builder's commands; nothing built or verified, no pool.json")
    b.add_argument("--policy-signer", metavar="THUMBPRINT", required=True,
                   help="pin your tenant key (its RFC 7638 thumbprint) in the node (required): it "
                        "enforces the allowlist you sign into the image's policy and takes its join and "
                        "network secrets only signed by that key (register, join rotate and net set sign them)")
    b.add_argument("--policy-min-epoch", type=int, default=0, metavar="N",
                   help="the lowest policy-set epoch the node accepts (default 0)")
    b.add_argument("--dp-snp-tcb-floor", metavar="BL,TEE,SNP,UCODE[,FMC]",
                   help="the node's floor for the decision plane's own SEV-SNP TCB: measured into the "
                        "node, its agent holds the signer evidence it verifies WireGuard peers with to it "
                        "(optional; without it, no TCB floor, said)")

    r = sub.add_parser("register", help="register the image and store the join secret <id>-k8s-join")
    r.add_argument("--pool", required=True, help=_POOL_HELP)
    _auth(r)
    _key(r)
    r.add_argument("--policies", required=True, help="your policy definitions file")
    r.add_argument("--ovmf", help="the profile's firmware, a local file (or --firmware)")
    r.add_argument("--firmware", nargs="?", const=image.PROFILE_FIRMWARE, metavar="REF",
                   help="instead of --ovmf: the profile's firmware from the control plane, verified by its SHA-256")
    r.add_argument("--tcb-policy", default="standard", choices=["permissive", "standard", "strict"],
                   help="the tcb_policy of the image's policy when register writes it (default: %(default)s)")
    r.add_argument("--listen", default=None,
                   help="split or customer: the releaser's ADDRESS:PORT for the command register prints "
                        "(default: the host and port of the image's --share-releaser-url)")
    r.add_argument("--replace-secrets", action="store_true",
                   help="replace the keys of an earlier build of the same image id (its nodes will not open again)")
    r.add_argument("--kept-elsewhere", action="store_true",
                   help="split or customer: your keys (image/keys/*.kept) stay on the machine that built the "
                        "image and are not checked here")
    r.add_argument("--join-server", metavar="FILE", help="a file holding the server's https://host:port, one line")
    r.add_argument("--join-token", metavar="FILE", help="a file (0600) holding the node token K10<hash>::..., "
                                                        "/var/lib/rancher/k3s/server/node-token")
    r.add_argument("--join-ca", metavar="FILE", help="the cluster CA, PEM (/var/lib/rancher/k3s/server/tls/"
                                                     "server-ca.crt)")
    r.add_argument("--allowlist", metavar="FILE", help="the Kubernetes allowlist to sign into the image's policy "
                                                       "right after (as allowlist set)")
    r.add_argument("--decision-plane-measurement", action="append", metavar="HEX96",
                   help="a decision-plane measurement whose signer evidence a node accepts for its peers' EATs "
                   "(1 to 8, repeat it); writes the network secret <id>-k8s-net. Every deployment of "
                   "oCCAM moves it: `net set` stores the network secret again alone")
    r.add_argument("--peer-measurement", action="append", metavar="HEX96",
                   help="another measurement a node admits as a WireGuard peer, beside the image's own (0 to 15)")
    _wg_psk_args(r)
    r.add_argument("--cluster-cidr", help=f"the cluster's pod network, IPv4 (default {DEFAULT_CLUSTER_CIDR}, "
                   "k3s's)")
    r.add_argument("--egress-registry", action="append", metavar="HOST[:PORT]",
                   help="a registry a node's egress rules allow (0 to 16; none: no application image pulled)")

    al = sub.add_parser("allowlist", help="the Kubernetes allowlist signed into the image's policy") \
        .add_subparsers(dest="command", required=True)
    als = al.add_parser("set", help="set or clear it, and re-sign the set")
    als.add_argument("--pool", required=True, help=_POOL_HELP)
    als.add_argument("--allowlist", metavar="FILE", help="an occam-k8s-allowlist/v1 file")
    als.add_argument("--clear", action="store_true", help="take the allowlist out of the policy")
    als.add_argument("--policies", required=True, help="your policy definitions file")
    _auth(als)
    _key(als)

    c = sub.add_parser("credential", help="the pool's enrolment credentials").add_subparsers(dest="command",
                                                                                            required=True)
    ci = c.add_parser("issue", help="a credential scoped to the image's measurement and N nodes")
    ci.add_argument("--pool", required=True, help=_POOL_HELP)
    ci.add_argument("--nodes", type=int, required=True,
                    help="how many nodes it admits, at least 1; each boot of a node counts as a new node")
    ci.add_argument("--lifetime", default="30d",
                    help="how long it admits nodes: 30d, 12h, 90m, 3600s; 365d at most (default: %(default)s)")
    ci.add_argument("--out", help="default: <pool>/credentials/<id>.credential")
    _auth(ci)
    _key(ci)
    cr = c.add_parser("revoke", help="revoke the pool's current credential, or --id")
    cr.add_argument("--pool", required=True, help=_POOL_HELP)
    cr.add_argument("--id", help="a credential of this pool to revoke (default: its current one)")
    cr.add_argument("--revoke-enclaves", action="store_true",
                    help="revoke every enclave it admitted too (default: the nodes it admitted keep running)")
    _auth(cr)

    s = sub.add_parser("status", help="the pool's nodes from oCCAM; what Kubernetes declares, labelled")
    s.add_argument("--pool", required=True, help=_POOL_HELP)
    s.add_argument("--kubectl", help="read what the Kubernetes API declares with this kubectl")
    s.add_argument("--kubeconfig", help="with --kubectl: the kubeconfig it reads")
    s.add_argument("--context", help="with --kubectl: the kubeconfig context")
    s.add_argument("--json", action="store_true", help="print the status as JSON")
    _auth(s)

    n = sub.add_parser("node", help="launch or remove nodes").add_subparsers(dest="command", required=True)
    na = n.add_parser("add", help="launch N nodes on the VM host over SSH")
    na.add_argument("--pool", required=True, help=_POOL_HELP)
    na.add_argument("--count", type=int, required=True, help="how many nodes to launch, at least 1")
    na.add_argument("--host", required=True, help="user@host (root, reached by ssh in BatchMode), or local "
                    "(this machine, as root, no SSH)")
    na.add_argument("--host-image-dir", required=True, help="the pool's image/ copied to the host")
    na.add_argument("--host-instances-dir", help="default <host-image-dir>-instances, on the same filesystem")
    na.add_argument("--image-guest", required=True, help="image-guest.sh (packaged in this SDK) on the host")
    na.add_argument("--ovmf", required=True, help="the profile's firmware on the host")
    na.add_argument("--bridge", help="Intel TDX: the host bridge each TD's tap joins (GUEST_BRIDGE)")
    na.add_argument("--credential", help="default: the pool's current credential")
    na.add_argument("--wait-secs", type=int, default=600,
                    help="the wait for oCCAM to say each node verified (default: %(default)s)")
    na.add_argument("--ssh", default="ssh", help="the ssh command (default: %(default)s)")
    na.add_argument("--dry-run", action="store_true",
                    help="print what would run on the host; nothing launched, nothing written, oCCAM not asked")
    _auth(na)
    nr = n.add_parser("remove", help="revoke a node's enclave, then stop its instance")
    nr.add_argument("node", nargs="?", help="the node's name; or --slot")
    nr.add_argument("--slot", type=int, help="the instance's slot (a node that never reached oCCAM)")
    nr.add_argument("--forget", action="store_true",
                    help="record the instance removed without touching its host (it is gone from there)")
    nr.add_argument("--pool", required=True, help=_POOL_HELP)
    nr.add_argument("--keep-instance", action="store_true",
                    help="stop the instance but leave its directory on the host (default: removed)")
    nr.add_argument("--revoke-credential-if-empty", action="store_true",
                    help="when no live node is left, revoke the pool's credentials without asking (default: "
                         "asked on a terminal, else left)")
    nr.add_argument("--ssh", default="ssh", help="the ssh command (default: %(default)s)")
    _auth(nr)

    u = sub.add_parser("upgrade", help="replace the pool's nodes one by one with a new pool's, then withdraw the "
                                       "old measurement")
    u.add_argument("--pool", required=True, help="the pool replaced")
    u.add_argument("--to", help="the new pool's directory: built, registered, with a credential")
    u.add_argument("--host", help="user@host for the new nodes, root, reached by ssh in BatchMode")
    u.add_argument("--host-image-dir", help="the new pool's image/ copied to the host")
    u.add_argument("--host-instances-dir", help="default <host-image-dir>-instances, on the same filesystem")
    u.add_argument("--image-guest", help="image-guest.sh (packaged in this SDK) on the host")
    u.add_argument("--ovmf", help="the new profile's firmware on the host")
    u.add_argument("--bridge", help="Intel TDX: the host bridge each new TD's tap joins (GUEST_BRIDGE)")
    u.add_argument("--credential", help="default: the new pool's current credential")
    u.add_argument("--wait-secs", type=int, default=600, help="the wait for oCCAM to say a new node verified")
    u.add_argument("--kubectl", help="wait for Ready and drain with this kubectl: declared, never decisive")
    u.add_argument("--kubeconfig", help="with --kubectl: the kubeconfig it reads")
    u.add_argument("--context", help="with --kubectl: the kubeconfig context")
    u.add_argument("--no-wait-ready", action="store_true",
                   help="do not wait for the Kubernetes server to declare a new node Ready (said in the log)")
    u.add_argument("--ready-secs", type=int, default=600,
                   help="with --kubectl: the wait for a new node to be declared Ready (default: %(default)s)")
    u.add_argument("--no-drain", action="store_true", help="ask no drain of an old node before it is revoked")
    u.add_argument("--drain-timeout", type=int, default=120,
                   help="with --kubectl: seconds given to the drain of an old node (default: %(default)s)")
    u.add_argument("--key", help="the tenant key (PEM) that signs the old measurement's withdrawal")
    u.add_argument("--key-password-file", help="its password, first line")
    u.add_argument("--policies", help="your policy definitions file (both images' policies)")
    u.add_argument("--to-another-cluster", action="store_true",
                   help="admit two pools whose join secrets name two clusters' CAs")
    u.add_argument("--ssh", default="ssh", help="the ssh command (default: %(default)s)")
    u.add_argument("--dry-run", action="store_true",
                   help="say what the upgrade (or --abandon) would do; nothing launched, revoked or written")
    u.add_argument("--abandon", action="store_true",
                   help="give up the upgrade in progress (no old node removed yet): each replacement "
                        "removed, the record dropped, the old nodes untouched")
    _auth(u)
    ps = sub.add_parser("pod-secret", help="a pod's secret, <image id>-pod-<NAME>").add_subparsers(
        dest="command", required=True)
    pp = ps.add_parser("put", help="store a pod's secret, whole or a 2-of-2 share, read back")
    pp.add_argument("--pool", required=True, help=_POOL_HELP)
    pp.add_argument("--name", required=True, help="the secret's name in the node's allowlist")
    pp.add_argument("--file", required=True, help="the secret's value (yours: never shredded)")
    pp.add_argument("--replace", action="store_true",
                    help="replace a split pod secret that exists: stop the pool's releaser first, start it after "
                    "(the new value is signed at a higher epoch: a node refuses the old one after the new)")
    pp.add_argument("--key", help="the tenant key (PEM): the policy key the pool's nodes pin, which signs the pod "
                    "secret (required but with --legacy-unsigned)")
    pp.add_argument("--key-password-file", help="its password, first line")
    pp.add_argument("--legacy-unsigned", action="store_true",
                    help="a pool whose nodes take a pod secret unsigned: the value stored "
                    "unsigned, as they read it, while the pool is replaced; refused on a pool built since")
    _auth(pp)
    pd = ps.add_parser("delete", help="delete a pod's secret")
    pd.add_argument("--pool", required=True, help=_POOL_HELP)
    pd.add_argument("--name", required=True, help="the secret's name in the node's allowlist")
    _auth(pd)
    pl = ps.add_parser("list", help="the pool's image's pod secrets, without values")
    pl.add_argument("--pool", required=True, help=_POOL_HELP)
    _auth(pl)
    cd = sub.add_parser("csi-driver", help="the oCCAM node CSI driver's CSIDriver object").add_subparsers(
        dest="command", required=True)
    cd.add_parser("manifest", help="print the CSIDriver object to apply with kubectl apply -f -; calls nothing")
    j = sub.add_parser("join", help="the join secret <id>-k8s-join").add_subparsers(dest="command",
                                                                                              required=True)
    jr = j.add_parser("rotate", help="store a new join token without a new image, read back")
    jr.add_argument("--pool", required=True, help=_POOL_HELP)
    jr.add_argument("--join-server", required=True, help="a file: the k3s server's https://host:port")
    jr.add_argument("--join-token", required=True, help="a file, mode 0600: the server's new node token")
    jr.add_argument("--join-ca", required=True, help="a file: the cluster CA, the one registered")
    jr.add_argument("--releaser-stopped", action="store_true",
                    help="a split image: the pool's releaser is stopped (it reads its shares when it starts)")
    _auth(jr)
    _key(jr)
    js = j.add_parser("status", help="per node, its newest release of the join secret (the service's audit)")
    js.add_argument("--pool", required=True, help=_POOL_HELP)
    js.add_argument("--json", action="store_true", help="print the per-node status as JSON")
    _auth(js)
    dk = sub.add_parser("declare-kubernetes", help="declare the pool's image policy an image of Kubernetes nodes "
                        "(once; register does it for a new pool): the listings' derived role, not attested")
    dk.add_argument("--pool", required=True, help=_POOL_HELP)
    _auth(dk)
    nt = sub.add_parser("net", help="the network secret <id>-k8s-net").add_subparsers(
        dest="command", required=True)
    ns = nt.add_parser("set", help="store the network secret again without registering the image again, read back")
    ns.add_argument("--pool", required=True, help=_POOL_HELP)
    ns.add_argument("--decision-plane-measurement", action="append", required=True, metavar="HEX96",
                    help="a decision-plane measurement whose signer evidence a node accepts (1 to 8, repeat it)")
    ns.add_argument("--peer-measurement", action="append", metavar="HEX96",
                    help="another measurement a node admits as a WireGuard peer, beside the image's own (0 to 15): "
                    "the other pools of the same cluster")
    _wg_psk_args(ns)
    ns.add_argument("--cluster-cidr", help="the cluster's pod network (default: the one recorded at the last store, "
                    f"else {DEFAULT_CLUSTER_CIDR})")
    ns.add_argument("--egress-registry", action="append", metavar="HOST[:PORT]",
                    help="a registry a node's egress rules allow (default: the ones recorded at the last store)")
    ns.add_argument("--releaser-stopped", action="store_true",
                    help="a split image: the pool's releaser is stopped (it reads its shares when it starts)")
    ns.add_argument("--legacy-unsigned", action="store_true",
                    help="a pool whose nodes pin no tenant key: the network secret written "
                    "unsigned, as they read it, while the pool is replaced; refused on a pool that pins a key")
    _auth(ns)
    _key(ns)
    return _cli.finish(ap, PROG, description=DESCRIPTION)


@_cli.interruptible
def main(argv: Sequence[str] | None = None, *, api: Any = None, ssh_argv: Sequence[str] | None = None,
         kubectl_argv: Sequence[str] | None = None, isatty: Callable[[], bool] | None = None,
         bash_argv: Sequence[str] | None = None) -> int:
    """0, 1 (STOPPED and why), 2 (usage). ``api``, ``ssh_argv``,
    ``kubectl_argv`` and ``bash_argv`` replace the client, ``ssh``,
    ``kubectl`` and the ``bash`` of ``--host local`` (tests)."""
    try:
        a = _parser().parse_args(argv)
    except SystemExit as e:
        return int(e.code) if isinstance(e.code, int) else 2
    _cli.say_env_defaults(a)
    try:
        if getattr(a, "insecure", False) and getattr(a, "ca_cert", None):
            raise K8sError(_cli.INSECURE_AND_CA_CERT)   # before the warning: a refused command does not warn
        _cli.warn_insecure(a)
        if a.group == "node-image":
            return cmd_node_image_build(a)
        if a.group == "register":
            return cmd_register(a, api=api)
        if a.group == "credential":
            return (cmd_credential_issue if a.command == "issue" else cmd_credential_revoke)(a, api=api)
        if a.group == "status":
            return cmd_status(a, api=api, kubectl_argv=kubectl_argv)
        if a.group == "allowlist":
            return cmd_allowlist_set(a, api=api)
        if a.group == "upgrade":
            from . import k8s_upgrade  # noqa: PLC0415 - it imports this module

            return k8s_upgrade.cmd_upgrade(a, api=api, ssh=k8s_host.Ssh(ssh_argv or (a.ssh,), dry_run=a.dry_run,
                                                                        log=_say, bash=bash_argv or ("bash",)),
                                           kubectl_argv=kubectl_argv)
        if a.group == "csi-driver":
            return cmd_csi_driver_manifest(a)
        if a.group == "pod-secret":
            return {"put": cmd_pod_secret_put, "delete": cmd_pod_secret_delete,
                    "list": cmd_pod_secret_list}[a.command](a, api=api)
        if a.group == "join":
            return (cmd_join_rotate if a.command == "rotate" else cmd_join_status)(a, api=api)
        if a.group == "net":
            return cmd_net_set(a, api=api)
        if a.group == "declare-kubernetes":
            return cmd_declare_kubernetes(a, api=api)
        if a.command == "add":
            return cmd_node_add(a, api=api, ssh=k8s_host.Ssh(ssh_argv or (a.ssh,), dry_run=a.dry_run, log=_say,
                                                             bash=bash_argv or ("bash",)))
        return cmd_node_remove(a, api=api, ssh=k8s_host.Ssh(ssh_argv or (a.ssh,), log=_say,
                                                            bash=bash_argv or ("bash",)), isatty=isatty)
    except ApiError as e:
        print(f"[{PROG}] STOPPED: {e.method} {e.path} answered {e.status}: {str(e.message)[:600]}", file=sys.stderr)
        return 1
    except (OccamError, OSError, ValueError) as e:
        print(f"[{PROG}] STOPPED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
