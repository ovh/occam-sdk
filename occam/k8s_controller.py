"""``occam-k8s-controller``: cordon and drain the Kubernetes node of a revoked enclave.

    occam-k8s-controller --cp https://<domain> --tenant <uuid> \\
        --client-id occam-<customer> --client-secret-file ~/.occam/client_secret \\
        [--kubeconfig FILE] [--context NAME] [--drain-timeout 120] \\
        [--skip-wait-seconds 60] [--resync-secs 300] [--force-unmanaged] \\
        [--once] [--dry-run]

What it does. It subscribes to the tenant's revocation stream
(``GET /api/v1/revocations/stream``) **as the tenant**, with the tenant's own
OAuth client (``client_credentials``). The stream is the token's tenant's
(api-gw's ``StreamScope::of``): an administrator's token without a
``tenant_id`` claim is the system tenant's and hears nothing of this tenant
live. So at start it reads its own access token's claims and refuses one
without ``tenant_id``, one naming another tenant, and one carrying the
``occam-admin`` role (:func:`token_refusal`); the token is the client's own,
read to check a configuration, not verified as a guarantee. For each
revocation it asks oCCAM for the enclave (it must say ``revoked``), reads the
agent's node id back out of the ``node_id`` enrollment-svc stored
(``N_<hostname>_<32 hex>``, :func:`agent_node_id`), and takes that hostname as
the Kubernetes node name when it is a name of the ``k8s-node`` recipe
(``occam-image-<12 hex>-<8 hex>``, the ``OCCAM_NODE_ID`` an image's ``/init``
draws at every boot, :data:`NODE_NAME_PATTERN`). It then asks the Kubernetes
API, through ``kubectl`` (the cluster's own client: drain's handling of pod
disruption budgets, DaemonSets and mirror pods is kubectl's, and none of it
is written here), to cordon the node, then to drain it. It reconnects with
``Last-Event-ID``, and reads the durable list (``GET /api/v1/revocations``,
every page) at start, after every reconnection and every
``--resync-secs``, so that an hour beyond the stream's replay is not lost.
It is idempotent: a node drained once is not drained again, a drain left
incomplete is asked again at a later reconciliation, no sooner than its
backoff (60 s, doubling, capped at ``--resync-secs``), and only after the
revocations the stream queued meanwhile: a retry never makes a live frame
wait behind it. A node that fenced itself stopped its kubelet,
so the pods the drain evicts stay ``Terminating`` (PodGC deletes them only
once the Node object is gone or tainted out-of-service); the drain is asked
with kubectl's ``--skip-wait-for-delete-timeout`` (``--skip-wait-seconds``,
60 by default), so that kubectl stops waiting for a pod more than that past
its deletion time (its eviction plus its grace period) and the drain ends
``drained`` rather than at its timeout. A node an
administrator reinstated (``POST /enclaves/{id}/reinstate``: its next
enrolment admitted as a new enclave, the revoked one staying revoked) is left
alone: before acting it asks oCCAM whether an enclave of the tenant that is
not revoked carries the same node id today, and if one does the outcome is
``reinstated``, final, so that a restarted controller, which reads the
revoked row again, does not drain a node put back in service.

What it does not do, by design. The Kubernetes server is outside any enclave
and **untrusted**: the cordon and the drain are requests it may ignore, or
answer falsely, without harm, because the guarantee is the node's own fence
(the ``k8s-node`` recipe): its agent exits, its kubelet and containers
stop, its secrets go with the agent's ``RuntimeDirectory``. Nothing here is
counted as a guarantee, and the log says so ("declared by the server, not a
guarantee"). No CRD, no operator: the only kubectl verbs it
runs are ``get``, ``cordon`` and ``drain``; it never uncordons, never deletes
a node. One tenant per pool of oCCAM nodes.

Where it runs: **outside the cluster**, on the customer's machine, the
tenant's client secret in a file only its owner reads (``0600``), never in a
Kubernetes Secret, which would hand the untrusted server a credential that
drives the tenant's oCCAM objects.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime as _dt
import http.client
import json
import os
import queue
import re
import shlex
import signal
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import _cli
from . import revocation_stream as rs
from .client import OccamClient
from .errors import ApiError, AuthError, NotFound, OccamError, StreamEnded

__all__ = [
    "NODE_NAME_PATTERN",
    "STATES",
    "Controller",
    "KubernetesError",
    "Kubectl",
    "NodeState",
    "Outcome",
    "StreamReader",
    "agent_node_id",
    "kubernetes_node_name",
    "main",
    "run",
    "token_claims",
    "token_refusal",
]

PROG = "occam-k8s-controller"

#: The Kubernetes node name of a node of the ``k8s-node`` recipe: the agent's
#: ``OCCAM_NODE_ID`` unchanged, which the image's init draws
#: at every boot as ``OCCAM_NODE_ID="occam-image-${IMAGE_ID}-${INSTANCE}"``,
#: the image id the 12 hex of ``build.py``'s ``derive_image_id`` and the
#: instance 8 hex from ``/dev/urandom``. A valid DNS-1123 name as it is.
#: The contract with the node recipe, which sets the node's name: the node
#: name IS that id.
NODE_NAME_PATTERN = r"^occam-image-[0-9a-f]{12}-[0-9a-f]{8}$"

# A Kubernetes object name (RFC 1123 subdomain): what a node may be called.
_DNS1123 = re.compile(r"(?=.{1,253}\Z)[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*")

# enrollment-svc's stored node id, `N_<hostname>_<32 lowercase hex>`
# (`derive_node_id`). Greedy: a hostname may hold `_`, and the hash is the
# last 32 hex characters.
_ENCLAVE_NODE_ID = re.compile(r"N_(.+)_([0-9a-f]{32})", re.S)

#: The outcomes of one revocation.
STATES = (
    "drained",           # cordon and drain requested and answered (final)
    "no-node",           # the API server lists no such node (final)
    "not-a-k8s-node",    # the enclave's node is not one of the recipe (final)
    "not-revoked",       # oCCAM does not say revoked: nothing done (not final)
    "unresolved",        # the enclave is gone and nothing names its node (final)
    "drain-incomplete",  # kubectl drain failed or timed out (asked again)
    "error",             # oCCAM or the API server could not be read (asked again)
    "dry-run",           # --dry-run: the commands printed, none run
    "reinstated",        # an enclave of the node is admitted again today: nothing done (final)
)


class KubernetesError(OccamError):
    """kubectl failed, or the API server answered something unreadable."""


def agent_node_id(enclave_node_id: str) -> str:
    """The agent's node id (the hostname part) of enrollment-svc's ``N_<hostname>_<32 hex>``.

    The format is the enrolment service's node id, held on both sides to
    one set of test vectors.
    Raises :class:`ValueError` on anything else.
    """
    m = _ENCLAVE_NODE_ID.fullmatch(enclave_node_id or "")
    if m is None:
        raise ValueError(f"{enclave_node_id!r} is not enrollment-svc's node id, N_<hostname>_<32 hex>")
    return m.group(1)


def kubernetes_node_name(agent_id: str, pattern: re.Pattern[str] | None = None) -> str | None:
    """``agent_id`` unchanged when it is a node name of the recipe, else ``None``.

    ``None`` never reaches kubectl: a name outside the pattern, or not a valid
    Kubernetes name (upper case, a leading ``-``, a separator), is not a node
    of the ``k8s-node`` recipe.
    """
    pat = pattern if pattern is not None else re.compile(NODE_NAME_PATTERN)
    if pat.fullmatch(agent_id) and _DNS1123.fullmatch(agent_id):
        return agent_id
    return None


def token_claims(token: str) -> dict[str, Any]:
    """The payload of the client's own access token, decoded and NOT verified.

    It is this controller's own token, from the tenant's authorization
    server: read to check that the client is the tenant's, a configuration
    check, never a guarantee (the service verifies the token). Raises
    :class:`ValueError` when the token is not a JWT whose payload is a JSON
    object.
    """
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("the access token is not a JWT: its tenant cannot be read")
    try:
        claims = json.loads(base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4)))
    except (binascii.Error, ValueError) as exc:
        raise ValueError("the access token's payload is not JSON: its tenant cannot be read") from exc
    if not isinstance(claims, dict):
        raise ValueError("the access token's payload is not a JSON object")
    return claims


def token_refusal(claims: dict[str, Any], tenant_id: str) -> str | None:
    """Why a token with these claims cannot run the controller for ``tenant_id``, or ``None``.

    The rules are api-gw's reading of a Keycloak token
    (``middleware/auth.rs``, ``keycloak_identity``): a token with the
    ``occam-admin`` realm role is an administrator's, whose stream, without a
    ``tenant_id`` claim, is the system tenant's (``StreamScope::of``), and
    whose revocation list spans every tenant; a token without a ``tenant_id``
    claim is otherwise refused by the service. Refused here: the role, with
    or without ``tenant_id`` (the controller needs the tenant's rights and no
    more), a missing or unreadable ``tenant_id``, and another tenant's.
    """
    access = claims.get("realm_access")
    roles = access.get("roles") if isinstance(access, dict) else None
    if isinstance(roles, list) and "occam-admin" in roles:
        return ("this client's token carries the occam-admin role: an administrator's stream is the "
                "system tenant's, it would hear none of this tenant's revocations live; use the tenant's own client")
    tid = claims.get("tenant_id")
    canonical = _canonical_uuid(tid) if isinstance(tid, str) else None
    if canonical is None:
        return ("this client's token names no tenant_id: the service would not scope its stream to a tenant; "
                "use the tenant's own client")
    if canonical != tenant_id:
        return f"this client's token is tenant {canonical}'s, not --tenant {tenant_id}'s"
    return None


@dataclass(frozen=True)
class NodeState:
    """What the API server declares of a node: a claim, not a fact."""

    name: str
    unschedulable: bool


def _last_line(text: str) -> str:
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return lines[-1] if lines else "(no message)"


def _stderr(line: str) -> None:
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    print(f"{stamp} {PROG}: {line}", file=sys.stderr, flush=True)


class Kubectl:
    """The three kubectl calls this controller makes: ``get node``, ``cordon``, ``drain``;
    and ``get nodes -l`` (:meth:`nodes`), which ``occam-k8s status``
    reads and the controller never calls.

    ``argv`` is the command (``("kubectl",)`` by default); ``kubeconfig`` and
    ``context`` are passed on every call. A list is handed to
    :func:`subprocess.run`, never a shell. A node name reaches it only after
    :func:`kubernetes_node_name` (and is checked again here), so it never
    starts with ``-``. With ``dry_run`` nothing runs: each command is logged
    as ``would run: ...`` and answers as a success.
    """

    def __init__(
        self,
        argv: Sequence[str] = ("kubectl",),
        *,
        kubeconfig: str | None = None,
        context: str | None = None,
        dry_run: bool = False,
        request_timeout: float = 60.0,
        grace: float = 30.0,
        log: Callable[[str], None] = _stderr,
    ) -> None:
        self.argv = list(argv)
        self.kubeconfig = kubeconfig
        self.context = context
        self.dry_run = dry_run
        self.request_timeout = request_timeout
        self.grace = grace
        self.log = log

    def _cmd(self, args: list[str]) -> list[str]:
        cmd = list(self.argv)
        if self.kubeconfig:
            cmd += ["--kubeconfig", self.kubeconfig]
        if self.context:
            cmd += ["--context", self.context]
        return cmd + args

    def _run(self, args: list[str], timeout: float) -> subprocess.CompletedProcess[str]:
        cmd = self._cmd(args)
        if self.dry_run:
            self.log("would run: " + shlex.join(cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        try:
            return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        except FileNotFoundError as exc:
            raise KubernetesError(f"{self.argv[0]} not found: {exc}") from exc

    @staticmethod
    def _checked(name: str) -> str:
        if not _DNS1123.fullmatch(name or ""):
            raise ValueError(f"{name!r} is not a Kubernetes node name")
        return name

    def node(self, name: str) -> NodeState | None:
        """The node as the API server declares it, ``None`` when it lists none."""
        name = self._checked(name)
        try:
            p = self._run(["get", "node", name, "--ignore-not-found", "-o", "json"], self.request_timeout)
        except subprocess.TimeoutExpired as exc:
            raise KubernetesError(f"kubectl get node {name} did not return in {self.request_timeout:g} s") from exc
        if self.dry_run:
            return NodeState(name, False)
        if p.returncode != 0:
            raise KubernetesError(f"kubectl get node {name}: {_last_line(p.stderr)}")
        if not p.stdout.strip():
            return None
        try:
            obj = json.loads(p.stdout)
        except ValueError as exc:
            raise KubernetesError(f"kubectl get node {name}: the answer is not JSON") from exc
        meta = obj.get("metadata") if isinstance(obj, dict) else None
        if not isinstance(meta, dict) or obj.get("kind") != "Node" or meta.get("name") != name:
            raise KubernetesError(f"the API server answered another object than the node {name}")
        spec = obj.get("spec") if isinstance(obj.get("spec"), dict) else {}
        return NodeState(name, spec.get("unschedulable") is True)

    def nodes(self, selector: str) -> list[dict[str, Any]]:
        """The nodes the API server declares with the oCCAM label: claims, not facts.

        For ``occam-k8s status``, which shows
        them labelled as declared by the server and decides nothing on them;
        the controller never calls it. ``get`` only, the selector the
        ``k8s-node`` recipe's label alone (:data:`occam.k8s_node.NODE_LABEL`),
        else :class:`ValueError`. Each item: ``name``, ``ready`` (the
        ``Ready`` condition's status as declared, ``None`` without one),
        ``unschedulable``, ``kubelet_version``. With ``dry_run``: ``[]``.
        """
        from .k8s_node import NODE_LABEL  # noqa: PLC0415 - the recipe's one label

        if selector != NODE_LABEL:
            raise ValueError(f"selector {selector!r}: only the recipe's label {NODE_LABEL} is read")
        try:
            p = self._run(["get", "nodes", "-l", selector, "-o", "json"], self.request_timeout)
        except subprocess.TimeoutExpired as exc:
            raise KubernetesError(f"kubectl get nodes did not return in {self.request_timeout:g} s") from exc
        if self.dry_run:
            return []
        if p.returncode != 0:
            raise KubernetesError(f"kubectl get nodes: {_last_line(p.stderr)}")
        try:
            obj = json.loads(p.stdout)
        except ValueError as exc:
            raise KubernetesError("kubectl get nodes: the answer is not JSON") from exc
        if not isinstance(obj, dict) or obj.get("kind") != "List" or not isinstance(obj.get("items"), list):
            raise KubernetesError("kubectl get nodes: the API server answered something other than a List")
        out: list[dict[str, Any]] = []
        for item in obj["items"]:
            meta = item.get("metadata") if isinstance(item, dict) else None
            if not isinstance(meta, dict) or not isinstance(meta.get("name"), str):
                raise KubernetesError("kubectl get nodes: an item without a name")
            spec = item.get("spec") if isinstance(item.get("spec"), dict) else {}
            status = item.get("status") if isinstance(item.get("status"), dict) else {}
            conds = status.get("conditions") if isinstance(status.get("conditions"), list) else []
            ready = next((c.get("status") for c in conds if isinstance(c, dict) and c.get("type") == "Ready"), None)
            info = status.get("nodeInfo") if isinstance(status.get("nodeInfo"), dict) else {}
            out.append({"name": meta["name"], "ready": ready if isinstance(ready, str) else None,
                        "unschedulable": spec.get("unschedulable") is True,
                        "kubelet_version": info.get("kubeletVersion") if isinstance(info.get("kubeletVersion"), str)
                        else None})
        return out

    def cordon(self, name: str) -> None:
        name = self._checked(name)
        try:
            p = self._run(["cordon", name], self.request_timeout)
        except subprocess.TimeoutExpired as exc:
            raise KubernetesError(f"kubectl cordon {name} did not return in {self.request_timeout:g} s") from exc
        if p.returncode != 0:
            raise KubernetesError(f"kubectl cordon {name}: {_last_line(p.stderr)}")

    def drain(self, name: str, timeout_secs: int, force: bool, skip_wait_secs: int = 0) -> tuple[bool, str, int]:
        """``(answered, last line, pods skipped)``: kubectl's own ``--timeout``, then ``grace`` more.

        ``skip_wait_secs`` is kubectl's ``--skip-wait-for-delete-timeout``
        (``k8s.io/kubectl/pkg/drain/filters.go``, ``shouldSkipPod``): a pod
        whose deletion time is more than that many whole seconds past is
        neither evicted again nor waited for; 0 skips nothing. The pods
        skipped while kubectl waits are the lines of its
        ``podSkipMsgTemplate`` (``drain.go``), counted here; those skipped
        when it lists the pods print nothing.
        """
        name = self._checked(name)
        args = ["drain", name, "--ignore-daemonsets", "--delete-emptydir-data", f"--timeout={timeout_secs}s"]
        args.append(f"--skip-wait-for-delete-timeout={skip_wait_secs}")
        if force:
            args.append("--force")
        try:
            p = self._run(args, timeout_secs + self.grace)
        except subprocess.TimeoutExpired:
            return False, f"kubectl drain {name} did not return in {timeout_secs + self.grace:g} s", 0
        if self.dry_run:
            return True, "dry run", 0
        skipped = sum("has DeletionTimestamp older than" in ln for ln in (p.stdout or "").splitlines())
        if p.returncode != 0:
            return False, _last_line(p.stderr), skipped
        return True, _last_line(p.stdout), skipped


@dataclass(frozen=True)
class Outcome:
    """What became of one revocation. ``final``: never asked again."""

    enclave_id: str
    state: str
    final: bool
    node: str | None = None
    detail: str = ""


def _canonical_uuid(value: Any) -> str | None:
    try:
        return str(uuid.UUID(str(value)))
    except (ValueError, TypeError):
        return None


def _parse_rfc3339(text: str) -> float | None:
    m = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)", text or "")
    if m is None:
        return None
    frac = (m.group(2) or "0")[:6].ljust(6, "0")
    zone = "+00:00" if m.group(3) == "Z" else m.group(3)
    try:
        at = _dt.datetime.fromisoformat(f"{m.group(1)}.{frac}{zone}")
    except ValueError:
        return None
    return at.timestamp()


class Controller:
    """Turns revocations into cordon and drain requests, once each.

    ``occam`` is a client authenticated as the tenant; ``kube`` the
    :class:`Kubectl`. :meth:`handle` takes one revocation, from the stream or
    the durable list; :meth:`reconcile` reads the durable list.
    """

    def __init__(
        self,
        occam: OccamClient,
        kube: Kubectl,
        *,
        tenant_id: str,
        node_name_pattern: str = NODE_NAME_PATTERN,
        drain_timeout: int = 120,
        skip_wait_secs: int = 60,
        force_unmanaged: bool = False,
        retry_secs: float = 60.0,
        retry_max_secs: float = 300.0,
        log: Callable[[str], None] = _stderr,
        now: Callable[[], float] = time.time,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        tenant = _canonical_uuid(tenant_id)
        if tenant is None:
            raise ValueError(f"{tenant_id!r} is not a tenant id")
        self.occam = occam
        self.kube = kube
        self.tenant_id = tenant
        self.pattern = re.compile(node_name_pattern)
        self.drain_timeout = drain_timeout
        self.skip_wait_secs = skip_wait_secs
        self.force_unmanaged = force_unmanaged
        self.retry_secs = retry_secs
        self.retry_max_secs = retry_max_secs
        self.log = log
        self.now = now
        self.clock = clock
        #: An enclave whose last outcome is not final is asked again no
        #: sooner than this (``clock``): ``retry_secs`` after its first
        #: failure, doubling, capped at ``retry_max_secs``. A reconnecting
        #: stream reconciles at every hello: without it, a drain that cannot
        #: finish would be asked again at each one.
        self.retry_at: dict[str, float] = {}
        self.failures: dict[str, int] = {}
        #: Each enclave's last outcome; a final one is never handled again.
        self.handled: dict[str, Outcome] = {}
        #: Revoked enclaves of the listings this process made, id -> node id
        #: (``reconcile``: at start, after each reconnection, at each
        #: resynchronisation; and every enclave read). A revoked enclave may
        #: be deleted after its revocation, and once its row is gone only a
        #: listing made before then names its node: an enclave revoked then
        #: deleted while no controller ran is ``unresolved``.
        self.known: dict[str, str] = {}

    # ── one revocation ──────────────────────────────────────────────────

    def deferred(self, enclave_id: str) -> bool:
        """Whether the enclave's last outcome is not final and its retry is not yet due."""
        prev = self.handled.get(enclave_id)
        return prev is not None and not prev.final and self.clock() < self.retry_at.get(enclave_id, 0.0)

    def handle(self, rev: rs.Revocation, hint_node_id: str | None = None) -> Outcome:
        prev = self.handled.get(rev.enclave_id)
        if prev is not None and prev.final:
            if rev.event_id is not None:
                self.log(f"enclave {rev.enclave_id}: revocation heard again, already {prev.state}: nothing to do")
            return prev
        if prev is not None and self.clock() < self.retry_at.get(rev.enclave_id, 0.0):
            wait = self.retry_at[rev.enclave_id] - self.clock()
            self.log(f"enclave {rev.enclave_id}: last {prev.state}, asked again in {wait:.0f} s at the earliest")
            return prev
        try:
            outcome = self._handle(rev, hint_node_id)
        except (OccamError, OSError, ValueError) as exc:
            outcome = Outcome(rev.enclave_id, "error", False, detail=f"{exc.__class__.__name__}: {exc}")
        self.handled[rev.enclave_id] = outcome
        if outcome.final:
            self.retry_at.pop(rev.enclave_id, None)
            self.failures.pop(rev.enclave_id, None)
        else:
            n = self.failures.get(rev.enclave_id, 0)
            self.failures[rev.enclave_id] = n + 1
            self.retry_at[rev.enclave_id] = self.clock() + min(self.retry_secs * 2 ** n, self.retry_max_secs)
        where = f" node {outcome.node}" if outcome.node else ""
        self.log(f"enclave {rev.enclave_id}{where}: {outcome.state}: {outcome.detail}")
        return outcome

    def _resolve(self, enclave_id: str, hint: str | None) -> tuple[str | None, Outcome | None]:
        """The enclave's stored node id, or the outcome that ends here.

        A deleted enclave (only a revoked one can be deleted) is found by the
        listings of :attr:`known` alone. ``hint`` is the revocation list's
        ``enclave_name``, which api-gw reads through a ``LEFT JOIN`` on
        ``enclaves``: null exactly when the row is deleted, so it names a node
        only in a race, the row deleted between that list and this read. It
        is no fallback for an enclave deleted before the list was read.
        """
        try:
            rec = self.occam.get_enclave(enclave_id)
        except NotFound:
            node_id = self.known.get(enclave_id) or hint
            if not node_id:
                return None, Outcome(enclave_id, "unresolved", True,
                                     detail="the enclave is deleted and no listing this controller made "
                                            "while it existed named its node (revoked then deleted while "
                                            "no controller ran?): cordon it by hand if it still runs")
            source = ("a listing made before its deletion" if enclave_id in self.known
                      else "the revocation list, read just before the row was deleted")
            self.log(f"enclave {enclave_id} is deleted (a deleted enclave was revoked first); "
                     f"its node id from {source}")
            return node_id, None
        if not isinstance(rec, dict):
            return None, Outcome(enclave_id, "error", False, detail="oCCAM's answer is not an enclave")
        if _canonical_uuid(rec.get("tenant_id")) != self.tenant_id:
            return None, Outcome(enclave_id, "error", True,
                                 detail=f"the enclave belongs to tenant {rec.get('tenant_id')!r}, not this one")
        if rec.get("status") != "revoked":
            return None, Outcome(enclave_id, "not-revoked", False,
                                 detail=f"oCCAM says {rec.get('status')!r}, not revoked: nothing done")
        node_id = rec.get("node_id")
        if not isinstance(node_id, str) or not node_id:
            return None, Outcome(enclave_id, "unresolved", True, detail="the enclave names no node id")
        self.known[enclave_id] = node_id
        return node_id, None

    def _admitted_again(self, revoked_id: str, node_id: str) -> tuple[str, str] | None:
        """``(id, status)`` of an enclave of this tenant, not revoked, carrying ``node_id``, else ``None``.

        A revoked node is refused at enrolment until an administrator
        reinstates it (``node_revocations``); then its next enrolment is a new
        enclave with the same node id (``derive_node_id`` is deterministic, and
        the image's ``OCCAM_NODE_ID`` lasts a boot). Such an enclave says the
        node was put back in service: draining it again would undo an audited
        decision. ``search`` is a substring match: the rows are compared
        exactly here.
        """
        for enc in self.occam.list_enclaves(search=node_id):
            eid = _canonical_uuid(enc.get("id"))
            if (eid is None or eid == revoked_id or enc.get("node_id") != node_id
                    or _canonical_uuid(enc.get("tenant_id")) != self.tenant_id or enc.get("status") == "revoked"):
                continue
            return eid, str(enc.get("status"))
        return None

    def _since(self, revoked_at: str) -> str:
        at = _parse_rfc3339(revoked_at)
        if at is None:
            return "(revoked_at unknown)"
        return f"{self.now() - at:.1f} s after revoked_at {revoked_at}"

    def _handle(self, rev: rs.Revocation, hint: str | None) -> Outcome:
        eid = rev.enclave_id
        node_id, early = self._resolve(eid, hint)
        if early is not None:
            return early
        assert node_id is not None
        try:
            agent_id = agent_node_id(node_id)
        except ValueError as exc:
            return Outcome(eid, "not-a-k8s-node", True, detail=str(exc))
        name = kubernetes_node_name(agent_id, self.pattern)
        if name is None:
            return Outcome(eid, "not-a-k8s-node", True,
                           detail=f"{agent_id!r} is not a node name of the k8s-node recipe")
        admitted = self._admitted_again(eid, node_id)
        if admitted is not None:
            return Outcome(eid, "reinstated", True, node=name,
                           detail=f"enclave {admitted[0]} of the same node id is {admitted[1]!r} today: "
                                  "the node was reinstated and admitted again, nothing done")
        if self.kube.node(name) is None:
            return Outcome(eid, "no-node", True, node=name, detail="the API server lists no such node")
        # Always cordoned, even when the server already says unschedulable:
        # what it says is not believed, and a cordon is idempotent.
        self.kube.cordon(name)
        answered, tail, skipped = self.kube.drain(name, self.drain_timeout, self.force_unmanaged,
                                                  self.skip_wait_secs)
        self.log(f"cordon and drain of {name} requested {self._since(rev.revoked_at)}")
        if self.kube.dry_run:
            return Outcome(eid, "dry-run", False, node=name, detail="nothing ran")
        if not answered:
            return Outcome(eid, "drain-incomplete", False, node=name, detail=tail)
        try:
            after = self.kube.node(name)
        except KubernetesError as exc:
            self.log(f"{name}: the node could not be read again: {exc}")
        else:
            declared = "no longer lists it" if after is None else f"declares unschedulable={after.unschedulable}"
            self.log(f"the API server {declared} for {name} (declared by the server, not a guarantee: "
                     f"the guarantee is the node's own fence)")
        detail = "cordon and drain requested and answered"
        if skipped:
            detail += (f"; {skipped} pod(s) left terminating, skipped by kubectl more than "
                       f"{self.skip_wait_secs} s past their deletion time (a stopped kubelet: the node's fence)")
        return Outcome(eid, "drained", True, node=name, detail=detail)

    # ── the durable list ────────────────────────────────────────────────

    def reconcile(self, before_retry: Callable[[], None] | None = None) -> list[Outcome]:
        """Every revocation of the durable list, each enclave handled once.

        The enclaves this process never handled come first. A retry (an
        enclave whose last outcome is not final, its backoff spent) comes
        after them, and ``before_retry`` is called before each: :func:`run`
        hands the revocations the stream queued meanwhile there, so that a
        live frame never waits behind a drain asked again.
        """
        try:
            for enc in self.occam.list_enclaves("revoked"):
                eid, node_id = _canonical_uuid(enc.get("id")), enc.get("node_id")
                if eid and isinstance(node_id, str) and node_id:
                    self.known[eid] = node_id
        except OccamError as exc:
            self.log(f"the revoked enclaves could not be listed: {exc}")
        rows: list[tuple[rs.Revocation, str | None]] = []
        seen: set[str] = set()
        for row in self.occam.list_revocations():
            eid = _canonical_uuid(row.get("enclave_id"))
            if eid is None:
                self.log(f"a revocation row names no enclave: {row!r}")
                continue
            if _canonical_uuid(row.get("tenant_id")) != self.tenant_id:
                self.log(f"enclave {eid}: a row of tenant {row.get('tenant_id')!r} skipped, not this tenant's")
                continue
            if eid in seen:
                continue
            seen.add(eid)
            rev = rs.Revocation(eid, str(row.get("reason") or ""), str(row.get("revoked_at") or ""), None)
            # Null once the enclave row is deleted (api-gw's LEFT JOIN): it
            # serves only when the row goes between this list and the read.
            hint = row.get("enclave_name") if isinstance(row.get("enclave_name"), str) else None
            rows.append((rev, hint))
        results: dict[str, Outcome] = {}
        for rev, hint in rows:
            if rev.enclave_id not in self.handled:
                results[rev.enclave_id] = self.handle(rev, hint)
        for rev, hint in rows:
            if rev.enclave_id in results:
                continue
            prev = self.handled[rev.enclave_id]
            if not prev.final and not self.deferred(rev.enclave_id) and before_retry is not None:
                before_retry()
            results[rev.enclave_id] = self.handle(rev, hint)
        return [results[rev.enclave_id] for rev, _ in rows]


class _Marker:
    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return self.name


#: Put on the queue by the reader at every connection's hello: reconcile.
RECONNECTED = _Marker("RECONNECTED")


class StreamReader(threading.Thread):
    """Reads the stream in its own thread and queues each :class:`~occam.revocation_stream.Revocation`.

    Its own thread, because a subscriber that stops reading for 30 s is cut by
    the server (``SEND_TIMEOUT``) while a drain may take minutes. It
    reconnects with ``Last-Event-ID``, waiting the server's ``retry:`` advice
    (5 s) after a connection that said hello, doubling up to ``max_backoff``
    after each failure, and queues :data:`RECONNECTED` at every hello so that
    the worker reads the durable list again.
    """

    def __init__(
        self,
        open_stream: Callable[[str | None], rs.RevocationStream],
        out: queue.Queue[Any],
        stop: threading.Event,
        *,
        log: Callable[[str], None] = _stderr,
        retry_secs: float = rs.RETRY_MS / 1000,
        max_backoff: float = 60.0,
        wait: Callable[[float], bool] | None = None,
    ) -> None:
        super().__init__(name="occam-revocation-stream", daemon=True)
        self.open_stream = open_stream
        self.out = out
        self.stop = stop
        self.log = log
        self.retry_secs = retry_secs
        self.max_backoff = max_backoff
        self.wait = wait if wait is not None else stop.wait
        self.backoff = retry_secs
        self.last_event_id: str | None = None
        self.connections = 0

    def run(self) -> None:
        while not self.stop.is_set():
            try:
                self._connect_once()
            except Exception as exc:  # noqa: BLE001 - the reader must outlive anything one connection raises
                self.log(f"revocation stream: unexpected {exc.__class__.__name__}: {exc}")
            if self.stop.is_set():
                break
            delay = self.backoff
            self.log(f"revocation stream: reconnecting in {delay:g} s"
                     + (f", from event {self.last_event_id}" if self.last_event_id else ""))
            if self.wait(delay):
                break
            self.backoff = min(self.backoff * 2, self.max_backoff)

    def _connect_once(self) -> None:
        try:
            stream = self.open_stream(self.last_event_id)
        except (OccamError, OSError, http.client.HTTPException) as exc:
            # urllib lets http.client's own exceptions through (a status line a
            # proxy garbled, a header line too long): a refusal like any other.
            self.log(f"revocation stream not opened: {exc.__class__.__name__}: {exc}")
            return
        self._read(stream)

    def _read(self, stream: rs.RevocationStream) -> None:
        def on_hello() -> None:
            advised = stream.retry_ms
            self.backoff = min(advised / 1000 if advised else self.retry_secs, self.max_backoff)
            self.connections += 1
            self.log("revocation stream: connected as the tenant")
            self.out.put(RECONNECTED)

        def on_bad_frame(message: rs.Message, exc: ValueError) -> None:
            self.log(f"revocation stream: frame {message.last_event_id} not read: {exc}")
            if message.last_event_id is not None:
                self.last_event_id = message.last_event_id

        stream.on_hello = on_hello
        stream.on_bad_frame = on_bad_frame
        try:
            with stream:
                for rev in stream:
                    if rev.event_id is not None:
                        self.last_event_id = rev.event_id
                    self.out.put(rev)
                    if self.stop.is_set():
                        return
        except StreamEnded as exc:
            self.log(f"revocation stream: {exc}")
        except TimeoutError:
            self.log("revocation stream: no byte for the idle timeout, the connection is presumed dead")
        except (OSError, http.client.HTTPException, OccamError) as exc:
            self.log(f"revocation stream: {exc.__class__.__name__}: {exc}")


def run(
    controller: Controller,
    reader: StreamReader,
    stop: threading.Event,
    resync_secs: float,
    *,
    clock: Callable[[], float] = time.monotonic,
) -> int:
    """Reconcile, start the reader, then handle what it queues until ``stop``.

    Returns 0 once ``stop`` is set, 1 when the reader died before (it is
    built not to; the exit lets systemd's ``Restart=on-failure`` restart it).
    One thread acts, one drain at a time: a frame that arrives during a drain
    waits for that one (``--drain-timeout`` and 30 s at most), never for the
    retries a reconciliation asks after it.
    """
    reconnected = [False]

    def live_first() -> None:
        # The revocations queued while a reconciliation runs, before its next retry.
        while True:
            try:
                item = reader.out.get_nowait()
            except queue.Empty:
                return
            if item is RECONNECTED:
                reconnected[0] = True
            elif isinstance(item, rs.Revocation):
                controller.handle(item)

    def reconcile() -> None:
        try:
            controller.reconcile(before_retry=live_first)
        except (OccamError, OSError) as exc:
            controller.log(f"the revocation list could not be read: {exc}")
        if reconnected[0]:
            # A hello taken off the queue mid-reconciliation: the list is read again after this one.
            reconnected[0] = False
            reader.out.put(RECONNECTED)

    reconcile()
    reader.start()
    next_resync = clock() + resync_secs
    while not stop.is_set():
        if not reader.is_alive():
            # It is built not to die; if it does, this controller would hear
            # nothing live and say nothing. Exit non-zero so that the
            # service manager restarts it.
            controller.log("the revocation stream's reader stopped: exiting so that it is restarted")
            return 1
        remaining = next_resync - clock()
        if remaining <= 0:
            item: Any = RECONNECTED
        else:
            try:
                item = reader.out.get(timeout=min(remaining, 0.5))
            except queue.Empty:
                continue
        if item is RECONNECTED:
            reconcile()
            next_resync = clock() + resync_secs
        elif isinstance(item, rs.Revocation):
            controller.handle(item)
    return 0


def _refuse(message: str) -> int:
    print(f"{PROG}: {message}", file=sys.stderr, flush=True)
    return 2


def _read_secret(path: str) -> str:
    """The client secret, from a file only its owner reads (POSIX)."""
    st = os.stat(path)
    if os.name == "posix" and st.st_mode & 0o077:
        raise ValueError(f"{path} is readable by its group or others (mode {st.st_mode & 0o777:o}): chmod 600 it")
    secret = Path(path).read_text(encoding="utf-8").strip()
    if not secret:
        raise ValueError(f"{path} is empty")
    return secret


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog=PROG,
        description="Cordon and drain the Kubernetes node of each revoked oCCAM enclave of one tenant. "
                    "Runs outside the cluster, as the tenant; the Kubernetes server is untrusted and "
                    "the node's own fence is the guarantee.",
    )
    _cli.cp_option(ap, required=True)
    ap.add_argument("--tenant", "--tenant-id", dest="tenant", required=True,
                    help="the tenant's UUID; its own client's token must name it and list it alone")
    client_id = _cli.env_default(_cli.CLIENT_ID_ENV)
    ap.add_argument("--client-id", required=client_id is None, default=client_id,
                    help=f"the tenant's own OAuth client (occam-<customer>) (default: {_cli.CLIENT_ID_ENV}; "
                         "required without it)")
    ap.add_argument("--client-secret-file", required=True, help="its secret, in a file only its owner reads")
    ap.add_argument("--ca-cert", help="the control plane's CA (PEM) when it is not publicly trusted")
    ap.add_argument("--insecure", action="store_true", help="do not verify the control plane's TLS (testing only)")
    ap.add_argument("--kubectl", default="kubectl", help="the kubectl executable (default: kubectl)")
    ap.add_argument("--kubeconfig", help="passed to every kubectl call")
    ap.add_argument("--context", help="passed to every kubectl call")
    ap.add_argument("--node-name-pattern", default=NODE_NAME_PATTERN,
                    help=f"the node names this controller may act on (default: {NODE_NAME_PATTERN})")
    ap.add_argument("--drain-timeout", type=int, default=120, help="kubectl drain's --timeout, in seconds")
    ap.add_argument("--skip-wait-seconds", type=int, default=60,
                    help="kubectl drain's --skip-wait-for-delete-timeout: stop waiting for a pod this many "
                         "seconds past its deletion time, as on a node whose kubelet its fence stopped "
                         "(default 60; 0 waits for every pod)")
    ap.add_argument("--force-unmanaged", action="store_true",
                    help="pass --force to kubectl drain: delete pods no controller manages")
    ap.add_argument("--resync-secs", type=float, default=300.0,
                    help="read the durable revocation list this often (default 300)")
    ap.add_argument("--once", action="store_true",
                    help="read the durable list once, act, and exit (1 when a drain is incomplete or a read failed)")
    ap.add_argument("--dry-run", action="store_true", help="print the kubectl commands, run none")
    return _cli.finish(ap, PROG)


@_cli.interruptible
def main(argv: Sequence[str] | None = None, *, kubectl_argv: Sequence[str] | None = None) -> int:
    """The command. ``kubectl_argv`` (for tests and embedding) replaces ``--kubectl`` by a whole command."""
    args = _parser().parse_args(argv)
    if args.insecure and args.ca_cert:
        return _refuse(_cli.INSECURE_AND_CA_CERT)
    _cli.say_env_defaults(args)
    _cli.warn_insecure(args)
    if args.drain_timeout <= 0:
        return _refuse("--drain-timeout must be a positive number of seconds")
    if args.skip_wait_seconds < 0:
        return _refuse("--skip-wait-seconds must be 0 or a positive number of seconds")
    if args.resync_secs <= 0:
        return _refuse("--resync-secs must be positive")
    tenant = _canonical_uuid(args.tenant)
    if tenant is None:
        return _refuse(f"--tenant {args.tenant!r} is not a UUID")
    try:
        re.compile(args.node_name_pattern)
    except re.error as exc:
        return _refuse(f"--node-name-pattern does not compile: {exc}")
    try:
        secret = _read_secret(args.client_secret_file)
    except (OSError, ValueError) as exc:
        return _refuse(f"the client secret: {exc}")

    client = OccamClient(args.cp, client_id=args.client_id, client_secret=secret,
                         verify_tls=not args.insecure, ca_cert=args.ca_cert)
    try:
        client.authenticate()
        claims = token_claims(client._bearer())  # noqa: SLF001 - this package's own client
    except AuthError as exc:
        return _refuse(f"the authorization server refused the client: {exc}")
    except ValueError as exc:
        return _refuse(str(exc))
    refusal = token_refusal(claims, tenant)
    if refusal is not None:
        return _refuse(refusal)
    try:
        tenants = client.list_tenants()
    except (AuthError, ApiError) as exc:
        return _refuse(f"the tenants could not be listed: {exc}")
    listed = [_canonical_uuid(t.get("id")) for t in tenants if isinstance(t, dict)]
    if len(listed) != 1:
        return _refuse(f"this client lists {len(listed)} tenants: it is not one tenant's own client")
    if listed[0] != tenant:
        return _refuse(f"this client is tenant {listed[0]}'s, not --tenant {tenant}'s")

    kube = Kubectl(kubectl_argv if kubectl_argv is not None else (args.kubectl,),
                   kubeconfig=args.kubeconfig, context=args.context, dry_run=args.dry_run)
    controller = Controller(client, kube, tenant_id=tenant, node_name_pattern=args.node_name_pattern,
                            drain_timeout=args.drain_timeout, skip_wait_secs=args.skip_wait_seconds,
                            force_unmanaged=args.force_unmanaged, retry_max_secs=args.resync_secs)
    _stderr(f"tenant {tenant}, control plane {args.cp}"
            + (", dry run: no kubectl command runs" if args.dry_run else ""))

    if args.once:
        try:
            outcomes = controller.reconcile()
        except (OccamError, OSError) as exc:
            _stderr(f"the revocation list could not be read: {exc}")
            return 1
        failed = [o for o in outcomes if o.state in ("drain-incomplete", "error")]
        for o in outcomes:
            if o.state == "unresolved":
                _stderr(f"WARNING enclave {o.enclave_id}: {o.detail}")
        _stderr(f"{len(outcomes)} revoked enclave(s) read, {len(failed)} left to retry")
        return 1 if failed else 0

    stop = threading.Event()
    out: queue.Queue[Any] = queue.Queue()
    reader = StreamReader(lambda last: client.open_revocation_stream(last_event_id=last), out, stop)
    previous = {sig: signal.signal(sig, lambda *_: stop.set()) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        return run(controller, reader, stop, args.resync_secs)
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == "__main__":
    sys.exit(main())
