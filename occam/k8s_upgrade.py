"""``occam-k8s upgrade``: replace a pool's nodes one by one with the nodes of a
new pool, then withdraw the old measurement.

    occam-k8s upgrade --pool OLD --to NEW --host root@HOST --host-image-dir PATH --image-guest PATH \\
        --ovmf PATH [--bridge BR] --key tenant.pem --policies policies.json --client-secret-file F \\
        (--kubectl kubectl [--kubeconfig F] | --no-wait-ready) [--no-drain] [--dry-run]

A new version of k3s is a new pin of the k8s-node recipe, so a new image and a
new measurement (no update in place of a measured root). So the
new image is a new pool, built, registered and given a credential by the
commands ``node-image build``, ``register`` and ``credential issue``
on a new directory (a ``pool.json`` is built once), and ``upgrade`` replaces
the old pool's instances with nodes of the new one, one pair at a time:

1. a node of the new image launched, by ``node add``'s own code
   (:func:`occam.k8s.launch_instance`), on a slot whose tap and MAC no live
   instance of the old pool holds on that host;
2. waited ``verified`` in oCCAM (:func:`occam.k8s.wait_verified`): the one
   condition an old node's removal rests on;
3. waited ``Ready`` as the Kubernetes server declares it, with ``--kubectl``:
   every value logged under :data:`occam.k8s.DECLARED`, and only to pace the
   replacement (availability), never to decide: a
   server that lies can stop the upgrade (a resumable STOP) or hurry it,
   never have an old node removed without a replacement oCCAM verified;
   ``--no-wait-ready`` says it does not wait and replaces on oCCAM's
   ``verified`` alone; one of ``--kubectl`` and ``--no-wait-ready`` is
   required;
4. the old node's drain asked of the server, with ``--kubectl`` and without
   ``--no-drain``: best effort, its answer logged as declared and deciding
   nothing (the node's own fence is what stops its pods);
5. the new node read ``verified`` again, its newest passed result naming the
   new image's measurement (a defence in depth: the result's signature is
   not verified here, :data:`occam.k8s.MEASUREMENT_SOURCE`), then the old one
   removed by ``node remove``'s own code (:func:`occam.k8s.remove_instance`):
   its enclave revoked, then its instance stopped on the host its record
   names.

Then the old pool's credentials are revoked (a new boot of the old image is a
new node a credential with room admits), and the old measurement
is withdrawn by :func:`occam.measurement_withdrawal.withdraw_measurement`
(``withdraw_measurement.py --revoke-stale --retire-emptied``, the same
function, not a copy): the image's policy ``image-<old id>`` retired, its
secrets ``<old id>-*`` named as abandoned (they stay stored, never released
again: delete them with ``OccamClient.delete_secret`` if you want them gone),
the value off the whitelist, both sets re-signed. A secret of another name
under that policy, or a live enclave of the old measurement outside the pool,
stops the withdrawal (resumable): nothing guesses for you.

Resumable: the state is ``upgrade`` in the OLD pool's ``pool.json``, one step
per old instance, written before and after each effect, with the whitelist's
rows as the service listed them at the start (``whitelist_rows``, read under
a whitelist the tenant had signed: an unsigned one refuses the start); the
same command resumes where it stopped. The withdrawal signs no row outside
them (``whitelist_unexpected``): a row an operator wrote
during the upgrade is never signed with the tenant's key. A withdrawal stopped between a write and its
signature (the old policy retired, the set not yet signed; the value removed,
the whitelist not yet signed) is signed again by the next run, the policy set
only when the service stores exactly the file's policies
(:func:`occam.measurement_withdrawal.reseal`, ``set_unsigned`` otherwise):
``done_at`` is never written over a set left unsigned. One window of a few
instructions is not resumed on its own: a run killed after the service
accepted the retirement of ``image-<old>`` and before ``retired`` was written
into ``--policies`` leaves the file's digests unlike the service's, and the
next run refuses at its start (``digests differ``, nothing done); write
``"retired": true`` into that policy's entry, as the service lists it
retired, and run again. A launch interrupted between the instance's
directory and ``pool.json`` leaves an orphan on the host: probed
(:func:`occam.k8s_host.orphan_script`), stopped, its enclave revoked, and
recorded ``failed`` in the new pool before any launch in its place. A
replacement that will never be verified (its record in the new pool removed,
by ``node remove --pool NEW --slot N``, or ``failed``, or every enclave oCCAM
lists of its node revoked: a revoked node is refused, exits 79, and a new boot
is another node) is dropped, by :func:`replacement_gone`: its instance stopped
on its host when it still runs, recorded ``failed``, and its step put back to
``pending``, so that the next run (or this one, at its resume) launches
another; the old node is never removed on it, and such a step never blocks
the upgrade for good. One run at a time: nothing
locks ``pool.json``.

Intel TDX and AMD SEV-SNP pools alike (``--bridge`` for TDs), and a SEV-SNP
pool to a TDX one (said). No new route, no Rust: only the service's existing,
audited routes.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import sys
import time
from collections.abc import Callable
from typing import Any

from . import image
from . import k8s
from . import k8s_controller
from . import k8s_host
from . import k8s_node
from . import measurement_withdrawal as mw
from . import tenant_signing as ts

K8sError = k8s.K8sError

#: A step's phases, in order: each is written once its effect is done.
PHASES = ("pending", "adding", "launched", "verified", "ready", "drained", "old_removed")
READY_DECLARED = "declared"
READY_NOT_WAITED = "not waited"
STATE_KEYS = ("to", "to_image", "to_measurement", "from_measurement", "started_at", "whitelist_rows", "steps",
              "old_credentials_revoked", "withdrawn_at", "done_at")
STEP_KEYS = ("old_slot", "old_node", "phase", "new_slot", "new_node", "new_host", "new_index", "ready", "drain",
             "updated_at")
RESUME = "run the same command again to resume"
#: The phases a step holds a replacement in, launched and not yet the old
#: node's removal: the phases :func:`replacement_gone` is asked in.
HOLDING = ("launched", "verified", "ready", "drained")


# ── the state ───────────────────────────────────────────────────────────────


__all__ = [
    "cmd_abandon",
    "cmd_upgrade",
]


def _need(cond: bool, field: str, msg: str) -> None:
    if not cond:
        raise K8sError(f"pool.json: upgrade{field}: {msg}")


def _is_int(v: Any) -> bool:
    return type(v) is int


def validate_upgrade_state(obj: Any) -> dict[str, Any]:
    """``pool.json``'s ``upgrade``, or :class:`occam.k8s.K8sError`
    naming the field. Nothing in it is a guarantee: each phase it records is
    read again from oCCAM or the host before the next effect."""
    _need(isinstance(obj, dict), "", "an object")
    _need(set(obj) == set(STATE_KEYS), "", f"exactly the keys {', '.join(STATE_KEYS)}")
    _need(isinstance(obj["to"], str) and os.path.isabs(obj["to"]), ".to", f"{obj['to']!r}: an absolute path")
    _need(isinstance(obj["to_image"], str) and re.fullmatch(r"[0-9a-f]{12}", obj["to_image"]) is not None,
          ".to_image", "12 lowercase hex")
    for k in ("to_measurement", "from_measurement"):
        _need(isinstance(obj[k], str) and re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{96}", obj[k]) is not None,
              f".{k}", "64 or 96 lowercase hex")
    _need(isinstance(obj["started_at"], str), ".started_at", "a time")
    rows = obj["whitelist_rows"]
    _need(isinstance(rows, list) and all(isinstance(r, str) and re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{96}", r)
                                         is not None for r in rows) and len(set(rows)) == len(rows),
          ".whitelist_rows", "a list of distinct measurements, 64 or 96 lowercase hex")
    _need(isinstance(obj["old_credentials_revoked"], bool), ".old_credentials_revoked", "true or false")
    for k in ("withdrawn_at", "done_at"):
        _need(obj[k] is None or isinstance(obj[k], str), f".{k}", "null or a time")
    _need(isinstance(obj["steps"], list), ".steps", "a list")
    for n, st in enumerate(obj["steps"]):
        f = f".steps[{n}]"
        _need(isinstance(st, dict) and set(st) == set(STEP_KEYS), f, f"exactly the keys {', '.join(STEP_KEYS)}")
        _need(_is_int(st["old_slot"]) and 0 <= st["old_slot"] <= k8s_host.SLOT_MAX, f + ".old_slot",
              f"{st['old_slot']!r}: an integer, 0 to {k8s_host.SLOT_MAX}")
        _need(st["old_node"] is None or isinstance(st["old_node"], str), f + ".old_node", "null or a node name")
        _need(st["phase"] in PHASES, f + ".phase", f"{st['phase']!r}: one of {', '.join(PHASES)}")
        _need(st["new_slot"] is None or (_is_int(st["new_slot"]) and 0 <= st["new_slot"] <= k8s_host.SLOT_MAX),
              f + ".new_slot", f"{st['new_slot']!r}: null or an integer, 0 to {k8s_host.SLOT_MAX}")
        _need(st["new_node"] is None or isinstance(st["new_node"], str), f + ".new_node", "null or a node name")
        _need(st["new_host"] is None or isinstance(st["new_host"], dict), f + ".new_host", "null or a host record")
        _need(st["new_index"] is None or (_is_int(st["new_index"]) and st["new_index"] >= 0), f + ".new_index",
              "null or a non-negative integer")
        _need(st["ready"] in (None, READY_DECLARED, READY_NOT_WAITED), f + ".ready",
              f"{st['ready']!r}: null, {READY_DECLARED!r} or {READY_NOT_WAITED!r}")
        _need(st["drain"] is None or isinstance(st["drain"], str), f + ".drain", "null or what was declared")
        _need(isinstance(st["updated_at"], str), f + ".updated_at", "a time")
        if st["phase"] not in ("pending", "old_removed"):
            _need(st["new_slot"] is not None and st["new_host"] is not None and st["new_index"] is not None,
                  f + ".phase", f"{st['phase']}: new_slot, new_host and new_index recorded")
        if st["phase"] in ("launched", "verified", "ready", "drained"):
            _need(st["new_node"] is not None, f + ".new_node", f"phase {st['phase']}: the new node's name")
    return obj


def _new_record(new: dict[str, Any], step: dict[str, Any]) -> dict[str, Any] | None:
    """The new pool's record of a step's launch: at its slot, added after the
    step entered ``adding``; None without one."""
    if step["new_index"] is None:
        return None
    hits = [i for i in new["instances"][step["new_index"]:] if i["slot"] == step["new_slot"]]
    return hits[-1] if hits else None


def replacement_gone(rec: dict[str, Any], enclaves: list[dict[str, Any]]) -> str | None:
    """Why a step's replacement, recorded ``rec`` in the new pool with the
    enclaves ``enclaves`` oCCAM lists of its node, will never be verified, or
    None while it may still be: removed from the new pool (``node remove``),
    recorded ``failed``, or every enclave of its node revoked (a revoked node
    is refused ``OCCAM_ERR_010``, its agent exits 79 and is not restarted, and
    a new boot is another node). A node oCCAM lists nowhere, ``enrolled`` or
    ``stale`` may still be verified: the run stops and waits for it, and
    ``node remove --pool NEW --slot N`` gives it up."""
    if rec.get("removed_at") is not None:
        return "removed from its pool (node remove)"
    if rec.get("state") == "failed":
        return "recorded failed in its pool"
    if enclaves and all(e.get("status") == "revoked" for e in enclaves):
        return ("revoked in oCCAM (a revoked node is refused and exits 79; a new boot of it would be another "
                "node)")
    return None


def _new_step(inst: dict[str, Any]) -> dict[str, Any]:
    return {"old_slot": inst["slot"], "old_node": inst.get("node"), "phase": "pending", "new_slot": None,
            "new_node": None, "new_host": None, "new_index": None, "ready": None, "drain": None,
            "updated_at": k8s._now()}


# ── the run ─────────────────────────────────────────────────────────────────


class _Upgrade:
    """One run of ``upgrade``: both pools, the service, the host, the state."""

    def __init__(self, a: argparse.Namespace, *, old_pool: pathlib.Path, old: dict[str, Any],
                 new_pool: pathlib.Path, new: dict[str, Any], api: Any, key: Any, ssh: k8s_host.Ssh,
                 cfg: k8s_host.HostConfig, cid: str | None, cred_bytes: bytes,
                 kube: k8s_controller.Kubectl | None, sleep: Callable[[float], None], clock: Callable[[], float],
                 log: Callable[[str], None]) -> None:
        self.a, self.old_pool, self.old, self.new_pool, self.new = a, old_pool, old, new_pool, new
        self.api, self.key, self.ssh, self.cfg, self.cid, self.cred_bytes = api, key, ssh, cfg, cid, cred_bytes
        self.kube, self.sleep, self.clock, self.log = kube, sleep, clock, log
        self.old_id, self.new_id = old["image"]["id"], new["image"]["id"]
        self.state: dict[str, Any] = old["upgrade"]

    # -- recording -------------------------------------------------------
    def save(self, step: dict[str, Any] | None = None, **change: Any) -> None:
        if step is not None:
            step.update(change, updated_at=k8s._now())
        k8s.save_pool(self.old_pool, self.old)

    def old_instance(self, step: dict[str, Any]) -> dict[str, Any] | None:
        """The old pool's record a step replaces: its slot and node, the last."""
        hits = [i for i in self.old["instances"] if i["slot"] == step["old_slot"] and i.get("node") == step["old_node"]
                and i.get("state") != "failed"]
        return hits[-1] if hits else None

    def new_instance(self, step: dict[str, Any]) -> dict[str, Any] | None:
        """The new pool's record of a step's launch (:func:`_new_record`)."""
        return _new_record(self.new, step)

    def other_new_nodes(self, step: dict[str, Any], rec: dict[str, Any] | None = None) -> set[str]:
        """The nodes another step launched, and those the new pool holds live
        but ``rec``: a node line naming one of them is no new node."""
        out = {str(st["new_node"]) for st in self.state["steps"] if st is not step and st["new_node"]}
        return out | {str(i["node"]) for i in k8s._live_instances(self.new) if i is not rec and i.get("node")}

    def new_enclaves(self, node: str) -> list[dict[str, Any]]:
        return [e for e in k8s._pool_enclaves(self.api, self.a.tenant_id, self.new_id) if e["_node"] == node]

    def drop_gone_replacement(self, step: dict[str, Any]) -> str | None:
        """A step's replacement that will never be verified
        (:func:`replacement_gone`) dropped: its instance stopped on the host
        its record names when it still runs there (its enclave revoked if
        oCCAM lists one live, by ``node remove``'s own code), recorded
        ``failed``, and the step put back to ``pending``. Returns why, or None
        (nothing done) while the replacement may still be verified. The old
        node is never touched here."""
        if step["phase"] not in HOLDING:
            return None
        node, old = step["new_node"], step["old_node"]
        rec = self.new_instance(step)
        if rec is None:
            raise K8sError(f"new node {node}: {self.new_pool} holds no record of its instance "
                           f"{step['new_slot']:03d} from this step on (pool.json edited?): whether it still runs "
                           "cannot be told. Nothing was done")
        why = replacement_gone(rec, self.new_enclaves(node))
        if why is None:
            return None
        if rec.get("removed_at") is None:
            cfg, inst_dir, inst_tap = k8s.instance_host(self.new_pool, self.new, rec)
            try:
                k8s.remove_instance(self.new_pool, self.new, rec, cfg, inst_dir, inst_tap, self.api, self.ssh,
                                    tenant_id=self.a.tenant_id, name=node, keep=False, forget=False, log=self.log)
            except K8sError as e:
                raise K8sError(f"new node {node}, {why}: {e}; {RESUME}") from None
        rec["state"] = "failed"
        k8s.save_pool(self.new_pool, self.new)
        if step["phase"] == "drained" and step["drain"] != "not asked":
            self.log(f"[{k8s.DECLARED}] old node {old} was cordoned for this replacement ({step['drain']}): it stays "
                     f"so until another replacement is verified and it is removed; kubectl uncordon {old} gives it "
                     "pods again meanwhile")
        self.log(f"new node {node}: {why}: stopped and recorded failed in {self.new_pool}. The old node {old} is "
                 "intact: another replacement is launched in its place")
        self.save(step, phase="pending", new_slot=None, new_host=None, new_index=None, new_node=None, ready=None,
                  drain=None)
        return why

    # -- the phases ------------------------------------------------------
    def replace(self, step: dict[str, Any]) -> None:
        label = f"old instance {step['old_slot']:03d} ({step['old_node']})"
        if step["phase"] == "adding":
            self.resolve_adding(step)
        # A replacement that will never be verified, left by an earlier run:
        # dropped, and another launched below.
        self.drop_gone_replacement(step)
        if step["phase"] == "pending":
            inst = self.old_instance(step)
            if inst is None or inst.get("removed_at") is not None:
                self.log(f"{label}: removed outside the upgrade (pool.json says so): nothing to replace")
                self.save(step, phase="old_removed")
                return
            self.launch(step)
        if step["phase"] == "launched":
            self.verify(step)
        if step["phase"] == "verified":
            self.ready(step)
        if step["phase"] == "ready":
            self.drain(step)
        if step["phase"] == "drained":
            self.remove_old(step)

    def launch(self, step: dict[str, Any]) -> None:
        # The old pool's live instances on this host: their taps and MACs, and
        # their directory, are not the new node's (two image ids whose first
        # 6 hex are equal give equal taps).
        others = [i for i in self.old["instances"] if i.get("removed_at") is None
                  and isinstance(i.get("host"), dict) and i["host"].get("ssh") == self.cfg.ssh]
        ((slot, tap, mac),) = k8s.slot_plan(self.new, 1, self.new_id, avoid_taps={i.get("tap") for i in others},
                                            avoid_macs={i.get("mac") for i in others})
        self.save(step, phase="adding", new_slot=slot, new_host=self.cfg.record(), new_node=None,
                  new_index=len(self.new["instances"]))
        rec = k8s.launch_instance(self.new_pool, self.new, self.cfg, self.ssh, slot=slot, tap=tap, mac=mac,
                                  cid=str(self.cid), cred_bytes=self.cred_bytes, image_id=self.new_id, dry_run=False,
                                  log=self.log, taken=self.other_new_nodes(step))
        assert rec is not None
        self.save(step, phase="launched", new_node=rec["node"])

    def resolve_adding(self, step: dict[str, Any]) -> None:
        """A step left in ``adding``: its launch was interrupted. Its record
        in the new pool decides; without one, the host is asked."""
        slot = step["new_slot"]
        rec = self.new_instance(step)
        if rec is not None and rec.get("state") == "failed":
            self.log(f"new instance {slot:03d}: its launch failed (recorded in {self.new_pool}): another one")
            self.save(step, phase="pending", new_slot=None, new_host=None, new_index=None, new_node=None)
            return
        if rec is not None and rec.get("node") in self.other_new_nodes(step, rec):
            # The record names a node another instance holds: never resumed
            # as this step's node.
            cfg, inst_dir, inst_tap = k8s.instance_host(self.new_pool, self.new, rec)
            rc, out = self.ssh.run(cfg.ssh, f"stop-{slot:03d}", k8s_host.stop_script(cfg, inst_dir, False,
                                                                                    tap=inst_tap))
            named = rec["node"]
            rec.update(state="failed", node=None, removed_at=k8s._now() if rc == 0 else None)
            k8s.save_pool(self.new_pool, self.new)
            self.save(step, phase="pending", new_slot=None, new_host=None, new_index=None, new_node=None)
            left = ("stopped and removed from the host" if rc == 0 else
                    f"NOT stopped on {cfg.ssh} (ssh exited {rc}: {out.strip()[-200:]}): {k8s.PROG} node remove "
                    f"--pool {self.new_pool} --slot {slot}")
            raise K8sError(f"new instance {slot:03d} is recorded as node {named}, a node another instance holds: "
                           f"never taken for this step's; recorded failed, {left}. {RESUME}")
        if rec is not None:
            self.log(f"new instance {slot:03d}: launched as {rec.get('node')} (recorded in {self.new_pool})")
            self.save(step, phase="launched", new_node=rec.get("node"))
            return
        try:
            cfg = k8s_host.HostConfig.from_record(step["new_host"], self.new["image"]["tee"])
        except k8s_host.HostError as e:
            raise K8sError(f"the host recorded for new instance {slot:03d}: {e}. Nothing was done") from None
        rc, out = self.ssh.run(cfg.ssh, f"orphan-{slot:03d}", k8s_host.orphan_script(cfg, slot, self.new_id))
        lines = [ln.strip() for ln in out.splitlines()]
        if rc == 0 and k8s_host.ORPHAN_ABSENT in lines:
            rc2, o2 = self.ssh.run(cfg.ssh, f"discard-{slot:03d}", k8s_host.discard_stage_script(cfg, slot))
            if rc2 != 0:
                self.log(f"new instance {slot:03d}: shredding its credential's stage {cfg.stage_path(slot)} failed "
                         f"(ssh exited {rc2}: {o2.strip()[-200:]}): shred it there")
            self.log(f"new instance {slot:03d}: its launch was interrupted before the host made anything; the "
                     "credential's stage shredded")
            self.save(step, phase="pending", new_slot=None, new_host=None, new_index=None, new_node=None)
            return
        if rc != 0 or k8s_host.ORPHAN_PRESENT not in lines:
            raise K8sError(f"new instance {slot:03d}: whether {cfg.ssh} holds it cannot be told (ssh exited {rc}: "
                           f"{out.strip()[-200:]}). Nothing was launched; {RESUME}")
        node = k8s_host.parse_node_line(out, self.new_id)
        tap = k8s_host.tap_name(self.new_id, slot)
        rc, out = self.ssh.run(cfg.ssh, f"stop-{slot:03d}",
                               k8s_host.stop_script(cfg, cfg.instance_dir(slot), False, tap=tap))
        if rc != 0:
            raise K8sError(f"new instance {slot:03d}, left on {cfg.ssh} by an interrupted launch, could not be "
                           f"stopped (ssh exited {rc}: {out.strip()[-200:]}). Nothing was launched; {RESUME}")
        if node is not None and node in self.other_new_nodes(step):
            # The untrusted host names a node another instance holds (another
            # step's new node, or a live node of the new pool): never taken
            # for this orphan's, its enclaves never
            # revoked on the host's word. The orphan is stopped (above).
            self.new["instances"].append({
                "slot": slot, "dir": cfg.instance_dir(slot), "tap": tap,
                "mac": k8s_host.mac_address(self.new_id, slot), "node": None, "host": cfg.record(),
                "launched_at": k8s._now(), "removed_at": k8s._now(), "kept": False, "credential": self.cid,
                "state": "failed"})
            k8s.save_pool(self.new_pool, self.new)
            self.save(step, phase="pending", new_slot=None, new_host=None, new_index=None, new_node=None)
            raise K8sError(f"new instance {slot:03d}, left on {cfg.ssh} by an interrupted launch, names node {node}, "
                           "a node another instance holds: never taken for this one's, nothing revoked; stopped and "
                           f"recorded failed. {RESUME}")
        if node is not None:
            for e in self.new_enclaves(node):
                if e.get("status") != "revoked":
                    self.api.revoke_enclave(str(e["id"]), "admin_revoked")
                    self.log(f"enclave {e['id']} of {node}, an interrupted launch's, revoked")
        self.new["instances"].append({
            "slot": slot, "dir": cfg.instance_dir(slot), "tap": tap, "mac": k8s_host.mac_address(self.new_id, slot),
            "node": node, "host": cfg.record(), "launched_at": k8s._now(), "removed_at": k8s._now(), "kept": False,
            "credential": self.cid, "state": "failed"})
        k8s.save_pool(self.new_pool, self.new)
        self.log(f"new instance {slot:03d} ({node or 'no node line'}), left by an interrupted launch, stopped and "
                 "recorded failed: another one")
        self.save(step, phase="pending", new_slot=None, new_host=None, new_index=None, new_node=None)

    def verify(self, step: dict[str, Any]) -> None:
        node = step["new_node"]
        rec = self.new_instance(step)
        verified, seen = k8s.wait_verified(self.api, self.a.tenant_id, self.new_id, node, self.a.wait_secs,
                                           sleep=self.sleep, clock=self.clock)
        if rec is not None:
            rec["state"] = "verified" if verified else "unverified"
            k8s.save_pool(self.new_pool, self.new)
        if not verified:
            slot = step["new_slot"]
            why = self.drop_gone_replacement(step)
            if why is not None:
                raise K8sError(f"new node {node}: oCCAM lists it {', '.join(seen) or 'nowhere'} after "
                               f"{self.a.wait_secs} s, not verified: {why}; stopped and recorded failed. The old node "
                               f"{step['old_node']} is intact; {RESUME}: another replacement is launched")
            raise K8sError(f"new node {node}: oCCAM lists it {', '.join(seen) or 'nowhere'} after "
                           f"{self.a.wait_secs} s, not verified. The old node {step['old_node']} is intact; {RESUME} "
                           f"once it is verified, or give it up first ({k8s.PROG} node remove --pool {self.new_pool} "
                           f"--slot {slot}): the next run then launches another")
        self.log(f"new node {node}: verified in oCCAM")
        self.save(step, phase="verified")

    def ready(self, step: dict[str, Any]) -> None:
        node = step["new_node"]
        if self.kube is None or self.a.no_wait_ready:
            self.log(f"new node {node}: Ready not waited (--no-wait-ready): the old node is replaced once oCCAM says "
                     "the new one verified, whether or not it has joined the cluster")
            self.save(step, phase="ready", ready=READY_NOT_WAITED)
            return
        deadline = self.clock() + self.a.ready_secs
        while True:
            try:
                listed = {n["name"]: n for n in self.kube.nodes(k8s_node.NODE_LABEL)}
                n = listed.get(node)
                self.log(f"[{k8s.DECLARED}] {node}: Ready={n['ready'] if n else 'not listed'}")
                if n is not None and n["ready"] == "True":
                    break
            except (k8s_controller.KubernetesError, OSError, ValueError) as e:
                self.log(f"[{k8s.DECLARED}] could not be read: {str(e)[:300]}")
            if self.clock() >= deadline:
                raise K8sError(f"new node {node}: the Kubernetes server did not declare it Ready in "
                               f"{self.a.ready_secs} s (it is verified in oCCAM). The old node {step['old_node']} is "
                               f"intact; {RESUME}")
            self.sleep(k8s.WAIT_POLL_SECS)
        self.log(f"new node {node}: Ready ({k8s.DECLARED}): it paces the replacement, it decides nothing")
        self.save(step, phase="ready", ready=READY_DECLARED)

    def drain(self, step: dict[str, Any]) -> None:
        old_node = step["old_node"]
        inst = self.old_instance(step)
        if self.kube is None or self.a.no_drain or old_node is None or inst is None or inst.get("removed_at"):
            self.log(f"old node {old_node}: no drain asked")
            self.save(step, phase="drained", drain="not asked")
            return
        try:
            declared = self.kube.node(old_node)
        except (k8s_controller.KubernetesError, OSError, ValueError) as e:
            self.log(f"[{k8s.DECLARED}] old node {old_node} could not be read: {str(e)[:300]}; no drain asked, "
                     "the removal goes on (its fence stops its pods)")
            self.save(step, phase="drained", drain=f"declared failed: {str(e)[:200]}")
            return
        if declared is None:
            self.log(f"[{k8s.DECLARED}] the server declares no node {old_node}: nothing to drain")
            self.save(step, phase="drained", drain="not declared by the server")
            return
        try:
            self.kube.cordon(old_node)
        except (k8s_controller.KubernetesError, OSError, ValueError) as e:
            self.log(f"[{k8s.DECLARED}] kubectl cordon {old_node}: {str(e)[:300]}")
        answered, line, _ = self.kube.drain(old_node, self.a.drain_timeout, force=False)
        what = "declared drained" if answered else f"declared failed: {line[:200]}"
        self.log(f"[{k8s.DECLARED}] kubectl drain {old_node}: {line[:300]} - it decides nothing: the node is "
                 "revoked next, and its own fence stops its pods")
        self.save(step, phase="drained", drain=what)

    def remove_old(self, step: dict[str, Any]) -> None:
        node, old_node = step["new_node"], step["old_node"]
        # Read again, just before: the one condition of the removal.
        enclaves = self.new_enclaves(node)
        seen = [str(e.get("status")) for e in enclaves]
        if "verified" not in seen:
            slot = step["new_slot"]
            why = self.drop_gone_replacement(step)
            if why is not None:
                raise K8sError(f"new node {node}: oCCAM lists it {', '.join(seen) or 'nowhere'} now, no longer "
                               f"verified: {why}; stopped and recorded failed. The old node {old_node} is NOT "
                               f"removed; {RESUME}: another replacement is launched")
            raise K8sError(f"new node {node}: oCCAM lists it {', '.join(seen) or 'nowhere'} now, no longer verified. "
                           f"The old node {old_node} is NOT removed; {RESUME} once the new node attests again, or "
                           f"give it up first ({k8s.PROG} node remove --pool {self.new_pool} --slot {slot}): the "
                           "next run then launches another")
        # Defence in depth: the replacement's newest
        # passed result names the new image's measurement. The node name's
        # pattern carries the new image id, measured (OCCAM_NODE_ID), so this
        # holds today; but both measurements are on the whitelist during the
        # upgrade, and the name alone is what the guest system says.
        want = self.state["to_measurement"]
        named = [k8s._measurement(self.api, str(e["id"]), want) for e in enclaves if e.get("status") == "verified"]
        if not any(m["compared"] == "registered" for m in named):
            got = ", ".join(f"{(m['value'] or 'none')[:16]}..." for m in named)
            raise K8sError(f"new node {node} is verified, but its newest passed result names {got}, not the new "
                           f"image's {want[:16]}... (read {k8s.MEASUREMENT_SOURCE}). The old node {old_node} is NOT "
                           f"removed; {RESUME} once its result names the new image's measurement")
        inst = self.old_instance(step)
        if inst is None or inst.get("removed_at") is not None:
            self.log(f"old node {old_node}: removed outside the upgrade (pool.json says so)")
        else:
            cfg, inst_dir, inst_tap = k8s.instance_host(self.old_pool, self.old, inst)
            try:
                k8s.remove_instance(self.old_pool, self.old, inst, cfg, inst_dir, inst_tap, self.api, self.ssh,
                                    tenant_id=self.a.tenant_id, name=old_node, keep=False, forget=False,
                                    log=self.log)
            except K8sError as e:
                raise K8sError(f"{e}; {RESUME}") from None
        self.log(f"old node {old_node} replaced by {node}")
        self.save(step, phase="old_removed")

    # -- the end ---------------------------------------------------------
    def finish(self) -> None:
        st, t = self.state, self.a.tenant_id
        if not st["old_credentials_revoked"]:
            for c in self.old["credentials"]:
                if c.get("revoked"):
                    continue
                self.api.revoke_enrolment_credential(c["id"])
                c["revoked"] = True
                self.save()
                self.log(f"credential {c['id']} of the old pool revoked: a new boot of image {self.old_id} is "
                         "admitted by none")
            st["old_credentials_revoked"] = True
            self.save()
        old_m = st["from_measurement"]
        if st["withdrawn_at"] is None:
            if not any(str(r.get("mrenclave", "")).lower() == old_m for r in self.api.list_measurements(t)):
                self.log(f"{old_m[:16]}... is no longer on the tenant's whitelist: withdrawn already")
                # A run stopped between the removal and the whitelist's
                # signature leaves enrolments refused: signed again here,
                # never taken as done.
                try:
                    mw.reseal(self.api, self.key, self.a.policies, tenant_id=t,
                              allowed_rows=set(st["whitelist_rows"]) - {old_m},
                              log=lambda s: self.log(f"withdraw: {s}"))
                except mw.WithdrawRefused as e:
                    raise K8sError(f"every node is replaced and {old_m[:16]}... is off the whitelist, but the "
                                   f"tenant's sets are not signed ({e.reason}): {e}. {RESUME} once the cause is "
                                   "fixed") from None
            else:
                pid = self.old["registered"]["policy_id"]
                abandon = [str(s["name"]) for s in self.api.list_secrets(t)
                           if s.get("policy_id") == pid and str(s.get("name", "")).startswith(f"{self.old_id}-")]
                try:
                    mw.withdraw_measurement(self.api, self.key, self.a.policies, old_m, tenant_id=t,
                                            revoke_stale=True, retire_emptied=True, abandon_secrets=abandon,
                                            allowed_rows=st["whitelist_rows"],
                                            log=lambda s: self.log(f"withdraw: {s}"))
                except mw.WithdrawRefused as e:
                    raise K8sError(f"every node is replaced, and the withdrawal of {old_m[:16]}... stopped "
                                   f"({e.reason}): {e}. {RESUME} once the cause is fixed") from None
                self.log(f"image {self.old_id}'s secrets ({', '.join(abandon) or 'none'}) stay stored and are never "
                         "released again (its policy is retired): OccamClient.delete_secret removes them")
            st["withdrawn_at"] = k8s._now()
            self.save()
        st["done_at"] = k8s._now()
        self.save()


# ── the command ─────────────────────────────────────────────────────────────


def _gone_replacements(new_pool: pathlib.Path, new: dict[str, Any], steps: list[dict[str, Any]], api: Any,
                       tenant_id: str | None) -> list[tuple[dict[str, Any], dict[str, Any], str]]:
    """The steps whose replacement will never be verified
    (:func:`replacement_gone`), with its record and why, read before anything
    is done: one listing of the new image's enclaves. A step whose record is
    gone from the new pool refuses (:class:`occam.k8s.K8sError`, ``Nothing was
    done``)."""
    holding = [st for st in steps if st["phase"] in HOLDING]
    if not holding:
        return []
    enclaves = k8s._pool_enclaves(api, tenant_id, new["image"]["id"])
    out = []
    for st in holding:
        rec = _new_record(new, st)
        if rec is None:
            raise K8sError(f"new node {st['new_node']}: {new_pool} holds no record of its instance "
                           f"{st['new_slot']:03d} from this step on (pool.json edited?): whether it still runs "
                           "cannot be told. Nothing was done")
        why = replacement_gone(rec, [e for e in enclaves if e["_node"] == st["new_node"]])
        if why is not None:
            out.append((st, rec, why))
    return out


def _usage(msg: str) -> int:
    print(f"[{k8s.PROG}] upgrade: {msg}", file=sys.stderr)
    return 2


#: The options an upgrade (not ``--abandon``) needs; argparse requires none
#: of them since ``--abandon`` needs only ``--pool``.
UPGRADE_REQUIRED = (("to", "--to"), ("host", "--host"), ("host_image_dir", "--host-image-dir"),
                    ("image_guest", "--image-guest"), ("ovmf", "--ovmf"), ("key", "--key"),
                    ("policies", "--policies"))


def abandon_refusal(state: dict[str, Any]) -> str | None:
    """Why an upgrade cannot be abandoned, or None: once a step removed an
    old node (``old_removed``), or the end began (the old credentials revoked,
    the old measurement withdrawn, ``done_at``), the old pool is no longer
    whole and only the upgrade's own end leaves a working pool."""
    if state["done_at"]:
        return f"the upgrade ended at {state['done_at']}: nothing to abandon"
    for st in state["steps"]:
        if st["phase"] == "old_removed":
            return (f"old instance {st['old_slot']:03d} ({st['old_node']}) was removed by this upgrade (phase "
                    "old_removed): the old pool is no longer whole; run the upgrade to its end instead")
    if state["old_credentials_revoked"] or state["withdrawn_at"]:
        return "the upgrade's end began (the old credentials revoked or the old measurement withdrawn)"
    return None


def cmd_abandon(a: argparse.Namespace, *, api: Any = None, ssh: k8s_host.Ssh | None = None,
                log: Callable[[str], None] = k8s._say) -> int:
    """``occam-k8s upgrade --pool OLD --abandon``: an upgrade that no step has taken an old node from is
    given up. Each replacement a step launched (phases ``adding`` to
    ``drained``) is removed by ``node remove``'s own code
    (:func:`occam.k8s.remove_instance`: its enclave revoked, its instance
    stopped on the host its record names, ``removed_at`` recorded in the new
    pool), the step put back to ``pending`` and saved after each, so that a
    run stopped anywhere is run again; then the old pool's ``upgrade`` record
    dropped. The old nodes are never touched (an old node a step cordoned is
    said, with ``kubectl uncordon``); the new pool stays registered with its
    credential and measurement: retiring it is the caller's choice."""
    old_pool = pathlib.Path(a.pool).resolve()
    old = k8s.load_pool(old_pool)
    state = old.get("upgrade")
    if state is None:
        log(f"pool {old_pool} has no upgrade in progress: nothing to abandon")
        return 0
    why = abandon_refusal(state)
    if why is not None:
        raise K8sError(f"pool {old_pool}: {why}. Nothing was done")
    new_pool = pathlib.Path(state["to"])
    if a.to and pathlib.Path(a.to).resolve() != new_pool.resolve():
        raise K8sError(f"pool {old_pool} is being upgraded to {state['to']}, not {a.to}. Nothing was done")
    new = k8s.load_pool(new_pool)
    held = [st for st in state["steps"] if st["phase"] in ("adding", *HOLDING)]
    log(f"abandon of the upgrade of pool {old_pool} to {new_pool} (image {state['to_image']}): "
        f"{len(held)} replacement(s) to remove, {len(state['steps'])} old node(s) left as they are")
    if a.dry_run:
        for st in held:
            log(f"would remove old instance {st['old_slot']:03d}'s replacement "
                f"{st['new_node'] or 'slot ' + format(st['new_slot'], '03d')} (phase {st['phase']}): its enclave "
                f"revoked, its instance stopped on its host, recorded removed in {new_pool}")
        log(f"then: the upgrade record dropped from {old_pool / k8s.POOL_FILE}; the new pool {new_pool} left "
            "registered (dry run: nothing written, nothing sent)")
        return 0
    api = api if api is not None else k8s._client(a, k8s._pool_cp(old))
    ssh = ssh or k8s_host.Ssh((a.ssh,), log=log)
    run = _Upgrade(a, old_pool=old_pool, old=old, new_pool=new_pool, new=new, api=api, key=None, ssh=ssh,
                   cfg=None, cid=None, cred_bytes=b"", kube=None, sleep=time.sleep, clock=time.monotonic,
                   log=log)  # type: ignore[arg-type]
    for st in state["steps"]:
        if st["phase"] == "adding":
            # An interrupted launch: its record, or the host, decides (an
            # orphan stopped and recorded failed, or a node now launched).
            run.resolve_adding(st)
        if st["phase"] not in HOLDING:
            continue
        node, label = st["new_node"], f"old instance {st['old_slot']:03d}'s replacement {st['new_node']}"
        rec = run.new_instance(st)
        if rec is None:
            raise K8sError(f"{label}: {new_pool} holds no record of its instance {st['new_slot']:03d} (pool.json "
                           f"edited?): whether it still runs cannot be told. {RESUME} once it is settled")
        if rec.get("removed_at") is None:
            cfg, inst_dir, inst_tap = k8s.instance_host(new_pool, new, rec)
            try:
                k8s.remove_instance(new_pool, new, rec, cfg, inst_dir, inst_tap, api, ssh, tenant_id=a.tenant_id,
                                    name=node, keep=False, forget=False, log=log)
            except K8sError as e:
                raise K8sError(f"{label}: {e}; the upgrade is not abandoned, {RESUME}") from None
        else:
            # Removed already (node remove, or an earlier abandon): its
            # enclaves revoked if oCCAM still lists one live.
            for e in run.new_enclaves(node):
                if e.get("status") != "revoked":
                    api.revoke_enclave(str(e["id"]), "admin_revoked")
                    log(f"enclave {e['id']} of {node} revoked")
        if st["phase"] == "drained" and st["drain"] != "not asked":
            log(f"[{k8s.DECLARED}] old node {st['old_node']} was cordoned for this replacement ({st['drain']}): "
                f"kubectl uncordon {st['old_node']} gives it pods again")
        log(f"{label}: removed; old node {st['old_node']} untouched")
        run.save(st, phase="pending", new_slot=None, new_host=None, new_index=None, new_node=None, ready=None,
                 drain=None)
    del old["upgrade"]
    k8s.save_pool(old_pool, old)
    log(f"the upgrade of pool {old_pool} to {new_pool} abandoned: its old nodes untouched, the record dropped. "
        f"The new pool {new_pool} is still registered, with its credential(s) and measurement: retire it if you "
        "will not use it (its credential revoked, its measurement withdrawn)")
    return 0


def cmd_upgrade(a: argparse.Namespace, *, api: Any = None, ssh: k8s_host.Ssh | None = None,
                kubectl_argv: Any = None, sleep: Callable[[float], None] = time.sleep,
                clock: Callable[[], float] = time.monotonic, log: Callable[[str], None] = k8s._say) -> int:
    if getattr(a, "abandon", False):
        return cmd_abandon(a, api=api, ssh=ssh, log=log)
    missing = [opt for attr, opt in UPGRADE_REQUIRED if not getattr(a, attr, None)]
    if missing:
        return _usage(f"{', '.join(missing)} required (all but --pool are, unless --abandon). Nothing was done")
    if not a.kubectl and not a.no_wait_ready:
        return _usage("give --kubectl (to wait until the Kubernetes server declares each new node Ready) or "
                      "--no-wait-ready (to replace on oCCAM's verified alone): one of the two is required. "
                      "Nothing was done")
    old_pool, new_pool = pathlib.Path(a.pool).resolve(), pathlib.Path(a.to).resolve()
    if old_pool == new_pool:
        raise K8sError(f"--to names the pool --pool names ({old_pool}): an upgrade goes to a new pool, built, "
                       "registered and given a credential. Nothing was done")
    old, new = k8s.load_pool(old_pool), k8s.load_pool(new_pool)
    state = old.get("upgrade")
    if state is not None and state["to"] != str(new_pool):
        raise K8sError(f"pool {old_pool} is being upgraded to {state['to']}, not {new_pool}: finish that one "
                       f"(--to {state['to']}). Nothing was done")
    if state is not None and state["done_at"]:
        log(f"pool {old_pool} was upgraded to image {state['to_image']} ({state['to']}) at {state['done_at']}: "
            "already done, nothing sent")
        return 0
    if new.get("upgrade") is not None:
        raise K8sError(f"the new pool {new_pool} is itself being upgraded: give a pool no upgrade started from. "
                       "Nothing was done")
    for p, d in ((old_pool, old), (new_pool, new)):
        if d.get("registered") is None:
            raise K8sError(f"pool {p} is not registered: {k8s.PROG} register --pool {p} ... first. Nothing was done")
        k8s._registration(p, d)
    old_id, new_id = old["image"]["id"], new["image"]["id"]
    if old["image"]["tenant"] != new["image"]["tenant"]:
        raise K8sError(f"the two pools are two tenants' ({old['image']['tenant']}, {new['image']['tenant']}): one "
                       "tenant per pool, and an upgrade stays in it. Nothing was done")
    if k8s._pool_cp(old) != k8s._pool_cp(new):
        raise K8sError(f"the two pools name two control planes ({k8s._pool_cp(old)}, {k8s._pool_cp(new)}). "
                       "Nothing was done")
    old_m, new_m = old["registered"]["measurement"].lower(), new["registered"]["measurement"].lower()
    if old_id == new_id or old_m == new_m:
        raise K8sError(f"the two pools carry the same image ({old_id}, {new_id}) or measurement ({old_m[:16]}...): "
                       "an upgrade replaces an image by another. Nothing was done")
    oh, nh = old["registered"].get("join_ca_hash"), new["registered"].get("join_ca_hash")
    # The CA's certificates too (k8s_join.ca_digest), when both pools
    # record them: one token hash, two bundles, two cluster ids.
    od, nd = old["registered"].get("join_ca_digest"), new["registered"].get("join_ca_digest")
    two_cas = bool(oh and nh and oh != nh) or bool(od and nd and od != nd)
    if two_cas and not a.to_another_cluster:
        raise K8sError("the two pools' join secrets name two cluster CAs: the new nodes would join another cluster. "
                       "--to-another-cluster if that is the point. Nothing was done")
    if not two_cas:
        # The WireGuard preshared keys: a new node and an old one
        # must have a session, or the mesh is cut in two while it runs.
        problem = k8s.wg_psk_upgrade_problem(old_pool, old, new_pool, new)
        if problem:
            raise K8sError(f"{problem}. Nothing was done")
    if two_cas:
        log("--to-another-cluster: the new nodes join the cluster of the new pool's join secret, not the old one's")
    elif not (oh and nh):
        log("the two pools' cluster CAs not compared: a pool registered before the CA was recorded, or without the join files, "
            "records none")
    if old["image"]["tee"] != new["image"]["tee"]:
        log(f"{old['image']['tee']} nodes replaced by {new['image']['tee']} nodes")
    if old["image"]["key_mode"] != new["image"]["key_mode"]:
        # A pool moves to the key mode customer this way.
        log(f"key mode {old['image']['key_mode']} replaced by {new['image']['key_mode']}"
            + (f": the new nodes get every secret from the new pool's releaser alone ({k8s.CUSTOMER_HELD}); the old "
               "image's secrets stored on oCCAM stay there until you delete them (OccamClient.delete_secret)"
               if new["image"]["key_mode"] == "customer" else ""))
    steps = state["steps"] if state is not None else [
        _new_step(i) for i in sorted(k8s._live_instances(old), key=lambda i: i["slot"])]
    # Every old instance still to remove, its host record checked again
    # before anything (an edited record is refused, never run).
    for st in steps:
        if st["phase"] == "old_removed":
            continue
        inst = next((i for i in reversed(old["instances"]) if i["slot"] == st["old_slot"]
                     and i.get("node") == st["old_node"] and i.get("state") != "failed"), None)
        if inst is not None and inst.get("removed_at") is None:
            k8s.instance_host(old_pool, old, inst)
    cfg = k8s._host_config(a, new)
    if any(isinstance(i.get("host"), dict) and i["host"].get("ssh") == cfg.ssh
           and i["host"].get("instances_dir") == cfg.instances_dir
           for i in k8s._live_instances(old)):
        raise K8sError(f"--host-instances-dir {cfg.instances_dir} on {cfg.ssh} holds the old pool's instances: give "
                       "the new pool its own (the default, <host-image-dir>-instances, is). Nothing was done")
    new_manifest = image.load_manifest(k8s._image_dir(new_pool))
    key = k8s._load_key(a)
    api = api if api is not None else k8s._client(a, k8s._pool_cp(old))
    t = a.tenant_id
    # The replacements an earlier run left that will never be verified are
    # each dropped, then another launched in its place, counted here with
    # the steps still to launch.
    gone = _gone_replacements(new_pool, new, steps, api, t)
    to_launch = sum(1 for st in steps if st["phase"] in ("pending", "adding")) + len(gone)
    if to_launch:
        # A gone replacement still recorded live leaves the pool before its
        # successor is launched: not counted twice (a measured static address).
        leaving = sum(1 for _st, rec, _why in gone if rec in k8s._live_instances(new))
        refusal = k8s.node_add_refusal(new, new_manifest, to_launch - leaving)
        if refusal:
            raise K8sError(refusal + ". Nothing was done")
    cid, cred_bytes = k8s._credential_for_add(a, new) if to_launch else (None, b"")
    sig = api.get_policy_signature(t)
    me = ts.signer_thumbprint(key)
    if sig.get("signer") != me:
        raise K8sError(f"the tenant's policy set is signed by {sig.get('signer')}, --key is {me}: the old "
                       "measurement could not be withdrawn after the nodes are replaced. Nothing was done")
    try:
        doc = json.loads(pathlib.Path(a.policies).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise K8sError(f"--policies {a.policies}: {e}. Nothing was done") from None
    defs = doc if isinstance(doc, list) else doc.get("policies", [])
    names = {d.get("name") for d in defs}
    missing = [n for n in (image.policy_name(old_id), image.policy_name(new_id)) if n not in names]
    if missing:
        raise K8sError(f"--policies {a.policies} has no {', '.join(missing)}: give the file both registrations "
                       "wrote. Nothing was done")
    stored = {p["name"]: p["digest"] for p in sig.get("policies", [])}
    if ts.policy_digests(defs) != stored:
        raise K8sError(f"the service stores policies whose digests differ from --policies {a.policies}: the "
                       "withdrawal at the end would refuse to sign. Nothing was done")
    # The whitelist rows the withdrawal may sign at the end are those read
    # here, vouched for by the tenant's signature: an
    # unsigned whitelist's rows are vouched for by nobody.
    wl_rows: list[str] = []
    if state is None:
        wl = api.get_whitelist_signature(t)
        if wl.get("public_key") and wl.get("signature_matches_current_set") is False:
            raise K8sError("the tenant's whitelist is not signed now (signature_matches_current_set is false): the "
                           "withdrawal at the end would sign rows nobody vouched for. Sign it yourself "
                           "(occam.tenant_signing.sign_whitelist) after checking every row. Nothing was done")
        wl_rows = sorted({str(r.get("mrenclave", "")).lower() for r in api.list_measurements(t)})
    if to_launch:
        k8s.check_credential_room(api, t, str(cid), to_launch)
    ssh = ssh or k8s_host.Ssh((a.ssh,), dry_run=a.dry_run, log=log)
    kube = None
    if a.kubectl:
        kube = k8s_controller.Kubectl(kubectl_argv or (a.kubectl,), kubeconfig=a.kubeconfig, context=a.context,
                                      dry_run=a.dry_run, log=log)
    log(f"upgrade of pool {old_pool} (image {old_id}, {old_m[:16]}...) to {new_pool} (image {new_id}, "
        f"{new_m[:16]}...): {len(steps)} node(s) to replace, {to_launch} to launch")
    if a.dry_run:
        if to_launch:
            k8s.host_preflight(cfg, ssh, new_pool, new_manifest, dry_run=True, log=log)
        for st, _rec, why in gone:
            log(f"would drop old instance {st['old_slot']:03d}'s replacement {st['new_node']}, {why}: stopped where it "
                "still runs, recorded failed, another launched in its place")
        for st in steps:
            log(f"would replace old instance {st['old_slot']:03d} ({st['old_node']}), at phase {st['phase']}: a node "
                f"of image {new_id} launched on {cfg.ssh}, waited verified in oCCAM"
                + (", then Ready as declared" if kube else "") + (", the old one drained" if kube and not a.no_drain
                                                                   else "")
                + ", then the old one revoked and stopped on its own host")
        log(f"then: the old pool's credentials revoked, {old_m[:16]}... withdrawn (withdraw_measurement "
            "--revoke-stale --retire-emptied, image "
            f"{old_id}'s secrets abandoned). (dry run: nothing written, nothing launched)")
        return 0
    if to_launch:
        k8s.launch_notes(new, cfg, new_pool, log)
        k8s.host_preflight(cfg, ssh, new_pool, new_manifest, dry_run=False, log=log)
    if state is None:
        old["upgrade"] = {"to": str(new_pool), "to_image": new_id, "to_measurement": new_m, "from_measurement": old_m,
                          "started_at": k8s._now(), "whitelist_rows": wl_rows, "steps": steps,
                          "old_credentials_revoked": False, "withdrawn_at": None, "done_at": None}
        k8s.save_pool(old_pool, old)
    run = _Upgrade(a, old_pool=old_pool, old=old, new_pool=new_pool, new=new, api=api, key=key, ssh=ssh, cfg=cfg,
                   cid=cid, cred_bytes=cred_bytes, kube=kube, sleep=sleep, clock=clock, log=log)
    for st in run.state["steps"]:
        run.replace(st)
    run.finish()
    log(f"pool {old_pool} upgraded: {len(steps)} node(s) of image {old_id} replaced by image {new_id}'s in "
        f"{new_pool}; the old credentials revoked, {old_m[:16]}... withdrawn. Add nodes to {new_pool}")
    return 0
