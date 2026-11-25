"""A fake ``kubectl`` for the revocation controller's tests (K8S-8).

Run as ``[sys.executable, fake_kubectl.py, ...]``. Its cluster lives in the
JSON file the environment variable ``FAKE_KUBECTL_STATE`` names::

    {"nodes": {NAME: {"unschedulable": bool,
                      "pods": [{"name", "owner", "emptydir", "grace", "deletion"}],
                      "drain": "ok" | "fail" | "hang" | "stuck", "cordon": "ok" | "fail",
                      "kubelet": "up" | "down",
                      "ignore_cordon": bool, "answer_name": str | null}},
     "calls": [[argv...], ...]}

Every call is appended to ``calls``, global flags included. It answers the
three verbs the controller may use, with kubectl's own texts where the
controller could read them (``k8s.io/kubectl/pkg/drain/filters.go`` for the
drain refusals; the controller reads only the exit code):

- ``get node NAME [--ignore-not-found] -o json``;
- ``get nodes -l KEY=VALUE -o json`` (2026-10-17, ``occam-k8s status``,
  K8S-13a): a ``List`` of the nodes whose ``labels`` (the recipe's label by
  default) hold the selector, each with its ``Ready`` condition (``ready``,
  ``"True"`` by default) and ``kubelet_version`` (``v1.37.1+k3s1``);
- ``cordon NAME`` (``ignore_cordon`` plays a server that answers and does
  nothing; ``"cordon": "fail"`` one that refuses it, exit 1);
- ``drain NAME [--ignore-daemonsets] [--delete-emptydir-data] [--force]
  [--timeout=Ns]``: a DaemonSet pod without ``--ignore-daemonsets``, a pod no
  controller manages without ``--force``, a pod with an ``emptyDir`` without
  ``--delete-emptydir-data`` are refused as kubectl refuses them; ``fail``
  exits 1; ``hang`` waits ``--timeout`` then exits 1 as kubectl's global
  timeout does; ``stuck`` never returns in time (the caller's own timeout).
  ``--skip-wait-for-delete-timeout=N`` is kubectl's ``shouldSkipPod``
  (``pkg/drain/filters.go``): a pod whose ``deletion`` time is more than N
  whole seconds past is neither evicted nor waited for, and one that becomes
  so while drain waits prints ``podSkipMsgTemplate`` (``drain.go``).

A node whose ``kubelet`` is ``down`` plays a node that fenced itself
: an evicted pod is not deleted, it stays ``Terminating`` with a
``deletion`` time (wall clock, seconds) of its eviction plus its ``grace``
(30 by default, as a pod's ``terminationGracePeriodSeconds``), the
API server's ``deletionTimestamp``; nothing removes it, as PodGC does not
while the Node object exists untainted. drain then waits for it until it is
skipped or ``--timeout`` is reached.

Any other verb (``apply``, ``create``, ``patch``, ``delete``, ``uncordon``...)
exits 99, so that a write the controller is not designed to make fails a test.
"""

from __future__ import annotations

import json
import os
import sys
import time


def main(argv: list[str]) -> int:
    path = os.environ["FAKE_KUBECTL_STATE"]
    with open(path, encoding="utf-8") as fh:
        state = json.load(fh)
    state.setdefault("calls", []).append(argv)

    def save() -> None:
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(state, fh)

    save()
    args: list[str] = []
    i = 0
    while i < len(argv):
        if argv[i] in ("--kubeconfig", "--context"):
            i += 2
            continue
        args.append(argv[i])
        i += 1
    nodes = state.setdefault("nodes", {})
    if not args:
        print("fake kubectl: no verb", file=sys.stderr)
        return 99
    verb = args[0]

    def not_found(name: str) -> int:
        print(f'Error from server (NotFound): nodes "{name}" not found', file=sys.stderr)
        return 1

    if verb == "get" and len(args) >= 3 and args[1] == "node":
        name = args[2]
        node = nodes.get(name)
        if node is None:
            return 0 if "--ignore-not-found" in args else not_found(name)
        print(json.dumps({
            "apiVersion": "v1",
            "kind": "Node",
            "metadata": {"name": node.get("answer_name") or name, "uid": "uid-" + name},
            "spec": {"unschedulable": True} if node.get("unschedulable") else {},
        }))
        return 0

    if verb == "get" and len(args) == 6 and args[1] == "nodes" and args[2] == "-l" and args[4:] == ["-o", "json"]:
        # 2026-10-17 (K8S-13a, occam-k8s status): the nodes whose labels hold
        # the selector's one key=value, as a List.
        key, _, value = args[3].partition("=")
        items = []
        for name, node in sorted(nodes.items()):
            labels = node.get("labels", {"occam.ovhcloud.com/node": "occam"})
            if labels.get(key) != value:
                continue
            items.append({
                "apiVersion": "v1",
                "kind": "Node",
                "metadata": {"name": name, "labels": labels},
                "spec": {"unschedulable": True} if node.get("unschedulable") else {},
                "status": {"conditions": [{"type": "Ready", "status": node.get("ready", "True")}],
                           "nodeInfo": {"kubeletVersion": node.get("kubelet_version", "v1.37.1+k3s1")}},
            })
        print(json.dumps({"apiVersion": "v1", "kind": "List", "items": items}))
        return 0

    if verb == "cordon" and len(args) == 2:
        name = args[1]
        node = nodes.get(name)
        if node is None:
            return not_found(name)
        if node.get("cordon") == "fail":
            print(f'Error from server (Forbidden): nodes "{name}" is forbidden: User cannot patch resource "nodes"',
                  file=sys.stderr)
            return 1
        if node.get("unschedulable"):
            print(f"node/{name} already cordoned")
            return 0
        if not node.get("ignore_cordon"):
            node["unschedulable"] = True
            save()
        print(f"node/{name} cordoned")
        return 0

    if verb == "drain" and len(args) >= 2:
        name = args[1]
        node = nodes.get(name)
        if node is None:
            return not_found(name)
        timeout = 0
        skip = 0
        for a in args[2:]:
            if a.startswith("--timeout="):
                timeout = int(a[len("--timeout="):].rstrip("s"))
            if a.startswith("--skip-wait-for-delete-timeout="):
                skip = int(a[len("--skip-wait-for-delete-timeout="):])

        def skipped(p: dict) -> bool:
            # shouldSkipPod: N > 0, a deletionTimestamp, int(now - it) > N.
            return skip > 0 and p.get("deletion") is not None and int(time.time() - p["deletion"]) > skip

        if not node.get("ignore_cordon"):
            node["unschedulable"] = True
            save()
        pods = [p for p in node.get("pods", []) if not skipped(p)]
        errors = []
        if any(p.get("owner") == "DaemonSet" for p in pods) and "--ignore-daemonsets" not in args:
            errors.append("cannot delete DaemonSet-managed Pods (use --ignore-daemonsets to ignore)")
        if any(p.get("owner") is None for p in pods) and "--force" not in args:
            errors.append("cannot delete Pods that declare no controller (use --force to override)")
        if any(p.get("emptydir") for p in pods) and "--delete-emptydir-data" not in args:
            errors.append("cannot delete Pods with local storage (use --delete-emptydir-data to override)")
        if errors:
            print(f"error: unable to drain node {name!r} due to error: [{', '.join(errors)}], continuing command...",
                  file=sys.stderr)
            return 1
        mode = node.get("drain", "ok")
        if mode == "fail":
            print(f"error: unable to drain node {name!r}: evicting pod default/web-0: Too Many Requests",
                  file=sys.stderr)
            return 1
        if mode == "hang":
            time.sleep(min(timeout, 2))
            print(f"error: unable to drain node {name!r} due to error: global timeout reached: {timeout}s",
                  file=sys.stderr)
            return 1
        if mode == "stuck":
            time.sleep(60)
            return 1
        if node.get("kubelet", "up") == "up":
            # The DaemonSet's pods stay, and so do the skipped ones: drain did not touch them.
            node["pods"] = [p for p in node.get("pods", []) if p.get("owner") == "DaemonSet" or p not in pods]
            save()
            print(f"node/{name} drained")
            return 0
        evicted = [p for p in pods if p.get("owner") != "DaemonSet"]
        for p in evicted:
            if p.get("deletion") is None:
                p["deletion"] = time.time() + p.get("grace", 30)
        save()
        deadline = time.time() + timeout if timeout > 0 else None
        pending = list(evicted)
        while True:
            for p in [p for p in pending if skipped(p)]:
                print(f"pod {p['name']!r} has DeletionTimestamp older than {skip} seconds, skipping", flush=True)
                pending.remove(p)
            if not pending:
                print(f"node/{name} drained")
                return 0
            if deadline is not None and time.time() >= deadline:
                print(f"error: unable to drain node {name!r} due to error: global timeout reached: {timeout}s",
                      file=sys.stderr)
                return 1
            time.sleep(0.05)

    print(f"fake kubectl: unexpected verb {' '.join(args)}", file=sys.stderr)
    return 99


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
