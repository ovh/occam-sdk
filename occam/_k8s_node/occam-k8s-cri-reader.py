"""The CRI reader of a confidential Kubernetes node (oCCAM lot K8S-6,
K8S-POD-03; written 2026-10-17, never run in a node).

The oCCAM agent's pod socket identifies a caller by its cgroup, which names a
container; what that container's pod is (its namespace, UID, name, its other
containers and their images) only the CRI knows. Access to the CRI is
root-equivalent on a node, and the agent keeps ``User=occam`` with no new
capability; its ``CAP_DAC_OVERRIDE`` would reach containerd's socket, which
the drop-in ``51-occam-k8s-pod-socket.conf`` hides from the agent's mount
namespace (``InaccessiblePaths=/run/k3s``). So this small program, run by
``occam-k8s-cri-reader.service`` as uid 0 with no capability, is the one
process that asks the CRI, and it answers the agent alone:

- it listens on :data:`SOCKET` (``0660``, the group ``occam-k8s``), and
  answers a connection only when the peer's uid (``SO_PEERCRED``) is the
  ``occam`` user's;
- a request is one JSON line of at most :data:`MAX_REQUEST` bytes,
  ``{"container_id": "<64 lowercase hex>"}``, nothing else;
- it runs ``k3s crictl``, the CRI's own client as k3s pins it (K8S-ENG-02:
  no reimplementation of the CRI's protocol here), with fixed argument
  vectors (:func:`argvs`): ``ps -a -o json --id <id>`` (the container's
  sandbox), ``inspectp -o json <sandbox>`` (the pod's namespace, name, UID and
  state), ``ps -a -o json --pod <sandbox>`` (the pod's containers) and
  ``inspect -o json <id>`` for each of them (``ContainerStatus.image_ref``,
  the repository digest: ``ListContainers``' ``imageRef`` is, in containerd,
  the image's configuration id, which names no manifest; read in containerd's
  CRI sources, not observed); every id is checked to be 64 lowercase hex
  before it is passed, each command has :data:`CMD_TIMEOUT` seconds and
  :data:`MAX_STDOUT` bytes, the whole :data:`DEADLINE` seconds;
- it answers the normalised document the agent reads
  (``pod_identity::CriAnswer``, version 1), or ``{"version": 1, "error":
  "..."}``.

The crictl JSON it reads is protojson's camelCase of the CRI v1 messages; the
fixtures its tests read (``deployment/k8s-node/testdata/cri/``) are composed
from ``api.proto`` and cri-tools' sources and were NOT captured from a node
(``MANIFEST.json``, K8S-ENG-07). Standard library only, run as ``python3 -I``.
"""

from __future__ import annotations

import json
import os
import re
import socket
import struct
import subprocess
import sys
import time

SOCKET = "/run/occam-cri/cri.sock"
K3S = "/usr/local/bin/k3s"
RUNTIME_ENDPOINT = "unix:///run/k3s/containerd/containerd.sock"
AGENT_USER = "occam"
MAX_REQUEST = 256
MAX_STDOUT = 1 << 20
MAX_ANSWER = 64 * 1024
MAX_CONTAINERS = 32
CMD_TIMEOUT = 5.0
DEADLINE = 8.0
CONN_TIMEOUT = 5.0
VERSION = 1
_ID = re.compile(r"[0-9a-f]{64}")


class ReaderError(Exception):
    """Why no description is answered: the text the agent receives."""


def _crictl(*args: str) -> list[str]:
    return [K3S, "crictl", "--runtime-endpoint", RUNTIME_ENDPOINT, *args]


def check_id(value: object, what: str) -> str:
    """``value`` when it is 64 lowercase hexadecimal characters."""
    if not isinstance(value, str) or _ID.fullmatch(value) is None:
        raise ReaderError(f"{what} is not 64 lowercase hexadecimal characters")
    return value


def argvs(container_id: str, sandbox_id: str, other_id: str) -> dict[str, list[str]]:
    """The four argument vectors this program ever runs, each id checked."""
    cid = check_id(container_id, "the container id")
    sid = check_id(sandbox_id, "the sandbox id")
    oid = check_id(other_id, "a container id of the pod")
    return {
        "ps-id": _crictl("ps", "-a", "-o", "json", "--id", cid),
        "inspectp": _crictl("inspectp", "-o", "json", sid),
        "ps-pod": _crictl("ps", "-a", "-o", "json", "--pod", sid),
        "inspect": _crictl("inspect", "-o", "json", oid),
    }


def run_bounded(argv: list[str], timeout: float) -> bytes:
    """Run ``argv`` (never through a shell), its output bounded at
    :data:`MAX_STDOUT` bytes and its time at ``timeout`` seconds."""
    if not argv or argv[0] != K3S or argv[1] != "crictl":
        raise ReaderError("only k3s crictl is run")
    try:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    except OSError as e:
        raise ReaderError(f"crictl could not be started: {e.strerror}") from None
    try:
        out, _ = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        p.communicate()
        raise ReaderError(f"crictl did not answer within {timeout:g} s") from None
    if len(out) > MAX_STDOUT:
        raise ReaderError(f"crictl wrote more than {MAX_STDOUT} bytes")
    if p.returncode != 0:
        raise ReaderError(f"crictl exited {p.returncode}")
    return out


#: The command runner, replaced by the tests (as k8s_join.py's are).
RUN = run_bounded


def _json(out: bytes, what: str) -> dict:
    try:
        doc = json.loads(out.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise ReaderError(f"crictl {what}: not JSON") from None
    if not isinstance(doc, dict):
        raise ReaderError(f"crictl {what}: not a JSON object")
    return doc


def _text(obj: object, key: str, what: str) -> str:
    value = obj.get(key) if isinstance(obj, dict) else None
    if not isinstance(value, str):
        raise ReaderError(f"crictl {what}: no {key}")
    return value


def describe(container_id: str, *, run=None, deadline: float = DEADLINE) -> dict:
    """The pod of ``container_id``, as the agent reads it (version 1)."""
    run = run or RUN
    cid = check_id(container_id, "the container id")
    start = time.monotonic()

    def call(argv: list[str], what: str) -> dict:
        left = deadline - (time.monotonic() - start)
        if left <= 0:
            raise ReaderError(f"no answer within {deadline:g} s")
        return _json(run(argv, min(CMD_TIMEOUT, left)), what)

    listed = call(_crictl("ps", "-a", "-o", "json", "--id", cid), "ps --id").get("containers")
    mine = [c for c in listed if isinstance(c, dict) and c.get("id") == cid] if isinstance(listed, list) else []
    if len(mine) != 1:
        raise ReaderError("the CRI lists no such container")
    sid = check_id(mine[0].get("podSandboxId"), "the sandbox id")
    status = call(argvs(cid, sid, cid)["inspectp"], "inspectp").get("status")
    if _text(status, "id", "inspectp") != sid:
        raise ReaderError("crictl inspectp: another sandbox")
    meta = status.get("metadata")
    sandbox = {
        "id": sid,
        "state": _text(status, "state", "inspectp"),
        "namespace": _text(meta, "namespace", "inspectp"),
        "name": _text(meta, "name", "inspectp"),
        "uid": _text(meta, "uid", "inspectp"),
    }
    pod = call(argvs(cid, sid, cid)["ps-pod"], "ps --pod").get("containers")
    if not isinstance(pod, list) or not pod:
        raise ReaderError("crictl ps --pod: no container")
    if len(pod) > MAX_CONTAINERS:
        raise ReaderError(f"crictl ps --pod: more than {MAX_CONTAINERS} containers")
    containers = []
    for c in pod:
        if not isinstance(c, dict) or c.get("podSandboxId") != sid:
            raise ReaderError("crictl ps --pod: a container of another sandbox")
        oid = check_id(c.get("id"), "a container id of the pod")
        labels = c.get("labels")
        uid = labels.get("io.kubernetes.pod.uid") if isinstance(labels, dict) else None
        if not isinstance(uid, str):
            raise ReaderError("crictl ps --pod: a container without the pod UID label")
        inspected = call(argvs(cid, sid, oid)["inspect"], "inspect").get("status")
        if _text(inspected, "id", "inspect") != oid:
            raise ReaderError("crictl inspect: another container")
        containers.append({
            "id": oid,
            "name": _text(c.get("metadata"), "name", "ps --pod"),
            "state": _text(c, "state", "ps --pod"),
            "image_ref": _text(inspected, "imageRef", "inspect"),
            "pod_uid": uid,
        })
    containers.sort(key=lambda x: x["id"])
    return {"version": VERSION, "container_id": cid, "sandbox": sandbox, "containers": containers}


def answer_for(request: bytes, *, run=None) -> bytes:
    """The bytes answered for one request's bytes."""
    try:
        if len(request) > MAX_REQUEST:
            raise ReaderError(f"a request larger than {MAX_REQUEST} bytes")
        try:
            doc = json.loads(request.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            raise ReaderError("a request that is not JSON") from None
        if not isinstance(doc, dict) or set(doc) != {"container_id"}:
            raise ReaderError('the request must be {"container_id": "..."} and nothing else')
        out = json.dumps(describe(doc["container_id"], run=run), separators=(",", ":")).encode("ascii")
        if len(out) > MAX_ANSWER:
            raise ReaderError(f"an answer larger than {MAX_ANSWER} bytes")
        return out
    except ReaderError as e:
        return json.dumps({"version": VERSION, "error": str(e)}).encode("ascii")


def peer_uid(conn: socket.socket) -> int:
    """The uid of the process at the other end (``SO_PEERCRED``)."""
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    _pid, uid, _gid = struct.unpack("3i", creds)
    return uid


def read_request(conn: socket.socket) -> bytes:
    """One request line, at most :data:`MAX_REQUEST` bytes and its LF."""
    data = b""
    while b"\n" not in data and len(data) <= MAX_REQUEST:
        chunk = conn.recv(MAX_REQUEST + 2 - len(data))
        if not chunk:
            break
        data += chunk
    return data.split(b"\n", 1)[0] if b"\n" in data else data


def handle(conn: socket.socket, agent_uid: int, *, run=None) -> str:
    """Serve one connection; what was done, for the journal."""
    conn.settimeout(CONN_TIMEOUT)
    try:
        if peer_uid(conn) != agent_uid:
            return "refused: the peer is not the agent's user"
        request = read_request(conn)
        answer = answer_for(request, run=run)
        conn.sendall(answer)
        return "answered " + ("an error" if b'"error"' in answer[:40] else "a description")
    except OSError as e:
        return f"connection failed: {e}"
    finally:
        try:
            conn.close()
        except OSError:
            pass


def bind(path: str = SOCKET) -> socket.socket:
    """The listening socket, mode 0660, a stale one replaced."""
    try:
        if os.path.exists(path) and not os.path.isdir(path):
            os.unlink(path)
    except OSError:
        pass
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.bind(path)
    os.chmod(path, 0o660)
    s.listen(16)
    return s


def serve(path: str = SOCKET) -> int:
    import pwd  # POSIX only: imported where it is used, so the tests load this file anywhere

    agent_uid = pwd.getpwnam(AGENT_USER).pw_uid
    s = bind(path)
    print(f"occam-k8s-cri-reader: listening on {path} for uid {agent_uid}", flush=True)
    while True:
        conn, _ = s.accept()
        print("occam-k8s-cri-reader: " + handle(conn, agent_uid), flush=True)


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["serve"]:
        return serve()
    if len(args) == 2 and args[0] == "describe":
        try:
            print(json.dumps(describe(args[1]), indent=2))
        except ReaderError as e:
            print(f"occam-k8s-cri-reader: {e}", file=sys.stderr)
            return 1
        return 0
    print("usage: occam-k8s-cri-reader.py serve | describe <container id>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
