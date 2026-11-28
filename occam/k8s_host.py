"""The on-host launcher of ``occam-k8s node add`` and ``node remove``.

A node of a confidential Kubernetes pool is a cVM of the pool's image, launched
by ``image-guest.sh`` (packaged in this SDK) on the VM host the customer rents, one
instance per node: its own directory, its own tap and its own MAC. This module
writes the bash scripts that do it and carries them over non-interactive SSH
(``BatchMode=yes``, a header line per script, stdin closed): ``occam.k8s``
decides, this module runs.

An instance is ``<instances dir>/<slot>``, the slot three digits. Its files are
the image's, hard-linked (``vmlinuz``, ``initrd.img``, ``cmdline``,
``root.img``, ``manifest.json``: read-only, the root opened ``readonly=on`` by
QEMU), and a fresh ``data.img`` of the template's size, sparse and all zeros,
which is what the builder writes (``build.py``: ``f.truncate(data_size)``)
whether or not the template was ever booted: each node formats its own
``/data`` under the key ``<id>-data`` every node of the image shares. The
enrolment credential travels on SSH's stdin only, never on a command line, is
written 0600 beside the instance and moved into it, handed to image-guest.sh
(``--enrolment-credential``, the read-only drive the ``/init`` reads once) and
shredded when the script ends. The node's name is read from the console line
``occam-init: node occam-image-<id>-<8 hex>`` the image's ``/init`` prints
(``image-init.sh``, block ``instance-node-id``): a pointer only, held to
:data:`occam.k8s_join.NODE_ID_RE`; oCCAM's enclave of that node, ``verified``,
is what ``node add`` waits for.

Intel TDX (confidential Kubernetes runs on Intel TDX and on AMD SEV-SNP, the
oCCAM control plane staying SEV-SNP and attesting both): a TD is launched
with image-guest.sh's opt-in ``GUEST_NET=tap`` (a tap on the host bridge ``GUEST_BRIDGE`` and its own MAC,
``GUEST_MAC``) in place of QEMU's user networking. Only the netdev backend
changes, the ``-device`` list and so the profile's ``tdx.devices`` do not. The
TD's measurement (RTMR0, through the ACPI tables) is unchanged under the tap
backend for the profile ``tdx-u2510-4c-8g``; check another profile or host
before relying on it.

Every value put into a script is checked here first (a host, a path, an
interface name, a MAC) and then quoted with :func:`shlex.quote`.

The host may also be :data:`LOCAL_HOST`, ``local``: the machine ``occam-k8s``
runs on, each script run there by ``bash -c``, no SSH. The same scripts and
the same stdin: only the transport changes. An instance launched
on ``local`` is recorded with that host, and ``node remove`` stops it from
the same machine.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from . import k8s_join
from .errors import OccamError

#: ``user@host``: never an option (no leading ``-``), never a shell word.
HOST_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.-]*")
#: The machine occam-k8s runs on, reached without SSH: exactly this
#: word, never ``localhost`` (an SSH destination) nor ``local@x``.
LOCAL_HOST = "local"
#: An absolute path on the host, of plain characters (no space, no quote).
PATH_RE = re.compile(r"(?:/[A-Za-z0-9._+-]+)+")
#: An interface name, image-guest.sh's own rule (``snp_tap_name``).
IFNAME_RE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
#: A unicast MAC, lower case.
MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")
SLOT_MAX = 999
SSH_OPTS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "ServerAliveInterval=30",
            "-o", "ServerAliveCountMax=10")
#: The image's files an instance hard-links; ``data.img`` is its own.
LINKED_FILES = ("vmlinuz", "initrd.img", "cmdline", "root.img", "manifest.json")
DATA_IMG = "data.img"
CREDENTIAL = "enrolment.credential"
PREFLIGHT_OK = "occam-k8s-preflight: ok"
#: What the launch script prints once it has made the instance's directory:
#: from that line on, a failed launch leaves something on the host to stop.
LAUNCH_CREATED = "occam-k8s-launch: created "
#: The keys of an instance's ``host`` record in ``pool.json``.
HOST_KEYS = ("ssh", "image_dir", "instances_dir", "image_guest", "ovmf", "bridge")
NODE_LINE = "occam-init: node "
TEES = ("SEV_SNP", "TDX")
#: What :func:`orphan_script` prints.
ORPHAN_ABSENT = "occam-k8s-orphan: absent"
ORPHAN_PRESENT = "occam-k8s-orphan: present"


__all__ = [
    "HostConfig",
    "HostError",
]


class HostError(OccamError):
    """A value refused before it reaches a host, or a host step that failed."""


def check_host(s: str) -> str:
    if s == LOCAL_HOST:
        return s
    if not isinstance(s, str) or HOST_RE.fullmatch(s) is None:
        raise HostError(f"--host {s!r}: user@host, letters, digits, '.', '_' and '-' only, never a leading '-'; "
                        f"or {LOCAL_HOST} (this machine, no SSH)")
    return s


def check_path(s: str, what: str = "path") -> str:
    """An absolute host path without ``.`` or ``..`` components."""
    if not isinstance(s, str) or PATH_RE.fullmatch(s) is None:
        raise HostError(f"{what} {s!r}: an absolute path of letters, digits and . _ + - only")
    if any(part in (".", "..") for part in s.split("/")):
        raise HostError(f"{what} {s!r}: no '.' or '..' component")
    return s


def check_ifname(s: str, what: str) -> str:
    if not isinstance(s, str) or IFNAME_RE.fullmatch(s) is None:
        raise HostError(f"{what} {s!r}: an interface name, 1 to 15 of A-Z a-z 0-9 . _ -")
    return s


def check_mac(s: str) -> str:
    if not isinstance(s, str) or MAC_RE.fullmatch(s) is None or int(s[:2], 16) & 1:
        raise HostError(f"MAC {s!r}: six lower-case hex octets, unicast")
    return s


def tap_name(image_id: str, slot: int) -> str:
    """The tap of an instance: ``ok8s`` + the image id's first 6 hex + the slot
    on 3 digits, 13 characters, within image-guest.sh's ``snp_tap_name`` rule."""
    if not 0 <= int(slot) <= SLOT_MAX:
        raise HostError(f"slot {slot}: 0 to {SLOT_MAX}")
    return check_ifname(f"ok8s{image_id[:6]}{int(slot):03d}", "tap")


def mac_address(image_id: str, slot: int) -> str:
    """A locally administered MAC in QEMU's ``52:54:00`` prefix, its last three
    octets from ``SHA-256("occam-k8s-mac/<image id>/<slot>")``: distinct per
    slot of one image (``occam.k8s`` checks them unique in the pool)."""
    d = hashlib.sha256(f"occam-k8s-mac/{image_id}/{int(slot)}".encode()).digest()
    return check_mac("52:54:00:%02x:%02x:%02x" % (d[0], d[1], d[2]))


@dataclass(frozen=True)
class HostConfig:
    """Where a pool's nodes are launched."""

    ssh: str
    image_dir: str
    instances_dir: str
    image_guest: str
    ovmf: str
    tee: str
    #: The host bridge a TD's tap joins (``GUEST_BRIDGE``), TDX only: a
    #: SEV-SNP cVM's tap joins ``br-snp``, image-guest.sh's own.
    bridge: str | None = None

    def checked(self) -> HostConfig:
        check_host(self.ssh)
        check_path(self.image_dir, "--host-image-dir")
        check_path(self.instances_dir, "--host-instances-dir")
        check_path(self.image_guest, "--image-guest")
        check_path(self.ovmf, "--ovmf")
        if self.tee not in TEES:
            raise HostError(f"TEE {self.tee!r}: one of {', '.join(TEES)}")
        if self.tee == "TDX":
            if not self.bridge:
                raise HostError("a TD's tap joins a host bridge: give --bridge (image-guest.sh's GUEST_BRIDGE)")
            check_ifname(self.bridge, "--bridge")
        elif self.bridge is not None:
            raise HostError("--bridge is for an Intel TDX pool: a SEV-SNP cVM's tap joins br-snp")
        if self.instances_dir == self.image_dir or self.instances_dir.startswith(self.image_dir + "/"):
            raise HostError("--host-instances-dir must not be the image directory or inside it")
        return self

    def record(self) -> dict[str, str | None]:
        """What ``pool.json`` keeps of the host in each instance's record:
        ``node remove`` stops an instance on the host it was launched on,
        whatever host a later ``node add`` named."""
        return {k: getattr(self, k) for k in HOST_KEYS}

    @classmethod
    def from_record(cls, rec: object, tee: str) -> HostConfig:
        """The host an instance's record names, checked again."""
        if not isinstance(rec, dict) or set(rec) != set(HOST_KEYS):
            raise HostError(f"an instance's host record must hold exactly {', '.join(HOST_KEYS)}")
        return cls(tee=tee, **rec).checked()

    def instance_dir(self, slot: int) -> str:
        return f"{self.instances_dir}/{int(slot):03d}"

    def stage_path(self, slot: int) -> str:
        """Where the credential lands before the instance exists (0600)."""
        return f"{self.instances_dir}/.{int(slot):03d}.credential"


class Ssh:
    """``ssh`` in BatchMode: a script per call, run by ``bash -c`` on the host.

    ``argv`` is the command (``("ssh",)``; a test's fake). On
    :data:`LOCAL_HOST` the script is run by ``bash`` (``bash``, by default
    ``("bash",)``; a test's fake) on this machine, with no ssh argv and no SSH
    option, its stdin the same. With ``dry_run`` nothing runs: each script is
    logged and answers ``(0, "")``."""

    def __init__(self, argv: Sequence[str] = ("ssh",), *, dry_run: bool = False,
                 log: Callable[[str], None] = print, bash: Sequence[str] = ("bash",)) -> None:
        self.argv = list(argv)
        self.bash = list(bash)
        self.dry_run = dry_run
        self.log = log

    def command(self, host: str, tag: str, script: str) -> list[str]:
        check_host(host)
        body = f"## occam-k8s:{tag}\nset -euo pipefail\n{script}"
        if host == LOCAL_HOST:
            # This machine: the same script, by bash, no ssh and no option.
            return [*self.bash, "-c", body]
        return [*self.argv, *SSH_OPTS, host, "bash -c " + shlex.quote(body)]

    def run(self, host: str, tag: str, script: str) -> tuple[int, str]:
        """The script's exit status and its output (stdout and stderr)."""
        cmd = self.command(host, tag, script)
        if self.dry_run:
            self.log(f"would run on {host} ({tag}):")
            for line in script.splitlines():
                self.log("    " + line)
            return 0, ""
        p = subprocess.run(cmd, stdin=subprocess.DEVNULL, capture_output=True)
        out = (p.stdout + p.stderr).decode("utf-8", errors="replace")
        return p.returncode, out

    def put(self, host: str, path: str, data: bytes) -> None:
        """``data`` into ``path`` on the host, 0600, through stdin only."""
        check_path(path)
        q = shlex.quote(path)
        script = f"umask 077; cat > {q}.part && chmod 600 {q}.part && mv -f {q}.part {q}"
        cmd = self.command(host, "put", script)
        if self.dry_run:
            self.log(f"would write {len(data)} bytes to {host}:{path} (0600, through ssh's stdin)")
            return
        p = subprocess.run(cmd, input=data, capture_output=True)
        if p.returncode != 0:
            err = p.stderr.decode("utf-8", errors="replace").strip()[-300:]
            raise HostError(f"cannot write {host}:{path}: ssh exited {p.returncode}: {err}")


def preflight_script(cfg: HostConfig, manifest_sha256: str, ovmf_sha256: str) -> str:
    """What the host must hold before any instance is launched; prints
    :data:`PREFLIGHT_OK` or ``occam-k8s-preflight: <reason>`` (exit 1).

    It creates the instances directory (0700) when missing: nothing else."""
    q = shlex.quote
    d, inst = q(cfg.image_dir), q(cfg.instances_dir)
    lines = [
        'fail() { echo "occam-k8s-preflight: $*"; exit 1; }',
        '[ "$(id -u)" -eq 0 ] || fail "not root: image-guest.sh launches QEMU as root"',
        f"[ -x {q(cfg.image_guest)} ] || fail \"no executable image-guest.sh at {cfg.image_guest}\"",
        f"[ -d {d} ] || fail \"no image directory {cfg.image_dir}\"",
        f"for f in {' '.join(LINKED_FILES)} {DATA_IMG}; do",
        f"    [ -f {d}/\"$f\" ] || fail \"{cfg.image_dir}/$f is missing\"",
        "done",
        f"got=$(sha256sum {d}/manifest.json | cut -d' ' -f1)",
        f"[ \"$got\" = {q(manifest_sha256)} ] || fail \"{cfg.image_dir}/manifest.json is not this pool's image "
        "(sha256 $got)\"",
        f"[ -f {q(cfg.ovmf)} ] || fail \"no firmware at {cfg.ovmf}\"",
        f"got=$(sha256sum {q(cfg.ovmf)} | cut -d' ' -f1)",
        f"[ \"$got\" = {q(ovmf_sha256)} ] || fail \"{cfg.ovmf} is not the profile's firmware (sha256 $got)\"",
        f"( umask 077; mkdir -p {inst} )",
        f"[ \"$(stat -c %d {d}/root.img)\" = \"$(stat -c %d {inst})\" ] || fail \"{cfg.instances_dir} is not on the "
        "filesystem of the image directory: an instance hard-links the image's files\"",
    ]
    if cfg.tee == "TDX":
        lines.append(f"ip link show {q(cfg.bridge or '')} >/dev/null 2>&1 || fail \"no bridge {cfg.bridge} on this "
                     "host: a TD's tap joins it (GUEST_BRIDGE)\"")
    lines.append(f"echo {q(PREFLIGHT_OK)}")
    return "\n".join(lines) + "\n"


def launch_script(cfg: HostConfig, slot: int, tap: str, mac: str, image_id: str) -> str:
    """One instance: its directory (refused if it exists), the image's files
    hard-linked, a fresh ``data.img``, the credential moved in from its stage
    and shredded when the script ends, image-guest.sh with the instance's
    tap and MAC, then the node line of its console."""
    q = shlex.quote
    check_ifname(tap, "tap")
    check_mac(mac)
    if re.fullmatch(r"[0-9a-f]{12}", image_id) is None:
        raise HostError(f"image id {image_id!r}: 12 lowercase hex")
    d, inst, stage = q(cfg.image_dir), q(cfg.instance_dir(slot)), q(cfg.stage_path(slot))
    cred = q(f"{cfg.instance_dir(slot)}/{CREDENTIAL}")
    env = f"GUEST_TAP={q(tap)} GUEST_MAC={q(mac)}"
    if cfg.tee == "TDX":
        env = f"GUEST_NET=tap GUEST_BRIDGE={q(cfg.bridge or '')} " + env
    return "\n".join([
        f"trap 'shred -u {stage} 2>/dev/null || rm -f {stage}' EXIT",
        f"if [ -e {inst} ]; then echo \"occam-k8s-launch: {cfg.instance_dir(slot)} already exists\"; exit 1; fi",
        f"( umask 077; mkdir {inst} )",
        f"echo {q(LAUNCH_CREATED + cfg.instance_dir(slot))}",
        # The instance is this run's from here: its credential goes too.
        f"trap 'shred -u {stage} 2>/dev/null || true; shred -u {cred} 2>/dev/null || true; rm -f {stage} {cred}' EXIT",
        f"for f in {' '.join(LINKED_FILES)}; do ln {d}/\"$f\" {inst}/\"$f\"; done",
        f"truncate -s \"$(stat -c %s {d}/{DATA_IMG})\" {inst}/{DATA_IMG}",
        f"mv -f {stage} {cred}",
        "rc=0",
        f"{env} {q(cfg.image_guest)} {inst} --ovmf {q(cfg.ovmf)} --enrolment-credential {cred} || rc=$?",
        _node_grep(inst, image_id),
        'exit "$rc"',
    ]) + "\n"


def _node_grep(inst_q: str, image_id: str, *, quiet: bool = False) -> str:
    """The console's node line of the instance whose quoted directory is
    ``inst_q``: what :func:`launch_script` and :func:`orphan_script` print
    (``quiet``: a console not written yet is no error, grep ``-s``)."""
    flags = "-aos" if quiet else "-ao"
    return f"grep {flags} 'occam-init: node occam-image-{image_id}-[0-9a-f]\\{{8\\}}' {inst_q}/console.log | head -n 1 || true"


def orphan_script(cfg: HostConfig, slot: int, image_id: str) -> str:
    """Whether the host holds the instance ``slot`` of ``image_id``:
    :data:`ORPHAN_ABSENT`, or :data:`ORPHAN_PRESENT` then its console's node
    line. A launch interrupted between its ``mkdir`` and ``pool.json`` leaves
    such an instance, which ``occam-k8s upgrade`` stops (:func:`stop_script`)
    before any launch in its place. It stops and removes nothing itself."""
    if re.fullmatch(r"[0-9a-f]{12}", image_id) is None:
        raise HostError(f"image id {image_id!r}: 12 lowercase hex")
    inst_dir = check_path(cfg.instance_dir(slot), "instance directory")
    q = shlex.quote
    return "\n".join([
        f"if [ ! -e {q(inst_dir)} ]; then echo {q(ORPHAN_ABSENT)}; exit 0; fi",
        f"echo {q(ORPHAN_PRESENT)}",
        _node_grep(q(inst_dir), image_id, quiet=True),
    ]) + "\n"


def parse_node_line(out: str, image_id: str) -> str | None:
    """The node name of the console line the launch printed, held to
    :data:`occam.k8s_join.NODE_ID_RE` and to this image, or None."""
    for line in out.splitlines():
        line = line.strip()
        if line.startswith(NODE_LINE):
            node = line[len(NODE_LINE):].strip()
            if re.fullmatch(k8s_join.NODE_ID_RE, node) and node.startswith(f"occam-image-{image_id}-"):
                return node
    return None


def launch_created(out: str, cfg: HostConfig, slot: int) -> bool:
    """Whether the launch's output says it made the instance's directory."""
    return (LAUNCH_CREATED + cfg.instance_dir(slot)) in (ln.strip() for ln in out.splitlines())


def stop_script(cfg: HostConfig, inst_dir: str, keep: bool, *, tap: str | None = None) -> str:
    """Stop an instance (image-guest.sh ``--stop``), delete its tap when one is
    named, then remove its directory unless ``keep``. An instance directory
    this host does not hold is refused (exit 1): it was launched elsewhere,
    or already removed, and nothing is said to be stopped that was not."""
    check_path(inst_dir, "instance directory")
    if not inst_dir.startswith(cfg.instances_dir + "/"):
        raise HostError(f"{inst_dir} is not under {cfg.instances_dir}")
    q = shlex.quote
    lines = [f"[ -d {q(inst_dir)} ] || {{ echo {q('occam-k8s-stop: no instance directory ' + inst_dir + ' on this host')}; "
             "exit 1; }",
             f"{q(cfg.image_guest)} {q(inst_dir)} --stop"]
    if tap is not None:
        check_ifname(tap, "tap")
        lines.append(f"if ip link show {q(tap)} >/dev/null 2>&1; then ip link delete {q(tap)}; fi")
    if not keep:
        lines.append(f"rm -rf -- {q(inst_dir)}")
    return "\n".join(lines) + "\n"


def discard_stage_script(cfg: HostConfig, slot: int) -> str:
    """The credential's stage shredded, after a launch that made nothing
    (the launch script shreds it itself whenever it runs)."""
    stage = shlex.quote(cfg.stage_path(slot))
    return f"shred -u {stage} 2>/dev/null || rm -f {stage}\n"
