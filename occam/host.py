"""``occam-host`` - check, and on request prepare, a TEE server for oCCAM.

::

    occam-host audit [--openstack] [--json]
    occam-host configure [--openstack --cp URL] (--dry-run | --yes)
    occam-host scripts --out DIR [--force]
    occam-host version

It runs on the TEE server itself (Linux, as root), with the ``bash`` found
on ``PATH``, the host scripts this package carries (``occam/_host/``):

* ``audit`` is read-only. It runs the platform audit (CPU, kernel and its
  command line, the SEV-SNP or TDX state the kernel reports, on a TDX host
  SGX, the registration with Intel and the quote service too, swap, the
  network services attestation needs), then the platform's own check of
  what is left to do. On AMD that check judges each item OK, TODO (what
  ``configure`` does), REBOOT, BIOS (a setting only the firmware setup
  changes) or REFUSED (to change by hand); on Intel it is the TDX status,
  name and value lines that judge nothing (the audit's FAIL lines do). The
  audit ends with ``oCCAM READY``, ``oCCAM NOT READY`` or ``oCCAM PARTIAL``
  (no failed check, no TEE device yet). ``--json`` prints one JSON document
  instead of the report; its ``items`` and ``left`` are the AMD check's, so
  ``[]`` and ``null`` on Intel. The exit status is 0 only when the audit
  said ``oCCAM READY`` and the check ran to its end.
* ``configure`` changes the host: it prints its plan first (the platform
  script's ``--dry-run``), then, only with ``--yes``, does it. On an AMD
  SEV-SNP host: the distribution's 6.11+ kernel when the stock one is older,
  the kernel command line (``mem_encrypt=on kvm_amd.sev=1
  kvm_amd.sev_es=1``, no ``iommu=pt``), swap off, AMDSEV's QEMU built;
  after the reboot it asks for, the audit and the kernel held. On an Intel
  TDX host: Intel's DCAP packages (their apt key refused unless it is the
  one whose fingerprint the script pins), swap off, the command line
  (``nohibernate kvm_intel.tdx=1``), then the platform's registration with
  Intel (which stops there when the BIOS's SGX registration settings are
  off, the command line already written), the Quote Generation Service and
  its watchdog. ``--openstack``: an OpenStack
  Nova SEV-SNP compute host (AMD only), which needs ``--cp``: the AmdSev firmware an
  occam-image cVM launched by Nova boots, fetched from that control plane by
  this package's ``occam-firmware`` and verified by its SHA-256.
* ``scripts`` writes the scripts to a directory, for whoever wants to read
  them or run them by hand (``sudo ./host-tee.sh --audit``).

It never reboots and never touches the BIOS: ``configure`` says when a
reboot is needed and which BIOS settings the running kernel says are
missing; run it again after the reboot. The exit status of ``configure``
is the scripts'.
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
from pathlib import Path

from . import __version__ as SDK_VERSION
from . import _cli
from .errors import OccamError

#: The packaged scripts, and the image launcher whose QEMU confinement the
#: SEV-SNP script reads (carried once, for occam-image).
ASSETS = Path(__file__).resolve().parent / "_host"
IMAGE_GUEST = Path(__file__).resolve().parent / "_image_assets" / "image-guest.sh"
SCRIPTS = ("host-tee.sh", "host-audit.sh", "host-snp.sh", "host-tdx.sh")
#: Where a run as root writes the audit's report.
AUDIT_LOG_DIR = "/var/log/occam"

ANSI = re.compile(r"\x1b\[[0-9;]*m")
#: A line of the SEV-SNP host check: state, item, detail.
CHECK_LINE = re.compile(r"^\s{2}(OK|TODO|REBOOT|BIOS|REFUSED|SKIP)\s+(.{28}) (.*)$")
# The audit's own lines that the counts count against the host: "  [FAIL] ..."
# and "  [WARN] ...".
FINDING_LINE = re.compile(r"^\s+\[(FAIL|WARN)\] (.*)$")
# The audit's firmware posture lines (section 4b): one per security bulletin,
# and the verdict.
POSTURE_LINE = re.compile(r"^\s+\[(PASS|WARN|INFO)\] TCB posture (?!verdict:)(\S+): (met|behind|no_value|unread)\b ?-? ?(.*)$")
POSTURE_VERDICT = re.compile(r"TCB posture verdict: (current|behind|unknown) \(baseline revision (\d+|\?)")
POSTURE_PLATFORM = re.compile(r"Platform TCB \(snphost, [^)]*\): (\S+)")


__all__ = [
    "HostError",
    "main",
]


class HostError(OccamError):
    """A refusal of occam-host itself, before any script runs."""


def script_path(name: str) -> Path:
    p = ASSETS / name
    if not p.is_file():
        raise HostError(f"{p}: missing from the SDK's package data (occam/_host)")
    return p


def not_on_server() -> str | None:
    """Why this machine cannot run the host scripts, or None."""
    if not sys.platform.startswith("linux"):
        return (f"occam-host runs on the TEE server itself (Linux), not here ({sys.platform}): "
                "install the SDK on the server, or copy the scripts with `occam-host scripts --out DIR`")
    return None


def find_bash() -> str:
    found = shutil.which("bash")
    if not found:
        raise HostError("no bash on PATH: the host scripts are bash")
    return found


def find_firmware_cmd() -> str:
    """This package's occam-firmware: on PATH, else beside the interpreter."""
    found = shutil.which("occam-firmware")
    if found:
        return found
    beside = Path(sys.executable).resolve().parent / "occam-firmware"
    if beside.is_file():
        return str(beside)
    raise HostError("no occam-firmware (this SDK's console script) on PATH nor beside "
                    f"{sys.executable}: install the SDK with pip so that its scripts are installed")


def script_env(*, cp: str | None = None) -> dict[str, str]:
    """The environment the scripts run with: their messages name occam-host,
    the SEV-SNP script reads this package's image-guest.sh, the audit writes
    its report under /var/log/occam."""
    env = dict(os.environ)
    env["HOST_TEE_NAME"] = "occam-host"
    env["OCCAM_HOST_AUDIT_CMD"] = "sudo occam-host audit"
    env["OCCAM_HOST_CONFIGURE_CMD"] = "sudo occam-host configure --yes"
    env["OCCAM_IMAGE_GUEST"] = str(IMAGE_GUEST)
    # The audit judges the platform TCB with this package's own posture
    # reader and the baseline it ships (section 4b), run as a file.
    env["OCCAM_TCB_PYTHON"] = sys.executable
    env["OCCAM_TCB_POSTURE_PY"] = str(Path(__file__).resolve().parent / "tcb_posture.py")
    env.setdefault("OCCAM_AUDIT_LOG_DIR", AUDIT_LOG_DIR)
    if cp is not None:
        env["OCCAM_OPENSTACK_AMDSEV_CP"] = cp
        env["OCCAM_FIRMWARE_CMD"] = find_firmware_cmd()
    return env


def host_tee_argv(mode: str, *, openstack: bool, dry_run: bool) -> list[str]:
    argv = [find_bash(), str(script_path("host-tee.sh")), f"--{mode}"]
    if dry_run:
        argv.append("--dry-run")
    if openstack:
        argv.append("--openstack")
    return argv


def parse_report(text: str) -> dict:
    """The audit's and the check's output, read into one document: the
    verdict (``READY``, ``NOT READY``, ``PARTIAL`` or ``unknown`` when no
    verdict line was read), the TEE type, the audit's counts, each of the
    audit's FAIL and WARN lines (``findings``, what the counts count), the
    SEV-SNP host check's items and what is left (``[]`` and ``None`` on an
    Intel host, whose TDX status judges nothing), and
    the firmware posture against the security bulletins (``tcb_posture``:
    the platform TCB read, the verdict, one entry per bulletin with its
    status, ``met``, ``behind``, ``no_value`` or ``unread``), ``None`` when
    the audit did not judge it."""
    plain = ANSI.sub("", text)
    out: dict = {"verdict": "unknown", "tee_type": None, "counts": {}, "findings": [], "items": [], "left": None,
                 "tcb_posture": None}
    m = re.search(r"oCCAM READY - TEE type: (\S+)", plain)
    if m:
        out["verdict"], out["tee_type"] = "READY", m.group(1)
    elif "oCCAM NOT READY" in plain:
        out["verdict"] = "NOT READY"
    elif "oCCAM PARTIAL" in plain:
        out["verdict"] = "PARTIAL"
    m = re.search(r"PASS: (\d+)\s+FAIL: (\d+)\s+WARN: (\d+)\s+SKIP: (\d+)", plain)
    if m:
        out["counts"] = dict(zip(("pass", "fail", "warn", "skip"), map(int, m.groups())))
    for line in plain.splitlines():
        f = FINDING_LINE.match(line)
        if f:
            out["findings"].append({"state": f.group(1), "detail": f.group(2).strip()})
        pl = POSTURE_LINE.match(line)
        if pl:
            posture = out["tcb_posture"] or {"platform_tcb": None, "verdict": None, "baseline_revision": None,
                                             "advisories": []}
            posture["advisories"].append({"id": pl.group(2), "status": pl.group(3), "detail": pl.group(4).strip()})
            out["tcb_posture"] = posture
        c = CHECK_LINE.match(line)
        if c:
            out["items"].append({"state": c.group(1), "item": c.group(2).strip(), "detail": c.group(3).strip()})
    m = POSTURE_VERDICT.search(plain)
    if m:
        posture = out["tcb_posture"] or {"platform_tcb": None, "advisories": []}
        posture["verdict"] = m.group(1)
        posture["baseline_revision"] = int(m.group(2)) if m.group(2).isdigit() else None
        out["tcb_posture"] = posture
    m = POSTURE_PLATFORM.search(plain)
    if m and out["tcb_posture"] is not None:
        out["tcb_posture"]["platform_tcb"] = m.group(1)
    m = re.search(r"(\d+) item\(s\) left", plain)
    if m:
        out["left"] = int(m.group(1))
    elif re.search(r"nothing left", plain):
        out["left"] = 0
    return out


def run(argv: list[str], env: dict[str, str], *, capture: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(argv, env=env, text=True, encoding="utf-8", errors="replace",
                          stdout=subprocess.PIPE if capture else None,
                          stderr=subprocess.STDOUT if capture else None, check=False)


def cmd_audit(a: argparse.Namespace) -> int:
    why = not_on_server()
    if why:
        print(why, file=sys.stderr)
        return 2
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("occam-host audit reads what only root can (the kernel log, the firmware variables, "
              "the MSRs): run it as root, `sudo occam-host audit`", file=sys.stderr)
        return 2
    argv = host_tee_argv("audit", openstack=a.openstack, dry_run=False)
    if not a.json:
        return run(argv, script_env()).returncode
    p = run(argv, script_env(), capture=True)
    doc = parse_report(p.stdout or "")
    doc.update({"command": "audit", "openstack": a.openstack, "exit_code": p.returncode,
                "sdk_version": SDK_VERSION, "report": ANSI.sub("", p.stdout or "")})
    print(json.dumps(doc, indent=2))
    return p.returncode


def cmd_configure(a: argparse.Namespace) -> int:
    if a.cp is not None and not a.openstack:
        print("--cp is the control plane the AmdSev firmware of a Nova compute host is fetched from: "
              "give it with --openstack", file=sys.stderr)
        return 2
    if a.openstack and a.cp is None:
        print("configure --openstack needs --cp https://<your control plane>: the AmdSev firmware an "
              "occam-image cVM launched by Nova boots is fetched from it (occam-firmware) and verified "
              "by its SHA-256", file=sys.stderr)
        return 2
    if a.cp is not None and not a.cp.startswith("https://"):
        print(f"--cp must be an https:// URL, not {a.cp!r}", file=sys.stderr)
        return 2
    why = not_on_server()
    if why:
        print(why, file=sys.stderr)
        return 2
    env = script_env(cp=a.cp)
    if not a.dry_run and not a.yes:
        # The plan, then the refusal: nothing changes without --yes.
        print("occam-host configure: the plan (nothing is changed):", flush=True)
        rc = run(host_tee_argv("configure", openstack=a.openstack, dry_run=True), env).returncode
        print("\noccam-host configure changes this host: run it again with --yes to apply the plan above "
              "(it never reboots, never touches the BIOS)", file=sys.stderr)
        return rc if rc else 2
    if a.dry_run:
        return run(host_tee_argv("configure", openstack=a.openstack, dry_run=True), env).returncode
    if hasattr(os, "geteuid") and os.geteuid() != 0:
        print("occam-host configure changes the host: run it as root, `sudo occam-host configure --yes`",
              file=sys.stderr)
        return 2
    print("occam-host configure: the plan first (nothing is changed by it):", flush=True)
    rc = run(host_tee_argv("configure", openstack=a.openstack, dry_run=True), env).returncode
    if rc:
        print(f"occam-host configure: the plan failed (exit {rc}): nothing applied", file=sys.stderr)
        return rc
    print("\noccam-host configure: applying it", flush=True)
    return run(host_tee_argv("configure", openstack=a.openstack, dry_run=False), env).returncode


def cmd_scripts(a: argparse.Namespace) -> int:
    out = Path(a.out)
    files = {name: script_path(name).read_bytes() for name in SCRIPTS}
    if IMAGE_GUEST.is_file():
        files["image-guest.sh"] = IMAGE_GUEST.read_bytes()
    out.mkdir(parents=True, exist_ok=True)
    clash = [n for n, data in files.items() if (out / n).exists() and (out / n).read_bytes() != data]
    if clash and not a.force:
        print(f"{out}: {', '.join(clash)} exist and differ: give another directory, or --force", file=sys.stderr)
        return 1
    for name, data in files.items():
        p = out / name
        p.write_bytes(data)
        p.chmod(0o755)
        print(f"{p}  sha256 {hashlib.sha256(data).hexdigest()}")
    print(f"then, on the TEE server, as root: cd {out} && ./host-tee.sh --audit")
    return 0


def cmd_version(_a: argparse.Namespace) -> int:
    print(f"occam-host {SDK_VERSION}")
    for name in SCRIPTS:
        p = ASSETS / name
        digest = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else "missing"
        print(f"  {name}  sha256 {digest}")
    return 0


def parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-host", description="Check, and on request prepare, a TEE server "
                                 "(AMD SEV-SNP or Intel TDX) for oCCAM. Never reboots, never touches the BIOS.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("audit", help="read-only: the audit, then what is left to do")
    p.add_argument("--openstack", action="store_true", help="an OpenStack Nova SEV-SNP compute host (AMD only)")
    p.add_argument("--json", action="store_true", help="one JSON document instead of the report")
    p.set_defaults(func=cmd_audit)
    p = sub.add_parser("configure", help="print the plan, then with --yes do it")
    p.add_argument("--openstack", action="store_true", help="an OpenStack Nova SEV-SNP compute host (AMD only)")
    p.add_argument("--cp", metavar="URL", help="with --openstack: the control plane the AmdSev firmware is fetched "
                   "from (occam-firmware), for occam-image cVMs launched by Nova")
    g = p.add_mutually_exclusive_group()
    g.add_argument("--dry-run", action="store_true", help="print the plan, change nothing")
    g.add_argument("--yes", action="store_true", help="apply the plan")
    p.set_defaults(func=cmd_configure)
    p = sub.add_parser("scripts", help="write the host scripts, and the cVM launcher image-guest.sh, to a directory")
    p.add_argument("--out", required=True, metavar="DIR", help="the directory to write the scripts into")
    p.add_argument("--force", action="store_true", help="overwrite files of the same name that differ")
    p.set_defaults(func=cmd_scripts)
    p = sub.add_parser("version", help="the SDK's version and the scripts' SHA-256")
    p.set_defaults(func=cmd_version)
    return _cli.finish(ap, "occam-host")


@_cli.interruptible
def main(argv: list[str] | None = None) -> int:
    a = parser().parse_args(argv)
    try:
        return a.func(a)
    except HostError as e:
        print(f"occam-host: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
