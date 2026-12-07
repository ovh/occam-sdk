"""A TDX launch measurement recomputed by an independent tool, virtee's
``tdx-measure``, and compared register by register.

oCCAM computes a TD's registers with its own code (the builder's
``tdx_launch``, packaged in this SDK, and the service's ``/compute``). This
module runs a tool oCCAM did not write on the same inputs, so that a Relying
Party need not trust oCCAM's arithmetic to trust a measurement it pins.

The tool is run, never ported: this module writes its input file, runs it and
reads its JSON, and nothing here computes a register. The TD measurement
itself stays oCCAM's binding (``occam.tdx_measurement``), composed from the
tool's four registers.

The tool is not shipped: it is Rust and not on PyPI. :func:`install_command`
names the pinned build; :data:`TDX_MEASURE_REV` is the one pin. Whether the
binary a caller runs was built from that revision is the caller's build; it is
not checked here.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
from typing import Any, Callable, Iterable, Mapping

from . import tdx_measurement
from .errors import OccamError

__all__ = [
    "REGISTERS",
    "TDX_MEASURE_REPO",
    "TDX_MEASURE_REV",
    "XcheckError",
    "acpi_blobs",
    "command",
    "compare",
    "find_tool",
    "install_command",
    "metadata",
    "ovmf_version",
    "parse_output",
    "qemu_version",
    "run_tool",
]

#: virtee's repository.
TDX_MEASURE_REPO = "https://github.com/virtee/tdx-measure"

#: The revision of ``tdx-measure`` whose registers were found equal to
#: oCCAM's on every shipped TDX profile and on the public vector of a real
#: TD. A move of this pin is a change of the trusted tool, made only after
#: the same comparison passes again.
TDX_MEASURE_REV = "49655cd3e8187338c74d53f389fa78875d540a60"

#: The registers compared, in the order of the TD measurement.
REGISTERS = ("mrtd", "rtmr0", "rtmr1", "rtmr2")

#: The ACPI blobs a TDX launch measures into RTMR0, by the key the profile's
#: ``tdx.acpi`` digest uses and the file name the TDX host writes.
ACPI_BLOBS = {"table_loader": "table-loader.bin", "rsdp": "rsdp.bin", "tables": "acpi-tables.bin"}

# The package version in a profile's ``ovmf.source``: an Ubuntu package
# version (``ovmf 2025.02-8ubuntu3.2``) or an upstream tag
# (``edk2-stable202502``), the two forms ``tdx-measure --ovmf-version`` takes.
_OVMF_UBUNTU = re.compile(r"\bovmf[ _](\d{4}\.\d{2}-\d+ubuntu\d+(?:\.\d+)?)(?![\w.])")
_OVMF_UPSTREAM = re.compile(r"\b(edk2-stable\d{6})\b")
_HEX96 = re.compile(r"[0-9a-f]{96}")


class XcheckError(OccamError):
    """The independent tool could not be run, or answered something unreadable."""


def install_command(rev: str = TDX_MEASURE_REV) -> str:
    """The pinned build of the tool, as a shell command."""
    return f"cargo install --git {TDX_MEASURE_REPO} --rev {rev} --locked tdx-measure-cli"


def find_tool(explicit: str | os.PathLike[str] | None = None) -> str | None:
    """The tool to run: ``explicit`` when it names an executable file, else
    ``tdx-measure`` on PATH, else ``None``. An ``explicit`` path that is not
    an executable file is an error, never a silent fall back to PATH."""
    if explicit is not None:
        p = pathlib.Path(explicit)
        if not (p.is_file() and os.access(p, os.X_OK)):
            raise XcheckError(f"tdx-measure {explicit}: not an executable file")
        return str(p)
    return shutil.which("tdx-measure")


def qemu_version(profile: Mapping[str, Any]) -> str | None:
    """The QEMU package version the profile's ACPI tables were generated
    under (``tdx.qemu``), or ``None``."""
    v = profile.get("tdx", {}).get("qemu")
    return v if isinstance(v, str) and v else None


def ovmf_version(profile: Mapping[str, Any]) -> str | None:
    """The firmware's version as ``tdx-measure --ovmf-version`` takes it,
    read from the profile's ``ovmf.source``, or ``None`` when the source names
    neither an Ubuntu package version nor an upstream tag."""
    source = profile.get("ovmf", {}).get("source")
    if not isinstance(source, str):
        return None
    for pattern in (_OVMF_UBUNTU, _OVMF_UPSTREAM):
        found = pattern.search(source)
        if found:
            return found.group(1)
    return None


def acpi_blobs(profile_name: str, roots: Iterable[str | os.PathLike[str]]) -> pathlib.Path | None:
    """The directory holding the profile's three ACPI blobs: the first
    ``<root>/acpi/<profile name>/`` that holds all three, or ``None``."""
    for root in roots:
        d = pathlib.Path(root) / "acpi" / profile_name
        if all((d / f).is_file() for f in ACPI_BLOBS.values()):
            return d
    return None


def blob_problems(blobs: pathlib.Path, profile: Mapping[str, Any]) -> list[str]:
    """Each blob that does not hash to the profile's ``tdx.acpi`` digest
    (SHA-384): the profile's digests are the authority, the blobs are only
    published beside them."""
    import hashlib

    digests = profile.get("tdx", {}).get("acpi", {})
    probs = []
    for key, name in ACPI_BLOBS.items():
        got = hashlib.sha384((blobs / name).read_bytes()).hexdigest()
        if got != digests.get(key):
            probs.append(f"{name} has SHA-384 {got}, the profile names {digests.get(key)}")
    return probs


def metadata(*, profile: Mapping[str, Any], ovmf: str | os.PathLike[str], blobs: pathlib.Path,
             kernel: str | os.PathLike[str] | None = None, initrd: str | os.PathLike[str] | None = None,
             cmdline: str | None = None) -> dict[str, Any]:
    """The tool's input file: the profile's vCPUs and memory, its firmware and
    ACPI blobs, and for a direct boot the kernel, initrd and command line as
    given. Without a kernel it is a platform-only input (MRTD and RTMR0)."""
    m: dict[str, Any] = {"boot_config": {
        "cpus": profile["vcpus"], "memory": profile["memory"], "bios": str(ovmf),
        "acpi_tables": str(blobs / ACPI_BLOBS["tables"]), "rsdp": str(blobs / ACPI_BLOBS["rsdp"]),
        "table_loader": str(blobs / ACPI_BLOBS["table_loader"])}}
    if kernel is not None:
        m["direct"] = {"kernel": str(kernel), "initrd": str(initrd), "cmdline": cmdline or ""}
    return m


def command(tool: str, metadata_path: str | os.PathLike[str], *, qemu: str | None, ovmf: str,
            platform_only: bool = False) -> list[str]:
    """The tool's command line. The versions are always given explicitly,
    never through ``--distribution``, whose defaults could name versions the
    profile does not. The QEMU version decides, with the firmware's, whether
    the kernel is measured as given or with QEMU's setup-header patch."""
    cmd = [tool, str(metadata_path), "--json", "--direct-boot", "true", "--ovmf-version", ovmf]
    if platform_only:
        cmd.append("--platform-only")
    else:
        if qemu is None:
            raise XcheckError("a direct-boot measurement needs the QEMU version (the profile's tdx.qemu)")
        cmd += ["--qemu-version", qemu]
    return cmd


def parse_output(stdout: str) -> dict[str, str]:
    """The registers of the tool's ``--json`` output, lower-case hex without
    a prefix. A register present and not 96 hex digits is an error."""
    try:
        data = json.loads(stdout)
    except json.JSONDecodeError as e:
        raise XcheckError(f"tdx-measure printed no JSON: {e}") from None
    if not isinstance(data, dict):
        raise XcheckError("tdx-measure printed JSON that is not an object")
    regs = {}
    for k, v in data.items():
        name = str(k).lower()
        if name not in REGISTERS:
            continue
        value = str(v).lower().removeprefix("0x")
        if not _HEX96.fullmatch(value):
            raise XcheckError(f"tdx-measure gave {name} {v!r}, not 48 bytes in hex")
        regs[name] = value
    if not regs:
        raise XcheckError("tdx-measure's JSON names no register")
    return regs


def run_tool(meta: Mapping[str, Any], cmd_for: Callable[[pathlib.Path], list[str]],
             run: Callable[..., Any] = subprocess.run) -> dict[str, str]:
    """Write ``meta`` to a temporary file, run ``cmd_for(path)`` and read its
    registers."""
    with tempfile.TemporaryDirectory(prefix="occam-tdx-measure-") as tmp:
        path = pathlib.Path(tmp) / "metadata.json"
        path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
        cmd = cmd_for(path)
        try:
            r = run(cmd, check=False, capture_output=True, text=True)
        except OSError as e:
            raise XcheckError(f"cannot run {cmd[0]}: {e}") from None
    if r.returncode != 0:
        raise XcheckError(f"tdx-measure exited {r.returncode}: {(r.stderr or '').strip()[:400]}")
    return parse_output(r.stdout or "")


def compare(ours: Mapping[str, str], theirs: Mapping[str, str], *, rtmr0_known: bool,
            expected: str | None = None, rtmr0_why: str = "") -> list[tuple[str, str, str]]:
    """``(status, check, detail)`` per register, then the TD measurement
    composed from the tool's registers against ``expected``.

    A register the tool computed from inputs that are not the launch's
    (RTMR0 without the profile's ACPI blobs) is a SKIP, never a PASS; so is
    the TD measurement that depends on it."""
    res: list[tuple[str, str, str]] = []
    for name in REGISTERS:
        label = f"{name.upper()} (tdx-measure = oCCAM)"
        if name == "rtmr0" and not rtmr0_known:
            res.append(("SKIP", label, rtmr0_why or "no ACPI blobs for this profile"))
            continue
        if name not in theirs or name not in ours:
            res.append(("SKIP", label, "not computed"))
            continue
        if theirs[name] == ours[name]:
            res.append(("PASS", label, theirs[name]))
        else:
            res.append(("FAIL", label, f"tdx-measure {theirs[name]}, oCCAM {ours[name]}"))
    name = "TD measurement (tdx-measure's registers)"
    if not rtmr0_known or any(r not in theirs for r in REGISTERS):
        res.append(("SKIP", name, "needs all four registers from the launch's inputs"))
    else:
        value = tdx_measurement.td_measurement(*(theirs[r] for r in REGISTERS))
        if expected is None:
            res.append(("SKIP", name, f"{value}; nothing to compare it with"))
        else:
            res.append(("PASS" if value == expected else "FAIL", name,
                        value if value == expected else f"{value}, expected {expected}"))
    return res
