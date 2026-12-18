"""The decision plane's launch bundle: what a Relying Party needs to recompute
the decision-plane measurement it pins.

Why. A Relying Party
pins one 48-byte value, the SEV-SNP MEASUREMENT of oCCAM's decision-plane
guests. Without the bytes it is the digest of, that value is a number the
operator publishes. The bundle carries them, the firmware, the kernel, the
initramfs and the command line the guests were launched with, with their
SHA-256 and the launch's shape, and :func:`verify` recomputes the measurement
with virtee's ``sev-snp-measure`` (``pip install 'ovhcloud-occam[image]'``), not
with oCCAM's code.

Where it comes from does not matter for its integrity: a byte changed gives
another measurement, which :func:`verify` refuses. The operator publishes each
bundle once, in an Object Storage bucket under Object Lock, named by its
measurement (``<base url>/<measurement>/``), and :func:`fetch` reads it.

What it does not prove: that the bytes come from oCCAM's sources (that is a
reproducible build), nor that the operator runs this decision plane (the
guests' SEV-SNP report, :mod:`occam.signer_evidence`, says that).

    occam-dp-bundle fetch --cp https://<domain> [--measurement HEX96] --out DIR
    occam-dp-bundle fetch --base-url https://<bucket url> --measurement HEX96 --out DIR
    occam-dp-bundle verify DIR --measurement HEX96
    occam-dp-bundle command DIR

The control plane records each publication
(``PUT /api/v1/decision-plane/bundles/{measurement}``, an administrator's) and
says, without a credential, where the bundle of the decision plane in service
is (``GET /.well-known/decision-plane-bundle``): :func:`discover` reads it and
``fetch --cp`` uses it. Where the record points is the operator's word too;
what makes the bundle worth anything is still :func:`verify` against the
value YOU pin, never the value the control plane names (``--cp`` without
``--measurement`` says so).

This module is the one implementation; the operator's own tool makes and
publishes bundles with it.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
from typing import Any, BinaryIO, Callable

from . import _cli
from ._https import open_https, retrying
from .errors import VerificationError

SCHEMA = "occam-dp-bundle/v1"
#: The decision-plane guest's shape, as the operator launches it (VCPUS=2,
#: VCPU_TYPE=EPYC-v4); the operator's tool holds these to its launcher.
VCPUS = 2
VCPU_TYPE = "EPYC-v4"
#: The files a bundle carries besides its manifest and SHA256SUMS.
FILES = ("OVMF.fd", "initrd.img", "vmlinuz")
MANIFEST = "manifest.json"
SUMS = "SHA256SUMS"
#: Bounds on what :func:`fetch` reads: a manifest, and each file.
MAX_MANIFEST = 64 * 1024
MAX_FILE = 1024 * 1024 * 1024
#: Bounds on the launch: the control plane holds a
#: manifest it records to the same rules, both held to one set of test
#: vectors.
MAX_VCPUS = 255
MAX_CMDLINE = 4096
MAX_VCPU_TYPE = 64
#: Where the control plane says which bundle is the decision plane's in
#: service (``GET /.well-known/decision-plane-bundle``).
WELL_KNOWN = "/.well-known/decision-plane-bundle"
HEX96 = re.compile(r"[0-9a-f]{96}")
HEX64 = re.compile(r"[0-9a-f]{64}")
HEX40 = re.compile(r"[0-9a-f]{40}")


__all__ = [
    "FILES",
    "MANIFEST",
    "SCHEMA",
    "SUMS",
    "WELL_KNOWN",
    "BundleError",
    "discover",
    "fetch",
    "load",
    "main",
    "manifest_problem",
    "verify",
]


class BundleError(VerificationError):
    """A bundle refused, with the reason: a :class:`occam.VerificationError`."""


def sha256(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_env(path: pathlib.Path) -> dict[str, str]:
    """The build's decision-plane.env, parsed, never sourced (DP_APPEND has spaces)."""
    try:
        text = pathlib.Path(path).read_text(encoding="utf-8")
    except OSError as e:
        raise BundleError(f"{path}: {e.strerror}") from None
    env: dict[str, str] = {}
    for line in text.splitlines():
        if line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        env.setdefault(k, v)
    for k in ("DP_KERNEL", "DP_INITRD", "DP_APPEND", "DP_ARCHIVE_SHA256"):
        if not env.get(k):
            raise BundleError(f"{path} records no {k}: the decision plane's build did not write it; "
                              "ask your operator to rebuild the decision plane")
    return env


def measure_argv(tool: str, d: pathlib.Path, launch: dict[str, Any]) -> list[str]:
    """The argv the operator's launcher runs to compute the expected measurement."""
    return [tool, "--mode", "snp", f"--vcpus={launch['vcpus']}", f"--vcpu-type={launch['vcpu_type']}",
            f"--ovmf={d / 'OVMF.fd'}", "--output-format=hex", f"--kernel={d / 'vmlinuz'}",
            f"--initrd={d / 'initrd.img'}", f"--append={launch['cmdline']}"]


def manifest_problem(m: Any) -> str | None:
    """Why a manifest is refused, or None."""
    if not isinstance(m, dict) or m.get("schema") != SCHEMA:
        return f"schema {m.get('schema') if isinstance(m, dict) else None!r}, not {SCHEMA}"
    if not isinstance(m.get("measurement"), str) or not HEX96.fullmatch(m["measurement"]):
        return "the measurement is not 96 lowercase hex"
    if not isinstance(m.get("commit"), str) or not HEX40.fullmatch(m["commit"]):
        return "the commit is not 40 lowercase hex"
    launch = m.get("launch")
    if not isinstance(launch, dict) or launch.get("mode") != "snp" or type(launch.get("vcpus")) is not int \
            or not isinstance(launch.get("vcpu_type"), str) or not isinstance(launch.get("cmdline"), str) \
            or not launch["cmdline"]:
        return "the launch is incomplete"
    if not 1 <= launch["vcpus"] <= MAX_VCPUS:
        return f"the launch names {launch['vcpus']} vCPUs, 1 to {MAX_VCPUS}"
    if len(launch["vcpu_type"]) > MAX_VCPU_TYPE or len(launch["cmdline"]) > MAX_CMDLINE:
        return (f"the launch's vcpu_type or cmdline is too long ({MAX_VCPU_TYPE} and {MAX_CMDLINE} "
                "characters at most)")
    files = m.get("files")
    if not isinstance(files, dict) or sorted(files) != sorted(FILES):
        return f"it lists {sorted(files) if isinstance(files, dict) else files}, not {', '.join(FILES)}"
    for name, f in files.items():
        if not isinstance(f, dict) or not isinstance(f.get("sha256"), str) or not HEX64.fullmatch(f["sha256"]) \
                or type(f.get("size")) is not int or not 0 < f["size"] <= MAX_FILE:
            return f"{name}: no digest or no size within {MAX_FILE} bytes"
    return None


def load(d: pathlib.Path) -> dict[str, Any]:
    p = pathlib.Path(d) / MANIFEST
    try:
        m = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise BundleError(f"{p}: {e}") from None
    problem = manifest_problem(m)
    if problem:
        raise BundleError(f"{p}: {problem}")
    return m


def render(m: dict[str, Any]) -> tuple[str, str]:
    """The manifest's bytes and SHA256SUMS', as make writes them."""
    return (json.dumps(m, indent=2, sort_keys=True) + "\n",
            "".join(f"{f['sha256']}  {n}\n" for n, f in sorted(m["files"].items())))


def _same_but_commit(out: pathlib.Path, m: dict[str, Any], files: dict[str, Any]) -> bool:
    """Whether ``out`` holds this bundle under another commit: its manifest
    equal to ``m`` but for ``commit``, and every file its bytes."""
    try:
        old = json.loads((out / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    if not isinstance(old, dict) or not HEX40.fullmatch(str(old.get("commit", ""))):
        return False
    if {k: v for k, v in old.items() if k != "commit"} != {k: v for k, v in m.items() if k != "commit"}:
        return False
    return all((out / n).is_file() and sha256(out / n) == f["sha256"] for n, f in files.items())


def make(env_path: pathlib.Path, ovmf: pathlib.Path, measurement: str, commit: str, root: pathlib.Path) -> pathlib.Path:
    """Write ``root/<measurement>/`` from the build's record. An OPERATOR tool (the control plane's operator publishes the bundle), not part of the customer's supported surface."""
    if not HEX96.fullmatch(measurement):
        raise BundleError(f"--measurement {measurement[:16]!r}...: 96 lowercase hex (the guests' MEASUREMENT)")
    if not HEX40.fullmatch(commit):
        raise BundleError(f"--commit {commit[:16]!r}: a 40-hex commit")
    env = read_env(env_path)
    srcs = {"vmlinuz": pathlib.Path(env["DP_KERNEL"]), "initrd.img": pathlib.Path(env["DP_INITRD"]),
            "OVMF.fd": pathlib.Path(ovmf)}
    for name, p in srcs.items():
        if not p.is_file() or p.stat().st_size == 0:
            raise BundleError(f"{name}: {p} does not exist or is empty")
    if "DEBUG_" in str(ovmf):
        raise BundleError(f"{ovmf} is a DEBUG firmware: its measurement is a lab value, never a published one")
    if sha256(srcs["initrd.img"]) != env["DP_ARCHIVE_SHA256"]:
        raise BundleError(f"{srcs['initrd.img']} is not the archive the build recorded (DP_ARCHIVE_SHA256)")
    files = {name: {"sha256": sha256(p), "size": p.stat().st_size} for name, p in sorted(srcs.items())}
    m = {"schema": SCHEMA, "measurement": measurement, "commit": commit,
         "launch": {"mode": "snp", "vcpus": VCPUS, "vcpu_type": VCPU_TYPE, "cmdline": env["DP_APPEND"],
                    "kernel_hashes": True},
         "files": files,
         "recorded": {k: env[k] for k in ("DP_ARCHIVE_SHA256", "DP_ADMIN_JWKS_SHA256", "DP_GUEST_NET",
                                          "DP_REGION", "DP_ISSUER") if env.get(k)}}
    body, sums = render(m)
    root = pathlib.Path(root)
    out = root / measurement
    if out.exists():
        same = ((out / MANIFEST).is_file() and (out / MANIFEST).read_text(encoding="utf-8") == body
                and all((out / n).is_file() and sha256(out / n) == f["sha256"] for n, f in files.items()))
        if same or _same_but_commit(out, m, files):
            # A deploy that leaves the measurement where it was (the same
            # binaries, built reproducibly from a later commit) keeps the bundle first
            # made, the one already published and recorded: its files are
            # these bytes, and its commit builds them too.
            return out
        raise BundleError(f"{out} exists and holds another bundle for the same measurement. Look at it first")
    root.mkdir(parents=True, exist_ok=True)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=".partial-", dir=root))
    try:
        for name, p in srcs.items():
            shutil.copyfile(p, tmp / name)
            if sha256(tmp / name) != files[name]["sha256"]:
                raise BundleError(f"{name} changed while it was copied")
        (tmp / MANIFEST).write_text(body, encoding="utf-8")
        (tmp / SUMS).write_text(sums, encoding="utf-8")
        for p in tmp.iterdir():
            os.chmod(p, 0o644)
        os.chmod(tmp, 0o755)
        tmp.rename(out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return out


def verify(d: pathlib.Path, pinned: str | None, tool: str = "sev-snp-measure",
           run: Callable[..., Any] = subprocess.run) -> list[str]:
    """Hold a bundle's files to its manifest, the bundle to the value you pin,
    and the manifest's measurement to sev-snp-measure's. Returns the lines to
    print; raises BundleError on the first failure."""
    d = pathlib.Path(d)
    m = load(d)
    lines = []
    for name, f in sorted(m["files"].items()):
        if not (d / name).is_file():
            raise BundleError(f"{name}: missing")
        got = sha256(d / name)
        if got != f["sha256"]:
            raise BundleError(f"{name}: SHA-256 {got}, the manifest says {f['sha256']}")
        lines.append(f"ok  {name}  {got}")
    if pinned is not None and pinned != m["measurement"]:
        raise BundleError(f"the bundle is for {m['measurement']}, you pin {pinned}: another decision plane")
    argv = measure_argv(tool, d, m["launch"])
    lines.append("run " + " ".join(argv))
    try:
        r = run(argv, capture_output=True, text=True, check=False)
    except OSError as e:
        raise BundleError(f"{tool}: {e.strerror}; pip install 'ovhcloud-occam[image]'") from None
    if r.returncode != 0:
        raise BundleError(f"sev-snp-measure failed: {r.stderr.strip()}")
    computed = r.stdout.strip().lower()
    if computed != m["measurement"]:
        raise BundleError(f"sev-snp-measure computes {computed}, the manifest says {m['measurement']}")
    lines.append(f"ok  measurement {computed} recomputed from the bundle"
                 + (" and equal to the one you pin" if pinned else ""))
    return lines


def _https_get(url: str) -> BinaryIO:
    if not url.startswith("https://"):
        raise BundleError(f"{url}: https only")
    try:
        # A redirect is followed to https only: never to http. Opened again
        # on no answer or a 502, 503 or 504.
        return retrying(lambda: open_https(url, timeout=60))
    except urllib.error.HTTPError as e:
        raise BundleError(f"{url}: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise BundleError(f"{url}: {getattr(e, 'reason', e)}") from None


def _read_bounded(src: BinaryIO, dst: BinaryIO | None, limit: int, what: str) -> tuple[bytes, str, int]:
    h, n, kept = hashlib.sha256(), 0, bytearray()
    while True:
        block = src.read(1 << 20)
        if not block:
            break
        n += len(block)
        if n > limit:
            raise BundleError(f"{what}: more than {limit} bytes")
        h.update(block)
        if dst is None:
            kept += block
        else:
            dst.write(block)
    return bytes(kept), h.hexdigest(), n


def fetch(base_url: str, measurement: str, out: pathlib.Path,
          get: Callable[[str], BinaryIO] = _https_get,
          record: dict[str, Any] | None = None) -> pathlib.Path:
    """Download ``<base_url>/<measurement>/`` into ``out/<measurement>``, each
    file held to the manifest's digest and size as it arrives. The manifest
    must be for ``measurement``. With ``record`` (the control plane's, from
    :func:`discover`), the downloaded ``manifest.json`` must also be the bytes
    it recorded: their SHA-256 its ``manifest_sha256`` and their content its
    ``manifest``, so that a bucket's manifest changed after the publication
    was recorded is refused before any other file is read. Then run
    :func:`verify` on the result."""
    if not HEX96.fullmatch(measurement):
        raise BundleError(f"--measurement {measurement[:16]!r}...: 96 lowercase hex")
    base = base_url.rstrip("/") + "/" + measurement + "/"
    with get(base + MANIFEST) as r:
        raw, _, _ = _read_bounded(r, None, MAX_MANIFEST, MANIFEST)
    try:
        m = json.loads(raw)
    except ValueError as e:
        raise BundleError(f"{base}{MANIFEST}: {e}") from None
    problem = manifest_problem(m)
    if problem:
        raise BundleError(f"{base}{MANIFEST}: {problem}")
    if m["measurement"] != measurement:
        raise BundleError(f"{base}{MANIFEST} is for {m['measurement']}, not {measurement}")
    if record is not None:
        got = hashlib.sha256(raw).hexdigest()
        if got != record.get("manifest_sha256") or m != record.get("manifest"):
            raise BundleError(f"{base}{MANIFEST}: SHA-256 {got}, not the manifest the control plane recorded "
                              f"({record.get('manifest_sha256')}): the bucket's copy changed after its publication "
                              "was recorded")
    out = pathlib.Path(out)
    dest = out / measurement
    if dest.exists():
        raise BundleError(f"{dest} exists: give another --out")
    out.mkdir(parents=True, exist_ok=True)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=".partial-", dir=out))
    try:
        for name, f in sorted(m["files"].items()):
            with get(base + name) as r, open(tmp / name, "wb") as w:
                _, digest, n = _read_bounded(r, w, f["size"], name)
            if n != f["size"] or digest != f["sha256"]:
                raise BundleError(f"{base}{name}: {n} bytes, SHA-256 {digest}; the manifest says "
                                  f"{f['size']} bytes, {f['sha256']}")
        body, sums = render(m)
        (tmp / MANIFEST).write_text(body, encoding="utf-8")
        (tmp / SUMS).write_text(sums, encoding="utf-8")
        tmp.rename(dest)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return dest


def _get_json(url: str, get: Callable[[str], BinaryIO]) -> Any:
    with get(url) as r:
        raw, _, _ = _read_bounded(r, None, MAX_MANIFEST + 16 * 1024, url)
    try:
        return json.loads(raw)
    except ValueError as e:
        raise BundleError(f"{url}: {e}") from None


def discover(cp: str, measurement: str | None = None,
             get: Callable[[str], BinaryIO] = _https_get) -> dict[str, Any]:
    """The control plane's record of a decision plane's bundle
    (``GET /.well-known/decision-plane-bundle[?measurement=]``): the one in
    service when ``measurement`` is None. Returns the record, its ``url``
    checked to be https and to end ``/<measurement>/``, and its manifest
    held to :func:`manifest_problem`. That the bytes there recompute the
    measurement is :func:`verify`'s, never the record's."""
    if measurement is not None and not HEX96.fullmatch(measurement):
        raise BundleError(f"--measurement {measurement[:16]!r}...: 96 lowercase hex")
    url = cp.rstrip("/") + WELL_KNOWN + (f"?measurement={measurement}" if measurement else "")
    rec = _get_json(url, get)
    if not isinstance(rec, dict):
        raise BundleError(f"{url}: not a record")
    m, base = rec.get("measurement"), rec.get("url")
    if not isinstance(m, str) or not HEX96.fullmatch(m):
        raise BundleError(f"{url}: the record names no 96-hex measurement")
    if measurement is not None and m != measurement:
        raise BundleError(f"{url} answered the record of {m}, not {measurement}")
    if not isinstance(base, str) or not base.startswith("https://") or not base.endswith(f"/{m}/"):
        raise BundleError(f"{url}: the record's url {base!r} is not https://.../{m}/")
    problem = manifest_problem(rec.get("manifest"))
    if problem:
        raise BundleError(f"{url}: the recorded manifest: {problem}")
    if rec["manifest"]["measurement"] != m:
        raise BundleError(f"{url}: the recorded manifest is for {rec['manifest']['measurement']}, not {m}")
    return rec


def base_of(record: dict[str, Any]) -> str:
    """The bucket's base URL of a record: its ``url`` without ``/<measurement>/``."""
    return record["url"][: -len(record["measurement"]) - 2]


def record_body(d: pathlib.Path, url: str) -> tuple[str, dict[str, Any]]:
    """``(measurement, body)`` of ``PUT /api/v1/decision-plane/bundles/{measurement}``
    for the bundle directory ``d`` published at ``url``: the manifest's bytes
    as written, read back from ``d``."""
    m = load(d)
    if not url.startswith("https://") or not url.endswith(f"/{m['measurement']}/"):
        raise BundleError(f"{url}: https, ending /{m['measurement']}/")
    return m["measurement"], {"manifest_json": (pathlib.Path(d) / MANIFEST).read_text(encoding="utf-8"),
                              "url": url}


_TOOL_HELP = ("the sev-snp-measure to run (default: the one beside this Python, else on PATH; "
              "pip install 'ovhcloud-occam[image]')")


#: What ``occam-dp-bundle --help`` says first.
DESCRIPTION = ("The decision plane's launch bundle: fetch it, verify each file, and recompute the decision-plane "
               "measurement a Relying Party pins with sev-snp-measure (needs the image extra).")


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-dp-bundle", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download a published bundle and verify it")
    where = f.add_mutually_exclusive_group(required=True)
    where.add_argument("--cp", help="the control plane, https://<domain>: its record says where the bundle is")
    where.add_argument("--base-url", help="the bucket's https:// address oCCAM publishes")
    f.add_argument("--measurement", help="the decision-plane measurement you pin (required with --base-url)")
    f.add_argument("--out", required=True, help="the directory the bundle is written under, as OUT/<measurement>")
    f.add_argument("--sev-snp-measure", default=None, help=_TOOL_HELP)
    v = sub.add_parser("verify", help="verify a bundle directory")
    v.add_argument("dir", help="a bundle directory (manifest.json and the files it names)")
    v.add_argument("--measurement", help="the value you pin: the bundle must be for it")
    v.add_argument("--sev-snp-measure", default=None, help=_TOOL_HELP)
    c = sub.add_parser("command", help="print the sev-snp-measure command alone")
    c.add_argument("dir", help="a bundle directory (manifest.json and the files it names)")
    c.add_argument("--sev-snp-measure", default=None,
                   help="the tool the printed command names (default: sev-snp-measure)")
    return _cli.finish(ap, "occam-dp-bundle", description=DESCRIPTION)


def default_measure_tool() -> str:
    """Where ``sev-snp-measure`` is, when none is named.

    Beside the running interpreter first: ``pip install`` in a venv puts it
    in the venv's ``bin`` (``Scripts`` on Windows), which a venv started by
    its full path, without being activated, does not put on ``PATH``.
    Then ``PATH``, then the bare name.
    """
    here = pathlib.Path(sys.executable).parent
    for name in ("sev-snp-measure", "sev-snp-measure.exe"):
        candidate = here / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which("sev-snp-measure") or "sev-snp-measure"


@_cli.interruptible
def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    tool = getattr(a, "sev_snp_measure", None) or default_measure_tool()
    try:
        if a.cmd == "fetch":
            if a.base_url and not a.measurement:
                raise BundleError("--base-url needs --measurement, the value you pin")
            base, measurement, rec = a.base_url, a.measurement, None
            if a.cp:
                rec = discover(a.cp, a.measurement, get=_https_get)
                base, measurement = base_of(rec), rec["measurement"]
                print(f"the control plane records {rec['url']} for {measurement} (in service: "
                      f"{rec.get('in_service')})")
                if not a.measurement:
                    print("WARNING: no --measurement: the bundle is verified against the value the control plane "
                          "names, which proves only that it is self-consistent. Pin your own value")
            d = fetch(base, measurement, pathlib.Path(a.out), get=_https_get, record=rec)
            print(f"fetched {d}")
            for line in verify(d, measurement, tool):
                print(line)
        elif a.cmd == "verify":
            for line in verify(pathlib.Path(a.dir), a.measurement, tool):
                print(line)
        else:
            d = pathlib.Path(a.dir)
            # The bare name unless one was given: the command is for any machine.
            print(" ".join(measure_argv(a.sev_snp_measure or "sev-snp-measure", d, load(d)["launch"])))
    except BundleError as e:
        print(f"occam-dp-bundle: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
