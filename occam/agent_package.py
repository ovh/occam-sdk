"""``occam-agent``: the agent package the control plane serves, fetched and verified.

The agent binary goes inside a cVM's measurement, so it must be the one the
operator signed. :func:`fetch` downloads, from ``https://<domain>/agent/``:

1. ``latest`` (the version), unless you name one;
2. ``signing-key.pem``, and refuses it unless its SHA-256 is the fingerprint
   the operator gave you out of band (the deployment prints it, the dashboard
   shows it): a key fetched from the server it vouches for proves nothing on
   its own;
3. ``<version>/CHECKSUMS.txt`` and ``CHECKSUMS.sig``, and verifies the
   signature (ECDSA P-256 over SHA-256, DER) with that key;
4. ``<version>/occam-agent_<version>_<arch>.deb``, and requires its SHA-256
   to be the one ``CHECKSUMS.txt`` lists for it, exactly once;
5. then takes ``./usr/bin/occam-agent`` out of the package's data archive.

These are the checks the agent installer the control plane serves makes
before it installs anything. Nothing is written until every check holds.

    occam-agent fetch --cp https://<domain> --signing-key-sha256 <64 hex> --out occam-agent
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import io
import lzma
import os
import re
import shutil
import ssl
import subprocess
import sys
import tarfile
import urllib.parse
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import _cli, _https
from .errors import OccamError, VerificationError

__all__ = ["AgentPackage", "PackageError", "binary_from_deb", "checksum_of", "fetch", "main"]

#: The path of the agent binary inside the package.
BINARY_IN_PACKAGE = "usr/bin/occam-agent"
#: A version as the control plane serves it: MAJOR.MINOR.PATCH[-pre][+build].
VERSION = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
                     r"(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$")
#: The package is at most this large; the agent binary is a few tens of MB.
MAX_PACKAGE_BYTES = 256 * 1024 * 1024
_TIMEOUT = 60.0


class PackageError(OccamError):
    """The package could not be fetched or read (not a verification failure)."""


@dataclass(frozen=True)
class AgentPackage:
    """What :func:`fetch` obtained and verified."""

    version: str
    deb: bytes
    deb_sha256: str
    binary: bytes
    binary_sha256: str
    signing_key_sha256: str


def checksum_of(checksums: str, filename: str) -> str | None:
    """The SHA-256 ``CHECKSUMS.txt`` lists for ``filename``: lines ``<64 hex>
    [*]<name>``; ``None`` unless exactly one line names it."""
    found = []
    for line in checksums.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        digest, name = parts
        if name.startswith("*"):
            name = name[1:]
        if name == filename and re.fullmatch(r"[0-9a-f]{64}", digest):
            found.append(digest)
    return found[0] if len(found) == 1 else None


def _ar_members(deb: bytes) -> dict[str, bytes]:
    if not deb.startswith(b"!<arch>\n"):
        raise PackageError("not a Debian package (no ar header)")
    out: dict[str, bytes] = {}
    pos = 8
    while pos + 60 <= len(deb):
        header = deb[pos:pos + 60]
        name = header[:16].decode("ascii", "replace").strip().rstrip("/")
        try:
            size = int(header[48:58].decode("ascii").strip())
        except ValueError as exc:
            raise PackageError("a malformed ar member header in the package") from exc
        start = pos + 60
        out[name] = deb[start:start + size]
        pos = start + size + (size % 2)
    return out


def _decompress(name: str, data: bytes) -> bytes:
    if name.endswith(".xz"):
        return lzma.decompress(data)
    if name.endswith(".gz") or name.endswith(".bz2") or name == "data.tar":
        return data  # tarfile opens these itself
    if name.endswith(".zst"):
        try:  # Python 3.14 and later
            from compression import zstd  # type: ignore[import-not-found]

            return zstd.decompress(data)
        except ImportError:
            pass
        tool = shutil.which("zstd")
        if not tool:
            raise PackageError("the package's data is zstd-compressed: install zstd (or use Python 3.14+)")
        done = subprocess.run([tool, "-d", "-c"], input=data, capture_output=True, check=False)  # noqa: S603
        if done.returncode:
            raise PackageError(f"zstd could not decompress the package's data: {done.stderr.decode(errors='replace')}")
        return done.stdout
    raise PackageError(f"unknown data archive {name!r} in the package")


def binary_from_deb(deb: bytes, path: str = BINARY_IN_PACKAGE) -> bytes:
    """The bytes of ``path`` inside a ``.deb``'s data archive."""
    members = _ar_members(deb)
    data_name = next((n for n in members if n.startswith("data.tar")), None)
    if data_name is None:
        raise PackageError("the package has no data archive")
    raw = _decompress(data_name, members[data_name])
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tar:
        for member in tar.getmembers():
            if member.name.lstrip("./") == path and member.isfile():
                f = tar.extractfile(member)
                if f is not None:
                    return f.read()
    raise PackageError(f"{path} is not in the package")


def _get(url: str, *, context: ssl.SSLContext | None, limit: int) -> bytes:
    try:
        status, body = _https.fetch_retrying(url, timeout=_TIMEOUT, limit=limit, context=context)
    except OSError as exc:
        raise PackageError(f"{url}: unreachable: {exc}") from exc
    if status != 200:
        raise PackageError(f"{url}: answered {status}")
    return body


def fetch(cp: str, signing_key_sha256: str, *, version: str = "latest", arch: str = "amd64",
          ca_cert: str | os.PathLike[str] | None = None) -> AgentPackage:
    """Download the agent package from ``cp`` and verify it; see the module.

    :raises VerificationError: the signing key is not the pinned one, the
        signature does not verify, or the package is not the one signed.
    :raises PackageError: a download failed or the package cannot be read.
    """
    pinned = signing_key_sha256.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", pinned):
        raise ValueError("--signing-key-sha256 is the 64-hex SHA-256 of the signing key your operator gave you")
    if not re.fullmatch(r"[a-z0-9]+", arch):
        raise ValueError(f"unknown architecture {arch!r}")
    base = cp.rstrip("/") + "/agent"
    _https.check_url(base)
    context = None
    if ca_cert is not None:
        try:
            context = ssl.create_default_context(cafile=os.fspath(ca_cert))
        except OSError as exc:  # ssl.SSLError included: a missing file or no PEM certificate in it
            raise ValueError(f"--ca-cert {os.fspath(ca_cert)}: not a readable PEM CA certificate ({exc})") from exc

    if version == "latest":
        version = _get(base + "/latest", context=context, limit=256).decode("ascii", "replace").strip()
    if not VERSION.match(version):
        raise PackageError(f"agent version {version!r} is not MAJOR.MINOR.PATCH[-prerelease][+build]")
    quoted = urllib.parse.quote(version, safe="")

    key_pem = _get(base + "/signing-key.pem", context=context, limit=64 * 1024)
    served = hashlib.sha256(key_pem).hexdigest()
    if not hmac.compare_digest(served, pinned):
        raise VerificationError(f"the control plane served a signing key whose SHA-256 is {served}, not the one "
                                f"you pinned ({pinned}): nothing was written")
    try:
        key = serialization.load_pem_public_key(key_pem)
    except ValueError as exc:
        raise VerificationError(f"the signing key does not read as a public key: {exc}") from exc
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise VerificationError("the signing key is not an ECDSA P-256 key")

    checksums = _get(f"{base}/{quoted}/CHECKSUMS.txt", context=context, limit=1024 * 1024)
    signature = _get(f"{base}/{quoted}/CHECKSUMS.sig", context=context, limit=1024)
    try:
        key.verify(signature, checksums, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature as exc:
        raise VerificationError("CHECKSUMS.txt's signature does not verify with the pinned key") from exc

    filename = f"occam-agent_{version}_{arch}.deb"
    expected = checksum_of(checksums.decode("utf-8", "replace"), filename)
    if expected is None:
        raise VerificationError(f"{filename} is not listed exactly once in the signed CHECKSUMS.txt")
    deb = _get(f"{base}/{quoted}/{filename}", context=context, limit=MAX_PACKAGE_BYTES)
    actual = hashlib.sha256(deb).hexdigest()
    if not hmac.compare_digest(actual, expected):
        raise VerificationError(f"{filename}'s SHA-256 is {actual}; the signed CHECKSUMS.txt says {expected}")
    binary = binary_from_deb(deb)
    return AgentPackage(version=version, deb=deb, deb_sha256=actual, binary=binary,
                        binary_sha256=hashlib.sha256(binary).hexdigest(), signing_key_sha256=served)


def _write(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-agent")
    sub = ap.add_subparsers(dest="command", required=True)
    f = sub.add_parser("fetch", help="download the agent package the control plane serves, verify it against "
                                     "the signing key's fingerprint, and write the agent binary")
    _cli.cp_option(f, required=True)
    f.add_argument("--signing-key-sha256", required=True, metavar="HEX",
                   help="the SHA-256 of the agent signing key, as your operator gave it to you (out of band)")
    f.add_argument("--out", required=True, help="where to write the agent binary (must not exist)")
    f.add_argument("--agent-version", default="latest",
                   help="the version to fetch (default: the one the control plane names as latest)")
    f.add_argument("--arch", default="amd64", help="the package architecture (default: %(default)s)")
    f.add_argument("--deb-out", help="also write the verified .deb here (must not exist)")
    f.add_argument("--ca-cert", help="the control plane's CA certificate, if a private CA issued its TLS certificate")
    return _cli.finish(ap, "occam-agent", description=(
        "The agent package the control plane serves: fetched, its signature verified against the signing key's "
        "fingerprint your operator gave you, and the agent binary written for occam-image build."))


@_cli.interruptible
def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    _cli.say_env_defaults(a)
    for path in filter(None, (a.out, a.deb_out)):
        if Path(path).exists():
            print(f"occam-agent: {path} exists; nothing was written", file=sys.stderr)
            return 2
    try:
        pkg = fetch(a.cp, a.signing_key_sha256, version=a.agent_version, arch=a.arch, ca_cert=a.ca_cert)
    except ValueError as exc:
        print(f"occam-agent: {exc}", file=sys.stderr)
        return 2
    except VerificationError as exc:
        print(f"occam-agent: REFUSED: {exc}", file=sys.stderr)
        return 1
    except PackageError as exc:
        print(f"occam-agent: {exc}", file=sys.stderr)
        return 1
    _write(a.out, pkg.binary, 0o755)
    if a.deb_out:
        _write(a.deb_out, pkg.deb, 0o644)
    print(f"signing key  the pinned one ({pkg.signing_key_sha256})")
    print(f"package      occam-agent {pkg.version}, sha256 {pkg.deb_sha256}, listed in the signed CHECKSUMS.txt")
    print(f"agent        {a.out}, sha256 {pkg.binary_sha256}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
