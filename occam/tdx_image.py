"""The image inputs of a TDX TD measurement, computed on the customer's side.

``POST /enclaves/mrenclaves/compute?tee_type=TDX`` computes a TD measurement
from the firmware it is sent and from digests of everything else, so the
kernel and the initrd never leave the customer's machine:

- **the kernel's Authenticode SHA-384** (:func:`authenticode_sha384`): what
  the firmware extends into RTMR1 when it starts the kernel's EFI stub. Of
  the kernel file **as given** to QEMU's ``-kernel``: Ubuntu's QEMU 10.1 does
  not patch a TD kernel's setup header;
- **the initrd's SHA-384** (:func:`initrd_sha384`), which the Linux EFI stub
  extends into RTMR2;
- **the three ACPI blobs' SHA-384** (:func:`acpi_digests`): ``table-loader.bin``,
  ``rsdp.bin`` and ``acpi-tables.bin``, written on the TDX host by the
  operator's ACPI tables tool, from the distribution's own QEMU at
  the TDX host's version. RTMR0 measures them, and they depend on that QEMU
  build, the vCPUs, the memory and every device, so they come from the host
  that launches the TD.

Standard library only: the service's reference measurement tool loads this
file by path on a TDX host that has no ``cryptography``. That tool is the
reference these
functions come from; it reproduces a TD's measurement from its artefacts.

**The image file** (:func:`image_inputs`, :func:`write_image_file`,
:func:`read_image_file`): the machine that builds a TD image is
rarely the one that holds the tenant's credentials. Run this file there::

    python3 occam/tdx_image.py --kernel vmlinuz --initrd initrd.img \
        --cmdline '…' --memory 8G --acpi-dir acpi/ --ovmf OVMF.fd --out tdx-image.json

and carry ``tdx-image.json`` - a few hundred bytes of digests, no secret -
to where ``OccamClient.compute_measurement(..., tee_type="TDX",
image="tdx-image.json")`` (or ``onboard_tenant.py --tdx-image``) sends it.
The firmware still goes as the body: get the same file there (the
distribution's package; the image file records its SHA-256 and the client
refuses a different one).
"""

from __future__ import annotations

import hashlib
import os
import pathlib
import struct

__all__ = [
    "ACPI_FILES",
    "IMAGE_FILE_VERSION",
    "acpi_digests",
    "authenticode_sha384",
    "image_inputs",
    "initrd_sha384",
    "kernel_authenticode_sha384",
    "read_image_file",
    "write_image_file",
]

#: The format of the file :func:`write_image_file` writes.
IMAGE_FILE_VERSION = 1

#: The blob files ``tdx-acpi-tables.sh`` writes, keyed by the query parameter
#: of ``/compute`` that carries each digest, in the order RTMR0 measures them.
ACPI_FILES = {
    "acpi_table_loader_sha384": "table-loader.bin",
    "acpi_rsdp_sha384": "rsdp.bin",
    "acpi_tables_sha384": "acpi-tables.bin",
}


def _read(data: bytes | str | os.PathLike[str]) -> bytes:
    if isinstance(data, (bytes, bytearray)):
        return bytes(data)
    return pathlib.Path(data).read_bytes()


def authenticode_sha384(pe: bytes) -> bytes:
    """Authenticode digest of a PE image: everything but the checksum, the
    certificate table entry and the certificates, sections in file order,
    padded to 8 bytes (as edk2's DxeTpm2MeasureBootLib hashes it).

    **Reproduced on hardware for signed kernels only** (a certificate table at
    the end of the file, the file a multiple of 8 bytes long), the kernels a
    TD of the tested distributions boots. Two cases are not, and may give a
    digest the firmware never extends, so a TD measurement the TD does not
    reproduce (its enrolment then refused, never accepted):

    - an image with no certificate table and data after its last section:
      edk2's ``MeasurePeImageAndExtend`` (``OvmfPkg/Tcg/TdTcg2Dxe/
      MeasureBootPeCoff.c``) hashes ``ImageSize - CertSize - SumOfBytesHashed``
      trailing bytes whenever ``ImageSize > SumOfBytesHashed``, ``CertSize``
      0 without a security directory; this function hashes trailing data
      only when a certificate table is named;
    - a file whose length is not a multiple of 8: that function appends no
      padding, so the zeros added here hold only if the loader hands the
      firmware a buffer padded so, which no TD of ours has shown.

    Both are left as they are until a TD measures such a kernel: changing
    them unobserved would move the digest of kernels nobody has booted."""
    if len(pe) < 0x40:
        raise ValueError("not a PE image (too short)")
    lfanew = struct.unpack_from("<I", pe, 0x3C)[0]
    if pe[lfanew:lfanew + 4] != b"PE\0\0":
        raise ValueError("not a PE image (no EFI stub?)")
    coff = lfanew + 4
    nsec, = struct.unpack_from("<H", pe, coff + 2)
    opt_size, = struct.unpack_from("<H", pe, coff + 16)
    opt = coff + 20
    plus = struct.unpack_from("<H", pe, opt)[0] == 0x20B
    checksum = opt + 64
    cert_dir = opt + (112 if plus else 96) + 4 * 8
    headers, = struct.unpack_from("<I", pe, opt + 60)
    h = hashlib.sha384()
    h.update(pe[:checksum])
    h.update(pe[checksum + 4:cert_dir])
    h.update(pe[cert_dir + 8:headers])
    hashed = headers
    secs = []
    for i in range(nsec):
        so = opt + opt_size + 40 * i
        size, ptr = struct.unpack_from("<II", pe, so + 16)
        if size:
            secs.append((ptr, size))
    for ptr, size in sorted(secs):
        h.update(pe[ptr:ptr + size])
        hashed += size
    cert_addr, cert_size = struct.unpack_from("<II", pe, cert_dir)
    if cert_addr and cert_size and len(pe) > hashed:
        trailing = len(pe) - hashed
        if trailing > cert_size:
            h.update(pe[hashed:hashed + trailing - cert_size])
    if len(pe) % 8:
        h.update(bytes(8 - len(pe) % 8))
    return h.digest()


def kernel_authenticode_sha384(kernel: bytes | str | os.PathLike[str]) -> str:
    """The ``kernel_authenticode_sha384`` parameter, hex, of a kernel file or its bytes."""
    return authenticode_sha384(_read(kernel)).hex()


def initrd_sha384(initrd: bytes | str | os.PathLike[str]) -> str:
    """The ``initrd_sha384`` parameter, hex, of an initrd file or its bytes."""
    if isinstance(initrd, (bytes, bytearray)):
        return hashlib.sha384(initrd).hexdigest()
    h = hashlib.sha384()
    with open(initrd, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def acpi_digests(acpi_dir: str | os.PathLike[str]) -> dict[str, str]:
    """The three ACPI query parameters, hex, from the directory
    ``tdx-acpi-tables.sh --out`` wrote. A missing or empty blob is refused:
    QEMU wrote nothing for it and its digest would describe no TD."""
    d = pathlib.Path(acpi_dir)
    out = {}
    for param, name in ACPI_FILES.items():
        f = d / name
        if not f.is_file() or f.stat().st_size == 0:
            raise ValueError(f"{f}: missing or empty - ask the operator of the TDX host for the ACPI tables of "
                             f"this TD shape (three files, generated on that host), and put them in {d}")
        out[param] = hashlib.sha384(f.read_bytes()).hexdigest()
    return out


_HEX96 = ("kernel_authenticode_sha384", "initrd_sha384", *ACPI_FILES)  # gitleaks:allow (field names)


def _root_hash(value) -> str:
    if not isinstance(value, str) or len(value) != 64 or any(c not in "0123456789abcdef" for c in value):
        raise ValueError("root_hash must be 64 lower-case hexadecimal characters")
    return value


def image_inputs(*, kernel, initrd, acpi_dir, cmdline: str, memory: str, ovmf=None, root_hash=None) -> dict:
    """Everything ``/compute?tee_type=TDX`` takes but the firmware, as a dict
    of its query parameters, plus the firmware's SHA-256 when ``ovmf`` is
    given (to check, where the request is sent, that the same file goes).

    ``root_hash``: the dm-verity root hash the command line
    names as its one ``roothash=`` token; the service checks the token and
    records it, so a policy with ``require_measured_root`` can pass the TD."""
    out = {
        "version": IMAGE_FILE_VERSION,
        "memory": memory,
        "cmdline": cmdline,
        "kernel_authenticode_sha384": kernel_authenticode_sha384(kernel),
        "initrd_sha384": initrd_sha384(initrd),
        **acpi_digests(acpi_dir),
    }
    if ovmf is not None:
        out["ovmf_sha256"] = hashlib.sha256(_read(ovmf)).hexdigest()
    if root_hash is not None:
        out["root_hash"] = _root_hash(root_hash.strip().lower())
    return out


def write_image_file(path, inputs: dict) -> None:
    import json
    pathlib.Path(path).write_text(json.dumps(inputs, indent=2) + "\n", encoding="utf-8")


def read_image_file(path) -> dict:
    """The image file, checked: version, the six digests as 96 lower-case hex,
    a non-empty command line, a memory with its unit. Refused otherwise, with
    the field - the service would refuse it too, but later and remotely."""
    import json
    d = json.loads(pathlib.Path(path).read_text(encoding="utf-8"))
    if not isinstance(d, dict) or d.get("version") != IMAGE_FILE_VERSION:
        raise ValueError(f"{path}: not a TDX image file version {IMAGE_FILE_VERSION}")
    for k in _HEX96:
        v = d.get(k)
        if not isinstance(v, str) or len(v) != 96 or any(c not in "0123456789abcdef" for c in v):
            raise ValueError(f"{path}: {k} must be 96 lower-case hexadecimal characters")
    if not isinstance(d.get("cmdline"), str) or not d["cmdline"]:
        raise ValueError(f"{path}: cmdline missing or empty")
    m = d.get("memory")
    if not isinstance(m, str) or len(m) < 2 or m[-1] not in "KMGT" or not m[:-1].isdigit():
        raise ValueError(f"{path}: memory must be QEMU's -m with its unit, e.g. 8G")
    o = d.get("ovmf_sha256")
    if o is not None and (not isinstance(o, str) or len(o) != 64):
        raise ValueError(f"{path}: ovmf_sha256 must be 64 hexadecimal characters")
    if d.get("root_hash") is not None:
        try:
            _root_hash(d["root_hash"])
        except ValueError as e:
            raise ValueError(f"{path}: {e}") from None
    return d


def _main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Write the image file of a TDX TD (digests only, no secret).")
    ap.add_argument("--kernel", required=True)
    ap.add_argument("--initrd", required=True)
    ap.add_argument("--acpi-dir", required=True)
    ap.add_argument("--cmdline", required=True, help="exactly the -append string")
    ap.add_argument("--memory", required=True, help="QEMU's -m, with its unit (8G)")
    ap.add_argument("--ovmf", help="records the firmware's SHA-256, checked where the request is sent")
    ap.add_argument("--root-hash", help="the dm-verity root hash the command line names as roothash=<hex>")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    inputs = image_inputs(kernel=a.kernel, initrd=a.initrd, acpi_dir=a.acpi_dir, cmdline=a.cmdline,
                          memory=a.memory, ovmf=a.ovmf, root_hash=a.root_hash)
    write_image_file(a.out, inputs)
    read_image_file(a.out)
    for k, v in inputs.items():
        print(f"{k:28} {v}")
    print(f"written {a.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main())
