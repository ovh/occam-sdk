"""The expected TD measurement of an occam-image TDX image, in the builder.

Status: **written 2026-10-03 on the workstation; never run in the builder.**
Held by test_build_pure.py to the lab TD of the TDX lab host (fd2a46e0…daf0f3 from
its parts, the vector control-plane/api-gw/src/rest/mrenclaves/tdx.rs and the
SDK carry) and, function by function, to tools/tdx-measure.py.

A copy, not an import, of the pure functions of tools/tdx-measure.py that a
measured direct boot from an empty variable store needs: that tool loads its
siblings by repository path, which the builder container does not have. It is
a port of a *fact about* QEMU, edk2 and Linux (CLAUDE.md, "the corollary"):
one right answer, so the tests compare it with the tool on the same inputs,
and any change to tools/tdx-measure.py has to land here too.

- MRTD, the TD HOB and CFV digests from the firmware (--ovmf);
- RTMR0: TD HOB, CFV, the five empty Secure Boot variables, a separator, the
  three ACPI blobs' SHA-384 (the profile's `tdx.acpi`, written on the TDX
  host by deployment/tdx/tdx-acpi-tables.sh), BootOrder and Boot0000 (UiApp) -
  `fresh_store_options`: the image carries no ESP, so the firmware finds no
  NvVars to restore (nor on the enrolment credential's drive, a tar of one
  file or zeros, which no FAT, MBR or GPT reader accepts - 2026-10-06);
- RTMR1: the kernel's Authenticode SHA-384, the file as given (QEMU does not
  patch a TD's setup header, measured 2026-10-02), then four fixed events;
- RTMR2: the command line + " initrd=initrd" in UTF-16LE with its NUL, then
  the initrd's SHA-384;
- the TD measurement, SHA-384("occam/tdx-td/v1\\0" ‖ MRTD ‖ RTMR0..2), by the
  SDK's tdx_measurement (copied into the container beside this file);
- IMAGE_DEVICES and image_launch_problem (2026-10-06): the device list an
  image's TD is launched with, which a profile's ACPI digests must have been
  generated for (the builder and the SDK refuse another). Written on the
  workstation, not run in the builder.

Standard library only.
"""
from __future__ import annotations

import hashlib
import struct

PAGE = 0x1000
MR_EXTEND_CHUNK = 0x100
ATTR_MR_EXTEND = 0x1
ATTR_PAGE_AUG = 0x2
SEC_CFV, SEC_TD_HOB, SEC_TEMP_MEM = 1, 2, 3
TDX_METADATA_OFFSET_GUID = "e47a6535-984a-4798-865e-4685a7bf8ec2"
TABLE_FOOTER_GUID = "96b582de-1fb2-45f7-baea-a366c55a082d"
EFI_GLOBAL = "8be4df61-93ca-11d2-aa0d-00e098032b8c"
EFI_IMAGE_SECURITY_DB = "d719b2cb-3d3a-4596-a3bc-dad00e67656f"


def sha384(b: bytes) -> bytes:
    return hashlib.sha384(b).digest()


def extend(log: list[bytes]) -> bytes:
    r = bytes(48)
    for d in log:
        r = sha384(r + d)
    return r


def guid_bytes(s: str) -> bytes:
    a = s.split("-")
    return (bytes.fromhex(a[0])[::-1] + bytes.fromhex(a[1])[::-1] + bytes.fromhex(a[2])[::-1]
            + bytes.fromhex(a[3]) + bytes.fromhex(a[4]))


OVMF_FV = guid_bytes("7cb8bdc9-f8eb-4f34-aaea-3ee4af6516a1")
UIAPP = guid_bytes("462caa21-7614-4503-836e-8ab6f4662331")
END = bytes.fromhex("7fff0400")


def tdvf_sections(fw: bytes) -> list[dict]:
    """The TDVF metadata sections, found through the OVMF GUIDed table."""
    end = len(fw) - 32
    if fw[end - 16:end] != guid_bytes(TABLE_FOOTER_GUID):
        raise ValueError("no OVMF GUIDed table footer: not an OVMF image")
    tlen = struct.unpack_from("<H", fw, end - 18)[0]
    table = fw[end - 18 - tlen:end - 18]
    off, data = len(table), None
    while off >= 18:
        g = table[off - 16:off]
        elen = struct.unpack_from("<H", table, off - 18)[0]
        if elen == 0 or elen > off:
            raise ValueError("malformed OVMF GUIDed table")
        if g == guid_bytes(TDX_METADATA_OFFSET_GUID):
            data = table[off - elen:off - 18]
            break
        off -= elen
    if data is None:
        raise ValueError("this OVMF carries no TDX metadata: not a TDVF")
    meta = len(fw) - struct.unpack_from("<I", data, len(data) - 4)[0]
    if fw[meta:meta + 4] != b"TDVF":
        raise ValueError("TDX metadata does not start with TDVF")
    version, count = struct.unpack_from("<II", fw, meta + 8)
    if version != 1:
        raise ValueError(f"TDVF metadata version {version}")
    out = []
    for i in range(count):
        o, raw, addr, msize, typ, attr = struct.unpack_from("<IIQQII", fw, meta + 16 + 32 * i)
        out.append({"data_offset": o, "raw_size": raw, "address": addr, "memory_size": msize,
                    "type": typ, "attributes": attr})
    return out


def mrtd(fw: bytes) -> bytes:
    h = hashlib.sha384()
    for s in tdvf_sections(fw):
        for page in range(s["memory_size"] // PAGE):
            gpa = s["address"] + page * PAGE
            if not s["attributes"] & ATTR_PAGE_AUG:
                h.update(b"MEM.PAGE.ADD".ljust(16, b"\0") + gpa.to_bytes(8, "little") + bytes(104))
            if s["attributes"] & ATTR_MR_EXTEND:
                for c in range(PAGE // MR_EXTEND_CHUNK):
                    g = gpa + c * MR_EXTEND_CHUNK
                    h.update(b"MR.EXTEND".ljust(16, b"\0") + g.to_bytes(8, "little") + bytes(104))
                    o = s["data_offset"] + page * PAGE + c * MR_EXTEND_CHUNK
                    h.update(fw[o:o + MR_EXTEND_CHUNK])
    return h.digest()


def cfv_digest(fw: bytes) -> bytes:
    for s in tdvf_sections(fw):
        if s["type"] == SEC_CFV:
            return sha384(fw[s["data_offset"]:s["data_offset"] + s["raw_size"]])
    raise ValueError("no CFV section")


def td_hob_digest(fw: bytes, memory: int) -> bytes:
    """The TD HOB QEMU builds for this memory size (hw/i386/tdvf-hob.c)."""
    ranges = [[False, 0, memory]]
    hob_base = 0x809000

    def accept(start: int, end: int) -> None:
        nonlocal ranges
        new = []
        for acc, a, b in ranges:
            if acc or b <= start or a >= end:
                new.append([acc, a, b])
            else:
                if a < start:
                    new.append([False, a, start])
                if b > end:
                    new.append([False, end, b])
        new.append([True, start, end])
        ranges = sorted(new, key=lambda r: r[1])

    for s in tdvf_sections(fw):
        if s["type"] in (SEC_TD_HOB, SEC_TEMP_MEM):
            accept(s["address"], s["address"] + s["memory_size"])
        if s["type"] == SEC_TD_HOB:
            hob_base = s["address"]
    hob = bytearray(b"\x01\x00" + (56).to_bytes(2, "little") + bytes(4) + (9).to_bytes(4, "little") + bytes(44))

    def resource(rtype: int, start: int, length: int) -> None:
        hob.extend(b"\x03\x00" + (48).to_bytes(2, "little") + bytes(4) + bytes(16) + bytes([rtype]) + bytes(3)
                   + (7).to_bytes(4, "little") + start.to_bytes(8, "little") + length.to_bytes(8, "little"))

    *head, last = ranges
    for acc, a, b in head:
        resource(0x00 if acc else 0x07, a, b - a)
    if memory >= 0xB0000000:
        resource(0x07, last[1], 0x80000000 - last[1])
        resource(0x07, 0x100000000, last[2] - 0x80000000)
    else:
        resource(0x07, last[1], last[2] - last[1])
    hob[48:56] = (hob_base + len(hob) + 8).to_bytes(8, "little")
    return sha384(bytes(hob))


def efi_variable_event(guid: str, name: str, data: bytes = b"") -> bytes:
    n = name.encode("utf-16-le")
    return (guid_bytes(guid) + (len(name)).to_bytes(8, "little") + len(data).to_bytes(8, "little")
            + n + data)


def load_option(attributes: int, description: str, path: bytes, optional: bytes = b"") -> bytes:
    return (attributes.to_bytes(4, "little") + len(path).to_bytes(2, "little")
            + (description + "\0").encode("utf-16-le") + path + optional)


def fresh_store_options() -> list[bytes]:
    """A measured direct boot from an empty variable store: Boot0000, UiApp."""
    fv = bytes([0x04, 0x07, 0x14, 0x00]) + OVMF_FV
    return [load_option(0x109, "UiApp", fv + bytes([0x04, 0x06, 0x14, 0x00]) + UIAPP + END)]


RTMR1_FIXED = [b"Calling EFI Application from Boot Option", b"\0\0\0\0",
               b"Exit Boot Services Invocation", b"Exit Boot Services Returned with Success"]

ACPI_ORDER = ("table_loader", "rsdp", "tables")

#: The devices deployment/image/image-guest.sh gives a TD launched from an
#: image, in -device order, each as its -device argument, options included
#: (2026-10-06): the NIC, then root.img, data.img and the enrolment
#: credential's drive. The credential's drive is attached at EVERY TDX launch
#: - a credential's tar, or zeros when none is given - so the device list,
#: and with it the ACPI tables RTMR0 measures (QEMU builds them after the
#: firmware has enumerated PCI), never depends on whether a credential was
#: given. Options are part of the list because one can move a PCI slot or add
#: AML (addr=, acpi-index=) as surely as one more device can. A profile's
#: ACPI digests hold for one device list:
#: deployment/tdx/tdx-acpi-tables.sh --layout image records the one it
#: launched, from image-guest.sh's own function, as the profile's
#: tdx.devices. tools/test-image-init.sh holds this tuple to that function.
IMAGE_DEVICES = ("virtio-net-pci,netdev=nic0", "virtio-blk-pci,drive=root", "virtio-blk-pci,drive=data",
                 "virtio-blk-pci,drive=creds")

#: A GPU image's weights volume (B300-11, 2026-10-12), after the credential's
#: drive, designated in the guest by its serial (image-guest.sh's
#: tdx_image_devices with a fourth argument).
WEIGHTS_DEVICE_ARG = "virtio-blk-pci,drive=weights,serial=occam-weights"


def gpu_device_args(vfio: list[str]) -> list[str]:
    """The -device arguments of a GPU image's VFIO functions, in order: for
    the i-th, a PCIe root port pci.<10+i> then the function on it, through
    iommufd - the shape of NVIDIA's deployment guide (DU-12302-001 v7.1).
    deployment/image/image-guest.sh's gpu_passthrough_args writes the same
    (tools/test-image-init.sh holds the two equal); its `-object
    iommufd,id=iommufd0` is not a device."""
    out: list[str] = []
    for i, addr in enumerate(vfio):
        out += [f"pcie-root-port,id=pci.{10 + i},bus=pcie.0,chassis={10 + i}",
                f"vfio-pci,host={addr},bus=pci.{10 + i},iommufd=iommufd0"]
    return out


def image_devices(profile: dict) -> list[str]:
    """The -device list of a TD launched from an image under ``profile``:
    :data:`IMAGE_DEVICES`, and for a GPU profile (its key ``gpu``) the
    weights volume then the GPUs (B300-11). The one Python reading of it,
    which :func:`image_launch_problem` compares a profile's ``tdx.devices``
    with."""
    gpu = profile.get("gpu")
    if not gpu:
        return list(IMAGE_DEVICES)
    return list(IMAGE_DEVICES) + [WEIGHTS_DEVICE_ARG] + gpu_device_args(list(gpu.get("vfio") or []))


def image_launch_problem(profile: dict) -> str | None:
    """Why a TDX profile's ACPI digests are not those of an image's launch.

    None when ``tdx.devices`` is :func:`image_devices` - :data:`IMAGE_DEVICES`
    for a profile without a GPU. A profile generated before 2026-10-06
    records no list, or the lab TD's (the NIC and two drives): an image's TD
    has the credential's drive too, so its tables, and RTMR0, are others than
    the ones those digests give. A GPU profile's list adds the weights volume
    and the GPUs (B300-11).
    """
    name = profile.get("name", "?")
    devices = (profile.get("tdx") or {}).get("devices")
    want = image_devices(profile)
    regenerate = (f"regenerate them on the TDX host: sudo ./deployment/tdx/tdx-acpi-tables.sh --layout image "
                  f"--profile deployment/profiles/{name}.json, then use the profile it writes")
    if devices is None:
        return (f"profile {name}: its ACPI digests record no device list (tdx.devices), so they were not "
                f"generated for the launch of an image ({' '.join(want)}): {regenerate}")
    if not isinstance(devices, list) or not all(isinstance(d, str) for d in devices):
        return f"profile {name}: tdx.devices is not a list of QEMU -device arguments: {regenerate}"
    if devices != want:
        which = ("the last the enrolment credential's drive, always attached since 2026-10-06"
                 if want == list(IMAGE_DEVICES) else
                 "the enrolment credential's drive (always attached since 2026-10-06), then the GPU image's "
                 "weights volume and its GPUs")
        return (f"profile {name}: its ACPI digests were generated with the devices {' '.join(devices) or 'none'}; "
                f"a TD launched from an image (deployment/image/image-guest.sh) has {' '.join(want)}, "
                f"{which}: {regenerate}")
    return None


def rtmr0_log(td_hob: bytes, cfv: bytes, acpi_sha384: dict[str, bytes]) -> list[bytes]:
    """RTMR0 from its parts: tools/tdx-measure.py rtmr0_log with an empty store."""
    log = [td_hob, cfv]
    for guid, name in ((EFI_GLOBAL, "SecureBoot"), (EFI_GLOBAL, "PK"), (EFI_GLOBAL, "KEK"),
                       (EFI_IMAGE_SECURITY_DB, "db"), (EFI_IMAGE_SECURITY_DB, "dbx")):
        log.append(sha384(efi_variable_event(guid, name)))
    log.append(sha384(b"\0\0\0\0"))
    for name in ACPI_ORDER:
        log.append(acpi_sha384[name])
    options = fresh_store_options()
    log.append(sha384(b"".join(n.to_bytes(2, "little") for n in range(len(options)))))
    log.extend(sha384(o) for o in options)
    return log


def rtmr1_log(kernel_authenticode: bytes) -> list[bytes]:
    return [kernel_authenticode] + [sha384(n) for n in RTMR1_FIXED]


def rtmr2_log(cmdline: str, initrd_sha384: bytes) -> list[bytes]:
    return [sha384((cmdline + " initrd=initrd" + "\0").encode("utf-16-le")), initrd_sha384]


def parse_memory(s: str) -> int:
    """QEMU's -m with its unit (8G), as /compute?tee_type=TDX takes it."""
    units = {"K": 1 << 10, "M": 1 << 20, "G": 1 << 30, "T": 1 << 40}
    if len(s) < 2 or s[-1].upper() not in units or not s[:-1].isdigit():
        raise ValueError(f"memory {s!r} must be a number with K, M, G or T, as QEMU's -m")
    return int(s[:-1]) * units[s[-1].upper()]


def registers_from_parts(*, mrtd_value: bytes, td_hob: bytes, cfv: bytes, acpi_sha384: dict[str, bytes],
                         kernel_authenticode: bytes, initrd_sha384: bytes, cmdline: str) -> dict[str, bytes]:
    return {
        "mrtd": mrtd_value,
        "rtmr0": extend(rtmr0_log(td_hob, cfv, acpi_sha384)),
        "rtmr1": extend(rtmr1_log(kernel_authenticode)),
        "rtmr2": extend(rtmr2_log(cmdline, initrd_sha384)),
    }


def registers_from_firmware(fw: bytes, *, memory: str, acpi_sha384: dict[str, bytes],
                            kernel_authenticode: bytes, initrd_sha384: bytes, cmdline: str) -> dict[str, bytes]:
    return registers_from_parts(mrtd_value=mrtd(fw), td_hob=td_hob_digest(fw, parse_memory(memory)),
                                cfv=cfv_digest(fw), acpi_sha384=acpi_sha384,
                                kernel_authenticode=kernel_authenticode, initrd_sha384=initrd_sha384,
                                cmdline=cmdline)
