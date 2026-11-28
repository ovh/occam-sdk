"""A policy's GPU part, from command-line options.

The one place the SDK's tools build and check the ``gpu`` of a policy
definition (the shape :func:`occam.tenant_signing.encode_policy` signs and
:func:`occam.tenant_signing.create_policy_body` sends), so that
``examples/onboard_tenant.py`` and ``examples/set_policy_gpu.py`` take the
same options and refuse the same values:

``--gpu-required``, ``--gpu-model`` (repeatable; ``B300`` when none is
given), ``--gpu-min-count N``, ``--gpu-isolation dedicated|multi_gpu``
(repeatable), ``--gpu-min-driver X`` and ``--gpu-vbios V`` (repeatable).

The rules are the service's, read in ``occam_shared::policy_rules``
(``validate_policy_spec``, ``driver_version``, ``vbios_version``,
``GPU_MIN_COUNT_MAX``) and in api-gw's ``rest/policies.rs``
(``checked_gpu``, ``parse_gpu_model``): a required GPU names at least one
model, B300 the only one this service knows; the minimum
count is 0 to 16; the driver floor is one to four decimal numbers of one to
nine digits separated by dots; a VBIOS version is one to six hexadecimal
numbers of one to eight digits separated by dots; the isolation modes are
``dedicated`` and ``multi_gpu``. A GPU requirement is accepted only for a
policy that names composite TEE types alone (``SEV_SNP_WITH_NVIDIA_GPU``,
``TDX_WITH_NVIDIA_GPU``): the service would store one on a policy that also
names ``SEV_SNP`` or ``TDX``, and every attestation of those types it
decided would then be refused ("GPU required by policy but no GPU report
provided"), SEV-SNP and TDX results carrying no GPU. That refusal is the
SDK's choice, stricter than the service.

What it does not do: enforce the GPU's Confidential Computing or devtools
mode. ``cc_mode_required`` and ``dev_mode_refused`` are written at their
defaults (true), and no source this service verifies carries a GPU's mode
: the two judge only the GPUs a policy dry-run simulates.
"""

from __future__ import annotations

import argparse
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from .tenant_signing import (
    DEFAULT_GPU_CC_MODE_REQUIRED,
    DEFAULT_GPU_CO_ATTESTATION_REQUIRED,
    DEFAULT_GPU_DEV_MODE_REFUSED,
    DEFAULT_GPU_SPDM_REQUIRED,
    GPU_MIN_COUNT_MAX,
)
from .verify import COMPOSITE_CPU_TEE

#: The composite TEE types, the only ones whose results carry GPUs.
COMPOSITE_TEE_TYPES: tuple[str, ...] = tuple(COMPOSITE_CPU_TEE)
#: ``occam_shared::GpuModel``: B300 alone.
GPU_MODELS: tuple[str, ...] = ("B300",)
#: ``occam_shared::GpuIsolationKind`` (MIG is not offered).
GPU_ISOLATION_MODES: tuple[str, ...] = ("dedicated", "multi_gpu")
#: The model a required GPU names when no ``--gpu-model`` is given.
DEFAULT_GPU_MODEL = "B300"

_DRIVER = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9}){0,3}")
_VBIOS = re.compile(r"[0-9A-Fa-f]{1,8}(\.[0-9A-Fa-f]{1,8}){0,5}")


__all__ = [
    "COMPOSITE_TEE_TYPES",
    "DEFAULT_GPU_MODEL",
    "GPU_ISOLATION_MODES",
    "GPU_MODELS",
    "add_arguments",
    "check_tee_types",
    "describe",
    "from_args",
    "given",
    "gpu_part",
    "is_driver_version",
    "is_vbios_version",
]


def is_driver_version(text: str) -> bool:
    """``occam_shared::policy_rules::driver_version`` is ``Some``."""
    return _DRIVER.fullmatch(text) is not None


def is_vbios_version(text: str) -> bool:
    """``occam_shared::policy_rules::vbios_version`` is ``Some``."""
    return _VBIOS.fullmatch(text) is not None


def gpu_part(
    *,
    required: bool = True,
    models: Sequence[str] = (),
    min_count: int = 0,
    isolation_modes: Sequence[str] = (),
    min_driver_version: str | None = None,
    vbios_versions: Sequence[str] = (),
) -> dict[str, Any]:
    """The ``gpu`` of a policy definition, every key written, or :class:`ValueError`.

    ``models`` empty under ``required`` is ``[B300]``. Each value is held
    to the service's rule; the model is written in its canonical spelling
    (``b300`` is ``B300``), as the service stores it, so that the signed
    digest is the row's.
    """
    canon = []
    for m in models:
        up = str(m).upper()
        if up not in GPU_MODELS:
            raise ValueError(f"--gpu-model {m!r} is not a GPU model this service knows: {', '.join(GPU_MODELS)}")
        if up not in canon:
            canon.append(up)
    if required and not canon:
        canon = [DEFAULT_GPU_MODEL]
    if isinstance(min_count, bool) or not isinstance(min_count, int) or not 0 <= min_count <= GPU_MIN_COUNT_MAX:
        raise ValueError(f"--gpu-min-count must be a whole number from 0 to {GPU_MIN_COUNT_MAX}, got {min_count!r}")
    iso: list[str] = []
    for k in isolation_modes:
        if k not in GPU_ISOLATION_MODES:
            raise ValueError(f"--gpu-isolation {k!r} is not one of {', '.join(GPU_ISOLATION_MODES)}")
        if k not in iso:
            iso.append(k)
    if min_driver_version is not None and not is_driver_version(min_driver_version):
        raise ValueError(f"--gpu-min-driver {min_driver_version!r} is not a driver version: one to four decimal "
                         "numbers separated by dots, e.g. 595.58.03")
    fw: list[str] = []
    for v in vbios_versions:
        if not is_vbios_version(v):
            raise ValueError(f"--gpu-vbios {v!r} is not a VBIOS version: one to six hexadecimal numbers separated "
                             "by dots, e.g. 97.10.86.00.0B")
        if v not in fw:
            fw.append(v)
    return {
        "required": bool(required),
        "allowed_models": canon,
        "cc_mode_required": DEFAULT_GPU_CC_MODE_REQUIRED,
        "co_attestation_required": DEFAULT_GPU_CO_ATTESTATION_REQUIRED,
        "spdm_required": DEFAULT_GPU_SPDM_REQUIRED,
        "allowed_firmware_versions": fw,
        "isolation_modes": iso,
        "min_driver_version": min_driver_version,
        "min_count": min_count,
        "dev_mode_refused": DEFAULT_GPU_DEV_MODE_REFUSED,
    }


def check_tee_types(tee_types: Iterable[str]) -> None:
    """:class:`ValueError` unless ``tee_types`` names composite types alone."""
    types = list(tee_types)
    if not any(t in COMPOSITE_TEE_TYPES for t in types):
        raise ValueError(f"a GPU part needs a composite TEE type ({' or '.join(COMPOSITE_TEE_TYPES)}); the policy "
                         f"names {', '.join(types) or 'none'}, whose results carry no GPU, so every attestation "
                         "it decided would be refused")
    cpu = [t for t in types if t not in COMPOSITE_TEE_TYPES]
    if cpu:
        raise ValueError(f"a GPU requirement on a policy that also names {', '.join(cpu)}: those results carry no "
                         "GPU, so every one of them the policy decided would be refused. Name the composite type "
                         "alone, or keep the CPU type in a policy of its own")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """The GPU options, in a group of their own."""
    g = parser.add_argument_group("GPU part (a composite --tee-type only)")
    g.add_argument("--gpu-required", action="store_true",
                   help="require attested GPUs: a result without GPU evidence (CPU-only) is refused")
    g.add_argument("--gpu-model", action="append", default=[], metavar="MODEL",
                   help=f"an allowed GPU model (repeatable; {DEFAULT_GPU_MODEL} by default with --gpu-required)")
    g.add_argument("--gpu-min-count", type=int, metavar="N",
                   help=f"the fewest GPUs a result may carry, 0 to {GPU_MIN_COUNT_MAX}")
    g.add_argument("--gpu-isolation", action="append", default=[], choices=GPU_ISOLATION_MODES,
                   help="an allowed isolation mode (repeatable; any when none): one GPU is dedicated, two or more "
                        "multi_gpu")
    g.add_argument("--gpu-min-driver", metavar="X", help="the lowest driver version, e.g. 595.58.03")
    g.add_argument("--gpu-vbios", action="append", default=[], metavar="V",
                   help="an allowed VBIOS version (repeatable; any when none), e.g. 97.10.86.00.0B")


def given(a: argparse.Namespace) -> bool:
    """Whether any GPU option was given."""
    return bool(getattr(a, "gpu_required", False) or getattr(a, "gpu_model", None)
                or getattr(a, "gpu_min_count", None) is not None or getattr(a, "gpu_isolation", None)
                or getattr(a, "gpu_min_driver", None) is not None or getattr(a, "gpu_vbios", None))


def from_args(a: argparse.Namespace) -> dict[str, Any] | None:
    """The ``gpu`` the options describe, ``None`` when none was given.

    The options describe a GPU requirement: without ``--gpu-required`` the
    other options are refused, a part that constrains without requiring
    (``gpu_constrained``) being the dashboard's or the API's.
    """
    if not given(a):
        return None
    if not getattr(a, "gpu_required", False):
        raise ValueError("--gpu-model, --gpu-min-count, --gpu-isolation, --gpu-min-driver and --gpu-vbios go with "
                         "--gpu-required")
    return gpu_part(
        required=True,
        models=a.gpu_model or (),
        min_count=0 if a.gpu_min_count is None else a.gpu_min_count,
        isolation_modes=a.gpu_isolation or (),
        min_driver_version=a.gpu_min_driver,
        vbios_versions=a.gpu_vbios or (),
    )


def describe(gpu: Mapping[str, Any] | None) -> str:
    """One line for a ``gpu``, for a tool's output."""
    if not gpu:
        return "no GPU part (GPU evidence checked by NRAS when sent, not required)"
    bits = [f"models {', '.join(gpu.get('allowed_models') or []) or 'any'}"]
    if gpu.get("min_count"):
        bits.append(f"at least {gpu['min_count']} GPUs")
    if gpu.get("isolation_modes"):
        bits.append(f"isolation {', '.join(gpu['isolation_modes'])}")
    if gpu.get("min_driver_version"):
        bits.append(f"driver >= {gpu['min_driver_version']}")
    if gpu.get("allowed_firmware_versions"):
        bits.append(f"VBIOS {', '.join(gpu['allowed_firmware_versions'])}")
    head = "GPU required" if gpu.get("required", True) else "GPU constrained, not required"
    return f"{head}: {'; '.join(bits)}"
