"""A platform's firmware posture against the security bulletins oCCAM tracks.

AMD publishes no TCB status for SEV-SNP: a result's ``tcb_status`` is
``NotPublished``, and what bounds a platform's patch level is a floor someone
sets. AMD's security bulletins say, per processor generation, the TCB level a
fix requires (AMD-SB-3059: ``TCB[SNP] = 8`` on Turin, with TurinPI_1.0.0.C).
Intel does publish a status for TDX, but in its standard TCB info, which lags
the evaluation Intel publishes early (``update=early``): a TD ``UpToDate``
there can be out of date against Intel's newer evaluation. oCCAM keeps both
vendors' values in one **baseline**, a JSON file versioned with the service
(schema ``occam-tcb-baseline/v1``; Intel's advisories since revision 3, with
the TCB level that fixes each per FMSPC, read from Intel's TCB info); this
SDK ships the baseline of its release (:func:`packaged_baseline`), and the
service names the digest of the one it judged with in every result.

This module is the **independent** reader of both:

- the baseline (:func:`load_baseline`): every key checked, a malformed file
  refused with a code (:class:`BaselineRefused`), never read leniently;
- the posture claim a result carries, ``cpu_claims.tcb_posture``
  (:func:`read_claim`)::

      {"baseline": {"revision": 1, "digest": "<sha256 of the file>"},
       "generation": "Turin",
       "level": "lowest_of_committed_launch_signing",
       "verdict": "behind",
       "advisories": [{"id": "AMD-SB-3059", "status": "behind", "missing": {"snp": 8}}]}

and it recomputes the posture from the result's own TCB levels
(:func:`snp_posture`, :func:`tdx_posture`), so that a Relying Party need not
trust the service's baseline: :func:`list_advisories` reports a claim that
disagrees with the recomputation, never silently preferring either, and
:func:`occam.verify.require_tcb_posture` refuses on it.

The rules, as both halves read them:

- the level judged on SEV-SNP is the lowest of ``committed``, ``launch`` and
  ``signing`` (``signing`` when the result names it), component by
  component, ``fmc`` only when every one of them carries it: ``committed``
  bounds what the platform may fall back to, ``launch`` is the firmware the
  guest started under (a guest launched before a fix stays behind until
  relaunched), ``signing`` the level of the key that signed. ``level`` says
  which levels: ``lowest_of_committed_launch_signing`` or
  ``lowest_of_committed_launch``. ``generation`` (``Milan``, ``Genoa``,
  ``Turin``) is named when known;
- per bulletin: ``met`` when the generation is known and the bulletin names
  it ``not_affected`` (AMD's table leaves out the products it believes not
  affected; the baseline says so per entry); ``no_value`` when the generation
  is unknown, absent from the bulletin or its ``min`` is ``null``; else
  ``behind`` with ``missing``, each
  component the bulletin's ``min`` names that the level lacks or holds below,
  with the value required; else ``met``. A component the ``min`` does not
  name is not compared;
- ``verdict``: ``behind`` when one bulletin is behind, else ``unknown`` when
  there is none or one is ``no_value``, else ``current``: never ``current``
  for lack of data. No baseline: ``unknown``, nothing listed;
- on Intel TDX the same rules against the baseline's Intel entries
  (:func:`tdx_posture`), on ``cpu_claims.intel_tcb``'s PCK SGX components,
  PCESVN and the TD report's ``TEE_TCB_SVN``; ``level`` is
  ``pck_and_tee_tcb_svn``. Per entry: ``no_value`` when the FMSPC is not one
  the baseline covers or the level is unreadable, ``met`` when the FMSPC is
  covered and the entry does not name it (Intel lists it on no level of that
  FMSPC), else each part of its ``min`` compared (``sgx``, ``pcesvn``,
  ``tdx`` from byte 2 when the module has a major version, ``tdx_module`` on
  ``TDX_<TEE_TCB_SVN[1]>`` against ``TEE_TCB_SVN[0]``), ``missing`` holding
  the parts below. Intel's ``tcb_status`` is not this verdict. A TDX claim of
  an earlier service (``intel_tcb_level``: Intel's verdict, its advisories
  each ``behind``, ``of_interest`` when the baseline named one) still reads.

The posture states compliance with oCCAM's baseline, which a person keeps
from the vendors' bulletins: it is not a statement by AMD or Intel.

Standard library only and no import of the rest of the package, so that the
TEE host audit can run this file directly (``python tcb_posture.py
host-report``) on a server where only Python is installed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence

__all__ = [
    "Advisory",
    "Baseline",
    "BaselineEntry",
    "BaselineRefused",
    "COMPONENTS",
    "Fix",
    "GENERATIONS",
    "IntelEntry",
    "TdxFix",
    "Posture",
    "SCHEMA",
    "TDX_LEVEL",
    "advisory_url",
    "generation_baseline",
    "judged_level",
    "list_advisories",
    "load_baseline",
    "packaged_baseline",
    "packaged_baseline_path",
    "posture_of",
    "read_claim",
    "required_tcb",
    "right_firmware",
    "right_tdx",
    "snp_posture",
    "tdx_platform_min",
    "tdx_posture",
    "unknown_posture",
]

SCHEMA = "occam-tcb-baseline/v1"
#: The generations a baseline may name; FMC exists on Turin only.
GENERATIONS = ("Milan", "Genoa", "Turin")
FMC_GENERATIONS = ("Turin",)
#: The components of an SEV-SNP TCB level, in the order they are printed.
COMPONENTS = ("fmc", "bl", "tee", "snp", "ucode")
#: ``level`` of a SEV-SNP posture with and without ``signing``, and of TDX.
LEVEL_COMMITTED_LAUNCH_SIGNING = "lowest_of_committed_launch_signing"
LEVEL_COMMITTED_LAUNCH = "lowest_of_committed_launch"
TDX_LEVEL = "pck_and_tee_tcb_svn"
#: ``level`` of a TDX posture of an earlier service: Intel's verdict.
LEGACY_TDX_LEVEL = "intel_tcb_level"
SNP_LEVELS = (LEVEL_COMMITTED_LAUNCH_SIGNING, LEVEL_COMMITTED_LAUNCH)
LEVEL_NAMES = SNP_LEVELS + (TDX_LEVEL, LEGACY_TDX_LEVEL)
#: The parts an Intel ``min`` (and a TDX ``missing``) may name.
TDX_PARTS = ("sgx", "pcesvn", "tdx", "tdx_module")
_INTEL_KEYS = {"advisories_of_interest", "tdx_platforms", "tdx"}
_FMSPC = re.compile(r"[0-9a-f]{12}")
_MODULE = re.compile(r"TDX_[0-9A-F]{2}")
VERDICTS = ("current", "behind", "unknown")
STATUSES = ("met", "behind", "no_value")

_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_DAY = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_INTEL_SA = re.compile(r"INTEL-SA-[0-9]+")


# ---------------------------------------------------------------- the baseline

class BaselineRefused(ValueError):
    """A baseline file refused; :attr:`code` is the rule, the word the
    service's reader and the shared vectors use (``schema``, ``revision``,
    ``min_value``, ``fmc_not_turin``, ...)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"the baseline is refused ({code}): {message}")
        self.code = code


@dataclass(frozen=True)
class Fix:
    """What one bulletin requires of one generation."""

    firmware: str | None
    sev_firmware: str | None
    #: The required components, or ``None`` when the bulletin gives no value.
    min: dict[str, int] | None


@dataclass(frozen=True)
class BaselineEntry:
    """One bulletin of the baseline."""

    id: str
    cves: tuple[str, ...]
    published: str | None
    summary: str
    source: str
    #: Per generation named by the bulletin.
    fixed: dict[str, Fix]
    #: The generations the bulletin does not affect, never one of
    #: :attr:`fixed`'s; a platform of one meets it.
    not_affected: tuple[str, ...] = ()


@dataclass(frozen=True)
class TdxFix:
    """What one Intel advisory requires of one covered FMSPC."""

    tcb_date: str | None
    tcb_evaluation: int | None
    #: The required parts (``sgx``, ``pcesvn``, ``tdx``, ``tdx_module``), or
    #: ``None`` when the baseline gives no value.
    min: dict[str, Any] | None


@dataclass(frozen=True)
class IntelEntry:
    """One Intel TDX advisory of the baseline."""

    id: str
    cves: tuple[str, ...]
    published: str | None
    summary: str
    source: str
    #: Per covered FMSPC Intel lists it against; a covered FMSPC absent here
    #: is not affected.
    fixed: dict[str, TdxFix]


@dataclass(frozen=True)
class Baseline:
    """A loaded baseline and the SHA-256 of the bytes it was read from."""

    revision: int
    issued: str
    digest: str
    amd: tuple[BaselineEntry, ...]
    intel_of_interest: tuple[str, ...]
    #: The FMSPCs the Intel entries cover: ``{fmspc: {"tcb_evaluation",
    #: "tdx_modules", "source"}}``.
    tdx_platforms: dict[str, dict[str, Any]] = field(default_factory=dict)
    intel_tdx: tuple[IntelEntry, ...] = ()

    def entry(self, advisory_id: str) -> BaselineEntry | IntelEntry | None:
        for e in self.amd + self.intel_tdx:
            if e.id == advisory_id:
                return e
        return None


def _keys(obj: Any, want: set[str], what: str) -> dict:
    if not isinstance(obj, dict):
        raise BaselineRefused("keys", f"{what} is not an object")
    have = set(obj)
    if have != want:
        extra, missing = sorted(have - want), sorted(want - have)
        parts = ([f"unknown key(s) {', '.join(extra)}"] if extra else []) + \
                ([f"missing key(s) {', '.join(missing)}"] if missing else [])
        raise BaselineRefused("keys", f"{what}: {'; '.join(parts)}")
    return obj


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _int8(v: Any, what: str) -> int:
    if not _is_int(v) or not 0 <= v <= 255:
        raise ValueError(f"{what} is not an integer from 0 to 255: {v!r}")
    return v


def _nonempty(v: Any) -> bool:
    return isinstance(v, str) and v != ""


def _fix(obj: Any, gen: str, what: str) -> Fix:
    o = _keys(obj, {"firmware", "sev_firmware", "min"}, what)
    for k in ("firmware", "sev_firmware"):
        if o[k] is not None and not _nonempty(o[k]):
            raise BaselineRefused("firmware", f"{what}.{k} is neither null nor a non-empty string")
    mins = o["min"]
    if mins is not None:
        if not isinstance(mins, dict) or not mins:
            raise BaselineRefused("min_empty", f"{what}.min is neither null nor a non-empty object")
        for c, v in mins.items():
            if c not in COMPONENTS:
                raise BaselineRefused("min_component", f"{what}.min names {c!r}, not one of {', '.join(COMPONENTS)}")
            if not _is_int(v) or not 0 <= v <= 255:
                raise BaselineRefused("min_value", f"{what}.min.{c} is not an integer from 0 to 255: {v!r}")
        if "fmc" in mins and gen not in FMC_GENERATIONS:
            raise BaselineRefused("fmc_not_turin", f"{what}.min names fmc, which only Turin has")
        mins = {c: mins[c] for c in COMPONENTS if c in mins}
    return Fix(o["firmware"], o["sev_firmware"], mins)


def load_baseline(data: bytes | str) -> Baseline:
    """Read a baseline file's bytes, every rule checked.

    :raises BaselineRefused: (a ``ValueError``) naming the first rule that
        does not hold, its :attr:`~BaselineRefused.code` the rule's word.
    """
    raw = data.encode("utf-8") if isinstance(data, str) else bytes(data)
    if b"\r" in raw:
        raise BaselineRefused("carriage_return", "a carriage return: the digest is over the bytes, write it with LF")
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as e:
        raise BaselineRefused("json", f"not JSON: {e}") from None
    top = _keys(doc, {"schema", "revision", "issued", "amd", "intel"}, "the baseline")
    if top["schema"] != SCHEMA:
        raise BaselineRefused("schema", f"schema {top['schema']!r}, not {SCHEMA!r}")
    rev = top["revision"]
    if not _is_int(rev) or not 1 <= rev <= 0xFFFF_FFFF:
        raise BaselineRefused("revision", f"revision is not an integer from 1 to 2^32-1: {rev!r}")
    issued = top["issued"]
    if not isinstance(issued, str) or not _DAY.fullmatch(issued):
        raise BaselineRefused("issued", f"issued is not a YYYY-MM-DD date: {issued!r}")
    if not isinstance(top["amd"], list):
        raise BaselineRefused("keys", "amd is not a list")
    entries, seen = [], set()
    for i, e in enumerate(top["amd"]):
        what = f"amd[{i}]"
        o = _keys(e, {"id", "cves", "published", "summary", "source", "fixed"}
                  | ({"not_affected"} if isinstance(e, dict) and "not_affected" in e else set()), what)
        if not _nonempty(o["id"]):
            raise BaselineRefused("entry_id", f"{what}.id is not a non-empty string")
        if o["id"] in seen:
            raise BaselineRefused("duplicate_id", f"{what}.id {o['id']!r} is listed twice")
        seen.add(o["id"])
        what = f"amd[{o['id']}]"
        if not isinstance(o["cves"], list) or not all(isinstance(c, str) and c.startswith("CVE-") for c in o["cves"]):
            raise BaselineRefused("cves", f"{what}.cves is not a list of CVE identifiers")
        pub = o["published"]
        if pub is not None and not (isinstance(pub, str) and _DAY.fullmatch(pub)):
            raise BaselineRefused("published", f"{what}.published is neither null nor a YYYY-MM-DD date")
        if not _nonempty(o["summary"]):
            raise BaselineRefused("summary", f"{what}.summary is not a non-empty string")
        if not isinstance(o["source"], str) or not o["source"].startswith("https://"):
            raise BaselineRefused("source", f"{what}.source is not an https:// URL")
        if not isinstance(o["fixed"], dict):
            raise BaselineRefused("keys", f"{what}.fixed is not an object")
        fixed = {}
        for gen, fx in o["fixed"].items():
            if gen not in GENERATIONS:
                raise BaselineRefused("generation", f"{what}.fixed names {gen!r}, not one of {', '.join(GENERATIONS)}")
            fixed[gen] = _fix(fx, gen, f"{what}.fixed.{gen}")
        unaffected: list[str] = []
        if "not_affected" in o:
            na = o["not_affected"]
            if not isinstance(na, list) or not na:
                raise BaselineRefused("not_affected", f"{what}.not_affected is not a non-empty list of generations")
            for gen in na:
                if not isinstance(gen, str):
                    raise BaselineRefused("not_affected", f"{what}.not_affected holds {gen!r}, not a generation")
                if gen not in GENERATIONS:
                    raise BaselineRefused("generation",
                                          f"{what}.not_affected names {gen!r}, not one of {', '.join(GENERATIONS)}")
                if gen in unaffected or gen in fixed:
                    raise BaselineRefused("not_affected", f"{what}.not_affected names {gen} twice, or a generation "
                                                          "the bulletin also fixes")
                unaffected.append(gen)
        entries.append(BaselineEntry(o["id"], tuple(o["cves"]), pub, o["summary"], o["source"], fixed,
                                     tuple(unaffected)))
    intel = top["intel"]
    if not isinstance(intel, dict) or "advisories_of_interest" not in intel or not set(intel) <= _INTEL_KEYS:
        raise BaselineRefused("keys", "the baseline's intel holds advisories_of_interest, and only "
                                      "tdx_platforms and tdx beside it")
    interest = intel["advisories_of_interest"]
    if not isinstance(interest, list) or not all(_is_intel_id(a) for a in interest):
        raise BaselineRefused("advisory_id", "intel.advisories_of_interest is not a list of INTEL-SA-* identifiers")
    if len(set(interest)) != len(interest):
        raise BaselineRefused("duplicate_advisory", "intel.advisories_of_interest lists an identifier twice")
    platforms = _tdx_platforms(intel.get("tdx_platforms", {}))
    tdx_entries = intel.get("tdx", [])
    if not isinstance(tdx_entries, list):
        raise BaselineRefused("keys", "intel.tdx is not a list")
    intel_tdx, seen = [], set()
    for i, e in enumerate(tdx_entries):
        entry = _intel_entry(e, platforms, f"intel.tdx[{i}]")
        if entry.id in seen:
            raise BaselineRefused("duplicate_id", f"intel.tdx lists {entry.id!r} twice")
        seen.add(entry.id)
        intel_tdx.append(entry)
    return Baseline(rev, issued, hashlib.sha256(raw).hexdigest(), tuple(entries), tuple(interest),
                    platforms, tuple(intel_tdx))


def _is_intel_id(a: Any) -> bool:
    return isinstance(a, str) and a.startswith("INTEL-SA-") and len(a) > 9


def _is_evaluation(v: Any) -> bool:
    return _is_int(v) and 1 <= v <= 0xFFFF_FFFF


def _tdx_platforms(obj: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(obj, dict):
        raise BaselineRefused("keys", "intel.tdx_platforms is not an object")
    out = {}
    for f, p in obj.items():
        what = f"intel.tdx_platforms.{f}"
        if not _FMSPC.fullmatch(f):
            raise BaselineRefused("fmspc", f"{what}: an FMSPC is 12 lowercase hex characters")
        o = _keys(p, {"tcb_evaluation", "tdx_modules", "source"}, what)
        if not _is_evaluation(o["tcb_evaluation"]):
            raise BaselineRefused("tcb_evaluation", f"{what}.tcb_evaluation is not an integer of at least 1")
        mods = o["tdx_modules"]
        if (not isinstance(mods, list) or not all(isinstance(m, str) and _MODULE.fullmatch(m) for m in mods)
                or len(set(mods)) != len(mods)):
            raise BaselineRefused("tdx_module", f"{what}.tdx_modules is not a list of distinct TDX_<hex> ids")
        if not isinstance(o["source"], str) or not o["source"].startswith("https://"):
            raise BaselineRefused("source", f"{what}.source is not an https:// URL")
        out[f] = {"tcb_evaluation": o["tcb_evaluation"], "tdx_modules": list(mods), "source": o["source"]}
    return dict(sorted(out.items()))


def _svns(v: Any) -> bool:
    return isinstance(v, list) and len(v) == 16 and all(_is_int(x) and 0 <= x <= 255 for x in v)


def _tdx_min(mins: Any, platform: dict[str, Any], what: str) -> dict[str, Any] | None:
    if mins is None:
        return None
    if not isinstance(mins, dict) or not mins:
        raise BaselineRefused("min_empty", f"{what}.min is neither null nor a non-empty object")
    for c, v in mins.items():
        if c not in TDX_PARTS:
            raise BaselineRefused("min_component", f"{what}.min names {c!r}, not one of {', '.join(TDX_PARTS)}")
        if c in ("sgx", "tdx"):
            if not _svns(v):
                raise BaselineRefused("min_value", f"{what}.min.{c} is not 16 integers from 0 to 255")
        elif c == "pcesvn":
            if not _is_int(v) or not 0 <= v <= 0xFFFF:
                raise BaselineRefused("min_value", f"{what}.min.pcesvn is not an integer from 0 to 65535")
        else:
            if not isinstance(v, dict) or not v:
                raise BaselineRefused("min_empty", f"{what}.min.tdx_module is not a non-empty object")
            for m, svn in v.items():
                if not _MODULE.fullmatch(m) or m not in platform["tdx_modules"]:
                    raise BaselineRefused("tdx_module", f"{what}.min.tdx_module names {m!r}, not a module the "
                                                        "platform's TCB info lists")
                if not _is_int(svn) or not 0 <= svn <= 255:
                    raise BaselineRefused("min_value", f"{what}.min.tdx_module.{m} is not an integer from 0 to 255")
    out = {c: mins[c] for c in TDX_PARTS if c in mins}
    if "tdx_module" in out:
        out["tdx_module"] = dict(sorted(out["tdx_module"].items()))
    return out


def _intel_entry(obj: Any, platforms: dict[str, dict[str, Any]], what: str) -> IntelEntry:
    o = _keys(obj, {"id", "cves", "published", "summary", "source", "fixed"}, what)
    if not _is_intel_id(o["id"]):
        raise BaselineRefused("advisory_id", f"{what}.id is not an INTEL-SA-* identifier")
    what = f"intel.tdx[{o['id']}]"
    if not isinstance(o["cves"], list) or not all(isinstance(c, str) and c.startswith("CVE-") for c in o["cves"]):
        raise BaselineRefused("cves", f"{what}.cves is not a list of CVE identifiers")
    pub = o["published"]
    if pub is not None and not (isinstance(pub, str) and _DAY.fullmatch(pub)):
        raise BaselineRefused("published", f"{what}.published is neither null nor a YYYY-MM-DD date")
    if not _nonempty(o["summary"]):
        raise BaselineRefused("summary", f"{what}.summary is not a non-empty string")
    if not isinstance(o["source"], str) or not o["source"].startswith("https://"):
        raise BaselineRefused("source", f"{what}.source is not an https:// URL")
    if not isinstance(o["fixed"], dict):
        raise BaselineRefused("keys", f"{what}.fixed is not an object")
    fixed = {}
    for f, fx in o["fixed"].items():
        if not _FMSPC.fullmatch(f):
            raise BaselineRefused("fmspc", f"{what}.fixed names {f!r}, not an FMSPC")
        if f not in platforms:
            raise BaselineRefused("fmspc_not_covered", f"{what}.fixed names {f}, which tdx_platforms does not cover")
        x = _keys(fx, {"tcb_date", "tcb_evaluation", "min"}, f"{what}.fixed.{f}")
        if x["tcb_date"] is not None and not (isinstance(x["tcb_date"], str) and _DAY.fullmatch(x["tcb_date"])):
            raise BaselineRefused("tcb_date", f"{what}.fixed.{f}.tcb_date is neither null nor a YYYY-MM-DD date")
        if x["tcb_evaluation"] is not None and not _is_evaluation(x["tcb_evaluation"]):
            raise BaselineRefused("tcb_evaluation", f"{what}.fixed.{f}.tcb_evaluation is not an integer of at least 1")
        fixed[f] = TdxFix(x["tcb_date"], x["tcb_evaluation"], _tdx_min(x["min"], platforms[f], f"{what}.fixed.{f}"))
    return IntelEntry(o["id"], tuple(o["cves"]), pub, o["summary"], o["source"], dict(sorted(fixed.items())))


def packaged_baseline_path() -> Path:
    """The baseline this SDK release ships (``occam/_tcb/tcb-baseline.json``)."""
    return Path(__file__).resolve().parent / "_tcb" / "tcb-baseline.json"


def packaged_baseline() -> Baseline:
    """The baseline this SDK release ships, read and checked."""
    return load_baseline(packaged_baseline_path().read_bytes())


def generation_baseline(baseline: Baseline, generation: str) -> dict[str, int] | None:
    """The TCB a platform of ``generation`` needs to meet every bulletin
    that gives a value for it, component by component the highest; ``None``
    when no bulletin gives one."""
    want: dict[str, int] = {}
    for e in baseline.amd:
        fx = e.fixed.get(generation)
        if fx is None or fx.min is None:
            continue
        for c, v in fx.min.items():
            want[c] = max(want.get(c, 0), v)
    return {c: want[c] for c in COMPONENTS if c in want} or None


def required_tcb(baseline: Baseline, generation: str) -> tuple[dict[str, int], list[str]]:
    """``(components, ids without a value)``: :func:`generation_baseline` (``{}``
    for none), and the bulletins that give no value for the generation,
    under which no platform of it can be called current. A bulletin that
    does not affect the generation is in neither."""
    none = [e.id for e in baseline.amd if generation not in e.not_affected
            and (e.fixed.get(generation) is None or e.fixed[generation].min is None)]
    return generation_baseline(baseline, generation) or {}, none


def right_firmware(baseline: Baseline) -> list[dict[str, Any]]:
    """The "right firmware" row of each generation: its baseline, the
    distinct firmware (PI) and SEV firmware names its bulletins give (in
    file order), the bulletins naming it, and those of them without a value;
    ``bulletins_not_affected``, the bulletins that do not affect it, only
    when there is one."""
    rows = []
    for gen in GENERATIONS:
        fws, sevs, bulletins, without, unaffected = [], [], [], [], []
        for e in baseline.amd:
            if gen in e.not_affected:
                unaffected.append(e.id)
                continue
            fx = e.fixed.get(gen)
            if fx is None:
                continue
            bulletins.append(e.id)
            if fx.min is None:
                without.append(e.id)
            if fx.firmware is not None and fx.firmware not in fws:
                fws.append(fx.firmware)
            if fx.sev_firmware is not None and fx.sev_firmware not in sevs:
                sevs.append(fx.sev_firmware)
        row: dict[str, Any] = {"generation": gen, "min": generation_baseline(baseline, gen), "firmware": fws,
                               "sev_firmware": sevs, "bulletins": bulletins, "bulletins_without_value": without}
        if unaffected:
            row["bulletins_not_affected"] = unaffected
        rows.append(row)
    return rows


def tdx_platform_min(baseline: Baseline, fmspc: str) -> dict[str, Any] | None:
    """The TCB a TDX platform of this FMSPC needs to meet every Intel entry
    giving a value for it: each part the highest (``sgx`` and ``tdx``
    component by component, ``tdx_module`` module by module); ``None`` when
    no entry gives one."""
    out: dict[str, Any] = {}
    for e in baseline.intel_tdx:
        fx = e.fixed.get(fmspc)
        if fx is None or fx.min is None:
            continue
        for part in ("sgx", "tdx"):
            if part in fx.min:
                have = out.get(part, [0] * 16)
                out[part] = [max(a, b) for a, b in zip(have, fx.min[part])]
        if "pcesvn" in fx.min:
            out["pcesvn"] = max(out.get("pcesvn", 0), fx.min["pcesvn"])
        for m, svn in fx.min.get("tdx_module", {}).items():
            mods = out.setdefault("tdx_module", {})
            mods[m] = max(mods.get(m, 0), svn)
    if "tdx_module" in out:
        out["tdx_module"] = dict(sorted(out["tdx_module"].items()))
    return {p: out[p] for p in TDX_PARTS if p in out} or None


def right_tdx(baseline: Baseline) -> list[dict[str, Any]]:
    """The Intel "right TCB" row of each covered FMSPC: its TCB evaluation,
    module identities, :func:`tdx_platform_min`, the ``tcb_date`` of each
    fixing level (Intel names a TCB recovery by its date, file order), the
    entries naming it and those of them without a value."""
    rows = []
    for f, p in baseline.tdx_platforms.items():
        dates, ids, without = [], [], []
        for e in baseline.intel_tdx:
            fx = e.fixed.get(f)
            if fx is None:
                continue
            ids.append(e.id)
            if fx.min is None:
                without.append(e.id)
            if fx.tcb_date is not None and fx.tcb_date not in dates:
                dates.append(fx.tcb_date)
        rows.append({"fmspc": f, "tcb_evaluation": p["tcb_evaluation"], "tdx_modules": list(p["tdx_modules"]),
                     "min": tdx_platform_min(baseline, f), "tcb_dates": dates, "advisories": ids,
                     "advisories_without_value": without})
    return rows


# ---------------------------------------------------------------- the levels

def _level(obj: Any, what: str) -> dict[str, int]:
    if not isinstance(obj, dict):
        raise ValueError(f"{what} is not an object")
    for c in obj:
        if c not in COMPONENTS:
            raise ValueError(f"{what} names {c!r}, not one of {', '.join(COMPONENTS)}")
    out = {}
    for c in COMPONENTS:
        if c in obj:
            out[c] = _int8(obj[c], f"{what}.{c}")
        elif c != "fmc":
            raise ValueError(f"{what} has no {c}")
    return out


def judged_level(levels: Mapping[str, Any]) -> tuple[str, dict[str, int]]:
    """``(label, components)`` of the level an SEV-SNP posture is judged on.

    The lowest of ``committed``, ``launch`` and ``signing`` (when the result
    names it), component by component; ``fmc`` only when every one of them
    carries it. The label is ``lowest_of_committed_launch_signing`` or, a
    result without ``signing``, ``lowest_of_committed_launch``.

    :param levels: ``cpu_claims.snp_tcb`` (``reported`` and ``current`` are
        not read).
    :raises ValueError: a level missing or malformed.
    """
    if not isinstance(levels, Mapping):
        raise ValueError("snp_tcb is not an object")
    present = []
    for name in ("committed", "launch", "signing"):
        if name in levels:
            present.append(_level(levels[name], f"snp_tcb.{name}"))
        elif name != "signing":
            raise ValueError(f"snp_tcb has no {name}")
    keep = [c for c in COMPONENTS if all(c in lv for lv in present)]
    low = {c: min(lv[c] for lv in present) for c in keep}
    return (LEVEL_COMMITTED_LAUNCH_SIGNING if "signing" in levels else LEVEL_COMMITTED_LAUNCH), low


# ---------------------------------------------------------------- the posture

def unknown_posture(level: str, generation: str | None = None) -> dict[str, Any]:
    """The claim when no baseline could be loaded: ``unknown``, nothing listed."""
    out: dict[str, Any] = {"baseline": None}
    if generation is not None:
        out["generation"] = generation
    out.update(level=level, verdict="unknown", advisories=[])
    return out


def _baseline_ref(baseline: Baseline) -> dict[str, Any]:
    return {"revision": baseline.revision, "digest": baseline.digest}


def snp_posture(baseline: Baseline | None, generation: str | None, levels: Mapping[str, Any]) -> dict[str, Any]:
    """The posture claim of an SEV-SNP result, recomputed.

    :param generation: ``Milan``, ``Genoa`` or ``Turin``, or ``None`` when
        unknown: every bulletin is then ``no_value``.
    :param levels: ``cpu_claims.snp_tcb``.
    """
    label, judged = judged_level(levels)
    if baseline is None:
        return unknown_posture(label, generation)
    advisories = []
    for e in baseline.amd:
        if generation is not None and generation in e.not_affected:
            advisories.append({"id": e.id, "status": "met"})
            continue
        fx = e.fixed.get(generation) if generation is not None else None
        if fx is None or fx.min is None:
            advisories.append({"id": e.id, "status": "no_value"})
            continue
        missing = {c: v for c, v in fx.min.items() if c not in judged or judged[c] < v}
        if missing:
            advisories.append({"id": e.id, "status": "behind", "missing": missing})
        else:
            advisories.append({"id": e.id, "status": "met"})
    statuses = [a["status"] for a in advisories]
    if "behind" in statuses:
        verdict = "behind"
    elif not statuses or "no_value" in statuses:
        verdict = "unknown"
    else:
        verdict = "current"
    out: dict[str, Any] = {"baseline": _baseline_ref(baseline)}
    if generation is not None:
        out["generation"] = generation
    out.update(level=label, verdict=verdict, advisories=advisories)
    return out


def _verdict(advisories: list[dict[str, Any]]) -> str:
    statuses = [a["status"] for a in advisories]
    if "behind" in statuses:
        return "behind"
    if not statuses or "no_value" in statuses:
        return "unknown"
    return "current"


def tdx_posture(baseline: Baseline | None, intel_tcb: Mapping[str, Any]) -> dict[str, Any]:
    """The posture claim of an Intel TDX result, recomputed like SEV-SNP's
    against the baseline's Intel entries (the module's rules above).

    :param intel_tcb: ``cpu_claims.intel_tcb`` (its ``fmspc``, ``pce_svn``,
        ``sgx_tcb_components`` and ``tee_tcb_svn`` are read). A level that
        cannot be read (no ``TEE_TCB_SVN``, not sixteen SGX components) is
        judged ``no_value`` on every entry, never ``current``.
    :raises ValueError: ``intel_tcb`` is not an object.
    """
    if not isinstance(intel_tcb, Mapping):
        raise ValueError("intel_tcb is not an object")
    if baseline is None:
        return unknown_posture(TDX_LEVEL)
    fmspc = intel_tcb.get("fmspc")
    plat = baseline.tdx_platforms.get(fmspc) if isinstance(fmspc, str) else None
    sgx, pce, raw = intel_tcb.get("sgx_tcb_components"), intel_tcb.get("pce_svn"), intel_tcb.get("tee_tcb_svn")
    tee = bytes.fromhex(raw) if isinstance(raw, str) and re.fullmatch(r"[0-9a-f]{32}", raw) else None
    readable = (plat is not None and tee is not None and _is_int(pce)
                and isinstance(sgx, list) and len(sgx) == 16 and all(_is_int(x) for x in sgx))
    advisories: list[dict[str, Any]] = []
    for e in baseline.intel_tdx:
        if not readable:
            advisories.append({"id": e.id, "status": "no_value"})
            continue
        fx = e.fixed.get(fmspc)
        if fx is None:
            advisories.append({"id": e.id, "status": "met"})
            continue
        if fx.min is None:
            advisories.append({"id": e.id, "status": "no_value"})
            continue
        mn, missing, no_value = fx.min, {}, False
        if "sgx" in mn and any(h < r for h, r in zip(sgx, mn["sgx"])):
            missing["sgx"] = list(mn["sgx"])
        if "pcesvn" in mn and pce < mn["pcesvn"]:
            missing["pcesvn"] = mn["pcesvn"]
        if "tdx" in mn and any(tee[i] < mn["tdx"][i] for i in range(2 if tee[1] > 0 else 0, 16)):
            missing["tdx"] = list(mn["tdx"])
        if "tdx_module" in mn:
            module = f"TDX_{tee[1]:02X}"
            if tee[1] == 0:
                no_value = True
            elif module in mn["tdx_module"]:
                if tee[0] < mn["tdx_module"][module]:
                    missing["tdx_module"] = {module: mn["tdx_module"][module]}
            elif module not in plat["tdx_modules"]:
                no_value = True
        if missing:
            advisories.append({"id": e.id, "status": "behind", "missing": missing})
        else:
            advisories.append({"id": e.id, "status": "no_value" if no_value else "met"})
    return {"baseline": _baseline_ref(baseline), "level": TDX_LEVEL, "verdict": _verdict(advisories),
            "advisories": advisories}


# ---------------------------------------------------------------- the claim

@dataclass(frozen=True)
class ClaimAdvisory:
    id: str
    status: str
    #: SEV-SNP components to an integer; TDX parts (``sgx``, ``tdx`` lists,
    #: ``pcesvn``, ``tdx_module`` an object).
    missing: dict[str, Any] = field(default_factory=dict)
    of_interest: bool = False


@dataclass(frozen=True)
class Posture:
    """A posture claim, read and checked."""

    baseline_revision: int | None
    baseline_digest: str | None
    level: str
    verdict: str
    advisories: tuple[ClaimAdvisory, ...]
    #: SEV-SNP: the generation the service named, ``None`` when it did not.
    generation: str | None = None
    #: The processor platform the service read: SEV-SNP
    #: ``Milan``, ``Genoa``, ``Siena`` or ``Turin``, TDX the Xeon family of
    #: the FMSPC (``Emerald Rapids``, ...); ``None`` when it named none.
    platform: str | None = None

    def advisory(self, advisory_id: str) -> ClaimAdvisory | None:
        for a in self.advisories:
            if a.id == advisory_id:
                return a
        return None


def read_claim(value: Any) -> Posture:
    """Read ``cpu_claims.tcb_posture``, every rule checked.

    A key this version does not know is ignored, as a verifier must ignore a
    claim it does not know; a known key of the wrong form, or a SEV-SNP
    claim whose verdict contradicts its advisories, is refused.

    :raises ValueError: naming the rule.
    """
    if not isinstance(value, dict):
        raise ValueError("tcb_posture is not an object")
    for k in ("baseline", "level", "verdict", "advisories"):
        if k not in value:
            raise ValueError(f"tcb_posture has no {k}")
    b = value["baseline"]
    if b is None:
        rev = dig = None
    elif isinstance(b, dict):
        rev, dig = b.get("revision"), b.get("digest")
        if not _is_int(rev) or not 1 <= rev <= 0xFFFF_FFFF:
            raise ValueError(f"tcb_posture.baseline.revision is not an integer of at least 1: {rev!r}")
        if not isinstance(dig, str) or not _HEX64.fullmatch(dig):
            raise ValueError("tcb_posture.baseline.digest is not 64 lower-case hex characters")
    else:
        raise ValueError("tcb_posture.baseline is neither null nor an object")
    level, verdict = value["level"], value["verdict"]
    if level not in LEVEL_NAMES:
        raise ValueError(f"tcb_posture.level is {level!r}, not one of {', '.join(LEVEL_NAMES)}")
    if verdict not in VERDICTS:
        raise ValueError(f"tcb_posture.verdict is {verdict!r}, not one of {', '.join(VERDICTS)}")
    tdx = level in (TDX_LEVEL, LEGACY_TDX_LEVEL)
    legacy = level == LEGACY_TDX_LEVEL
    generation = value.get("generation")
    if generation is not None:
        if tdx:
            raise ValueError(f"tcb_posture.generation is a SEV-SNP claim's, not under {level}")
        if generation not in GENERATIONS:
            raise ValueError(f"tcb_posture.generation is {generation!r}, not one of {', '.join(GENERATIONS)}")
    platform = value.get("platform")
    if platform is not None and (not isinstance(platform, str) or not 1 <= len(platform) <= 64):
        raise ValueError(f"tcb_posture.platform is {platform!r}, not a name")
    if not isinstance(value["advisories"], list):
        raise ValueError("tcb_posture.advisories is not a list")
    items, seen = [], set()
    for i, a in enumerate(value["advisories"]):
        what = f"tcb_posture.advisories[{i}]"
        if not isinstance(a, dict):
            raise ValueError(f"{what} is not an object")
        aid, status = a.get("id"), a.get("status")
        if not _nonempty(aid):
            raise ValueError(f"{what}.id is not a non-empty string")
        if aid in seen:
            raise ValueError(f"{what}.id {aid!r} is listed twice")
        seen.add(aid)
        if status not in STATUSES:
            raise ValueError(f"{what}.status is {status!r}, not one of {', '.join(STATUSES)}")
        missing: dict[str, Any] = {}
        if "missing" in a:
            m = a["missing"]
            if legacy:
                raise ValueError(f"{what}: an Intel advisory carries no missing components")
            if not isinstance(m, dict) or not m:
                raise ValueError(f"{what}.missing is not a non-empty object")
            missing = _tdx_missing(m, what) if tdx else _snp_missing(m, what)
        of_interest = a.get("of_interest", False)
        if not isinstance(of_interest, bool):
            raise ValueError(f"{what}.of_interest is not a boolean")
        if legacy:
            if status != "behind":
                raise ValueError(f"{what}: an Intel advisory is listed behind only, not {status!r}")
            if missing:
                raise ValueError(f"{what}: an Intel advisory carries no missing components")
        else:
            if of_interest:
                raise ValueError(f"{what}: of_interest is an Intel advisory's of an earlier service (intel_tcb_level)")
            if (status == "behind") != bool(missing):
                raise ValueError(f"{what}: missing is given exactly when the status is behind")
        items.append(ClaimAdvisory(aid, status, missing, of_interest))
    if legacy:
        if b is None and any(a.of_interest for a in items):
            raise ValueError("tcb_posture names no baseline: no Intel advisory can be flagged of_interest")
    else:
        if b is None and (verdict != "unknown" or items):
            raise ValueError("tcb_posture names no baseline: its verdict is unknown and it lists nothing")
        statuses = [a.status for a in items]
        expected = ("behind" if "behind" in statuses
                    else "unknown" if not statuses or "no_value" in statuses else "current")
        if verdict != expected:
            raise ValueError(f"tcb_posture.verdict is {verdict!r} while its advisories say {expected!r}")
    return Posture(rev, dig, level, verdict, tuple(items), generation, platform)


def _snp_missing(m: dict, what: str) -> dict[str, int]:
    for c in m:
        if c not in COMPONENTS:
            raise ValueError(f"{what}.missing names {c!r}, not one of {', '.join(COMPONENTS)}")
        _int8(m[c], f"{what}.missing.{c}")
    return {c: m[c] for c in COMPONENTS if c in m}


def _tdx_missing(m: dict, what: str) -> dict[str, Any]:
    for c, v in m.items():
        if c not in TDX_PARTS:
            raise ValueError(f"{what}.missing names {c!r}, not one of {', '.join(TDX_PARTS)}")
        ok = (_svns(v) if c in ("sgx", "tdx")
              else _is_int(v) and 0 <= v <= 0xFFFF if c == "pcesvn"
              else isinstance(v, dict) and len(v) == 1
              and all(_MODULE.fullmatch(k) and _is_int(x) and 0 <= x <= 255 for k, x in v.items()))
        if not ok:
            raise ValueError(f"{what}.missing.{c} is not a TDX {c}")
    return {c: m[c] for c in TDX_PARTS if c in m}


# ---------------------------------------------------------------- the reader's view

#: Intel publishes an advisory's page under its identifier, in lower case.
INTEL_ADVISORY_URL = "https://www.intel.com/content/www/us/en/security-center/advisory/{}.html"


def advisory_url(advisory_id: str, baseline: Baseline | None = None) -> str | None:
    """The page of an advisory: the baseline's citation for an AMD bulletin,
    Intel's page for an ``INTEL-SA-*``, else ``None``."""
    if baseline is not None:
        e = baseline.entry(advisory_id)
        if e is not None:
            return e.source
    if _INTEL_SA.fullmatch(advisory_id):
        return INTEL_ADVISORY_URL.format(advisory_id.lower())
    return None


@dataclass(frozen=True)
class Advisory:
    """One advisory of a result, as the claim and the recomputation say it.

    ``status`` is the one a decision rests on: ``behind`` when either side
    says so, ``met`` when every side that lists it says ``met``, else
    ``no_value``. ``claim_status`` and ``recomputed_status`` keep each side's
    word (``None`` when that side does not list it); :attr:`disagrees` says
    when they differ.
    """

    id: str
    status: str
    cves: tuple[str, ...] = ()
    url: str | None = None
    missing: dict[str, int] = field(default_factory=dict)
    claim_status: str | None = None
    recomputed_status: str | None = None
    summary: str | None = None
    #: The firmware (AMD's Platform Initialization package) and the SEV
    #: firmware the bulletin names for the result's generation.
    firmware: str | None = None
    sev_firmware: str | None = None
    of_interest: bool = False
    #: TDX: the ``tcbDate`` of the Intel TCB level that fixes it for the
    #: result's FMSPC (Intel names a TCB recovery by its date).
    tcb_date: str | None = None

    @property
    def disagrees(self) -> bool:
        return (self.claim_status is not None and self.recomputed_status is not None
                and self.claim_status != self.recomputed_status)


@dataclass(frozen=True)
class PostureView:
    """What :func:`posture_of` read: the claim, the recomputation and the
    verdict a decision rests on."""

    verdict: str
    claim: Posture | None
    recomputed: Posture | None
    advisories: tuple[Advisory, ...]
    generation: str | None
    #: Why a side is missing or was set aside, for a reader.
    notes: tuple[str, ...] = ()

    @property
    def same_baseline(self) -> bool:
        """Whether the claim was computed on the very baseline recomputed with."""
        return (self.claim is not None and self.recomputed is not None
                and self.claim.baseline_digest is not None
                and self.claim.baseline_digest == self.recomputed.baseline_digest)


def _cpu(result: Any) -> dict:
    other = getattr(result, "other", None)
    cpu = other.get("cpu_claims") if isinstance(other, dict) else None
    return cpu if isinstance(cpu, dict) else {}


def _is_tdx(result: Any, cpu: dict) -> bool:
    tee = cpu.get("tee") or getattr(result, "tee_type", None)
    return isinstance(tee, str) and tee.startswith("TDX")


def _tdx_fix(entry: Any, fmspc: Any) -> TdxFix | None:
    if not isinstance(entry, IntelEntry) or not isinstance(fmspc, str):
        return None
    return entry.fixed.get(fmspc)


def posture_of(result: Any, baseline: Baseline | None = None, *, generation: str | None = None) -> PostureView:
    """Read a verified result's posture claim and recompute it.

    :param result: an :class:`occam.verify.AttestationResult` (only its
        ``other["cpu_claims"]`` and ``tee_type`` are read).
    :param baseline: the baseline to recompute with; the one this SDK ships
        when ``None``.
    :param generation: the SEV-SNP generation, when you know it; else the
        one the claim names (``generation``, the processor the service's
        verifier read). Without either nothing is recomputed and the claim
        is read alone.
    :raises ValueError: the claim is present and malformed, or the result's
        TCB levels are.
    """
    base = baseline if baseline is not None else packaged_baseline()
    cpu = _cpu(result)
    notes: list[str] = []
    raw_claim = cpu.get("tcb_posture")
    claim = read_claim(raw_claim) if raw_claim is not None else None
    if claim is None:
        notes.append("the result carries no tcb_posture claim (a service that predates it)")
    recomputed = None
    gen = generation
    intel = cpu.get("intel_tcb") if isinstance(cpu.get("intel_tcb"), dict) else None
    if _is_tdx(result, cpu):
        if intel is not None and isinstance(intel.get("fmspc"), str):
            recomputed = read_claim(tdx_posture(base, intel))
            if claim is not None and claim.level == LEGACY_TDX_LEVEL:
                notes.append("the claim is Intel's verdict (an earlier service), recomputed against "
                             "the baseline's Intel entries")
        else:
            notes.append("the result carries no intel_tcb: the TDX posture is not recomputed")
    else:
        levels = cpu.get("snp_tcb")
        if not isinstance(levels, dict):
            notes.append("the result carries no snp_tcb: nothing to recompute")
        else:
            gen = generation or (claim.generation if claim is not None else None)
            if gen is None:
                notes.append("the result does not name its processor generation: not recomputed; "
                             "pass the generation to recompute")
            elif claim is not None and claim.generation is not None and claim.generation != gen:
                notes.append(f"the claim names generation {claim.generation}, recomputed as {gen}")
            else:
                recomputed = read_claim(snp_posture(base, gen, levels))
    sides = [p.verdict for p in (claim, recomputed) if p is not None]
    if not sides:
        verdict = "unknown"
    elif "behind" in sides:
        verdict = "behind"
    elif all(v == "current" for v in sides):
        verdict = "current"
    else:
        verdict = "unknown"
    ids = list(dict.fromkeys([a.id for a in (claim.advisories if claim else ())] +
                             [a.id for a in (recomputed.advisories if recomputed else ())]))
    items = []
    for aid in ids:
        c = claim.advisory(aid) if claim else None
        r = recomputed.advisory(aid) if recomputed else None
        st = [x.status for x in (c, r) if x is not None]
        status = "behind" if "behind" in st else "met" if all(s == "met" for s in st) else "no_value"
        missing = dict((r.missing if r and r.missing else None) or (c.missing if c else {}) or {})
        entry = base.entry(aid)
        fx = entry.fixed.get(gen) if isinstance(entry, BaselineEntry) and gen is not None else None
        tfx = _tdx_fix(entry, intel.get("fmspc") if intel is not None else None)
        items.append(Advisory(
            id=aid, status=status, cves=entry.cves if entry else (), url=advisory_url(aid, base),
            missing=missing, claim_status=c.status if c else None, recomputed_status=r.status if r else None,
            summary=entry.summary if entry else None, firmware=fx.firmware if fx else None,
            sev_firmware=fx.sev_firmware if fx else None,
            of_interest=bool((c and c.of_interest) or (r and r.of_interest)),
            tcb_date=tfx.tcb_date if tfx else None,
        ))
    view = PostureView(verdict, claim, recomputed, tuple(items), gen, tuple(notes))
    if claim is not None and recomputed is not None and claim.verdict != recomputed.verdict:
        why = ("under the same baseline" if view.same_baseline
               else f"the service judged with baseline revision {claim.baseline_revision}, "
                    f"this reader with revision {recomputed.baseline_revision}")
        view = PostureView(verdict, claim, recomputed, tuple(items), gen,
                           tuple(notes) + (f"the claim says {claim.verdict}, the recomputation {recomputed.verdict} "
                                           f"({why})",))
    return view


def list_advisories(result: Any, baseline: Baseline | None = None, *,
                    generation: str | None = None) -> list[Advisory]:
    """The advisories of a verified result: the claim's and the
    recomputation's, each with both sides' word (:attr:`Advisory.disagrees`).

    Recomputed from ``cpu_claims.snp_tcb`` (or Intel's level for TDX)
    against ``baseline``, the one this SDK ships when ``None``; see
    :func:`posture_of`.
    """
    return list(posture_of(result, baseline, generation=generation).advisories)


def missing_text(missing: Mapping[str, Any], judged: Mapping[str, int] | None = None) -> str:
    """``snp>=8`` (or ``snp=6<8`` when the judged level is given); TDX parts
    as ``sgx>=[5,5,2,2,6,1,0,5]`` (the trailing zeros of the sixteen SVNs
    dropped), ``pcesvn>=13``, ``TDX_01>=15``."""
    parts = []
    for c, v in missing.items():
        if isinstance(v, list):
            shown = list(v)
            while shown and shown[-1] == 0:
                shown.pop()
            parts.append(f"{c}>=[{','.join(str(x) for x in shown)}]")
        elif isinstance(v, dict):
            parts.extend(f"{m}>={x}" for m, x in v.items())
        elif judged is not None and c in judged:
            parts.append(f"{c}={judged[c]}<{v}")
        else:
            parts.append(f"{c}>={v}")
    return ",".join(parts)


# ---------------------------------------------------------------- the command line

def parse_tcb_text(text: str) -> dict[str, int]:
    """``fmc=1,bl=3,tee=2,snp=6,ucode=98`` into a level (``fmc`` optional)."""
    out: dict[str, int] = {}
    for part in text.split(","):
        k, sep, v = part.strip().partition("=")
        if not sep or k not in COMPONENTS or k in out:
            raise ValueError(f"{text!r}: name each of bl, tee, snp, ucode (and fmc) once, as name=value")
        try:
            out[k] = _int8(int(v, 0), k)
        except ValueError:
            raise ValueError(f"{text!r}: {k}={v} is not an integer from 0 to 255") from None
    return _level(out, "the TCB")


def _load_for_cli(path: str | None) -> Baseline:
    p = Path(path or os.environ.get("OCCAM_TCB_BASELINE") or packaged_baseline_path())
    return load_baseline(p.read_bytes())


def _cell(v: Any) -> str:
    return "-" if v in (None, "") else str(v).replace("|", "/")


def host_report_lines(baseline: Baseline, generation: str | None, tcb: Mapping[str, int] | None) -> list[str]:
    """The lines ``host-report`` prints, ``|``-separated, ``-`` for nothing:

    - ``baseline|<revision>|<sha256>|<issued>``;
    - ``verdict|<current|behind|unknown>`` (``unknown`` without a TCB);
    - per bulletin ``advisory|<id>|<met|behind|no_value|unread|not_affected>|<missing>|<firmware>|<sev_firmware>|<source>|<cves>``
      (``not_affected``: the bulletin does not affect the generation, whatever the TCB),
      ``missing`` as ``snp=6<8`` (the platform's value, then the one required).
    """
    out = [f"baseline|{baseline.revision}|{baseline.digest}|{baseline.issued}"]
    if tcb is not None:
        claim = snp_posture(baseline, generation, {"committed": dict(tcb), "launch": dict(tcb)})
        statuses = {a["id"]: a for a in claim["advisories"]}
        out.append(f"verdict|{claim['verdict']}")
    else:
        statuses = {}
        out.append("verdict|unknown")
    for e in baseline.amd:
        fx = e.fixed.get(generation) if generation else None
        a = statuses.get(e.id)
        if generation and generation in e.not_affected:
            status, a = "not_affected", None
        elif a is None:
            status = "no_value" if fx is None or fx.min is None else "unread"
        else:
            status = a["status"]
        missing = missing_text(a["missing"], tcb) if a and "missing" in a else (
            missing_text(fx.min) if fx is not None and fx.min and status == "unread" else "")
        out.append("|".join(["advisory", e.id, status, _cell(missing), _cell(fx.firmware if fx else None),
                             _cell(fx.sev_firmware if fx else None), _cell(e.source), _cell(",".join(e.cves))]))
    return out


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="tcb_posture",
        description="Read oCCAM's security-bulletin baseline and judge a platform TCB against it.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    rq = sub.add_parser("required", help="the TCB and firmware each generation (and TDX FMSPC) needs to be current")
    rq.add_argument("--baseline", help="a baseline file (default: the one this SDK ships, or $OCCAM_TCB_BASELINE)")
    hr = sub.add_parser("host-report", help="a platform TCB against the baseline, one line per bulletin")
    hr.add_argument("--baseline", help="a baseline file (default: the one this SDK ships, or $OCCAM_TCB_BASELINE)")
    hr.add_argument("--generation", help="Milan, Genoa or Turin; none: every bulletin no_value")
    hr.add_argument("--tcb", help="the platform's TCB, fmc=..,bl=..,tee=..,snp=..,ucode=..; none: not read")
    a = ap.parse_args(argv)
    try:
        base = _load_for_cli(a.baseline)
        if a.cmd == "required":
            print(f"oCCAM's baseline revision {base.revision} ({base.issued}), sha256 {base.digest}")
            for row in right_firmware(base):
                if not row["bulletins"]:
                    continue
                need = ", ".join(f"{c}>={v}" for c, v in (row["min"] or {}).items()) or "no value"
                fws = row["firmware"]
                none = row["bulletins_without_value"]
                unaffected = row.get("bulletins_not_affected") or []
                print(f"{row['generation']}: {need}" + (f"; firmware {', '.join(fws)}" if fws else "") +
                      (f"; no value from {', '.join(none)}" if none else "") +
                      (f"; not affected by {', '.join(unaffected)}" if unaffected else ""))
            for row in right_tdx(base):
                need = missing_text(row["min"]) if row["min"] else "no value"
                none = row["advisories_without_value"]
                print(f"TDX FMSPC {row['fmspc']} (Intel evaluation {row['tcb_evaluation']}): {need}"
                      + (f"; TCB recovery of {', '.join(row['tcb_dates'])}" if row["tcb_dates"] else "")
                      + (f"; no value from {', '.join(none)}" if none else ""))
            return 0
        tcb = parse_tcb_text(a.tcb) if a.tcb else None
        for line in host_report_lines(base, a.generation or None, tcb):
            print(line)
        return 0
    except (OSError, ValueError) as e:
        print(f"tcb_posture: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
