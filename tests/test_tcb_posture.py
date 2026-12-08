"""``occam.tcb_posture`` and ``require_tcb_posture``: the security-bulletin
baseline this SDK ships, the posture claim a result carries, its
recomputation, and the refusals.

The shared vectors (the baselines, claims and refusals both halves read) are
held by the repository's own test of them; these run on the packaged
baseline alone.
"""

from __future__ import annotations

import copy
import io
import json
import subprocess
import sys
from contextlib import redirect_stdout

import pytest

from occam import tcb_posture as tp
from occam.errors import VerificationError
from occam.verify import AttestationResult, require_tcb_posture

BASE = tp.packaged_baseline()
# The packaged baseline as revision 1 had it: AMD-SB-3059 without a value for
# Milan, which the rule "no value, never current" is tested on.
_nv = json.loads(tp.packaged_baseline_path().read_text(encoding="utf-8"))
_nv["amd"][0]["fixed"]["Milan"] = {"firmware": None, "sev_firmware": "SEV 1.3A.03", "min": None}
BASE_NO_MILAN = tp.load_baseline(json.dumps(_nv))
# The packaged baseline cut to AMD-SB-3059, as revision 3 had it: since
# revision 4, AMD-SB-3058 names Turin alone and AMD-SB-3054 no Genoa, so no
# Milan or Genoa platform can be current under the packaged baseline (a
# generation absent from a bulletin is no_value). The rules that need one
# current are tested on this one.
_one = json.loads(tp.packaged_baseline_path().read_text(encoding="utf-8"))
_one["amd"] = [b for b in _one["amd"] if b["id"] == "AMD-SB-3059"]
BASE_ONE = tp.load_baseline(json.dumps(_one))
MILAN_31 = {"bl": 3, "tee": 0, "snp": 31, "ucode": 200}
MILAN_24 = {"bl": 3, "tee": 0, "snp": 24, "ucode": 200}
REF_TURIN = {"fmc": 1, "bl": 3, "tee": 2, "snp": 6, "ucode": 98}  # TCB 0103020600000062
FIXED_TURIN = dict(REF_TURIN, snp=8)
# cpu_claims.intel_tcb of a TD on a Xeon 6542Y and of one on a Xeon 6527P,
# the SVNs as their PCK certificates and TD
# reports carry them; Intel's standard-feed level is UpToDate for both.
LAB_TD = {"fmspc": "b0c06f000000", "pce_id": "0000", "pce_svn": 11,
          "sgx_tcb_components": [4, 4, 2, 2, 4, 1, 0, 5] + [0] * 8,
          "tee_tcb_svn": "0c010400000000000000000000000000",
          "level": {"status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z"}}
GNR_TD = {"fmspc": "70a06d070000", "pce_id": "0000", "pce_svn": 13,
          "sgx_tcb_components": [8, 8, 2, 2, 7, 1, 0, 2] + [0] * 8,
          "tee_tcb_svn": "09030800000000000000000000000000",
          "level": {"status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z"}}
LEGACY_TDX_CLAIM = {"baseline": None, "level": "intel_tcb_level", "verdict": "behind",
                    "advisories": [{"id": "INTEL-SA-00615", "status": "behind"}]}


def snp_levels(level, *, launch=None, signing=None):
    out = {"reported": level, "current": level, "committed": level, "launch": launch or level}
    if signing is not None:
        out["signing"] = signing
    return out


def result(tee="SEV_SNP", *, levels=None, claim="compute", intel=None, generation="Turin"):
    cpu = {}
    if levels is not None:
        cpu["snp_tcb"] = levels
    if intel is not None:
        cpu["intel_tcb"] = intel
    if claim == "compute":
        claim = (tp.snp_posture(BASE, generation, levels) if tee.startswith("SEV")
                 else tp.tdx_posture(BASE, intel))
    if claim is not None:
        cpu["tcb_posture"] = claim
    return AttestationResult.from_claims({
        "iss": "https://cp.example.net/api", "sub": "e", "jti": "j", "iat": 1, "exp": 2, "aud": ["a"],
        "tee_type": tee, "cpu_claims": cpu,
    })


# --- the packaged baseline -------------------------------------------------

def test_the_packaged_baseline_loads_and_names_its_bulletin():
    assert BASE.revision >= 1
    e = BASE.entry("AMD-SB-3059")
    assert e is not None and "CVE-2026-0462" in e.cves
    assert e.fixed["Turin"].min == {"snp": 8} and e.fixed["Turin"].firmware == "TurinPI_1.0.0.C"
    assert e.fixed["Genoa"].min == {"snp": 30}
    assert e.fixed["Milan"].min == {"snp": 31} and e.fixed["Milan"].firmware == "MilanPI-SP3_1.0.0.L"


def test_the_digest_is_the_files_bytes():
    import hashlib
    assert BASE.digest == hashlib.sha256(tp.packaged_baseline_path().read_bytes()).hexdigest()


def test_the_derived_baseline_per_generation():
    # Component by component the highest of the bulletins naming the
    # generation; the bulletins that do not name it listed, in file order.
    assert tp.required_tcb(BASE, "Turin") == ({"snp": 8}, [])
    assert tp.required_tcb(BASE, "Milan") == ({"snp": 31}, ["AMD-SB-3058"])
    assert tp.required_tcb(BASE, "Genoa") == ({"snp": 30}, ["AMD-SB-3054", "AMD-SB-3058"])
    assert tp.required_tcb(BASE_NO_MILAN, "Milan") == ({"snp": 30}, ["AMD-SB-3059", "AMD-SB-3058"])
    assert tp.required_tcb(BASE_ONE, "Milan") == ({"snp": 31}, [])
    _nv_one = copy.deepcopy(_one)
    _nv_one["amd"][0]["fixed"]["Milan"] = {"firmware": None, "sev_firmware": "SEV 1.3A.03", "min": None}
    assert tp.required_tcb(tp.load_baseline(json.dumps(_nv_one)), "Milan") == ({}, ["AMD-SB-3059"])


@pytest.mark.parametrize("mutate,rule", [
    (lambda d: d.update(schema="x"), "schema"),
    (lambda d: d.update(revision=0), "revision"),
    (lambda d: d.update(extra=1), "unknown key"),
    (lambda d: d["amd"][0]["fixed"]["Turin"]["min"].update(snp=256), "0 to 255"),
    (lambda d: d["amd"][0]["fixed"]["Turin"]["min"].update(microcode=1), "microcode"),
    (lambda d: d["amd"].append(copy.deepcopy(d["amd"][0])), "twice"),
    (lambda d: d["amd"][0].update(source="http://x"), "https"),
])
def test_a_malformed_baseline_is_refused(mutate, rule):
    doc = json.loads(tp.packaged_baseline_path().read_text(encoding="utf-8"))
    mutate(doc)
    with pytest.raises(ValueError, match=rule):
        tp.load_baseline(json.dumps(doc))


# --- the posture ------------------------------------------------------------

def test_the_reference_turin_tcb_is_behind_amd_sb_3059():
    claim = tp.snp_posture(BASE, "Turin", snp_levels(REF_TURIN))
    assert claim["verdict"] == "behind" and claim["level"] == "lowest_of_committed_launch"
    assert claim["generation"] == "Turin"
    assert claim["advisories"] == [{"id": "AMD-SB-3059", "status": "behind", "missing": {"snp": 8}},
                                   {"id": "AMD-SB-3037", "status": "met"},
                                   {"id": "AMD-SB-3054", "status": "met"},
                                   {"id": "AMD-SB-3058", "status": "met"}]
    assert claim["baseline"] == {"revision": BASE.revision, "digest": BASE.digest}


def test_a_guest_launched_before_the_fix_stays_behind():
    claim = tp.snp_posture(BASE, "Turin", snp_levels(FIXED_TURIN, launch=REF_TURIN))
    assert (claim["level"], claim["verdict"]) == ("lowest_of_committed_launch", "behind")


def test_the_key_that_signed_is_judged_too():
    claim = tp.snp_posture(BASE, "Turin", snp_levels(FIXED_TURIN, signing=REF_TURIN))
    assert (claim["level"], claim["verdict"]) == ("lowest_of_committed_launch_signing", "behind")


def test_a_generation_without_a_value_is_unknown_never_current():
    # Every value given is met; the bulletins without one keep it unknown.
    claim = tp.snp_posture(BASE_NO_MILAN, "Milan", snp_levels(MILAN_31))
    assert claim["verdict"] == "unknown"
    assert claim["advisories"] == [{"id": "AMD-SB-3059", "status": "no_value"},
                                   {"id": "AMD-SB-3037", "status": "met"},
                                   {"id": "AMD-SB-3054", "status": "met"},
                                   {"id": "AMD-SB-3058", "status": "no_value"}]
    # A bulletin that does not name the generation is no value too: the
    # packaged baseline's AMD-SB-3058 names Turin alone.
    claim = tp.snp_posture(BASE, "Milan", snp_levels(MILAN_31))
    assert claim["verdict"] == "unknown"
    assert [a["id"] for a in claim["advisories"] if a["status"] == "no_value"] == ["AMD-SB-3058"]
    # A value behind still decides over one missing.
    assert tp.snp_posture(BASE_NO_MILAN, "Milan", snp_levels(MILAN_24))["verdict"] == "behind"


def test_milan_is_judged_against_snp_31():
    claim = tp.snp_posture(BASE, "Milan", snp_levels(MILAN_24))
    assert claim["verdict"] == "behind"
    assert claim["advisories"] == [{"id": "AMD-SB-3059", "status": "behind", "missing": {"snp": 31}},
                                   {"id": "AMD-SB-3037", "status": "behind", "missing": {"snp": 30}},
                                   {"id": "AMD-SB-3054", "status": "behind", "missing": {"snp": 30}},
                                   {"id": "AMD-SB-3058", "status": "no_value"}]
    assert tp.snp_posture(BASE_ONE, "Milan", snp_levels(MILAN_31))["verdict"] == "current"


def test_no_baseline_is_unknown():
    assert tp.snp_posture(None, "Turin", snp_levels(FIXED_TURIN)) == {
        "baseline": None, "generation": "Turin", "level": "lowest_of_committed_launch", "verdict": "unknown",
        "advisories": []}


def test_tdx_is_judged_like_sev_snp_not_by_intels_verdict():
    # Intel's standard feed says UpToDate for this test TD; the baseline's
    # Intel entries, read from Intel's evaluation 22, say behind.
    claim = tp.tdx_posture(BASE, LAB_TD)
    assert claim["verdict"] == "behind" and claim["level"] == "pck_and_tee_tcb_svn"
    behind = {a["id"]: a.get("missing") for a in claim["advisories"] if a["status"] == "behind"}
    assert sorted(behind) == ["INTEL-SA-01314", "INTEL-SA-01397", "INTEL-SA-01419", "INTEL-SA-01436",
                              "INTEL-SA-01439", "INTEL-SA-01442"]
    assert behind["INTEL-SA-01419"] == {"tdx_module": {"TDX_01": 15}}
    assert behind["INTEL-SA-01439"]["sgx"][:8] == [5, 5, 2, 2, 6, 1, 0, 5]
    assert {a["id"]: a["status"] for a in claim["advisories"]}["INTEL-SA-01379"] == "met", "not affected"
    assert tp.tdx_posture(BASE, GNR_TD)["verdict"] == "current"
    assert tp.tdx_posture(BASE, dict(LAB_TD, fmspc="90c06f000000"))["verdict"] == "unknown"
    assert tp.tdx_posture(None, LAB_TD) == {"baseline": None, "level": "pck_and_tee_tcb_svn",
                                            "verdict": "unknown", "advisories": []}


def test_the_intel_entries_and_their_right_tcb():
    e = BASE.entry("INTEL-SA-01439")
    assert e is not None and e.fixed["b0c06f000000"].tcb_date == "2026-08-12"
    assert e.fixed["b0c06f000000"].min["pcesvn"] == 11
    (row,) = [r for r in tp.right_tdx(BASE) if r["fmspc"] == "b0c06f000000"]
    assert row["tcb_evaluation"] == 22 and row["min"]["tdx_module"] == {"TDX_01": 15, "TDX_03": 9}
    assert tp.missing_text(row["min"]) == "sgx>=[5,5,2,2,6,1,0,5],pcesvn>=11,tdx>=[5,0,5],TDX_01>=15,TDX_03>=9"


def test_each_computed_claim_reads_back():
    for c in (tp.snp_posture(BASE, "Turin", snp_levels(REF_TURIN)),
              tp.snp_posture(BASE, "Milan", snp_levels(REF_TURIN)),
              tp.snp_posture(None, "Turin", snp_levels(REF_TURIN)),
              tp.tdx_posture(BASE, LAB_TD), tp.tdx_posture(None, LAB_TD), LEGACY_TDX_CLAIM):
        tp.read_claim(c)


@pytest.mark.parametrize("mutate,rule", [
    (lambda c: c.update(verdict="current"), "advisories say"),
    (lambda c: c["advisories"][0].pop("missing"), "missing is given exactly"),
    (lambda c: c.update(level="committed"), "level"),
    (lambda c: c.update(generation="Rome"), "generation"),
    (lambda c: c.update(level="intel_tcb_level"), "generation"),
    (lambda c: c["baseline"].update(digest="AB" * 32), "digest"),
    (lambda c: c.pop("advisories"), "no advisories"),
    (lambda c: c.pop("verdict"), "no verdict"),
    (lambda c: c.update(verdict="ok"), "verdict is 'ok'"),
    (lambda c: c["baseline"].update(digest="ab" * 31), "digest"),
    (lambda c: c["baseline"].update(revision=0), "revision"),
    (lambda c: c["advisories"][0].update(status="fixed"), "status"),
    (lambda c: c["advisories"].append({"id": "AMD-SB-1", "status": "met", "missing": {"snp": 1}}),
     "missing is given exactly"),
    (lambda c: c["advisories"][0].update(missing={"microcode": 1}), "microcode"),
    (lambda c: c["advisories"][0].update(missing={"snp": 300}), "0 to 255"),
    (lambda c: c["advisories"].append(dict(c["advisories"][0])), "twice"),
    (lambda c: c.update(verdict="current", advisories=[]), "advisories say"),
    (lambda c: c.update(verdict="current", advisories=[{"id": "AMD-SB-3059", "status": "no_value"}]),
     "advisories say"),
    (lambda c: c.update(verdict="behind", advisories=[{"id": "AMD-SB-3059", "status": "met"}]), "advisories say"),
    (lambda c: c.update(baseline=None), "names no baseline"),
    (lambda c: c["advisories"][0].update(of_interest=True), "Intel advisory's"),
])
def test_a_malformed_claim_is_refused(mutate, rule):
    c = tp.snp_posture(BASE, "Turin", snp_levels(REF_TURIN))
    mutate(c)
    with pytest.raises(ValueError, match=rule):
        tp.read_claim(c)


def _first_behind(c):
    return next(a for a in c["advisories"] if a["status"] == "behind")


@pytest.mark.parametrize("mutate,rule", [
    (lambda c: _first_behind(c).update(missing={"snp": 1}), "not one of sgx"),
    (lambda c: _first_behind(c).update(missing={"sgx": [1] * 15}), "not a TDX sgx"),
    (lambda c: _first_behind(c).update(missing={"tdx_module": {"tdx_01": 1}}), "not a TDX tdx_module"),
    (lambda c: _first_behind(c).pop("missing"), "missing is given exactly"),
    (lambda c: _first_behind(c).update(of_interest=True), "of an earlier service"),
    (lambda c: c.update(generation="Turin"), "not under pck_and_tee_tcb_svn"),
    (lambda c: c.update(verdict="current"), "advisories say"),
    (lambda c: c.update(verdict="ok"), "verdict is 'ok'"),
])
def test_a_malformed_tdx_claim_is_refused(mutate, rule):
    c = tp.tdx_posture(BASE, LAB_TD)
    mutate(c)
    with pytest.raises(ValueError, match=rule):
        tp.read_claim(c)


@pytest.mark.parametrize("mutate,rule", [
    (lambda c: c["advisories"][0].update(status="met"), "behind only"),
    (lambda c: c["advisories"][0].update(missing={"snp": 1}), "no missing"),
    (lambda c: c.update(generation="Turin"), "not under intel_tcb_level"),
    (lambda c: c["advisories"][0].update(of_interest=True), "flagged of_interest"),
])
def test_a_malformed_tdx_claim_of_before_is_refused(mutate, rule):
    c = copy.deepcopy(LEGACY_TDX_CLAIM)
    mutate(c)
    with pytest.raises(ValueError, match=rule):
        tp.read_claim(c)


def test_a_tdx_claim_of_before_reads_its_old_way():
    # An earlier service wrote Intel's verdict: current with an
    # advisory listed behind was possible, and still reads.
    old = dict(LEGACY_TDX_CLAIM, verdict="current")
    assert tp.read_claim(old).verdict == "current"


def test_an_unknown_key_of_the_claim_is_ignored():
    c = tp.snp_posture(BASE, "Turin", snp_levels(REF_TURIN))
    c["later"] = {"anything": 1}
    assert tp.read_claim(c).verdict == "behind"


# --- what the result says, and the recomputation ----------------------------

def test_the_result_exposes_its_claim_and_its_advisories():
    r = result(levels=snp_levels(REF_TURIN))
    assert r.tcb_posture["verdict"] == "behind"
    items = {a.id: a for a in r.advisories()}
    a = items.pop("AMD-SB-3059")
    assert (a.id, a.status, a.missing) == ("AMD-SB-3059", "behind", {"snp": 8})
    assert {i: x.status for i, x in items.items()} == {"AMD-SB-3037": "met", "AMD-SB-3054": "met", "AMD-SB-3058": "met"}
    assert "CVE-2026-0462" in a.cves and a.url.startswith("https://www.amd.com/")


def test_a_tdx_result_without_a_claim_is_recomputed_against_the_intel_entries():
    r = result("TDX", claim=None, intel=LAB_TD)
    items = {a.id: a for a in tp.list_advisories(r)}
    a = items["INTEL-SA-01439"]
    assert (a.status, a.recomputed_status, a.claim_status) == ("behind", "behind", None)
    assert a.tcb_date == "2026-08-12" and "CVE-2026-20898" in a.cves
    assert a.url == "https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-01439.html"
    assert items["INTEL-SA-01379"].status == "met"


def test_a_tdx_claim_of_before_is_recomputed_and_said_so():
    r = result("TDX", claim=LEGACY_TDX_CLAIM, intel=GNR_TD)
    view = tp.posture_of(r)
    assert view.claim.level == "intel_tcb_level" and view.recomputed.verdict == "current"
    assert view.verdict == "behind", "either side behind decides"
    assert any("Intel's verdict" in n for n in view.notes)


def test_a_claim_that_disagrees_is_reported():
    lie = tp.snp_posture(BASE, "Turin", snp_levels(FIXED_TURIN))
    r = result(levels=snp_levels(REF_TURIN), claim=lie)
    items = {a.id: a for a in tp.list_advisories(r)}
    a = items.pop("AMD-SB-3059")
    assert not any(x.disagrees for x in items.values())
    assert a.disagrees and (a.claim_status, a.recomputed_status, a.status) == ("met", "behind", "behind")


def test_a_claim_behind_over_levels_that_meet_stays_behind():
    # Either side saying behind decides: the claim's word is never dropped
    # for the recomputation's.
    behind = tp.snp_posture(BASE, "Turin", snp_levels(REF_TURIN))
    r = result(levels=snp_levels(FIXED_TURIN), claim=behind)
    view = tp.posture_of(r)
    assert view.verdict == "behind"
    items = {a.id: a for a in view.advisories}
    a = items.pop("AMD-SB-3059")
    assert not any(x.disagrees for x in items.values())
    assert a.disagrees and (a.claim_status, a.recomputed_status, a.status) == ("behind", "met", "behind")
    assert a.missing == {"snp": 8}


def test_the_generation_is_the_claims_unless_given():
    # The claim names the generation the service's verifier read; the
    # caller's own wins, and a difference is said.
    r = result(levels=snp_levels(REF_TURIN))
    assert tp.posture_of(r).generation == "Turin"
    view = tp.posture_of(r, generation="Genoa")
    assert view.generation == "Genoa" and any("names generation Turin" in n for n in view.notes)
    unnamed = result(levels=snp_levels(REF_TURIN), generation=None)
    view = tp.posture_of(unnamed)
    assert view.recomputed is None and any("does not name its processor generation" in n for n in view.notes)


# --- require_tcb_posture ----------------------------------------------------

def test_require_refuses_the_reference_turin():
    with pytest.raises(VerificationError, match=r"AMD-SB-3059 misses snp>=8"):
        require_tcb_posture(result(levels=snp_levels(REF_TURIN)), current=True)
    with pytest.raises(VerificationError, match=r"advisory AMD-SB-3059 is behind, missing snp>=8 \(install TurinPI_1.0.0.C"):
        require_tcb_posture(result(levels=snp_levels(REF_TURIN)), advisories=["AMD-SB-3059"])


def test_require_admits_the_fixed_turin():
    view = require_tcb_posture(result(levels=snp_levels(FIXED_TURIN)), current=True, advisories=["AMD-SB-3059"])
    assert view.verdict == "current" and view.same_baseline


def test_require_names_what_it_requires():
    with pytest.raises(ValueError):
        require_tcb_posture(result(levels=snp_levels(FIXED_TURIN)))


def test_require_refuses_a_lying_claim_under_the_same_baseline():
    lie = tp.snp_posture(BASE, "Turin", snp_levels(FIXED_TURIN))
    with pytest.raises(VerificationError, match="disagrees"):
        require_tcb_posture(result(levels=snp_levels(REF_TURIN), claim=lie), advisories=["AMD-SB-3059"])


def test_require_does_not_take_a_current_claim_over_a_behind_recomputation_of_another_baseline():
    doc = json.loads(tp.packaged_baseline_path().read_text(encoding="utf-8"))
    doc["revision"] += 1
    doc["amd"][0]["fixed"]["Turin"]["min"] = {"snp": 9}
    mine = tp.load_baseline(json.dumps(doc))
    r = result(levels=snp_levels(FIXED_TURIN))  # current under the shipped baseline
    with pytest.raises(VerificationError, match="not current"):
        require_tcb_posture(r, current=True, baseline=mine)


def test_require_on_genoa_needs_the_generation_or_the_same_baseline():
    genoa = {"bl": 9, "tee": 0, "snp": 30, "ucode": 200}
    # On a baseline where every bulletin gives Genoa a value (BASE_ONE): a
    # claim that names no generation (a generation the verifier did not
    # know) is not recomputed, and accepted on this very baseline only.
    claim = tp.snp_posture(BASE_ONE, "Genoa", snp_levels(genoa))
    claim.pop("generation")
    r = result(levels=snp_levels(genoa), claim=claim)
    assert require_tcb_posture(r, current=True, baseline=BASE_ONE).recomputed is None
    later = copy.deepcopy(_one)
    later["revision"] += 1
    with pytest.raises(VerificationError, match="another baseline"):
        require_tcb_posture(r, current=True, baseline=tp.load_baseline(json.dumps(later)))
    # Given the generation, it is recomputed.
    assert require_tcb_posture(r, current=True, generation="Genoa",
                               baseline=BASE_ONE).recomputed.verdict == "current"
    # The generation the claim names is recomputed with.
    named = result(levels=snp_levels(genoa), generation="Genoa", claim=tp.snp_posture(BASE_ONE, "Genoa",
                                                                                      snp_levels(genoa)))
    assert require_tcb_posture(named, current=True, baseline=BASE_ONE).recomputed.verdict == "current"
    # Under the packaged baseline the same platform is unknown, never current:
    # AMD-SB-3054 and AMD-SB-3058 give Genoa no value.
    packaged = result(levels=snp_levels(genoa), generation="Genoa")
    with pytest.raises(VerificationError, match="unknown, not current"):
        require_tcb_posture(packaged, current=True)


def test_require_refuses_unknown_under_current():
    r = result(levels=snp_levels(MILAN_31), generation="Milan",
               claim=tp.snp_posture(BASE_NO_MILAN, "Milan", snp_levels(MILAN_31)))
    with pytest.raises(VerificationError, match="unknown, not current"):
        require_tcb_posture(r, current=True, generation="Milan", baseline=BASE_NO_MILAN)


def test_require_refuses_an_advisory_without_a_value_for_the_generation():
    r = result(levels=snp_levels(MILAN_24), generation="Milan",
               claim=tp.snp_posture(BASE_NO_MILAN, "Milan", snp_levels(MILAN_24)))
    with pytest.raises(VerificationError, match="advisory AMD-SB-3059 is no_value"):
        require_tcb_posture(r, advisories=["AMD-SB-3059"], generation="Milan", baseline=BASE_NO_MILAN)


def test_require_refuses_an_advisory_nobody_judges():
    with pytest.raises(VerificationError, match="neither"):
        require_tcb_posture(result(levels=snp_levels(FIXED_TURIN)), advisories=["AMD-SB-0000"])


def test_require_on_a_result_without_a_claim_recomputes():
    r = result(levels=snp_levels(REF_TURIN), claim=None)
    with pytest.raises(VerificationError, match="not current"):
        require_tcb_posture(r, current=True, generation="Turin")
    assert require_tcb_posture(result(levels=snp_levels(FIXED_TURIN), claim=None), current=True,
                               generation="Turin").claim is None
    # Without a claim and without a generation, nothing can be judged.
    with pytest.raises(VerificationError, match="unknown"):
        require_tcb_posture(r, current=True)


def test_require_on_tdx_follows_the_baseline_not_intels_status():
    ok = result("TDX", intel=GNR_TD)
    assert require_tcb_posture(ok, current=True).verdict == "current"
    lab = result("TDX", intel=LAB_TD)
    with pytest.raises(VerificationError, match="not current"):
        require_tcb_posture(lab, current=True)
    with pytest.raises(VerificationError, match=r"INTEL-SA-01419 is behind, missing TDX_01>=15"):
        require_tcb_posture(lab, advisories=["INTEL-SA-01419"])
    assert require_tcb_posture(lab, advisories=["INTEL-SA-01379"]).verdict == "behind", "met, not affected"


# --- the command line the host audit runs -----------------------------------

def test_host_report_lines():
    lines = tp.host_report_lines(BASE, "Turin", REF_TURIN)
    assert lines[0] == f"baseline|{BASE.revision}|{BASE.digest}|{BASE.issued}"
    assert lines[1] == "verdict|behind"
    fields = lines[2].split("|")
    assert fields[:6] == ["advisory", "AMD-SB-3059", "behind", "snp=6<8", "TurinPI_1.0.0.C", "SEV 1.3A.0A"]
    assert fields[7] == "CVE-2026-0462"
    assert tp.host_report_lines(BASE, "Turin", FIXED_TURIN)[1:3][0] == "verdict|current"
    milan = tp.host_report_lines(BASE_NO_MILAN, "Milan", MILAN_31)
    assert milan[1] == "verdict|unknown" and milan[2].split("|")[2:5] == ["no_value", "-", "-"]
    milan = tp.host_report_lines(BASE, "Milan", MILAN_24)
    assert milan[1] == "verdict|behind" and milan[2].split("|")[2:5] == ["behind", "snp=24<31", "MilanPI-SP3_1.0.0.L"]
    unread = tp.host_report_lines(BASE, "Turin", None)
    assert unread[1] == "verdict|unknown" and unread[2].split("|")[2:4] == ["unread", "snp>=8"]


def test_the_module_runs_as_a_file_without_the_package():
    # The host audit runs it with a bare interpreter, the package not importable.
    p = subprocess.run([sys.executable, "-I", str(tp.Path(tp.__file__)), "host-report", "--generation", "Turin",
                        "--tcb", "fmc=1,bl=3,tee=2,snp=6,ucode=0x62"], capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    assert "advisory|AMD-SB-3059|behind|snp=6<8|" in p.stdout


@pytest.mark.parametrize("tcb", ["bl=1,tee=1,snp=1", "bl=1,tee=1,snp=1,ucode=1,cpu=2", "bl=1,tee=1,snp=1,ucode=999"])
def test_a_malformed_tcb_is_refused(tcb):
    out = io.StringIO()
    with redirect_stdout(out):
        assert tp.main(["host-report", "--generation", "Turin", "--tcb", tcb]) == 2


def test_required_prints_each_generation():
    out = io.StringIO()
    with redirect_stdout(out):
        assert tp.main(["required"]) == 0
    text = out.getvalue()
    assert "Turin: snp>=8; firmware TurinPI_1.0.0.C" in text and "Milan: snp>=31; firmware MilanPI-SP3_1.0.0.L" in text
