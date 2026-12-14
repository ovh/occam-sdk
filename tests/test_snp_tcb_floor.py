"""``occam.verify.require_snp_tcb``: a tenant's own SEV-SNP TCB floor (GitHub issue #7).

The rule is the service's ``TcbVersion::at_least`` and the floor's form its
``TcbVersion::parse`` (the service's SEV-SNP verifier);
the cases the Rust tests hold are ported here with their values and named:
``the_floor_spec_parses_four_components_and_nothing_else``,
``at_least_is_component_wise_and_not_lexicographic`` and
``turin_fmc_is_compared_and_floored``. A change on the service's side is to
be ported here.

The results are built from the payload of
``vectors/composite_result_v3.json`` (the exact
claims api-gw writes, ``snp_tcb`` included), its composite result verified
end to end once with :func:`occam.verify.verify` under a key of the test.
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import occam  # noqa: E402
from occam.errors import VerificationError  # noqa: E402
from occam.verify import (  # noqa: E402
    AttestationResult,
    VerifyOptions,
    parse_snp_tcb_floor,
    require_snp_tcb,
    verify,
)

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

verify_module = sys.modules["occam.verify"]

FIXTURE = json.loads(
    (VECTOR_DIR / "composite_result_v3.json").read_text(encoding="utf-8")
)
COMPOSITE = json.loads(FIXTURE["payload"])
KEY = ec.generate_private_key(ec.SECP256R1())


def result_of(claims: dict) -> AttestationResult:
    return AttestationResult.from_claims(claims)


def snp_result(committed: dict | None = None, **levels) -> AttestationResult:
    """A SEV_SNP result, the fixture's claims with its CPU half alone."""
    claims = copy.deepcopy(COMPOSITE)
    claims["tee_type"] = "SEV_SNP"
    claims["gpu_claims"] = None
    claims["eat_profile"] = FIXTURE["issuer"] + "/eat/profile/v2"
    if committed is not None:
        claims["cpu_claims"]["snp_tcb"]["committed"] = committed
    for name, level in levels.items():
        claims["cpu_claims"]["snp_tcb"][name] = level
    return result_of(claims)


def lvl(bl, tee, snp, ucode, fmc=None) -> dict:
    level = {"bl": bl, "tee": tee, "snp": snp, "ucode": ucode}
    if fmc is not None:
        level["fmc"] = fmc
    return level


# ── the floor's form ─────────────────────────────────────────────────────────


def test_the_floor_parses_four_or_five_components():
    # Ported from `the_floor_spec_parses_four_components_and_nothing_else`.
    assert parse_snp_tcb_floor("3,4,5,6") == {"bl": 3, "tee": 4, "snp": 5, "ucode": 6}
    assert "fmc" not in parse_snp_tcb_floor("3,4,5,6")
    assert parse_snp_tcb_floor(" 3 , 4 , 5 , 6 ") == parse_snp_tcb_floor("3,4,5,6")
    five = parse_snp_tcb_floor("3,4,5,6,7")
    assert five == {"bl": 3, "tee": 4, "snp": 5, "ucode": 6, "fmc": 7}
    assert list(five) == ["bl", "tee", "snp", "ucode", "fmc"]
    assert parse_snp_tcb_floor("0,0,0,0") == {"bl": 0, "tee": 0, "snp": 0, "ucode": 0}
    assert parse_snp_tcb_floor("255,255,255,255,255")["fmc"] == 255
    # The service's `u8::from_str` reads a leading `+`, and `str::trim` Unicode
    # white space: a floor configured so keeps its meaning here.
    assert parse_snp_tcb_floor("+3,4,5,6") == parse_snp_tcb_floor("3,4,5,6")
    assert parse_snp_tcb_floor("\u00a03,\t4,5\n,6") == parse_snp_tcb_floor("3,4,5,6")



@pytest.mark.parametrize("bad", [
    # The Rust test's refusals.
    "3,4,5", "3,4,5,6,7,8", "3,4,5,6,x", "3,4,5,x", "", "3", "300,1,1,1",
    # And what int() would read and the form does not hold.
    "3,,5,6", "256,0,0,0", "-1,0,0,0", "++3,4,5,6", "+,4,5,6", "3_0,1,1,1", chr(0x663) + ",4,5,6",
    "3.0,4,5,6", chr(0x1c) + "3,4,5,6",
    None, 3,
])
def test_a_floor_that_is_not_one_is_refused(bad):
    with pytest.raises(ValueError, match="bl,tee,snp,ucode"):
        parse_snp_tcb_floor(bad)


# ── the rule ─────────────────────────────────────────────────────────────────


def test_the_floor_is_component_wise_not_lexicographic():
    # Ported from `at_least_is_component_wise_and_not_lexicographic`.
    floor = "3,3,3,3"
    assert require_snp_tcb(snp_result(lvl(3, 3, 3, 3)), floor) == lvl(3, 3, 3, 3)
    assert require_snp_tcb(snp_result(lvl(9, 9, 9, 9)), floor) == lvl(9, 9, 9, 9)
    # Ahead on microcode, behind on the bootloader: lexicographically newer, not newer.
    with pytest.raises(VerificationError, match=r"committed\.bl is 2, below the 3"):
        require_snp_tcb(snp_result(lvl(2, 3, 3, 99)), floor)
    with pytest.raises(VerificationError, match=r"committed\.ucode is 2, below the 3"):
        require_snp_tcb(snp_result(lvl(3, 3, 3, 2)), floor)


@pytest.mark.parametrize("component", ["bl", "tee", "snp", "ucode", "fmc"])
def test_each_component_is_held(component):
    floor = {"bl": 5, "tee": 5, "snp": 5, "ucode": 5, "fmc": 5}
    committed = dict(floor)
    assert require_snp_tcb(snp_result(dict(committed)), floor) == committed
    committed[component] = 4
    with pytest.raises(VerificationError, match=rf"committed\.{component} is 4, below the 5 of your floor"):
        require_snp_tcb(snp_result(committed), floor)


def test_turin_fmc_is_floored_and_genoa_is_held_to_its_four():
    # Ported from `turin_fmc_is_compared_and_floored`.
    floor = "0,0,1,71,3"
    with pytest.raises(VerificationError, match=r"committed\.fmc is 2, below the 3"):
        require_snp_tcb(snp_result(lvl(0, 0, 1, 71, fmc=2)), floor)
    assert require_snp_tcb(snp_result(lvl(0, 0, 1, 71, fmc=3)), floor)["fmc"] == 3
    # A part without an FMC component is held to the four levels it has.
    assert require_snp_tcb(snp_result(lvl(0, 0, 1, 71)), floor) == lvl(0, 0, 1, 71)
    with pytest.raises(VerificationError, match=r"committed\.snp is 1, below the 2"):
        require_snp_tcb(snp_result(lvl(0, 0, 1, 71)), "0,0,2,71,0")
    # A four-component floor says nothing about a Turin FMC.
    assert require_snp_tcb(snp_result(lvl(0, 0, 1, 71, fmc=0)), "0,0,1,71") == lvl(0, 0, 1, 71, fmc=0)


def test_committed_decides_not_reported_nor_current():
    # Behind on committed, ahead on the two others: refused.
    behind = snp_result(lvl(0, 0, 1, 71), reported=lvl(0, 0, 6, 71), current=lvl(0, 0, 6, 71))
    with pytest.raises(VerificationError, match=r"committed\.snp is 1, below the 6"):
        require_snp_tcb(behind, "0,0,6,0")
    # A Turin fact, measured: reported carried microcode 0
    # while the platform was at 71. Committed decides: accepted.
    healthy = snp_result(lvl(0, 0, 6, 71), reported=lvl(0, 0, 6, 0), current=lvl(0, 0, 6, 71))
    got = require_snp_tcb(healthy, "0,0,6,71")
    assert got == lvl(0, 0, 6, 71)
    # A copy: changing it changes nothing of the result.
    got["snp"] = 0
    assert healthy.snp_tcb["committed"]["snp"] == 6


@pytest.mark.parametrize("why, change", [
    ("no snp_tcb", lambda c: c["cpu_claims"].pop("snp_tcb")),
    ("snp_tcb null", lambda c: c["cpu_claims"].update(snp_tcb=None)),
    ("no committed", lambda c: c["cpu_claims"]["snp_tcb"].pop("committed")),
    ("committed a list", lambda c: c["cpu_claims"]["snp_tcb"].update(committed=[0, 0, 6, 71])),
    ("a component absent", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].pop("ucode")),
    ("a component true", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].update(bl=True)),
    ("a component a string", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].update(snp="6")),
    ("a component a float", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].update(snp=6.0)),
    ("a component 256", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].update(tee=256)),
    ("a component negative", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].update(tee=-1)),
    ("fmc null", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].update(fmc=None)),
    ("fmc a string", lambda c: c["cpu_claims"]["snp_tcb"]["committed"].update(fmc="2")),
])
def test_a_result_without_its_levels_is_refused(why, change):
    claims = copy.deepcopy(COMPOSITE)
    claims["tee_type"] = "SEV_SNP"
    change(claims)
    # A floor every well-formed level of the fixture meets: only the defect refuses.
    with pytest.raises(VerificationError):
        require_snp_tcb(result_of(claims), "0,0,0,0")


@pytest.mark.parametrize("tee_type", ["TDX", "TDX_WITH_NVIDIA_GPU", None, "SGX", "NVIDIA_B300_CC"])
def test_only_a_sev_snp_result_is_floored(tee_type):
    claims = copy.deepcopy(COMPOSITE)
    claims["tee_type"] = tee_type
    with pytest.raises(VerificationError, match="not SEV_SNP"):
        require_snp_tcb(result_of(claims), "0,0,0,0")


def test_a_composite_sev_snp_result_is_floored_as_the_service_signed_it():
    # The fixture: SEV_SNP_WITH_NVIDIA_GPU, committed {fmc 0, bl 9, tee 0, snp 23, ucode 71}.
    assert require_snp_tcb(result_of(COMPOSITE), "9,0,23,71") == lvl(9, 0, 23, 71, fmc=0)
    with pytest.raises(VerificationError, match=r"committed\.snp is 23, below the 24"):
        require_snp_tcb(result_of(COMPOSITE), "9,0,24,71")
    # And the same through verify(), on the token signed over the fixture's bytes.
    result = verify(sign(FIXTURE["payload"]), jwks(),
                    VerifyOptions(issuer=FIXTURE["issuer"], audience=FIXTURE["audience"],
                                  expected_nonce=FIXTURE["nonce"]),
                    now=FIXTURE["now"])
    assert result.tee_type == "SEV_SNP_WITH_NVIDIA_GPU"
    assert require_snp_tcb(result, "9,0,23,71,0") == lvl(9, 0, 23, 71, fmc=0)
    with pytest.raises(VerificationError, match=r"committed\.ucode is 71, below the 72"):
        require_snp_tcb(result, "9,0,23,72")


def test_a_mapping_floor_and_its_refusals():
    result = snp_result(lvl(0, 0, 6, 0))
    assert require_snp_tcb(result, {"bl": 0, "tee": 0, "snp": 6, "ucode": 0}) == require_snp_tcb(result, "0,0,6,0")
    bad_floors = [
        {"bl": 0, "tee": 0, "snp": 6, "ucode": 0, "microcode": 1},
        {"bl": 0, "tee": 0, "snp": 6},
        {"bl": 0, "tee": 0, "snp": True, "ucode": 0},
        {"bl": 0, "tee": 0, "snp": 256, "ucode": 0},
        [0, 0, 6, 0],
    ]
    for bad in bad_floors:
        with pytest.raises(ValueError) as caught:
            require_snp_tcb(result, bad)
        assert not isinstance(caught.value, VerificationError), bad
    # The floor is read first: a malformed one is the caller's error, even on a TDX result.
    tdx = copy.deepcopy(COMPOSITE)
    tdx["tee_type"] = "TDX"
    with pytest.raises(ValueError) as caught:
        require_snp_tcb(result_of(tdx), "0,0,6")
    assert not isinstance(caught.value, VerificationError)


# ── the level of the key that signed ─────────────────────────────────────────


def test_a_report_signed_by_an_older_key_is_refused_on_its_signing_level():
    # A report signed by the VCEK of an old level (ucode 10),
    # above the operator's floor 0,0,1,0 and below the tenant's 0,0,1,71,
    # claiming committed, current and launch at 71: the service names the
    # key's level as `signing`, and the tenant's floor refuses it.
    old_key = snp_result(lvl(0, 0, 1, 71), reported=lvl(0, 0, 1, 10), current=lvl(0, 0, 1, 71),
                         launch=lvl(0, 0, 1, 71), signing=lvl(0, 0, 1, 10))
    require_snp_tcb(old_key, "0,0,1,0")  # the operator's floor: met
    with pytest.raises(VerificationError, match=r"signing\.ucode is 10, below the 71"):
        require_snp_tcb(old_key, "0,0,1,71")
    # The same report without `signing` (a service of before): committed
    # alone decides, and it passes: the gap the field closes.
    unnamed = snp_result(lvl(0, 0, 1, 71), reported=lvl(0, 0, 1, 10), current=lvl(0, 0, 1, 71),
                         launch=lvl(0, 0, 1, 71))
    assert "signing" not in unnamed.snp_tcb
    assert require_snp_tcb(unnamed, "0,0,1,71") == lvl(0, 0, 1, 71)


@pytest.mark.parametrize("component", ["bl", "tee", "snp", "ucode"])
def test_each_component_of_the_signing_level_is_held(component):
    signing = lvl(5, 5, 5, 5)
    signing[component] = 4
    result = snp_result(lvl(9, 9, 9, 99), signing=signing)
    with pytest.raises(VerificationError, match=rf"signing\.{component} is 4, below the 5"):
        require_snp_tcb(result, "5,5,5,5")
    assert require_snp_tcb(result, "4,4,4,4") == lvl(9, 9, 9, 99)


def test_the_signing_fmc_is_held_when_both_name_one():
    result = snp_result(lvl(0, 0, 1, 71, fmc=3), signing=lvl(0, 0, 1, 71, fmc=2))
    with pytest.raises(VerificationError, match=r"signing\.fmc is 2, below the 3"):
        require_snp_tcb(result, "0,0,1,71,3")
    assert require_snp_tcb(result, "0,0,1,71,2") == lvl(0, 0, 1, 71, fmc=3)


def test_a_healthy_host_whose_reported_lags_signed_by_its_current_key_passes():
    # Turin, measured: reported microcode 0, the platform at 71, the
    # CURRENT_TCB key signing. Holding `signing` refuses nothing healthy.
    healthy = snp_result(lvl(0, 0, 6, 71), reported=lvl(0, 0, 6, 0), current=lvl(0, 0, 6, 71),
                         signing=lvl(0, 0, 6, 71))
    assert require_snp_tcb(healthy, "0,0,6,71") == lvl(0, 0, 6, 71)


@pytest.mark.parametrize("why, signing", [
    ("null", None),
    ("a list", [0, 0, 6, 71]),
    ("a component absent", {"bl": 0, "tee": 0, "snp": 6}),
    ("a component a string", {"bl": 0, "tee": 0, "snp": "6", "ucode": 71}),
    ("a component true", {"bl": True, "tee": 0, "snp": 6, "ucode": 71}),
    ("a component 256", {"bl": 0, "tee": 256, "snp": 6, "ucode": 71}),
    ("fmc null", {"bl": 0, "tee": 0, "snp": 6, "ucode": 71, "fmc": None}),
])
def test_a_malformed_signing_level_is_refused(why, signing):
    result = snp_result(lvl(9, 9, 99, 99), signing=signing)
    with pytest.raises(VerificationError, match="signing"):
        require_snp_tcb(result, "0,0,0,0")


def test_exported():
    assert occam.require_snp_tcb is verify_module.require_snp_tcb
    assert "require_snp_tcb" in occam.__all__
    assert "require_snp_tcb" in verify_module.__all__
    assert "parse_snp_tcb_floor" in verify_module.__all__
    assert verify_module.SEV_SNP_TEE_TYPES == ("SEV_SNP", "SEV_SNP_WITH_NVIDIA_GPU")
    assert verify_module.TDX_TEE_TYPES == ("TDX", "TDX_WITH_NVIDIA_GPU")


# ── signing, as test_gpu_claims.py does ──────────────────────────────────────


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwks() -> bytes:
    n = KEY.public_key().public_numbers()
    return json.dumps(
        {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1",
                   "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}]}
    ).encode()


def sign(payload: str) -> str:
    header = b64(json.dumps({"alg": "ES256", "kid": "k1", "typ": "JWT"}).encode())
    body = b64(payload.encode())
    der = KEY.sign(f"{header}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der)
    return f"{header}.{body}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


# ── a floor per generation ─────────────────────────────────────


def with_posture(result_claims_change) -> AttestationResult:
    claims = copy.deepcopy(COMPOSITE)
    claims["tee_type"] = "SEV_SNP"
    claims["gpu_claims"] = None
    claims["eat_profile"] = FIXTURE["issuer"] + "/eat/profile/v2"
    result_claims_change(claims)
    return result_of(claims)


def on(platform, generation, committed, signing=None):
    def change(c):
        c["cpu_claims"]["snp_tcb"]["committed"] = committed
        if signing is not None:
            c["cpu_claims"]["snp_tcb"]["signing"] = signing
        else:
            c["cpu_claims"]["snp_tcb"].pop("signing", None)
        posture = {"baseline": None, "level": "lowest_of_committed_launch", "verdict": "unknown", "advisories": []}
        if generation:
            posture["generation"] = generation
        if platform:
            posture["platform"] = platform
        c["cpu_claims"]["tcb_posture"] = posture
    return with_posture(change)


REGION = "Turin=0,0,1,71;Genoa=0,0,30,0;Siena=0,0,30,0;Milan=0,0,31,0"


def test_a_floor_per_generation_holds_each_platform_to_its_own_level():
    # A customer report: an EPYC 8224P (Siena) at snp 28,
    # ucode 28 was refused against Turin's ucode 71; under its own level it is
    # refused on snp 28 < 30 only, and passes once its firmware reaches 30.
    with pytest.raises(VerificationError, match="snp"):
        require_snp_tcb(on("Siena", "Genoa", lvl(12, 0, 28, 28)), REGION)
    assert require_snp_tcb(on("Siena", "Genoa", lvl(12, 0, 30, 28)), REGION) == lvl(12, 0, 30, 28)
    assert require_snp_tcb(on("Turin", "Turin", lvl(0, 0, 1, 71)), REGION) == lvl(0, 0, 1, 71)
    with pytest.raises(VerificationError, match="ucode"):
        require_snp_tcb(on("Turin", "Turin", lvl(0, 0, 30, 28)), REGION)


def test_a_platform_the_floor_does_not_name_or_none_is_refused():
    with pytest.raises(VerificationError, match="does not name"):
        require_snp_tcb(on("Milan", "Milan", lvl(9, 0, 40, 220)), "Turin=0,0,1,71")
    with pytest.raises(VerificationError, match="names no SEV-SNP platform"):
        require_snp_tcb(on(None, None, lvl(9, 0, 40, 220)), REGION)


def test_an_older_services_result_is_read_by_its_kds_generation():
    # No `platform`: the KDS generation stands in, so a Siena result of an
    # older service is held to Genoa's level.
    assert require_snp_tcb(on(None, "Genoa", lvl(0, 0, 30, 0)), "Genoa=0,0,30,0") == lvl(0, 0, 30, 0)
    assert occam.snp_platform_of(on(None, "Genoa", lvl(0, 0, 30, 0))) == "Genoa"
    assert occam.snp_platform_of(on("Siena", "Genoa", lvl(0, 0, 30, 0))) == "Siena"


def test_the_signing_level_is_held_to_the_platforms_floor_too():
    with pytest.raises(VerificationError, match="signing"):
        require_snp_tcb(on("Siena", "Genoa", lvl(0, 0, 30, 0), signing=lvl(0, 0, 29, 0)), REGION)
