"""What a verifier must refuse.

The tests are about **refusals** and not the happy path, because a
verifier that accepts everything passes the happy path. Each one builds a valid
token and then breaks one thing, and only one.
"""

from __future__ import annotations

import base64
import json
import sys
import time
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.hazmat.primitives import hashes

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam.errors import VerificationError  # noqa: E402
from occam.verify import AttestationResult, VerifyOptions, revocation_url, verify  # noqa: E402

ISSUER = "https://cp.gra.example.net"
AUDIENCE = "my-relying-party"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def jwks(key: ec.EllipticCurvePrivateKey) -> bytes:
    n = key.public_key().public_numbers()
    return json.dumps(
        {
            "keys": [
                {
                    "kty": "EC",
                    "crv": "P-256",
                    "kid": "k1",
                    "x": b64(n.x.to_bytes(32, "big")),
                    "y": b64(n.y.to_bytes(32, "big")),
                }
            ]
        }
    ).encode()


def make_token(key: ec.EllipticCurvePrivateKey, *, alg: str = "ES256", **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": "enclave-1",
        "jti": "11111111-2222-3333-4444-555555555555",
        "aud": [AUDIENCE],
        "iat": now,
        "nbf": now,
        "exp": now + 300,
        "nonce": "n-abc",
        "tee_type": "sev_snp",
        "measurement": "ab" * 48,
        "tcb_status": "NotPublished",
        "policy_result": "pass",
        "a_future_claim": "that this client does not know",
    }
    claims.update(overrides)
    header = b64(json.dumps({"alg": alg, "kid": "k1", "typ": "JWT"}).encode())
    payload = b64(json.dumps(claims).encode())
    der = key.sign(f"{header}.{payload}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der)
    sig = b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return f"{header}.{payload}.{sig}"


def opts(**kw) -> VerifyOptions:
    base = {"issuer": ISSUER, "audience": AUDIENCE, "expected_nonce": "n-abc"}
    base.update(kw)
    return VerifyOptions(**base)


def test_a_valid_result_passes_and_keeps_unknown_claims(key, jwks):
    r = verify(make_token(key), jwks, opts())
    assert isinstance(r, AttestationResult)
    assert r.sub == "enclave-1"
    assert r.measurement == "ab" * 48
    # A verifier must IGNORE what it does not know, not refuse it:
    # otherwise every claim added to the profile breaks every older client.
    assert r.other["a_future_claim"] == "that this client does not know"


def test_an_alg_other_than_es256_is_refused(key, jwks):
    # The oldest JWT mistake: following the `alg` the token announces.
    with pytest.raises(VerificationError, match="ES256"):
        verify(make_token(key, alg="none"), jwks, opts())
    with pytest.raises(VerificationError, match="ES256"):
        verify(make_token(key, alg="HS256"), jwks, opts())


def test_a_signature_by_another_key_is_refused(jwks):
    other = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(VerificationError, match="verifies this signature"):
        verify(make_token(other), jwks, opts())


def test_an_issuer_that_is_not_pinned_is_refused(key, jwks):
    with pytest.raises(VerificationError, match="iss"):
        verify(make_token(key, iss="https://elsewhere.example.net"), jwks, opts())


def test_an_aud_that_does_not_name_us_is_refused(key, jwks):
    with pytest.raises(VerificationError, match="aud"):
        verify(make_token(key, aud=["someone-else"]), jwks, opts())


def test_an_empty_aud_is_refused_and_says_so(key, jwks):
    # A result without an audience is good for whoever accepts it: it can be
    # replayed from one Relying Party to another. The message tells this case from the previous one.
    with pytest.raises(VerificationError, match="aud is empty"):
        verify(make_token(key, aud=[]), jwks, opts())


def test_an_expired_result_is_refused(key, jwks):
    now = int(time.time())
    token = make_token(key, exp=now - 10)
    with pytest.raises(VerificationError, match="expired"):
        verify(token, jwks, opts(leeway_seconds=0), now=now)


def test_the_clock_leeway_applies(key, jwks):
    now = int(time.time())
    token = make_token(key, exp=now - 10)
    # The same token passes with 120 s of leeway: expiry is not a sharp
    # boundary when the clocks of a fleet are not sharp either.
    assert verify(token, jwks, opts(leeway_seconds=120), now=now).jti


def test_a_different_nonce_is_refused(key, jwks):
    with pytest.raises(VerificationError, match="nonce"):
        verify(make_token(key, nonce="not-mine"), jwks, opts())


def test_without_an_expected_nonce_a_replayable_result_is_accepted(key, jwks):
    # Legitimate and explicit: `expected_nonce=None` is a decision, not a
    # default. The test exists so that nobody turns it into a refusal by
    # accident.
    assert verify(make_token(key), jwks, opts(expected_nonce=None)).jti


def test_notpublished_is_not_verified(key, jwks):
    # `NotPublished` says the manufacturer publishes no status. Honest,
    # and not a proof of freshness. Confusing it with `UpToDate`
    # is the exact mistake that separating the two values corrected.
    assert verify(make_token(key), jwks, opts()).tcb_status_is_verified is False
    assert verify(make_token(key, tcb_status="Unknown"), jwks, opts()).tcb_status_is_verified is False
    assert verify(make_token(key, tcb_status="UpToDate"), jwks, opts()).tcb_status_is_verified is True


def test_a_malformed_token_is_refused_without_a_raw_exception(key, jwks):
    for bad in ["", "a.b", "a.b.c.d", "not-a-jwt"]:
        with pytest.raises(VerificationError):
            verify(bad, jwks, opts())


def _jwk(key, **over):
    n = key.public_key().public_numbers()
    k = {"kty": "EC", "crv": "P-256", "kid": "k1",
         "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}
    k.update(over)
    return {kk: v for kk, v in k.items() if v is not None}


@pytest.mark.parametrize("make_jwks", [
    lambda key: b"not json",
    lambda key: bytes([0xFF, 0xFE]),
    lambda key: b"[1, 2]",
    lambda key: json.dumps({"keys": "k1"}).encode(),
    lambda key: json.dumps({"keys": ["k1"]}).encode(),
    lambda key: json.dumps({}).encode(),
    lambda key: json.dumps({"keys": [_jwk(key, x=None)]}).encode(),
    lambda key: json.dumps({"keys": [_jwk(key, y=7)]}).encode(),
    lambda key: json.dumps({"keys": [_jwk(key, x="AAAA")]}).encode(),
    lambda key: json.dumps({"keys": [_jwk(key, y=b64(bytes([1]) * 32))]}).encode(),
])
def test_a_malformed_key_set_is_a_verification_error(key, make_jwks):
    # An audit found: a key set without coordinates, or that was not a
    # JWK Set at all, escaped verify() as KeyError/AttributeError, past a
    # caller that catches VerificationError - the error the function says it
    # raises. One refusal type, whatever the defect.
    with pytest.raises(VerificationError):
        verify(make_token(key), make_jwks(key), opts())


def test_a_token_whose_header_is_not_an_object_is_refused(key, jwks):
    tok = make_token(key)
    _, payload, sig = tok.split(".")
    with pytest.raises(VerificationError, match="JSON objects"):
        verify(f"{b64(b'[1]')}.{payload}.{sig}", jwks, opts())


def test_the_revocation_url_is_built_from_the_result(key, jwks):
    r = verify(make_token(key), jwks, opts())
    assert revocation_url(r) == f"{ISSUER}/.well-known/revocations/{r.jti}"


# ── The token as the service issues it ──────────────────────────────────
# `AttestationClaims` puts the measurement and the TCB status in `cpu_claims`, and the
# discovery document publishes its audience as a list. The tests above
# sign flat tokens: that is how the two defects of 0.2.0 got
# through. These have the real shape.

def test_the_measurement_and_the_tcb_are_read_from_cpu_claims(key, jwks):
    # The service's shape under the EAT profile v2: the whole
    # 48-byte SEV-SNP MEASUREMENT, 96 hex, in cpu_claims.
    tok = make_token(key, measurement=None, tcb_status=None,
                     eat_profile="https://cp.example/api/eat/profile/v2",
                     cpu_claims={"tee": "SEV_SNP", "measurement": "cd" * 48, "tcb_status": "UpToDate"})
    r = verify(tok, jwks, opts())
    assert r.measurement == "cd" * 48 and len(r.measurement) == 96
    assert r.tcb_status == "UpToDate"
    assert r.tcb_status_is_verified


# `cpu_claims.intel_tcb` as api-gw writes it (occam_shared::IntelTcbClaims),
# with the values Intel's documents give a real Xeon 6527P quote
# (the service's Intel live fixtures).
INTEL_TCB = {
    "fmspc": "70a06d070000", "pce_id": "0000", "pce_svn": 13,
    "sgx_tcb_components": [8, 8, 2, 2, 7, 1, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0],
    "tee_tcb_svn": "09030800000000000000000000000000",
    "tcb_info": {"id": "TDX", "issue_date": "2026-09-30T10:28:38Z",
                 "next_update": "2026-10-30T10:28:38Z", "tcb_evaluation_data_number": 20},
    "level": {"status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z"},
    "tdx_module": {"version": 3, "svn": 9, "status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z"},
    "qe_status": "UpToDate",
}


def test_intel_tcb_and_snp_tcb_are_read_from_cpu_claims(key, jwks):
    tdx = verify(make_token(key, measurement=None, tcb_status=None,
                            cpu_claims={"tee": "TDX", "measurement": "ab" * 48, "tcb_status": "UpToDate",
                                        "intel_tcb": INTEL_TCB}), jwks, opts())
    assert tdx.intel_tcb["level"]["status"] == "UpToDate"
    assert tdx.intel_tcb["tdx_module"]["svn"] == 9
    assert tdx.snp_tcb is None
    levels = {k: {"bl": 9, "tee": 0, "snp": 23, "ucode": 71} for k in ("reported", "current", "committed", "launch")}
    snp = verify(make_token(key, measurement=None, tcb_status=None,
                            cpu_claims={"tee": "SEV_SNP", "measurement": "cd" * 48, "tcb_status": "NotPublished",
                                        "snp_tcb": levels}), jwks, opts())
    assert snp.snp_tcb["committed"]["ucode"] == 71
    assert "fmc" not in snp.snp_tcb["committed"]
    assert snp.intel_tcb is None
    # Turin: the service writes `fmc` in every level, and the
    # reader hands it over as written.
    turin_levels = {k: {"fmc": 0, "bl": 0, "tee": 0, "snp": 1, "ucode": 71}
                    for k in ("reported", "current", "committed", "launch")}
    turin = verify(make_token(key, measurement=None, tcb_status=None,
                              cpu_claims={"tee": "SEV_SNP", "measurement": "cd" * 48,
                                          "tcb_status": "NotPublished", "snp_tcb": turin_levels}),
                   jwks, opts())
    assert turin.snp_tcb["committed"]["fmc"] == 0
    assert turin.snp_tcb["current"] == {"fmc": 0, "bl": 0, "tee": 0, "snp": 1, "ucode": 71}
    old = verify(make_token(key, measurement=None, tcb_status=None,
                            cpu_claims={"tee": "TDX", "measurement": "ab" * 48, "intel_tcb": "not an object"}), jwks, opts())
    assert old.intel_tcb is None


def test_tdx_registers_are_read_from_cpu_claims_and_agree_with_the_measurement(key, jwks):
    # The registers of a real Xeon 6527P quote, and their
    # digest, as occam_shared::tdx_td_measurement's vector gives them.
    from occam import tdx_measurement
    regs = {
        "mrtd": "261f1a73c95b64d89aaea387d6e4a361875394531bd52c61ab7cd1d897ef9356f080707158bbeebdd30b6127374e48d7",
        "rtmr0": "59a28f4f679febfb7f1c4e29301442df9f6ed1afe137cbc553ef1926a8dc3b04569c6bf2361252b8dbbb1949bb663b0f",
        "rtmr1": "23d0103edd85d2e3b954f1bd44dc93426631504b660790b6484252ba9c4b2afb0e31d81c04508bf6acdef7578ee2701d",
        "rtmr2": "f81bf24261aa86d9bca3eb72c612c1ddd276acd25ea285c64c72da821008b75fa37c5adca8845526eb2dae9230961d96",
        "rtmr3": "00" * 48,
    }
    m = "05e849fd9c669759824dec781d9a63254e1bde4dba49a9bc329555ef0604c6288ba02a5058848894aa56e4dd32e4073a"
    r = verify(make_token(key, measurement=None, tcb_status=None,
                          cpu_claims={"tee": "TDX", "measurement": m, "tcb_status": "UpToDate", "tdx": regs}),
               jwks, opts())
    assert r.tdx["rtmr1"] == regs["rtmr1"]
    assert r.measurement == m
    assert tdx_measurement.claims_agree(r.other["cpu_claims"])
    snp = verify(make_token(key, measurement=None, tcb_status=None,
                            cpu_claims={"tee": "SEV_SNP", "measurement": "cd" * 48}), jwks, opts())
    assert snp.tdx is None


def test_a_token_with_no_measurement_anywhere_does_not_invent_one(key, jwks):
    r = verify(make_token(key, measurement=None, tcb_status=None, cpu_claims={}), jwks, opts())
    assert r.measurement is None and r.tcb_status is None and not r.tcb_status_is_verified


def test_the_discovery_audience_is_a_list():
    from occam import audience_from_discovery
    assert audience_from_discovery({"audience": ["https://cp/api"]}) == "https://cp/api"
    assert audience_from_discovery({"audience": "https://cp/api"}) == "https://cp/api"
    # Several, or none: it is for the caller to choose.
    assert audience_from_discovery({"audience": ["a", "b"]}) is None
    assert audience_from_discovery({"audience": []}) is None
    assert audience_from_discovery({}) is None


@pytest.mark.parametrize("claim", ["iat", "nbf"])
def test_a_null_time_claim_is_a_verification_error_not_a_type_error(key, jwks, claim):
    # A present null is not an absent claim: int(None) once escaped verify()
    # as a TypeError, outside the VerificationError it documents.
    with pytest.raises(VerificationError, match=f"{claim} is null"):
        verify(make_token(key, **{claim: None}), jwks, opts())


@pytest.mark.parametrize("claim,value", [("sub", 7), ("jti", None), ("sub", ["a"]), ("iss", None)])
def test_a_string_claim_of_another_type_is_refused(key, jwks, claim, value):
    with pytest.raises(VerificationError, match=f"{claim} is"):
        verify(make_token(key, **{claim: value}), jwks, opts())


@pytest.mark.parametrize("issuer", [None, "", 42])
def test_verify_options_refuse_an_issuer_that_pins_nothing(issuer):
    # issuer=None (an unset environment variable) turned the iss pin off.
    with pytest.raises(ValueError, match="issuer"):
        VerifyOptions(issuer=issuer, audience=AUDIENCE, expected_nonce=None)


def test_verify_options_refuse_an_audience_that_is_not_a_string():
    with pytest.raises(ValueError, match="audience"):
        VerifyOptions(issuer=ISSUER, audience=42, expected_nonce=None)


@pytest.mark.parametrize("audience", [None, ""])
def test_a_none_or_empty_audience_is_refused_by_verify(key, jwks, audience):
    # The examples pass `a.audience or audience_from_discovery(disco)`, None
    # when the discovery names no single audience, and catch VerificationError.
    with pytest.raises(VerificationError, match="empty audience"):
        verify(make_token(key), jwks, VerifyOptions(issuer=ISSUER, audience=audience, expected_nonce=None))


def test_an_empty_audience_is_refused_even_when_the_token_names_it(key, jwks):
    with pytest.raises(VerificationError, match="empty audience"):
        verify(make_token(key, aud=[""]), jwks, opts(audience=""))
