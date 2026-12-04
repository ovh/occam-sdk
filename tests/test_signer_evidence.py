"""The evidence for the signing key: what must hold, and what must break.

Two kinds of tests, and the boundary between them is written here rather than
left to guesswork:

- **against a real report** - ``occam/testing/vectors/amd-turin-*``, captured
  on an EPYC 9135 Turin. It proves that the ARK → ASK → VCEK chain
  and the report's signature verify, and that every alteration is
  refused. This report was not requested over a signing key: it can
  therefore prove only a binding refusal, never a complete acceptance;
- **by composition** - the signature step is replaced by a fabricated parsed
  report, to exercise what comes after it (policy, measurement, binding,
  kid). What these tests do not prove is that the two halves hold
  together on a real report bound to a key: that takes a running
  decision-plane guest, and none has run yet.
"""

from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import signer_evidence as se  # noqa: E402
from occam.errors import VerificationError  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

LIVE = Path(__file__).resolve().parents[1] / "occam" / "testing" / "vectors"  # the lab report the SDK ships
ANCHORS = VECTOR_DIR  # AMD's published ARK, ASK chains (KDS)

pytestmark = pytest.mark.filterwarnings(
    # The real VCEK carries a non-positive serial number, which RFC 5280
    # forbids; cryptography 45 accepts it with a warning and announces that a
    # future release will refuse it. Noted here so that on that day, the failure
    # of these tests is recognised for what it is and not taken for a regression.
    "ignore:Parsed a serial number which wasn't positive"
)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwk_of(key: ec.EllipticCurvePrivateKey) -> dict:
    n = key.public_key().public_numbers()
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "x": b64(n.x.to_bytes(32, "big")),
        "y": b64(n.y.to_bytes(32, "big")),
    }
    jwk["kid"] = se.jwk_thumbprint(jwk)
    return jwk


@pytest.fixture(scope="module")
def live() -> dict:
    return {
        "report": (LIVE / "amd-turin-report.bin").read_bytes(),
        "vcek": (LIVE / "amd-turin-vcek.der").read_bytes(),
        "chain": (LIVE / "amd-turin-cert-chain.pem").read_bytes(),
    }


def evidence_for(live: dict, jwk: dict, **overrides) -> bytes:
    doc = {
        "binding": se.BINDING,
        "tee_type": "SEV_SNP",
        "kid": jwk["kid"],
        "jwk": jwk,
        "report": b64(live["report"]),
        "vcek": b64(live["vcek"]),
        "cert_chain": live["chain"].decode(),
        "generated_at": "2026-09-23T00:00:00Z",
    }
    doc.update(overrides)
    return json.dumps(doc).encode()


# ── the binding: one format, three implementations ──────────────────────────


def test_the_binding_matches_the_vector_the_rust_side_carries():
    """Same constant as ``result_signer_binding`` (Rust): three
    implementations, one format. Computed with ``hashlib`` directly, not with
    the function under test."""
    jwk = {"kty": "EC", "crv": "P-256", "x": b64(b"\x11" * 32), "y": b64(b"\x11" * 32)}
    expected = hashlib.sha512(b"occam/result-signer/v1\x00" + b"\x04" + b"\x11" * 64).hexdigest()
    assert expected == (
        "bb67cf4db4f9b6f2fa6de08e068f53612a778fec85c65309aaafdf115debfed5"
        "f170969b6ecc6c86f1eb0cd8c7baaed121951df16e899b48799654ce8e56b19d"
    )
    assert se.binding_for_jwk(jwk).hex() == expected


def test_the_kid_and_binding_the_rust_signer_asserts():
    """``api-gw``'s ``result_signer`` test asserts these two constants for the
    key whose scalar is 0x2a × 32. They were computed here; if either side
    moves, a Relying Party using this SDK refuses every result."""
    key = ec.derive_private_key(int.from_bytes(b"\x2a" * 32, "big"), ec.SECP256R1())
    jwk = jwk_of(key)
    assert jwk["kid"] == "zBC1q2ScNKSiFJvxAf7YnZhnPdunG3TN4K-053uRGlI"
    assert se.binding_for_jwk(jwk).hex().startswith("8a5f84317b20c1a3")


def test_the_binding_and_kid_hold_to_the_common_fixture():
    """The vectors of ``result_signer_binding.json``, written by
    the service's vector generator outside the three
    implementations, read here, by api-gw's Rust tests and by the demo page's
    ``node --test`` suite."""
    fixture = json.loads(
        (VECTOR_DIR / "result_signer_binding.json").read_text(encoding="utf-8")
    )
    assert len(fixture["accepted"]) == 3
    for v in fixture["accepted"]:
        assert se.binding_for_jwk(v["jwk"]).hex() == v["report_data_hex"], v["name"]
        assert se.jwk_thumbprint(v["jwk"]) == v["kid"], v["name"]
    for v in fixture["refused"]:
        with pytest.raises(VerificationError):
            se.binding_for_jwk(v["jwk"])


def test_a_non_p256_jwk_is_refused():
    with pytest.raises(VerificationError, match="P-256"):
        se.binding_for_jwk({"kty": "EC", "crv": "P-384", "x": b64(b"\0" * 32), "y": b64(b"\0" * 32)})
    with pytest.raises(VerificationError, match="P-256"):
        se.binding_for_jwk({"kty": "EC", "crv": "P-256", "x": b64(b"\0" * 31), "y": b64(b"\0" * 32)})


# ── the anchors ──────────────────────────────────────────────────────────────


def test_the_pins_are_the_anchors_the_verifier_pins():
    """Recomputed from AMD's published chains (``vectors/amd-*-chain.pem``,
    the verifier's own anchors copied byte for byte)."""
    found = {}
    for gen in ("milan", "genoa", "turin"):
        for cert in x509.load_pem_x509_certificates((ANCHORS / f"amd-{gen}-chain.pem").read_bytes()):
            if cert.subject == cert.issuer:
                spki = cert.public_key().public_bytes(
                    serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
                )
                found[gen.capitalize()] = hashlib.sha256(spki).hexdigest()
    assert found == se.AMD_ARK_SPKI_SHA256


# ── against the real report ──────────────────────────────────────────────────


def test_a_real_turin_report_verifies_to_the_pinned_ark(live):
    """The only acceptance in this file obtained on hardware."""
    parsed = se.verify_snp_report(live["report"], live["vcek"], live["chain"])
    assert parsed.product == "Turin"
    assert len(parsed.measurement) == 48
    assert 2 <= parsed.version <= 5


def test_one_flipped_signed_byte_is_refused(live):
    report = bytearray(live["report"])
    report[0x90] ^= 0x01  # the measurement: covered by the signature
    with pytest.raises(VerificationError, match="report signature"):
        se.verify_snp_report(bytes(report), live["vcek"], live["chain"])


def test_a_chain_from_another_generation_is_refused(live):
    genoa = (ANCHORS / "amd-genoa-chain.pem").read_bytes()
    with pytest.raises(VerificationError, match="ARK → ASK → VCEK"):
        se.verify_snp_report(live["report"], live["vcek"], genoa)


def test_a_self_made_ark_is_refused_even_under_amds_name(live):
    """Pinned on the key, not on the name."""
    import datetime

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa

    ask, ark = x509.load_pem_x509_certificates(live["chain"])
    fake_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.datetime.now(datetime.timezone.utc)
    fake_ark = (
        x509.CertificateBuilder()
        .subject_name(ark.subject)
        .issuer_name(ark.subject)
        .public_key(fake_key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(fake_key, hashes.SHA256())
    )
    chain = ask.public_bytes(serialization.Encoding.PEM) + fake_ark.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(VerificationError, match="none of the ones we pin"):
        se.verify_snp_report(live["report"], live["vcek"], chain)


def test_a_truncated_report_is_refused(live):
    with pytest.raises(VerificationError, match="bytes"):
        se.verify_snp_report(live["report"][:1000], live["vcek"], live["chain"])


def test_a_genuine_report_is_refused_when_its_measurement_is_not_trusted(live):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(se.UntrustedMeasurement, match="none of the ones you accept") as exc:
        se.verify_signer_evidence(
            evidence_for(live, jwk_of(key)), trusted_measurements=[b"\x00" * 48]
        )
    assert isinstance(exc.value, VerificationError)
    assert exc.value.measurement == se.verify_snp_report(live["report"], live["vcek"], live["chain"]).measurement


def test_a_genuine_trusted_report_does_not_vouch_for_a_key_it_does_not_bind(live):
    """The case this module exists to refuse: a genuine report, of an
    accepted measurement, presented next to a key it does not bind. That is what
    an operator would do who reuses a real guest's report for a key
    of their own."""
    key = ec.generate_private_key(ec.SECP256R1())
    measurement = live["report"][0x90:0xC0]
    with pytest.raises(VerificationError, match="does not bind this key"):
        se.verify_signer_evidence(evidence_for(live, jwk_of(key)), trusted_measurements=[measurement])


# ── by composition: what comes after the signature ──────────────────────────


@pytest.fixture
def signed(monkeypatch):
    """Replaces the AMD verification with a parsed report the test chooses.

    Everything these tests prove is downstream of the signature; the signature
    itself is proven by the tests against the real report above.
    """
    state = {}

    def fake(report, vcek, chain):
        return se.SnpReport(
            version=5,
            policy=state.get("policy", 0x30000),
            measurement=state["measurement"],
            report_data=state["report_data"],
            reported_tcb=b"\0" * 8,
            chip_id=b"\0" * 64,
            product="Turin",
            vmpl=state.get("vmpl", 0),
        )

    monkeypatch.setattr(se, "verify_snp_report", fake)
    return state


def test_a_bound_key_under_a_trusted_measurement_is_accepted(live, signed):
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwk_of(key)
    signed.update(measurement=b"\x77" * 48, report_data=se.binding_for_jwk(jwk))
    got = se.verify_signer_evidence(evidence_for(live, jwk), trusted_measurements=["77" * 48])
    assert got.kid == jwk["kid"]
    assert got.report.measurement == b"\x77" * 48


@pytest.mark.parametrize("bit,word", [(1 << 19, "DEBUG"), (1 << 18, "MIGRATE_MA")])
def test_a_guest_the_host_can_read_is_refused(live, signed, bit, word):
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwk_of(key)
    signed.update(measurement=b"\x77" * 48, report_data=se.binding_for_jwk(jwk), policy=0x30000 | bit)
    with pytest.raises(VerificationError, match=word):
        se.verify_signer_evidence(evidence_for(live, jwk), trusted_measurements=[b"\x77" * 48])


@pytest.mark.parametrize("vmpl", [1, 2, 3])
def test_a_report_requested_below_vmpl_0_is_refused(live, signed, vmpl):
    # verifier-svc's check_vmpl refuses any VMPL but 0; the Relying Party's
    # check of the decision plane's own report holds the same rule.
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwk_of(key)
    signed.update(measurement=b"w" * 48, report_data=se.binding_for_jwk(jwk), vmpl=vmpl)
    with pytest.raises(VerificationError, match="VMPL is %d, not 0" % vmpl):
        se.verify_signer_evidence(evidence_for(live, jwk), trusted_measurements=[b"w" * 48])


def test_the_vmpl_is_read_from_the_real_report_at_0x30(live):
    rep = live["report"]
    got = se.verify_snp_report(rep, live["vcek"], live["chain"])
    assert got.vmpl == int.from_bytes(rep[0x30:0x34], "little") == 0


def test_a_kid_that_is_not_the_thumbprint_is_refused(live, signed):
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwk_of(key)
    signed.update(measurement=b"\x77" * 48, report_data=se.binding_for_jwk(jwk))
    with pytest.raises(VerificationError, match="RFC 7638"):
        se.verify_signer_evidence(
            evidence_for(live, jwk, kid="R_GRA_JWT"), trusted_measurements=[b"\x77" * 48]
        )


def test_no_trusted_measurement_is_not_a_default(live):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(VerificationError, match="empty"):
        se.verify_signer_evidence(evidence_for(live, jwk_of(key)), trusted_measurements=[])
    with pytest.raises(VerificationError, match="48 bytes"):
        se.verify_signer_evidence(evidence_for(live, jwk_of(key)), trusted_measurements=[b"\x00" * 32])


def test_an_unknown_binding_scheme_is_refused(live):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(VerificationError, match="binding"):
        se.verify_signer_evidence(
            evidence_for(live, jwk_of(key), binding="occam/result-signer/v2"),
            trusted_measurements=[b"\x00" * 48],
        )


def test_evidence_without_collateral_says_so(live):
    key = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(VerificationError, match="VCEK"):
        se.verify_signer_evidence(
            evidence_for(live, jwk_of(key), vcek=None), trusted_measurements=[b"\x00" * 48]
        )


def test_evidence_for_another_kid_than_the_one_asked_is_refused(live, signed):
    """The HA contract: ``?kid=X`` must return the evidence for X. A service that
    ignored the parameter would return the current key, genuine and bound - and
    only ``expected_kid`` sees it. Compared with the computed thumbprint, not the field."""
    key = ec.generate_private_key(ec.SECP256R1())
    jwk = jwk_of(key)
    signed.update(measurement=b"\x77" * 48, report_data=se.binding_for_jwk(jwk))
    doc = evidence_for(live, jwk)
    got = se.verify_signer_evidence(doc, trusted_measurements=[b"\x77" * 48], expected_kid=jwk["kid"])
    assert got.kid == jwk["kid"]
    with pytest.raises(VerificationError, match="asked for"):
        se.verify_signer_evidence(doc, trusted_measurements=[b"\x77" * 48], expected_kid="another-kid")


# ── fetch_signer_evidence, against a local server ───────────────────────────

import threading  # noqa: E402
import urllib.parse  # noqa: E402
from http.server import BaseHTTPRequestHandler, HTTPServer  # noqa: E402

KNOWN_KID = "zBC1q2ScNKSiFJvxAf7YnZhnPdunG3TN4K-053uRGlI"


class _Evidence(BaseHTTPRequestHandler):
    """Two modes: ``tee`` (one known key, 404 for any other kid) and
    ``okms`` (404 with ``result_signer``, like ``no_signer_evidence``)."""

    mode = "tee"
    seen: list = []

    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802
        path, _, qs = self.path.partition("?")
        query = dict(urllib.parse.parse_qsl(qs, keep_blank_values=True))
        _Evidence.seen.append((path, query))
        if path != "/api/.well-known/signer-evidence":
            status, body = 404, {"message": "no such route"}
        elif _Evidence.mode == "okms":
            status, body = 404, {"error_code": "RESOURCE_NOT_FOUND", "result_signer": "okms"}
        elif query.get("kid", KNOWN_KID) != KNOWN_KID:
            status, body = 404, {"error_code": "RESOURCE_NOT_FOUND", "message": "unknown kid"}
        else:
            status, body = 200, {"binding": se.BINDING, "kid": KNOWN_KID}
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def issuer():
    _Evidence.mode, _Evidence.seen = "tee", []
    srv = HTTPServer(("127.0.0.1", 0), _Evidence)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    yield f"http://{host}:{port}/api/"
    srv.shutdown()


def test_fetch_without_kid_asks_for_the_current_key(issuer):
    doc = json.loads(se.fetch_signer_evidence(issuer, allow_http=True))
    assert doc["kid"] == KNOWN_KID
    assert _Evidence.seen == [("/api/.well-known/signer-evidence", {})]


def test_fetch_with_kid_sends_it_percent_encoded(issuer):
    doc = json.loads(se.fetch_signer_evidence(issuer, KNOWN_KID, allow_http=True))
    assert doc["kid"] == KNOWN_KID
    assert _Evidence.seen == [("/api/.well-known/signer-evidence", {"kid": KNOWN_KID})]
    # A kid is base64url, but nothing prevents a header from carrying something
    # else: it must arrive as is, not change the request.
    with pytest.raises(se.UnknownSignerKid):
        se.fetch_signer_evidence(issuer, "a&kid=" + KNOWN_KID, allow_http=True)
    assert _Evidence.seen[-1][1] == {"kid": "a&kid=" + KNOWN_KID}


def test_an_unknown_kid_is_its_own_refusal(issuer):
    with pytest.raises(se.UnknownSignerKid) as exc:
        se.fetch_signer_evidence(issuer, kid="gone-with-the-guest", allow_http=True)
    assert exc.value.kid == "gone-with-the-guest"
    assert isinstance(exc.value, VerificationError)


def test_okms_mode_is_named_even_when_a_kid_is_asked(issuer):
    _Evidence.mode = "okms"
    for kid in (None, KNOWN_KID):
        with pytest.raises(VerificationError, match="OKMS") as exc:
            se.fetch_signer_evidence(issuer, kid, allow_http=True)
        assert not isinstance(exc.value, se.UnknownSignerKid)


def test_an_empty_kid_is_a_caller_error(issuer):
    with pytest.raises(ValueError):
        se.fetch_signer_evidence(issuer, "", allow_http=True)
    assert _Evidence.seen == []


def test_a_plain_http_issuer_is_refused_before_anything_is_fetched(issuer):
    # The rule of discover() and check_revocation(), and now of
    # this fetcher too: it once fetched any URL (found by an audit).
    for kid in (None, KNOWN_KID):
        with pytest.raises(VerificationError, match="not an https URL"):
            se.fetch_signer_evidence(issuer, kid)
    assert _Evidence.seen == []
