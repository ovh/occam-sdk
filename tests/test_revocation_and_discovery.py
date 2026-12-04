"""The Relying Party's public lookups: revocation of a result, of an agent
certificate, and the discovery document.

Against a local server, mounted under the issuer's ``/api`` prefix as
``public_routes_under`` and ``well_known::routes_under`` mount them. Every
body below is the shape the handler serialises, read in
the service's revocation handlers (``RevocationStatus``,
``CertificateRevocationStatus``: ``Option`` fields *omitted* when ``None``,
``RevocationVerdict`` in snake_case, chrono's RFC 3339 with ``Z``) and
``rest/well_known.rs`` (``attestation_service_metadata``).

The tests are mostly refusals: a revocation check that reads anything it does
not understand as "not revoked" passes every happy-path test.
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import (  # noqa: E402
    ResultLifetime,
    RevocationCheckFailed,
    VerificationError,
    audience_from_discovery,
    check_certificate_revocation,
    check_revocation,
    discover,
    fetch_jwks,
    result_lifetime_from_discovery,
)
from occam.verify import AttestationResult  # noqa: E402

JTI = "3f2a9c14-7b58-4e21-9f0d-6c8b1a2d4e59"
REQUEST_ID = "5d0c9a0e-0000-4000-8000-00000000000f"

JTI_REVOKED = {
    "jti": JTI,
    "status": "revoked",
    "revoked": True,
    "revoked_at": "2026-09-28T09:49:25.123456Z",
    "reason": "tcb_out_of_date",
    "result_expires_at": "2026-09-28T10:49:25Z",
}
JTI_NOT_LISTED = {"jti": JTI, "status": "not_listed", "revoked": False}
CERT_REVOKED = {
    "serial": "7F112233",
    "status": "revoked",
    "revoked": True,
    "revoked_at": "2026-09-28T09:49:25.123456Z",
    "reason": "superseded",
    "expires_at": "2026-09-28T13:49:25Z",
}
CERT_NOT_LISTED = {"serial": "7F112233", "status": "not_listed", "revoked": False}
# The 503 both lookups answer when their table cannot be read: fail closed.
UNAVAILABLE = {"error_code": "OCCAM_ERR_012", "message": "revocation list unavailable", "request_id": REQUEST_ID}


class _Public(BaseHTTPRequestHandler):
    """``routes``: path without query -> ``(status, body)``; a ``bytes``
    body is sent as is. ``seen``: ``(path, headers)``."""

    routes: dict = {}
    seen: list = []

    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802
        # Read whatever body came, before answering: an unread body makes
        # Windows close the socket with a RST (see test_client.py's stub).
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        path = self.path.partition("?")[0]
        _Public.seen.append((path, self.headers))
        status, body = _Public.routes.get(path, (404, {"message": "no such route"}))
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


@pytest.fixture
def issuer():
    _Public.routes, _Public.seen = {}, []
    srv = HTTPServer(("127.0.0.1", 0), _Public)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    yield f"http://{host}:{port}/api"
    srv.shutdown()


def result_from(iss: str, jti: str = JTI) -> AttestationResult:
    return AttestationResult(iss=iss, sub="enclave-1", jti=jti, iat=0, exp=0, aud=["rp"])


def jti_path() -> str:
    return f"/api/.well-known/revocations/{JTI}"


def cert_path(serial: str) -> str:
    return f"/api/.well-known/revocations/certificates/{serial}"


# ── the result's jti ────────────────────────────────────────────────────


def test_a_revoked_result_says_when_and_why(issuer):
    _Public.routes[jti_path()] = (200, JTI_REVOKED)
    status = check_revocation(result_from(issuer), allow_http=True)
    assert status.revoked and status.status == "revoked"
    assert status.reason == "tcb_out_of_date"
    assert status.revoked_at == "2026-09-28T09:49:25.123456Z"
    assert status.expires_at == "2026-09-28T10:49:25Z"
    assert status.subject == JTI
    path, headers = _Public.seen[-1]
    assert path == jti_path()
    assert "Authorization" not in headers, "a Relying Party holds no credential here"


def test_not_listed_is_the_services_word_and_carries_nothing_else(issuer):
    _Public.routes[jti_path()] = (200, JTI_NOT_LISTED)
    status = check_revocation(result_from(issuer + "/"), allow_http=True)
    assert not status.revoked and status.status == "not_listed"
    assert (status.revoked_at, status.reason, status.expires_at) == (None, None, None)


def test_a_revoked_result_whose_record_was_purged_has_no_expiry(issuer):
    body = {k: v for k, v in JTI_REVOKED.items() if k != "result_expires_at"}
    _Public.routes[jti_path()] = (200, body)
    status = check_revocation(result_from(issuer), allow_http=True)
    assert status.revoked and status.expires_at is None


def test_an_unreadable_list_is_not_not_revoked(issuer):
    _Public.routes[jti_path()] = (503, UNAVAILABLE)
    with pytest.raises(RevocationCheckFailed) as e:
        check_revocation(result_from(issuer), allow_http=True)
    assert e.value.status == 503
    assert "revocation list unavailable" in str(e.value) and "OCCAM_ERR_012" in str(e.value)
    assert isinstance(e.value, VerificationError), "a caller refusing on VerificationError refuses here too"


@pytest.mark.parametrize("status", [404, 401, 500, 302])
def test_any_other_status_is_no_answer(issuer, status):
    _Public.routes[jti_path()] = (status, {"message": "whatever"})
    with pytest.raises(RevocationCheckFailed) as e:
        check_revocation(result_from(issuer), allow_http=True)
    assert e.value.status == status


@pytest.mark.parametrize(
    "body",
    [
        b"<html>maintenance</html>",
        [JTI_NOT_LISTED],
        {**JTI_NOT_LISTED, "status": "valid"},
        {**JTI_NOT_LISTED, "status": "active", "revoked": False},
        {**JTI_NOT_LISTED, "revoked": True},
        {**JTI_REVOKED, "revoked": False},
        {**JTI_NOT_LISTED, "revoked": "false"},
        {"status": "not_listed", "revoked": False},
        {**JTI_NOT_LISTED, "jti": "11111111-2222-3333-4444-555555555555"},
        {**JTI_NOT_LISTED, "reason": "admin_revoked"},
        {**JTI_NOT_LISTED, "revoked_at": "2026-09-28T09:49:25Z"},
        {k: v for k, v in JTI_REVOKED.items() if k != "reason"},
        {k: v for k, v in JTI_REVOKED.items() if k != "revoked_at"},
        {"revoked": False},
    ],
)
def test_a_body_that_is_not_the_services_answer_is_refused(issuer, body):
    _Public.routes[jti_path()] = (200, body)
    with pytest.raises(RevocationCheckFailed):
        check_revocation(result_from(issuer), allow_http=True)


def test_an_uppercase_echo_of_the_same_jti_is_the_same_answer(issuer):
    _Public.routes[jti_path()] = (200, {**JTI_NOT_LISTED, "jti": JTI.upper()})
    assert check_revocation(result_from(issuer), allow_http=True).status == "not_listed"


def test_an_http_issuer_is_refused_before_any_request(issuer):
    _Public.routes[jti_path()] = (200, JTI_NOT_LISTED)
    with pytest.raises(VerificationError, match="https"):
        check_revocation(result_from(issuer))
    with pytest.raises(VerificationError, match="https"):
        check_revocation(result_from("ftp://cp.example/api"), allow_http=True)
    assert _Public.seen == []


def test_a_result_without_a_uuid_jti_is_refused_before_any_request(issuer):
    for jti in ("", "not-a-uuid", "../../jwks.json"):
        with pytest.raises(VerificationError, match="jti"):
            check_revocation(result_from(issuer, jti), allow_http=True)
    assert _Public.seen == []


def test_an_unreachable_service_is_no_answer():
    with pytest.raises(RevocationCheckFailed) as e:
        check_revocation(result_from("http://127.0.0.1:1/api"), allow_http=True, timeout=2)
    assert e.value.status is None


# ── an agent certificate's serial ───────────────────────────────────────


def test_a_revoked_certificate_says_when_why_and_until_when(issuer):
    _Public.routes[cert_path("7F112233")] = (200, CERT_REVOKED)
    status = check_certificate_revocation(issuer, "7F112233", allow_http=True)
    assert status.revoked and status.reason == "superseded"
    assert status.expires_at == "2026-09-28T13:49:25Z" and status.subject == "7F112233"
    assert "Authorization" not in _Public.seen[-1][1]


def test_an_x509_serial_number_is_sent_as_even_length_hex(issuer):
    # `cryptography.x509.Certificate.serial_number` is an int; the handler
    # refuses an odd digit count, so 0x7F1122 with a leading nibble dropped
    # would be refused as a 400. The canonical echo drops leading zero
    # *octets*, not nibbles: "0F1122" is what the service writes back.
    _Public.routes[cert_path("0F1122")] = (200, {**CERT_NOT_LISTED, "serial": "0F1122"})
    assert check_certificate_revocation(issuer, 0xF1122, allow_http=True).status == "not_listed"
    assert _Public.seen[-1][0] == cert_path("0F1122")
    # An echo about another serial is refused, whatever it says.
    _Public.routes[cert_path("0F1122")] = (200, {**CERT_NOT_LISTED, "serial": "0F1123"})
    with pytest.raises(RevocationCheckFailed, match="serial"):
        check_certificate_revocation(issuer, 0xF1122, allow_http=True)


def test_the_openssl_spellings_are_one_question(issuer):
    # The service normalises (colons, `0x`, leading zero octets) and echoes the
    # canonical form; the echo is compared by value.
    for sent, path in (("7f:11:22:33", "7f112233"), ("0x7F112233", "7F112233"), ("  007F112233 ", "007F112233")):
        _Public.routes[cert_path(path)] = (200, CERT_NOT_LISTED)
        assert check_certificate_revocation(issuer, sent, allow_http=True).subject == "7F112233"
        assert _Public.seen[-1][0] == cert_path(path)


def test_a_serial_the_service_refuses_is_a_caller_error(issuer):
    _Public.routes[cert_path("7F1")] = (
        400,
        {
            "error_code": "OCCAM_ERR_014",
            "message": "The serial must be hexadecimal, at most 20 octets - the form `openssl x509 -noout -serial` prints.",
            "request_id": REQUEST_ID,
        },
    )
    with pytest.raises(ValueError, match="at most 20 octets"):
        check_certificate_revocation(issuer, "7F1", allow_http=True)


def test_a_serial_that_is_not_hex_is_refused_before_any_request(issuer):
    for bad in ("", "0x", "zz11", "7F 11", -5, 0):
        with pytest.raises(ValueError):
            check_certificate_revocation(issuer, bad, allow_http=True)
    with pytest.raises(TypeError):
        check_certificate_revocation(issuer, 7.5, allow_http=True)  # type: ignore[arg-type]
    assert _Public.seen == []


@pytest.mark.parametrize(
    "body",
    [
        {**CERT_NOT_LISTED, "serial": "7F112234"},
        {**CERT_NOT_LISTED, "serial": "7f112233"},
        {**CERT_NOT_LISTED, "expires_at": "2026-09-28T13:49:25Z"},
        {**CERT_REVOKED, "revoked": False},
        {**CERT_REVOKED, "expires_at": 1759067365},
        {**CERT_NOT_LISTED, "status": "valid"},
    ],
)
def test_a_certificate_answer_that_is_not_the_services_is_refused(issuer, body):
    _Public.routes[cert_path("7F112233")] = (200, body)
    with pytest.raises(RevocationCheckFailed):
        check_certificate_revocation(issuer, "7F112233", allow_http=True)


def test_an_unreadable_certificate_table_is_not_not_revoked(issuer):
    _Public.routes[cert_path("7F112233")] = (
        503, {**UNAVAILABLE, "message": "certificate revocation list unavailable"},
    )
    with pytest.raises(RevocationCheckFailed) as e:
        check_certificate_revocation(issuer, "7F112233", allow_http=True)
    assert e.value.status == 503


def test_an_http_issuer_is_refused_for_a_certificate_too(issuer):
    with pytest.raises(VerificationError, match="https"):
        check_certificate_revocation(issuer, "7F112233")
    assert _Public.seen == []


# ── discovery ───────────────────────────────────────────────────────────


def discovery_doc(base: str) -> dict:
    """`attestation_service_metadata`'s body, key for key."""
    return {
        "name": "oCCAM Attestation Service",
        "version": "0.1.0",
        "issuer": base,
        "region": "eu-west-gra",
        "jwks_uri": f"{base}/.well-known/jwks.json",
        "revocation_uri": f"{base}/.well-known/revocations/{{jti}}",
        "eat_profile": f"{base}/eat/profile/v2",
        # The profile a composite result names.
        "eat_profile_gpu": f"{base}/eat/profile/v3",
        "jwt_algorithm": "ES256",
        "result_signer": "tee",
        "signer_evidence_uri": f"{base}/.well-known/signer-evidence",
        "signer_evidence_by_kid_uri": f"{base}/.well-known/signer-evidence?kid={{kid}}",
        "audience": [base],
        "tee_types_verified": ["SEV_SNP", "TDX"],
        "tee_types_unverified_gpu": [],
        # The composites leave the refused list for a
        # key of their own.
        "tee_types_gpu_not_observed": ["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"],
        "tee_types_refused": [
            "NVIDIA_B300_CC", "AMD_MI300X",
        ],
        # `well_known::result_lifetime`: occam_shared::policy_rules'
        # range and default, the strings shortened.
        "result_lifetime": {
            "min_secs": 60, "max_secs": 86400, "default_secs": 3600,
            "set_by": "attestation_ttl_secs of the policy that decided the result. ...",
            "per_result": "exp - iat of each token (ttl_secs in the agent's answer): read it there. ...",
        },
        "caveats": {
            "tcb_status": {"SEV_SNP": "NotPublished", "fault": "Unknown"},
            "gpu_spdm_signature": "not verified",
            # How a composite's GPUs are verified, the strings
            # shortened.
            "gpu_verification": {
                "applies_to": ["SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU"],
                "route": "nras",
                "verifier": "https://nras.attestation.nvidia.com/v4/attest/gpu",
                "sent_to_nvidia": "for each GPU, its attestation report ... never workload data. ...",
            },
            "verifier_in_tee": True,
        },
        "documentation": "https://github.com/ovh/occam-sdk",
    }


def test_discovery_returns_the_document_and_its_audience_list(issuer):
    doc = discovery_doc(issuer)
    _Public.routes["/api/.well-known/attestation-service"] = (200, doc)
    got = discover(issuer + "/", allow_http=True)
    assert got == doc
    assert audience_from_discovery(got) == issuer
    assert "Authorization" not in _Public.seen[-1][1]


def test_the_gpu_profile_and_verification_are_read_from_the_services_document(issuer):
    """`discover` hands back `eat_profile_gpu` and
    `caveats.gpu_verification` as served."""
    _Public.routes["/api/.well-known/attestation-service"] = (200, discovery_doc(issuer))
    got = discover(issuer, allow_http=True)
    assert got["eat_profile_gpu"] == issuer + "/eat/profile/v3"
    assert got["caveats"]["gpu_verification"]["route"] == "nras"


def test_the_result_lifetime_is_read_from_the_services_document(issuer):
    _Public.routes["/api/.well-known/attestation-service"] = (200, discovery_doc(issuer))
    lifetime = result_lifetime_from_discovery(discover(issuer, allow_http=True))
    assert lifetime == ResultLifetime(min_secs=60, max_secs=86400, default_secs=3600)


def test_a_document_from_before_the_result_lifetime_gives_none(issuer):
    doc = discovery_doc(issuer)
    del doc["result_lifetime"]
    assert result_lifetime_from_discovery(doc) is None


@pytest.mark.parametrize(
    "bad",
    [
        3600,
        {"min_secs": 60, "max_secs": 86400},
        {"min_secs": "60", "max_secs": 86400, "default_secs": 3600},
        {"min_secs": True, "max_secs": 86400, "default_secs": 3600},
        {"min_secs": -1, "max_secs": 86400, "default_secs": 3600},
        {"min_secs": 60, "max_secs": 86400, "default_secs": 90000},
        {"min_secs": 7200, "max_secs": 3600, "default_secs": 3600},
    ],
)
def test_a_result_lifetime_not_in_the_services_shape_is_refused(issuer, bad):
    doc = discovery_doc(issuer)
    doc["result_lifetime"] = bad
    with pytest.raises(VerificationError, match="result_lifetime"):
        result_lifetime_from_discovery(doc)


def test_a_document_for_another_issuer_is_refused(issuer):
    # Served at the root, the document names the prefixed issuer: that is the
    # `iss` results carry, and the value to pin.
    root = issuer.removesuffix("/api")
    _Public.routes["/.well-known/attestation-service"] = (200, discovery_doc(issuer))
    with pytest.raises(VerificationError, match="names issuer"):
        discover(root, allow_http=True)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d.update(audience="https://flat.example/api"),
        lambda d: d.update(audience=[1]),
        lambda d: d.pop("audience"),
        lambda d: d.pop("jwks_uri"),
    ],
)
def test_a_document_not_in_the_services_shape_is_refused(issuer, mutate):
    doc = discovery_doc(issuer)
    mutate(doc)
    _Public.routes["/api/.well-known/attestation-service"] = (200, doc)
    with pytest.raises(VerificationError):
        discover(issuer, allow_http=True)


def test_discovery_refusals(issuer):
    with pytest.raises(VerificationError, match="404"):
        discover(issuer, allow_http=True)
    _Public.routes["/api/.well-known/attestation-service"] = (200, b"not json")
    with pytest.raises(VerificationError, match="JSON object"):
        discover(issuer, allow_http=True)
    n = len(_Public.seen)
    with pytest.raises(VerificationError, match="https"):
        discover(issuer)
    assert len(_Public.seen) == n
    with pytest.raises(VerificationError, match="not reached"):
        discover("http://127.0.0.1:1/api", allow_http=True, timeout=2)


# fetch_jwks follows the rule of every other public fetch: it once
# fetched any URL it was given, http:// included (found by an audit), while discover() and check_revocation() refused it.
def test_fetch_jwks_refuses_a_plain_http_issuer_before_any_request(issuer):
    _Public.routes["/api/.well-known/jwks.json"] = (200, {"keys": []})
    with pytest.raises(VerificationError, match="not an https URL"):
        fetch_jwks(issuer)
    assert _Public.seen == []
    assert json.loads(fetch_jwks(issuer, allow_http=True)) == {"keys": []}
    assert [p for p, _ in _Public.seen] == ["/api/.well-known/jwks.json"]
