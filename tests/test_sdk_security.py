"""The SDK's refusals of untrusted input and of unsafe transport.

- :func:`occam.verify.verify` refuses a genuine result that is not a pass,
  unless the caller opts out; and every malformed token, claim or key set
  raises :class:`VerificationError`, never another exception.
- One strict base64url decoder for every document the SDK verifies.
- The signer evidence: a malformed document raises ``VerificationError`` only.
- The transport (:mod:`occam._https`): https only (a loopback host excepted),
  no redirect that drops to http or carries credentials to another host,
  bounded reads; :class:`occam.OccamClient` refuses a plain http endpoint.
- Secret files: written 0600 from creation, never through a symbolic link.
"""

from __future__ import annotations

import base64
import json
import os
import stat
import sys
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import _https  # noqa: E402
from occam._b64 import b64url_decode  # noqa: E402
from occam.client import OccamClient  # noqa: E402
from occam.errors import VerificationError  # noqa: E402
from occam.signer_evidence import verify_signer_evidence  # noqa: E402
from occam.verify import PolicyNotPassed, VerifyOptions, fetch_jwks, verify  # noqa: E402

ISSUER = "https://cp.example.net/api"
AUDIENCE = "rp"
OPTS = VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=None)


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture(scope="module")
def key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture(scope="module")
def jwks(key) -> bytes:
    n = key.public_key().public_numbers()
    return json.dumps({"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1",
                                 "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}]}).encode()


def token(key, header=None, **over) -> str:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": [AUDIENCE], "iat": now, "exp": now + 300, "jti": "j", "policy_result": "pass"}
    claims.update(over)
    claims = {k: v for k, v in claims.items() if v is not None}
    head = b64(json.dumps(header or {"alg": "ES256", "kid": "k1", "typ": "JWT"}).encode())
    body = b64(json.dumps(claims).encode())
    r, s = asym_utils.decode_dss_signature(key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256())))
    return f"{head}.{body}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


# ── verify refuses a result that is not a pass ──────────────────────────


@pytest.mark.parametrize("result", ["fail", None, "PASS", ""])
def test_verify_refuses_a_result_that_is_not_a_pass(key, jwks, result):
    with pytest.raises(PolicyNotPassed) as err:
        verify(token(key, policy_result=result), jwks, OPTS)
    assert isinstance(err.value, VerificationError)
    assert err.value.policy_result == result


def test_the_refusal_names_the_fail_code(key, jwks):
    with pytest.raises(PolicyNotPassed, match="fail_code tcb_refused") as err:
        verify(token(key, policy_result="fail", fail_code="tcb_refused"), jwks, OPTS)
    assert err.value.fail_code == "tcb_refused"


def test_allow_failed_returns_the_refused_result(key, jwks):
    opts = VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=None, allow_failed=True)
    assert verify(token(key, policy_result="fail"), jwks, opts).policy_result == "fail"


def test_a_pass_is_returned(key, jwks):
    assert verify(token(key), jwks, OPTS).policy_result == "pass"


# ── malformed input raises VerificationError only ───────────────────────


@pytest.mark.parametrize("bad", [5, None, b"a.b.c", ["a", "b", "c"], "a.b", "...."])
def test_a_token_that_is_not_a_compact_jws_string(jwks, bad):
    with pytest.raises(VerificationError):
        verify(bad, jwks, OPTS)


@pytest.mark.parametrize("claim,value", [
    ("aud", 5), ("aud", {"rp": 1}), ("aud", [AUDIENCE, 7]),
    ("exp", True), ("exp", "9999999999"), ("exp", 1e12),
    ("iat", True), ("iat", "now"), ("nbf", [1]),
])
def test_a_claim_of_the_wrong_type_is_refused(key, jwks, claim, value):
    with pytest.raises(VerificationError):
        verify(token(key, **{claim: value}), jwks, OPTS)


def test_a_header_kid_that_is_not_a_string_is_refused(key, jwks):
    with pytest.raises(VerificationError):
        verify(token(key, header={"alg": "ES256", "kid": ["k1"]}), jwks, OPTS)


@pytest.mark.parametrize("bad_jwks", [b"5", b"[]", b'{"keys": 5}', b'{"keys": [5]}', b"\xff", 7])
def test_a_key_set_that_is_not_one(key, bad_jwks):
    with pytest.raises(VerificationError):
        verify(token(key), bad_jwks, OPTS)


def test_a_token_in_the_standard_alphabet_is_refused(key, jwks):
    good = token(key)
    # Force a character of the standard alphabet into the signature segment.
    head, body, sig = good.split(".")
    sig = sig[:-2] + "+/"
    with pytest.raises(VerificationError):
        verify(f"{head}.{body}.{sig}", jwks, OPTS)


# ── the strict base64url decoder ────────────────────────────────────────


@pytest.mark.parametrize("text,raw", [("", b""), ("QQ", b"A"), ("QQ==", b"A"), ("-_8", b"\xfb\xff"), ("AAAA", b"\0\0\0")])
def test_b64url_decodes(text, raw):
    assert b64url_decode(text) == raw


@pytest.mark.parametrize("text", ["+/8", "QQ=", "Q", "QQ==QQ", "QQ!", "Q Q", "QQ\n", "QQ===", 5, b"\xff"])
def test_b64url_refuses(text):
    with pytest.raises(ValueError):
        b64url_decode(text)


# ── the signer evidence: VerificationError only ─────────────────────────

M = "ab" * 48


@pytest.mark.parametrize("doc", [
    b"5", b"[]", b"null",
    json.dumps({"binding": "occam/result-signer/v1", "tee_type": "SEV_SNP", "report": 5}).encode(),
    json.dumps({"binding": "occam/result-signer/v1", "tee_type": "SEV_SNP", "report": "+++", "vcek": "x",
                "cert_chain": "x"}).encode(),
    json.dumps({"binding": "occam/result-signer/v1", "tee_type": "SEV_SNP", "report": "AAAA", "vcek": 5,
                "cert_chain": "x"}).encode(),
    json.dumps({"binding": "occam/result-signer/v1", "tee_type": "SEV_SNP", "report": "AAAA", "vcek": "AAAA",
                "cert_chain": ["x"]}).encode(),
    json.dumps({"binding": "occam/result-signer/v1", "tee_type": "SEV_SNP", "report": "AAAA", "vcek": "AAAA",
                "cert_chain": "x", "jwk": ["x"]}).encode(),
])
def test_malformed_signer_evidence_raises_verification_error(doc):
    with pytest.raises(VerificationError):
        verify_signer_evidence(doc, trusted_measurements=[M])


# ── the transport ───────────────────────────────────────────────────────


@pytest.mark.parametrize("url", ["http://cp.example.net", "ftp://cp.example.net/x", "file:///etc/passwd",
                                 "cp.example.net", "http://10.0.0.1/"])
def test_check_url_refuses(url):
    with pytest.raises(ValueError):
        _https.check_url(url)


@pytest.mark.parametrize("url", ["https://cp.example.net", "http://127.0.0.1:8080/x", "http://localhost/",
                                 "http://[::1]:9/"])
def test_check_url_admits(url):
    _https.check_url(url)


def test_allow_http_admits_a_plain_http_host():
    _https.check_url("http://cp.example.net", allow_http=True)


def test_occam_client_refuses_a_plain_http_endpoint():
    with pytest.raises(ValueError, match="https only"):
        OccamClient("http://cp.example.net", access_token="t")
    with pytest.raises(ValueError, match="https only"):
        OccamClient("https://cp.example.net", access_token="t", token_url="http://idp.example.net/token")
    OccamClient("http://127.0.0.1:9", access_token="t")  # a local test server


class _Req:
    def __init__(self, url, auth):
        self.full_url = url
        self._auth = auth

    def has_header(self, name):
        return self._auth and name == "Authorization"


def test_a_redirect_to_http_is_refused():
    with pytest.raises(urllib.error.URLError, match="https only"):
        _https.HttpsOnlyRedirect().redirect_request(_Req("https://a.example/x", False), None, 302, "", {},
                                                    "http://a.example/x")


def test_a_redirect_carrying_credentials_to_another_host_is_refused():
    with pytest.raises(urllib.error.URLError, match="credentials"):
        _https.HttpsOnlyRedirect().redirect_request(_Req("https://a.example/x", True), None, 302, "", {},
                                                    "https://b.example/x")


class _Big(BaseHTTPRequestHandler):
    size = 0
    location = None

    def log_message(self, *a):
        pass

    def do_GET(self):  # noqa: N802
        if self.location:
            self.send_response(302)
            self.send_header("Location", self.location)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Length", str(self.size))
        self.end_headers()
        self.wfile.write(b"{" + b" " * (self.size - 2) + b"}")


def _serve(size, location=None):
    handler = type("H", (_Big,), {"size": size, "location": location})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_a_key_set_larger_than_the_bound_is_refused():
    srv = _serve(_https.MAX_PUBLIC_BYTES + 10)
    try:
        with pytest.raises(VerificationError, match="larger than"):
            fetch_jwks(f"http://127.0.0.1:{srv.server_port}", allow_http=True)
    finally:
        srv.shutdown()


def test_a_key_set_within_the_bound_is_read():
    srv = _serve(100)
    try:
        assert len(fetch_jwks(f"http://127.0.0.1:{srv.server_port}", allow_http=True)) == 100
    finally:
        srv.shutdown()


def test_a_redirect_of_a_public_get_to_plain_http_is_not_followed():
    srv = _serve(0, location="http://example.invalid/jwks")
    try:
        with pytest.raises(OSError):
            _https.fetch(f"http://127.0.0.1:{srv.server_port}/x", timeout=5)
    finally:
        srv.shutdown()


def test_a_request_with_credentials_is_not_redirected():
    srv = _serve(0, location="https://example.invalid/elsewhere")
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{srv.server_port}/x", headers={"Authorization": "Bearer t"})
        with pytest.raises(urllib.error.URLError, match="not redirected"):
            _https.open_request(req, timeout=5)
    finally:
        srv.shutdown()


def test_read_bounded():
    import io
    assert _https.read_bounded(io.BytesIO(b"x" * 10), 10) == b"x" * 10
    with pytest.raises(_https.TooLarge):
        _https.read_bounded(io.BytesIO(b"x" * 11), 10)


# ── secret files ────────────────────────────────────────────────────────


def _issued():
    from occam.enrolment_credential import IssuedCredential
    fields = {f: None for f in IssuedCredential.__dataclass_fields__}
    obj = IssuedCredential.__new__(IssuedCredential)
    for f in fields:
        object.__setattr__(obj, f, None)
    object.__setattr__(obj, "credential", "occam-ec1.x.y")
    object.__setattr__(obj, "meta", lambda: {"credential_id": "x"})
    return obj


def _can_symlink(tmp_path):
    try:
        os.symlink(tmp_path / "t", tmp_path / "probe")
        return True
    except (OSError, NotImplementedError):
        return False


def test_a_credential_file_is_never_written_through_a_link(tmp_path):
    from occam.enrolment_credential import write_credential_file
    if not _can_symlink(tmp_path):
        pytest.skip("no symbolic link on this host")
    target = tmp_path / "elsewhere"
    target.write_text("untouched")
    os.symlink(target, tmp_path / "cred")
    with pytest.raises(ValueError, match="symbolic link"):
        write_credential_file(tmp_path / "cred", _issued())
    assert target.read_text() == "untouched"


def test_a_credential_file_replaces_a_wider_file(tmp_path):
    from occam.enrolment_credential import write_credential_file
    p = tmp_path / "cred"
    p.write_text("old")
    os.chmod(p, 0o644)
    write_credential_file(p, _issued())
    assert p.read_text() == "occam-ec1.x.y\n"
    assert (tmp_path / "cred.meta").read_text() == "credential_id=x\n"
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600


def test_a_private_text_is_never_written_through_a_link(tmp_path):
    from occam.image import ImageError, _write_private_text
    if not _can_symlink(tmp_path):
        pytest.skip("no symbolic link on this host")
    target = tmp_path / "elsewhere"
    target.write_text("untouched")
    os.symlink(target, tmp_path / "kept")
    with pytest.raises(ImageError, match="symbolic link"):
        _write_private_text(tmp_path / "kept", "share\n")
    assert target.read_text() == "untouched"


def test_a_private_text_replaces_a_wider_file(tmp_path):
    from occam.image import _write_private_text
    p = tmp_path / "kept"
    p.write_text("old")
    os.chmod(p, 0o644)
    _write_private_text(p, "share\n")
    assert p.read_text() == "share\n"
    if os.name == "posix":
        assert stat.S_IMODE(p.stat().st_mode) == 0o600
