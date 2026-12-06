"""Onboarding diagnostics: the token refusal classified, the error codes
explained, the key registered only from a private key file that signs, and
``occam-doctor``.

The authorization server's answers below are Keycloak's own bodies, as a
standard deployment's realm returns them: a wrong secret on an existing,
enabled client is ``unauthorized_client`` "Invalid client or Invalid client
credentials"; the right secret on a client whose service account is disabled
is ``unauthorized_client`` "Client not enabled to retrieve service account";
an unknown or disabled client is ``invalid_client`` with the same "Invalid
client ..." sentence. The API's error body is the service's
``{"error_code", "message", "request_id"}``.
"""

from __future__ import annotations

import base64
import json
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import doctor, keys_cli  # noqa: E402
from occam import tenant_signing as ts  # noqa: E402
from occam.client import OccamClient, token_refusal  # noqa: E402
from occam.error_codes import ERROR_CODES, explain  # noqa: E402
from occam.errors import ApiError, AuthError, NotFound, OccamConnectionError  # noqa: E402

TOKEN_PATH = "/auth/realms/occam/protocol/openid-connect/token"
TENANT = "309a58b4-0000-4000-8000-000000000001"
BAD = "Invalid client or Invalid client credentials"


def jwt(claims: dict) -> str:
    """A token in Keycloak's shape (header, claims, signature): the SDK reads
    its claims without verifying them, as the service verifies it."""
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).rstrip(b"=").decode()
    return f"{part({'alg': 'RS256', 'typ': 'JWT'})}.{part(claims)}.c2ln"


class Plane:
    """A token endpoint and the GET routes the doctor reads, in the service's shapes."""

    def __init__(self):
        self.token_answer = (200, {"access_token": jwt({"tenant_id": TENANT, "azp": "occam-acme",
                                                        "realm_access": {"roles": []}}), "expires_in": 300})
        self.key = ts.generate_key()
        self.wl = {"tenant_id": TENANT, "public_key": ts.public_sec1_hex(self.key), "key_epoch": 1, "set_epoch": 3,
                   "measurement_count": 2, "require_signed_whitelist": True, "signature_matches_current_set": True}
        self.ps = {"tenant_id": TENANT, "signer": ts.signer_thumbprint(self.key), "set_epoch": 4,
                   "signature_matches_current_set": True, "policies": [{"name": "prod", "digest": "ab" * 32}]}
        self.enrol = {"tenant_id": TENANT, "enrolment_credential_required": True, "effective_required": True,
                      "cutover": "2026-12-01T00:00:00Z", "legacy_certificates_recent": 0,
                      "legacy_certificates_7d": 0}
        self.creds = [{"id": "c1", "tenant_id": TENANT, "status": "active", "nodes_admitted": 1}]
        self.disco = {"name": "oCCAM Attestation Service", "version": "1.0.0", "issuer": "https://x/api",
                      "region": "eu-west-gra", "result_signer": "tee"}
        self.calls: list[tuple[str, str]] = []
        self.bodies: list = []
        self.routes: dict = {}

    def handle(self, method, path):
        self.calls.append((method, path))
        if (method, path) in self.routes:
            return self.routes[(method, path)]
        table = {
            ("GET", "/.well-known/attestation-service"): (200, self.disco),
            ("GET", "/api/v1/whitelist/signature"): (200, self.wl),
            ("GET", "/api/v1/policies/signature"): (200, self.ps),
            ("GET", f"/api/v1/tenants/{TENANT}/enrolment-policy"): (200, self.enrol),
            ("GET", "/api/v1/enrolment-credentials"): (200, {"data": self.creds}),
        }
        return table.get((method, path), (404, {"error_code": "OCCAM_ERR_015", "message": "Not found",
                                                "request_id": "r-404"}))


@pytest.fixture
def plane():
    p = Plane()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def _go(self, method):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""  # always read: see test_client.py
            path = self.path.partition("?")[0]
            if path == TOKEN_PATH:
                p.calls.append((method, path))
                p.form = dict(urllib.parse.parse_qsl(raw.decode()))
                status, out = p.token_answer
            else:
                if raw:
                    p.bodies.append(json.loads(raw))
                status, out = p.handle(method, path)
            data = out if isinstance(out, bytes) else json.dumps(out).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._go("GET")

        def do_POST(self):  # noqa: N802
            self._go("POST")

        def do_PUT(self):  # noqa: N802
            self._go("PUT")

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    host, port = srv.server_address
    p.url = f"http://{host}:{port}"
    p.client = OccamClient(p.url, client_id="occam-acme", client_secret="s3cret")
    yield p
    srv.shutdown()


# ── the token refusal, classified ───────────────────────────────────────


@pytest.mark.parametrize("status,body,cause,says", [
    (401, {"error": "unauthorized_client", "error_description": BAD}, "wrong_secret", "secret was not accepted"),
    (401, {"error": "unauthorized_client", "error_description": "Client not enabled to retrieve service account"},
     "service_account_disabled", "service account"),
    (401, {"error": "invalid_client", "error_description": BAD}, "unknown_or_disabled_client",
     "the answer is the same for both"),
    (400, {"error": "unauthorized_client", "error_description": "Client not allowed for direct access grants"},
     "grant_not_allowed", "not configured for this grant"),
    (401, {"error": "invalid_grant", "error_description": "Invalid user credentials"}, "invalid_grant", "password"),
    (400, {"error": "invalid_scope", "error_description": "Invalid scopes: admin"}, "invalid_scope", "scope"),
    (400, {"error": "unsupported_grant_type"}, "unsupported_grant_type", "token_url"),
    (502, "<html>Bad Gateway</html>", "authorization_server_error", "Retry later"),
    (418, {"error": "something_new"}, "unclassified", "no diagnosis is guessed"),
])
def test_each_keycloak_answer_gets_its_cause_and_remedy(plane, status, body, cause, says):
    plane.token_answer = (status, body if isinstance(body, dict) else body.encode())
    with pytest.raises(AuthError) as e:
        plane.client.authenticate()
    err = e.value
    assert err.cause == cause
    assert says in str(err) and err.remedy in str(err)
    assert err.http_status == status
    raw = json.dumps(body) if isinstance(body, dict) else body
    assert raw in str(err), "the raw answer stays in the message"
    assert str(err).startswith(f"the authorization server answered {status}: ")
    if isinstance(body, dict):
        assert err.oauth_error == body.get("error")
        assert err.oauth_description == body.get("error_description")
    assert "s3cret" not in str(err) and "s3cret" not in err.remedy


def test_an_invalid_client_never_claims_one_cause_of_two():
    err = token_refusal(401, json.dumps({"error": "invalid_client", "error_description": BAD}))
    assert "disabled" in err.remedy and "no client with this id" in err.remedy


def test_a_padded_secret_is_said_without_being_written():
    err = token_refusal(401, json.dumps({"error": "unauthorized_client", "error_description": BAD}),
                        secret="s3cret\n")
    assert "space or a line break" in err.remedy
    assert "s3cret" not in str(err)


def test_no_secret_and_unreachable_have_their_causes(monkeypatch):
    monkeypatch.delenv("OCCAM_CLIENT_SECRET", raising=False)
    with pytest.raises(AuthError) as e:
        OccamClient("http://127.0.0.1:1", client_id="occam-acme").authenticate()
    assert e.value.cause == "no_secret" and "OCCAM_CLIENT_SECRET" in e.value.remedy
    with pytest.raises(OccamConnectionError) as e:
        OccamClient("http://127.0.0.1:1", client_id="occam-acme", client_secret="s").authenticate()
    assert isinstance(e.value, AuthError) and isinstance(e.value, ApiError)
    assert e.value.cause == "unreachable" and e.value.status == 0 and e.value.remedy


def test_a_token_answer_that_is_not_a_token_is_bad_answer(plane):
    plane.token_answer = (200, b"<html>a proxy</html>")
    with pytest.raises(AuthError) as e:
        plane.client.authenticate()
    assert e.value.cause == "bad_answer"


# ── OCCAM_ERR explained ─────────────────────────────────────────────────


def test_the_table_holds_the_eighteen_codes_in_order():
    assert list(ERROR_CODES) == [f"OCCAM_ERR_{i:03d}" for i in range(1, 19)]
    for code, info in ERROR_CODES.items():
        assert info.code == code and info.name and info.meaning.endswith(".") and info.remedy.endswith(".")


def test_an_api_error_carries_the_explanation_and_the_remedy(plane):
    plane.routes[("GET", "/api/v1/whitelist/signature")] = (
        503, {"error_code": "OCCAM_ERR_016", "message": "Audit service unavailable", "request_id": "r-1"})
    with pytest.raises(ApiError) as e:
        plane.client.get_whitelist_signature()
    err = e.value
    assert err.error_code == "OCCAM_ERR_016"
    assert err.explanation == ERROR_CODES["OCCAM_ERR_016"].meaning
    assert err.remedy == ERROR_CODES["OCCAM_ERR_016"].remedy
    assert str(err) == "GET /api/v1/whitelist/signature: Audit service unavailable (OCCAM_ERR_016, request r-1)"


def test_an_unknown_code_is_kept_and_never_explained():
    err = NotFound(404, "gone", error_code="OCCAM_ERR_099")
    assert err.error_code == "OCCAM_ERR_099" and err.explanation is None and err.remedy is None
    assert explain(None) is None and explain("OCCAM_ERR_099") is None
    assert ApiError(500, "boom").explanation is None


# ── the key, registered from its private file ───────────────────────────


def write_key(tmp_path, key, password=b"pw"):
    path = tmp_path / "tenant.pem"
    path.write_bytes(ts.private_key_pem(key, password))
    return path


def test_the_key_registered_is_the_one_the_file_holds(plane, tmp_path):
    key = ts.generate_key()
    plane.wl.update(public_key=None, key_epoch=0)
    plane.routes[("PUT", "/api/v1/whitelist/key")] = (
        200, {"tenant_id": TENANT, "key_epoch": 1, "first_registration": True, "enrolment_credentials_to_resign": 0})
    out = plane.client.register_whitelist_key_from_private(write_key(tmp_path, key), password="pw")
    assert out["public_key"] == ts.public_sec1_hex(key) and out["signer"] == ts.signer_thumbprint(key)
    assert out["first_registration"] is True
    assert [c for c in plane.calls if c[0] == "PUT"] == [("PUT", "/api/v1/whitelist/key")]
    assert plane.bodies[-1] == {"public_key": ts.public_sec1_hex(key), "key_epoch": 1}


def test_a_key_file_that_does_not_load_sends_nothing(plane, tmp_path):
    path = write_key(tmp_path, ts.generate_key())
    with pytest.raises(ValueError, match="cannot load the tenant key"):
        plane.client.register_whitelist_key_from_private(path, password="wrong")
    with pytest.raises(ValueError, match="cannot load the tenant key"):
        plane.client.register_whitelist_key_from_private(path)
    assert plane.calls == []


def test_the_same_key_already_registered_is_not_sent_again(plane, tmp_path):
    out = plane.client.register_whitelist_key_from_private(write_key(tmp_path, plane.key), password=b"pw")
    assert out["already_registered"] is True
    assert not [c for c in plane.calls if c[0] == "PUT"]


def test_another_key_without_rotation_is_refused_before_any_write(plane, tmp_path):
    with pytest.raises(ValueError, match="rotation"):
        plane.client.register_whitelist_key_from_private(write_key(tmp_path, ts.generate_key()), password="pw")
    assert not [c for c in plane.calls if c[0] == "PUT"]


def test_possession_refuses_a_key_that_is_not_p256():
    from cryptography.hazmat.primitives.asymmetric import ec
    with pytest.raises(ValueError, match="not a P-256 private key"):
        ts.prove_possession(ec.generate_private_key(ec.SECP384R1()))
    key = ts.generate_key()
    assert ts.prove_possession(key) == ts.public_sec1_hex(key)


def test_genkey_reads_the_file_back_and_says_to_back_it_up(tmp_path, capsys):
    key, pw = tmp_path / "tenant.pem", tmp_path / "tenant.pass"
    assert keys_cli.main(["genkey", "--out", str(key), "--password-file", str(pw), "--new-password"]) == 0
    out = capsys.readouterr().out
    assert "read back and checked to sign" in out
    assert "back this key up now" in out and "ONLY way to sign" in out
    assert "locks the tenant out" in out and str(key) in out and str(pw) in out


# ── occam-doctor ────────────────────────────────────────────────────────


def by_name(checks):
    return {c.name: c for c in checks}


def test_a_complete_setup_passes_every_check_and_writes_nothing(plane, tmp_path):
    checks = plane.client.check_setup(key_file=write_key(tmp_path, plane.key), key_password="pw",
                                      secret_source="client_secret")
    assert [c.name for c in checks] == list(doctor.CHECKS)
    assert {c.name: c.status for c in checks} == {n: "PASS" for n in doctor.CHECKS}, checks
    got = by_name(checks)
    assert TENANT in got["tenant"].detail and "1.0.0" in got["service"].detail
    assert "client secret from client_secret" in got["configuration"].detail
    assert all(m == "GET" for m, p in plane.calls if p != TOKEN_PATH), plane.calls


def test_a_wrong_secret_fails_the_token_and_skips_what_needs_it(plane):
    plane.token_answer = (401, {"error": "unauthorized_client", "error_description": BAD})
    got = by_name(plane.client.check_setup())
    assert got["token"].status == "FAIL" and got["token"].code == "wrong_secret"
    assert "secret" in got["token"].remedy
    assert got["service"].status == "PASS", "the public discovery needs no token"
    for name in ("tenant", "signing_key", "local_key", "whitelist", "policy_set", "enrolment"):
        assert got[name].status == "SKIP", name


def test_a_token_without_a_tenant_claim_fails(plane):
    plane.token_answer = (200, {"access_token": jwt({"azp": "occam-acme"}), "expires_in": 300})
    got = by_name(plane.client.check_setup())
    assert got["tenant"].status == "FAIL" and got["tenant"].code == "no_tenant_claim"
    assert got["signing_key"].status == "SKIP"


def test_an_administrator_names_the_tenant(plane):
    plane.token_answer = (200, {"access_token": jwt({"azp": "occam-operator-cli",
                                                     "realm_access": {"roles": ["occam-admin"]}}),
                                "expires_in": 300})
    got = by_name(plane.client.check_setup())
    assert got["tenant"].status == "SKIP" and "--tenant" in got["tenant"].detail
    got = by_name(plane.client.check_setup(tenant_id=TENANT))
    assert got["tenant"].status == "PASS" and got["enrolment"].status == "PASS"


def test_a_key_file_that_is_not_the_registered_key_fails(plane, tmp_path):
    got = by_name(plane.client.check_setup(key_file=write_key(tmp_path, ts.generate_key()), key_password="pw"))
    assert got["local_key"].status == "FAIL" and got["local_key"].code == "key_not_registered_one"
    assert ts.signer_thumbprint(plane.key) in got["local_key"].remedy
    assert got["whitelist"].status == "PASS"


def test_the_signature_states_fail_with_their_remedy(plane):
    plane.wl["signature_matches_current_set"] = False
    plane.ps["signature_matches_current_set"] = False
    got = by_name(plane.client.check_setup())
    assert got["whitelist"].status == "FAIL" and got["whitelist"].code == "whitelist_signature_stale"
    assert got["policy_set"].status == "FAIL" and "every attestation" in got["policy_set"].detail
    assert got["local_key"].status == "SKIP"


def test_no_key_registered_fails_and_skips_the_whitelist(plane):
    plane.wl.update(public_key=None, key_epoch=0, set_epoch=0)
    plane.ps.update(signer=None, signature_matches_current_set=False)
    got = by_name(plane.client.check_setup())
    assert got["signing_key"].status == "FAIL" and "occam-keys genkey" in got["signing_key"].remedy
    assert got["whitelist"].status == "SKIP" and got["policy_set"].status == "SKIP"


def test_a_required_credential_and_none_active_fails(plane):
    plane.creds = [{"id": "c1", "tenant_id": TENANT, "status": "expired"}]
    got = by_name(plane.client.check_setup())
    assert got["enrolment"].status == "FAIL" and "occam-credential issue" in got["enrolment"].remedy


def test_a_service_refusal_carries_the_codes_explanation(plane):
    plane.routes[("GET", "/api/v1/policies/signature")] = (
        503, {"error_code": "OCCAM_ERR_012", "message": "Could not read the policy set", "request_id": "r-2"})
    got = by_name(plane.client.check_setup())
    assert got["policy_set"].status == "FAIL" and got["policy_set"].code == "OCCAM_ERR_012"
    assert ERROR_CODES["OCCAM_ERR_012"].meaning in got["policy_set"].remedy


def test_the_command_exits_on_its_checks_and_prints_json(plane, tmp_path, capsys):
    secret = tmp_path / "client_secret"
    secret.write_text("s3cret\n", encoding="utf-8")
    argv = ["--cp", plane.url, "--client-id", "occam-acme", "--client-secret-file", str(secret)]
    assert doctor.main(argv) == 0
    out = capsys.readouterr().out
    assert "8 PASS, 0 FAIL, 1 SKIP" in out, out
    plane.ps["signature_matches_current_set"] = False
    assert doctor.main(argv + ["--json"]) == 1
    rows = json.loads(capsys.readouterr().out)
    assert [r["name"] for r in rows] == list(doctor.CHECKS)
    bad = [r for r in rows if r["status"] == "FAIL"]
    assert [r["name"] for r in bad] == ["policy_set"] and bad[0]["remedy"]


def test_the_command_says_what_is_missing(capsys, monkeypatch):
    monkeypatch.delenv("OCCAM_CLIENT_SECRET", raising=False)
    assert doctor.main([]) == 1
    assert "no endpoint" in capsys.readouterr().out
    assert doctor.main(["--cp", "http://127.0.0.1:1", "--client-id", "occam-acme"]) == 1
    out = capsys.readouterr().out
    assert "FAIL  configuration" in out and "OCCAM_CLIENT_SECRET" in out


def _in_days(days: float) -> str:
    from datetime import datetime, timedelta, timezone
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_an_active_credential_expiring_within_fourteen_days_warns_and_does_not_fail(plane, capsys, tmp_path):
    plane.creds = [
        {"id": "c-soon", "tenant_id": TENANT, "label": "image img-1", "status": "active", "expires_at": _in_days(3)},
        {"id": "c-far", "tenant_id": TENANT, "label": "", "status": "active", "expires_at": _in_days(200)},
        {"id": "c-gone", "tenant_id": TENANT, "status": "expired", "expires_at": _in_days(-1)},
    ]
    got = by_name(plane.client.check_setup())
    enrol = got["enrolment"]
    assert enrol.status == "WARN" and enrol.code == "credential_expiring", enrol
    assert "c-soon (image img-1) expires" in enrol.detail and "c-far" not in enrol.detail
    assert "c-gone" not in enrol.detail and "2 active credential(s)" in enrol.detail
    assert "occam-credential renew" in enrol.remedy and "OCCAM_ERR_018" in enrol.remedy
    secret = tmp_path / "client_secret"
    secret.write_text("s3cret\n", encoding="utf-8")
    assert doctor.main(["--cp", plane.url, "--client-id", "occam-acme", "--client-secret-file", str(secret)]) == 0
    out = capsys.readouterr().out
    assert "WARN  enrolment" in out and "what to do: A node that boots" in out and "1 WARN" in out, out


def test_credentials_expiring_later_pass(plane):
    plane.creds = [{"id": "c1", "tenant_id": TENANT, "status": "active",
                    "expires_at": _in_days(doctor.CREDENTIAL_WARN_DAYS + 1)}]
    assert by_name(plane.client.check_setup())["enrolment"].status == "PASS"
