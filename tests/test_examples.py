"""The Relying Party examples, run against a local issuer.

An example that does not run is false documentation. These are launched
as subprocesses, as a customer would launch them, against a server that publishes
a discovery document, a JWKS and a revocation lookup - the three public
``GET`` requests a Relying Party needs, and nothing else.

``onboard_tenant.py`` is not run here: it chains calls that
``test_client.py`` and ``test_enable_signed_policies.py`` cover one by one, and
one more complete fake control plane would prove only itself
(``test_onboard_tenant.py`` runs it against the register tests' stub, for the
signatures' transient failures alone).
"""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
TENANT = "309a58b4-0000-4000-8000-000000000001"
JTI = "11111111-2222-3333-4444-555555555555"
SIGNER = "tenant-key-thumbprint"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@pytest.fixture
def issuer():
    key = ec.generate_private_key(ec.SECP256R1())
    n = key.public_key().public_numbers()
    jwks = {"keys": [{"kty": "EC", "crv": "P-256", "kid": "k1",
                      "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}]}
    state = {"revoked": False}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def do_GET(self):  # noqa: N802
            base = f"http://{self.server.server_address[0]}:{self.server.server_address[1]}"
            routes = {
                "/.well-known/attestation-service": {"name": "oCCAM", "version": "t", "region": "eu-west-gra",
                                                     "issuer": base, "audience": ["rp"], "result_signer": "okms",
                                                     "jwks_uri": base + "/.well-known/jwks.json"},
                "/.well-known/jwks.json": jwks,
                # `RevocationStatus` as revocations.rs serialises it; this stub
                # once answered `{"status": ...}` alone, and
                # the examples read nothing else.
                f"/.well-known/revocations/{JTI}": (
                    {"jti": JTI, "status": "revoked", "revoked": True,
                     "revoked_at": "2026-09-28T09:49:25.123456Z", "reason": "admin_revoked"}
                    if state["revoked"] else {"jti": JTI, "status": "not_listed", "revoked": False}
                ),
            }
            out = routes.get(self.path)
            status = 200 if out else 404
            if self.path.startswith("/.well-known/revocations/") and state.get("unavailable"):
                out, status = {"error_code": "OCCAM_ERR_012", "message": "revocation list unavailable",
                               "request_id": "r"}, 503
            data = json.dumps(out or {"message": "no"}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://{srv.server_address[0]}:{srv.server_address[1]}"

    def token(**over):
        now = int(time.time())
        claims = {"iss": url, "sub": "enclave-1", "jti": JTI, "aud": ["rp"], "iat": now, "exp": now + 300,
                  "nonce": "n1", "tee_type": "SEV_SNP", "cpu_claims": {"tee": "SEV_SNP", "measurement": "ab" * 48, "tcb_status": "NotPublished"},
                  "policy_result": "pass", "tenant_id": TENANT,
                  "policy": {"id": "p", "name": "prod", "digest": "cd" * 32, "set_epoch": 2, "signer": SIGNER}}
        claims.update(over)
        head = b64(json.dumps({"alg": "ES256", "typ": "JWT", "kid": "k1"}).encode())
        body = b64(json.dumps(claims).encode())
        der = key.sign(f"{head}.{body}".encode(), ec.ECDSA(hashes.SHA256()))
        r, s = asym_utils.decode_dss_signature(der)
        return f"{head}.{body}." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))

    yield url, token, state
    srv.shutdown()


def run(script, *args):
    return subprocess.run([sys.executable, str(EX / script), *args], capture_output=True, text=True, timeout=60)


def test_release_split_secret_store_authenticates_as_the_customers_client(tmp_path, monkeypatch):
    # A customer documentation review found: `store` built its client
    # with no client id and no secret file, so it could only be
    # occam-automation from OCCAM_CLIENT_SECRET, never an onboarded customer's
    # own occam-<tenant>.
    import importlib.util
    spec = importlib.util.spec_from_file_location("release_split_secret", EX / "release_split_secret.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    seen = {}

    class FakeClient:
        def __init__(self, base, **kw):
            seen.update(base=base, **kw)

        def put_secret(self, name, held, policy_id, *, is_share, tenant_id):
            seen.update(name=name, is_share=is_share)

    monkeypatch.setattr(mod, "OccamClient", FakeClient)
    (tmp_path / "client_secret").write_text("the-secret\n", encoding="utf-8")
    (tmp_path / "db.pass").write_bytes(b"hunter2")
    a = mod.argparse.Namespace(cp="https://cp.example", name="db", policy_id="p1", tenant_id=None,
                               client_secret_file=tmp_path / "client_secret", client_id="occam-acme",
                               infile=str(tmp_path / "db.pass"), kept_out=str(tmp_path / "db.kept"),
                               insecure=False)
    assert mod.cmd_store(a) == 0
    assert seen["client_id"] == "occam-acme" and seen["client_secret"] == "the-secret"
    assert seen["name"] == "db" and seen["is_share"] is True
    # Its parser takes the two options.
    help_text = run("release_split_secret.py", "store", "--help").stdout
    assert "--client-id" in help_text and "--client-secret-file" in help_text


def test_relying_party_verify_accepts_then_refuses(issuer, tmp_path):
    url, token, state = issuer
    tok = tmp_path / "r.jwt"
    tok.write_text(token())
    # The stub is plain http: every run says so with --allow-http, and one
    # run without it is refused before anything is fetched.
    plain = run("relying_party_verify.py", "--issuer", url, "--token-file", str(tok), "--nonce", "n1")
    assert plain.returncode == 1 and "not an https URL" in plain.stderr, plain.stderr

    ok = run("relying_party_verify.py", "--allow-http", "--issuer", url, "--token-file", str(tok), "--nonce", "n1",
             "--measurement", "AB" * 48, "--policy-signer", SIGNER, "--policy-digest", "prod=" + "cd" * 32,
             "--check-revocation")
    assert ok.returncode == 0, ok.stderr
    assert "ACCEPTED" in ok.stdout and "not_listed" in ok.stdout

    for extra, why in [
        (["--nonce", "other"], "nonce"),
        (["--nonce", "n1", "--policy-signer", "another-key"], "you pin"),
        (["--nonce", "n1", "--measurement", "00" * 48], "measurement"),
        # The 32-byte prefix of the result's measurement - what a SEV-SNP
        # value once was - is another value, and is refused.
        (["--nonce", "n1", "--measurement", "ab" * 32], "measurement"),
    ]:
        bad = run("relying_party_verify.py", "--allow-http", "--issuer", url, "--token-file", str(tok), *extra)
        assert bad.returncode == 1 and why in bad.stderr, (extra, bad.stderr)

    # A length that is no measurement's is refused before anything is fetched.
    odd = run("relying_party_verify.py", "--allow-http", "--issuer", url, "--token-file", str(tok), "--nonce", "n1",
              "--measurement", "ab" * 40)
    assert odd.returncode == 2 and "64" in odd.stderr and "96" in odd.stderr and "got 80" in odd.stderr, odd.stderr

    state["revoked"] = True
    rev = run("relying_party_verify.py", "--allow-http", "--issuer", url, "--token-file", str(tok), "--nonce", "n1",
              "--check-revocation")
    assert rev.returncode == 1 and "revoked" in rev.stderr and "admin_revoked" in rev.stderr

    # An unreadable list is no answer, and no answer is a refusal. The
    # example once read `.get("status")` of whatever came back.
    state["unavailable"] = True
    down = run("relying_party_verify.py", "--allow-http", "--issuer", url, "--token-file", str(tok), "--nonce", "n1",
               "--check-revocation")
    assert down.returncode == 1 and "no revocation answer" in down.stderr and "503" in down.stderr, down.stderr


def test_release_split_secret_delivers_the_share_only_after_verification(issuer, tmp_path):
    url, token, _ = issuer
    kept = tmp_path / "kept.b64"
    kept.write_text("a2VwdC1zaGFyZQ\n", encoding="utf-8")
    common = ["release", "--allow-http", "--issuer", url, "--nonce", "n1", "--kept", str(kept), "--tenant", TENANT,
              "--measurement", "ab" * 48, "--policy-signer", SIGNER, "--check-revocation"]

    (tmp_path / "other.jwt").write_text(token(tenant_id="00000000-0000-4000-8000-000000000000"))
    refused = run("release_split_secret.py", *common, "--token-file", str(tmp_path / "other.jwt"),
                  "--out", str(tmp_path / "no.b64"))
    assert refused.returncode == 1 and "tenant" in refused.stderr
    assert not (tmp_path / "no.b64").exists(), "a share never comes out on a refusal"

    (tmp_path / "r.jwt").write_text(token())
    ok = run("release_split_secret.py", *common, "--token-file", str(tmp_path / "r.jwt"),
             "--out", str(tmp_path / "out.b64"))
    assert ok.returncode == 0, ok.stderr
    assert (tmp_path / "out.b64").read_text(encoding="utf-8").strip() == "a2VwdC1zaGFyZQ"


def test_release_split_secret_keeps_the_share_when_revocation_is_unanswered(issuer, tmp_path):
    url, token, state = issuer
    kept = tmp_path / "kept.b64"
    kept.write_text("a2VwdC1zaGFyZQ\n", encoding="utf-8")
    (tmp_path / "r.jwt").write_text(token())
    common = ["release", "--allow-http", "--issuer", url, "--nonce", "n1", "--kept", str(kept), "--tenant", TENANT,
              "--token-file", str(tmp_path / "r.jwt"), "--check-revocation"]
    for key in ("unavailable", "revoked"):
        state[key] = True
        out = tmp_path / f"{key}.b64"
        refused = run("release_split_secret.py", *common, "--out", str(out))
        assert refused.returncode == 1 and "share not released" in refused.stderr, refused.stderr
        assert not out.exists(), "a share never comes out without a revocation answer"
        state[key] = False


def test_release_split_secret_refuses_a_plain_http_issuer_without_allow_http(issuer, tmp_path):
    url, token, _ = issuer
    kept = tmp_path / "kept.b64"
    kept.write_text("a2VwdC1zaGFyZQ\n", encoding="utf-8")
    (tmp_path / "r.jwt").write_text(token())
    out = tmp_path / "out.b64"
    refused = run("release_split_secret.py", "release", "--issuer", url, "--nonce", "n1", "--kept", str(kept),
                  "--token-file", str(tmp_path / "r.jwt"), "--out", str(out))
    assert refused.returncode == 1 and "not an https URL" in refused.stderr, refused.stderr
    assert not out.exists()


def _load_release_split_secret():
    import importlib.util
    spec = importlib.util.spec_from_file_location("release_split_secret", EX / "release_split_secret.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize("tenant", [None, "t-1"])
def test_release_split_secret_store_requires_gpu_evidence_and_reads_it_back(tmp_path, monkeypatch, capsys, tenant):
    # `store --require-gpu-evidence` sends the requirement
    # (the service's release condition 13), reads the row back, and
    # deletes the share again on a service that does not hold it. The read
    # and the delete name the tenant the share was stored in: an
    # administrator's --tenant-id read or deleted elsewhere would leave the
    # share stored without the requirement. A failed read or delete is said,
    # with the command that removes the share, never a traceback.
    mod = _load_release_split_secret()
    calls = []

    def fake(row, fail=None):
        class FakeClient:
            def __init__(self, base, **kw):
                pass

            def put_secret(self, name, held, policy_id, *, is_share, tenant_id, require_gpu_evidence=None):
                calls.append(("put", name, tenant_id, require_gpu_evidence))

            def list_secrets(self, tenant_id=None):
                calls.append(("list", tenant_id))
                if fail == "list":
                    raise mod.OccamError("the listing failed")
                return [row] if row is not None else []

            def delete_secret(self, name, *, tenant_id=None):
                calls.append(("delete", name, tenant_id))
                if fail == "delete":
                    raise mod.OccamError("the delete failed")
        return FakeClient

    (tmp_path / "s.bin").write_bytes(b"hunter2")

    def store(gpu, n):
        kept = tmp_path / f"kept{n}.b64"
        a = mod.argparse.Namespace(cp="https://cp.example", name="w", policy_id="p1", tenant_id=tenant,
                                   client_secret_file=None, client_id="occam-acme",
                                   infile=str(tmp_path / "s.bin"), kept_out=str(kept), insecure=False,
                                   require_gpu_evidence=gpu)
        return mod.cmd_store(a), kept

    # (1) a service that holds the requirement: held, nothing deleted.
    monkeypatch.setattr(mod, "OccamClient", fake({"name": "w", "require_gpu_evidence": True}))
    rc, _ = store(True, 1)
    assert rc == 0 and calls == [("put", "w", tenant, True), ("list", tenant)], calls
    assert "released only on a result whose GPUs" in capsys.readouterr().out
    # (2) an older service: no such key on the row, the share deleted again,
    # in the tenant it was stored in.
    calls.clear()
    monkeypatch.setattr(mod, "OccamClient", fake({"name": "w"}))
    rc, kept = store(True, 2)
    assert rc == 1 and calls == [("put", "w", tenant, True), ("list", tenant), ("delete", "w", tenant)], calls
    assert "two-step release" in capsys.readouterr().err and kept.exists()
    # (2b) the listing does not include the share (empty, or another secret
    # only): the requirement is unconfirmed, so the share is deleted again in
    # its tenant, never announced as released on GPU evidence alone.
    for n, row in (("2b", None), ("2c", {"name": "other", "require_gpu_evidence": True})):
        calls.clear()
        monkeypatch.setattr(mod, "OccamClient", fake(row))
        rc, kept = store(True, n)
        out, err = capsys.readouterr()
        assert rc == 1, (n, rc)
        assert calls == [("put", "w", tenant, True), ("list", tenant), ("delete", "w", tenant)], (n, calls)
        assert "two-step release" in err and "do not include it" in err and kept.exists(), (n, err)
        assert "released only on a result whose GPUs" not in out, (n, out)
    # (3) the read back fails, then (4) the delete fails: exit 1, the share
    # said possibly stored without the requirement, its removal named.
    for n, fail, row in ((3, "list", None), (4, "delete", {"name": "w"})):
        calls.clear()
        monkeypatch.setattr(mod, "OccamClient", fake(row, fail))
        rc, kept = store(True, n)
        err = capsys.readouterr().err
        assert rc == 1, (fail, rc)
        assert f"the {'listing' if fail == 'list' else 'delete'} failed" in err, err
        assert "WITHOUT the requirement" in err and "Traceback" not in err, err
        want = "DELETE /api/v1/secrets/w" + (f"?tenant_id={tenant}" if tenant else "")
        assert want in err and str(kept) in err, err
        assert calls[-1] == (("list", tenant) if fail == "list" else ("delete", "w", tenant)), calls
    # (5) without the option: the call as before, nothing read back.
    calls.clear()
    monkeypatch.setattr(mod, "OccamClient", fake(None))
    rc, _ = store(False, 5)
    assert rc == 0 and calls == [("put", "w", tenant, None)], calls
    assert "--require-gpu-evidence" in run("release_split_secret.py", "store", "--help").stdout


COMPOSITE_PAYLOAD = json.loads(json.loads(
    (VECTOR_DIR / "composite_result_v3.json").read_text(
        encoding="utf-8"))["payload"])


def test_release_split_secret_release_requires_the_gpus(issuer, tmp_path):
    # `release --require-gpu N [--gpu-hwmodel H]`, the
    # result's GPUs checked by occam.verify.require_gpu before the share is
    # written. The composite claims are the shared fixture's (two GB100 GPUs).
    url, token, _ = issuer
    kept = tmp_path / "kept.b64"
    kept.write_text("a2VwdC1zaGFyZQ\n", encoding="utf-8")
    (tmp_path / "cpu.jwt").write_text(token())
    composite = {k: COMPOSITE_PAYLOAD[k] for k in ("sub", "enclave_id", "ueid", "tee_type", "cpu_claims",
                                                    "gpu_claims", "eat_profile")}
    (tmp_path / "gpu.jwt").write_text(token(**composite))
    common = ["release", "--allow-http", "--issuer", url, "--nonce", "n1", "--kept", str(kept), "--tenant", TENANT]

    def release(tok, n, *extra):
        out = tmp_path / f"out{n}.b64"
        r = run("release_split_secret.py", *common, "--token-file", str(tmp_path / tok), "--out", str(out), *extra)
        return r, out

    r, out = release("cpu.jwt", 1, "--require-gpu", "2")
    assert r.returncode == 1 and "share not released" in r.stderr and "not a composite" in r.stderr, r.stderr
    assert not out.exists()
    r, out = release("gpu.jwt", 2, "--require-gpu", "2")
    assert r.returncode == 0, r.stderr
    assert out.read_text(encoding="utf-8").strip() == "a2VwdC1zaGFyZQ"
    r, out = release("gpu.jwt", 3, "--require-gpu", "3")
    assert r.returncode == 1 and "fewer than the 3" in r.stderr and not out.exists(), r.stderr
    r, out = release("gpu.jwt", 4, "--require-gpu", "2", "--gpu-hwmodel", "GB100")
    assert r.returncode == 0 and out.exists(), r.stderr
    r, out = release("gpu.jwt", 5, "--require-gpu", "2", "--gpu-hwmodel", "GB10")
    assert r.returncode == 1 and "hwmodel" in r.stderr and not out.exists(), r.stderr
    # Refused while the command line is parsed, before anything is fetched.
    for n, extra in ((6, ("--gpu-hwmodel", "GB100")), (7, ("--require-gpu", "0")), (8, ("--require-gpu", "17"))):
        r, out = release("gpu.jwt", n, *extra)
        assert r.returncode == 2 and not out.exists(), (extra, r.returncode, r.stderr)
    assert "--gpu-hwmodel needs --require-gpu" in release("gpu.jwt", 9, "--gpu-hwmodel", "GB100")[0].stderr


def test_verify_decision_plane_refuses_a_plain_http_issuer_without_allow_http(issuer):
    url, _, _ = issuer
    refused = run("verify_decision_plane.py", "--issuer", url, "--measurement", "ab" * 48)
    assert refused.returncode == 1 and "not an https URL" in refused.stderr, refused.stderr
    # With it, the stub's okms discovery document is read and named.
    okms = run("verify_decision_plane.py", "--allow-http", "--issuer", url, "--measurement", "ab" * 48)
    assert okms.returncode == 3 and "OKMS" in okms.stderr, okms.stderr


def _load_example(name):
    import importlib.util
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py"), EX / name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_verify_decision_plane_asks_for_the_evidence_of_the_key_that_signed_the_result(tmp_path, monkeypatch):
    """With several decision-plane guests each signs with its own key: the
    evidence asked for is that of the result header's kid, not whichever
    guest answers, and the result is verified against that key alone."""
    vdp = _load_example("verify_decision_plane.py")
    header = base64.urlsafe_b64encode(json.dumps({"alg": "ES384", "kid": "guest-b"}).encode()).rstrip(b"=")
    token = header.decode() + ".e30.c2ln"
    assert vdp.token_kid(token) == "guest-b"
    assert vdp.token_kid("not a token") is None and vdp.token_kid("e30.e30.x") is None
    (tmp_path / "r.jwt").write_text(token + "\n", encoding="utf-8")

    asked, verified = [], []

    class Key:
        kid, jwk = "guest-b", {"kid": "guest-b"}

        class report:  # noqa: N801
            measurement, version, product, reported_tcb = b"\x01" * 48, 5, "Turin", b"\x00" * 8

    class Result:
        policy_result, sub = "pass", "enclave"

    monkeypatch.setattr(vdp, "discover", lambda issuer, allow_http=False: {"result_signer": "tee"})
    monkeypatch.setattr(vdp, "fetch_signer_evidence",
                        lambda issuer, kid=None, allow_http=False: asked.append(kid) or b"{}")
    monkeypatch.setattr(vdp, "verify_signer_evidence", lambda doc, **kw: Key)
    monkeypatch.setattr(vdp, "verify_result",
                        lambda tok, jwks, opts: verified.append((tok, json.loads(jwks))) or Result)
    monkeypatch.setattr(sys, "argv", ["verify_decision_plane.py", "--issuer", "https://cp.example.com/api",
                                      "--measurement", "01" * 48, "--token-file", str(tmp_path / "r.jwt"),
                                      "--audience", "a", "--no-nonce"])
    assert vdp.main() == 0
    assert asked == ["guest-b"]
    assert verified == [(token, {"keys": [{"kid": "guest-b"}]})]
