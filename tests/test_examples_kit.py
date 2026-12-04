"""The customer examples run: against the stub control plane where they call
it, against a fake agent socket and a fake proxy where they talk to those."""

from __future__ import annotations

import importlib.util
import json
import socket
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SDK))

import occam  # noqa: E402
from occam import testing  # noqa: E402

EXAMPLES = SDK / "examples"


def load(name: str):
    spec = importlib.util.spec_from_file_location(f"example_{name}", EXAMPLES / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def cp():
    with testing.StubControlPlane() as stub:
        yield stub


def _fake_agent(cp, enclave_id):
    """A ``connect(timeout)`` whose socket answers ``POST /attest`` as the agent's workload socket."""

    def connect(timeout):
        ours, theirs = socket.socketpair()

        def serve():
            raw = b""
            while b"\r\n\r\n" not in raw:
                raw += theirs.recv(65536)
            head, _, body = raw.partition(b"\r\n\r\n")
            length = int(next(line.split(b":")[1] for line in head.split(b"\r\n")
                              if line.lower().startswith(b"content-length")))
            while len(body) < length:
                body += theirs.recv(65536)
            nonce = json.loads(body)["nonce"]
            answer = json.dumps({"attestation_jwt": cp.issue_result(enclave_id, nonce=nonce), "nonce": nonce}).encode()
            theirs.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                           + str(len(answer)).encode() + b"\r\n\r\n" + answer)
            theirs.close()

        threading.Thread(target=serve, daemon=True).start()
        ours.settimeout(timeout)
        return ours

    return connect


def test_the_cvm_app_proves_itself_to_the_web_relying_party(cp):
    web, app = load("relying_party_web"), load("cvm_app")
    enclave = cp.add_enclave(measurement="ab" * 48)
    gate = web.Gate(issuer=cp.issuer, audience=cp.audience, jwks=cp.jwks, measurements={"ab" * 48})
    server = web.make_server(gate, ("127.0.0.1", 0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    rp = f"http://127.0.0.1:{server.server_port}"
    try:
        assert app.prove(rp, connect=_fake_agent(cp, enclave["id"])) == f"hello, enclave {enclave['id']}"
        # Without a result, and with a measurement the service does not accept: 401.
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(rp + "/protected", timeout=10)  # noqa: S310
        assert e.value.code == 401
        other = cp.add_enclave(measurement="cd" * 48)
        with pytest.raises(urllib.error.HTTPError):
            app.prove(rp, connect=_fake_agent(cp, other["id"]))
    finally:
        server.shutdown()
        server.server_close()


def test_a_nonce_is_used_once(cp):
    web = load("relying_party_web")
    e = cp.add_enclave(measurement="ab" * 48)
    gate = web.Gate(issuer=cp.issuer, audience=cp.audience, jwks=cp.jwks, measurements={"ab" * 48})
    nonce = gate.new_nonce()
    token = cp.issue_result(e["id"], nonce=nonce)
    assert gate.admit(token, nonce).sub == e["id"]
    with pytest.raises(occam.VerificationError, match="nonce"):
        gate.admit(token, nonce)


def test_the_web_relying_party_drops_expired_nonces_and_bounds_the_rest(cp, monkeypatch):
    web = load("relying_party_web")
    gate = web.Gate(issuer=cp.issuer, audience=cp.audience, jwks=cp.jwks, measurements={"ab" * 48})
    stale = gate.new_nonce()
    gate._nonces[stale] = time.monotonic() - 1  # expired, never presented
    gate.new_nonce()
    assert stale not in gate._nonces and gate.outstanding() == 1
    monkeypatch.setattr(web, "MAX_NONCES", 2)
    gate.new_nonce()
    with pytest.raises(web.TooManyNonces):
        gate.new_nonce()
    assert gate.outstanding() == 2
    server = web.make_server(gate, ("127.0.0.1", 0))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            urllib.request.urlopen(f"http://127.0.0.1:{server.server_port}/nonce", timeout=10)  # noqa: S310
        assert e.value.code == 503
    finally:
        server.shutdown()
        server.server_close()


def test_the_web_relying_party_refuses_to_start_without_an_audience(cp, monkeypatch, capsys):
    web = load("relying_party_web")
    monkeypatch.setattr(web.occam, "audience_from_discovery", lambda doc: None)
    monkeypatch.setattr(web, "make_server", lambda *a, **k: pytest.fail("started without an audience"))
    rc = web.main(["--issuer", cp.issuer, "--measurement", "ab" * 48, "--allow-http"])
    assert rc == 2 and "pass --audience" in capsys.readouterr().err


def test_the_cvm_app_reads_its_secret(tmp_path):
    (tmp_path / "db-password").write_bytes(b"hunter2")
    assert load("cvm_app").read_secret("db-password", tmp_path) == b"hunter2"


def _secret_file(tmp_path, cp):
    f = tmp_path / "client_secret"
    f.write_text(cp.client_secret + "\n")
    return str(f)


def test_the_revocation_consumer_reads_the_list_and_the_stream(cp, tmp_path, capsys):
    gone = cp.add_enclave()
    cp.revoke(gone["id"], reason="tcb_revoked")
    rc = load("revocation_consumer").main(["--cp", cp.url, "--client-id", cp.client_id,
                                           "--client-secret-file", _secret_file(tmp_path, cp), "--once"])
    assert rc == 0
    lines = [ln for ln in capsys.readouterr().out.splitlines() if ln.startswith("revoked")]
    assert len(lines) == 1 and gone["id"] in lines[0] and "tcb_revoked" in lines[0]


def test_the_audit_export_writes_the_file(cp, tmp_path, capsys):
    out = tmp_path / "audit.csv"
    rc = load("audit_export").main(["--cp", cp.url, "--client-id", cp.client_id, "--client-secret-file",
                                    _secret_file(tmp_path, cp), "--out", str(out)])
    assert rc == 0 and out.read_text().startswith('id,timestamp,actor,action')
    assert "truncated=False" in capsys.readouterr().out
    with pytest.raises(FileExistsError):  # never over an existing file
        load("audit_export").main(["--cp", cp.url, "--client-id", cp.client_id, "--client-secret-file",
                                   _secret_file(tmp_path, cp), "--out", str(out)])


def test_rotate_and_renew_says_what_is_due(tmp_path):
    rr = load("rotate_and_renew")
    path = tmp_path / "node.credential"
    soon, later = int(time.time()) + 3600, int(time.time()) + 90 * 86400
    for expires, want in ((soon, True), (later, False)):
        (tmp_path / "node.credential.meta").write_text(
            f"credential_id=x\ntenant_id=t\npublic_key=04\nexpires_at={expires}\nmax_nodes=none\nmeasurements=\n")
        assert rr.due(str(path), 7) is want


def test_the_inference_client_speaks_the_openai_api():
    seen = {}

    class Proxy(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            seen["path"], seen["auth"] = self.path, self.headers.get("Authorization")
            seen["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            data = json.dumps({"choices": [{"message": {"role": "assistant", "content": "42"}}]}).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    server = HTTPServer(("127.0.0.1", 0), Proxy)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        answer = load("inference_client").ask(f"http://127.0.0.1:{server.server_port}", "k", "m", "?")
    finally:
        server.shutdown()
        server.server_close()
    assert answer == "42" and seen["path"] == "/v1/chat/completions" and seen["auth"] == "Bearer k"
    assert seen["body"]["messages"][0]["content"] == "?"


@pytest.mark.parametrize("name", ["relying_party_web", "cvm_app", "revocation_consumer", "audit_export",
                                  "rotate_and_renew", "inference_client", "k8s_pod_identity"])
def test_every_new_example_has_a_help(name, capsys):
    with pytest.raises(SystemExit) as e:
        load(name).main(["--help"])
    assert e.value.code == 0 and "usage:" in capsys.readouterr().out


def test_the_ci_example_runs_the_commands_it_names():
    text = (EXAMPLES / "ci" / "github-actions.yml").read_text(encoding="utf-8")
    assert "occam-image verify out/" in text and "relying_party_verify.py" in text
    for script in ("relying_party_verify.py", "verify_decision_plane.py"):
        assert (EXAMPLES / script).is_file()
    assert "--no-nonce" in text
