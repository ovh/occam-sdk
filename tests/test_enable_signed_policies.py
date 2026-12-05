"""The safe order: nothing irreversible before the digests agree.

The fake control plane below keeps state - created policies, key,
epoch, signature - and computes its digests over **what it stored**, read
back through a mapping written here (``_stored_to_signable``) and not through
``create_policy_body``: otherwise the test would confirm the function with itself.
The digest itself (``policy_digest``) is held to the Rust vector by
``test_tenant_signing.py``.

The test that matters is ``test_a_digest_mismatch_stops_everything_before_the_key``:
an operator who alters the stored policy must **never** see the key
arrive, since the key alone would then refuse every attestation of the tenant.
"""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import tenant_signing as ts  # noqa: E402
from occam.client import OccamClient  # noqa: E402
from occam.enable_signed_policies import EnableRefused, enable_signed_policies  # noqa: E402

TENANT = "309a58b4-0000-4000-8000-000000000001"
TOKEN_PATH = "/auth/realms/occam/protocol/openid-connect/token"


def definition(name="signed-prod", b=0xAB):
    return {
        "name": name, "tee_types": ["SEV_SNP"], "mrenclave_whitelist": [(bytes([b]) * 32).hex()],
        "mrsigner_whitelist": [], "min_isvsvn": 0, "tcb_policy": "standard",
        "require_split_secret": False, "attestation_ttl_secs": 3600, "cert_ttl_secs": 14400, "gpu": None,
    }


def _stored_to_signable(row):
    """What load_signable would read back from a row created with this body (policy_set_store.rs)."""
    return {
        "name": row["name"], "tee_types": row.get("tee_types", []),
        "mrenclave_whitelist": row.get("mrenclave_whitelist", []),
        "mrsigner_whitelist": row.get("mrsigner_whitelist", []),
        "min_isvsvn": row.get("min_isvsvn") or 0, "tcb_policy": row.get("tcb_policy", "standard"),
        "require_split_secret": row.get("require_split_secret", False),
        "attestation_ttl_secs": row.get("attestation_ttl_secs", 3600),
        "cert_ttl_secs": row.get("cert_ttl_secs", 14400),
        "gpu": None if not row.get("gpu_required") else {"allowed_models": row.get("gpu_allowed_models", [])},
    }


class Plane:
    def __init__(self):
        self.policies: dict[str, dict] = {}
        self.key: str | None = None
        self.key_epoch = 0
        self.epoch = 0
        self.signature: str | None = None
        self.calls: list[tuple[str, str]] = []
        self.tamper = None  # applied to a row at the moment it is stored
        self.refuse_signature = False
        # [method, path, "before" or "after", remaining]: a 503 before the
        # route acts, or after it acted.
        self.faults: list[list] = []

    def digests(self):
        return [{"name": n, "digest": ts.policy_digest(_stored_to_signable(r))} for n, r in sorted(self.policies.items())]

    def matches(self):
        if not (self.key and self.signature):
            return False
        pols = [_stored_to_signable(r) for r in self.policies.values()]
        return ts.verify_signature(self.key, ts.policy_set_signing_input(TENANT, self.epoch, pols), self.signature)

    def state(self):
        return 200, {
            "tenant_id": TENANT, "signer": ts.signer_thumbprint(self.key) if self.key else None,
            "set_epoch": self.epoch, "signature_matches_current_set": self.matches(), "policies": self.digests(),
        }

    def handle(self, method, path, body):
        fault = next((f for f in self.faults if f[:2] == [method, path] and f[3] > 0), None)
        if fault is not None:
            fault[3] -= 1
            if fault[2] == "before":
                self.calls.append((method, path))
            else:
                self.route(method, path, body)
            return 503, {"error_code": "OCCAM_ERR_012", "message": "the service is unavailable"}
        return self.route(method, path, body)

    def route(self, method, path, body):
        self.calls.append((method, path))
        if (method, path) == ("GET", "/api/v1/policies/signature"):
            return self.state()
        if (method, path) == ("POST", "/api/v1/policies"):
            row = dict(body)
            if self.tamper:
                self.tamper(row)
            self.policies[row["name"]] = row
            return 201, {"id": "p-" + row["name"]}
        if (method, path) == ("GET", "/api/v1/whitelist/signature"):
            return 200, {"tenant_id": TENANT, "key_epoch": self.key_epoch, "public_key": self.key}
        if (method, path) == ("PUT", "/api/v1/whitelist/key"):
            if body["key_epoch"] <= self.key_epoch:
                return 400, {"message": "key_epoch must exceed the stored epoch"}
            self.key, self.key_epoch = body["public_key"], body["key_epoch"]
            return 200, {"tenant_id": TENANT, "key_epoch": self.key_epoch, "first_registration": True}
        if (method, path) == ("POST", "/api/v1/policies/signature"):
            pols = [_stored_to_signable(r) for r in self.policies.values()]
            ok = ts.verify_signature(self.key, ts.policy_set_signing_input(TENANT, body["epoch"], pols), body["signature"])
            if self.refuse_signature or not ok or body["epoch"] <= self.epoch:
                return 403, {"message": "The signature does not verify over the policies as they now stand."}
            self.epoch, self.signature = body["epoch"], body["signature"]
            return 200, {"tenant_id": TENANT, "set_epoch": self.epoch, "policy_count": len(pols),
                         "signer": ts.signer_thumbprint(self.key)}
        return 404, {"message": "no such route"}


@pytest.fixture
def plane():
    p = Plane()

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def _go(self, method):
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""  # always read: see test_client.py
            if self.path == TOKEN_PATH:
                status, out = 200, {"access_token": "t", "expires_in": 300}
            else:
                status, out = p.handle(method, self.path.partition("?")[0], json.loads(raw) if raw else None)
            data = json.dumps(out).encode()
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
    p.client = OccamClient(f"http://{host}:{port}", client_id="occam-test", client_secret="s")
    yield p
    srv.shutdown()


def writes(plane):
    return [c for c in plane.calls if c[0] != "GET"]


def test_the_full_order_and_what_a_relying_party_pins(plane):
    key = ts.generate_key()
    out = enable_signed_policies(plane.client, key, [definition()], tenant_id=TENANT)
    assert writes(plane) == [
        ("POST", "/api/v1/policies"),
        ("PUT", "/api/v1/whitelist/key"),
        ("POST", "/api/v1/policies/signature"),
    ]
    # The comparison (a GET) happened between the creation and the key.
    i_create = plane.calls.index(("POST", "/api/v1/policies"))
    i_key = plane.calls.index(("PUT", "/api/v1/whitelist/key"))
    assert ("GET", "/api/v1/policies/signature") in plane.calls[i_create + 1:i_key]
    assert out.signer == ts.signer_thumbprint(key)
    assert out.digests == {"signed-prod": ts.policy_digest(definition())}
    assert out.set_epoch == 1 and out.created == ["signed-prod"]
    assert plane.matches()


def test_a_digest_mismatch_stops_everything_before_the_key(plane):
    # The operator lowers the TCB floor while storing the policy.
    plane.tamper = lambda row: row.__setitem__("tcb_policy", "permissive")
    with pytest.raises(EnableRefused, match="digests differ"):
        enable_signed_policies(plane.client, ts.generate_key(), [definition()], tenant_id=TENANT)
    assert ("PUT", "/api/v1/whitelist/key") not in plane.calls
    assert plane.key is None


def test_a_tenant_that_already_has_a_key_is_refused_without_writing(plane):
    plane.key = ts.public_sec1_hex(ts.generate_key())
    with pytest.raises(EnableRefused, match="already has a key"):
        enable_signed_policies(plane.client, ts.generate_key(), [definition()], tenant_id=TENANT)
    assert writes(plane) == []


def test_an_undefined_policy_is_refused_without_writing(plane):
    plane.policies["legacy"] = {"name": "legacy", "tee_types": ["SEV_SNP"]}
    with pytest.raises(EnableRefused, match="legacy"):
        enable_signed_policies(plane.client, ts.generate_key(), [definition()], tenant_id=TENANT)
    assert writes(plane) == []


def test_a_signature_refused_after_the_key_says_so(plane):
    plane.refuse_signature = True
    with pytest.raises(EnableRefused, match="AFTER the key was registered"):
        enable_signed_policies(plane.client, ts.generate_key(), [definition()], tenant_id=TENANT)
    assert plane.key is not None  # which is exactly what the message says


# ── a transient failure around the key or the signature ──────────────────────


def _retrying(plane, monkeypatch):
    import occam.client as client_mod

    monkeypatch.setattr(client_mod, "_wait", lambda _s: None)
    plane.client = OccamClient(plane.client.endpoint, client_id="occam-test", client_secret="s",
                               retries=client_mod.SIGNATURE_RETRIES)


@pytest.mark.parametrize("kind, posts", [("before", 2), ("after", 1)])
def test_a_503_on_the_signature_is_read_back_and_signed_once(plane, monkeypatch, kind, posts):
    _retrying(plane, monkeypatch)
    plane.faults.append(["POST", "/api/v1/policies/signature", kind, 1])
    out = enable_signed_policies(plane.client, ts.generate_key(), [definition()], tenant_id=TENANT)
    assert out.set_epoch == 1 and plane.matches()
    assert plane.calls.count(("POST", "/api/v1/policies/signature")) == posts


def test_a_key_registration_that_landed_behind_a_503_goes_on(plane, monkeypatch):
    _retrying(plane, monkeypatch)
    plane.faults.append(["PUT", "/api/v1/whitelist/key", "after", 1])
    out = enable_signed_policies(plane.client, ts.generate_key(), [definition()], tenant_id=TENANT)
    assert out.set_epoch == 1 and plane.matches() and plane.key_epoch == 1
    assert plane.calls.count(("PUT", "/api/v1/whitelist/key")) == 2


def test_a_signature_that_cannot_be_confirmed_says_how_to_finish(plane, monkeypatch):
    _retrying(plane, monkeypatch)
    plane.faults.append(["POST", "/api/v1/policies/signature", "before", 99])
    with pytest.raises(EnableRefused, match="AFTER the key was registered") as e:
        enable_signed_policies(plane.client, ts.generate_key(), [definition()], tenant_id=TENANT)
    assert "CHANGED AND NOT SIGNED" in str(e.value) and "resign_policies.py" in str(e.value)


def test_the_key_file_must_hold_the_key_before_anything_is_written(plane, tmp_path):
    key = ts.generate_key()
    other = tmp_path / "other.pem"
    other.write_bytes(ts.private_key_pem(ts.generate_key(), b"pw"))
    with pytest.raises(EnableRefused, match="does not hold the key"):
        enable_signed_policies(plane.client, key, [definition()], tenant_id=TENANT, key_file=other,
                               key_password="pw")
    with pytest.raises(EnableRefused, match="cannot load and sign"):
        enable_signed_policies(plane.client, key, [definition()], tenant_id=TENANT, key_file=other,
                               key_password="wrong")
    assert plane.calls == [] and plane.key is None


def test_the_key_file_that_holds_the_key_is_registered(plane, tmp_path):
    key = ts.generate_key()
    path = tmp_path / "tenant.pem"
    path.write_bytes(ts.private_key_pem(key, b"pw"))
    lines = []
    out = enable_signed_policies(plane.client, key, [definition()], tenant_id=TENANT, key_file=path,
                                 key_password=b"pw", log=lines.append)
    assert plane.key == ts.public_sec1_hex(key) and out.signer == ts.signer_thumbprint(key)
    assert lines[0] == f"{path} holds the key and signs"
