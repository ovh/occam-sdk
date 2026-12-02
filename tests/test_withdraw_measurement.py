"""``examples/withdraw_measurement.py`` against a stub of the handlers it calls.

``enclaves_using`` counts every enclave last attested with a measurement,
those whose guests are gone included (``stale``, never revoked, one per
rebuilt image). The service reports these as ``stale_enclaves``, and the tool
revokes them only when asked (``--revoke-stale``) and only once nothing else
refuses.

The listing is in the shape the service writes: ``stale_enclaves`` is a
subset of the enclaves ``enclaves_using`` counts, not a second count, and it
is absent on a service that does not report it.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from occam import tenant_signing as ts  # noqa: E402

TENANT = "5f0c2a7e-3b1d-4c8e-9a6f-2d4b8e1c7a90"
# Synthetic values: a 32-byte and a 48-byte measurement, two enclave ids.
OLD = "c1" * 32
KEPT = "d2" * 48
GONE = "0e0e0e0e-0000-4000-8000-0000000000a1"
LIVE = "0e0e0e0e-0000-4000-8000-0000000000a2"


class Service:
    """The handlers' state: rows with their usage, enclaves, and a call log."""

    def __init__(self, thumbprint: str):
        self.thumbprint = thumbprint
        self.enclaves = {GONE: "stale", LIVE: "verified"}
        self.usage = {OLD: [GONE], KEPT: []}
        self.report_stale = True
        self.calls: list[str] = []
        # The tenant's stored policies by name, each with its `id`; `retired`
        # stands for `retired_at IS NOT NULL`.
        self.policies: dict[str, dict] = {}
        self.signed: dict | None = None
        # `GET /secrets` rows, in the shape `secrets.rs` `list_secrets` writes.
        self.secrets: list[dict] = []

    def row(self, m: str) -> dict:
        using = self.usage[m]
        out = {"tenant_id": TENANT, "mrenclave": m, "created_at": "2026-09-27T19:00:00Z",
               "source": "build", "root_hash": None, "enclaves_using": len(using)}
        if self.report_stale:
            out["stale_enclaves"] = [
                {"id": e, "node_id": "N_occam-disk-bound-node_d0bb5932b7762a05ec39e2961128f66c",
                 "last_attestation": "2026-09-27T19:49:20.144404Z"}
                for e in using if self.enclaves[e] == "stale"]
        return out

    def handle(self, method: str, path: str, body: dict | None,
               query: dict | None = None) -> tuple[int, dict]:
        self.calls.append(f"{method} {path}")
        # The service refuses a signing tenant's unsigned write (409)
        # unless the caller says it signs again at once.
        writes = (method == "PUT" and path.startswith("/api/v1/policies/")
                  and not path.endswith("/signature")) or path.endswith("/retire")
        if writes and self.thumbprint and (query or {}).get("acknowledge_unsigned") != "true":
            return 409, {"error_code": "OCCAM_ERR_009", "request_id": "00000000-0000-4000-8000-000000000009", "message": "This tenant signs its policies: ... A caller that signs the set itself right after sends acknowledge_unsigned=true."}
        if path.endswith("/openid-connect/token"):
            return 200, {"access_token": "t", "expires_in": 300}
        if path == "/api/v1/policies/signature" and method == "GET":
            # The digests the service computes over its rows: the stored
            # retirement is part of them, as `load_signable` reads it.
            return 200, {"tenant_id": TENANT, "signer": self.thumbprint, "set_epoch": 19,
                         "policies": [{"name": n, "digest": ts.policy_digest(d)} for n, d in self.policies.items()]}
        if path == "/api/v1/policies/signature" and method == "POST":
            self.signed = body
            return 200, {"tenant_id": TENANT, "set_epoch": body["epoch"], "policy_count": len(self.policies),
                         "signer": self.thumbprint}
        if path == "/api/v1/policies" and method == "GET":
            rows = [{"id": d["id"], "name": n, "active": not d.get("retired")} for n, d in self.policies.items()]
            return 200, {"data": rows, "total": len(rows), "offset": 0, "limit": 100}
        if path.startswith("/api/v1/policies/") and path.endswith("/retire") and method == "POST":
            d = next(d for d in self.policies.values() if d["id"] == path.split("/")[-2])
            first = d.get("retired_at") or "2026-10-05T09:30:00Z"
            d["retired"], d["retired_at"] = True, first
            return 200, {"id": d["id"], "name": d["name"], "active": False, "retired_at": first,
                         "mrenclave_whitelist": None, "mrsigner_whitelist": None}
        if path.startswith("/api/v1/policies/") and method == "PUT":
            d = next(d for d in self.policies.values() if d["id"] == path.rsplit("/", 1)[1])
            if d.get("retired"):
                return 409, {"error_code": "OCCAM_ERR_017", "message": "the policy is retired"}
            d["mrenclave_whitelist"] = body["mrenclave_whitelist"]
            return 200, {"id": d["id"]}
        if path == "/api/v1/secrets" and method == "GET":
            return 200, {"data": self.secrets}
        if path == "/api/v1/enclaves/mrenclaves" and method == "GET":
            return 200, {"data": [self.row(m) for m in self.usage]}
        if path.startswith("/api/v1/enclaves/mrenclaves/") and method == "DELETE":
            m = path.rsplit("/", 1)[1]
            self.usage.pop(m)
            return 200, {"removed": True, "mrenclave": m, "audited": True}
        if path == "/api/v1/whitelist/signature" and method == "GET":
            return 200, {"public_key": "04ab", "set_epoch": 7, "signature_matches_current_set": True}
        if path == "/api/v1/whitelist/signature" and method == "POST":
            return 200, {"measurement_count": len(self.usage)}
        if path.endswith("/revoke") and method == "POST":
            eid = path.split("/")[-2]
            assert body == {"reason": "admin_revoked"}, body
            self.enclaves[eid] = "revoked"
            for using in self.usage.values():
                if eid in using:
                    using.remove(eid)
            return 200, {"revoked": True, "audited": True}
        if path.startswith("/api/v1/enclaves/"):
            eid = path.rsplit("/", 1)[1]
            return 200, {"id": eid, "status": self.enclaves[eid]}
        return 404, {"message": f"no route {method} {path}"}


@pytest.fixture
def cp(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    pem = tmp_path / "tenant.pem"
    pem.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption()))
    secret = tmp_path / "client_secret"
    secret.write_text("s\n")
    policies = tmp_path / "policies.json"
    policies.write_text(json.dumps([{"name": "disk-bound-node", "mrenclave_whitelist": [KEPT]}]))
    svc = Service(ts.signer_thumbprint(key))

    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def _serve(self, method):
            # Read the body before answering: a stub that does not is closed
            # with a RST on Windows.
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n) if n else b""
            try:
                body = json.loads(raw) if raw and self.headers.get("Content-Type") == "application/json" else None
            except ValueError:
                body = None
            url = urlsplit(self.path)
            code, out = svc.handle(method, url.path, body, dict(parse_qsl(url.query)))
            data = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):  # noqa: N802
            self._serve("GET")

        def do_POST(self):  # noqa: N802
            self._serve("POST")

        def do_DELETE(self):  # noqa: N802
            self._serve("DELETE")

        def do_PUT(self):  # noqa: N802
            self._serve("PUT")

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = f"http://{srv.server_address[0]}:{srv.server_address[1]}"

    def run(*extra, script="withdraw_measurement.py"):
        return subprocess.run(
            [sys.executable, str(ROOT / "examples" / script), "--cp", url,
             "--client-id", "occam-acme",
             "--client-secret-file", str(secret), "--key", str(pem), "--policies", str(policies), *extra],
            capture_output=True, text=True, timeout=60)

    yield svc, run
    srv.shutdown()


def revoked(svc):
    return [c for c in svc.calls if c.endswith("/revoke")]


def removed(svc):
    return [c for c in svc.calls if c.startswith("DELETE ")]


def test_a_stale_enclave_stops_the_withdrawal_without_the_flag(cp):
    svc, run = cp
    r = run("--measurement", OLD)
    assert r.returncode != 0
    assert "--revoke-stale" in r.stderr and GONE in r.stdout, (r.stdout, r.stderr)
    assert revoked(svc) == [] and removed(svc) == []


def test_with_the_flag_it_revokes_the_stale_enclave_then_withdraws(cp):
    svc, run = cp
    r = run("--measurement", OLD, "--revoke-stale")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert revoked(svc) == [f"POST /api/v1/enclaves/{GONE}/revoke"]
    assert removed(svc) == [f"DELETE /api/v1/enclaves/mrenclaves/{OLD}"]
    assert svc.calls.index(revoked(svc)[0]) < svc.calls.index(removed(svc)[0])
    assert "whitelist re-signed at epoch 8: 1 measurement(s)" in r.stdout
    assert svc.enclaves[LIVE] == "verified", "an enclave that was not listed is not touched"


def test_a_live_enclave_refuses_even_with_the_flag(cp):
    svc, run = cp
    svc.usage[OLD].append(LIVE)
    r = run("--measurement", OLD, "--revoke-stale")
    assert r.returncode != 0 and "1 live enclave" in r.stderr, r.stderr
    assert revoked(svc) == [] and removed(svc) == []


def test_an_enclave_that_came_back_is_not_revoked(cp):
    svc, run = cp
    real = svc.handle

    def came_back(method, path, body, query=None):
        if method == "GET" and path == f"/api/v1/enclaves/{GONE}":
            svc.enclaves[GONE] = "verified"
        return real(method, path, body, query)

    svc.handle = came_back
    r = run("--measurement", OLD, "--revoke-stale")
    assert r.returncode != 0 and "no longer stale" in r.stderr, r.stderr
    assert revoked(svc) == [] and removed(svc) == []


def test_a_service_that_does_not_list_stale_enclaves_is_not_guessed_at(cp):
    svc, run = cp
    svc.report_stale = False
    r = run("--measurement", OLD, "--revoke-stale")
    assert r.returncode != 0 and "does not say which" in r.stderr, r.stderr
    assert revoked(svc) == [] and removed(svc) == []


def test_an_unused_value_needs_no_flag(cp):
    svc, run = cp
    svc.enclaves[GONE] = "revoked"
    svc.usage[OLD] = []
    r = run("--measurement", OLD)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert revoked(svc) == [] and removed(svc) == [f"DELETE /api/v1/enclaves/mrenclaves/{OLD}"]


# ── a policy the withdrawal would empty: retired, on request ──


def policy_def(name, *measurements, **over):
    d = {"name": name, "tee_types": ["SEV_SNP"], "mrenclave_whitelist": list(measurements),
         "mrsigner_whitelist": [], "min_isvsvn": 0, "tcb_policy": "standard", "require_split_secret": True,
         "attestation_ttl_secs": 3600, "cert_ttl_secs": 14400, "gpu": None}
    d.update(over)
    return d


def prod_holds_only_old(svc, tmp_path, *, retired=False):
    """`prod` lists OLD alone, no enclave uses it: a state met in service."""
    svc.enclaves[GONE] = "revoked"
    svc.usage[OLD] = []
    local = [policy_def("prod", OLD, **({"retired": True} if retired else {})),
             policy_def("disk-bound-node", KEPT)]
    for i, d in enumerate(local):
        svc.policies[d["name"]] = dict(d, id=f"0f0f0f0f-0000-4000-8000-00000000000{i}")
    (tmp_path / "policies.json").write_text(json.dumps({"policies": local}))


def retirements(svc):
    return [c for c in svc.calls if c.endswith("/retire")]


def test_the_only_measurement_of_a_policy_stops_without_retire_emptied(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    r = run("--measurement", OLD)
    assert r.returncode != 0 and "--retire-emptied" in r.stderr, (r.stdout, r.stderr)
    assert retirements(svc) == [] and removed(svc) == [] and svc.signed is None


def test_retire_emptied_retires_the_policy_signs_it_retired_then_withdraws(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    r = run("--measurement", OLD, "--retire-emptied")
    assert r.returncode == 0, (r.stdout, r.stderr)
    pid = svc.policies["prod"]["id"]
    assert retirements(svc) == [f"POST /api/v1/policies/{pid}/retire"]
    assert not [c for c in svc.calls if c.startswith("PUT ")], "a retired policy is never PUT"
    # Retired, then signed with the flag, then withdrawn from the whitelist.
    assert svc.calls.index(retirements(svc)[0]) < svc.calls.index("POST /api/v1/policies/signature")
    assert svc.calls.index("POST /api/v1/policies/signature") < svc.calls.index(removed(svc)[0])
    assert svc.signed["epoch"] == 20
    written = json.loads((tmp_path / "policies.json").read_text())["policies"]
    prod = next(d for d in written if d["name"] == "prod")
    assert prod["retired"] is True and prod["mrenclave_whitelist"] == [OLD], "retired, value kept"
    key = ts.load_key_file(tmp_path / "tenant.pem")
    assert ts.verify_signature(ts.public_sec1(key), ts.policy_set_signing_input(TENANT, 20, written),
                               svc.signed["signature"])
    assert "retired at 2026-10-05T09:30:00Z (one-way)" in r.stdout


def prod_holds_db_password(svc):
    """A share held under `prod`."""
    svc.secrets.append({"tenant_id": TENANT, "name": "db-password", "policy_id": svc.policies["prod"]["id"],
                        "created_at": "2026-09-25T21:41:27Z", "updated_at": "2026-09-25T21:41:27Z"})


def test_retire_emptied_refuses_a_policy_holding_a_secret_and_changes_nothing(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    prod_holds_db_password(svc)
    before = (tmp_path / "policies.json").read_text()
    r = run("--measurement", OLD, "--retire-emptied")
    assert r.returncode == 3, (r.stdout, r.stderr)
    assert "retiring would leave secret(s) 'db-password' (policy 'prod') unreleasable" in r.stderr
    assert "examples/retire_policy.py" in r.stderr and "--policy prod" in r.stderr
    assert retirements(svc) == [] and removed(svc) == [] and svc.signed is None
    assert (tmp_path / "policies.json").read_text() == before


def test_abandon_secret_names_the_secret_and_the_retirement_goes_ahead(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    prod_holds_db_password(svc)
    r = run("--measurement", OLD, "--retire-emptied", "--abandon-secret", "db-password")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert len(retirements(svc)) == 1 and removed(svc) == [f"DELETE /api/v1/enclaves/mrenclaves/{OLD}"]
    assert "secret 'db-password' of policy 'prod' will never be released again" in r.stdout


def test_a_secret_of_another_policy_does_not_stop_the_retirement(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    svc.secrets.append({"tenant_id": TENANT, "name": "disk-data",
                        "policy_id": svc.policies["disk-bound-node"]["id"]})
    r = run("--measurement", OLD, "--retire-emptied")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert len(retirements(svc)) == 1


def test_a_policy_already_retired_is_left_as_it_is(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path, retired=True)
    svc.policies["prod"]["retired"] = True
    r = run("--measurement", OLD)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert retirements(svc) == [] and svc.signed is None, "nothing to change, nothing to re-sign"
    assert removed(svc) == [f"DELETE /api/v1/enclaves/mrenclaves/{OLD}"]
    assert "is retired: left as it is" in r.stdout


# ── examples/retire_policy.py ────────────────────────────────


def test_retire_policy_retires_marks_the_file_and_signs_the_set(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    r = run("--policy", "prod", script="retire_policy.py")
    assert r.returncode == 0, (r.stdout, r.stderr)
    pid = svc.policies["prod"]["id"]
    assert retirements(svc) == [f"POST /api/v1/policies/{pid}/retire"]
    assert svc.calls.index(retirements(svc)[0]) < svc.calls.index("POST /api/v1/policies/signature")
    written = json.loads((tmp_path / "policies.json").read_text())["policies"]
    assert next(d for d in written if d["name"] == "prod")["retired"] is True
    key = ts.load_key_file(tmp_path / "tenant.pem")
    assert ts.verify_signature(ts.public_sec1(key), ts.policy_set_signing_input(TENANT, 20, written),
                               svc.signed["signature"])
    assert removed(svc) == [], "retiring withdraws no measurement"


def test_retire_policy_for_a_tenant_that_signs_nothing_signs_nothing(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    svc.thumbprint = None
    r = run("--policy", "prod", script="retire_policy.py")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert len(retirements(svc)) == 1 and svc.signed is None
    assert "nothing to sign" in r.stdout


def test_retire_policy_refuses_a_policy_it_does_not_know(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    r = run("--policy", "staging", script="retire_policy.py")
    assert r.returncode != 0 and "no policy 'staging'" in r.stderr, (r.stdout, r.stderr)
    assert retirements(svc) == []


# ── a signing tenant's update says it signs at once ──────────


def test_a_policy_keeping_other_values_is_updated_then_signed(cp, tmp_path):
    # The service refuses a signing tenant's PUT without acknowledge_unsigned
    # (409); the stub does the same, so a run that forgets it
    # stops here.
    svc, run = cp
    svc.enclaves[GONE] = "revoked"
    svc.usage[OLD] = []
    local = [policy_def("lab", OLD, KEPT)]
    svc.policies["lab"] = dict(local[0], id="0f0f0f0f-0000-4000-8000-00000000000a")
    (tmp_path / "policies.json").write_text(json.dumps({"policies": local}))
    r = run("--measurement", OLD)
    assert r.returncode == 0, (r.stdout, r.stderr)
    put = "PUT /api/v1/policies/0f0f0f0f-0000-4000-8000-00000000000a"
    assert svc.calls.index(put) < svc.calls.index("POST /api/v1/policies/signature")
    assert svc.calls.index("POST /api/v1/policies/signature") < svc.calls.index(removed(svc)[0])
    assert svc.policies["lab"]["mrenclave_whitelist"] == [KEPT]


# ── --unused: every value no enclave uses, at once ──────────
#
# A measurement cannot be deleted under a signed whitelist without a
# signature, and a tenant can hold many that no enclave uses.
# `--unused` plans, `--apply` withdraws them in ONE signature of the
# policy set and ONE of the whitelist.

UNUSED_A = "a1" * 48
UNUSED_B = "b2" * 48
UNUSED_C = "c3" * 48


def unused_tenant(svc, tmp_path):
    """OLD and KEPT in use (a stale and a live enclave), A, B, C used by nothing;
    `lab` lists KEPT, A and B, `old` lists C alone."""
    svc.usage[KEPT] = [LIVE]
    for m in (UNUSED_A, UNUSED_B, UNUSED_C):
        svc.usage[m] = []
    local = [policy_def("lab", KEPT, UNUSED_A, UNUSED_B), policy_def("old", UNUSED_C)]
    for i, d in enumerate(local):
        svc.policies[d["name"]] = dict(d, id=f"0f0f0f0f-0000-4000-8000-0000000000b{i}")
    (tmp_path / "policies.json").write_text(json.dumps({"policies": local}))
    wl_signed = []
    real = svc.handle

    def handle(method, path, body, query=None):
        if (method, path) == ("POST", "/api/v1/whitelist/signature"):
            wl_signed.append(body)
        return real(method, path, body, query)

    svc.handle = handle
    return wl_signed


def posts(svc, path):
    return [c for c in svc.calls if c == f"POST {path}"]


def test_unused_prints_the_plan_and_changes_nothing(cp, tmp_path):
    svc, run = cp
    unused_tenant(svc, tmp_path)
    before = (tmp_path / "policies.json").read_text()
    r = run("--unused")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert f"withdraw {UNUSED_A} (listed by lab)" in r.stdout and f"withdraw {UNUSED_B} (listed by lab)" in r.stdout
    assert f"keep {UNUSED_C}: the only measurement(s) of policy 'old'" in r.stdout
    assert f"withdraw {OLD}" not in r.stdout and f"withdraw {KEPT}" not in r.stdout
    assert "2 in use (not touched)" in r.stdout and "run again with --apply" in r.stdout
    assert not [c for c in svc.calls if not c.startswith(("GET ", "POST /auth/"))], "the plan changed something"
    assert (tmp_path / "policies.json").read_text() == before


def test_unused_apply_withdraws_them_in_one_signature_of_each_set(cp, tmp_path):
    svc, run = cp
    wl_signed = unused_tenant(svc, tmp_path)
    r = run("--unused", "--apply")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert sorted(removed(svc)) == sorted(f"DELETE /api/v1/enclaves/mrenclaves/{m}" for m in (UNUSED_A, UNUSED_B))
    assert len(posts(svc, "/api/v1/policies/signature")) == 1, "the policy set signed more than once"
    assert len(posts(svc, "/api/v1/whitelist/signature")) == 1, "the whitelist signed more than once"
    assert svc.calls.index("POST /api/v1/policies/signature") < svc.calls.index(removed(svc)[0])
    assert svc.policies["lab"]["mrenclave_whitelist"] == [KEPT]
    key = ts.load_key_file(tmp_path / "tenant.pem")
    left = [OLD, KEPT, UNUSED_C]
    assert ts.verify_signature(ts.public_sec1(key), ts.set_signing_input(TENANT, 8, left),
                               wl_signed[0]["signature"]), "the whitelist signature covers another set"
    written = json.loads((tmp_path / "policies.json").read_text())["policies"]
    assert ts.verify_signature(ts.public_sec1(key), ts.policy_set_signing_input(TENANT, 20, written),
                               svc.signed["signature"])
    assert revoked(svc) == [] and retirements(svc) == []


def test_unused_keep_is_never_withdrawn(cp, tmp_path):
    svc, run = cp
    unused_tenant(svc, tmp_path)
    r = run("--unused", "--apply", "--keep", UNUSED_A.upper())
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert f"keep {UNUSED_A}: named by --keep" in r.stdout
    assert removed(svc) == [f"DELETE /api/v1/enclaves/mrenclaves/{UNUSED_B}"]


def test_unused_retire_emptied_retires_the_policy_it_empties(cp, tmp_path):
    svc, run = cp
    unused_tenant(svc, tmp_path)
    r = run("--unused", "--apply", "--retire-emptied")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert retirements(svc) == [f"POST /api/v1/policies/{svc.policies['old']['id']}/retire"]
    assert len(removed(svc)) == 3 and len(posts(svc, "/api/v1/whitelist/signature")) == 1
    assert len(posts(svc, "/api/v1/policies/signature")) == 1


def test_unused_keeps_a_value_of_a_policy_holding_a_secret_unless_named(cp, tmp_path):
    svc, run = cp
    unused_tenant(svc, tmp_path)
    svc.secrets.append({"tenant_id": TENANT, "name": "weights", "policy_id": svc.policies["lab"]["id"]})
    r = run("--unused", "--apply")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert f"keep {UNUSED_A}: listed by policy 'lab', which holds secret(s) 'weights'" in r.stdout
    assert removed(svc) == [] and "nothing to withdraw" in r.stdout
    r = run("--unused", "--apply", "--abandon-secret", "weights")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert len(removed(svc)) == 2


def test_unused_a_value_in_use_by_the_time_of_apply_stops_everything(cp, tmp_path):
    svc, run = cp
    unused_tenant(svc, tmp_path)
    real = svc.handle
    lists = [0]

    def handle(method, path, body, query=None):
        if (method, path) == ("GET", "/api/v1/enclaves/mrenclaves"):
            lists[0] += 1
            if lists[0] == 2:                   # the withdrawal's own check, after the plan's
                svc.usage[UNUSED_B] = [LIVE]
        return real(method, path, body, query)

    svc.handle = handle
    r = run("--unused", "--apply")
    assert r.returncode == 1 and "1 live enclave(s) last attested with" in r.stderr, (r.stdout, r.stderr)
    assert removed(svc) == [] and svc.signed is None


def test_unused_and_measurement_are_exclusive_and_apply_needs_unused(cp):
    svc, run = cp
    r = run("--unused", "--measurement", OLD)
    assert r.returncode == 2 and "not allowed with" in r.stderr, r.stderr
    r = run("--measurement", OLD, "--apply")
    assert r.returncode == 2 and "--apply go with --unused" in r.stderr, r.stderr
    assert removed(svc) == []


def test_unused_an_unsigned_whitelist_takes_vouch_row(cp, tmp_path):
    """``--unused --apply`` under an unsigned whitelist refuses
    before anything changes, and goes on with every row left named."""
    svc, run = cp
    unused_tenant(svc, tmp_path)
    real = svc.handle

    def unsigned(method, path, body, query=None):
        code, out = real(method, path, body, query)
        if (method, path) == ("GET", "/api/v1/whitelist/signature") and not posts(svc, "/api/v1/whitelist/signature"):
            out = dict(out, signature_matches_current_set=False)
        return code, out

    svc.handle = unsigned
    r = run("--unused", "--apply")
    assert r.returncode == 1 and UNUSED_C in r.stderr and "--vouch-row" in r.stderr, (r.stdout, r.stderr)
    assert removed(svc) == []
    r = run("--unused", "--apply", "--vouch-row", OLD, "--vouch-row", KEPT, "--vouch-row", UNUSED_C)
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert len(removed(svc)) == 2 and f"  signed {UNUSED_C}" in r.stdout


def test_an_unsigned_whitelist_refuses_unless_every_row_left_is_vouched_for(cp):
    """A row an operator wrote with
    acknowledge_unsigned before the run leaves the whitelist unsigned; the
    script refuses (exit 1) before anything changes, naming it in full, and
    goes on only when every row left is named with --vouch-row."""
    svc, run = cp
    operator_row = "ef" * 48
    svc.usage[operator_row] = []
    real = svc.handle
    signed = [False]

    def unsigned(method, path, body, query=None):
        code, out = real(method, path, body, query)
        if (method, path) == ("POST", "/api/v1/whitelist/signature"):
            signed[0] = True
        if (method, path) == ("GET", "/api/v1/whitelist/signature") and not signed[0]:
            out = dict(out, signature_matches_current_set=False)
        return code, out

    svc.handle = unsigned
    r = run("--measurement", OLD, "--revoke-stale")
    assert r.returncode == 1 and operator_row in r.stderr and "--vouch-row" in r.stderr, (r.stdout, r.stderr)
    assert revoked(svc) == [] and removed(svc) == [] and "POST /api/v1/whitelist/signature" not in svc.calls
    r = run("--measurement", OLD, "--revoke-stale", "--vouch-row", KEPT)
    assert r.returncode == 1 and operator_row in r.stderr and KEPT not in r.stderr, (r.stdout, r.stderr)
    r = run("--measurement", OLD, "--revoke-stale", "--vouch-row", KEPT, "--vouch-row", operator_row.upper())
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert f"  signed {operator_row}" in r.stdout and f"  signed {KEPT}" in r.stdout


# ── a transient failure around a signature ───────────────────────────────────


def _fail_once(svc, method, path, times=1):
    """The next ``times`` ``method path`` answered 503 before acting."""
    real, left = svc.handle, [times]

    def handle(m, p, body, query=None):
        if (m, p) == (method, path) and left[0] > 0:
            left[0] -= 1
            svc.calls.append(f"{m} {p}")
            return 503, {"error_code": "OCCAM_ERR_012", "message": "the service is unavailable"}
        return real(m, p, body, query)

    svc.handle = handle


def test_retire_policy_signs_through_a_503_on_its_signature(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    _fail_once(svc, "POST", "/api/v1/policies/signature")
    r = run("--policy", "prod", script="retire_policy.py")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert svc.calls.count("POST /api/v1/policies/signature") == 2 and svc.signed["epoch"] == 20


def test_retire_policy_that_gives_up_says_the_set_is_unsigned(cp, tmp_path):
    svc, run = cp
    prod_holds_only_old(svc, tmp_path)
    _fail_once(svc, "POST", "/api/v1/policies/signature", times=99)
    r = run("--policy", "prod", "--retries", "0", script="retire_policy.py")
    assert r.returncode == 1 and svc.calls.count("POST /api/v1/policies/signature") == 1
    assert "NOT SIGNED" in r.stderr and "run this same command again" in r.stderr


def test_the_withdrawal_signs_the_whitelist_through_a_503(cp):
    svc, run = cp
    _fail_once(svc, "POST", "/api/v1/whitelist/signature")
    r = run("--measurement", OLD, "--revoke-stale")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert svc.calls.count("POST /api/v1/whitelist/signature") == 2


def test_the_withdrawal_that_gives_up_says_to_run_it_again(cp):
    svc, run = cp
    _fail_once(svc, "POST", "/api/v1/whitelist/signature", times=99)
    r = run("--measurement", OLD, "--revoke-stale", "--retries", "0")
    assert r.returncode == 1 and svc.calls.count("POST /api/v1/whitelist/signature") == 1
    # (this stub's whitelist state always reads as signed, so the message
    # cannot say "not signed" here; the remedy is what is held)
    assert "STOPPED" in r.stderr and "run the same withdrawal again" in r.stderr
