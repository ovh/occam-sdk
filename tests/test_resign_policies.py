"""``examples/resign_policies.py``: re-sign only a store the file describes exactly.

A retired policy of a signing tenant was deleted
outside the tools that re-sign, and every attestation of the tenant was
refused. The tool re-signs the stored set, and only when each stored policy is
the tenant's own definition. Since the same day the service refuses a signing
tenant's create, update, retirement or deletion (409) unless the caller says
it signs again at once; ``--apply`` and ``--delete`` write and sign in one run,
and the stub below refuses an unsigned write as the service does.
"""

from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pytest

from occam import tenant_signing as ts

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("resign_policies", ROOT / "examples" / "resign_policies.py")
resign = importlib.util.module_from_spec(_spec)
# A dataclass looks its module up in sys.modules while the module loads.
sys.modules["resign_policies"] = resign
_spec.loader.exec_module(resign)

M = "ab" * 48
TENANT = "5f0c2a7e-3b1d-4c8e-9a6f-2d4b8e1c7a90"


def policy(name: str, retired: bool = False, measurement: str = M) -> dict:
    d = {"name": name, "tee_types": ["SEV_SNP"], "mrenclave_whitelist": [measurement], "mrsigner_whitelist": [],
         "tcb_policy": "standard", "attestation_ttl_secs": 3600, "cert_ttl_secs": 14400,
         "require_split_secret": True}
    if retired:
        d["retired"] = True
    return d


def stored_of(defs: list[dict]) -> dict[str, str]:
    return ts.policy_digests(defs)


def test_a_store_equal_to_the_file_is_signed_whole():
    defs = [policy("snp-lab"), policy("disk-bound-node")]
    plan = resign.plan_resign(defs, stored_of(defs), drop_deleted_retired=False)
    assert plan.refusals == [] and plan.dropped == []
    assert [d["name"] for d in plan.definitions] == ["snp-lab", "disk-bound-node"]


def test_a_deleted_retired_policy_is_refused_unless_asked_then_dropped():
    defs = [policy("snp-lab"), policy("prod", retired=True)]
    stored = stored_of([policy("snp-lab")])
    refused = resign.plan_resign(defs, stored, drop_deleted_retired=False)
    assert any("--drop-deleted-retired" in r for r in refused.refusals)
    plan = resign.plan_resign(defs, stored, drop_deleted_retired=True)
    assert plan.refusals == [] and plan.dropped == ["prod"]
    assert [d["name"] for d in plan.definitions] == ["snp-lab"]


def test_a_deleted_policy_in_force_is_never_dropped():
    defs = [policy("snp-lab"), policy("prod")]
    plan = resign.plan_resign(defs, stored_of([policy("snp-lab")]), drop_deleted_retired=True)
    assert plan.refusals and plan.dropped == []
    assert any("--apply prod" in r for r in plan.refusals), "the refusal names the way to create it"


def test_a_stored_policy_that_differs_from_the_file_is_refused():
    defs = [policy("snp-lab")]
    changed = dict(policy("snp-lab"), mrenclave_whitelist=["cd" * 48])
    plan = resign.plan_resign(defs, stored_of([changed]), drop_deleted_retired=True)
    assert plan.refusals and "not your definition" in plan.refusals[0]
    assert "--apply snp-lab" in plan.refusals[0]


def test_a_stored_policy_missing_from_the_file_is_refused():
    defs = [policy("snp-lab")]
    plan = resign.plan_resign(defs, stored_of([policy("snp-lab"), policy("other")]), drop_deleted_retired=True)
    assert any("'other' is in the service and not in the file" in r for r in plan.refusals)


def test_delete_policy_acknowledges_an_unsigned_set_only_when_asked():
    # The service refuses (409) deleting a signing tenant's policy
    # unless the caller says it re-signs at once.
    from occam import OccamClient

    calls = []
    client = OccamClient("https://cp.example", access_token="t")
    client._call = lambda method, path, payload=None, **kw: calls.append((method, path, kw.get("query")))
    client.delete_policy("p1")
    client.delete_policy("p2", acknowledge_unsigned=True)
    assert calls == [("DELETE", "/api/v1/policies/p1", None),
                     ("DELETE", "/api/v1/policies/p2", {"acknowledge_unsigned": "true"})]


def test_every_policy_write_sends_the_flag_only_when_asked():
    from occam import OccamClient

    calls = []
    client = OccamClient("https://cp.example", access_token="t")
    client._call = lambda method, path, payload=None, **kw: calls.append((method, path, kw.get("query")))
    body = ts.create_policy_body(policy("snp-lab"))
    client.create_policy(body)
    client.create_policy(body, acknowledge_unsigned=True)
    client.update_policy("p1", body)
    client.update_policy("p1", body, acknowledge_unsigned=True)
    client.retire_policy("p1")
    client.retire_policy("p1", acknowledge_unsigned=True)
    flag = {"acknowledge_unsigned": "true"}
    assert calls == [("POST", "/api/v1/policies", None), ("POST", "/api/v1/policies", flag),
                     ("PUT", "/api/v1/policies/p1", None), ("PUT", "/api/v1/policies/p1", flag),
                     ("POST", "/api/v1/policies/p1/retire", None), ("POST", "/api/v1/policies/p1/retire", flag)]


# ── --apply, planned ────────────────────────────────────────────────────


def test_apply_creates_the_absent_updates_the_changed_and_leaves_the_equal():
    defs = [policy("new"), policy("changed"), policy("same")]
    stored = stored_of([dict(policy("changed"), mrenclave_whitelist=["cd" * 48]), policy("same")])
    plan = resign.plan_apply(defs, stored, ["new", "changed", "same"], drop_deleted_retired=False)
    assert plan.refusals == []
    assert [d["name"] for d in plan.create] == ["new"]
    assert [d["name"] for d in plan.update] == ["changed"]
    assert plan.unchanged == ["same"]


def test_apply_refuses_an_unknown_name_a_retired_definition_and_an_unnamed_difference():
    defs = [policy("lab"), policy("old", retired=True), policy("other")]
    stored = stored_of([policy("lab"), policy("old"), dict(policy("other"), mrenclave_whitelist=["cd" * 48])])
    assert any("no such policy" in r for r in resign.plan_apply(defs, stored, ["nope"], False).refusals)
    assert any("retire_policy.py" in r for r in resign.plan_apply(defs, stored, ["old"], False).refusals)
    unnamed = resign.plan_apply(defs, stored, ["lab"], False)
    assert any("'other'" in r and "not your definition" in r for r in unnamed.refusals), unnamed.refusals
    assert unnamed.create == [] and unnamed.update == []


# ── against a service that refuses an unsigned write ────────────────────


class Plane:
    """The tenant's stored policies and its signed set, as the handlers keep them."""

    REFUSAL = {"error_code": "OCCAM_ERR_009", "request_id": "00000000-0000-4000-8000-000000000009",
               "message": "This tenant signs its policies: ... A caller that signs the set itself right after "
                          "sends acknowledge_unsigned=true."}

    def __init__(self, key, defs: list[dict]):
        self.pub = ts.public_sec1(key)
        self.signer = ts.signer_thumbprint(key)
        self.defs = {d["name"]: dict(d) for d in defs}
        self.ids = {d["name"]: f"0f0f0f0f-0000-4000-8000-{i:012d}" for i, d in enumerate(defs)}
        self.epoch = 5
        self.sig = ts.sign_policy_set(key, TENANT, 5, list(self.defs.values()))
        self.calls: list[tuple] = []
        # (method, path, kind): each answered once, 503 "before" acting
        # (nothing stored) or "after" (stored, then a 503).
        self.faults: list[tuple] = []

    def matches(self) -> bool:
        msg = ts.policy_set_signing_input(TENANT, self.epoch, list(self.defs.values()))
        return ts.verify_signature(self.pub, msg, self.sig)

    @staticmethod
    def definition(body: dict) -> dict:
        return {"name": body["name"], "tee_types": body["tee_types"],
                "mrenclave_whitelist": body["mrenclave_whitelist"], "mrsigner_whitelist": body["mrsigner_whitelist"],
                "min_isvsvn": body.get("min_isvsvn") or 0, "tcb_policy": body["tcb_policy"],
                "require_split_secret": body["require_split_secret"],
                "require_measured_root": body["require_measured_root"],
                "attestation_ttl_secs": body["attestation_ttl_secs"], "cert_ttl_secs": body["cert_ttl_secs"],
                "gpu": Plane.gpu_of(body)}

    # The GPU part as the service reads a body,
    # written from its rules and not from occam.policy_gpu: a part exists
    # under `gpu_required` or `gpu_constrained`
    # (`policy_rules::gpu_constraints_apply`), the models in their canonical
    # spelling (`checked_gpu`), and `validate_policy_spec`'s refusals are a
    # 400 (`gpu_refusal`).
    _DRIVER = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,3}")
    _VBIOS = re.compile(r"[0-9A-Fa-f]{1,8}(?:\.[0-9A-Fa-f]{1,8}){0,5}")

    @staticmethod
    def gpu_of(body: dict) -> dict | None:
        required, constrained = bool(body.get("gpu_required")), bool(body.get("gpu_constrained"))
        if not (required or constrained):
            return None
        return {"required": required, "allowed_models": [m.upper() for m in body.get("gpu_allowed_models") or []],
                "cc_mode_required": body["gpu_cc_mode_required"],
                "co_attestation_required": body["gpu_co_attestation_required"],
                "spdm_required": body["gpu_spdm_required"],
                "allowed_firmware_versions": body.get("gpu_allowed_firmwares") or [],
                "isolation_modes": body.get("gpu_isolation_modes") or [],
                "min_driver_version": body.get("gpu_min_driver_version"),
                "min_count": body.get("gpu_min_count", 0), "dev_mode_refused": body.get("gpu_dev_mode_refused", True)}

    @staticmethod
    def gpu_refusal(body: dict) -> str | None:
        gpu = Plane.gpu_of(body)
        if gpu is None:
            return None
        if any(m != "B300" for m in gpu["allowed_models"]):
            return "not a GPU model this service knows"
        if gpu["required"] and not gpu["allowed_models"]:
            return "GPU required but no allowed models specified"
        if not 0 <= gpu["min_count"] <= 16:
            return "gpu_min_count must be between 0 and 16"
        if gpu["min_driver_version"] is not None and not Plane._DRIVER.fullmatch(gpu["min_driver_version"]):
            return "gpu_min_driver_version is not a driver version"
        if any(not Plane._VBIOS.fullmatch(v) for v in gpu["allowed_firmware_versions"]):
            return "gpu_allowed_firmwares entry is not a VBIOS version"
        if not (gpu["co_attestation_required"] and gpu["spdm_required"]):
            return "gpu_co_attestation_required and gpu_spdm_required must both be true"
        return None

    def name_of(self, path: str) -> str:
        pid = path.rsplit("/", 1)[1]
        return next(n for n, i in self.ids.items() if i == pid)

    def handle(self, method: str, path: str, query: dict, body: dict | None):
        fault = next((f for f in self.faults if f[:2] == (method, path)), None)
        if fault is not None:
            self.faults.remove(fault)
            if fault[2] == "before":
                self.calls.append((method, path, query.get("acknowledge_unsigned")))
                return 503, {"error_code": "OCCAM_ERR_012", "message": "the service is unavailable"}
            self.route(method, path, query, body)
            return 503, {"error_code": "OCCAM_ERR_012", "message": "the service is unavailable"}
        return self.route(method, path, query, body)

    def route(self, method: str, path: str, query: dict, body: dict | None):
        self.calls.append((method, path, query.get("acknowledge_unsigned")))
        if path.endswith("/openid-connect/token"):
            return 200, {"access_token": "t", "expires_in": 300}
        if (method, path) == ("GET", "/api/v1/policies/signature"):
            return 200, {"tenant_id": TENANT, "signer": self.signer, "set_epoch": self.epoch,
                         "signature_matches_current_set": self.matches(),
                         "policies": [{"name": n, "digest": ts.policy_digest(d)} for n, d in sorted(self.defs.items())]}
        if (method, path) == ("POST", "/api/v1/policies/signature"):
            msg = ts.policy_set_signing_input(TENANT, body["epoch"], list(self.defs.values()))
            if body["epoch"] <= self.epoch or not ts.verify_signature(self.pub, msg, body["signature"]):
                return 403, {"message": "the signature does not verify over the policies as stored"}
            self.epoch, self.sig = body["epoch"], body["signature"]
            return 200, {"tenant_id": TENANT, "set_epoch": self.epoch, "policy_count": len(self.defs),
                         "signer": self.signer}
        if (method, path) == ("GET", "/api/v1/policies"):
            rows = [{"id": self.ids[n], "name": n} for n in self.defs]
            return 200, {"data": rows, "total": len(rows), "offset": 0, "limit": 100}
        write = (method, path) == ("POST", "/api/v1/policies") or (
            method in ("PUT", "DELETE") and path.startswith("/api/v1/policies/"))
        if write and query.get("acknowledge_unsigned") != "true":
            return 409, self.REFUSAL
        if write and body is not None and self.gpu_refusal(body):
            return 400, {"error_code": "OCCAM_ERR_001", "message": self.gpu_refusal(body)}
        if (method, path) == ("POST", "/api/v1/policies"):
            self.defs[body["name"]] = self.definition(body)
            self.ids[body["name"]] = f"0f0f0f0f-0000-4000-8000-{len(self.ids) + 100:012d}"
            return 201, {"id": self.ids[body["name"]], "name": body["name"]}
        if method == "PUT":
            name = self.name_of(path)
            self.defs[name] = self.definition(body)
            return 200, {"id": self.ids[name], "name": name}
        if method == "DELETE":
            name = self.name_of(path)
            del self.defs[name], self.ids[name]
            return 204, None
        return 404, {"message": f"no route {method} {path}"}

    def writes(self) -> list[tuple]:
        return [c for c in self.calls if c[0] in ("PUT", "DELETE")
                or (c[0] == "POST" and c[1] == "/api/v1/policies")]


@pytest.fixture
def cp(tmp_path):
    key = ts.generate_key()
    pem = tmp_path / "tenant.pem"
    pem.write_bytes(_pem(key))
    secret = tmp_path / "client_secret"
    secret.write_text("s\n")
    started: list[HTTPServer] = []

    def start(stored: list[dict], file: list[dict]):
        plane = Plane(key, stored)
        (tmp_path / "policies.json").write_text(json.dumps({"policies": file}), encoding="utf-8")

        class H(BaseHTTPRequestHandler):
            def log_message(self, *_a):
                pass

            def _serve(self, method):
                # Read the body before answering: a stub that does not is
                # closed with a RST on Windows.
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                try:
                    body = json.loads(raw) if raw and self.headers.get("Content-Type") == "application/json" else None
                except ValueError:
                    body = None
                url = urlsplit(self.path)
                code, out = plane.handle(method, url.path, dict(parse_qsl(url.query)), body)
                data = b"" if out is None else json.dumps(out).encode()
                self.send_response(code)
                if data:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):  # noqa: N802
                self._serve("GET")

            def do_POST(self):  # noqa: N802
                self._serve("POST")

            def do_PUT(self):  # noqa: N802
                self._serve("PUT")

            def do_DELETE(self):  # noqa: N802
                self._serve("DELETE")

        srv = HTTPServer(("127.0.0.1", 0), H)
        started.append(srv)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        url = f"http://{srv.server_address[0]}:{srv.server_address[1]}"

        def run(*extra, script="resign_policies.py"):
            return subprocess.run(
                [sys.executable, str(ROOT / "examples" / script), "--cp", url,
                 "--client-id", "occam-acme",
                 "--client-secret-file", str(secret), "--key", str(pem),
                 "--policies", str(tmp_path / "policies.json"), *extra],
                capture_output=True, text=True, timeout=60)

        return plane, run

    yield start
    for srv in started:
        srv.shutdown()


def _pem(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def test_apply_creates_a_new_policy_with_the_flag_and_signs_the_set(cp):
    plane, run = cp([policy("snp-lab")], [policy("snp-lab"), policy("next", measurement="cd" * 48)])
    r = run("--apply", "next")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert plane.writes() == [("POST", "/api/v1/policies", "true")]
    assert plane.epoch == 6 and plane.matches() and set(plane.defs) == {"snp-lab", "next"}


def test_apply_updates_a_changed_policy_with_the_flag_and_signs_the_set(cp):
    changed = dict(policy("snp-lab"), mrenclave_whitelist=[M, "cd" * 48])
    plane, run = cp([policy("snp-lab")], [changed])
    r = run("--apply", "snp-lab")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert plane.writes() == [("PUT", f"/api/v1/policies/{plane.ids['snp-lab']}", "true")]
    assert plane.epoch == 6 and plane.matches()
    assert plane.defs["snp-lab"]["mrenclave_whitelist"] == [M, "cd" * 48]


def test_apply_of_a_policy_already_stored_as_written_changes_nothing(cp):
    plane, run = cp([policy("snp-lab")], [policy("snp-lab")])
    r = run("--apply", "snp-lab")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert "nothing to do" in r.stdout and plane.writes() == [] and plane.epoch == 5


def test_delete_deletes_with_the_flag_signs_the_rest_and_rewrites_the_file(cp, tmp_path):
    plane, run = cp([policy("snp-lab"), policy("old")], [policy("snp-lab"), policy("old")])
    r = run("--delete", "old")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert plane.writes() == [("DELETE", f"/api/v1/policies/0f0f0f0f-0000-4000-8000-{1:012d}", "true")]
    assert plane.epoch == 6 and plane.matches() and set(plane.defs) == {"snp-lab"}
    written = json.loads((tmp_path / "policies.json").read_text(encoding="utf-8"))["policies"]
    assert [d["name"] for d in written] == ["snp-lab"]


def test_without_apply_a_new_policy_in_the_file_is_refused_and_nothing_written(cp):
    plane, run = cp([policy("snp-lab")], [policy("snp-lab"), policy("next")])
    r = run()
    assert r.returncode == 1 and "--apply next" in r.stderr, (r.stdout, r.stderr)
    assert plane.writes() == [] and plane.epoch == 5


def test_a_dry_run_writes_nothing(cp):
    plane, run = cp([policy("snp-lab")], [policy("snp-lab"), policy("next")])
    r = run("--apply", "next", "--dry-run")
    assert r.returncode == 0 and "would create ['next']" in r.stdout, (r.stdout, r.stderr)
    assert plane.writes() == [] and plane.epoch == 5


# ── a transient failure around the signature ─────────────────────────────────


def _sig_posts(plane):
    return [c for c in plane.calls if c[:2] == ("POST", "/api/v1/policies/signature")]


@pytest.mark.parametrize("kind, posts", [("before", 2), ("after", 1)])
def test_apply_signs_through_a_503_on_its_signature(cp, kind, posts):
    changed = dict(policy("snp-lab"), mrenclave_whitelist=[M, "cd" * 48])
    plane, run = cp([policy("snp-lab")], [changed])
    plane.faults.append(("POST", "/api/v1/policies/signature", kind))
    plane.faults.append(("GET", "/api/v1/policies/signature", "before"))   # the read before the signature
    r = run("--apply", "snp-lab")
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert len(_sig_posts(plane)) == posts and plane.epoch == 6 and plane.matches()


def test_apply_that_gives_up_says_the_set_is_unsigned(cp):
    changed = dict(policy("snp-lab"), mrenclave_whitelist=[M, "cd" * 48])
    plane, run = cp([policy("snp-lab")], [changed])
    plane.faults += [("POST", "/api/v1/policies/signature", "before")] * 2
    r = run("--apply", "snp-lab", "--retries", "1")
    assert r.returncode == 1 and len(_sig_posts(plane)) == 2 and not plane.matches()
    assert "CHANGED AND NOT SIGNED" in r.stderr and "run this same command again" in r.stderr
