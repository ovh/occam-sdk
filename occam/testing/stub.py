"""An in-process stub of the oCCAM control plane, for your own tests.

    from occam import OccamClient, testing

    with testing.StubControlPlane() as cp:
        enclave = cp.add_enclave(name="my-vm")
        token = cp.issue_result(enclave["id"], nonce="bm9uY2UtMDAwMDAx")
        client = OccamClient(cp.url, client_id=cp.client_id, client_secret=cp.client_secret)
        assert client.list_enclaves()[0]["name"] == "my-vm"
        result = occam.verify_result(token, cp.jwks, cp.verify_options("bm9uY2UtMDAwMDAx"))

It serves, over plain HTTP on ``127.0.0.1`` (the SDK admits http to a
loopback address only), the routes a tenant's code and a Relying Party call,
in the shapes the service writes them:

- the token endpoint (``client_credentials``, the one client it was given;
  a client id it does not know answers ``invalid_client``, a wrong secret
  ``unauthorized_client``, as Keycloak does);
- ``GET /api/.well-known/attestation-service`` (the discovery document,
  ``result_signer: "okms"``: the stub has no SEV-SNP evidence to offer) and
  ``/api/.well-known/jwks.json``;
- ``GET /api/.well-known/revocations/{jti}``, the public revocation lookup;
- ``GET /api/v1/enclaves`` (paginated), ``/api/v1/enclaves/{id}``;
- ``GET /api/v1/attestations`` (paginated, or ``sort_order=desc`` with a
  ``limit``), ``/api/v1/attestations/{id}/jwt``;
- ``GET /api/v1/revocations`` (paginated) and ``/api/v1/revocations/stream`` (an event
  stream: the hello, then each revocation made with :meth:`revoke`, then
  closed);
- ``GET /api/v1/secrets`` (paginated), ``PUT`` and ``DELETE /api/v1/secrets/{name}``, and
  ``POST /api/v1/secrets/{name}/release``: released (``value_b64``, in the
  clear: the stub wraps nothing) only on a result it issued, not expired, not
  revoked, whose policy passed, else the same 403 the service gives;
- ``GET /api/v1/audit`` and ``/api/v1/audit/export.csv``: an entry per
  secret stored, deleted, released or refused, and per export.

Results are ES256 JWTs signed by a key the stub draws at start (never a
production key), in the service's shape (``cpu_claims``, ``aud`` a list).
:meth:`fail` makes the next requests to a route answer an error status, to
test your retries. Every request is recorded in :attr:`requests`.

It is a test double: it checks nothing a real control plane checks about
an enclave, and nothing it signs means anything outside your tests.
"""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

__all__ = ["StubControlPlane"]

TOKEN_PATH = "/auth/realms/occam/protocol/openid-connect/token"


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _compact(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class StubControlPlane:
    """The stub: start it with ``with`` (or :meth:`start`), read :attr:`url`.

    :param client_id: the one OAuth client the token endpoint accepts.
    :param client_secret: its secret.
    :param tenant_id: the tenant every row belongs to.
    :param audience: the audience results name and the discovery announces.
    :param region: the region results name.
    :param result_ttl: a result's lifetime, seconds.
    """

    def __init__(self, *, client_id: str = "occam-test", client_secret: str = "stub-secret",
                 tenant_id: str = "00000000-0000-4000-8000-000000000001",
                 audience: str = "https://rp.example.net", region: str = "eu-west-gra",
                 result_ttl: int = 3600) -> None:
        self.client_id = client_id
        self.client_secret = client_secret
        self.tenant_id = tenant_id
        self.audience = audience
        self.region = region
        self.result_ttl = result_ttl
        self._key = ec.generate_private_key(ec.SECP256R1())
        n = self._key.public_key().public_numbers()
        x, y = _b64u(n.x.to_bytes(32, "big")), _b64u(n.y.to_bytes(32, "big"))
        kid = _b64u(hashlib.sha256(_compact({"crv": "P-256", "kty": "EC", "x": x, "y": y})).digest())
        self._jwk = {"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": kid, "alg": "ES256", "use": "sig"}
        self.enclaves: dict[str, dict[str, Any]] = {}
        self.attestations: list[dict[str, Any]] = []
        self.secrets: dict[str, dict[str, Any]] = {}
        self.revoked: dict[str, dict[str, Any]] = {}  # jti -> row
        self.revocation_rows: list[dict[str, Any]] = []
        self.audit: list[dict[str, Any]] = []
        self.requests: list[tuple[str, str]] = []
        self._fail: list[list[Any]] = []  # [method, path, status, times]
        self._tokens: set[str] = set()
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None

    # ── lifecycle ──────────────────────────────────────────────────────

    def start(self) -> StubControlPlane:
        """Start serving on a free port of 127.0.0.1."""
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):  # noqa: N802
                stub._dispatch(self, "GET")

            def do_POST(self):  # noqa: N802
                stub._dispatch(self, "POST")

            def do_PUT(self):  # noqa: N802
                stub._dispatch(self, "PUT")

            def do_DELETE(self):  # noqa: N802
                stub._dispatch(self, "DELETE")

            def log_message(self, *args: Any) -> None:
                pass

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        threading.Thread(target=self._server.serve_forever, daemon=True).start()
        return self

    def stop(self) -> None:
        """Stop serving."""
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None

    def __enter__(self) -> StubControlPlane:
        return self.start()

    def __exit__(self, *exc: object) -> None:
        self.stop()

    @property
    def url(self) -> str:
        """The endpoint to give :class:`occam.OccamClient`, ``http://127.0.0.1:<port>``."""
        if self._server is None:
            raise RuntimeError("the stub is not started")
        return f"http://127.0.0.1:{self._server.server_port}"

    @property
    def issuer(self) -> str:
        """The ``iss`` of its results, ``<url>/api``."""
        return self.url + "/api"

    @property
    def jwks(self) -> bytes:
        """Its key set, as :func:`occam.verify_result` takes it."""
        return json.dumps({"keys": [self._jwk]}).encode()

    def verify_options(self, nonce: str | None):
        """The :class:`occam.VerifyOptions` its results verify under."""
        from ..verify import VerifyOptions

        return VerifyOptions(issuer=self.issuer, audience=self.audience, expected_nonce=nonce)

    def client(self, **kw: Any):
        """An :class:`occam.OccamClient` authenticated as its client."""
        from ..client import OccamClient

        return OccamClient(self.url, client_id=self.client_id, client_secret=self.client_secret, **kw)

    # ── state ──────────────────────────────────────────────────────────

    def add_enclave(self, *, name: str = "enclave", tee_type: str = "SEV_SNP", measurement: str | None = None,
                    status: str = "verified") -> dict[str, Any]:
        """Add an enclave row; returns it."""
        eid = str(uuid.uuid4())
        row = {"id": eid, "tenant_id": self.tenant_id, "name": name, "node_id": f"N_{name}_{eid[:8]}",
               "tee_type": tee_type, "status": status, "region": self.region, "tcb_status": "NotPublished",
               "measurement": measurement or "5a" * 48, "last_attestation": None, "policy_id": None,
               "role": "cvm_image", "created_at": _now_iso(), "updated_at": _now_iso()}
        with self._lock:
            self.enclaves[eid] = row
        return row

    def issue_result(self, enclave_id: str, *, nonce: str | None = None, policy_result: str = "pass",
                     now: int | None = None) -> str:
        """Sign a result for ``enclave_id``, record its attestation; returns the JWT."""
        enclave = self.enclaves[enclave_id]
        iat = int(time.time()) if now is None else now
        jti = str(uuid.uuid4())
        claims: dict[str, Any] = {
            "iss": self.issuer, "sub": enclave_id, "jti": jti, "iat": iat, "nbf": iat,
            "exp": iat + self.result_ttl, "region": self.region, "tee_type": enclave["tee_type"],
            "enclave_id": enclave_id, "tenant_id": self.tenant_id,
            "cpu_claims": {"tcb_status": enclave["tcb_status"], "measurement": enclave["measurement"]},
            "gpu_claims": None, "policy_result": policy_result, "aud": [self.audience],
            "eat_profile": self.issuer + "/eat/profile/v2",
        }
        if nonce is not None:
            claims["nonce"] = claims["eat_nonce"] = nonce
        header = {"alg": "ES256", "kid": self._jwk["kid"], "typ": "JWT"}
        signing_input = _b64u(_compact(header)) + "." + _b64u(_compact(claims))
        r, s = decode_dss_signature(self._key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256())))
        token = signing_input + "." + _b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
        record = {"id": str(uuid.uuid4()), "enclave_id": enclave_id, "tenant_id": self.tenant_id,
                  "status": "pass" if policy_result == "pass" else "fail", "tee_type": enclave["tee_type"],
                  "fail_reason": None if policy_result == "pass" else "policy refused",
                  "fail_code": None if policy_result == "pass" else "policy_refused",
                  "created_at": _now_iso(), "attested_at": _now_iso(), "jti": jti, "_jwt": token,
                  "_claims": claims}
        with self._lock:
            self.attestations.append(record)
            enclave["last_attestation"] = record["created_at"]
        return token

    def revoke(self, enclave_id: str, reason: str = "admin_revoked") -> None:
        """Revoke an enclave and every result issued for it."""
        with self._lock:
            self.enclaves[enclave_id]["status"] = "revoked"
            at = _now_iso()
            for a in self.attestations:
                if a["enclave_id"] == enclave_id:
                    row = {"jti": a["jti"], "enclave_id": enclave_id, "tenant_id": self.tenant_id,
                           "enclave_name": self.enclaves[enclave_id]["node_id"], "reason": reason,
                           "revoked_at": at, "result_expires_at": None}
                    self.revoked[a["jti"]] = row
                    self.revocation_rows.insert(0, row)
            self.revocation_rows.insert(0, {"jti": None, "enclave_id": enclave_id, "tenant_id": self.tenant_id,
                                            "enclave_name": self.enclaves[enclave_id]["node_id"],
                                            "reason": reason, "revoked_at": at})

    def fail(self, method: str, path: str, status: int, times: int = 1) -> None:
        """The next ``times`` requests ``method path`` answer ``status``."""
        with self._lock:
            self._fail.append([method, path, status, times])

    # ── serving ────────────────────────────────────────────────────────

    def _dispatch(self, h: BaseHTTPRequestHandler, method: str) -> None:
        parts = urllib.parse.urlsplit(h.path)
        path, query = parts.path, dict(urllib.parse.parse_qsl(parts.query))
        length = int(h.headers.get("Content-Length") or 0)
        body = h.rfile.read(length) if length else b""
        with self._lock:
            self.requests.append((method, path))
            for f in self._fail:
                if f[0] == method and f[1] == path and f[3] > 0:
                    f[3] -= 1
                    return self._send(h, f[2], {"message": "stub failure", "error_code": "OCCAM_ERR_012"})
        try:
            if path == TOKEN_PATH and method == "POST":
                return self._token(h, body)
            if path.startswith("/api/.well-known/"):
                return self._public(h, path[len("/api/.well-known/"):])
            if path.startswith("/api/v1/"):
                auth = h.headers.get("Authorization", "")
                if not auth.startswith("Bearer ") or auth[7:] not in self._tokens:
                    return self._send(h, 401, {"message": "unauthenticated", "error_code": "OCCAM_ERR_002"})
                return self._api(h, method, path[len("/api/v1/"):], query, body)
        except KeyError:
            return self._send(h, 404, {"message": "not found", "error_code": "OCCAM_ERR_003"})
        return self._send(h, 404, {"message": "not found", "error_code": "OCCAM_ERR_003"})

    def _send(self, h: BaseHTTPRequestHandler, status: int, obj: Any, ctype: str = "application/json",
              headers: dict[str, str] | None = None) -> None:
        data = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        h.send_response(status)
        h.send_header("Content-Type", ctype)
        for name, value in (headers or {}).items():
            h.send_header(name, value)
        h.send_header("Content-Length", str(len(data)))
        h.end_headers()
        h.wfile.write(data)

    def _token(self, h: BaseHTTPRequestHandler, body: bytes) -> None:
        form = dict(urllib.parse.parse_qsl(body.decode()))
        # Keycloak's answers: a client id it does not know is invalid_client,
        # a wrong secret on the known client unauthorized_client, both with
        # the same description; another grant is unauthorized_client too.
        bad = "Invalid client or Invalid client credentials"
        if form.get("client_id") != self.client_id:
            return self._send(h, 401, {"error": "invalid_client", "error_description": bad})
        if form.get("client_secret") != self.client_secret:
            return self._send(h, 401, {"error": "unauthorized_client", "error_description": bad})
        if form.get("grant_type") != "client_credentials":
            return self._send(h, 400, {"error": "unauthorized_client",
                                       "error_description": "Client not allowed for direct access grants"})
        token = "stub-" + uuid.uuid4().hex
        with self._lock:
            self._tokens.add(token)
        return self._send(h, 200, {"access_token": token, "expires_in": 300, "token_type": "Bearer"})

    def _public(self, h: BaseHTTPRequestHandler, rest: str) -> None:
        if rest == "attestation-service":
            return self._send(h, 200, {
                "issuer": self.issuer, "region": self.region, "name": "oCCAM (stub)", "version": "stub",
                "jwks_uri": self.issuer + "/.well-known/jwks.json",
                "revocation_uri": self.issuer + "/.well-known/revocations/{jti}",
                "eat_profile": self.issuer + "/eat/profile/v2", "jwt_algorithm": "ES256",
                "result_signer": "okms", "audience": [self.audience],
                "result_lifetime": {"min_secs": 60, "max_secs": 86400, "default_secs": self.result_ttl},
                "tee_types_verified": ["SEV_SNP", "TDX"],
            })
        if rest == "jwks.json":
            return self._send(h, 200, json.loads(self.jwks))
        if rest.startswith("revocations/"):
            jti = rest[len("revocations/"):]
            row = self.revoked.get(jti)
            if row is None:
                return self._send(h, 200, {"jti": jti, "status": "not_listed", "revoked": False,
                                           "revoked_at": None, "reason": None, "result_expires_at": None})
            return self._send(h, 200, {"jti": jti, "status": "revoked", "revoked": True,
                                       "revoked_at": row["revoked_at"], "reason": row["reason"],
                                       "result_expires_at": None})
        raise KeyError(rest)

    def _page(self, h: BaseHTTPRequestHandler, rows: list[dict[str, Any]], query: dict[str, str]) -> None:
        offset, limit = int(query.get("offset", 0)), min(int(query.get("limit", 50)), 100)
        return self._send(h, 200, {"data": rows[offset:offset + limit], "total": len(rows), "offset": offset,
                                   "limit": limit})

    def _audit(self, action: str, resource: str) -> None:
        self.audit.insert(0, {"id": str(len(self.audit) + 1), "timestamp": _now_iso(), "actor": self.client_id,
                              "action": action, "resource_type": "stub", "resource_id": resource,
                              "details": "", "ip_address": ""})

    def _api(self, h: BaseHTTPRequestHandler, method: str, rest: str, query: dict[str, str], body: bytes) -> None:
        seg = rest.split("/")
        public = [{k: v for k, v in a.items() if not k.startswith("_")} for a in self.attestations]
        if method == "GET" and rest == "enclaves":
            rows = [e for e in self.enclaves.values() if query.get("status") in (None, e["status"])]
            return self._page(h, rows, query)
        if method == "GET" and seg[0] == "enclaves" and len(seg) == 2:
            return self._send(h, 200, self.enclaves[seg[1]])
        if method == "GET" and rest == "attestations":
            rows = [a for a in public if query.get("status") in (None, a["status"])]
            if query.get("sort_order") == "desc":
                rows = list(reversed(rows))
            return self._page(h, rows, query)
        if method == "GET" and seg[0] == "attestations" and len(seg) == 3 and seg[2] == "jwt":
            a = next(a for a in self.attestations if a["id"] == seg[1])
            return self._send(h, 200, {"jwt": a["_jwt"], "expires_at": a["_claims"]["exp"]})
        if method == "GET" and rest == "revocations":
            # One page, as the service answers it: 100 rows by default, 500 at most.
            offset, limit = max(int(query.get("offset", 0)), 0), min(max(int(query.get("limit", 100)), 1), 500)
            rows = self.revocation_rows
            return self._send(h, 200, {"data": rows[offset:offset + limit], "total": len(rows), "offset": offset,
                                       "limit": limit})
        if method == "GET" and rest == "revocations/stream":
            frames = [": connected\nretry:5000\n\n"]
            for i, row in enumerate(reversed([r for r in self.revocation_rows if r["jti"] is None])):
                data = _compact({"enclave_id": row["enclave_id"], "reason": row["reason"],
                                 "revoked_at": row["revoked_at"]}).decode()
                frames.append(f"event: revocation\nid: {i + 1}\ndata: {data}\n\n")
            return self._send(h, 200, "".join(frames).encode(), ctype="text/event-stream")
        if method == "GET" and rest == "audit":
            return self._page(h, self.audit, query)
        if method == "GET" and rest == "audit/export.csv":
            cols = ("id", "timestamp", "actor", "action", "resource_type", "resource_id", "details")
            lines = [",".join(cols)] + [",".join('"' + str(e[c]).replace('"', '""') + '"' for c in cols)
                                        for e in self.audit]
            self._audit("audit.export_requested", "")
            return self._send(h, 200, ("\r\n".join(lines) + "\r\n").encode(), ctype="text/csv",
                              headers={"X-Occam-Export-Truncated": "false", "X-Occam-Export-Details-Withheld": "0",
                                       "Content-Disposition": 'attachment; filename="audit.csv"'})
        if method == "GET" and rest == "secrets":
            # One page, as the service answers it: by name, 500 rows by default and at most.
            offset, limit = max(int(query.get("offset", 0)), 0), min(max(int(query.get("limit", 500)), 1), 500)
            rows = [{"name": n, "policy_id": s["policy_id"], "is_share": s["is_share"],
                     "updated_at": s["updated_at"]} for n, s in sorted(self.secrets.items())]
            return self._send(h, 200, {"data": rows[offset:offset + limit], "total": len(rows), "offset": offset,
                                       "limit": limit})
        if seg[0] == "secrets" and len(seg) >= 2:
            name = urllib.parse.unquote(seg[1])
            if method == "PUT" and len(seg) == 2:
                req = json.loads(body or b"{}")
                if bool(req.get("is_share")) == bool(req.get("acknowledge_operator_access")):
                    # The service's rule: a whole secret only acknowledged, the flag never on a share.
                    return self._send(h, 400, {"message": "a whole secret needs acknowledge_operator_access, "
                                                          "a share refuses it", "error_code": "OCCAM_ERR_014"})
                self.secrets[name] = {"value_b64": req["value_b64"], "policy_id": req.get("policy_id"),
                                      "is_share": bool(req.get("is_share")), "updated_at": _now_iso()}
                self._audit("secret.stored", name)
                return self._send(h, 204, b"")
            if method == "DELETE" and len(seg) == 2:
                self.secrets.pop(name)
                self._audit("secret.deleted", name)
                return self._send(h, 200, {"deleted": True})
            if method == "POST" and len(seg) == 3 and seg[2] == "release":
                return self._release(h, name, json.loads(body or b"{}").get("attestation_jwt", ""))
        raise KeyError(rest)

    def _release(self, h: BaseHTTPRequestHandler, name: str, token: str) -> None:
        refused = {"message": "Forbidden", "error_code": "OCCAM_ERR_002"}
        record = next((a for a in self.attestations if a["_jwt"] == token), None)
        secret = self.secrets.get(name)
        ok = (record is not None and secret is not None and record["status"] == "pass"
              and record["jti"] not in self.revoked and record["_claims"]["exp"] > time.time())
        self._audit("secret.released" if ok else "secret.release_refused", name)
        if not ok:
            return self._send(h, 403, refused)
        return self._send(h, 200, {"value_b64": secret["value_b64"], "enclave_id": record["enclave_id"],
                                   "policy_id": secret["policy_id"], "is_share": secret["is_share"],
                                   "receipt": None})
