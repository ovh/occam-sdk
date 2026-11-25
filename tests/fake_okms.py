"""A FAKE OKMS for the key mode ``okms`` (tests and rehearsals only, never a KMS).

The real attested-release API of OKMS does not exist yet
: this fake serves
this repository's proposal of its shapes, SKR-OKMS-02 (a nonce per key),
SKR-OKMS-03 (a decrypt for an attested recipient) and SKR-OKMS-07 (the answer
in HPKE X-Wing to the key the result names), so that the builder, the SDK,
the agent and image-init.sh can be built and tested. Nothing tested against
it is observed (SKR-OCC-11).

    POST <url>/v1/servicekey/<key id>/encrypt  {"plaintext": std base64}    -> {"ciphertext": blob}
    POST <url>/v1/servicekey/<key id>/nonce    {}                           -> {"nonce", "expires_in": 300}
    POST <url>/v1/servicekey/<key id>/decrypt  {"ciphertext", "recipient": {"attestation", "nonce"}}
                                                -> {"ciphertext_for_recipient": {"kem", "enc", "ct"}}

The decrypt's checks, in this order, the first failing one answering: an
unknown key (404 key_not_found); a body that is not an object with a string
ciphertext (400 request_invalid); no recipient on an attested-only key (403
attested_recipient_required; a key made with ``attested_only=False`` answers
the value in the clear instead, so that a test can show the agent refusing
it); a recipient that is not exactly {attestation, nonce} strings (400
request_invalid); a JWT that is not three parts, not ES256 or not signed by a
configured result key (403 attestation_invalid); an ``iss`` no authority of
the policy names (403 authority_refused); ``exp <= now`` or ``iat > now +
60`` (403 attestation_expired); the nonce not issued here for this key
(nonce_unknown), older than its life (nonce_expired), spent (nonce_spent) or
not the result's ``eat_nonce`` (nonce_mismatch), each 403, THEN the nonce
spent; the policy not satisfied (403 policy_not_satisfied); no 1216-byte
``enclave_encryption_key_xwing`` (403 recipient_key_missing); a blob that does
not open under this key (400 ciphertext_invalid); then 200. Every decision is
appended to ``journal`` (SKR-OKMS-09).

Its blob, ``"fakeokms1." + b64url(iv) + "." + b64url(body) + "." + b64url(tag)``
with ``body = value XOR SHAKE256(master || key id || iv)`` and ``tag =
HMAC-SHA256(master, key id || iv || body)``, is the fake's own and NOT a
cipher to copy.

Standard library at import; ``cryptography`` (ES256) and ``occam`` (the HPKE
seal, ``occam.okms_release.seal_answer`` over ``occam.secret_wrap``) are
imported when a decrypt needs them, so that ``encrypt`` runs anywhere.

    python tests/fake_okms.py serve --listen 127.0.0.1:PORT --key-id UUID --master-hex HEX64 \\
        --result-key-pem FILE --policy FILE [--nonce-ttl 300] [--port-file F]
    python tests/fake_okms.py encrypt --key-id UUID --master-hex HEX64 < value
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

PLAINTEXT_MAX = 4098
BLOB_PREFIX = "fakeokms1."
_ROUTE = re.compile(r"^(?:/[A-Za-z0-9._~/-]*)?/v1/servicekey/([^/]+)/(encrypt|nonce|decrypt)$")
_STD_B64 = re.compile(r"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?")

MESSAGES = {
    "key_not_found": "no such key",
    "request_invalid": "the request is not the expected shape",
    "plaintext_too_long": f"a plaintext is at most {PLAINTEXT_MAX} bytes",
    "attested_recipient_required": "this key answers an attested recipient only",
    "attestation_invalid": "the attestation does not verify",
    "authority_refused": "the attestation's authority is not admitted for this key",
    "attestation_expired": "the attestation is outside its validity window",
    "nonce_unknown": "the nonce was not issued for this key",
    "nonce_expired": "the nonce has expired",
    "nonce_spent": "the nonce was already used",
    "nonce_mismatch": "the attestation does not carry this nonce",
    "policy_not_satisfied": "the key policy is not satisfied",
    "recipient_key_missing": "the attestation names no recipient key",
    "ciphertext_invalid": "the ciphertext does not open under this key",
    "not_found": "no such route",
    "method_not_allowed": "POST only",
}


def _repo_sdk() -> Path:
    return Path(__file__).resolve().parents[1]


def _okms_release():
    try:
        from occam import okms_release  # noqa: PLC0415
    except ImportError:
        sys.path.insert(0, str(_repo_sdk()))
        from occam import okms_release  # noqa: PLC0415
    return okms_release


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64u(text: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_-]*", text) or len(text) % 4 == 1:
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _stream(master: bytes, key_id: str, iv: bytes, n: int) -> bytes:
    return hashlib.shake_256(master + key_id.encode("ascii") + iv).digest(n)


def make_blob(master: bytes, key_id: str, plaintext: bytes, iv: bytes | None = None) -> str:
    """The fake's blob of ``plaintext`` (standard library only)."""
    iv = os.urandom(12) if iv is None else iv
    body = bytes(a ^ b for a, b in zip(plaintext, _stream(master, key_id, iv, len(plaintext))))
    tag = hmac.new(master, key_id.encode("ascii") + iv + body, hashlib.sha256).digest()
    return BLOB_PREFIX + _b64u(iv) + "." + _b64u(body) + "." + _b64u(tag)


def open_blob(master: bytes, key_id: str, blob: str) -> bytes | None:
    """The value of a fake blob, or None when it does not open under this key."""
    if not isinstance(blob, str) or not blob.startswith(BLOB_PREFIX):
        return None
    parts = blob[len(BLOB_PREFIX):].split(".")
    if len(parts) != 3:
        return None
    try:
        iv, body, tag = (_unb64u(p) for p in parts)
    except ValueError:
        return None
    if len(iv) != 12:
        return None
    want = hmac.new(master, key_id.encode("ascii") + iv + body, hashlib.sha256).digest()
    if not hmac.compare_digest(want, tag):
        return None
    return bytes(a ^ b for a, b in zip(body, _stream(master, key_id, iv, len(body))))


@dataclass
class FakeKey:
    master: bytes
    policy: dict
    result_keys: list = field(default_factory=list)  # cryptography EC P-256 public keys
    attested_only: bool = True


class _Refused(Exception):
    def __init__(self, status: int, code: str):
        super().__init__(code)
        self.status = status
        self.code = code


def _verify_es256(token: str, keys: list) -> dict:
    """The claims of an ES256 compact JWT signed by one of ``keys``, or _Refused."""
    from cryptography.exceptions import InvalidSignature  # noqa: PLC0415
    from cryptography.hazmat.primitives import hashes  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric import ec  # noqa: PLC0415
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature  # noqa: PLC0415

    bad = _Refused(403, "attestation_invalid")
    parts = token.split(".")
    if len(parts) != 3:
        raise bad
    try:
        header = json.loads(_unb64u(parts[0]))
        claims = json.loads(_unb64u(parts[1]))
        sig = _unb64u(parts[2])
    except (ValueError, UnicodeDecodeError):
        raise bad from None
    if not isinstance(header, dict) or header.get("alg") != "ES256" or not isinstance(claims, dict) or len(sig) != 64:
        raise bad
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    signed = (parts[0] + "." + parts[1]).encode("ascii")
    for key in keys:
        try:
            key.verify(der, signed, ec.ECDSA(hashes.SHA256()))
            return claims
        except InvalidSignature:
            continue
    raise bad


def _number(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool)


class FakeOkms:
    """The fake, keyed by key id. ``now`` is injectable (a clock in seconds)."""

    def __init__(self, keys: dict[str, FakeKey], now: Callable[[], float] = time.time, nonce_ttl: int = 300):
        self.keys = dict(keys)
        self.now = now
        self.nonce_ttl = nonce_ttl
        self.journal: list[dict] = []
        self._nonces: dict[tuple[str, str], dict] = {}
        self._lock = threading.Lock()

    # -- the Python API --------------------------------------------------------

    def encrypt(self, key_id: str, plaintext: bytes) -> str:
        if key_id not in self.keys:
            raise KeyError(key_id)
        if len(plaintext) > PLAINTEXT_MAX:
            raise ValueError(f"a plaintext is at most {PLAINTEXT_MAX} bytes")
        return make_blob(self.keys[key_id].master, key_id, plaintext)

    def issue_nonce(self, key_id: str) -> str:
        if key_id not in self.keys:
            raise KeyError(key_id)
        nonce = _b64u(secrets.token_bytes(32))
        with self._lock:
            self._nonces[(key_id, nonce)] = {"issued": self.now(), "spent": False}
        return nonce

    def _record(self, key_id: str, claims: dict | None, decision: str) -> None:
        claims = claims or {}
        cpu = claims.get("cpu_claims") if isinstance(claims.get("cpu_claims"), dict) else {}
        self.journal.append({
            "time": self.now(),
            "key_id": key_id,
            "jti": claims.get("jti"),
            "iss": claims.get("iss"),
            "measurement": cpu.get("measurement"),
            "tenant_id": claims.get("tenant_id"),
            "decision": decision,
        })

    def decrypt(self, key_id: str, body: Any) -> tuple[int, dict]:
        claims: dict | None = None
        try:
            status, doc, claims = self._decrypt(key_id, body)
        except _Refused as r:
            claims = getattr(r, "claims", None)
            self._record(key_id, claims, r.code)
            return r.status, {"error": r.code, "message": MESSAGES[r.code]}
        self._record(key_id, claims, "granted")
        return status, doc

    def _decrypt(self, key_id: str, body: Any) -> tuple[int, dict, dict | None]:
        okms = _okms_release()
        key = self.keys.get(key_id)
        if key is None:                                                        # 1
            raise _Refused(404, "key_not_found")
        if not isinstance(body, dict) or not isinstance(body.get("ciphertext"), str):  # 2
            raise _Refused(400, "request_invalid")
        if "recipient" not in body:                                            # 3
            if key.attested_only:
                raise _Refused(403, "attested_recipient_required")
            value = open_blob(key.master, key_id, body["ciphertext"])
            if value is None:
                raise _Refused(400, "ciphertext_invalid")
            return 200, {"plaintext": base64.b64encode(value).decode("ascii")}, None
        recipient = body["recipient"]
        if (not isinstance(recipient, dict) or set(recipient) != {"attestation", "nonce"}  # 4
                or not all(isinstance(recipient[k], str) for k in recipient)):
            raise _Refused(400, "request_invalid")
        claims = _verify_es256(recipient["attestation"], key.result_keys)    # 5

        def refuse(status: int, code: str):
            r = _Refused(status, code)
            r.claims = claims  # type: ignore[attr-defined]
            return r

        try:
            authorities = okms.policy_authorities(key.policy)
        except ValueError:
            authorities = []
        if claims.get("iss") not in authorities:                               # 6
            raise refuse(403, "authority_refused")
        now = self.now()
        if not _number(claims.get("exp")) or not _number(claims.get("iat")) \
                or claims["exp"] <= now or claims["iat"] > now + 60:           # 7
            raise refuse(403, "attestation_expired")
        nonce = recipient["nonce"]                                             # 8
        with self._lock:
            entry = self._nonces.get((key_id, nonce))
            if entry is None:
                raise refuse(403, "nonce_unknown")
            if now - entry["issued"] > self.nonce_ttl:
                raise refuse(403, "nonce_expired")
            if entry["spent"]:
                raise refuse(403, "nonce_spent")
            if claims.get("eat_nonce") != nonce:
                raise refuse(403, "nonce_mismatch")
            entry["spent"] = True
        try:                                                                   # 9
            satisfied = okms.evaluate_policy(key.policy, claims)
        except ValueError:
            satisfied = False
        if not satisfied:
            raise refuse(403, "policy_not_satisfied")
        pk = okms.recipient_key_of(claims)                                     # 10
        if pk is None:
            raise refuse(403, "recipient_key_missing")
        value = open_blob(key.master, key_id, body["ciphertext"])              # 11
        if value is None:
            raise refuse(400, "ciphertext_invalid")
        return 200, okms.seal_answer(pk, key_id, nonce, value), claims         # 12

    # -- HTTP --------------------------------------------------------------------

    def handle(self, method: str, path: str, body_bytes: bytes) -> tuple[int, dict]:
        m = _ROUTE.match(path)
        if m is None:
            return 404, {"error": "not_found", "message": MESSAGES["not_found"]}
        if method != "POST":
            return 405, {"error": "method_not_allowed", "message": MESSAGES["method_not_allowed"]}
        key_id, op = m.group(1), m.group(2)
        try:
            body = json.loads(body_bytes.decode("utf-8")) if body_bytes else None
        except (UnicodeDecodeError, ValueError):
            body = None
        if op == "decrypt":
            return self.decrypt(key_id, body)
        if key_id not in self.keys:
            return 404, {"error": "key_not_found", "message": MESSAGES["key_not_found"]}
        if op == "nonce":
            if not isinstance(body, dict):
                return 400, {"error": "request_invalid", "message": MESSAGES["request_invalid"]}
            return 200, {"nonce": self.issue_nonce(key_id), "expires_in": self.nonce_ttl}
        text = body.get("plaintext") if isinstance(body, dict) else None
        if not isinstance(text, str) or not _STD_B64.fullmatch(text):
            return 400, {"error": "request_invalid", "message": MESSAGES["request_invalid"]}
        value = base64.b64decode(text)
        if len(value) > PLAINTEXT_MAX:
            return 400, {"error": "plaintext_too_long", "message": MESSAGES["plaintext_too_long"]}
        return 200, {"ciphertext": self.encrypt(key_id, value)}

    @contextlib.contextmanager
    def serve(self, listen: str = "127.0.0.1:0"):
        """Serve over HTTP on ``listen``; the yielded server has ``.url``."""
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self, method: str) -> None:
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n) if n else b""
                status, doc = fake.handle(method, self.path, raw)
                out = json.dumps(doc).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def do_POST(self):  # noqa: N802
                self._answer("POST")

            def do_GET(self):  # noqa: N802
                self._answer("GET")

            def log_message(self, *args):  # never a value in a log
                pass

        host, _, port = listen.rpartition(":")
        server = ThreadingHTTPServer((host, int(port)), Handler)
        server.url = f"http://{host}:{server.server_address[1]}"  # type: ignore[attr-defined]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            server.server_close()


def _load_public(path: str):
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415

    raw = Path(path).read_bytes()
    try:
        return serialization.load_pem_public_key(raw)
    except ValueError:
        return serialization.load_pem_private_key(raw, password=None).public_key()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="A FAKE OKMS (tests only).")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--listen", required=True)
    s.add_argument("--key-id", required=True)
    s.add_argument("--master-hex", required=True)
    s.add_argument("--result-key-pem", required=True, action="append")
    s.add_argument("--policy", required=True)
    s.add_argument("--nonce-ttl", type=int, default=300)
    s.add_argument("--port-file")
    e = sub.add_parser("encrypt")
    e.add_argument("--key-id", required=True)
    e.add_argument("--master-hex", required=True)
    args = ap.parse_args(argv)
    master = bytes.fromhex(args.master_hex)
    if len(master) != 32:
        ap.error("--master-hex is 64 hexadecimal characters")
    if args.cmd == "encrypt":
        value = sys.stdin.buffer.read()
        if len(value) > PLAINTEXT_MAX:
            print(f"fake-okms: a plaintext is at most {PLAINTEXT_MAX} bytes", file=sys.stderr)
            return 1
        print(make_blob(master, args.key_id, value))
        return 0
    policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
    fake = FakeOkms({args.key_id: FakeKey(master, policy, [_load_public(p) for p in args.result_key_pem])},
                    nonce_ttl=args.nonce_ttl)
    with fake.serve(args.listen) as server:
        port = server.server_address[1]
        if args.port_file:
            Path(args.port_file).write_text(f"{port}\n", encoding="utf-8")
        print(f"fake-okms listening on {server.url}", flush=True)
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
