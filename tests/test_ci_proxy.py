"""``occam-ci-proxy``: every verification broken sends no byte of a request.

A stub plays, on one local server, the control plane's public routes (the
decision plane's signer evidence, the revocation lookup, a JWKS the proxy must
never read) and an inference gateway written from the wire
:mod:`occam.ci_wire` assumes: its key configuration in the one accepted suite,
an attestation result in the service's real shape (the composite result of
``vectors/composite_result_v3.json``, its payload
as api-gw writes it, its ``nonce`` and ``eat_nonce`` the binding of
:mod:`occam.inference_binding`), and ``/ci/v1/ohttp`` opening the request with
:mod:`occam.ohttp`'s gateway half and answering like an OpenAI server.

The AMD signature of the signer evidence is replaced by a reading of the
report's fields (as ``tests/test_signer_evidence.py``'s ``signed`` does):
every check after it - the report's policy, the decision-plane measurement,
the key's binding and ``kid`` - runs for real; one test keeps the real AMD
check and is refused by it.

Each refusal case breaks one thing and requires: the rule named, no request
to ``/ci/v1/ohttp``, and the prompt's bytes in nothing the stub received.
"""

from __future__ import annotations

import base64
import copy
import json
import struct
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import ci_proxy, hpke_mlkem1024p384, inference_binding, ohttp  # noqa: E402
from occam import signer_evidence as se  # noqa: E402
from occam.ci_wire import GatewayClient, OHTTP_KEY_PROBLEM  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads(
    (VECTOR_DIR / "composite_result_v3.json").read_text(encoding="utf-8")
)
AUDIENCE = FIXTURE["audience"]
DP = "77" * 48
IMAGE = json.loads(FIXTURE["payload"])["cpu_claims"]["measurement"]
PROMPT = "the secret prompt 7f3a9c"


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def jwk_of(key) -> dict:
    n = key.public_key().public_numbers()
    jwk = {"kty": "EC", "crv": "P-256", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}
    jwk["kid"] = se.jwk_thumbprint(jwk)
    return jwk


def sign(key, header: dict, claims: dict) -> str:
    h = b64(json.dumps(header, separators=(",", ":")).encode())
    p = b64(json.dumps(claims, separators=(",", ":")).encode())
    der = key.sign(f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256()))
    r, s = asym_utils.decode_dss_signature(der)
    return f"{h}.{p}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}"


def report(measurement: bytes, report_data: bytes, policy: int = 0x30000) -> bytes:
    """A report of AMD's layout whose fields the test chooses; signed by nobody."""
    raw = bytearray(1184)
    raw[0:4] = (5).to_bytes(4, "little")
    raw[0x08:0x10] = policy.to_bytes(8, "little")
    raw[0x50:0x90] = report_data
    raw[0x90:0xC0] = measurement
    return bytes(raw)


class World:
    """What the stub serves; each test changes one thing."""

    def __init__(self) -> None:
        self.now = int(time.time())
        self.signer = ec.generate_private_key(ec.SECP256R1())
        self.jwk = jwk_of(self.signer)
        self.evidence_measurement = bytes.fromhex(DP)
        self.evidence_binds = self.jwk
        self.token_signer = self.signer
        self.token_kid = self.jwk["kid"]
        # The gateway's MLKEM1024-P384 key (the one suite): 32-byte private
        # key, 1665-byte public key, HKDF-SHA384 and AES-256-GCM.
        self.hpke_private, self.public = hpke_mlkem1024p384.MLKEM1024_P384.derive_keypair(uuid.uuid4().bytes * 2)
        self.key_id = 3
        self.suites = [(2, 2)]
        self.not_after = self.now + 3600
        self.config_override: bytes | None = None
        self.bind_config_override: bytes | None = None
        self.bind_nonce_override: str | None = None
        self.claims_hook = lambda claims: None
        self.revocation = {"status": "not_listed", "revoked": False}
        self.revocation_status = 200
        self.attestation_status = 200
        self.key_problem_once = False
        self.entry_key_id: int | None = None
        self.ohttp_ctype = "message/ohttp-res"
        self.issuer = ""
        self.records: list[tuple[str, str, bytes]] = []
        self.inner: list[ohttp.BinaryRequest] = []
        self.attestations = 0
        #: How the stub streams: "whole", "truncated", "swapped",
        #: "tampered", "cut" (the gateway's own error event as final chunk),
        #: or "refused" (a whole sealed refusal before any chunk).
        self.stream_mode = "whole"

    def config(self) -> bytes:
        if self.config_override is not None:
            return self.config_override
        algs = b"".join(struct.pack(">HH", k, a) for k, a in self.suites)
        return struct.pack(">BH", self.key_id, ohttp.KEM_MLKEM1024_P384) + self.public + struct.pack(">H", len(algs)) + algs

    def evidence(self) -> bytes:
        doc = {
            "binding": se.BINDING,
            "tee_type": "SEV_SNP",
            "kid": self.jwk["kid"],
            "jwk": self.jwk,
            "report": b64(report(self.evidence_measurement, se.binding_for_jwk(self.evidence_binds))),
            "vcek": b64(b"not a certificate"),
            "cert_chain": "not a chain",
            "generated_at": "2026-10-22T00:00:00Z",
        }
        return json.dumps(doc).encode()

    def token(self, nonce: str) -> str:
        config = self.bind_config_override if self.bind_config_override is not None else self.config()
        bound = inference_binding.eat_nonce(
            inference_binding.ci_key_nonce(
                config, not_after=self.not_after, client_nonce=self.bind_nonce_override or nonce
            )
        )
        claims = json.loads(FIXTURE["payload"])
        claims.update(
            iss=self.issuer,
            jti=str(uuid.uuid4()),
            iat=self.now - 5,
            nbf=self.now - 5,
            exp=self.now + 3600,
            nonce=bound,
            eat_nonce=bound,
            eat_profile=self.issuer + "/eat/profile/v3",
        )
        self.claims_hook(claims)
        return sign(self.token_signer, {"alg": "ES256", "kid": self.token_kid, "typ": "JWT"}, claims)


def handler(world: World):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            return

        def _send(self, status: int, ctype: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, doc) -> None:
            self._send(status, "application/json", json.dumps(doc).encode())

        def do_GET(self):  # noqa: N802
            world.records.append(("GET", self.path, b""))
            if self.path == "/ci/v1/keys":
                self._json(200, {"keys": [{"key_id": world.key_id if world.entry_key_id is None else world.entry_key_id, "key_config": b64(world.config()), "not_after": world.not_after}]})
            elif self.path == "/api/.well-known/jwks.json":
                # What an operator's key set may hold: the key that signed the
                # token, under the kid the token names, vouched for by no
                # evidence. The proxy never reads it.
                self._json(200, {"keys": [dict(jwk_of(world.token_signer), kid=world.token_kid)]})
            elif self.path.startswith("/api/.well-known/signer-evidence"):
                if f"kid={world.jwk['kid']}" in self.path:
                    self._send(200, "application/json", world.evidence())
                else:
                    self._json(404, {"error": "unknown kid"})
            elif self.path.startswith("/api/.well-known/revocations/"):
                jti = self.path.rsplit("/", 1)[1]
                body = dict(world.revocation, jti=jti)
                if body["revoked"]:
                    body.update(revoked_at="2026-10-22T00:00:00Z", reason="admin_revoked")
                self._json(world.revocation_status, body if world.revocation_status == 200 else {"error": "down"})
            else:
                self._json(404, {"error": "not here"})

        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            world.records.append(("POST", self.path, body))
            if self.path == "/ci/v1/attestation":
                world.attestations += 1
                if world.attestation_status != 200:
                    self._json(world.attestation_status, {"error": "busy"})
                    return
                doc = json.loads(body)
                self._json(200, {"attestation_jwt": world.token(doc["nonce"]), "nonce": doc["nonce"]})
            elif self.path == "/ci/v1/ohttp":
                if world.key_problem_once:
                    world.key_problem_once = False
                    self._send(400, "application/problem+json", json.dumps({"type": OHTTP_KEY_PROBLEM}).encode())
                    return
                cfg = ohttp.parse_key_config(world.config())
                request, ctx = ohttp.decapsulate_request(world.hpke_private, cfg, body)
                inner = ohttp.decode_request(request)
                world.inner.append(inner)
                asked = json.loads(inner.content) if inner.content else {}
                if inner.path == "/v1/embeddings":
                    asked = {}
                if isinstance(asked, dict) and asked.get("stream") is True and world.stream_mode != "refused":
                    self._stream(ctx)
                    return
                if isinstance(asked, dict) and asked.get("stream") is True:
                    refusal = json.dumps({"error": {"code": "api_key_refused", "message": "no"}}).encode()
                    self._send(200, "message/ohttp-res", ctx.seal(ohttp.encode_response(401, [("content-type", "application/json")], refusal)))
                    return
                if inner.path == "/v1/models":
                    answer = {"object": "list", "data": [{"id": "small-model", "object": "model", "owned_by": "occam"}]}
                else:
                    asked = json.loads(inner.content)
                    said = asked["messages"][-1]["content"] if "messages" in asked else (asked.get("prompt") or "")
                    answer = {
                        "id": "chatcmpl-1",
                        "object": "chat.completion",
                        "created": world.now,
                        "model": asked.get("model", "small-model"),
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": f"heard {len(said)} characters"}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 1, "completion_tokens": 3, "total_tokens": 4},
                    }
                self._send(200, world.ohttp_ctype, ctx.seal(ohttp.encode_response(200, [("content-type", "application/json")], json.dumps(answer).encode())))
            else:
                self._json(404, {"error": "not here"})

        def _stream(self, ctx) -> None:
            sealer = ctx.chunked()
            final = STREAM_CUT if world.stream_mode == "cut" else b""
            chunks = [STREAM_HEAD, *STREAM_EVENTS, final]
            parts = [sealer.seal(c, last=i + 1 == len(chunks)) for i, c in enumerate(chunks)]
            mode = world.stream_mode
            if mode == "truncated":
                parts = parts[:-1]
            elif mode == "swapped":
                parts[1], parts[2] = parts[2], parts[1]
            elif mode == "tampered":
                t = bytearray(parts[2])
                t[-1] ^= 1
                parts[2] = bytes(t)
            if mode in ("cut-in-http-chunk", "whole-without-http-end"):
                # What the real gateway's HTTP/1.1 chunked transfer looks like
                # when the connection is closed before its last chunk
                # (a zero-length chunk): http.client raises IncompleteRead, which is
                # not an OSError. "cut-in-http-chunk" also drops the sealed
                # final chunk; "whole-without-http-end" keeps it.
                if mode == "cut-in-http-chunk":
                    parts = parts[:-1]
                payload = sealer.response_nonce + b"".join(parts)
                self.wfile.write(
                    b"HTTP/1.1 200 OK\r\nContent-Type: " + ohttp.CHUNKED_RESPONSE_TYPE.encode()
                    + b"\r\nTransfer-Encoding: chunked\r\n\r\n"
                    + f"{len(payload):x}".encode() + b"\r\n" + payload + b"\r\n"
                )
                self.wfile.flush()
                self.close_connection = True
                return
            # HTTP/1.0: no length, the end of the stream the connection's close.
            self.send_response(200)
            self.send_header("Content-Type", ohttp.CHUNKED_RESPONSE_TYPE)
            self.end_headers()
            # One write: the head and the chunks after it arrive together, so
            # a reader that opened past the head before answering would take
            # a later chunk's refusal for the whole answer's.
            self.wfile.write(sealer.response_nonce + b"".join(parts))
            self.wfile.flush()
            self.close_connection = True

    return H


STREAM_HEAD = ohttp.encode_response(200, [("content-type", "text/event-stream")], b"")
STREAM_EVENTS = [
    b'data: {"choices":[{"delta":{"content":"Bon"}}]}\n\n',
    b'data: {"choices":[{"delta":{"content":"jour"}}]}\n\n',
    b"data: [DONE]\n\n",
]
STREAM_CUT = b'event: error\ndata: {"error":{"code":"upstream_stream_interrupted","message":"cut"}}\n\n'


@pytest.fixture
def world(monkeypatch):
    w = World()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler(w))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    w.base = base
    w.issuer = base + "/api"

    def fields_only(rep, vcek, chain):  # the AMD signature replaced, nothing after it
        return se.SnpReport(
            version=int.from_bytes(rep[0:4], "little"),
            policy=int.from_bytes(rep[0x08:0x10], "little"),
            measurement=rep[0x90:0xC0],
            report_data=rep[0x50:0x90],
            reported_tcb=rep[0x180:0x188],
            chip_id=rep[0x1A0:0x1E0],
            product="Turin",
        )

    monkeypatch.setattr(se, "verify_snp_report", fields_only)
    yield w
    srv.shutdown()
    srv.server_close()


def policy(w: World, **over) -> ci_proxy.ProxyPolicy:
    args = dict(
        issuer=w.issuer,
        audience=AUDIENCE,
        decision_plane_measurements=[DP],
        image_measurements=[IMAGE],
        tee_types=["SEV_SNP_WITH_NVIDIA_GPU"],
        tcb_statuses=["NotPublished", "UpToDate"],
        gpu_count=2,
        gpu_hwmodels=["GB100"],
    )
    args.update(over)
    return ci_proxy.ProxyPolicy.of(**args)


def proxy(w: World, logs: list | None = None, **over) -> ci_proxy.Proxy:
    return ci_proxy.Proxy(
        GatewayClient(w.base, allow_http=True),
        policy(w, **over),
        allow_http=True,
        log=(logs.append if logs is not None else (lambda _l: None)),
    )


def chat() -> tuple[str, str, dict, bytes]:
    body = json.dumps({"model": "small-model", "messages": [{"role": "user", "content": PROMPT}]}).encode()
    return "POST", "/v1/chat/completions", {"Content-Type": "application/json", "Authorization": "Bearer sk-test"}, body


def nothing_sent(w: World) -> None:
    assert not [r for r in w.records if r[1] == "/ci/v1/ohttp"], "a request reached /ci/v1/ohttp"
    assert all(PROMPT.encode() not in r[2] for r in w.records)
    assert w.inner == []


# ── the path that works ──────────────────────────────────────────────────────


def test_a_verified_gateway_answers_through_the_envelope(world):
    logs: list[str] = []
    status, ctype, body = proxy(world, logs).forward(*chat())
    assert status == 200 and ctype == "application/json"
    answer = json.loads(body)
    assert answer["choices"][0]["message"]["content"] == f"heard {len(PROMPT)} characters"
    # The prompt and the API key travelled inside the envelope only.
    (inner,) = world.inner
    assert inner.method == "POST" and inner.path == "/v1/chat/completions" and inner.authority == ""
    assert (b"authorization", b"Bearer sk-test") in inner.headers
    assert all(PROMPT.encode() not in r[2] and b"sk-test" not in r[2] for r in world.records)
    # Verified before sending, the key vouched for by its evidence, never the JWKS.
    paths = [r[1] for r in world.records]
    assert paths.index("/ci/v1/attestation") < paths.index("/ci/v1/ohttp")
    assert any(p.startswith("/api/.well-known/signer-evidence?kid=") for p in paths)
    assert any(p.startswith("/api/.well-known/revocations/") for p in paths)
    assert not any("jwks" in p for p in paths)
    # One line per key accepted, no content.
    (line,) = logs
    assert "key 3 accepted" in line and "gpus 2" in line and PROMPT not in line


def test_a_patched_platform_passes_the_posture_and_its_advisories_are_logged(world):
    logs: list[str] = []
    world.claims_hook = with_posture
    status, _, _ = proxy(world, logs, refuse_advisories=["AMD-SB-3059"], require_posture="current",
                         show_advisories=True).forward(*chat())
    assert status == 200
    (line,) = logs
    assert "advisories AMD-SB-3059 met" in line


def test_the_posture_options_are_checked(world):
    with pytest.raises(ValueError, match="advisory identifier"):
        policy(world, refuse_advisories=["AMD SB"])
    with pytest.raises(ValueError, match="require_posture"):
        policy(world, require_posture="recent")


def test_the_key_is_verified_once_then_again_when_due(world):
    p = proxy(world)
    p.forward(*chat())
    p.forward(*chat())
    assert world.attestations == 1
    p.reverify_secs = 0
    p.forward(*chat())
    assert world.attestations == 2


def test_the_ohttp_key_problem_verifies_again_and_resends_once(world):
    world.key_problem_once = True
    status, _, _ = proxy(world).forward(*chat())
    assert status == 200
    assert world.attestations == 2 and len(world.inner) == 1


def test_models_are_listed_through_the_envelope(world):
    status, _, body = proxy(world).forward("GET", "/v1/models", {}, b"")
    assert status == 200 and json.loads(body)["data"][0]["id"] == "small-model"
    assert world.inner[0].method == "GET"


def test_a_cpu_vm_in_cpu_mode(world):
    def cpu(claims):
        claims.update(tee_type="SEV_SNP", gpu_claims=None, eat_profile=world.issuer + "/eat/profile/v2")
        claims["cpu_claims"]["tee"] = "SEV_SNP"

    world.claims_hook = cpu
    status, _, _ = proxy(world, tee_types=["SEV_SNP"], gpu_count=None, gpu_hwmodels=None).forward(*chat())
    assert status == 200


# ── each rule broken: refused, nothing sent ─────────────────────────────────


def _other_key_jwk():
    return jwk_of(ec.generate_private_key(ec.SECP256R1()))


def with_posture(claims, *, committed_snp=None, launch_snp=None):
    """The result's posture claim, as the service writes it for its levels
    (the fixture's Turin levels, one SNP component lowered when asked)."""
    from occam import tcb_posture

    levels = claims["cpu_claims"]["snp_tcb"]
    if committed_snp is not None:
        levels["committed"]["snp"] = committed_snp
    if launch_snp is not None:
        levels["launch"]["snp"] = launch_snp
    claims["cpu_claims"]["tcb_posture"] = tcb_posture.snp_posture(tcb_posture.packaged_baseline(), "Turin", levels)


CASES = {
    "key_suite": (lambda w: setattr(w, "suites", [(1, 1)]), {}),
    # The same key offering HKDF-SHA256, the KDF of the X-Wing
    # suite, with AES-256-GCM: not the one suite, never encrypted to.
    "key_suite_sha256": (lambda w: setattr(w, "suites", [(1, 2)]), {}),
    # A gateway still publishing the earlier X-Wing suite (KEM 0x647a,
    # 1216-byte key) is never encrypted to: one suite at a time.
    "key_suite_xwing": (
        lambda w: setattr(w, "config_override", struct.pack(">BH", w.key_id, 0x647A) + bytes(1216) + struct.pack(">HHH", 4, 1, 2)),
        {},
    ),
    # A gateway publishing the first, classical suite,
    # DHKEM(P-256) with HKDF-SHA256 and AES-256-GCM, is never encrypted to.
    "key_suite_p256": (
        lambda w: setattr(
            w,
            "config_override",
            struct.pack(">BH", w.key_id, 0x0010)
            + ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            + struct.pack(">HHH", 4, 1, 2),
        ),
        {},
    ),
    "key_config": (lambda w: setattr(w, "config_override", w.config() + b"\x00"), {}),
    "key_expired": (lambda w: setattr(w, "not_after", w.now - 1), {}),
    "key_id": (lambda w: setattr(w, "entry_key_id", 4), {}),
    "gateway": (lambda w: setattr(w, "attestation_status", 503), {}),
    "signer_measurement": (lambda w: setattr(w, "evidence_measurement", b"\x11" * 48), {}),
    "signer_binding": (lambda w: setattr(w, "evidence_binds", _other_key_jwk()), {}),
    "signer_kid": (lambda w: setattr(w, "token_kid", "an-unknown-kid"), {}),
    "signer_debug": (None, {}),  # set in the test: a report the host can read
    "result_signature": (lambda w: setattr(w, "token_signer", ec.generate_private_key(ec.SECP256R1())), {}),
    "result_iss": (lambda w: setattr(w, "claims_hook", lambda c: c.update(iss="https://other.invalid/api")), {}),
    "result_aud": (lambda w: setattr(w, "claims_hook", lambda c: c.update(aud=["https://someone-else.invalid"])), {}),
    "result_exp": (lambda w: setattr(w, "claims_hook", lambda c: c.update(exp=w.now - 600)), {}),
    "result_nonce_other_key": (lambda w: setattr(w, "bind_config_override", w.config()[:-1] + b"\x03"), {}),
    "result_nonce_replayed": (lambda w: setattr(w, "bind_nonce_override", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"), {}),
    "eat_nonce": (lambda w: setattr(w, "claims_hook", lambda c: c.update(eat_nonce="B" * 43)), {}),
    "stale": (lambda w: setattr(w, "claims_hook", lambda c: c.update(iat=w.now - 121, nbf=w.now - 121)), {}),
    "tee_type": (None, {"tee_types": ["TDX_WITH_NVIDIA_GPU"]}),
    "measurement": (None, {"image_measurements": ["cd" * 48]}),
    "tcb_status": (None, {"tcb_statuses": ["UpToDate"]}),
    # A Turin platform at SNP SPL 6, behind AMD-SB-3059 (snp >= 8).
    "tcb_posture": (
        lambda w: setattr(w, "claims_hook", lambda c: with_posture(c, committed_snp=6)),
        {"refuse_advisories": ["AMD-SB-3059"]},
    ),
    "tcb_posture_current": (
        lambda w: setattr(w, "claims_hook", lambda c: with_posture(c, launch_snp=6)),
        {"require_posture": "current"},
    ),
    "policy_result": (lambda w: setattr(w, "claims_hook", lambda c: c.update(policy_result="fail")), {}),
    "policy_id": (None, {"policy_id": "00000000-0000-0000-0000-000000000099"}),
    "gpu_cpu_only": (
        lambda w: setattr(w, "claims_hook", lambda c: c.update(gpu_claims=None, eat_profile=w.issuer + "/eat/profile/v2")),
        {},
    ),
    "gpu_count": (None, {"gpu_count": 3}),
    "gpu_hwmodel": (None, {"gpu_hwmodels": ["GB110"]}),
    "revoked": (lambda w: setattr(w, "revocation", {"status": "revoked", "revoked": True}), {}),
    "revocation_unknown": (lambda w: setattr(w, "revocation_status", 503), {}),
}

RULE = {
    "key_id": "key_config",
    "key_suite_p256": "key_suite",
    "key_suite_sha256": "key_suite",
    "key_suite_xwing": "key_suite",
    "signer_measurement": "signer",
    "signer_binding": "signer",
    "signer_kid": "signer",
    "signer_debug": "signer",
    "result_signature": "result",
    "result_iss": "result",
    "result_aud": "result",
    "result_exp": "result",
    "result_nonce_other_key": "result",
    "result_nonce_replayed": "result",
    "gpu_cpu_only": "gpu",
    "tcb_posture_current": "tcb_posture",
    "gpu_count": "gpu",
    "gpu_hwmodel": "gpu",
}


@pytest.mark.parametrize("case", sorted(CASES))
def test_each_broken_verification_sends_nothing(world, case, monkeypatch):
    change, over = CASES[case]
    if change is not None:
        change(world)
    if case == "signer_debug":
        original = World.evidence

        def debug(self):
            doc = json.loads(original(self))
            doc["report"] = b64(report(self.evidence_measurement, se.binding_for_jwk(self.jwk), policy=0x30000 | (1 << 19)))
            return json.dumps(doc).encode()

        monkeypatch.setattr(World, "evidence", debug)
    status, _, body = proxy(world, **over).forward(*chat())
    assert status == 502
    assert json.loads(body)["error"]["code"] == RULE.get(case, case)
    nothing_sent(world)


def test_the_genuine_amd_check_refuses_evidence_nobody_signed(world, monkeypatch):
    monkeypatch.undo()  # the real verify_snp_report
    status, _, body = proxy(world).forward(*chat())
    assert status == 502 and json.loads(body)["error"]["code"] == "signer"
    nothing_sent(world)


def test_a_gateway_failure_forgets_the_key(world):
    p = proxy(world)
    assert p.forward(*chat())[0] == 200
    world.hpke_private = (int.from_bytes(world.hpke_private, "big") ^ 1).to_bytes(32, "big")  # its answer will not open
    world.key_problem_once = False
    status, _, _ = p.forward(*chat())
    assert status == 502 and p._key is None


def test_an_answer_that_is_not_an_encapsulated_response_is_refused(world):
    world.ohttp_ctype = "application/json"
    status, _, body = proxy(world).forward(*chat())
    assert status == 502 and json.loads(body)["error"]["code"] == "gateway"


# ── refused locally, before any verification ────────────────────────────────


def stream_chat() -> tuple[str, str, dict, bytes]:
    method, path, headers, _ = chat()
    body = json.dumps({"model": "m", "stream": True, "messages": [{"role": "user", "content": PROMPT}]}).encode()
    return method, path, headers, body


def read_stream(answer) -> list[bytes]:
    assert isinstance(answer, ci_proxy.Streamed), answer
    return [e for e in answer.events if e]


# ── streams ────────────────────────────────────────────────────────────────


def test_a_stream_is_verified_sent_and_relayed_event_by_event(world):
    answer = proxy(world).forward(*stream_chat())
    assert (answer.status, answer.content_type) == (200, "text/event-stream")
    assert read_stream(answer) == STREAM_EVENTS
    (inner,) = world.inner
    assert json.loads(inner.content)["stream"] is True
    paths = [r[1] for r in world.records]
    assert paths.index("/ci/v1/attestation") < paths.index("/ci/v1/ohttp")


def test_a_stream_cut_upstream_hands_on_the_gateways_error_event(world):
    world.stream_mode = "cut"
    events = read_stream(proxy(world).forward(*stream_chat()))
    assert events == [*STREAM_EVENTS, STREAM_CUT]


@pytest.mark.parametrize(
    "mode,code",
    [("truncated", "stream_truncated"), ("swapped", "stream_refused"), ("tampered", "stream_refused")],
)
def test_a_stream_truncated_reordered_or_altered_ends_with_an_error_event(world, mode, code):
    world.stream_mode = mode
    logs: list[str] = []
    events = read_stream(proxy(world, logs).forward(*stream_chat()))
    last = events[-1]
    assert last.startswith(b"event: error\ndata: "), last
    assert json.loads(last.split(b"data: ", 1)[1])["error"]["code"] == code
    # Nothing after the refusal, and no chunk out of place handed on.
    assert events[:-1] == STREAM_EVENTS[: len(events) - 1]
    if mode == "truncated":
        assert events[:-1] == STREAM_EVENTS, "what came before the cut is handed on"
    assert all(PROMPT not in line for line in logs)


def test_a_stream_closed_inside_the_http_chunking_is_never_a_clean_end(world):
    """A security analysis found: the gateway streams over HTTP/1.1
    chunked transfer, and a connection closed before its last chunk raises
    http.client.IncompleteRead, an HTTPException that no handler caught: the
    handler died and the application read 200, the events so far, then a
    clean close."""
    world.stream_mode = "cut-in-http-chunk"
    events = read_stream(proxy(world).forward(*stream_chat()))
    assert events[:-1] == STREAM_EVENTS, "what came before the cut is handed on"
    assert events[-1].startswith(b"event: error\ndata: "), events[-1]
    assert json.loads(events[-1].split(b"data: ", 1)[1])["error"]["code"] == "stream_truncated"
    # The sealed final chunk decides, not the HTTP framing: with it, whole.
    world.stream_mode = "whole-without-http-end"
    assert read_stream(proxy(world).forward(*stream_chat())) == STREAM_EVENTS


def test_a_refusal_before_the_first_chunk_comes_back_whole(world):
    world.stream_mode = "refused"
    status, ctype, body = proxy(world).forward(*stream_chat())
    assert (status, ctype) == (401, "application/json")
    assert json.loads(body)["error"]["code"] == "api_key_refused"


def test_embeddings_asking_a_stream_are_not_streamed(world):
    method, _, headers, _ = chat()
    body = json.dumps({"model": "m", "stream": True, "input": "x"}).encode()
    p = proxy(world)
    p._seal_and_exchange = lambda *_a: (_ for _ in ()).throw(AssertionError("streamed"))  # noqa: SLF001
    status, _, _ = p.forward("POST", "/v1/embeddings", headers, body)
    assert status == 200


def test_the_proxys_http_server_writes_the_events_then_closes(world):
    import urllib.request

    p = proxy(world)
    server = ci_proxy.serve(p, "127.0.0.1", 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        method, path, headers, body = stream_chat()
        req = urllib.request.Request(f"http://127.0.0.1:{server.server_address[1]}{path}", data=body, method=method, headers=headers)
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - a loopback test server
            assert resp.headers["Content-Type"] == "text/event-stream"
            assert resp.read() == b"".join(STREAM_EVENTS)
        world.stream_mode = "truncated"
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            got = resp.read()
        assert got.startswith(b"".join(STREAM_EVENTS)) and b"event: error" in got and b"stream_truncated" in got
        world.stream_mode = "cut-in-http-chunk"
        with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
            got = resp.read()
        assert got.startswith(b"".join(STREAM_EVENTS)) and b"event: error" in got and b"stream_truncated" in got
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("method,path", [("POST", "/v1/files"), ("GET", "/v1/chat/completions"), ("DELETE", "/v1/models")])
def test_a_route_not_relayed_is_404_here(world, method, path):
    status, _, _ = proxy(world).forward(method, path, {}, b"{}")
    assert status == 404 and world.records == []


def test_the_policy_requires_every_pin():
    base = dict(
        issuer="https://cp.invalid/api",
        audience="a",
        decision_plane_measurements=[DP],
        image_measurements=[IMAGE],
        tee_types=["SEV_SNP"],
        tcb_statuses=["UpToDate"],
    )
    ci_proxy.ProxyPolicy.of(**base)
    for key, bad in [
        ("decision_plane_measurements", []),
        ("decision_plane_measurements", ["ab" * 32]),
        ("image_measurements", []),
        ("image_measurements", ["zz" * 48]),
        ("tee_types", []),
        ("tcb_statuses", []),
        ("audience", ""),
    ]:
        with pytest.raises(ValueError):
            ci_proxy.ProxyPolicy.of(**dict(base, **{key: bad}))
    with pytest.raises(ValueError):
        ci_proxy.ProxyPolicy.of(**base, gpu_count=0)


def test_the_proxy_listens_on_loopback_only(world):
    with pytest.raises(ValueError):
        ci_proxy.serve(proxy(world), "0.0.0.0", 0)


# ── the HTTP server and the official OpenAI client ──────────────────────────


@pytest.fixture
def served(world):
    p = proxy(world)
    srv = ci_proxy.serve(p, "127.0.0.1", 0)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()
    srv.server_close()


def test_the_server_relays_a_chat_completion(world, served):
    import urllib.request

    method, path, headers, body = chat()
    req = urllib.request.Request(served + path, data=body, method=method, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        assert resp.status == 200
        assert json.loads(resp.read())["object"] == "chat.completion"


def test_the_official_openai_client_changes_only_its_base_url(world, served):
    openai = pytest.importorskip("openai")
    client = openai.OpenAI(base_url=served + "/v1", api_key="sk-test")
    answer = client.chat.completions.create(model="small-model", messages=[{"role": "user", "content": PROMPT}])
    assert answer.choices[0].message.content == f"heard {len(PROMPT)} characters"
    assert [m.id for m in client.models.list()] == ["small-model"]
    assert all(PROMPT.encode() not in r[2] for r in world.records)


def test_the_command_line_refuses_a_missing_pin(capsys):
    with pytest.raises(SystemExit):
        ci_proxy.main(["--gateway", "https://g.invalid", "--issuer", "https://cp.invalid/api", "--audience", "a"])
    with pytest.raises(SystemExit):
        ci_proxy.main(
            [
                "--gateway", "https://g.invalid", "--issuer", "https://cp.invalid/api", "--audience", "a",
                "--decision-plane-measurement", "ab", "--image-measurement", IMAGE,
                "--tee-type", "SEV_SNP", "--tcb-status", "UpToDate", "--check",
            ]
        )
    assert "decision-plane measurement" in capsys.readouterr().err


# ── release statements: the pins named by a signed statement ────────────────


def _statement_dir(tmp_path, key, dp=DP, image=IMAGE) -> str:
    from occam import release_statement as rs

    release = rs.Release(
        decision_plane_measurement=dp,
        commit="ab" * 20,
        released_at="2026-10-22T00:00:00Z",
        images=(rs.Image(image_id="0123456789ab", measurement=image, root_hash="cd" * 32),),
    )
    (tmp_path / "release.dsse.json").write_text(rs.envelope_text(rs.sign(release, key)), encoding="utf-8")
    return str(tmp_path)


def test_a_release_statement_names_the_pins(world, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    p = proxy(
        world,
        decision_plane_measurements=[],
        image_measurements=[],
        release_statements=_statement_dir(tmp_path, key),
        release_keys=[key.public_key()],
    )
    status, _, _ = p.forward(*chat())
    assert status == 200


def test_a_statement_under_another_key_widens_nothing(world, tmp_path):
    key, other = ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP256R1())
    logs: list[str] = []
    p = proxy(
        world,
        logs,
        decision_plane_measurements=[],
        image_measurements=[],
        release_statements=_statement_dir(tmp_path, other),
        release_keys=[key.public_key()],
    )
    status, _, body = p.forward(*chat())
    assert status == 502 and json.loads(body)["error"]["code"] == "pins"
    assert any("refused" in line for line in logs)
    nothing_sent(world)
    assert world.records == []


def test_a_statement_naming_another_decision_plane_does_not_vouch_for_this_one(world, tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    p = proxy(
        world,
        decision_plane_measurements=[],
        image_measurements=[IMAGE],
        release_statements=_statement_dir(tmp_path, key, dp="12" * 48),
        release_keys=[key.public_key()],
    )
    status, _, body = p.forward(*chat())
    assert status == 502 and json.loads(body)["error"]["code"] == "signer"
    nothing_sent(world)


def test_statements_and_keys_go_together():
    base = dict(
        issuer="https://cp.invalid/api", audience="a", decision_plane_measurements=[DP],
        image_measurements=[IMAGE], tee_types=["SEV_SNP"], tcb_statuses=["UpToDate"],
    )
    with pytest.raises(ValueError):
        ci_proxy.ProxyPolicy.of(**base, release_statements="somewhere")
    with pytest.raises(ValueError):
        ci_proxy.ProxyPolicy.of(**base, release_keys=[ec.generate_private_key(ec.SECP256R1()).public_key()])


def test_the_entry_point_and_the_extra_are_declared():
    import tomllib

    doc = tomllib.loads((Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8"))
    assert doc["project"]["scripts"]["occam-ci-proxy"] == "occam.ci_proxy:main"
    # HPKE is the SDK's own over cryptography (occam.hpke_mlkem1024p384); the
    # extra stays, empty, so that `pip install 'ovhcloud-occam[ci]'` still works.
    assert doc["project"]["optional-dependencies"]["ci"] == []
    assert doc["project"]["dependencies"] == ["cryptography>=50.0.1"]


def test_the_fixture_is_the_service_shape():
    claims = json.loads(FIXTURE["payload"])
    assert claims["nonce"] == claims["eat_nonce"]
    assert claims["cpu_claims"]["tee"] == "SEV_SNP" and len(claims["gpu_claims"]) == 2
    assert copy.deepcopy(claims)["eat_profile"].endswith("/eat/profile/v3")


@pytest.mark.parametrize("content", [None, b"not a certificate\n"])
def test_the_command_line_names_a_bad_ca_cert_without_a_traceback(tmp_path, capsys, content):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mlkem")
    ca = tmp_path / "ca.pem"
    if content is not None:
        ca.write_bytes(content)
    with pytest.raises(SystemExit) as exc:
        ci_proxy.main(
            [
                "--gateway", "https://g.invalid", "--issuer", "https://cp.invalid/api", "--audience", "a",
                "--decision-plane-measurement", DP, "--image-measurement", IMAGE,
                "--tee-type", "SEV_SNP", "--tcb-status", "UpToDate", "--ca-cert", str(ca), "--check",
            ]
        )
    assert exc.value.code == 2
    assert f"--ca-cert {ca}: not a readable PEM CA certificate" in capsys.readouterr().err
