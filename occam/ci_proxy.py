"""``occam-ci-proxy``: an OpenAI-compatible API on 127.0.0.1 that verifies the inference VM before any byte of a request leaves.

Confidential inference: prompts
and responses are encrypted end to end (Oblivious HTTP, RFC 9458) to an HPKE
key born in the gateway of an attested cVM or TD. This proxy is the client's
end. An application that speaks the OpenAI API changes its ``base_url`` to
``http://127.0.0.1:<port>/v1`` and nothing else.

# Verify, then send

For each key it encrypts to, and before the first byte of any request is
sent to the gateway, the proxy:

1. fetches the gateway's key configurations (:mod:`occam.ci_wire`) and keeps
   one that offers the one accepted suite, MLKEM1024-P384 (ML-KEM-1024 and
   P-384, a hybrid post-quantum KEM), HKDF-SHA384, AES-256-GCM, whose
   ``not_after`` is ahead; a configuration of any other KEM (X-Wing, the
   suite of earlier releases, among them) is passed over, never used;
2. draws a fresh client nonce (:func:`occam.relying_party_nonce.new`) and
   asks the gateway for an attestation result over that key;
3. verifies the key that signed the result with the decision plane's signer
   evidence (:func:`occam.signer_evidence.verify_signer_evidence`: AMD's
   chain, the report, its policy, the decision-plane measurement you pin,
   the key's binding and ``kid``), and then the result with
   :func:`occam.verify.verify` under **that key alone**, never the JWKS:
   ``iss``, ``aud``, ``exp``, and the nonce, which is
   :func:`occam.inference_binding.ci_key_nonce` recomputed over the key
   configuration as fetched, its ``not_after`` and the client nonce,
   checked in ``nonce`` and in ``eat_nonce``;
4. requires the result recent (``iat`` within ``max_result_age``, 120 s),
   its ``tee_type`` among yours, its measurement among
   the image measurements you pin, by value or named by a signed release
   statement (:mod:`occam.release_statement`, read again at every
   verification, as the decision-plane measurements are), its
   ``tcb_status`` among yours,
   ``policy_result`` ``pass``, its ``policy_id`` when you pin one, and in GPU
   mode :func:`occam.verify.require_gpu` (a composite type, profile v3, the
   GPUs NRAS accepted, at least your count);
5. asks the issuer whether the result is revoked
   (:func:`occam.verify.check_revocation`); an unknown answer refuses.

Any refusal is :class:`ProxyRefused`, naming its rule; the proxy answers the
application ``502`` with that rule and sends nothing else to the gateway.
Then the request is encoded (RFC 9292), sealed (RFC 9458, :mod:`occam.ohttp`),
posted to ``/ci/v1/ohttp``, and the response opened with the request's own
context. A key is verified again every ``reverify_secs`` (60 s),
at its ``not_after``, after any gateway error, and once, with the request
sent again, when the gateway answers the ``ohttp-key`` problem (nothing was
decrypted then).

# Streams

A request with ``"stream": true`` is sent as any other; the gateway answers
the inference server's server-sent events as a chunked response
(``draft-ietf-ohai-chunked-ohttp-05``, :class:`occam.ohttp.ChunkedResponseReader`).
The proxy reads its first chunk (the Binary HTTP head: status and content
type), answers the application with them, then writes each chunk's events as
it opens, unchanged. A chunk that does not open (altered, out of order, or
another response's) or a stream that ends before its final chunk (cut by the
ingress or anyone in between) ends the application's stream with one
``event: error`` (``stream_refused``, ``stream_truncated``) and the
connection closed: never read as a complete answer. A refusal the gateway
gives before its first chunk comes back whole, as for any request.

# What it does not do

- Prove that the gateway's private key never left the VM: the binding proves
  that a VM of the pinned measurement asked, now, for a verdict over this
  key; the rest rests on the gateway's measured code.
- Hide the client's address from the operator.

The wire it assumes is :mod:`occam.ci_wire`'s.
"""

from __future__ import annotations

import argparse
import base64
import json
import ssl
import sys
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

from . import _cli, inference_binding, ohttp, relying_party_nonce, release_statement
from .ci_wire import GatewayClient, GatewayError, GatewayKey, KeyRefused
from .errors import OccamError, RevocationCheckFailed, VerificationError
from .signer_evidence import fetch_signer_evidence, verify_signer_evidence
from . import tcb_posture
from .verify import (AttestationResult, PolicyNotPassed, VerifyOptions, check_revocation, parse_snp_tcb_floor,
                     require_gpu, require_tcb_posture, verify)

__all__ = [
    "ROUTES",
    "Streamed",
    "ProxyPolicy",
    "ProxyRefused",
    "Proxy",
    "VerifiedKey",
    "main",
    "serve",
    "verify_gateway_key",
]

#: The OpenAI routes this proxy relays; any other is 404 here.
ROUTES = {
    ("GET", "/v1/models"),
    ("POST", "/v1/chat/completions"),
    ("POST", "/v1/completions"),
    ("POST", "/v1/embeddings"),
}

#: The headers handed on inside the envelope; every other is dropped.
_FORWARDED = ("content-type", "authorization", "accept")
#: The largest request body read from the application.
_MAX_BODY = 16 << 20

_LOOPBACK = ("127.0.0.1", "::1")


def _advisories_text(result: AttestationResult) -> str:
    """``AMD-SB-3059 behind (snp>=8)``, ...: what ``--show-advisories`` logs."""
    try:
        items = tcb_posture.list_advisories(result)
    except ValueError as exc:
        return f"unreadable ({exc})"
    return ", ".join(f"{a.id} {a.status}" + (f" ({tcb_posture.missing_text(a.missing)})" if a.missing else "")
                     + (f" [the claim says {a.claim_status}]" if a.disagrees else "") for a in items) or "none"


class ProxyRefused(OccamError):
    """A verification that did not hold: nothing was sent to the gateway.

    ``rule`` names it: ``key_config``, ``key_suite``, ``key_expired``,
    ``binding``, ``gateway``, ``signer``, ``result``, ``eat_nonce``,
    ``stale``, ``tee_type``, ``measurement``, ``tcb_status``,
    ``tcb_posture``, ``policy_result``, ``policy_id``, ``gpu``, ``revoked``,
    ``revocation_unknown``, ``pins`` (no measurement pinned by value or named
    by a valid release statement).
    """

    def __init__(self, rule: str, message: str) -> None:
        self.rule = rule
        super().__init__(f"{rule}: {message}")


def _hex_set(values, lengths: tuple[int, ...], what: str, *, may_be_empty: bool = False) -> frozenset[str]:
    out = set()
    for v in values:
        if not isinstance(v, str):
            raise ValueError(f"{what} is hex text, not {type(v).__name__}")
        low = v.lower()
        if len(low) not in lengths or any(c not in "0123456789abcdef" for c in low):
            raise ValueError(f"{what} {v!r} is not {' or '.join(map(str, lengths))} hex characters")
        out.add(low)
    if not out and not may_be_empty:
        raise ValueError(f"no {what}: pin at least one, or name it by a release statement")
    return frozenset(out)


@dataclass(frozen=True)
class ProxyPolicy:
    """What the proxy requires, every value yours; nothing defaults to acceptance.

    :param issuer: the control plane's issuer, ``https://<domain>/api``.
    :param audience: the audience its results name (its discovery document's
        ``audience``).
    :param decision_plane_measurements: the 48-byte measurements (96 hex) of
        the decision-plane builds whose signing keys you accept.
    :param image_measurements: the inference image's measurements (96 hex,
        or 64 for a 32-byte value), compared whole.
    :param tee_types: the ``tee_type`` values you accept.
    :param tcb_statuses: the ``tcb_status`` values you accept (``UpToDate``;
        ``NotPublished`` for SEV-SNP, whose manufacturer publishes none).
    :param gpu_count: GPU mode: the fewest GPUs NRAS must have accepted
        (:func:`occam.verify.require_gpu`); ``None`` for a CPU VM.
    :param gpu_hwmodels: the chip names you accept in GPU mode, or ``None``.
    :param policy_id: the policy the result must name, or ``None``.
    :param max_result_age: the oldest ``iat`` accepted, in seconds.
    :param release_statements: a file, or a directory of ``*.dsse.json``, of
        signed release statements (:mod:`occam.release_statement`),
        read again at every verification: the decision-plane measurement and
        the image measurements each valid statement names are accepted as
        well as those pinned by value, so that a new deployment with its
        statement needs no new pin. ``None``: by value only.
    :param release_keys: the pinned release keys (P-256 public keys) the
        statements must verify under; required with ``release_statements``.
    :param refuse_advisories: security bulletins the inference VM's platform
        must meet (``AMD-SB-3059`` for instance), by
        :func:`occam.verify.require_tcb_posture`.
    :param require_posture: ``current`` to accept only a platform current on
        every bulletin of the baseline, or ``None``.
    :param show_advisories: name each accepted key's advisories in the log.
    """

    issuer: str
    audience: str
    decision_plane_measurements: frozenset[str]
    image_measurements: frozenset[str]
    tee_types: frozenset[str]
    tcb_statuses: frozenset[str]
    gpu_count: int | None = None
    gpu_hwmodels: frozenset[str] | None = None
    policy_id: str | None = None
    max_result_age: int = 120
    release_statements: str | None = None
    release_keys: tuple = ()
    #: The decision plane's own SEV-SNP TCB floor,
    #: ``bl,tee,snp,ucode[,fmc]``, or None.
    dp_snp_tcb_floor: str | None = None
    #: The platform's posture against the security bulletins.
    refuse_advisories: frozenset[str] = frozenset()
    require_posture: str | None = None
    show_advisories: bool = False

    def pins(self, log: Callable[[str], None] | None = None) -> tuple[frozenset[str], frozenset[str]]:
        """``(decision-plane measurements, image measurements)`` in force now.

        Those pinned by value, and those each statement at
        ``release_statements`` names once verified under ``release_keys``; a
        statement refused widens nothing (its reason logged), and a path that
        cannot be read refuses (``ProxyRefused`` ``pins``).
        """
        dp, images = set(self.decision_plane_measurements), set(self.image_measurements)
        if self.release_statements is not None:
            try:
                accepted, refused = release_statement.read_statements(self.release_statements, self.release_keys)
            except (OSError, ValueError) as exc:
                raise ProxyRefused("pins", f"the release statements cannot be read: {exc}") from exc
            for path, reason in refused:
                if log is not None:
                    log(f"occam-ci-proxy: release statement {path} refused: {reason}")
            # A retired measurement is accepted from no statement.
            retired = release_statement.retired_measurements(r for _p, r in accepted)
            for _path, release in accepted:
                if release.decision_plane_measurement in retired:
                    continue
                dp.add(release.decision_plane_measurement.lower())
                images.update(im.measurement.lower() for im in release.images)
        if not dp or not images:
            raise ProxyRefused(
                "pins",
                "no decision-plane or no image measurement pinned by value or named by a valid release statement",
            )
        return frozenset(dp), frozenset(images)

    @classmethod
    def of(
        cls,
        *,
        issuer: str,
        audience: str,
        decision_plane_measurements,
        image_measurements,
        tee_types,
        tcb_statuses,
        gpu_count: int | None = None,
        gpu_hwmodels=None,
        policy_id: str | None = None,
        max_result_age: int = 120,
        release_statements: str | None = None,
        release_keys=(),
        dp_snp_tcb_floor: str | None = None,
        refuse_advisories=(),
        require_posture: str | None = None,
        show_advisories: bool = False,
    ) -> "ProxyPolicy":
        """A policy whose every value was checked; raises ``ValueError`` naming the first that is not."""
        keys = tuple(release_keys)
        if (release_statements is None) != (not keys):
            raise ValueError("release statements and release keys go together: the key verifies the statements")
        by_statement = release_statements is not None
        if not isinstance(issuer, str) or not issuer:
            raise ValueError("issuer is the control plane's https://<domain>/api")
        if not isinstance(audience, str) or not audience:
            raise ValueError("audience is required: the one the control plane's results name")
        tee = frozenset(tee_types)
        if not tee:
            raise ValueError("no tee_type: name the ones you accept")
        tcb = frozenset(tcb_statuses)
        if not tcb:
            raise ValueError("no tcb_status: name the ones you accept")
        if gpu_count is not None:
            if isinstance(gpu_count, bool) or not isinstance(gpu_count, int) or gpu_count < 1:
                raise ValueError(f"gpu_count is at least 1, not {gpu_count!r}")
        if dp_snp_tcb_floor is not None:
            parse_snp_tcb_floor(dp_snp_tcb_floor)  # ValueError naming the floor
        refuse = frozenset(refuse_advisories or ())
        for aid in refuse:
            if not isinstance(aid, str) or not tcb_posture._ID.fullmatch(aid):
                raise ValueError(f"refuse_advisories: {aid!r} is not an advisory identifier (AMD-SB-3059 for instance)")
        if require_posture not in (None, "current"):
            raise ValueError(f"require_posture is current or None, not {require_posture!r}")
        if isinstance(max_result_age, bool) or not isinstance(max_result_age, int) or max_result_age < 1:
            raise ValueError(f"max_result_age is a positive number of seconds, not {max_result_age!r}")
        return cls(
            issuer=issuer,
            audience=audience,
            decision_plane_measurements=_hex_set(
                decision_plane_measurements, (96,), "decision-plane measurement", may_be_empty=by_statement
            ),
            image_measurements=_hex_set(image_measurements, (96, 64), "image measurement", may_be_empty=by_statement),
            tee_types=tee,
            tcb_statuses=tcb,
            gpu_count=gpu_count,
            gpu_hwmodels=None if gpu_hwmodels is None else frozenset(gpu_hwmodels),
            policy_id=policy_id,
            max_result_age=max_result_age,
            release_statements=release_statements,
            release_keys=keys,
            dp_snp_tcb_floor=dp_snp_tcb_floor,
            refuse_advisories=refuse,
            require_posture=require_posture,
            show_advisories=bool(show_advisories),
        )


@dataclass(frozen=True)
class VerifiedKey:
    """A gateway key whose attestation held, and when."""

    key_id: int
    config: ohttp.KeyConfig
    not_after: int
    result: AttestationResult
    signer_kid: str
    verified_at: int


def _header_kid(token: str) -> str:
    try:
        header_b64 = token.split(".")[0]
        header = json.loads(base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4)))
    except Exception as exc:  # noqa: BLE001 - any decoding failure is the same refusal
        raise ProxyRefused("result", "the attestation result's header does not decode") from exc
    kid = header.get("kid") if isinstance(header, dict) else None
    if not isinstance(kid, str) or not kid:
        raise ProxyRefused("signer", "the attestation result names no kid: no signer evidence to ask for")
    return kid


def _choose_key(keys: list[GatewayKey], now: int) -> tuple[GatewayKey, ohttp.KeyConfig]:
    """The latest-expiring key in the accepted suite, still valid."""
    kem, kdf, aead = ohttp.SUITE
    best, why = None, "key_config"
    for k in keys:
        if len(k.key_config) >= 3 and int.from_bytes(k.key_config[1:3], "big") != kem:
            # A KEM other than MLKEM1024-P384, X-Wing and DHKEM(P-256) among
            # them: no weaker suite to fall back to.
            why = "key_suite" if why == "key_config" else why
            continue
        try:
            config = ohttp.parse_key_config(k.key_config)
        except ohttp.OhttpError:
            continue
        if config.key_id != k.key_id:
            continue
        if config.kem_id != kem or (kdf, aead) not in config.suites:
            why = "key_suite" if why == "key_config" else why
            continue
        if k.not_after <= now:
            why = "key_expired"
            continue
        if best is None or k.not_after > best[0].not_after:
            best = (k, config)
    if best is None:
        text = {
            "key_config": "no key configuration of the gateway reads, under its own key_id",
            "key_suite": "no key configuration offers MLKEM1024-P384, HKDF-SHA384, AES-256-GCM",
            "key_expired": "every key configuration in the accepted suite is past its not_after",
        }[why]
        raise ProxyRefused(why, text)
    return best


def verify_gateway_key(
    gateway: GatewayClient,
    policy: ProxyPolicy,
    *,
    now: int | None = None,
    allow_http: bool = False,
    context: ssl.SSLContext | None = None,
    log: Callable[[str], None] | None = None,
) -> VerifiedKey:
    """Fetch, attest and verify one gateway key; nothing of a request is sent.

    :raises ProxyRefused: the first rule that does not hold.
    """
    now = int(time.time()) if now is None else now
    dp_pins, image_pins = policy.pins(log)
    try:
        keys = gateway.keys()
    except GatewayError as exc:
        raise ProxyRefused("gateway", str(exc)) from exc
    chosen, config = _choose_key(keys, now)

    client_nonce = relying_party_nonce.new()
    try:
        expected = inference_binding.eat_nonce(
            inference_binding.ci_key_nonce(config.raw, not_after=chosen.not_after, client_nonce=client_nonce)
        )
    except (inference_binding.BindingRefused, ValueError) as exc:
        raise ProxyRefused("binding", str(exc)) from exc

    try:
        token = gateway.attestation(chosen.key_id, client_nonce)
    except GatewayError as exc:
        raise ProxyRefused("gateway", str(exc)) from exc

    kid = _header_kid(token)
    try:
        evidence = fetch_signer_evidence(policy.issuer, kid, allow_http=allow_http, context=context)
        signer = verify_signer_evidence(
            evidence, trusted_measurements=dp_pins, expected_kid=kid, snp_tcb_floor=policy.dp_snp_tcb_floor
        )
    except (VerificationError, OSError, ValueError) as exc:
        raise ProxyRefused("signer", f"the decision plane's signer evidence does not hold: {exc}") from exc

    # The key the evidence vouches for, and that key alone.
    jwks = json.dumps({"keys": [signer.jwk]}).encode()
    options = VerifyOptions(issuer=policy.issuer, audience=policy.audience, expected_nonce=expected)
    try:
        result = verify(token, jwks, options, now=now)
    except PolicyNotPassed as exc:
        # verify refuses a result that is not a pass; its own refusal code.
        raise ProxyRefused("policy_result", str(exc)) from exc
    except VerificationError as exc:
        raise ProxyRefused("result", str(exc)) from exc

    if result.other.get("eat_nonce") != expected:
        raise ProxyRefused("eat_nonce", "eat_nonce is not the binding of this key configuration and your nonce")
    if now - result.iat > policy.max_result_age:
        raise ProxyRefused("stale", f"the result was issued {now - result.iat} s ago, more than {policy.max_result_age} s")
    if result.tee_type not in policy.tee_types:
        raise ProxyRefused("tee_type", f"tee_type is {result.tee_type!r}, none of those you accept")
    if not isinstance(result.measurement, str) or result.measurement.lower() not in image_pins:
        raise ProxyRefused("measurement", f"the measurement {result.measurement!r} is none of the image's you pinned")
    if result.tcb_status not in policy.tcb_statuses:
        raise ProxyRefused("tcb_status", f"tcb_status is {result.tcb_status!r}, none of those you accept")
    if policy.refuse_advisories or policy.require_posture:
        try:
            require_tcb_posture(result, current=policy.require_posture == "current",
                                advisories=sorted(policy.refuse_advisories))
        except (VerificationError, ValueError) as exc:
            raise ProxyRefused("tcb_posture", str(exc)) from exc
    if policy.policy_id is not None and result.policy_id != policy.policy_id:
        raise ProxyRefused("policy_id", f"policy_id is {result.policy_id!r}, not the one you pinned")
    if policy.gpu_count is not None:
        try:
            require_gpu(result, min_count=policy.gpu_count, hwmodels=policy.gpu_hwmodels)
        except VerificationError as exc:
            raise ProxyRefused("gpu", str(exc)) from exc
    try:
        status = check_revocation(result, allow_http=allow_http, context=context)
    except (RevocationCheckFailed, VerificationError, ValueError) as exc:
        raise ProxyRefused("revocation_unknown", str(exc)) from exc
    if status.revoked:
        raise ProxyRefused("revoked", f"the result was revoked ({status.reason})")

    return VerifiedKey(
        key_id=chosen.key_id,
        config=config,
        not_after=chosen.not_after,
        result=result,
        signer_kid=signer.kid,
        verified_at=now,
    )


def _error(status: int, code: str, message: str) -> tuple[int, str, bytes]:
    body = {"error": {"message": message, "type": "occam_ci_proxy", "code": code}}
    return status, "application/json", json.dumps(body).encode()


def error_event(code: str, message: str) -> bytes:
    """One server-sent event ending an application's stream: ``event: error``."""
    body = {"error": {"message": message, "type": "occam_ci_proxy", "code": code}}
    return b"event: error\ndata: " + json.dumps(body).encode() + b"\n\n"


@dataclass
class Streamed:
    """A streamed answer: the head's status and content type, and its events.

    :attr:`events` yields the plaintext of each chunk as it opens; it ends
    with an :func:`error_event` (and nothing more) when the stream is
    truncated or a chunk is refused.
    """

    status: int
    content_type: str
    events: object


class Proxy:
    """The verifying relay, independent of any HTTP server (tests drive it directly)."""

    def __init__(
        self,
        gateway: GatewayClient,
        policy: ProxyPolicy,
        *,
        clock: Callable[[], float] = time.time,
        allow_http: bool = False,
        context: ssl.SSLContext | None = None,
        reverify_secs: int = 60,
        log: Callable[[str], None] | None = None,
    ) -> None:
        self.gateway = gateway
        self.policy = policy
        self.clock = clock
        self.allow_http = allow_http
        self.context = context
        self.reverify_secs = reverify_secs
        self.log = log or (lambda line: print(line, file=sys.stderr, flush=True))
        self._key: VerifiedKey | None = None
        self._lock = threading.Lock()

    def _now(self) -> int:
        return int(self.clock())

    def current_key(self, *, fresh: bool = False) -> VerifiedKey:
        """The key to seal to, verified again when due. :raises ProxyRefused:"""
        with self._lock:
            now = self._now()
            key = self._key
            if fresh or key is None or now >= key.not_after or now - key.verified_at >= self.reverify_secs:
                self._key = None
                key = verify_gateway_key(
                    self.gateway, self.policy, now=now, allow_http=self.allow_http, context=self.context,
                    log=self.log,
                )
                self._key = key
                r = key.result
                gpus = len(r.gpu_claims or [])
                self.log(
                    f"occam-ci-proxy: key {key.key_id} accepted: tee_type {r.tee_type}, "
                    f"measurement {r.measurement}, tcb {r.tcb_status}, gpus {gpus}, "
                    f"signer {key.signer_kid}, enclave {r.sub}, not_after {key.not_after}"
                    + (f", advisories {_advisories_text(r)}" if self.policy.show_advisories else "")
                )
            return key

    def forget_key(self) -> None:
        with self._lock:
            self._key = None

    def _seal_and_send(self, key: VerifiedKey, inner: bytes) -> ohttp.BinaryResponse:
        kem, kdf, aead = ohttp.SUITE
        enc_request, ctx = ohttp.encapsulate_request(key.config, inner, kdf_id=kdf, aead_id=aead)
        enc_response = self.gateway.ohttp(enc_request)
        return ohttp.decode_response(ctx.open(enc_response))

    def _seal_and_exchange(self, key: VerifiedKey, inner: bytes):
        """A whole :class:`ohttp.BinaryResponse`, or a :class:`Streamed`."""
        kem, kdf, aead = ohttp.SUITE
        enc_request, ctx = ohttp.encapsulate_request(key.config, inner, kdf_id=kdf, aead_id=aead)
        answer = self.gateway.ohttp_exchange(enc_request)
        if not answer.chunked:
            return ohttp.decode_response(ctx.open(answer.body))
        reader = ctx.chunked_reader()
        pieces = answer.pieces()
        try:
            head = None
            while head is None:
                try:
                    data = next(pieces)
                except StopIteration:
                    raise ohttp.StreamTruncated("the chunked response ended before its head") from None
                opened = reader.feed(data, limit=1)
                if opened:
                    head = opened[0]
            response = ohttp.decode_response(head)
        except Exception:
            answer.close()
            raise
        ctype = response.header("content-type") or "text/event-stream"
        return Streamed(response.status, ctype, self._events(reader, pieces))

    def _events(self, reader: "ohttp.ChunkedResponseReader", pieces):
        try:
            # The chunks that came with the head first, then the rest.
            yield from reader.feed(b"")
            for data in pieces:
                yield from reader.feed(data)
            last = reader.close()
        except ohttp.StreamTruncated as exc:
            self.log(f"occam-ci-proxy: a stream truncated after {reader.chunks} chunks")
            yield error_event("stream_truncated", str(exc))
            return
        except (ohttp.OhttpError, GatewayError) as exc:
            self.log(f"occam-ci-proxy: a stream refused after {reader.chunks} chunks")
            self.forget_key()
            yield error_event("stream_refused", str(exc))
            return
        if last:
            yield last

    def forward(self, method: str, path: str, headers: dict[str, str], body: bytes):
        """``(status, content type, body)`` for the application's request, or a
        :class:`Streamed` for a stream the gateway streamed."""
        route = path.split("?", 1)[0]
        if (method, route) not in ROUTES:
            return _error(404, "route_not_relayed", f"{method} {route} is not one of the routes this proxy relays")
        if method == "POST":
            try:
                doc = json.loads(body)
            except ValueError:
                return _error(400, "body_not_json", "the request body is not JSON")
            stream = isinstance(doc, dict) and doc.get("stream") is True and route != "/v1/embeddings"
        else:
            stream = False
        lowered = {k.lower(): v for k, v in headers.items()}
        fields = [(n, lowered[n]) for n in _FORWARDED if n in lowered]
        inner = ohttp.encode_request(method, "https", "", path, fields, body if method == "POST" else b"")

        for attempt in (0, 1):
            try:
                key = self.current_key(fresh=attempt == 1)
            except ProxyRefused as exc:
                self.log(f"occam-ci-proxy: refused, nothing sent: {exc}")
                return _error(502, exc.rule, str(exc))
            try:
                response = self._seal_and_exchange(key, inner) if stream else self._seal_and_send(key, inner)
            except KeyRefused:
                self.forget_key()
                if attempt == 0:
                    continue
                return _error(502, "gateway", "the gateway refused a key just verified")
            except (GatewayError, ohttp.OhttpError) as exc:
                self.forget_key()
                return _error(502, "gateway", str(exc))
            if isinstance(response, Streamed):
                return response
            ctype = response.header("content-type") or "application/json"
            return response.status, ctype, response.content
        raise AssertionError("unreachable")  # pragma: no cover


def _handler(proxy: Proxy):
    class Handler(BaseHTTPRequestHandler):
        server_version = "occam-ci-proxy"
        sys_version = ""

        def log_message(self, *_a):  # no line per request: no content, no path logged
            return

        def _answer(self, status: int, ctype: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _stream(self, streamed: Streamed) -> None:
            # No length: the events are written as they open, and the end of
            # the stream is the connection's close (HTTP/1.0, the server's).
            self.send_response(streamed.status)
            self.send_header("Content-Type", streamed.content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            try:
                for piece in streamed.events:  # type: ignore[attr-defined]
                    if piece:
                        self.wfile.write(piece)
                        self.wfile.flush()
            except OSError:
                return  # the application went away

        def _relay(self, method: str) -> None:
            length = self.headers.get("Content-Length")
            if method == "POST":
                try:
                    n = int(length or "")
                except ValueError:
                    self._answer(*_error(411, "length_required", "a Content-Length is required"))
                    return
                if not 0 <= n <= _MAX_BODY:
                    self._answer(*_error(413, "body_too_large", f"the body is more than {_MAX_BODY} bytes"))
                    return
                body = self.rfile.read(n)
            else:
                body = b""
            answer = proxy.forward(method, self.path, dict(self.headers.items()), body)
            if isinstance(answer, Streamed):
                self._stream(answer)
            else:
                self._answer(*answer)

        def do_GET(self):  # noqa: N802
            self._relay("GET")

        def do_POST(self):  # noqa: N802
            self._relay("POST")

    return Handler


def serve(proxy: Proxy, host: str, port: int) -> ThreadingHTTPServer:
    """The HTTP server on ``host:port``; only a loopback address is accepted."""
    if host not in _LOOPBACK:
        raise ValueError(f"the proxy listens on a loopback address only ({', '.join(_LOOPBACK)}), not {host!r}")
    return ThreadingHTTPServer((host, port), _handler(proxy))


def _listen(text: str) -> tuple[str, int]:
    host, _, port = text.rpartition(":")
    host = host.strip("[]")
    if not port.isdigit():
        raise argparse.ArgumentTypeError(f"{text!r} is not HOST:PORT")
    return host, int(port)


@_cli.interruptible
def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="occam-ci-proxy",
        description="An OpenAI-compatible API on 127.0.0.1 that verifies the confidential inference VM "
        "before any byte of a request is sent to it, then encrypts each request end to end (RFC 9458).",
    )
    p.add_argument("--gateway", required=True,
                   help="the inference gateway's base URL; it must start with https:// (an http:// one is "
                        "refused before anything is sent)")
    p.add_argument("--issuer", required=True, help="the control plane's issuer, https://<domain>/api")
    p.add_argument("--audience", required=True, help="the audience its results name (its discovery document's)")
    p.add_argument("--decision-plane-measurement", action="append", default=[], metavar="HEX96",
                   help="a decision-plane measurement whose signing key you accept (repeatable)")
    p.add_argument("--image-measurement", action="append", default=[], metavar="HEX",
                   help="an inference image measurement you accept (repeatable)")
    p.add_argument("--release-key", action="append", default=[], metavar="FILE",
                   help="a pinned release key, PEM P-256 public (repeatable); with --release-statements")
    p.add_argument("--release-statements", metavar="PATH",
                   help="a signed release statement, or a directory of *.dsse.json, read at every "
                        "verification: the measurements it names are accepted too")
    p.add_argument("--min-dp-snp-tcb", metavar="BL,TEE,SNP,UCODE[,FMC]",
                   help="hold the decision plane's own SEV-SNP evidence to this TCB floor (committed, launch, "
                        "its VCEK's level)")
    p.add_argument("--tee-type", action="append", required=True, help="a tee_type you accept (repeatable)")
    p.add_argument("--tcb-status", action="append", required=True,
                   help="a tcb_status you accept (repeatable): UpToDate; NotPublished for SEV-SNP")
    p.add_argument("--require-gpu", type=int, metavar="N", help="GPU mode: at least N GPUs verified")
    p.add_argument("--gpu-hwmodel", action="append", help="a GPU chip you accept in GPU mode (repeatable)")
    p.add_argument("--policy-id", help="the policy the result must name")
    p.add_argument("--show-advisories", action="store_true",
                   help="log each accepted key's security advisories (the platform's posture against oCCAM's "
                        "bulletin baseline); refuses nothing")
    p.add_argument("--refuse-advisory", action="append", default=[], metavar="ID",
                   help="accept the inference VM only when its platform meets this security bulletin "
                        "(AMD-SB-3059 for instance; repeatable)")
    p.add_argument("--require-posture", choices=["current"],
                   help="current: accept only a platform current on every bulletin of the baseline")
    p.add_argument("--listen", type=_listen, default=("127.0.0.1", 8088), help="loopback HOST:PORT (127.0.0.1:8088)")
    p.add_argument("--ca-cert", help="a CA file for a control plane and gateway under a private CA")
    p.add_argument("--reverify-secs", type=int, default=60, help="verify the key again after this many seconds (60)")
    p.add_argument("--max-result-age", type=int, default=120, help="the oldest result accepted, in seconds (120)")
    p.add_argument("--check", action="store_true", help="verify the gateway's key once, print the verdict, exit")
    args = _cli.finish(p, "occam-ci-proxy").parse_args(argv)

    if args.gpu_hwmodel and args.require_gpu is None:
        p.error("--gpu-hwmodel needs --require-gpu")
    keys = []
    for path in args.release_key:
        try:
            with open(path, "rb") as fh:
                keys.append(release_statement.load_public_key(fh.read()))
        except (OSError, ValueError) as exc:
            p.error(f"--release-key {path}: {exc}")
    try:
        policy = ProxyPolicy.of(
            issuer=args.issuer,
            audience=args.audience,
            decision_plane_measurements=args.decision_plane_measurement,
            image_measurements=args.image_measurement,
            tee_types=args.tee_type,
            tcb_statuses=args.tcb_status,
            gpu_count=args.require_gpu,
            gpu_hwmodels=args.gpu_hwmodel,
            policy_id=args.policy_id,
            max_result_age=args.max_result_age,
            release_statements=args.release_statements,
            release_keys=keys,
            dp_snp_tcb_floor=args.min_dp_snp_tcb,
            refuse_advisories=args.refuse_advisory,
            require_posture=args.require_posture,
            show_advisories=args.show_advisories,
        )
        policy.pins()  # a statement path that cannot be read, or no pin at all, stops the start
        ohttp.check_available()  # say now that this cryptography has no ML-KEM, not at the first request
    except (ValueError, OccamError) as exc:
        p.error(str(exc))
    context = None
    if args.ca_cert:
        try:
            context = ssl.create_default_context(cafile=args.ca_cert)
        except OSError as exc:  # ssl.SSLError included: a missing file or no PEM certificate in it
            p.error(f"--ca-cert {args.ca_cert}: not a readable PEM CA certificate ({exc})")
    gateway = GatewayClient(args.gateway, context=context)
    proxy = Proxy(gateway, policy, context=context, reverify_secs=args.reverify_secs)
    if args.check:
        try:
            proxy.current_key()
        except ProxyRefused as exc:
            print(f"occam-ci-proxy: REFUSED {exc}", file=sys.stderr)
            return 1
        print("occam-ci-proxy: the gateway's key verified")
        return 0
    host, port = args.listen
    try:
        server = serve(proxy, host, port)
    except (ValueError, OSError) as exc:
        p.error(str(exc))
    print(f"occam-ci-proxy: listening on http://{host}:{port}/v1 (a key verified before each first use)",
          file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
