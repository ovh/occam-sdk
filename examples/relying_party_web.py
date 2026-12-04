#!/usr/bin/env python3
"""A Relying Party in a web service: a route served only to an attested workload.

    python examples/relying_party_web.py --issuer https://<domain>/api \
        --measurement <96 hex> [--audience <aud>] [--listen 127.0.0.1:8080]

The protocol, standard library only (``http.server``):

1. the workload asks ``GET /nonce`` and gets a fresh nonce, kept by this
   service for two minutes, usable once (the expired ones are dropped at each
   new one, and at most ``MAX_NONCES`` are outstanding: past that, ``GET
   /nonce`` answers 503 until some expire or are used);
2. it asks its agent for a result bound to that nonce (inside the cVM,
   ``examples/cvm_app.py``) and calls ``GET /protected`` with the result in
   the ``X-Occam-Attestation`` header and the nonce in ``X-Occam-Nonce``;
3. this service verifies the result (``occam.verify_result``: ES256 under the
   key it trusts, the issuer, its audience, the nonce, not expired, the
   policy passed), requires the measurement to be one you accept, and only
   then answers 200; any failure is a 401 naming the rule that failed.

The key: with ``result_signer = tee`` in the discovery document, take it
from the decision plane's evidence (``examples/verify_decision_plane.py``)
and pass it with ``--jwks-file``; this example fetches the JWKS otherwise,
which trusts the operator (said at start). Placeholders: ``<domain>`` is the
control plane your operator named, ``<96 hex>`` the measurement of the image
you built (``occam-image verify`` prints it).
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import occam  # noqa: E402
from occam import relying_party_nonce  # noqa: E402

NONCE_TTL_SECS = 120
#: The nonces outstanding at most: ``GET /nonce`` needs no credential, so
#: without a bound anyone could fill this service's memory with them.
MAX_NONCES = 10_000


class TooManyNonces(Exception):
    """``MAX_NONCES`` nonces are outstanding and none has expired."""


class Gate:
    """The nonces issued and the verification of a request, without HTTP."""

    def __init__(self, *, issuer: str, audience: str, jwks: bytes, measurements: set[str]) -> None:
        self.issuer, self.audience, self.jwks = issuer, audience, jwks
        self.measurements = {m.lower() for m in measurements}
        self._nonces: dict[str, float] = {}
        self._lock = threading.Lock()

    def new_nonce(self) -> str:
        """A fresh nonce, or :class:`TooManyNonces`."""
        nonce = relying_party_nonce.new()
        now = time.monotonic()
        with self._lock:
            for expired in [n for n, deadline in self._nonces.items() if deadline < now]:
                del self._nonces[expired]
            if len(self._nonces) >= MAX_NONCES:
                raise TooManyNonces(f"{len(self._nonces)} nonces outstanding: ask again later")
            self._nonces[nonce] = now + NONCE_TTL_SECS
        return nonce

    def outstanding(self) -> int:
        """How many nonces are kept now (expired ones included until the next sweep)."""
        with self._lock:
            return len(self._nonces)

    def admit(self, token: str, nonce: str) -> occam.AttestationResult:
        """The verified result, or :class:`occam.VerificationError`."""
        with self._lock:
            deadline = self._nonces.pop(nonce, None)  # once only
        if deadline is None or deadline < time.monotonic():
            raise occam.VerificationError("unknown or expired nonce: ask GET /nonce again")
        result = occam.verify_result(token, self.jwks, occam.VerifyOptions(
            issuer=self.issuer, audience=self.audience, expected_nonce=nonce))
        if (result.measurement or "").lower() not in self.measurements:
            raise occam.VerificationError(f"measurement {result.measurement} is not one this service accepts")
        return result


def make_server(gate: Gate, listen: tuple[str, int]) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        def _send(self, status: int, text: str) -> None:
            data = (text + "\n").encode()
            self.send_response(status)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:  # noqa: N802
            if self.path == "/nonce":
                try:
                    return self._send(200, gate.new_nonce())
                except TooManyNonces as exc:
                    return self._send(503, f"unavailable: {exc}")
            if self.path == "/protected":
                try:
                    result = gate.admit(self.headers.get("X-Occam-Attestation", ""),
                                        self.headers.get("X-Occam-Nonce", ""))
                except occam.VerificationError as exc:
                    return self._send(401, f"refused: {exc}")
                return self._send(200, f"hello, enclave {result.sub}")
            return self._send(404, "not found")

        def log_message(self, *args: object) -> None:
            pass

    return ThreadingHTTPServer(listen, Handler)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--issuer", required=True, help="the iss you pin, https://<domain>/api")
    ap.add_argument("--audience", help="your audience; default: the discovery document's")
    ap.add_argument("--measurement", action="append", required=True, help="a measurement you accept; repeat")
    ap.add_argument("--jwks-file", help="the key set to trust (the decision plane's evidenced key); "
                                        "default: the JWKS the issuer publishes")
    ap.add_argument("--listen", default="127.0.0.1:8080", help="address:port (default: %(default)s)")
    ap.add_argument("--allow-http", action="store_true", help="a local test control plane over http only")
    a = ap.parse_args(argv)
    doc = occam.discover(a.issuer, allow_http=a.allow_http)
    audience = a.audience or occam.audience_from_discovery(doc)
    if not audience:
        print("the discovery document names no single audience: pass --audience", file=sys.stderr)
        return 2
    if a.jwks_file:
        jwks = pathlib.Path(a.jwks_file).read_bytes()
    else:
        jwks = occam.fetch_jwks(a.issuer, allow_http=a.allow_http)
        print(f"trusting the published JWKS (result_signer={doc.get('result_signer')}): the operator's word")
    host, port = a.listen.rsplit(":", 1)
    server = make_server(Gate(issuer=a.issuer, audience=audience, jwks=jwks, measurements=set(a.measurement)),
                         (host, int(port)))
    print(f"listening on http://{a.listen}: GET /nonce, GET /protected")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
