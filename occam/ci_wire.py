"""The confidential inference gateway's wire, as the proxy reads it.

Every assumption ``occam-ci-proxy`` makes about ``occam-ci-gateway`` is in
this module and nowhere else, so that a change of the gateway's contract
changes this file and its tests only.

The assumptions:

1. ``GET {gateway}/ci/v1/keys`` answers ``200`` with
   ``{"keys": [{"key_id": <0..255>, "key_config": "<base64url, no padding>",
   "not_after": <Unix seconds>}, ...]}``. ``key_config`` is ONE key
   configuration of RFC 9458 section 3.1, the bytes the gateway binds
   (``occam.inference_binding``), not the length-prefixed list of
   ``application/ohttp-keys``. Other members (a published EAT) are
   ignored.
2. ``POST {gateway}/ci/v1/attestation`` with ``{"key_id": <int>, "nonce":
   "<client nonce>"}`` (``Content-Type: application/json``) answers ``200``
   with ``{"attestation_jwt": "<compact JWT>", ...}``: the agent's result for
   the nonce ``occam.inference_binding.eat_nonce(ci_key_nonce(key_config,
   not_after, client nonce))``. ``429`` is the gateway's rate limit.
3. ``POST {gateway}/ci/v1/ohttp`` with ``Content-Type: message/ohttp-req``
   and the encapsulated request answers ``200`` with ``Content-Type:
   message/ohttp-res`` and the encapsulated response (RFC 9458 section 4).
   A key the gateway no longer holds is ``400`` with the problem type
   ``https://iana.org/assignments/http-problem-types#ohttp-key`` (RFC 9458
   section 5.3).
   A request asking ``"stream": true`` may be
   answered ``200`` with ``Content-Type: message/ohttp-chunked-res`` and a
   chunked response (``draft-ietf-ohai-chunked-ohttp-05``), its bytes read
   as they come by :meth:`GatewayClient.ohttp_exchange`.
4. Inside the envelope: a Binary HTTP request (RFC 9292, known length)
   ``POST https:///v1/chat/completions`` (empty authority), the OpenAI
   route as the client asked it, the API key in ``authorization``;
   the response a Binary HTTP response of known or indeterminate length.

Nothing here verifies anything: the proxy (:mod:`occam.ci_proxy`) does,
before it calls :meth:`GatewayClient.ohttp`.
"""

from __future__ import annotations

import base64
import binascii
import http.client
import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass

from . import _https
from .errors import OccamError

__all__ = [
    "KEYS_PATH",
    "ATTESTATION_PATH",
    "OHTTP_PATH",
    "OHTTP_KEY_PROBLEM",
    "GatewayError",
    "GatewayKey",
    "GatewayClient",
    "KeyRefused",
    "OhttpAnswer",
]

KEYS_PATH = "/ci/v1/keys"
ATTESTATION_PATH = "/ci/v1/attestation"
OHTTP_PATH = "/ci/v1/ohttp"
#: RFC 9458 section 5.3.
OHTTP_KEY_PROBLEM = "https://iana.org/assignments/http-problem-types#ohttp-key"

#: The largest answer read from the gateway in clear (keys, attestation).
_MAX_CLEAR = 1 << 20
#: The largest encapsulated response read.
_MAX_RESPONSE = 64 << 20


class GatewayError(OccamError):
    """The gateway was not reached, or answered something this wire does not read."""

    def __init__(self, message: str, *, status: int | None = None) -> None:
        self.status = status
        super().__init__(message)


class KeyRefused(GatewayError):
    """``400`` with the ``ohttp-key`` problem type: the gateway no longer holds the key."""


@dataclass(frozen=True)
class GatewayKey:
    key_id: int
    key_config: bytes
    not_after: int


def _b64url(text: str) -> bytes:
    if not isinstance(text, str) or "=" in text:
        raise ValueError("not unpadded base64url text")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


@dataclass
class OhttpAnswer:
    """The gateway's answer to an encapsulated request: whole, or chunked."""

    #: ``True`` for ``message/ohttp-chunked-res``.
    chunked: bool
    #: The encapsulated response, when not chunked.
    body: bytes = b""
    #: The open answer, when chunked: :meth:`pieces` reads it.
    _resp: object = None

    def pieces(self, size: int = 1 << 16):
        """The chunked response's bytes as they arrive; the connection closed at the end.

        :raises GatewayError: the connection failed while reading.
        """
        resp = self._resp
        try:
            while True:
                try:
                    data = resp.read1(size)  # type: ignore[union-attr]
                except http.client.IncompleteRead as e:
                    # The connection closed inside the HTTP framing (a chunked
                    # transfer without its last chunk, a short body). It is an
                    # HTTPException, not an OSError: uncaught, it would kill the
                    # proxy's handler and the application would read a clean end.
                    # The bytes simply stop here; the chunked response's own
                    # authenticated final chunk says whether the answer is
                    # whole (ChunkedResponseReader.close).
                    if e.partial:
                        yield e.partial
                    return
                except (OSError, http.client.HTTPException) as e:
                    raise GatewayError(f"POST {OHTTP_PATH}: the stream failed ({e})") from e
                if not data:
                    return
                yield data
        finally:
            self.close()

    def close(self) -> None:
        if self._resp is not None:
            try:
                self._resp.close()  # type: ignore[union-attr]
            except OSError:
                pass
            self._resp = None


class GatewayClient:
    """The three routes, with ``urllib`` (the SDK imposes no HTTP client)."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        context: ssl.SSLContext | None = None,
        allow_http: bool = False,
    ) -> None:
        if not base_url.startswith("https://") and not (allow_http and base_url.startswith("http://")):
            raise ValueError(f"the gateway is https, not {base_url!r}")
        self.base = base_url.rstrip("/")
        self.timeout = timeout
        self.context = context

    def _call(self, method: str, path: str, body: bytes | None, content_type: str | None, limit: int):
        req = urllib.request.Request(self.base + path, data=body, method=method)
        if content_type:
            req.add_header("Content-Type", content_type)
        try:
            with _https.open_request(req, timeout=self.timeout, context=self.context, allow_http=True,
                                     follow_redirects=False) as resp:  # scheme checked in __init__
                return resp.status, resp.headers.get("Content-Type", ""), resp.read(limit + 1)
        except urllib.error.HTTPError as e:
            return e.code, e.headers.get("Content-Type", ""), e.read(limit + 1)
        except OSError as e:
            raise GatewayError(f"{method} {path}: the gateway was not reached ({e})") from e

    def _json(self, method: str, path: str, body: dict | None) -> dict:
        data = None if body is None else json.dumps(body).encode()
        status, _ctype, raw = self._call(method, path, data, "application/json" if data else None, _MAX_CLEAR)
        if len(raw) > _MAX_CLEAR:
            raise GatewayError(f"{method} {path}: the answer is larger than {_MAX_CLEAR} bytes")
        if status != 200:
            raise GatewayError(f"{method} {path} answered {status}", status=status)
        try:
            doc = json.loads(raw)
        except ValueError as e:
            raise GatewayError(f"{method} {path}: the answer is not JSON") from e
        if not isinstance(doc, dict):
            raise GatewayError(f"{method} {path}: the answer is not a JSON object")
        return doc

    def keys(self) -> list[GatewayKey]:
        """Assumption 1: the key configurations the gateway publishes."""
        doc = self._json("GET", KEYS_PATH, None)
        entries = doc.get("keys")
        if not isinstance(entries, list) or not entries:
            raise GatewayError(f"GET {KEYS_PATH}: no `keys` list, or an empty one")
        out = []
        for e in entries:
            if not isinstance(e, dict):
                raise GatewayError(f"GET {KEYS_PATH}: a key entry is not an object")
            key_id, not_after, config = e.get("key_id"), e.get("not_after"), e.get("key_config")
            if isinstance(key_id, bool) or not isinstance(key_id, int) or not 0 <= key_id <= 255:
                raise GatewayError(f"GET {KEYS_PATH}: key_id {key_id!r} is not 0 to 255")
            if isinstance(not_after, bool) or not isinstance(not_after, int):
                raise GatewayError(f"GET {KEYS_PATH}: not_after {not_after!r} is not Unix seconds")
            try:
                raw = _b64url(config)
            except (ValueError, binascii.Error) as exc:
                raise GatewayError(f"GET {KEYS_PATH}: key_config is not unpadded base64url") from exc
            out.append(GatewayKey(key_id=key_id, key_config=raw, not_after=not_after))
        return out

    def attestation(self, key_id: int, nonce: str) -> str:
        """Assumption 2: the gateway's attestation result for ``nonce`` over key ``key_id``."""
        doc = self._json("POST", ATTESTATION_PATH, {"key_id": key_id, "nonce": nonce})
        token = doc.get("attestation_jwt")
        if not isinstance(token, str) or not token:
            raise GatewayError(f"POST {ATTESTATION_PATH}: no attestation_jwt in the answer")
        return token

    def ohttp_exchange(self, enc_request: bytes) -> OhttpAnswer:
        """The answer to ``enc_request``: whole as :meth:`ohttp`'s, or a chunked
        response left open (a streamed answer).

        :raises KeyRefused: the ``ohttp-key`` problem: nothing was decrypted.
        :raises GatewayError: any other answer.
        """
        req = urllib.request.Request(self.base + OHTTP_PATH, data=enc_request, method="POST")
        req.add_header("Content-Type", "message/ohttp-req")
        try:
            resp = _https.open_request(req, timeout=self.timeout, context=self.context, allow_http=True,
                                       follow_redirects=False)  # scheme checked in __init__
        except urllib.error.HTTPError as e:
            raw = e.read(_MAX_RESPONSE + 1)
            return OhttpAnswer(chunked=False, body=self._whole(e.code, e.headers.get("Content-Type", ""), raw))
        except OSError as e:
            raise GatewayError(f"POST {OHTTP_PATH}: the gateway was not reached ({e})") from e
        ctype = resp.headers.get("Content-Type", "")
        if resp.status == 200 and ctype.split(";")[0].strip() == "message/ohttp-chunked-res":
            return OhttpAnswer(chunked=True, _resp=resp)
        try:
            raw = resp.read(_MAX_RESPONSE + 1)
        finally:
            resp.close()
        return OhttpAnswer(chunked=False, body=self._whole(resp.status, ctype, raw))

    def ohttp(self, enc_request: bytes) -> bytes:
        """Assumption 3: the encapsulated response to ``enc_request``.

        :raises KeyRefused: the ``ohttp-key`` problem: nothing was decrypted.
        :raises GatewayError: any other answer, never read as a response.
        """
        status, ctype, raw = self._call("POST", OHTTP_PATH, enc_request, "message/ohttp-req", _MAX_RESPONSE)
        return self._whole(status, ctype, raw)

    @staticmethod
    def _whole(status: int, ctype: str, raw: bytes) -> bytes:
        if len(raw) > _MAX_RESPONSE:
            raise GatewayError(f"POST {OHTTP_PATH}: the response is larger than {_MAX_RESPONSE} bytes")
        if status == 400 and ctype.split(";")[0].strip() == "application/problem+json":
            try:
                problem = json.loads(raw)
            except ValueError:
                problem = None
            if isinstance(problem, dict) and problem.get("type") == OHTTP_KEY_PROBLEM:
                raise KeyRefused(f"POST {OHTTP_PATH}: the gateway no longer holds this key", status=400)
        if status != 200:
            raise GatewayError(f"POST {OHTTP_PATH} answered {status}", status=status)
        if ctype.split(";")[0].strip() != "message/ohttp-res":
            raise GatewayError(f"POST {OHTTP_PATH}: Content-Type {ctype!r}, not message/ohttp-res")
        return raw
