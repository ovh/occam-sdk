"""Oblivious HTTP (RFC 9458) over Binary HTTP (RFC 9292): the client's half, and the gateway's for tests.

Confidential inference encrypts each request end to end to an HPKE key born
in the gateway of an attested VM. The envelope is a published format, not one
of oCCAM's: RFC 9458 (Oblivious HTTP) carrying a request encoded by RFC 9292
(Binary HTTP). This module is the SDK's one implementation of both, a port of
somebody else's format: it is held to the RFCs' own worked examples (RFC 9458
Appendix A, RFC 9292 section 5), byte for byte, in
``tests/test_ohttp.py``, and is not a second reading of oCCAM's gateway.

# HPKE

HPKE (RFC 9180) is :mod:`occam.hpke_mlkem1024p384`: RFC 9180's base-mode key
schedule and exporter and MLKEM1024-P384 (``draft-ietf-hpke-pq-05``, KEM
``0x0051``) over ``cryptography``'s ML-KEM-1024, P-384 ECDH, SHA3-256,
SHAKE256 and HKDF, held to the draft's Appendix A.6 vectors and to
``cryptography``'s own single-shot MLKEM1024-P384 HPKE both ways.

# What it does

- :func:`parse_key_config`: one key configuration (RFC 9458 section 3.1), as
  its bytes are published, read strictly (no trailing byte).
- :func:`encapsulate_request` (client): ``hdr = key_id ‖ kem_id ‖ kdf_id ‖
  aead_id``, ``info = "message/bhttp request" ‖ 0x00 ‖ hdr``, HPKE base mode
  to the configuration's public key, ``enc_request = hdr ‖ enc ‖ ct``
  (section 4.3); it returns the context :meth:`ClientResponseContext.open`
  decrypts the response with (section 4.4: ``secret = Export("message/bhttp
  response", max(Nn, Nk))``, ``prk = Extract(enc ‖ response_nonce,
  secret)``, ``key = Expand(prk, "key", Nk)``, ``nonce = Expand(prk,
  "nonce", Nn)``, Extract and Expand those of the suite's KDF: HKDF-SHA384
  for the one suite).
- :func:`decapsulate_request` and :meth:`GatewayResponseContext.seal`: the
  gateway's half, which the SDK's tests use to play a gateway. The product's
  gateway is ``occam-ci-gateway`` (Rust).
- :meth:`ClientResponseContext.chunked_reader`: the
  chunked response of ``draft-ietf-ohai-chunked-ohttp-05`` section 6.2,
  which the gateway answers to a request asking ``"stream": true`` (the
  request stays RFC 9458's): ``secret = Export("message/bhttp chunked
  response", max(Nn, Nk))``, the key and nonce as above, then
  ``response_nonce ‖ chunk* ‖ 0x00 ‖ final chunk``, each chunk sealed under
  ``nonce XOR counter``, the final one with the AAD ``"final"``.
  :class:`ChunkedResponseReader` opens it as it arrives and refuses a chunk
  out of order or altered, and a stream without its final chunk
  (:class:`StreamTruncated`). Held to the draft's Appendix A byte for byte.
- :func:`encode_request` (known length, framing 0), :func:`decode_request`,
  :func:`encode_response` (known length, framing 1) and
  :func:`decode_response` (known and indeterminate length, framing 1 and 3,
  informational responses skipped, truncation read as RFC 9292 section 3.8
  says).

Only one KEM is read: MLKEM1024-P384 (X-Wing in earlier releases).
:data:`SUITE` is the one suite confidential inference accepts:
a key configuration naming any other KEM is refused at parsing, so the client
has no classical suite to fall back to. The RFC's example, in DHKEM(X25519)
and AES-128-GCM with HKDF-SHA256, is reachable only through the private
``_kem`` argument the tests pass with a KEM of their own.
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

from . import hpke_mlkem1024p384 as hpke
from .errors import OccamError

__all__ = [
    "AEAD_AES_128_GCM",
    "AEAD_AES_256_GCM",
    "KDF_HKDF_SHA256",
    "KDF_HKDF_SHA384",
    "KEM_MLKEM1024_P384",
    "SUITE",
    "BinaryHttpError",
    "CHUNKED_RESPONSE_TYPE",
    "ChunkSealer",
    "ChunkedResponseReader",
    "ClientResponseContext",
    "GatewayResponseContext",
    "KeyConfig",
    "OhttpError",
    "StreamTruncated",
    "check_available",
    "decapsulate_request",
    "decode_request",
    "decode_response",
    "encapsulate_request",
    "encode_request",
    "encode_response",
    "open_chunked_response",
    "parse_key_config",
]

KEM_MLKEM1024_P384 = hpke.KEM_MLKEM1024_P384
KDF_HKDF_SHA256 = hpke.KDF_HKDF_SHA256
KDF_HKDF_SHA384 = hpke.KDF_HKDF_SHA384
AEAD_AES_128_GCM = 0x0001
AEAD_AES_256_GCM = 0x0002

#: The one suite confidential inference accepts: MLKEM1024-P384, HKDF-SHA384,
#: AES-256-GCM (draft-ietf-hpke-pq-05 A.6's suite).
SUITE = (KEM_MLKEM1024_P384, KDF_HKDF_SHA384, AEAD_AES_256_GCM)

#: The KEMs this module reads: MLKEM1024-P384 alone (Npk 1665, Nenc 1665).
_KEMS = {KEM_MLKEM1024_P384: hpke.MLKEM1024_P384}
#: Npk of each KEM this module reads (draft-ietf-hpke-pq-05 section 4).
_NPK = {kem_id: kem.npk for kem_id, kem in _KEMS.items()}
#: (Nk, Nn) of each AEAD (RFC 9180 section 7.3).
_AEAD = {AEAD_AES_128_GCM: (16, 12), AEAD_AES_256_GCM: (32, 12)}
#: The hash of each KDF this module implements: the response's Extract and
#: Expand are the suite's KDF (RFC 9458 section 4.4).
_KDF_HASH = {KDF_HKDF_SHA256: hashes.SHA256, KDF_HKDF_SHA384: hashes.SHA384}

_REQUEST_LABEL = b"message/bhttp request"
_RESPONSE_LABEL = b"message/bhttp response"
_CHUNKED_RESPONSE_LABEL = b"message/bhttp chunked response"


class OhttpError(OccamError, ValueError):
    """An envelope or key configuration that does not read, or does not open."""


class BinaryHttpError(OhttpError):
    """A Binary HTTP message that RFC 9292 calls invalid."""


def check_available() -> None:
    """Raise :class:`OhttpError` now when this ``cryptography`` has no ML-KEM-1024.

    ``occam-ci-proxy`` calls it at its start, so that a missing primitive is
    said before the first request.
    """
    try:
        hpke.MLKEM1024_P384.public_key(bytes(32))
    except Exception as exc:  # noqa: BLE001 - ImportError, UnsupportedAlgorithm and HpkeError alike
        raise OhttpError(f"MLKEM1024-P384 is not available with this cryptography: {exc}") from exc


def _kem_of(kem_id: int, kem=None):
    if kem is not None:
        if kem.kem_id != kem_id:
            raise OhttpError(f"the KEM given is 0x{kem.kem_id:04x}, the configuration's 0x{kem_id:04x}")
        return kem
    found = _KEMS.get(kem_id)
    if found is None:
        raise OhttpError(f"the key configuration's KEM 0x{kem_id:04x} is not one this client reads")
    return found


# ── RFC 9458 section 3.1: the key configuration ─────────────────────────────


@dataclass(frozen=True)
class KeyConfig:
    """One key configuration, as RFC 9458 section 3.1 encodes it."""

    key_id: int
    kem_id: int
    public_key: bytes
    #: The (KDF, AEAD) pairs the gateway offers, in its order.
    suites: tuple[tuple[int, int], ...]
    #: The bytes as published: what ``occam.inference_binding`` binds.
    raw: bytes


def parse_key_config(raw: bytes, *, _kem=None) -> KeyConfig:
    """One key configuration, read whole: no byte may follow it.

    :param _kem: a KEM other than MLKEM1024-P384, for the RFC's worked example
        in the tests only.
    :raises OhttpError: a KEM this module does not read (any but MLKEM1024-P384), a
        length that does not hold, an empty or odd list of algorithms, or
        trailing bytes.
    """
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError(f"a key configuration is bytes, not {type(raw).__name__}")
    raw = bytes(raw)
    if len(raw) < 3:
        raise OhttpError("the key configuration is shorter than its header")
    key_id = raw[0]
    (kem_id,) = struct.unpack(">H", raw[1:3])
    npk = _kem_of(kem_id, _kem).npk
    at = 3 + npk
    if len(raw) < at + 2:
        raise OhttpError("the key configuration ends inside its public key")
    public_key = raw[3:at]
    (algs_len,) = struct.unpack(">H", raw[at : at + 2])
    at += 2
    if algs_len < 4 or algs_len % 4:
        raise OhttpError(f"the symmetric algorithms are {algs_len} bytes, not a non-empty multiple of 4")
    if len(raw) != at + algs_len:
        raise OhttpError(
            f"the key configuration is {len(raw)} bytes, not the {at + algs_len} its lengths say"
        )
    suites = tuple(struct.unpack(">HH", raw[i : i + 4]) for i in range(at, at + algs_len, 4))
    return KeyConfig(key_id=key_id, kem_id=kem_id, public_key=public_key, suites=suites, raw=raw)


def _check_suite(kdf_id: int, aead_id: int) -> None:
    if kdf_id not in _KDF_HASH or aead_id not in _AEAD:
        raise OhttpError(f"the suite 0x{kdf_id:04x}/0x{aead_id:04x} is not one this client implements")


def _header(key_id: int, kem_id: int, kdf_id: int, aead_id: int) -> bytes:
    return struct.pack(">BHHH", key_id, kem_id, kdf_id, aead_id)


# ── RFC 9458 section 4.4: the response key schedule ─────────────────────────


def _response_keys(
    secret: bytes, enc: bytes, response_nonce: bytes, aead_id: int, kdf_id: int
) -> tuple[bytes, bytes]:
    nk, nn = _AEAD[aead_id]
    algorithm = _KDF_HASH[kdf_id]
    h = hmac.HMAC(enc + response_nonce, algorithm())  # HKDF-Extract(salt, IKM)
    h.update(secret)
    prk = h.finalize()
    key = HKDFExpand(algorithm(), nk, b"key").derive(prk)
    nonce = HKDFExpand(algorithm(), nn, b"nonce").derive(prk)
    return key, nonce


@dataclass
class ClientResponseContext:
    """What the client keeps to open the one response to its request."""

    _secret: bytes
    _enc: bytes
    _aead_id: int
    _kdf_id: int
    _chunked_secret: bytes = b""

    def chunked_reader(self) -> "ChunkedResponseReader":
        """A reader of this request's chunked response."""
        if not self._chunked_secret:
            raise OhttpError("this context exported no chunked response secret")
        return ChunkedResponseReader(self._chunked_secret, self._enc, self._aead_id, kdf_id=self._kdf_id)

    def open(self, enc_response: bytes) -> bytes:
        """The Binary HTTP response inside ``enc_response`` (``response_nonce ‖ ct``).

        :raises OhttpError: too short, or the AEAD refuses it (another
            request's response, an altered byte).
        """
        nk, nn = _AEAD[self._aead_id]
        n = max(nk, nn)
        enc_response = bytes(enc_response)
        if len(enc_response) < n + 16:
            raise OhttpError(f"the encapsulated response is {len(enc_response)} bytes, too short to hold one")
        key, nonce = _response_keys(self._secret, self._enc, enc_response[:n], self._aead_id, self._kdf_id)
        try:
            return AESGCM(key).decrypt(nonce, enc_response[n:], b"")
        except Exception as exc:  # noqa: BLE001 - InvalidTag and length errors alike
            raise OhttpError("the encapsulated response does not open with this request's context") from exc


def encapsulate_request(
    config: KeyConfig,
    request: bytes,
    *,
    kdf_id: int,
    aead_id: int,
    _kem=None,
) -> tuple[bytes, ClientResponseContext]:
    """``(enc_request, context)``: the request sealed to ``config`` (RFC 9458 section 4.3).

    :param kdf_id: the KDF chosen; it must be one ``config`` offers with ``aead_id``.
    :param _kem: a KEM other than MLKEM1024-P384 (with a fixed ephemeral key), for the
        RFC's worked example in the tests only. Never pass it otherwise.
    :raises OhttpError: the pair is not offered, or not implemented, or the
        public key does not hold.
    """
    if (kdf_id, aead_id) not in config.suites:
        raise OhttpError(f"the key configuration does not offer 0x{kdf_id:04x}/0x{aead_id:04x}")
    _check_suite(kdf_id, aead_id)
    kem = _kem_of(config.kem_id, _kem)
    hdr = _header(config.key_id, config.kem_id, kdf_id, aead_id)
    try:
        enc, ctx = hpke.setup_base_sender(
            kem, config.public_key, _REQUEST_LABEL + b"\x00" + hdr, kdf_id=kdf_id, aead_id=aead_id
        )
    except hpke.HpkeError as exc:
        raise OhttpError(str(exc)) from exc
    ct = ctx.seal(bytes(request), b"")
    nk, nn = _AEAD[aead_id]
    secret = ctx.export(_RESPONSE_LABEL, max(nk, nn))
    chunked = ctx.export(_CHUNKED_RESPONSE_LABEL, max(nk, nn))
    return hdr + enc + ct, ClientResponseContext(
        _secret=secret, _enc=enc, _aead_id=aead_id, _kdf_id=kdf_id, _chunked_secret=chunked
    )


# ── the gateway's half, for tests ────────────────────────────────────────────


@dataclass
class GatewayResponseContext:
    """What a gateway keeps to seal the response to one request."""

    _secret: bytes
    _enc: bytes
    _aead_id: int
    _kdf_id: int
    _chunked_secret: bytes = b""

    def chunked(self, *, _response_nonce: bytes | None = None) -> "ChunkSealer":
        """A sealer of a chunked response; its ``response_nonce`` goes first."""
        nk, nn = _AEAD[self._aead_id]
        rn = os.urandom(max(nk, nn)) if _response_nonce is None else _response_nonce
        return ChunkSealer(self._chunked_secret, self._enc, self._aead_id, rn, kdf_id=self._kdf_id)

    def seal(self, response: bytes, *, _response_nonce: bytes | None = None) -> bytes:
        """``response_nonce ‖ ct`` (RFC 9458 section 4.4)."""
        nk, nn = _AEAD[self._aead_id]
        rn = os.urandom(max(nk, nn)) if _response_nonce is None else _response_nonce
        key, nonce = _response_keys(self._secret, self._enc, rn, self._aead_id, self._kdf_id)
        return rn + AESGCM(key).encrypt(nonce, bytes(response), b"")


def decapsulate_request(
    private_key: bytes, config: KeyConfig, enc_request: bytes, *, _kem=None
) -> tuple[bytes, GatewayResponseContext]:
    """``(request, context)``: a gateway opening ``enc_request`` with its key.

    :param private_key: the KEM's serialized private key (MLKEM1024-P384's 32-byte seed).
    :param _kem: a KEM other than MLKEM1024-P384, for the RFC's example in the tests only.
    :raises OhttpError: another key id or KEM, a suite the configuration does
        not offer, or a ciphertext that does not open.
    """
    enc_request = bytes(enc_request)
    if len(enc_request) < 7:
        raise OhttpError("the encapsulated request is shorter than its header")
    key_id, kem_id, kdf_id, aead_id = struct.unpack(">BHHH", enc_request[:7])
    if key_id != config.key_id or kem_id != config.kem_id:
        raise OhttpError("the encapsulated request names another key")
    if (kdf_id, aead_id) not in config.suites:
        raise OhttpError("the encapsulated request uses a suite this key does not offer")
    _check_suite(kdf_id, aead_id)
    kem = _kem_of(kem_id, _kem)
    enc, ct = enc_request[7 : 7 + kem.nenc], enc_request[7 + kem.nenc :]
    try:
        ctx = hpke.setup_base_receiver(
            kem, bytes(private_key), enc, _REQUEST_LABEL + b"\x00" + enc_request[:7], kdf_id=kdf_id, aead_id=aead_id
        )
        request = ctx.open(ct, b"")
    except Exception as exc:  # noqa: BLE001 - HpkeError, and a KEM's own errors alike
        raise OhttpError("the encapsulated request does not open") from exc
    nk, nn = _AEAD[aead_id]
    secret = ctx.export(_RESPONSE_LABEL, max(nk, nn))
    chunked = ctx.export(_CHUNKED_RESPONSE_LABEL, max(nk, nn))
    return request, GatewayResponseContext(
        _secret=secret, _enc=enc, _aead_id=aead_id, _kdf_id=kdf_id, _chunked_secret=chunked
    )


# ── draft-ietf-ohai-chunked-ohttp-05 section 6.2: a chunked response ──

#: The media type of a chunked response.
CHUNKED_RESPONSE_TYPE = "message/ohttp-chunked-res"
#: The largest chunk this reader accepts, ciphertext and tag (the gateway
#: seals at most 16 KiB of plaintext; the draft requires 2^14 accepted).
MAX_CHUNK_CIPHERTEXT = (1 << 20) + 16
_FINAL_AAD = b"final"


class StreamTruncated(OhttpError):
    """A chunked response that ended before its final chunk."""


def _chunk_nonce(base: bytes, counter: int) -> bytes:
    """``aead_nonce XOR encode(Nn, counter)``."""
    nn = len(base)
    if counter >= 1 << (8 * nn):
        raise OhttpError("the chunk counter is exhausted")
    return bytes(a ^ b for a, b in zip(base, counter.to_bytes(nn, "big")))


def _read_varint(data: bytes, at: int) -> tuple[int, int] | None:
    """``(value, next index)``, or ``None`` when ``data`` ends inside it."""
    if at >= len(data):
        return None
    first = data[at]
    size = 1 << (first >> 6)
    if at + size > len(data):
        return None
    raw = bytearray(data[at : at + size])
    raw[0] &= 0x3F
    return int.from_bytes(raw, "big"), at + size


class ChunkedResponseReader:
    """Opens a chunked response as its bytes arrive, in order.

    :meth:`feed` gives the plaintext of every non-final chunk complete so
    far; :meth:`close`, at the end of the outer stream, opens the final chunk
    (AAD ``"final"``) and returns its plaintext. A chunk that does not open
    (altered, from another response, or out of order: the counter is in its
    nonce) raises :class:`OhttpError`, and so does every read after it; a
    stream that ends before its final chunk raises :class:`StreamTruncated`;
    nothing is read after a successful close.
    """

    def __init__(self, secret: bytes, enc: bytes, aead_id: int, *, kdf_id: int) -> None:
        if kdf_id not in _KDF_HASH:
            raise OhttpError(f"the KDF 0x{kdf_id:04x} is not one this client implements")
        self._secret, self._enc, self._aead_id, self._kdf_id = bytes(secret), bytes(enc), aead_id, kdf_id
        self._n = max(*_AEAD[aead_id])
        self._buf = b""
        self._aead: AESGCM | None = None
        self._base = b""
        self._counter = 0
        self._final = False
        self._done = False

    @property
    def chunks(self) -> int:
        """The chunks opened so far."""
        return self._counter

    def _open(self, ct: bytes, aad: bytes) -> bytes:
        try:
            pt = self._aead.decrypt(_chunk_nonce(self._base, self._counter), ct, aad)  # type: ignore[union-attr]
        except Exception as exc:  # noqa: BLE001 - InvalidTag and length errors alike
            raise OhttpError(f"chunk {self._counter} does not open: altered, out of order, or another response's") from exc
        self._counter += 1
        return pt

    def feed(self, data: bytes, *, limit: int | None = None) -> list[bytes]:
        """The plaintexts of the non-final chunks ``data`` completes.

        :param limit: open at most this many chunks now, the rest kept for
            the next call (``feed(b"")`` reads them): so that a refusal of a
            later chunk never takes back an earlier one already read.
        """
        # After a refusal the refused chunk stays first in the buffer and the
        # counter unmoved, so every later read refuses too; after the end,
        # nothing more is taken.
        if self._done:
            raise OhttpError("this chunked response is closed: nothing follows its final chunk")
        self._buf += bytes(data)
        out: list[bytes] = []
        if self._aead is None:
            if len(self._buf) < self._n:
                return out
            nonce, self._buf = self._buf[: self._n], self._buf[self._n :]
            key, self._base = _response_keys(self._secret, self._enc, nonce, self._aead_id, self._kdf_id)
            self._aead = AESGCM(key)
        while not self._final and (limit is None or len(out) < limit):
            got = _read_varint(self._buf, 0)
            if got is None:
                break
            length, at = got
            if length == 0:
                self._final = True
                self._buf = self._buf[at:]
                break
            if length > MAX_CHUNK_CIPHERTEXT:
                raise OhttpError(f"a chunk of {length} bytes, more than this reader accepts")
            if len(self._buf) < at + length:
                break
            out.append(self._open(self._buf[at : at + length], b""))
            self._buf = self._buf[at + length :]
        if self._final and len(self._buf) > MAX_CHUNK_CIPHERTEXT:
            raise OhttpError("the final chunk is longer than this reader accepts")
        return out

    def close(self) -> bytes:
        """The final chunk's plaintext, the outer stream having ended.

        :raises StreamTruncated: no final chunk came (the stream was cut).
        :raises OhttpError: the final chunk does not open.
        """
        if self._done:
            raise OhttpError("this chunked response is closed: nothing follows its final chunk")
        if not self._final:
            raise StreamTruncated(
                f"the chunked response ended after {self._counter} chunks without its final chunk: truncated"
            )
        pt = self._open(self._buf, _FINAL_AAD)
        self._done = True
        return pt


def open_chunked_response(reader: ChunkedResponseReader, body: bytes) -> list[bytes]:
    """Every chunk's plaintext of a whole ``body``, the final one last."""
    out = reader.feed(body)
    out.append(reader.close())
    return out


class ChunkSealer:
    """Seals the chunks of one response, in order (the gateway's half, for tests)."""

    def __init__(self, secret: bytes, enc: bytes, aead_id: int, response_nonce: bytes, *, kdf_id: int) -> None:
        if len(response_nonce) != max(*_AEAD[aead_id]):
            raise OhttpError("the response nonce is not max(Nn, Nk) bytes")
        key, self._base = _response_keys(bytes(secret), bytes(enc), bytes(response_nonce), aead_id, kdf_id)
        self._aead = AESGCM(key)
        self.response_nonce = bytes(response_nonce)
        self._counter = 0
        self._done = False

    def seal(self, plaintext: bytes, *, last: bool = False) -> bytes:
        """``varint(len) ‖ ct``, or ``0x00 ‖ ct`` sealed with ``"final"`` for the last."""
        if self._done:
            raise OhttpError("nothing is sealed after the final chunk")
        ct = self._aead.encrypt(_chunk_nonce(self._base, self._counter), bytes(plaintext), _FINAL_AAD if last else b"")
        self._counter += 1
        if last:
            self._done = True
            return b"\x00" + ct
        return _varint(len(ct)) + ct


# ── RFC 9292: Binary HTTP ────────────────────────────────────────────────────


def _varint(n: int) -> bytes:
    """A QUIC variable-length integer (RFC 9000 section 16), shortest form."""
    if n < 0x40:
        return bytes([n])
    if n < 0x4000:
        return struct.pack(">H", 0x4000 | n)
    if n < 0x40000000:
        return struct.pack(">I", 0x80000000 | n)
    if n < 0x4000000000000000:
        return struct.pack(">Q", 0xC000000000000000 | n)
    raise BinaryHttpError(f"{n} does not fit a variable-length integer")


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def done(self) -> bool:
        return self.at >= len(self.data)

    def varint(self) -> int:
        if self.done():
            raise BinaryHttpError("the message ends inside a length")
        first = self.data[self.at]
        size = 1 << (first >> 6)
        if self.at + size > len(self.data):
            raise BinaryHttpError("the message ends inside a length")
        raw = bytearray(self.data[self.at : self.at + size])
        raw[0] &= 0x3F
        self.at += size
        return int.from_bytes(raw, "big")

    def take(self, n: int) -> bytes:
        if self.at + n > len(self.data):
            raise BinaryHttpError("a length runs past the end of the message")
        out = self.data[self.at : self.at + n]
        self.at += n
        return out

    def prefixed(self) -> bytes:
        return self.take(self.varint())

    def rest_is_padding(self) -> None:
        if any(self.data[self.at :]):
            raise BinaryHttpError("non-zero bytes after the message: invalid padding")


def _fields_known(fields: list[tuple[bytes, bytes]]) -> bytes:
    body = b"".join(_varint(len(n)) + n + _varint(len(v)) + v for n, v in fields)
    return _varint(len(body)) + body


def _read_fields_known(r: _Reader) -> list[tuple[bytes, bytes]]:
    if r.done():  # truncated: an empty section
        return []
    section = _Reader(r.prefixed())
    out = []
    while not section.done():
        name = section.prefixed()
        if not name:
            raise BinaryHttpError("a field line with an empty name")
        out.append((name, section.prefixed()))
    return out


def _read_fields_indeterminate(r: _Reader) -> list[tuple[bytes, bytes]]:
    out = []
    while True:
        if r.done():  # truncated
            return out
        n = r.varint()
        if n == 0:
            return out
        out.append((r.take(n), r.prefixed()))


def _lower(fields) -> list[tuple[bytes, bytes]]:
    return [(n.lower() if isinstance(n, bytes) else n.encode().lower(), v if isinstance(v, bytes) else v.encode()) for n, v in fields]


def encode_request(
    method: str, scheme: str, authority: str, path: str, headers, content: bytes = b""
) -> bytes:
    """A known-length request (framing 0), headers lowered, no trailers."""
    control = b"".join(_varint(len(p)) + p for p in (s.encode("ascii") for s in (method, scheme, authority, path)))
    return _varint(0) + control + _fields_known(_lower(headers)) + _varint(len(content)) + bytes(content) + _varint(0)


@dataclass(frozen=True)
class BinaryRequest:
    method: str
    scheme: str
    authority: str
    path: str
    headers: list[tuple[bytes, bytes]]
    content: bytes


@dataclass(frozen=True)
class BinaryResponse:
    status: int
    headers: list[tuple[bytes, bytes]]
    content: bytes

    def header(self, name: str) -> str | None:
        want = name.lower().encode()
        return next((v.decode("latin-1") for n, v in self.headers if n == want), None)


def decode_request(raw: bytes) -> BinaryRequest:
    """A known-length request (framing 0); truncation read as empty parts."""
    r = _Reader(bytes(raw))
    if r.varint() != 0:
        raise BinaryHttpError("not a known-length request (framing indicator 0)")
    method, scheme, authority, path = (r.prefixed().decode("ascii") for _ in range(4))
    headers = _read_fields_known(r)
    content = b"" if r.done() else r.prefixed()
    _read_fields_known(r)  # trailers
    r.rest_is_padding()
    return BinaryRequest(method, scheme, authority, path, headers, content)


def encode_response(status: int, headers, content: bytes = b"") -> bytes:
    """A known-length response (framing 1), no informational response, no trailers."""
    if not 200 <= status <= 599:
        raise BinaryHttpError(f"a final status is 200 to 599, not {status}")
    return _varint(1) + _varint(status) + _fields_known(_lower(headers)) + _varint(len(content)) + bytes(content) + _varint(0)


def decode_response(raw: bytes) -> BinaryResponse:
    """A response of known (1) or indeterminate (3) length, its 1xx skipped.

    :raises BinaryHttpError: another framing, a status outside 100 to 599,
        a truncation inside a part, or non-zero padding.
    """
    r = _Reader(bytes(raw))
    framing = r.varint()
    if framing not in (1, 3):
        raise BinaryHttpError(f"framing indicator {framing} is not a response")
    known = framing == 1
    read_fields = _read_fields_known if known else _read_fields_indeterminate
    while True:
        status = r.varint()
        if not 100 <= status <= 599:
            raise BinaryHttpError(f"status {status} outside 100 to 599")
        headers = read_fields(r)
        if status >= 200:
            break
    if known:
        content = b"" if r.done() else r.prefixed()
    else:
        chunks = []
        while not r.done():
            n = r.varint()
            if n == 0:
                break
            chunks.append(r.take(n))
        content = b"".join(chunks)
    read_fields(r)  # trailers, not returned
    r.rest_is_padding()
    return BinaryResponse(status, headers, content)
