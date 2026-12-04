"""``occam.ohttp`` held to the RFCs' own worked examples, with MLKEM1024-P384.

RFC 9458 Appendix A (a whole request and response, DHKEM(X25519) and
AES-128-GCM, with its ephemeral key and response nonce) and RFC 9292 section
5 (Binary HTTP requests and responses, known and indeterminate length),
copied here in hex from the RFC texts as published by the RFC Editor. The
SDK reads MLKEM1024-P384 alone (one suite), so the RFC's example
runs through the private ``_kem`` argument with RFC 9180's DHKEM(X25519,
HKDF-SHA256) written in this test (section 4.1, over
``occam.hpke_mlkem1024p384``'s labeled HKDF and the SDK's key schedule): the
framing, the key schedule, the exporter and the response encryption are the
SDK's, byte for byte, under HKDF-SHA256. Then the suite confidential
inference uses (MLKEM1024-P384, HKDF-SHA384, AES-256-GCM) round trips, a
configuration of any other KEM (X-Wing among them) is refused, and the SDK's
encapsulation is opened by ``cryptography``'s own MLKEM1024-P384 HPKE.
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives.asymmetric import x25519  # noqa: E402

from occam import hpke_mlkem1024p384 as hpke_pq  # noqa: E402
from occam import ohttp  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

# ── RFC 9458 Appendix A ──────────────────────────────────────────────────────
A_SKR = "3c168975674b2fa8e465970b79c8dcf09f1c741626480bd4c6162fc5b6a98e1a"
A_CONFIG = "01002031e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e79815500080001000100010003"
A_REQUEST = "00034745540568747470730b6578616d706c652e636f6d012f"
A_SKE = "bc51d5e930bda26589890ac7032f70ad12e4ecb37abb1b65b1256c9c48999c73"
A_ENC_REQUEST = (
    "010020000100014b28f881333e7c164ffc499ad9796f877f4e1051ee6d31bad1"
    "9dec96c208b4726374e469135906992e1268c594d2a10c695d858c40a026e796"
    "5e7d86b83dd440b2c0185204b4d63525"
)
A_RESPONSE = "0140c8"
A_SECRET = "62d87a6ba569ee81014c2641f52bea36"
A_RESPONSE_NONCE = "c789e7151fcba46158ca84b04464910d"
A_ENC_RESPONSE = "c789e7151fcba46158ca84b04464910d86f9013e404feea014e7be4a441f234f857fbd"


class DhkemX25519:
    """RFC 9180 section 4.1, DHKEM(X25519, HKDF-SHA256), for the RFC 9458 example only.

    ``ephemeral`` fixes the sender's key (the example's): never in a product.
    """

    kem_id = 0x0020
    npk = nenc = 32
    _suite = b"KEM" + struct.pack(">H", 0x0020)

    def __init__(self, ephemeral: bytes | None = None) -> None:
        self.ephemeral = ephemeral

    def _shared(self, dh: bytes, kem_context: bytes) -> bytes:
        prk = hpke_pq.labeled_extract(self._suite, b"", b"eae_prk", dh, kdf_id=hpke_pq.KDF_HKDF_SHA256)
        return hpke_pq.labeled_expand(self._suite, prk, b"shared_secret", kem_context, 32, kdf_id=hpke_pq.KDF_HKDF_SHA256)

    def encap(self, pk: bytes) -> tuple[bytes, bytes]:
        ek = x25519.X25519PrivateKey.from_private_bytes(self.ephemeral) if self.ephemeral else x25519.X25519PrivateKey.generate()
        enc = ek.public_key().public_bytes_raw()
        return self._shared(ek.exchange(x25519.X25519PublicKey.from_public_bytes(pk)), enc + pk), enc

    def decap(self, sk: bytes, enc: bytes) -> bytes:
        k = x25519.X25519PrivateKey.from_private_bytes(sk)
        pk = k.public_key().public_bytes_raw()
        return self._shared(k.exchange(x25519.X25519PublicKey.from_public_bytes(enc)), enc + pk)


EXAMPLE = DhkemX25519(bytes.fromhex(A_SKE))


def _config():
    return ohttp.parse_key_config(bytes.fromhex(A_CONFIG), _kem=EXAMPLE)


def test_the_rfc_9458_key_configuration_reads():
    cfg = _config()
    assert cfg.key_id == 1 and cfg.kem_id == 0x0020
    assert cfg.public_key.hex() == "31e1f05a740102115220e9af918f738674aec95f54db6e04eb705aae8e798155"
    assert cfg.suites == ((1, 1), (1, 3))
    assert cfg.raw == bytes.fromhex(A_CONFIG)


@pytest.mark.parametrize(
    "raw",
    [
        A_CONFIG + "00",  # a trailing byte
        A_CONFIG[:-2],  # one byte short
        A_CONFIG[:72] + "0006" + "000100010001",  # an odd algorithms length
        A_CONFIG[:72] + "0000",  # no algorithm
    ],
)
def test_a_key_configuration_that_does_not_hold_is_refused(raw):
    with pytest.raises(ohttp.OhttpError):
        ohttp.parse_key_config(bytes.fromhex(raw), _kem=EXAMPLE)


@pytest.mark.parametrize(
    "raw",
    [
        A_CONFIG,  # DHKEM(X25519), the RFC's own
        "07" + "0010" + "04" + "00" * 64 + "0004" + "00010002",  # DHKEM(P-256), the first, classical suite
        "07" + "647a" + "00" * 1216 + "0004" + "00010002",  # X-Wing, the suite before this one
        "01" + "0099" + "00" * 32 + "0004" + "00010002",  # an unknown KEM
    ],
)
def test_a_key_configuration_of_any_kem_but_mlkem1024_p384_is_refused(raw):
    """No classical suite to fall back to; the KEM is read before anything else."""
    with pytest.raises(ohttp.OhttpError, match="is not one this client reads"):
        ohttp.parse_key_config(bytes.fromhex(raw))


def test_the_rfc_9458_request_is_encapsulated_byte_for_byte():
    enc_request, ctx = ohttp.encapsulate_request(_config(), bytes.fromhex(A_REQUEST), kdf_id=1, aead_id=1, _kem=EXAMPLE)
    assert enc_request.hex() == A_ENC_REQUEST
    assert ctx._secret.hex() == A_SECRET


def test_the_rfc_9458_gateway_side_opens_and_answers_byte_for_byte():
    request, gctx = ohttp.decapsulate_request(bytes.fromhex(A_SKR), _config(), bytes.fromhex(A_ENC_REQUEST), _kem=EXAMPLE)
    assert request.hex() == A_REQUEST
    sealed = gctx.seal(bytes.fromhex(A_RESPONSE), _response_nonce=bytes.fromhex(A_RESPONSE_NONCE))
    assert sealed.hex() == A_ENC_RESPONSE


def test_the_rfc_9458_response_opens_with_the_requests_context():
    _, ctx = ohttp.encapsulate_request(_config(), bytes.fromhex(A_REQUEST), kdf_id=1, aead_id=1, _kem=EXAMPLE)
    assert ctx.open(bytes.fromhex(A_ENC_RESPONSE)).hex() == A_RESPONSE
    response = ohttp.decode_response(bytes.fromhex(A_RESPONSE))
    assert (response.status, response.headers, response.content) == (200, [], b"")


def test_a_response_altered_or_for_another_request_does_not_open():
    _, ctx = ohttp.encapsulate_request(_config(), bytes.fromhex(A_REQUEST), kdf_id=1, aead_id=1, _kem=EXAMPLE)
    altered = bytearray.fromhex(A_ENC_RESPONSE)
    altered[-1] ^= 1
    with pytest.raises(ohttp.OhttpError):
        ctx.open(bytes(altered))
    _, other = ohttp.encapsulate_request(_config(), bytes.fromhex(A_REQUEST), kdf_id=1, aead_id=1, _kem=DhkemX25519())
    with pytest.raises(ohttp.OhttpError):  # another request's context
        other.open(bytes.fromhex(A_ENC_RESPONSE))


def test_a_suite_the_configuration_does_not_offer_is_refused():
    with pytest.raises(ohttp.OhttpError):
        ohttp.encapsulate_request(_config(), b"", kdf_id=1, aead_id=2, _kem=EXAMPLE)


def test_a_kem_given_for_another_configuration_is_refused():
    with pytest.raises(ohttp.OhttpError, match="the KEM given"):
        ohttp.parse_key_config(bytes.fromhex(A_CONFIG), _kem=hpke_pq.MLKEM1024_P384)


# ── RFC 9292 section 5 ───────────────────────────────────────────────────────
# Extracted from the RFC text (Figures 8, 11 and 13), whitespace removed.
FIG8 = (
    "0003474554056874747073000a2f68656c6c6f2e747874406c0a757365722d61"
    "67656e74346375726c2f372e31362e33206c69626375726c2f372e31362e3320"
    "4f70656e53534c2f302e392e376c207a6c69622f312e322e3304686f73740f77"
    "77772e6578616d706c652e636f6d0f6163636570742d6c616e67756167650665"
    "6e2c206d690000"
)
FIG11 = (
    "0340660772756e6e696e670a22736c65657020313522004067046c696e6b233c"
    "2f7374796c652e6373733e3b2072656c3d7072656c6f61643b2061733d737479"
    "6c65046c696e6b243c2f7363726970742e6a733e3b2072656c3d7072656c6f61"
    "643b2061733d7363726970740040c804646174651d4d6f6e2c203237204a756c"
    "20323030392031323a32383a353320474d540673657276657206417061636865"
    "0d6c6173742d6d6f6469666965641d5765642c203232204a756c203230303920"
    "31393a31353a353620474d5404657461671422333461613338372d642d313536"
    "3865623030220d6163636570742d72616e6765730562797465730e636f6e7465"
    "6e742d6c656e67746802353104766172790f4163636570742d456e636f64696e"
    "670c636f6e74656e742d747970650a746578742f706c61696e003348656c6c6f"
    "20576f726c6421204d7920636f6e74656e7420696e636c756465732061207472"
    "61696c696e672043524c462e0d0a0000"
)
FIG13 = (
    "0140c8001d5468697320636f6e74656e7420636f6e7461696e732043524c462e"
    "0d0a0d07747261696c65720474657874"
)


def test_the_rfc_9292_known_length_request_is_encoded_byte_for_byte():
    headers = [
        ("User-Agent", "curl/7.16.3 libcurl/7.16.3 OpenSSL/0.9.7l zlib/1.2.3"),
        ("Host", "www.example.com"),
        ("Accept-Language", "en, mi"),
    ]
    assert ohttp.encode_request("GET", "https", "", "/hello.txt", headers).hex() == FIG8
    request = ohttp.decode_request(bytes.fromhex(FIG8))
    assert (request.method, request.scheme, request.authority, request.path) == ("GET", "https", "", "/hello.txt")
    assert request.headers[1] == (b"host", b"www.example.com")
    # Truncated (section 3.8): the last two bytes removed mean the same.
    assert ohttp.decode_request(bytes.fromhex(FIG8[:-4])) == request


def test_the_rfc_9292_known_length_response_reads():
    response = ohttp.decode_response(bytes.fromhex(FIG13))
    assert response.status == 200 and response.headers == []
    assert response.content == b"This content contains CRLF.\r\n"


def test_the_rfc_9292_indeterminate_response_skips_its_informational_responses():
    response = ohttp.decode_response(bytes.fromhex(FIG11))
    assert response.status == 200
    assert response.header("content-type") == "text/plain"
    assert response.header("server") == "Apache"
    assert response.content == b"Hello World! My content includes a trailing CRLF.\r\n"


@pytest.mark.parametrize(
    "raw",
    [
        "00",  # a request, not a response
        "01",  # the status missing
        "014258",  # status 600
        "0140c8000501",  # content longer than the message
        "0140c80000000001",  # non-zero padding
    ],
)
def test_an_invalid_binary_response_is_refused(raw):
    with pytest.raises(ohttp.BinaryHttpError):
        ohttp.decode_response(bytes.fromhex(raw))


def test_a_response_round_trips():
    raw = ohttp.encode_response(201, [("Content-Type", "application/json")], b'{"a":1}')
    response = ohttp.decode_response(raw)
    assert (response.status, response.header("Content-Type"), response.content) == (201, "application/json", b'{"a":1}')


# ── the suite confidential inference uses ───────────────────────────────────


def _suite_key(key_id: int = 7):
    sk, pk = hpke_pq.MLKEM1024_P384.derive_keypair(bytes([key_id]) * 32)
    config = struct.pack(">BH", key_id, ohttp.KEM_MLKEM1024_P384) + pk + struct.pack(">HHH", 4, 2, 2)
    return sk, ohttp.parse_key_config(config)


def test_the_one_suite_is_mlkem1024_p384_hkdf_sha384_aes_256_gcm():
    assert ohttp.SUITE == (0x0051, 0x0002, 0x0002)
    assert ohttp._NPK == {0x0051: 1665}
    _, cfg = _suite_key()
    assert len(cfg.raw) == 1674 and len(cfg.public_key) == 1665


def test_the_inference_suite_round_trips():
    raw_sk, cfg = _suite_key()
    kem, kdf, aead = ohttp.SUITE
    inner = ohttp.encode_request("POST", "https", "", "/v1/chat/completions", [("content-type", "application/json")], b"{}")
    enc_request, ctx = ohttp.encapsulate_request(cfg, inner, kdf_id=kdf, aead_id=aead)
    assert enc_request[:7] == struct.pack(">BHHH", 7, kem, kdf, aead)
    assert len(enc_request) == 7 + 1665 + len(inner) + 16
    request, gctx = ohttp.decapsulate_request(raw_sk, cfg, enc_request)
    assert ohttp.decode_request(request).path == "/v1/chat/completions"
    answer = ohttp.encode_response(200, [("content-type", "application/json")], b'{"ok":true}')
    assert ohttp.decode_response(ctx.open(gctx.seal(answer))).content == b'{"ok":true}'
    other_sk, _ = _suite_key(8)
    with pytest.raises(ohttp.OhttpError):
        ohttp.decapsulate_request(other_sk, cfg, enc_request)


def test_the_sdks_encapsulation_opens_with_cryptographys_own_hpke():
    hpke = pytest.importorskip(
        "cryptography.hazmat.primitives.hpke", reason="cryptography before 50 has no HPKE module"
    )
    raw_sk, cfg = _suite_key()
    kem, kdf, aead = ohttp.SUITE
    enc_request, _ = ohttp.encapsulate_request(cfg, b"a request", kdf_id=kdf, aead_id=aead)
    hdr = enc_request[:7]
    suite = hpke.Suite(hpke.KEM.MLKEM1024_P384, hpke.KDF.HKDF_SHA384, hpke.AEAD.AES_256_GCM)
    private = hpke.MLKEM1024P384PrivateKey(*hpke_pq.MLKEM1024_P384.private_key_objects(raw_sk))
    assert suite.decrypt(enc_request[7:], private, info=b"message/bhttp request\x00" + hdr) == b"a request"


def test_the_response_is_keyed_by_the_suites_kdf():
    """RFC 9458 section 4.4: the response's Extract and Expand are the suite's
    KDF, HKDF-SHA384 here; a response keyed with HKDF-SHA256 does not open."""
    raw_sk, cfg = _suite_key()
    _, kdf, aead = ohttp.SUITE
    enc_request, ctx = ohttp.encapsulate_request(cfg, b"q", kdf_id=kdf, aead_id=aead)
    _, gctx = ohttp.decapsulate_request(raw_sk, cfg, enc_request)
    assert ctx._kdf_id == gctx._kdf_id == ohttp.KDF_HKDF_SHA384  # noqa: SLF001
    nonce = bytes(32)
    sealed = gctx.seal(b"answer", _response_nonce=nonce)
    from cryptography.hazmat.primitives import hashes, hmac
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand

    # HKDF-SHA384 written out here: Extract(enc ‖ response_nonce, secret), then "key" and "nonce".
    h = hmac.HMAC(gctx._enc + nonce, hashes.SHA384())  # noqa: SLF001
    h.update(gctx._secret)  # noqa: SLF001
    prk = h.finalize()
    key = HKDFExpand(hashes.SHA384(), 32, b"key").derive(prk)
    iv = HKDFExpand(hashes.SHA384(), 12, b"nonce").derive(prk)
    assert AESGCM(key).decrypt(iv, sealed[32:], b"") == b"answer"
    gctx._kdf_id = ohttp.KDF_HKDF_SHA256  # noqa: SLF001
    with pytest.raises(ohttp.OhttpError):
        ctx.open(gctx.seal(b"answer"))


def test_check_available_says_mlkem1024_p384_is_there():
    ohttp.check_available()


def test_check_available_says_when_ml_kem_is_missing(monkeypatch):
    def missing(_sk):
        raise hpke_pq.HpkeError("MLKEM1024-P384 needs ML-KEM-1024 from cryptography")

    monkeypatch.setattr(hpke_pq.MLKEM1024_P384, "public_key", missing)
    with pytest.raises(ohttp.OhttpError, match="MLKEM1024-P384 is not available"):
        ohttp.check_available()


# ── draft-ietf-ohai-chunked-ohttp-05: a chunked response ────────────────────

CHUNKED = json.loads(
    (VECTOR_DIR / "chunked_ohttp_vectors.json").read_text(
        encoding="utf-8"
    )
)


def _draft_reader():
    a = CHUNKED["draft_example"]
    return ohttp.ChunkedResponseReader(
        bytes.fromhex(a["secret"]), bytes.fromhex(a["enc"]), ohttp.AEAD_AES_128_GCM, kdf_id=ohttp.KDF_HKDF_SHA256
    )


def test_the_drafts_chunked_response_is_sealed_and_opened_byte_for_byte():
    a = CHUNKED["draft_example"]
    sealer = ohttp.ChunkSealer(
        bytes.fromhex(a["secret"]),
        bytes.fromhex(a["enc"]),
        ohttp.AEAD_AES_128_GCM,
        bytes.fromhex(a["response_nonce"]),
        kdf_id=ohttp.KDF_HKDF_SHA256,
    )
    chunks = [bytes.fromhex(c) for c in a["chunks"]]
    body = sealer.response_nonce + b"".join(sealer.seal(c, last=i + 1 == len(chunks)) for i, c in enumerate(chunks))
    assert body.hex() == a["encapsulated_response"]
    assert ohttp.open_chunked_response(_draft_reader(), body) == chunks
    base = bytes.fromhex(a["aead_nonce"])
    assert [ohttp._chunk_nonce(base, i).hex() for i in range(3)] == a["chunk_nonces"]  # noqa: SLF001


def test_a_chunked_response_opens_as_its_bytes_arrive_one_at_a_time():
    a = CHUNKED["draft_example"]
    body = bytes.fromhex(a["encapsulated_response"])
    reader = _draft_reader()
    got = []
    for b in body:
        got.extend(reader.feed(bytes([b])))
    got.append(reader.close())
    assert got == [bytes.fromhex(c) for c in a["chunks"]]
    assert reader.chunks == 3


def _gateway_reader_of(case):
    ikm = bytes.fromhex(CHUNKED["ikm"])
    sk, _ = hpke_pq.MLKEM1024_P384.derive_keypair(ikm)
    config = ohttp.parse_key_config(bytes.fromhex(CHUNKED["key_config"]))
    _req, gw = ohttp.decapsulate_request(sk, config, bytes.fromhex(case["enc_request"]))
    assert gw._kdf_id == ohttp.KDF_HKDF_SHA384  # noqa: SLF001
    return ohttp.ChunkedResponseReader(gw._chunked_secret, gw._enc, gw._aead_id, kdf_id=gw._kdf_id)  # noqa: SLF001


@pytest.mark.parametrize("case", CHUNKED["cases"], ids=lambda c: c["name"])
def test_the_gateways_stream_vectors_open_and_their_refusals_are_refused(case):
    assert ohttp.open_chunked_response(_gateway_reader_of(case), bytes.fromhex(case["encapsulated_response"])) == [
        bytes.fromhex(c) for c in case["chunks"]
    ]
    for r in case["refused"]:
        with pytest.raises(ohttp.OhttpError):
            ohttp.open_chunked_response(_gateway_reader_of(case), bytes.fromhex(r["body"]))


def test_a_stream_without_its_final_chunk_is_truncated_not_ended():
    case = CHUNKED["cases"][0]
    dropped = next(r for r in case["refused"] if r["what"] == "the final chunk dropped")
    reader = _gateway_reader_of(case)
    opened = reader.feed(bytes.fromhex(dropped["body"]))
    assert opened == [bytes.fromhex(c) for c in case["chunks"][:-1]], "what came opens"
    with pytest.raises(ohttp.StreamTruncated):
        reader.close()


def test_chunks_in_another_order_are_refused_at_the_first_out_of_place():
    case = CHUNKED["cases"][0]
    swapped = next(r for r in case["refused"] if r["what"] == "two chunks swapped")
    reader = _gateway_reader_of(case)
    with pytest.raises(ohttp.OhttpError, match="out of order"):
        reader.feed(bytes.fromhex(swapped["body"]))
    with pytest.raises(ohttp.OhttpError):
        reader.feed(b"")  # the refused chunk is refused again, never skipped


def test_a_chunk_passed_off_as_final_is_refused():
    case = CHUNKED["cases"][0]
    passed = next(r for r in case["refused"] if r["what"] == "a chunk passed off as final")
    reader = _gateway_reader_of(case)
    reader.feed(bytes.fromhex(passed["body"]))
    with pytest.raises(ohttp.OhttpError):
        reader.close()


def test_the_chunked_secret_is_the_drafts_label_on_both_halves():
    sk, pk = hpke_pq.MLKEM1024_P384.derive_keypair(bytes(32))
    raw = struct.pack(">BH", 1, ohttp.KEM_MLKEM1024_P384) + pk + struct.pack(">HHH", 4, 2, 2)
    config = ohttp.parse_key_config(raw)
    enc_request, client = ohttp.encapsulate_request(config, b"x", kdf_id=2, aead_id=2)
    _r, gw = ohttp.decapsulate_request(sk, config, enc_request)
    assert client._chunked_secret == gw._chunked_secret != gw._secret  # noqa: SLF001
    sealer = gw.chunked()
    body = sealer.response_nonce + sealer.seal(b"a") + sealer.seal(b"", last=True)
    assert ohttp.open_chunked_response(client.chunked_reader(), body) == [b"a", b""]
    with pytest.raises(ohttp.OhttpError):
        sealer.seal(b"after")


def test_a_reader_limited_to_one_chunk_keeps_the_rest_for_later():
    a = CHUNKED["draft_example"]
    reader = _draft_reader()
    assert reader.feed(bytes.fromhex(a["encapsulated_response"]), limit=1) == [b"\x01"]
    assert reader.feed(b"") == [bytes.fromhex("40c8")]
    assert reader.close() == b""


def test_nothing_is_taken_after_the_final_chunk_closed():
    a = CHUNKED["draft_example"]
    reader = _draft_reader()
    ohttp.open_chunked_response(reader, bytes.fromhex(a["encapsulated_response"]))
    with pytest.raises(ohttp.OhttpError, match="closed"):
        reader.feed(b"")
    with pytest.raises(ohttp.OhttpError, match="closed"):
        reader.close()
