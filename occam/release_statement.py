"""Signed release statements: which measurements a release of oCCAM puts in service.

Every deployment of oCCAM moves the decision plane's measurement, and a
Relying Party that pins it by value (``occam-share-releaser
--decision-plane-measurement``) stops at the next deployment. A
release statement names the measurements a release puts in service, signed
OFFLINE by a release key the operator keeps off the control plane; a Relying
Party pins that key once (``--release-key``) and accepts every
decision-plane measurement a valid statement names.

This module is the one implementation of the format in the SDK: the canonical
payload, the signature, the verification against pinned keys and its
refusals, in a fixed order. The release key's holder signs with it (an
operator tool); ``occam.share_releaser`` and ``occam-image releaser`` verify
with it. Its test vectors are written outside it.

THE FORMAT

An in-toto Statement v1 in a DSSE envelope (read in
the in-toto attestation framework's ``spec/v1`` and DSSE's ``envelope.md`` and
``protocol.md``)::

    envelope = {"payloadType": "application/vnd.in-toto+json",
                "payload": base64(payload),
                "signatures": [{"keyid": <RFC 7638 thumbprint>, "sig": base64(r || s)}]}
    payload  = canonical JSON of
               {"_type": "https://in-toto.io/Statement/v1",
                "subject": [{"name": "occam-decision-plane",
                             "digest": {"occam-measurement": <96 hex>}},
                            {"name": "occam-image:<12 hex>",
                             "digest": {"occam-measurement": <96 hex>}}, ...],
                "predicateType": "https://occam.ovhcloud.com/release-statement/v1",
                "predicate": {"version": "occam/release-statement/v1",
                              "commit": <40 hex>,
                              "released_at": "YYYY-MM-DDTHH:MM:SSZ",
                              "decision_plane": {"measurement": <96 hex>},
                              "images": [{"image_id": <12 hex>,
                                          "measurement": <96 hex>,
                                          "root_hash": <64 hex>}, ...]}}
    signed   = PAE("application/vnd.in-toto+json", payload)
             = "DSSEv1" SP len(type) SP type SP len(payload) SP payload

``base64`` is the standard alphabet with padding (DSSE); canonical JSON is
``json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True)``, every
value ASCII; hex is lowercase; ``images`` is sorted by ``image_id`` without
duplicates, at most 64, and may be empty; ``subject`` is derived from the
predicate (the decision plane first, then each image in order) and must equal
it. The signature is ECDSA P-256 over SHA-256, written raw (``r || s``, 64
bytes), with RFC 6979 nonces when signed here.

WHY THESE CHOICES

* ``application/vnd.in-toto+json``: the payload type the in-toto framework
  mandates for a Statement in DSSE, so that a tool that reads in-toto (and,
  a public transparency log) recognises it. The subject digest is a custom
  algorithm name, ``occam-measurement``, which in-toto's digest set allows:
  a launch measurement is not the SHA-384 of a file, and calling it
  ``sha384`` would let a tool match it against one.
* ECDSA P-256 (ES256), not Ed25519: statements are verified in the browser
  too (WebCrypto, where P-256 verification is universal and Ed25519 is not
  yet), the SDK and the share releaser already
  verify P-256, and the key id is the RFC 7638 thumbprint the tenant keys use.
* ``r || s`` raw, not DER: what WebCrypto verifies and what every other ES256
  signature of this project carries. The cost: Sigstore's tooling
  expects DER, so a statement logged in Rekor will need its signature
  converted, or a second signature.
* Canonical payload, checked: the payload is refused unless it is exactly the
  canonical encoding of what it says, so that a statement has one byte form
  (duplicate keys, whitespace and key order cannot change what two readers
  see under one signature).
* Not an OKMS key: the release key exists to keep the operator's
  administrator from publishing alone; a key the
  control plane can use is the operator's.

RETIREMENT

A statement may carry, in its predicate, an optional ``retires``: a list of
1 to :data:`MAX_RETIRES` decision-plane measurements (96 lowercase hex,
sorted, each once, never the statement's own ``decision_plane``
measurement), which the release key holder withdraws::

    "predicate": {..., "images": [...], "retires": [<96 hex>, ...]}

Absent, the statement retires nothing, and its bytes are those of a
statement written before the field existed (``statement_of`` writes the
key only when the list is not empty; an empty list is refused, so that one
release has one byte form). A retirement is permanent for every reader that
applies :func:`retired_measurements`: once a statement it accepts retires a
measurement, no statement naming that measurement is accepted again, earlier
or later, by the same key or another pinned one. The measurement is not
removed from ``subject``: the subjects are the decision plane and the images
a release puts in service, and a retired value is not one.

**An older verifier refuses a retiring statement whole**: its ``_release_of``
requires the predicate to be exactly ``version, commit, released_at,
decision_plane, images`` and answers ``predicate``. In a release log that
refuses the whole log (``read_log`` refuses a log any entry of which does
not verify), so a share releaser of an SDK before this change then refuses
every measurement the log names (fail closed: it serves only the values
pinned by value), and so does any browser verifier that does not know the
field. Upgrade every reader before the first retirement is
appended.

WHAT A STATEMENT DOES NOT SAY

It carries no expiry: a measurement once stated stays acceptable to whoever
keeps its statement until a later statement retires it, or the reader stops
accepting it (``--max-statement-age``, ``--release-log-min-index`` of the
share releasers). A Relying Party reading a directory may also retire one by
removing the statement. A statement alone does not show a reader that no
other statement was signed in secret: the release log
(:mod:`occam.release_log`) does.
"""

from __future__ import annotations

import base64
import binascii
import dataclasses
import datetime
import json
import pathlib
import re
from collections.abc import Iterable, Mapping
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .errors import VerificationError
from .signer_evidence import jwk_thumbprint

__all__ = [
    "DECISION_PLANE_SUBJECT",
    "DIGEST_NAME",
    "IMAGE_SUBJECT_PREFIX",
    "MAX_IMAGES",
    "MAX_RETIRES",
    "MAX_STATEMENT_BYTES",
    "PAYLOAD_TYPE",
    "PREDICATE_TYPE",
    "REFUSALS",
    "STATEMENT_SUFFIX",
    "STATEMENT_TYPE",
    "VERSION",
    "Image",
    "Release",
    "ReleaseStatementError",
    "canonical_json",
    "envelope_text",
    "key_id",
    "load_public_key",
    "pae",
    "payload_of",
    "read_statements",
    "retired_measurements",
    "statement_of",
    "verify",
]

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://occam.ovhcloud.com/release-statement/v1"
VERSION = "occam/release-statement/v1"
DECISION_PLANE_SUBJECT = "occam-decision-plane"
IMAGE_SUBJECT_PREFIX = "occam-image:"
DIGEST_NAME = "occam-measurement"
MAX_IMAGES = 64
# The measurements one statement may retire.
MAX_RETIRES = 64
# A statement file is read whole: a few kilobytes at 64 images.
MAX_STATEMENT_BYTES = 64 * 1024
# The files a directory of statements is read for.
STATEMENT_SUFFIX = ".dsse.json"
MAX_STATEMENT_FILES = 1024

# The refusals, in the order a verifier meets them: the envelope, then its
# signature, then what the signed payload says. A statement is refused at the
# first rule it breaks, with that rule's code.
REFUSALS = (
    "envelope",          # not a JSON object of exactly payloadType, payload, signatures; bad base64
    "payload_type",      # not application/vnd.in-toto+json
    "signature_count",   # not exactly one signature
    "keyid",             # not the thumbprint of a pinned key
    "signature",         # not 64 bytes, or does not verify under that key
    "payload",           # not UTF-8 JSON, or not its own canonical encoding
    "statement",         # not exactly _type, subject, predicateType, predicate; _type not in-toto v1
    "predicate_type",    # not this format's
    "predicate",         # not exactly version, commit, released_at, decision_plane, images[, retires]
    "version",           # not occam/release-statement/v1
    "commit",            # not 40 lowercase hex
    "released_at",       # not YYYY-MM-DDTHH:MM:SSZ, a real UTC date
    "decision_plane",    # not {"measurement": <96 lowercase hex>}
    "images",            # an entry malformed, more than 64, unsorted or repeated
    "retires",           # empty, more than 64, malformed, unsorted, repeated, or its own measurement
    "subject",           # not the subjects the predicate derives
)


class ReleaseStatementError(VerificationError):
    """A release statement refused; ``code`` is one of :data:`REFUSALS`."""

    def __init__(self, code: str, message: str) -> None:
        if code not in REFUSALS:
            raise ValueError(f"unknown refusal code {code!r}")
        super().__init__(f"{code}: {message}")
        self.code = code


def _refuse(code: str, message: str) -> ReleaseStatementError:
    return ReleaseStatementError(code, message)


_HEX = re.compile(r"[0-9a-f]+")
_RELEASED_AT = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z")


def _is_hex(value: Any, length: int) -> bool:
    return isinstance(value, str) and len(value) == length and _HEX.fullmatch(value) is not None


def _real_utc(value: str) -> bool:
    m = _RELEASED_AT.fullmatch(value)
    if m is None:
        return False
    try:
        datetime.datetime(*(int(g) for g in m.groups()))
    except ValueError:
        return False
    return True


@dataclasses.dataclass(frozen=True)
class Image:
    """An inference (or any oCCAM) image a release puts in service."""

    image_id: str
    measurement: str
    root_hash: str


@dataclasses.dataclass(frozen=True)
class Release:
    """What a statement says: the decision plane's measurement, the commit,
    the date, and the images (sorted by ``image_id``)."""

    decision_plane_measurement: str
    commit: str
    released_at: str
    images: tuple[Image, ...] = ()
    #: The decision-plane measurements this statement retires, sorted, each
    #: once; empty retires nothing.
    retires: tuple[str, ...] = ()


def _check_commit(commit: Any) -> None:
    if not _is_hex(commit, 40):
        raise _refuse("commit", f"{str(commit)[:80]!r} is not 40 lowercase hex (git rev-parse HEAD)")


def _check_released_at(value: Any) -> None:
    if not isinstance(value, str) or not _real_utc(value):
        raise _refuse("released_at", f"{str(value)[:80]!r} is not YYYY-MM-DDTHH:MM:SSZ, a UTC date")


def _check_decision_plane(measurement: Any) -> None:
    if not _is_hex(measurement, 96):
        raise _refuse("decision_plane", f"measurement {str(measurement)[:100]!r} "
                                        "is not 96 lowercase hex (48 bytes)")


def _check_images(images: Any) -> None:
    if not isinstance(images, tuple) or len(images) > MAX_IMAGES:
        raise _refuse("images", f"a list of at most {MAX_IMAGES} images")
    previous = None
    for i, im in enumerate(images):
        if not isinstance(im, Image):
            raise _refuse("images", f"entry {i} is not exactly image_id, measurement, root_hash")
        if not _is_hex(im.image_id, 12):
            raise _refuse("images", f"entry {i}: image_id {str(im.image_id)[:40]!r} is not 12 lowercase hex")
        if not _is_hex(im.measurement, 96):
            raise _refuse("images", f"entry {i}: measurement is not 96 lowercase hex")
        if not _is_hex(im.root_hash, 64):
            raise _refuse("images", f"entry {i}: root_hash is not 64 lowercase hex")
        if previous is not None and im.image_id <= previous:
            raise _refuse("images", f"entry {i}: image_id {im.image_id} not after {previous} "
                                    "(sorted, each image once)")
        previous = im.image_id


def _check_retires(retires: Any, own: str) -> None:
    """``retires``' rules: a tuple of 0 to MAX_RETIRES
    measurements, 96 lowercase hex, sorted, each once, not ``own``."""
    if not isinstance(retires, tuple) or len(retires) > MAX_RETIRES:
        raise _refuse("retires", f"a list of at most {MAX_RETIRES} decision-plane measurements")
    previous = None
    for i, m in enumerate(retires):
        if not _is_hex(m, 96):
            raise _refuse("retires", f"entry {i}: {str(m)[:100]!r} is not 96 lowercase hex (48 bytes)")
        if m == own:
            raise _refuse("retires", f"entry {i}: a statement cannot retire its own decision plane")
        if previous is not None and m <= previous:
            raise _refuse("retires", f"entry {i}: not after the one before (sorted, each once)")
        previous = m


def _check_release(r: Release) -> None:
    """The predicate's rules, in :data:`REFUSALS`' order, on a Release."""
    _check_commit(r.commit)
    _check_released_at(r.released_at)
    _check_decision_plane(r.decision_plane_measurement)
    _check_images(r.images)
    _check_retires(r.retires, r.decision_plane_measurement)


def canonical_json(obj: Any) -> bytes:
    """The one byte form of a payload: sorted keys, no whitespace, ASCII."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def _subjects(r: Release) -> list[dict[str, Any]]:
    out = [{"name": DECISION_PLANE_SUBJECT, "digest": {DIGEST_NAME: r.decision_plane_measurement}}]
    out += [{"name": IMAGE_SUBJECT_PREFIX + im.image_id, "digest": {DIGEST_NAME: im.measurement}}
            for im in r.images]
    return out


def statement_of(release: Release) -> dict[str, Any]:
    """The in-toto Statement of ``release`` (checked first)."""
    _check_release(release)
    predicate: dict[str, Any] = {
        "version": VERSION,
        "commit": release.commit,
        "released_at": release.released_at,
        "decision_plane": {"measurement": release.decision_plane_measurement},
        "images": [dataclasses.asdict(im) for im in release.images],
    }
    # Only when it retires something: a statement that retires nothing keeps
    # the bytes it had before the field existed.
    if release.retires:
        predicate["retires"] = list(release.retires)
    return {
        "_type": STATEMENT_TYPE,
        "subject": _subjects(release),
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def payload_of(release: Release) -> bytes:
    """The canonical payload bytes of ``release``: what is signed, base64'd."""
    return canonical_json(statement_of(release))


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE's pre-authentication encoding (``protocol.md``): what the key signs."""
    t = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _p256(key: Any, what: str) -> None:
    if not isinstance(key, (ec.EllipticCurvePublicKey, ec.EllipticCurvePrivateKey)) or \
            not isinstance(key.curve, ec.SECP256R1):
        raise ValueError(f"{what} is not an ECDSA P-256 key")


def key_id(key: ec.EllipticCurvePublicKey | ec.EllipticCurvePrivateKey) -> str:
    """The statement's ``keyid``: the RFC 7638 thumbprint of the P-256 key."""
    _p256(key, "the release key")
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    n = pub.public_numbers()

    def b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).decode().rstrip("=")

    return jwk_thumbprint({"crv": "P-256", "kty": "EC", "x": b64u(n.x.to_bytes(32, "big")),
                           "y": b64u(n.y.to_bytes(32, "big"))})


def load_public_key(pem: bytes | str) -> ec.EllipticCurvePublicKey:
    """A pinned release key: a PEM SubjectPublicKeyInfo, P-256 only."""
    if isinstance(pem, str):
        pem = pem.encode()
    try:
        key = serialization.load_pem_public_key(pem)
    except ValueError as e:
        raise ValueError(f"not a PEM public key: {e}") from None
    _p256(key, "the pinned release key")
    return key  # type: ignore[return-value]


def load_private_key(pem: bytes, password: bytes | None) -> ec.EllipticCurvePrivateKey:
    """The release key, from its (encrypted) PKCS#8 PEM; P-256 only.

    An OPERATOR tool: only the holder of the release key signs statements;
    a customer verifies them (:func:`verify`, :func:`read_statements`). Not
    part of the customer's supported surface (absent from ``__all__``)."""
    try:
        key = serialization.load_pem_private_key(pem, password=password)
    except (ValueError, TypeError) as e:
        raise ValueError(f"cannot read the release key: {e}") from None
    _p256(key, "the release key")
    return key  # type: ignore[return-value]


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def _unb64(text: Any, what: str) -> bytes:
    """Standard base64 with padding, canonical only (one text per byte string)."""
    if not isinstance(text, str):
        raise _refuse("envelope", f"{what} is not a string")
    try:
        raw = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        raise _refuse("envelope", f"{what} is not standard base64") from None
    if _b64(raw) != text:
        raise _refuse("envelope", f"{what} is not canonical padded base64")
    return raw


def sign(release: Release, private_key: ec.EllipticCurvePrivateKey) -> dict[str, Any]:
    """The DSSE envelope of ``release`` signed by ``private_key`` (RFC 6979).

    An OPERATOR tool, as :func:`load_private_key`: not part of the customer's
    supported surface (absent from ``__all__``)."""
    _p256(private_key, "the release key")
    payload = payload_of(release)
    der = private_key.sign(pae(PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    return {"payloadType": PAYLOAD_TYPE, "payload": _b64(payload),
            "signatures": [{"keyid": key_id(private_key), "sig": _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}]}


def envelope_text(envelope: Mapping[str, Any]) -> str:
    """The envelope as a file holds it: indented JSON, one trailing newline."""
    return json.dumps(envelope, indent=2) + "\n"


def _keys_by_id(keys: Iterable[ec.EllipticCurvePublicKey]) -> dict[str, ec.EllipticCurvePublicKey]:
    out = {}
    for k in keys:
        out[key_id(k)] = k
    if not out:
        raise ValueError("no pinned release key: a statement can be verified only against one")
    return out


def _release_of(statement: Any) -> Release:
    if not isinstance(statement, dict) or set(statement) != {"_type", "subject", "predicateType", "predicate"} \
            or statement["_type"] != STATEMENT_TYPE:
        raise _refuse("statement", f"not an in-toto Statement v1 of exactly _type, subject, predicateType, "
                                   f"predicate ({STATEMENT_TYPE})")
    if statement["predicateType"] != PREDICATE_TYPE:
        raise _refuse("predicate_type", f"{str(statement['predicateType'])[:120]!r} is not {PREDICATE_TYPE}")
    p = statement["predicate"]
    keys = {"version", "commit", "released_at", "decision_plane", "images"}
    if not isinstance(p, dict) or set(p) not in (keys, keys | {"retires"}):
        raise _refuse("predicate", "not exactly version, commit, released_at, decision_plane, images "
                                   "(and optionally retires)")
    if p["version"] != VERSION:
        raise _refuse("version", f"{str(p['version'])[:80]!r} is not {VERSION}")
    _check_commit(p["commit"])
    _check_released_at(p["released_at"])
    dp = p["decision_plane"]
    if not isinstance(dp, dict) or set(dp) != {"measurement"}:
        raise _refuse("decision_plane", "not exactly {\"measurement\": <96 hex>}")
    _check_decision_plane(dp["measurement"])
    images = p["images"]
    if not isinstance(images, list):
        raise _refuse("images", "not a list")
    parsed = []
    for i, im in enumerate(images):
        parsed.append(Image(im["image_id"], im["measurement"], im["root_hash"])
                      if isinstance(im, dict) and set(im) == {"image_id", "measurement", "root_hash"} else im)
    _check_images(tuple(parsed))
    retires: tuple[str, ...] = ()
    if "retires" in p:
        if not isinstance(p["retires"], list) or not p["retires"]:
            raise _refuse("retires", "not a non-empty list (omit the key to retire nothing)")
        retires = tuple(p["retires"])
        _check_retires(retires, dp["measurement"])
    release = Release(dp["measurement"], p["commit"], p["released_at"], tuple(parsed), retires)
    if statement["subject"] != _subjects(release):
        raise _refuse("subject", "the subjects are not the decision plane then each image, as the predicate names them")
    return release


def verify(envelope: Mapping[str, Any] | bytes | str, keys: Iterable[ec.EllipticCurvePublicKey]) -> Release:
    """The Release a statement says, once verified under one of ``keys``.

    Raises :class:`ReleaseStatementError` at the first rule broken, in
    :data:`REFUSALS`' order; ``ValueError`` when ``keys`` is empty or not
    P-256 (a caller's error, not the statement's).
    """
    by_id = _keys_by_id(keys)
    if isinstance(envelope, (bytes, str)):
        try:
            envelope = json.loads(envelope)
        except (ValueError, UnicodeDecodeError):
            raise _refuse("envelope", "not JSON") from None
    if not isinstance(envelope, dict) or set(envelope) != {"payloadType", "payload", "signatures"}:
        raise _refuse("envelope", "not a JSON object of exactly payloadType, payload, signatures")
    payload = _unb64(envelope["payload"], "payload")
    sigs = envelope["signatures"]
    if not isinstance(sigs, list) or not all(isinstance(s, dict) and set(s) == {"keyid", "sig"} for s in sigs):
        raise _refuse("envelope", "signatures is not a list of {keyid, sig}")
    raw_sigs = [(s["keyid"], _unb64(s["sig"], "a signature")) for s in sigs]
    if envelope["payloadType"] != PAYLOAD_TYPE:
        raise _refuse("payload_type", f"{str(envelope['payloadType'])[:120]!r} is not {PAYLOAD_TYPE}")
    if len(raw_sigs) != 1:
        raise _refuse("signature_count", f"{len(raw_sigs)} signatures; a statement carries exactly one")
    kid, sig = raw_sigs[0]
    key = by_id.get(kid) if isinstance(kid, str) else None
    if key is None:
        raise _refuse("keyid", f"{str(kid)[:80]!r} is not the thumbprint of a pinned release key")
    if len(sig) != 64:
        raise _refuse("signature", f"{len(sig)} bytes, not the 64 of raw r || s")
    r, s = int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")
    try:
        key.verify(encode_dss_signature(r, s), pae(PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise _refuse("signature", "does not verify under the pinned key it names") from None
    # Signature first, payload second: an unverified payload says nothing.
    try:
        statement = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise _refuse("payload", "not UTF-8 JSON") from None
    if canonical_json(statement) != payload:
        raise _refuse("payload", "not its own canonical encoding (sorted keys, no whitespace, ASCII, "
                                 "each key once)")
    return _release_of(statement)


def retired_measurements(releases: Iterable[Release]) -> frozenset[str]:
    """Every decision-plane measurement any of ``releases`` retires:
    the one rule of a retirement, a union,
    whatever the order, so that no statement, earlier or later, brings a
    retired measurement back. Every reader removes these from what it
    accepts: :func:`occam.release_log.accepted_statements`, the share
    releasers' ``--release-statements`` and the inference proxy's."""
    return frozenset(m for r in releases for m in r.retires)


def read_statements(path: str | pathlib.Path, keys: Iterable[ec.EllipticCurvePublicKey]
                    ) -> tuple[list[tuple[pathlib.Path, Release]], list[tuple[pathlib.Path, str]]]:
    """Every statement at ``path`` (one file, or a directory's ``*.dsse.json``),
    verified: ``(accepted, refused)``, each refusal with its reason. A file
    refused never widens what is accepted; an unreadable directory raises
    ``OSError``."""
    keys = list(keys)
    _keys_by_id(keys)
    p = pathlib.Path(path)
    files = sorted(p.glob("*" + STATEMENT_SUFFIX)) if p.is_dir() else [p]
    if len(files) > MAX_STATEMENT_FILES:
        raise OSError(f"{p}: more than {MAX_STATEMENT_FILES} statement files")
    accepted, refused = [], []
    for f in files:
        try:
            with open(f, "rb") as fh:
                data = fh.read(MAX_STATEMENT_BYTES + 1)
        except OSError as e:
            if f == p:
                raise
            refused.append((f, f"unreadable: {e}"))
            continue
        if len(data) > MAX_STATEMENT_BYTES:
            refused.append((f, f"larger than {MAX_STATEMENT_BYTES} bytes"))
            continue
        try:
            accepted.append((f, verify(data, keys)))
        except ReleaseStatementError as e:
            refused.append((f, str(e)))
    return accepted, refused
