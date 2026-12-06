"""What the tenant signs, and oCCAM cannot widen - the client half.

# Why this module exists

oCCAM's gate 1 seals every whitelist row under a key that **oCCAM holds**. It
stops anyone who reaches the database, and it does not stop oCCAM - exactly
the objection of a competitor who refuses to run an attestation service: a
hosted verifier asks you to trust the host.

Gate 2 and signed policies answer it. The tenant signs, with
a P-256 key that never touches oCCAM's machines:

- the **set** of measurements it approves (:func:`sign_whitelist`);
- the **rotation** of that key, by the outgoing key (:func:`sign_key_rotation`);
- the **set of its policies** at an epoch (:func:`sign_policy_set`).

A measurement or a policy that oCCAM adds or modifies is not in what the tenant
signed, and it is refused. The property holds only if the signing happens
**somewhere other** than where oCCAM runs: import this module on your own
machine, never on the control plane.

# A single client-side implementation

This module is the one client implementation of each signed string; a
command-line tool that signs only imports it. The other half is on the service side, in Rust -
``occam_shared::whitelist_integrity`` and ``occam_shared::policy_set`` - and
the two agree on **bytes**, not on a description: both test suites carry the
same vectors, computed outside both implementations, and ``tests/test_tenant_signing.py`` checks this code against
them.

# Measurements at their full length

A measurement is 32 bytes (SHA-256: today a GPU measurement) or 48
(SHA-384: SEV-SNP ``MEASUREMENT``, TDX TD measurement), and nothing else. Every
signed string writes it as **one length byte (``0x20`` or ``0x30``), then the
digest**, and a list of them is sorted by that encoding - length first - and
deduplicated. The measurement-set and policy-set signatures and the policy
digest use ``v2`` domain tags for that encoding: a v1 signature does not
verify. A 32-byte prefix of a 48-byte measurement
is a different value, and matches nothing.

# What it does not do

It never asks the control plane what to sign. A policy is signed from **your**
definition: a service that handed the tenant the bytes to sign could slip a
modified policy into them and have it signed unread. Instead, **before**
registering the key, compare the digests from :func:`policy_digests` with the
ones ``GET /api/v1/policies/signature`` computes over the stored rows - which
is what :mod:`occam.enable_signed_policies` does.

The only dependency is ``cryptography``. Verifying a signature is arithmetic;
**signing** requires one nonce per signature, and a reused or badly drawn nonce
gives away the private key. This is not code to rewrite by hand.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import struct
import uuid as _uuid
from collections.abc import Iterable, Mapping
from typing import Any, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from .signer_evidence import jwk_thumbprint

__all__ = [
    "DIGEST_LENGTHS",
    "DOMAIN_KEYROT",
    "DOMAIN_POLICY",
    "DOMAIN_POLICY_SET",
    "DOMAIN_SET",
    "K8S_ALLOWLIST_MAX_BYTES",
    "K8S_ALLOWLIST_SCHEMA",
    "TCB_POSTURE_MAX_ADVISORIES",
    "TCB_POSTURE_MODES",
    "canonical_k8s_allowlist",
    "create_policy_body",
    "encode_policy",
    "generate_key",
    "load_key_file",
    "load_key_pem",
    "policy_digest",
    "policy_digests",
    "policy_set_signing_input",
    "private_key_pem",
    "prove_possession",
    "public_sec1",
    "public_sec1_hex",
    "read_k8s_allowlist",
    "rotation_signing_input",
    "set_signing_input",
    "sign",
    "sign_key_rotation",
    "sign_policy_set",
    "sign_whitelist",
    "signer_thumbprint",
    "tcb_posture_requirement",
    "verify_signature",
]

# The domain tags, copied from `occam_shared::whitelist_integrity` and
# `occam_shared::policy_set`. The trailing NUL is part of the tag: it prevents
# one domain from being a prefix of another, and therefore a measurement-set
# signature from being presented as a policy-set signature under the same key.
#
# v2 for the three that carry measurements: length-prefixed
# digests. The rotation carries keys and stays v1.
DOMAIN_SET = b"occam/whitelist-set/ecdsa-p256/v2\0"
DOMAIN_KEYROT = b"occam/whitelist-keyrot/ecdsa-p256/v1\0"
DOMAIN_POLICY_SET = b"occam/policy-set/ecdsa-p256/v2\0"
DOMAIN_POLICY = b"occam/policy/sha256/v2\0"
#: The tag of :func:`prove_possession`'s challenge: a local check, never sent,
#: under a domain of its own so that the signature it makes can never be read
#: as one of the four above.
DOMAIN_POSSESSION = b"occam/tenant-key-possession/local/v1\0"

#: The two lengths a measurement has, in bytes: SHA-256 and SHA-384.
DIGEST_LENGTHS = (32, 48)

TenantId = Union[str, _uuid.UUID]
Digest = Union[bytes, bytearray, str]


# ── inputs ───────────────────────────────────────────────────────────────


def _tenant(value: TenantId) -> _uuid.UUID:
    if isinstance(value, _uuid.UUID):
        return value
    try:
        return _uuid.UUID(str(value))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"the tenant is not a UUID: {value!r}") from exc


def _digest(value: Digest, what: str = "a measurement") -> bytes:
    """32 or 48 bytes, given as ``bytes`` or as hexadecimal (64 or 96 characters).

    Any other length is refused, never truncated nor padded.
    """
    if isinstance(value, str):
        try:
            raw = bytes.fromhex(value.strip())
        except ValueError as exc:
            raise ValueError(f"{what} is not hexadecimal: {value!r}") from exc
    else:
        raw = bytes(value)
    if len(raw) not in DIGEST_LENGTHS:
        raise ValueError(f"{what} is {len(raw)} bytes, not 32 (SHA-256) or 48 (SHA-384)")
    return raw


def _encoded(value: Digest, what: str = "a measurement") -> bytes:
    """``len ‖ digest``: one length byte, 0x20 or 0x30, then the 32 or 48 bytes."""
    raw = _digest(value, what)
    return bytes([len(raw)]) + raw


def _encoded_set(values: Iterable[Digest], what: str = "a measurement") -> list[bytes]:
    """The entries of a signed list: encoded, deduplicated, sorted by their encoding.

    Sorting the *encoded* bytes puts the length byte first, so every 32-byte
    digest sorts before every 48-byte one - the order the service uses.
    """
    return sorted({_encoded(v, what) for v in values})


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _sec1(value: bytes | str) -> bytes:
    raw = bytes.fromhex(value.strip()) if isinstance(value, str) else bytes(value)
    if len(raw) != 65 or raw[0] != 0x04:
        raise ValueError("an uncompressed SEC1 P-256 public key is 65 bytes and starts with 0x04")
    return raw


# ── keys ─────────────────────────────────────────────────────────────────


def generate_key() -> ec.EllipticCurvePrivateKey:
    """A fresh P-256 key. Keep it: losing it means you can no longer sign.

    A rotation needs a signature by the key you lost, and nothing resets a
    tenant's key: no route of the service and no tool of its operator. The
    only recovery is a new tenant. Keep a copy of the key somewhere else.
    """
    return ec.generate_private_key(ec.SECP256R1())


def private_key_pem(key: ec.EllipticCurvePrivateKey, password: bytes | None = None) -> bytes:
    """The key as PKCS#8 PEM, encrypted if ``password`` is given."""
    enc: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    )
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)


def load_key_pem(pem: bytes, password: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    """Loads a PEM private key and refuses anything that is not P-256."""
    key = serialization.load_pem_private_key(pem, password=password)
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise ValueError("this is not an EC private key")
    if key.curve.name != "secp256r1":
        raise ValueError(f"the key is on {key.curve.name}; oCCAM verifies only P-256 (secp256r1)")
    return key


def load_key_file(path: str | os.PathLike[str], password: bytes | None = None) -> ec.EllipticCurvePrivateKey:
    """:func:`load_key_pem` from a file."""
    with open(path, "rb") as fh:
        return load_key_pem(fh.read(), password)


def public_sec1(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> bytes:
    """The uncompressed SEC1 point the service stores: ``0x04 ‖ X ‖ Y``."""
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def public_sec1_hex(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> str:
    """:func:`public_sec1` in hexadecimal - the ``public_key`` of ``PUT /whitelist/key``."""
    return public_sec1(key).hex()


def signer_thumbprint(public_key: bytes | str | ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> str:
    """The RFC 7638 thumbprint of the tenant's key.

    This is the value ``GET /policies/signature`` returns in ``signer`` and
    that a result's ``policy.signer`` claim carries: what a Relying Party pins
    so that a key registered in the tenant's place shows. Computed by
    :func:`occam.signer_evidence.jwk_thumbprint`, not a second time.
    """
    if isinstance(public_key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        raw = public_sec1(public_key)
    else:
        raw = _sec1(public_key)
    return jwk_thumbprint({"crv": "P-256", "kty": "EC", "x": _b64u(raw[1:33]), "y": _b64u(raw[33:65])})


def prove_possession(key: ec.EllipticCurvePrivateKey) -> str:
    """Proves ``key`` signs: a fresh random challenge is signed with it and
    verified with the public key derived from it. Returns that public key,
    :func:`public_sec1_hex`, the value to register.

    Use it on the key **as loaded from its file** (:func:`load_key_file`),
    before registering its public half: a key held only in memory, or a file
    whose password was lost, is a key nobody will be able to sign with again,
    and a tenant whose registered key nobody holds can sign no new whitelist,
    policy set or enrolment credential.

    Nothing is sent: the challenge lives and dies here.

    :raises ValueError: the signature does not verify (a broken key or
        backend), or ``key`` is not a P-256 private key.
    """
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("not a P-256 private key: oCCAM verifies only P-256 (secp256r1)")
    challenge = DOMAIN_POSSESSION + os.urandom(32)
    public = public_sec1(key)
    if not verify_signature(public, challenge, sign(key, challenge)):
        raise ValueError("the key does not verify its own signature: it cannot sign for the tenant")
    return public.hex()


def sign(key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    """ECDSA P-256 / SHA-256, as DER. The service accepts DER or ``r‖s``; DER is unambiguous."""
    return key.sign(message, ec.ECDSA(hashes.SHA256()))


def verify_signature(public_key: bytes | str, message: bytes, signature: bytes | str) -> bool:
    """True if ``signature`` (DER or 64-byte ``r‖s``, bytes or hex) verifies.

    For checking locally what you are about to submit; the service redoes the
    verification over its own rows, and that is the one that counts.
    """
    sig = bytes.fromhex(signature) if isinstance(signature, str) else bytes(signature)
    if len(sig) == 64:
        sig = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), _sec1(public_key))
    try:
        pub.verify(sig, message, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


# ── gate 2: the measurement set, and the rotation ────────────────────────


def set_signing_input(tenant: TenantId, epoch: int, measurements: Iterable[Digest]) -> bytes:
    """The bytes a set signature covers (v2).

    ``DOMAIN_SET ‖ tenant(16) ‖ epoch(i64 BE) ‖ count(u32 BE) ‖ (len ‖ digest)*``,
    each measurement 32 or 48 bytes behind its length byte.

    Sorted by that encoding and deduplicated: the same **set** always produces
    the same bytes, in whatever order it arrives - a signature is over a set,
    not over a list. The count is prefixed, so that adding a measurement cannot
    disguise itself as an extension of the last one.
    """
    entries = _encoded_set(measurements)
    out = bytearray(DOMAIN_SET)
    out += _tenant(tenant).bytes
    out += struct.pack(">q", int(epoch))
    out += struct.pack(">I", len(entries))
    for e in entries:
        out += e
    return bytes(out)


def rotation_signing_input(tenant: TenantId, key_epoch: int, outgoing: bytes | str, incoming: bytes | str) -> bytes:
    """The bytes a key rotation covers.

    Both keys, so that the message is bound to a single predecessor, and a
    strictly increasing key epoch, so that a past rotation cannot be replayed
    to reinstall an abandoned key.
    """
    old, new = _sec1(outgoing), _sec1(incoming)
    out = bytearray(DOMAIN_KEYROT)
    out += _tenant(tenant).bytes
    out += struct.pack(">q", int(key_epoch))
    out += struct.pack(">I", len(old))
    out += old
    out += struct.pack(">I", len(new))
    out += new
    return bytes(out)


def sign_whitelist(
    key: ec.EllipticCurvePrivateKey, tenant: TenantId, epoch: int, measurements: Iterable[Digest]
) -> str:
    """Signs a set of measurements; returns the DER signature in hex.

    To be submitted with :meth:`occam.client.OccamClient.submit_whitelist_signature`.
    The service verifies it against the rows **in its table**: signing a set
    you believe is present and is not produces a 403, which is correct.
    An empty set is legal and means "this tenant approves nothing" - once
    gate 2 is required, no enrolment gets through any more.
    """
    return sign(key, set_signing_input(tenant, epoch, measurements)).hex()


def sign_key_rotation(
    outgoing_key: ec.EllipticCurvePrivateKey,
    incoming_public_key: bytes | str | ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey,
    tenant: TenantId,
    key_epoch: int,
) -> str:
    """The **outgoing** key authorises the next one; returns the ``rotation_signature`` in hex.

    Without this signature, oCCAM could replace the tenant's key with a key it
    holds and sign whatever it likes. After the rotation, the old key signs
    nothing any more: submit a set under the new one before the next
    enrolment.
    """
    if isinstance(incoming_public_key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        incoming = public_sec1(incoming_public_key)
    else:
        incoming = _sec1(incoming_public_key)
    msg = rotation_signing_input(tenant, key_epoch, public_sec1(outgoing_key), incoming)
    return sign(outgoing_key, msg).hex()


# ── the policy set ───────────────────────────────────────────────────────
#
# The layout is the one `occam_shared::policy_set` documents (v2: digests
# length-prefixed). The Rust test
# `the_signing_input_matches_the_independent_python_implementation` and this
# SDK's tests carry the same vector, computed outside both; if they diverge, a
# tenant's signature stops verifying, which is the intended failure.

_REQUIRED = ("name", "tee_types", "mrenclave_whitelist", "tcb_policy", "attestation_ttl_secs", "cert_ttl_secs")


def _str(v: str) -> bytes:
    raw = v.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def _strs(values: Iterable[str]) -> bytes:
    items = sorted(set(values))
    return struct.pack(">I", len(items)) + b"".join(_str(x) for x in items)


def _digests(values: Iterable[Digest], what: str) -> bytes:
    items = _encoded_set(values, f"an entry of {what}")
    return struct.pack(">I", len(items)) + b"".join(items)


def _bool(v: Any) -> bytes:
    return b"\x01" if v else b"\x00"


# What the service stores when ``require_split_secret`` is absent
# (``occam_shared::default_require_split_secret``, true). The two must agree:
# otherwise a local definition without the field signs a digest the stored
# row does not reproduce, and receives 403.
DEFAULT_REQUIRE_SPLIT_SECRET = True

# What the service stores when ``require_measured_root`` is absent
# (``occam_shared::default_require_measured_root``, false). The field is a
# trailer written only when true, so a policy without it encodes as one
# without the trailer.
DEFAULT_REQUIRE_MEASURED_ROOT = False

# The trailer that ``occam_shared::policy_set`` appends after the GPU part:
# ``0xFE ‖ id``, ascending id, each present only when not its default.
_TRAILER = bytes([0xFE])
_TRAILER_REQUIRE_MEASURED_ROOT = bytes([0x01])
# A retired policy (``POST /policies/{id}/retire``), written only when
# ``retired`` is true.
_TRAILER_RETIRED = bytes([0x02])
# Three trailers of the GPU part, written only with a GPU
# part and only off their default, after 0x01 and 0x02: ``0xFE 0x03`` when a
# GPU in ``devtools`` mode is admitted (``dev_mode_refused`` false), ``0xFE
# 0x04`` and one byte for a minimum GPU count other than 0, ``0xFE 0x05``
# when the constraints apply without requiring a GPU (``required`` false).
_TRAILER_GPU_DEV_MODE_ALLOWED = bytes([0x03])
_TRAILER_GPU_MIN_COUNT = bytes([0x04])
_TRAILER_GPU_CONSTRAINED = bytes([0x05])
# The Kubernetes allowlist signed into a policy, the last trailer, ``0xFE
# 0x06`` followed by its length (u32 BE) and its canonical bytes, written only
# when the policy has one.
_TRAILER_K8S_ALLOWLIST = bytes([0x06])
# The firmware posture the policy requires, the last trailer: ``0xFE 0x07``,
# one mode byte (``0x01`` the posture current, ``0x02`` named advisories,
# ``0x03`` report only), the count of advisory ids (u32 BE) and each id (u16
# BE length, its bytes),
# sorted by their UTF-8 bytes and deduplicated; written only when the mode is
# not ``none``.
_TRAILER_TCB_POSTURE = bytes([0x07])

#: The modes of ``tcb_posture_required``: ``none`` requires nothing,
#: ``current`` refuses a result whose posture is ``behind``, ``unknown`` or
#: absent, ``advisories`` refuses one unless each advisory named in
#: ``tcb_posture_advisories`` is ``met``, and ``report`` judges the result as
#: ``current`` would (no advisory named) or as ``advisories`` would (some
#: named) and never refuses: the outcome is recorded on the attestation
#: record (``posture_compliance``) and logged by the service.
TCB_POSTURE_MODES = ("none", "current", "advisories", "report")
#: The most advisories a policy may name.
TCB_POSTURE_MAX_ADVISORIES = 32
_TCB_POSTURE_MODE_BYTE = {"current": 0x01, "advisories": 0x02, "report": 0x03}
_ADVISORY_ID = re.compile(r"[A-Za-z0-9._-]{1,64}")


def tcb_posture_requirement(pol: Mapping[str, Any]) -> tuple[str, list[str]]:
    """The firmware posture requirement of a policy definition, checked.

    ``(mode, advisories)``: ``tcb_posture_required`` (``none`` when absent)
    and ``tcb_posture_advisories`` (none when absent), the advisories sorted
    and deduplicated. :class:`ValueError` for a mode other than
    :data:`TCB_POSTURE_MODES`, ``none`` or ``current`` with advisories
    (``report`` takes none or some),
    ``advisories`` with none, an id that is not 1 to 64 characters of
    letters, digits, ``.``, ``_`` and ``-``, or more than
    :data:`TCB_POSTURE_MAX_ADVISORIES` of them.
    """
    name = pol.get("name")
    mode = pol.get("tcb_posture_required", "none")
    if mode is None:
        mode = "none"
    if mode not in TCB_POSTURE_MODES:
        raise ValueError(f"policy {name!r}: tcb_posture_required must be one of {TCB_POSTURE_MODES}, got {mode!r}")
    raw = pol.get("tcb_posture_advisories") or []
    if isinstance(raw, (str, bytes)):
        raise ValueError(f"policy {name!r}: tcb_posture_advisories must be a list of advisory ids")
    for a in raw:
        if not isinstance(a, str) or not _ADVISORY_ID.fullmatch(a):
            raise ValueError(f"policy {name!r}: {a!r} is not an advisory id "
                             "(1 to 64 letters, digits, '.', '_' or '-')")
    ids = sorted(set(raw), key=lambda a: a.encode("utf-8"))
    if len(ids) > TCB_POSTURE_MAX_ADVISORIES:
        raise ValueError(f"policy {name!r}: tcb_posture_advisories names {len(ids)} advisories, "
                         f"at most {TCB_POSTURE_MAX_ADVISORIES}")
    if mode == "advisories" and not ids:
        raise ValueError(f"policy {name!r}: tcb_posture_required 'advisories' names no advisory")
    if mode in ("none", "current") and ids:
        raise ValueError(f"policy {name!r}: tcb_posture_advisories is given only with "
                         "tcb_posture_required 'advisories' or 'report'")
    return mode, ids

#: The one ``schema`` of a Kubernetes allowlist (the NRI plugin's
#: ``allowlist.Schema``, ``occam_shared::k8s_allowlist::SCHEMA``).
K8S_ALLOWLIST_SCHEMA = "occam-k8s-allowlist/v1"
#: The largest canonical allowlist a node loads, in bytes.
K8S_ALLOWLIST_MAX_BYTES = 1 << 20
_JSON_SAFE_INT = 2**53 - 1


def _refuse_constant(name: str) -> Any:
    raise ValueError(f"the Kubernetes allowlist holds {name}, which canonical JSON has no form for")


def _refuse_float(text: str) -> Any:
    raise ValueError(f"the Kubernetes allowlist holds the number {text}: only integers are allowed")


def _pairs_once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"the Kubernetes allowlist names the key {k!r} twice in one object")
        out[k] = v
    return out


def _parse_k8s_allowlist(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_pairs_once, parse_float=_refuse_float, parse_constant=_refuse_constant)


def _check_k8s_values(v: Any, at: str = "$") -> None:
    if isinstance(v, bool) or v is None:
        return
    if isinstance(v, float):
        raise ValueError(f"the Kubernetes allowlist holds a number with a fraction at {at}: only integers are allowed")
    if isinstance(v, int):
        if abs(v) > _JSON_SAFE_INT:
            raise ValueError(f"the Kubernetes allowlist holds {v} at {at}, beyond the integers JSON carries exactly")
        return
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError(f"the Kubernetes allowlist holds a lone surrogate at {at}") from None
        return
    if isinstance(v, list):
        for i, x in enumerate(v):
            _check_k8s_values(x, f"{at}[{i}]")
        return
    if isinstance(v, Mapping):
        for k, x in v.items():
            if not isinstance(k, str):
                raise ValueError(f"the Kubernetes allowlist has a key that is not a string at {at}")
            _check_k8s_values(k, at)
            _check_k8s_values(x, f"{at}.{k}")
        return
    raise ValueError(f"the Kubernetes allowlist holds a {type(v).__name__} at {at}, not a JSON value")


def canonical_k8s_allowlist(doc: Mapping[str, Any] | str | bytes) -> bytes:
    """The canonical bytes of a Kubernetes allowlist: what a policy signs.

    ``doc`` is the ``occam-k8s-allowlist/v1`` document, as a mapping or as its
    JSON text (a key named twice in one object, a number with a fraction,
    ``NaN`` and the infinities refused while it is read). The canonical form
    is the JSON text with its keys sorted, no whitespace, UTF-8 written as
    itself and the control characters escaped (``json.dumps`` with
    ``sort_keys``, compact separators, ``ensure_ascii=False``). It is not
    RFC 8785 itself: the keys are sorted by code point, RFC 8785 sorts them
    by UTF-16 code unit, and the two orders differ when one key holds a
    character above U+FFFF and another, at the same position, one from
    U+E000 to U+FFFF (a ``sysctls`` name could). For the rest of what an
    allowlist holds (strings, integers within 2**53 - 1, booleans, null,
    lists, objects) the bytes are RFC 8785's. No second canonicaliser exists
    to disagree: this function is the only writer of the form, and the
    service signs these bytes
    as stored and never writes them again; the node's NRI plugin parses them
    (``occam-nri``), refusing what this does not look at.

    :class:`ValueError` for a document that is not an object of that schema,
    holds a value canonical JSON cannot write exactly (a float, an integer
    beyond 2**53 - 1, a lone surrogate), or is larger than
    :data:`K8S_ALLOWLIST_MAX_BYTES` once canonical.
    """
    if isinstance(doc, bytes):
        try:
            doc = doc.decode("utf-8")
        except UnicodeDecodeError:
            raise ValueError("the Kubernetes allowlist is not UTF-8") from None
    value = _parse_k8s_allowlist(doc) if isinstance(doc, str) else doc
    if not isinstance(value, Mapping):
        raise ValueError("the Kubernetes allowlist is not a JSON object")
    if value.get("schema") != K8S_ALLOWLIST_SCHEMA:
        raise ValueError(f"the Kubernetes allowlist's schema is not {K8S_ALLOWLIST_SCHEMA!r}")
    _check_k8s_values(value)
    raw = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(raw) > K8S_ALLOWLIST_MAX_BYTES:
        raise ValueError(f"the Kubernetes allowlist is {len(raw)} bytes once canonical, more than the "
                         f"{K8S_ALLOWLIST_MAX_BYTES} a node loads")
    return raw


def read_k8s_allowlist(path: str | os.PathLike[str]) -> dict[str, Any]:
    """A Kubernetes allowlist read from a file, as :func:`canonical_k8s_allowlist`
    reads text (a key twice, a float, NaN refused), and checked by it."""
    with open(path, encoding="utf-8") as f:
        value = _parse_k8s_allowlist(f.read())
    canonical_k8s_allowlist(value)
    return value

# The service's defaults for a GPU part: CC mode, co-attestation and SPDM
# required (the last two are the only values a GPU part may store), ``devtools`` refused, no
# minimum count, a GPU required.
DEFAULT_GPU_CC_MODE_REQUIRED = True
DEFAULT_GPU_CO_ATTESTATION_REQUIRED = True
DEFAULT_GPU_SPDM_REQUIRED = True
DEFAULT_GPU_DEV_MODE_REFUSED = True
DEFAULT_GPU_MIN_COUNT = 0
DEFAULT_GPU_REQUIRED = True
#: ``occam_shared::policy_rules::GPU_MIN_COUNT_MAX``: the evidences one
#: attestation carries.
GPU_MIN_COUNT_MAX = 16


def _gpu_min_count(gpu: Mapping[str, Any]) -> int:
    n = gpu.get("min_count", DEFAULT_GPU_MIN_COUNT)
    if isinstance(n, bool) or not isinstance(n, int) or not 0 <= n <= GPU_MIN_COUNT_MAX:
        raise ValueError(f"gpu min_count must be an integer from 0 to {GPU_MIN_COUNT_MAX}, got {n!r}")
    return n


def encode_policy(pol: Mapping[str, Any]) -> bytes:
    """A policy, in the layout of ``occam_shared::policy_set``.

    ``pol`` is **your** definition, a ``dict``:

    ``name``, ``tee_types`` (canonical spelling: ``SEV_SNP``, ``TDX``,
    or a GPU type), ``mrenclave_whitelist`` (hex: 96 characters for SEV-SNP and
    TDX, 64 for a 32-byte value; or bytes), ``mrsigner_whitelist`` (likewise, optional), ``min_isvsvn`` (0 by default),
    ``tcb_policy`` (``permissive`` | ``standard`` | ``strict``),
    ``require_split_secret`` (true by default, like the service:
    ``occam_shared::default_require_split_secret``), ``attestation_ttl_secs``,
    ``cert_ttl_secs``, ``gpu`` (``None``, or a dict ``allowed_models``,
    ``cc_mode_required``, ``min_driver_version``, ``allowed_firmware_versions``,
    ``isolation_modes``, ``co_attestation_required``, ``spdm_required`` - the
    last three true by default, the service's defaults - and ``required`` (true by default; false applies the
    constraints without requiring a GPU: the trailer ``0xFE 0x05``),
    ``dev_mode_refused`` (true by default; false is the trailer ``0xFE 0x03``)
    and ``min_count`` (0 to 16, 0 by default; otherwise the trailer ``0xFE
    0x04`` and its byte)), and
    ``require_measured_root`` (false by default: pass only a measurement
    registered with a verified dm-verity root hash - written as the trailer
    ``0xFE 0x01`` when true, and not at all when false), and ``retired``
    (false by default: the policy was retired with
    :meth:`occam.client.OccamClient.retire_policy` - the trailer ``0xFE 0x02``,
    after any other, when true, and nothing when false; the service encodes
    ``policies.retired_at IS NOT NULL`` the same way, so a retirement the
    operator writes or clears alone does not match your signature), and
    ``k8s_allowlist`` (``None`` by default: the Kubernetes
    allowlist signed into the policy, a mapping or its JSON text, written as
    its :func:`canonical_k8s_allowlist` bytes in the trailer ``0xFE 0x06``,
    after every other, with their length; nothing when ``None``), and
    ``tcb_posture_required`` (``none`` by default, ``current``,
    ``advisories`` or ``report``) with ``tcb_posture_advisories`` (the
    advisory ids, with ``advisories``, or optionally ``report``): the
    firmware posture the policy requires or reports, the
    trailer ``0xFE 0x07`` after every other, nothing for ``none``
    (:func:`tcb_posture_requirement` checks them).
    """
    for f in _REQUIRED:
        if f not in pol:
            raise ValueError(f"policy {pol.get('name')!r} has no {f!r}")
    out = bytearray()
    out += _str(pol["name"])
    out += _strs(pol["tee_types"])
    out += _digests(pol["mrenclave_whitelist"], "mrenclave_whitelist")
    out += _digests(pol.get("mrsigner_whitelist") or [], "mrsigner_whitelist")
    out += struct.pack(">H", int(pol.get("min_isvsvn") or 0))
    out += _str(pol["tcb_policy"])
    out += _bool(pol.get("require_split_secret", DEFAULT_REQUIRE_SPLIT_SECRET))
    out += struct.pack(">I", int(pol["attestation_ttl_secs"]))
    out += struct.pack(">I", int(pol["cert_ttl_secs"]))
    gpu = pol.get("gpu")
    if not gpu:
        out += b"\x00"
    else:
        out += b"\x01"
        out += _strs(gpu.get("allowed_models", []))
        out += _bool(gpu.get("cc_mode_required", DEFAULT_GPU_CC_MODE_REQUIRED))
        drv = gpu.get("min_driver_version")
        out += b"\x00" if drv is None else b"\x01" + _str(drv)
        out += _strs(gpu.get("allowed_firmware_versions", []))
        out += _strs(gpu.get("isolation_modes", []))
        out += _bool(gpu.get("co_attestation_required", DEFAULT_GPU_CO_ATTESTATION_REQUIRED))
        out += _bool(gpu.get("spdm_required", DEFAULT_GPU_SPDM_REQUIRED))
    if pol.get("require_measured_root", DEFAULT_REQUIRE_MEASURED_ROOT):
        out += _TRAILER + _TRAILER_REQUIRE_MEASURED_ROOT
    if pol.get("retired", False):
        out += _TRAILER + _TRAILER_RETIRED
    if gpu:
        if not gpu.get("dev_mode_refused", DEFAULT_GPU_DEV_MODE_REFUSED):
            out += _TRAILER + _TRAILER_GPU_DEV_MODE_ALLOWED
        count = _gpu_min_count(gpu)
        if count:
            out += _TRAILER + _TRAILER_GPU_MIN_COUNT + bytes([count])
        if not gpu.get("required", DEFAULT_GPU_REQUIRED):
            out += _TRAILER + _TRAILER_GPU_CONSTRAINED
    allowlist = pol.get("k8s_allowlist")
    if allowlist is not None:
        raw = canonical_k8s_allowlist(allowlist)
        out += _TRAILER + _TRAILER_K8S_ALLOWLIST + struct.pack(">I", len(raw)) + raw
    mode, ids = tcb_posture_requirement(pol)
    if mode != "none":
        out += _TRAILER + _TRAILER_TCB_POSTURE + bytes([_TCB_POSTURE_MODE_BYTE[mode]])
        out += struct.pack(">I", len(ids))
        for a in ids:
            raw_id = a.encode("utf-8")
            out += struct.pack(">H", len(raw_id)) + raw_id
    return bytes(out)


def policy_set_signing_input(tenant: TenantId, epoch: int, policies: Iterable[Mapping[str, Any]]) -> bytes:
    """``DOMAIN_POLICY_SET ‖ tenant ‖ epoch ‖ count ‖ policies sorted by name``.

    **All** the tenant's policies, at one epoch: the signed set alone decides
    as soon as a key is registered, and a policy absent from the set can accept
    nothing. Two policies with the same name are refused - the name is a
    policy's identity in the signed document.
    """
    pols = list(policies)
    names = [p["name"] for p in pols]
    dupes = sorted({n for n in names if names.count(n) > 1})
    if dupes:
        raise ValueError(f"two policies are named {dupes[0]!r}; a signed set requires unique names")
    out = bytearray(DOMAIN_POLICY_SET)
    out += _tenant(tenant).bytes
    out += struct.pack(">q", int(epoch))
    out += struct.pack(">I", len(pols))
    for pol in sorted(pols, key=lambda p: p["name"].encode("utf-8")):
        out += encode_policy(pol)
    return bytes(out)


def policy_digest(pol: Mapping[str, Any]) -> str:
    """``SHA-256(DOMAIN_POLICY ‖ policy)``, hex - what the ``policy.digest`` claim will name."""
    return hashlib.sha256(DOMAIN_POLICY + encode_policy(pol)).hexdigest()


def policy_digests(policies: Iterable[Mapping[str, Any]]) -> dict[str, str]:
    """``{name: digest}`` - to compare with ``GET /policies/signature`` before registering a key."""
    return {p["name"]: policy_digest(p) for p in policies}


def sign_policy_set(
    key: ec.EllipticCurvePrivateKey, tenant: TenantId, epoch: int, policies: Iterable[Mapping[str, Any]]
) -> str:
    """Signs the policy set; returns the DER signature in hex.

    To be submitted with :meth:`occam.client.OccamClient.submit_policy_signature`,
    with an epoch strictly greater than the one in force.
    """
    return sign(key, policy_set_signing_input(tenant, epoch, policies)).hex()


def create_policy_body(pol: Mapping[str, Any], *, tenant_id: str | None = None) -> dict[str, Any]:
    """The ``POST /api/v1/policies`` body that stores **this** definition.

    The mapping between the two forms is that of
    ``occam_shared::policy_set_store::load_signable``: ``gpu = None`` is written
    ``gpu_required = false``; a filled-in ``gpu`` is written as ``gpu_*``, its
    ``required`` (true by default) as ``gpu_required`` and its negation as
    ``gpu_constrained``, with ``gpu_min_count`` and
    ``gpu_dev_mode_refused`` always sent, so that the row stores exactly what
    is signed. Without a ``gpu``, the three are sent at their CPU values
    (``false``, ``0``, ``true``): a ``PUT`` that omits one keeps the stored
    value, and a policy turned back into a CPU policy must not keep
    ``gpu_constrained``.
    ``retired`` is not part of the body: a policy is retired with
    :meth:`occam.client.OccamClient.retire_policy`, never by a ``PUT`` - and a
    retired policy refuses every ``PUT`` (409 ``OCCAM_ERR_017``).
    ``k8s_allowlist`` is always sent: its canonical text, or
    ``""`` when the definition has none, since a ``PUT`` without the key keeps
    the stored allowlist and the row would no longer be the definition signed.
    ``tcb_posture_required`` and ``tcb_posture_advisories`` are always sent,
    ``none`` and ``[]`` included, for the same reason.
    Nothing here guarantees that the service will read back the same thing -
    that is what comparing the digests establishes, and why it comes before
    the key.
    """
    for f in _REQUIRED:
        if f not in pol:
            raise ValueError(f"policy {pol.get('name')!r} has no {f!r}")
    body: dict[str, Any] = {
        "name": pol["name"],
        "tee_types": list(pol["tee_types"]),
        "mrenclave_whitelist": [_digest(m).hex() for m in pol["mrenclave_whitelist"]],
        "mrsigner_whitelist": [_digest(m).hex() for m in pol.get("mrsigner_whitelist") or []],
        "tcb_policy": pol["tcb_policy"],
        "require_split_secret": bool(pol.get("require_split_secret", DEFAULT_REQUIRE_SPLIT_SECRET)),
        # Always sent: a PUT without it keeps the stored value, and the body
        # must store exactly the definition that is signed.
        "require_measured_root": bool(pol.get("require_measured_root", DEFAULT_REQUIRE_MEASURED_ROOT)),
        "attestation_ttl_secs": int(pol["attestation_ttl_secs"]),
        "cert_ttl_secs": int(pol["cert_ttl_secs"]),
    }
    if pol.get("min_isvsvn"):
        body["min_isvsvn"] = int(pol["min_isvsvn"])
    gpu = pol.get("gpu")
    if not gpu:
        # The three GPU switches at their CPU values too: a
        # ``PUT`` without them keeps the stored ones, so a policy that was
        # constrained would stay a GPU policy (``gpu_constrained`` kept) and
        # its row would no longer be the definition signed with ``gpu: null``.
        body.update(
            {
                "gpu_required": False,
                "gpu_constrained": False,
                "gpu_min_count": 0,
                "gpu_dev_mode_refused": DEFAULT_GPU_DEV_MODE_REFUSED,
            }
        )
    else:
        required = bool(gpu.get("required", DEFAULT_GPU_REQUIRED))
        body.update(
            {
                "gpu_required": required,
                "gpu_constrained": not required,
                "gpu_allowed_models": list(gpu.get("allowed_models", [])),
                "gpu_cc_mode_required": bool(gpu.get("cc_mode_required", DEFAULT_GPU_CC_MODE_REQUIRED)),
                "gpu_co_attestation_required": bool(
                    gpu.get("co_attestation_required", DEFAULT_GPU_CO_ATTESTATION_REQUIRED)
                ),
                "gpu_spdm_required": bool(gpu.get("spdm_required", DEFAULT_GPU_SPDM_REQUIRED)),
                "gpu_allowed_firmwares": list(gpu.get("allowed_firmware_versions", [])),
                "gpu_isolation_modes": list(gpu.get("isolation_modes", [])),
                "gpu_min_driver_version": gpu.get("min_driver_version"),
                "gpu_min_count": _gpu_min_count(gpu),
                "gpu_dev_mode_refused": bool(gpu.get("dev_mode_refused", DEFAULT_GPU_DEV_MODE_REFUSED)),
            }
        )
    # Always sent, ``none`` included, as ``k8s_allowlist`` is: the service
    # keeps the stored requirement on an update that omits it, so a body
    # that leaves it out could not take a policy back to ``none``.
    mode, ids = tcb_posture_requirement(pol)
    body["tcb_posture_required"] = mode
    body["tcb_posture_advisories"] = ids
    allowlist = pol.get("k8s_allowlist")
    body["k8s_allowlist"] = canonical_k8s_allowlist(allowlist).decode("utf-8") if allowlist is not None else ""
    if tenant_id:
        body["tenant_id"] = str(tenant_id)
    return body
