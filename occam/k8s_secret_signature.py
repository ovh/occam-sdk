"""A confidential Kubernetes node's join and network secrets, and its pods'
secrets, signed by the tenant: the customer half, which signs.

A value released to a node is wrapped to the node's public key, which anyone
can wrap to; the join secret (``<id>-k8s-join``) and the network secret
(``<id>-k8s-net``) are rotated without a new image, so no commitment of them
can be measured in it. The tenant therefore signs
each value with its policy key, the P-256 key that signs its policy set
(:mod:`occam.tenant_signing`), and the node verifies the signature under the
key its measured root pins by RFC 7638 thumbprint (``--policy-signer``,
required on every node image) before it writes anything.

A pod's secret (``<id>-pod-<NAME>``, ``occam-k8s pod-secret put``) is stored
after the build too and replaced with ``--replace``, so it cannot be a
build-time commitment either: it is signed the same way, its kind ``pod-<NAME>``
(:func:`pod_kind`), and a node keeps a floor per name.

The inference gateway's API key list (``<id>-ci-api-keys``) is
signed the same way, its kind ``ci-api-keys``
(:data:`CI_API_KEYS_KIND`), its signing input starting with its own domain
(:data:`CI_API_KEYS_DOMAIN`): an inference node whose recipe pinned the
tenant's key (``python -m occam.inference_node apply --policy-signer``)
takes the list only so signed, above its floor.

The signing input::

    "occam/k8s-secret/v1\\0"        ("occam/ci-api-keys/v1\\0" for ci-api-keys)
    || u32_be(len) || image id      (12 lowercase hex)
    || u32_be(len) || kind          ("k8s-join", "k8s-net", "pod-<NAME>" or "ci-api-keys")
    || u64_be(epoch)                (1 to 2^63 - 1)
    || u32_be(len) || payload       (1 to 65536 bytes)

ECDSA P-256 / SHA-256, the signature raw ``r || s``. The stored value is the
envelope :func:`sign` returns (ASCII, one field a line, ``END`` last), which
the node strips, writing the payload alone, so the node's readers
(``k8s_join.py``, the network component, a pod) read their formats unchanged.

The epoch (:func:`next_epoch`): the time in milliseconds, or one more than the
last epoch this pool signed for that kind when the clock is behind it. A node
refuses an epoch below the highest it accepted for the kind, and the same
epoch with another payload.

The node's half is ``occam_shared::k8s_secret_signature`` (Rust); both are held
to the same test vectors, written outside both.
:func:`verify` is here for a read back and for the tests, not to decide for a
node.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
import time
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .errors import OccamError
from .signer_evidence import jwk_thumbprint

HEADER = "OCCAM-K8S-SIGNED/1"
DOMAIN = b"occam/k8s-secret/v1\x00"
#: The API key list's kind and domain.
CI_API_KEYS_KIND = "ci-api-keys"
CI_API_KEYS_DOMAIN = b"occam/ci-api-keys/v1\x00"
MAX_PAYLOAD_BYTES = 65536
MAX_ENVELOPE_BYTES = MAX_PAYLOAD_BYTES // 3 * 4 + 1024
MAX_EPOCH = 2**63 - 1
KINDS = ("k8s-join", "k8s-net", CI_API_KEYS_KIND)
#: The prefix of a pod secret's kind, ``pod-<NAME>``.
POD_KIND_PREFIX = "pod-"
#: The builder's rule for a pod secret's own name (an application secret's).
POD_SECRET_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_IMAGE_ID = re.compile(r"[0-9a-f]{12}")
_EPOCH = re.compile(r"[1-9][0-9]{0,18}")
_B64U = re.compile(r"[A-Za-z0-9_-]*")


__all__ = [
    "CI_API_KEYS_DOMAIN",
    "CI_API_KEYS_KIND",
    "DOMAIN",
    "HEADER",
    "KINDS",
    "MAX_ENVELOPE_BYTES",
    "MAX_EPOCH",
    "MAX_PAYLOAD_BYTES",
    "POD_KIND_PREFIX",
    "POD_SECRET_NAME",
    "Envelope",
    "SignatureRefused",
    "is_kind",
    "judge",
    "kind_of_stored_name",
    "next_epoch",
    "parse",
    "payload_digest",
    "pod_kind",
    "sign",
    "signing_input",
    "thumbprint_of_point",
    "verify",
]


class SignatureRefused(OccamError, ValueError):
    """A signed secret refused: ``code`` the fixture's name of the rule. Both an
    :class:`occam.OccamError` and a ``ValueError``."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _unb64u(text: str, code: str) -> bytes:
    """Canonical base64url without padding, or :class:`SignatureRefused`."""
    if _B64U.fullmatch(text) is None or len(text) % 4 == 1:
        raise SignatureRefused(code, f"{code}: not base64url without padding")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise SignatureRefused(code, f"{code}: not base64url") from None
    if _b64u(raw) != text:
        raise SignatureRefused(code, f"{code}: not canonical base64url (stray bits)")
    return raw


def pod_kind(name: str) -> str:
    """The kind of the pod secret ``name``: ``pod-<name>``; :class:`ValueError`
    for a name outside the builder's rule."""
    if not isinstance(name, str) or not name.isascii() or POD_SECRET_NAME.fullmatch(name) is None:
        raise ValueError(f"pod secret name {name!r}: [A-Za-z0-9][A-Za-z0-9._-]{{0,127}}")
    return POD_KIND_PREFIX + name


def is_kind(kind: str) -> bool:
    """Whether ``kind`` is a signed secret's kind: ``k8s-join``, ``k8s-net``,
    ``pod-<NAME>`` or ``ci-api-keys``."""
    if kind in KINDS:
        return True
    return (isinstance(kind, str) and kind.startswith(POD_KIND_PREFIX) and kind.isascii()
            and POD_SECRET_NAME.fullmatch(kind[len(POD_KIND_PREFIX):]) is not None)


def kind_of_stored_name(name: str) -> tuple[str, str] | None:
    """The image id and the kind of a stored name ``<12 lowercase
    hex>-k8s-join``, ``-k8s-net``, ``-pod-<NAME>`` or ``-ci-api-keys``; ``None``
    for any other."""
    image_id, sep, rest = name[:12], name[12:13], name[13:]
    if _IMAGE_ID.fullmatch(image_id) is None or sep != "-" or not is_kind(rest):
        return None
    return image_id, rest


def signing_input(image_id: str, kind: str, epoch: int, payload: bytes) -> bytes:
    """The bytes the tenant signs (the module's formula)."""
    if _IMAGE_ID.fullmatch(image_id) is None:
        raise ValueError(f"image id {image_id!r}: 12 lowercase hex")
    if not is_kind(kind):
        raise ValueError(f"kind {kind!r}: k8s-join, k8s-net, pod-<NAME> or ci-api-keys")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 1 <= epoch <= MAX_EPOCH:
        raise ValueError(f"epoch {epoch!r}: 1 to 2^63 - 1")
    if not 1 <= len(payload) <= MAX_PAYLOAD_BYTES:
        raise ValueError(f"payload of {len(payload)} bytes: 1 to {MAX_PAYLOAD_BYTES}")
    out = CI_API_KEYS_DOMAIN if kind == CI_API_KEYS_KIND else DOMAIN
    for part in (image_id.encode("ascii"), kind.encode("ascii")):
        out += struct.pack(">I", len(part)) + part
    return out + struct.pack(">Q", epoch) + struct.pack(">I", len(payload)) + bytes(payload)


def _sec1(key: ec.EllipticCurvePrivateKey | ec.EllipticCurvePublicKey) -> bytes:
    pub = key.public_key() if isinstance(key, ec.EllipticCurvePrivateKey) else key
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def thumbprint_of_point(point: bytes) -> str:
    """The RFC 7638 thumbprint of an uncompressed SEC1 P-256 point: what a node pins."""
    return jwk_thumbprint({"crv": "P-256", "kty": "EC", "x": _b64u(point[1:33]), "y": _b64u(point[33:65])})


def sign(key: ec.EllipticCurvePrivateKey, image_id: str, kind: str, epoch: int, payload: bytes) -> bytes:
    """The envelope of ``payload``, signed by the tenant's policy key ``key``
    for the node image ``image_id`` as ``kind`` at ``epoch``: the value to
    store (or, in the key mode customer, to write for the releaser)."""
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("the tenant's policy key is a P-256 private key")
    der = key.sign(signing_input(image_id, kind, epoch, payload), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return (f"{HEADER}\nimage={image_id}\nkind={kind}\nepoch={epoch}\nkey={_b64u(_sec1(key))}\n"
            f"signature={_b64u(sig)}\npayload={_b64u(bytes(payload))}\nEND\n").encode("ascii")


@dataclass(frozen=True)
class Envelope:
    image_id: str
    kind: str
    epoch: int
    public_key: bytes
    signature: bytes
    payload: bytes

    def __repr__(self) -> str:  # the payload is a secret (a k3s token)
        return f"Envelope(image_id={self.image_id!r}, kind={self.kind!r}, epoch={self.epoch}, payload=<{len(self.payload)} bytes>)"


def _field(line: str | None, name: str) -> str:
    prefix = name + "="
    if line is None or not line.startswith(prefix):
        raise SignatureRefused("shape", "the signed secret's lines are not image, kind, epoch, key, signature, "
                                        "payload, END in that order")
    return line[len(prefix):]


def parse(data: bytes) -> Envelope:
    """An envelope read strictly; verifies nothing. :class:`SignatureRefused`
    with the fixture's code, in the node's order."""
    data = bytes(data)
    if len(data) > MAX_ENVELOPE_BYTES:
        raise SignatureRefused("too_long", "the signed secret is longer than its bound")
    if not data.endswith(b"\n") or any(b != 0x0A and not 0x20 <= b <= 0x7E for b in data):
        raise SignatureRefused("text", "the signed secret is not ASCII lines each ending with LF")
    lines = iter(data[:-1].decode("ascii").split("\n"))
    if next(lines, None) != HEADER:
        raise SignatureRefused("header", "the signed secret does not start with OCCAM-K8S-SIGNED/1: an unsigned "
                                         "value")
    image_id = _field(next(lines, None), "image")
    kind = _field(next(lines, None), "kind")
    epoch = _field(next(lines, None), "epoch")
    key = _field(next(lines, None), "key")
    sig = _field(next(lines, None), "signature")
    payload = _field(next(lines, None), "payload")
    if next(lines, None) != "END" or next(lines, None) is not None:
        raise SignatureRefused("shape", "the signed secret does not end with END")
    if _IMAGE_ID.fullmatch(image_id) is None:
        raise SignatureRefused("image_field", "the image id is not 12 lowercase hex")
    if not is_kind(kind):
        raise SignatureRefused("kind_field", "the kind is not k8s-join, k8s-net, pod-<NAME> or ci-api-keys")
    if _EPOCH.fullmatch(epoch) is None or int(epoch) > MAX_EPOCH:
        raise SignatureRefused("epoch_field", "the epoch is not 1 to 2^63 - 1 in plain decimal")
    point = _unb64u(key, "key_field")
    if len(point) != 65 or point[0] != 0x04:
        raise SignatureRefused("key_field", "the key is not an uncompressed P-256 point")
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), point)
    except ValueError:
        raise SignatureRefused("key_field", "the key is not a point of P-256") from None
    raw_sig = _unb64u(sig, "signature_field")
    if len(raw_sig) != 64:
        raise SignatureRefused("signature_field", "the signature is not r || s, 64 bytes")
    body = _unb64u(payload, "payload_field")
    if not 1 <= len(body) <= MAX_PAYLOAD_BYTES:
        raise SignatureRefused("payload_field", f"the payload is not 1 to {MAX_PAYLOAD_BYTES} bytes")
    return Envelope(image_id, kind, int(epoch), point, raw_sig, body)


def verify(data: bytes, image_id: str, kind: str, pinned_thumbprint: str) -> Envelope:
    """``data`` verified for the node of ``image_id`` as ``kind`` under the key
    whose thumbprint is pinned; :class:`SignatureRefused` otherwise, in the
    node's order (the parse, the image, the kind, the key, the signature).
    Judges no epoch."""
    env = parse(data)
    if env.image_id != image_id:
        raise SignatureRefused("other_image", f"the signed secret is image {env.image_id}'s, not {image_id}'s")
    if env.kind != kind:
        raise SignatureRefused("other_kind", f"the signed secret is a {env.kind}, not a {kind}")
    if thumbprint_of_point(env.public_key) != pinned_thumbprint:
        raise SignatureRefused("unpinned_key", "the signed secret is signed by a key the node does not pin")
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), env.public_key)
    r, s = int.from_bytes(env.signature[:32], "big"), int.from_bytes(env.signature[32:], "big")
    try:
        pub.verify(encode_dss_signature(r, s), signing_input(env.image_id, env.kind, env.epoch, env.payload),
                   ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise SignatureRefused("bad_signature", "the signed secret's signature does not verify") from None
    return env


def judge(floor: tuple[int, bytes] | None, epoch: int, digest: bytes) -> str:
    """The node's anti-rollback rule, as the fixture names its verdicts:
    ``raise``, ``same``, or the refusal ``epoch_reused`` or ``rollback``."""
    if floor is None or epoch > floor[0]:
        return "raise"
    if epoch == floor[0]:
        return "same" if digest == floor[1] else "epoch_reused"
    return "rollback"


def payload_digest(payload: bytes) -> bytes:
    """The SHA-256 of a payload, what a node's floor remembers of it."""
    return hashlib.sha256(payload).digest()


def next_epoch(last: int | None, *, now_ms: int | None = None) -> int:
    """The epoch to sign at: the time in milliseconds, or ``last + 1`` when
    that is not above ``last`` (a clock behind the last signature).
    Strictly above ``last``, so a node that saw ``last`` takes the new value."""
    now = int(time.time() * 1000) if now_ms is None else now_ms
    epoch = max(now, (last or 0) + 1)
    if epoch > MAX_EPOCH:
        raise ValueError("the epoch would pass 2^63 - 1")
    return epoch
