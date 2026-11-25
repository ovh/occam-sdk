"""The confidential Kubernetes bindings: the independent half of ``occam_shared::k8s_binding``.

In cK8S, oCCAM's confidential Kubernetes, the node is the enclave and the
Kubernetes server is untrusted. A pod asks the node's agent for an attestation
result whose ``eat_nonce`` names it, and a node admits a WireGuard peer only on
a result whose ``eat_nonce`` binds the peer's key. The two nonces, keyed by the
cluster id:

    cluster_id    = SHA256(DER of ONE certificate: the cluster CA pinned in <id>-k8s-join)
    pod_nonce     = SHA256("occam/k8s-pod/v1\\0"
                           || cluster_id (32 bytes)
                           || u32_be(len) || namespace
                           || u32_be(len) || pod UID
                           || u32_be(len) || DER SubjectPublicKeyInfo of the pod's key
                           || u32_be(n) || for each image of the SET, sorted by bytes,
                                           without duplicates: u32_be(len) || image)
    wg_peer_nonce = SHA256("occam/k8s-wg/v1\\0"
                           || cluster_id (32 bytes)
                           || u32_be(len) || node name
                           || WireGuard public key (32 bytes, X25519))
    eat_nonce     = base64url without padding of the 32 bytes: 43 characters

- ``cluster_id`` hashes the DER of one certificate, never a PEM or a bundle,
  with no domain tag: the usual SHA-256 fingerprint of the certificate.
- Every image is exactly ``sha256:`` followed by 64 lowercase hexadecimal
  characters; the images are bound as a set, so their order and a repeated one
  do not move the nonce.
- Texts enter as their UTF-8 bytes as given, never normalised; every variable
  field is length-prefixed.
- The refusals are checked in a fixed order, the service's: ``namespace_empty``,
  ``pod_uid_empty``, ``pod_key_empty``, ``no_image``, ``image_not_digest``
  (a pod), ``node_name_empty`` (a WireGuard peer), then ``too_long``. A pod
  that breaks two rules is refused under the earlier one; ``no_image`` and
  ``image_not_digest`` never compete, an empty list having no image to refuse.

The namespace, the pod UID and the node name are those the untrusted
Kubernetes server gave: they name, they prove nothing more. The nonce carries
no freshness of its own: freshness comes from the proof of possession of the
pod's (or the peer's) key and from the result's ``iat`` and ``exp``.

This module was written from that description, not ported from the Rust: two
readings of one binding that must agree, held to the same vectors
(``control-plane/shared/tests/fixtures/k8s_binding.json``), computed outside
both by ``tools/testdata/k8s-binding-vectors.py``. Standard library only.

    from occam import k8s_binding as kb

    cid = kb.cluster_id(ca_der)
    n = kb.pod_nonce(cid, namespace="default", pod_uid=uid,
                     pod_key_spki_der=spki, images=["sha256:..."])
    expected = kb.eat_nonce(n)   # hand to verify(..., expected_nonce=expected)
"""

from __future__ import annotations

import base64
import hashlib
import re
import struct
from typing import Sequence

from .errors import OccamError

__all__ = [
    "BindingRefused",
    "CLUSTER_ID_LEN",
    "EAT_NONCE_CHARS",
    "IMAGE_DIGEST_PREFIX",
    "NONCE_LEN",
    "POD_NONCE_DOMAIN",
    "REFUSALS",
    "WG_PEER_NONCE_DOMAIN",
    "WG_PUBLIC_KEY_LEN",
    "cluster_id",
    "eat_nonce",
    "is_image_digest",
    "pod_nonce",
    "wg_peer_nonce",
]

POD_NONCE_DOMAIN = b"occam/k8s-pod/v1\x00"
WG_PEER_NONCE_DOMAIN = b"occam/k8s-wg/v1\x00"

#: A cluster id, a nonce and a WireGuard key are 32 bytes each.
CLUSTER_ID_LEN = 32
NONCE_LEN = 32
WG_PUBLIC_KEY_LEN = 32
#: A nonce as an EAT carries it, base64url without padding: 43 characters.
EAT_NONCE_CHARS = -(-NONCE_LEN * 4 // 3)
IMAGE_DIGEST_PREFIX = "sha256:"

#: The names a refusal can have, in the order the rules are checked.
REFUSALS = (
    "namespace_empty",
    "pod_uid_empty",
    "pod_key_empty",
    "no_image",
    "image_not_digest",
    "node_name_empty",
    "too_long",
)

_U32_MAX = 0xFFFFFFFF
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")

_SENTENCES = {
    "namespace_empty": "the pod's namespace is empty",
    "pod_uid_empty": "the pod's UID is empty",
    "pod_key_empty": "the pod's key (its DER SubjectPublicKeyInfo) is empty",
    "no_image": "the pod lists no image",
    "image_not_digest": (
        'an image of the pod is not a bare digest: each is exactly "sha256:" '
        "followed by 64 lowercase hexadecimal characters"
    ),
    "node_name_empty": "the node name is empty",
}


class BindingRefused(OccamError, ValueError):
    """A pod or a peer the binding refuses; ``refusal`` names the rule, as the service does.

    The message never repeats the input.
    """

    def __init__(self, refusal: str, message: str | None = None) -> None:
        self.refusal = refusal
        super().__init__(message or _SENTENCES[refusal])


def _length(n: int) -> bytes:
    if n > _U32_MAX:
        raise BindingRefused("too_long", f"a field of {n} bytes, or a count of {n}, exceeds what a u32 length prefix carries")
    return struct.pack(">I", n)


def _text(name: str, value: object) -> bytes:
    if not isinstance(value, str):
        raise TypeError(f"{name} is a str, not {type(value).__name__}")
    return value.encode("utf-8")


def _bytes(name: str, value: object) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise TypeError(f"{name} is bytes, not {type(value).__name__}")
    return bytes(value)


def _cluster(value: object) -> bytes:
    b = _bytes("cluster_id", value)
    if len(b) != CLUSTER_ID_LEN:
        raise ValueError(f"cluster_id is {CLUSTER_ID_LEN} bytes (cluster_id()), not {len(b)}")
    return b


def cluster_id(ca_certificate_der: bytes) -> bytes:
    """The SHA-256 of the DER of ONE certificate: the cluster CA pinned in the join secret."""
    return hashlib.sha256(_bytes("ca_certificate_der", ca_certificate_der)).digest()


def is_image_digest(image: str) -> bool:
    """Whether ``image`` is exactly ``sha256:`` and 64 lowercase hexadecimal characters."""
    return isinstance(image, str) and _DIGEST.fullmatch(image) is not None


def pod_nonce(
    cluster_id: bytes,
    *,
    namespace: str,
    pod_uid: str,
    pod_key_spki_der: bytes,
    images: Sequence[str],
) -> bytes:
    """The 32-byte nonce a pod's attestation result carries as ``eat_nonce`` (see :func:`eat_nonce`)."""
    cid = _cluster(cluster_id)
    ns = _text("namespace", namespace)
    uid = _text("pod_uid", pod_uid)
    key = _bytes("pod_key_spki_der", pod_key_spki_der)
    if isinstance(images, (str, bytes, bytearray)):
        raise TypeError("images is a sequence of str, not one str")
    image_list = list(images)
    for image in image_list:
        if not isinstance(image, str):
            raise TypeError(f"an image is a str, not {type(image).__name__}")
    if not ns:
        raise BindingRefused("namespace_empty")
    if not uid:
        raise BindingRefused("pod_uid_empty")
    if not key:
        raise BindingRefused("pod_key_empty")
    if not image_list:
        raise BindingRefused("no_image")
    if not all(is_image_digest(image) for image in image_list):
        raise BindingRefused("image_not_digest")
    image_set = sorted({image.encode("utf-8") for image in image_list})
    out = bytearray(POD_NONCE_DOMAIN)
    out += cid
    out += _length(len(ns)) + ns
    out += _length(len(uid)) + uid
    out += _length(len(key)) + key
    out += _length(len(image_set))
    for image in image_set:
        out += _length(len(image)) + image
    return hashlib.sha256(bytes(out)).digest()


def wg_peer_nonce(cluster_id: bytes, *, node_name: str, wg_public_key: bytes) -> bytes:
    """The 32-byte nonce a WireGuard peer's attestation result carries as ``eat_nonce``."""
    cid = _cluster(cluster_id)
    node = _text("node_name", node_name)
    key = _bytes("wg_public_key", wg_public_key)
    if len(key) != WG_PUBLIC_KEY_LEN:
        raise ValueError(f"wg_public_key is {WG_PUBLIC_KEY_LEN} bytes (X25519), not {len(key)}")
    if not node:
        raise BindingRefused("node_name_empty")
    return hashlib.sha256(WG_PEER_NONCE_DOMAIN + cid + _length(len(node)) + node + key).digest()


def eat_nonce(nonce: bytes) -> str:
    """A 32-byte nonce as an EAT carries it: base64url without padding, 43 characters."""
    b = _bytes("nonce", nonce)
    if len(b) != NONCE_LEN:
        raise ValueError(f"a nonce is {NONCE_LEN} bytes, not {len(b)}")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")
