"""A split secret's whole value, signed by the tenant: the customer half,
which signs.

A value split 2-of-2 (:mod:`occam.secret_split`) is recombined in the enclave
by XOR, which carries no integrity. oCCAM's operator holds one share and
answers the release; the enclave's encryption key is public, so it could wrap
its share XOR a delta of its choice, and the enclave would recombine the
secret XOR that delta. A value the image builder knew is held to its measured
commitment; a value stored after the build (an application secret without
``--secret-value``, a disk-bound node's key, rotated without a new image) is
held to this signature instead: the tenant signs the whole value with its
policy key (:mod:`occam.tenant_signing`) BEFORE it is split, and an image
built with ``occam-image build --split-signer`` (a node built with
``build-disk-bound-guest.sh --split-signer``) pins that key's RFC 7638
thumbprint in its measured environment, ``OCCAM_SPLIT_SIGNER``: its agent
refuses an uncommitted value that is not this envelope, signed for its stored
name by the pinned key.

The signing input::

    "occam/split-value/v1\\0"
    || u32_be(len) || stored name   (key_commitment's rule: 1 to 192 of A-Z a-z 0-9 . _ -)
    || u64_be(epoch)                (1 to 2^63 - 1)
    || u32_be(len) || payload       (1 to 48128 bytes)

ECDSA P-256 / SHA-256, the signature raw ``r || s``. The value to split is the
envelope :func:`sign` returns (ASCII, one field a line, ``END`` last, at most
65536 bytes, the split's own bound); the agent strips it and writes the
payload alone, so the readers of the secret read its bytes unchanged.

The epoch (:func:`occam.k8s_secret_signature.next_epoch`): the time in
milliseconds, strictly above the last signed for that name. The agent keeps,
per name and for as long as it runs, the highest epoch it accepted.

The enclave's half is ``occam_shared::split_signature`` (Rust); both are held
to the same test vectors, written outside both. :func:`verify` is here for a
read back and for the tests, not to decide for an enclave.
"""

from __future__ import annotations

import re
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from .k8s_secret_signature import SignatureRefused, _b64u, _unb64u, next_epoch, thumbprint_of_point

HEADER = "OCCAM-SPLIT-SIGNED/1"
DOMAIN = b"occam/split-value/v1\x00"
#: The split's own bound (``occam.secret_split.MAX_SECRET_LEN``).
MAX_ENVELOPE_BYTES = 65536
MAX_PAYLOAD_BYTES = 47 * 1024
MAX_EPOCH = 2**63 - 1
#: The variable of the measured environment that pins the signer.
SIGNER_VAR = "OCCAM_SPLIT_SIGNER"
#: A stored name: the key commitment's rule.
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,191}")
#: An RFC 7638 thumbprint, as a measured environment pins one.
THUMBPRINT = re.compile(r"[A-Za-z0-9_-]{43}")
_EPOCH = re.compile(r"[1-9][0-9]{0,18}")

__all__ = [
    "DOMAIN",
    "HEADER",
    "MAX_ENVELOPE_BYTES",
    "MAX_EPOCH",
    "MAX_PAYLOAD_BYTES",
    "NAME",
    "SIGNER_VAR",
    "THUMBPRINT",
    "Envelope",
    "SignatureRefused",
    "next_epoch",
    "parse",
    "sign",
    "signing_input",
    "verify",
]


def _name_ok(name: object) -> bool:
    return isinstance(name, str) and name.isascii() and NAME.fullmatch(name) is not None


def signing_input(name: str, epoch: int, payload: bytes) -> bytes:
    """The bytes the tenant signs (the module's formula)."""
    if not _name_ok(name):
        raise ValueError(f"stored name {name!r}: 1 to 192 of A-Z a-z 0-9 . _ -, starting with a letter or a digit")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or not 1 <= epoch <= MAX_EPOCH:
        raise ValueError(f"epoch {epoch!r}: 1 to 2^63 - 1")
    if not 1 <= len(payload) <= MAX_PAYLOAD_BYTES:
        raise ValueError(f"a value of {len(payload)} bytes: 1 to {MAX_PAYLOAD_BYTES} can be signed and split")
    n = name.encode("ascii")
    return DOMAIN + struct.pack(">I", len(n)) + n + struct.pack(">Q", epoch) + struct.pack(">I", len(payload)) \
        + bytes(payload)


def _sec1(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def sign(key: ec.EllipticCurvePrivateKey, name: str, epoch: int, payload: bytes) -> bytes:
    """The envelope of ``payload``, signed by the tenant's policy key ``key``
    for the stored name ``name`` at ``epoch``: the value to split (the held
    share to oCCAM, the kept share to the customer's releaser)."""
    if not isinstance(key, ec.EllipticCurvePrivateKey) or key.curve.name != "secp256r1":
        raise ValueError("the tenant's policy key is a P-256 private key")
    der = key.sign(signing_input(name, epoch, payload), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    return (f"{HEADER}\nname={name}\nepoch={epoch}\nkey={_b64u(_sec1(key))}\n"
            f"signature={_b64u(sig)}\npayload={_b64u(bytes(payload))}\nEND\n").encode("ascii")


@dataclass(frozen=True)
class Envelope:
    name: str
    epoch: int
    public_key: bytes
    signature: bytes
    payload: bytes

    def __repr__(self) -> str:  # the payload is a secret
        return f"Envelope(name={self.name!r}, epoch={self.epoch}, payload=<{len(self.payload)} bytes>)"


def _field(line: str | None, name: str) -> str:
    prefix = name + "="
    if line is None or not line.startswith(prefix):
        raise SignatureRefused("shape", "the signed value's lines are not name, epoch, key, signature, payload, "
                                        "END in that order")
    return line[len(prefix):]


def parse(data: bytes) -> Envelope:
    """An envelope read strictly; verifies nothing. :class:`SignatureRefused`
    with the fixture's code, in the enclave's order."""
    data = bytes(data)
    if len(data) > MAX_ENVELOPE_BYTES:
        raise SignatureRefused("too_long", "the signed value is longer than its bound")
    if not data.endswith(b"\n") or any(b != 0x0A and not 0x20 <= b <= 0x7E for b in data):
        raise SignatureRefused("text", "the signed value is not ASCII lines each ending with LF")
    lines = iter(data[:-1].decode("ascii").split("\n"))
    if next(lines, None) != HEADER:
        raise SignatureRefused("header", "the value does not start with OCCAM-SPLIT-SIGNED/1: an unsigned value")
    name = _field(next(lines, None), "name")
    epoch = _field(next(lines, None), "epoch")
    key = _field(next(lines, None), "key")
    sig = _field(next(lines, None), "signature")
    payload = _field(next(lines, None), "payload")
    if next(lines, None) != "END" or next(lines, None) is not None:
        raise SignatureRefused("shape", "the signed value does not end with END")
    if not _name_ok(name):
        raise SignatureRefused("name_field", "the name is not 1 to 192 of A-Z a-z 0-9 . _ -")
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
    return Envelope(name, int(epoch), point, raw_sig, body)


def verify(data: bytes, name: str, pinned_thumbprint: str) -> Envelope:
    """``data`` verified for the stored name ``name`` under the key whose
    thumbprint is pinned; :class:`SignatureRefused` otherwise, in the
    enclave's order (the parse, the name, the key, the signature). Judges no
    epoch."""
    env = parse(data)
    if env.name != name:
        raise SignatureRefused("other_name", f"the signed value is {env.name}'s, not {name}'s")
    if thumbprint_of_point(env.public_key) != pinned_thumbprint:
        raise SignatureRefused("unpinned_key", "the signed value is signed by a key the image does not pin")
    pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), env.public_key)
    r, s = int.from_bytes(env.signature[:32], "big"), int.from_bytes(env.signature[32:], "big")
    try:
        pub.verify(encode_dss_signature(r, s), signing_input(env.name, env.epoch, env.payload),
                   ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise SignatureRefused("bad_signature", "the signed value's signature does not verify") from None
    return env
