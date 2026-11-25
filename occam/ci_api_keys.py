"""The API keys of confidential inference, the tenant's half.

The inference gateway (``occam-ci-gateway``) checks each request's API key
itself, inside the sealed envelope: the key travels in
the encrypted request's ``authorization: Bearer <key>``, which the ingress
never sees, and the gateway holds only a list of the keys' SHA-256
fingerprints, never a key. This module writes and reads that list; it is the
independent half of the gateway's ``api_keys.rs``, both held to
``data-plane/occam-ci-gateway/tests/fixtures/ci_api_keys.json``, written by
``tools/testdata/ci-api-keys-vectors.py`` with ``hashlib`` alone.

The list format: UTF-8,
at most 1 MiB and 10 000 fingerprints, one per line (LF; a CR before it
admitted), empty lines and lines starting ``#`` ignored, every other line 64
lowercase hex characters. Anything else refuses the whole list in the
gateway, which then serves no request (``503 api_keys_unavailable``).

Signed by the tenant: the list is claimed again
every hour, so the image cannot measure a commitment of it, and in the key
mode split the host, which carries the releaser's HTTP, could hand the VM its
own list. An inference image built with ``python -m occam.inference_node
apply --policy-signer THUMBPRINT`` pins the tenant's policy key, and its
agent takes the list only as the envelope :func:`sign` writes
(:mod:`occam.k8s_secret_signature`, kind ``ci-api-keys``), for that image, at
an epoch above the highest it accepted; it keeps the list the gateway reads
otherwise. ``occam-image register --secret-value ci-api-keys=<list>`` signs
the list with ``--key`` itself; ``python -m occam.ci_api_keys sign`` writes
the envelope for a list stored again through the API.

It reaches the VM as an application secret: ``occam-image build --secret
ci-api-keys=/run/occam/secrets/ci-api-keys`` and ``occam-image register
--secret-value ci-api-keys=<list file>``, stored ``<image id>-ci-api-keys``;
the agent claims it again every hour (``OCCAM_REFRESH_SECRETS``, the inference
recipe's drop-in), so a key added or removed takes effect within the hour
without a new image (``occam-image register`` again, or the secret stored
again through the API).

    python -m occam.ci_api_keys new --list keys.txt [--label TEXT]
        a new key printed once on stdout, its fingerprint appended to the list
    python -m occam.ci_api_keys fingerprint < key.txt
        the fingerprint of the key read on stdin
    python -m occam.ci_api_keys check keys.txt
        the list read as the gateway reads it: the count, or the refusal
    python -m occam.ci_api_keys sign keys.txt --image ID --key tenant.pem
            [--key-password-file F] [--last-epoch N] --out envelope
        the list signed by the tenant's policy key for image ID
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import os
import sys
from pathlib import Path

from .errors import OccamError

__all__ = [
    "MAX_KEY_BYTES",
    "MAX_KEYS",
    "MAX_LIST_BYTES",
    "ApiKeyListError",
    "fingerprint",
    "main",
    "new_key",
    "parse_list",
    "render_list",
    "sign",
]

#: The stored name's suffix and the signed kind.
SECRET_NAME = "ci-api-keys"

#: The largest list the gateway reads.
MAX_LIST_BYTES = 1 << 20
#: The most fingerprints a list holds.
MAX_KEYS = 10_000
#: The longest key the gateway reads.
MAX_KEY_BYTES = 512

_HEX = frozenset("0123456789abcdef")


class ApiKeyListError(OccamError, ValueError):
    """A list the gateway would refuse whole, or a key it would not read."""


def _check_key(key: str) -> bytes:
    raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if not 1 <= len(raw) <= MAX_KEY_BYTES or any(not 0x21 <= b <= 0x7E for b in raw):
        raise ApiKeyListError(f"an API key is 1 to {MAX_KEY_BYTES} visible ASCII characters, no space")
    return raw


def fingerprint(key: str | bytes) -> str:
    """The key's fingerprint: SHA-256 of its bytes, 64 lowercase hex characters."""
    return hashlib.sha256(_check_key(key)).hexdigest()


def new_key() -> str:
    """A new key: ``occam-ci-`` and 32 random bytes in unpadded base64url."""
    return "occam-ci-" + base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")


def parse_list(text: bytes) -> list[str]:
    """The fingerprints of a list, read as the gateway reads it.

    :raises ApiKeyListError: the list is refused whole, the line named.
    """
    text = bytes(text)
    if len(text) > MAX_LIST_BYTES:
        raise ApiKeyListError(f"the list is larger than {MAX_LIST_BYTES} bytes")
    try:
        decoded = text.decode("utf-8")
    except UnicodeDecodeError:
        raise ApiKeyListError("the list is not UTF-8") from None
    out: list[str] = []
    for n, line in enumerate(decoded.split("\n"), start=1):
        if line.endswith("\r"):
            line = line[:-1]
        if not line or line.startswith("#"):
            continue
        if len(line) != 64 or any(c not in _HEX for c in line):
            raise ApiKeyListError(f"line {n}: not 64 lowercase hex characters")
        out.append(line)
        if len(out) > MAX_KEYS:
            raise ApiKeyListError(f"the list holds more than {MAX_KEYS} fingerprints")
    return out


def render_list(fingerprints, *, comment: str | None = None) -> bytes:
    """A list the gateway reads: an optional ``#`` comment line, then one
    fingerprint per line, LF, checked by :func:`parse_list` before it is returned."""
    lines = []
    if comment is not None:
        if "\n" in comment or "\r" in comment:
            raise ApiKeyListError("a comment is one line")
        lines.append("# " + comment)
    lines.extend(fingerprints)
    text = ("\n".join(lines) + "\n").encode("utf-8") if lines else b""
    parse_list(text)
    return text


def sign(key, image_id: str, text: bytes, *, last_epoch: int | None = None,
         now_ms: int | None = None) -> tuple[bytes, int]:
    """The list ``text``, read as the gateway reads it first, signed by the
    tenant's policy key ``key`` for image ``image_id``: the
    envelope to store as ``<image id>-ci-api-keys``, and its epoch, strictly
    above ``last_epoch``. :class:`ApiKeyListError` for a list the gateway
    would refuse, before anything is signed."""
    from . import k8s_secret_signature as kss

    parse_list(text)
    if not text:
        raise ApiKeyListError("an empty list signs nothing: the gateway would serve no request")
    epoch = kss.next_epoch(last_epoch, now_ms=now_ms)
    return kss.sign(key, image_id, kss.CI_API_KEYS_KIND, epoch, bytes(text)), epoch


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="python -m occam.ci_api_keys",
                                description="The API keys a confidential inference gateway accepts (CI-2c).")
    sub = p.add_subparsers(dest="cmd", required=True)
    n = sub.add_parser("new", help="a new key, printed once; its fingerprint appended to the list")
    n.add_argument("--list", required=True, type=Path, help="the list file, created when absent")
    n.add_argument("--label", help="a comment line written before the fingerprint (never the key)")
    sub.add_parser("fingerprint", help="the fingerprint of the key read on stdin")
    c = sub.add_parser("check", help="read a list as the gateway does")
    c.add_argument("list", type=Path, help="the list file to read")
    s = sub.add_parser("sign", help="sign the list with the tenant's policy key for one image")
    s.add_argument("list", type=Path, help="the list file to sign, read first as the gateway reads it")
    s.add_argument("--image", required=True, help="the image id, 12 lowercase hex")
    s.add_argument("--key", required=True, type=Path, help="the tenant's policy key (PEM)")
    s.add_argument("--key-password-file", type=Path, help="a file holding the password of an encrypted --key")
    s.add_argument("--last-epoch", type=int, help="the last epoch signed for this image's list")
    s.add_argument("--out", required=True, type=Path, help="the envelope to store")
    args = p.parse_args(argv)
    try:
        if args.cmd == "sign":
            from . import tenant_signing
            pw = args.key_password_file.read_bytes().strip() if args.key_password_file else None
            try:
                key = tenant_signing.load_key_file(args.key, pw)
            except TypeError as e:  # encrypted without --key-password-file, or the reverse
                raise ValueError(f"cannot load the tenant key {args.key}: {e}") from None
            envelope, epoch = sign(key, args.image, args.list.read_bytes(), last_epoch=args.last_epoch)
            args.out.write_bytes(envelope)
            print(f"occam-ci-api-keys: {args.out} signed for image {args.image} at epoch {epoch}", file=sys.stderr)
            return 0
        if args.cmd == "fingerprint":
            print(fingerprint(sys.stdin.read().strip()))
            return 0
        if args.cmd == "check":
            fps = parse_list(args.list.read_bytes())
            print(f"{args.list}: {len(fps)} fingerprint(s), read as the gateway reads it")
            return 0
        current = args.list.read_bytes() if args.list.exists() else b""
        fps = parse_list(current)
        key = new_key()
        addition = render_list([fingerprint(key)], comment=args.label)
        if current and not current.endswith(b"\n"):
            current += b"\n"
        parse_list(current + addition)
        if len(fps) + 1 > MAX_KEYS:
            raise ApiKeyListError(f"the list already holds {len(fps)} fingerprints")
        args.list.write_bytes(current + addition)
        print(key)
        print(f"occam-ci-api-keys: its fingerprint appended to {args.list}; the key is shown once, "
              "keep it: the list holds only its fingerprint", file=sys.stderr)
        return 0
    except (ApiKeyListError, OSError, ValueError) as exc:
        print(f"occam-ci-api-keys: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
