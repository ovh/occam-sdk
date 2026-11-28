"""``occam-keys``: the tenant signing key, created and read on your machine.

``genkey`` draws an ECDSA P-256 key (:func:`occam.tenant_signing.generate_key`)
and writes it as encrypted PKCS#8 under the password in ``--password-file``
(with ``--new-password``, a fresh password is drawn and written there first,
0600). It prints the public key (SEC1, 130 hex) and the signer thumbprint
(RFC 7638) your Relying Parties and your share releaser pin. ``show`` prints
the two for an existing key.

The key must never leave your machine: the property it buys, that oCCAM
cannot widen what you approved, holds only if oCCAM never holds it. On
Windows the 0600 mode is not applied (``os.open`` ignores POSIX modes):
restrict the files yourself (``icacls``).
"""

from __future__ import annotations

import argparse
import base64
import os
import secrets
import sys
from pathlib import Path

from . import _cli
from . import tenant_signing as ts

__all__ = ["main"]


def _write_private(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def _password(path: str) -> bytes:
    pw = Path(path).read_text(encoding="utf-8").strip()
    if not pw:
        raise ValueError(f"{path} is empty: write the key's password there, or pass --new-password")
    return pw.encode()


def _print_public(key) -> None:
    print("public key (SEC1, 130 hex):", ts.public_sec1_hex(key))
    print("signer thumbprint (RFC 7638):", ts.signer_thumbprint(key))


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-keys")
    sub = ap.add_subparsers(dest="command", required=True)
    g = sub.add_parser("genkey", help="create the tenant signing key (P-256), encrypted under a password")
    g.add_argument("--out", required=True, help="the key file to write, e.g. tenant.pem (0600; must not exist)")
    g.add_argument("--password-file", required=True,
                   help="the key's password, one line; with --new-password, written here (0600; must not exist)")
    g.add_argument("--new-password", action="store_true",
                   help="draw a random password and write it to --password-file first")
    s = sub.add_parser("show", help="print the public key and signer thumbprint of a key file")
    s.add_argument("key", help="the key file, e.g. tenant.pem")
    s.add_argument("--password-file", help="its password, one line (for an encrypted key)")
    return _cli.finish(ap, "occam-keys", description=(
        "The tenant signing key, created and read on your machine: it signs your whitelist, your policies and "
        "your enrolment credentials, and never leaves this machine."))


def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    try:
        if a.command == "genkey":
            if Path(a.out).exists():
                print(f"occam-keys: {a.out} exists; nothing was written", file=sys.stderr)
                return 2
            if a.new_password:
                if Path(a.password_file).exists():
                    print(f"occam-keys: {a.password_file} exists; nothing was written", file=sys.stderr)
                    return 2
                pw = base64.urlsafe_b64encode(secrets.token_bytes(24)).decode().rstrip("=")
                _write_private(a.password_file, (pw + "\n").encode())
            key = ts.generate_key()
            _write_private(a.out, ts.private_key_pem(key, password=_password(a.password_file)))
            print(f"key          {a.out} (encrypted PKCS#8, 0600)")
            _print_public(key)
            print("Keep the key and its password on this machine; write the thumbprint down.")
            return 0
        pw = _password(a.password_file) if a.password_file else None
        _print_public(ts.load_key_file(a.key, password=pw))
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"occam-keys: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
