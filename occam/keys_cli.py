"""``occam-keys``: the tenant signing key, created and read on your machine.

``genkey`` draws an ECDSA P-256 key (:func:`occam.tenant_signing.generate_key`)
and writes it as encrypted PKCS#8 under the password in ``--password-file``
(with ``--new-password``, a fresh password is drawn and written there first,
0600). It prints the public key (SEC1, 130 hex) and the signer thumbprint
(RFC 7638) your Relying Parties and your share releaser pin. ``show`` prints
the two for an existing key.

``genkey`` reads the file back with its password and makes it sign before it
says the key is written, then reminds you that this file is the only way to
sign for your tenant: back it up, and its password, before registering it.

The key must never leave your machine: the property it buys, that oCCAM
cannot widen what you approved, holds only if oCCAM never holds it. On
Windows the 0600 mode is not applied (``os.open`` ignores POSIX modes):
restrict the files yourself (``icacls``).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import sys
from pathlib import Path

from . import _cli
from . import tenant_signing as ts

__all__ = ["BACKUP_REMINDER", "main"]

#: What ``genkey`` prints after the key is written.
BACKUP_REMINDER = """
IMPORTANT - back this key up now.
  {key} and its password ({password}) are the ONLY way to sign for your tenant:
  your whitelist, your policy sets and your enrolment credentials. oCCAM never
  holds them and cannot recover them.
  Keep a copy of each, apart from each other, somewhere that survives this
  machine. Once the public key is registered, losing the file or its password
  locks the tenant out of new whitelists, policy sets and enrolment credentials
  (what runs keeps running). Nobody can reset or replace it, the operator
  included: a lost key means a new tenant, and nothing of this one carries
  over. So never create it on a machine you will not keep (a throwaway VM,
  a CI runner without secret storage).
  Register it from the file (enable_signed_policies(..., key_file=...) or
  OccamClient.register_whitelist_key_from_private), which proves it signs first.
  Write the signer thumbprint down: your Relying Parties pin it."""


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
    s.add_argument("--json", action="store_true",
                   help="print the public key and signer thumbprint as one JSON object")
    return _cli.finish(ap, "occam-keys", description=(
        "The tenant signing key, created and read on your machine: it signs your whitelist, your policies and "
        "your enrolment credentials, and never leaves this machine."))


@_cli.interruptible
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
            # Read back from the file, with its password, and made to sign: what
            # is registered later is the key this file holds, not one in memory.
            written = ts.load_key_file(a.out, password=_password(a.password_file))
            if ts.prove_possession(written) != ts.public_sec1_hex(key):
                raise ValueError(f"{a.out} does not hold the key just drawn: do not register it")
            print(f"key          {a.out} (encrypted PKCS#8, 0600; read back and checked to sign)")
            _print_public(key)
            print(BACKUP_REMINDER.format(key=a.out, password=a.password_file))
            return 0
        pw = _password(a.password_file) if a.password_file else None
        key = ts.load_key_file(a.key, password=pw)
        if a.json:
            print(json.dumps({"public_key_sec1": ts.public_sec1_hex(key),
                              "signer_thumbprint": ts.signer_thumbprint(key)}, indent=2))
        else:
            _print_public(key)
        return 0
    except (OSError, ValueError, TypeError) as exc:
        print(f"occam-keys: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
