"""``occam-secret``: split a secret 2-of-2 on your machine, or recombine two shares.

``split`` writes two files, each 0600 and never over an existing file:
``--held-out``, the share you store with oCCAM (``put_secret(...,
is_share=True)``), and ``--kept-out``, the share you keep and hand to the
enclave yourself after verifying its result (your share releaser does). Both
in base64url, one line. :mod:`occam.secret_split` does the split; nothing is
sent anywhere.

``combine`` recombines two shares, what the agent does inside the enclave:
for testing. XOR carries no integrity: two shares of different secrets
recombine without error into worthless bytes.

On Windows the 0600 mode is not applied (``os.open`` ignores POSIX modes):
restrict the files yourself.
"""

from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

from . import _cli, secret_split

__all__ = ["main"]


def _write_private(path: str, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-secret")
    sub = ap.add_subparsers(dest="command", required=True)
    s = sub.add_parser("split", help="split a secret into a share for oCCAM and a share you keep")
    s.add_argument("--in", dest="infile", help="the secret's file (default: standard input)")
    s.add_argument("--held-out", required=True, help="write oCCAM's share here (0600, base64url; must not exist)")
    s.add_argument("--kept-out", required=True, help="write your share here (0600, base64url; must not exist)")
    c = sub.add_parser("combine", help="recombine two shares into the secret (for testing)")
    c.add_argument("--held", required=True, help="oCCAM's share, base64url (a file)")
    c.add_argument("--kept", required=True, help="your share, base64url (a file)")
    c.add_argument("--out", help="write the secret here (0600; must not exist); default: standard output")
    return _cli.finish(ap, "occam-secret", description=(
        "Split a secret 2-of-2 on your machine, so that oCCAM holds one share and cannot release it alone; "
        "recombine two shares for testing."))


@_cli.interruptible
def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    try:
        if a.command == "split":
            for path in (a.held_out, a.kept_out):
                if Path(path).exists():
                    print(f"occam-secret: {path} exists; nothing was written", file=sys.stderr)
                    return 2
            secret = sys.stdin.buffer.read() if a.infile is None else Path(a.infile).read_bytes()
            shares = secret_split.split(secret)
            _write_private(a.held_out, shares.held_b64 + "\n")
            _write_private(a.kept_out, shares.kept_b64 + "\n")
            print(f"held -> {a.held_out}   (store this with oCCAM, as a share)")
            print(f"kept -> {a.kept_out}   (keep this; oCCAM must never see it)")
            print(f"Delete {a.held_out} once oCCAM holds it: the two files together are the whole secret.")
            return 0
        held = secret_split.unb64u(Path(a.held).read_text(encoding="utf-8"))
        kept = secret_split.unb64u(Path(a.kept).read_text(encoding="utf-8"))
        secret = secret_split.combine(held, kept)
        if a.out:
            fd = os.open(a.out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(secret)
        else:
            sys.stdout.buffer.write(secret)
        return 0
    except (OSError, ValueError) as exc:
        print(f"occam-secret: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
