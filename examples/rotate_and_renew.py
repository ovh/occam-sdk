#!/usr/bin/env python3
"""Keep a tenant's identity fresh: renew enrolment credentials, rotate the tenant CA.

    python examples/rotate_and_renew.py --cp https://<domain> \
        --client-id occam-<customer> --client-secret-file client_secret \
        --credential node.credential [--credential pool.credential] \
        --key tenant.pem --key-password-file tenant.pass --within-days 7 \
        [--rotate-ca planned]

**Credentials.** Each ``--credential FILE`` is one ``occam-credential issue``
wrote (beside it, ``FILE.meta``). One that expires within ``--within-days``
is renewed: a successor for the same tenant, bound and measurements, signed
with your tenant key, written in its place, then the old one revoked (the
order never leaves the path without a valid credential). Run it daily from a
scheduler; nodes read the file at their next boot.

**Tenant CA** (``--rotate-ca planned``). A planned rotation: a new CA under
the next epoch, every certificate issued under it from then on, the previous
CA trusted until its certificates expire. ``from_epoch`` is the epoch read
just before, so that the same call made again after a lost answer rotates
once. ``compromise`` (revoke every certificate of the old CA at once) exists
too; it is not offered here, being an incident's decision, not a schedule's.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import occam  # noqa: E402
from occam import credential_cli  # noqa: E402
from occam import enrolment_credential as cred  # noqa: E402


def due(credential: str, within_days: float, now: float | None = None) -> bool:
    """Whether the credential at ``credential`` expires within ``within_days``."""
    expires = int(cred.read_meta(credential)["expires_at"])
    return expires - (time.time() if now is None else now) < within_days * 86400


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cp", required=True, help="the control plane, https://<domain>")
    ap.add_argument("--client-id", required=True, help="your OAuth client (occam-<customer>)")
    ap.add_argument("--client-secret-file", required=True, help="its secret, first line")
    ap.add_argument("--credential", action="append", default=[], help="a credential file to keep fresh; repeat")
    ap.add_argument("--key", help="your tenant key, which signs the successors")
    ap.add_argument("--key-password-file", help="its password, first line")
    ap.add_argument("--within-days", type=float, default=7, help="renew what expires sooner (default: %(default)s)")
    ap.add_argument("--lifetime", default="30d", help="the successors' lifetime (default: %(default)s)")
    ap.add_argument("--rotate-ca", choices=("planned",), help="also rotate the tenant CA")
    a = ap.parse_args(argv)
    auth = ["--cp", a.cp, "--client-id", a.client_id, "--client-secret-file", a.client_secret_file]
    for path in a.credential:
        if not due(path, a.within_days):
            print(f"{path}: not due")
            continue
        argv2 = ["renew", *auth, "--credential", path, "--expires", a.lifetime]
        if a.key:
            argv2 += ["--key", a.key] + (["--key-password-file", a.key_password_file] if a.key_password_file else [])
        if credential_cli.main(argv2) != 0:
            return 1
    if a.rotate_ca:
        secret = pathlib.Path(a.client_secret_file).read_text(encoding="utf-8").strip()
        client = occam.OccamClient(a.cp, client_id=a.client_id, client_secret=secret)
        epoch = client.get_ca()["epoch"]
        out = client.rotate_ca(a.rotate_ca, from_epoch=epoch)
        print(f"tenant CA rotated ({out['mode']}): epoch {epoch} -> {out['current']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
