"""``occam-credential`` - the tenant's enrolment credentials, from its own machine.

::

    occam-credential issue   --cp URL --client-secret-file F --tenant UUID --expires 30d \\
                             [--max-nodes N] [--measurement HEX ...] [--label L] \\
                             [--key tenant.pem --key-password-file F] --out FILE
    occam-credential list    --cp URL --client-secret-file F [--tenant UUID]
    occam-credential renew   --cp URL --client-secret-file F --credential FILE --expires 30d \\
                             [--key tenant.pem --key-password-file F] [--keep-previous]
    occam-credential resign  --cp URL --client-secret-file F --credential FILE \\
                             --key tenant-next.pem [--key-password-file F]
    occam-credential revoke  --cp URL --client-secret-file F ID [--revoke-enclaves]
    occam-credential require --cp URL --client-secret-file F --tenant UUID [--force]
    occam-credential policy  --cp URL --client-secret-file F --tenant UUID

``issue`` draws the key **here** (:mod:`occam.enrolment_credential`), registers
its public half, and writes the credential to ``--out`` (0600) with its sidecar
``--out.meta``: the file to hand the guest outside its measurement - the
installer's ``--enrolment-credential-file``, a cloud-init seed, a
credentials disk (``image-guest.sh --enrolment-credential``). A tenant that signs passes ``--key``: the service
refuses an unsigned credential for it. The key never leaves this machine.

``renew`` issues the successor of the credential at
``--credential`` for the same tenant, bound and scope, read from its sidecar -
no rebuild, no new measurement - writes it over the file, then revokes the
one it replaces: a node that reboots after its credential expired would
otherwise not enrol again. ``resign`` re-signs it under your current key after
a key rotation (``PUT /enrolment-credentials/{id}/signature``), from your
sidecar and never from the service's listing.

The dashboard lists and revokes; it never issues: the UI signals, it never
signs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import tempfile
import time
from pathlib import Path

from . import _cli
from . import enrolment_credential as cred
from .client import OccamClient
from .errors import OccamError
from .tenant_signing import load_key_file

_DURATION = re.compile(r"^(\d+)([smhd])$")


__all__ = [
    "main",
]


def parse_lifetime(text: str) -> int:
    """``30d``, ``12h``, ``90m``, ``3600s`` - seconds."""
    m = _DURATION.match(text.strip())
    if not m:
        raise argparse.ArgumentTypeError(f"{text!r} is not a duration such as 30d, 12h or 3600s")
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86_400}[m.group(2)]


def parse_credential_lifetime(text: str) -> int:
    """:func:`parse_lifetime` for ``--expires``, held to a credential's bound
    (:data:`occam.enrolment_credential.MAX_LIFETIME_SECS`) when the command
    line is read, before the key is loaded or the request built."""
    secs = parse_lifetime(text)
    if not 0 < secs <= cred.MAX_LIFETIME_SECS:
        raise argparse.ArgumentTypeError(
            f"{text!r}: a credential lives from 1s to {cred.MAX_LIFETIME_SECS // 86_400}d")
    return secs


def _client(args: argparse.Namespace) -> OccamClient:
    secret = Path(args.client_secret_file).read_text(encoding="utf-8").strip() if args.client_secret_file else None
    return OccamClient(args.cp, client_secret=secret, client_id=args.client_id, verify_tls=not args.insecure,
                       ca_cert=args.ca_cert)


def _password(path: str | None) -> bytes | None:
    return Path(path).read_bytes().strip() if path else None


def _load_key(args: argparse.Namespace):
    """The tenant's signing key at ``--key``. An encrypted key given without
    ``--key-password-file`` (or a password for a key that has none) is
    ``cryptography``'s ``TypeError``: said here as a refusal, not a
    traceback."""
    try:
        return load_key_file(args.key, _password(args.key_password_file))
    except (TypeError, ValueError) as e:
        raise ValueError(f"cannot load the tenant key {args.key}: {e}") from None


def _check_writable(path: str) -> None:
    """Refuse an output whose directory cannot take a new file, before
    anything is registered: a credential registered and then not
    written is a private key lost and a public one admitting nobody."""
    d = Path(path).resolve().parent
    if not d.is_dir():
        raise ValueError(f"{path}: its directory {d} does not exist; nothing registered")
    try:
        fd, probe = tempfile.mkstemp(prefix=".occam-credential-probe-", dir=d)
    except OSError as e:
        raise ValueError(f"{path}: cannot write in {d} ({e}); nothing registered") from None
    os.close(fd)
    os.unlink(probe)


def _write_or_revoke(client: OccamClient, path: str, issued: cred.IssuedCredential) -> None:
    """Write the credential just registered; when that fails, revoke it and
    name it, so that no registered credential is left with its private half
    lost."""
    try:
        cred.write_credential_file(path, issued)
    except OSError as e:
        try:
            client.revoke_enrolment_credential(issued.credential_id)
            fate = "revoked again"
        except OccamError as r:
            fate = f"NOT revoked ({r}): revoke it with `occam-credential revoke {issued.credential_id}`"
        raise OSError(f"credential {issued.credential_id} registered but not written to {path} ({e}): "
                      f"{fate}") from None


def cmd_issue(args: argparse.Namespace) -> int:
    key = _load_key(args) if args.key else None
    _check_writable(args.out)
    client = _client(args)
    issued = client.issue_enrolment_credential(
        tenant_id=args.tenant,
        lifetime_secs=args.expires,
        max_nodes=args.max_nodes,
        measurements=args.measurement or (),
        label=args.label,
        tenant_key=key,
    )
    _write_or_revoke(client, args.out, issued)
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(issued.expires_at))
    print(f"[credential] {issued.credential_id} registered, expires {expires}, "
          f"max_nodes {issued.max_nodes if issued.max_nodes is not None else 'none'}, "
          f"{len(issued.measurements) or 'whitelist'} measurement(s), "
          f"{'signed' if key else 'unsigned'}")
    print(f"[credential] written to {args.out} (0600) and {args.out}.meta - hand it to the guest, "
          "outside its measurement, and nowhere else")
    return 0


def cmd_renew(args: argparse.Namespace) -> int:
    meta = cred.read_meta(args.credential)
    missing = [k for k in ("credential_id", "tenant_id", "max_nodes", "measurements") if k not in meta]
    if missing:
        raise ValueError(f"{args.credential}.meta lacks {', '.join(missing)}: issue a new credential instead")
    key = _load_key(args) if args.key else None
    max_nodes = None if meta["max_nodes"] == "none" else int(meta["max_nodes"])
    _check_writable(args.credential)
    client = _client(args)
    # The successor first, then the file, then the revocation: never a moment
    # with no valid credential at the path a launcher reads.
    issued = client.issue_enrolment_credential(
        tenant_id=meta["tenant_id"],
        lifetime_secs=args.expires,
        max_nodes=max_nodes,
        measurements=[m for m in meta["measurements"].split(",") if m],
        label=args.label or f"renewal of {meta['credential_id']}",
        tenant_key=key,
    )
    # The previous credential stays in place, unrevoked, when this fails.
    _write_or_revoke(client, args.credential, issued)
    print(f"[credential] {issued.credential_id} registered for the same scope, written to {args.credential}")
    if args.keep_previous:
        print(f"[credential] {meta['credential_id']} kept (--keep-previous): revoke it once the new one is in place")
    else:
        client.revoke_enrolment_credential(meta["credential_id"])
        print(f"[credential] {meta['credential_id']} revoked")
    return 0


def cmd_resign(args: argparse.Namespace) -> int:
    meta = cred.read_meta(args.credential)
    key = _load_key(args)
    signature = cred.resign_signature(meta, key)  # refuses a sidecar that lacks a signed field
    out = _client(args).resign_enrolment_credential(meta["credential_id"], signature)
    print(json.dumps(out, indent=2))
    return 0


def cmd_list(args: argparse.Namespace) -> int:
    rows = _client(args).list_enrolment_credentials(args.tenant)
    print(json.dumps(rows, indent=2))
    return 0


def cmd_revoke(args: argparse.Namespace) -> int:
    out = _client(args).revoke_enrolment_credential(args.id, revoke_enclaves=args.revoke_enclaves)
    print(json.dumps(out, indent=2))
    return 0


def cmd_require(args: argparse.Namespace) -> int:
    out = _client(args).require_enrolment_credential(args.tenant, force=args.force)
    print(json.dumps(out, indent=2))
    return 0


def cmd_policy(args: argparse.Namespace) -> int:
    print(json.dumps(_client(args).get_enrolment_policy(args.tenant), indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-credential", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    common = argparse.ArgumentParser(add_help=False)
    _cli.cp_option(common, required=True)
    common.add_argument("--client-secret-file", help="a file holding your tenant's OAuth client secret, the one of "
                             "--client-id (else OCCAM_CLIENT_SECRET)")
    _cli.require_client_id(common)
    common.add_argument("--ca-cert", metavar="FILE",
                        help="the control plane's CA certificate (PEM), if a private CA issued its TLS certificate")
    common.add_argument("--insecure", action="store_true", help="do not verify TLS (testing only)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("issue", parents=[common], help="draw a credential here, register its public key")
    p.add_argument("--tenant", "--tenant-id", dest="tenant", required=True, help="the tenant's UUID")
    p.add_argument("--expires", required=True, type=parse_credential_lifetime,
                   help="lifetime: 30d, 12h, 90m, 3600s (365d at most, refused above)")
    p.add_argument("--max-nodes", type=int, default=None, help="distinct nodes it admits (1 for a node that reboots)")
    p.add_argument("--measurement", action="append", help="a measurement it admits (hex); repeat; none = the whitelist")
    p.add_argument("--label", default="", help="a free text the listing shows (default: none)")
    p.add_argument("--key", help="the tenant's signing key (tenant.pem): required for a tenant that signs")
    p.add_argument("--key-password-file", help="a file holding the password of an encrypted --key")
    p.add_argument("--out", required=True, help="where the credential is written, 0600")
    p.set_defaults(func=cmd_issue)

    p = sub.add_parser("renew", parents=[common],
                       help="issue the successor of a credential (same tenant, bound, scope), revoke it")
    p.add_argument("--credential", required=True, help="the credential file; its .meta says what to renew")
    p.add_argument("--expires", required=True, type=parse_credential_lifetime,
                   help="lifetime of the successor: 30d, 12h (365d at most, refused above)")
    p.add_argument("--label", default="", help="a free text the listing shows (default: renewal of <id>)")
    p.add_argument("--key", help="the tenant's signing key: required for a tenant that signs")
    p.add_argument("--key-password-file", help="a file holding the password of an encrypted --key")
    p.add_argument("--keep-previous", action="store_true", help="do not revoke the credential it replaces")
    p.set_defaults(func=cmd_renew)

    p = sub.add_parser("resign", parents=[common], help="re-sign a credential under your current key")
    p.add_argument("--credential", required=True, help="the credential file or its .meta (your record)")
    p.add_argument("--key", required=True, help="your CURRENT signing key (after a rotation, the new one)")
    p.add_argument("--key-password-file", help="a file holding the password of an encrypted --key")
    p.set_defaults(func=cmd_resign)

    p = sub.add_parser("list", parents=[common], help="the tenant's credentials")
    p.add_argument("--tenant", "--tenant-id", dest="tenant",
                   help="a tenant's UUID: only for an administrator listing one tenant's")
    p.add_argument("--json", action="store_true", help="print the listing as JSON (what it prints in any case)")
    p.set_defaults(func=cmd_list)

    p = sub.add_parser("revoke", parents=[common], help="revoke a credential (final)")
    p.add_argument("id", help="the credential's id (the listing's, or the .meta file's)")
    p.add_argument("--revoke-enclaves", action="store_true", help="revoke every enclave it admitted too")
    p.set_defaults(func=cmd_revoke)

    p = sub.add_parser("require", parents=[common], help="require a credential for the tenant (one-way)")
    p.add_argument("--tenant", "--tenant-id", dest="tenant", required=True, help="the tenant's UUID")
    p.add_argument("--force", action="store_true", help="although agents enrolled without one renewed recently")
    p.set_defaults(func=cmd_require)

    p = sub.add_parser("policy", parents=[common], help="whether the tenant requires one, and its legacy count")
    p.add_argument("--tenant", "--tenant-id", dest="tenant", required=True, help="the tenant's UUID")
    p.add_argument("--json", action="store_true", help="print the policy as JSON (what it prints in any case)")
    p.set_defaults(func=cmd_policy)
    return _cli.finish(ap, "occam-credential", description="The tenant's enrolment credentials, drawn and "
                       "signed on its own machine: issue, renew, re-sign, list, revoke, require.")


@_cli.interruptible
def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.insecure and args.ca_cert:
        print(f"[!!] {_cli.INSECURE_AND_CA_CERT}", file=sys.stderr)
        return 1
    _cli.say_env_defaults(args)
    _cli.warn_insecure(args)
    try:
        return int(args.func(args))
    except (OccamError, OSError, ValueError) as exc:
        print(f"[!!] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
