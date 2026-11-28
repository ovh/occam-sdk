#!/usr/bin/env python3
"""Split a secret so oCCAM holds half of it, then hand over your half only to
an enclave whose attestation YOU verified.

    # 1. once, on your machine: split, store oCCAM's share, keep yours
    export OCCAM_CLIENT_SECRET=...
    python examples/release_split_secret.py store \
        --cp https://occam-eu-west-gra.example.net \
        --client-id occam-<customer> \
        --name db-master-key --policy-id <uuid> \
        --in secret.bin --kept-out kept.b64

    # 2. when an enclave presents its attestation result: verify, then release
    python examples/release_split_secret.py release \
        --issuer https://occam-eu-west-gra.example.net/api \
        --token-file result.jwt --nonce "$NONCE" \
        --kept kept.b64 --tenant <uuid> \
        --measurement <96 or 64 hex> [--policy-signer <thumbprint>] [--check-revocation] \
        --out share-for-the-enclave.b64

WHY SPLIT

A secret oCCAM holds whole is a secret oCCAM can be compelled, or compromised,
into releasing. Split 2-of-2 (`occam.secret_split`), the service holds a share
that is uniformly random on its own: its release alone yields nothing. Store it
under a policy with `require_split_secret = true` and the service refuses a
whole secret for that policy.

The enclave obtains oCCAM's share itself, over mTLS, from
`/v1/secrets/{name}/release` - the agent does that, not this SDK - and XORs it
with yours. Yours it gets from you, after `release` below has checked, with
oCCAM's PUBLISHED key and nothing else: ES256, issuer, audience, expiry, your
nonce, `policy_result == pass`, the tenant, the measurement, and optionally the
signed-policy claim and the public revocation lookup.

GPU EVIDENCE

`store --require-gpu-evidence` stores oCCAM's share with
`require_gpu_evidence`: the service then releases it only on a composite
result whose GPUs NVIDIA's NRAS verified (its release condition 13), never on
a CPU-only one. The row is read back, and the share deleted again when the
service does not hold the requirement (an older service ignores the
field) or does not list the share at all. `release --require-gpu N [--gpu-hwmodel H]` refuses to write your
share unless the result is such a composite one carrying at least N GPUs
(and, with --gpu-hwmodel, only chips you name, NRAS's `hwmodel` compared
exactly): `occam.verify.require_gpu`, the check the share releaser applies.
The service's condition and this check are two independent halves:
each holds its share on its own.

WHAT THIS DOES NOT DO

It does not transport your share. `--out` writes it to a file; getting it to
the enclave over a channel that authenticates the enclave (the key its
enrolment quote committed, for instance) is yours to build. It is not a
server: ``occam-share-releaser`` is the SDK's reference for that, and says
itself it is not production.

The secret is never printed, and the kept share is written with mode 0600.
Lose kept.b64 and the secret is gone: oCCAM's share alone reconstructs nothing.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam import OccamClient, OccamError, VerificationError, VerifyOptions  # noqa: E402
from occam.verify import audience_from_discovery  # noqa: E402
from occam import check_revocation, discover, fetch_jwks, require_signed_policy, verify_result  # noqa: E402
from occam import secret_split  # noqa: E402
from occam.measurement import measurement_arg  # noqa: E402
from occam.share_releaser import gpu_count_arg  # noqa: E402
from occam.verify import require_gpu  # noqa: E402


def write_private(path: pathlib.Path, text: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")


def first_line(path: pathlib.Path, what: str) -> str:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        sys.exit(f"cannot read {what} {path}: {e}")
    if not lines or not lines[0]:
        sys.exit(f"{what} {path} is empty")
    return lines[0]


def cmd_store(a) -> int:
    # The client id and secret file are read first, so that an onboarded
    # customer's own occam-<tenant> client can store; nothing is split or
    # written when it cannot authenticate.
    client_secret = first_line(a.client_secret_file, "--client-secret-file") if a.client_secret_file else None
    secret = pathlib.Path(a.infile).read_bytes()
    shares = secret_split.split(secret)
    kept = pathlib.Path(a.kept_out)
    write_private(kept, shares.kept_b64)          # yours, first: if the PUT fails you still hold it
    client = OccamClient(a.cp, client_id=a.client_id, client_secret=client_secret, verify_tls=not a.insecure)
    gpu = getattr(a, "require_gpu_evidence", False)  # a Namespace built by a caller may lack it
    try:
        if gpu:
            client.put_secret(a.name, shares.held_b64, a.policy_id, is_share=True, tenant_id=a.tenant_id,
                              require_gpu_evidence=True)
        else:
            # The call as it was before the GPU option, unchanged.
            client.put_secret(a.name, shares.held_b64, a.policy_id, is_share=True, tenant_id=a.tenant_id)
    except OccamError as e:
        print(f"oCCAM refused the share: {e}\n{kept} holds a share of a secret nobody else "
              "holds the other half of; delete it.", file=sys.stderr)
        return 1
    if gpu:
        # Read back: a service older than the two-step release
        # ignores the field and would release the share on a CPU-only result.
        # The read and the delete name the tenant the share was stored in:
        # an administrator's --tenant-id read or deleted elsewhere would leave
        # the share stored without the requirement.
        try:
            row = next((x for x in client.list_secrets(a.tenant_id) if x.get("name") == a.name), None)
            if row is None or row.get("require_gpu_evidence") is not True:
                # A row not listed is refused too: the requirement of the
                # two-step release is then unconfirmed, never assumed.
                client.delete_secret(a.name, tenant_id=a.tenant_id)
                if row is None:
                    why = ("the secrets listed" + (f" in tenant {a.tenant_id}" if a.tenant_id else "")
                           + " do not include it, so the two-step release cannot be confirmed")
                else:
                    why = ("the service predates the two-step release and would release its share "
                           "on a CPU-only result")
                print(f"oCCAM does not hold require_gpu_evidence on {a.name!r}: {why}. Its share "
                      f"was deleted again; {kept} holds a share of nothing: delete it.", file=sys.stderr)
                return 1
        except OccamError as e:
            where = f", tenant_id={a.tenant_id!r}" if a.tenant_id else ""
            query = f"?tenant_id={a.tenant_id}" if a.tenant_id else ""
            print(f"could not check that oCCAM holds require_gpu_evidence on {a.name!r}: {e}\n"
                  f"The share may still be stored WITHOUT the requirement, so released on a CPU-only result. "
                  f"Delete it: OccamClient.delete_secret({a.name!r}{where}), that is "
                  f"DELETE /api/v1/secrets/{a.name}{query}; then delete {kept}.", file=sys.stderr)
            return 1
    print(f"stored oCCAM's share of {a.name!r} ({len(secret)} bytes) under policy {a.policy_id}"
          + (", released only on a result whose GPUs NVIDIA's NRAS verified" if gpu else ""))
    print(f"your share is in {kept}. Keep it exactly as carefully as the secret.")
    return 0


def cmd_release(a) -> int:
    issuer = a.issuer.rstrip("/")
    token = pathlib.Path(a.token_file).read_text().strip()
    try:
        # https for every fetch, or --allow-http said out loud.
        disco = discover(issuer, allow_http=a.allow_http)
        res = verify_result(token, fetch_jwks(issuer, allow_http=a.allow_http), VerifyOptions(
            issuer=issuer, audience=a.audience or audience_from_discovery(disco),
            expected_nonce=None if a.no_nonce else a.nonce))
        if res.policy_result != "pass":
            raise VerificationError(f"policy_result is {res.policy_result!r}")
        if a.tenant and str(res.other.get("tenant_id")) != a.tenant:
            raise VerificationError(f"the result is for tenant {res.other.get('tenant_id')!r}")
        if a.measurement and (res.measurement or "").lower() not in {m.lower() for m in a.measurement}:
            raise VerificationError(f"measurement {res.measurement} is not one you accept")
        if a.policy_signer:
            require_signed_policy(res, signer=a.policy_signer)
        if a.require_gpu:
            require_gpu(res, min_count=a.require_gpu, hwmodels=frozenset(a.gpu_hwmodel) or None)
        if a.check_revocation:
            # No answer raises RevocationCheckFailed, a VerificationError: the
            # share stays here.
            revocation = check_revocation(res, allow_http=a.allow_http)
            if revocation.revoked:
                raise VerificationError(f"the result was revoked ({revocation.reason})")
    except VerificationError as e:
        print(f"REFUSED, share not released: {e}", file=sys.stderr)
        return 1

    kept = pathlib.Path(a.kept).read_text(encoding="utf-8").strip()
    write_private(pathlib.Path(a.out), kept)
    print(f"verified: enclave {res.sub}, measurement {res.measurement}, jti {res.jti}")
    print(f"your share written to {a.out}, for that enclave only")
    if a.no_nonce:
        print("warning: no nonce was checked - the result could have been replayed", file=sys.stderr)
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("store", help="split a secret; store oCCAM's share; keep yours")
    s.add_argument("--cp", required=True)
    s.add_argument("--name", required=True)
    s.add_argument("--policy-id", required=True, help="the policy that will condition oCCAM's release")
    s.add_argument("--tenant-id", help="only for an administrator acting on a tenant")
    s.add_argument("--client-secret-file", type=pathlib.Path,
                   help="your tenant OAuth client's secret (client_credentials), first line of the "
                        "file; else OCCAM_CLIENT_SECRET")
    s.add_argument("--client-id", required=True, metavar="CLIENT_ID",
                   help="the OAuth client your operator gave you (occam-<customer>), the one of your "
                        "client secret; required")
    s.add_argument("--in", dest="infile", required=True, help="the secret, raw bytes")
    s.add_argument("--kept-out", required=True, help="where to write YOUR share (created, never overwritten)")
    s.add_argument("--require-gpu-evidence", action="store_true",
                   help="oCCAM releases its share only on a result whose GPUs NVIDIA's NRAS verified "
                        "(read back; deleted again on a service that does not hold it)")
    s.add_argument("--insecure", action="store_true")
    s.set_defaults(fn=cmd_store)

    r = sub.add_parser("release", help="verify an attestation result, then write your share")
    r.add_argument("--issuer", required=True)
    r.add_argument("--audience")
    r.add_argument("--token-file", required=True)
    g = r.add_mutually_exclusive_group(required=True)
    g.add_argument("--nonce")
    g.add_argument("--no-nonce", action="store_true")
    r.add_argument("--tenant", help="refuse a result for any other tenant")
    r.add_argument("--measurement", action="append", default=[], type=measurement_arg,
                   help="accepted measurement, whole: 96 hex (SEV-SNP, TDX) or 64 (32 bytes); repeat")
    r.add_argument("--policy-signer")
    r.add_argument("--check-revocation", action="store_true")
    r.add_argument("--kept", required=True)
    r.add_argument("--out", required=True)
    r.add_argument("--require-gpu", type=gpu_count_arg, metavar="N",
                   help="release only on a composite result carrying at least N GPUs NRAS verified (1 to 16)")
    r.add_argument("--gpu-hwmodel", action="append", default=[], metavar="H",
                   help="with --require-gpu: a chip name you accept, NRAS's hwmodel compared exactly "
                        "(repeatable; none accepts any)")
    r.add_argument("--allow-http", action="store_true",
                   help="plain http:// issuer, for a local test server only: every fetch "
                        "(discovery, keys, revocation) is otherwise https or refused")
    r.set_defaults(fn=cmd_release)

    a = ap.parse_args()
    if a.cmd == "release" and a.gpu_hwmodel and not a.require_gpu:
        ap.error("--gpu-hwmodel needs --require-gpu N: alone it requires no GPU")
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
