#!/usr/bin/env python3
"""Verify an oCCAM attestation result as a Relying Party - no credential at all.

    python examples/relying_party_verify.py \
        --issuer https://occam-eu-west-gra.example.net/api \
        --audience https://occam-eu-west-gra.example.net/api \
        --token-file result.jwt \
        --nonce "$NONCE_YOU_ISSUED"            # or --no-nonce, and say why
        [--measurement <96 or 64 hex>]...      # the builds you accept, whole
        [--policy-signer <thumbprint> [--policy-digest name=<64 hex>]...]
        [--check-revocation]

What it does, in order, and what each step proves:

1. reads the discovery document at {issuer}/.well-known/attestation-service -
   `audience` and `result_signer` come from there, not from a guess;
2. fetches the JWKS and verifies the result: ES256 only, your issuer, your
   audience, not expired, your nonce (`occam.verify.verify`);
3. requires `policy_result == pass` and, with --measurement, that the
   measurement is one of yours;
4. with --policy-signer, requires the result to have been decided by a policy
   the TENANT signed with that key, optionally with the
   exact digest you signed (`occam.verify.require_signed_policy`);
5. with --check-revocation, asks the public revocation lookup
   (`occam.verify.check_revocation`). `not_listed` means never revoked; no
   answer - a 503, another status, a body that is not the service's - is a
   refusal, never an acceptance.

A composite result's GPUs (EAT profile v3) are
not checked here: call `occam.verify.require_gpu(result,
min_count=..., hwmodels=...)` on the verified result to require them.

What it does NOT prove: who holds the key that signed the result. With
`result_signer = okms` that key is in OVHcloud KMS and the operator can use
it. With `tee`, run examples/verify_decision_plane.py first and verify against
the key it returns only.

Nothing here is secret; the token itself is a bearer of claims, not a
credential. Exit status 0 means every requested check passed.
"""

from __future__ import annotations

import argparse
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam import (  # noqa: E402
    VerificationError, VerifyOptions, check_revocation, discover, fetch_jwks, require_signed_policy, verify_result,
)
from occam.measurement import measurement_arg  # noqa: E402
from occam.verify import audience_from_discovery  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--issuer", required=True, help="the iss you pin, as the discovery document states it")
    ap.add_argument("--audience", help="your aud; default: the discovery document's `audience`")
    ap.add_argument("--token-file", required=True, help="the JWT the workload handed you ('-' for stdin)")
    nonce = ap.add_mutually_exclusive_group(required=True)
    nonce.add_argument("--nonce", help="the nonce you issued for this attestation")
    nonce.add_argument("--no-nonce", action="store_true", help="accept a replayable result (say why)")
    ap.add_argument("--measurement", action="append", default=[], type=measurement_arg,
                    help="accepted measurement, whole: 96 hex (SEV-SNP, TDX) or 64 (32 bytes); repeat")
    ap.add_argument("--policy-signer", help="RFC 7638 thumbprint of the tenant's policy key")
    ap.add_argument("--policy-digest", action="append", default=[], metavar="NAME=DIGEST")
    ap.add_argument("--min-set-epoch", type=int)
    ap.add_argument("--check-revocation", action="store_true")
    ap.add_argument("--allow-http", action="store_true",
                    help="plain http:// issuer, for a local test server only: every fetch "
                         "(discovery, keys, revocation) is otherwise https or refused")
    a = ap.parse_args()

    token = (sys.stdin.read() if a.token_file == "-" else pathlib.Path(a.token_file).read_text()).strip()
    issuer = a.issuer.rstrip("/")

    # One rule for every fetch: https, or --allow-http said out loud. The
    # discovery document and the JWKS carry the keys every later check
    # trusts; over plain http they could arrive rewritten.
    try:
        disco = discover(issuer, allow_http=a.allow_http)
    except VerificationError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    audience = a.audience or audience_from_discovery(disco)
    if not audience:
        print("the discovery document names no audience; pass --audience", file=sys.stderr)
        return 2
    print(f"service      {disco.get('name')} {disco.get('version')}, region {disco.get('region')}")
    print(f"result key   {disco.get('result_signer')}"
          + ("  (run verify_decision_plane.py: the JWKS alone does not prove this)" if disco.get("result_signer") == "tee" else
             "  (held in OKMS: usable by whoever runs the control plane)"))

    try:
        result = verify_result(token, fetch_jwks(issuer, allow_http=a.allow_http), VerifyOptions(
            issuer=issuer, audience=audience, expected_nonce=None if a.no_nonce else a.nonce))
        if result.policy_result != "pass":
            raise VerificationError(f"policy_result is {result.policy_result!r}")
        if a.measurement and (result.measurement or "").lower() not in {m.lower() for m in a.measurement}:
            raise VerificationError(f"measurement {result.measurement} is not one you accept")
        if a.policy_signer:
            digests = dict(d.split("=", 1) for d in a.policy_digest) or None
            claim = require_signed_policy(result, signer=a.policy_signer, digests=digests,
                                          min_set_epoch=a.min_set_epoch)
            print(f"policy       {claim['name']} digest {claim['digest'][:16]}… epoch {claim['set_epoch']}")
    except VerificationError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1

    print(f"enclave      {result.sub}")
    print(f"tee / meas.  {result.tee_type} {result.measurement}")
    print(f"tcb_status   {result.tcb_status}"
          + ("" if result.tcb_status_is_verified else "  (not UpToDate: NotPublished = AMD publishes none; Unknown = a fault)"))
    if a.no_nonce:
        print("nonce        NOT checked - this result is replayable for its whole lifetime")

    if a.check_revocation:
        try:
            revocation = check_revocation(result, allow_http=a.allow_http)
        except VerificationError as e:
            print(f"REFUSED: no revocation answer: {e}", file=sys.stderr)
            return 1
        print(f"revocation   {revocation.status}")
        if revocation.revoked:
            print(f"REFUSED: the result was revoked ({revocation.reason}, {revocation.revoked_at})", file=sys.stderr)
            return 1
    print("ACCEPTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
