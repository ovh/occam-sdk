#!/usr/bin/env python3
"""Check that the key signing oCCAM's results was born in a measured SEV-SNP guest.

    python examples/verify_decision_plane.py \
        --issuer https://occam-eu-west-gra.example.net/api \
        --measurement <96 hex: the decision-plane build you trust>   # repeatable
        [--token-file result.jwt --audience <aud> --nonce <n> | --no-nonce]

Only meaningful when the discovery document says `result_signer = tee`. With
`okms` (the default deployment) there is no evidence to check, and this says
so rather than pretending.

The check is `occam.signer_evidence.verify_signer_evidence`, against AMD's root
and nothing of oCCAM's: the ARK -> ASK -> VCEK chain with the ARK pinned by its
public key; the report signature; a guest policy refusing DEBUG and MIGRATE_MA;
the MEASUREMENT against YOUR list; REPORT_DATA against
SHA-512("occam/result-signer/v1\\0" || 0x04 || X || Y); the kid against the
RFC 7638 thumbprint.

`--measurement` has no default. Where does the value come from? From a build
you reproduced, or from the decision plane's launch bundle, whose measurement
`occam-dp-bundle verify` recomputes with `sev-snp-measure` from the guest's
artefacts. Taking it from the
service would prove only that SOME code runs in a TEE.

The key changes at every boot of the guest: re-run this
after a restart, and do not cache the key beyond the evidence you checked.

With --token-file, the evidence asked for is that of the key named in the
result's header (`?kid=`): with several decision-plane guests, each signs with
its own key. The result is then verified against THAT key alone. Passing
the full JWKS as well would let the OKMS key sign alongside, and the check
above would be decoration.
"""

from __future__ import annotations

import argparse
import base64
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam import VerificationError, VerifyOptions, discover, verify_result  # noqa: E402
from occam.verify import audience_from_discovery  # noqa: E402
from occam.signer_evidence import fetch_signer_evidence, verify_signer_evidence  # noqa: E402


def token_kid(token: str) -> str | None:
    """The ``kid`` in a result's header, read only to ask for that key's
    evidence: with several decision-plane guests, each signs with its own
    key, and the evidence of whichever guest answers would not be the one
    that signed. Nothing is trusted from it: the evidence is verified for
    that kid, then the result against that key alone."""
    try:
        part = token.split(".", 1)[0]
        header = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, IndexError):
        return None
    kid = header.get("kid") if isinstance(header, dict) else None
    return kid if isinstance(kid, str) and kid else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--issuer", required=True)
    ap.add_argument("--measurement", action="append", required=True,
                    help="48-byte SNP measurement of a decision-plane build you trust, hex; repeat")
    ap.add_argument("--min-dp-snp-tcb", metavar="BL,TEE,SNP,UCODE[,FMC]",
                    help="the decision plane's own SEV-SNP TCB floor (committed, launch, its VCEK's level)")
    ap.add_argument("--token-file", help="a result to verify against the evidenced key only")
    ap.add_argument("--audience")
    ap.add_argument("--nonce")
    ap.add_argument("--no-nonce", action="store_true")
    ap.add_argument("--allow-http", action="store_true",
                    help="plain http:// issuer, for a local test server only: discovery and the "
                         "evidence are otherwise fetched over https or refused")
    a = ap.parse_args()
    issuer = a.issuer.rstrip("/")

    # https, or --allow-http said out loud: the rule of every
    # public fetch of the SDK.
    try:
        disco = discover(issuer, allow_http=a.allow_http)
    except VerificationError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    if disco.get("result_signer") != "tee":
        print(f"result_signer = {disco.get('result_signer')!r}: results are signed by a key in OKMS, "
              "and there is no TEE evidence to verify.", file=sys.stderr)
        return 3

    token = pathlib.Path(a.token_file).read_text().strip() if a.token_file else None
    kid = token_kid(token) if token else None
    try:
        key = verify_signer_evidence(fetch_signer_evidence(issuer, kid, allow_http=a.allow_http),
                                     trusted_measurements=a.measurement, snp_tcb_floor=a.min_dp_snp_tcb)
    except VerificationError as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(f"signer key   kid {key.kid}")
    print(f"guest        measurement {key.report.measurement.hex()}")
    print(f"             report v{key.report.version}, product {key.report.product}, "
          f"reported TCB {key.report.reported_tcb.hex()}")

    if a.token_file:
        if not (a.nonce or a.no_nonce):
            print("give --nonce, or --no-nonce and say why", file=sys.stderr)
            return 2
        jwks = json.dumps({"keys": [key.jwk]}).encode()   # this key, and only this key
        try:
            result = verify_result(token, jwks, VerifyOptions(
                issuer=issuer, audience=a.audience or audience_from_discovery(disco),
                expected_nonce=None if a.no_nonce else a.nonce))
        except VerificationError as e:
            print(f"REFUSED: the result is not signed by the evidenced key: {e}", file=sys.stderr)
            return 1
        print(f"result       {result.policy_result} for enclave {result.sub}, signed inside the guest")
    print("ACCEPTED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
