#!/usr/bin/env python3
"""Retire one of your policies, and sign your policy set with it retired.

Run this on YOUR machine - the one that holds the tenant key.

    python examples/retire_policy.py \\
        --cp https://occam-eu-west-gra.example.net \\
        --client-id occam-<customer> --client-secret-file client_secret \\
        --key tenant.pem [--key-password-file tenant.pass] \\
        --policies policies.json --policy prod

WHY RETIRE

A policy that anything references - an enclave, an attestation record, a
stored secret - cannot be deleted (409: the history is kept by design), and
its whitelist may not be emptied. Retiring ends it and keeps its row: from
then on it admits, decides and releases nothing (attestations it would
decide fail, enrolments and renewals under it are refused, its secrets are
not released), and the API refuses any change to it. **One-way**: to admit a
value again, create another policy under another name.

THE STEPS

1. **Check.** The tenant's key must be yours, and the policy must be in
   `--policies` and on the service.
2. **Retire.** `POST /policies/{id}/retire` (audited; idempotent). The
   definition is then written back with `"retired": true` at once: the
   retirement cannot be undone, and the file says so whatever happens next.
3. **Sign.** For a tenant that signs its policies, retirement is part of the
   signed bytes (`occam.tenant_signing`, trailer `0xFE 0x02`): the digests
   the service computes are compared with yours, and the set is signed at the
   next epoch. Between the retirement and the signature every attestation of
   the tenant is refused - the stored set matches no signature. Keep it short.
   A tenant with no key signs nothing; the retirement is in force at once.

The dashboard shows this command for a tenant that signs its policies: it
never signs in the browser.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam import OccamClient, OccamError  # noqa: E402
from occam import SIGNATURE_RETRIES  # noqa: E402
from occam import tenant_signing as ts  # noqa: E402


def say(msg: str) -> None:
    print(f"[retire] {msg}", flush=True)


def first_line(path: pathlib.Path, what: str) -> str:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        sys.exit(f"cannot read {what} {path}: {e}")
    if not lines or not lines[0]:
        sys.exit(f"{what} {path} is empty")
    return lines[0]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cp", required=True, help="control-plane base URL")
    ap.add_argument("--tenant-id", help="only for an administrator acting on a tenant")
    ap.add_argument("--client-secret-file", type=pathlib.Path,
                    help="your tenant OAuth client's secret (client_credentials), first line of the file")
    ap.add_argument("--client-id", required=True, metavar="CLIENT_ID",
                    help="the OAuth client your operator gave you (occam-<customer>), the one of your "
                         "client secret; required")
    ap.add_argument("--key", required=True, type=pathlib.Path)
    ap.add_argument("--key-password-file", type=pathlib.Path,
                    help="a file whose first line is the password of an encrypted --key")
    ap.add_argument("--policies", required=True, type=pathlib.Path,
                    help="your definitions: a JSON list, or {\"policies\": [...]}")
    ap.add_argument("--policy", required=True, help="the name of the policy to retire")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (testing only)")
    ap.add_argument("--retries", type=int, default=SIGNATURE_RETRIES, choices=range(0, 11), metavar="N",
                    help="send a request again up to N times (0 to 10) on no answer or a 502, 503 or 504, "
                         "never on a 4xx; a signature is read back before it is sent again, at the same "
                         "epoch (default %(default)s, about a minute; 0 turns it off)")
    a = ap.parse_args()

    secret = first_line(a.client_secret_file, "--client-secret-file") if a.client_secret_file else None  # gitleaks:allow
    # The client credential comes from the file named above, never from this source.
    client = OccamClient(a.cp, client_id=a.client_id, client_secret=secret, verify_tls=not a.insecure,  # gitleaks:allow
                         retries=a.retries)
    password = first_line(a.key_password_file, "--key-password-file").encode() if a.key_password_file else None
    try:
        key = ts.load_key_file(a.key, password)
    except (OSError, TypeError, ValueError) as e:
        sys.exit(f"cannot load the tenant key {a.key}: {e}")
    t = a.tenant_id

    try:
        # 1. check
        state = client.get_policy_signature(t)
        signer = state.get("signer")
        if signer and signer != ts.signer_thumbprint(key):
            sys.exit(f"the tenant's key is {signer}, yours is {ts.signer_thumbprint(key)}: not signing")
        doc = json.loads(a.policies.read_text(encoding="utf-8"))
        defs = doc if isinstance(doc, list) else doc["policies"]
        mine = next((d for d in defs if d["name"] == a.policy), None)
        if mine is None:
            sys.exit(f"no policy {a.policy!r} in {a.policies}")
        stored = next((p for p in client.list_policies(t) if p["name"] == a.policy), None)
        if stored is None:
            sys.exit(f"the service holds no policy {a.policy!r}")

        for sec in client.list_secrets(t):
            if sec.get("policy_id") == stored["id"]:
                say(f"secret {sec['name']!r} is stored under {a.policy!r}: it will never be released again")

        # 2. retire
        # A signing tenant's set is signed in step 3: the service refuses the
        # retirement otherwise (409).
        r = client.retire_policy(stored["id"], acknowledge_unsigned=bool(signer))
        say(f"policy {a.policy!r} retired at {r.get('retired_at')} (one-way)")
        if not mine.get("retired"):
            mine["retired"] = True
            a.policies.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
            say(f"{a.policies}: {a.policy!r} marked \"retired\": true")

        # 3. sign
        if not signer:
            say("the tenant signs no policy set: the retirement is in force, nothing to sign")
            return 0
        digests = {p["name"]: p["digest"] for p in client.get_policy_signature(t)["policies"]}
        if digests != ts.policy_digests(defs):
            sys.exit(f"the service stores policies whose digests differ from yours: {digests}. Not signing; "
                     "every attestation of the tenant stays refused until a matching set is signed")
        epoch = int(state["set_epoch"]) + 1
        client.submit_policy_signature_confirmed(
            epoch, ts.sign_policy_set(key, state["tenant_id"], epoch, defs), tenant_id=t,
            remedy="run this same command again: the retirement is kept as it is and the set is signed", log=say)
        say(f"policy set re-signed at epoch {epoch}, {a.policy!r} retired in it")
    except OccamError as e:
        print(f"[retire] STOPPED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
