#!/usr/bin/env python3
"""Withdraw an image's measurement from your tenant: policies first, then the whitelist.

Run this on YOUR machine - the one that holds the tenant key.

    python examples/withdraw_measurement.py \\
        --cp https://occam-eu-west-gra.example.net \\
        --client-id occam-<customer> --client-secret-file client_secret \\
        --key tenant.pem [--key-password-file tenant.pass] \\
        --policies policies.json --measurement <96 or 64 hex> [--revoke-stale] [--retire-emptied [--abandon-secret NAME ...]] \\
        [--vouch-row HEX ...]

    # every measurement no enclave uses, at once: the plan, then --apply
    python examples/withdraw_measurement.py ... --policies policies.json --unused [--keep <hex> ...] \\
        [--retire-emptied] [--abandon-secret NAME ...] [--apply]

The steps, and why in this order, are :mod:`occam.measurement_withdrawal`'s
docstring: this script is a command line over
``occam.measurement_withdrawal.withdraw_measurement`` (which ``occam-k8s
upgrade`` calls too). Exit codes: 0 done, 1 refused or stopped, 3 a
retirement that would leave a secret nobody named unreleasable. Among its
refusals and signatures:

- a policy set left unsigned (``signature_matches_current_set`` false) whose
  stored digests are not those of ``--policies``, with no policy to touch:
  refused ``set_unsigned`` (exit 1);
- the same set whose stored digests are those of ``--policies``: signed again
  at the next epoch before the withdrawal;
- a whitelist row written between the check and the removal: refused
  ``whitelist_unexpected`` after the removal (enrolments then refused until
  the tenant signs its whitelist itself), never signed with the rest;
- a whitelist the tenant has not signed when the run starts
  (``signature_matches_current_set`` false: an operator wrote a row with
  ``acknowledge_unsigned``, or an earlier run stopped before its signature):
  refused ``whitelist_unexpected`` (exit 1) before anything changes, every row
  that nobody vouches for named in full, unless each row left after the
  withdrawal is named with ``--vouch-row HEX``.

Each row the whitelist's signature covers is printed in full
(``  signed <hex>``), as :mod:`occam.tenant_signing` prints the set it signs.

``--unused`` (the dashboard's Measurements page cannot delete a measurement
under a signed whitelist) chooses the values itself: every whitelist row whose
``enclaves_using`` is 0, but

- a value named by ``--keep``;
- a row whose usage the service does not report;
- a value listed by a policy of ``--policies`` that holds a stored secret,
  unless every secret of that policy is named with ``--abandon-secret``: the
  run does not change what admits a secret's release without its name;
- a value listed by a policy the service does not hold;
- without ``--retire-emptied``, the values whose withdrawal would leave a
  policy with no measurement (a policy whitelist may not be empty), kept
  with the policy named; with it, that policy is retired (one-way).

It prints that plan and changes nothing; with ``--apply`` it withdraws them
through ``occam.measurement_withdrawal.withdraw_measurements``: every value
checked again first, then the policy set signed ONCE and the whitelist signed
ONCE. Its exit codes are the single withdrawal's.

A withdrawal refused only because an enclave is still live
(`occam.measurement_withdrawal.LIVE_ENCLAVES_TEXT`) can be retried once that
enclave is gone; the other refusals need a change first.

The client secret and the key's password are read from files (first line).
`--policies` is read as a JSON list or `{"policies": [...]}`, and written
back in the shape it was read in.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from collections.abc import Collection
from dataclasses import dataclass, field
from typing import Any

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam import OccamClient, OccamError  # noqa: E402
from occam import SIGNATURE_RETRIES  # noqa: E402
from occam import tenant_signing as ts  # noqa: E402
from occam.measurement_withdrawal import (  # noqa: E402
    WithdrawRefused,
    normalise_measurement,
    say,
    withdraw_measurement,
    withdraw_measurements,
)


def first_line(path: pathlib.Path, what: str) -> str:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        sys.exit(f"cannot read {what} {path}: {e}")
    if not lines or not lines[0]:
        sys.exit(f"{what} {path} is empty")
    return lines[0]


@dataclass
class UnusedPlan:
    """What ``--unused`` withdraws, keeps (with its reason) and retires."""

    withdraw: list[str] = field(default_factory=list)
    kept: list[tuple[str, str]] = field(default_factory=list)
    retire: list[str] = field(default_factory=list)
    in_use: int = 0


def plan_unused(rows: list[dict[str, Any]], defs: list[dict[str, Any]], policy_ids: dict[str, str],
                secrets: list[dict[str, Any]], *, keep: Collection[str], abandon: Collection[str],
                retire_emptied: bool) -> UnusedPlan:
    """The values ``--unused`` withdraws, from what the service lists (its
    whitelist rows, the ids of its policies by name, its secrets) and the
    tenant's definitions; the rules are the module docstring's, in its order."""
    plan = UnusedPlan()
    live_defs = [d for d in defs if not d.get("retired")]

    def listers(m: str) -> list[dict[str, Any]]:
        return [d for d in live_defs if m in [h.lower() for h in d["mrenclave_whitelist"]]]

    by_policy: dict[str, list[str]] = {}
    for s in secrets:
        by_policy.setdefault(str(s.get("policy_id")), []).append(str(s.get("name")))
    for row in rows:
        m = str(row.get("mrenclave", "")).lower()
        using = row.get("enclaves_using")
        if m in keep:
            plan.kept.append((m, "named by --keep"))
            continue
        if not isinstance(using, int):
            plan.kept.append((m, "the service does not report enclaves_using for this row: not withdrawn blind"))
            continue
        if using != 0:
            plan.in_use += 1
            continue
        reason = None
        for d in listers(m):
            if d["name"] not in policy_ids:
                reason = f"listed by policy {d['name']!r}, which the service does not hold"
                break
            held = by_policy.get(policy_ids[d["name"]], [])
            unnamed = [n for n in held if n not in abandon]
            if unnamed:
                reason = (f"listed by policy {d['name']!r}, which holds secret(s) "
                          f"{', '.join(repr(n) for n in unnamed)}: name each with --abandon-secret to include it")
                break
        if reason:
            plan.kept.append((m, reason))
        else:
            plan.withdraw.append(m)
    # A policy the plan would empty: retired with --retire-emptied, else its
    # values kept, one policy at a time until no policy is emptied (keeping a
    # value can only give another policy one back).
    while True:
        chosen = set(plan.withdraw)
        emptied = [d for d in live_defs
                   if d["mrenclave_whitelist"] and all(h.lower() in chosen for h in d["mrenclave_whitelist"])]
        if retire_emptied or not emptied:
            plan.retire = [d["name"] for d in emptied] if retire_emptied else []
            return plan
        d = emptied[0]
        mine = {h.lower() for h in d["mrenclave_whitelist"]}
        for m in [x for x in plan.withdraw if x in mine]:
            plan.withdraw.remove(m)
            plan.kept.append((m, f"the only measurement(s) of policy {d['name']!r}: --retire-emptied retires it "
                                 "(one-way)"))


def print_plan(plan: UnusedPlan, defs: list[dict[str, Any]]) -> None:
    say(f"plan: {len(plan.withdraw)} measurement(s) no enclave uses to withdraw, {len(plan.kept)} kept, "
        f"{plan.in_use} in use (not touched)")
    for m in plan.withdraw:
        names = [d["name"] for d in defs if not d.get("retired")
                 and m in [h.lower() for h in d["mrenclave_whitelist"]]]
        say(f"  withdraw {m} (listed by {', '.join(names) if names else 'no policy'})")
    for m, why in plan.kept:
        say(f"  keep {m}: {why}")
    for name in plan.retire:
        say(f"  retire policy {name!r} (one-way): every value it lists is withdrawn")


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
    which = ap.add_mutually_exclusive_group(required=True)
    which.add_argument("--measurement", help="the value to withdraw, as the whitelist lists it: 96 hex (SEV-SNP, TDX) "
                       "or 64 (a 32-byte value, or a SEV-SNP/TDX prefix left by an older service)")
    which.add_argument("--unused", action="store_true",
                       help="every whitelist value no enclave uses (enclaves_using 0), in one signature of the "
                            "policy set and one of the whitelist: prints the plan, changes nothing without --apply")
    ap.add_argument("--keep", action="append", default=[], metavar="HEX",
                    help="with --unused: a value never withdrawn (an image about to boot)")
    ap.add_argument("--apply", action="store_true", help="with --unused: withdraw what the plan lists")
    ap.add_argument("--revoke-stale", action="store_true",
                    help="revoke the stale enclaves that last attested with the value (superseded or dead "
                         "nodes), then withdraw it; without it, a stale enclave stops the withdrawal")
    ap.add_argument("--retire-emptied", action="store_true",
                    help="RETIRE (one-way) a policy of which the value is the only measurement, instead of "
                         "stopping: it keeps the value and its history, and admits, decides and releases "
                         "nothing from then on")
    ap.add_argument("--abandon-secret", action="append", default=[], metavar="NAME",
                    help="with --retire-emptied: a secret stored under a policy to retire, which you accept "
                         "will never be released again; every such secret must be named, or nothing is done")
    ap.add_argument("--vouch-row", action="append", default=[], metavar="HEX",
                    help="a whitelist row you checked and vouch for: only read when the tenant's whitelist is not "
                         "signed now, when every row left after the withdrawal must be named so; "
                         "without it such a run refuses before anything changes")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (testing only)")
    ap.add_argument("--retries", type=int, default=SIGNATURE_RETRIES, choices=range(0, 11), metavar="N",
                    help="send a request again up to N times (0 to 10) on no answer or a 502, 503 or 504, "
                         "never on a 4xx; a signature is read back before it is sent again, at the same "
                         "epoch (default %(default)s, about a minute; 0 turns it off)")
    a = ap.parse_args()
    if (a.keep or a.apply) and not a.unused:
        ap.error("--keep and --apply go with --unused")

    try:
        m = normalise_measurement(a.measurement) if a.measurement else None
        keep = {normalise_measurement(k) for k in a.keep}
        vouched = [normalise_measurement(v) for v in a.vouch_row] or None
    except WithdrawRefused as e:
        sys.exit(str(e))
    secret = first_line(a.client_secret_file, "--client-secret-file") if a.client_secret_file else None
    client = OccamClient(a.cp, client_id=a.client_id, client_secret=secret, verify_tls=not a.insecure,
                         retries=a.retries)
    password = first_line(a.key_password_file, "--key-password-file").encode() if a.key_password_file else None
    try:
        key = ts.load_key_file(a.key, password)
    except (OSError, TypeError, ValueError) as e:
        sys.exit(f"cannot load the tenant key {a.key}: {e}")

    try:
        if m is not None:
            withdraw_measurement(client, key, a.policies, m, tenant_id=a.tenant_id, revoke_stale=a.revoke_stale,
                                 retire_emptied=a.retire_emptied, abandon_secrets=a.abandon_secret,
                                 allowed_rows=vouched, log=say)
        else:
            doc = json.loads(a.policies.read_text(encoding="utf-8"))
            defs = doc if isinstance(doc, list) else doc["policies"]
            plan = plan_unused(client.list_measurements(a.tenant_id), defs,
                               {p["name"]: p["id"] for p in client.list_policies(a.tenant_id)},
                               client.list_secrets(a.tenant_id), keep=keep, abandon=a.abandon_secret,
                               retire_emptied=a.retire_emptied)
            print_plan(plan, defs)
            if not plan.withdraw:
                say("nothing to withdraw")
                return 0
            if not a.apply:
                say("nothing changed: run again with --apply to withdraw them, in one signature of the policy set "
                    "and one of the whitelist")
                return 0
            withdraw_measurements(client, key, a.policies, plan.withdraw, tenant_id=a.tenant_id,
                                  revoke_stale=a.revoke_stale, retire_emptied=a.retire_emptied,
                                  abandon_secrets=a.abandon_secret, allowed_rows=vouched, log=say)
    except WithdrawRefused as e:
        if e.exit_code != 1:
            print(f"[withdraw] {e}", file=sys.stderr)
            return e.exit_code
        sys.exit(str(e))
    except OccamError as e:
        print(f"[withdraw] STOPPED: {e}", file=sys.stderr)
        return 1
    say("done")
    return 0


if __name__ == "__main__":
    sys.exit(main())
