#!/usr/bin/env python3
"""Re-sign a tenant's policy set as it is stored, when it matches your file.

    python examples/resign_policies.py --cp https://<domain> \\
        --client-id occam-<customer> --client-secret-file client_secret --key tenant.pem \\
        --key-password-file tenant.pass --policies policies.json \\
        [--apply NAME ... | --delete NAME] [--drop-deleted-retired] [--dry-run]

Why: when a signing tenant's stored policies no longer match the signed set
(a policy deleted outside the tools that re-sign, for instance), every
attestation of the tenant is refused ("the policy-set signature does not
verify over the policies as stored") - which is what the signature is for,
and the only way back is the tenant's key. The service refuses (409) a
create, an update, a retirement or a deletion of a signing tenant's policy
unless the caller says it signs the set again at once; this tool is how a
change is made and signed in one step.

What it does, and refuses:
- reads `GET /policies/signature`: the signer, the epoch in force and the
  digest of every STORED policy;
- refuses unless your key is the tenant's signer;
- refuses unless the file describes the store exactly: the same names, and
  for each the digest `occam.tenant_signing` computes from your definition
  equal to the stored one. It never signs a policy you did not define, nor a
  stored policy that differs from your file;
- `--apply NAME` (repeatable): writes that policy from your file - created
  if the service does not hold it, updated if its stored digest differs -
  then signs. Every other policy must already be stored as your file says. A
  policy marked `"retired": true` is retired with `retire_policy.py`, not
  applied;
- `--delete NAME`: deletes that policy from the service, drops it from the
  file, and signs the rest at once - checked against the store first;
- `--drop-deleted-retired`: a policy marked `"retired": true` in your file
  and absent from the store (deleted) is dropped from the file instead of
  refused - named in the output. Any other absence is refused;
- signs the set at the epoch in force + 1 and submits it, then writes the
  file back if it dropped anything. `--dry-run` stops before writing or
  submitting anything.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import sys
from dataclasses import dataclass, field

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam import OccamClient, OccamError  # noqa: E402
from occam import SIGNATURE_RETRIES  # noqa: E402
from occam import tenant_signing as ts  # noqa: E402


def say(msg: str) -> None:
    print(f"[resign] {msg}", flush=True)


def first_line(path: pathlib.Path, what: str) -> str:
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as e:
        sys.exit(f"cannot read {what} {path}: {e}")
    if not lines or not lines[0]:
        sys.exit(f"{what} {path} is empty")
    return lines[0]


@dataclass
class Plan:
    """What re-signing would sign, or why it must not."""

    definitions: list[dict] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)


def plan_resign(definitions: list[dict], stored: dict[str, str], drop_deleted_retired: bool) -> Plan:
    """Hold the file to the store: the same names, the same digests.

    `stored` is `{name: digest}` as `GET /policies/signature` lists it.
    """
    plan = Plan()
    names = [d["name"] for d in definitions]
    if len(set(names)) != len(names):
        plan.refusals.append("two definitions in the file carry the same name")
        return plan
    for d in definitions:
        if d["name"] in stored:
            plan.definitions.append(d)
        elif d.get("retired") and drop_deleted_retired:
            plan.dropped.append(d["name"])
        elif d.get("retired"):
            plan.refusals.append(
                f"policy {d['name']!r} is retired in the file and absent from the service (deleted): "
                "pass --drop-deleted-retired to drop it from the file and sign the rest")
        else:
            plan.refusals.append(f"policy {d['name']!r} is in the file and not in the service: "
                                 f"pass --apply {d['name']} to create it and sign")
    for name in sorted(set(stored) - set(names)):
        plan.refusals.append(f"policy {name!r} is in the service and not in the file: define it, "
                             f"or delete it with --delete {name}")
    if plan.refusals:
        return plan
    mine = ts.policy_digests(plan.definitions)
    for name, digest in sorted(mine.items()):
        if stored[name] != digest:
            plan.refusals.append(f"policy {name!r}: the stored policy is not your definition "
                                 f"(service {stored[name][:16]}…, file {digest[:16]}…): pass "
                                 f"--apply {name} to write yours and sign")
    return plan


@dataclass
class ApplyPlan:
    """What `--apply` writes before signing, or why it must not."""

    create: list[dict] = field(default_factory=list)
    update: list[dict] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    refusals: list[str] = field(default_factory=list)


def plan_apply(definitions: list[dict], stored: dict[str, str], names: list[str],
               drop_deleted_retired: bool) -> ApplyPlan:
    """The policies named are written from the file; every other one must be
    stored exactly as the file says, as for a plain re-signing."""
    plan = ApplyPlan()
    by_name = {d["name"]: d for d in definitions}
    for n in names:
        if n not in by_name:
            plan.refusals.append(f"--apply {n!r}: no such policy in your file")
        elif by_name[n].get("retired"):
            plan.refusals.append(f"--apply {n!r}: retired in your file - retire it with "
                                 "examples/retire_policy.py, which signs the set")
    if plan.refusals:
        return plan
    rest = plan_resign([d for d in definitions if d["name"] not in names],
                       {k: v for k, v in stored.items() if k not in names}, drop_deleted_retired)
    plan.refusals.extend(rest.refusals)
    if plan.refusals:
        return plan
    mine = ts.policy_digests([by_name[n] for n in names])
    for n in names:
        if n not in stored:
            plan.create.append(by_name[n])
        elif stored[n] != mine[n]:
            plan.update.append(by_name[n])
        else:
            plan.unchanged.append(n)
    return plan


def load_definitions(path: pathlib.Path) -> tuple[object, list[dict]]:
    doc = json.loads(path.read_text(encoding="utf-8"))
    defs = doc["policies"] if isinstance(doc, dict) else doc
    if not isinstance(defs, list):
        sys.exit(f"{path}: a JSON list of policies, or {{\"policies\": [...]}}")
    return doc, defs


def write_definitions(path: pathlib.Path, doc: object, defs: list[dict]) -> None:
    if isinstance(doc, dict):
        doc["policies"] = defs
    else:
        doc = defs
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")


def refuse(refusals: list[str]) -> int:
    for r in refusals:
        print(f"[resign] REFUSED: {r}", file=sys.stderr)
    return 1


def apply_named(client: OccamClient, a: argparse.Namespace, defs: list[dict],
                stored: dict[str, str]) -> tuple[dict[str, str], bool] | int:
    """`--apply`: write the named policies, then return the store as it is
    now and whether anything was written - or an exit status when nothing
    is to be signed."""
    names = list(dict.fromkeys(a.apply))
    ap = plan_apply(defs, stored, names, a.drop_deleted_retired)
    if ap.refusals:
        return refuse(ap.refusals)
    for n in ap.unchanged:
        say(f"{n!r}: already stored as in your file")
    if a.dry_run:
        say(f"--dry-run: would create {[d['name'] for d in ap.create]}, update "
            f"{[d['name'] for d in ap.update]}, then sign the set; nothing written")
        return 0
    ids = {p["name"]: p["id"] for p in client.list_policies(a.tenant_id)} if ap.update else {}
    # The service refuses a signing tenant's unsigned write (409) unless the
    # caller says it signs at once - which this run does, right below.
    for d in ap.create:
        client.create_policy(ts.create_policy_body(d, tenant_id=a.tenant_id), acknowledge_unsigned=True)
        say(f"{d['name']!r} created - signing the set now")
    for d in ap.update:
        client.update_policy(ids[d["name"]], ts.create_policy_body(d, tenant_id=a.tenant_id),
                             acknowledge_unsigned=True)
        say(f"{d['name']!r} updated - signing the set now")
    now = {p["name"]: p["digest"] for p in client.get_policy_signature(a.tenant_id)["policies"]}
    return now, bool(ap.create or ap.update)


def delete_named(client: OccamClient, a: argparse.Namespace, defs: list[dict],
                 stored: dict[str, str]) -> tuple[list[dict], dict[str, str]] | int:
    """`--delete`: held to the store first, the policy to delete included -
    a deletion is signed away only from a set the file describes."""
    pre = plan_resign(defs, stored, a.drop_deleted_retired)
    if pre.refusals:
        return refuse(pre.refusals)
    if a.delete not in stored:
        sys.exit(f"no policy {a.delete!r} in the service")
    ids = {p["name"]: p["id"] for p in client.list_policies(a.tenant_id)}
    if a.dry_run:
        say(f"--dry-run: would delete {a.delete!r} and re-sign {len(pre.definitions) - 1} policies")
        return 0
    client.delete_policy(ids[a.delete], acknowledge_unsigned=True)
    say(f"{a.delete!r} deleted - signing the rest now")
    stored = dict(stored)
    stored.pop(a.delete)
    return [d for d in defs if d["name"] != a.delete], stored


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cp", required=True, help="control-plane base URL")
    ap.add_argument("--tenant-id", help="only for an administrator acting on a tenant")
    ap.add_argument("--client-secret-file", type=pathlib.Path,
                    help="your tenant OAuth client's secret (client_credentials), first line of the file")
    ap.add_argument("--client-id", required=True, metavar="CLIENT_ID",
                    help="the OAuth client your operator gave you (occam-<customer>), the one of your "
                         "client secret; required")
    ap.add_argument("--key", required=True, type=pathlib.Path, help="the tenant's signing key (PEM)")
    ap.add_argument("--key-password-file", type=pathlib.Path,
                    help="a file whose first line is the password of an encrypted --key")
    ap.add_argument("--policies", required=True, type=pathlib.Path, help="your definitions")
    ap.add_argument("--drop-deleted-retired", action="store_true",
                    help="drop from the file a retired policy the service no longer holds")
    change = ap.add_mutually_exclusive_group()
    change.add_argument("--apply", metavar="NAME", action="append",
                        help="create or update this policy from your file, then sign the set (repeatable)")
    change.add_argument("--delete", metavar="NAME",
                        help="delete this policy from the service and the file, then re-sign the rest")
    ap.add_argument("--dry-run", action="store_true", help="check and say what would be done; change nothing")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (testing only)")
    ap.add_argument("--retries", type=int, default=SIGNATURE_RETRIES, choices=range(0, 11), metavar="N",
                    help="send a request again up to N times (0 to 10) on no answer or a 502, 503 or 504, "
                         "never on a 4xx; a signature is read back before it is sent again, at the same "
                         "epoch (default %(default)s, about a minute; 0 turns it off)")
    a = ap.parse_args()

    secret = first_line(a.client_secret_file, "--client-secret-file") if a.client_secret_file else None
    client = OccamClient(a.cp, client_id=a.client_id, client_secret=secret, verify_tls=not a.insecure,
                         retries=a.retries)
    password = first_line(a.key_password_file, "--key-password-file").encode() if a.key_password_file else None
    try:
        key = ts.load_key_file(a.key, password)
    except (OSError, TypeError, ValueError) as e:
        sys.exit(f"cannot load the tenant key {a.key}: {e}")
    doc, defs = load_definitions(a.policies)
    return run(a, client, key, doc, defs)


def run(a: argparse.Namespace, client: OccamClient, key, doc: object, defs: list[dict]) -> int:
    """Hold, write and sign: the body of `main`, for a caller that changed
    the definitions first (`examples/set_policy_gpu.py`). `a`
    carries `tenant_id`, `apply`, `delete`, `drop_deleted_retired`,
    `dry_run` and `policies`."""
    me = ts.signer_thumbprint(key)
    try:
        state = client.get_policy_signature(a.tenant_id)
        if state.get("signer") != me:
            sys.exit(f"the tenant's signer is {state.get('signer')}, your key is {me}: not signing")
        stored = {p["name"]: p["digest"] for p in state["policies"]}
        deleted: list[str] = []
        wrote = False
        if a.apply:
            applied = apply_named(client, a, defs, stored)
            if isinstance(applied, int):
                return applied
            stored, wrote = applied
        elif a.delete:
            after = delete_named(client, a, defs, stored)
            if isinstance(after, int):
                return after
            defs, stored = after
            deleted.append(a.delete)
            wrote = True
        plan = plan_resign(defs, stored, a.drop_deleted_retired)
        plan.dropped.extend(deleted)
        for name in plan.dropped:
            say(f"{name!r}: no longer in the service - dropped from the file")
        if plan.refusals:
            return refuse(plan.refusals)
        epoch = int(state["set_epoch"]) + 1
        say(f"{len(plan.definitions)} policies, every one equal to the stored policy; "
            f"signer {me}; epoch {state['set_epoch']} -> {epoch}")
        if state.get("signature_matches_current_set") and not wrote:
            say("the signature in force already matches the stored set: nothing to do")
            return 0
        if a.dry_run:
            say("--dry-run: nothing submitted")
            return 0
        tenant = state["tenant_id"]
        client.submit_policy_signature_confirmed(
            epoch, ts.sign_policy_set(key, tenant, epoch, plan.definitions), tenant_id=a.tenant_id,
            remedy="run this same command again: it signs the set the service holds", log=say)
        after_state = client.get_policy_signature(a.tenant_id)
        if not after_state.get("signature_matches_current_set"):
            print("[resign] the service does not report the new signature as matching the stored set",
                  file=sys.stderr)
            return 1
        if plan.dropped:
            write_definitions(a.policies, doc, plan.definitions)
            say(f"{a.policies} written without {', '.join(plan.dropped)}")
        say(f"policy set re-signed at epoch {epoch}; attestations of the tenant pass again from the next one")
    except OccamError as e:
        print(f"[resign] STOPPED: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
