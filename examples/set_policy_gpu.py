#!/usr/bin/env python3
"""Give a policy a GPU part, change it or remove it, and sign the set.

    python examples/set_policy_gpu.py --cp https://<domain> \\
        --client-id occam-<customer> --client-secret-file client_secret --key tenant.pem \\
        --key-password-file tenant.pass --policies policies.json \\
        --policy tdx-b300-gpu --gpu-required [--gpu-model B300] \\
        [--gpu-min-count 8] [--gpu-isolation multi_gpu] \\
        [--gpu-min-driver 595.58.03] [--gpu-vbios 97.10.86.00.0B ...] \\
        [--dry-run]

    python examples/set_policy_gpu.py ... --policy tdx-b300-gpu --remove

The GPU part of a policy can be written by editing the policies file by
hand, then running `examples/resign_policies.py --apply NAME`. This tool
does both:

1. reads `--policies` and finds `--policy` (refused when it is absent,
   retired, or names no composite TEE type, `SEV_SNP_WITH_NVIDIA_GPU` or
   `TDX_WITH_NVIDIA_GPU`: SEV-SNP and TDX results carry no GPU, so a GPU
   requirement there would refuse every attestation the policy decides);
2. replaces its `gpu` with the one the options describe (`occam.policy_gpu`,
   the rules of the service), or with `null` under `--remove`;
3. runs `examples/resign_policies.py --apply NAME` on that definition, its
   own code (`resign_policies.run`): every other stored policy must be your
   file's, the policy is written with `acknowledge_unsigned`, and the set is
   signed at the next epoch, the service required to report it matching;
4. writes the file back once that succeeded. On a failure the file is left
   as it was; run the same command again (a policy already written is then
   found unchanged and only signed).

`--dry-run` checks everything, says what would be written, and writes and
signs nothing. Only a GPU requirement is written (`required` true); a part
that constrains without requiring is set from the dashboard or the API. The
CC and devtools switches are written at their defaults and are not enforced
on a real attestation: no evidence the service verifies carries a GPU's mode.
"""

from __future__ import annotations

import argparse
import copy
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from occam import OccamClient  # noqa: E402
from occam import policy_gpu  # noqa: E402
from occam import tenant_signing as ts  # noqa: E402

import resign_policies  # noqa: E402


def say(msg: str) -> None:
    print(f"[set-gpu] {msg}", flush=True)


def changed_definitions(defs: list[dict], name: str, gpu: dict | None) -> list[dict]:
    """A copy of ``defs`` with ``name``'s ``gpu`` replaced, or :class:`ValueError`."""
    out = copy.deepcopy(defs)
    target = next((d for d in out if d.get("name") == name), None)
    if target is None:
        raise ValueError(f"no policy {name!r} in your file")
    if target.get("retired"):
        raise ValueError(f"policy {name!r} is retired: it admits nothing and cannot be changed")
    if gpu is not None:
        policy_gpu.check_tee_types(target.get("tee_types") or [])
    target["gpu"] = gpu
    return out


def main(argv: list[str] | None = None) -> int:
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
    ap.add_argument("--policy", required=True, help="the policy whose GPU part to set")
    ap.add_argument("--remove", action="store_true", help="remove the policy's GPU part")
    ap.add_argument("--dry-run", action="store_true", help="check and say what would be done; change nothing")
    ap.add_argument("--insecure", action="store_true", help="skip TLS verification (testing only)")
    policy_gpu.add_arguments(ap)
    a = ap.parse_args(argv)

    try:
        if a.remove:
            if policy_gpu.given(a):
                raise ValueError("--remove takes no GPU option")
            gpu = None
        else:
            gpu = policy_gpu.from_args(a)
            if gpu is None:
                raise ValueError("give --gpu-required (and its options), or --remove")
        doc, defs = resign_policies.load_definitions(a.policies)
        new_defs = changed_definitions(defs, a.policy, gpu)
    except ValueError as e:
        ap.error(str(e))
    say(f"{a.policy!r}: {policy_gpu.describe(gpu)}")

    secret = resign_policies.first_line(a.client_secret_file, "--client-secret-file") if a.client_secret_file else None
    client = OccamClient(a.cp, client_id=a.client_id, client_secret=secret, verify_tls=not a.insecure)
    password = (resign_policies.first_line(a.key_password_file, "--key-password-file").encode()
                if a.key_password_file else None)
    try:
        key = ts.load_key_file(a.key, password)
    except (OSError, TypeError, ValueError) as e:
        sys.exit(f"cannot load the tenant key {a.key}: {e}")

    # resign_policies.run, as `--apply NAME`, on the changed definitions.
    a.apply, a.delete, a.drop_deleted_retired = [a.policy], None, False
    new_doc = copy.deepcopy(doc)
    if isinstance(new_doc, dict):
        new_doc["policies"] = new_defs
    else:
        new_doc = new_defs
    status = resign_policies.run(a, client, key, new_doc, new_defs)
    if status != 0:
        say(f"stopped: {a.policies} left as it was")
        return status
    if a.dry_run:
        say(f"--dry-run: {a.policies} left as it was")
        return 0
    resign_policies.write_definitions(a.policies, new_doc, new_defs)
    say(f"{a.policies} written: {a.policy!r} {policy_gpu.describe(gpu)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
