#!/usr/bin/env python3
"""Export your tenant's audit log to a CSV file, and say whether it is complete.

    python examples/audit_export.py --cp https://<domain> \
        --client-id occam-<customer> --client-secret-file client_secret \
        --out audit.csv [--action secret.released]

``export_audit_csv`` asks the service for the file
(``GET /api/v1/audit/export.csv``, newest first, details decrypted). The
service records the export itself in the audit log before it sends anything.
The file stops at the service's cap of 50,000 entries: ``truncated`` says
so, and this script exits 3 then, so that a scheduled job never keeps an
incomplete file for a complete one. ``details_withheld`` counts the oldest
entries whose details the export does not open. The file is written 0600,
never over an existing one.
"""

from __future__ import annotations

import argparse
import os
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import occam  # noqa: E402


def export(client: occam.OccamClient, out: str, *, action: str | None = None) -> dict:
    answer = client.export_audit_csv(action=action)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
        f.write(answer["csv"])
    return answer


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cp", required=True, help="the control plane, https://<domain>")
    ap.add_argument("--client-id", required=True, help="your OAuth client (occam-<customer>)")
    ap.add_argument("--client-secret-file", required=True, help="its secret, first line")
    ap.add_argument("--out", required=True, help="the CSV file to write (must not exist)")
    ap.add_argument("--action", help="only this action, e.g. secret.released")
    a = ap.parse_args(argv)
    secret = pathlib.Path(a.client_secret_file).read_text(encoding="utf-8").strip()
    client = occam.OccamClient(a.cp, client_id=a.client_id, client_secret=secret, retries=2)
    answer = export(client, a.out, action=a.action)
    rows = max(answer["csv"].count("\n") - 1, 0)
    print(f"{a.out}: {rows} entries, truncated={answer['truncated']}, details_withheld={answer['details_withheld']}")
    return 3 if answer["truncated"] else 0


if __name__ == "__main__":
    sys.exit(main())
