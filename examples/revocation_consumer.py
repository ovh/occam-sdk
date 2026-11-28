#!/usr/bin/env python3
"""Consume your tenant's revocation stream, reconnecting where it left off.

    python examples/revocation_consumer.py --cp https://<domain> \
        --client-id occam-<customer> --client-secret-file client_secret [--once]

At start it reads the durable list (``list_revocations``, the 100 newest),
then follows the live stream (``open_revocation_stream``): each revoked
enclave is printed once, whichever of the two reported it. When the server
closes the stream (``StreamEnded``) or the connection drops, it connects
again with the id of the last frame it read (``Last-Event-ID``), after the
delay the server advised, and reads the list again: the stream replays only
an hour.

Act on each revocation in :func:`on_revocation`: stop trusting that enclave's
results, cordon its node (``occam-k8s-controller`` does that for Kubernetes),
alert. ``--once`` reads the list and one connection, then stops.
"""

from __future__ import annotations

import argparse
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import occam  # noqa: E402


def on_revocation(enclave_id: str, reason: str, revoked_at: str) -> None:
    print(f"revoked  {enclave_id}  {reason}  {revoked_at}")


def run(client: occam.OccamClient, *, once: bool = False) -> set[str]:
    """Follow the revocations; returns the enclave ids seen (when ``once``)."""
    seen: set[str] = set()
    last_id = None
    while True:
        for row in client.list_revocations():
            if row["jti"] is None and row["enclave_id"] not in seen:
                seen.add(row["enclave_id"])
                on_revocation(row["enclave_id"], row["reason"], row["revoked_at"])
        retry = 5.0
        try:
            with client.open_revocation_stream(last_event_id=last_id) as stream:
                for rev in stream:
                    if rev.event_id:
                        last_id = rev.event_id
                    if rev.enclave_id not in seen:
                        seen.add(rev.enclave_id)
                        on_revocation(rev.enclave_id, rev.reason, rev.revoked_at)
                retry = (stream.retry_ms or 5000) / 1000
        except (occam.StreamEnded, TimeoutError):
            pass  # the server closed it, or a dead connection: connect again
        except occam.OccamConnectionError as exc:
            print(f"not reached: {exc}; again in {retry:.0f} s", file=sys.stderr)
        if once:
            return seen
        time.sleep(retry)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--cp", required=True, help="the control plane, https://<domain>")
    ap.add_argument("--client-id", required=True, help="your OAuth client (occam-<customer>)")
    ap.add_argument("--client-secret-file", required=True, help="its secret, first line")
    ap.add_argument("--once", action="store_true", help="read the list and one connection, then stop")
    a = ap.parse_args(argv)
    secret = pathlib.Path(a.client_secret_file).read_text(encoding="utf-8").strip()
    client = occam.OccamClient(a.cp, client_id=a.client_id, client_secret=secret, retries=2)
    run(client, once=a.once)
    return 0


if __name__ == "__main__":
    sys.exit(main())
