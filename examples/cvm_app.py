#!/usr/bin/env python3
"""An application inside the cVM: read its secret, prove itself to a Relying Party.

    python3 cvm_app.py --secret db-password --relying-party http://rp.example.net:8080

Runs inside a confidential VM built with ``occam-image build --secret
db-password=/run/occam/secrets/db-password``. Standard library only, so it
runs with the image's own Python, without the SDK installed:

1. the agent writes each application secret it was released to
   ``/run/occam/secrets/<name>`` once the cVM attested: this reads it (the file
   is readable by the agent's group, ``occamgrp``: run the application in that
   group);
2. it asks the Relying Party for a nonce (``GET /nonce``,
   ``examples/relying_party_web.py``), then asks its agent for a result bound
   to that nonce, ``POST /attest {"nonce"}`` on the agent's workload socket
   ``/run/occam/agent.sock`` (enabled in the image: ``OCCAM_AGENT_SOCKET`` in the
   agent's environment), which answers ``{"attestation_jwt", "nonce"}``;
3. it presents the result and the nonce to the Relying Party
   (``GET /protected``), which verifies them.

The agent's workload socket attests one request at a time and refuses a
nonce the service would refuse (11 to 86 characters of base64url) with 422.
"""

from __future__ import annotations

import argparse
import json
import socket
import sys
import urllib.request
from pathlib import Path

SECRETS_DIR = Path("/run/occam/secrets")
AGENT_SOCKET = "/run/occam/agent.sock"


def read_secret(name: str, directory: Path = SECRETS_DIR) -> bytes:
    """The secret the agent wrote, or ``FileNotFoundError`` before it attested."""
    return (directory / name).read_bytes()


def unix_connect(path: str, timeout: float) -> socket.socket:
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)  # pylint: disable=no-member
    s.settimeout(timeout)
    s.connect(path)
    return s


def ask_agent(nonce: str, *, connect=None, timeout: float = 75.0) -> str:
    """The agent's result for ``nonce`` (a JWT), over its workload socket.

    ``connect(timeout)`` returns a connected socket; by default the agent's.
    One request per connection, ``Content-Length``, as the socket reads it.
    """
    connect = connect or (lambda t: unix_connect(AGENT_SOCKET, t))
    body = json.dumps({"nonce": nonce}).encode()
    request = (b"POST /attest HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
               + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode() + body)
    with connect(timeout) as s:
        s.sendall(request)
        raw = b""
        while chunk := s.recv(65536):
            raw += chunk
    head, _, payload = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    answer = json.loads(payload or b"{}")
    if status != 200:
        raise RuntimeError(f"the agent answered {status}: {answer}")
    if answer.get("nonce") != nonce:
        raise RuntimeError("the agent answered for another nonce")
    return answer["attestation_jwt"]


def prove(relying_party: str, *, connect=None) -> str:
    """Nonce from the Relying Party, result from the agent, the protected answer."""
    with urllib.request.urlopen(relying_party + "/nonce", timeout=30) as r:  # noqa: S310
        nonce = r.read().decode().strip()
    token = ask_agent(nonce, connect=connect)
    req = urllib.request.Request(relying_party + "/protected",  # noqa: S310
                                 headers={"X-Occam-Attestation": token, "X-Occam-Nonce": nonce})
    with urllib.request.urlopen(req, timeout=30) as r:  # noqa: S310
        return r.read().decode().strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--secret", help="the name of an application secret to read (its file under /run/occam/secrets)")
    ap.add_argument("--relying-party", help="the Relying Party's base URL, to prove this cVM to it")
    a = ap.parse_args(argv)
    if a.secret:
        value = read_secret(a.secret)
        print(f"secret {a.secret}: {len(value)} bytes")  # never print the value
    if a.relying_party:
        print(prove(a.relying_party))
    return 0


if __name__ == "__main__":
    sys.exit(main())
