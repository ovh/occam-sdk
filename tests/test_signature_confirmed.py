"""``submit_policy_signature_confirmed`` and its whitelist twin.

A signature submission is a ``POST``: the client never sends it twice on its
own. These two methods read the state back after a lost answer or a 502, 503
or 504, and send the SAME signature at the SAME epoch again only when the
state shows nothing stored. The stub below is a service that holds an epoch
and a "signature matches" flag, and fails on request: before acting (nothing
stored), after acting (stored, then the answer lost or replaced by a 503), or
with a refusal.
"""

from __future__ import annotations

import json
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import occam.client as client_mod  # noqa: E402
from occam.client import SIGNATURE_RETRIES, OccamClient  # noqa: E402
from occam.errors import ApiError, SignatureNotConfirmed  # noqa: E402

TOKEN_PATH = "/auth/realms/occam/protocol/openid-connect/token"
T = "309a58b4-0000-4000-8000-000000000001"
POL = "/api/v1/policies/signature"
WL = "/api/v1/whitelist/signature"
UNAVAILABLE = {"error_code": "OCCAM_ERR_012", "message": "the service is unavailable"}


class Service:
    """One signed set per path: the epoch in force and whether a signature
    covers what is stored. ``faults``: ``[method, path, kind, remaining]``,
    each applied to the next matching request until ``remaining`` is 0."""

    def __init__(self):
        self.state = {POL: {"epoch": 4, "matches": False}, WL: {"epoch": 9, "matches": False}}
        self.faults: list[list] = []
        self.log: list[tuple] = []

    def fault(self, method, path):
        for f in self.faults:
            if f[0] == method and f[1] == path and f[3] > 0:
                f[3] -= 1
                return f[2]
        return None

    def posts(self, path):
        return [b for (m, p, b) in self.log if m == "POST" and p == path]


def handler(svc: Service):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *_a):
            pass

        def _send(self, status, obj):
            raw = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _handle(self, method):
            raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            path, _, _qs = self.path.partition("?")
            if path == TOKEN_PATH:
                return self._send(200, {"access_token": "t", "expires_in": 300})
            body = json.loads(raw) if raw else None
            svc.log.append((method, path, body))
            kind = svc.fault(method, path)
            if kind == "503-before":
                return self._send(503, UNAVAILABLE)
            if kind == "drop-before":
                self.close_connection = True
                return None
            if kind in ("403", "409"):
                return self._send(int(kind), {"message": "refused", "error_code": "OCCAM_ERR_009"})
            st = svc.state.get(path)
            if st is None:
                return self._send(404, {"message": "no such route"})
            if method == "GET":
                out = {"tenant_id": T, "set_epoch": st["epoch"], "signature_matches_current_set": st["matches"],
                       "signer": "thumb", "policies": [{"name": "a", "digest": "d"}]}
                return self._send(200, out)
            if body["epoch"] <= st["epoch"]:
                return self._send(400, {"message": "the epoch does not exceed the one in force"})
            st["epoch"], st["matches"] = body["epoch"], True
            if kind == "503-after":
                return self._send(503, UNAVAILABLE)
            if kind == "drop-after":
                self.close_connection = True
                return None
            return self._send(200, {"tenant_id": T, "set_epoch": body["epoch"], "policy_count": 1,
                                    "signer": "thumb"})

        def do_GET(self):  # noqa: N802
            self._handle("GET")

        def do_POST(self):  # noqa: N802
            self._handle("POST")

    return H


@pytest.fixture
def svc(monkeypatch):
    s = Service()
    srv = HTTPServer(("127.0.0.1", 0), handler(s))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    s.url = "http://%s:%d" % srv.server_address
    s.waits = []
    monkeypatch.setattr(client_mod, "_wait", s.waits.append)
    yield s
    srv.shutdown()


def client(svc, retries=SIGNATURE_RETRIES):
    return OccamClient(svc.url, client_id="occam-test", client_secret="s", retries=retries)


def submit(svc, epoch=5, **kw):
    lines: list[str] = []
    out = client(svc, kw.pop("client_retries", SIGNATURE_RETRIES)).submit_policy_signature_confirmed(
        epoch, "3045", tenant_id=T, log=lines.append, **kw)
    return out, lines


def test_a_plain_success_is_the_submissions_answer(svc):
    out, lines = submit(svc)
    assert out["set_epoch"] == 5 and "confirmed_by_read" not in out and not lines
    assert svc.posts(POL) == [{"epoch": 5, "signature": "3045", "tenant_id": T}]
    assert not [x for x in svc.log if x[0] == "GET"], "a success needs no read back"


def test_a_503_before_acting_is_sent_again_at_the_same_epoch(svc):
    svc.faults.append(["POST", POL, "503-before", 2])
    out, lines = submit(svc)
    sent = svc.posts(POL)
    assert len(sent) == 3 and all(b == sent[0] for b in sent) and sent[0]["epoch"] == 5
    assert svc.waits == [0.5, 1.0] and out["set_epoch"] == 5
    assert svc.state[POL] == {"epoch": 5, "matches": True}
    assert sum("the same signature again" in ln for ln in lines) == 2


def test_a_503_after_acting_is_read_back_and_not_sent_again(svc):
    svc.faults.append(["POST", POL, "503-after", 1])
    out, lines = submit(svc)
    assert len(svc.posts(POL)) == 1 and not svc.waits
    assert out["confirmed_by_read"] is True and out["set_epoch"] == 5 and out["policy_count"] == 1
    assert any("it landed" in ln for ln in lines)


def test_a_lost_answer_after_acting_is_read_back(svc):
    svc.faults.append(["POST", POL, "drop-after", 1])
    out, lines = submit(svc)
    assert len(svc.posts(POL)) == 1 and out["confirmed_by_read"] is True
    assert any("answered no answer" in ln and "it landed" in ln for ln in lines)


def test_a_lost_answer_before_acting_is_sent_again(svc):
    svc.faults.append(["POST", POL, "drop-before", 1])
    out, _ = submit(svc)
    assert len(svc.posts(POL)) == 2 and out["set_epoch"] == 5 and svc.waits == [0.5]


def test_a_4xx_is_raised_as_is_and_never_sent_again(svc):
    svc.faults.append(["POST", POL, "403", 99])
    with pytest.raises(ApiError) as e:
        submit(svc)
    assert e.value.status == 403 and not isinstance(e.value, SignatureNotConfirmed)
    assert len(svc.posts(POL)) == 1 and not [x for x in svc.log if x[0] == "GET"]


def test_giving_up_says_what_is_unsigned_and_how_to_finish(svc):
    svc.faults.append(["POST", POL, "503-before", 99])
    with pytest.raises(SignatureNotConfirmed) as e:
        submit(svc, retries=2, remedy="run `occam-image register` again")
    err = e.value
    assert len(svc.posts(POL)) == 3 and svc.waits == [0.5, 1.0]
    assert (err.what, err.tenant_id, err.epoch, err.unsigned) == ("policy set", T, 5, True)
    assert isinstance(err.cause, ApiError) and err.cause.status == 503
    assert err.remedy == "run `occam-image register` again"
    text = str(err)
    assert "CHANGED AND NOT SIGNED" in text and "every attestation of the tenant is refused" in text
    assert "run `occam-image register` again" in text and T in text and "OCCAM_ERR_012" in text


def test_the_constructors_retries_are_the_default(svc):
    svc.faults.append(["POST", POL, "503-before", 99])
    with pytest.raises(SignatureNotConfirmed):
        submit(svc, client_retries=0)
    assert len(svc.posts(POL)) == 1 and not svc.waits
    with pytest.raises(ValueError):
        submit(svc, retries=11)


def test_another_signature_moving_the_epoch_stops(svc):
    svc.faults.append(["POST", POL, "503-before", 1])
    svc.state[POL]["epoch"] = 7          # another signer went past ours meanwhile
    svc.state[POL]["matches"] = True
    with pytest.raises(SignatureNotConfirmed) as e:
        submit(svc)
    assert len(svc.posts(POL)) == 1 and e.value.unsigned is False
    assert "another signature moved it" in str(e.value) and "another signature covers" in str(e.value)


def test_a_state_that_cannot_be_read_back_stops_and_says_it_may_be_unsigned(svc):
    svc.faults.append(["POST", POL, "503-before", 1])
    svc.faults.append(["GET", POL, "503-before", 99])
    with pytest.raises(SignatureNotConfirmed) as e:
        submit(svc, client_retries=1)
    assert e.value.unsigned is None and e.value.state is None
    assert "could not be read back" in str(e.value) and "may be CHANGED AND NOT SIGNED" in str(e.value)
    assert len(svc.posts(POL)) == 1


def test_a_resubmission_refused_stops_with_its_cause(svc):
    svc.faults.append(["POST", POL, "503-before", 1])
    svc.faults.append(["POST", POL, "409", 1])
    with pytest.raises(SignatureNotConfirmed) as e:
        submit(svc)
    assert len(svc.posts(POL)) == 2 and e.value.cause.status == 409
    assert "a resubmission was refused" in str(e.value)


def test_the_whitelist_twin(svc):
    svc.faults.append(["POST", WL, "503-after", 1])
    lines: list[str] = []
    out = client(svc).submit_whitelist_signature_confirmed(10, "3046", tenant_id=T, log=lines.append)
    assert out["confirmed_by_read"] is True and out["set_epoch"] == 10 and len(svc.posts(WL)) == 1
    assert any("enrolment whitelist" in ln and "it landed" in ln for ln in lines)
    svc.state[WL]["matches"] = False     # a measurement removed since
    svc.faults.append(["POST", WL, "503-before", 99])
    with pytest.raises(SignatureNotConfirmed) as e:
        client(svc).submit_whitelist_signature_confirmed(11, "3046", tenant_id=T, retries=0)
    assert e.value.what == "enrolment whitelist" and "signed whitelist is refused" in str(e.value)
