"""``occam.revocation_stream`` against the stream's one fixture.

``vectors/revocation_stream.json`` holds the
bytes ``occam_shared::revocation_stream`` writes; occam-shared's, api-gw's,
the agent's and the dashboard's tests read it, and these. Nothing here is
computed from the module under test.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from occam import revocation_stream as rs  # noqa: E402

VECTOR_DIR = Path(__file__).resolve().parent / "vectors"  # the service's vectors, copied byte for byte

FIXTURE = json.loads(
    (VECTOR_DIR / "revocation_stream.json").read_text(encoding="utf-8")
)
FRAME = FIXTURE["frame"]


def test_the_constants_are_the_fixtures():
    assert rs.EVENT_NAME == FIXTURE["event_name"]
    assert rs.KEEP_ALIVE_SECS == FIXTURE["keep_alive_secs"]
    assert rs.IDLE_TIMEOUT_SECS == FIXTURE["idle_timeout_secs"]
    assert rs.IDLE_TIMEOUT_SECS == rs.KEEP_ALIVE_SECS * rs.MISSED_KEEP_ALIVES
    assert rs.RETRY_MS == FIXTURE["retry_ms"]
    assert rs.STREAM_PATH == "/api/v1/revocations/stream"
    assert FIXTURE["hello"].startswith(": " + rs.HELLO_COMMENT + "\n")


def _expected() -> rs.Revocation:
    d = FRAME["data"]
    return rs.Revocation(d["enclave_id"], d["reason"], d["revoked_at"], FRAME["id"])


def test_the_wire_parses_to_the_fixtures_frame():
    parser = rs.EventStreamParser()
    messages = parser.push(FIXTURE["wire"])
    assert len(messages) == 1
    data_line = next(ln for ln in FIXTURE["wire"].split("\n") if ln.startswith("data: "))
    assert messages[0] == rs.Message(rs.EVENT_NAME, data_line[len("data: "):], FRAME["id"])
    assert parser.retry_ms == FIXTURE["retry_ms"]
    assert parser.comments == [rs.HELLO_COMMENT]
    assert rs.revocation_of(messages[0]) == _expected()
    assert rs.decode_data(messages[0].data) == (
        FRAME["data"]["enclave_id"], FRAME["data"]["reason"], FRAME["data"]["revoked_at"])


@pytest.mark.parametrize("how", ["one character at a time", "CR|LF split", "CRLF", "CR"])
def test_the_wire_split_anywhere_and_any_line_end(how):
    wire = FIXTURE["wire"]
    if how == "CRLF":
        chunks = [wire.replace("\n", "\r\n")]
    elif how == "CR":
        chunks = [wire.replace("\n", "\r")]
    elif how == "CR|LF split":
        # Every chunk ends on a CR and the next starts with its LF: one end
        # of line, never a blank line between.
        chunks = re.split(r"(?<=\r)", wire.replace("\n", "\r\n"))
        assert len(chunks) > 3 and all(c.startswith("\n") for c in chunks[1:] if c)
    else:
        chunks = list(wire)
    parser = rs.EventStreamParser()
    out = [m for c in chunks for m in parser.push(c)]
    assert [rs.revocation_of(m) for m in out] == [_expected()]


def test_a_keep_alive_dispatches_nothing():
    parser = rs.EventStreamParser()
    assert parser.push(FIXTURE["keep_alive"]) == []
    assert parser.comments == ["keep-alive"]


def test_only_the_enclave_id_is_needed():
    # The mirror of occam-shared's only_the_enclave_id_is_needed_to_decode.
    eid = FRAME["data"]["enclave_id"]
    assert rs.decode_data(json.dumps({"enclave_id": eid, "timestamp": 1})) == (eid, "", "")
    assert rs.decode_data(json.dumps({"enclave_id": eid.upper()}))[0] == eid
    for bad in (json.dumps({"reason": "tcb_revoked"}), "not json", "[]",
                json.dumps({"enclave_id": "not-a-uuid"}),
                json.dumps({"enclave_id": eid, "reason": 7}),
                json.dumps({"enclave_id": eid, "revoked_at": None})):
        with pytest.raises(ValueError):
            rs.decode_data(bad)


def test_another_event_name_is_not_a_revocation():
    data = json.dumps(FRAME["data"])
    parser = rs.EventStreamParser()
    unnamed = parser.push(f"id: 1\ndata: {data}\n\n")
    other = parser.push(f"event: revocations\ndata: {data}\n\n")
    assert [m.event for m in unnamed + other] == ["message", "revocations"]
    assert [rs.revocation_of(m) for m in unnamed + other] == [None, None]
    with pytest.raises(ValueError):
        rs.revocation_of(rs.Message(rs.EVENT_NAME, "{}", None))


def test_multi_line_data_and_nul_id():
    parser = rs.EventStreamParser()
    out = parser.push("id: 7\nevent: x\ndata: a\ndata: b\nretry: 12x\n\nid: 8\0\ndata: c\n\n")
    assert [(m.event, m.data, m.last_event_id) for m in out] == [("x", "a\nb", "7"), ("message", "c", "7")]
    assert parser.retry_ms is None
    # A message without data is not dispatched, its event name forgotten.
    assert parser.push("event: revocation\n\ndata: d\n\n") == [rs.Message("message", "d", "7")]
