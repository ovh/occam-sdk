"""The revocation stream, read from the tenant's side.

``GET /api/v1/revocations/stream`` is a server-sent event stream that never
ends. Its wire format lives in one place on the service's side,
``occam_shared::revocation_stream``, and its bytes in one file,
``control-plane/shared/tests/fixtures/revocation_stream.json``, which
the service's, the agent's and the dashboard's tests read, and this module's
tests too.
Every frame is::

    event: revocation
    id: <revoked_at as Unix microseconds>
    data: {"enclave_id":"<uuid>","reason":"<reason>","revoked_at":"<RFC 3339>"}

preceded once, on connect, by ``: connected`` and ``retry:5000``, and
interleaved with ``: keep-alive`` every 15 s without a frame. A reader that
hears nothing for 45 s presumes the connection dead and reconnects, sending
the id of the last frame it read as ``Last-Event-ID``; the server replays at
most an hour (``MAX_RESUME_SECS``), and the durable answer beyond it is
``GET /api/v1/revocations`` (:meth:`occam.client.OccamClient.list_revocations`).

The stream is scoped by the token: a tenant's own client hears its tenant's
revocations, and an administrator's token is the system tenant's and hears no
other tenant's (api-gw's ``StreamScope::of``).

The WHATWG event-stream parser here is the third, after the agent's
(``revocation_watcher.rs``) and the dashboard's (``useRevocationStream.ts``):
a parser cannot be shared across three languages, so each is held to the
fixture instead. The
constants below are vocabulary copies of the Rust ones, held to the fixture by
this SDK's tests.
"""

from __future__ import annotations

import codecs
import json
import re
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import Any

from .errors import StreamEnded

__all__ = [
    "EVENT_NAME",
    "IDLE_TIMEOUT_SECS",
    "KEEP_ALIVE_SECS",
    "MAX_LINE_CHARS",
    "MAX_MESSAGE_CHARS",
    "MISSED_KEEP_ALIVES",
    "RETRY_MS",
    "STREAM_PATH",
    "EventStreamParser",
    "Message",
    "Revocation",
    "RevocationStream",
    "decode_data",
    "revocation_of",
]

#: The route, under the tenant API (bearer token).
STREAM_PATH = "/api/v1/revocations/stream"

#: The ``event:`` name every revocation frame carries (``EVENT_NAME``).
EVENT_NAME = "revocation"

#: The longest silence before the server sends ``: keep-alive``
#: (``KEEP_ALIVE_INTERVAL``).
KEEP_ALIVE_SECS = 15

#: How many keep-alives a reader may miss before it presumes the connection
#: dead (``MISSED_KEEP_ALIVES``).
MISSED_KEEP_ALIVES = 3

#: No byte for this long and the connection is presumed dead
#: (``IDLE_TIMEOUT``): derived, as the Rust derives it, not restated.
IDLE_TIMEOUT_SECS = KEEP_ALIVE_SECS * MISSED_KEEP_ALIVES

#: The reconnection delay the first frame advises (``retry:``, ``RETRY_ADVICE``).
RETRY_MS = 5000

#: The longest line, and the most data one message gathers, this client
#: holds. The service's frames are a few hundred characters; without a bound,
#: a peer that sends neither a line end nor a blank line would make the parser
#: keep everything in memory. Past either bound the stream is given up
#: (:class:`StreamEnded`), and the caller connects again as for any end.
MAX_LINE_CHARS = 64 * 1024
MAX_MESSAGE_CHARS = 256 * 1024

#: The comment of the first frame of every connection (``HELLO_COMMENT``).
HELLO_COMMENT = "connected"


@dataclass(frozen=True)
class Message:
    """One dispatched event: its name, its data, and the last id seen so far."""

    event: str
    data: str
    last_event_id: str | None


class EventStreamParser:
    """The WHATWG event-stream grammar, fed text in chunks of any size.

    Lines end in CRLF, LF or CR; a CR then an LF in the next chunk is one end
    of line; ``:`` starts a comment, kept in :attr:`comments` (the stream's
    hello is one); one space after the field's colon is dropped; ``data``
    lines are joined with a newline; a blank line dispatches; a message
    without data is not dispatched; ``id`` is ignored when it holds a NUL,
    ``retry`` unless it is all digits.
    """

    def __init__(self) -> None:
        self.last_event_id: str | None = None
        self.retry_ms: int | None = None
        self.comments: list[str] = []
        self._buf: list[str] = []
        self._after_cr = False
        self._event = ""
        self._data: list[str] = []
        self._data_chars = 0

    def push(self, text: str) -> list[Message]:
        out: list[Message] = []
        for ch in text:
            if self._after_cr:
                self._after_cr = False
                if ch == "\n":
                    continue
            if ch in ("\n", "\r"):
                self._after_cr = ch == "\r"
                line = "".join(self._buf)
                self._buf = []
                self._line(line, out)
            else:
                if len(self._buf) >= MAX_LINE_CHARS:
                    raise StreamEnded(f"a line of the stream longer than {MAX_LINE_CHARS} characters: given up")
                self._buf.append(ch)
        return out

    def _line(self, line: str, out: list[Message]) -> None:
        if line == "":
            event, self._event = self._event, ""
            data, self._data = self._data, []
            self._data_chars = 0
            if not data:
                return
            out.append(Message(event or "message", "\n".join(data), self.last_event_id))
            return
        colon = line.find(":")
        if colon == 0:
            self.comments.append(line[1:].strip())
            return
        field = line if colon < 0 else line[:colon]
        value = "" if colon < 0 else line[colon + 1:]
        if value.startswith(" "):
            value = value[1:]
        if field == "event":
            self._event = value
        elif field == "data":
            self._data_chars += len(value) + 1
            if self._data_chars > MAX_MESSAGE_CHARS:
                raise StreamEnded(f"a message of the stream longer than {MAX_MESSAGE_CHARS} characters: given up")
            self._data.append(value)
        elif field == "id" and "\0" not in value:
            self.last_event_id = value
        elif field == "retry" and re.fullmatch(r"[0-9]+", value):
            self.retry_ms = int(value)


@dataclass(frozen=True)
class Revocation:
    """One revocation frame, as the service sent it.

    ``enclave_id`` is canonical (lower case, hyphenated). ``reason`` and
    ``revoked_at`` are ``""`` when the frame lacks them: only ``enclave_id``
    is required to act, as the agent's reader requires (``RevocationData``,
    whose two other fields are ``#[serde(default)]``). ``event_id`` is the
    frame's ``id:``, the value to send back as ``Last-Event-ID``; ``None`` for
    a revocation read from the durable list rather than the stream.
    """

    enclave_id: str
    reason: str
    revoked_at: str
    event_id: str | None = None


def decode_data(data: str) -> tuple[str, str, str]:
    """``(enclave_id, reason, revoked_at)`` of a frame's ``data:``.

    Raises :class:`ValueError` when it is not a JSON object, names no
    ``enclave_id`` or one that is not a UUID, or carries a ``reason`` or
    ``revoked_at`` that is not a string. Other keys are ignored, as the Rust
    ignores them.
    """
    try:
        obj: Any = json.loads(data)
    except json.JSONDecodeError as exc:
        raise ValueError(f"the frame's data is not JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise ValueError("the frame's data is not a JSON object")
    raw = obj.get("enclave_id")
    if not isinstance(raw, str):
        raise ValueError("the frame's data names no enclave_id")
    try:
        enclave_id = str(uuid.UUID(raw))
    except ValueError as exc:
        raise ValueError(f"enclave_id {raw!r} is not a UUID") from exc
    out = [enclave_id]
    for key in ("reason", "revoked_at"):
        value = obj.get(key, "")
        if not isinstance(value, str):
            raise ValueError(f"{key} is not a string")
        out.append(value)
    return out[0], out[1], out[2]


def revocation_of(message: Message) -> Revocation | None:
    """The revocation a message carries, ``None`` for another event name.

    Raises :class:`ValueError` on a revocation frame whose data does not
    decode: the caller logs it, never drops it in silence (a reader that drops
    undecodable frames looks exactly like one with nothing to receive).
    """
    if message.event != EVENT_NAME:
        return None
    enclave_id, reason, revoked_at = decode_data(message.data)
    return Revocation(enclave_id, reason, revoked_at, message.last_event_id)


class RevocationStream:
    """One open connection to the stream, iterated as :class:`Revocation`.

    Built by :meth:`occam.client.OccamClient.open_revocation_stream`, which
    sets the socket's timeout to the idle timeout: a read that waits longer
    raises :class:`TimeoutError`, which the caller takes for a dead
    connection. The end of the body raises :class:`StreamEnded`.

    ``on_hello`` is called once, when the ``: connected`` comment arrives;
    ``on_bad_frame(message, error)`` for a revocation frame that does not
    decode - left unset, such a frame raises :class:`ValueError`.
    """

    def __init__(self, response: Any) -> None:
        self._resp = response
        self.parser = EventStreamParser()
        self._decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.on_hello: Callable[[], None] | None = None
        self.on_bad_frame: Callable[[Message, ValueError], None] | None = None
        self._hello_seen = False

    @property
    def hello_seen(self) -> bool:
        return self._hello_seen

    @property
    def retry_ms(self) -> int | None:
        """The server's ``retry:`` advice, once read."""
        return self.parser.retry_ms

    def __iter__(self) -> Iterator[Revocation]:
        while True:
            chunk = self._resp.read1(4096)
            if not chunk:
                raise StreamEnded("the server closed the revocation stream")
            messages = self.parser.push(self._decoder.decode(chunk))
            if not self._hello_seen and HELLO_COMMENT in self.parser.comments:
                self._hello_seen = True
                if self.on_hello is not None:
                    self.on_hello()
            # A keep-alive every 15 s on a connection that lasts days: the
            # comments of a chunk are read above, then let go.
            self.parser.comments.clear()
            for message in messages:
                try:
                    rev = revocation_of(message)
                except ValueError as exc:
                    if self.on_bad_frame is None:
                        raise
                    self.on_bad_frame(message, exc)
                    continue
                if rev is not None:
                    yield rev

    def close(self) -> None:
        self._resp.close()

    def __enter__(self) -> RevocationStream:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
