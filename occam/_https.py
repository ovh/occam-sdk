"""The one HTTP transport of the SDK: https only, redirects held, reads bounded.

``urllib.request.urlopen`` follows a 30x to any http, https or ftp address,
forwards an ``Authorization`` header to whatever host the redirect names, and
reads a body of any size into memory. Every request the SDK makes goes
through this module instead:

- **https only.** A plain ``http`` URL is refused, unless the caller says so
  explicitly (``allow_http=True``, for a local test server), or the host is
  a loopback address (``127.0.0.0/8``, ``::1``, ``localhost``), where the
  request never leaves the machine.
- **Redirects held.** A redirect to anything but https is refused. A request
  that carries an ``Authorization`` header is never redirected at all: the
  service's API does not redirect, and following one would hand the token to
  the host the redirect names. A public ``GET`` may follow an https redirect
  to another host (an object store may answer with one); what it fetches is
  verified by its caller in every case.
- **Reads bounded.** A body larger than the caller's bound is refused rather
  than read into memory; see the ``MAX_*`` constants for the bound each kind
  of answer gets.

A public idempotent ``GET`` may be sent again (:func:`retrying`,
:func:`fetch_retrying`): twice more at most, after a short wait, and only
when no answer came (a connection refused or reset, a timeout) or the answer
was a 502, 503 or 504. Never on another status, a refused redirect or a body
too large.
"""

from __future__ import annotations

import ipaddress
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Mapping, TypeVar

__all__ = [
    "MAX_API_BYTES",
    "MAX_EXPORT_BYTES",
    "MAX_PUBLIC_BYTES",
    "HttpsOnlyRedirect",
    "TooLarge",
    "check_url",
    "fetch",
    "fetch_retrying",
    "is_loopback",
    "is_transient",
    "open_https",
    "open_request",
    "read_bounded",
    "retrying",
]

#: A public document: a key set, signer evidence, a revocation answer, the
#: discovery document. A few kilobytes each; 1 MiB leaves a wide margin.
MAX_PUBLIC_BYTES = 1 << 20

#: An answer of the service's API: lists of enclaves, attestations, audit
#: entries, a published firmware (a few MiB).
MAX_API_BYTES = 64 << 20

#: The audit log's CSV export, the one API answer that is legitimately large.
MAX_EXPORT_BYTES = 512 << 20

# Replaced by the tests only, to trust a private CA.
_context_factory = ssl.create_default_context


class TooLarge(OSError):
    """An answer larger than the bound its caller set: not read."""


def is_loopback(url: str) -> bool:
    """Whether ``url`` names a loopback host: the request never leaves the machine."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url: str, *, allow_http: bool = False) -> None:
    """Refuse a URL the SDK does not send a request to (``ValueError``).

    ``https`` always; ``http`` with ``allow_http`` or to a loopback host;
    nothing else (no ``ftp``, no ``file``).
    """
    if not isinstance(url, str):
        raise ValueError(f"{url!r} is not a URL")
    scheme = urllib.parse.urlsplit(url).scheme.lower()
    if scheme == "https":
        return
    if scheme == "http" and (allow_http or is_loopback(url)):
        return
    raise ValueError(
        f"{url}: https only (an answer fetched over plain http could have been rewritten in transit)"
    )


def _origin(url: str) -> tuple[str, str, int | None]:
    parts = urllib.parse.urlsplit(url)
    port = parts.port or (443 if parts.scheme.lower() == "https" else 80)
    return parts.scheme.lower(), (parts.hostname or "").lower(), port


class HttpsOnlyRedirect(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to an https address, and never one of a
    request that carries credentials."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        if not str(newurl).lower().startswith("https://"):
            raise urllib.error.URLError(f"redirect from {req.full_url} to {newurl} refused: https only")
        if req.has_header("Authorization") and _origin(newurl) != _origin(req.full_url):
            raise urllib.error.URLError(
                f"redirect from {req.full_url} to {newurl} refused: the request carries credentials"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect."""

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        raise urllib.error.URLError(f"redirect from {req.full_url} to {newurl} refused: this request is not redirected")


def open_request(
    req: urllib.request.Request | str,
    *,
    timeout: float,
    context: ssl.SSLContext | None = None,
    allow_http: bool = False,
    follow_redirects: bool = True,
) -> Any:
    """``req`` opened under the rules above; returns the response.

    A request carrying ``Authorization`` is never redirected, whatever
    ``follow_redirects`` says. Raises ``ValueError`` for a URL refused before
    anything is sent, and what ``urlopen`` raises otherwise (``HTTPError``
    for an HTTP error status, ``URLError`` for a refused redirect).
    """
    if isinstance(req, str):
        req = urllib.request.Request(req)  # noqa: S310 - scheme checked below
    check_url(req.full_url, allow_http=allow_http)
    redirect: urllib.request.BaseHandler
    if follow_redirects and not req.has_header("Authorization"):
        redirect = HttpsOnlyRedirect()
    else:
        redirect = _NoRedirect()
    ctx = context if context is not None else _context_factory()
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), redirect)
    return opener.open(req, timeout=timeout)


def read_bounded(resp: Any, limit: int) -> bytes:
    """At most ``limit`` bytes of ``resp``; :class:`TooLarge` beyond, without
    reading the rest."""
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise TooLarge(f"the answer is larger than {limit} bytes: not read")
    return data


def fetch(
    url: str,
    *,
    timeout: float,
    limit: int = MAX_PUBLIC_BYTES,
    headers: Mapping[str, str] | None = None,
    context: ssl.SSLContext | None = None,
    allow_http: bool = False,
) -> tuple[int, bytes]:
    """A ``GET``; ``(status, body)`` for every HTTP answer, the body bounded
    by ``limit`` whatever the status. Network failures (``OSError``, which
    ``URLError`` and :class:`TooLarge` are) propagate."""
    req = urllib.request.Request(url, headers=dict(headers or {}))  # noqa: S310 - checked by open_request
    try:
        with open_request(req, timeout=timeout, context=context, allow_http=allow_http) as resp:
            return resp.status, read_bounded(resp, limit)
    except urllib.error.HTTPError as exc:
        try:
            return exc.code, read_bounded(exc, limit)
        finally:
            exc.close()


def open_https(url: str, timeout: float) -> Any:
    """``url`` opened over https with the system's trust store, every
    redirect held to https. Raises ``ValueError`` for another scheme and
    what ``urlopen`` raises otherwise (a refused redirect as ``URLError``)."""
    if not isinstance(url, str) or not url.startswith("https://"):
        raise ValueError(f"{url}: https only")
    return open_request(url, timeout=timeout)


#: The answers a public ``GET`` is sent again on: a proxy or the service
#: momentarily unable to answer.
RETRY_STATUSES = frozenset({502, 503, 504})

#: The waits, in seconds, before the second and the third attempt.
RETRY_WAITS = (1.0, 3.0)

# Replaced by the tests only, so that a retry does not wait.
_sleep = time.sleep

T = TypeVar("T")


def is_transient(exc: BaseException) -> bool:
    """Whether ``exc`` is worth sending the same ``GET`` again: no answer (a
    connection refused, reset or timed out) or a 502, 503 or 504. A refused
    redirect, a body too large, a TLS failure (a certificate not verified,
    a handshake refused: the same server says the same again) and every
    other status are final."""
    if isinstance(exc, urllib.error.HTTPError):
        return exc.code in RETRY_STATUSES
    if isinstance(exc, (TooLarge, ssl.SSLError)):
        return False
    if isinstance(exc, urllib.error.URLError):
        return isinstance(exc.reason, OSError) and not isinstance(exc.reason, ssl.SSLError)
    return isinstance(exc, (ConnectionError, TimeoutError))


def retrying(call: Callable[[], T], *, waits: tuple[float, ...] = RETRY_WAITS) -> T:
    """``call()``, called again after each wait of ``waits`` while it raises
    a transient ``OSError`` (:func:`is_transient`); the last error is raised."""
    for wait in (*waits, None):
        try:
            return call()
        except OSError as exc:
            if wait is None or not is_transient(exc):
                raise
        _sleep(wait)
    raise AssertionError("unreachable")  # pragma: no cover


def fetch_retrying(url: str, *, waits: tuple[float, ...] = RETRY_WAITS, **kwargs: Any) -> tuple[int, bytes]:
    """:func:`fetch`, sent again on no answer or a 502, 503 or 504 (see
    :func:`retrying`); the last answer is returned."""
    for wait in (*waits, None):
        try:
            status, body = fetch(url, **kwargs)
        except OSError as exc:
            if wait is None or not is_transient(exc):
                raise
        else:
            if wait is None or status not in RETRY_STATUSES:
                return status, body
        _sleep(wait)
    raise AssertionError("unreachable")  # pragma: no cover
