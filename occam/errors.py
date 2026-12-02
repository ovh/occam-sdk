"""oCCAM SDK errors.

Two families, and the distinction is the one an integrator has to make:

- :class:`ApiError` - the service answered and said no. The code, the message
  and the request identifier are carried separately, because the three serve
  different purposes: the message is read, the code is looked up, and the
  identifier ties the line to the one in the service's log.
- :class:`VerificationError` - a token did not pass verification. It never says
  just "invalid": it says *which* rule failed, because an `aud` that does not
  match and a wrong signature call for two different investigations.
  :class:`RevocationCheckFailed` is one of them: a revocation lookup that
  produced no answer.
"""

from __future__ import annotations


__all__ = [
    "ApiError",
    "AuthError",
    "NotFound",
    "OccamConnectionError",
    "OccamError",
    "RevocationCheckFailed",
    "SignatureNotConfirmed",
    "StreamEnded",
    "VerificationError",
]


class OccamError(Exception):
    """Common root, so that a caller can catch everything at once."""


class ApiError(OccamError):
    """The service answered with something other than a success."""

    def __init__(
        self,
        status: int,
        message: str,
        *,
        error_code: str | None = None,
        request_id: str | None = None,
        method: str | None = None,
        path: str | None = None,
    ) -> None:
        self.status = status
        self.message = message
        self.error_code = error_code
        self.request_id = request_id
        self.method = method
        self.path = path

        where = f"{method} {path}: " if method and path else ""
        tail = []
        if error_code:
            tail.append(error_code)
        if request_id:
            tail.append(f"request {request_id}")
        suffix = f" ({', '.join(tail)})" if tail else ""
        super().__init__(f"{where}{message}{suffix}")


class NotFound(ApiError):
    """404.

    A class of its own because "absent" is not an error for every caller: a
    `get` that raises `NotFound` lets the code decide, where a generic
    `ApiError` would force it to read the status.
    """


class AuthError(OccamError):
    """Obtaining the token failed.

    Distinct from an API 401: here the fault lies in the credentials or in the
    authorization server's URL, and not in what was requested.
    """


class OccamConnectionError(ApiError, AuthError):
    """The control plane, or its authorization server, could not be reached:
    no answer at all (refused, reset, timed out, a name that does not resolve).

    ``status`` is 0. A subclass of :class:`ApiError` and of :class:`AuthError`,
    the two classes an unreachable server raised before it existed, so that a
    caller catching either still catches it; catch this one to tell "not
    reached" from "refused".
    """


class SignatureNotConfirmed(OccamError):
    """A signature submission the service could not be shown to hold.

    Raised by :meth:`occam.client.OccamClient.submit_policy_signature_confirmed`
    and :meth:`~occam.client.OccamClient.submit_whitelist_signature_confirmed`
    when a submission had no answer, or a 502, 503 or 504, and reading the
    state back did not show it stored: the retries were spent, the state could
    not be read, or another signature moved the epoch meanwhile. A refusal
    (a 4xx) of the first submission is not this error: it is raised as the
    :class:`ApiError` it is.

    Whatever the caller changed before signing is then **changed and not
    signed**: while the policy set matches no signature, every attestation of
    the tenant is refused; while the whitelist does, every enrolment that
    requires a signed whitelist is. The message says which, and how to finish.

    :attr:`what` is ``"policy set"`` or ``"enrolment whitelist"``;
    :attr:`tenant_id` the tenant named to the call (``None`` for a tenant's
    own token); :attr:`epoch` the epoch signed at; :attr:`state` the last state
    read back, or ``None``; :attr:`cause` the last error, or ``None``;
    :attr:`unsigned` ``True`` when the state read back matches no signature,
    ``False`` when another signature covers it, ``None`` when the state is not
    known; :attr:`remedy` what finishes it, in a sentence or a command.
    """

    def __init__(
        self,
        message: str,
        *,
        what: str,
        tenant_id: str | None,
        epoch: int,
        state: dict | None = None,
        cause: Exception | None = None,
        unsigned: bool | None = None,
        remedy: str = "",
    ) -> None:
        self.what = what
        self.tenant_id = tenant_id
        self.epoch = epoch
        self.state = state
        self.cause = cause
        self.unsigned = unsigned
        self.remedy = remedy
        super().__init__(message)


class StreamEnded(OccamError):
    """The server closed the revocation stream.

    A stream never ends on its own: the server keeps it open, with a
    keep-alive every 15 s. A caller that sees this reconnects, sending the id
    of the last frame it read as ``Last-Event-ID``
    (:meth:`occam.client.OccamClient.open_revocation_stream`).
    """


class VerificationError(OccamError):
    """An attestation result did not pass verification.

    The message names the rule that failed. "Invalid token" would send one
    searching everywhere; "aud does not contain …" points at the spot.
    """


class RevocationCheckFailed(VerificationError):
    """A revocation lookup gave no answer - which is not the answer "not revoked".

    Raised by :func:`occam.verify.check_revocation` and
    :func:`occam.verify.check_certificate_revocation` for a 503 (the service
    could not read its list, and says so rather than guess), any other
    unexpected status, and a body that is not the service's two-word answer
    about the object asked. A subclass of :class:`VerificationError` so that a
    Relying Party which refuses on ``VerificationError`` refuses here too:
    failing open on an unreadable revocation list is the error the service's
    own 503 exists to prevent.

    :attr:`status` is the HTTP status, or ``None`` when the service was not
    reached or answered 200 with a body that could not be read.
    """

    def __init__(self, message: str, *, status: int | None = None) -> None:
        self.status = status
        super().__init__(message)
