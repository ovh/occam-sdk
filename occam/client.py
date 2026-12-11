"""Client for the oCCAM administration API.

Written by hand rather than generated from ``openapi.json``: the generated
surface would cover the whole API (dashboard, audit, KMS, PKI…) where a tenant
uses some thirty operations of it, and nobody reads a generated client.

What is **not** written by hand is the contract. The paths, the status codes
and the field names come from the service's API handlers and from
``openapi.json``, which is generated from them. If this file diverges, the
handlers are right.

# Who can call what

A tenant's own OAuth client is **not** an administrator: the deployment
binds it to **one** tenant through its ``tenant_id`` claim, and the service
confines every request to that tenant. For it, the ``tenant_id``
parameter of the methods below is ignored by the service - it acts on its
own. An administrator, on the other hand, **must** name it on every write
(``rest::scope::creation_tenant``), or 400. Creating or deleting a tenant is
reserved to the administrator (403 otherwise).

# Lists

Every list in the API answers ``{"data": [...]}`` - paginated or not. A
response without ``data`` raises :class:`ApiError` instead of passing for an
empty list: a key read under the wrong name would otherwise return ``[]``
silently.
"""

from __future__ import annotations

import email.utils
import hashlib
import io
import json
import os
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Mapping
from datetime import datetime, timezone
from typing import Any, Callable

from . import _https
from .errors import ApiError, AuthError, NotFound, OccamConnectionError, OccamError, SignatureNotConfirmed
from . import enrolment_credential as _credential
from . import revocation_stream as _revocation_stream
from .measurement import measurement_hex
from . import tdx_image
from .verify import RevocationStatus, _certificate_revocation_at

__all__ = ["AUDIT_KEY_DESTROYED_MARKER", "AUDIT_LEGACY_DETAILS_MARKER", "CA_ROTATION_MODES", "FAIL_CODES",
           "IMAGE_KINDS", "OccamClient", "REVOCATION_REASONS", "SIGNATURE_RETRIES", "VMM_CLOUD_HYPERVISOR",
           "VMM_QEMU", "token_refusal"]

#: ``compute_measurement``'s ``vmm``: the QEMU launch (the default) and a
#: Cloud Hypervisor launch of an IGVM stage0, spelled as the service's
#: ``/compute?vmm=`` takes them.
VMM_QEMU = "qemu"
VMM_CLOUD_HYPERVISOR = "cloud-hypervisor"

_TIMEOUT = 30.0
#: The methods a retry may send again: they do the same thing twice.
_IDEMPOTENT = frozenset({"GET", "HEAD", "PUT", "DELETE", "OPTIONS"})
#: The answers a retry follows: a proxy or a replica that could not serve.
_RETRIED_STATUSES = frozenset({502, 503, 504})
#: The first wait between two attempts, seconds; each next one doubles.
_RETRY_BASE_SECS = 0.5
#: The error codes of a 503 the service answers before acting: the audit
#: entry was not stored, so the action was not performed (``OCCAM_ERR_016``,
#: api-gw's ``rest::audit_unavailable``: "Retrying is safe: nothing
#: happened"), and the rate limiter could not decide, before any handler
#: ran (``OCCAM_ERR_011``). A ``POST`` is retried on these and on no other.
#: One handler answers ``OCCAM_ERR_016`` after a first step: the revocation
#: of an enrolment credential with its enclaves, whose steps are each
#: skipped when already done, so sending it again finishes it.
_NOTHING_DONE_CODES = frozenset({"OCCAM_ERR_016", "OCCAM_ERR_011"})
#: How long a 429's ``Retry-After`` may make a request wait, seconds: the
#: service's window is 60 s, so a longer wait is somebody else's answer.
_RETRY_AFTER_MAX = 120.0
#: The wait when a 429 names none (a proxy's), or a value that is not one.
_RETRY_AFTER_DEFAULT = 60.0
#: The ``retries`` the SDK's commands and examples pass to the client by
#: default, and the resubmissions of a confirmed signature: 7 waits from half a
#: second, doubling, about a minute in all. Long enough for a database read
#: failing for a moment or a replica relaunched behind the ingress; short
#: enough that a service really down is said within the minute.
SIGNATURE_RETRIES = 7


def _wait(secs: float) -> None:
    """The pause between two submissions of one signature (a function of its
    own, so that a test replaces it)."""
    time.sleep(secs)


def _sleep(secs: float) -> None:
    """The pause between two attempts of one request (a function of its
    own, so that a test replaces it)."""
    time.sleep(secs)


def _retry_after(exc: urllib.error.HTTPError) -> float:
    """A 429's ``Retry-After``, seconds (a number or an HTTP date), held to
    0 .. :data:`_RETRY_AFTER_MAX`; :data:`_RETRY_AFTER_DEFAULT` when absent
    or unreadable."""
    raw = ((exc.headers.get("Retry-After") if exc.headers is not None else None) or "").strip()
    secs: float | None = None
    if raw.isdigit():
        secs = float(raw)
    elif raw:
        try:
            secs = email.utils.parsedate_to_datetime(raw).timestamp() - time.time()
        except (TypeError, ValueError, IndexError, OverflowError):
            secs = None
    if secs is None:
        secs = _RETRY_AFTER_DEFAULT
    return min(max(secs, 0.0), _RETRY_AFTER_MAX)


def _error_code_of(body: bytes) -> str | None:
    """The ``error_code`` of an error body the service wrote, ``None`` for
    anything else (a proxy's page)."""
    try:
        parsed = json.loads(body)
    except ValueError:
        return None
    code = parsed.get("error_code") if isinstance(parsed, dict) else None
    return code if isinstance(code, str) else None


class _GoneAfterLostAnswer(OccamError):
    """A ``DELETE`` sent again answered 404 after an attempt whose answer was
    lost (the request sent and no answer read, or a 504): that attempt may
    have deleted it. Raised by :meth:`OccamClient._open` for
    :meth:`OccamClient._delete` alone, which returns the method's "done"
    answer for it: it never reaches a caller."""


def _transient(exc: Exception) -> bool:
    """No answer, or a proxy or a replica that could not serve: the request may
    not have been acted on, or may have been. Never a 4xx."""
    return isinstance(exc, OccamConnectionError) or (
        isinstance(exc, ApiError) and exc.status in _RETRIED_STATUSES)

#: What an image's policy may be declared to be:
#: ``occam_shared::enclave_role::ImageKind``, held to it by api-gw's test.
IMAGE_KINDS = ("k8s_node",)


def _json_body(body: bytes, method: str, path: str) -> Any:
    """A success's body as JSON, None when empty. A body that is not JSON (a
    proxy's page under a 200) is an :class:`ApiError` like every other
    failure, never a bare JSONDecodeError."""
    if not body:
        return None
    try:
        return json.loads(body)
    except ValueError as exc:
        raise ApiError(0, f"the answer is not JSON: {exc}", method=method, path=path) from exc


_PAGE = 100  # the ceiling of the paginated handlers (`limit.clamp(1, 100)`)

#: An RFC 3339 date-time with its offset, as the service writes and reads one.
_RFC3339 = re.compile(r"(\d{4}-\d\d-\d\d)[Tt](\d\d:\d\d:\d\d)(?:\.(\d+))?([Zz]|[+-]\d\d:\d\d)")


def _instant(text: Any) -> datetime | None:
    """The instant an RFC 3339 date-time names, in UTC and to the
    microsecond (the precision the service stores), or ``None`` for anything
    else: a date alone, a time without its offset."""
    m = _RFC3339.fullmatch(text) if isinstance(text, str) else None
    if m is None:
        return None
    fraction = (m.group(3) or "0")[:6].ljust(6, "0")
    zone = "+00:00" if m.group(4) in ("Z", "z") else m.group(4)
    try:
        return datetime.fromisoformat(f"{m.group(1)}T{m.group(2)}.{fraction}{zone}").astimezone(timezone.utc)
    except ValueError:
        return None


def _bound(name: str, value: datetime | str | None) -> datetime | None:
    """A period's bound as a UTC instant: an aware ``datetime``, or an RFC
    3339 date-time with its offset. A naive ``datetime`` and a date alone
    name no instant and are a ``ValueError``, here and not after a request."""
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.utcoffset() is None:
            raise ValueError(f"{name} is a datetime without a time zone, which names no instant: "
                             "pass an aware one (datetime.now(timezone.utc))")
        return value.astimezone(timezone.utc)
    at = _instant(value.strip()) if isinstance(value, str) else None
    if at is None:
        raise ValueError(f"{name} is an aware datetime or an RFC 3339 date-time with its offset "
                         f"(2026-10-05T00:00:00Z), got {value!r}")
    return at


def _period(since: datetime | str | None, until: datetime | str | None) -> tuple[datetime | None, datetime | None]:
    """``(since, until)`` as UTC instants; ``since`` must be before ``until``."""
    start, end = _bound("since", since), _bound("until", until)
    if start is not None and end is not None and start >= end:
        raise ValueError("since must be before until (since is included, until is not)")
    return start, end


def _period_query(start: datetime | None, end: datetime | None) -> dict[str, str | None]:
    """The period as the service reads it: ``from`` and ``to``, RFC 3339 in UTC."""
    def sent(at: datetime | None) -> str | None:
        return None if at is None else at.isoformat().replace("+00:00", "Z")
    return {"from": sent(start), "to": sent(end)}


def _held_to_period(
    records: list[dict[str, Any]], start: datetime | None, end: datetime | None, method: str, path: str,
) -> list[dict[str, Any]]:
    """``records``, each checked to be attested in the period asked for: a
    service that predates the period reads neither bound and answers its
    newest records whatever their date, which is an :class:`ApiError` here
    and never passes for the period."""
    if start is None and end is None:
        return records
    for record in records:
        at = _instant(record.get("created_at")) if isinstance(record, dict) else None
        if at is None or (start is not None and at < start) or (end is not None and at >= end):
            when = record.get("created_at") if isinstance(record, dict) else record
            raise ApiError(
                0,
                f"asked for the records of a period and got one attested at {when!r}: the service "
                "did not filter on from and to (an older service ignores them), so the list is "
                "not what was asked",
                method=method, path=path,
            )
    return records

#: ``GET /audit`` caps ``limit`` at 200 (``query.limit.min(200)`` in api-gw's ``list_audit``).
_AUDIT_PAGE_MAX = 200

#: The actor types audit-svc filters on (``ActorType``, ``rename_all = "lowercase"``).
#: ``user`` (a tenant user) and ``client`` (a service account such as
#: ``occam-automation``); an older service records both as ``admin``.
_AUDIT_ACTOR_TYPES = ("admin", "user", "client", "agent", "system")

#: The reasons ``POST /enclaves/{id}/revoke`` accepts (``RevocationReason``).
REVOCATION_REASONS = ("admin_revoked", "tcb_out_of_date", "tcb_revoked", "stale_heartbeat", "policy_violation")

#: The ``details`` of an entry :meth:`OccamClient.export_audit_csv` exports
#: without its details: one of the legacy ``details_format = 1``
#: sealed by one OKMS call each and never re-sealed), which the export does not
#: open. audit-svc's ``LEGACY_DETAILS_MARKER``, read by this SDK's test from
#: the fixture audit-svc's own test holds to it. Count such rows by the
#: export's ``details_withheld``, not by this text.
AUDIT_LEGACY_DETAILS_MARKER = "legacy-format-1: details not exported"

#: The ``details`` of an entry of a deleted tenant whose encryption key was
#: destroyed in OKMS (``clean-zombies.py --purge-okms-keys``): its details can
#: never be read again, so a listing and :meth:`OccamClient.export_audit_csv`
#: carry this text in their place, the entry flagged ``details_withheld`` and
#: counted with the others. audit-svc's ``KEY_DESTROYED_MARKER``, read by this
#: SDK's test from the fixture audit-svc's own test holds to it.
AUDIT_KEY_DESTROYED_MARKER = "key-destroyed: details unreadable"

#: The header in which ``export.csv`` counts those entries (api-gw's
#: ``DETAILS_WITHHELD_HEADER``), held by this SDK's test to the one
#: ``openapi.json`` documents, generated from the service's own constant.
_AUDIT_DETAILS_WITHHELD_HEADER = "X-Occam-Export-Details-Withheld"

#: The stable code of an attestation refusal, ``fail_code`` on a record, the
#: history and the agent's answer (``occam_shared::fail_code::FailCode``, in its
#: order; the ``FailCode`` enum of ``openapi.json``, which a test holds this to).
#: Branch on it, never on ``fail_reason``, which is a sentence for a person. A
#: newer service may send a code this tuple lacks: read it as ``unclassified``.
FAIL_CODES = (
    "quote_rejected",
    "platform_tcb_rejected",
    "verifier_error",
    "gpu_evidence_unverified",
    "gpu_revoked",
    "gpu_certificate_on_hold",
    "gpu_tcb_unknown",
    "nras_answer_unverified",
    "gpu_evidence_missing",
    "no_policy_applies",
    "policy_not_evaluated",
    "policy_retired",
    "policy_set_not_signed",
    "policy_set_signature_invalid",
    "policy_set_rollback",
    "policy_set_unreadable",
    "policy_set_unusable",
    "no_signed_policy_lists_measurement",
    "signed_policies_ambiguous",
    "signed_policy_changed",
    "tee_type_not_allowed",
    "tee_type_refused",
    "policy_identifies_nothing",
    "measurement_not_whitelisted",
    "signer_not_whitelisted",
    "policy_min_svn_invalid",
    "svn_below_minimum",
    "tcb_status_not_accepted",
    "tcb_posture_behind",
    "gpu_requirement_not_met",
    "gpu_count_below_minimum",
    "gpu_devtools_mode_refused",
    "gpu_tcb_status_not_accepted",
    "gpu_driver_version_unreadable",
    "measured_root_not_established",
    "measured_root_unverified",
    "unclassified",
)

#: The rotations ``POST /pki/rotate`` performs (``occam_shared::ca_rotation::RotationMode``,
#: ``rename_all = "snake_case"``).
CA_ROTATION_MODES = ("planned", "compromise")

#: The rotations ``POST /pki/root/rotate`` performs
#: (``occam_shared::root_rotation::RootRotationMode``).
ROOT_ROTATION_MODES = ("planned", "compromise")


def _hex64(value: str, what: str) -> str:
    if len(value) != 64 or any(c not in "0123456789abcdefABCDEF" for c in value):
        raise ValueError(f"{what} must be 64 hexadecimal characters, got {len(value)}")
    return value.lower()



#: The longest secret name the service stores (api-gw's
#: ``rest::secrets::SECRET_NAME_MAX_LEN``).
SECRET_NAME_MAX_LEN = 192

_SECRET_NAME_ALPHABET = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._-")


def secret_name_problem(name: str) -> str | None:
    """Why the service refuses to store a secret under ``name``, or ``None``.

    The service's rule (api-gw's
    ``secret_name_refusal``): 1 to :data:`SECRET_NAME_MAX_LEN` characters of
    ``A-Z a-z 0-9 . _ -``, the first a letter or a digit. Every name this SDK
    writes (``<id>-root``, ``<id>-data``, ``<id>-weights``, ``<id>-k8s-join``,
    ``<id>-pod-NAME``, an application secret ``<id>-NAME``) is one. Asked
    only at store time: a secret stored under another name before the rule
    is still released and deleted.
    """
    if not isinstance(name, str) or not name:
        return "a secret's name is not empty"
    if len(name) > SECRET_NAME_MAX_LEN:
        return f"a secret's name is at most {SECRET_NAME_MAX_LEN} characters, got {len(name)}"
    if not name[0].isascii() or not name[0].isalnum():
        return "a secret's name starts with a letter or a digit"
    bad = sorted({ch for ch in name if ch not in _SECRET_NAME_ALPHABET})
    if bad:
        return f"a secret's name is of A-Z a-z 0-9 . _ - only, not {bad[0]!r}"
    return None


def _sha256_of(data: bytes | str | os.PathLike[str]) -> str:
    """SHA-256 of bytes or of a file, in hex - computed here, never sent."""
    if isinstance(data, (bytes, bytearray)):
        return hashlib.sha256(data).hexdigest()
    h = hashlib.sha256()
    with open(data, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _error_body(exc: urllib.error.HTTPError) -> bytes:
    """An error answer's body, at most :data:`occam._https.MAX_PUBLIC_BYTES`
    (a proxy's page beyond that is cut, never read whole)."""
    try:
        return exc.read(_https.MAX_PUBLIC_BYTES)
    except OSError:
        return b""


def _error_text(exc: urllib.error.HTTPError) -> str:
    return _error_body(exc).decode(errors="replace").strip()


#: Keycloak's ``error_description`` for a client id it does not know or a
#: disabled client (under ``invalid_client``), and for a wrong secret on an
#: existing, enabled client (under ``unauthorized_client``): one sentence for
#: the three, so only the ``error`` field separates a wrong secret from an
#: absent or disabled client.
_KC_BAD_CLIENT = "invalid client or invalid client credentials"
#: Keycloak's ``unauthorized_client`` description for a client that exists,
#: was given its right secret, and whose service account is disabled.
_KC_SERVICE_ACCOUNT = "not enabled to retrieve service account"

#: The remedy of a token answer that is not a token (a proxy's page under a 200).
_BAD_TOKEN_ANSWER = ("check token_url: something other than the deployment's token endpoint answered "
                     "(a proxy's page, for instance)")


def token_refusal(status: int, raw: str, *, grant: str = "client_credentials",
                  secret: str = "") -> AuthError:
    """The authorization server's refusal of a token request, classified.

    ``status`` is its HTTP status, ``raw`` its body as text, ``grant`` the
    grant asked for, ``secret`` the client secret sent (only to say whether it
    carries whitespace around it: it is never written into the error). The
    error's ``cause`` and ``remedy`` follow RFC 6749's ``error`` field and
    Keycloak's ``error_description``; the message keeps the raw answer.

    Keycloak (the authorization server of a standard deployment) answers
    ``unauthorized_client`` "Invalid client or Invalid client credentials"
    for a wrong secret on an existing, enabled client; ``unauthorized_client``
    "Client not enabled to retrieve service account" for the right secret on
    a client whose service account is disabled; and ``invalid_client`` with
    the same "Invalid client ..." sentence for a client id it does not know
    and for a disabled client alike, whatever the secret. That last answer
    does not tell an absent client from a disabled one, so its remedy names
    both. Any other ``unauthorized_client`` is ``grant_not_allowed``, and an
    answer without an RFC 6749 ``error`` is ``unclassified`` (or
    ``authorization_server_error`` for a 5xx): no diagnosis is guessed.
    """
    try:
        body = json.loads(raw) if raw else None
    except ValueError:
        body = None
    fields = body if isinstance(body, dict) else {}
    error = fields.get("error") if isinstance(fields.get("error"), str) else None
    desc = fields.get("error_description") if isinstance(fields.get("error_description"), str) else None
    low = (desc or "").lower()
    padding = (" The secret given has a space or a line break around it: give the secret alone."
               if secret and secret != secret.strip() else "")
    if error == "unauthorized_client" and _KC_BAD_CLIENT in low:
        cause, summary = "wrong_secret", "the client exists and is enabled, but this secret was not accepted"
        remedy = ("Check that the secret is this client's and the current one (a rotation replaces it at "
                  "once), with no space or final line break; otherwise ask the operator for the current "
                  "secret." + padding)
    elif error == "unauthorized_client" and _KC_SERVICE_ACCOUNT in low:
        cause = "service_account_disabled"
        summary = "the client exists and the secret is right, but its service account is disabled"
        remedy = ("Ask the operator to enable the service account (client_credentials) of this client; "
                  "nothing on your side changes it.")
    elif error == "unauthorized_client":
        cause = "grant_not_allowed"
        summary = f"the client may not use the {grant} grant"
        remedy = ("This client is not configured for this grant: a customer's client uses client_credentials "
                  "with its secret. Check the client id; otherwise ask the operator how this client is "
                  "meant to sign in.")
    elif error == "invalid_client":
        cause = "unknown_or_disabled_client"
        summary = "the authorization server knows no enabled client with this id"
        remedy = ("Either no client with this id exists (a typing error in the client id, or onboarding not "
                  "finished), or the client is disabled: the answer is the same for both. Check the client id "
                  "your operator gave you; if it is right, ask the operator whether the client exists and is "
                  "enabled.")
    elif error == "invalid_grant":
        cause = "invalid_grant"
        summary = "the grant was refused (for a password grant: the user, the password or the account)"
        remedy = ("For the password grant, check the user name and the password, and that the account is "
                  "enabled and fully set up; a customer's tools use client_credentials instead.")
    elif error == "invalid_scope":
        cause, summary = "invalid_scope", "the scope asked for is not allowed for this client"
        remedy = "Ask for no scope, or one the operator configured for this client."
    elif error == "unsupported_grant_type":
        cause = "unsupported_grant_type"
        summary = f"the authorization server does not support the {grant} grant"
        remedy = "Check token_url: it must be the token endpoint of the deployment's realm."
    elif status >= 500:
        cause, summary = "authorization_server_error", "the authorization server failed"
        remedy = "Retry later; if it lasts, give the operator the time and this answer."
    elif status == 404:
        cause, summary = "unclassified", "no token endpoint at this address"
        remedy = ("Check token_url (by default the endpoint followed by "
                  "/auth/realms/occam/protocol/openid-connect/token) and the endpoint.")
    else:
        cause, summary = "unclassified", "an answer this SDK does not classify"
        remedy = "Give the operator the time and this answer: no diagnosis is guessed from it."
    return AuthError(
        f"the authorization server answered {status}: {raw or '(empty)'} - {summary}. {remedy}",
        cause=cause, remedy=remedy, http_status=status, oauth_error=error, oauth_description=desc,
    )


class OccamClient:
    """Drives an oCCAM control plane, from the tenant side.

    Depends only on the standard library: an SDK that imposes an HTTP client
    imposes its versions on every project that installs it.

    :param endpoint: base URL, e.g. ``https://occam-eu-west-gra.example.net``.
    :param client_secret: the OAuth client secret. Failing that, ``OCCAM_CLIENT_SECRET``.
    :param client_id: the OAuth client your operator created for you (its
        secret is ``client_secret``). Required unless ``access_token`` is
        given: there is no default, since a default client would be someone
        else's.
    :param token_url: by default the Keycloak of a standard deployment.
    :param access_token: a token already obtained (by a pipeline, for example).
        Used as is, never renewed: when it expires, the calls answer 401.
    :param username: with ``password``, use the OAuth **password** grant
        instead of ``client_credentials``, for a client that allows it. A
        deployment's clients do not: the public
        ``occam-dashboard`` signs a person in through the authorization code
        flow with PKCE and refuses this grant, and an operator's tools take
        the confidential ``occam-operator-cli`` with its secret
        (``client_id="occam-operator-cli", client_secret=...``), as the
        operator's own tools do. The secret sent
        with it, if any, is only the ``client_secret`` argument - never
        ``OCCAM_CLIENT_SECRET``, which belongs to another client. The token is
        renewed like a ``client_credentials`` one, by asking again.
    :param password: the password for ``username``.
    :param verify_tls: setting it to ``False`` is justified only in a test
        environment. A
        control plane whose certificate is not verified is a control plane
        whose answers cannot be believed - and this one writes the whitelist.
    :param ca_cert: the control plane's CA certificate, a PEM file, when it is
        not publicly trusted: every call - the token request
        included - is verified against that CA alone, rather than not at all.
        Not with ``verify_tls=False``, which verifies nothing.
    :param timeout: seconds each request may take (30 by default).
    :param retries: how many times a request is sent again (0 by default).
        Only an idempotent request (``GET``, ``HEAD``, ``PUT``, ``DELETE``)
        is retried, and only when no answer came (a connection refused,
        reset or timed out) or the answer was 502, 503 or 504; the waits
        double from half a second. A ``POST`` (a release, a revocation, an
        issuance) is never sent twice, but on the two answers below that say
        nothing was done. The token request is retried the same
        way: it changes nothing on the server. The one exception is a
        signature submitted through :meth:`submit_policy_signature_confirmed`
        or :meth:`submit_whitelist_signature_confirmed`: sent again at the
        same epoch only after the state read back shows it was not stored.
        The SDK's commands pass :data:`SIGNATURE_RETRIES` (7) unless told
        otherwise.

        Two answers say the service did nothing, and a ``POST`` is retried
        on them too, within ``retries``: a 503 whose ``error_code`` is
        ``OCCAM_ERR_016`` (the action's audit entry could not be stored, and
        the service performs no action without it) or ``OCCAM_ERR_011`` (the
        rate limiter could not decide, before any handler ran). Any other
        answer to a ``POST`` is raised at once.

        A ``DELETE`` sent again that answers 404, after an attempt whose
        answer was lost, is reported as done, and marked: every deletion
        method then returns a dict with ``answer_lost: True`` (each says
        which). It is an inference, never the service's word: the object is
        absent now, and the lost attempt may have deleted it or it may never
        have existed (a wrong id reads the same). An answer is lost when the
        request was sent whole and no answer was read (the connection
        closed or reset, a read that timed out), or when the answer was a
        504. An attempt that never left (a name not resolved, a connection
        refused or timed out, a TLS failure, a failure while sending) and a
        502 (a proxy that usually never reached the service) are not: a 404
        after them stays :class:`NotFound`, and so does a 404 after a 503,
        the service's own answer, even in the rare case where the deletion
        had been committed before it.
    :param rate_limited_waits: how many times a request refused 429 (rate
        limited) waits and is sent again (2 by default, 0 to 10), whatever
        its method: the limiter refuses before any handler runs, so nothing
        was done. Each wait is the answer's ``Retry-After`` (the service
        sends 60 s), at most 120 s, 60 s when it names none. Counted apart
        from ``retries``, and so honoured with ``retries=0``. A paged
        listing waits on the page refused and goes on from it: the rows
        already read are kept. With the waits spent, the 429 is raised
        (:class:`ApiError`, ``OCCAM_ERR_011``).
    :raises OccamConnectionError: (from the calls) when, retries spent, the
        server was not reached.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        client_secret: str | None = None,
        client_id: str | None = None,
        token_url: str | None = None,
        access_token: str | None = None,
        verify_tls: bool = True,
        username: str | None = None,
        password: str | None = None,
        ca_cert: str | os.PathLike[str] | None = None,
        timeout: float = _TIMEOUT,
        retries: int = 0,
        rate_limited_waits: int = 2,
    ) -> None:
        if not (isinstance(timeout, (int, float)) and timeout > 0):
            raise ValueError("timeout is a number of seconds above 0")
        if not (isinstance(retries, int) and 0 <= retries <= 10):
            raise ValueError("retries is an integer from 0 to 10")
        if not (isinstance(rate_limited_waits, int) and not isinstance(rate_limited_waits, bool)
                and 0 <= rate_limited_waits <= 10):
            raise ValueError("rate_limited_waits is an integer from 0 to 10")
        self._timeout = float(timeout)
        self._retries = retries
        self._rate_limited_waits = rate_limited_waits
        if (username is None) != (password is None):
            raise ValueError("the password grant needs both username and password")
        if not access_token and not client_id:
            raise ValueError("client_id is required: the OAuth client your operator gave you, with its "
                             "client_secret (or pass access_token, a token already obtained)")
        if ca_cert is not None and not verify_tls:
            raise ValueError("ca_cert verifies the control plane and verify_tls=False verifies nothing: "
                             "one or the other")
        if not isinstance(endpoint, str):
            raise ValueError("endpoint is the control plane's https URL")
        self.endpoint = endpoint.rstrip("/")
        # https only: every call carries the token. A loopback address is
        # admitted over http (a local test server: nothing leaves the host).
        _https.check_url(self.endpoint)
        self.client_id = client_id or ""
        self._user = (username, password) if username is not None else None
        if self._user:
            self.client_secret = client_secret or ""
        else:
            self.client_secret = client_secret or os.environ.get("OCCAM_CLIENT_SECRET", "")
        self.token_url = token_url or (
            self.endpoint + "/auth/realms/occam/protocol/openid-connect/token"
        )
        _https.check_url(self.token_url)
        self._ctx: ssl.SSLContext | None = None
        if not verify_tls:
            self._ctx = ssl.create_default_context()
            self._ctx.check_hostname = False
            self._ctx.verify_mode = ssl.CERT_NONE
        elif ca_cert is not None:
            self._ctx = ssl.create_default_context(cafile=os.fspath(ca_cert))
        # Whether the caller said the server need not be authenticated: the
        # one case in which the published firmware may come over http://.
        # Not `self._ctx is not None`, which a
        # `ca_cert` sets too.
        self._verify_tls = verify_tls
        self._static_token = access_token or ""
        self._token = ""
        self._expires = 0.0

    # ── authentication ──────────────────────────────────────────────────

    def _bearer(self) -> str:
        """Returns a valid token, renewing it one minute before expiry.

        The minute of margin is not cosmetic: a forty-second loop would start
        with a valid token and end with an expired one, and the failure would
        land on the last call - the one with nothing special about it.
        """
        if self._static_token:
            return self._static_token
        if self._token and time.time() + 60 < self._expires:
            return self._token
        if self._user:
            form = {
                "grant_type": "password",
                "client_id": self.client_id,
                "username": self._user[0],
                "password": self._user[1],
            }
            if self.client_secret:
                form["client_secret"] = self.client_secret
        else:
            if not self.client_secret:
                remedy = ("pass client_secret (your OAuth client's secret, as your operator handed it to you) "
                          "or set OCCAM_CLIENT_SECRET.")
                raise AuthError("no client secret: " + remedy, cause="no_secret", remedy=remedy)
            form = {
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            }
        body = urllib.parse.urlencode(form).encode()
        req = urllib.request.Request(  # noqa: S310
            self.token_url,
            data=body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        try:
            # Never redirected (the request carries the secret), bounded.
            # Retried as an idempotent request: a token request changes nothing.
            with self._open(req, idempotent=True) as resp:
                tok = json.loads(_https.read_bounded(resp, _https.MAX_PUBLIC_BYTES))
        except urllib.error.HTTPError as exc:
            # Classified (cause, remedy), the raw body kept in the message:
            # token_refusal says what Keycloak answers in each case.
            raise token_refusal(exc.code, _error_text(exc), grant=form["grant_type"],
                                secret=self.client_secret) from exc
        except OSError as exc:
            raise OccamConnectionError(0, f"the authorization server is unreachable: {exc}",
                                       method="POST", path=self.token_url) from exc
        except ValueError as exc:
            # A proxy's page, or anything but JSON, under a 200: an AuthError,
            # never a bare JSONDecodeError.
            raise AuthError(f"the authorization server's answer is not JSON: {exc}", cause="bad_answer",
                            remedy=_BAD_TOKEN_ANSWER, http_status=200) from exc
        token = tok.get("access_token") if isinstance(tok, dict) else None
        if not isinstance(token, str) or not token:
            raise AuthError("the authorization server answered without an access_token", cause="bad_answer",
                            remedy=_BAD_TOKEN_ANSWER, http_status=200)
        try:
            expires_in = float(tok.get("expires_in", 300))
        except (TypeError, ValueError) as exc:
            raise AuthError(f"the authorization server's expires_in is not a number: {exc}", cause="bad_answer",
                            remedy=_BAD_TOKEN_ANSWER, http_status=200) from exc
        self._token = token
        self._expires = time.time() + expires_in
        return self._token

    def authenticate(self) -> None:
        """Obtains a token now rather than at the first call.

        For a tool that is about to write: a wrong secret or password then
        fails before anything was read or computed, with :class:`AuthError`,
        instead of halfway through. Does nothing with ``access_token``, which
        is used as is.
        """
        self._bearer()

    # ── transport ───────────────────────────────────────────────────────

    def _call(
        self,
        method: str,
        path: str,
        payload: Any | None = None,
        *,
        query: Mapping[str, Any] | None = None,
        raw: bytes | None = None,
        gone_ok: bool = False,
    ) -> Any:
        body, _headers = self._send(method, path, payload, query=query, raw=raw, gone_ok=gone_ok)
        return _json_body(body, method, path)

    def _delete(self, path: str, *, done: dict[str, Any], query: Mapping[str, Any] | None = None) -> Any:
        """``DELETE path``, its answer parsed; ``done`` when a retry answered
        404 after an attempt whose answer was lost (the request sent and no
        answer read, or a 504): an inference, which ``done`` always marks
        with ``answer_lost: True`` so that no caller takes it for the
        service's answer. A 404 to the first attempt, after an attempt that
        never left or after any other answer stays :class:`NotFound`."""
        if not (isinstance(done, dict) and done.get("answer_lost") is True):
            raise ValueError("a deletion's inferred answer is a dict marked answer_lost: True")
        try:
            return self._call("DELETE", path, query=query, gone_ok=True)
        except _GoneAfterLostAnswer:
            return dict(done)

    def _send(
        self,
        method: str,
        path: str,
        payload: Any | None = None,
        *,
        query: Mapping[str, Any] | None = None,
        raw: bytes | None = None,
        limit: int = _https.MAX_API_BYTES,
        gone_ok: bool = False,
    ) -> tuple[bytes, Any]:
        """The request, and ``(body, headers)`` of a success, unparsed, at
        most ``limit`` bytes (:data:`occam._https.MAX_API_BYTES` by default).

        :meth:`_call` parses the body as JSON; :meth:`export_audit_csv`, the
        one route whose success is not JSON, reads it as is. A refusal is
        raised here, the same for both.
        """
        if query:
            q = {k: v for k, v in query.items() if v is not None}
            if q:
                path += "?" + urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
        headers = {"Authorization": "Bearer " + self._bearer()}
        if raw is not None:
            data: bytes | None = raw
            headers["Content-Type"] = "application/octet-stream"
        elif payload is not None:
            data = json.dumps(payload).encode()
            headers["Content-Type"] = "application/json"
        else:
            data = None

        req = urllib.request.Request(self.endpoint + path, data=data, headers=headers, method=method)  # noqa: S310
        try:
            # Never redirected: the request carries the token.
            with self._open(req, idempotent=method in _IDEMPOTENT, gone_ok=gone_ok) as resp:
                return _https.read_bounded(resp, limit), resp.headers
        except urllib.error.HTTPError as exc:
            raise self._api_error(exc, method, path) from exc
        except _https.TooLarge as exc:
            raise ApiError(0, str(exc), method=method, path=path) from exc
        except OSError as exc:
            raise OccamConnectionError(0, f"the control plane is unreachable: {exc}", method=method,
                                       path=path) from exc

    def _open(self, req: urllib.request.Request, *, idempotent: bool, follow_redirects: bool = False,
              gone_ok: bool = False) -> Any:
        """``req`` opened under :mod:`occam._https`'s rules. Raises what the
        last attempt raised.

        Sent again as the constructor's ``retries`` says: an idempotent
        request on no answer or a 502, 503 or 504; any request on a 503 whose
        ``error_code`` says nothing was done (:data:`_NOTHING_DONE_CODES`).
        And, counted apart, as ``rate_limited_waits`` says: any request
        refused 429, after the answer's ``Retry-After``. With ``gone_ok``
        (:meth:`_delete`'s alone), a 404 after an attempt whose answer was
        lost raises :class:`_GoneAfterLostAnswer`.

        "Lost" is read from where the failure came. ``urllib`` wraps what
        fails while connecting or sending (name resolution, the connection,
        the TLS handshake, the write) in ``URLError`` and lets what fails
        while reading the answer through as it is: only the second kind
        says the request was sent whole. A 504 counts too (the gateway gave
        up waiting); a 502 does not (it is what an ingress answers when it
        reached no backend)."""
        retries_left = self._retries
        waits_left = self._rate_limited_waits
        attempt = 0  # the retries spent, for the doubling wait
        may_have_acted = False  # an earlier attempt was sent whole and got no answer, or a 504
        while True:
            try:
                return _https.open_request(req, timeout=self._timeout, context=self._ctx,
                                           follow_redirects=follow_redirects)
            except urllib.error.HTTPError as exc:
                if exc.code == 429 and waits_left > 0:
                    waits_left -= 1
                    wait = _retry_after(exc)
                    exc.close()
                    _sleep(wait)
                    continue
                if exc.code == 404 and gone_ok and may_have_acted:
                    exc.close()
                    raise _GoneAfterLostAnswer() from exc
                if exc.code not in _RETRIED_STATUSES or retries_left == 0:
                    raise
                if not idempotent:
                    # A POST: sent again only when the answer says nothing
                    # was done. The body is read here, then handed back
                    # whole in the error raised.
                    body = exc.read(_https.MAX_PUBLIC_BYTES)
                    if exc.code != 503 or _error_code_of(body) not in _NOTHING_DONE_CODES:
                        raise urllib.error.HTTPError(exc.url, exc.code, exc.msg, exc.headers,
                                                     io.BytesIO(body)) from exc
                elif exc.code == 504:
                    may_have_acted = True
                exc.close()
            except _https.TooLarge:
                raise
            except OSError as exc:
                # A redirect refused by the transport is a decision, not an outage.
                if not idempotent or retries_left == 0 or (
                        isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, str)):
                    raise
                # Not a URLError: raised while the answer was read, so the
                # request was sent whole.
                may_have_acted = may_have_acted or not isinstance(exc, urllib.error.URLError)
            except ValueError:
                raise
            retries_left -= 1
            _sleep(_RETRY_BASE_SECS * (2 ** attempt))
            attempt += 1

    @staticmethod
    def _api_error(exc: urllib.error.HTTPError, method: str, path: str) -> ApiError:
        """The service's refusal as an :class:`ApiError` (:class:`NotFound` for a 404).

        One mapping for :meth:`_send` and :meth:`open_revocation_stream`: the
        message, the code and the request id read from the error body the
        service writes, the raw body when a proxy answered instead.
        """
        body = _error_body(exc)
        detail: dict[str, Any] = {}
        try:
            parsed = json.loads(body)
            detail = parsed if isinstance(parsed, dict) else {}
        except Exception:  # noqa: BLE001 - a non-JSON body is what a proxy sends
            detail = {}
        message = detail.get("message") or body.decode(errors="replace").strip() or exc.reason
        cls = NotFound if exc.code == 404 else ApiError
        return cls(
            exc.code,
            message,
            error_code=detail.get("error_code"),
            request_id=detail.get("request_id"),
            method=method,
            path=path,
        )

    @staticmethod
    def _data(resp: Any, method: str, path: str) -> list[dict[str, Any]]:
        """The ``data`` array of a list, or an error - never a default ``[]``."""
        if not isinstance(resp, dict) or not isinstance(resp.get("data"), list):
            raise ApiError(0, "list response without a `data` array", method=method, path=path)
        return resp["data"]

    def _list(self, path: str, query: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        return self._data(self._call("GET", path, query=query), "GET", path)

    def _paged(self, path: str, query: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        """Every page of a paginated list (``data``, ``total``, ``offset``, ``limit``).

        The handlers cap ``limit`` and default it below the whole list: a
        single request would silently return the first page. An answer
        without ``offset`` is a service that does not page this list (an
        older one): its one answer is the whole of what it gives, and asking
        again would repeat it.
        """
        out: list[dict[str, Any]] = []
        offset = 0
        while True:
            q = dict(query or {})
            q.update({"offset": offset, "limit": _PAGE})
            resp = self._call("GET", path, query=q)
            page = self._data(resp, "GET", path)
            out.extend(page)
            if "offset" not in resp:
                return out
            total = resp.get("total")
            offset += len(page)
            if not page or len(page) < _PAGE or (isinstance(total, int) and offset >= total):
                return out

    # ── tenants ─────────────────────────────────────────────────────────

    def list_tenants(self, *, include_deleted: bool = False) -> list[dict[str, Any]]:
        """The visible tenants: all of them for an administrator, one's own otherwise.

        ``include_deleted=True`` also lists an administrator the tenants
        marked deleted, each with its ``deleted_at`` (an older service
        ignores it).
        """
        return self._list("/api/v1/tenants", {"include_deleted": "true"} if include_deleted else None)

    def restore_tenant(self, tenant_id: str) -> dict[str, Any]:
        """Puts a tenant marked deleted back in service - ``POST
        /tenants/{id}/restore``. **Administrator only**.

        Refused 409 when the tenant is not deleted, or when OKMS no longer
        holds one of its keys (the answer names it): a tenant is never put
        back on new keys. Audited first (``tenant.restored``; 503
        ``OCCAM_ERR_016`` and nothing changes without it). Returns ``id``,
        ``name``, ``status`` (``active``) and ``not_restored``, which says
        what does not come back: its enclaves stay revoked, and the secrets,
        policies, measurements and OAuth client a purge deleted are not
        restored (the operator's onboarding of the tenant recreates the
        client).
        """
        return self._call("POST", f"/api/v1/tenants/{tenant_id}/restore")

    def tenant_inventory(self, tenant_id: str) -> dict[str, Any]:
        """What a tenant holds, by kind - ``GET /tenants/{id}/inventory``.
        **Administrator only**. Read only.

        Returns ``tenant`` (``id``, ``name``, ``status``, ``purge_mode``),
        ``kinds`` (each ``kind``, ``count``, at most 50 ``items`` named with
        a ``detail``, ``truncated``, ``fate`` - what a purge does to it - and
        ``error``: a kind this replica could not read, Keycloak's on a
        decision-plane guest, has ``count`` ``None`` and says why, never an
        empty list), ``recent_enclaves``, ``recent_window_secs`` and
        ``refusals`` (per mode, the refusal a purge would meet, or ``None``).
        """
        return self._call("GET", f"/api/v1/tenants/{tenant_id}/inventory")

    def purge_tenant(
        self,
        tenant_id: str,
        mode: str,
        confirm_name: str,
        *,
        force_recent: bool = False,
        acknowledge_keys_lost: bool = False,
    ) -> dict[str, Any]:
        """Starts (or resumes) a purge of a tenant - ``POST
        /tenants/{id}/purge``. **Administrator only**, irreversible.

        ``mode`` is ``archive`` (everything revoked, deleted, retired or
        destroyed, its OKMS keys and Keycloak identities included, its rows
        and its audit trail kept, readable by an administrator) or
        ``delete`` (the same, then its rows deleted but its audit log).
        ``confirm_name`` must be the tenant's name, typed exactly.
        ``force_recent`` purges a tenant one of whose enclaves attested in
        the last hour. ``acknowledge_keys_lost`` (``delete`` only) purges a
        tenant whose OKMS keys are gone: its audit trail, which nothing can
        open, is deleted instead of archived, once OKMS confirms every key
        absent (400 with ``archive``, 409 against a running job started
        otherwise). Returns the job (``id``, ``mode``, ``state``,
        ``step``, ``steps``, ``last_error``, ...): the purge runs in the
        background, read it with :meth:`tenant_purge_status`. Refused 409
        (the system, deployment or demo tenant, purged already, another mode
        running, an enclave in use), 400 for a name that does not match;
        audited first (``tenant.purge_requested``; 503 ``OCCAM_ERR_016``).
        """
        if mode not in ("archive", "delete"):
            raise ValueError(f"mode must be 'archive' or 'delete', not {mode!r}")
        if acknowledge_keys_lost and mode != "delete":
            raise ValueError("acknowledge_keys_lost is accepted with mode 'delete' only")
        body = {"mode": mode, "confirm_name": confirm_name, "force_recent": bool(force_recent)}
        if acknowledge_keys_lost:
            body["acknowledge_keys_lost"] = True
        return self._call("POST", f"/api/v1/tenants/{tenant_id}/purge", body)

    def tenant_purge_status(self, tenant_id: str) -> dict[str, Any]:
        """The tenant's newest purge job - ``GET /tenants/{id}/purge``.
        **Administrator only.** Raises :class:`NotFound` when no purge was
        asked. ``state`` is ``running``, ``failed`` (``last_error`` says why;
        :meth:`purge_tenant` again resumes it) or ``done``.
        """
        return self._call("GET", f"/api/v1/tenants/{tenant_id}/purge")

    def wait_for_tenant_purge(
        self, tenant_id: str, *, timeout: float = 1800.0, interval: float = 5.0
    ) -> dict[str, Any]:
        """Reads :meth:`tenant_purge_status` until the job is ``done`` or
        ``failed`` and returns it. Raises :class:`TimeoutError` when it is
        still running after ``timeout`` seconds (it goes on in the service).
        """
        deadline = time.monotonic() + timeout
        while True:
            job = self.tenant_purge_status(tenant_id)
            if job.get("state") in ("done", "failed"):
                return job
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    f"the purge of tenant {tenant_id} is still running at step {job.get('step')!r}"
                )
            time.sleep(interval)

    def api_client_status(self, tenant_id: str) -> dict[str, Any]:
        """A tenant's API access - ``GET /api-clients/{id}``. **Administrator
        only**. Never a secret.

        Returns ``client_id`` (the client :meth:`create_api_client` would
        make, ``occam-<tenant name>``, ``None`` when the name gives none),
        ``client_id_taken`` (a client of that id exists that is not this
        tenant's), ``exists`` and ``clients`` (each ``client_id``,
        ``made_by`` - ``api-gw``, or the operator's onboarding tool -,
        ``enabled`` and ``secret_created_at``). Served by the control
        plane's api-gw pods only: a replica without their Keycloak
        credential answers 503.
        """
        return self._call("GET", f"/api/v1/api-clients/{tenant_id}")

    def create_api_client(self, tenant_id: str) -> dict[str, Any]:
        """Creates a tenant's OAuth client - ``POST /api-clients/{id}``.
        **Administrator only**.

        A confidential client (``client_credentials`` only), bound to the
        tenant and proved before it is answered: its token carries the
        tenant, the audience ``occam-api`` and no administrator role, and
        lists that tenant alone (a client failing it is deleted again, 503).
        Returns ``client_id``, ``client_secret`` - in this answer only,
        never readable again - and ``onboarding``, the document to hand over
        (``endpoint``, ``token_url``, ``tenant_id``, ``client_id``, ...; no
        secret). Refused 409 when the tenant has a client already (use
        :meth:`rotate_api_client_secret`), when its name gives no client id,
        or when a client of that id is not the tenant's. Audited first
        (``tenant.api_client_created``; 503 ``OCCAM_ERR_016``).
        """
        return self._call("POST", f"/api/v1/api-clients/{tenant_id}")

    def rotate_api_client_secret(self, tenant_id: str) -> dict[str, Any]:
        """A new secret for a tenant's OAuth client - ``POST
        /api-clients/{id}/secret``. **Administrator only**.

        The previous secret stops working at once. Returns ``client_id``,
        the new ``client_secret`` (in this answer only) and ``onboarding``.
        Raises :class:`NotFound` when the tenant has no client; refused 409
        when it has several. Audited first
        (``tenant.api_client_secret_rotated``).
        """
        return self._call("POST", f"/api/v1/api-clients/{tenant_id}/secret")

    def cleanup_plan(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """What nothing uses, per tenant - ``GET /cleanup``. Read only.

        One entry per tenant (an administrator's fleet, or ``tenant_id``):
        ``signs_whitelist``, ``signs_policies``, ``unused_measurements``
        (no enclave, not revoked, whose newest passing result names it, stale
        ones counted), ``unread_enclaves`` (enclaves, not revoked, of unknown
        measurement: while above 0 nothing a measurement decides is proposed),
        ``orphan_policies`` (in force, none of their measurements used, no
        enclave attached; the ``secrets`` they hold named),
        ``orphan_secrets`` (their policy retired, or none of its measurements
        whitelisted or used and no enclave attached; ``reason``,
        ``is_share``, ``image_id``) and ``undecided_policies`` (measurements
        unreadable or empty: nothing proposed). The operator's cleaning tool
        and the dashboard act on it through the audited routes.
        """
        return self._list("/api/v1/cleanup", {"tenant_id": tenant_id})

    def create_tenant(self, name: str, region: str | None = None) -> dict[str, Any]:
        """Creates a tenant and provisions its OKMS keys. **Administrator only** (403 otherwise).

        ``region`` is an OKMS region name (``eu-west-gra``); when absent, it is
        the region of this control plane - never a default literal.

        Check ``keys_complete``: ``False`` means the tenant exists and some of
        its OKMS keys (``keys_failed``) were not created, so nothing can be
        sealed for it until :meth:`provision_tenant_keys` has created them.
        """
        body: dict[str, Any] = {"name": name}
        if region:
            body["region"] = region
        return self._call("POST", "/api/v1/tenants", body)

    def provision_tenant_keys(self, tenant_id: str) -> dict[str, Any]:
        """Creates the tenant's OKMS keys that are missing - ``POST
        /tenants/{id}/provision-keys``. An administrator, or the tenant's own
        client for its own tenant (403 for another); 404 for a tenant that
        does not exist or is deleted.

        The repair of a tenant whose ``keys_complete`` is ``False``: the four
        keys (``PKI CA``, encryption, audit HMAC, whitelist MAC) are each
        created if OKMS does not hold them. Audited first (503
        ``OCCAM_ERR_016`` without the entry, nothing created; retried within
        ``retries`` as nothing was done). Answers 200 ``{tenant_id, keys,
        pki_ca, encryption, audit_hmac}``, ``keys`` one ``{key, status}`` per
        key, ``status`` ``created``, ``already_exists`` or ``error``: **a 200
        does not say every key exists**; check that none is ``error``
        (:meth:`kms_keys_failed` reads it) and call again for those.
        """
        return self._call("POST", f"/api/v1/tenants/{urllib.parse.quote(str(tenant_id), safe='')}/provision-keys")

    @staticmethod
    def kms_keys_failed(provisioned: Mapping[str, Any]) -> list[str]:
        """The keys :meth:`provision_tenant_keys`' answer reports not
        created (``status`` ``error``), by name; ``[]`` when every key exists.
        An answer without its ``keys`` list raises :class:`ApiError`."""
        keys = provisioned.get("keys") if isinstance(provisioned, Mapping) else None
        if not isinstance(keys, list):
            raise ApiError(0, "the provisioning answer carries no `keys` list", method="POST",
                           path="/api/v1/tenants/{id}/provision-keys")
        return [str(k.get("key")) for k in keys if not isinstance(k, dict) or k.get("status") == "error"]

    def list_kms_keys(self) -> list[dict[str, Any]]:
        """The OKMS keys the service's registry names - ``GET /kms/keys``: a
        tenant's client sees its tenant's keys and the region's shared ones,
        an administrator every key. Each: ``id`` (the OKMS id, else the
        registry's), ``name``, ``key_type`` (``signing``, ``encryption``,
        ``wrapping`` or ``sealing``), ``algorithm``, ``scope`` (``region`` or
        ``tenant``), ``tenant_id`` and ``tenant_name`` (tenant keys only),
        ``region``, ``status``, ``created_at``, and ``usage_count``,
        ``version`` that the service does not track (0 and 1). Read from the
        registry, not asked of OKMS: a key the registry names may be missing
        from OKMS (:meth:`provision_tenant_keys` creates a tenant's).

        No method rotates or destroys a key: the service refuses every
        in-place rotation (409, each key being pinned somewhere OKMS does not
        see; a tenant's CA is rotated by ``POST /pki/rotate``), and the
        destruction of a key is an administrator's, irreversible act this
        SDK does not offer.
        """
        rows = self._call("GET", "/api/v1/kms/keys")
        if not isinstance(rows, list):
            raise ApiError(0, "the key list is not a list", method="GET", path="/api/v1/kms/keys")
        return rows

    def get_kms_info(self) -> dict[str, Any]:
        """The service's OKMS region, and its endpoint when configured -
        ``GET /kms/info``: ``{region, endpoint_url?}``."""
        return self._call("GET", "/api/v1/kms/info")

    def get_tenant(self, tenant_id: str) -> dict[str, Any]:
        """One tenant. Raises :class:`NotFound` if it does not exist."""
        return self._call("GET", f"/api/v1/tenants/{tenant_id}")

    def delete_tenant(self, tenant_id: str) -> dict[str, Any]:
        """Deletes a tenant. **Administrator only.**

        Its OKMS keys **remain**: erasing its encryption key would make
        unreadable everything it ever sealed. They are deleted one by one,
        deliberately.

        With ``retries``, a retry that meets 404 after an attempt whose answer
        was lost (the request sent and no answer read, or a 504) is reported
        as done: an inference (absent now; that attempt may have deleted it,
        or it was never there), not the service's answer. It then returns
        ``{"status": "deleted", "answer_lost": True}`` with the four counts
        ``None`` (the answer that carried them was lost: list the tenant's
        enclaves and credentials to see them revoked).
        """
        return self._delete(f"/api/v1/tenants/{tenant_id}", done={
            "status": "deleted", "enclaves_revoked": None, "enclaves_not_revoked": None,
            "enrolment_credentials_revoked": None, "enrolment_credentials_not_revoked": None,
            "answer_lost": True})

    def hardening_report(self, tenant_id: str) -> dict[str, Any]:
        """Which anti-host properties are in force for a tenant - ``GET /api/v1/tenants/{id}/hardening``.

        The tenant itself (its ``tenant_id`` claim), or an administrator for
        any tenant; 403 otherwise, :class:`NotFound` for no such tenant, 503
        when a read failed. Read-only, not audited.

        Returns ``tenant_id``, ``hardened`` (true only when the five sections
        are ``on``), ``missing`` (the names of those that are not, in the
        order below), and the five sections:

        - ``signed_whitelist`` - ``key_registered``, ``required``,
          ``signature_matches_current_set``, ``on`` (all three);
        - ``signed_policy_set`` - ``state`` (``verified``, ``no_key``,
          ``not_signed``, ``invalid``, ``unreadable``), ``epoch`` (or
          ``None``), ``on`` (``state == "verified"``). ``invalid`` is a
          signature that does not verify over the rows, or an epoch in
          force below the floor recorded
          for the tenant: an older signed set put back;
        - ``split_secrets`` - ``whole``, ``shares``,
          ``policies_not_requiring_split``, ``on`` (no whole secret and no
          policy in force that would accept one: a retired policy is not
          counted);
        - ``result_signer`` - ``mode`` (``tee`` or ``okms``), ``on``
          (``tee``; a property of the deployment, not of the tenant);
        - ``enrolment_credentials`` - ``required`` (an
          enrolment needs the tenant's credential: its setting, or the
          cutover of 2026-12-01), ``legacy_certificates_7d`` (certificates
          issued without one in seven days), ``expiring_in_use`` (credentials
          used in seven days that expire within fourteen), ``on``
          (``required`` and no legacy certificate).

        And ``transparency``, NOT counted
        in ``hardened`` nor in ``missing``: ``secrets_readable_by_operator``
        (the tenant's secrets stored whole, which the operator can read),
        ``decision_plane_bundle`` (``measurements`` in service, ``recorded``
        when every one has a launch bundle recorded, ``urls``),
        ``not_checked`` (a signed release statement: the service records
        none, so it cannot know), ``on`` and ``missing``. An older service
        answers without it.

        **Not evidence.** It is the service's reading of its own database: an
        operator who can widen a whitelist can also answer ``true`` here. It
        exists so that a tenant who has not turned the properties on finds
        out; what a Relying Party verifies is the signed whitelist, the
        ``policy`` claim (:func:`occam.verify.require_signed_policy`) and the
        signer evidence (:mod:`occam.signer_evidence`).
        """
        path = f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/hardening"
        resp = self._call("GET", path)
        if not isinstance(resp, dict) or not isinstance(resp.get("hardened"), bool):
            raise ApiError(0, "hardening report without a boolean `hardened`", method="GET", path=path)
        return resp

    # ── the decision plane's launch bundle ──────────────────────────────

    def _call_public(self, method: str, path: str, *, query: Mapping[str, Any] | None = None) -> Any:
        """A public route, sent WITHOUT the bearer token; refusals as :meth:`_send`'s."""
        if query:
            q = {k: v for k, v in query.items() if v is not None}
            if q:
                path += "?" + urllib.parse.urlencode(q, quote_via=urllib.parse.quote)
        req = urllib.request.Request(self.endpoint + path, method=method)  # noqa: S310
        try:
            with self._open(req, idempotent=method in _IDEMPOTENT, follow_redirects=True) as resp:
                body = _https.read_bounded(resp, _https.MAX_API_BYTES)
        except urllib.error.HTTPError as exc:
            raise self._api_error(exc, method, path) from exc
        except _https.TooLarge as exc:
            raise ApiError(0, str(exc), method=method, path=path) from exc
        except OSError as exc:
            raise OccamConnectionError(0, f"the control plane is unreachable: {exc}", method=method,
                                       path=path) from exc
        return _json_body(body, method, path)

    def get_decision_plane_bundle(self, measurement: str | None = None) -> dict[str, Any]:
        """Where a decision plane's launch bundle is - ``GET /.well-known/decision-plane-bundle``.

        Public, no credential (none is sent). Without ``measurement``, the
        decision plane in service. Returns ``measurement``, ``url``,
        ``manifest``, ``manifest_sha256``, ``commit``, ``recorded_at``,
        ``in_service``; :class:`NotFound` when none is recorded. The record is
        the operator's word for where the bytes are:
        :func:`occam.dp_bundle.fetch` and :func:`occam.dp_bundle.verify`
        recompute the measurement YOU pin from them.
        """
        from . import dp_bundle as _db

        query = {"measurement": measurement} if measurement else None
        resp = self._call_public("GET", _db.WELL_KNOWN, query=query)
        if not isinstance(resp, dict) or not isinstance(resp.get("measurement"), str):
            raise ApiError(0, "a decision-plane bundle record without a measurement", method="GET",
                           path=_db.WELL_KNOWN)
        return resp

    def list_decision_plane_bundles(self) -> list[dict[str, Any]]:
        """Every recorded bundle, newest first - ``GET /api/v1/decision-plane/bundles``.
        **Administrators only.**"""
        resp = self._call("GET", "/api/v1/decision-plane/bundles")
        if not isinstance(resp, dict) or not isinstance(resp.get("data"), list):
            raise ApiError(0, "a bundle listing without `data`", method="GET",
                           path="/api/v1/decision-plane/bundles")
        return resp["data"]

    def record_decision_plane_bundle(self, bundle_dir: str | os.PathLike[str], url: str) -> dict[str, Any]:
        """Record a published bundle - ``PUT /api/v1/decision-plane/bundles/{measurement}``.
        **Administrators only.**

        ``bundle_dir`` is the bundle as ``occam.dp_bundle.make`` wrote it (its
        ``manifest.json`` is sent as it is on disk), ``url`` where it is
        published (https, exactly ``<prefix>/<measurement>/`` under the
        deployment's bundle bucket: the service refuses any
        other host or path with a 400, and records nothing when no bucket is
        configured). Audited first
        (``decision_plane.bundle_recorded``; 503 ``OCCAM_ERR_016`` and
        nothing stored without the entry). Returns ``{bundle, created}``: the
        same manifest at the same URL again is ``created: false``, anything
        else under the same measurement a 409. The operator's publication of
        the bundle calls it after its read-back.
        """
        import pathlib as _pl

        from . import dp_bundle as _db

        measurement, body = _db.record_body(_pl.Path(bundle_dir), url)
        path = f"/api/v1/decision-plane/bundles/{measurement}"
        resp = self._call("PUT", path, body)
        bundle = resp.get("bundle") if isinstance(resp, dict) else None
        if not isinstance(bundle, dict) or bundle.get("measurement") != measurement \
                or not isinstance(resp.get("created"), bool):
            raise ApiError(0, f"the record's answer does not name {measurement}: {resp!r}"[:600],
                           method="PUT", path=path)
        return resp

    def supersede_decision_plane_bundle(self, bundle_dir: str | os.PathLike[str], url: str,
                                        reason: str) -> dict[str, Any]:
        """Supersede the record of a measurement by another publication -
        ``POST /api/v1/decision-plane/bundles/{measurement}/supersede``.
        **Administrators only.**

        A record is written once; one written wrong (another bucket, a
        manifest published again) is superseded, never rewritten: the service
        appends the new one, every route then answers it with its time in
        ``superseded_at``, and the first stays in the database. ``reason`` is
        one line, 1 to 512 characters, kept in the row and in the
        ``decision_plane.bundle_superseded`` entry written first. 404 when
        nothing is recorded, 409 when the record in force already names this
        manifest at this URL. Returns ``{bundle}``, the record now in force.
        """
        import pathlib as _pl

        from . import dp_bundle as _db

        if not reason or len(reason) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in reason):
            raise ValueError("reason: one line of 1 to 512 characters")
        measurement, body = _db.record_body(_pl.Path(bundle_dir), url)
        body["reason"] = reason
        path = f"/api/v1/decision-plane/bundles/{measurement}/supersede"
        resp = self._call("POST", path, body)
        bundle = resp.get("bundle") if isinstance(resp, dict) else None
        if not isinstance(bundle, dict) or bundle.get("measurement") != measurement \
                or not bundle.get("superseded_at"):
            raise ApiError(0, f"the supersession's answer does not name {measurement} superseded: {resp!r}"[:600],
                           method="POST", path=path)
        return resp

    # ── a policy's key mode ─────────────────────────────────────────────

    def get_policy_key_mode(self, policy_id: str) -> dict[str, Any]:
        """The key mode a policy's image was registered under -
        ``GET /api/v1/policies/{id}/key-mode``: ``key_mode`` (``whole``,
        ``split``, ``customer`` or ``None`` when nothing was declared),
        ``declared_at``, ``declared_not_attested``. Declared by the tenant's
        tool, never attested."""
        path = f"/api/v1/policies/{urllib.parse.quote(policy_id, safe='')}/key-mode"
        return self._call("GET", path)

    def declare_policy_key_mode(self, policy_id: str, key_mode: str) -> dict[str, Any]:
        """Declare it, once - ``PUT /api/v1/policies/{id}/key-mode``.

        ``occam-image register`` calls it for ``image-<id>``. Declared, not
        attested; what the service enforces from it narrows: a policy
        declared ``customer`` takes no secret (409 on ``put_secret``), and is
        declared so only while it holds none. The same mode again is
        ``created: false``; another one 409. Audited first
        (``policy.key_mode_declared``).

        ``okms`` is sent as the SDK knows it; a service that does
        not know that mode yet answers 400, which ``occam-image register``
        says and passes.
        """
        from .image import IMAGE_KEY_MODES

        if key_mode not in IMAGE_KEY_MODES:
            raise ValueError(f"key_mode {key_mode!r}: one of {', '.join(IMAGE_KEY_MODES)}")
        path = f"/api/v1/policies/{urllib.parse.quote(policy_id, safe='')}/key-mode"
        return self._call("PUT", path, {"key_mode": key_mode})

    def supersede_policy_key_mode(self, policy_id: str, key_mode: str, reason: str) -> dict[str, Any]:
        """Replace the key mode in force of a policy by another -
        ``POST /api/v1/policies/{id}/key-mode/supersede``.

        A declaration is written once, and any principal of the tenant may
        make it: one written wrong (a ``customer`` that leaves the image's
        policy refusing every secret) is superseded, never rewritten. The
        service appends the new mode, answers it with its time in
        ``superseded_at``, and keeps every earlier one. Refused (409) while
        the policy holds a secret, over a retired policy, or when the mode is
        already the one in force; 404 when nothing is declared. ``reason`` is
        one line of 1 to 512 characters, kept in the row and in the
        ``policy.key_mode_superseded`` entry written first. Declared, not
        attested, like the declaration.
        """
        from .image import IMAGE_KEY_MODES

        if key_mode not in IMAGE_KEY_MODES:
            raise ValueError(f"key_mode {key_mode!r}: one of {', '.join(IMAGE_KEY_MODES)}")
        if not reason or len(reason) > 512 or any(ord(c) < 32 or 127 <= ord(c) < 160 for c in reason):
            raise ValueError("reason: one line of 1 to 512 characters")
        path = f"/api/v1/policies/{urllib.parse.quote(policy_id, safe='')}/key-mode/supersede"
        resp = self._call("POST", path, {"key_mode": key_mode, "reason": reason})
        if not isinstance(resp, dict) or resp.get("key_mode") != key_mode or not resp.get("superseded_at"):
            raise ApiError(0, f"the supersession's answer does not name {key_mode} in force: {resp!r}"[:600],
                           method="POST", path=path)
        return resp

    # ── what a policy's image is ────────────────────────────────────────

    def get_policy_image_kind(self, policy_id: str) -> dict[str, Any]:
        """What a policy's image was declared to be -
        ``GET /api/v1/policies/{id}/image-kind``: ``kind`` (``k8s_node``, or
        ``None`` when nothing was declared), ``declared_at``,
        ``declared_not_attested``. Declared by the tenant's tool, never
        attested."""
        path = f"/api/v1/policies/{urllib.parse.quote(policy_id, safe='')}/image-kind"
        return self._call("GET", path)

    def declare_policy_image_kind(self, policy_id: str, kind: str = "k8s_node") -> dict[str, Any]:
        """Declare it, once - ``PUT /api/v1/policies/{id}/image-kind``.

        ``occam-k8s register`` calls it for a pool's image policy
        ``image-<id>``, whatever its key mode, and ``occam-k8s
        declare-kubernetes`` for a pool registered before: an enclave of the
        image is then listed with the role ``k8s_node`` even when the tenant
        stores no join secret (the customer key mode stores none). Declared,
        not attested; nothing is decided on it. Only a policy named
        ``image-<12 hex>`` takes one (400 otherwise); the same kind again is
        ``created: false``, another one 409, a retired policy 409. Audited
        first (``policy.image_kind_declared``).
        """
        if kind not in IMAGE_KINDS:
            raise ValueError(f"kind {kind!r}: one of {', '.join(IMAGE_KINDS)}")
        path = f"/api/v1/policies/{urllib.parse.quote(policy_id, safe='')}/image-kind"
        return self._call("PUT", path, {"kind": kind})

    # ── measurement whitelist ───────────────────────────────────────────

    def list_measurements(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """The whitelist: ``tenant_id``, ``mrenclave`` (hex), ``created_at``, ``source``, ``source_ref``,
        ``root_hash`` and ``enclaves_using`` - enclaves, not revoked, whose last attestation passed with it.
        An absent ``enclaves_using`` means the service did not establish it (or predates it), not 0.

        ``stale_enclaves``: those counted in ``enclaves_using`` whose status is
        ``stale`` - ``id``, ``node_id``, ``last_attestation`` - present exactly when ``enclaves_using``
        is. Each is a node switched off, whose next boot needs the measurement, or one superseded by a
        rebuild; the service cannot tell which. Revoke the dead ones (:meth:`revoke_enclave`) before
        withdrawing the value; ``examples/withdraw_measurement.py --revoke-stale`` does it.

        ``root_hash`` is the dm-verity root hash the measured command line names, lowercase hex, set
        only by :meth:`compute_measurement` with ``root_hash=``; ``None`` when none was established
        (and absent from an older service). A policy with ``require_measured_root``
        passes only measurements that carry one."""
        return self._list("/api/v1/enclaves/mrenclaves", {"tenant_id": tenant_id})

    def add_measurement(
        self, tenant_id: str | None, mrenclave: str, *, source: str | None = None, source_ref: str | None = None
    ) -> dict[str, Any]:
        """Adds a value supplied by the caller - 201.

        ``mrenclave`` is the whole measurement: 96 hexadecimal characters (48
        bytes) for a SEV-SNP ``MEASUREMENT`` or a TDX TD measurement
        (:mod:`occam.tdx_measurement`: MRTD and RTMR0-2 in one digest; the
        MRTD alone for an older service), 64 (32 bytes)
        for a 32-byte value (today a GPU measurement). Any other length is refused here, and a
        truncated SEV-SNP value (a 64-character prefix) matches nothing. ``source`` defaults to ``observed`` on the
        service side; prefer :meth:`compute_measurement`, which writes
        ``build`` on its own authority.

        **This is only half of the write.** If the tenant has a signing key,
        the list is accepted only if its signature covers it: re-sign with
        :func:`occam.tenant_signing.sign_whitelist` then
        :meth:`submit_whitelist_signature`. Otherwise, a refused enrolment -
        which is the system working.
        """
        body: dict[str, Any] = {"mrenclave": measurement_hex(mrenclave, "mrenclave")}
        if tenant_id:
            body["tenant_id"] = tenant_id
        if source:
            body["source"] = source
        if source_ref:
            body["source_ref"] = source_ref
        return self._call("POST", "/api/v1/enclaves/mrenclaves", body)

    def compute_measurement(
        self,
        firmware: bytes | str | os.PathLike[str],
        *,
        tee_type: str = "SEV_SNP",
        vcpus: int | None = None,
        vcpu_type: str | None = None,
        kernel: bytes | str | os.PathLike[str] | None = None,
        initrd: bytes | str | os.PathLike[str] | None = None,
        cmdline: str | None = None,
        kernel_sha256: str | None = None,
        initrd_sha256: str | None = None,
        sev_features: int | None = None,
        tenant_id: str | None = None,
        root_hash: str | None = None,
        memory: str | None = None,
        acpi_dir: str | os.PathLike[str] | None = None,
        image: str | os.PathLike[str] | dict[str, Any] | None = None,
        vcpu_sig: int | None = None,
        vmm: str | None = None,
    ) -> dict[str, Any]:
        """Has the service compute an image's measurement - 201, ``source = build``.

        ``tee_type="SEV_SNP"`` (the default) asks for a SEV-SNP launch digest;
        ``tee_type="TDX"`` for a TD measurement (see below).

        **SEV-SNP.** ``vcpus`` is required, and exactly one of ``vcpu_type``
        (QEMU's ``-cpu`` model) and ``vcpu_sig`` (the CPU signature itself,
        CPUID leaf 1 EAX, for a guest started with ``-cpu host`` such as
        OpenStack Nova's: its save areas carry the host's family, model and
        stepping; :func:`occam.image.vcpu_sig` computes it). The OVMF goes
        **raw** in the body (``application/octet-stream``, 8 MiB at most). The
        kernel and the initrd are not sent: their SHA-256 is computed here and
        sent as a parameter. Giving
        ``kernel`` requests a **measured direct boot** (kernel, initrd, command
        line); omitting it requests the digest of the firmware alone, which
        constrains neither kernel, nor initrd, nor agent. ``cmdline`` and
        ``initrd`` without a kernel are refused here: without a kernel the
        service would not measure them.

        The response carries ``mrenclave`` (the 48 stored bytes, 96 hex -
        the whole launch digest), ``digest_full`` (equal to it, kept for
        compatibility with clients that read it), ``covers``, ``source_ref`` and ``transcript`` -
        every intermediate value, to be compared line by line with
        ``sev-snp-measure`` in case of disagreement.

        ``root_hash`` (optional, 64 hex characters, sent lowercase) says the
        image's root filesystem is checked by dm-verity against that hash. It
        needs a kernel, and the service refuses it (400, nothing stored) unless
        ``cmdline`` carries exactly one ``roothash=<root_hash>`` token. When it
        holds, the row records ``root_hash``, ``covers`` ends in ``root
        filesystem (dm-verity)`` and the response carries ``root_hash``; a
        policy with ``require_measured_root`` can then pass the measurement.
        The service checks the command line, not that the initrd enforces
        dm-verity, and no writable volume is ever measured. With
        ``tee_type="TDX"`` too (the same rule on the ``-append`` string; an
        older service refuses it), given
        directly or carried by the ``image`` file.

        **TDX**. ``firmware`` is the OVMF (TDVF) the TD boots;
        ``memory`` is QEMU's ``-m`` with its unit (``"8G"``); ``kernel`` and
        ``initrd`` are the files given to ``-kernel`` and ``-initrd``, of which
        only the kernel's Authenticode SHA-384 and the initrd's SHA-384 are
        sent (:mod:`occam.tdx_image`); ``cmdline`` is the ``-append`` string
        exactly (the firmware appends `` initrd=initrd`` itself); ``acpi_dir``
        holds the three ACPI blobs generated with the TDX host's QEMU (your
        operator gives you them). All are required, and the SEV-SNP parameters
        are refused. The value assumes an **empty variable store** (no
        ``NvVars`` on the TD's ESP), and ``source_ref`` says so and that the
        ACPI digests are the caller's. The response adds ``tee_type``,
        ``registers`` (``mrtd``, ``rtmr0``..``rtmr2``) and ``events``.

        ``image`` (TDX): instead of ``kernel``, ``initrd``, ``cmdline``,
        ``memory`` and ``acpi_dir``, the file :mod:`occam.tdx_image` wrote on
        the machine that built the image (or its dict). When it records the
        firmware's SHA-256, a different ``firmware`` is refused here.

        ``vmm`` (SEV-SNP): ``"qemu"`` (the default, not sent) or
        ``"cloud-hypervisor"``, a guest Cloud Hypervisor v55.0 launches from
        an IGVM file buildigvm made of ``firmware``, the raw stage0 (never
        the IGVM file). Then ``vcpu_type`` and ``vcpu_sig`` are refused (that
        launch's save areas carry ``rdx`` 0: no CPU signature enters its
        measurement), ``sev_features`` is 1 or absent and a kernel is
        required. A service older than this parameter answers 400.
        """
        if vmm not in (None, VMM_QEMU, VMM_CLOUD_HYPERVISOR):
            raise ValueError(f"vmm {vmm!r}: the service models {VMM_QEMU} (the default) or {VMM_CLOUD_HYPERVISOR}")
        if vmm is not None and tee_type != "SEV_SNP":
            raise ValueError("vmm is a SEV_SNP parameter: a TD measurement is computed for QEMU's launch only")
        if isinstance(firmware, (bytes, bytearray)):
            fw = bytes(firmware)
        else:
            with open(firmware, "rb") as fh:
                fw = fh.read()
        if tee_type == "TDX" and image is not None:
            query = self._tdx_image_query(image, fw, kernel=kernel, initrd=initrd, cmdline=cmdline,
                                          memory=memory, acpi_dir=acpi_dir, vcpus=vcpus,
                                          vcpu_type=vcpu_type, vcpu_sig=vcpu_sig, kernel_sha256=kernel_sha256,
                                          initrd_sha256=initrd_sha256, sev_features=sev_features,
                                          root_hash=root_hash)
        elif image is not None:
            raise ValueError("image is a TDX input: pass tee_type=\"TDX\"")
        elif tee_type == "TDX":
            query = self._tdx_compute_query(
                vcpus=vcpus, vcpu_type=vcpu_type, vcpu_sig=vcpu_sig, kernel=kernel, initrd=initrd, cmdline=cmdline,
                kernel_sha256=kernel_sha256, initrd_sha256=initrd_sha256, sev_features=sev_features,
                root_hash=root_hash, memory=memory, acpi_dir=acpi_dir,
            )
        elif tee_type == "SEV_SNP":
            if memory is not None or acpi_dir is not None:
                raise ValueError("memory and acpi_dir are TDX parameters: pass tee_type=\"TDX\"")
            query = self._snp_compute_query(
                vcpus=vcpus, vcpu_type=vcpu_type, vcpu_sig=vcpu_sig, kernel=kernel, initrd=initrd, cmdline=cmdline,
                kernel_sha256=kernel_sha256, initrd_sha256=initrd_sha256, sev_features=sev_features,
                root_hash=root_hash, vmm=vmm,
            )
        else:
            raise ValueError(f"tee_type {tee_type!r}: the service computes SEV_SNP or TDX")
        query["tenant_id"] = tenant_id
        return self._call("POST", "/api/v1/enclaves/mrenclaves/compute", query=query, raw=fw)

    @staticmethod
    def _snp_compute_query(
        *, vcpus: int | None, vcpu_type: str | None, kernel: Any, initrd: Any, cmdline: str | None,
        kernel_sha256: str | None, initrd_sha256: str | None, sev_features: int | None,
        root_hash: str | None, vcpu_sig: int | None = None, vmm: str | None = None,
    ) -> dict[str, Any]:
        ch = vmm == VMM_CLOUD_HYPERVISOR
        if ch:
            # The service's own refusals (mrenclaves/cloud_hypervisor.rs),
            # said here before the firmware is uploaded.
            if vcpu_type is not None or vcpu_sig is not None:
                raise ValueError("vcpu_type and vcpu_sig are refused with vmm=cloud-hypervisor: that launch's save "
                                 "areas carry rdx 0, so no CPU model or signature enters its measurement")
            if vcpus is None:
                raise ValueError("vcpus is required: --cpus boot=N, equal to the IGVM file's --cpucount")
            if sev_features not in (None, 1):
                raise ValueError(f"sev_features {sev_features!r} with vmm=cloud-hypervisor: buildigvm writes 1")
            if kernel is None and kernel_sha256 is None:
                raise ValueError("a kernel is required with vmm=cloud-hypervisor: stage0 boots the kernel fw_cfg "
                                 "hands it, and only the hashes table binds it")
        elif vcpus is None or (vcpu_type is None) == (vcpu_sig is None):
            raise ValueError("vcpus and vcpu_type (or vcpu_sig in its place, exactly one of the two) are required "
                             "for SEV_SNP")
        if vcpu_sig is not None and (isinstance(vcpu_sig, bool) or not isinstance(vcpu_sig, int)
                                     or not 0 < vcpu_sig < 2 ** 32):
            raise ValueError(f"vcpu_sig {vcpu_sig!r}: CPUID leaf 1 EAX, an integer from 1 to 2^32 - 1")
        if kernel is not None and kernel_sha256 is not None:
            raise ValueError("give kernel or kernel_sha256, not both")
        if initrd is not None and initrd_sha256 is not None:
            raise ValueError("give initrd or initrd_sha256, not both")
        k = _hex64(kernel_sha256, "kernel_sha256") if kernel_sha256 else (_sha256_of(kernel) if kernel is not None else None)
        i = _hex64(initrd_sha256, "initrd_sha256") if initrd_sha256 else (_sha256_of(initrd) if initrd is not None else None)
        if k is None and (i is not None or cmdline is not None):
            raise ValueError(
                "initrd or cmdline without a kernel: they are measured only in a direct boot, "
                "and the digest returned would be that of the firmware alone"
            )
        # Only the shape is checked here. Whether the command line carries the
        # token is the service's check (occam_shared::measured_root), made once.
        rh = _hex64(root_hash.strip(), "root_hash") if root_hash is not None else None
        if rh is not None and k is None:
            raise ValueError("root_hash without a kernel: a root hash is read from the measured command line")
        return {
            "vcpus": int(vcpus),
            "vcpu_type": vcpu_type,
            "vcpu_sig": vcpu_sig,
            "sev_features": sev_features,
            "kernel_sha256": k,
            "initrd_sha256": i,
            "cmdline": cmdline,
            "root_hash": rh,
            # Sent only for Cloud Hypervisor: a QEMU query keeps its bytes.
            "vmm": VMM_CLOUD_HYPERVISOR if ch else None,
        }

    @staticmethod
    def _tdx_image_query(image: Any, fw: bytes, **others: Any) -> dict[str, Any]:
        # root_hash may come with the image file: it is not an
        # image input the file replaces, but a claim about the command line.
        rh_arg = others.pop("root_hash", None)
        given = [name for name, v in others.items() if v is not None]
        if given:
            raise ValueError(f"{', '.join(given)}: the image file carries the TDX inputs; give one or the other")
        d = image if isinstance(image, dict) else tdx_image.read_image_file(image)
        if isinstance(image, dict):
            # The same checks as a file: write it nowhere, read it back as one.
            import json, tempfile
            with tempfile.TemporaryDirectory() as tmp:
                f = os.path.join(tmp, "image.json")
                with open(f, "w", encoding="utf-8") as fh:
                    json.dump(d, fh)
                d = tdx_image.read_image_file(f)
        want = d.get("ovmf_sha256")
        if want is not None and hashlib.sha256(fw).hexdigest() != want.lower():
            raise ValueError("the firmware is not the one the image file was computed with "
                             f"(sha256 {hashlib.sha256(fw).hexdigest()[:16]}…, file says {want[:16]}…)")
        keys = ("memory", "kernel_authenticode_sha384", "initrd_sha384", "cmdline", *tdx_image.ACPI_FILES)
        rh_file = d.get("root_hash")
        rh = _hex64(rh_arg.strip(), "root_hash") if rh_arg is not None else None
        if rh is not None and rh_file is not None and rh != rh_file:
            raise ValueError(f"root_hash {rh[:16]}… differs from the image file's {rh_file[:16]}…")
        return {"tee_type": "TDX", **{k: d[k] for k in keys}, "root_hash": rh or rh_file}

    @staticmethod
    def _tdx_compute_query(
        *, vcpus: int | None, vcpu_type: str | None, kernel: Any, initrd: Any, cmdline: str | None,
        kernel_sha256: str | None, initrd_sha256: str | None, sev_features: int | None,
        root_hash: str | None, memory: str | None, acpi_dir: Any, vcpu_sig: int | None = None,
    ) -> dict[str, Any]:
        # root_hash is not an SEV-SNP-only parameter: the TDX route reads the
        # same roothash= token from the -append string.
        snp_only = {"vcpus": vcpus, "vcpu_type": vcpu_type, "vcpu_sig": vcpu_sig, "kernel_sha256": kernel_sha256,
                    "initrd_sha256": initrd_sha256, "sev_features": sev_features}
        given = [name for name, v in snp_only.items() if v is not None]
        if given:
            raise ValueError(
                f"{', '.join(given)}: SEV-SNP parameters, refused for TDX - a TD's vCPUs are in its ACPI "
                "tables, and its kernel and initrd are sent as SHA-384 digests"
            )
        missing = [name for name, v in (("memory", memory), ("kernel", kernel), ("initrd", initrd),
                                        ("cmdline", cmdline), ("acpi_dir", acpi_dir)) if v is None]
        if missing:
            raise ValueError(f"TDX needs {', '.join(missing)}")
        return {
            "tee_type": "TDX",
            "memory": memory,
            "kernel_authenticode_sha384": tdx_image.kernel_authenticode_sha384(kernel),
            "initrd_sha384": tdx_image.initrd_sha384(initrd),
            "cmdline": cmdline,
            **tdx_image.acpi_digests(acpi_dir),
            "root_hash": _hex64(root_hash.strip(), "root_hash") if root_hash is not None else None,
        }

    def remove_measurement(self, mrenclave: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Removes a measurement. Agents already enrolled keep their certificate.

        The service answers 200 ``{"removed": true, "mrenclave": …}``, 404 if
        the measurement is not there. An administrator names the tenant: two
        tenants running the same image have the same measurement, in two rows.

        **Under a required signed whitelist (gate 2), removing one changes the
        signed set: every enrolment of the tenant is refused until
        :meth:`submit_whitelist_signature` covers the new set.**

        With ``retries``, a retry that meets 404 after an attempt whose answer
        was lost (the request sent and no answer read, or a 504) is reported
        as done: an inference (absent now; that attempt may have deleted it,
        or it was never there), not the service's answer. It then returns
        ``{"removed": True, "mrenclave": …, "audited": True, "answer_lost": True}``
        (nothing is removed without its audit entry).
        """
        value = measurement_hex(mrenclave, "mrenclave")
        return self._delete(f"/api/v1/enclaves/mrenclaves/{value}", query={"tenant_id": tenant_id},
                            done={"removed": True, "mrenclave": value, "audited": True, "answer_lost": True})

    # ── gate 2: the whitelist signed by the tenant ──────────────────────

    def get_whitelist_signature(self, tenant_id: str | None = None) -> dict[str, Any]:
        """The state of gate 2: ``public_key``, ``key_epoch``, ``set_epoch``,
        ``measurement_count``, ``require_signed_whitelist`` and - the field to
        read - ``signature_matches_current_set``, also ``False`` while
        ``set_epoch`` is below the highest epoch ever put in force for the
        tenant (an older signed set put back)."""
        return self._call("GET", "/api/v1/whitelist/signature", query={"tenant_id": tenant_id})

    def set_whitelist_key(
        self,
        public_key: str,
        key_epoch: int,
        *,
        rotation_signature: str | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """Registers (or rotates) the tenant's public key - ``PUT /whitelist/key``.

        **Prefer** :meth:`register_whitelist_key_from_private`, which starts
        from your private key file and proves it signs before anything is
        registered. This method takes a bare public key and cannot know
        whether anyone still holds its private half: a key registered without
        it locks the tenant out of new whitelists, policy sets and enrolment
        credentials (a rotation needs the outgoing key's signature, and no
        route resets the key).

        ``public_key``: uncompressed SEC1, 130 hex characters
        (:func:`occam.tenant_signing.public_sec1_hex`). ``key_epoch`` must
        exceed the stored epoch. For a rotation, ``rotation_signature`` comes
        from :func:`occam.tenant_signing.sign_key_rotation` with the
        **outgoing** key; without it, 403.

        **This is also the switch for signed policies.** As soon as the key is
        there, only a signed policy set decides the tenant's attestations, and
        as long as no signature exists at the epoch in force, all of them are
        refused. Follow the order of
        :func:`occam.enable_signed_policies.enable_signed_policies`.

        **And for enrolment credentials**: the answer's
        ``enrolment_credentials_to_resign`` counts the tenant's live
        credentials the new key does not sign. Each is refused at its node's
        next enrolment (the agent exits 79, a node whose disks wait for it stays locked)
        until :meth:`resign_enrolment_credential` (``occam-credential
        resign``) re-signs it - do that right after the rotation, before any
        such node reboots. ``None`` when the service could not count them.
        """
        body: dict[str, Any] = {"public_key": public_key, "key_epoch": int(key_epoch)}
        if rotation_signature:
            body["rotation_signature"] = rotation_signature
        if tenant_id:
            body["tenant_id"] = tenant_id
        return self._call("PUT", "/api/v1/whitelist/key", body)

    def register_whitelist_key_from_private(
        self,
        key_file: str | os.PathLike[str],
        *,
        password: bytes | str | None = None,
        key_epoch: int | None = None,
        rotation_signature: str | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """Registers the tenant's key from its **private** key file, after
        proving the file signs - the safe way to call :meth:`set_whitelist_key`.

        Before any request: the file is loaded (with ``password`` for an
        encrypted key, as ``occam-keys genkey`` writes it), a fresh random
        challenge is signed with it and verified with the public key derived
        from it (:func:`occam.tenant_signing.prove_possession`). Only that
        public key is sent; the private key never leaves this machine.

        Then the tenant's state is read (``GET /whitelist/signature``):

        - the same key already registered: nothing is sent, the state is
          returned with ``already_registered`` true;
        - another key registered and no ``rotation_signature``: refused here
          (``ValueError``), since the service would refuse it too - a
          rotation is signed by the **outgoing** key
          (:func:`occam.tenant_signing.sign_key_rotation`);
        - otherwise ``PUT /whitelist/key`` at ``key_epoch`` (by default the
          stored epoch plus one).

        **This is also the switch for signed policies**, as
        :meth:`set_whitelist_key` says: register the key through
        :func:`occam.enable_signed_policies.enable_signed_policies` (its
        ``key_file`` argument) when the tenant has policies, so that the
        policy set is signed right after.

        :returns: the service's answer to the registration, with
            ``public_key`` and ``signer`` (the RFC 7638 thumbprint your
            Relying Parties pin) added; or the state read, with
            ``already_registered`` true.
        :raises ValueError: the file cannot be loaded (wrong password, not a
            P-256 key), the proof fails, or a rotation lacks its signature.
        :raises ApiError: the service refused the registration.
        """
        from . import tenant_signing as ts

        pw = password.encode() if isinstance(password, str) else password
        try:
            key = ts.load_key_file(key_file, pw)
        except (TypeError, ValueError) as exc:
            # TypeError: an encrypted key without a password, or the reverse.
            raise ValueError(f"cannot load the tenant key {os.fspath(key_file)}: {exc}") from None
        public = ts.prove_possession(key)
        signer = ts.signer_thumbprint(key)
        state = self.get_whitelist_signature(tenant_id)
        held = str(state.get("public_key") or "").lower()
        if held == public:
            return {**state, "already_registered": True, "signer": signer}
        if held and not rotation_signature:
            raise ValueError(
                f"the tenant already has another key (signer {ts.signer_thumbprint(held)}); yours is {signer}. "
                "Replacing it is a rotation signed by the outgoing key: pass rotation_signature "
                "(tenant_signing.sign_key_rotation). Nothing was sent.")
        epoch = int(state.get("key_epoch") or 0) + 1 if key_epoch is None else int(key_epoch)
        answer = self.set_whitelist_key(public, epoch, rotation_signature=rotation_signature, tenant_id=tenant_id)
        out = dict(answer) if isinstance(answer, dict) else {}
        out.update(public_key=public, signer=signer)
        return out

    def check_setup(
        self,
        *,
        tenant_id: str | None = None,
        key_file: str | os.PathLike[str] | None = None,
        key_password: bytes | str | None = None,
        secret_source: str | None = None,
    ) -> list[Any]:
        """A read-only diagnosis of this client's setup: :func:`occam.doctor.check_setup`.

        Ordered checks (configuration, token, the token's tenant, the service,
        the signing key, your key file when ``key_file`` is given, the signed
        whitelist, the signed policy set, enrolment credentials), each a
        :class:`occam.doctor.SetupCheck` with ``status`` ``PASS``, ``WARN``,
        ``FAIL`` or ``SKIP``, a one-line ``detail`` and, on a WARN or a FAIL,
        a ``remedy`` (a WARN: an active enrolment credential expiring within
        14 days). Only
        ``GET`` requests (and the token request); nothing is written.
        ``occam-doctor`` prints the same.
        """
        from . import doctor

        return doctor.check_setup(self, tenant_id=tenant_id, key_file=key_file, key_password=key_password,
                                  secret_source=secret_source)

    def submit_whitelist_signature(self, epoch: int, signature: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Submits the signature of a measurement set - ``POST /whitelist/signature``.

        Verified against the rows **of the table**: 403 if it does not cover
        them, 400 if the epoch does not exceed the one in force or if no key is
        registered. The epoch must also exceed the highest one ever put in force for the tenant -
        the 400 names the epoch to sign at - and a submission another one
        overtook is a 409 that stored nothing.
        """
        body: dict[str, Any] = {"epoch": int(epoch), "signature": signature}
        if tenant_id:
            body["tenant_id"] = tenant_id
        return self._call("POST", "/api/v1/whitelist/signature", body)

    def submit_whitelist_signature_confirmed(
        self,
        epoch: int,
        signature: str,
        *,
        tenant_id: str | None = None,
        retries: int | None = None,
        remedy: str | None = None,
        log: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """:meth:`submit_whitelist_signature`, made sure it is stored through a
        lost answer or a 502, 503 or 504.

        Use it wherever a measurement was added or removed just before: under
        a required signed whitelist, every enrolment of the tenant is refused
        until the new set is signed.

        The submission is a ``POST``, which this client never sends twice on
        its own. After such a failure the state is read back
        (:meth:`get_whitelist_signature`, retried as the constructor's
        ``retries`` says): the epoch in force equal to ``epoch`` and
        ``signature_matches_current_set`` true means the submission landed,
        and it is not sent again; an epoch still below ``epoch`` means nothing
        was stored, and the SAME signature is sent again at the SAME epoch
        after a wait (half a second, doubling), up to ``retries`` times (the
        constructor's by default). A new signature at another epoch is never
        made here. Anything else (the epoch moved past ``epoch``, or reached
        it without a match) is another signature's doing, and stops.

        :param retries: resubmissions, 0 to 10; the constructor's by default.
        :param remedy: what finishes the work when this gives up (a command,
            or a sentence), carried by the error and said in its message.
        :param log: called with one sentence per resubmission and when a
            submission is found to have landed.
        :returns: the submission's answer; or, when it was found by reading
            back, the state read with ``set_epoch`` the epoch signed at and
            ``confirmed_by_read`` true.
        :raises ApiError: a refusal of the first submission (a 4xx), as is:
            nothing was stored.
        :raises SignatureNotConfirmed: the submission could not be shown to
            be stored. The whitelist may be changed and not signed.
        """
        return self._submit_confirmed(
            "enrolment whitelist", epoch, tenant_id, retries, remedy, log,
            lambda: self.submit_whitelist_signature(epoch, signature, tenant_id=tenant_id),
            lambda: self.get_whitelist_signature(tenant_id))

    def require_signed_whitelist(self, required: bool, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Requires (or stops requiring) the signature at enrolment.

        Refused with **409** as long as no signature covers the current set:
        requiring it then would refuse every enrolment of the tenant.
        """
        body: dict[str, Any] = {"required": bool(required)}
        if tenant_id:
            body["tenant_id"] = tenant_id
        return self._call("PUT", "/api/v1/whitelist/signature/required", body)

    # ── policies ────────────────────────────────────────────────────────

    def list_policies(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """The policies, all pages. Whitelists are ``null`` there: read them through :meth:`get_policy`."""
        return self._paged("/api/v1/policies", {"tenant_id": tenant_id})

    def get_policy(self, policy_id: str) -> dict[str, Any]:
        """One policy, whitelists included."""
        return self._call("GET", f"/api/v1/policies/{policy_id}")

    @staticmethod
    def _signed_set_query(acknowledge_unsigned: bool) -> dict[str, str] | None:
        """The query of a write to a tenant's policies.

        For a tenant that signs its policies, the service refuses a create, an
        update, a retirement or a deletion (409 ``OCCAM_ERR_009``) unless
        ``acknowledge_unsigned=true`` says the caller signs the set again at
        once: until then every attestation of the tenant is refused.
        """
        return {"acknowledge_unsigned": "true"} if acknowledge_unsigned else None

    def create_policy(self, body: Mapping[str, Any], *, acknowledge_unsigned: bool = False) -> dict[str, Any]:
        """Creates a policy - 201. ``body`` follows ``CreatePolicyRequest``.

        For a policy you will sign, build ``body`` from **your** definition
        with :func:`occam.tenant_signing.create_policy_body`, then check the
        digest the service computes (:meth:`get_policy_signature`) before
        signing. 409 if the name exists.

        409 too for a tenant that signs its policies, unless
        ``acknowledge_unsigned`` says you sign the set again at once -
        ``examples/resign_policies.py --apply`` does both.
        """
        return self._call("POST", "/api/v1/policies", dict(body),
                          query=self._signed_set_query(acknowledge_unsigned))

    def update_policy(self, policy_id: str, body: Mapping[str, Any], *,
                      acknowledge_unsigned: bool = False) -> dict[str, Any]:
        """Replaces a policy - ``PUT``, same body as creation.

        Whitelists are **replaced**: sending back those of a list (``null`` is
        not ``[]`` there) would empty the policy. For a tenant with signed
        policies, any modification voids the signature - re-sign the set
        immediately, or every attestation is refused. The service refuses it
        (409) unless ``acknowledge_unsigned`` says you do;
        ``examples/resign_policies.py --apply`` updates and signs at once.
        """
        return self._call("PUT", f"/api/v1/policies/{policy_id}", dict(body),
                          query=self._signed_set_query(acknowledge_unsigned))

    def delete_policy(self, policy_id: str, *, acknowledge_unsigned: bool = False) -> dict[str, Any] | None:
        """Deletes a policy - 204; 409 if an enclave, a record or a secret
        references it. Retire such a policy instead (:meth:`retire_policy`).

        409 too for a tenant that signs its policies: the
        deletion would leave the stored set unsigned and every attestation of
        the tenant refused. ``acknowledge_unsigned`` says the caller signs the
        set again at once - ``examples/resign_policies.py --delete`` does.

        Returns ``None`` when the service answered the deletion. With
        ``retries``, a retry that meets 404 after an attempt whose answer was
        lost (the request sent and no answer read, or a 504) returns
        ``{"deleted": True, "answer_lost": True}`` instead: an inference (it
        is absent now; that attempt may have deleted it, or the name was
        never there), not the service's answer."""
        return self._delete(f"/api/v1/policies/{policy_id}", query=self._signed_set_query(acknowledge_unsigned),
                            done={"deleted": True, "answer_lost": True})

    def retire_policy(self, policy_id: str, *, acknowledge_unsigned: bool = False) -> dict[str, Any]:
        """Retires a policy - ``POST /policies/{id}/retire``, 200 with the
        policy (whitelists ``null``), ``active: false`` and ``retired_at`` set.

        A retired policy keeps its row and its history and admits, decides and
        releases nothing: attestations it would decide fail, enrolments and
        renewals under it are refused (403 ``OCCAM_ERR_017``), its secrets are
        not released, and it takes no new secret, change or enclave (409
        ``OCCAM_ERR_017``). **One-way**; idempotent (a policy already retired
        answers 200 with its first ``retired_at``). Audited first: 503
        ``OCCAM_ERR_016`` and nothing changes when the entry cannot be stored.

        For a tenant that signs its policies, set ``"retired": True`` in your
        definition and sign the set again
        (:func:`occam.tenant_signing.sign_policy_set`): the retirement is in
        the signed bytes, and until the new set is signed every attestation
        of the tenant is refused, as after any policy change. The service
        refuses it (409) unless ``acknowledge_unsigned`` says you sign again
        at once; ``examples/retire_policy.py`` does both.
        """
        return self._call("POST", f"/api/v1/policies/{policy_id}/retire",
                          query=self._signed_set_query(acknowledge_unsigned))

    def validate_policy(self, policy_id: str) -> dict[str, Any]:
        """Dry-run check of a stored policy: ``{"valid": bool, "errors": [...]}``."""
        return self._call("POST", f"/api/v1/policies/{policy_id}/validate")

    # ── the signed policy set ───────────────────────────────────────────

    def get_policy_signature(self, tenant_id: str | None = None) -> dict[str, Any]:
        """``GET /policies/signature``: ``signer`` (RFC 7638 thumbprint or ``null``),
        ``set_epoch``, ``signature_matches_current_set`` and ``policies`` -
        ``[{name, digest}]`` computed over the **stored** rows.

        This is the state to compare with :func:`occam.tenant_signing.policy_digests`
        before signing, and to read again afterwards.
        ``signature_matches_current_set`` is also ``false`` while ``set_epoch``
        is below the highest epoch ever put in force for the tenant - an older
        signed set put back.
        """
        return self._call("GET", "/api/v1/policies/signature", query={"tenant_id": tenant_id})

    def submit_policy_signature(self, epoch: int, signature: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        """Submits the signature of the policy set - 200
        ``{tenant_id, set_epoch, policy_count, signer}``.

        400 without a registered key or if the epoch does not exceed the one in
        force - nor the highest epoch ever put in force for the tenant: after an older signed
        set was put back the message names the epoch to sign at; 403 if the
        signature does not verify over the policies **as they are stored** -
        compare the digests then. 409 if a signature at that epoch is already
        stored, or if another
        submission put an epoch at or above this one in force first: the epoch
        only moves forward, nothing was stored, read
        :meth:`get_policy_signature` again.
        """
        body: dict[str, Any] = {"epoch": int(epoch), "signature": signature}
        if tenant_id:
            body["tenant_id"] = tenant_id
        return self._call("POST", "/api/v1/policies/signature", body)

    def submit_policy_signature_confirmed(
        self,
        epoch: int,
        signature: str,
        *,
        tenant_id: str | None = None,
        retries: int | None = None,
        remedy: str | None = None,
        log: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """:meth:`submit_policy_signature`, made sure it is stored through a
        lost answer or a 502, 503 or 504.

        Use it wherever a policy was written with ``acknowledge_unsigned``
        just before: until the set is signed, every attestation of the tenant
        is refused, and one transient failure between the two must not leave
        it so in silence.

        The submission is a ``POST``, which this client never sends twice on
        its own. After such a failure the state is read back
        (:meth:`get_policy_signature`, retried as the constructor's
        ``retries`` says): the epoch in force equal to ``epoch`` and
        ``signature_matches_current_set`` true means the submission landed,
        and it is not sent again; an epoch still below ``epoch`` means nothing
        was stored, and the SAME signature is sent again at the SAME epoch
        after a wait (half a second, doubling), up to ``retries`` times (the
        constructor's by default). A new signature at another epoch is never
        made here. Anything else (the epoch moved past ``epoch``, or reached
        it without a match) is another signature's doing, and stops.

        :param retries: resubmissions, 0 to 10; the constructor's by default.
        :param remedy: what finishes the work when this gives up (a command,
            or a sentence), carried by the error and said in its message.
        :param log: called with one sentence per resubmission and when a
            submission is found to have landed.
        :returns: the submission's answer, ``{tenant_id, set_epoch,
            policy_count, signer}``; or, when it was found by reading back,
            the state read with ``set_epoch`` the epoch signed at,
            ``policy_count`` and ``confirmed_by_read`` true.
        :raises ApiError: a refusal of the first submission (a 4xx), as is:
            nothing was stored.
        :raises SignatureNotConfirmed: the submission could not be shown to
            be stored. The policy set may be changed and not signed.
        """
        return self._submit_confirmed(
            "policy set", epoch, tenant_id, retries, remedy, log,
            lambda: self.submit_policy_signature(epoch, signature, tenant_id=tenant_id),
            lambda: self.get_policy_signature(tenant_id))

    def _submit_confirmed(
        self,
        what: str,
        epoch: int,
        tenant_id: str | None,
        retries: int | None,
        remedy: str | None,
        log: Callable[[str], None] | None,
        submit: Callable[[], dict[str, Any]],
        read: Callable[[], dict[str, Any]],
    ) -> dict[str, Any]:
        """The one implementation behind both ``*_confirmed`` methods."""
        retries = self._retries if retries is None else retries
        if not (isinstance(retries, int) and 0 <= retries <= 10):
            raise ValueError("retries is an integer from 0 to 10")
        epoch = int(epoch)
        say = log or (lambda _line: None)
        refused = ("every attestation of the tenant is refused" if what == "policy set"
                   else "every enrolment that requires a signed whitelist is refused")
        reader = "get_policy_signature" if what == "policy set" else "get_whitelist_signature"
        hint = remedy or (f"sign the {what} the service holds at an epoch above the one in force (read it "
                          f"with {reader}), or run the command that changed it again")

        def give_up(why: str, cause: Exception | None, st: dict[str, Any] | None) -> SignatureNotConfirmed:
            unsigned = None if st is None else not st.get("signature_matches_current_set")
            if unsigned is False:
                tail = f"another signature covers the {what} the service holds now"
            elif unsigned:
                tail = f"the {what} is CHANGED AND NOT SIGNED: {refused} until it is"
            else:
                tail = f"the {what} may be CHANGED AND NOT SIGNED: if it is, {refused} until it is"
            whose = f" of tenant {tenant_id}" if tenant_id else ""
            return SignatureNotConfirmed(
                f"the {what} signature{whose} at epoch {epoch}: {why}; {tail}. To finish: {hint}",
                what=what, tenant_id=tenant_id, epoch=epoch, state=st, cause=cause, unsigned=unsigned,
                remedy=hint)

        last: ApiError | None = None
        st: dict[str, Any] | None = None
        for attempt in range(retries + 1):
            try:
                return submit()
            except ApiError as exc:
                if not _transient(exc):
                    if last is None:
                        raise
                    raise give_up(f"a resubmission was refused ({exc})", exc, st) from exc
                last = exc
            answered = last.status or "no answer"
            try:
                st = read()
            except ApiError as exc:
                raise give_up(f"the submission answered {answered} and the state could not be read back "
                              f"({exc})", exc, None) from exc
            in_force = int(st.get("set_epoch") or 0)
            if in_force == epoch and st.get("signature_matches_current_set"):
                say(f"the {what} signature at epoch {epoch} answered {answered}, and the service holds it: "
                    "it landed")
                out = dict(st, set_epoch=epoch, confirmed_by_read=True)
                if what == "policy set":
                    out["policy_count"] = len(st.get("policies") or [])
                return out
            if in_force >= epoch:
                raise give_up(f"the submission answered {answered}, and the service now has epoch {in_force} "
                              "in force: another signature moved it, read the state again before signing",
                              last, st)
            if attempt < retries:
                wait = _RETRY_BASE_SECS * (2 ** attempt)
                say(f"the {what} signature at epoch {epoch} answered {answered} and nothing is stored (epoch "
                    f"{in_force} in force): the same signature again in {wait:.1f} s ({attempt + 1} of {retries})")
                _wait(wait)
        assert last is not None
        raise give_up(f"{retries + 1} submission(s), the last answered {last.status or 'no answer'} ({last}), "
                      "and nothing is stored", last, st) from last

    # ── enrolment credentials ───────────────────────────────────────────

    def issue_enrolment_credential(
        self,
        *,
        tenant_id: str,
        expires_at: int | None = None,
        lifetime_secs: int | None = None,
        max_nodes: int | None = None,
        measurements: list[str] | tuple[str, ...] = (),
        label: str = "",
        tenant_key: Any | None = None,
    ) -> _credential.IssuedCredential:
        """Draws a credential **here**, registers its public key, and returns it.

        ``POST /api/v1/enrolment-credentials`` - 201; the service is sent the
        public key and never the credential. The returned
        :class:`occam.enrolment_credential.IssuedCredential` holds the
        credential string (``.credential``), a **secret**: hand it to the
        guest outside its measurement
        (:func:`occam.enrolment_credential.write_credential_file`), then
        forget it here.

        ``tenant_id`` is always given: it is signed, and an administrator must
        name the tenant anyway. ``expires_at`` (Unix seconds) or
        ``lifetime_secs`` is required, one year at most. ``max_nodes`` bounds
        the distinct nodes it admits - 1 for a node that reboots, as a
        node's id is derived from its hostname and measurement - and
        ``measurements`` scopes it to those (hex), which is what makes a
        credential issued for one build admit no other. A tenant that signs
        (a key registered with ``PUT /whitelist/key``) must pass
        ``tenant_key``: 400 without it, 403 with another key.
        """
        issued = _credential.issue(
            tenant_id,
            expires_at=expires_at,
            lifetime_secs=lifetime_secs,
            max_nodes=max_nodes,
            measurements=measurements,
            label=label,
            tenant_key=tenant_key,
        )
        body = dict(issued.request)
        body["tenant_id"] = str(tenant_id)
        self._call("POST", "/api/v1/enrolment-credentials", body)
        return issued

    def list_enrolment_credentials(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """The credentials, every page: ``id``, ``tenant_id``, ``label``,
        ``public_key_sha256``, ``expires_at``, ``max_nodes``, ``measurements``,
        ``signed``, ``nodes_admitted``, ``last_used_at``, ``created_at``,
        ``created_by``, ``revoked_at``, ``revoked_by`` and ``status``
        (``active``, ``exhausted``, ``expired``, ``revoked``). No key, public
        or private, is returned. An older service that does not page answers
        its 500 newest."""
        return self._paged("/api/v1/enrolment-credentials", {"tenant_id": tenant_id})

    def revoke_enrolment_credential(self, credential_id: str, *, revoke_enclaves: bool = False) -> dict[str, Any]:
        """Revokes a credential - ``DELETE /enrolment-credentials/{id}``, 200
        ``{credential, enclaves_revoked}``. Final, and idempotent.

        Live enclaves it admitted keep running and renew over mTLS; no new
        enrolment or reboot is admitted with it. ``revoke_enclaves=True``
        revokes every enclave it admitted too (each audited, each node
        refused until an administrator reinstates it): the answer to a
        credential that was stolen.
        """
        return self._call(
            "DELETE",
            f"/api/v1/enrolment-credentials/{urllib.parse.quote(str(credential_id), safe='')}",
            query={"revoke_enclaves": "true" if revoke_enclaves else None},
        )

    def resign_enrolment_credential(self, credential_id: str, tenant_signature: bytes | str) -> dict[str, Any]:
        """Re-signs a credential under the tenant's current key -
        ``PUT /enrolment-credentials/{id}/signature``, 200 with the credential.

        After a key rotation every credential signed under the outgoing key
        is refused at its node's next enrolment until it is re-signed, as the
        whitelist and the policy set are. Build ``tenant_signature`` with
        :func:`occam.enrolment_credential.resign_signature` from your own
        sidecar; 403 when it does not verify under the current key over the
        credential as stored, 409 for a revoked credential or a tenant with
        no key.
        """
        sig = tenant_signature.hex() if isinstance(tenant_signature, (bytes, bytearray)) else str(tenant_signature)
        return self._call(
            "PUT",
            f"/api/v1/enrolment-credentials/{urllib.parse.quote(str(credential_id), safe='')}/signature",
            {"tenant_signature": sig},
        )

    def get_enrolment_policy(self, tenant_id: str) -> dict[str, Any]:
        """Whether the tenant requires an enrolment credential -
        ``GET /tenants/{id}/enrolment-policy``: ``enrolment_credential_required``
        (its setting), ``effective_required`` (with the cutover), ``cutover``,
        ``legacy_certificates_recent`` (issued without a credential in the
        last four hours) and ``legacy_certificates_7d``."""
        return self._call("GET", f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/enrolment-policy")

    def require_enrolment_credential(self, tenant_id: str, *, force: bool = False) -> dict[str, Any]:
        """Requires an enrolment credential for the tenant - one-way.

        ``PUT /tenants/{id}/enrolment-policy``. 409 while certificates were
        issued without a credential in the last four hours (agents that would
        be refused at their next renewal), unless ``force``; 409 too for any
        attempt to turn it off. Audited before it changes.
        """
        return self._call(
            "PUT",
            f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/enrolment-policy",
            {"enrolment_credential_required": True, "force": bool(force)},
        )

    # ── secret_wrap v2, hybrid post-quantum ──

    def get_secret_wrap_policy(self, tenant_id: str) -> dict[str, Any]:
        """Whether releases to the tenant require ``secret_wrap`` v2 (HPKE
        with X-Wing) - ``GET /tenants/{id}/secret-wrap-policy``:
        ``require_secret_wrap_v2`` (its setting), ``effective_required`` (with
        the cutover of 2027-01-01), ``cutover``, and
        ``enclaves_without_xwing_key`` (live enclaves whose agent registered
        no X-Wing key, which receive nothing once v2 is required); a service
        with secret_wrap v3 also answers ``require_secret_wrap_v3`` and
        ``enclaves_without_mlkem1024p384_key``. An older service answers 404
        here."""
        return self._call("GET", f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/secret-wrap-policy")

    def require_secret_wrap_v2(self, tenant_id: str, *, force: bool = False) -> dict[str, Any]:
        """Requires ``secret_wrap`` v2 for every release to the tenant - one-way.

        ``PUT /tenants/{id}/secret-wrap-policy``. 409 while live enclaves of
        the tenant registered no X-Wing key (they would receive nothing),
        unless ``force``; 409 too for any attempt to turn it off. Audited
        before it changes.
        """
        return self._call(
            "PUT",
            f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/secret-wrap-policy",
            {"require_secret_wrap_v2": True, "force": bool(force)},
        )

    def require_secret_wrap_v3(self, tenant_id: str, *, force: bool = False) -> dict[str, Any]:
        """Require ``secret_wrap`` v3 (HPKE with MLKEM1024-P384, ML-KEM-1024
        being the parameter set CNSA 2.0 approves) for every release to the
        tenant - ``PUT /tenants/{id}/secret-wrap-policy`` with
        ``require_secret_wrap_v3`` true, v2 left as it is (v3 is the
        stronger floor). One-way. 409 while live enclaves of the tenant
        registered no MLKEM1024-P384 key (``enclaves_without_mlkem1024p384_key``),
        unless ``force``, which the audit entry records. No date turns it on
        for every tenant."""
        return self._call(
            "PUT",
            f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/secret-wrap-policy",
            {"require_secret_wrap_v3": True, "force": bool(force)},
        )

    # ── automatic revocation of stale enclaves (0.6.0) ──

    def get_stale_revocation(self, tenant_id: str) -> dict[str, Any]:
        """Whether the tenant's enclaves left stale too long are revoked -
        ``GET /tenants/{id}/stale-revocation``: ``auto_revoke_stale_after_secs``
        (``None``: off, the default), ``stale_enclaves`` (the tenant's
        enclaves ``stale`` now), and ``min_secs``/``max_secs``, the bounds the
        service accepts. An older service answers 404 here."""
        return self._call("GET", f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/stale-revocation")

    def set_stale_revocation(self, tenant_id: str, after_secs: int | None, *, force: bool = False) -> dict[str, Any]:
        """Has the service revoke the tenant's enclaves left ``stale`` and
        unheard for longer than ``after_secs`` - or stop, with ``None``.

        ``PUT /tenants/{id}/stale-revocation``. Off by default: a tenant that
        never sets it is never touched. Once set, enrollment-svc's sweep
        revokes such an enclave as ``stale_heartbeat`` - five to seven
        minutes after ``after_secs`` of silence, never earlier; each
        revocation audited first - its unexpired results go on the
        revocation list, and **its node is refused at enrolment until an
        administrator reinstates it**: a node switched off for longer than
        ``after_secs`` needs that before it can come back.

        The bounds are the service's (``min_secs``/``max_secs`` of
        :meth:`get_stale_revocation`; an hour to 365 days): a value outside
        them is refused 400, not checked here. 409 when the new value would
        revoke enclaves of the tenant at the next sweep, unless ``force``.
        Audited before it changes (503 ``OCCAM_ERR_016`` and nothing changed
        without the entry).
        """
        if after_secs is not None and (isinstance(after_secs, bool) or not isinstance(after_secs, int)):
            raise TypeError("after_secs is a number of seconds, or None to turn it off")
        return self._call(
            "PUT",
            f"/api/v1/tenants/{urllib.parse.quote(tenant_id, safe='')}/stale-revocation",
            {"auto_revoke_stale_after_secs": after_secs, "force": bool(force)},
        )

    # ── published firmware ──────────────────────────────────────────────

    def list_firmware(self) -> list[dict[str, Any]]:
        """The firmware this control plane publishes - ``GET /.well-known/firmware``.

        **Public**: sent without the bearer token (the client's TLS setting
        applies). Each entry is ``sha256``, ``name``, ``tee_type``,
        ``size``, ``version``, ``build_recipe``, ``profiles``,
        ``published_at`` and ``download_uri``, every field checked
        (:func:`occam.firmware.list_firmware`); a malformed listing raises
        :class:`occam.firmware.FirmwareError`, never ``[]``. An older service
        answers 401 here (its fallback).

        Over ``https://`` only, unless the client was built with
        ``verify_tls=False``: a listing and bytes fetched over plain http can
        be rewritten together and would agree with each other, so an
        ``http://`` endpoint raises :class:`occam.firmware.FirmwareError`
        before anything is sent.
        """
        from . import firmware as _firmware  # not with the package: `python -m occam.firmware`

        return _firmware.list_firmware(self.endpoint, timeout=self._timeout, context=self._ctx,
                                       allow_http=not self._verify_tls)

    def fetch_firmware(self, ref: str) -> tuple[dict[str, Any], bytes]:
        """``(entry, bytes)`` of a published firmware, **verified by hashing**.

        ``ref`` is a published name or a SHA-256. The bytes come from
        ``GET /.well-known/firmware/{sha256}``, public, and are refused
        (:class:`occam.firmware.FirmwareError`) unless they hash to that
        address and weigh the listed size. That is integrity, not provenance:
        rebuild the firmware per its ``build_recipe`` to establish the second.
        ``https://`` only, as for :meth:`list_firmware`.
        """
        from . import firmware as _firmware

        return _firmware.fetch_firmware(self.endpoint, ref, timeout=2 * self._timeout, context=self._ctx,
                                        allow_http=not self._verify_tls)

    def publish_firmware(
        self,
        firmware: bytes | str | os.PathLike[str],
        *,
        name: str,
        tee_type: str,
        version: str,
        build_recipe: str,
        profiles: list[str] | tuple[str, ...] = (),
    ) -> dict[str, Any]:
        """Publish a firmware - ``PUT /api/v1/firmware/{sha256}``. **Administrators only.**

        The file is sent raw; its SHA-256, computed here, is the path, and the
        service refuses a body that does not hash to it (400), a file that is
        not a firmware for ``tee_type`` (400: SEV metadata for ``SEV_SNP``,
        TDVF metadata for ``TDX``), and a caller without ``occam-admin``
        (403). Audited first (``firmware.published``; 503
        ``OCCAM_ERR_016`` and nothing stored without the entry).

        Returns ``{firmware, created, profiles_updated}``: the same bytes and
        description again change nothing (``created: false``); a new
        ``profiles`` list replaces the old one; anything else for the same
        bytes, or a ``name`` already given to other bytes, is 409. A
        superseded firmware nothing uses is withdrawn with
        :meth:`unpublish_firmware`. ``occam-firmware publish`` (an operator
        command) calls this.
        """
        from . import firmware as _firmware

        data, sha, query = _firmware.publication(firmware, name=name, tee_type=tee_type, version=version,
                                                 build_recipe=build_recipe, profiles=profiles)
        resp = self._call("PUT", f"/api/v1/firmware/{sha}", query=query, raw=data)
        return _firmware.check_publication(resp, sha)

    def firmware_usage(self, sha256: str) -> dict[str, Any]:
        """Who runs on a published firmware - ``GET /api/v1/firmware/{sha256}/usage``.

        ``{firmware, status, newest_for_tee, measurements, enclaves,
        not_recorded_measurements, not_recorded_enclaves,
        not_recorded_unattributed, unpublish}``: the whitelist rows whose
        ``source_ref`` names this firmware's SHA-256 and the enclaves, not
        revoked, whose newest passing result names one of them; apart, the
        rows of its TEE that name no firmware (computed by an older service),
        which may have been computed with it or with another. ``status`` is
        ``in_service``, ``superseded_in_use`` or ``superseded_unused``.
        ``unpublish`` (``{allowed, needs_acknowledgement, refusal}``) is
        given to an administrator reading the whole fleet, ``None`` otherwise.
        An administrator reads every tenant's rows, a tenant's caller its own.
        """
        from . import firmware as _firmware

        sha = _firmware.checked_sha256(sha256)
        return _firmware.check_usage(self._call("GET", f"/api/v1/firmware/{sha}/usage"), sha)

    def unpublish_firmware(self, sha256: str, *, acknowledge_not_recorded: bool = False) -> dict[str, Any]:
        """Unpublish a superseded firmware - ``DELETE /api/v1/firmware/{sha256}``. **Administrators only.**

        Audited first (``firmware.unpublished``). Refused 409, naming why,
        while a launch profile names the firmware, while it is the newest
        published for its TEE, while any whitelist row of any tenant names
        it, and while rows of its TEE naming no firmware exist unless
        ``acknowledge_not_recorded`` says they were read
        (:meth:`firmware_usage`). The order: the replacements attest, the old
        measurements are withdrawn, then the firmware is unpublished.
        Returns ``{sha256, name, unpublished}``. ``occam-firmware unpublish``
        (an operator command) calls this.

        With ``retries``, a retry that meets 404 after an attempt whose answer
        was lost (the request sent and no answer read, or a 504) is reported
        as done: an inference (absent now; that attempt may have deleted it,
        or it was never there), not the service's answer. It then returns
        ``{"sha256": …, "name": None, "unpublished": True, "answer_lost": True}``.
        """
        from . import firmware as _firmware

        sha = _firmware.checked_sha256(sha256)
        query = {"acknowledge_not_recorded": "true"} if acknowledge_not_recorded else None
        resp = self._delete(f"/api/v1/firmware/{sha}", query=query,
                            done={"sha256": sha, "name": None, "unpublished": True, "answer_lost": True})
        return _firmware.check_unpublication(resp, sha)

    # ── enclaves ────────────────────────────────────────────────────────

    def list_enclaves(
        self,
        status: str | None = None,
        *,
        tenant_id: str | None = None,
        tee_type: str | None = None,
        search: str | None = None,
        key_mode: str | None = None,
    ) -> list[dict[str, Any]]:
        """The enclaves, all pages, filterable by status (``verified``, ``revoked``…).

        ``key_mode`` narrows them to the key mode DECLARED for each
        enclave's policy (the attached one, else the one that decided its
        last attestation): ``whole``, ``split``, ``customer``, or
        ``undeclared`` for an enclave whose policy declares none or that has
        no policy. Applied by the service; another value is refused 400. A
        declaration, not attested: ``key_custody["mode"]`` says what is
        stored. An older service ignores it.

        Each carries ``measurement``: the one its newest
        PASSING attestation result names (lowercase hex), ``None`` when it never
        passed or from an older service; read from the stored result, which a
        Relying Party verifies itself.

        Each carries ``role``:
        ``k8s_node``, ``cvm_image`` (a cVM built by ``occam-image``),
        ``cvm_ch_image`` (the same cVM launched by Cloud Hypervisor: its node
        id ``cvm_image``'s, its newest passing measurement one your whitelist
        holds from ``compute_measurement(..., vmm="cloud-hypervisor")``),
        ``cvm_nova_image`` (a cVM built by ``occam-image --target nova`` and
        launched by OpenStack Nova: memory encrypted, OS measured, ``/data``
        encrypted; its node id starting ``occam-nova-image-``),
        ``cvm_nova`` (a cVM of an OpenStack Nova host, its node id starting
        ``occam-openstack-``: memory encrypted, the OS on its disk not
        measured), ``cvm_agent`` (a confidential VM of your own image on any
        other hypervisor, its agent installed by the installer, its node id
        starting ``occam-vm-``: memory encrypted, the OS on its disk not
        measured; not an oCCAM image), ``disk_bound_node``, ``lab`` or
        ``unknown``,
        derived by the service from the node name, the tenant's secrets, its
        declared image kinds (``declare_policy_image_kind``) and its whitelist,
        NOT attested: a label, never a fact to decide on. Absent from an
        older service.

        And ``key_custody``: how the
        enclave's keys and secrets are held, ``{"mode", "policy_id",
        "declared_mode", "whole_secrets", "share_secrets",
        "derived_not_attested"}``, ``mode`` one of ``customer`` (declared
        customer key mode, nothing stored), ``split`` (shares only: oCCAM
        holds one share of a 2-of-2), ``whole`` (at least one whole secret,
        readable by the operator) or ``none``; derived by the service from
        the policy attached to the enclave (else the one that decided its
        last attestation), its declared key mode and the secrets stored under
        it, NOT attested. Absent from an older service.

        And ``tcb_posture``: the firmware posture (``current``, ``behind`` or
        ``unknown``, with its advisories) of the enclave's newest PASSING
        attestation record, ``None`` when it has none; the service's stored
        reading, which :func:`occam.tcb_posture.list_advisories` recomputes
        from a verified result. Absent from an older service. The service
        also filters by it (``?tcb_posture=``, ``not_assessed`` for none),
        which this method does not pass."""
        return self._paged(
            "/api/v1/enclaves",
            {"status": status, "tenant_id": tenant_id, "tee_type": tee_type, "search": search, "key_mode": key_mode},
        )

    def get_enclave(self, enclave_id: str) -> dict[str, Any]:
        """One enclave, with its derived ``role`` and ``key_custody`` (see :meth:`list_enclaves`)."""
        return self._call("GET", f"/api/v1/enclaves/{enclave_id}")

    def get_enclave_measurement(self, enclave_id: str) -> dict[str, Any]:
        """An enclave's measurement, its whitelist row and its firmware.

        ``measurement`` (the one its newest passing result names, ``None``
        when it never passed), the tenant's whitelist row of it
        (``whitelisted``, ``source``, ``source_ref``, ``root_hash``,
        ``approved_at``), and the published firmware the row was computed
        with: ``firmware_sha256``, ``firmware`` (an entry of
        :meth:`list_firmware`, or ``None``) and ``firmware_link``, one of
        ``published``, ``not_published``, ``not_recorded`` (an observed row,
        or a SEV-SNP row computed before the service recorded the firmware's
        SHA-256), ``not_whitelisted`` and ``no_measurement``. Read from data
        the service holds, never attested again: that the hardware ran this
        firmware is what the measurement says, checked by recomputing it from
        the bytes :meth:`fetch_firmware` returns. An older service answers
        404.
        """
        return self._call("GET", f"/api/v1/enclaves/{enclave_id}/measurement")

    def enclave_history(
        self,
        enclave_id: str,
        *,
        limit: int | None = None,
        offset: int = 0,
        since: datetime | str | None = None,
        until: datetime | str | None = None,
    ) -> list[dict[str, Any]]:
        """An enclave's attestations, newest first: ``passed``, ``status``,
        ``tcb_status``, timestamps, ``latency_ms``, ``fail_reason`` - why an
        attestation failed (the policy's refusal, or the verifier's message with
        its error code), ``None`` when it passed - and ``fail_code``, that
        refusal's stable code (one of :data:`FAIL_CODES`), ``None`` when it
        passed. Branch on ``fail_code``; ``fail_reason`` is prose. Each also
        carries ``tcb_posture``, the record's firmware posture as stored
        (``None`` when the result carried none; absent from an older
        service).

        Without ``limit``, every record from ``offset``, a page of 100 at a
        time until a shorter one: the service answers 50 when asked for no
        limit, at most 100, and no total, so one request would silently be
        the newest 50. An enclave attesting every minute holds about 1440
        records a day: to find one record, read a page at a time with
        ``limit`` (1 to 100) and ``offset`` and stop when it is found, as
        ``occam-k8s status`` does for the newest passing one.

        ``since`` and ``until`` read one period instead, filtered by the
        service (``?from=``, ``?to=``): the records attested from ``since``
        (included) and before ``until`` (not included), each an aware
        ``datetime`` or an RFC 3339 date-time with its offset
        (``2026-10-05T00:00:00Z``), read to the microsecond; either alone
        leaves the other side open, and ``limit`` and ``offset`` then page
        within the period. A naive ``datetime``, a date alone and a
        ``since`` that is not before ``until`` are a ``ValueError``. Give
        ``until`` to read a long history whole: without it, a record
        attested while the pages are read moves the following ones by one.
        Every record returned is checked to lie in the period: a service
        that predates the filter ignores it and answers its newest records,
        which raises :class:`ApiError` here rather than passing for the
        period asked for.
        """
        if limit is not None and not (isinstance(limit, int) and 1 <= limit <= _PAGE):
            raise ValueError(f"limit is an integer from 1 to {_PAGE} (the service's ceiling)")
        if not (isinstance(offset, int) and offset >= 0):
            raise ValueError("offset is an integer from 0")
        start, end = _period(since, until)
        path = f"/api/v1/enclaves/{enclave_id}/history"

        def page(at: int, size: int) -> list[dict[str, Any]]:
            rows = self._call("GET", path, query={"limit": size, "offset": at, **_period_query(start, end)})
            if not isinstance(rows, list):
                raise ApiError(0, "the history is not a list", method="GET", path=path)
            return _held_to_period(rows, start, end, "GET", path)

        if limit is not None:
            return page(offset, limit)
        out: list[dict[str, Any]] = []
        while True:
            rows = page(offset + len(out), _PAGE)
            out.extend(rows)
            if len(rows) < _PAGE:
                return out

    def set_enclave_policy(self, enclave_id: str, policy_id: str | None) -> dict[str, Any]:
        """Attaches a policy to the enclave, or detaches it with ``None``.

        No effect for a tenant with signed policies: there, the quote's
        measurement chooses the policy, and ``enclaves.policy_id`` decides
        nothing.
        """
        return self._call("PUT", f"/api/v1/enclaves/{enclave_id}/policy", {"policy_id": policy_id})

    def request_reattestation(self, enclave_id: str) -> dict[str, Any]:
        """Requests a new attestation - 202 ``{"re_attest_requested": true}``."""
        return self._call("POST", f"/api/v1/enclaves/{enclave_id}/re-attest")

    def revoke_enclave(self, enclave_id: str, reason: str = "admin_revoked") -> dict[str, Any]:
        """Revokes an enclave - 200 ``{"revoked": true, "audited": bool}``.

        ``audited`` is always true: the service writes the revocation's audit
        entry first and, when it cannot, revokes nothing and answers 503
        ``OCCAM_ERR_016`` (an :class:`ApiError`).

        ``reason`` is one of :data:`REVOCATION_REASONS`. A tenant may also have
        the service revoke an enclave silent for too long
        (:meth:`set_stale_revocation`); nothing else
        revokes by itself, a security advisory included.
        """
        if reason not in REVOCATION_REASONS:
            raise ValueError(f"reason must be one of {REVOCATION_REASONS}, got {reason!r}")
        return self._call("POST", f"/api/v1/enclaves/{enclave_id}/revoke", {"reason": reason})

    def reinstate_enclave(self, enclave_id: str) -> dict[str, Any]:
        """Readmits the node of a revoked enclave - 200 ``{enclave_id, tenant_id,
        node_id, revocations_reinstated, enclave_revoked, audited}``.

        A revocation is sticky to the node (its ``node_id``,
        measurement and hostname): its next enrolment is refused with
        ``OCCAM_ERR_010`` until an administrator calls this. The revoked enclave
        stays revoked; the node enrols again as a new one. Administrators only
        (403 otherwise); 404 when no revocation of that enclave is recorded,
        409 when the node has none outstanding; audited first
        (``enclave.node_reinstated``, 503 ``OCCAM_ERR_016`` without the entry).
        """
        return self._call("POST", f"/api/v1/enclaves/{enclave_id}/reinstate")

    def delete_enclave(self, enclave_id: str) -> dict[str, Any]:
        """Deletes a **revoked** enclave - 200 ``{id, deleted, revocation_retained}``.

        A live enclave is refused with 409. The revocation, for its part,
        survives the deletion: without that, deleting would amount to
        un-revoking, and the public lookup would answer "never revoked".

        With ``retries``, a retry that meets 404 after an attempt whose answer
        was lost (the request sent and no answer read, or a 504) is reported
        as done: an inference (absent now; that attempt may have deleted it,
        or it was never there), not the service's answer. It then returns
        ``{"id": …, "deleted": True, "revocation_retained": True, "answer_lost": True}``
        (the service keeps every deleted enclave's revocation).
        """
        return self._delete(f"/api/v1/enclaves/{enclave_id}", done={
            "id": enclave_id, "deleted": True, "revocation_retained": True, "answer_lost": True})

    # ── revocations ─────────────────────────────────────────────────────

    def list_revocations(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """The revocation list, newest first - ``GET /api/v1/revocations``.

        Rows ``{jti, enclave_id, tenant_id, enclave_name, reason,
        revoked_at}``, every page (an older service that does not page
        answers its 100 newest), one per revoked result and one per enclave
        revoked: ``jti`` is ``None`` on the enclave's own row.
        ``enclave_name`` is the enclave's ``node_id``, ``None`` once the
        enclave's row is deleted. The tenant's own (a tenant token), or any
        tenant's for an administrator naming ``tenant_id``. The durable
        answer the revocation stream replays only an hour of.
        """
        return self._paged("/api/v1/revocations", {"tenant_id": tenant_id})

    def open_revocation_stream(
        self,
        *,
        last_event_id: str | None = None,
        idle_timeout: float = _revocation_stream.IDLE_TIMEOUT_SECS,
    ) -> _revocation_stream.RevocationStream:
        """Opens ``GET /api/v1/revocations/stream`` and returns it to iterate.

        The stream is the token's tenant's: open it with the tenant's own
        client, never an administrator's, whose token hears the system
        tenant's revocations only. ``last_event_id`` is the ``event_id`` of
        the last :class:`~occam.revocation_stream.Revocation` read before a
        reconnection; the server replays at most an hour after it. The
        socket's timeout is ``idle_timeout`` (45 s, three missed keep-alives):
        a longer silence raises :class:`TimeoutError` while iterating, and the
        server closing the stream :class:`~occam.errors.StreamEnded`. Each
        call asks for a token as every other call does, so a reconnection
        renews an expiring one.

        Raises :class:`ApiError` when the service refuses (401, 503...) or
        cannot be reached, or answers something other than an event stream.
        """
        headers = {
            "Authorization": "Bearer " + self._bearer(),
            "Accept": "text/event-stream",
            "Cache-Control": "no-store",
        }
        if last_event_id is not None:
            headers["Last-Event-ID"] = last_event_id
        path = _revocation_stream.STREAM_PATH
        req = urllib.request.Request(self.endpoint + path, headers=headers)  # noqa: S310
        try:
            resp = _https.open_request(req, timeout=idle_timeout, context=self._ctx, follow_redirects=False)
        except urllib.error.HTTPError as exc:
            raise self._api_error(exc, "GET", path) from exc
        except OSError as exc:
            raise OccamConnectionError(0, f"the control plane is unreachable: {exc}", method="GET",
                                       path=path) from exc
        ctype = resp.headers.get("Content-Type", "")
        if not ctype.startswith("text/event-stream"):
            resp.close()
            raise ApiError(0, f"Content-Type {ctype!r}, not an event stream", method="GET", path=path)
        return _revocation_stream.RevocationStream(resp)

    # ── agent certificates ──────────────────────────────────────────────

    def list_certificates(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """The issued agent certificates, newest first, every page.

        One per enrolment and per renewal, revoked and superseded ones
        included. Each carries ``serial_number`` - canonical hex, what
        :meth:`revoke_certificate` takes - ``enclave_id``, what
        :meth:`revoke_enclave` takes, and ``id``, the certificate row's own and
        **not** an enclave id; ``status`` (``active``, ``expired``,
        ``revoked``), ``not_before``, ``not_after``, ``issued_at``,
        ``revoked_at`` and ``revoke_reason`` (``superseded`` for the one a
        renewal replaced). An older service lists enclaves here, its
        ``serial_number`` an enclave id.

        The service answers a bare array here, not ``{"data": [...]}``; any
        other shape is an :class:`ApiError`, never ``[]``. Read ``limit``
        rows at a time from ``offset`` until a page is shorter. A
        certificate issued between two requests moves every row down by
        one, so the next page starts with rows already read: they are
        dropped and the reading goes on. An older service that does not
        page answers its 100 newest whatever the offset, which is
        recognised by a page with no row that was not already read, and
        ends the reading.
        """
        path = "/api/v1/pki/certs"
        out: list[dict[str, Any]] = []
        seen: set[Any] = set()
        offset = 0
        while True:
            resp = self._call("GET", path, query={"tenant_id": tenant_id, "offset": offset, "limit": _PAGE})
            if not isinstance(resp, list):
                raise ApiError(0, "certificate list response is not an array", method="GET", path=path)
            fresh = [r for r in resp if not (isinstance(r, dict) and r.get("id") in seen)]
            if resp and not fresh:
                return out
            out.extend(fresh)
            seen.update(r.get("id") for r in fresh if isinstance(r, dict))
            offset += len(resp)
            if len(resp) < _PAGE:
                return out

    def revoke_certificate(self, serial: str, reason: str = "admin_revoked") -> dict[str, Any]:
        """Revokes ONE certificate by its serial - 200 ``{"revoked": true, "serial", "enclave_id"}``.

        The enclave stays enrolled and its other certificates keep working;
        this one stops being admitted within the service's revocation cache
        TTL, about ten seconds. To revoke the node itself, use
        :meth:`revoke_enclave`. ``serial`` is a listing's ``serial_number`` or
        what ``openssl x509 -noout -serial`` prints; the service ignores
        colons, a ``0x`` and leading zero octets. An unknown serial, another
        tenant's, and one already revoked are one answer, :class:`NotFound`.

        ``reason`` is one of :data:`REVOCATION_REASONS`. The audit entry is
        written first; when it cannot be, nothing is revoked (503
        ``OCCAM_ERR_016``).
        """
        if reason not in REVOCATION_REASONS:
            raise ValueError(f"reason must be one of {REVOCATION_REASONS}, got {reason!r}")
        quoted = urllib.parse.quote(serial.strip(), safe="")
        return self._call("POST", f"/api/v1/pki/certificates/{quoted}/revoke", {"reason": reason})

    def certificate_revocation(self, serial: int | str) -> RevocationStatus:
        """The **public** answer about one agent certificate - ``GET /.well-known/revocations/certificates/{serial}``.

        What a Relying Party that terminates the agent's mTLS asks, sent to
        this client's endpoint **without** the bearer token (the route is
        outside authentication; the TLS setting of the client applies). The
        same function as :func:`occam.verify.check_certificate_revocation`,
        with the same answer and the same refusals: ``revoked`` or
        ``not_listed``, and :class:`~occam.errors.RevocationCheckFailed` for
        anything else - never a silent "not revoked".

        ``serial`` is a listing's ``serial_number``, what ``openssl x509
        -noout -serial`` prints, or ``cert.serial_number`` as an int.
        """
        return _certificate_revocation_at(self.endpoint, serial, timeout=self._timeout, context=self._ctx)

    # ── the tenant CA ───────────────────────────────────────────────────

    def get_ca(self, tenant_id: str | None = None) -> dict[str, Any]:
        """The tenant's CAs - ``GET /api/v1/pki/ca``.

        ``ca_cert`` (base64url DER), ``key_id`` and ``expires_at`` describe the
        **live** CA, the one every certificate is issued under, with its
        ``epoch`` (1 until the first rotation) and ``subject``. ``previous``
        lists the CAs a planned rotation retired whose certificates may still
        be presented, each until its ``trusted_until``; ``bundle_pem`` is all
        of them, then the regional root, PEM. An older service answers
        without ``epoch``, ``subject``, ``previous`` and ``bundle_pem``.

        A tenant reads its own; an administrator names the tenant
        (``tenant_id``; 400 without). :class:`NotFound` when the tenant has no
        CA yet - its first is created at its first enrolment.
        """
        return self._call("GET", "/api/v1/pki/ca", query={"tenant_id": tenant_id})

    def rotate_ca(self, mode: str, *, from_epoch: int, tenant_id: str | None = None) -> dict[str, Any]:
        """Rotates the tenant's CA - ``POST /api/v1/pki/rotate`` - and returns
        ``{tenant_id, mode, previous, current, certificates_revoked, audited}``.

        ``from_epoch`` (required) is the epoch of the CA you rotate from: ``get_ca()["epoch"]``.
        The service compares it with the live CA under the lock of the
        rotation's transaction and rotates nothing on another epoch: a 409
        :class:`ApiError` whose message names the epoch in force. So the
        same call made again after a lost answer rotates once.

        A new key in OKMS under a new name and a new CA certificate signed by
        the regional root; every certificate is issued under it from then on,
        renewals included. No key is rotated in place (``rotate`` on a KMS key
        stays refused, 409). ``mode`` is one of :data:`CA_ROTATION_MODES`:

        - ``"planned"`` - the previous CA stays trusted until its last
          certificate expires (``previous["trusted_until"]``); each agent moves
          to the new CA at its next renewal, and nothing is revoked.
        - ``"compromise"`` - the same, and every certificate of the tenant not
          yet revoked is revoked at once, expired ones included
          (``certificates_revoked``): each agent is refused, then enrols again
          with its enrolment credential.

        A tenant rotates its own CA; an administrator names the tenant
        (``tenant_id``; 400 without), and a tenant naming another is refused
        (403). A tenant's own caller is refused (409, the retired keys named
        in the message) once two keys earlier rotations retired are still in
        OKMS: each rotation creates a key and only an administrator deletes
        one, so it deletes them or rotates itself (an administrator is never
        bounded). The ``pki.rotation`` audit entry is written first: without it
        nothing rotates (503 ``OCCAM_ERR_016``). :class:`NotFound` when the
        tenant has no CA yet; 409 when the live CA is not at ``from_epoch``
        or another rotation committed first. A 502 or a 504, or a timeout
        here, means the answer was lost, not that nothing happened: read
        :meth:`get_ca` before calling again. The same call again is refused
        409 if the first committed; a call naming the new epoch is a second
        rotation (this method never retries). The previous key stays in OKMS
        until it is deleted (``DELETE /api/v1/kms/keys/{name}``, an
        administrator's). An older service answers 501, or refuses the
        ``from_epoch`` field (400).
        """
        if mode not in CA_ROTATION_MODES:
            raise ValueError(f"mode must be one of {CA_ROTATION_MODES}, got {mode!r}")
        if isinstance(from_epoch, bool) or not isinstance(from_epoch, int) or not 1 <= from_epoch <= 0xFFFF_FFFF:
            raise ValueError(f"from_epoch must be the CA's epoch, an integer from 1, got {from_epoch!r}")
        body = {"mode": mode, "from_epoch": from_epoch}
        return self._call("POST", "/api/v1/pki/rotate", body, query={"tenant_id": tenant_id})

    # ── the regional root ───────────────────────────────────────────────

    def get_roots(self) -> dict[str, Any]:
        """The region's roots still trusted - ``GET /api/v1/pki/root``.

        ``{region, current, previous, bundle_pem}``: ``current`` is the live
        root (``epoch``, ``key_ref``, ``subject``, ``not_before``,
        ``not_after``, ``sha256``, ``root_cert`` base64url DER), ``previous``
        each root a rotation retired that is not retired yet, each until its
        ``trusted_until``, and ``bundle_pem`` all of them, the live one
        first: what the ingress trusts, and what a party pinning the root
        trusts through a rotation. :class:`NotFound` before the first
        enrolment created the root. An older service answers
        :class:`NotFound` too.
        """
        return self._call("GET", "/api/v1/pki/root")

    def rotate_root(self, mode: str, *, from_epoch: int) -> dict[str, Any]:
        """Rotates the regional root - ``POST /api/v1/pki/root/rotate``, an
        administrator's - and returns ``{region, mode, previous, current,
        tenant_cas_reissued, certificates_revoked, next_step, audited}``.

        A new key in OKMS under the next epoch's name
        (``REGION_<region>_E<n>_ROOT_PKI``) and a new self-signed root;
        every live tenant CA is re-issued under it, with its key, epoch and
        subject unchanged, so the certificates already issued keep naming
        their CA. ``from_epoch`` is the live root's epoch,
        ``get_roots()["current"]["epoch"]``: another epoch rotates nothing (a
        409 :class:`ApiError` naming the epoch in force), so the same call
        made again after a lost answer rotates once. ``mode`` is one of
        :data:`ROOT_ROTATION_MODES`:

        - ``"planned"`` - the previous root and the tenant CAs it signed
          stay trusted (``previous["trusted_until"]``) until the last
          certificate chaining to them expires, or until :meth:`retire_root`;
          each agent moves to the new root at its next renewal, and nothing
          is revoked.
        - ``"compromise"`` - the previous root is trusted until now, and
          every certificate of the region not yet revoked is revoked
          (``certificates_revoked``): each agent enrols again.

        The ingress trusts the new root only once its secret is rewritten:
        ``next_step`` says how (the operator's deployment, with its agent CA
        option). The
        ``pki.root_rotation`` audit entry is written first (503
        ``OCCAM_ERR_016`` and nothing rotated without it). 403 for anyone but
        an administrator; :class:`NotFound` when the region has no root yet.
        A 502, a 504 or a timeout means the answer was lost: read
        :meth:`get_roots` before calling again (this method never retries).
        """
        if mode not in ROOT_ROTATION_MODES:
            raise ValueError(f"mode must be one of {ROOT_ROTATION_MODES}, got {mode!r}")
        if isinstance(from_epoch, bool) or not isinstance(from_epoch, int) or not 1 <= from_epoch <= 0xFFFF_FFFF:
            raise ValueError(f"from_epoch must be the live root's epoch, an integer from 1, got {from_epoch!r}")
        return self._call("POST", "/api/v1/pki/root/rotate", {"mode": mode, "from_epoch": from_epoch})

    def retire_root(self, epoch: int) -> dict[str, Any]:
        """Ends the trust of a root a rotation retired -
        ``POST /api/v1/pki/root/retire``, an administrator's - and returns
        ``{region, retired, tenant_cas_untrusted, next_step, audited}``.

        Refused (409 :class:`ApiError`) while ``epoch`` is the live root's,
        when that root is not trusted any more, and while an unrevoked
        agent certificate that has not expired still chains to it - the
        message counts them; they move to the new root at their next
        renewal. The ``pki.root_retired`` audit entry is written first. Then
        rewrite the ingress's trusted roots (``next_step``). The root's key
        stays in OKMS until an administrator deletes it.
        """
        if isinstance(epoch, bool) or not isinstance(epoch, int) or not 1 <= epoch <= 0xFFFF_FFFF:
            raise ValueError(f"epoch must be a root's epoch, an integer from 1, got {epoch!r}")
        return self._call("POST", "/api/v1/pki/root/retire", {"epoch": epoch})

    # ── attestation results ─────────────────────────────────────────────

    def list_attestations(
        self,
        *,
        tenant_id: str | None = None,
        status: str | None = None,
        tee_type: str | None = None,
        latest: int | None = None,
        fail_code: str | None = None,
        since: datetime | str | None = None,
        until: datetime | str | None = None,
    ) -> list[dict[str, Any]]:
        """The attestation records, all pages. ``status``: ``pass`` or ``fail``.
        Each carries ``fail_reason``, why it failed, and ``fail_code``, that
        refusal's stable code (one of :data:`FAIL_CODES`) - both ``None`` when
        it passed. Branch on ``fail_code``; ``fail_reason`` is prose.
        Each also carries ``role``, the attested enclave's derived role (see
        :meth:`list_enclaves`), ``unknown`` once the enclave is deleted, and
        ``tcb_posture``, the result's ``cpu_claims.tcb_posture`` as stored
        (``None`` when there is none; absent from an older service). The
        service filters by it (``?tcb_posture=``, ``?advisory=``,
        ``?enclave_id=``), which this method does not pass.

        ``fail_code=`` lists only the refusals of that code, filtered by the
        service (``?fail_code=``), which refuses a value that is not a code
        with a 400 :class:`ApiError` naming the codes. Every record returned is
        checked to carry that code: a service that predates the filter ignores
        it and answers every record, which raises :class:`ApiError` here rather
        than passing for the refusals asked for. The code is trimmed; an empty
        one is a ``ValueError`` (the service would read it as no filter).

        ``latest=n`` instead returns the ``n`` most recent (1 to 100), in a
        single request, newest first (``sort_by=created_at``,
        ``sort_order=desc``, that is ``attested_at``). A fleet that attests
        every few minutes accumulates thousands of rows: reading them all to
        take the last one is not an option.

        ``since`` and ``until`` list one period, filtered by the service
        (``?from=``, ``?to=``) as :meth:`enclave_history` describes: attested
        from ``since`` (included) and before ``until`` (not included), an
        aware ``datetime`` or an RFC 3339 date-time with its offset. With
        ``latest=n``, the ``n`` most recent of the period. Every record
        returned is checked to lie in it; a service that predates the filter
        raises :class:`ApiError`.
        """
        path = "/api/v1/attestations"
        start, end = _period(since, until)
        if fail_code is not None:
            # The service trims it and reads an empty one as no filter, which
            # would answer every record: refused here instead.
            fail_code = fail_code.strip()
            if not fail_code:
                raise ValueError("fail_code must name a code (see FAIL_CODES), not be empty")
        query: dict[str, Any] = {
            "tenant_id": tenant_id, "status": status, "tee_type": tee_type, "fail_code": fail_code,
            **_period_query(start, end),
        }
        if latest is None:
            records = self._paged(path, query)
        else:
            if not 1 <= latest <= _PAGE:
                raise ValueError(f"latest must be between 1 and {_PAGE}, got {latest}")
            query.update({"sort_by": "created_at", "sort_order": "desc", "offset": 0, "limit": int(latest)})
            records = self._list(path, query)
        if fail_code is not None:
            other = next((r for r in records if r.get("fail_code") != fail_code), None)
            if other is not None:
                raise ApiError(
                    0,
                    f"asked for the refusals coded {fail_code!r} and got a record coded "
                    f"{other.get('fail_code')!r}: the service did not filter on fail_code "
                    "(an older service ignores it), so the list is not what was asked",
                    method="GET", path=path,
                )
        return _held_to_period(records, start, end, "GET", path)

    def get_attestation(self, attestation_id: str) -> dict[str, Any]:
        """One attestation record, with ``fail_reason`` and ``fail_code`` as
        :meth:`list_attestations` describes them."""
        return self._call("GET", f"/api/v1/attestations/{attestation_id}")

    def get_attestation_jwt(self, attestation_id: str) -> str:
        """The signed result (ES256 JWT) of an attestation.

        To be verified with :func:`occam.verify.verify` like any Relying
        Party: having obtained it through the authenticated API does not
        exempt one from verifying it.
        """
        return self._call("GET", f"/api/v1/attestations/{attestation_id}/jwt")["jwt"]

    # ── audit ───────────────────────────────────────────────────────────

    def verify_audit_chain(
        self,
        tenant_id: str,
        *,
        from_seq: int | None = None,
        verify_legacy: bool = False,
        expected_head: dict[str, Any] | None = None,
        to_seq: int | None = None,
        expected_prev_hmac: str | None = None,
    ) -> dict[str, Any]:
        """Walks ONE PAGE of one tenant's audit chain and recomputes every MAC. Administrator.

        A page holds at most 10,000 entries. ``complete`` false means the
        range goes on: ask the next page with ``from_seq`` = the answer's
        ``next_from_seq`` and ``expected_prev_hmac`` = its ``last_hmac``, so
        that the page's first entry must link to the previous page's last
        one; :meth:`verify_audit_chain_all` does exactly that. A page is
        never ``valid`` on its own. ``to_seq`` bounds the walk.

        The answer's ``verdict`` is ``intact``, ``broken`` (``broken_at_seq``
        names the entry) or ``unverifiable`` (nothing broken, some entries not
        checkable), and ``valid`` is true only for ``intact``.

        ``from_seq`` starts the walk at that entry and takes its link to the
        entries before it as given; the answer then carries
        ``anchored_at_seq``, and says nothing about what came before. It is for
        a chain whose head was purged, or whose oldest entries were MACed by
        an early build that got the timestamp and ``seq`` wrong.

        A 503 is a walk that could not run (audit-svc or the KMS unreachable),
        never a verdict on the chain.

        ``expected_head`` is a ``head`` (``{"seq", "hmac"}``) kept, off the
        service, from an earlier answer: the answer's ``expected_head`` then
        says ``matched``, ``purged`` (removed by a recorded purge), ``missing``
        or ``differs`` - the last two a break. A head only shows removals back
        to it, so keep the head of every check and present the previous one.
        An older service answers without ``head`` and ignores the kept one.
        """
        head_seq = head_hmac = None
        if expected_head is not None:
            try:
                head_seq = int(expected_head["seq"])
                head_hmac = str(expected_head["hmac"])
            except (KeyError, TypeError, ValueError) as exc:
                raise ValueError(
                    "expected_head is a head as the service answers it: {'seq': int, 'hmac': str}"
                ) from exc
        return self._call(
            "POST",
            "/api/v1/audit/verify",
            query={
                "tenant_id": tenant_id,
                "from_seq": from_seq,
                # serde reads `true`, not Python's `True`.
                "verify_legacy": "true" if verify_legacy else None,
                "expected_head_seq": head_seq,
                "expected_head_hmac": head_hmac,
                "to_seq": to_seq,
                "expected_prev_hmac": expected_prev_hmac,
            },
        )

    def verify_audit_chain_all(
        self,
        tenant_id: str,
        *,
        verify_legacy: bool = False,
        expected_head: dict[str, Any] | None = None,
        max_pages: int = 10_000,
    ) -> dict[str, Any]:
        """Walks one tenant's WHOLE audit chain, page after page. Administrator.

        Each page after the first starts at the previous page's
        ``next_from_seq`` and is anchored on its ``last_hmac``
        (``expected_prev_hmac``), so the pages are verified as one walk from
        genesis. Stops at the first page that is ``broken`` or ``complete``.
        The answer is the last page's, with ``entries_verified`` and
        ``entries_unverifiable`` summed over every page, ``pages`` their
        number, and ``valid`` true only when every page was intact and the
        walk reached the end. ``expected_head`` is sent with the first page
        only (it judges the chain's newest entry, whatever the page).

        Raises ``RuntimeError`` when a page answers ``complete`` false
        without where to go on, or after ``max_pages`` pages.
        """
        verified = unverifiable = 0
        intact = True
        kept_head = None
        from_seq: int | None = None
        prev: str | None = None
        for page in range(1, max_pages + 1):
            answer = self.verify_audit_chain(
                tenant_id,
                from_seq=from_seq,
                verify_legacy=verify_legacy,
                expected_head=expected_head if page == 1 else None,
                expected_prev_hmac=prev,
            )
            if page == 1:
                kept_head = answer.get("expected_head")
            verified += int(answer.get("entries_verified") or 0)
            unverifiable += int(answer.get("entries_unverifiable") or 0)
            if answer.get("verdict") != "intact":
                intact = False
            # An answer without `complete` is an older service's, which walks
            # the whole chain in one answer or refuses it.
            done = answer.get("complete", True)
            if answer.get("verdict") == "broken" or done:
                result = dict(answer)
                result["entries_verified"] = verified
                result["entries_unverifiable"] = unverifiable
                result["pages"] = page
                if kept_head is not None:
                    result["expected_head"] = kept_head
                    if kept_head in ("missing", "differs"):
                        result["verdict"] = "broken"
                        intact = False
                if result.get("verdict") != "broken" and unverifiable:
                    result["verdict"] = "unverifiable"
                result["valid"] = bool(intact and done and result.get("verdict") == "intact")
                return result
            from_seq = answer.get("next_from_seq")
            prev = answer.get("last_hmac")
            if from_seq is None or not prev:
                raise RuntimeError(
                    "an audit verification page answered complete=false without "
                    "next_from_seq and last_hmac: nothing to chain the next page onto"
                )
        raise RuntimeError(f"the audit chain did not end within {max_pages} pages")

    def list_audit(
        self,
        *,
        tenant_id: str | None = None,
        action: str | None = None,
        actor_type: str | None = None,
        enclave_id: str | None = None,
        limit: int | None = None,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """Audit entries, newest first, their details **decrypted** - ``GET /api/v1/audit``.

        Any authenticated caller: a tenant sees its own entries and nothing
        else (``tenant_id`` is ignored for it); an administrator sees the
        whole fleet, or one tenant with ``tenant_id``. api-gw proxies
        audit-svc, which decrypts each entry's details with its tenant's key.

        Each entry is ``{id, timestamp, actor, action, resource_type,
        resource_id, details, ip_address}`` (api-gw's ``transform_entry``):
        ``id`` is the entry's ``seq`` as a string; ``actor`` is the actor's
        **id** (a subject, an enclave id, a tenant id), not its type;
        ``resource_id`` is the enclave id or ``""``; ``details`` is the
        decrypted text - JSON text when the stored plaintext was JSON,
        otherwise audit-svc's base64url of it; ``ip_address`` is always
        ``""``. The entry does not carry its tenant.

        :param action: dot notation, e.g. ``enrollment.completed``.
        :param actor_type: ``admin``, ``user``, ``client``, ``agent`` or
            ``system``; anything else is refused here.
        :param enclave_id: a UUID.
        :param limit: one page of ``limit`` (1 to 200) entries from
            ``offset`` instead of every page.

        **How the service filters.** audit-svc filters in SQL before it
        pages, ``total`` counts the matches, and a value that names no action
        or actor type is refused with 400 (:class:`ApiError`). An older
        service pages first, filters each page afterwards, reports the
        unfiltered ``total``, and drops a value it does not recognise -
        returning every entry. This method works against both: it walks the pages by ``total`` rather than stopping at a short
        one, and keeps only the entries whose ``action`` and ``resource_id``
        match what you asked, which changes nothing once the service filters.
        ``actor_type`` cannot be re-checked here - the entry carries the
        actor's id, not its type - hence the local check of its value. With
        ``limit``, against an older service, ``offset`` and
        ``limit`` count entries **before** the filter, so a page can hold
        fewer matches than exist; with it, they count matches. An entry
        written during the walk shifts the pages; the repeat it causes is
        dropped by ``id``.
        """
        if actor_type is not None and actor_type not in _AUDIT_ACTOR_TYPES:
            raise ValueError(f"actor_type must be one of {_AUDIT_ACTOR_TYPES}, got {actor_type!r}")
        enclave = str(uuid.UUID(enclave_id)) if enclave_id is not None else None
        query: dict[str, Any] = {
            "tenant_id": tenant_id, "action": action, "actor_type": actor_type, "enclave_id": enclave,
        }
        path = "/api/v1/audit"

        def keep(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
            return [
                r for r in rows
                if (action is None or r.get("action") == action)
                and (enclave is None or r.get("resource_id") == enclave)
            ]

        if limit is not None:
            if not 1 <= limit <= _AUDIT_PAGE_MAX:
                raise ValueError(f"limit must be between 1 and {_AUDIT_PAGE_MAX}, got {limit}")
            resp = self._call("GET", path, query={**query, "offset": int(offset), "limit": int(limit)})
            return keep(self._data(resp, "GET", path))

        filtered = action is not None or actor_type is not None or enclave is not None
        out: list[dict[str, Any]] = []
        ids: set[Any] = set()
        at = 0
        while True:
            resp = self._call("GET", path, query={**query, "offset": at, "limit": _PAGE})
            page = self._data(resp, "GET", path)
            for row in keep(page):
                if row.get("id") not in ids:
                    ids.add(row.get("id"))
                    out.append(row)
            at += _PAGE
            total = resp.get("total")
            if isinstance(total, int) and not isinstance(total, bool):
                if at >= total:
                    return out
            elif filtered:
                raise ApiError(
                    0, "filtered audit listing without a `total`: a short page cannot be told from the end",
                    method="GET", path=path,
                )
            elif len(page) < _PAGE:
                return out

    def export_audit_csv(
        self,
        *,
        tenant_id: str | None = None,
        action: str | None = None,
        actor_type: str | None = None,
        enclave_id: str | None = None,
    ) -> dict[str, Any]:
        """The audit log as a CSV file, now - ``GET /api/v1/audit/export.csv``.

        Returns ``{"csv": str, "truncated": bool, "filename": str | None,
        "details_withheld": int | None}``: the file (RFC 4180, every field
        quoted, header
        ``id,timestamp,actor,action,resource_type,resource_id,details``, the
        columns of :meth:`list_audit` without ``ip_address``, details
        decrypted); ``truncated`` from the service's
        ``X-Occam-Export-Truncated`` header, true when the file stopped at the
        service's cap of 50,000 entries; the name its
        ``Content-Disposition`` suggests; ``details_withheld`` from
        ``X-Occam-Export-Details-Withheld``.

        **Legacy entries** (``details_format = 1``, each sealed by one OKMS
        call and never re-sealed) are exported
        with their other columns and :data:`AUDIT_LEGACY_DETAILS_MARKER` in
        place of their details: the export does not open them, and
        ``details_withheld`` counts them. An older service sends no such
        header, and ``details_withheld`` is then ``None``; it opens every entry, one OKMS
        call each, and over thousands of them answers 503 ``OCCAM_ERR_012``. Count
        withheld rows by ``details_withheld``, not by the marker's text.
        :meth:`list_audit` still opens them, one OKMS call each. The marker
        says nothing about the row: :meth:`verify_audit_chain` does.

        Scoped and filtered like :meth:`list_audit`: a tenant gets its own
        entries, an administrator the fleet or ``tenant_id``'s; ``action``,
        ``actor_type`` and ``enclave_id`` as there (``actor_type`` and
        ``enclave_id`` checked here; an unknown ``action`` is the service's
        400). **Audited before it is sent**: the service records
        ``audit.export_requested`` under the caller's own tenant and, when it
        cannot, sends nothing (503 ``OCCAM_ERR_016``, an :class:`ApiError`).

        **Filtered exports need a service that filters in SQL**: api-gw pages by
        audit-svc's filtered ``total`` and sets ``truncated`` only when more
        entries matched than the file holds. Against an older service a
        filtered export can stop at the first short page and say
        ``truncated`` false over an incomplete file; an unfiltered export is
        complete on both (up to the cap).

        A success that is not ``text/csv``, or that lacks the truncation
        header, raises :class:`ApiError`: a file that cannot say whether it is
        complete is not handed over as if it were. So does a
        ``X-Occam-Export-Details-Withheld`` that is not a whole number.
        """
        if actor_type is not None and actor_type not in _AUDIT_ACTOR_TYPES:
            raise ValueError(f"actor_type must be one of {_AUDIT_ACTOR_TYPES}, got {actor_type!r}")
        enclave = str(uuid.UUID(enclave_id)) if enclave_id is not None else None
        path = "/api/v1/audit/export.csv"
        body, headers = self._send(
            "GET", path,
            query={"tenant_id": tenant_id, "action": action, "actor_type": actor_type, "enclave_id": enclave},
            limit=_https.MAX_EXPORT_BYTES,
        )
        ctype = (headers.get("Content-Type") or "").lower()
        if not ctype.startswith("text/csv"):
            raise ApiError(0, f"audit export answered {ctype or 'no content type'}, not text/csv", method="GET", path=path)
        flag = (headers.get("X-Occam-Export-Truncated") or "").strip().lower()
        if flag not in ("true", "false"):
            raise ApiError(
                0, "audit export without X-Occam-Export-Truncated: cannot tell whether the file is complete",
                method="GET", path=path,
            )
        withheld_header = headers.get(_AUDIT_DETAILS_WITHHELD_HEADER)
        withheld: int | None = None
        if withheld_header is not None:
            text = withheld_header.strip()
            if not (text.isascii() and text.isdigit()):
                raise ApiError(
                    0, f"audit export with {_AUDIT_DETAILS_WITHHELD_HEADER} {withheld_header!r}, not a whole number",
                    method="GET", path=path,
                )
            withheld = int(text)
        disposition = headers.get("Content-Disposition") or ""
        _, sep, rest = disposition.partition('filename="')
        filename = rest.split('"', 1)[0] if sep else None
        return {
            "csv": body.decode("utf-8"), "truncated": flag == "true", "filename": filename or None,
            "details_withheld": withheld,
        }

    def start_audit_export(
        self,
        destination: Mapping[str, Any],
        *,
        format: str = "csv",  # noqa: A002 - the body's own field name
        from_: str | datetime | None = None,
        to: str | datetime | None = None,
        tenant_id: str | None = None,
    ) -> dict[str, Any]:
        """Starts an **archival** export to your S3 bucket or syslog host - ``POST /api/v1/audit/export``, 202.

        Nothing is downloaded: audit-svc writes to ``destination``, which it
        requires (the service answers 501 without one). ``destination`` is
        audit-svc's ``Destination``: ``{"type": "s3", "bucket", "prefix",
        "region", "endpoint"?}`` or ``{"type": "syslog", "host", "port",
        "use_tls", "facility"?}``. For a file in your hands, use
        :meth:`export_audit_csv`.

        One tenant per job: a tenant exports its own; an administrator must
        name ``tenant_id`` (400 otherwise). ``format`` is ``csv`` or ``json``.
        ``from_`` and ``to`` bound the window (the body's ``from``/``to``);
        audit-svc reads them as RFC 3339, so a ``datetime`` must be
        timezone-aware. Audited first (``audit.export_requested``; 503
        ``OCCAM_ERR_016`` without the entry, and no job).

        Returns ``{job_id, status: "pending", format, message}``.

        ``job_id`` is audit-svc's, and an answer that names none is a 502
        (:class:`ApiError`) rather than an invented id. An older service
        substitutes a random UUID, so :meth:`audit_export` on it fails (the
        export itself is started).
        """
        if format not in ("csv", "json"):
            raise ValueError(f"format must be 'csv' or 'json', got {format!r}")
        if not isinstance(destination, Mapping):
            raise TypeError("destination must be a mapping such as {'type': 's3', ...}")
        body: dict[str, Any] = {"format": format, "destination": dict(destination)}
        for key, value in (("from", from_), ("to", to)):
            if isinstance(value, datetime):
                if value.tzinfo is None:
                    raise ValueError(f"{key}: a naive datetime; audit-svc reads RFC 3339 with an offset")
                body[key] = value.isoformat()
            elif value is not None:
                body[key] = value
        return self._call("POST", "/api/v1/audit/export", body, query={"tenant_id": tenant_id})

    def audit_export(self, job_id: str, *, tenant_id: str | None = None) -> dict[str, Any]:
        """The state of an archival export job - ``GET /api/v1/audit/export/{job_id}``.

        Returns audit-svc's ``JobStatus`` (the ``data`` of its answer, which
        api-gw passes through): ``job_id``, ``tenant_id``, ``status``
        (``pending``, ``running``, ``completed``, ``failed``),
        ``entries_exported``, ``total_entries``, ``destination``,
        ``created_at``, ``completed_at``, ``error``.

        A tenant reads its own jobs. An administrator reads the jobs of the
        tenant it names with ``tenant_id``, or any job when it names none. An
        unknown id is :class:`NotFound`, like another tenant's job (an older
        service answers 404 to an administrator's job for a named tenant, and
        500 to an unknown id). The service keeps job states in its database,
        read by every replica (an older service held them in one replica's
        memory: a poll could then reach the other replica and be answered
        :class:`NotFound`). It keeps a tenant's newest 200 jobs: an older
        finished one is :class:`NotFound`. See :meth:`start_audit_export` about the
        ``job_id`` an older service returns.
        """
        path = f"/api/v1/audit/export/{urllib.parse.quote(job_id, safe='')}"
        resp = self._call("GET", path, query={"tenant_id": tenant_id})
        data = resp.get("data") if isinstance(resp, dict) else None
        if not isinstance(data, dict):
            raise ApiError(0, "export job answer without a `data` object", method="GET", path=path)
        return data

    # ── secrets ─────────────────────────────────────────────────────────

    def list_secrets(self, tenant_id: str | None = None) -> list[dict[str, Any]]:
        """The names, each one's policy and the timestamps - never the values.

        Every page, by tenant then name (100 rows a request). A service that
        does not page this list answers every row in its one answer, read
        once.

        Each row also says ``require_gpu_evidence``: whether a release requires a result whose GPUs NRAS
        verified. A row without the key comes from an older service, which
        holds no such requirement. And ``is_share`` (absent from an older
        service): whether the service holds
        one share of a split secret, the other being the customer's.
        """
        return self._paged("/api/v1/secrets", {"tenant_id": tenant_id})

    def put_secret(
        self,
        name: str,
        value_b64: str,
        policy_id: str,
        *,
        is_share: bool = False,
        tenant_id: str | None = None,
        require_gpu_evidence: bool | None = None,
        acknowledge_operator_access: bool = False,
    ) -> None:
        """Stores a secret, bound to the policy that will condition its release - 204.

        ``value_b64`` is base64url. ``is_share=True`` declares a share of a
        2-of-2 split secret (:func:`occam.secret_split.split`): if the policy
        requires splitting, storing a whole secret is **refused**, and that is
        the property that makes oCCAM alone release nothing useful. The
        service cannot verify the declaration - a share and a secret are the
        same bytes - it records it and repeats it at release.

        ``require_gpu_evidence=True`` makes the service release the secret
        only on a result whose GPUs the service verified (through NVIDIA's
        NRAS, or against NVIDIA's reference values itself), at least as many
        as the deciding policy's ``gpu_min_count``: the weights key of a GPU image, which
        ``occam-image register`` stores so. ``None`` (the default) sends
        nothing and keeps what the service holds (``False`` for a new
        secret); ``False`` over a stored ``True`` is refused 409
        (:class:`ApiError`): delete the secret and store it again to lift
        the requirement. An older service ignores the field: read
        the secret back with :meth:`list_secrets` (``require_gpu_evidence``)
        before relying on it.

        ``acknowledge_operator_access=True`` is **required to store a secret
        whole** (``is_share=False``) and refused on a share (400
        ``OCCAM_ERR_014`` otherwise): a
        whole secret is sealed under the tenant's OKMS key, which the
        control plane's operator can open without any attestation, so the
        enclave protects the verdict and not that secret. Pass it only when
        you accept that; to keep a secret from the operator, split it with
        :func:`occam.secret_split.split` and store the share. The field is
        sent only when true, so a share's body is unchanged.

        ``name`` is 1 to 192 characters of ``A-Z a-z 0-9 . _ -``, the first a
        letter or a digit (400 ``OCCAM_ERR_014`` otherwise): refused here with :class:`ValueError`
        before anything is sent (:func:`secret_name_problem`).
        """
        problem = secret_name_problem(name)
        if problem is not None:
            raise ValueError(problem)
        body: dict[str, Any] = {"value_b64": value_b64, "policy_id": policy_id, "is_share": bool(is_share)}
        if acknowledge_operator_access:
            body["acknowledge_operator_access"] = True
        if tenant_id:
            body["tenant_id"] = tenant_id
        if require_gpu_evidence is not None:
            body["require_gpu_evidence"] = bool(require_gpu_evidence)
        self._call("PUT", f"/api/v1/secrets/{urllib.parse.quote(name, safe='')}", body)

    def release_secret(self, name: str, attestation_jwt: str) -> dict[str, Any]:
        """Releases a secret against an attestation result - ``POST /secrets/{name}/release``.

        Returns ``wrapped`` (encrypted to the key the enrolment quote committed
        to - the form to require) **or** ``value_b64`` (in the clear, TLS
        only; a current service never answers it: it refuses a result naming
        no encryption key and wraps to the keys the result names), plus
        ``enclave_id``, ``policy_id`` and ``is_share``, and ``receipt``: the
        release receipt,
        to check with :func:`occam.verify.verify_release_receipt` under the key
        its ``kid`` names, taken from that key's verified evidence. Every
        refusal is the same 403 with no detail, deliberately.

        This is the **operator** path, by token. An enclave goes through
        ``/v1/secrets/{name}/release`` with its mTLS certificate - the agent
        does that, not this SDK.
        """
        return self._call(
            "POST", f"/api/v1/secrets/{urllib.parse.quote(name, safe='')}/release", {"attestation_jwt": attestation_jwt}
        )

    def delete_secret(self, name: str, *, tenant_id: str | None = None) -> dict[str, Any] | None:
        """Deletes a secret - 204. An administrator names the tenant (409 if ambiguous).

        Returns ``None`` when the service answered the deletion. With
        ``retries``, a retry that meets 404 after an attempt whose answer was
        lost (the request sent and no answer read, or a 504) returns
        ``{"deleted": True, "answer_lost": True}`` instead: an inference (it
        is absent now; that attempt may have deleted it, or the name was
        never there), not the service's answer."""
        return self._delete(f"/api/v1/secrets/{urllib.parse.quote(name, safe='')}", query={"tenant_id": tenant_id},
                            done={"deleted": True, "answer_lost": True})
