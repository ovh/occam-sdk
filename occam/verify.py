"""Verify an oCCAM attestation result, on the Relying Party side.

# Why this module exists separately from the client

The product's thesis is that an attestation result is a standard JWT that
someone who did not write the service can validate. This module is that
claim put into practice: it **never** talks to the administration API,
carries no credential, and needs only public `GET`s - the key set, the
revocation lookups and, to start from nothing, the discovery document.

:func:`verify` itself makes none of them: it takes the key set as bytes. The
network helpers (:func:`fetch_jwks`, :func:`discover`,
:func:`check_revocation`, :func:`check_certificate_revocation`) are separate
calls a caller makes when it chooses to.

A Relying Party that must authenticate to verify a result verifies
nothing: it trusts.

# A third implementation, deliberately

``occam-verify`` (Rust) is already an independent reimplementation of
what the service produces, and that is intended: two implementations that
agree are worth more than one that confirms itself. This one is the third,
and it follows the **documented EAT profile** (the reference page *EAT
profile*) and not the service's code.

Where it must resemble its Rust twin is in its refusals: same rules, same
options with no default value.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import ssl
import time
import urllib.parse
import uuid
from dataclasses import dataclass, field
from typing import Any, Collection, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils

from . import _https, attest_binding, gpu_binding, tcb_posture as _tcb_posture
from ._b64 import b64url_decode
from .errors import RevocationCheckFailed, VerificationError
from .measurement import MEASUREMENT_HEX_LENGTHS

__all__ = [
    "RELEASE_RECEIPT_TYP",
    "RELEASE_RECEIPT_VERSION",
    "AttestationResult",
    "PolicyNotPassed",
    "ReleaseReceipt",
    "ResultLifetime",
    "RevocationStatus",
    "VerifyOptions",
    "audience_from_discovery",
    "check_certificate_revocation",
    "check_revocation",
    "discover",
    "fetch_jwks",
    "parse_snp_tcb_floor",
    "require_gpu",
    "require_signed_policy",
    "release_receipt_name_commitment",
    "require_snp_tcb",
    "require_tcb_posture",
    "result_lifetime_from_discovery",
    "revocation_url",
    "verify",
    "verify_release_receipt",
]


#: The composite TEE types and the CPU type each one's quote is verified as:
#: a composite result's ``cpu_claims.tee`` (EAT profile v3).
COMPOSITE_CPU_TEE = {"SEV_SNP_WITH_NVIDIA_GPU": "SEV_SNP", "TDX_WITH_NVIDIA_GPU": "TDX"}

#: The path of the profile a composite result names (EAT profile v3).
EAT_PROFILE_V3_PATH = "/eat/profile/v3"

#: The routes a GPU verdict can come from: ``nras`` (route A, NVIDIA's NRAS,
#: the only one deployed) and ``local`` (route B, reserved).
GPU_VERDICT_SOURCES = ("nras", "local")

#: The four components every SEV-SNP TCB level carries, in the order of the
#: service's floor spec (``OCCAM_SNP_MIN_TCB``, ``bl,tee,snp,ucode[,fmc]``).
#: Turin (EPYC 9005) adds a fifth, ``fmc``, which the spec writes last.
SNP_TCB_COMPONENTS = ("bl", "tee", "snp", "ucode")

#: The TEE types whose result carries a SEV-SNP TCB: ``SEV_SNP`` and the
#: composites whose CPU half it is (read from :data:`COMPOSITE_CPU_TEE`).
SEV_SNP_TEE_TYPES = ("SEV_SNP",) + tuple(k for k, v in COMPOSITE_CPU_TEE.items() if v == "SEV_SNP")

#: The TEE types whose result is Intel TDX: ``TDX`` and the composites whose
#: CPU half it is (read from :data:`COMPOSITE_CPU_TEE`).
TDX_TEE_TYPES = ("TDX",) + tuple(k for k, v in COMPOSITE_CPU_TEE.items() if v == "TDX")


def _b64url(data: str) -> bytes:
    """Decode base64url as JOSE writes it, strictly (:func:`occam._b64.b64url_decode`)."""
    return b64url_decode(data)


@dataclass(frozen=True)
class VerifyOptions:
    """What the caller must decide.

    No defaults, deliberately, and it is the same rule as on the Rust side: a
    field with a default value is a decision nobody made.

    :param issuer: the ``iss`` you pin.
    :param audience: your own identifier; the result must name it.
    :param expected_nonce: the nonce you supplied. ``None`` means you accept
        a replayable result - and you should be able to say why. An agent's
        periodic quote is identical byte for byte on every cycle, so without
        a nonce of your choosing a captured result stays valid for its whole
        lifetime. Draw it with :func:`occam.relying_party_nonce.new`: the
        service carries only 11 to 86 characters of base64url,
        the canonical encoding of 8 to 64 bytes, and refuses any other before
        a quote is taken (:func:`occam.relying_party_nonce.check` says why).
        It is compared here exactly, whatever its form.
    :param leeway_seconds: clock tolerance. Two minutes by default here
        because it is not a security decision but a fact of running a fleet;
        setting it to zero is legitimate if your clocks are reliable.
    :param allow_failed: return a genuine result whose ``policy_result`` is
        not ``pass`` instead of refusing it. ``False`` by default: a result
        the service signed for an enclave it refused is genuine and says
        "refused", and a caller that reads only the signature must not take
        it for an admission. Set it only to inspect refusals.
    :param require_bound_nonce: refuse a result whose ``eat_nonce`` the
        hardware did not sign. ``True`` requires ``eat_nonce_bound: true``:
        the enclave's quote committed to your nonce (attestation binding v2,
        :mod:`occam.attest_binding`), so the result's freshness toward you
        rests on the TEE's signature, verified in the measured decision plane,
        and not on a database row the operator can rewrite. A result from an
        agent of before (binding v1) carries no such claim and is refused.
        Requires ``expected_nonce``. ``False`` by default while the images in
        service are rebuilt; set it once your enclaves run a current agent.
    """

    issuer: str
    audience: str
    expected_nonce: str | None
    leeway_seconds: int = 120
    allow_failed: bool = False
    require_bound_nonce: bool = False

    def __post_init__(self) -> None:
        # ``issuer`` is a pin: a ``None`` (an unset environment variable)
        # or an empty string would turn the ``iss`` check off without a word.
        if not isinstance(self.issuer, str) or not self.issuer:
            raise ValueError(f"VerifyOptions.issuer must be a non-empty string, not {self.issuer!r}")
        # A None or empty audience is refused by verify() as a
        # VerificationError, so that a caller that falls back to
        # audience_from_discovery() (None when the discovery names no single
        # audience) or "" gets the refusal it handles, not a ValueError.
        if self.audience is not None and not isinstance(self.audience, str):
            raise ValueError(f"VerifyOptions.audience must be a string, not {self.audience!r}")
        if self.expected_nonce is not None and not isinstance(self.expected_nonce, str):
            raise ValueError(f"VerifyOptions.expected_nonce must be a string or None, not {self.expected_nonce!r}")
        if not isinstance(self.require_bound_nonce, bool):
            raise ValueError(f"VerifyOptions.require_bound_nonce must be a bool, not {self.require_bound_nonce!r}")
        if self.require_bound_nonce and self.expected_nonce is None:
            raise ValueError("VerifyOptions.require_bound_nonce needs expected_nonce: a nonce is bound to your request only if you chose it")


@dataclass
class AttestationResult:
    """The claims of a verified result.

    Only those the profile requires or recommends are typed. The rest remains
    in :attr:`other`: a verifier must **ignore** what it does not know, not
    refuse it, otherwise every new claim breaks old clients.
    """

    iss: str
    sub: str
    jti: str
    iat: int
    exp: int
    aud: list[str]
    tee_type: str | None = None
    #: ``cpu_claims.measurement``: the whole digest, lowercase hex - 96
    #: characters for SEV-SNP and TDX (SHA-384), 64 for a 32-byte value, under the EAT
    #: profile v2; under v1 a SEV-SNP or TDX result carried only
    #: the first 32 bytes, 64 characters. Compare it whole with the value you
    #: expect, never a prefix of it.
    measurement: str | None = None
    signer: str | None = None
    tcb_status: str | None = None
    nonce: str | None = None
    policy_id: str | None = None
    policy_result: str | None = None
    region: str | None = None
    other: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_claims(cls, claims: dict[str, Any]) -> "AttestationResult":
        """The result of claims **already verified** by the caller.

        The one construction :func:`verify` returns (``aud`` read as a list,
        ``measurement`` and ``tcb_status`` from ``cpu_claims``, every claim it
        does not type in :attr:`other`), for a caller that verified the token
        itself, as the share releaser does (``occam.share_releaser``).
        It checks nothing: never a substitute for :func:`verify`.
        """
        aud = claims.get("aud")
        aud_list = [aud] if isinstance(aud, str) else list(aud or [])
        known = {
            "iss", "sub", "jti", "iat", "exp", "nbf", "aud", "tee_type", "measurement",
            "signer", "tcb_status", "nonce", "policy_id", "policy_result", "region",
        }
        return cls(
            iss=claims.get("iss", ""),
            sub=claims.get("sub", ""),
            jti=claims.get("jti", ""),
            iat=int(claims.get("iat") or 0),
            exp=int(claims.get("exp") or 0),
            aud=aud_list,
            tee_type=claims.get("tee_type"),
            measurement=_cpu_claim(claims, "measurement"),
            signer=claims.get("signer"),
            tcb_status=_cpu_claim(claims, "tcb_status"),
            nonce=claims.get("nonce"),
            policy_id=claims.get("policy_id"),
            policy_result=claims.get("policy_result"),
            region=claims.get("region"),
            other={k: v for k, v in claims.items() if k not in known},
        )

    @property
    def nonce_bound(self) -> bool:
        """Whether the hardware signed this result's ``eat_nonce``: ``eat_nonce_bound`` is ``true``.

        ``False`` for a result whose quote did not commit to its nonce (an
        agent of before, attestation binding v1) and for a result without a
        nonce: its freshness toward a Relying Party then rests on the
        service's database, which the operator can write.
        """
        return attest_binding.nonce_bound(self.other | {"nonce": self.nonce})

    @property
    def tcb_status_is_verified(self) -> bool:
        """True only for ``UpToDate``.

        `NotPublished` is **not** verified: it says the manufacturer publishes
        no status, which is honest and is not proof of freshness. Nor is
        `Unknown` - it says a status exists and was not obtained. Treating
        them as equivalent to `UpToDate` would be exactly the error that
        distinguishing the two values corrected in the service.
        """
        return self.tcb_status == "UpToDate"

    @property
    def intel_tcb(self) -> dict[str, Any] | None:
        """``cpu_claims.intel_tcb`` - what Intel's verdict rests on - or ``None``.

        For TDX: ``fmspc``, ``pce_id``, ``pce_svn``,
        ``sgx_tcb_components``, ``tee_tcb_svn`` (TDX), ``tcb_info``
        (``id``, ``issue_date``, ``next_update``, ``tcb_evaluation_data_number``),
        ``level`` (Intel's ``status`` verbatim, ``tcb_date``, ``advisory_ids``),
        ``tdx_module`` (``version``, ``svn``, ``status``, ``tcb_date``) and
        ``qe_status``. With them you can apply your own rule - refuse a
        listed advisory, a level older than a date - instead of trusting
        ``tcb_status``. ``None`` for SEV-SNP and from an older service.
        """
        cpu = self.other.get("cpu_claims")
        value = cpu.get("intel_tcb") if isinstance(cpu, dict) else None
        return value if isinstance(value, dict) else None

    @property
    def tdx(self) -> dict[str, Any] | None:
        """``cpu_claims.tdx`` - a TDX result's registers - or ``None``.

        ``mrtd`` and ``rtmr0``..``rtmr3``, lower-case hex. The
        result's ``measurement`` is their digest
        (:func:`occam.tdx_measurement.td_measurement` over MRTD and RTMR0-2);
        :func:`occam.tdx_measurement.claims_agree` checks it, and the
        registers say which one a mismatch is in. ``None`` for SEV-SNP and
        from an older service.
        """
        cpu = self.other.get("cpu_claims")
        value = cpu.get("tdx") if isinstance(cpu, dict) else None
        return value if isinstance(value, dict) else None

    @property
    def snp_tcb(self) -> dict[str, Any] | None:
        """``cpu_claims.snp_tcb`` - the four SEV-SNP TCB levels - or ``None``.

        ``reported``, ``current``, ``committed`` and ``launch``, each
        ``{bl, tee, snp, ucode}``, plus ``fmc`` on Turin (EPYC 9005), the only
        generation with an FMC component: the key is absent elsewhere, never
        ``None`` or ``0``, so test ``"fmc" in level`` before flooring it.
        A result of an older service carries no ``snp_tcb``, or no ``fmc``
        even on Turin. ``None`` for TDX.

        :func:`require_snp_tcb` holds ``committed`` to a floor of your own,
        the rule the service applies to its operator's floor.
        """
        cpu = self.other.get("cpu_claims")
        value = cpu.get("snp_tcb") if isinstance(cpu, dict) else None
        return value if isinstance(value, dict) else None

    @property
    def tcb_posture(self) -> dict[str, Any] | None:
        """``cpu_claims.tcb_posture`` - the platform's firmware posture
        against oCCAM's security-bulletin baseline - or ``None``.

        ``{"baseline": {"revision", "digest"}, "level", "verdict",
        "advisories": [{"id", "status", "missing"?}]}``: ``verdict``
        ``current``, ``behind`` or ``unknown`` (never ``current`` for lack of
        data), each advisory ``met``, ``behind`` (with the components it
        misses) or ``no_value``. ``None`` from a service that predates it.
        Read, never trusted: :func:`occam.tcb_posture.read_claim` checks it,
        :func:`occam.tcb_posture.list_advisories` recomputes it from
        :attr:`snp_tcb` against the baseline this SDK ships, and
        :func:`require_tcb_posture` refuses on it. It decides nothing in the
        result itself: ``tcb_status`` stays ``NotPublished`` on SEV-SNP.
        """
        cpu = self.other.get("cpu_claims")
        value = cpu.get("tcb_posture") if isinstance(cpu, dict) else None
        return value if isinstance(value, dict) else None

    def advisories(self) -> list[_tcb_posture.Advisory]:
        """The security advisories this result names, as the result says them.

        Read from the posture claim (:attr:`tcb_posture`), and for a TDX
        result without one from Intel's ``intel_tcb.level.advisory_ids``
        (each ``behind``: Intel lists the advisories a level is exposed
        to, in its standard TCB info, which can lag the evaluation the
        baseline's Intel entries are read from; an advisory it does not list
        is not thereby met). Each carries its CVEs and page when the baseline this SDK ships
        knows it. Nothing is recomputed here:
        :func:`occam.tcb_posture.list_advisories` does that, and says where
        the claim and the recomputation differ.

        :raises ValueError: the claim is present and malformed.
        """
        base = _tcb_posture.packaged_baseline()
        claim = self.tcb_posture
        out = []
        if claim is not None:
            for a in _tcb_posture.read_claim(claim).advisories:
                e = base.entry(a.id)
                out.append(_tcb_posture.Advisory(
                    id=a.id, status=a.status, cves=e.cves if e else (), url=_tcb_posture.advisory_url(a.id, base),
                    missing=dict(a.missing), claim_status=a.status, summary=e.summary if e else None,
                    of_interest=a.of_interest))
            return out
        level = (self.intel_tcb or {}).get("level")
        ids = level.get("advisory_ids") if isinstance(level, dict) else None
        if isinstance(ids, list):
            for aid in dict.fromkeys(i for i in ids if isinstance(i, str) and i):
                out.append(_tcb_posture.Advisory(
                    id=aid, status="behind", url=_tcb_posture.advisory_url(aid, base), claim_status="behind",
                    of_interest=aid in base.intel_of_interest))
        return out

    @property
    def is_composite(self) -> bool:
        """Whether ``tee_type`` is a composite, ``SEV_SNP_WITH_NVIDIA_GPU`` or ``TDX_WITH_NVIDIA_GPU``."""
        return self.tee_type in COMPOSITE_CPU_TEE

    @property
    def cpu_tee(self) -> str | None:
        """``cpu_claims.tee``: the CPU type the quote was verified as, or ``None``.

        For a composite result (EAT profile v3)
        it is the composite's CPU half, ``SEV_SNP`` or ``TDX``, while
        ``tee_type`` names the composite.
        """
        cpu = self.other.get("cpu_claims")
        value = cpu.get("tee") if isinstance(cpu, dict) else None
        return value if isinstance(value, str) else None

    @property
    def gpu_claims(self) -> list[dict[str, Any]] | None:
        """``gpu_claims``: one object per GPU of a composite result, or ``None``.

        ``None`` when the claim is ``null`` or absent (every CPU result, and
        every result under EAT profile v2), and when it is not a list of
        objects. Read, never trusted: :func:`require_gpu` checks each object,
        recomputes its ``gpu_id`` and applies your count and models.
        """
        value = self.other.get("gpu_claims")
        if isinstance(value, list) and all(isinstance(g, dict) for g in value):
            return value
        return None

    @property
    def signed_policy(self) -> dict[str, Any] | None:
        """The ``policy`` claim - ``{id, name, digest, set_epoch, signer}`` - or ``None``.

        Present only for a tenant that has enabled signed policies. It also
        remains in :attr:`other`.
        Do not read it directly to decide: :func:`require_signed_policy`
        checks it against what you pin.
        """
        value = self.other.get("policy")
        return value if isinstance(value, dict) else None


def fetch_jwks(issuer: str, *, timeout: float = 10.0, allow_http: bool = False) -> bytes:
    """Fetch the key set an issuer publishes.

    Provided for convenience and nothing more: it is a public ``GET``, and a
    caller that already has a configured HTTP client - proxy, pinning,
    cache - is right to do it itself. :func:`verify` takes the bytes, not a
    URL, for that reason.

    :param allow_http: accept a plain ``http`` issuer - for a local test
        server only. The rule is :func:`discover`'s and
        :func:`check_revocation`'s: the keys every later signature check
        trusts must not arrive over a connection anyone on the path could
        rewrite.
    :raises VerificationError: ``issuer`` is not ``https`` and
        ``allow_http`` is false. Nothing is fetched.
    """
    _require_https(issuer, allow_http)
    url = issuer.rstrip("/") + "/.well-known/jwks.json"
    try:
        status, body = _https.fetch(url, timeout=timeout, limit=_https.MAX_PUBLIC_BYTES, allow_http=True)
    except _https.TooLarge as exc:
        raise VerificationError(f"GET {url}: {exc}") from exc
    if status != 200:
        raise VerificationError(f"GET {url} answered {status}; no key set")
    return body


def revocation_url(result: AttestationResult) -> str:
    """The URL to query to find out whether this result has been revoked.

    Returned rather than called, as on the Rust side: the decision to go on
    the network belongs to the caller, and a verification that makes a
    hidden call is a verification that cannot be run offline.

    A ``revoked`` answer invalidates the result. A ``not_listed`` answer
    means "never revoked", and that is the only correct reading: it is not
    "we do not know".
    """
    return f"{result.iss.rstrip('/')}/.well-known/revocations/{result.jti}"


# ── the public revocation lookups, and discovery ────────────────────────
#
# Read from the service's handlers (`revocation_status`,
# `certificate_revocation_status`, and the `RevocationStatus` /
# `CertificateRevocationStatus` bodies they serialise, and
# `attestation_service_metadata`). Both
# lookups are mounted at the root and under the issuer's path prefix, outside
# every authentication layer.

#: The two words both lookups answer (`RevocationVerdict`, snake_case).
_VERDICTS = ("revoked", "not_listed")


@dataclass(frozen=True)
class RevocationStatus:
    """The service's answer about one Attestation Result or one agent certificate.

    ``status`` is ``revoked`` or ``not_listed`` - the service's words, kept.
    ``not_listed`` means *this control plane has not revoked it*: also the
    answer for a ``jti`` or a serial it never issued. It is not an
    endorsement; the signature, ``iss``, ``aud`` and ``exp`` are still
    :func:`verify`'s to check.

    :param subject: what the service says it answered about - the ``jti``
        (hyphenated UUID) or the certificate serial (canonical: uppercase hex,
        no separators, no leading zero octet). Already checked against what
        was asked.
    :param revoked_at: RFC 3339, when the revocation was recorded;
        ``None`` for ``not_listed``.
    :param reason: the service's wire spelling of the reason
        (``admin_revoked``, ``tcb_out_of_date``, ``superseded`` for a
        certificate a renewal replaced, …); ``None`` for ``not_listed``.
    :param expires_at: RFC 3339 - for a ``jti``, the revoked result's own
        ``exp`` (``result_expires_at``), absent when the service no longer
        holds the attestation record; for a serial, the certificate's
        ``notAfter`` (``expires_at``). Always ``None`` for ``not_listed``.
    """

    subject: str
    status: str
    revoked_at: str | None = None
    reason: str | None = None
    expires_at: str | None = None

    @property
    def revoked(self) -> bool:
        """``status == "revoked"``: stop trusting the result or the certificate."""
        return self.status == "revoked"


def _require_https(base: str, allow_http: bool) -> None:
    """Refuse a base URL that is not ``https``, unless ``allow_http``.

    An answer fetched in the clear can be rewritten on the way: a
    ``not_listed`` substituted for a ``revoked``, or another deployment's
    audience in a discovery document.
    """
    scheme = urllib.parse.urlsplit(base).scheme.lower()
    if scheme == "https" or (scheme == "http" and allow_http):
        return
    raise VerificationError(
        f"{base!r} is not an https URL; an answer fetched over it could have been rewritten "
        "in transit (allow_http=True is for a local test server only)"
    )


def _public_get(url: str, *, timeout: float, context: ssl.SSLContext | None = None) -> tuple[int, bytes]:
    """``GET`` with no credential; ``(status, body)`` for every HTTP answer.

    Network failures (``OSError``, which ``URLError`` is) propagate for the
    caller to name.
    """
    # The scheme was checked by the caller (allow_http included), hence
    # allow_http=True here; the body is bounded, redirects held to https.
    return _https.fetch(url, timeout=timeout, limit=_https.MAX_PUBLIC_BYTES,
                        headers={"Accept": "application/json"}, context=context, allow_http=True)


def _json_or_none(raw: bytes) -> Any:
    try:
        return json.loads(raw)
    except ValueError:
        return None


def _refusal_text(body: Any, raw: bytes) -> str:
    """The service's message and code, or the start of whatever else came back."""
    if isinstance(body, dict) and isinstance(body.get("message"), str):
        code = body.get("error_code")
        return f"{body['message']} ({code})" if isinstance(code, str) else body["message"]
    return raw[:200].decode(errors="replace").strip() or "(empty body)"


def _read_revocation(
    url: str,
    *,
    echo_field: str,
    echo_matches: Any,
    expiry_field: str,
    timeout: float,
    context: ssl.SSLContext | None = None,
) -> RevocationStatus:
    """One public lookup, read strictly: the service's explicit answer or an exception."""
    try:
        status, raw = _public_get(url, timeout=timeout, context=context)
    except OSError as exc:
        raise RevocationCheckFailed(
            f"GET {url}: the service was not reached ({exc}); the revocation status is unknown"
        ) from exc
    body = _json_or_none(raw)
    if status == 400:
        # The handler's answer to a question that is not about an object at
        # all (an unparseable serial) - a caller's error, not a verdict.
        raise ValueError(f"GET {url} answered 400: {_refusal_text(body, raw)}")
    if status != 200:
        raise RevocationCheckFailed(
            f"GET {url} answered {status}: {_refusal_text(body, raw)}. The revocation status is "
            "unknown, which is not the same as not revoked",
            status=status,
        )
    if not isinstance(body, dict):
        raise RevocationCheckFailed(f"GET {url} answered 200 with a body that is not a JSON object")
    verdict = body.get("status")
    if verdict not in _VERDICTS:
        raise RevocationCheckFailed(f"GET {url}: status is {verdict!r}, neither of {_VERDICTS}")
    revoked = body.get("revoked")
    # `revoked` is derived from `status` in one place in the handler; a body
    # where they disagree was not written by it.
    if not isinstance(revoked, bool) or revoked != (verdict == "revoked"):
        raise RevocationCheckFailed(f"GET {url}: revoked={revoked!r} contradicts status={verdict!r}")
    echo = body.get(echo_field)
    if not isinstance(echo, str) or not echo_matches(echo):
        raise RevocationCheckFailed(f"GET {url}: the answer is about {echo_field}={echo!r}, not what was asked")
    revoked_at, reason, expiry = body.get("revoked_at"), body.get("reason"), body.get(expiry_field)
    if verdict == "revoked":
        if not isinstance(revoked_at, str) or not isinstance(reason, str):
            raise RevocationCheckFailed(f"GET {url}: a revoked answer without revoked_at and reason")
        if expiry is not None and not isinstance(expiry, str):
            raise RevocationCheckFailed(f"GET {url}: {expiry_field} is {expiry!r}, not a date")
    elif revoked_at is not None or reason is not None or expiry is not None:
        raise RevocationCheckFailed(f"GET {url}: a not_listed answer that carries revocation details")
    return RevocationStatus(subject=echo, status=verdict, revoked_at=revoked_at, reason=reason, expires_at=expiry)


def check_revocation(
    result: AttestationResult,
    *,
    timeout: float = 10.0,
    allow_http: bool = False,
    context: ssl.SSLContext | None = None,
) -> RevocationStatus:
    """Ask the issuer whether this **already verified** result has been revoked.

    The network call :func:`revocation_url` leaves to the caller:
    ``GET {iss}/.well-known/revocations/{jti}``, public, no credential. Kept
    separate from :func:`verify` so that verification stays offline; call it
    when your use of the result is worth a round trip.

    :returns: the service's answer. ``revoked`` invalidates the result.
        ``not_listed`` - the only reading of it - is "this control plane has
        not revoked this jti".
    :raises RevocationCheckFailed: the service was not reached, answered
        anything but 200 (a 503 when it cannot read its list), or a body that
        is not its answer about this ``jti``. Never read as not revoked.
    :raises VerificationError: ``iss`` is not ``https`` (and ``allow_http``
        is false), or the result carries no UUID ``jti``, which is all the
        service issues and all the route accepts.

    The service caches a ``revoked`` answer for five minutes and never a
    ``not_listed`` one; this function keeps no cache of its own.

    :param context: the TLS context of the request, for a control plane whose
        certificate a private CA issued (as :func:`occam.signer_evidence.fetch_signer_evidence`
        takes it, and as ``occam-ci-proxy --ca-cert`` passes it); ``None``
        verifies against the system's trust store.
    """
    _require_https(result.iss, allow_http)
    return _result_revocation_at(result.iss, result.jti, timeout=timeout, context=context)


def _result_revocation_at(
    base: str, jti: Any, *, timeout: float, context: ssl.SSLContext | None = None
) -> RevocationStatus:
    """``GET {base}/.well-known/revocations/{jti}``, read strictly.

    :func:`check_revocation` asks the result's ``iss``; the share releaser
    asks the control plane whose signer evidence it verified. The scheme is
    the caller's to check.
    """
    try:
        asked = uuid.UUID(str(jti))
    except ValueError as exc:
        raise VerificationError(f"the result's jti {jti!r} is not a UUID; there is nothing to look up") from exc

    def matches(echo: str) -> bool:
        try:
            return uuid.UUID(echo) == asked
        except ValueError:
            return False

    return _read_revocation(
        f"{base.rstrip('/')}/.well-known/revocations/{jti}",
        echo_field="jti",
        echo_matches=matches,
        expiry_field="result_expires_at",
        timeout=timeout,
        context=context,
    )


def _serial_hex(serial: int | str) -> tuple[str, int]:
    """``(what to send, its value)`` for a serial as an int or as hex text.

    Only enough to build the request and compare the echo *by value*; the
    service's own normalisation (``rest::serial_from_hex``: an even number of
    digits, at most 20 octets) is the one that decides, and a serial it
    refuses comes back as 400, raised as ``ValueError``.
    """
    if isinstance(serial, bool) or not isinstance(serial, (int, str)):
        raise TypeError("serial must be an int (x509's serial_number) or a hex string")
    if isinstance(serial, int):
        if serial <= 0:
            raise ValueError("a certificate serial is a positive integer")
        text = format(serial, "X")
        return (text if len(text) % 2 == 0 else "0" + text), serial
    cleaned = serial.strip()
    if cleaned[:2] in ("0x", "0X"):
        cleaned = cleaned[2:]
    cleaned = cleaned.replace(":", "")
    if not cleaned or any(c not in "0123456789abcdefABCDEF" for c in cleaned):
        raise ValueError(f"serial {serial!r} is not hexadecimal (the form `openssl x509 -noout -serial` prints)")
    return cleaned, int(cleaned, 16)


def _certificate_revocation_at(
    base: str, serial: int | str, *, timeout: float, context: ssl.SSLContext | None = None
) -> RevocationStatus:
    sent, value = _serial_hex(serial)
    url = f"{base.rstrip('/')}/.well-known/revocations/certificates/{sent}"
    return _read_revocation(
        url,
        echo_field="serial",
        echo_matches=lambda echo: re.fullmatch("[0-9A-F]+", echo) is not None and int(echo, 16) == value,
        expiry_field="expires_at",
        timeout=timeout,
        context=context,
    )


def check_certificate_revocation(
    issuer: str, serial: int | str, *, timeout: float = 10.0, allow_http: bool = False
) -> RevocationStatus:
    """Ask the issuer whether an agent's **client certificate** has been revoked.

    ``GET {issuer}/.well-known/revocations/certificates/{serial}``, public,
    no credential. For a Relying Party that terminates mTLS from an oCCAM
    agent itself: the certificate chains to the CA and stays inside its
    validity window for its whole TTL, and a renewal leaves the certificate
    it replaced valid too (revoked with reason ``superseded``), so chain
    validation cannot say "stop accepting this one". This lookup can.

    :param issuer: the control plane's issuer, as for :func:`discover`
        (``https://<domain>/api``); the root domain works too.
    :param serial: ``cert.serial_number`` from ``cryptography.x509``, or
        hex text as ``openssl x509 -noout -serial`` prints it - colons, a
        ``0x`` and leading zero octets are accepted by the service.
    :returns: the service's answer; ``subject`` is the serial in its
        canonical form. ``not_listed`` is also the answer for a serial this
        PKI never issued - the service says nothing else about an unrevoked
        serial, by design.
    :raises RevocationCheckFailed: as :func:`check_revocation` - no answer
        is never "not revoked".
    :raises ValueError: a serial that is not hexadecimal, or that the service
        refuses (400: odd digit count, zero, more than 20 octets).
    :raises VerificationError: ``issuer`` is not ``https`` and
        ``allow_http`` is false.
    """
    _require_https(issuer, allow_http)
    return _certificate_revocation_at(issuer, serial, timeout=timeout)


def discover(issuer: str, *, timeout: float = 10.0, allow_http: bool = False) -> dict[str, Any]:
    """``GET {issuer}/.well-known/attestation-service``: the service's own description.

    Public, no credential. Returns the document as the service writes it -
    ``issuer``, ``region``, ``jwks_uri``, ``revocation_uri`` (a template with
    ``{jti}``), ``eat_profile``, ``jwt_algorithm``, ``result_signer``
    (``tee`` or ``okms``: a *claim*, which :mod:`occam.signer_evidence`
    checks), ``signer_evidence_uri``, ``signer_evidence_by_kid_uri``,
    ``eat_profile_gpu`` (the v3 profile a
    composite result names, ``eat_profile`` staying v2),
    ``audience``, ``tee_types_verified``, ``tee_types_unverified_gpu``,
    ``tee_types_gpu_not_observed`` (the two composite types, accepted with
    GPU evidence the service's GPU route verified, NVIDIA's NRAS or its own
    route B), ``tee_types_refused`` (the types refused: ``NVIDIA_B300_CC``,
    a GPU type alone, and ``AMD_MI300X``),
    ``result_lifetime`` (the bounds and the default of a
    result's lifetime, read with :func:`result_lifetime_from_discovery`),
    ``caveats`` (with ``gpu_verification``: how a
    composite's GPUs are verified, route A by NVIDIA's NRAS, what NVIDIA
    receives, and what ``gpu_spdm_signature: "not verified"`` means for a
    composite result), ``name``, ``version`` and ``documentation``.

    ``audience`` is a **list** (``Vec<String>``), checked to be one here;
    :func:`audience_from_discovery` turns a one-element list into the string
    :class:`VerifyOptions` takes.

    :raises VerificationError: not ``https`` (unless ``allow_http``), not
        reached, a status other than 200, a body that is not a JSON object,
        an ``audience`` that is not a list of strings, no ``jwks_uri``, or an
        ``issuer`` field that is not the ``issuer`` you asked (trailing ``/``
        aside). The last is RFC 8414's rule: the document served at
        ``https://<domain>/.well-known/…`` names ``https://<domain>/api``,
        and it is that value a result's ``iss`` carries - pin that one.

    What it does **not** do: prove anything. It is the operator's document;
    everything in it that matters is verified elsewhere - keys by
    signature, ``result_signer = tee`` by the signer evidence.
    """
    _require_https(issuer, allow_http)
    base = issuer.rstrip("/")
    url = base + "/.well-known/attestation-service"
    try:
        status, raw = _public_get(url, timeout=timeout)
    except OSError as exc:
        raise VerificationError(f"GET {url}: the service was not reached ({exc})") from exc
    body = _json_or_none(raw)
    if status != 200:
        raise VerificationError(f"GET {url} answered {status}: {_refusal_text(body, raw)}")
    if not isinstance(body, dict):
        raise VerificationError(f"GET {url}: the discovery document is not a JSON object")
    if body.get("issuer") != base:
        raise VerificationError(
            f"the discovery document names issuer {body.get('issuer')!r}, not {base!r} which you asked; "
            "the results carry the document's value as iss"
        )
    aud = body.get("audience")
    if not isinstance(aud, list) or not all(isinstance(a, str) for a in aud):
        raise VerificationError(f"audience is {aud!r}; the service publishes a list of strings")
    if not isinstance(body.get("jwks_uri"), str):
        raise VerificationError("the discovery document has no jwks_uri")
    return body


def _key_from_jwk(jwk: dict[str, Any]) -> ec.EllipticCurvePublicKey:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise VerificationError(
            f"key {jwk.get('kid')!r} is {jwk.get('kty')}/{jwk.get('crv')}; "
            "this profile admits only EC/P-256"
        )
    # A key with no coordinates, coordinates that are not base64url text, or
    # a point that is not on the curve is a malformed key set: the same
    # VerificationError as every other refusal, not a KeyError or a
    # ValueError escaping to a caller that catches only VerificationError.
    try:
        raw_x, raw_y = _b64url(jwk["x"]), _b64url(jwk["y"])
        if len(raw_x) != 32 or len(raw_y) != 32:
            raise ValueError("a P-256 coordinate is 32 bytes")
        numbers = ec.EllipticCurvePublicNumbers(
            int.from_bytes(raw_x, "big"), int.from_bytes(raw_y, "big"), ec.SECP256R1()
        )
        return numbers.public_key()
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        raise VerificationError(f"key {jwk.get('kid')!r} is not a usable EC/P-256 JWK: {exc}") from exc


def _jwks_keys(jwks: bytes) -> list[dict[str, Any]]:
    """The ``keys`` of a JWK Set, or a :class:`VerificationError` saying why not."""
    try:
        doc = json.loads(jwks)
    except (ValueError, TypeError) as exc:  # JSONDecodeError and UnicodeDecodeError are ValueErrors
        raise VerificationError(f"the key set is not JSON: {exc}") from exc
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
        raise VerificationError("the key set is not a JWK Set: no `keys` list of objects")
    return keys


class PolicyNotPassed(VerificationError):
    """A genuine result whose ``policy_result`` is not ``pass``: the service
    signed it for an enclave it refused.

    A subclass of :class:`~occam.errors.VerificationError`, so a caller that
    catches that refuses it all the same; a class of its own so that a
    caller can tell "refused by the service" from "not genuine".
    ``policy_result`` and ``fail_code`` are the result's (``None`` when
    absent).
    """

    def __init__(self, policy_result: Any, fail_code: Any = None) -> None:
        self.policy_result = policy_result
        self.fail_code = fail_code if isinstance(fail_code, str) and fail_code else None
        because = f" (fail_code {self.fail_code})" if self.fail_code else ""
        super().__init__(
            f"policy_result is {policy_result!r}, not pass{because}: the service refused this enclave "
            "(VerifyOptions(allow_failed=True) returns such a result to inspect it)"
        )


def _int_claim(claims: dict[str, Any], name: str, *, required: bool) -> int | None:
    """``claims[name]`` as an integer of seconds; ``None`` when absent and not
    required. A boolean, a float or a string is refused: ``exp: true`` is not
    a time."""
    if name not in claims:
        if required:
            raise VerificationError(f"{name} is missing or is not a number")
        return None
    value = claims[name]
    if value is None:
        # Present and null is not absent: refused, required or not.
        raise VerificationError(f"{name} is null, not an integer number of seconds")
    if isinstance(value, bool) or not isinstance(value, int):
        raise VerificationError(f"{name} is {value!r}, not an integer number of seconds")
    return value


def _audiences(claims: dict[str, Any]) -> list[str]:
    """``aud`` as a list of strings; anything else is refused."""
    aud = claims.get("aud")
    if aud is None:
        return []
    if isinstance(aud, str):
        return [aud]
    if isinstance(aud, list) and all(isinstance(a, str) for a in aud):
        return list(aud)
    raise VerificationError(f"aud is {aud!r}, neither a string nor a list of strings")


def _decode_jws(token: Any, what: str = "token") -> tuple[str, str, dict[str, Any], dict[str, Any], bytes]:
    """``(header_b64, payload_b64, header, claims, signature)`` of a compact
    JWS, or a :class:`VerificationError`; nothing verified yet."""
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        raise VerificationError(f"the {what} does not have three segments; it is not a compact JWS")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url(header_b64))
        claims = json.loads(_b64url(payload_b64))
        signature = _b64url(sig_b64)
    except Exception as exc:  # noqa: BLE001 - every decoding failure is the same defect
        raise VerificationError(f"the {what} does not decode: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise VerificationError(f"the {what}'s header and payload must be JSON objects")
    return header_b64, payload_b64, header, claims, signature


def _verify_signature(header_b64: str, payload_b64: str, header: dict[str, Any], signature: bytes,
                      keys: list[dict[str, Any]]) -> None:
    """ES256 over ``header_b64.payload_b64`` by a key of ``keys`` the
    header's ``kid`` names (any key when there is no ``kid``)."""
    kid = header.get("kid")
    if kid is not None and not isinstance(kid, str):
        raise VerificationError(f"kid is {kid!r}, not a string")
    candidates = [k for k in keys if kid is None or k.get("kid") == kid]
    if not candidates:
        raise VerificationError(f"no published key carries kid {kid!r}")
    if len(signature) != 64:
        raise VerificationError(
            f"the signature is {len(signature)} bytes; ES256 produces 64 (r‖s)"
        )
    der = asym_utils.encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    signed = f"{header_b64}.{payload_b64}".encode()
    for jwk in candidates:
        try:
            _key_from_jwk(jwk).verify(der, signed, ec.ECDSA(hashes.SHA256()))
            return
        except InvalidSignature:
            continue
    raise VerificationError("no published key verifies this signature")


def _verify_token(
    token: Any,
    keys: list[dict[str, Any]],
    *,
    issuer: str | None,
    audience: str,
    expected_nonce: str | None,
    leeway_seconds: int,
    allow_failed: bool,
    now: int,
    require_bound_nonce: bool = False,
) -> dict[str, Any]:
    """The checks of :func:`verify` on a parsed key list; returns the
    verified claims. ``issuer=None`` leaves ``iss`` to the caller: the share
    releaser, whose key is pinned to a measured decision plane, checks it
    only when it is given one."""
    header_b64, payload_b64, header, claims, signature = _decode_jws(token)

    # Refuse rather than follow the header. Accepting the `alg` the token
    # announces is the oldest JWT mistake: an attacker puts `none`, or
    # `HS256` with the public key as the secret.
    if header.get("alg") != "ES256":
        raise VerificationError(f"alg is {header.get('alg')!r}; this profile admits only ES256")
    # A release receipt is signed by the same key and is not a result:
    # refused by its header, before anything else is read.
    if header.get("typ") == RELEASE_RECEIPT_TYP:
        raise VerificationError("this token is a release receipt, not an attestation result")

    _verify_signature(header_b64, payload_b64, header, signature, keys)

    # ── the claims, in the order in which a refusal is most informative ──
    # The string claims AttestationResult types: present, they are strings.
    for name in ("iss", "sub", "jti"):
        if name in claims and not isinstance(claims[name], str):
            raise VerificationError(f"{name} is {claims[name]!r}, not a string")
    if issuer is not None and claims.get("iss") != issuer:
        raise VerificationError(
            f"iss is {claims.get('iss')!r}, not {issuer!r} which you pinned"
        )

    if not isinstance(audience, str) or not audience:
        raise VerificationError(
            f"the audience you pinned is {audience!r}: an empty audience pins nothing"
        )
    aud_list = _audiences(claims)
    if audience not in aud_list:
        # An empty `aud` makes a result valid for whoever accepts it, hence
        # replayable from one Relying Party to another. The refusal is the
        # same, and the message distinguishes the two cases.
        detail = "aud is empty" if not aud_list else f"aud is {aud_list}"
        raise VerificationError(f"{detail} and does not contain {audience!r}")

    exp = _int_claim(claims, "exp", required=True)
    if exp is None or now > exp + leeway_seconds:
        raise VerificationError(f"the result expired {now - (exp or 0)} s ago")

    nbf = _int_claim(claims, "nbf", required=False)
    iat = _int_claim(claims, "iat", required=False)
    start = nbf if nbf is not None else iat
    if start is not None and now + leeway_seconds < start:
        raise VerificationError(f"the result is not valid yet ({start - now} s early)")

    if expected_nonce is not None and claims.get("nonce") != expected_nonce:
        raise VerificationError(
            "nonce does not match: this result was not produced for your request"
        )
    _check_nonce_binding(claims, expected_nonce, require_bound_nonce)

    if not allow_failed and claims.get("policy_result") != "pass":
        raise PolicyNotPassed(claims.get("policy_result"), claims.get("fail_code"))
    return claims


def _check_nonce_binding(claims: dict[str, Any], expected_nonce: str | None, require_bound: bool) -> None:
    """The claim ``eat_nonce_bound`` (attestation binding v2): a boolean when
    present; when ``true``, the ``eat_nonce`` it vouches for is present, is the
    ``nonce`` claim and, when you supplied one, yours; and with
    ``require_bound`` a result without it is refused."""
    bound = claims.get(attest_binding.BOUND_CLAIM)
    if bound is not None and not isinstance(bound, bool):
        raise VerificationError(f"eat_nonce_bound is {bound!r}, not a boolean")
    if bound is True:
        eat_nonce = claims.get("eat_nonce")
        if not isinstance(eat_nonce, str):
            raise VerificationError("eat_nonce_bound is true and the result carries no eat_nonce")
        if eat_nonce != claims.get("nonce"):
            raise VerificationError("eat_nonce and nonce are not one string")
        if expected_nonce is not None and eat_nonce != expected_nonce:
            raise VerificationError("eat_nonce does not match: the hardware bound another request's nonce")
    if require_bound and not attest_binding.nonce_bound(claims):
        raise VerificationError(
            "the result's nonce is not bound by the hardware (no eat_nonce_bound): its quote did not "
            "commit to your nonce, an agent of before, so its freshness rests on the service's database"
        )


def verify(token: str, jwks: bytes, options: VerifyOptions, *, now: int | None = None) -> AttestationResult:
    """Verify an attestation result and return its claims.

    Exported at the package level as :func:`occam.verify_result`.

    :param token: the compact JWT.
    :param jwks: the bytes of the key set, as published.
    :param options: what the caller decided - see :class:`VerifyOptions`.
    :param now: the instant to use, in Unix seconds. Configurable so that
        tests can target an expiry without sleeping, and **not** so that a
        caller can move its clock.
    :raises VerificationError: naming the rule that failed; also for a
        genuine result whose ``policy_result`` is not ``pass``, unless
        ``options.allow_failed``.
    """
    if not isinstance(options, VerifyOptions):
        raise TypeError("options must be a VerifyOptions")
    now = int(time.time()) if now is None else now
    claims = _verify_token(
        token,
        _jwks_keys(jwks),
        issuer=options.issuer,
        audience=options.audience,
        expected_nonce=options.expected_nonce,
        leeway_seconds=options.leeway_seconds,
        allow_failed=options.allow_failed,
        now=now,
        require_bound_nonce=options.require_bound_nonce,
    )
    return AttestationResult.from_claims(claims)


def audience_from_discovery(doc: dict[str, Any]) -> str | None:
    """The audience the ``/.well-known/attestation-service`` document announces.

    The service publishes it as a **list** (``Vec<String>``); ``VerifyOptions``
    expects yours, a string. A one-element list gives that element; several,
    or none, give ``None``: choosing for you would be deciding what you
    accept, and that is for you to say.
    """
    aud = doc.get("audience")
    if isinstance(aud, str):
        return aud or None
    if isinstance(aud, list) and len(aud) == 1 and isinstance(aud[0], str):
        return aud[0]
    return None


@dataclass(frozen=True)
class ResultLifetime:
    """How long a result of this service can live, as its discovery document says.

    Every result's ``exp - iat`` lies in ``[min_secs, max_secs]``: it is the
    ``attestation_ttl_secs`` of the policy that decided it, refused outside
    that range when the policy is written and clamped into it at issuance.
    ``max_secs`` is therefore the longest a revoked result stays valid for a
    Relying Party that does not ask :func:`check_revocation`.
    ``default_secs`` is what a policy written without ``attestation_ttl_secs``
    is given. A bound, not a lifetime: read each result's own from its
    ``exp`` and ``iat`` (:class:`AttestationResult`).

    An older service's EAT profile says ``token_lifetime_secs: 3600``
    instead: that is the default, not every result's lifetime.
    """

    min_secs: int
    max_secs: int
    default_secs: int


def result_lifetime_from_discovery(doc: dict[str, Any]) -> ResultLifetime | None:
    """The ``result_lifetime`` a ``/.well-known/attestation-service`` document publishes.

    ``None`` when the document has none (an older service). Choosing a bound for you would be deciding what you accept;
    a lifetime of your own is ``exp - iat`` of each result.

    :raises VerificationError: the object is there and is not the service's
        shape - three non-negative integers with ``min_secs <= default_secs
        <= max_secs``. A malformed bound is a refusal, never a guess.
    """
    raw = doc.get("result_lifetime")
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise VerificationError(f"result_lifetime is {raw!r}; the service publishes an object")
    values = []
    for key in ("min_secs", "max_secs", "default_secs"):
        value = raw.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise VerificationError(f"result_lifetime.{key} is {value!r}; the service publishes a non-negative integer")
        values.append(value)
    lifetime = ResultLifetime(*values)
    if not lifetime.min_secs <= lifetime.default_secs <= lifetime.max_secs:
        raise VerificationError(
            f"result_lifetime is not ordered: min_secs {lifetime.min_secs}, default_secs "
            f"{lifetime.default_secs}, max_secs {lifetime.max_secs}"
        )
    return lifetime


def _cpu_claim(claims: dict[str, Any], name: str) -> Any:
    """``cpu_claims.<name>``, where the service writes it; otherwise the top-level claim.

    The service stores ``measurement`` and ``tcb_status`` in ``cpu_claims``
    (``AttestationClaims``), never at the top level: reading only the top
    level would give ``None`` for both on every real result.
    """
    cpu = claims.get("cpu_claims")
    if isinstance(cpu, dict) and cpu.get(name) is not None:
        return cpu[name]
    return claims.get(name)


#: One component of a floor: ASCII digits only, so that what ``int()`` also
#: reads (a sign, an underscore, a digit of another script) is refused.
_TCB_COMPONENT = re.compile(r"\+?[0-9]+")

# The characters Rust's ``str::trim`` removes (Unicode ``White_Space``), which
# the service's parser trims from each component. Python's ``str.strip()``
# also removes U+001C to U+001F, which Rust keeps: named here so the two read
# one set.
_RUST_WHITESPACE = (
    "\t\n\x0b\x0c\r \x85\xa0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006"
    "\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000"
)


def parse_snp_tcb_floor(spec: str) -> dict[str, int]:
    """A SEV-SNP TCB floor written ``bl,tee,snp,ucode[,fmc]``, as a dict.

    The form of the service's own floor, ``OCCAM_SNP_MIN_TCB``, read by
    the service's ``TcbVersion::parse`` and held there by ``the_floor_spec_parses_four_components_and_nothing_else``:
    four or five comma-separated components, each an integer from 0 to 255,
    white space around a component ignored; the fifth is Turin's FMC, written
    last so that a four-component floor keeps its meaning.

    The service's rule exactly, ``str::trim`` then ``u8::from_str``, held to
    the shared vectors (``tcb_posture.json``, section ``floor``): a leading
    ``+`` is accepted, as a floor already configured on a deployment may
    carry one; anything else that is not ASCII digits is refused.

    :returns: ``{"bl", "tee", "snp", "ucode"}`` in that order, with ``"fmc"``
        after them when the spec has a fifth component.
    :raises ValueError: anything else, the spec named in the message.
    """
    if not isinstance(spec, str):
        raise ValueError(f"{spec!r} is not a floor: write it bl,tee,snp,ucode[,fmc]")
    parts = [p.strip(_RUST_WHITESPACE) for p in spec.split(",")]
    values: list[int] = []
    if len(parts) in (4, 5):
        for part in parts:
            if not _TCB_COMPONENT.fullmatch(part) or int(part) > 255:
                break
            values.append(int(part))
    if len(values) != len(parts) or len(parts) not in (4, 5):
        raise ValueError(
            f"{spec!r} is not bl,tee,snp,ucode[,fmc], each an integer from 0 to 255 "
            "(the form of the service's OCCAM_SNP_MIN_TCB)"
        )
    floor = dict(zip(SNP_TCB_COMPONENTS, values[:4]))
    if len(values) == 5:
        floor["fmc"] = values[4]
    return floor


#: The generations a floor per generation names (the service's
#: ``occam_shared::tcb_baseline::FLOOR_GENERATIONS``): Siena is CPUID family
#: 19h models A0h-AFh (EPYC 8004, and Bergamo, EPYC 97x4, of the same model).
SNP_FLOOR_GENERATIONS = ("Milan", "Genoa", "Siena", "Turin")


def parse_snp_tcb_floor_by_generation(spec: str) -> dict[str | None, dict[str, int]]:
    """A SEV-SNP floor, one level or a level per generation, as a dict.

    The service's ``OCCAM_SNP_MIN_TCB`` (``parse_snp_floor``,
    held to the shared vectors, section ``floor_by_generation``): a text
    without ``=`` is :func:`parse_snp_tcb_floor`'s one level, for every
    generation (key ``None``); a text with ``=`` is ``;``-separated
    ``Name=bl,tee,snp,ucode[,fmc]`` entries, each name one of
    :data:`SNP_FLOOR_GENERATIONS` once, a fifth (FMC) component for Turin only.

    :returns: ``{None: level}`` or ``{generation: level, ...}`` in the order written.
    :raises ValueError: anything else, the spec named in the message.
    """
    if not isinstance(spec, str):
        raise ValueError(f"{spec!r} is not a floor")
    if "=" not in spec:
        return {None: parse_snp_tcb_floor(spec)}
    out: dict[str | None, dict[str, int]] = {}
    for entry in spec.split(";"):
        if entry.count("=") != 1:
            raise ValueError(f"{spec!r}: {entry!r} is not Name=bl,tee,snp,ucode[,fmc]")
        name, level = entry.split("=")
        name = name.strip(_RUST_WHITESPACE)
        if name not in SNP_FLOOR_GENERATIONS:
            raise ValueError(f"{spec!r}: {name!r} is not one of {', '.join(SNP_FLOOR_GENERATIONS)}")
        if name in out:
            raise ValueError(f"{spec!r} names {name} twice")
        parsed = parse_snp_tcb_floor(level)
        if "fmc" in parsed and name != "Turin":
            raise ValueError(f"{spec!r}: {name} has no FMC component, only Turin does")
        out[name] = parsed
    return out


def snp_platform_of(result: AttestationResult) -> str | None:
    """The processor platform a verified result names, ``None`` when it names none.

    ``cpu_claims.tcb_posture.platform``: on SEV-SNP the
    floor generation of the report's CPUID (``Milan``, ``Genoa``, ``Siena``,
    ``Turin``), on TDX the Xeon family of the PCK certificate's FMSPC
    (``Sapphire Rapids``, ``Emerald Rapids``, ``Granite Rapids``, ...). A
    result of an older service names only ``tcb_posture.generation``, AMD
    KDS's (Siena then reads ``Genoa``), returned in its place on SEV-SNP.
    """
    other = getattr(result, "other", None)
    cpu = other.get("cpu_claims") if isinstance(other, dict) else None
    posture = cpu.get("tcb_posture") if isinstance(cpu, dict) else None
    if not isinstance(posture, dict):
        return None
    for key in ("platform", "generation"):
        value = posture.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _snp_tcb_floor(floor: str | Mapping[str, int]) -> dict[str, int]:
    """A floor given as a spec or as a mapping, checked; a new dict."""
    if isinstance(floor, str):
        return parse_snp_tcb_floor(floor)
    if not isinstance(floor, Mapping):
        raise ValueError(f"{floor!r} is not a floor: a bl,tee,snp,ucode[,fmc] string or a mapping")
    keys = set(floor)
    if keys not in (set(SNP_TCB_COMPONENTS), set(SNP_TCB_COMPONENTS) | {"fmc"}):
        raise ValueError(f"a floor's keys are bl, tee, snp, ucode and optionally fmc, not {sorted(map(str, keys))}")
    checked: dict[str, int] = {}
    for component in SNP_TCB_COMPONENTS + (("fmc",) if "fmc" in keys else ()):
        value = floor[component]
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
            raise ValueError(f"the floor's {component} is {value!r}, not an integer from 0 to 255")
        checked[component] = value
    return checked


def _tcb_text(level: Mapping[str, Any]) -> str:
    """``bl,tee,snp,ucode[,fmc]`` of a level, in the spec's order."""
    names = SNP_TCB_COMPONENTS + (("fmc",) if "fmc" in level else ())
    return ",".join(str(level[c]) for c in names)


def require_gpu(
    result: AttestationResult,
    *,
    min_count: int,
    hwmodels: Collection[str] | None = None,
) -> list[dict[str, Any]]:
    """Require that an **already verified** result is a composite one whose GPUs you accept.

    A composite result whose GPUs were verified (``SEV_SNP_WITH_NVIDIA_GPU``
    or ``TDX_WITH_NVIDIA_GPU``, EAT profile v3) is
    issued only when the service's GPU route accepted every GPU (NVIDIA's
    NRAS, ``verdict_source`` ``nras``, or the service's own verification,
    ``local``); it carries one
    ``gpu_claims`` object per GPU. A composite attestation that sent no GPU
    evidence gives a CPU-only result (the composite ``tee_type``, profile v2, ``gpu_claims`` null): this refuses
    it, on its profile. This checks what the result says against
    what you require, and recomputes each ``gpu_id`` with
    :func:`occam.gpu_binding.gpu_id`, the independent half of the service's
    ``occam_shared::gpu_binding``.

    :param min_count: the fewest GPUs you accept, at least 1.
    :param hwmodels: the chip names you accept (NRAS's ``hwmodel``, compared
        exactly). ``GB100`` is the name in NVIDIA's published Blackwell
        vectors; the name NRAS gives a B300 is not confirmed, so
        pin one only once you have read it from your own GPUs. ``None``
        accepts any. ``hwmodel`` names the chip, not the product: it does not
        tell a B200 from a B300.
    :returns: the GPU claims, in the order the agent sent its evidence.
    :raises ValueError: ``min_count`` below 1, or ``hwmodels`` a string.
    :raises VerificationError: naming the rule: not a composite type, not
        profile v3, ``cpu_claims.tee`` not the composite's CPU half, no GPU
        claims, fewer GPUs than ``min_count``, an index that is not an
        integer from 0 to 255 or that repeats, a ``gpu_id`` that is not the
        one of this enclave and index, a ``tcb_status`` other than
        ``UpToDate``, an ``ocsp_status`` other than ``good``, a RIM flag not
        exactly ``True``, an unknown ``verdict_source``, or a ``hwmodel`` you
        do not accept.

    What it does not check: the GPUs' CC mode, devtools mode, NVLink or HBM
    encryption, NVSwitches, or the product model; the v3 profile's
    ``not_asserted`` lists them.
    """
    if isinstance(min_count, bool) or not isinstance(min_count, int) or min_count < 1:
        raise ValueError(f"min_count is the fewest GPUs you accept, at least 1, not {min_count!r}")
    if isinstance(hwmodels, str):
        raise ValueError("hwmodels is a collection of chip names, not one string")
    cpu = COMPOSITE_CPU_TEE.get(result.tee_type or "")
    if cpu is None:
        raise VerificationError(f"tee_type is {result.tee_type!r}, not a composite type: the result carries no GPU")
    profile = result.other.get("eat_profile")
    if not isinstance(profile, str) or not profile.endswith(EAT_PROFILE_V3_PATH):
        raise VerificationError(f"eat_profile is {profile!r}; a composite result names profile v3")
    if result.cpu_tee != cpu:
        raise VerificationError(f"cpu_claims.tee is {result.cpu_tee!r}, not {cpu!r}, the CPU type of {result.tee_type}")
    claims = result.gpu_claims
    if not claims:
        raise VerificationError("gpu_claims is not a non-empty list of objects")
    if len(claims) < min_count:
        raise VerificationError(f"the result carries {len(claims)} GPU(s), fewer than the {min_count} you require")
    seen: set[int] = set()
    for claim in claims:
        index = claim.get("index")
        if isinstance(index, bool) or not isinstance(index, int) or not 0 <= index <= 255:
            raise VerificationError(f"a GPU index is {index!r}, not an integer from 0 to 255")
        if index in seen:
            raise VerificationError(f"GPU index {index} is named twice")
        seen.add(index)
        try:
            expected = str(gpu_binding.gpu_id(result.sub, index))
        except (ValueError, TypeError) as exc:
            raise VerificationError(f"sub is {result.sub!r}, not an enclave id: {exc}") from exc
        if claim.get("gpu_id") != expected:
            raise VerificationError(f"GPU {index}: gpu_id is not the one of this enclave and index")
        if claim.get("tcb_status") != "UpToDate":
            raise VerificationError(f"GPU {index}: tcb_status is {claim.get('tcb_status')!r}, not UpToDate")
        if claim.get("ocsp_status") != "good":
            raise VerificationError(f"GPU {index}: ocsp_status is {claim.get('ocsp_status')!r}, not good")
        for flag in ("rim_driver_ok", "rim_vbios_ok"):
            if claim.get(flag) is not True:
                raise VerificationError(f"GPU {index}: {flag} is {claim.get(flag)!r}, not true")
        if claim.get("verdict_source") not in GPU_VERDICT_SOURCES:
            raise VerificationError(f"GPU {index}: verdict_source is {claim.get('verdict_source')!r}")
        if hwmodels is not None and claim.get("hwmodel") not in hwmodels:
            raise VerificationError(f"GPU {index}: hwmodel {claim.get('hwmodel')!r} is none of those you accept")
    return [dict(c) for c in claims]


def _hold_snp_tcb_level(name: str, level: Mapping[str, object], wanted: Mapping[str, int]) -> None:
    """Hold one level of ``cpu_claims.snp_tcb`` to a parsed floor (``require_snp_tcb``'s rule)."""
    for component in SNP_TCB_COMPONENTS + (("fmc",) if "fmc" in level else ()):
        value = level.get(component)
        if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 255:
            raise VerificationError(f"snp_tcb.{name}.{component} is {value!r}, not an integer from 0 to 255")
    compared = SNP_TCB_COMPONENTS + (("fmc",) if "fmc" in wanted and "fmc" in level else ())
    for component in compared:
        if level[component] < wanted[component]:
            raise VerificationError(
                f"snp_tcb.{name}.{component} is {level[component]}, below the {wanted[component]} "
                f"of your floor ({name} {_tcb_text(level)}, floor {_tcb_text(wanted)})"
            )


def require_snp_tcb(result: AttestationResult, floor: str | Mapping[str, int]) -> dict[str, int]:
    """Require that an **already verified** SEV-SNP result's committed and signing TCB meet your floor.

    On AMD the only control the service applies to a platform's patch level
    is its operator's floor, ``OCCAM_SNP_MIN_TCB``: AMD publishes no TCB
    status (``tcb_status`` is ``NotPublished``). The result carries the
    report's four levels in ``cpu_claims.snp_tcb`` so that you can apply a
    floor of your own; this applies it, with the service's own rule
    (``TcbVersion::at_least``):

    - against ``committed``, not ``reported`` or ``current``. ``committed``
      is the level the firmware promises never to go back below, and the
      one the operator's floor is held to (``check_report_tcb``);
      ``reported`` can legitimately lag - on Turin it can carry microcode 0
      while the platform is at 71 (the note on
      ``SnpTcbLevels`` in ``occam_shared::types``). ``committed`` is also
      the last level to move: a firmware hot-loaded into a running host
      raises ``current`` (and ``reported`` may follow), and ``committed``
      rises only once the operator commits it (AMD's ``SNP_COMMIT``), so
      read it in a fresh result before raising your floor;
    - component by component, never lexicographically: a level ahead on
      microcode and behind on the bootloader is behind;
    - FMC only when both your floor and the level name one: a part without
      an FMC component (Milan, Genoa) is held to its four levels, and a
      four-component floor says nothing about a Turin FMC.

    It applies to SEV-SNP results only, ``SEV_SNP`` and
    ``SEV_SNP_WITH_NVIDIA_GPU``: any other ``tee_type`` is refused here, a
    TDX one included (Intel's verdict, ``tcb_status`` and
    ``cpu_claims.intel_tcb``, is what applies to a TD). A caller that
    accepts both platforms calls it for its SEV-SNP results only, as
    ``occam-share-releaser --min-snp-tcb`` does.

    - against ``signing`` too, when the result names it: the
      TCB level of the VCEK that verified the report's signature. A SEV-SNP
      report may be signed by the VCEK of its ``reported`` level, lower than
      ``current``, and the signer writes ``committed``: whoever holds the
      VCEK of an older level, above the operator's floor and below yours,
      could otherwise sign a report claiming a ``committed`` level at your
      floor. The service holds its own floor to the same two levels
      (``check_report_tcb``, ``check_signing_tcb``).

    **A result without ``signing``** comes from a service that predates the
    field (it is absent, never ``null``, there; a ``null`` or a malformed
    ``signing`` is refused). Such a result is held to ``committed`` only, and
    the gap above stays open for it: the service accepts only the
    VCEK of the report's own ``current`` or ``reported`` level
    (``vcek_tcb_candidates``), so holding ``cpu_claims.snp_tcb.reported`` to
    your floor yourself refuses such a report, at the price of refusing a
    healthy host whose ``reported`` lags (on Turin, ``reported`` microcode 0
    with the platform at 71). This function does not do that.

    A result of an older service carries no ``fmc``, even on Turin: a five-component floor is then held to its four levels only.

    **A floor per generation** (``"Turin=0,0,1,71;Siena=0,0,30,0"``, the
    service's own form :func:`parse_snp_tcb_floor_by_generation`):
    AMD numbers each generation's levels on a scale of its own, so the
    result is held to the level of its platform (:func:`snp_platform_of`), and
    refused when the result names no platform or one your floor does not name.

    :param floor: ``"bl,tee,snp,ucode[,fmc]"`` (:func:`parse_snp_tcb_floor`),
        a floor per generation, or a mapping with exactly the components,
        each an integer from 0 to 255.
    :returns: a copy of ``committed``.
    :raises ValueError: the floor is malformed (read before the result, so a
        bad floor is your error whatever the result).
    :raises VerificationError: naming the rule: not a SEV-SNP ``tee_type``,
        no ``cpu_claims.snp_tcb``, no ``committed`` object, a ``signing``
        key that is not an object, a component of either absent or not an
        integer from 0 to 255, or a component of either below your floor's.
    """
    per_generation = parse_snp_tcb_floor_by_generation(floor) if isinstance(floor, str) and "=" in floor else None
    wanted = None if per_generation is not None else _snp_tcb_floor(floor)
    if result.tee_type not in SEV_SNP_TEE_TYPES:
        raise VerificationError(
            f"tee_type is {result.tee_type!r}, not SEV_SNP or SEV_SNP_WITH_NVIDIA_GPU: "
            "the result carries no SEV-SNP TCB to hold to a floor"
        )
    levels = result.snp_tcb
    if levels is None:
        raise VerificationError("the result carries no cpu_claims.snp_tcb: there is no SEV-SNP TCB to hold to your floor")
    if per_generation is not None:
        platform = snp_platform_of(result)
        if platform is None:
            raise VerificationError("the result names no SEV-SNP platform (cpu_claims.tcb_posture.platform): "
                                    "a floor per generation cannot be applied to it")
        if platform not in per_generation:
            raise VerificationError(f"the result's platform is {platform}, which your floor does not name "
                                    f"({', '.join(str(g) for g in per_generation)})")
        wanted = per_generation[platform]
    if wanted is None:  # unreachable: one of the two forms was read above
        raise ValueError(f"{floor!r} is not a floor")
    committed = levels.get("committed")
    if not isinstance(committed, dict):
        raise VerificationError("cpu_claims.snp_tcb.committed is not an object")
    _hold_snp_tcb_level("committed", committed, wanted)
    if "signing" in levels:
        signing = levels["signing"]
        if not isinstance(signing, dict):
            raise VerificationError("cpu_claims.snp_tcb.signing is not an object")
        _hold_snp_tcb_level("signing", signing, wanted)
    return dict(committed)


def require_tcb_posture(
    result: AttestationResult,
    *,
    current: bool = False,
    advisories: Collection[str] = (),
    baseline: _tcb_posture.Baseline | None = None,
    generation: str | None = None,
) -> _tcb_posture.PostureView:
    """Require that an **already verified** result's platform is patched.

    The posture is read from the result's claim, ``cpu_claims.tcb_posture``,
    and recomputed here from ``cpu_claims.snp_tcb`` (on TDX from
    ``cpu_claims.intel_tcb``'s PCK SVNs and ``TEE_TCB_SVN``, against the
    baseline's Intel entries, never from Intel's ``tcb_status``) against
    ``baseline``: the one this SDK ships when ``None``, or yours
    (:func:`occam.tcb_posture.load_baseline`), so that you need not trust the
    service's. A decision rests on both sides: ``behind`` when either says
    so, ``current`` or ``met`` only when every side that judged says so.

    - ``current=True``: the verdict must be ``current``. ``unknown`` is
      refused (a generation no bulletin gives a value for, no baseline,
      nothing to judge).
    - ``advisories``: each identifier must be ``met`` (an AMD bulletin or
      an Intel advisory of the baseline: what it requires of the result's
      generation or FMSPC reached; an FMSPC the baseline covers and the
      advisory does not name is met). An identifier neither side knows is
      refused, and so is one listed ``behind`` in a TDX claim of an
      earlier service (``intel_tcb_level``: Intel's verdict).

    A claim that disagrees with the recomputation under the **same**
    baseline is refused whatever was asked: one of the two is wrong. The
    SEV-SNP generation is ``generation`` when you give it, else the one the
    claim names; with neither (a claim of a generation the verifier did not
    know, or no claim at all) nothing is recomputed: the claim is then
    accepted only when it was computed with the very baseline you hold (its
    digest), and refused otherwise.

    :returns: the :class:`occam.tcb_posture.PostureView` the decision rests on.
    :raises ValueError: nothing required (neither ``current`` nor an
        advisory).
    :raises VerificationError: naming the rule, and for an advisory behind
        the components it misses.
    """
    wanted = list(advisories)
    if not current and not wanted:
        raise ValueError("require_tcb_posture: name what you require, current=True or advisories")
    base = baseline if baseline is not None else _tcb_posture.packaged_baseline()
    try:
        view = _tcb_posture.posture_of(result, base, generation=generation)
    except ValueError as e:
        raise VerificationError(f"the result's TCB posture cannot be read: {e}") from None
    if view.claim is None and view.recomputed is None:
        raise VerificationError("the result's TCB posture is unknown: " + "; ".join(view.notes))
    if view.same_baseline:
        diff = [a.id for a in view.advisories if a.disagrees]
        if diff or view.claim.verdict != view.recomputed.verdict:
            raise VerificationError(
                "the result's posture claim disagrees with its recomputation under the same baseline "
                f"(the claim says {view.claim.verdict}, the recomputation {view.recomputed.verdict}"
                + (f"; {', '.join(diff)}" if diff else "") + ")")
    if view.recomputed is None and view.claim.baseline_digest != base.digest:
        raise VerificationError(
            "the result's TCB posture could not be recomputed (" + "; ".join(view.notes) + ") and its claim "
            "was judged with another baseline than yours: pass the generation, or the service's baseline")
    if current and view.verdict != "current":
        behind = [a for a in view.advisories if a.status == "behind"]
        detail = "; ".join(f"{a.id} misses {_tcb_posture.missing_text(a.missing) or 'its fix'}" for a in behind)
        raise VerificationError(f"the platform's TCB posture is {view.verdict}, not current"
                                + (f": {detail}" if detail else ""))
    for aid in wanted:
        a = next((x for x in view.advisories if x.id == aid), None)
        if a is None:
            raise VerificationError(f"advisory {aid}: neither the result's claim nor the baseline judges it")
        if a.status != "met":
            need = f", missing {_tcb_posture.missing_text(a.missing)}" if a.missing else ""
            fw = f" (install {a.firmware} or later)" if a.firmware else ""
            raise VerificationError(f"advisory {aid} is {a.status}{need}{fw}")
    return view


def require_signed_policy(
    result: AttestationResult,
    *,
    signer: str,
    digests: dict[str, str] | None = None,
    min_set_epoch: int | None = None,
) -> dict[str, Any]:
    """Require that an **already verified** result was decided by a policy the tenant signed.

    :param signer: the RFC 7638 thumbprint of the tenant's key, which you pin
        (``occam.tenant_signing.signer_thumbprint``, or the ``signer`` that
        ``enable_signed_policies`` returned). A key registered in the tenant's
        place shows up here.
    :param digests: ``{name: digest}`` of the policies you accept
        (``occam.tenant_signing.policy_digests`` over your definitions).
        ``None`` accepts any policy of the set signed by ``signer``.
    :param min_set_epoch: the oldest epoch you accept. The service refuses
        an older signed set put back against a floor it records in its
        database and reads through a search path pinned at connection; what it cannot refuse is a set the database
        superuser replays, floor included, or a restored older backup. This
        epoch, pinned by you, covers those.
    :returns: the ``policy`` claim.
    :raises VerificationError: claim missing, or a ``signer``, name, digest
        or epoch that does not match.

    The absence of the claim is a **refusal**, not a tolerance: a tenant that
    has registered its key only gets results that carry it, so a result
    without it comes from a tenant that has not enabled signed policies - or
    from a service that has stopped enforcing them.
    """
    if result.policy_result != "pass":
        raise VerificationError(f"policy_result is {result.policy_result!r}, not pass")
    claim = result.signed_policy
    if claim is None:
        raise VerificationError("the result carries no policy claim: no signed policy decided it")
    if claim.get("signer") != signer:
        raise VerificationError(f"policy.signer is {claim.get('signer')!r}, not the key you pin")
    if digests is not None:
        name = claim.get("name")
        if name not in digests:
            raise VerificationError(f"policy {name!r} is none of those you accept")
        if claim.get("digest") != digests[name]:
            raise VerificationError(f"policy.digest of {name!r} is not the one you signed")
    if min_set_epoch is not None:
        epoch = claim.get("set_epoch")
        if not isinstance(epoch, int) or epoch < min_set_epoch:
            raise VerificationError(f"policy.set_epoch is {epoch!r}, below {min_set_epoch}")
    return claim


# -- the signed release receipt ----------------------------------------------
#
# Written from the format as documented (the guide's page *Release a
# secret*, "The release receipt"), never from the service's code: the
# independent verifying half of `occam_shared::release_receipt`. Both read
# the same test vectors, written outside both.

#: The ``typ`` of a release receipt's header; an attestation result's is ``JWT``.
RELEASE_RECEIPT_TYP = "occam-release-receipt+jwt"

#: The ``receipt`` claim of a version 1 receipt. Another value is another format.
RELEASE_RECEIPT_VERSION = "occam/release-receipt/v1"

#: The TEE types a receipt can name, as results write them.
_RECEIPT_TEE_TYPES = (
    "SEV_SNP", "TDX", "SEV_SNP_WITH_NVIDIA_GPU", "TDX_WITH_NVIDIA_GPU", "NVIDIA_B300_CC", "AMD_MI300X",
)
_RECEIPT_CLAIMS = (
    "iss", "iat", "jti", "receipt", "tenant_id", "enclave_id", "result_jti", "tee_type",
    "measurement", "secret_name_sha256", "kind",
)
_LOWER_HEX = re.compile(r"[0-9a-f]+")


def release_receipt_name_commitment(name: str) -> str:
    """What a receipt carries in place of a secret's name: SHA-256 of its
    UTF-8 bytes, lowercase hex. It keeps the name out of a public page's clear
    text; it hides nothing from whoever can guess the name.
    """
    return hashlib.sha256(name.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ReleaseReceipt:
    """A verified release receipt: the decision plane's signed statement that
    it released a secret (its share, for a split one) to ``enclave_id`` on the
    attestation result ``result_jti``.

    It does not say that the customer's own half of a split secret was
    released: that leaves the customer's releaser, which signs nothing.
    """

    kid: str
    issuer: str
    issued_at: int
    jti: str
    tenant_id: str
    enclave_id: str
    result_jti: str
    tee_type: str
    measurement: str
    secret_name_sha256: str
    kind: str
    gpus: int | None

    def names(self, name: str) -> bool:
        """Whether this receipt is for the secret called ``name``."""
        return hmac.compare_digest(self.secret_name_sha256, release_receipt_name_commitment(name))


def _canonical_uuid(value: Any, claim: str) -> str:
    if not isinstance(value, str):
        raise VerificationError(f"{claim} is {value!r}, which does not parse as a UUID")
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise VerificationError(f"{claim} is {value!r}, which does not parse as a UUID") from exc
    if str(parsed) != value:
        raise VerificationError(f"{claim} is {value!r}, a UUID not in its canonical lowercase hyphenated form")
    return value


def verify_release_receipt(token: str, jwks: bytes, *, issuer: str) -> ReleaseReceipt:
    """Verify a release receipt and return what it states.

    :param token: the compact JWS, the ``receipt`` of a release's answer or of
        the public demo feed.
    :param jwks: a JWK Set holding the key that signed it. In ``tee`` mode,
        take it from the decision plane's evidence, verified to AMD's root
        with :func:`occam.signer_evidence.verify_signer_evidence`, as
        ``{"keys": [signer_key.jwk]}``, never from a key set the operator
        publishes.
    :param issuer: the ``iss`` you pin, the service's issuer.
    :raises VerificationError: naming the rule that failed.

    No clock is read: a receipt states a past fact and does not expire.
    """
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3:
        raise VerificationError("the receipt does not have three segments; it is not a compact JWS")
    header_b64, payload_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url(header_b64))
        claims = json.loads(_b64url(payload_b64))
        signature = _b64url(sig_b64)
    except Exception as exc:  # noqa: BLE001 - every decoding failure is the same defect
        raise VerificationError(f"the receipt does not decode: {exc}") from exc
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise VerificationError("the receipt's header and payload must be JSON objects")
    if header.get("alg") != "ES256":
        raise VerificationError(f"alg is {header.get('alg')!r}; a release receipt is ES256")
    if header.get("typ") != RELEASE_RECEIPT_TYP:
        raise VerificationError(
            f"typ is {header.get('typ')!r}, not {RELEASE_RECEIPT_TYP!r}: this is not a release receipt"
        )
    kid = header.get("kid")
    if not isinstance(kid, str) or not kid:
        raise VerificationError("the receipt names no kid: it must name the key that signed it")
    candidates = [k for k in _jwks_keys(jwks) if k.get("kid") == kid]
    if not candidates:
        raise VerificationError(f"no key you hold carries kid {kid!r}")
    if len(signature) != 64:
        raise VerificationError(f"the signature is {len(signature)} bytes; ES256 produces 64 (r||s)")
    der = asym_utils.encode_dss_signature(
        int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    )
    signed = f"{header_b64}.{payload_b64}".encode()
    for jwk in candidates:
        try:
            _key_from_jwk(jwk).verify(der, signed, ec.ECDSA(hashes.SHA256()))
            break
        except InvalidSignature:
            continue
    else:
        raise VerificationError("the key named by kid does not verify this receipt's signature")

    if claims.get("iss") != issuer:
        raise VerificationError(f"iss is {claims.get('iss')!r}, not {issuer!r} which you pinned")
    if claims.get("receipt") != RELEASE_RECEIPT_VERSION:
        raise VerificationError(
            f"receipt is {claims.get('receipt')!r}, not {RELEASE_RECEIPT_VERSION!r}: another format"
        )
    expected = set(_RECEIPT_CLAIMS) | ({"gpus"} if "gpus" in claims else set())
    if set(claims) != expected:
        missing = sorted(set(_RECEIPT_CLAIMS) - set(claims))
        unknown = sorted(set(claims) - set(_RECEIPT_CLAIMS) - {"gpus"})
        raise VerificationError(f"the receipt's claims are not v1's: missing {missing}, unknown {unknown}")
    iat = claims["iat"]
    if not isinstance(iat, int) or isinstance(iat, bool) or iat < 0:
        raise VerificationError(f"iat is {iat!r}, not a time in seconds")
    for claim in ("jti", "tenant_id", "enclave_id", "result_jti"):
        _canonical_uuid(claims[claim], claim)
    tee_type = claims["tee_type"]
    if tee_type not in _RECEIPT_TEE_TYPES:
        raise VerificationError(f"tee_type is {tee_type!r}, none of the service's TEE types")
    measurement = claims["measurement"]
    if not isinstance(measurement, str) or not _LOWER_HEX.fullmatch(measurement):
        raise VerificationError(f"measurement is not lowercase hex: {measurement!r}")
    if len(measurement) not in MEASUREMENT_HEX_LENGTHS:
        raise VerificationError(
            f"measurement has {len(measurement)} characters, not one of {MEASUREMENT_HEX_LENGTHS}"
        )
    commitment = claims["secret_name_sha256"]
    if not isinstance(commitment, str) or not _LOWER_HEX.fullmatch(commitment):
        raise VerificationError(f"secret_name_sha256 is not lowercase hex: {commitment!r}")
    if len(commitment) != 64:
        raise VerificationError(f"secret_name_sha256 has {len(commitment)} characters, not 64")
    kind = claims["kind"]
    if kind not in ("whole", "share"):
        raise VerificationError(f"kind is {kind!r}, neither whole nor share")
    gpus = claims.get("gpus")
    if "gpus" in claims and (not isinstance(gpus, int) or isinstance(gpus, bool) or not 1 <= gpus <= 16):
        raise VerificationError(f"gpus is {gpus!r}, not a count from 1 to 16")
    return ReleaseReceipt(
        kid=kid,
        issuer=claims["iss"],
        issued_at=iat,
        jti=claims["jti"],
        tenant_id=claims["tenant_id"],
        enclave_id=claims["enclave_id"],
        result_jti=claims["result_jti"],
        tee_type=tee_type,
        measurement=measurement,
        secret_name_sha256=commitment,
        kind=kind,
        gpus=gpus,
    )
