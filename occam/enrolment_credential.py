"""The tenant's enrolment credential - the customer half.

# What it is for

Admission by measurement alone is not enough: a measurement anyone can
reproduce (a public image) would enrol into every tenant whose whitelist held
it, on any SEV-SNP or TDX host, and a header naming the tenant proves nothing.
An enrolment is admitted into a tenant by a **credential the tenant issued**:

- a P-256 key **you** draw, on your machine (:func:`generate`); the service is
  sent its public half only (``POST /api/v1/enrolment-credentials``), so
  nothing it stores can enrol;
- the private half reaches the guest **outside its measurement** - the
  installer's ``--enrolment-credential-file``, cloud-init, the credentials disk
  of a measured image - as one string, ``occam-ec1.<id>.<base64url scalar>``
  (:func:`format_credential`);
- the agent proves possession at each enrolment by signing
  :func:`authorization_input` - the credential id and the 32-byte enrolment
  binding v2 its quote commits to - so the proof cannot be moved onto another
  quote, and the server nonce is spent once;
- for a tenant that signs (a key registered with ``PUT /whitelist/key``), the
  credential carries **your** signature over :func:`tenant_signing_input`,
  checked when it is registered and again at every enrolment: a row the
  operator writes or changes admits nothing.

# An independent half

The service and the agent share ``occam_shared::enrolment_credential`` (Rust).
This module is written from that module's documentation, not from its code, and
both test suites carry the same vectors, computed outside both. If the two disagree, a credential stops enrolling, which
is the intended failure.

# Formats

::

    credential = "occam-ec1." <id, lowercase hyphenated UUID> "." <base64url, no padding, 32-byte scalar>

    signed     = "occam/enrolment-credential/ecdsa-p256/v1\\0"
               ‖ tenant_id (16) ‖ credential_id (16) ‖ public_key (65, SEC1 uncompressed)
               ‖ expires_at (i64 BE, Unix seconds) ‖ max_nodes (u32 BE, 0 = no bound)
               ‖ count (u32 BE) ‖ (len ‖ digest)…   sorted by that encoding, deduplicated

    proof      = ECDSA P-256 / SHA-256 over
                 "occam/enrolment-auth/v1\\0" ‖ credential_id (16) ‖ binding (32)

The label is not signed. An empty measurement list means "whatever the
tenant's whitelist admits".
"""

from __future__ import annotations

import base64
import os
import stat
import struct
import time
import uuid as _uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any, Optional, Union

from cryptography.hazmat.primitives.asymmetric import ec

from ._files import write_text_atomic
from .tenant_signing import _digest, _encoded_set, _sec1, public_sec1, sign

__all__ = [
    "CREDENTIAL_PREFIX",
    "DEFAULT_CUTOVER",
    "DEFAULT_ENROLMENT_CREDENTIAL_REQUIRED",
    "DOMAIN_AUTHORIZATION",
    "DOMAIN_TENANT",
    "IssuedCredential",
    "MAX_LIFETIME_SECS",
    "authorization_input",
    "format_credential",
    "generate",
    "issue",
    "parse",
    "public_key_of",
    "read_meta",
    "resign_signature",
    "tenant_signing_input",
    "write_credential_file",
]

#: The first field of a credential string, its format's version.
CREDENTIAL_PREFIX = "occam-ec1"
#: Domain of the tenant's signature over a credential.
DOMAIN_TENANT = b"occam/enrolment-credential/ecdsa-p256/v1\0"
#: Domain of the agent's proof of possession at enrolment.
DOMAIN_AUTHORIZATION = b"occam/enrolment-auth/v1\0"
#: One year: an expiry is required, and the service refuses a later one.
MAX_LIFETIME_SECS = 365 * 86_400
#: 2026-12-01T00:00:00Z - from then every tenant requires a credential.
DEFAULT_CUTOVER = 1_796_083_200
#: What a newly created tenant is set to
#: (``occam_shared::enrolment_credential::default_enrolment_credential_required``).
DEFAULT_ENROLMENT_CREDENTIAL_REQUIRED = True

TenantId = Union[str, _uuid.UUID]


def _uuid_of(value: TenantId, what: str) -> _uuid.UUID:
    if isinstance(value, _uuid.UUID):
        return value
    try:
        return _uuid.UUID(str(value))
    except (ValueError, AttributeError) as exc:
        raise ValueError(f"{what} is not a UUID: {value!r}") from exc


def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def generate() -> tuple[_uuid.UUID, ec.EllipticCurvePrivateKey]:
    """A fresh credential: a random id and a P-256 key. Draw it on **your** machine."""
    return _uuid.uuid4(), ec.generate_private_key(ec.SECP256R1())


def format_credential(credential_id: TenantId, key: ec.EllipticCurvePrivateKey) -> str:
    """The string the guest holds: ``occam-ec1.<id>.<base64url scalar>``. A secret."""
    cid = _uuid_of(credential_id, "the credential id")
    scalar = key.private_numbers().private_value.to_bytes(32, "big")
    return f"{CREDENTIAL_PREFIX}.{cid}.{_b64u(scalar)}"


def parse(text: str) -> tuple[_uuid.UUID, ec.EllipticCurvePrivateKey]:
    """The credential's id and key. Surrounding whitespace is ignored; any
    other deviation from the format is refused, as the agent refuses it."""
    parts = text.strip().split(".")
    if len(parts) != 3:
        raise ValueError("not an enrolment credential: three dot-separated fields are expected")
    prefix, cid, scalar = parts
    if prefix != CREDENTIAL_PREFIX:
        raise ValueError("not an enrolment credential: the first field is not occam-ec1")
    try:
        parsed = _uuid.UUID(cid)
    except ValueError as exc:
        raise ValueError("not an enrolment credential: the id is not a UUID") from exc
    if str(parsed) != cid:
        raise ValueError("not an enrolment credential: the id is not a lowercase hyphenated UUID")
    if "=" in scalar or len(scalar) != 43:
        raise ValueError("not an enrolment credential: the key is not 43 characters of unpadded base64url")
    try:
        raw = base64.urlsafe_b64decode(scalar + "=")
    except ValueError as exc:
        raise ValueError("not an enrolment credential: the key is not base64url") from exc
    if len(raw) != 32 or _b64u(raw) != scalar:
        raise ValueError("not an enrolment credential: the key is not 32 bytes")
    value = int.from_bytes(raw, "big")
    try:
        key = ec.derive_private_key(value, ec.SECP256R1())
    except ValueError as exc:
        raise ValueError("not an enrolment credential: the key is not a P-256 scalar") from exc
    return parsed, key


def public_key_of(text: str) -> bytes:
    """The uncompressed SEC1 public key of a credential string: what is registered."""
    return public_sec1(parse(text)[1])


def tenant_signing_input(
    tenant: TenantId,
    credential_id: TenantId,
    public_key: Union[bytes, str],
    expires_at: int,
    max_nodes: Optional[int] = None,
    measurements: Iterable[Union[bytes, str]] = (),
) -> bytes:
    """What the tenant signs for one credential; see the module documentation."""
    if max_nodes is not None and int(max_nodes) <= 0:
        raise ValueError("max_nodes is at least 1; None for no bound")
    entries = _encoded_set(measurements)
    out = bytearray(DOMAIN_TENANT)
    out += _uuid_of(tenant, "the tenant").bytes
    out += _uuid_of(credential_id, "the credential id").bytes
    out += _sec1(public_key)
    out += struct.pack(">q", int(expires_at))
    out += struct.pack(">I", int(max_nodes or 0))
    out += struct.pack(">I", len(entries))
    for e in entries:
        out += e
    return bytes(out)


def authorization_input(credential_id: TenantId, binding: bytes) -> bytes:
    """What the agent signs at enrolment: the credential id and the binding v2."""
    if len(binding) != 32:
        raise ValueError("the enrolment binding is 32 bytes")
    return DOMAIN_AUTHORIZATION + _uuid_of(credential_id, "the credential id").bytes + bytes(binding)


@dataclass
class IssuedCredential:
    """A credential drawn, and the request that registers it.

    ``credential`` is the **secret** the guest holds; give it to the guest
    through a channel outside its measurement and nowhere else.
    ``request`` is the body of ``POST /api/v1/enrolment-credentials``.
    """

    credential_id: _uuid.UUID
    credential: str
    public_key: bytes
    expires_at: int
    max_nodes: Optional[int]
    measurements: list[str]
    request: dict[str, Any] = field(default_factory=dict)
    tenant_id: Optional[_uuid.UUID] = None

    def meta(self) -> dict[str, str]:
        """The sidecar the host scripts read (``<file>.meta``): no secret in it.

        It holds everything the tenant signed -
        tenant, public key, expiry, bound, scope - so that
        :func:`resign_signature` re-signs from **your** record after a key
        rotation, never from what the service shows (an operator could show
        its own key and a wider scope, and you would sign them).
        ``measurement`` stays for the host scripts when the scope is one value.
        """
        out = {"credential_id": str(self.credential_id), "expires_at": str(self.expires_at)}
        if len(self.measurements) == 1:
            out["measurement"] = self.measurements[0]
        if self.tenant_id is not None:
            out["tenant_id"] = str(self.tenant_id)
        out["public_key"] = self.public_key.hex()
        out["max_nodes"] = "none" if self.max_nodes is None else str(int(self.max_nodes))
        out["measurements"] = ",".join(self.measurements)
        return out


def issue(
    tenant: TenantId,
    *,
    expires_at: Optional[int] = None,
    lifetime_secs: Optional[int] = None,
    max_nodes: Optional[int] = None,
    measurements: Iterable[Union[bytes, str]] = (),
    label: str = "",
    tenant_key: Optional[ec.EllipticCurvePrivateKey] = None,
) -> IssuedCredential:
    """Draw a credential and build its registration.

    The expiry is required: ``expires_at`` (Unix seconds) or ``lifetime_secs``
    from now, one year at most. With ``tenant_key`` - the key registered with
    ``PUT /whitelist/key``, which a tenant that signs must use - the request
    carries your signature over :func:`tenant_signing_input`.
    """
    if expires_at is None:
        if lifetime_secs is None:
            raise ValueError("a credential expires: pass expires_at or lifetime_secs")
        expires_at = int(time.time()) + int(lifetime_secs)
    if int(expires_at) - int(time.time()) > MAX_LIFETIME_SECS:
        raise ValueError("a credential lives one year at most")
    scope = sorted({_digest(m).hex() for m in measurements}, key=lambda h: (len(h), h))
    cid, key = generate()
    public = public_sec1(key)
    request: dict[str, Any] = {
        "id": str(cid),
        "public_key": public.hex(),
        "label": label,
        "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(expires_at))),
        "measurements": scope,
    }
    if max_nodes is not None:
        request["max_nodes"] = int(max_nodes)
    if tenant_key is not None:
        msg = tenant_signing_input(tenant, cid, public, int(expires_at), max_nodes, scope)
        request["tenant_signature"] = sign(tenant_key, msg).hex()
    return IssuedCredential(
        credential_id=cid,
        credential=format_credential(cid, key),
        public_key=public,
        expires_at=int(expires_at),
        max_nodes=max_nodes,
        measurements=scope,
        request=request,
        tenant_id=_uuid_of(tenant, "the tenant"),
    )


def read_meta(path: Union[str, os.PathLike[str]]) -> dict[str, str]:
    """A credential's sidecar (``<file>.meta``, or the path itself when it
    ends in ``.meta``), as ``key=value`` lines; read, never executed."""
    p = os.fspath(path)
    if not p.endswith(".meta"):
        p += ".meta"
    out: dict[str, str] = {}
    with open(p, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line and "=" in line:
                k, v = line.split("=", 1)
                out[k] = v
    return out


def resign_signature(meta: dict[str, str], tenant_key: ec.EllipticCurvePrivateKey) -> bytes:
    """Your signature, under ``tenant_key`` (your **current** key), over the
    credential your sidecar records - the body of
    ``PUT /enrolment-credentials/{id}/signature`` after a key rotation.

    Everything signed comes from ``meta``, your own record: a sidecar
    without ``tenant_id``, ``public_key``,
    ``max_nodes`` and ``measurements``, is refused rather than completed from
    the service's listing.
    """
    missing = [k for k in ("credential_id", "tenant_id", "public_key", "expires_at", "max_nodes", "measurements")
               if k not in meta]
    if missing:
        raise ValueError(f"the sidecar lacks {', '.join(missing)}: re-sign from your own record, or issue a new credential")
    max_nodes = None if meta["max_nodes"] == "none" else int(meta["max_nodes"])
    scope = [m for m in meta["measurements"].split(",") if m]
    msg = tenant_signing_input(meta["tenant_id"], meta["credential_id"], bytes.fromhex(meta["public_key"]),
                               int(meta["expires_at"]), max_nodes, scope)
    return sign(tenant_key, msg)


def write_credential_file(path: Union[str, os.PathLike[str]], issued: IssuedCredential) -> None:
    """Write the credential to ``path``, mode 0600, and its sidecar ``<path>.meta``
    (id, expiry, the one measurement it is scoped to), mode 0644.

    Each file is written whole to a new file created beside it with a random
    name (``O_CREAT | O_EXCL``, mode 0600 from its creation: never readable by
    another user, even for an instant, and never a file or a link someone
    placed there), then renamed over its path. A path that is a symbolic link
    is refused: the credential would land wherever the link points.
    """
    p = os.fspath(path)
    for target in (p, p + ".meta"):
        if os.path.islink(target):
            raise ValueError(f"{target} is a symbolic link: refused (write the credential to a real path)")
    # Credential first, then its sidecar: a renewal never leaves a
    # half-written credential at the path a launcher reads.
    write_text_atomic(p, issued.credential + "\n", mode=stat.S_IRUSR | stat.S_IWUSR)
    write_text_atomic(p + ".meta", "".join(f"{k}={v}\n" for k, v in issued.meta().items()),
                      mode=stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
