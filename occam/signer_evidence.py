"""Verify the key that signs results before believing a single result.

# What this module answers

:func:`occam.verify.verify` proves that a result was signed by a key in the
JWKS. It does **not** say who holds that key. With ``result_signer = okms``,
that is anyone who holds the control plane's OKMS credentials - the operator
included. With ``result_signer = tee``, the service claims that the key was
born in a measured SEV-SNP guest and never leaves it. This module checks that
claim, with AMD's root and nothing from oCCAM:

1. **the chain** - ARK pinned by its public key → ASK → VCEK;
2. **the signature** of the report by the VCEK;
3. **the policy** of the report: neither ``DEBUG`` nor ``MIGRATE_MA``, each of
   which gives the host a way to read the guest's memory - hence the key;
   and the report requested at VMPL 0, as the service requires;
4. **the measurement**, against a list that *you* supply;
5. **the binding**: ``REPORT_DATA == SHA-512(DOMAIN ‖ 0x04 ‖ X ‖ Y)``;
6. **the kid**: the RFC 7638 thumbprint of the JWK.

In that order, because each step means nothing until the previous one holds:
a binding read from an unsigned report is a binding the operator wrote.

# An independent implementation, deliberately

The binding is defined in ``occam_shared::result_signer_binding`` (Rust). It
is rewritten here without importing anything from the service: a Relying
Party that verified with the service's code would be verifying that the
service agrees with itself. This module's test carries the same vector as the
Rust test, computed outside both.

The report offsets are a fact about AMD's format, and these are **taken** from
``verifier-svc/src/snp_verifier.rs``, where each one is checked against
reports from real EPYC processors. Re-reading them in the specification would
be a second chance to get them wrong.

# What this module does not do

**Choose the measurement.** It has no default list: the trusted measurement is
that of a build you have reproduced or whose provenance you accept, and a
default would be a decision nobody made.

**Fetch the VCEK from AMD.** It is taken from the evidence document, where it
costs nothing in security - it is signed by the ASK, which the pinned ARK
signs. Building the KDS URL yourself is error-prone (CPUID offset, Turin TCB
layout, CHIP_ID padding). A caller who
insists passes ``vcek_der`` and ``cert_chain_pem``.

**Check the VCEK's revocation.** Nothing here reads a CRL.

# The decision plane's TCB

The three certificates' validity windows are checked at the time of the call, and :func:`verify_signer_evidence` takes an optional
``snp_tcb_floor`` (``"bl,tee,snp,ucode[,fmc]"``,
:func:`occam.verify.parse_snp_tcb_floor`). With one, it holds the decision
plane's own report to it with the rule of :func:`occam.verify.require_snp_tcb`
(``TcbVersion::at_least`` of ``verifier-svc/src/snp_verifier.rs``: component
by component, FMC only when both sides name one), on three levels:

- ``COMMITTED_TCB`` (0x1E0), the level the firmware promises never to go
  below, as the service holds its own floor (``check_report_tcb``);
- ``LAUNCH_TCB`` (0x1F0), the level the guest was started under (the
  service's check 4);
- the level of the VCEK that signed, read from its own extensions
  (``1.3.6.1.4.1.3704.1.3.1``, ``.2``, ``.3``, ``.8``, ``.9``, the reading of
  ``vcek_names``): a report signed with the key of an older level cannot
  pass by claiming a newer committed one (the service's
  ``check_signing_tcb``; this evidence carries its VCEK, as a result
  carries the signing key's level as ``snp_tcb.signing``).

``REPORTED_TCB`` is not held to the floor: it legitimately lags (on Turin a
``reported`` microcode of 0 with the platform at 71 is normal, as in the
vector the tests read). ``CURRENT_TCB`` (0x38) is not held to it either,
but a report whose current level is below its reported or its committed one
is refused, the service's checks 1 and 2. The layout of a ``TCB_VERSION`` is
the service's ``TcbVersion::from_wire``: Turin (CPUID family 0x1A, models
0x00 to 0x1F) puts FMC at [0], BL [1], TEE [2], SNP [3], UCODE [7]; Milan and
Genoa BL [0], TEE [1], SNP [6], UCODE [7]. The part is read from the report's
CPUID (0x188, 0x189, ``amd_product_name``) and must be the generation whose
ARK ended the chain; a version-2 report, which carries no CPUID, is read for
the ARK's generation.
"""

from __future__ import annotations

import base64
import hashlib
import json
import ssl
import urllib.parse
import datetime
from dataclasses import dataclass
from typing import Collection, Mapping

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils as asym_utils

from . import _https
from ._b64 import b64url_decode
from .errors import VerificationError
# One rule for every public fetch of the SDK. verify imports
# nothing from this module, so there is no cycle.
from .verify import SNP_TCB_COMPONENTS, _require_https, _snp_tcb_floor, _tcb_text

__all__ = [
    "AMD_ARK_SPKI_SHA256",
    "BINDING",
    "SignerKey",
    "SnpReport",
    "UnknownSignerKid",
    "UntrustedMeasurement",
    "binding_for_jwk",
    "evidence_measurement",
    "fetch_signer_evidence",
    "jwk_thumbprint",
    "snp_tcb_problem",
    "verify_signer_evidence",
    "verify_snp_report",
]

#: The binding scheme, as the document names it.
BINDING = "occam/result-signer/v1"

#: What is hashed, NUL included: no future tag can be a prefix of it.
_DOMAIN = BINDING.encode() + b"\x00"

#: SHA-256 of each ARK's DER SubjectPublicKeyInfo, per generation.
#:
#: Computed from AMD's published certificate chains, the ones the
#: service's verifier pins. Pinned on the **key** and not on the
#: name: a certificate that merely carries AMD's DN is refused. The test
#: ``test_the_pins_are_the_anchors_the_verifier_pins`` recomputes these values
#: from those files and fails if either side moves.
#:
#: Same caveat as the service, and it is yours too: these files were fetched
#: over HTTPS from AMD, and **nobody has compared their
#: fingerprints with an out-of-band AMD publication**. Compare them yourself if
#: the root is what you are betting on.
AMD_ARK_SPKI_SHA256: dict[str, str] = {
    "Milan": "9f056bee44377e29308cb5ffa895bdfb62d18881fa6bed8d6f075b0204089cb9",
    "Genoa": "429a69c9422aa258ee4d8db5fcda9c6470ef15f8cd5a9cebd6cbc7d90b863831",
    "Turin": "4f125410563a2ab9a50356f9243f6fe0b6f73de98603f53f90339c70e9d7ad08",
}

# ── AMD's format, taken from snp_verifier.rs ────────────────────────────────
_MIN_LEN = 1184
_VERSION_RANGE = (2, 5)  # MIN/MAX_REPORT_VERSION
_POLICY = slice(0x08, 0x10)
_VMPL = slice(0x30, 0x34)  # VMPL_OFFSET: a little-endian u32
_REPORT_DATA = slice(0x50, 0x90)
_MEASUREMENT = slice(0x90, 0xC0)
_CURRENT_TCB = slice(0x38, 0x40)
_REPORTED_TCB = slice(0x180, 0x188)
_CPUID_FAM, _CPUID_MOD = 0x188, 0x189
_CHIP_ID = slice(0x1A0, 0x1E0)
_COMMITTED_TCB = slice(0x1E0, 0x1E8)
_LAUNCH_TCB = slice(0x1F0, 0x1F8)
_SIG = 0x2A0
_SIG_FIELD, _SIG_SCALAR = 72, 48
_DEBUG_BIT, _MIGRATE_MA_BIT = 1 << 19, 1 << 18


def _b64url(data: str) -> bytes:
    """A base64url field of the document, strictly decoded; a
    :class:`VerificationError` for anything that is not base64url text."""
    try:
        return b64url_decode(data)
    except ValueError as exc:
        raise VerificationError(f"a field of the evidence is not base64url: {exc}") from None


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


@dataclass(frozen=True)
class SnpReport:
    """The fields of a report whose AMD signature has been verified."""

    version: int
    policy: int
    measurement: bytes
    report_data: bytes
    reported_tcb: bytes
    chip_id: bytes
    #: The generation whose ARK terminated the chain.
    product: str
    #: The other TCB fields, raw: ``None`` when not read (a
    #: report composed by a test), which a TCB floor refuses.
    current_tcb: bytes | None = None
    committed_tcb: bytes | None = None
    launch_tcb: bytes | None = None
    #: The report's CPUID family and model (zero on a version-2 report).
    cpuid: tuple[int, int] | None = None
    #: The TCB level the signing VCEK was issued for, read from its
    #: extensions; ``None`` when it carries none.
    vcek_tcb: Mapping[str, int] | None = None
    #: The VMPL the report was requested at (0x30), always read by
    #: :func:`verify_snp_report`; :func:`verify_signer_evidence` refuses any
    #: but 0. The default is for a report composed by a test.
    vmpl: int = 0


@dataclass(frozen=True)
class SignerKey:
    """A signing key whose evidence held. Add it to your trusted keys, and to
    them alone: see :func:`verify_signer_evidence`."""

    kid: str
    jwk: dict
    report: SnpReport


def jwk_thumbprint(jwk: dict) -> str:
    """RFC 7638: SHA-256 of the required members, lexicographic order, no whitespace."""
    canonical = json.dumps(
        {"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]},
        separators=(",", ":"),
        sort_keys=True,
    )
    return _b64url_encode(hashlib.sha256(canonical.encode()).digest())


def binding_for_jwk(jwk: dict) -> bytes:
    """The 64 bytes that ``REPORT_DATA`` must carry for this key."""
    if not isinstance(jwk, dict):
        raise VerificationError("the JWK is not a JSON object")
    x, y = _b64url(jwk.get("x", "")), _b64url(jwk.get("y", ""))
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256" or len(x) != 32 or len(y) != 32:
        raise VerificationError("the JWK is not an EC P-256 key with 32-byte coordinates")
    return hashlib.sha512(_DOMAIN + b"\x04" + x + y).digest()


def _ark_product(ark: x509.Certificate) -> str | None:
    spki = ark.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    digest = hashlib.sha256(spki).hexdigest()
    return next((p for p, pin in AMD_ARK_SPKI_SHA256.items() if pin == digest), None)


#: The VCEK's TCB extensions (``vcek_names`` of snp_verifier.rs), each a
#: DER INTEGER; ``fmc`` on Turin's VCEKs only.
_VCEK_SPL_OIDS = {
    "bl": "1.3.6.1.4.1.3704.1.3.1",
    "tee": "1.3.6.1.4.1.3704.1.3.2",
    "snp": "1.3.6.1.4.1.3704.1.3.3",
    "ucode": "1.3.6.1.4.1.3704.1.3.8",
    "fmc": "1.3.6.1.4.1.3704.1.3.9",
}


def _der_small_int(raw: bytes) -> int | None:
    """A minimal DER INTEGER from 0 to 255, else None."""
    if len(raw) not in (3, 4) or raw[0] != 0x02 or raw[1] != len(raw) - 2:
        return None
    body = raw[2:]
    if len(body) == 1:
        return body[0] if body[0] < 0x80 else None
    return body[1] if body[0] == 0 and body[1] >= 0x80 else None


def _vcek_tcb(vcek: x509.Certificate) -> dict[str, int] | None:
    """The TCB level a VCEK was issued for, from its extensions; None when
    one of the four is missing or unreadable."""
    out: dict[str, int] = {}
    for name, oid in _VCEK_SPL_OIDS.items():
        try:
            ext = vcek.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid))
        except x509.ExtensionNotFound:
            if name == "fmc":
                continue
            return None
        value = _der_small_int(getattr(ext.value, "value", b""))
        if value is None:
            return None
        out[name] = value
    return out


def _amd_product(family: int, model: int) -> str | None:
    """``amd_product_name`` of snp_verifier.rs."""
    if family == 0x19 and model <= 0x0F:
        return "Milan"
    if family == 0x19 and (0x10 <= model <= 0x1F or 0xA0 <= model <= 0xAF):
        return "Genoa"
    if family == 0x1A and model <= 0x1F:
        return "Turin"
    return None


def _tcb_of(wire: bytes, turin: bool) -> dict[str, int]:
    """``TcbVersion::from_wire``: the eight bytes of a TCB_VERSION, decoded."""
    if turin:
        return {"bl": wire[1], "tee": wire[2], "snp": wire[3], "ucode": wire[7], "fmc": wire[0]}
    return {"bl": wire[0], "tee": wire[1], "snp": wire[6], "ucode": wire[7]}


def _at_least(level: Mapping[str, int], floor: Mapping[str, int]) -> bool:
    """``TcbVersion::at_least``: component by component, FMC when both name one."""
    names = SNP_TCB_COMPONENTS + (("fmc",) if "fmc" in level and "fmc" in floor else ())
    return all(level[c] >= floor[c] for c in names)


def snp_tcb_problem(parsed: SnpReport, floor: str | Mapping[str, int]) -> str | None:
    """Why a verified report does not meet ``floor``, or None: its current level at least its reported and its committed
    ones, then its committed and launch levels and the signing VCEK's level
    each at least the floor (the module's docstring says why these).

    :raises ValueError: the floor is malformed.
    """
    wanted = _snp_tcb_floor(floor)
    if parsed.committed_tcb is None or parsed.launch_tcb is None or parsed.current_tcb is None \
            or parsed.cpuid is None:
        return "the report's TCB fields were not read: no floor can be applied"
    family, model = parsed.cpuid
    cpu = parsed.product if (family, model) == (0, 0) else _amd_product(family, model)
    if cpu != parsed.product:
        return (f"the report's CPUID (family {family:#x}, model {model:#x}) names {cpu}, its chain "
                f"{parsed.product}: its TCB layout cannot be told")
    turin = cpu == "Turin"
    current = _tcb_of(parsed.current_tcb, turin)
    reported = _tcb_of(parsed.reported_tcb, turin)
    committed = _tcb_of(parsed.committed_tcb, turin)
    launch = _tcb_of(parsed.launch_tcb, turin)
    if not _at_least(current, reported):
        return f"current TCB {_tcb_text(current)} is below the reported {_tcb_text(reported)}"
    if not _at_least(current, committed):
        return f"current TCB {_tcb_text(current)} is below the committed {_tcb_text(committed)}"
    for what, level in (("committed", committed), ("launch", launch)):
        if not _at_least(level, wanted):
            return f"{what} TCB {_tcb_text(level)} is below your floor {_tcb_text(wanted)}"
    signing = parsed.vcek_tcb
    if signing is None:
        return "the VCEK carries no TCB extensions: the level of the key that signed cannot be held to your floor"
    if not _at_least(signing, wanted):
        return f"the VCEK that signed is of TCB {_tcb_text(signing)}, below your floor {_tcb_text(wanted)}"
    return None


def _check_validity(certs: list[tuple[str, x509.Certificate]], now: datetime.datetime) -> None:
    for what, cert in certs:
        if not cert.not_valid_before_utc <= now <= cert.not_valid_after_utc:
            raise VerificationError(
                f"the {what} is not valid at {now:%Y-%m-%dT%H:%M:%SZ} (valid from "
                f"{cert.not_valid_before_utc:%Y-%m-%dT%H:%M:%SZ} to "
                f"{cert.not_valid_after_utc:%Y-%m-%dT%H:%M:%SZ})"
            )


def verify_snp_report(report: bytes, vcek_der: bytes, cert_chain_pem: bytes, *,
                      now: datetime.datetime | None = None) -> SnpReport:
    """Verify an SEV-SNP report up to a pinned ARK, and nothing else.

    :param now: when the three certificates must be valid; the current UTC
        time by default.
    :raises VerificationError: at the first step that does not hold, naming
        it.
    """
    if len(report) < _MIN_LEN:
        raise VerificationError(f"the report is {len(report)} bytes; at least {_MIN_LEN} expected")

    try:
        chain = x509.load_pem_x509_certificates(cert_chain_pem)
        vcek = x509.load_der_x509_certificate(vcek_der)
    except ValueError as e:
        raise VerificationError(f"unreadable certificates: {e}") from e

    # The ARK is the chain's self-signed certificate, and it must be one of
    # those we pin - not merely carry the right name.
    arks = [c for c in chain if c.subject == c.issuer]
    asks = [c for c in chain if c.subject != c.issuer]
    if len(arks) != 1 or len(asks) != 1:
        raise VerificationError("the chain must contain exactly one ASK and one ARK")
    ark, ask = arks[0], asks[0]
    product = _ark_product(ark)
    if product is None:
        raise VerificationError("the chain's ARK is none of the ones we pin")

    try:
        ark.verify_directly_issued_by(ark)
        ask.verify_directly_issued_by(ark)
        vcek.verify_directly_issued_by(ask)
    except (InvalidSignature, ValueError, TypeError) as e:
        raise VerificationError(f"the ARK → ASK → VCEK chain does not verify: {e}") from e
    # Each inside its validity window:
    # verify_directly_issued_by checks the signature and the names only.
    _check_validity([("ARK", ark), ("ASK", ask), ("VCEK", vcek)],
                    now or datetime.datetime.now(datetime.timezone.utc))

    # r and s: 48 little-endian bytes each, in 72-byte fields.
    sig = report[_SIG : _SIG + 2 * _SIG_FIELD]
    if any(sig[_SIG_SCALAR:_SIG_FIELD]) or any(sig[_SIG_FIELD + _SIG_SCALAR :]):
        raise VerificationError("the signature padding is not zero: unexpected layout")
    r = int.from_bytes(sig[:_SIG_SCALAR], "little")
    s = int.from_bytes(sig[_SIG_FIELD : _SIG_FIELD + _SIG_SCALAR], "little")
    pub = vcek.public_key()
    if not isinstance(pub, ec.EllipticCurvePublicKey) or pub.curve.name != "secp384r1":
        raise VerificationError("the VCEK is not a P-384 key")
    try:
        pub.verify(asym_utils.encode_dss_signature(r, s), report[:_SIG], ec.ECDSA(hashes.SHA384()))
    except InvalidSignature as e:
        raise VerificationError("the report signature does not verify under the VCEK") from e

    version = int.from_bytes(report[0:4], "little")
    if not _VERSION_RANGE[0] <= version <= _VERSION_RANGE[1]:
        raise VerificationError(f"report version {version} outside {_VERSION_RANGE}")

    return SnpReport(
        version=version,
        policy=int.from_bytes(report[_POLICY], "little"),
        measurement=report[_MEASUREMENT],
        report_data=report[_REPORT_DATA],
        reported_tcb=report[_REPORTED_TCB],
        chip_id=report[_CHIP_ID],
        product=product,
        current_tcb=report[_CURRENT_TCB],
        committed_tcb=report[_COMMITTED_TCB],
        launch_tcb=report[_LAUNCH_TCB],
        cpuid=(report[_CPUID_FAM], report[_CPUID_MOD]),
        vcek_tcb=_vcek_tcb(vcek),
        vmpl=int.from_bytes(report[_VMPL], "little"),
    )


def _as_bytes(m: bytes | str) -> bytes:
    return bytes.fromhex(m) if isinstance(m, str) else bytes(m)


def _evidence_parts(
    evidence: bytes, vcek_der: bytes | None, cert_chain_pem: bytes | None
) -> tuple[dict, bytes, bytes, bytes]:
    """The document, its report, VCEK and chain - the one reading of its fields."""
    try:
        doc = json.loads(evidence)
    except ValueError as e:
        raise VerificationError(f"unreadable evidence document: {e}") from e
    if not isinstance(doc, dict):
        raise VerificationError("the evidence document is not a JSON object")
    if doc.get("binding") != BINDING:
        raise VerificationError(f"unknown binding {doc.get('binding')!r}; {BINDING!r} expected")
    if doc.get("tee_type") != "SEV_SNP":
        raise VerificationError(f"tee_type {doc.get('tee_type')!r}; only SEV_SNP is supported")

    for name in ("report", "vcek", "cert_chain", "kid"):
        if doc.get(name) is not None and not isinstance(doc.get(name), str):
            raise VerificationError(f"the evidence's {name} is not a string")
    if doc.get("jwk") is not None and not isinstance(doc.get("jwk"), dict):
        raise VerificationError("the evidence's jwk is not a JSON object")
    report = _b64url(doc.get("report", ""))
    if vcek_der is None:
        if not doc.get("vcek"):
            raise VerificationError("the document carries no VCEK and none was supplied")
        vcek_der = _b64url(doc["vcek"])
    if cert_chain_pem is None:
        if not doc.get("cert_chain"):
            raise VerificationError("the document carries no chain and none was supplied")
        cert_chain_pem = doc["cert_chain"].encode()
    return doc, report, vcek_der, cert_chain_pem


def evidence_measurement(evidence: bytes) -> bytes:
    """The 48-byte measurement of the report an evidence document carries,
    read only once AMD's chain (to a pinned ARK) and the report's signature
    hold - and **nothing else is checked**: not the policy, not the binding,
    not that you trust the value.

    For trust on first use (``occam-image releaser
    --decision-plane-measurement-from-cp``): learn what the operator's
    decision plane runs now, then call :func:`verify_signer_evidence` with it
    for every other check. That trusts the operator's current build; pinning
    a value you reproduced, or one published out of band, is the secure
    choice.
    """
    _doc, report, vcek_der, cert_chain_pem = _evidence_parts(evidence, None, None)
    return verify_snp_report(report, vcek_der, cert_chain_pem).measurement


def verify_signer_evidence(
    evidence: bytes,
    *,
    trusted_measurements: Collection[bytes | str],
    vcek_der: bytes | None = None,
    cert_chain_pem: bytes | None = None,
    expected_kid: str | None = None,
    snp_tcb_floor: str | Mapping[str, int] | None = None,
) -> SignerKey:
    """Verify the ``/.well-known/signer-evidence`` document.

    :param evidence: the document body, as received.
    :param trusted_measurements: the 48-byte measurements (``bytes`` or hex)
        of the decision-plane builds you accept. **Required and non-empty**:
        without it, this function would prove that some arbitrary code runs in
        a TEE, which is a guarantee to nobody.
    :param vcek_der: to supply your own VCEK rather than the document's.
    :param cert_chain_pem: likewise for the ASK/ARK chain.
    :param expected_kid: the ``kid`` you asked for
        (``fetch_signer_evidence(issuer, kid)``); refused if the key the
        report binds has a different one. Compared **last**, against the
        computed thumbprint and not the published field.
    :param snp_tcb_floor: your floor for the decision plane's own SEV-SNP
        TCB, ``"bl,tee,snp,ucode[,fmc]"`` or a
        mapping (:func:`occam.verify.parse_snp_tcb_floor`): its committed and
        launch levels and the level of the VCEK that signed held to it,
        component by component, FMC when both name one
        (:func:`snp_tcb_problem`), checked after the measurement and before
        the binding. ``None`` applies none. The certificates' validity
        windows are checked either way.
    :returns: the key, to add to your trusted keys **instead of** the JWKS to
        verify results. Also accepting the rest of the JWKS would make this
        verification decorative.
    :raises VerificationError: at the first step that does not hold.
    """
    trusted = {_as_bytes(m) for m in trusted_measurements}
    if not trusted:
        raise VerificationError("trusted_measurements is empty: no measurement can be accepted")
    if any(len(m) != 48 for m in trusted):
        raise VerificationError("an SEV-SNP measurement is 48 bytes")
    if snp_tcb_floor is not None:
        _snp_tcb_floor(snp_tcb_floor)  # a malformed floor is the caller's error (ValueError), raised first

    doc, report, vcek_der, cert_chain_pem = _evidence_parts(evidence, vcek_der, cert_chain_pem)
    parsed = verify_snp_report(report, vcek_der, cert_chain_pem)

    if parsed.policy & _DEBUG_BIT:
        raise VerificationError("policy DEBUG: the host can read the guest's memory, hence the key")
    if parsed.policy & _MIGRATE_MA_BIT:
        raise VerificationError("policy MIGRATE_MA: a migration agent can export the guest")
    # The service's rule (verifier-svc's check_vmpl): a report requested
    # below VMPL 0 was asked for by a less privileged guest component, under
    # a VMPL 0 component this verifier does not measure.
    if parsed.vmpl != 0:
        raise VerificationError(
            f"the report's VMPL is {parsed.vmpl!r}, not 0: requested by a guest component below "
            "the most privileged level"
        )

    if parsed.measurement not in trusted:
        raise UntrustedMeasurement(parsed.measurement)

    if snp_tcb_floor is not None:
        why = snp_tcb_problem(parsed, snp_tcb_floor)
        if why:
            raise VerificationError(f"the decision plane's SEV-SNP TCB does not meet your floor: {why}")

    jwk = doc.get("jwk") or {}
    if parsed.report_data != binding_for_jwk(jwk):
        raise VerificationError("REPORT_DATA does not bind this key: the report is genuine, the key is not tied to it")

    kid = jwk_thumbprint(jwk)
    if doc.get("kid") != kid or jwk.get("kid") != kid:
        raise VerificationError(f"the published kid is not the key's RFC 7638 thumbprint ({kid})")
    if expected_kid is not None and kid != expected_kid:
        raise VerificationError(
            f"the evidence is for key {kid}, not for {expected_kid!r}, which you asked for"
        )

    return SignerKey(kid=kid, jwk=jwk, report=parsed)


def fetch_signer_evidence(
    issuer: str,
    kid: str | None = None,
    *,
    timeout: float = 10.0,
    allow_http: bool = False,
    context: ssl.SSLContext | None = None,
) -> bytes:
    """``GET {issuer}/.well-known/signer-evidence[?kid=…]``, for convenience.

    :param kid: the ``kid`` of a specific key - the one in the header of the
        result you are verifying. Without it, the service returns the evidence
        for **its** current key; with several decision-plane guests (high
        availability), each guest has its own key, and a result signed by one
        does not verify with the other's evidence. The document has the same
        shape in both cases.
    :raises UnknownSignerKid: 404 for this ``kid``: no key of this service
        carries it. A result that names it is to be refused.
    :raises VerificationError: 404 without ``kid``, or a 404 whose body says
        ``result_signer = okms``: there is no evidence, and the error says so
        rather than letting it pass for an outage. Also raised, before
        anything is fetched, when ``issuer`` is not ``https`` and
        ``allow_http`` (a local test server only) is false - the rule of
        :func:`occam.verify.discover`, applied here too.
    :param context: the TLS context of the request, for a control plane whose
        certificate a private CA issued: ``ssl.create_default_context(cafile=
        "ca.pem")``. ``None`` verifies against the system's trust store.

    What this function does **not** do: verify. That a service answers
    ``?kid=X`` proves nothing about ``X``; pass the same ``kid`` to
    :func:`verify_signer_evidence`, which compares it with the thumbprint of
    the key the report binds. A service that ignored the parameter and
    returned another key is refused there, not here.
    """
    _require_https(issuer, allow_http)
    url = issuer.rstrip("/") + "/.well-known/signer-evidence"
    if kid is not None:
        if not kid:
            raise ValueError("empty kid: omit it for the current key")
        url += "?" + urllib.parse.urlencode({"kid": kid})
    try:
        status, raw = _https.fetch(url, timeout=timeout, limit=_https.MAX_PUBLIC_BYTES,
                                   context=context, allow_http=True)  # scheme checked above
    except _https.TooLarge as e:
        raise VerificationError(f"GET {url}: {e}") from e
    if status == 200:
        return raw
    if status != 404:
        raise VerificationError(f"GET {url} answered {status}; no signer evidence")
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        body = {}
    okms = isinstance(body, dict) and body.get("result_signer") == "okms"
    if kid is not None and not okms:
        raise UnknownSignerKid(kid)
    raise VerificationError(
        "this control plane signs with an OKMS key: it has no TEE evidence to provide"
    )


class UntrustedMeasurement(VerificationError):
    """A genuine report (AMD's chain and signature verified) of a measurement
    you do not accept.

    A subclass of :class:`~occam.errors.VerificationError`, so the key is
    refused all the same, and a class of its own because the cause is often
    not an attack: right after a deployment the service still lists, for a
    few minutes, the keys of the previous build's guests, whose evidence is
    genuine and names the previous measurement.
    ``measurement`` is the report's, 48 bytes.
    """

    def __init__(self, measurement: bytes) -> None:
        self.measurement = bytes(measurement)
        super().__init__(f"the measurement {self.measurement.hex()} is none of the ones you accept")


class UnknownSignerKid(VerificationError):
    """``GET /.well-known/signer-evidence?kid=…`` answered 404: unknown kid.

    A subclass of :class:`~occam.errors.VerificationError` because the
    consequence is the same - the result that names this ``kid`` does not
    verify - and a class of its own because the cause is not false evidence:
    the key may have belonged to a guest restarted since, whose evidence the
    service does not keep.
    """

    def __init__(self, kid: str) -> None:
        self.kid = kid
        super().__init__(f"no signing key of this service carries the kid {kid!r}")
