"""The key mode ``okms``: the customer's OKMS releases an image's keys to an attested cVM.

**Built and tested
against a fake OKMS only** (``tests/fake_okms.py``): the real attested-release
API of OKMS does not exist yet, so every HTTP shape here is this repository's
proposal and nothing in this module has been observed against OKMS.

What it holds, one implementation each:

- the text rules of the mode, which the builder (``build.py``, which loads
  this file by path inside its container), ``occam.image``, the agent and
  ``image-init.sh`` apply, all held to one set of shared vectors, computed
  outside each of them: ``key_id_problem``,
  ``url_problem`` and ``normalize_url``, ``blob_problem``, ``render_blobs``
  and ``parse_blobs``, ``parse_ca_line`` and ``ca_line_of_pem`` (the
  measured ``OCCAM_OKMS_CA``: the cVM trusts the CA the owner
  names for its OKMS and no other, never the public roots);
- ``info(key_id, nonce)``, the HPKE info of an attested decrypt;
- ``Client``, the HTTP client of the three calls (``encrypt`` by the owner at
  build, ``nonce`` and ``decrypt`` by the cVM);
- ``key_policy`` (the policy ``occam-image register`` prints, the OKMS key
  policy grammar with the real claim names of an oCCAM result) and
  ``evaluate_policy`` (its one evaluator, used by the fake OKMS);
- ``seal_answer`` and ``open_answer``: the answer's HPKE envelope, through
  ``occam.secret_wrap``'s ``seal_v2_with_info`` / ``open_v2_with_info`` (no
  third HPKE), ``open_answer`` applying the agent's refusals in their order.
  Two of its rules, held by the fixture: the
  ``plaintext`` refusal reads the body's TOP LEVEL only (a ``plaintext`` key
  nested inside ``ciphertext_for_recipient`` is ignored, as every other
  unknown key there); and ``enc`` and ``ct`` must be CANONICAL base64url (the
  unused low bits of the last character zero, as Rust's ``URL_SAFE_NO_PAD``
  decodes by default), refused ``malformed`` otherwise. The commitment is
  compared in constant time (``hmac.compare_digest``).

The OKMS URL rule: a host of
dot-separated labels, each starting and ending with a letter or a digit (no
``..``), a port 1 to 65535 without a leading zero, a path none of whose
segments is ``.`` or ``..``.

Standard library only at import: the builder loads this file by path in its
container, where neither ``occam`` nor ``cryptography`` is importable, and
the SDK's tests load it so with both blocked. ``seal_answer``,
``open_answer`` and ``info`` import what they need when called.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import ssl
import struct
import urllib.error
import urllib.request
from typing import Any, Mapping

try:  # inside the SDK
    from .errors import OccamError as _Base
except ImportError:  # loaded by path (the builder's container, a test)
    _Base = Exception

__all__ = [
    "DOMAIN",
    "KEM_LABEL",
    "PLAINTEXT_MAX",
    "NONCE_TTL_SECS",
    "REFUSALS",
    "OkmsError",
    "OkmsRefusal",
    "key_id_problem",
    "url_problem",
    "normalize_url",
    "blob_problem",
    "render_blobs",
    "parse_blobs",
    "CA_MAX_ANCHORS",
    "CA_DER_MAX",
    "parse_ca_line",
    "ca_line_problem",
    "ca_line_of_pem",
    "ca_pem_of_line",
    "pinned_context",
    "info",
    "Client",
    "key_policy",
    "evaluate_policy",
    "policy_authorities",
    "claim_paths",
    "seal_answer",
    "open_answer",
    "recipient_key_of",
]

#: The HPKE info's domain, 25 bytes with its NUL.
DOMAIN = b"okms/attested-decrypt/v1\x00"
#: The only KEM an answer may name (X-Wing, KEM 0x647a).
KEM_LABEL = "MLKEM768-X25519"
#: OKMS's cap on ``encrypt``'s plaintext, in bytes.
PLAINTEXT_MAX = 4098
#: A nonce's life at OKMS, in seconds.
NONCE_TTL_SECS = 300
URL_MAX = 512
BLOB_MAX = 8192
BLOBS_LINE_MAX = 65536
ENC_LEN = 1120
TAG_LEN = 16
XWING_PUBKEY_LEN = 1216

#: The agent's refusals of an answer, in the order it checks them.
REFUSALS = (
    "answer_in_clear",
    "answer_missing",
    "kem_refused",
    "malformed",
    "open_failed",
    "commitment_missing",
    "commitment_differs",
)

_KEY_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
_URL = re.compile(r"(https?)://(" + _LABEL + r"(?:\." + _LABEL + r")*)(?::([1-9][0-9]{0,4}))?(/[A-Za-z0-9._~/-]*)?")
_BLOB = re.compile(r"[A-Za-z0-9._-]{1,8192}")
# A stored name, as OCCAM_SECRET_COMMITMENTS names one (the builder's
# COMMIT_NAME and occam_shared::key_commitment's rule).
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,191}")
_B64URL = re.compile(r"[A-Za-z0-9_-]*")
_COMMIT_DOMAIN = b"occam/key-commit/v1\x00"


class OkmsError(_Base):
    """An OKMS call failed, or a value breaks a rule of the mode. ``status``
    and ``code`` carry OKMS's answer when there was one."""

    def __init__(self, message: str, *, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


class OkmsRefusal(OkmsError):
    """An answer the agent refuses; ``code`` is one of ``REFUSALS``."""


# --- the text rules ----------------------------------------------------------

def key_id_problem(value: object) -> str | None:
    """Why ``value`` is not an OKMS key id (a lowercase UUID), or None."""
    if not isinstance(value, str) or not _KEY_ID.fullmatch(value):
        return f"{value!r} is not a lowercase UUID (an OKMS key id)"
    return None


def url_problem(value: object) -> str | None:
    """Why ``value`` is not an OKMS URL, or None. http and https are both
    admitted here; the builder alone requires https (``--okms-insecure-http``
    for a fake)."""
    if not isinstance(value, str):
        return "an OKMS URL is a string"
    if len(value) > URL_MAX:
        return f"an OKMS URL is at most {URL_MAX} characters"
    m = _URL.fullmatch(value)
    if not m:
        return (f"{value!r} is not an OKMS URL: http or https, a host of dot-separated labels, an optional "
                ":port without a leading zero and a path of A-Z a-z 0-9 . _ ~ / -, no userinfo, query or fragment")
    if m.group(3) is not None and not 1 <= int(m.group(3)) <= 65535:
        return f"{value!r}: the port is not 1 to 65535"
    if m.group(4) is not None and any(seg in (".", "..") for seg in m.group(4).split("/")):
        return f"{value!r}: a path segment is . or .."
    return None


def normalize_url(value: str) -> str:
    """The OKMS URL with its trailing slashes trimmed; raises OkmsError on a
    URL that breaks the rule."""
    problem = url_problem(value)
    if problem:
        raise OkmsError(problem)
    return value.rstrip("/")


def blob_problem(value: object) -> str | None:
    """Why ``value`` is not an OKMS blob (opaque, never parsed), or None."""
    if not isinstance(value, str) or not _BLOB.fullmatch(value):
        return "an OKMS blob is 1 to 8192 of A-Z a-z 0-9 . _ -"
    return None


def render_blobs(blobs: Mapping[str, str] | list[tuple[str, str]]) -> str:
    """The OCCAM_OKMS_BLOBS value of ``{stored name: blob}``, in the given order."""
    pairs = list(blobs.items()) if isinstance(blobs, Mapping) else list(blobs)
    line = ",".join(f"{name}={blob}" for name, blob in pairs)
    parse_blobs(line)  # every rule, a name twice included
    return line


def parse_blobs(line: str) -> dict[str, str]:
    """``{stored name: blob}`` of an OCCAM_OKMS_BLOBS value; raises OkmsError."""
    if not isinstance(line, str) or line == "":
        raise OkmsError("OCCAM_OKMS_BLOBS is empty")
    if len(line) > BLOBS_LINE_MAX:
        raise OkmsError(f"OCCAM_OKMS_BLOBS is longer than {BLOBS_LINE_MAX} characters")
    out: dict[str, str] = {}
    for entry in line.split(","):
        name, sep, blob = entry.partition("=")
        if not sep or not _NAME.fullmatch(name):
            raise OkmsError(f"OCCAM_OKMS_BLOBS: {entry[:64]!r} is not <stored name>=<blob>")
        if blob_problem(blob):
            raise OkmsError(f"OCCAM_OKMS_BLOBS: the blob of {name} breaks the rule: {blob_problem(blob)}")
        if name in out:
            raise OkmsError(f"OCCAM_OKMS_BLOBS names {name} twice")
        out[name] = blob
    return out


#: OCCAM_OKMS_CA: at most this many trust anchors, each at most CA_DER_MAX bytes.
CA_MAX_ANCHORS = 4
CA_DER_MAX = 8192


def parse_ca_line(line: object) -> list[bytes]:
    """The DER trust anchors of an OCCAM_OKMS_CA value: 1 to 4 entries separated by
    commas, each the canonical base64url without padding of a DER
    certificate, 1 to 8192 bytes, its first byte 0x30, none twice. The text
    rule only: whether a TLS stack takes the bytes as an anchor is checked
    where they are used. Raises OkmsError."""
    if not isinstance(line, str) or line == "":
        raise OkmsError("OCCAM_OKMS_CA is empty")
    entries = line.split(",")
    if not 1 <= len(entries) <= CA_MAX_ANCHORS:
        raise OkmsError(f"OCCAM_OKMS_CA names 1 to {CA_MAX_ANCHORS} trust anchors, not {len(entries)}")
    out: list[bytes] = []
    for e in entries:
        try:
            der = _unb64u_strict(e)
        except ValueError:
            raise OkmsError("OCCAM_OKMS_CA: an anchor is not canonical base64url without padding") from None
        if not e or not 1 <= len(der) <= CA_DER_MAX or der[0] != 0x30:
            raise OkmsError(f"OCCAM_OKMS_CA: an anchor is not 1 to {CA_DER_MAX} bytes of DER")
        if der in out:
            raise OkmsError("OCCAM_OKMS_CA names one anchor twice")
        out.append(der)
    return out


def ca_line_problem(line: object) -> str | None:
    """Why ``line`` is not an OCCAM_OKMS_CA value, or None."""
    try:
        parse_ca_line(line)
    except OkmsError as e:
        return str(e)
    return None


def ca_line_of_pem(pem: str) -> str:
    """The OCCAM_OKMS_CA value of a PEM file of 1 to 4 certificates, in its
    order: the CA the cVM will trust for its OKMS, and nothing else. Each
    certificate is loaded by ``ssl`` first (a block it cannot read is
    refused). Raises OkmsError."""
    blocks = re.findall(r"-----BEGIN CERTIFICATE-----\s.*?-----END CERTIFICATE-----", pem, re.S)
    if not blocks:
        raise OkmsError("the OKMS CA file holds no PEM certificate")
    ders = []
    for block in blocks:
        try:
            der = ssl.PEM_cert_to_DER_cert(block)
            ssl.create_default_context(cadata=block)  # loads it as a trust anchor, or raises
        except (ValueError, ssl.SSLError):
            raise OkmsError("the OKMS CA file holds a block that is not a certificate") from None
        ders.append(der)
    line = ",".join(_b64u(d) for d in ders)
    parse_ca_line(line)
    return line


def ca_pem_of_line(line: str) -> str:
    """The PEM of an OCCAM_OKMS_CA value's anchors (for an ``ssl`` context)."""
    return "".join(ssl.DER_cert_to_PEM_cert(d) for d in parse_ca_line(line))


def pinned_context(cadata: str) -> ssl.SSLContext:
    """A TLS client context that trusts ``cadata`` (PEM) and nothing else,
    an intermediate taken as an anchor as rustls takes it (the cVM's
    client): the build fails on the same server the cVM would refuse."""
    ctx = ssl.create_default_context(cadata=cadata)
    ctx.verify_flags |= getattr(ssl, "VERIFY_X509_PARTIAL_CHAIN", 0)
    return ctx


def _nonce_check(nonce: str) -> str | None:
    try:
        from .relying_party_nonce import check  # noqa: PLC0415
    except ImportError:
        from occam.relying_party_nonce import check  # noqa: PLC0415
    return check(nonce)


def info(key_id: str, nonce: str) -> bytes:
    """``"okms/attested-decrypt/v1\\0" || key id || nonce``: the key id's 36
    ASCII bytes, the nonce's base64url text, no length prefix."""
    problem = key_id_problem(key_id)
    if problem:
        raise OkmsError(problem)
    nproblem = _nonce_check(nonce) if isinstance(nonce, str) else "not a string"
    if nproblem:
        raise OkmsError(f"the nonce is not a Relying Party nonce: {nproblem}")
    return DOMAIN + key_id.encode("ascii") + nonce.encode("ascii")


# --- the client --------------------------------------------------------------

#: The largest OKMS answer read: a blob is at most 8192 characters and an
#: attested decrypt's envelope a few kilobytes; 1 MiB is occam._https's
#: MAX_PUBLIC_BYTES.
ANSWER_MAX = 1 << 20


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuses every redirect: an OKMS answers at the URL it was asked."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001, ANN201
        raise urllib.error.URLError(f"redirect from {req.full_url} to {newurl} refused: an OKMS call is not redirected")


def _read_bounded(resp, op: str) -> bytes:  # noqa: ANN001
    data = resp.read(ANSWER_MAX + 1)
    if len(data) > ANSWER_MAX:
        raise OkmsError(f"OKMS {op}: the answer is larger than {ANSWER_MAX} bytes: not read")
    return data


class Client:
    """The three calls of an OKMS key, ``<url>/v1/servicekey/<key id>/<op>``.

    ``encrypt`` is the owner's (the real service asks for its client
    certificate, ``client_cert`` and ``client_key``); ``nonce`` and
    ``decrypt_for_recipient`` take no credential. An http URL is
    refused unless ``insecure_http`` (a fake OKMS on 127.0.0.1). No value,
    blob or key is ever logged or put in an error.
    """

    def __init__(self, url: str, key_id: str, *, client_cert: str | None = None, client_key: str | None = None,
                 ca_cert: str | None = None, insecure_http: bool = False, timeout: float = 30.0):
        self.url = normalize_url(url)
        problem = key_id_problem(key_id)
        if problem:
            raise OkmsError(problem)
        if self.url.startswith("http://") and not insecure_http:
            raise OkmsError(f"{self.url} is not https: an OKMS is reached over https (insecure_http for a fake only)")
        if (client_cert is None) != (client_key is None):
            raise OkmsError("an OKMS client certificate needs its key, and a key its certificate")
        self.key_id = key_id
        self.timeout = timeout
        self._context = None
        if self.url.startswith("https://"):
            # A CA given is the only one trusted (pinned_context): the
            # builder passes the CA it measures into the image, so the build
            # reaches OKMS exactly when the cVM will.
            if ca_cert:
                with open(ca_cert, encoding="ascii") as f:
                    ctx = pinned_context(ca_pem_of_line(ca_line_of_pem(f.read())))
            else:
                ctx = ssl.create_default_context()
            if client_cert:
                ctx.load_cert_chain(client_cert, client_key)
            self._context = ctx

    def _post(self, op: str, body: dict) -> tuple[int, dict]:
        req = urllib.request.Request(
            f"{self.url}/v1/servicekey/{self.key_id}/{op}",
            data=json.dumps(body).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        # The rules of the SDK's transport (occam._https), restated with the
        # standard library because the builder loads this file alone: no
        # redirect followed (an OKMS answers where it was asked), and the
        # answer, an error body included, read up to ANSWER_MAX bytes only.
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=self._context), _NoRedirect())
        try:
            with opener.open(req, timeout=self.timeout) as resp:
                status, raw = resp.status, _read_bounded(resp, op)
        except urllib.error.HTTPError as e:
            try:
                status, raw = e.code, _read_bounded(e, op)
            finally:
                e.close()
        except OkmsError:
            raise
        except (urllib.error.URLError, OSError) as e:
            raise OkmsError(f"OKMS {op}: {self.url} did not answer: {getattr(e, 'reason', e)}") from None
        try:
            doc = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, ValueError):
            raise OkmsError(f"OKMS {op}: the answer ({status}) is not JSON", status=status) from None
        if not isinstance(doc, dict):
            raise OkmsError(f"OKMS {op}: the answer ({status}) is not a JSON object", status=status)
        return status, doc

    def _refused(self, op: str, status: int, doc: dict) -> OkmsError:
        code = doc.get("error") if isinstance(doc.get("error"), str) else None
        message = doc.get("message") if isinstance(doc.get("message"), str) else ""
        return OkmsError(f"OKMS {op} refused ({status} {code or 'no code'}): {message[:200]}", status=status, code=code)

    def encrypt(self, plaintext: bytes) -> str:
        """The blob of ``plaintext`` under this key (at most 4098 bytes)."""
        if len(plaintext) > PLAINTEXT_MAX:
            raise OkmsError(f"OKMS encrypts at most {PLAINTEXT_MAX} bytes, not {len(plaintext)}")
        status, doc = self._post("encrypt", {"plaintext": base64.b64encode(plaintext).decode("ascii")})
        if status != 200:
            raise self._refused("encrypt", status, doc)
        blob = doc.get("ciphertext")
        if blob_problem(blob):
            raise OkmsError("OKMS encrypt: the ciphertext it answered breaks the blob rule "
                            "(1 to 8192 of A-Z a-z 0-9 . _ -)")
        return blob

    def nonce(self) -> str:
        """A fresh nonce of this key (300 s, single use)."""
        status, doc = self._post("nonce", {})
        if status != 200:
            raise self._refused("nonce", status, doc)
        nonce = doc.get("nonce")
        problem = _nonce_check(nonce) if isinstance(nonce, str) else "not a string"
        if problem:
            raise OkmsError(f"OKMS nonce: the nonce it answered is not a Relying Party nonce: {problem}")
        return nonce

    def decrypt_for_recipient(self, blob: str, attestation: str, nonce: str) -> dict:
        """The 200 body of an attested decrypt, as answered: open it with
        ``open_answer``, which refuses a clear answer."""
        status, doc = self._post("decrypt", {"ciphertext": blob, "recipient": {"attestation": attestation, "nonce": nonce}})
        if status != 200:
            raise self._refused("decrypt", status, doc)
        return doc


# --- the key policy ----------------------------------------------------------

POLICY_VERSION = "1.0.0"
_OPERATORS = ("equals", "in", "greaterOrEquals", "exists")
# The committed SNP TCB, as an oCCAM result names its fields
# (cpu_claims.snp_tcb.committed), in the order of a --min-snp-tcb floor.
SNP_TCB_FIELDS = ("bl", "tee", "snp", "ucode", "fmc")


def _floor_values(floor) -> list[int]:
    if isinstance(floor, str):
        parts = [p.strip() for p in floor.split(",")]
        try:
            values = [int(p) for p in parts]
        except ValueError:
            raise OkmsError(f"{floor!r} is not a TCB floor bl,tee,snp,ucode[,fmc]") from None
    else:
        values = list(floor)
    if len(values) not in (4, 5) or not all(isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 255 for v in values):
        raise OkmsError("a TCB floor is bl,tee,snp,ucode[,fmc], each 0 to 255")
    return values


def key_policy(authority: str, tenant_id: str, measurement: str, tee: str, snp_tcb_floor=None) -> dict:
    """The OKMS key policy that releases to this image only (the OKMS key
    policy grammar): the result of ``authority``, of the tenant, ``pass``, of the
    TEE and the measurement the service computed, and on SEV-SNP the
    committed TCB at or above the floor. The claim names are a real oCCAM
    result's (``policy_result``, ``cpu_claims.snp_tcb.committed.bl``...).

    **The floor holds ``committed`` only**, not ``cpu_claims.snp_tcb.signing``
    (the level of the VCEK that signed the report), which
    :func:`occam.verify.require_snp_tcb` also holds: whoever holds the VCEK
    of an older level, above the operator's floor and below yours, could sign
    a report claiming a ``committed`` level at your floor. The service holds
    its own floor to both levels, and accepts only the VCEK of the report's
    ``current`` or ``reported`` level. A result may omit ``signing`` (an
    older service), and this grammar has no "when present", so a condition
    on it would refuse those results; it is left out of the policy, a limit
    of this proposal."""
    if tee not in ("SEV_SNP", "TDX"):
        raise OkmsError(f"{tee!r}: the key mode okms is for SEV_SNP or TDX")
    if not isinstance(measurement, str) or not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{96}", measurement):
        raise OkmsError("the measurement is 64 or 96 lowercase hexadecimal characters")
    conditions: list[dict] = [
        {"claim": "tenant_id", "equals": tenant_id},
        {"claim": "policy_result", "equals": "pass"},
        {"claim": "cpu_claims.tee", "equals": tee},
        {"claim": "cpu_claims.measurement", "in": [measurement]},
    ]
    if snp_tcb_floor is not None:
        if tee != "SEV_SNP":
            raise OkmsError("a SEV-SNP TCB floor applies to a SEV_SNP image only")
        for field, value in zip(SNP_TCB_FIELDS, _floor_values(snp_tcb_floor)):
            conditions.append({"claim": f"cpu_claims.snp_tcb.committed.{field}", "greaterOrEquals": value})
    return {"version": POLICY_VERSION, "anyOf": [{"authority": authority, "allOf": conditions}]}


def policy_authorities(policy: Mapping) -> list[str]:
    """The authorities a policy names (the fake OKMS's check 6)."""
    _check_policy(policy)
    return [entry["authority"] for entry in policy["anyOf"]]


def claim_paths(policy: Mapping) -> list[str]:
    """Every claim path a policy reads, in order."""
    out: list[str] = []

    def walk(cond):
        if "claim" in cond:
            out.append(cond["claim"])
        for key in ("allOf", "anyOf"):
            for c in cond.get(key, ()):
                walk(c)

    for entry in policy.get("anyOf", ()):
        for c in entry.get("allOf", ()):
            walk(c)
    return out


def _check_cond(cond) -> None:
    if not isinstance(cond, Mapping):
        raise ValueError("a condition is an object")
    if "claim" in cond:
        ops = [k for k in cond if k != "claim"]
        if not isinstance(cond["claim"], str) or not cond["claim"] or len(ops) != 1 or ops[0] not in _OPERATORS:
            raise ValueError(f"a condition names a claim and one of {', '.join(_OPERATORS)}")
        op, v = ops[0], cond[ops[0]]
        if op == "in" and not isinstance(v, list):
            raise ValueError("'in' takes a list")
        if op == "greaterOrEquals" and (isinstance(v, bool) or not isinstance(v, (int, float))):
            raise ValueError("'greaterOrEquals' takes a number")
        if op == "exists" and not isinstance(v, bool):
            raise ValueError("'exists' takes true or false")
        return
    keys = list(cond)
    if len(keys) != 1 or keys[0] not in ("allOf", "anyOf") or not isinstance(cond[keys[0]], list) or not cond[keys[0]]:
        raise ValueError("a group is {allOf: [...]} or {anyOf: [...]}, not empty")
    for c in cond[keys[0]]:
        _check_cond(c)


def _check_policy(policy) -> None:
    # Exactly {version, anyOf}: a key
    # the evaluator would ignore (a misspelt "anyof", a "notAfter" nobody
    # enforces) is refused at write time rather than read as a constraint.
    if not isinstance(policy, Mapping) or policy.get("version") != POLICY_VERSION:
        raise ValueError(f"a key policy is an object of version {POLICY_VERSION}")
    if set(policy) != {"version", "anyOf"}:
        raise ValueError("a key policy is exactly {version, anyOf}")
    entries = policy.get("anyOf")
    if not isinstance(entries, list) or not entries:
        raise ValueError("a key policy has a non-empty anyOf of authorities")
    for entry in entries:
        if not isinstance(entry, Mapping) or set(entry) != {"authority", "allOf"} \
                or not isinstance(entry["authority"], str) or not entry["authority"]:
            raise ValueError("an authority entry is {authority, allOf}, the authority a non-empty string")
        if not isinstance(entry["allOf"], list) or not entry["allOf"]:
            raise ValueError("an authority entry has a non-empty allOf")
        for c in entry["allOf"]:
            _check_cond(c)


_MISSING = object()


def _lookup(claims: Mapping, path: str):
    value: Any = claims
    for part in path.split("."):
        if not isinstance(value, Mapping) or part not in value:
            return _MISSING
        value = value[part]
    return value


def _same(a, b) -> bool:
    # JSON's equality, not Python's, at every depth: true is not 1, [true] is not [1], {"a": true} is not
    # {"a": 1}; two numbers are equal by value (1 and 1.0 are one JSON number).
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, list) or isinstance(b, list):
        return isinstance(a, list) and isinstance(b, list) and len(a) == len(b) \
            and all(_same(x, y) for x, y in zip(a, b))
    if isinstance(a, Mapping) or isinstance(b, Mapping):
        return isinstance(a, Mapping) and isinstance(b, Mapping) and set(a) == set(b) \
            and all(_same(a[k], b[k]) for k in a)
    return a == b


def _holds(cond: Mapping, claims: Mapping) -> bool:
    if "allOf" in cond:
        return all(_holds(c, claims) for c in cond["allOf"])
    if "anyOf" in cond:
        return any(_holds(c, claims) for c in cond["anyOf"])
    value = _lookup(claims, cond["claim"])
    if "exists" in cond:
        return (value is not _MISSING) == cond["exists"]
    if value is _MISSING:
        return False
    if "equals" in cond:
        return _same(value, cond["equals"])
    if "in" in cond:
        return any(_same(value, v) for v in cond["in"])
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return False
    return value >= cond["greaterOrEquals"]


def evaluate_policy(policy: Mapping, claims: Mapping) -> bool:
    """Whether ``claims`` (a verified result's) satisfy ``policy``: some
    entry whose authority is the result's ``iss`` and whose every condition
    holds. A claim that is absent satisfies no condition but ``exists:
    false``. Raises ValueError on a malformed policy."""
    _check_policy(policy)
    iss = claims.get("iss")
    return any(entry["authority"] == iss and all(_holds(c, claims) for c in entry["allOf"]) for entry in policy["anyOf"])


# --- the answer's envelope ---------------------------------------------------

def _b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64u_strict(text: object) -> bytes:
    if not isinstance(text, str) or not _B64URL.fullmatch(text) or len(text) % 4 == 1:
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _b64u(raw) != text:
        # The unused low bits of the last character set: not the one
        # encoding of these bytes (Rust's URL_SAFE_NO_PAD refuses it too).
        raise ValueError("not canonical base64url")
    return raw


def recipient_key_of(claims: Mapping) -> bytes | None:
    """The 1216-byte X-Wing key a result names (``enclave_encryption_key_xwing``),
    decoded as ``occam.share_releaser`` reads it, or None."""
    named = claims.get("enclave_encryption_key_xwing")
    if not isinstance(named, str) or not named:
        return None
    try:
        raw = base64.urlsafe_b64decode(named.encode() + b"=" * (-len(named) % 4))
    except ValueError:
        return None
    return raw if len(raw) == XWING_PUBKEY_LEN else None


def seal_answer(recipient_pubkey: bytes, key_id: str, nonce: str, plaintext: bytes) -> dict:
    """The 200 body of an attested decrypt: ``plaintext`` sealed to the
    cVM's X-Wing key under ``info(key_id, nonce)``."""
    try:
        from .secret_wrap import seal_v2_with_info  # noqa: PLC0415
    except ImportError:
        from occam.secret_wrap import seal_v2_with_info  # noqa: PLC0415
    enc, ct = seal_v2_with_info(recipient_pubkey, plaintext, info(key_id, nonce))
    return {"ciphertext_for_recipient": {"kem": KEM_LABEL, "enc": _b64u(enc), "ct": _b64u(ct)}}


def _commitment(name: str, value: bytes) -> str:
    # occam/key-commit/v1, the formula of occam_shared::key_commitment and of
    # the builder's key_commitment, held to the fixture's accepted vectors.
    n = name.encode("utf-8")
    return hashlib.sha256(_COMMIT_DOMAIN + struct.pack(">I", len(n)) + n + struct.pack(">I", len(value)) + value).hexdigest()


def open_answer(seed: bytes, key_id: str, nonce: str, answer: object, secret_name: str, commitment: str | None) -> bytes:
    """The value of an attested decrypt's answer, for the holder of the
    X-Wing seed, or ``OkmsRefusal`` with the agent's code, checked in the
    order of ``REFUSALS``: a clear answer, no envelope, another KEM, a
    malformed envelope, an envelope that does not open, then the value held
    to its measured ``commitment`` (None: no commitment, refused)."""
    try:
        from .errors import VerificationError  # noqa: PLC0415
        from .secret_wrap import open_v2_with_info  # noqa: PLC0415
    except ImportError:
        from occam.errors import VerificationError  # noqa: PLC0415
        from occam.secret_wrap import open_v2_with_info  # noqa: PLC0415

    def refuse(code: str, why: str):
        return OkmsRefusal(f"OKMS answer refused ({code}): {why}", code=code)

    if isinstance(answer, Mapping) and "plaintext" in answer:
        raise refuse("answer_in_clear", "the answer carries a plaintext; a key is never taken in the clear")
    cfr = answer.get("ciphertext_for_recipient") if isinstance(answer, Mapping) else None
    if not isinstance(cfr, Mapping):
        raise refuse("answer_missing", "no ciphertext_for_recipient")
    if cfr.get("kem") != KEM_LABEL:
        raise refuse("kem_refused", f"the KEM is not {KEM_LABEL}")
    try:
        enc = _unb64u_strict(cfr.get("enc"))
        ct = _unb64u_strict(cfr.get("ct"))
    except (ValueError, TypeError):
        raise refuse("malformed", "enc or ct is not base64url") from None
    if len(enc) != ENC_LEN or len(ct) < TAG_LEN:
        raise refuse("malformed", f"enc is not {ENC_LEN} bytes or ct is shorter than its tag")
    try:
        value = open_v2_with_info(seed, enc, ct, info(key_id, nonce))
    except VerificationError:
        raise refuse("open_failed", "the envelope does not open under this key, key id and nonce") from None
    if commitment is None:
        raise refuse("commitment_missing", f"no measured commitment for {secret_name}")
    if not isinstance(commitment, str) or not hmac.compare_digest(_commitment(secret_name, value), commitment):
        raise refuse("commitment_differs", f"the value is not the one committed for {secret_name}")
    return value
