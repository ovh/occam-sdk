"""The release log: an append-only Merkle tree of signed release statements.

A release
statement (:mod:`occam.release_statement`) says which decision-plane
measurement a release puts in service; without a log nothing shows a Relying
Party that the release key's holder signed no OTHER statement in secret. The
log makes every statement a leaf of one public, append-only tree: a reader
holding a tree head can check that a statement is in it (an inclusion proof)
and that a later head extends it (a consistency proof), so a statement shown
to one reader and hidden from the others needs a fork of the log, which two
readers comparing heads see.

THE TREE IS RFC 9162's (Certificate Transparency version 2.0, section 2.1)

    leaf hash = SHA-256(0x00 || leaf)     node hash = SHA-256(0x01 || left || right)
    MTH, PATH (inclusion), PROOF (consistency) as sections 2.1.1, 2.1.3.1 and 2.1.4.1 define them,
    verified with the iterative algorithms of sections 2.1.3.2 and 2.1.4.2.

A leaf is the canonical JSON of a statement's DSSE envelope
(:func:`occam.release_statement.canonical_json`), so that re-indenting a file
never moves the tree. This module is the ONE implementation of the tree in
this repository: the tree is a fact about RFC 9162, not a binding between two
of oCCAM's ends, and a second reading of the RFC
would be a second chance to misread it. It is held instead to vectors written
outside it, which compute the tree
from the RFC's recursive definitions and reproduce the roots the Certificate
Transparency implementations publish for their eight-leaf test tree; the
verifiers here use the RFC's iterative algorithms, a different reading.

THE TREE HEAD

Not RFC 9162's TLS-encoded ``TreeHeadDataV2``: a DSSE envelope like a
release statement's, so that one key, one signature form (ECDSA P-256, raw
``r || s``, RFC 7638 ``keyid``) and one verifier in the browser serve
both::

    payloadType = application/vnd.occam.release-log-head+json
    payload     = canonical JSON of {"version": "occam/release-log-head/v1",
                                     "origin": "occam-release-log",
                                     "tree_size": N (1 to 2^32 - 1),
                                     "root_hash": <64 lowercase hex>,
                                     "issued_at": "YYYY-MM-DDTHH:MM:SSZ"}

signed by the RELEASE KEY, offline, at each append. The payload type is in
DSSE's pre-authentication encoding, so a head never verifies as a statement
nor a statement as a head.

WHAT IT DOES NOT DO

* No witness. A head is signed by the same key that signs the statements: a
  thief of that key can sign a forked log too. What catches a fork is two
  readers holding heads of one size with two roots, or a head that does not
  extend one they kept; nothing compares heads automatically. A releaser
  keeps the newest head it accepted (in its ``--release-log-state`` file,
  else in memory). The public
  copy is the deployment's Object Storage bucket under Object Lock
  (:func:`fetch_log`): the bucket is the operator's, Object Lock keeping
  what it published.
* ``issued_at`` is the key holder's word, and ``append --issued-at`` lets the
  holder choose it (never earlier than the newest head's). So the minimum
  age a releaser asks of a statement (``--min-statement-age``) does not
  count from it alone: it counts from the later of the head's time and the
  releaser's own first sight of the statement
  (:class:`occam.share_releaser.ReleaseLog`).
* Duplicates are refused on the statement (the envelope's payload), not on
  the envelope: one statement signed twice (another signature over the same
  bytes) is still one statement.
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import json
import logging
import pathlib
import re
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature

from . import _cli
from . import release_statement as rs
from .errors import OccamError, VerificationError

__all__ = [
    "CONSISTENCY_VERSION",
    "HEAD_PAYLOAD_TYPE",
    "HEAD_VERSION",
    "INCLUSION_VERSION",
    "MAX_TREE_SIZE",
    "ORIGIN",
    "REFUSALS",
    "STATE_VERSION",
    "Head",
    "Log",
    "ReleaseLogError",
    "accepted_statements",
    "check_max_age_days",
    "check_min_index",
    "consistency_proof",
    "FetchAbsent",
    "entry_leaf",
    "extends_problem",
    "fetch_log",
    "head_of",
    "inclusion_bundle",
    "inclusion_proof",
    "leaf_hash",
    "load_state",
    "mth",
    "read_log",
    "record_first_sight",
    "save_state",
    "sign_head",
    "trusted_measurements",
    "verify_consistency",
    "verify_consistency_file",
    "verify_head",
    "verify_inclusion",
    "verify_inclusion_bundle",
]

HEAD_PAYLOAD_TYPE = "application/vnd.occam.release-log-head+json"
HEAD_VERSION = "occam/release-log-head/v1"
ORIGIN = "occam-release-log"
INCLUSION_VERSION = "occam/release-log-inclusion/v1"
CONSISTENCY_VERSION = "occam/release-log-consistency/v1"
MAX_TREE_SIZE = 2 ** 32 - 1
# A proof of a tree of 2^32 - 1 leaves has at most 32 hashes, a consistency
# proof at most 64.
MAX_PROOF = 64
ENTRIES_DIR = "entries"
HEADS_DIR = "heads"
MAX_HEAD_BYTES = 4096

REFUSALS = (
    # A head, in the order a verifier meets them (a release statement's rules).
    "envelope", "payload_type", "signature_count", "keyid", "signature", "payload",
    "head", "version", "origin", "tree_size", "root_hash", "issued_at",
    # A bundle or a consistency file, and the proofs.
    "bundle", "index", "proof", "consistency",
    # A log directory read whole.
    "log",
)


class ReleaseLogError(VerificationError):
    """A head, a proof or a log refused; ``code`` is one of :data:`REFUSALS`."""

    def __init__(self, code: str, message: str) -> None:
        if code not in REFUSALS:
            raise ValueError(f"unknown refusal code {code!r}")
        super().__init__(f"{code}: {message}")
        self.code = code


def _refuse(code: str, message: str) -> ReleaseLogError:
    return ReleaseLogError(code, message)


# ── The tree (RFC 9162, section 2.1) ──────────────────────────────────────

def _sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def leaf_hash(leaf: bytes) -> bytes:
    """RFC 9162: SHA-256(0x00 || leaf)."""
    return _sha(b"\x00" + leaf)


def _node(left: bytes, right: bytes) -> bytes:
    return _sha(b"\x01" + left + right)


def _split(n: int) -> int:
    """The largest power of two smaller than ``n`` (n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


def _mth_of_hashes(h: Sequence[bytes]) -> bytes:
    if not h:
        return _sha(b"")
    if len(h) == 1:
        return h[0]
    k = _split(len(h))
    return _node(_mth_of_hashes(h[:k]), _mth_of_hashes(h[k:]))


def mth(leaf_hashes: Sequence[bytes]) -> bytes:
    """The Merkle Tree Hash of the leaves whose hashes are given (MTH)."""
    return _mth_of_hashes(list(leaf_hashes))


def inclusion_proof(leaf_hashes: Sequence[bytes], index: int) -> list[bytes]:
    """PATH(index, D[n]), RFC 9162 section 2.1.3.1."""
    h = list(leaf_hashes)
    if not 0 <= index < len(h):
        raise ValueError(f"index {index} outside a tree of {len(h)} leaves")

    def path(m: int, d: list[bytes]) -> list[bytes]:
        if len(d) == 1:
            return []
        k = _split(len(d))
        if m < k:
            return path(m, d[:k]) + [_mth_of_hashes(d[k:])]
        return path(m - k, d[k:]) + [_mth_of_hashes(d[:k])]

    return path(index, h)


def consistency_proof(leaf_hashes: Sequence[bytes], old_size: int) -> list[bytes]:
    """PROOF(old_size, D[n]), RFC 9162 section 2.1.4.1 (1 <= old_size <= n)."""
    h = list(leaf_hashes)
    if not 1 <= old_size <= len(h):
        raise ValueError(f"old size {old_size} outside 1..{len(h)}")

    def sub(m: int, d: list[bytes], b: bool) -> list[bytes]:
        if m == len(d):
            return [] if b else [_mth_of_hashes(d)]
        k = _split(len(d))
        if m <= k:
            return sub(m, d[:k], b) + [_mth_of_hashes(d[k:])]
        return sub(m - k, d[k:], False) + [_mth_of_hashes(d[:k])]

    return sub(old_size, h, True)


def verify_inclusion(leaf: bytes, index: int, tree_size: int, proof: Sequence[bytes], root: bytes) -> None:
    """RFC 9162 section 2.1.3.2, on the leaf hash; raises ``ReleaseLogError``."""
    if not 0 <= index < tree_size:
        raise _refuse("index", f"index {index} is not below the tree size {tree_size}")
    fn, sn, r = index, tree_size - 1, leaf
    for p in proof:
        if sn == 0:
            raise _refuse("proof", "the proof is longer than the tree is deep")
        if fn & 1 or fn == sn:
            r = _node(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = _node(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0 or r != root:
        raise _refuse("proof", "the inclusion proof does not lead to the head's root")


def verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes,
                       proof: Sequence[bytes]) -> None:
    """RFC 9162 section 2.1.4.2; raises ``ReleaseLogError``."""
    if not 1 <= old_size <= new_size:
        raise _refuse("consistency", f"a tree of {old_size} leaves does not precede one of {new_size}")
    if old_size == new_size:
        if proof or old_root != new_root:
            raise _refuse("consistency", "two heads of one size must carry one root and an empty proof")
        return
    path = list(proof)
    if old_size & (old_size - 1) == 0:
        path = [old_root] + path
    if not path:
        raise _refuse("consistency", "an empty consistency proof")
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            raise _refuse("consistency", "the proof is longer than the tree is deep")
        if fn & 1 or fn == sn:
            fr = _node(c, fr)
            sr = _node(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = _node(sr, c)
        fn >>= 1
        sn >>= 1
    if sn != 0 or fr != old_root or sr != new_root:
        raise _refuse("consistency", "the new head does not extend the old one")


def entry_leaf(envelope: Mapping[str, Any]) -> bytes:
    """A log leaf: the canonical JSON of a statement's DSSE envelope."""
    return rs.canonical_json(envelope)


# ── The tree head ─────────────────────────────────────────────────────────

_HEX64 = re.compile(r"[0-9a-f]{64}")
_UTC = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})Z")


@dataclasses.dataclass(frozen=True)
class Head:
    """A verified tree head."""

    tree_size: int
    root_hash: str
    issued_at: str

    @property
    def root(self) -> bytes:
        return bytes.fromhex(self.root_hash)

    def issued(self) -> datetime.datetime:
        return datetime.datetime.strptime(self.issued_at, "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=datetime.timezone.utc)


def _utc(value: Any) -> bool:
    if not isinstance(value, str):
        return False
    m = _UTC.fullmatch(value)
    if m is None:
        return False
    try:
        datetime.datetime(*(int(g) for g in m.groups()))
    except ValueError:
        return False
    return True


def head_of(tree_size: int, root: bytes, issued_at: str) -> dict[str, Any]:
    """The head payload's object (checked)."""
    obj = {"version": HEAD_VERSION, "origin": ORIGIN, "tree_size": tree_size, "root_hash": root.hex(),
           "issued_at": issued_at}
    _head_values(obj)
    return obj


def _head_values(p: Any) -> Head:
    if not isinstance(p, dict) or set(p) != {"version", "origin", "tree_size", "root_hash", "issued_at"}:
        raise _refuse("head", "not exactly version, origin, tree_size, root_hash, issued_at")
    if p["version"] != HEAD_VERSION:
        raise _refuse("version", f"{str(p['version'])[:80]!r} is not {HEAD_VERSION}")
    if p["origin"] != ORIGIN:
        raise _refuse("origin", f"{str(p['origin'])[:80]!r} is not {ORIGIN}")
    n = p["tree_size"]
    if isinstance(n, bool) or not isinstance(n, int) or not 1 <= n <= MAX_TREE_SIZE:
        raise _refuse("tree_size", f"{str(n)[:40]!r} is not an integer from 1 to {MAX_TREE_SIZE}")
    if not isinstance(p["root_hash"], str) or not _HEX64.fullmatch(p["root_hash"]):
        raise _refuse("root_hash", "not 64 lowercase hex")
    if not _utc(p["issued_at"]):
        raise _refuse("issued_at", f"{str(p['issued_at'])[:40]!r} is not YYYY-MM-DDTHH:MM:SSZ, a UTC date")
    return Head(n, p["root_hash"], p["issued_at"])


def sign_head(tree_size: int, root: bytes, issued_at: str, private_key: ec.EllipticCurvePrivateKey
              ) -> dict[str, Any]:
    """The DSSE envelope of a tree head, signed by the release key (RFC 6979)."""
    payload = rs.canonical_json(head_of(tree_size, root, issued_at))
    der = private_key.sign(rs.pae(HEAD_PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256(), deterministic_signing=True))
    r, s = decode_dss_signature(der)
    return {"payloadType": HEAD_PAYLOAD_TYPE, "payload": rs._b64(payload),
            "signatures": [{"keyid": rs.key_id(private_key),
                            "sig": rs._b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}]}


def verify_head(envelope: Mapping[str, Any] | bytes | str, keys: Iterable[ec.EllipticCurvePublicKey]) -> Head:
    """The Head a signed tree head says, once verified under one of ``keys``."""
    by_id = rs._keys_by_id(keys)
    if isinstance(envelope, (bytes, str)):
        try:
            envelope = json.loads(envelope)
        except (ValueError, UnicodeDecodeError):
            raise _refuse("envelope", "not JSON") from None
    if not isinstance(envelope, dict) or set(envelope) != {"payloadType", "payload", "signatures"}:
        raise _refuse("envelope", "not a JSON object of exactly payloadType, payload, signatures")
    try:
        payload = rs._unb64(envelope["payload"], "payload")
        sigs = envelope["signatures"]
        if not isinstance(sigs, list) or not all(isinstance(s, dict) and set(s) == {"keyid", "sig"} for s in sigs):
            raise _refuse("envelope", "signatures is not a list of {keyid, sig}")
        raw = [(s["keyid"], rs._unb64(s["sig"], "a signature")) for s in sigs]
    except rs.ReleaseStatementError as e:
        raise _refuse("envelope", str(e)) from None
    if envelope["payloadType"] != HEAD_PAYLOAD_TYPE:
        raise _refuse("payload_type", f"{str(envelope['payloadType'])[:120]!r} is not {HEAD_PAYLOAD_TYPE}")
    if len(raw) != 1:
        raise _refuse("signature_count", f"{len(raw)} signatures; a head carries exactly one")
    kid, sig = raw[0]
    key = by_id.get(kid) if isinstance(kid, str) else None
    if key is None:
        raise _refuse("keyid", f"{str(kid)[:80]!r} is not the thumbprint of a pinned release key")
    if len(sig) != 64:
        raise _refuse("signature", f"{len(sig)} bytes, not the 64 of raw r || s")
    try:
        key.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                   rs.pae(HEAD_PAYLOAD_TYPE, payload), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise _refuse("signature", "does not verify under the pinned key it names") from None
    try:
        obj = json.loads(payload.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise _refuse("payload", "not UTF-8 JSON") from None
    if rs.canonical_json(obj) != payload:
        raise _refuse("payload", "not its own canonical encoding")
    return _head_values(obj)


# ── Bundles: what a reader holding one statement checks ──────────────────

def _hashes(value: Any) -> list[bytes]:
    if not isinstance(value, list) or len(value) > MAX_PROOF or \
            not all(isinstance(h, str) and _HEX64.fullmatch(h) for h in value):
        raise _refuse("bundle", f"proof is not a list of at most {MAX_PROOF} hashes in 64 lowercase hex")
    return [bytes.fromhex(h) for h in value]


def inclusion_bundle(index: int, proof: Sequence[bytes], head_envelope: Mapping[str, Any]) -> dict[str, Any]:
    """The inclusion bundle the log's maintainer writes for an entry."""
    return {"version": INCLUSION_VERSION, "index": index, "proof": [h.hex() for h in proof],
            "head": dict(head_envelope)}


def verify_inclusion_bundle(statement: Mapping[str, Any] | bytes | str, bundle: Mapping[str, Any] | bytes | str,
                            keys: Iterable[ec.EllipticCurvePublicKey]) -> tuple[rs.Release, Head]:
    """The statement's Release and the head it is included under, once the
    bundle's head, the statement and the inclusion proof all verify under
    ``keys``. Raises ``ReleaseLogError`` (the bundle, the head, the proof) or
    ``ReleaseStatementError`` (the statement)."""
    keys = list(keys)
    if isinstance(bundle, (bytes, str)):
        try:
            bundle = json.loads(bundle)
        except (ValueError, UnicodeDecodeError):
            raise _refuse("bundle", "not JSON") from None
    if not isinstance(bundle, dict) or set(bundle) != {"version", "index", "proof", "head"} \
            or bundle["version"] != INCLUSION_VERSION:
        raise _refuse("bundle", f"not exactly version ({INCLUSION_VERSION}), index, proof, head")
    index = bundle["index"]
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        raise _refuse("bundle", "index is not a non-negative integer")
    proof = _hashes(bundle["proof"])
    head = verify_head(bundle["head"], keys)
    if isinstance(statement, (bytes, str)):
        try:
            statement = json.loads(statement)
        except (ValueError, UnicodeDecodeError):
            raise rs.ReleaseStatementError("envelope", "not JSON") from None
    release = rs.verify(statement, keys)
    verify_inclusion(leaf_hash(entry_leaf(statement)), index, head.tree_size, proof, head.root)
    return release, head


def verify_consistency_file(doc: Mapping[str, Any] | bytes | str, keys: Iterable[ec.EllipticCurvePublicKey]
                            ) -> tuple[Head, Head]:
    """Both heads of a consistency file, once verified, the newer extending
    the older, neither issued before the other. Raises ``ReleaseLogError``."""
    keys = list(keys)
    if isinstance(doc, (bytes, str)):
        try:
            doc = json.loads(doc)
        except (ValueError, UnicodeDecodeError):
            raise _refuse("bundle", "not JSON") from None
    if not isinstance(doc, dict) or set(doc) != {"version", "from", "to", "proof"} \
            or doc["version"] != CONSISTENCY_VERSION:
        raise _refuse("bundle", f"not exactly version ({CONSISTENCY_VERSION}), from, to, proof")
    proof = _hashes(doc["proof"])
    old, new = verify_head(doc["from"], keys), verify_head(doc["to"], keys)
    verify_consistency(old.tree_size, new.tree_size, old.root, new.root, proof)
    if new.issued() < old.issued():
        raise _refuse("consistency", f"the newer head was issued {new.issued_at}, before the older's "
                                     f"{old.issued_at}")
    return old, new


# ── A log directory, read whole ──────────────────────────────────────────

@dataclasses.dataclass
class Log:
    """A log directory, every entry and head verified.

    ``entries[i]`` is ``(path, envelope, Release)``; ``heads`` sorted by size,
    each one's root recomputed from the entries; ``published`` the
    ``issued_at`` of the first head that covers each entry."""

    entries: list[tuple[pathlib.Path, dict[str, Any], rs.Release]]
    heads: list[Head]

    @property
    def newest(self) -> Head:
        return self.heads[-1]

    def leaf_hashes(self) -> list[bytes]:
        return [leaf_hash(entry_leaf(e)) for _p, e, _r in self.entries]

    def published_at(self, index: int) -> Head:
        """The first head that covers entry ``index``."""
        for h in self.heads:
            if h.tree_size > index:
                return h
        raise _refuse("log", f"entry {index} is under no signed head: not yet published")

    def published(self) -> list[tuple[int, rs.Release, Head]]:
        """Every entry the newest head covers, with the first head covering it."""
        return [(i, self.entries[i][2], self.published_at(i)) for i in range(self.newest.tree_size)]


def _read_json(path: pathlib.Path, limit: int) -> Any:
    with open(path, "rb") as fh:
        data = fh.read(limit + 1)
    if len(data) > limit:
        raise _refuse("log", f"{path.name}: larger than {limit} bytes")
    try:
        return json.loads(data)
    except (ValueError, UnicodeDecodeError):
        raise _refuse("log", f"{path.name}: not JSON") from None


_LOG = logging.getLogger(__name__)

#: The name of a log file: a number of six digits or more, then
#: ``.dsse.json``. A file of the directory named otherwise (an editor's
#: backup, a ``.DS_Store``, a README) is no part of the log: ignored with a
#: warning, never read (so that a stray file cannot refuse the whole log).
#: A file NAMED as a log file is read and held to every rule,
#: so a misnumbered or malformed one still refuses the log.
_LOG_FILE = re.compile(r"[0-9]{6,}\.dsse\.json")


def _log_files(directory: pathlib.Path) -> list[str]:
    """The log files of ``directory`` (``entries/`` or ``heads/``), the
    others said and left aside; none when the directory does not exist."""
    if not directory.is_dir():
        return []
    names = []
    for p in directory.iterdir():
        if _LOG_FILE.fullmatch(p.name):
            names.append(p.name)
        else:
            _LOG.warning("release log: %s/%s is not named NNNNNN%s: ignored, not read",
                         directory.name, p.name, ".dsse.json")
    return names


def _numbered(names: Iterable[str]) -> list[str]:
    """File names in the order of their number: ``999999`` before
    ``1000000`` (``%06d`` widens past six digits, and a plain sort of
    names would not)."""
    return sorted(names, key=lambda n: (len(n), n))


def read_log(directory: str | pathlib.Path, keys: Iterable[ec.EllipticCurvePublicKey],
             now: datetime.datetime | None = None, skew_secs: int = 300) -> Log:
    """The log at ``directory`` (``entries/NNNNNN.dsse.json``,
    ``heads/NNNNNN.dsse.json``), verified whole: every entry a statement
    under ``keys``, numbered 0..n-1 without a gap, no statement twice (its
    payload, however it is signed), every
    head signed, its size at most the number of entries and its root the
    entries' own, no head issued after a larger one or later than ``now``
    (plus ``skew_secs``). Any refusal refuses the whole log: a log is
    append-only or it is not. A file not named ``NNNNNN.dsse.json`` (six
    digits or more) is no part of the log: ignored with a warning on the
    ``occam.release_log`` logger, never read; a file so named is held to
    every rule. Raises ``ReleaseLogError``, or ``OSError``."""
    keys = list(keys)
    rs._keys_by_id(keys)
    d = pathlib.Path(directory)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    names = _numbered(_log_files(d / ENTRIES_DIR))
    entries: list[tuple[pathlib.Path, dict[str, Any], rs.Release]] = []
    seen: set[bytes] = set()
    for i, name in enumerate(names):
        if name != f"{i:06d}{rs.STATEMENT_SUFFIX}":
            raise _refuse("log", f"{ENTRIES_DIR}/{name}: entries are 000000{rs.STATEMENT_SUFFIX} onwards, "
                                 f"without a gap (expected {i:06d}{rs.STATEMENT_SUFFIX})")
        p = d / ENTRIES_DIR / name
        env = _read_json(p, rs.MAX_STATEMENT_BYTES)
        try:
            release = rs.verify(env, keys)
        except rs.ReleaseStatementError as e:
            raise _refuse("log", f"{ENTRIES_DIR}/{name}: {e}") from None
        statement = rs._unb64(env["payload"], "payload")
        if statement in seen:
            raise _refuse("log", f"{ENTRIES_DIR}/{name}: a statement already in the log (its payload, "
                                 "whatever its signature)")
        seen.add(statement)
        entries.append((p, env, release))
    hashes = [leaf_hash(entry_leaf(e)) for _p, e, _r in entries]
    heads: list[Head] = []
    hnames = _numbered(_log_files(d / HEADS_DIR))
    if not hnames:
        raise _refuse("log", f"{d}: no signed head in {HEADS_DIR}/")
    for name in hnames:
        try:
            h = verify_head(_read_json(d / HEADS_DIR / name, MAX_HEAD_BYTES), keys)
        except ReleaseLogError as e:
            raise _refuse("log", f"{HEADS_DIR}/{name}: {e}") from None
        if name != f"{h.tree_size:06d}{rs.STATEMENT_SUFFIX}":
            raise _refuse("log", f"{HEADS_DIR}/{name}: the head of size {h.tree_size} is named "
                                 f"{h.tree_size:06d}{rs.STATEMENT_SUFFIX}")
        if h.tree_size > len(entries):
            raise _refuse("log", f"{HEADS_DIR}/{name}: a head of {h.tree_size} entries over {len(entries)}")
        if mth(hashes[:h.tree_size]) != h.root:
            raise _refuse("log", f"{HEADS_DIR}/{name}: its root is not the root of the first {h.tree_size} "
                                 "entries (the log was rewritten)")
        if h.issued() > now + datetime.timedelta(seconds=skew_secs):
            raise _refuse("log", f"{HEADS_DIR}/{name}: issued {h.issued_at}, in the future")
        if heads and h.issued() < heads[-1].issued():
            raise _refuse("log", f"{HEADS_DIR}/{name}: issued {h.issued_at}, before the smaller head "
                                 f"{heads[-1].tree_size}'s {heads[-1].issued_at}")
        heads.append(h)
    return Log(entries, heads)


# ── A published copy, fetched over https ─────────────────────────────────
#
# The log is mirrored, object by object and each written once, in the
# deployment's regional Object Storage bucket under Object Lock
# (by the operator's publication): ``<url>/entries/NNNNNN.dsse.json``
# and ``<url>/heads/NNNNNN.dsse.json``, the very bytes of the log's
# directory. The bucket is not listable by an anonymous reader
# and holds no mutable index, so the reader finds the log by probing: entries
# 000000, 000001, ... until the first one absent, then a head of each size
# from 1 to that count. Nothing it reads is trusted before :func:`read_log`
# has verified the whole copy under the keys the reader pins: the bucket's
# copy of the public key is never one of them.
#
# Absent is a 404 or a 403: an object store answers 403 to an anonymous read
# of a key that does not exist when the bucket is not listable, so the two
# cannot be told apart. An entry published without its public ACL therefore
# reads as the end of the log; the head of the next size, which the append
# tool wrote with the next entry, then covers more entries than were read
# and the copy is refused whole (fail closed), and a head
# published without it reads as an older newest head (stale, never forged:
# the releaser's ``held`` head refuses a log that does not extend it).
#
# A withheld suffix: whoever answers for the bucket can answer
# 403 or 404 for the last k entries and their heads. The copy then verifies,
# whole, as the log it was k appends ago: an OLDER head, never a forged one.
# A reader keeping no state cannot tell; one that keeps a state (a
# releaser's ``--release-log-state``, :func:`trusted_measurements`'s
# ``state``) refuses a log that does not extend the head it last accepted.
# A stale copy can name fewer decision planes, never another one.

MAX_FETCH_ENTRIES = 100_000


class FetchAbsent(OccamError):
    """What a getter raises for an absent object (HTTP 404 or 403). An
    :class:`occam.OccamError`; not a refusal of the log."""


def _https_get(url: str, timeout: float = 60) -> bytes:
    """GET ``url`` (https only), at most 64 KiB; :class:`FetchAbsent` on 404
    or 403, ``ReleaseLogError('log')`` on any other failure. ``timeout``
    bounds the one request (a releaser's read on demand gives less)."""
    import urllib.error  # noqa: PLC0415

    from ._https import open_https, retrying  # noqa: PLC0415
    if not url.startswith("https://"):
        raise _refuse("log", f"{url}: https only")
    limit = rs.MAX_STATEMENT_BYTES

    def once() -> bytes:
        # A redirect is followed to https only: never to http.
        with open_https(url, timeout=timeout) as r:
            return r.read(limit + 1)

    try:
        # Sent again on no answer or a 502, 503 or 504; a 403 or 404 at once.
        data = retrying(once)
    except urllib.error.HTTPError as e:
        if e.code in (403, 404):
            raise FetchAbsent(url) from None
        raise _refuse("log", f"{url}: HTTP {e.code}") from None
    except (urllib.error.URLError, OSError) as e:
        raise _refuse("log", f"{url}: {getattr(e, 'reason', e)}") from None
    if len(data) > limit:
        raise _refuse("log", f"{url}: larger than {limit} bytes")
    return data


def _get_or_none(get: Any, url: str) -> bytes | None:
    try:
        return get(url)
    except FetchAbsent:
        return None


def fetch_log(base_url: str, out: str | pathlib.Path, keys: Iterable[ec.EllipticCurvePublicKey],
              get: Any = _https_get, now: datetime.datetime | None = None) -> Log:
    """Download the log published at ``base_url`` (https) into ``out``
    (``entries/``, ``heads/``, the bytes as served), then verify it whole
    with :func:`read_log` under ``keys``. ``out`` must not exist: the copy is
    written to a temporary directory beside it and renamed only once it
    verifies, so a refused copy leaves nothing. Returns the verified Log
    (its paths under ``out``). Raises ``ReleaseLogError``."""
    import shutil  # noqa: PLC0415
    import tempfile  # noqa: PLC0415
    keys = list(keys)
    rs._keys_by_id(keys)
    if not isinstance(base_url, str) or not base_url.startswith("https://"):
        raise _refuse("log", f"{base_url!r}: https only")
    base = base_url.rstrip("/") + "/"
    out = pathlib.Path(out)
    if out.exists():
        raise _refuse("log", f"{out} exists: give another directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = pathlib.Path(tempfile.mkdtemp(prefix=".partial-", dir=out.parent))
    try:
        (tmp / ENTRIES_DIR).mkdir()
        (tmp / HEADS_DIR).mkdir()
        n = 0
        while True:
            if n >= MAX_FETCH_ENTRIES:
                raise _refuse("log", f"{base}: more than {MAX_FETCH_ENTRIES} entries")
            name = f"{n:06d}{rs.STATEMENT_SUFFIX}"
            data = _get_or_none(get, f"{base}{ENTRIES_DIR}/{name}")
            if data is None:
                break
            if len(data) > rs.MAX_STATEMENT_BYTES:
                raise _refuse("log", f"{ENTRIES_DIR}/{name}: larger than {rs.MAX_STATEMENT_BYTES} bytes")
            (tmp / ENTRIES_DIR / name).write_bytes(data)
            n += 1
        # A head of each size up to the count, and one past it: the append
        # tool writes one entry and the head of its size each time, so an
        # entry read as absent while later ones exist (one published
        # without its ACL) leaves a head of n + 1 behind it, which read_log
        # then refuses as a head over more entries than were read.
        for size in range(1, n + 2):
            name = f"{size:06d}{rs.STATEMENT_SUFFIX}"
            data = _get_or_none(get, f"{base}{HEADS_DIR}/{name}")
            if data is None:
                continue
            if len(data) > MAX_HEAD_BYTES:
                raise _refuse("log", f"{HEADS_DIR}/{name}: larger than {MAX_HEAD_BYTES} bytes")
            (tmp / HEADS_DIR / name).write_bytes(data)
        read_log(tmp, keys, now=now)          # never kept unless it verifies whole
        tmp.rename(out)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return read_log(out, keys, now=now)



# ── The measurements a reader trusts ─────────────────────────────────────

def accepted_statements(log: Log, now: datetime.datetime, min_age_secs: int = 0,
                        first_seen: Mapping[str, datetime.datetime] | None = None, *,
                        min_index: int = 0, max_age_secs: float | None = None,
                        excluded: list[tuple[int, rs.Release, str]] | None = None,
                        ) -> tuple[list[tuple[int, rs.Release, datetime.datetime]],
                                   list[tuple[int, rs.Release, datetime.datetime, float]]]:
    """The one rule of a statement's acceptance, the share releasers' and a
    Relying Party's: every entry the newest head covers, aged from the LATER
    of the first head covering it (``issued_at``, the release key holder's
    word) and ``first_seen[leaf hash hex]`` when the reader keeps one (a
    releaser's ``--release-log-state``). Returns ``(accepted, held_back)``:
    ``(index, Release, since)`` for each entry at least ``min_age_secs`` old,
    ``(index, Release, since, age_secs)`` for each younger one.

    Three exclusions, applied before the
    minimum age, each entry they remove appended to ``excluded`` as
    ``(index, Release, why)`` when a list is given:

    - **retired**: an entry whose decision-plane measurement any entry the
      newest head covers retires (:func:`occam.release_statement.retired_measurements`:
      the union, whatever the order, so a retirement is permanent and no
      statement before or after it brings the value back). A retirement
      takes effect as soon as its entry is published, held by no minimum
      age (it only narrows), and counts from an entry below ``min_index``
      too;
    - **below** ``min_index``: the reader's own floor on the log's index
      (``--release-log-min-index``);
    - **older than** ``max_age_secs``: counted from the ``issued_at`` of the
      first head covering it, the earlier of the two times (a reader's
      first sight would make an old statement look young), so that a
      statement nobody re-issues stops being accepted
      (``--max-statement-age``). ``None`` keeps every age.
    """
    if isinstance(min_index, bool) or not isinstance(min_index, int) or min_index < 0:
        raise ValueError(f"min_index is an entry index, 0 or more, not {min_index!r}")
    hashes = log.leaf_hashes()
    published = log.published()
    retired = rs.retired_measurements(rel for _i, rel, _h in published)
    accepted, held = [], []
    for i, rel, head in published:
        why = None
        if rel.decision_plane_measurement in retired:
            why = "retired by a later or earlier entry of the log"
        elif i < min_index:
            why = f"below the log index {min_index} you accept from"
        elif max_age_secs is not None and (now - head.issued()).total_seconds() > max_age_secs:
            why = (f"published {head.issued_at}, more than {max_age_secs / 86400:g} day(s) ago "
                   "(--max-statement-age)")
        if why is not None:
            if excluded is not None:
                excluded.append((i, rel, why))
            continue
        since = head.issued()
        if first_seen is not None and hashes[i].hex() in first_seen:
            since = max(since, first_seen[hashes[i].hex()])
        age = (now - since).total_seconds()
        if age < min_age_secs:
            held.append((i, rel, since, age))
        else:
            accepted.append((i, rel, since))
    return accepted, held


# ── A reader's own memory of the log ─────────────────────────────────────
#
# One format for the share releaser's ``--release-log-state`` and
# :func:`trusted_measurements`'s ``state``: the newest head the reader
# accepted (``held``: a later log must extend it) and when it first saw
# each statement (``first_seen``, by leaf hash: a statement's age counts
# from the LATER of its head's ``issued_at``, the release key holder's
# word, and this first sight, which the holder cannot backdate).

STATE_VERSION = "occam/release-log-state/v1"
STATE_TIME = "%Y-%m-%dT%H:%M:%SZ"
_HEX64 = re.compile(r"[0-9a-f]{64}")


def state_time_text(t: datetime.datetime) -> str:
    return t.astimezone(datetime.timezone.utc).strftime(STATE_TIME)


def state_time_of(text: str) -> datetime.datetime:
    return datetime.datetime.strptime(text, STATE_TIME).replace(tzinfo=datetime.timezone.utc)


def load_state(path: str | pathlib.Path, *, with_min_index: bool = False) -> Any:
    """``(held, first_seen)`` read from ``path``, or None when it does not
    exist; with ``with_min_index``, ``(held, first_seen, min_index)``, the
    floor on the log's index the reader keeps (written only when above 0, so
    a state without it keeps its bytes; an older SDK refuses a state that
    carries it). Raises
    ``ValueError`` (why) for a file this format did not write, ``OSError``
    when it cannot be read."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(1 << 24)
    except FileNotFoundError:
        return None
    try:
        doc = json.loads(data)
        base = {"version", "held", "first_seen"}
        if not isinstance(doc, dict) or set(doc) not in (base, base | {"min_index"}) \
                or doc["version"] != STATE_VERSION:
            raise ValueError(f"not exactly version ({STATE_VERSION}), held, first_seen (and optionally "
                             "min_index)")
        min_index = doc.get("min_index", 0)
        if "min_index" in doc and (isinstance(min_index, bool) or not isinstance(min_index, int)
                                   or min_index < 1):
            raise ValueError("min_index is not an entry index above 0")
        held = doc["held"]
        if not isinstance(held, dict) or set(held) != {"tree_size", "root_hash"} \
                or isinstance(held["tree_size"], bool) or not isinstance(held["tree_size"], int) \
                or held["tree_size"] < 1 or not isinstance(held["root_hash"], str) \
                or not _HEX64.fullmatch(held["root_hash"]):
            raise ValueError("held is not {tree_size, root_hash}")
        seen = doc["first_seen"]
        if not isinstance(seen, dict) or not all(isinstance(k, str) and _HEX64.fullmatch(k)
                                                 and isinstance(v, str) for k, v in seen.items()):
            raise ValueError("first_seen is not {leaf hash: UTC time}")
        first_seen = {k: state_time_of(v) for k, v in seen.items()}
    except UnicodeDecodeError as e:
        raise ValueError(str(e)) from None
    if with_min_index:
        return (held["tree_size"], held["root_hash"]), first_seen, min_index
    return (held["tree_size"], held["root_hash"]), first_seen


def save_state(path: str | pathlib.Path, held: tuple[int, str],
               first_seen: Mapping[str, datetime.datetime], min_index: int = 0) -> None:
    """Write the state whole or not at all, mode 0600, through a new file
    ``mkstemp`` creates beside it (never a file or link placed there).
    ``min_index`` above 0 is written as ``min_index``."""
    from ._files import write_text_atomic  # noqa: PLC0415
    doc: dict[str, Any] = {"version": STATE_VERSION,
                           "held": {"tree_size": held[0], "root_hash": held[1]},
                           "first_seen": {k: state_time_text(v) for k, v in sorted(first_seen.items())}}
    if min_index:
        doc["min_index"] = min_index
    write_text_atomic(path, json.dumps(doc, indent=1, sort_keys=True) + "\n", mode=0o600)


def extends_problem(log: Log, held: tuple[int, str] | None) -> str | None:
    """Why ``log`` does not extend the head ``held`` (size, root hex), or None."""
    if held is None:
        return None
    size, root = held
    if log.newest.tree_size < size or mth(log.leaf_hashes()[:size]).hex() != root:
        return (f"the log no longer extends the head of size {size} (root {root}) this reader accepted: a "
                "rewritten, forked or withheld log")
    return None


def record_first_sight(log: Log, now: datetime.datetime, first_seen: dict[str, datetime.datetime],
                       bootstrap: bool) -> None:
    """Each entry the newest head covers, first seen ``now`` (or, at a
    reader's first read, ``bootstrap``, at its head's time: trust on first
    use of the log as it is then). An entry already seen keeps its time."""
    hashes = log.leaf_hashes()
    for i in range(log.newest.tree_size):
        first_seen.setdefault(hashes[i].hex(), log.published_at(i).issued() if bootstrap else now)


def trusted_measurements(log_or_url: str | pathlib.Path | Log, keys: Iterable[ec.EllipticCurvePublicKey], *,
                         min_age_days: float = 0, now: datetime.datetime | None = None,
                         get: Any = None, state: str | pathlib.Path | None = None,
                         min_index: int = 0, max_age_days: float | None = None) -> list[str]:
    """The decision-plane measurements a Relying Party trusts, for
    :func:`occam.signer_evidence.verify_signer_evidence`'s
    ``trusted_measurements``::

        keys = [occam.release_statement.load_public_key(open("release-key.pub.pem", "rb").read())]
        trusted = occam.release_log.trusted_measurements(LOG_URL, keys, min_age_days=7)
        verify_signer_evidence(evidence, trusted_measurements=trusted)

    ``log_or_url`` is the log's https address (its copy in the deployment's
    bucket, fetched whole and verified), a directory, or a :class:`Log`
    already read. Only statements under a head verified under ``keys`` count,
    each at least ``min_age_days`` (0 to 365) old by :func:`accepted_statements`.

    ``min_age_days`` above 0 needs ``state``, a file this call
    reads and writes (0600; the share releaser's ``--release-log-state``
    format): a head's ``issued_at`` is the release key holder's word, which a
    thief of the key backdates, so a statement's age counts from the later
    of that date and this reader's first sight of it, kept in the file.
    Created at the first call, the statements then in the log count from
    their heads' times (trust on first use); the file also holds the newest
    head accepted, and a later log that does not extend it is refused
    (``ReleaseLogError``: a rewritten, forked or withheld log). Without a
    state (no minimum age) the answer is the log as served now, which may be
    an older copy (a withheld suffix: fewer decision planes, never another).
    A measurement an entry of the log
    retires is never returned, ``min_index`` leaves out the entries below it
    (kept in ``state``, whose floor only moves forward: the larger of the
    two is applied and written), and ``max_age_days`` (1 to 3650, ``None``
    no limit) the entries whose first head is older
    (:func:`accepted_statements`).

    Sorted, each once. Raises ``ReleaseLogError`` when the log does not
    verify, never returns a partial answer then."""
    import tempfile  # noqa: PLC0415
    if (isinstance(min_age_days, bool) or not isinstance(min_age_days, (int, float))
            or min_age_days != min_age_days or not 0 <= min_age_days <= 365):
        raise ValueError("min_age_days: a number of days from 0 to 365")
    if min_age_days > 0 and state is None:
        raise ValueError("min_age_days above 0 needs state=<file>: a head's issued_at alone is the release key "
                         "holder's word and can be backdated; the age counts from this reader's first sight, "
                         "which only the state file remembers")
    keys = list(keys)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    if isinstance(log_or_url, Log):
        log = log_or_url
    elif isinstance(log_or_url, str) and log_or_url.startswith("https://"):
        with tempfile.TemporaryDirectory(prefix="occam-release-log-") as t:
            log = fetch_log(log_or_url, pathlib.Path(t) / "log", keys, get=get or _https_get, now=now)
    else:
        log = read_log(log_or_url, keys, now=now)
    min_index = check_min_index(min_index)
    max_age_secs = check_max_age_days(max_age_days)
    first_seen = None
    if state is not None:
        try:
            got = load_state(state, with_min_index=True)
        except ValueError as e:
            raise _refuse("log", f"state {state}: not a release log state ({e})") from None
        held, first_seen, kept = got if got is not None else (None, {}, 0)
        min_index = max(min_index, kept)  # the floor only moves forward
        why = extends_problem(log, held)
        if why:
            raise _refuse("log", why)
        record_first_sight(log, now, first_seen, bootstrap=got is None)
        save_state(state, (log.newest.tree_size, log.newest.root_hash), first_seen, min_index)
    accepted, _held = accepted_statements(log, now, int(min_age_days * 86400), first_seen=first_seen,
                                          min_index=min_index, max_age_secs=max_age_secs)
    return sorted({rel.decision_plane_measurement for _i, rel, _s in accepted})


def check_min_index(value: Any) -> int:
    """A reader's floor on the log's index (``--release-log-min-index``): an
    integer from 0 to MAX_TREE_SIZE."""
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= MAX_TREE_SIZE:
        raise ValueError(f"min_index: an entry index from 0 to {MAX_TREE_SIZE}, not {value!r}")
    return value


def check_max_age_days(value: Any) -> float | None:
    """``--max-statement-age``: None (no limit), or days from 1 to 3650, in seconds."""
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value != value \
            or not 1 <= value <= 3650:
        raise ValueError(f"max_age_days: a number of days from 1 to 3650, not {value!r}")
    return float(value) * 86400

def _main_keys(paths: Sequence[str]) -> list[ec.EllipticCurvePublicKey]:
    keys = []
    for k in paths:
        try:
            keys.append(rs.load_public_key(pathlib.Path(k).read_bytes()))
        except (OSError, ValueError) as e:
            # Said as the command's other refusals are, exit 1.
            raise SystemExit(f"occam-release-log: REFUSED --release-key {k}: {e}") from None
    return keys


@_cli.interruptible
def main(argv: Sequence[str] | None = None) -> int:
    """``occam-release-log``: fetch a published copy of the log and verify
    it, or verify a directory, under the release keys the reader pins."""
    import argparse  # noqa: PLC0415
    import sys  # noqa: PLC0415
    ap = argparse.ArgumentParser(prog="occam-release-log", description="Fetch and verify oCCAM's release log.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fetch", help="download the log published at --url into --out, verified whole")
    f.add_argument("--url", required=True, help="the log's https address (the discovery document's release_log)")
    f.add_argument("--out", required=True, help="a directory that does not exist yet")
    v = sub.add_parser("verify", help="verify a log directory")
    v.add_argument("--log", required=True, help="the log's directory (entries/ and heads/)")
    for p in (f, v):
        p.add_argument("--release-key", action="append", required=True, metavar="PEM",
                       help="a release public key you pin (repeatable); never one read from the bucket")
    a = _cli.finish(ap, "occam-release-log").parse_args(argv)
    keys = _main_keys(a.release_key)
    try:
        log = fetch_log(a.url, a.out, keys) if a.cmd == "fetch" else read_log(a.log, keys)
    except (ReleaseLogError, OSError) as e:
        print(f"occam-release-log: REFUSED {e}", file=sys.stderr)
        return 1
    h = log.newest
    print(f"ok  {len(log.entries)} entries, {len(log.heads)} signed heads; newest head: size {h.tree_size}, "
          f"root {h.root_hash}, issued {h.issued_at}")
    for i, rel, head in log.published():
        print(f"ok  entry {i}: decision plane {rel.decision_plane_measurement}, commit {rel.commit}, "
              f"released {rel.released_at}, under the head of size {head.tree_size} issued {head.issued_at}")
    return 0


if __name__ == "__main__":
    import sys

    sys.exit(main())
