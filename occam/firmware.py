"""The firmware launch measurements are computed against, from the control plane.

A launch measurement starts with the firmware - SEV-SNP's covers the OVMF
pages, TDX's MRTD the TDVF - so whoever computes one, or checks the one an
operator registered, needs those exact bytes. The control plane serves them::

    GET /.well-known/firmware            every published firmware
    GET /.well-known/firmware/{sha256}   its bytes, addressed by their SHA-256

Both are public: nothing here sends a credential to them. Everything here
verifies by hashing: :func:`fetch_firmware` refuses bytes whose SHA-256 is not
the address it asked for, and :func:`cached_firmware` hashes a cached file
again on every use. That is integrity, not provenance - that the bytes are the
ones the ``build_recipe`` produces is established by rebuilding them and
comparing (the guide's page *Obtain and verify the firmware*).

The ``occam-firmware`` command::

    occam-firmware list    --cp https://<domain> [--json]
    occam-firmware fetch   --cp https://<domain> <name|sha256> --out OVMF.fd
    occam-firmware verify  OVMF.fd (--sha256 <hex> | --cp https://<domain> <name|sha256>)
    occam-firmware publish --cp https://<domain> --file OVMF.fd --tee-type SEV_SNP \\
        --name amdsev-release-6abc1c0658 --version '…' --build-recipe '…' \\
        [--profiles a,b | --profiles-from PROFILES_DIR] \\
        (--env-file DEPLOYMENT_ENV | --client-secret-file F [--client-id C]
         | --username U --password-file F --client-id C)
    occam-firmware usage     --cp https://<domain> <sha256> (the same credentials) [--json]
    occam-firmware unpublish --cp https://<domain> <sha256> --yes \\
        [--acknowledge-not-recorded] (the same credentials)

``publish`` and ``unpublish`` are the operator's: ``PUT`` and ``DELETE
/api/v1/firmware/{sha256}``, for an administrator (``occam-admin``).
``unpublish`` withdraws a superseded firmware nothing uses: the service
refuses it (409, naming why) while a launch profile names it, while it is the
newest of its TEE, or while a whitelist row of any tenant was computed with
it; ``usage`` says which. ``unpublish`` does nothing without ``--yes``. ``--env-file`` reads
``OCCAM_OPERATOR_CLI_SECRET`` from the deployment's ``.env``, parsed and never
sourced, and asks a ``client_credentials`` token of the operator's confidential
client ``occam-operator-cli`` (the public ``occam-dashboard`` client does
not accept the password grant). No secret is ever put on a command line.

Every subcommand that reaches the control plane takes ``--ca-cert CA.pem`` (a
control plane under a private CA, verified against it) or ``--insecure``
(nothing verified, labs only) - not both - and refuses an ``http://`` URL
unless ``--allow-http`` says it is a local test.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import pathlib
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Iterable, Sequence
from typing import Any

from . import _cli, _https
from .errors import ApiError, NotFound, OccamError

__all__ = [
    "ENTRY_FIELDS",
    "FIRMWARE_PATH",
    "MAX_SIZE",
    "STATUSES",
    "TEE_TYPES",
    "USAGE_FIELDS",
    "FirmwareError",
    "cached_firmware",
    "check_publication",
    "check_unpublication",
    "check_usage",
    "checked_sha256",
    "default_cache_dir",
    "fetch_firmware",
    "fetch_to_file",
    "find",
    "is_sha256",
    "list_firmware",
    "profiles_using",
    "publication",
    "sha256_file",
    "sha256_hex",
    "verify_file",
    "write_verified",
]

#: Where the listing is served (``rest::firmware::FIRMWARE_PATH``).
FIRMWARE_PATH = "/.well-known/firmware"
#: The TEEs a firmware is published for.
TEE_TYPES = ("SEV_SNP", "TDX")
#: The service's limit on a firmware, ``mrenclaves::FIRMWARE_BODY_LIMIT``: 8 MiB.
MAX_SIZE = 8 * 1024 * 1024
#: The fields of one listed firmware (``rest::firmware::FirmwareEntry``).
ENTRY_FIELDS = ("sha256", "name", "tee_type", "size", "version", "build_recipe", "profiles",
                "published_at", "download_uri")

_HEX64 = re.compile(r"[0-9a-fA-F]{64}")
_NAME = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
_PROFILE = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
_TEXT_MAX = {"version": 200, "build_recipe": 2000}
_PROFILES_MAX = 16
_LISTING_MAX = 1 << 20


class FirmwareError(OccamError):
    """A firmware that could not be obtained, or that does not verify. Nothing was written."""


def is_sha256(text: str) -> bool:
    """64 hexadecimal characters, either case: a firmware's address."""
    return _HEX64.fullmatch(text.strip()) is not None


def sha256_hex(data: bytes) -> str:
    """SHA-256 of ``data``, lowercase hex."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | os.PathLike[str]) -> str:
    """SHA-256 of a file, lowercase hex, read in 1 MiB chunks."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_file(path: str | os.PathLike[str], sha256: str) -> str:
    """The file's SHA-256 if it is ``sha256``; :class:`FirmwareError` otherwise."""
    want = sha256.strip().lower()
    if not is_sha256(want):
        raise FirmwareError(f"{sha256!r} is not a SHA-256 (64 hexadecimal characters)")
    got = sha256_file(path)
    if got != want:
        raise FirmwareError(f"{path} has SHA-256 {got}, not {want}: it is not that firmware")
    return got


# ── reading the control plane ───────────────────────────────────────────────


def _base(endpoint: str, allow_http: bool) -> str:
    """The control plane's URL, ``https`` unless ``allow_http`` (a local test server)."""
    scheme = urllib.parse.urlsplit(endpoint).scheme.lower()
    if scheme == "https" or (scheme == "http" and allow_http):
        return endpoint.rstrip("/")
    raise FirmwareError(
        f"{endpoint!r} is not an https URL: a listing fetched over it could have been rewritten in transit "
        "(allow_http is for a local test server only)"
    )


def _get(url: str, *, limit: int, timeout: float, context: ssl.SSLContext | None) -> bytes:
    """A public GET - no ``Authorization`` header - of at most ``limit`` bytes."""
    req = urllib.request.Request(url, headers={"Accept": "*/*"})  # noqa: S310
    try:
        # The scheme was checked by _base (allow_http included).
        with _https.open_request(req, timeout=timeout, context=context, allow_http=True) as resp:
            body = resp.read(limit + 1)
    except urllib.error.HTTPError as exc:
        raw = exc.read(_https.MAX_PUBLIC_BYTES)
        try:
            detail = json.loads(raw)
        except ValueError:
            detail = {}
        detail = detail if isinstance(detail, dict) else {}
        message = detail.get("message") or raw.decode(errors="replace").strip() or exc.reason
        cls = NotFound if exc.code == 404 else ApiError
        raise cls(exc.code, str(message), error_code=detail.get("error_code"),
                  request_id=detail.get("request_id"), method="GET", path=url) from exc
    except OSError as exc:
        raise ApiError(0, f"the control plane is unreachable: {exc}", method="GET", path=url) from exc
    if len(body) > limit:
        raise FirmwareError(f"GET {url} answered more than {limit} bytes: refused")
    return body


def _entry(raw: Any, url: str) -> dict[str, Any]:
    """One listed firmware, every field checked - or the listing is refused."""
    if not isinstance(raw, dict) or any(f not in raw for f in ENTRY_FIELDS):
        raise FirmwareError(f"GET {url}: an entry without {', '.join(ENTRY_FIELDS)}: {raw!r}"[:600])
    sha, size, profiles = raw["sha256"], raw["size"], raw["profiles"]
    if not isinstance(sha, str) or re.fullmatch(r"[0-9a-f]{64}", sha) is None:
        raise FirmwareError(f"GET {url}: sha256 {sha!r} is not 64 lowercase hexadecimal characters")
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size <= MAX_SIZE:
        raise FirmwareError(f"GET {url}: firmware {sha[:16]}… has size {size!r}")
    if raw["tee_type"] not in TEE_TYPES:
        raise FirmwareError(f"GET {url}: firmware {sha[:16]}… has tee_type {raw['tee_type']!r}")
    if not isinstance(profiles, list) or not all(isinstance(p, str) for p in profiles):
        raise FirmwareError(f"GET {url}: firmware {sha[:16]}… has profiles {profiles!r}")
    for field in ("name", "version", "build_recipe", "published_at", "download_uri"):
        if not isinstance(raw[field], str) or not raw[field]:
            raise FirmwareError(f"GET {url}: firmware {sha[:16]}… has {field} {raw[field]!r}")
    return {f: raw[f] for f in ENTRY_FIELDS}


def list_firmware(
    endpoint: str,
    *,
    timeout: float = 30.0,
    context: ssl.SSLContext | None = None,
    allow_http: bool = False,
) -> list[dict[str, Any]]:
    """``GET {endpoint}/.well-known/firmware``: every published firmware, newest first.

    Each is a dict of :data:`ENTRY_FIELDS`, as the service writes it, every
    field checked: a malformed entry, or an answer without its ``data``
    array, raises :class:`FirmwareError` - never an empty list, which would
    say that nothing is published. A refusal of the service is an
    :class:`~occam.errors.ApiError` (``503`` when it cannot read its table).

    :param endpoint: the control plane, ``https://<domain>`` (or the issuer,
        ``https://<domain>/api``: both serve it).
    """
    url = _base(endpoint, allow_http) + FIRMWARE_PATH
    body = _get(url, limit=_LISTING_MAX, timeout=timeout, context=context)
    try:
        doc = json.loads(body)
    except ValueError as exc:
        raise FirmwareError(f"GET {url}: not JSON") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        raise FirmwareError(f"GET {url}: no `data` array")
    return [_entry(e, url) for e in doc["data"]]


def find(entries: Iterable[dict[str, Any]], ref: str) -> dict[str, Any]:
    """The entry ``ref`` names: a SHA-256 (either case), or a name."""
    entries = list(entries)
    ref = ref.strip()
    if is_sha256(ref):
        hits = [e for e in entries if e["sha256"] == ref.lower()]
    else:
        hits = [e for e in entries if e["name"] == ref]
    if len(hits) == 1:
        return hits[0]
    if hits:
        raise FirmwareError(f"{len(hits)} published firmware answer to {ref!r}: the listing is inconsistent")
    published = ", ".join(f"{e['name']} ({e['sha256'][:16]}…)" for e in entries) or "none"
    raise FirmwareError(f"no published firmware is {ref!r}; published: {published}")


def fetch_firmware(
    endpoint: str,
    ref: str,
    *,
    timeout: float = 60.0,
    context: ssl.SSLContext | None = None,
    allow_http: bool = False,
) -> tuple[dict[str, Any], bytes]:
    """``(entry, bytes)`` of the firmware ``ref`` names, verified by hashing.

    ``ref`` is a published name or a SHA-256. The listing resolves it; the
    bytes are downloaded from ``{endpoint}/.well-known/firmware/{sha256}`` -
    built from ``endpoint``, never from the entry's ``download_uri`` - and
    refused (:class:`FirmwareError`) unless their SHA-256 is that address and
    their size the listed one.
    """
    entry = find(list_firmware(endpoint, timeout=timeout, context=context, allow_http=allow_http), ref)
    url = f"{_base(endpoint, allow_http)}{FIRMWARE_PATH}/{entry['sha256']}"
    data = _get(url, limit=MAX_SIZE, timeout=timeout, context=context)
    got = sha256_hex(data)
    if got != entry["sha256"]:
        raise FirmwareError(f"{url} served bytes whose SHA-256 is {got}, not {entry['sha256']}: refused")
    if len(data) != entry["size"]:
        raise FirmwareError(f"{url} served {len(data)} bytes, the listing says {entry['size']}: refused")
    return entry, data


def write_verified(data: bytes, sha256: str, out: str | os.PathLike[str]) -> pathlib.Path:
    """Write ``data`` to ``out`` if its SHA-256 is ``sha256``: beside, then renamed over."""
    if sha256_hex(data) != sha256.strip().lower():
        raise FirmwareError(f"not written to {out}: the bytes are not firmware {sha256}")
    out = pathlib.Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_name(f".{out.name}.{os.getpid()}.part")
    tmp.write_bytes(data)
    os.replace(tmp, out)
    return out


def fetch_to_file(endpoint: str, ref: str, out: str | os.PathLike[str], **kw: Any) -> dict[str, Any]:
    """:func:`fetch_firmware`, then :func:`write_verified` to ``out``; the entry."""
    entry, data = fetch_firmware(endpoint, ref, **kw)
    write_verified(data, entry["sha256"], out)
    return entry


def default_cache_dir() -> pathlib.Path:
    """``~/.cache/occam/firmware``: one file per firmware, named by its SHA-256."""
    return pathlib.Path.home() / ".cache" / "occam" / "firmware"


def cached_firmware(
    endpoint: str,
    ref: str,
    *,
    cache: str | os.PathLike[str] | None = None,
    **kw: Any,
) -> tuple[pathlib.Path, dict[str, Any] | None]:
    """A local file holding the firmware ``ref`` names, and its entry when fetched.

    A cached file is used only when ``ref`` is a SHA-256 and the file hashes
    to it - hashed again at every call, so a damaged or replaced file is
    fetched again rather than used. Anything else is fetched
    (:func:`fetch_firmware`) and written under the cache, named by its hash.
    """
    directory = pathlib.Path(cache) if cache is not None else default_cache_dir()
    if is_sha256(ref):
        hit = directory / f"{ref.strip().lower()}.fd"
        if hit.is_file() and sha256_file(hit) == ref.strip().lower():
            return hit, None
    entry, data = fetch_firmware(endpoint, ref, **kw)
    return write_verified(data, entry["sha256"], directory / f"{entry['sha256']}.fd"), entry


# ── publishing (the operator) ───────────────────────────────────────────────


def profiles_using(sha256: str, profiles_dir: str | os.PathLike[str]) -> list[str]:
    """The names of the launch profiles in ``profiles_dir`` whose ``ovmf.sha256`` is ``sha256``.

    What a publication's ``profiles`` should say, derived from the profiles
    themselves (the launch profiles' JSON files) rather than typed.
    """
    want = sha256.strip().lower()
    names = []
    for path in sorted(pathlib.Path(profiles_dir).glob("*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
            ovmf, name = doc["ovmf"]["sha256"], doc["name"]
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise FirmwareError(f"{path}: not a launch profile ({exc})") from exc
        if isinstance(ovmf, str) and ovmf.lower() == want:
            names.append(str(name))
    return sorted(set(names))


def publication(
    firmware: bytes | str | os.PathLike[str],
    *,
    name: str,
    tee_type: str,
    version: str,
    build_recipe: str,
    profiles: Iterable[str] = (),
) -> tuple[bytes, str, dict[str, Any]]:
    """``(bytes, sha256, query)`` of ``PUT /api/v1/firmware/{sha256}``, checked here first.

    The rules are the service's (``rest::firmware::parse_publish_query``);
    the service checks them again, and also that the bytes are a firmware for
    ``tee_type``, which is not re-read here.
    """
    data = bytes(firmware) if isinstance(firmware, (bytes, bytearray)) else pathlib.Path(firmware).read_bytes()
    if not 0 < len(data) <= MAX_SIZE:
        raise ValueError(f"a firmware is 1 byte to {MAX_SIZE}; this one is {len(data)}")
    if _NAME.fullmatch(name) is None:
        raise ValueError(f"name {name!r}: lowercase letters, digits, '.', '_' and '-', 64 at most")
    if tee_type not in TEE_TYPES:
        raise ValueError(f"tee_type {tee_type!r}: one of {', '.join(TEE_TYPES)}")
    texts = {"version": version.strip(), "build_recipe": build_recipe.strip()}
    for field, value in texts.items():
        if not value or len(value) > _TEXT_MAX[field] or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError(f"{field}: one line of 1 to {_TEXT_MAX[field]} characters")
    listed = sorted({p.strip() for p in profiles if p.strip()})
    bad = [p for p in listed if _PROFILE.fullmatch(p) is None]
    if bad or len(listed) > _PROFILES_MAX:
        raise ValueError(f"profiles {bad or listed}: at most {_PROFILES_MAX} launch profile names")
    query = {"name": name, "tee_type": tee_type, **texts, "profiles": ",".join(listed) or None}
    return data, sha256_hex(data), query


def check_publication(resp: Any, sha256: str) -> dict[str, Any]:
    """The service's answer to a publication, held to the firmware sent."""
    firmware = resp.get("firmware") if isinstance(resp, dict) else None
    if (
        not isinstance(firmware, dict)
        or firmware.get("sha256") != sha256
        or not isinstance(resp.get("created"), bool)
        or not isinstance(resp.get("profiles_updated"), bool)
    ):
        raise ApiError(0, f"the publication's answer does not name firmware {sha256}: {resp!r}"[:600],
                       method="PUT", path=f"/api/v1/firmware/{sha256}")
    return resp


def checked_sha256(text: str) -> str:
    """A firmware's address, lowercase: 64 hexadecimal characters, else ``ValueError``."""
    if not is_sha256(text):
        raise ValueError(f"{text!r}: a firmware is addressed by its SHA-256, 64 hexadecimal characters")
    return text.lower()


#: The keys of ``GET /api/v1/firmware/{sha256}/usage``'s answer.
USAGE_FIELDS = (
    "firmware", "status", "newest_for_tee", "measurements", "enclaves", "not_recorded_measurements",
    "not_recorded_enclaves", "not_recorded_unattributed", "unpublish",
)
#: Where a published firmware stands.
STATUSES = ("in_service", "superseded_in_use", "superseded_unused")


def check_usage(resp: Any, sha256: str) -> dict[str, Any]:
    """The service's usage answer, held to the firmware asked about."""
    path = f"/api/v1/firmware/{sha256}/usage"
    if not isinstance(resp, dict) or any(k not in resp for k in USAGE_FIELDS):
        raise ApiError(0, f"the usage answer is not the service's shape: {resp!r}"[:600], method="GET", path=path)
    firmware = resp["firmware"]
    if not isinstance(firmware, dict) or firmware.get("sha256") != sha256 or resp["status"] not in STATUSES:
        raise ApiError(0, f"the usage answer does not name firmware {sha256}: {resp!r}"[:600], method="GET",
                       path=path)
    return resp


def check_unpublication(resp: Any, sha256: str) -> dict[str, Any]:
    """The service's answer to an unpublication, held to the firmware named."""
    if not isinstance(resp, dict) or resp.get("sha256") != sha256 or resp.get("unpublished") is not True:
        raise ApiError(0, f"the unpublication's answer does not name firmware {sha256}: {resp!r}"[:600],
                       method="DELETE", path=f"/api/v1/firmware/{sha256}")
    return resp


# ── the command ─────────────────────────────────────────────────────────────


def _tls_choice(args: argparse.Namespace) -> tuple[bool, str | None]:
    """``(insecure, ca_cert)`` of the command line, refused when both are given.

    One reading for every subcommand: ``publish`` hands them to
    :class:`~occam.client.OccamClient`, the others build their context with
    :func:`_context`, so a control plane under a private CA is reached with
    ``--ca-cert`` by every subcommand.
    """
    insecure, ca_cert = bool(getattr(args, "insecure", False)), getattr(args, "ca_cert", None)
    if insecure and ca_cert:
        raise FirmwareError(_cli.INSECURE_AND_CA_CERT)
    return insecure, ca_cert


def _context(args: argparse.Namespace) -> ssl.SSLContext | None:
    """The TLS context of the public reads: ``--insecure``, ``--ca-cert``, or the default."""
    insecure, ca_cert = _tls_choice(args)
    if insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if ca_cert:
        return ssl.create_default_context(cafile=ca_cert)
    return None


def _read_env(path: str) -> dict[str, str]:
    """``KEY=value`` lines of a deployment ``.env``: parsed, never sourced."""
    env: dict[str, str] = {}
    for line in pathlib.Path(path).read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Z0-9_]+)=(.*)$", line.strip())
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return env


#: The operator's administrator a deployment makes:
#: a confidential client, ``client_credentials``, its service account holding
#: ``occam-admin``, its secret ``OCCAM_OPERATOR_CLI_SECRET`` in the
#: deployment's ``.env``. ``occam-dashboard`` no longer accepts the password
#: grant.
OPERATOR_CLIENT = "occam-operator-cli"


def _first_line(path: str, flag: str) -> str:
    lines = pathlib.Path(path).read_text(encoding="utf-8").splitlines()
    if not lines or not lines[0]:
        raise FirmwareError(f"{flag} {path} is empty")
    return lines[0]


def _administrator(args: argparse.Namespace) -> dict[str, str]:
    """The ``OccamClient`` credential of the administrator who publishes:
    ``--env-file`` (the operator's client and ``OCCAM_OPERATOR_CLI_SECRET``),
    ``--client-secret-file`` (``client_credentials`` on ``--client-id``), or
    ``--username``/``--password-file`` (the password grant on ``--client-id``,
    named explicitly: a deployment's ``occam-dashboard`` refuses it)."""
    modes = [bool(args.env_file), bool(args.client_secret_file), bool(args.username or args.password_file)]
    if sum(modes) > 1:
        raise FirmwareError("--env-file, --client-secret-file, or --username and --password-file: one of them")
    if args.env_file:
        env = _read_env(args.env_file)
        secret = env.get("OCCAM_OPERATOR_CLI_SECRET", "")
        if not secret:
            raise FirmwareError(f"no OCCAM_OPERATOR_CLI_SECRET in {args.env_file}: no administrator "
                                "(the deployment writes it: deploy again)")
        return {"client_id": args.client_id or OPERATOR_CLIENT, "client_secret": secret}
    if args.client_secret_file:
        return {"client_id": args.client_id or OPERATOR_CLIENT,
                "client_secret": _first_line(args.client_secret_file, "--client-secret-file")}
    if not (args.username and args.password_file):
        raise FirmwareError("publishing needs an administrator: --env-file (the deployment's .env), "
                            "--client-secret-file, or --username and --password-file")
    if not args.client_id:
        raise FirmwareError("the password grant needs --client-id: a deployment's occam-dashboard no longer "
                            "accepts it (use --env-file, the operator's client)")
    return {"client_id": args.client_id, "username": args.username,
            "password": _first_line(args.password_file, "--password-file")}


def _print_entry(e: dict[str, Any]) -> None:
    print(f"{e['name']}  {e['tee_type']}  {e['size']} bytes  sha256 {e['sha256']}")
    print(f"    version:  {e['version']}")
    print(f"    build:    {e['build_recipe']}")
    print(f"    profiles: {', '.join(e['profiles']) or '-'}")
    print(f"    download: {e['download_uri']}  (published {e['published_at']})")


def _cmd_list(args: argparse.Namespace) -> int:
    entries = list_firmware(args.cp, context=_context(args), allow_http=args.allow_http)
    if args.json:
        print(json.dumps(entries, indent=2))
        return 0
    if not entries:
        print(f"{args.cp} publishes no firmware")
    for e in entries:
        _print_entry(e)
    return 0


def _cmd_fetch(args: argparse.Namespace) -> int:
    entry = fetch_to_file(args.cp, args.ref, args.out, context=_context(args), allow_http=args.allow_http)
    print(f"[occam-firmware] {args.out}: {entry['name']}, {entry['size']} bytes, sha256 {entry['sha256']} "
          "- verified: the bytes hash to their address. That is integrity; rebuild per its build_recipe "
          "for provenance")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    if args.sha256 and (args.cp or args.ref):
        raise FirmwareError("--sha256, or --cp and a published name or SHA-256: one or the other")
    if args.sha256:
        want = args.sha256
    elif args.cp and args.ref:
        want = find(list_firmware(args.cp, context=_context(args), allow_http=args.allow_http), args.ref)["sha256"]
    else:
        raise FirmwareError("verify FILE --sha256 HEX, or verify FILE --cp URL <name|sha256>")
    got = verify_file(args.file, want)
    print(f"[occam-firmware] {args.file}: sha256 {got} - the published firmware")
    return 0


def _cmd_publish(args: argparse.Namespace) -> int:
    from .client import OccamClient  # here: client imports this module

    # The administrator's password goes to this URL: https, unless
    # --allow-http says it is a local test - the rule of list and fetch.
    _base(args.cp, args.allow_http)
    insecure, ca_cert = _tls_choice(args)
    if args.profiles is not None and args.profiles_from:
        raise FirmwareError("--profiles, or --profiles-from: one or the other")
    data = pathlib.Path(args.file).read_bytes()
    profiles = (profiles_using(sha256_hex(data), args.profiles_from) if args.profiles_from
                else [p for p in (args.profiles or "").split(",") if p.strip()])
    api = OccamClient(args.cp, **_administrator(args), verify_tls=not insecure, ca_cert=ca_cert)
    api.authenticate()
    resp = api.publish_firmware(data, name=args.name, tee_type=args.tee_type, version=args.version,
                                build_recipe=args.build_recipe, profiles=profiles)
    what = ("published" if resp["created"] else
            "profiles replaced" if resp["profiles_updated"] else "already published, unchanged")
    print(f"[occam-firmware] {what}:")
    _print_entry(resp["firmware"])
    return 0


def _administrator_client(args: argparse.Namespace) -> Any:
    """An authenticated :class:`~occam.client.OccamClient` as the administrator the flags name."""
    from .client import OccamClient  # here: client imports this module

    _base(args.cp, args.allow_http)
    insecure, ca_cert = _tls_choice(args)
    api = OccamClient(args.cp, **_administrator(args), verify_tls=not insecure, ca_cert=ca_cert)
    api.authenticate()
    return api


def _cmd_usage(args: argparse.Namespace) -> int:
    sha = checked_sha256(args.sha256)
    usage = _administrator_client(args).firmware_usage(sha)
    if args.json:
        print(json.dumps(usage, indent=2))
        return 0
    fw_entry = usage["firmware"]
    print(f"{fw_entry['name']}  {fw_entry['tee_type']}  sha256 {sha}: {usage['status']}")
    print(f"    measurements computed with it: {len(usage['measurements'])}, "
          f"enclaves running them: {len(usage['enclaves'])}")
    for m in usage["measurements"]:
        print(f"      tenant {m['tenant_id']}  {m['measurement']}  enclaves {m['enclaves_using']}  "
              f"policies {', '.join(m['policies'] or []) or '-'}")
    print(f"    firmware not recorded: {len(usage['not_recorded_measurements'])} measurements, "
          f"{len(usage['not_recorded_enclaves'])} enclaves, {usage['not_recorded_unattributed']} unattributed")
    verdict = usage["unpublish"]
    if verdict is not None:
        state = ("would be accepted" if verdict["allowed"] else
                 "would be accepted with --acknowledge-not-recorded" if verdict["needs_acknowledgement"] else
                 f"refused: {verdict['refusal']}")
        print(f"    unpublish: {state}")
    return 0


def _cmd_unpublish(args: argparse.Namespace) -> int:
    sha = checked_sha256(args.sha256)
    if not args.yes:
        raise FirmwareError(f"unpublishing {sha} stops serving it to every tenant and Relying Party: "
                            "say so with --yes (read `occam-firmware usage` first)")
    resp = _administrator_client(args).unpublish_firmware(sha, acknowledge_not_recorded=args.acknowledge_not_recorded)
    print(f"[occam-firmware] unpublished: {resp['name']} (sha256 {resp['sha256']}), no longer served under "
          "/.well-known/firmware")
    return 0


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-firmware", description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)

    def reach(p: argparse.ArgumentParser, cp_required: bool = True) -> None:
        if cp_required:
            _cli.cp_option(p, required=True)
        else:  # verify: --sha256 or --cp, one or the other; no default from the environment
            p.add_argument("--cp", help="the control plane, https://<domain>")
        p.add_argument("--ca-cert", help="its CA certificate, when not publicly trusted")
        p.add_argument("--insecure", action="store_true", help="skip TLS verification (labs only)")
        p.add_argument("--allow-http", action="store_true", help="an http:// control plane (a local test only)")

    ls = sub.add_parser("list", help="the firmware the control plane publishes")
    reach(ls)
    ls.add_argument("--json", action="store_true", help="print the listing as JSON")

    f = sub.add_parser("fetch", help="download one, verified by hashing, to --out")
    reach(f)
    f.add_argument("ref", help="a published name, or a SHA-256")
    f.add_argument("--out", required=True, help="the file to write, once its bytes hash to the published SHA-256")

    v = sub.add_parser("verify", help="whether a local file is a firmware (by SHA-256)")
    v.add_argument("file", help="the local firmware file to check")
    v.add_argument("ref", nargs="?", help="with --cp: a published name or SHA-256")
    v.add_argument("--sha256", help="the SHA-256 to compare with, offline")
    reach(v, cp_required=False)

    p = sub.add_parser("publish", help="OPERATOR ONLY, not for customers: PUT /api/v1/firmware/{sha256} (an administrator)")
    reach(p)
    p.add_argument("--file", required=True, help="the firmware, e.g. OVMF.fd")
    p.add_argument("--tee-type", required=True, choices=TEE_TYPES, help="the TEE the firmware is launched on")
    p.add_argument("--name", required=True, help="unique, given once: lowercase letters, digits, '.', '_', '-'")
    p.add_argument("--version", required=True, help="an edk2 revision, a package version")
    p.add_argument("--build-recipe", required=True, help="how to rebuild or obtain the same bytes")
    p.add_argument("--profiles", help="the launch profiles that use it, comma-separated")
    p.add_argument("--profiles-from", help="a directory of launch profiles: the ones "
                                           "whose ovmf.sha256 is this file's")
    p.add_argument("--env-file", help="the deployment's .env: OCCAM_OPERATOR_CLI_SECRET, the operator's "
                                      "client occam-operator-cli (client_credentials)")
    p.add_argument("--client-secret-file", help="an administrator client's secret, first line "
                                                "(client_credentials on --client-id)")
    p.add_argument("--username", help="an administrator (occam-admin), with --password-file and --client-id")
    p.add_argument("--password-file", help="its password, first line")
    p.add_argument("--client-id", help="the client: occam-operator-cli by default with --env-file or "
                                       "--client-secret-file; required for the password grant")

    def administrator(q: argparse.ArgumentParser) -> None:
        q.add_argument("--env-file", help="the deployment's .env: OCCAM_OPERATOR_CLI_SECRET")
        q.add_argument("--client-secret-file", help="an administrator client's secret, first line")
        q.add_argument("--username", help="an administrator (occam-admin), with --password-file and --client-id")
        q.add_argument("--password-file", help="its password, first line")
        q.add_argument("--client-id", help="the client: occam-operator-cli by default with --env-file or "
                                           "--client-secret-file; required for the password grant")

    u = sub.add_parser("usage", help="OPERATOR ONLY: the measurements and enclaves a firmware is used by")
    reach(u)
    u.add_argument("sha256", help="the firmware's SHA-256")
    u.add_argument("--json", action="store_true", help="print the answer as JSON")
    administrator(u)

    d = sub.add_parser("unpublish", help="OPERATOR ONLY, not for customers: DELETE /api/v1/firmware/{sha256}, "
                                         "a superseded firmware nothing uses (an administrator)")
    reach(d)
    d.add_argument("sha256", help="the firmware's SHA-256")
    d.add_argument("--yes", action="store_true", help="really unpublish it")
    d.add_argument("--acknowledge-not-recorded", action="store_true",
                   help="the rows of its TEE naming no firmware were read, and none was computed with it")
    administrator(d)
    return _cli.finish(ap, "occam-firmware")


@_cli.interruptible
def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    args, extra = parser.parse_known_args(argv)
    # `verify OVMF.fd --cp URL <name>`, the documented form: some argparse
    # releases (Python 3.12's in Ubuntu 24.04 among them) fill an optional
    # positional with nothing when an option comes between it and the one
    # before, and hand the name back as unrecognized. It is the ref.
    if args.command == "verify" and args.ref is None and len(extra) == 1 and not extra[0].startswith("-"):
        args.ref, extra = extra[0], []
    if extra:
        parser.error("unrecognized arguments: " + " ".join(extra))
    _cli.say_env_defaults(args)
    if not (args.insecure and args.ca_cert):  # refused below, by _tls_choice
        _cli.warn_insecure(args)
    commands = {"list": _cmd_list, "fetch": _cmd_fetch, "verify": _cmd_verify, "publish": _cmd_publish,
                "usage": _cmd_usage, "unpublish": _cmd_unpublish}
    try:
        return commands[args.command](args)
    except ApiError as e:
        print(f"[occam-firmware] STOPPED: {e.method} {e.path} answered {e.status}: {str(e.message)[:600]}",
              file=sys.stderr)
        return 1
    except (OccamError, ValueError, OSError) as e:
        print(f"[occam-firmware] STOPPED: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    # `python -m occam.firmware` (the operator's firmware publication)
    # executes this file as __main__, beside the occam.firmware the
    # client imports: run that one, so a single copy of the module is in use.
    from occam.firmware import main as _main

    sys.exit(_main())
