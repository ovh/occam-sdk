"""``occam-doctor``: is this machine set up to drive its oCCAM tenant? Read-only.

::

    occam-doctor --cp https://<domain> --client-id occam-<customer> --client-secret-file client_secret
                 [--key tenant.pem --key-password-file tenant.pass] [--tenant UUID] [--json]

Ordered checks, each ``PASS``, ``WARN``, ``FAIL`` or ``SKIP`` with a one-line
detail and, on a WARN or a FAIL, what to do. A check that needs an earlier one
that failed is ``SKIP``, naming it:

1. ``configuration``: the endpoint, the client id, where the secret comes from;
2. ``token``: a token is obtained (a refusal says its cause:
   :class:`occam.AuthError`'s ``cause`` and ``remedy``);
3. ``tenant``: the tenant the token carries (its ``tenant_id`` claim, read
   here and not verified: the service verifies it);
4. ``service``: the service answers its discovery document, and its version;
5. ``signing_key``: the tenant's signing key is registered;
6. ``local_key``: with ``--key``, your key file signs and is the registered
   key (without the registered key's private half, the tenant can sign no new
   whitelist, policy set or enrolment credential);
7. ``whitelist``: the signed whitelist is present and its signature matches
   the current set;
8. ``policy_set``: the signed policy set is present, signed by the same key,
   and matches the policies as stored;
9. ``enrolment``: whether the tenant requires an enrolment credential, and
   whether it has an active one; ``WARN`` when an active credential expires
   within :data:`CREDENTIAL_WARN_DAYS` days (a node that boots or reboots
   after its credential's expiry is refused, ``OCCAM_ERR_018``, exit 79).

Only ``GET`` requests are sent, and the token request: nothing is written.
Exit status 0 when no check FAILed (a WARN does not fail), 1 otherwise;
``--json`` prints the checks as a JSON list.

What it does **not** prove: the whitelist's and the policy set's signature
checks are the service's own reading (``signature_matches_current_set``): the
signatures themselves are not served, so they cannot be verified here. A
Relying Party verifies a result's ``policy`` claim against the signer it pins
(:func:`occam.verify.require_signed_policy`).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import sys
import uuid
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from . import _cli
from .errors import ApiError, AuthError, OccamError

__all__ = ["CHECKS", "CREDENTIAL_WARN_DAYS", "SetupCheck", "check_setup", "main"]

#: The checks, in the order they run.
CHECKS = ("configuration", "token", "tenant", "service", "signing_key", "local_key", "whitelist", "policy_set",
          "enrolment")

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"

#: An active enrolment credential expiring within this many days is a WARN:
#: the service's hardening report counts the credentials expiring within
#: fourteen days too.
CREDENTIAL_WARN_DAYS = 14


@dataclass(frozen=True)
class SetupCheck:
    """One check: ``name`` (one of :data:`CHECKS`), ``status`` (``PASS``,
    ``WARN``, ``FAIL`` or ``SKIP``), ``detail`` (one line), ``remedy`` (what
    to do, on a WARN or a FAIL; empty otherwise) and ``code`` (the stable code of the failure when
    there is one: an :class:`occam.AuthError` ``cause`` or an ``OCCAM_ERR_*``)."""

    name: str
    status: str
    detail: str
    remedy: str = ""
    code: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _api_failure(name: str, what: str, exc: OccamError) -> SetupCheck:
    """A failed read as a FAIL, with what the error says to do: an
    :class:`occam.AuthError`'s cause and remedy (an unreachable server among
    them), an ``OCCAM_ERR_*`` code's explanation and remedy."""
    # An ApiError's text already names its method and path.
    detail = str(exc) if isinstance(exc, ApiError) and exc.method else f"{what}: {exc}"
    if isinstance(exc, AuthError) and getattr(exc, "cause", None):
        return SetupCheck(name, FAIL, detail, exc.remedy or "", exc.cause)
    if isinstance(exc, ApiError):
        remedy = exc.remedy or ""
        if exc.explanation:
            remedy = f"{exc.explanation} {remedy}".strip()
        return SetupCheck(name, FAIL, detail, remedy, exc.error_code)
    return SetupCheck(name, FAIL, detail)


def _claims(token: str) -> dict[str, Any] | None:
    """The payload of a JWT, read without verification (the service verifies
    it); ``None`` when the token is not a JWT."""
    parts = token.split(".")
    if len(parts) != 3:
        return None
    try:
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        out = json.loads(raw)
    except ValueError:
        return None
    return out if isinstance(out, dict) else None


def _expiry(value: object) -> datetime | None:
    """A credential's ``expires_at`` (RFC 3339, as the service writes it),
    ``None`` when it is not one."""
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo is not None else when.replace(tzinfo=timezone.utc)


def _is_uuid(value: object) -> bool:
    try:
        uuid.UUID(str(value))
    except ValueError:
        return False
    return True


def check_setup(
    client: Any,
    *,
    tenant_id: str | None = None,
    key_file: str | os.PathLike[str] | None = None,
    key_password: bytes | str | None = None,
    secret_source: str | None = None,
) -> list[SetupCheck]:
    """The checks of this module, for ``client`` (an :class:`occam.OccamClient`).

    :param tenant_id: the tenant to diagnose, for an administrator's token
        (which carries no tenant); a tenant's token is diagnosed for its own
        tenant, and a different ``tenant_id`` is a FAIL.
    :param key_file: your tenant signing key file, to check you hold the
        registered key; ``local_key`` is SKIP without it.
    :param key_password: its password, for an encrypted key.
    :param secret_source: where the client secret came from, said in the
        ``configuration`` line (a file name, an environment variable).
    """
    from . import tenant_signing as ts

    out: list[SetupCheck] = []

    def add(name: str, status: str, detail: str, remedy: str = "", code: str | None = None) -> SetupCheck:
        c = SetupCheck(name, status, detail, remedy, code)
        out.append(c)
        return c

    def skip_rest(names: tuple[str, ...], why: str) -> None:
        for n in names:
            add(n, SKIP, why)

    # 1. configuration
    static = bool(getattr(client, "_static_token", ""))
    user = getattr(client, "_user", None)
    if static:
        cred = "a token given as is (never renewed)"
        ok = True
    elif user:
        cred = f"the password grant for user {user[0]!r}"
        ok = True
    elif client.client_secret:
        cred = "client secret from " + (secret_source or "the caller")
        ok = bool(client.client_id)
    else:
        cred = "no client secret"
        ok = False
    detail = f"endpoint {client.endpoint}, client id {client.client_id or '(none)'}, {cred}"
    if not ok:
        add("configuration", FAIL, detail,
            "Give the client id your operator gave you (occam-<customer>) and its secret, in a file "
            "(--client-secret-file) or in OCCAM_CLIENT_SECRET.", "no_secret" if client.client_id else "no_client_id")
        skip_rest(("token", "tenant"), "skipped: the configuration check failed")
        token = None
    else:
        add("configuration", PASS, detail)
        # 2. token
        try:
            token = client._bearer()  # noqa: SLF001 - the doctor is part of the client's package
        except AuthError as exc:
            add("token", FAIL, str(exc), exc.remedy or "", getattr(exc, "cause", None))
            token = None
        else:
            add("token", PASS, "a token was given as is (not checked until a call)" if static else
                f"obtained from {client.token_url}")

    # 3. tenant. `tenant` is the tenant diagnosed (None when not known
    # here); `scope` what the calls name: None for a tenant's own token, which
    # the service confines to its tenant, the tenant for an administrator's.
    tenant: str | None = None
    scope: str | None = None
    usable = False  # whether the tenant's state can be read
    if token is not None:
        claims = _claims(token)
        if claims is None:
            add("tenant", SKIP, "the token is not a JWT: its tenant cannot be read here")
            tenant, scope, usable = tenant_id, tenant_id, True
        else:
            roles = claims.get("realm_access", {}).get("roles", []) if isinstance(claims.get("realm_access"),
                                                                                   dict) else []
            admin = isinstance(roles, list) and "occam-admin" in roles
            claim = claims.get("tenant_id")
            who = claims.get("azp") or claims.get("client_id") or claims.get("sub")
            if _is_uuid(claim):
                if tenant_id and str(tenant_id) != str(claim):
                    add("tenant", FAIL, f"the token is bound to tenant {claim}, not {tenant_id}",
                        "A tenant's client acts on its own tenant only: drop --tenant, or use that tenant's "
                        "client.")
                else:
                    tenant, usable = str(claim), True
                    add("tenant", PASS, f"tenant {tenant} (client {who})" + (", administrator" if admin else ""))
            elif admin:
                if tenant_id:
                    tenant, scope, usable = str(tenant_id), str(tenant_id), True
                    add("tenant", PASS, f"administrator (client {who}), diagnosing tenant {tenant}")
                else:
                    add("tenant", SKIP, f"administrator (client {who}): the token names no tenant; "
                                        "pass --tenant to diagnose one")
            else:
                add("tenant", FAIL, f"the token (client {who}) carries no tenant_id claim: the service refuses "
                                    "every call with it",
                    "Ask the operator to bind this client to your tenant (its tenant_id claim); a client made by "
                    "the onboarding carries it.", "no_tenant_claim")
    elif not any(c.name == "tenant" for c in out):
        add("tenant", SKIP, "skipped: no token")

    # 4. service (public: needs the endpoint only)
    try:
        disco = client._call_public("GET", "/.well-known/attestation-service")  # noqa: SLF001
    except OccamError as exc:
        c = _api_failure("service", "GET /.well-known/attestation-service", exc)
        out.append(c if c.remedy else replace(c, remedy="Check the endpoint (https://<domain>, without /api)."))
    else:
        if isinstance(disco, dict):
            add("service", PASS, f"{disco.get('name', 'the service')} {disco.get('version', '(no version)')}, "
                                 f"region {disco.get('region')}, issuer {disco.get('issuer')}, "
                                 f"result signer {disco.get('result_signer')}")
        else:
            add("service", FAIL, "the discovery document is not a JSON object",
                "Check the endpoint: something other than the oCCAM service answered.")

    # 5 to 9: the tenant's state
    later = ("signing_key", "local_key", "whitelist", "policy_set", "enrolment")
    if token is None:
        skip_rest(later, "skipped: no token")
        return out
    if not usable:
        skip_rest(later, "skipped: no tenant to diagnose (see the tenant check)")
        return out
    try:
        wl = client.get_whitelist_signature(scope)
    except OccamError as exc:
        out.append(_api_failure("signing_key", "GET /api/v1/whitelist/signature", exc))
        skip_rest(("local_key", "whitelist"), "skipped: the tenant's key state could not be read")
        wl = None
    held = ""
    if wl is not None:
        held = str(wl.get("public_key") or "").lower()
        if held:
            add("signing_key", PASS, f"registered, key epoch {wl.get('key_epoch')}, signer "
                                     f"{ts.signer_thumbprint(held)}")
        else:
            add("signing_key", FAIL, "no signing key registered: nothing your tenant approves is signed",
                "Create the key on your machine (occam-keys genkey) and back it up, then register it with "
                "enable_signed_policies(..., key_file=...) or OccamClient.register_whitelist_key_from_private.",
                "no_signing_key")
        # 6. local key
        if key_file is None:
            add("local_key", SKIP, "no --key given: pass your key file to check you hold the registered key")
        else:
            out.append(_local_key(ts, key_file, key_password, held))
        # 7. whitelist
        if not held:
            add("whitelist", SKIP, "skipped: no signing key registered")
        else:
            epoch, count = int(wl.get("set_epoch") or 0), wl.get("measurement_count")
            required = "required at enrolment" if wl.get("require_signed_whitelist") else "not required at enrolment"
            if wl.get("signature_matches_current_set"):
                add("whitelist", PASS, f"signed at epoch {epoch}, {count} measurement(s), the signature matches the "
                                       f"current set ({required}; the service's verification)")
            elif epoch == 0 and not count:
                add("whitelist", SKIP, f"no measurement registered yet, nothing to sign ({required})")
            elif epoch == 0:
                add("whitelist", FAIL, f"{count} measurement(s) and no signature ({required})",
                    "Sign the whitelist with your tenant key (tenant_signing.sign_whitelist, then "
                    "submit_whitelist_signature_confirmed).", "whitelist_not_signed")
            else:
                add("whitelist", FAIL, f"the signature at epoch {epoch} does not match the current set of "
                                       f"{count} measurement(s) ({required}); while it is required, every "
                                       "enrolment of the tenant is refused",
                    "Sign the current set again at a higher epoch with your tenant key; if you did not change "
                    "the whitelist, ask the operator who did (an older signed set put back also reads so).",
                    "whitelist_signature_stale")
    # 8. policy set
    try:
        ps = client.get_policy_signature(scope)
    except OccamError as exc:
        out.append(_api_failure("policy_set", "GET /api/v1/policies/signature", exc))
    else:
        signer = ps.get("signer")
        n = len(ps.get("policies") or [])
        if not signer:
            add("policy_set", SKIP, f"no signing key: {n} policy(ies), decided unsigned")
        elif held and signer != ts.signer_thumbprint(held):
            add("policy_set", FAIL, f"the policy set names signer {signer}, the registered key is "
                                    f"{ts.signer_thumbprint(held)}",
                "Give the operator the time and both values: the service should name one key.", "signer_mismatch")
        elif ps.get("signature_matches_current_set"):
            add("policy_set", PASS, f"{n} policy(ies) signed at epoch {ps.get('set_epoch')} by {signer}, the "
                                    "signature matches the stored policies (the service's verification)")
        else:
            add("policy_set", FAIL, f"the signature at epoch {ps.get('set_epoch')} does not match the {n} stored "
                                    "policy(ies): every attestation of the tenant is refused",
                "Sign the policy set again with your tenant key (examples/resign_policies.py, or "
                "tenant_signing.sign_policy_set then submit_policy_signature_confirmed).", "policy_set_not_signed")
    # 9. enrolment credentials
    if not tenant:
        add("enrolment", SKIP, "skipped: the tenant id is not known here (the token is not a JWT)")
        return out
    try:
        pol = client.get_enrolment_policy(tenant)
    except OccamError as exc:
        out.append(_api_failure("enrolment", f"GET /api/v1/tenants/{tenant}/enrolment-policy", exc))
        return out
    required = bool(pol.get("effective_required"))
    try:
        rows = client.list_enrolment_credentials(scope)
    except OccamError as exc:
        out.append(_api_failure("enrolment", "GET /api/v1/enrolment-credentials", exc))
        return out
    live = [r for r in rows if r.get("status") == "active"]
    active = len(live)
    detail = (f"a credential is {'required' if required else 'not required'} to enrol "
              f"(setting {pol.get('enrolment_credential_required')}, cutover {pol.get('cutover')}); "
              f"{active} active credential(s)")
    now = datetime.now(timezone.utc)
    horizon = now + timedelta(days=CREDENTIAL_WARN_DAYS)
    soon = []
    for r in live:
        when = _expiry(r.get("expires_at"))
        if when is not None and when <= horizon:
            label = f" ({r.get('label')})" if r.get("label") else ""
            soon.append(f"{r.get('id')}{label} expires {when.strftime('%Y-%m-%dT%H:%M:%SZ')}")
    if required and not active:
        add("enrolment", FAIL, detail + ": no node can enrol",
            "Issue one for your measurement (occam-credential issue) and give it to the node.", "no_credential")
    elif soon:
        add("enrolment", WARN, f"{detail}; {len(soon)} expire(s) within {CREDENTIAL_WARN_DAYS} days: "
                               + "; ".join(soon),
            "A node that boots or reboots after its credential's expiry is refused (OCCAM_ERR_018, exit 79) and "
            "does not come up. Renew it before then: occam-credential renew --credential FILE --expires 30d "
            "--keep-previous (same scope, no rebuild), replace the file the host attaches to the VM (the "
            "credentials disk, or the instance's user data), then occam-credential revoke the previous one.",
            "credential_expiring")
    else:
        add("enrolment", PASS, detail)
    return out


def _local_key(ts: Any, key_file: str | os.PathLike[str], password: bytes | str | None, held: str) -> SetupCheck:
    pw = password.encode() if isinstance(password, str) else password
    try:
        key = ts.load_key_file(key_file, pw)
        public = ts.prove_possession(key)
    except (OSError, TypeError, ValueError) as exc:
        return SetupCheck("local_key", FAIL, f"{os.fspath(key_file)}: cannot load or sign with it ({exc})",
                          "Check the file and its password (--key-password-file); this key file is the only way "
                          "to sign for your tenant.", "key_unusable")
    mine = ts.signer_thumbprint(key)
    if not held:
        return SetupCheck("local_key", PASS, f"{os.fspath(key_file)} signs (signer {mine}); no key is registered "
                                             "yet")
    if public == held:
        return SetupCheck("local_key", PASS, f"{os.fspath(key_file)} signs and is the registered key ({mine})")
    return SetupCheck(
        "local_key", FAIL,
        f"{os.fspath(key_file)} (signer {mine}) is not the registered key ({ts.signer_thumbprint(held)})",
        f"Find the key file whose signer is {ts.signer_thumbprint(held)}. If it is lost, the tenant can sign no "
        "new whitelist, policy set or enrolment credential, and nobody can reset or replace the key, the "
        "operator included: the recovery is a new tenant, which your operator creates.",
        "key_not_registered_one")


# ── the command ──────────────────────────────────────────────────────────


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="occam-doctor")
    _cli.cp_option(ap)
    _cli.client_id_option(ap, "the OAuth client your operator gave you (occam-<customer>)")
    ap.add_argument("--client-secret-file",
                    help="a file holding that client's secret, first line (else OCCAM_CLIENT_SECRET)")
    ap.add_argument("--tenant", "--tenant-id", dest="tenant",
                    help="the tenant to diagnose, for an administrator's client only")
    ap.add_argument("--key", help="your tenant signing key file (tenant.pem), to check you hold the registered key")
    ap.add_argument("--key-password-file", help="a file holding the password of an encrypted --key")
    ap.add_argument("--ca-cert", help="the control plane's CA certificate (PEM), when it is not publicly trusted")
    ap.add_argument("--insecure", action="store_true", help="do not verify TLS (testing only)")
    ap.add_argument("--timeout", type=float, default=30.0, help="seconds per request (default 30)")
    ap.add_argument("--json", action="store_true", help="print the checks as a JSON list")
    return _cli.finish(ap, "occam-doctor", description=(
        "A read-only diagnosis of your oCCAM setup: configuration, token, tenant, service, signing key, signed "
        "whitelist and policy set, enrolment credentials. Exit 0 when no check fails, 1 otherwise."))


def _print(checks: list[SetupCheck]) -> None:
    width = max(len(n) for n in CHECKS)
    for c in checks:
        print(f"{c.status:4}  {c.name:<{width}}  {c.detail}")
        if c.status in (FAIL, WARN) and c.remedy:
            print(f"      {'':<{width}}  what to do: {c.remedy}")
    fails = sum(c.status == FAIL for c in checks)
    print(f"{sum(c.status == PASS for c in checks)} PASS, {fails} FAIL, {sum(c.status == SKIP for c in checks)} SKIP, "
          f"{sum(c.status == WARN for c in checks)} WARN")


@_cli.interruptible
def main(argv: list[str] | None = None) -> int:
    a = _parser().parse_args(argv)
    if a.insecure and a.ca_cert:
        # A usage refusal, before any check runs and before the warning.
        _parser().error(_cli.INSECURE_AND_CA_CERT)
    _cli.say_env_defaults(a)
    _cli.warn_insecure(a)
    from .client import OccamClient

    secret: str | None = None
    source: str | None = None
    try:
        if a.client_secret_file:
            lines = Path(a.client_secret_file).read_text(encoding="utf-8").splitlines()
            secret = lines[0].strip() if lines else ""
            source = a.client_secret_file
        elif os.environ.get("OCCAM_CLIENT_SECRET"):
            source = "OCCAM_CLIENT_SECRET"
        password = (Path(a.key_password_file).read_text(encoding="utf-8").strip().encode()
                    if a.key_password_file else None)
    except OSError as exc:
        checks = [SetupCheck("configuration", FAIL, f"cannot read a file: {exc}", "Check the path and its rights.")]
        return _report(checks, a.json)
    if not a.cp:
        checks = [SetupCheck("configuration", FAIL, "no endpoint", "Pass --cp https://<domain>, the address your "
                                                                  "operator gave you.", "no_endpoint")]
        return _report(checks, a.json)
    try:
        client = OccamClient(a.cp, client_id=a.client_id or "(none)", client_secret=secret,
                             verify_tls=not a.insecure, ca_cert=a.ca_cert, timeout=a.timeout)
    except (ValueError, OSError) as exc:
        checks = [SetupCheck("configuration", FAIL, f"endpoint {a.cp}: {exc}",
                             "Give an https address (https://<domain>), and with --ca-cert a readable PEM file.",
                             "bad_configuration")]
        return _report(checks, a.json)
    if not a.client_id:
        client.client_id = ""
    return _report(check_setup(client, tenant_id=a.tenant, key_file=a.key, key_password=password,
                               secret_source=source), a.json)


def _report(checks: list[SetupCheck], as_json: bool) -> int:
    if as_json:
        print(json.dumps([c.to_dict() for c in checks], indent=2))
    else:
        _print(checks)
    return 1 if any(c.status == FAIL for c in checks) else 0


if __name__ == "__main__":
    sys.exit(main())
