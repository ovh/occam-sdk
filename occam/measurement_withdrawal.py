"""Withdraw an image's measurement from a tenant: policies first, then the
whitelist.

The one implementation of the withdrawal. ``examples/withdraw_measurement.py``
is a command line over :func:`withdraw_measurement`, with its arguments, its
texts and its exit codes (0, 1, 3); scripts that run it read its texts and
retry only on :data:`LIVE_ENCLAVES_TEXT`. ``set_unsigned`` and
``whitelist_unexpected`` exit 1 and are not retried. ``occam-k8s upgrade``
(:mod:`occam.k8s_upgrade`) calls it as a library once every node of the
replaced image is gone. The example holds no request of its own.

THE STEPS, AND WHY IN THIS ORDER

0. **Check.** ``list_measurements`` carries ``enclaves_using``: enclaves, not
   revoked, whose last attestation passed with the value, and
   ``stale_enclaves``: those of them that stopped sending heartbeats. A live
   one stops here - withdrawing the value would refuse it at its next
   renewal. The value must also not be the only measurement of a policy: a
   policy's whitelist may not be empty (the API refuses it) - unless
   ``retire_emptied`` is given, and then that policy is RETIRED instead
   (below).

   A stale enclave stops here too, unless ``revoke_stale`` is given. It is a
   node switched off, whose next boot needs this measurement, or a node
   superseded by a rebuild - a new image is a new measurement, so a new node
   id and a new enclave, and the old one stays ``stale`` for ever. The
   service cannot tell the two apart; you can. With ``revoke_stale``, each
   listed enclave still ``stale`` is revoked (``admin_revoked``, audited) once
   every other check has passed, and the count is read again before anything
   is withdrawn.
1. **Policies.** The value is removed from every policy of ``policies`` that
   lists it, the policies are updated, and the set is re-signed at the next
   epoch. Between the update and the signature every attestation of the
   tenant is refused: the stored set matches no signature. Keep it short.

   A policy of which the value is the ONLY measurement cannot be emptied, nor
   deleted once anything references it. With ``retire_emptied``
   it is retired instead (``POST /policies/{id}/retire``,
   audited, one-way): it keeps its row, its history and the value, admits,
   decides and releases nothing from then on, and is written back to
   ``policies`` with ``"retired": true``, which the re-signed set covers. Its
   secrets are no longer releasable. Opt-in, because a retirement cannot be
   undone: a new policy, under another name, is what admits a value again. A
   policy already retired is left as it is: it is frozen (the API refuses its
   ``PUT``) and decides nothing, whatever it lists.

   A secret stored under a policy to retire becomes unreleasable for good. So
   ``retire_emptied`` alone refuses - before anything changes, reason
   ``secrets_held``, exit code 3, the ``retire_policy.py`` command in the
   message - when such a policy holds a secret, unless every one of them is
   named in ``abandon_secrets``, so that no automated run retires a policy
   holding a secret with no question asked.
2. **Whitelist.** The row is removed (``remove_measurement``), and, if the
   tenant signs its whitelist (gate 2), the remaining rows are re-signed at
   the next epoch. Between the removal and the signature every ENROLMENT of
   the tenant is refused (``OCCAM_ERR_007``). Only the rows read at step 0,
   less the value, are signed: a row written by somebody else during the run
   (exactly what gate 2 guards against) refuses the signature
   (``whitelist_unexpected``), enrolments then refused
   until the tenant signs its whitelist itself. Under a whitelist the tenant
   has not signed at step 0 (``signature_matches_current_set`` false) its
   rows are vouched for by nobody, so the run refuses at step 0, before
   anything changes (``whitelist_unexpected``, every unvouched row named in
   full), unless every row left after the withdrawal is one of
   ``allowed_rows``: the rows a caller read as vouched for earlier
   (``occam-k8s upgrade``: at its start) or names itself
   (``examples/withdraw_measurement.py --vouch-row``). A caller passing no
   ``allowed_rows`` has no row of an unsigned whitelist signed: otherwise an
   operator's row written with ``acknowledge_unsigned`` before the run would be
   signed with the rest. Each row signed is logged in full.

A RUN THAT STOPPED BETWEEN A WRITE AND ITS SIGNATURE

Each step writes, then signs. A run stopped in between (killed, or the
signature refused ``503 OCCAM_ERR_016`` while audit-svc is down) leaves a set
the tenant has not signed: every attestation (the policy set) or every
enrolment (the whitelist) of the tenant refused. A retirement is written to
``policies`` at once, so the next run sees the policy retired and has nothing
to touch: it would skip the signature. So step 0 also reads the policy set's
``signature_matches_current_set``: when it is
``false`` and the service stores exactly the digests of ``policies`` (what an
interrupted run of this procedure leaves), the set is re-signed at the next
epoch in step 1 even with nothing to touch; when the stored digests are not
the file's and nothing is left to touch, the run refuses before anything
changes (``set_unsigned``): somebody else changed a policy, and signing what
the file says would not be signing what is stored. A set put back below its
floor also reads ``false``; its re-signature is then refused by the service
(400, naming the epoch to sign at), never taken as done.

:func:`reseal` is the same check alone, for a caller that finds the value
already gone (``occam-k8s upgrade`` resuming after the removal): it re-signs
the policy set on the same condition, and the whitelist when the tenant signs
one and its signature no longer matches the rows, only when every row it holds
is one of the rows the caller read before the withdrawal (``allowed_rows``,
required): an unsigned whitelist's rows are vouched for by nobody, and the
withdrawal did not run in this call.

SEVERAL VALUES AT ONCE

:func:`withdraw_measurements` runs the same steps over several values: each checked at step 0,
then the policies listing any of them updated or retired and the set signed
ONCE, then every row removed and the whitelist signed ONCE, over the rows read
at step 0 less the values. ``examples/withdraw_measurement.py --unused``
chooses the values (every row no enclave uses) and calls it.
:func:`withdraw_measurement` is that function with one value, its texts
unchanged.

``policies`` is read as a JSON list or ``{"policies": [...]}``, and written
back in the shape it was read in. The client's own errors (:class:`ApiError`
and the rest of :class:`OccamError`) are not wrapped: a caller tells a refusal
of this procedure (:class:`WithdrawRefused`) from a failure of the service.
Each signature goes through the client's ``submit_*_signature_confirmed``: a
lost answer or a 502, 503 or 504 is read back and the same signature sent
again at the same epoch when nothing was stored, as many times as the client's
``retries``; when that cannot be confirmed,
:class:`occam.errors.SignatureNotConfirmed` says what is left unsigned, and
running the same withdrawal again finishes it (above). A whitelist row
already gone when removed (a DELETE the client sent again after a transient
failure whose first one landed) counts as removed.
"""

from __future__ import annotations

import json
import os
import pathlib
import re
from collections.abc import Callable, Collection, Iterable, Sequence
from dataclasses import dataclass, field
from typing import Any

from . import tenant_signing as ts
from ._files import write_text_atomic
from .errors import NotFound, OccamError

__all__ = ["LIVE_ENCLAVES_TEXT", "REASONS", "WithdrawRefused", "WithdrawResult", "normalise_measurement",
           "reseal", "withdraw_measurement", "withdraw_measurements"]

#: The sentence of the live-enclave refusal that scripts match
#: (``*"live enclave(s) last attested with"*``) to retry the withdrawal while
#: an old node still heartbeats.
LIVE_ENCLAVES_TEXT = "live enclave(s) last attested with"

#: What finishes a withdrawal whose signature could not be confirmed (said by
#: :class:`occam.errors.SignatureNotConfirmed`): the same withdrawal run again
#: signs what this one left unsigned, as step 0 reads it.
RUN_AGAIN = ("run the same withdrawal again: it changes nothing twice and signs again what this run left "
             "unsigned")

#: Every refusal's reason, a closed set.
REASONS = ("bad_measurement", "not_signer", "not_listed", "no_usage", "stale_unknown", "live_enclaves",
           "stale_enclaves", "only_measurement", "policy_missing", "secrets_held", "came_back",
           "usage_after_revoke", "digests_differ", "whitelist_mismatch", "set_unsigned",
           "whitelist_unexpected")

#: The exit code ``examples/withdraw_measurement.py`` gives each refusal: 3
#: for a retirement that would abandon a secret nobody named, 1 for the rest.
EXIT_SECRETS_HELD = 3


class WithdrawRefused(OccamError):
    """A refusal of the withdrawal, with its ``reason`` (one of
    :data:`REASONS`) and the ``exit_code`` the example exits with."""

    def __init__(self, message: str, *, reason: str, exit_code: int = 1) -> None:
        if reason not in REASONS:
            raise ValueError(f"reason {reason!r}: one of {', '.join(REASONS)}")
        super().__init__(message)
        self.reason = reason
        self.exit_code = exit_code


@dataclass
class WithdrawResult:
    """What was done: the value, the stale enclaves revoked, the policies
    retired and updated, and the epochs signed (``None``: not re-signed)."""

    measurement: str
    revoked_stale: list[str] = field(default_factory=list)
    retired: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    policy_set_epoch: int | None = None
    whitelist_epoch: int | None = None
    #: Every value withdrawn (:func:`withdraw_measurements`); not compared, so
    #: a result of one value equals one built without it.
    measurements: list[str] = field(default_factory=list, compare=False)


def say(msg: str) -> None:
    """The default log: ``[withdraw] <msg>`` on stdout, as the example prints."""
    print(f"[withdraw] {msg}", flush=True)


def normalise_measurement(measurement: str) -> str:
    """The value as the whitelist lists it, lower case: 64 or 96 hex
    characters, else :class:`WithdrawRefused` (``bad_measurement``)."""
    m = measurement.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{96}", m):
        raise WithdrawRefused(f"--measurement must be 64 or 96 hex characters, the whole value the whitelist "
                              f"lists; got {len(m)}", reason="bad_measurement")
    return m


def _defs(doc: Any) -> list[dict[str, Any]]:
    return doc if isinstance(doc, list) else doc["policies"]


def _set_left_unsigned(state: dict[str, Any], defs: list[dict[str, Any]], policies: Any, *,
                       touching: bool) -> bool:
    """Whether the policy set must be signed although nothing is touched: its
    signature no longer matches the stored policies (an interrupted run).
    With nothing to touch, the stored digests must then be the file's, else
    :class:`WithdrawRefused` (``set_unsigned``)."""
    if state.get("signature_matches_current_set") is not False:
        return False
    if touching:
        return True     # signed after the writes, held to the stored digests there
    stored = {p["name"]: p["digest"] for p in state.get("policies") or []}
    if stored != ts.policy_digests(defs):
        raise WithdrawRefused(f"the tenant's policy set is not signed (signature_matches_current_set is false) and "
                              f"the service stores policies whose digests differ from {policies}: {stored}. Not "
                              "signing what the file does not describe; every attestation of the tenant stays "
                              "refused until a matching set is signed", reason="set_unsigned")
    return True


def _unvouched_text(foreign: Sequence[str], *, given: bool) -> str:
    """The step-0 refusal of an unsigned whitelist's rows
    (``whitelist_unexpected``), every row named in full so that the tenant
    can check each."""
    why = ("not read as vouched for before" if given
           else "that nobody vouches for: the signature in force does not cover the rows held, and no row set was "
                "given (allowed_rows, --vouch-row)")
    return (f"the tenant's whitelist is not signed now (signature_matches_current_set is false) and holds "
            f"{len(foreign)} row(s) {why}: {', '.join(foreign)}. Nothing was changed: not signing them with the "
            "tenant's key. Check every row, then sign the whitelist yourself (occam.tenant_signing.sign_whitelist "
            "over every row you approve) and run again, or name each row you vouch for "
            "(--vouch-row HEX)")


def _rows(client: Any, t: str | None) -> set[str]:
    return {str(x.get("mrenclave", "")).lower() for x in client.list_measurements(t)}


def _sign_whitelist(client: Any, key: Any, tenant: str, t: str | None, wl: dict[str, Any],
                    log: Callable[[str], None], *, permitted: Collection[str]) -> int:
    """The tenant's whitelist re-signed over the rows the service holds, at
    the epoch after ``wl``'s (its signature state as read); returns it. Every
    row held must be one of ``permitted`` (the rows the caller vouches for),
    else :class:`WithdrawRefused` (``whitelist_unexpected``) and nothing is
    signed: a row somebody wrote meanwhile is never signed with the tenant's
    key (gate 2)."""
    held_rows = sorted(_rows(client, t))
    foreign = sorted(set(held_rows) - set(permitted))
    if foreign:
        raise WithdrawRefused(f"the tenant's whitelist holds {len(foreign)} row(s) this run did not read as vouched "
                              f"for: {', '.join(f[:16] + '...' for f in foreign)}. Not signing them: enrolments stay "
                              "refused until the tenant signs its whitelist itself (occam.tenant_signing."
                              "sign_whitelist), after "
                              "checking every row", reason="whitelist_unexpected")
    epoch = int(wl["set_epoch"]) + 1
    out = client.submit_whitelist_signature_confirmed(epoch, ts.sign_whitelist(key, tenant, epoch, held_rows),
                                                      tenant_id=t, remedy=RUN_AGAIN, log=log)
    log(f"whitelist re-signed at epoch {epoch}: {out.get('measurement_count')} measurement(s)")
    for row in held_rows:
        log(f"  signed {row}")
    return epoch


def reseal(
    client: Any,
    key: Any,
    policies: str | os.PathLike[str],
    *,
    allowed_rows: Collection[str],
    tenant_id: str | None = None,
    log: Callable[[str], None] = say,
) -> WithdrawResult:
    """Sign again what an interrupted withdrawal left unsigned, and nothing
    else: the policy set when its signature no longer matches the stored
    policies and those are exactly ``policies``' (``set_unsigned`` otherwise),
    the whitelist when the tenant signs one and its signature no longer
    matches the rows (``whitelist_mismatch`` if it still does not after),
    only when every row it holds is one of ``allowed_rows``, the rows the
    caller read as vouched for before the withdrawal, less the value
    withdrawn (``whitelist_unexpected`` otherwise: the rows of an unsigned
    whitelist are vouched for by nobody, and one written meanwhile is never
    signed). Changes no policy and no row. ``measurement`` of the result is
    empty."""
    path = pathlib.Path(policies)
    me = ts.signer_thumbprint(key)
    t = tenant_id
    result = WithdrawResult(measurement="")
    state = client.get_policy_signature(t)
    if state.get("signer") != me:
        raise WithdrawRefused(f"the tenant's key is {state.get('signer')}, yours is {me}: not signing",
                              reason="not_signer")
    tenant = state["tenant_id"]
    defs = _defs(json.loads(path.read_text(encoding="utf-8")))
    if _set_left_unsigned(state, defs, policies, touching=False):
        epoch = int(state["set_epoch"]) + 1
        client.submit_policy_signature_confirmed(epoch, ts.sign_policy_set(key, tenant, epoch, defs), tenant_id=t,
                                                 remedy=RUN_AGAIN, log=log)
        result.policy_set_epoch = epoch
        log(f"the policy set was left unsigned by an interrupted run: re-signed at epoch {epoch}")
    allowed = {str(r).lower() for r in allowed_rows}
    wl = client.get_whitelist_signature(t)
    if wl.get("public_key") and wl.get("signature_matches_current_set") is False:
        log("the whitelist was left unsigned by an interrupted run")
        result.whitelist_epoch = _sign_whitelist(client, key, tenant, t, wl, log, permitted=allowed)
        if client.get_whitelist_signature(t).get("signature_matches_current_set") is False:
            raise WithdrawRefused("signature_matches_current_set is false after re-signing: enrolments stay "
                                  "refused", reason="whitelist_mismatch")
    return result


def withdraw_measurement(
    client: Any,
    key: Any,
    policies: str | os.PathLike[str],
    measurement: str,
    *,
    tenant_id: str | None = None,
    revoke_stale: bool = False,
    retire_emptied: bool = False,
    abandon_secrets: Sequence[str] = (),
    allowed_rows: Collection[str] | None = None,
    log: Callable[[str], None] = say,
) -> WithdrawResult:
    """Withdraw ``measurement`` from the tenant: the steps of the module's
    docstring, in its order. :func:`withdraw_measurements` with one value,
    its texts those of the withdrawal before the bulk mode.

    :param client: an :class:`occam.client.OccamClient` authenticated for the
        tenant (or an administrator who passes ``tenant_id``).
    :param key: the tenant's signing key: it must be the policy set's signer.
    :param policies: the tenant's definitions file, written back when a
        policy is retired or updated.
    :param allowed_rows: the whitelist rows the caller vouches for (read
        earlier, ``occam-k8s upgrade``: at its start; or named). When the
        tenant's whitelist is not signed at step 0, every row left after the
        withdrawal must be one of them, else the run refuses before anything
        changes (``whitelist_unexpected``); without them, any row left then
        refuses. Unused under a signed whitelist.
    :raises WithdrawRefused: at the first refusal, with its reason.
    """
    return withdraw_measurements(client, key, policies, [normalise_measurement(measurement)], tenant_id=tenant_id,
                                 revoke_stale=revoke_stale, retire_emptied=retire_emptied,
                                 abandon_secrets=abandon_secrets, allowed_rows=allowed_rows, log=log)


def _label(values: Iterable[str]) -> str:
    """``abcd...`` for each value, joined by ``, ``: for one value, the text
    the single withdrawal always wrote."""
    return ", ".join(f"{v.lower()[:16]}..." for v in values)


def withdraw_measurements(
    client: Any,
    key: Any,
    policies: str | os.PathLike[str],
    measurements: Sequence[str],
    *,
    tenant_id: str | None = None,
    revoke_stale: bool = False,
    retire_emptied: bool = False,
    abandon_secrets: Sequence[str] = (),
    allowed_rows: Collection[str] | None = None,
    log: Callable[[str], None] = say,
) -> WithdrawResult:
    """Withdraw every value of ``measurements`` from the tenant at once (the
    bulk mode of ``examples/withdraw_measurement.py --unused``):
    the steps of the module's docstring, every value checked at step 0 before
    anything changes, the policies that list any of them updated (or retired,
    with ``retire_emptied``, when they list nothing else) and the policy set
    signed ONCE, then every row removed and the whitelist signed ONCE. The
    first refusal stops the whole run; at step 0 nothing has changed. With
    one value, :func:`withdraw_measurement`'s texts.

    The parameters are :func:`withdraw_measurement`'s; ``measurements`` holds
    at least one value, a duplicate counted once. The result's
    ``measurement`` is the value when there is one, else empty, and
    ``measurements`` lists them all.
    """
    ms = list(dict.fromkeys(normalise_measurement(x) for x in measurements))
    if not ms:
        raise WithdrawRefused("no measurement to withdraw", reason="bad_measurement")
    wanted = set(ms)
    label = _label(ms)
    path = pathlib.Path(policies)
    me = ts.signer_thumbprint(key)
    t = tenant_id
    result = WithdrawResult(measurement=ms[0] if len(ms) == 1 else "", measurements=list(ms))

    # 0. check
    state = client.get_policy_signature(t)
    if state.get("signer") != me:
        raise WithdrawRefused(f"the tenant's key is {state.get('signer')}, yours is {me}: not signing",
                              reason="not_signer")
    tenant = state["tenant_id"]
    rows = client.list_measurements(t)
    by_value = {str(r.get("mrenclave", "")).lower(): r for r in rows}
    for m in ms:
        if m not in by_value:
            raise WithdrawRefused(f"{m[:16]}... is not on the tenant's whitelist", reason="not_listed")
    # The rows step 2 may sign: those read here, less the values. Under a
    # whitelist the tenant has not signed now they are vouched for by nobody
    # (an operator's row written with acknowledge_unsigned BEFORE the run would
    # otherwise be signed with the rest): each must
    # then be one of ``allowed_rows``, and without them none is, so any row
    # left refuses here, before anything changes.
    permitted = set(by_value) - wanted
    wl0 = client.get_whitelist_signature(t)
    if wl0.get("public_key") and wl0.get("signature_matches_current_set") is False:
        vouched = set() if allowed_rows is None else {str(r).lower() for r in allowed_rows}
        foreign = sorted(permitted - vouched)
        if foreign:
            raise WithdrawRefused(_unvouched_text(foreign, given=allowed_rows is not None),
                                  reason="whitelist_unexpected")
    stale_of: dict[str, list[dict[str, Any]]] = {}
    for m in ms:
        row = by_value[m]
        using = row.get("enclaves_using")
        if using is None:
            raise WithdrawRefused("the service does not report enclaves_using for this row: not withdrawing blind",
                                  reason="no_usage")
        listed_stale = row.get("stale_enclaves")
        if using and listed_stale is None:
            raise WithdrawRefused(f"{using} enclave(s) last attested with {m[:16]}..., and the service does not say "
                                  "which are stale (an older service): not withdrawing", reason="stale_unknown")
        stale_of[m] = listed_stale or []
        live = using - len(stale_of[m])
        if live > 0:
            raise WithdrawRefused(f"{live} {LIVE_ENCLAVES_TEXT} {m[:16]}...: withdrawing it would refuse them",
                                  reason="live_enclaves")
    stale = [e for m in ms for e in stale_of[m]]
    for e in stale:
        log(f"stale enclave {e['id']} {e['node_id']}, last attested {e.get('last_attestation')}")
    if stale and not revoke_stale:
        raise WithdrawRefused(f"{len(stale)} stale enclave(s) last attested with "
                              f"{_label(m for m in ms if stale_of[m])}: a node switched off "
                              "needs this measurement at its next boot. If they are superseded or dead, run again "
                              "with --revoke-stale", reason="stale_enclaves")
    doc = json.loads(path.read_text(encoding="utf-8"))
    defs = _defs(doc)

    def listed(d: dict[str, Any]) -> list[str]:
        return [h for h in d["mrenclave_whitelist"] if h.lower() in wanted]

    listing = [d for d in defs if listed(d)]
    # A retired policy is frozen and decides nothing: never touched.
    for d in listing:
        if d.get("retired"):
            log(f"policy {d['name']!r} lists {_label(listed(d))} and is retired: left as it is")
    listing = [d for d in listing if not d.get("retired")]
    to_retire = [d for d in listing if len(listed(d)) == len(d["mrenclave_whitelist"])]
    touched = [d for d in listing if len(listed(d)) < len(d["mrenclave_whitelist"])]
    if to_retire and not retire_emptied:
        names = ", ".join(repr(d["name"]) for d in to_retire)
        emptying = [m for m in ms if any(m in [h.lower() for h in d["mrenclave_whitelist"]] for d in to_retire)]
        only = "is the only measurement" if len(emptying) == 1 else "are the only measurements"
        raise WithdrawRefused(f"{_label(emptying)} {only} of policy {names}: a policy whitelist may not "
                              "be empty, and a policy anything references cannot be deleted. Run again with "
                              "--retire-emptied to retire it (one-way), or change that policy instead",
                              reason="only_measurement")
    ids: dict[str, str] = {}
    if to_retire:
        ids = {p["name"]: p["id"] for p in client.list_policies(t)}
        missing = [d["name"] for d in to_retire if d["name"] not in ids]
        if missing:
            raise WithdrawRefused(f"the service holds no policy {missing}: not retiring", reason="policy_missing")
        retiring = {ids[d["name"]]: d["name"] for d in to_retire}
        held = [(s["name"], retiring[s["policy_id"]]) for s in client.list_secrets(t)
                if s.get("policy_id") in retiring]
        unnamed = [(n, p) for n, p in held if n not in abandon_secrets]
        if unnamed:
            listed_secrets = ", ".join(f"{n!r} (policy {p!r})" for n, p in unnamed)
            raise WithdrawRefused(f"REFUSED: retiring would leave secret(s) {listed_secrets} unreleasable for good. "
                                  "Nothing was changed. Name each with --abandon-secret NAME to accept it, or retire "
                                  "the policy yourself first, deliberately: python examples/retire_policy.py "
                                  "--cp <cp> --client-secret-file <file> --key <tenant.pem> [--key-password-file "
                                  f"<file>] --policies {policies} --policy {unnamed[0][1]}",
                                  reason="secrets_held", exit_code=EXIT_SECRETS_HELD)
        for n, p in held:
            log(f"secret {n!r} of policy {p!r} will never be released again (--abandon-secret)")
    # An interrupted run's set, left unsigned: signed in step 1 even with
    # nothing to touch; refused here when the stored
    # policies are not the file's and nothing would make them so.
    resign = _set_left_unsigned(state, defs, policies, touching=bool(touched or to_retire))
    if resign:
        log("the tenant's policy set is not signed now (an earlier run stopped between a policy write and its "
            "signature): it is signed again below")
    log(f"{label}: used by 0 live enclaves, listed by {[d['name'] for d in listing] or 'no policy'}"
        + (f"; to retire: {[d['name'] for d in to_retire]}" if to_retire else ""))

    # 0b. the stale enclaves, now that nothing else refuses
    if stale:
        for e in stale:
            now = client.get_enclave(e["id"])
            if now.get("status") != "stale":
                raise WithdrawRefused(f"enclave {e['id']} is {now.get('status')!r} now, no longer stale: not "
                                      "revoking it", reason="came_back")
            r = client.revoke_enclave(e["id"], "admin_revoked")
            result.revoked_stale.append(str(e["id"]))
            log(f"revoked stale enclave {e['id']} (audited: {r.get('audited')})")
        again_rows = {str(r.get("mrenclave", "")).lower(): r for r in client.list_measurements(t)}
        for m in ms:
            if not stale_of[m]:
                continue
            again = again_rows.get(m)
            if again is None or again.get("enclaves_using") != 0:
                raise WithdrawRefused(f"after the revocations enclaves_using is "
                                      f"{again and again.get('enclaves_using')!r}, not 0: not withdrawing",
                                      reason="usage_after_revoke")

    # 1. policies
    if touched or to_retire or resign:
        ids = ids or {p["name"]: p["id"] for p in client.list_policies(t)}
        for d in to_retire:
            # Signed below, retired in the file (409 otherwise).
            r = client.retire_policy(ids[d["name"]], acknowledge_unsigned=True)
            d["retired"] = True
            result.retired.append(d["name"])
            log(f"policy {d['name']!r} retired at {r.get('retired_at')} (one-way): it keeps "
                f"{_label(d['mrenclave_whitelist'])} and decides nothing")
        if to_retire:
            # Written now: the retirement cannot be undone, so the file
            # says so even if a later step stops.
            write_text_atomic(path, json.dumps(doc, indent=2) + "\n")
        for d in touched:
            d["mrenclave_whitelist"] = [h for h in d["mrenclave_whitelist"] if h.lower() not in wanted]
        for d in touched:
            client.update_policy(ids[d["name"]], ts.create_policy_body(d, tenant_id=t), acknowledge_unsigned=True)
            result.updated.append(d["name"])
        if touched or to_retire:
            log("policies updated - attestations are refused until the set is re-signed")
        stored = {p["name"]: p["digest"] for p in client.get_policy_signature(t)["policies"]}
        if stored != ts.policy_digests(defs):
            raise WithdrawRefused(f"the service stores policies whose digests differ from yours: {stored}. Not "
                                  "signing; the tenant stays refused until a matching set is signed",
                                  reason="digests_differ")
        epoch = int(state["set_epoch"]) + 1
        client.submit_policy_signature_confirmed(epoch, ts.sign_policy_set(key, tenant, epoch, defs), tenant_id=t,
                                                 remedy=RUN_AGAIN, log=log)
        result.policy_set_epoch = epoch
        write_text_atomic(path, json.dumps(doc, indent=2) + "\n")
        log(f"policy set re-signed at epoch {epoch}; {policies} updated")

    # 2. whitelist: every row removed, then ONE signature over the rows read
    # at step 0, less the values
    for m in ms:
        try:
            r = client.remove_measurement(m, tenant_id=t)
        except NotFound:
            # A DELETE the client sent again after a 502, 503 or 504 whose
            # first one landed: the row is gone, which is what was asked.
            log(("" if len(ms) == 1 else f"{m[:16]}... ") + "already off the whitelist")
            continue
        log(("" if len(ms) == 1 else f"{m[:16]}... ") + f"removed from the whitelist (audited: {r.get('audited')})")
    wl = client.get_whitelist_signature(t)
    if wl.get("public_key"):
        result.whitelist_epoch = _sign_whitelist(client, key, tenant, t, wl, log, permitted=permitted)
    else:
        log("the tenant signs no whitelist: nothing to re-sign")
    if client.get_whitelist_signature(t).get("signature_matches_current_set") is False:
        raise WithdrawRefused("signature_matches_current_set is false after re-signing: enrolments stay refused",
                              reason="whitelist_mismatch")
    return result
