"""Enable signed policies for a tenant, in the only order
that wrongly refuses no attestation.

# Why an order

The tenant's key **is** the switch. As soon as ``PUT /whitelist/key`` has
stored it, ``policy-engine`` decides that tenant only by a signed policy set,
and as long as no signature exists for the current epoch, every attestation
is refused (``NotSigned``). The dangerous window lies between the key and the
signature.

:func:`enable_signed_policies` closes it by doing **before** the key
everything that can fail:

0. prove the key signs; with ``key_file``, prove that the FILE holds it
   (loaded with its password, the same public key), so that the key
   registered is one you can sign with again tomorrow;
1. refuse a tenant that already has a key (a rotation is a different
   procedure: :func:`occam.tenant_signing.sign_key_rotation`) or that has
   policies you did not define (the signed set covers all of them);
2. create, from **your** definitions, the ones that are missing;
3. compute your digests and compare them with the ones that
   ``GET /policies/signature`` computes over the **stored** rows. A mismatch
   stops everything here: no key registered, no attestation affected;
4. only then register the key and submit the signature, back to back;
5. read the state back and require ``signature_matches_current_set`` and the
   expected ``signer``.

# What it does not do

It does not choose your policies and does not read them from the service: a
service that handed the tenant the bytes to sign could slip a modified policy
into them. It attaches no policy to an enclave: under a signed set, the
quote's measurement is what chooses.

The private key stays where this code runs. The property on offer is that the
key never touches an oCCAM machine; run from the control plane, that is no
longer true.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ec

from . import tenant_signing as ts
from .client import OccamClient
from .errors import ApiError, OccamError

__all__ = ["EnableRefused", "EnableResult", "enable_signed_policies"]


class EnableRefused(OccamError):
    """A precondition did not hold. Raised **before** the key is registered,
    unless the message says otherwise."""


@dataclass
class EnableResult:
    """What a Relying Party pins next: ``signer`` and, by name, ``digests``."""

    tenant_id: str
    set_epoch: int
    signer: str
    digests: dict[str, str]
    created: list[str] = field(default_factory=list)


def enable_signed_policies(
    client: OccamClient,
    key: ec.EllipticCurvePrivateKey,
    definitions: Sequence[Mapping[str, Any]],
    *,
    tenant_id: str | None = None,
    create_missing: bool = True,
    log: Callable[[str], None] = lambda _m: None,
    key_file: str | os.PathLike[str] | None = None,
    key_password: bytes | str | None = None,
) -> EnableResult:
    """Create the missing policies, compare, then register the key and sign.

    :param client: a client authenticated for the tenant (or an administrator
        who passes ``tenant_id``).
    :param key: the tenant's P-256 key - :func:`occam.tenant_signing.generate_key`.
        It will also sign the whitelist (gate 2): it is the same key.
    :param definitions: **all** of the tenant's policies, in the form of
        :func:`occam.tenant_signing.encode_policy`.
    :param create_missing: create the ones the service does not have yet. At
        ``False``, a missing policy is a refusal.
    :param log: receives one line per step.
    :param key_file: the file ``key`` was loaded from (with ``key_password``
        for an encrypted one). Given, the file is loaded again and must hold
        ``key`` and sign, before anything is written: pass it. Without it,
        nothing proves the key was kept, and a key registered that nobody
        holds locks the tenant out of new whitelists, policy sets and
        enrolment credentials.
    :raises EnableRefused: at the first precondition that does not hold.
    """
    # ── 0. the key signs, and the file holds it ────────────────────────
    try:
        public = ts.prove_possession(key)
    except ValueError as exc:
        raise EnableRefused(f"the key cannot sign: {exc}") from None
    if key_file is not None:
        pw = key_password.encode() if isinstance(key_password, str) else key_password
        try:
            stored = ts.prove_possession(ts.load_key_file(key_file, pw))
        except (OSError, TypeError, ValueError) as exc:
            raise EnableRefused(f"cannot load and sign with {os.fspath(key_file)} ({exc}): no key registered, "
                                "nothing written") from None
        if stored != public:
            raise EnableRefused(f"{os.fspath(key_file)} does not hold the key you passed: no key registered, "
                                "nothing written")
        log(f"{os.fspath(key_file)} holds the key and signs")
    defs = list(definitions)
    if not defs:
        raise EnableRefused("no definitions: an empty signed set would refuse every attestation")
    wanted = ts.policy_digests(defs)  # also raises on a missing field or a duplicate name
    if len(wanted) != len(defs):
        raise EnableRefused("two definitions carry the same name")

    # ── 1. preconditions ────────────────────────────────────────────────
    state = client.get_policy_signature(tenant_id)
    tenant = str(state["tenant_id"])
    if tenant_id and tenant != str(tenant_id):
        raise EnableRefused(f"the service answers for tenant {tenant}, not {tenant_id}")
    if state.get("signer"):
        raise EnableRefused(
            f"the tenant already has a key (signer {state['signer']}). Rotating it is "
            "tenant_signing.sign_key_rotation, not this procedure."
        )
    stored_names = {p["name"] for p in state.get("policies", [])}
    foreign = sorted(stored_names - set(wanted))
    if foreign:
        raise EnableRefused(
            f"the tenant has policies you did not define: {foreign}. "
            "The signed set covers all of them."
        )
    log(f"tenant {tenant}: no key, epoch {state['set_epoch']}, {len(stored_names)} policy(ies)")

    # ── 2. create what is missing, from your definitions ────────────────
    created: list[str] = []
    for d in defs:
        if d["name"] in stored_names:
            continue
        if not create_missing:
            raise EnableRefused(f"the policy {d['name']!r} does not exist on the service")
        out = client.create_policy(ts.create_policy_body(d, tenant_id=tenant_id))
        created.append(d["name"])
        log(f"policy {d['name']!r} created, id {out.get('id')}")

    # ── 3. compare BEFORE the key ───────────────────────────────────────
    stored = {p["name"]: p["digest"] for p in client.get_policy_signature(tenant_id).get("policies", [])}
    if stored != wanted:
        diff = {
            n: (wanted.get(n, "-"), stored.get(n, "-"))
            for n in sorted(set(wanted) | set(stored))
            if wanted.get(n) != stored.get(n)
        }
        raise EnableRefused(
            "the digests differ, the signature would be refused. No key registered, "
            f"no attestation affected. (name: (signed, stored)) {diff}"
        )
    log("the service computes, over its rows, the digests you are signing")

    epoch = int(state["set_epoch"]) + 1
    signature = ts.sign_policy_set(key, tenant, epoch, defs)
    expected_signer = ts.signer_thumbprint(key)

    # ── 4. key then signature, back to back ─────────────────────────────
    key_epoch = int(client.get_whitelist_signature(tenant_id).get("key_epoch", 0)) + 1
    try:
        client.set_whitelist_key(public, key_epoch, tenant_id=tenant_id)
    except ApiError as exc:
        # A PUT the client sent again after a 502, 503 or 504 whose first one
        # landed is refused (the key epoch no longer exceeds the stored one):
        # the key the service holds says whether it did.
        held = client.get_whitelist_signature(tenant_id)
        if not (str(held.get("public_key", "")).lower() == public.lower()
                and int(held.get("key_epoch") or 0) == key_epoch):
            raise
    log("key registered - from here on the tenant is decided only by signed policies")
    try:
        client.submit_policy_signature_confirmed(
            epoch, signature, tenant_id=tenant_id, log=log,
            remedy=(f"sign the set the service holds with this key at epoch {epoch} "
                    "(examples/resign_policies.py), this procedure refusing a tenant that has a key"))
    except OccamError as exc:
        raise EnableRefused(
            "AFTER the key was registered, the signature was refused: every attestation "
            f"of this tenant is refused until a signature is accepted. ({exc})"
        ) from exc

    # ── 5. read back ────────────────────────────────────────────────────
    final = client.get_policy_signature(tenant_id)
    if not final.get("signature_matches_current_set"):
        raise EnableRefused(
            "the service says the stored signature does NOT cover the set: every "
            f"attestation of this tenant is refused. State: {final}"
        )
    if final.get("signer") != expected_signer:
        raise EnableRefused(
            f"the service names the signer {final.get('signer')}, your key is {expected_signer}"
        )
    log(f"signature_matches_current_set = true, epoch {final['set_epoch']}, signer {final['signer']}")
    return EnableResult(
        tenant_id=tenant, set_epoch=int(final["set_epoch"]), signer=expected_signer, digests=wanted, created=created
    )
