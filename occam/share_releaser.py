#!/usr/bin/env python3
"""Hand over your share of a split secret, or with --customer-keys the whole keys of a customer-key image, against an oCCAM verdict you checked.

    occam-share-releaser \
        --signer-evidence https://occam-eu-west-gra.example.net/.well-known/signer-evidence \
        --decision-plane-measurement <96 hex> \
        --audience https://occam-eu-west-gra.example.net \
        --tenant 309a58b4-... \
        --share my-secret=kept.b64 \
        --listen 0.0.0.0:8099

The same program runs as ``occam-share-releaser`` (the console script of an
installed SDK) or ``python -m occam.share_releaser``. It is in
the SDK so that a customer with the installed SDK and no checkout has
it; ``occam-image releaser OUT`` starts it for a registered image.

WHAT THIS IS FOR

oCCAM holds one share of your secret; you hold the other. A release from oCCAM
alone yields bytes that are nothing. This service hands over yours - but only
after verifying, itself, that the enclave asking for it attested successfully.

That is the whole answer to the argument against a host-operated attestation
service, that it holds keys it could be compelled to hand over: with this
running, oCCAM holds no usable key, so there is nothing to compel out of it.
What oCCAM still does is the part you cannot do yourself - decide whether the
enclave is what it claims - and it says so in a signed EAT whose public key is
published. You check the signature and the claims; the decision to release
stays yours.

HOW THE TOKEN IS VERIFIED

The token goes through the same checks as :func:`occam.verify.verify`, a
Relying Party's: ES256 only, verified with the ``cryptography`` package
against the keys the decision plane's evidence proved and no other; a
release receipt refused by its ``typ``; ``aud``; ``exp`` and ``nbf``/``iat``
as integers; ``policy_result`` ``pass``; ``iss`` when you pin one with
--issuer. Then the checks below, which are this releaser's own.

WHAT IT CHECKS, AND WHAT IT DOES NOT

Checked: the ES256 signature against the key a measured decision plane proved
it holds (below); `exp`; `aud`; `iss` with --issuer; the tenant; that `policy_result` is `pass`;
with --measurement, that the enclave's measurement is one you named, whole
(96 hex for SEV-SNP and TDX; 64 for a 32-byte value;
any other length refused at start; --measurement and --tenant required with
--customer-keys, the customer-key mode, in which this releaser
is the only gate); with --min-snp-tcb, that a SEV-SNP
result's committed TCB, and the TCB of the key that signed when the result
names it, meet your floor (below); and that the token carries
a nonce this releaser issued and has not yet seen spent. The share is then answered
wrapped to the key the enclave's quote committed to, never in the clear.

WHICH KEY SIGNED THE VERDICT - THE CHECK THAT MAKES THE SPLIT MEAN SOMETHING

oCCAM's published JWKS is served by the operator and holds the OKMS key,
which whoever holds the control plane's credentials can sign with. Such an
operator can mint a `pass` for any enclave and collect your share too: the
2-of-2 split would then protect you from nobody.

So no mode trusts the JWKS: the former `--jwks` and
`--i-accept-that-the-operator-can-sign` options are refused at start, with
the reason.

--signer-evidence is required, with --decision-plane-measurement (or
--release-key and --release-statements, below). The releaser
fetches `/.well-known/signer-evidence`, checks it with the Python SDK's
`occam.signer_evidence` - AMD chain to the pinned ARK, report signature, a
policy without DEBUG or MIGRATE_MA, a MEASUREMENT that is one of YOURS, and a
REPORT_DATA that binds the key - and accepts tokens signed by THAT key and no
other. That is not trusting oCCAM's library: the SDK is the customer-side half,
written apart from the service, and verifying an AMD RSA-PSS chain is not code
to hand-write in a file meant to be read in minutes.

The guest's key is born at every boot, so a token under an unknown kid makes
the releaser fetch the evidence again and re-verify it. Re-fetching is safe
here, and was not for a JWKS, because what anchors it is AMD's signature and
your measurement list, not whoever serves the document.

A control plane whose TLS certificate a private CA issued: --ca-cert FILE
fetches the evidence verifying the certificate against that CA (PEM).
--insecure-jwks verifies no certificate at all and is for testing only; the
two are refused together. What anchors the key is still AMD's signature
and your measurement list: TLS says which server answered, not what it runs.

With --policy-signer (and --min-set-epoch), the token must also carry the
`policy` claim of a tenant-signed policy set, under your key's RFC 7638
thumbprint, at an epoch no older than the one you name - so the verdict was
reached under the rules YOU signed, not rules the operator edited.

GPU EVIDENCE: THE WEIGHTS SHARE OF A GPU IMAGE

With --require-gpu N, a share is answered only on a result whose GPUs
the service verified (NVIDIA's NRAS, or its own route B), at least N of them: `occam.verify.require_gpu`, the
rules a Relying Party applies - a composite type (SEV_SNP_WITH_NVIDIA_GPU or
TDX_WITH_NVIDIA_GPU), EAT profile v3, `cpu_claims.tee` the composite's CPU
half, each `gpu_id` recomputed with `occam.gpu_binding` for this enclave and
index, `tcb_status` UpToDate, `ocsp_status` good, both RIM flags true - and,
with --gpu-hwmodel (repeatable), a `hwmodel` you name, compared exactly.
--gpu-share NAME (repeatable) limits the requirement to those shares; without
it, every share requires the GPUs. This is the independent half of the
service's release condition on GPU evidence (`require_gpu_evidence`): a
CPU-only result, which a GPU image's initramfs gets, unlocks
the root and data shares and never the weights share. `occam-image releaser`
serves a GPU image's `<id>-weights` share so. `hwmodel` names the chip, not
the product (`GB100` in NVIDIA's published Blackwell vectors): pin one only
once you have read it from your own GPUs. Checked after the policy claim and before the nonce is
spent, so a result refused for its GPUs spends no nonce.

THE TENANT'S SEV-SNP TCB FLOOR

On AMD the service's only control on a platform's patch level is its
operator's floor, OCCAM_SNP_MIN_TCB; AMD publishes no TCB status. With
--min-snp-tcb bl,tee,snp,ucode[,fmc] (the operator floor's own form, parsed
at start and refused there when malformed), a share is answered only on a
SEV-SNP result whose `cpu_claims.snp_tcb.committed`, and `signing` when the
result names it, meet YOUR floor:
`occam.verify.require_snp_tcb`, the service's rule (`TcbVersion::at_least`):
component by component, never lexicographic, FMC compared only when both
your floor and the result name one. A SEV-SNP result without `snp_tcb` is
refused, and so is a result of any type but TDX, `tee_type` absent included.
A TDX result (TDX, TDX_WITH_NVIDIA_GPU) is not held to it: Intel's verdict
is what applies to a TD, and the start banner and each release line say
so. Checked after the policy claim and before the nonce is spent, so a
result refused for its TCB spends no nonce. This is a split secret's floor:
a whole secret, which oCCAM releases alone, is held to the operator's floor
only. A report may be signed by the VCEK of an older level, and the signer
writes `committed`: the service names the level of the key
that signed as `cpu_claims.snp_tcb.signing`, and this floor holds it too,
so a holder of such a key, above the operator's floor and below yours, is
refused. A result of a service that predates `signing` carries none and is
held to `committed` only, the gap left open for it
(`occam.verify.require_snp_tcb` says more).

THE PLATFORM'S FIRMWARE POSTURE (SECURITY BULLETINS)

A result names the platform's posture against oCCAM's security-bulletin
baseline, `cpu_claims.tcb_posture` (current, behind or unknown, and per
bulletin met, behind or no_value). This releaser reads it and recomputes it
from the result's TCB levels against the baseline its SDK ships
(`occam.verify.require_tcb_posture`): --show-advisories prints each
result's advisories and refuses nothing; --refuse-advisory ID (repeatable)
answers a share only when that bulletin is met, AMD-SB-3059 for instance;
--require-posture current answers only a platform current on every
bulletin, `unknown` refused (a generation a bulletin gives no value for).
A claim that disagrees with the recomputation under the same baseline is
refused. Checked after the TCB floor and before the nonce is spent.

THE NONCE: A RESULT IS FOR ONE RELEASE, NOT FOR ITS HOUR

A result lives an hour: without a nonce, one captured from a log, a proxy or
the result store could be replayed here for as long as it lasted. So the
releaser is a Relying Party with a nonce of its own. `GET /nonce` answers 32 random bytes, base64url, usable once and for
five minutes, and bound to nothing else - the agent asks for one, puts it in
`AttestRequest.nonce`, and the service echoes it into the result's
`eat_nonce` (and `nonce`), under the signature. A token whose nonce this
process did not issue, already spent, or let expire is refused, and a nonce
is spent by the first token that passes every other check.

Nonces live in this process's memory. A restart forgets them all, which
refuses the results in flight - the safe direction.

SEVERAL DECISION PLANES (the HA contract)

Replicas of the decision plane each hold their own key, born at their own
boot. A token under a kid this releaser has not verified makes it ask
`/.well-known/signer-evidence?kid=<kid>` for that key's evidence, and fall
back to the plain URL when that answers nothing usable. Every key is trusted
only after the same AMD-and-measurement check; up to eight are kept, the
oldest forgotten first. A kid that is not a plausible thumbprint triggers no
fetch, and neither does one asked about in the last 30 seconds.

RELEASE STATEMENTS: PIN THE RELEASE KEY, NOT A MEASUREMENT

Every deployment of oCCAM moves the decision plane's measurement, and a
releaser pinned to the old value refuses the new guests' evidence: the cVMs
then cannot open their disks until you pin the new value. With
--release-key FILE (repeatable, a PEM P-256 public key) and
--release-statements PATH (one file, or a directory of `*.dsse.json`), the
releaser accepts every decision-plane measurement that a release statement
signed by one of those keys names (`occam.release_statement`: a DSSE
envelope the operator signs OFFLINE, with a key that never lives on the
control plane). The statements are read again at every evidence refresh -
which a new decision plane's unknown kid triggers - so a statement copied
into the directory after a deployment is taken without a restart. Every
token is checked against the keys of decision planes trusted NOW: before a
token is verified, each cached key is held to the measurements pinned and
those the statements name at that moment, so a statement removed, or one
retired by another statement's `retires`, refuses the next token of its
running guests too, their keys forgotten, whether or not an unknown kid
ever arrives. A statement that does not verify is refused, logged with its
rule, and widens nothing.

The rules of the options together:
  * --release-key and --release-statements go together: either alone is
    refused at start;
  * at least one of --decision-plane-measurement and --release-key;
  * both given: the measurements you pinned AND those your statements name
    (a transition, said at start);
  * --release-key without --decision-plane-measurement: at least one
    statement must verify at start, else refused, each refused file named.
What it trusts instead: the release key's holder, not the operator's
control plane.

THE RELEASE LOG AND THE UPGRADE RULE

--release-log DIR|URL, in place of --release-statements, reads the statements
from the public release log (a directory, or the https address of its copy in the deployment's Object Storage bucket, the discovery
document's `release_log`, fetched whole and verified at each read) (`occam.release_log`: an RFC 9162 Merkle tree of
the statements, its heads signed by the release key): a statement is accepted only when
it is an entry under a signed head, the log verified whole (every head's root
recomputed from the entries, no gap, no head issued in the future or before
a smaller one), and the log never goes back on the newest head this releaser accepted
(a head of one size with another root, or a smaller newest head, refuses
every measurement until the log extends that head again; kept across a
restart with --release-log-state, else in memory). So a statement shown to
you alone is one the published log lacks. With --min-statement-age DAYS
(only with --release-log and --release-log-state; default 0, off), a
measurement is accepted only once its statement has been in the log for
DAYS. A
measurement you also pin with --decision-plane-measurement is not held to
it. The age counts from the LATER of two times: the `issued_at` of the
first head covering the statement (the release key holder's word), and the
time THIS releaser first saw the statement in the log, which it records in
--release-log-state FILE (required with --min-statement-age): so a head
backdated by whoever holds the key gains nothing here. The log is read at
start, then every hour by a poll, and on demand: when the decision plane's evidence, its AMD chain and
signature verified, names a measurement the last read did not accept - the
case right after every deploy, the new release statement published minutes
after the new guests start - the log is read again at once, before the claim
is answered (at most once every 30 s whatever asks, within 30 s in all), and
the same evidence verified once more; a log that cannot be read then keeps
the set of the read before. So a claim does not wait up to an hour after a
deploy. With --min-statement-age the new statement is still refused until it
has aged, as intended. An unknown kid alone still reads nothing: only a
genuine report of an untrusted measurement, served by the control plane,
does, so an anonymous caller makes the releaser read the log at most twice a
minute. A cached signer key is held, before every token, to the set the last
read accepted: a measurement the log retires (`retires`) is refused from
the read that sees it, the next poll at the latest (an hour), its running
guests' keys forgotten; one
--max-statement-age ages out is refused from the moment it passes the age,
no read needed. When the
state file is created, the statements already in the log count from their
head's time (trust on first use of the log as it is then), and the releaser
says so loudly at start: a state file removed between two runs resets that
memory, so restore it rather than let it be created again. The file also
keeps the newest head accepted, so a restart does not forget it; it is
written whole through a new file mkstemp creates beside it, mode 0600, never
through a file or link placed there.

REVOCATION

Every token that passed the checks above, its nonce open (looked at, not
spent, so a replayed token costs the control plane nothing), is looked up
before its nonce is spent: `GET <cp>/.well-known/revocations/{jti}`, public, no credential, on the
control plane --signer-evidence names (its address without
`/.well-known/signer-evidence`), through the same TLS settings, https only
but to a loopback address. `revoked` is refused. So is no answer: a lookup
not reached, a status other than 200, a body that is not the service's
answer about that jti, a jti that is not a UUID. A revocation is the
operator's statement, so this check protects against a result the operator
withdrew (an enclave revoked between issue and use), not against the
operator; that is the signer evidence's job above.

Not production. It has no TLS, no rate limiting, and it holds your share in
process memory in the clear. It is the shortest complete thing that shows the
protocol works, and it is meant to be read and then replaced.
"""
import argparse
import datetime
import errno
import json
import os
import pathlib
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# The SDK's customer-side halves: the ECIES wrap to the enclave's key, the
# AMD check of the decision plane's evidence, and its refusal type.
from ._b64 import b64url_decode
from . import _cli
from ._https import MAX_PUBLIC_BYTES, check_url, fetch as https_fetch
from .errors import OccamError, RevocationCheckFailed, VerificationError
from .release_log import STATE_VERSION as rl_state_version
from .release_log import (ReleaseLogError, accepted_statements, check_max_age_days, check_min_index,
                          extends_problem, fetch_log, load_state, read_log, record_first_sight, save_state,
                          state_time_text)
from .release_log import _https_get as release_log_https_get
from .release_statement import (MAX_STATEMENT_FILES, STATEMENT_SUFFIX, load_public_key, read_statements,
                                retired_measurements)
from .relying_party_nonce import new as new_nonce
from .secret_wrap import wrap_for
from .signer_evidence import UntrustedMeasurement, verify_signer_evidence
from . import tcb_posture
from .verify import (TDX_TEE_TYPES, AttestationResult, _decode_jws, _result_revocation_at, _verify_token,
                     parse_snp_tcb_floor, parse_snp_tcb_floor_by_generation, require_gpu, require_snp_tcb,
                     require_tcb_posture)

__all__ = ["main"]

#: The path --signer-evidence names; the revocation lookup is asked of what
#: precedes it.
SIGNER_EVIDENCE_PATH = "/.well-known/signer-evidence"

def _has_key(jwks, kid):
    """Whether ``jwks`` (``{"keys": [...]}``) holds a key under ``kid``
    (any key when ``kid`` is None)."""
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    return any(isinstance(k, dict) and (kid is None or k.get("kid") == kid) for k in keys or [])


def measurement_arg(value):
    """A --measurement value: the whole digest, 64 or 96 hex characters.

    Compared as a string with `cpu_claims.measurement`, which is the whole
    digest: 96 hex for SEV-SNP and TDX, 64 for a 32-byte value. Any other
    length is refused at start, by name, since it could never match. Written here, not imported from the SDK,
    so that a bad value is refused while the command line is parsed, before
    anything is fetched.
    """
    v = value.strip().lower()
    if len(v) not in (64, 96) or not re.fullmatch(r"[0-9a-f]+", v):
        raise argparse.ArgumentTypeError(
            "%r is %d characters: a measurement is 96 hex (SEV-SNP, TDX: the 48-byte SHA-384, as "
            "sev-snp-measure prints it) or 64 (32 bytes), and is compared whole" % (value, len(v)))
    return v


def measurement_of(claims):
    """The enclave's measurement as the service writes it: `cpu_claims.measurement`.

    The service writes it in `cpu_claims.measurement`; the top-level
    spellings are read as a fallback, for tokens built that way.
    """
    cpu = claims.get("cpu_claims")
    got = cpu.get("measurement") if isinstance(cpu, dict) else None
    return str(got or claims.get("measurement") or claims.get("mrenclave") or "").lower()


def wrap_for_enclave(claims, requested_key_b64, share_b64, requested_xwing_b64=None, require_v2=False,
                     requested_mlkem_b64=None, require_v3=False):
    """-> (wrapped, None) or (None, why). The share wrapped to the enclave's key.

    The key must be the one the RESULT names (`enclave_encryption_key`, which
    the service writes only after checking that the quote committed to it) and
    the one the caller asks for; a caller naming any other key - its own - is
    refused, because that is exactly how a bearer of a stolen result would ask.

    When the result also names the enclave's
    X-Wing key (`enclave_encryption_key_xwing`, the quote committing to both),
    the caller must ask for that one too, and the share is wrapped to it with
    `secret_wrap` v2 (HPKE, X-Wing), never v1 then. With `require_v2`
    (`--require-wrap-v2`), a result naming no X-Wing key gets nothing.

    When the result names the enclave's MLKEM1024-P384 key
    (`enclave_encryption_key_mlkem1024p384`), the caller must ask for that one
    too, and the share is wrapped to it with `secret_wrap` v3 (HPKE,
    MLKEM1024-P384, HKDF-SHA384), never v2 or v1 then. With `require_v3`
    (`--require-wrap-v3`), a result naming no such key gets nothing.
    """
    named = claims.get("enclave_encryption_key")
    named_xwing = claims.get("enclave_encryption_key_xwing")
    named_mlkem = claims.get("enclave_encryption_key_mlkem1024p384")
    if not named:
        return None, ("the verdict names no enclave encryption key: an older agent "
                      "sent none, and a share is never answered in the clear here")
    if requested_key_b64 != named:
        return None, "the key asked for is not the one the enclave's quote committed to"
    if named_xwing and requested_xwing_b64 != named_xwing:
        return None, ("the X-Wing key asked for is not the one the enclave's quote committed to "
                      "(the verdict names one: the share goes to it, never v1)")
    if named_mlkem and requested_mlkem_b64 != named_mlkem:
        return None, ("the MLKEM1024-P384 key asked for is not the one the enclave's quote committed to "
                      "(the verdict names one: the share goes to it, never v2 or v1)")
    if require_v3 and not named_mlkem:
        return None, ("--require-wrap-v3: the verdict names no MLKEM1024-P384 key (an older agent "
                      "that registers none), and this releaser answers in v3 only")
    if require_v2 and not named_xwing and not named_mlkem:
        return None, ("--require-wrap-v2: the verdict names no X-Wing key (an older agent "
                      "that registers none), and this releaser answers in v2 or v3 only")
    try:
        return wrap_for(b64url_decode(named), b64url_decode(named_xwing) if named_xwing else None,
                        b64url_decode(share_b64),
                        b64url_decode(named_mlkem) if named_mlkem else None), None
    except Exception as e:  # noqa: BLE001 - refused either way; say why
        return None, "could not wrap to the enclave's key: %s" % e


# The most GPUs one attestation carries: the service's
# `occam_shared::gpu_evidence::MAX_EVIDENCES`, and the bound of a GPU
# image's `OCCAM_GPU_COUNT`.
MAX_GPUS = 16


def gpu_count_arg(value):
    """A --require-gpu value: the fewest GPUs a result must carry, 1 to 16.

    Refused while the command line is parsed, before anything is fetched.
    """
    try:
        n = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError("%r is not a number of GPUs" % value) from None
    if not 1 <= n <= MAX_GPUS:
        raise argparse.ArgumentTypeError(
            "%r: a result carries 1 to %d GPUs (the service's bound)" % (value, MAX_GPUS))
    return n


def gpu_refusal(claims, min_count, hwmodels):
    """-> None when the result's GPUs meet the requirement, else why.

    `occam.verify.require_gpu` on the claims this releaser verified
    (`AttestationResult.from_claims`, the construction `occam.verify.verify`
    returns): the rules a Relying Party applies, the independent half of the
    service's release condition on GPU evidence. `hwmodels` empty
    accepts any chip.
    """
    try:
        require_gpu(AttestationResult.from_claims(claims), min_count=min_count,
                    hwmodels=frozenset(hwmodels) or None)
    except (VerificationError, ValueError, KeyError, TypeError) as e:
        return "the GPUs do not meet --require-gpu: %s" % e
    return None


def snp_tcb_floor_arg(value):
    """A --min-snp-tcb value: ``bl,tee,snp,ucode[,fmc]``, each 0 to 255, or
    a level per generation, ``Turin=0,0,1,71;Siena=0,0,30,0``.

    `occam.verify.parse_snp_tcb_floor` and
    `parse_snp_tcb_floor_by_generation`, the forms of the service's
    OCCAM_SNP_MIN_TCB. Refused while the command line is parsed, before
    anything is fetched. A floor per generation is kept as its text, which
    `require_snp_tcb` reads against each result's platform.
    """
    try:
        if "=" in value:
            parse_snp_tcb_floor_by_generation(value)
            return value
        return parse_snp_tcb_floor(value)
    except ValueError as e:
        raise argparse.ArgumentTypeError(
            "%r: bl,tee,snp,ucode[,fmc], each 0 to 255, or Name=bl,tee,snp,ucode[,fmc] "
            "entries separated by ';' (Milan, Genoa, Siena, Turin), the forms of the "
            "service's OCCAM_SNP_MIN_TCB: %s" % (value, e)) from None


def snp_tcb_floor_text(floor):
    """The floor as ``bl,tee,snp,ucode[,fmc]``, its canonical text; a floor
    per generation as it was given."""
    if isinstance(floor, str):
        return floor
    names = ("bl", "tee", "snp", "ucode") + (("fmc",) if "fmc" in floor else ())
    return ",".join(str(floor[c]) for c in names)


def snp_floor_applies(claims):
    """Whether --min-snp-tcb holds this result: every type but TDX's.

    A TDX result is Intel's to judge. Any other type, an absent one
    included, is held to the floor, which `require_snp_tcb` refuses unless
    the result is SEV-SNP: closed by default.
    """
    return claims.get("tee_type") not in TDX_TEE_TYPES


def snp_tcb_refusal(claims, floor):
    """-> None when the floor does not apply or is met, else why.

    `occam.verify.require_snp_tcb` on the claims this releaser verified
    (`AttestationResult.from_claims`), as `gpu_refusal` does for the GPUs.
    """
    if not snp_floor_applies(claims):
        return None
    try:
        require_snp_tcb(AttestationResult.from_claims(claims), floor)
    except (VerificationError, ValueError, KeyError, TypeError) as e:
        return "the SEV-SNP TCB does not meet --min-snp-tcb: %s" % e
    return None


def advisories_text(claims):
    """``AMD-SB-3059 behind (snp>=8), ...`` for a verified result, or why
    its posture cannot be read: --show-advisories' words, never a refusal."""
    try:
        items = tcb_posture.list_advisories(AttestationResult.from_claims(claims))
    except (ValueError, KeyError, TypeError) as e:
        return "posture unreadable (%s)" % e
    if not items:
        return "none listed"
    out = []
    for a in items:
        more = " (%s)" % tcb_posture.missing_text(a.missing) if a.missing else ""
        flag = " [the claim says %s]" % a.claim_status if a.disagrees else ""
        out.append("%s %s%s%s" % (a.id, a.status, more, flag))
    return ", ".join(out)


def posture_refusal(claims, refuse_advisories, require_posture):
    """-> None when the posture requirement holds (or there is none), else why.

    `occam.verify.require_tcb_posture` on the claims this releaser verified,
    as `snp_tcb_refusal` does for the floor.
    """
    if not refuse_advisories and not require_posture:
        return None
    try:
        require_tcb_posture(AttestationResult.from_claims(claims), current=require_posture == "current",
                            advisories=tuple(refuse_advisories or ()))
    except (VerificationError, ValueError, KeyError, TypeError) as e:
        return "the platform's TCB posture does not meet --refuse-advisory/--require-posture: %s" % e
    return None


def check_posture_options(args):
    """Warn at start about a --refuse-advisory no baseline of this SDK names:
    such an identifier is met only if the result's own claim says so (an
    Intel advisory listed by the result is behind by definition)."""
    base = tcb_posture.packaged_baseline()
    for aid in getattr(args, "refuse_advisory", None) or []:
        if base.entry(aid) is None:
            sys.stderr.write("  note: --refuse-advisory %s is not in this SDK's baseline (revision %d): a share "
                             "is answered only when the result's own claim says it is met\n" % (aid, base.revision))


def check_policy_claim(claims, signer, min_epoch):
    """-> None when the verdict names a signed policy under YOUR key, else why."""
    pol = claims.get("policy")
    if not isinstance(pol, dict):
        return "the token names no signed policy (the tenant has no key, or the verdict predates it)"
    if pol.get("signer") != signer:
        return "the policy was signed under %r, not your key %r" % (pol.get("signer"), signer)
    try:
        epoch = int(pol.get("set_epoch"))
    except (TypeError, ValueError):
        return "the policy claim carries no usable set_epoch"
    if epoch < min_epoch:
        return "the policy set is at epoch %d, older than the %d you require" % (epoch, min_epoch)
    return None


def verify_eat(token, jwks, audience, tenant, measurements, issuer=None, now=None):
    """-> (claims, None) or (None, reason). Never raises on bad input.

    The signature and the claims a Relying Party checks are
    :func:`occam.verify.verify`'s own (``cryptography``, ES256, the keys of
    ``jwks`` and no other, no release receipt, ``iss`` when ``issuer`` is
    given, ``aud``, ``exp`` without leeway, ``nbf``/``iat``, ``policy_result``
    ``pass``); the tenant and the measurement are this releaser's.
    """
    keys = jwks.get("keys") if isinstance(jwks, dict) else None
    if not isinstance(keys, list) or not all(isinstance(k, dict) for k in keys):
        return None, "no verified key to check the token with"
    try:
        claims = _verify_token(token, keys, issuer=issuer, audience=audience, expected_nonce=None,
                               leeway_seconds=0, allow_failed=False,
                               now=int(time.time()) if now is None else now)
    except VerificationError as e:
        return None, str(e)
    if tenant and str(claims.get("tenant_id")) != tenant:
        return None, "the token is for tenant %r" % claims.get("tenant_id")
    if measurements:
        got = measurement_of(claims)
        if got.lower() not in measurements:
            return None, "measurement %r is not one this releaser accepts" % got
    return claims, None


# ── The service ───────────────────────────────────────────────────────


# How long one connection may take to send its request, in seconds.
REQUEST_TIMEOUT_SECS = 10

# The largest request body read: a token and a key, a few kilobytes.
MAX_BODY_BYTES = 64 * 1024


def releaser_server(addr, handler):
    """The HTTP server the releaser runs: one thread per connection, so one
    slow or silent client cannot hold up the others."""
    srv = ThreadingHTTPServer(addr, handler)
    srv.daemon_threads = True
    return srv


def listen_refusal(listen, err):
    """Why the releaser cannot listen on ``listen`` (ADDRESS:PORT), from the
    error its bind raised: the cause named, not a bare errno (``--listen
    10.0.2.2:8101`` on the host would otherwise stop on ``[Errno 99] Cannot
    assign requested address``)."""
    host = listen.rpartition(":")[0].strip("[]") or "127.0.0.1"
    if isinstance(err, socket.gaierror):
        return "--listen %s: %s does not resolve (%s)" % (listen, host, err)
    if err.errno == errno.EADDRNOTAVAIL:
        return ("--listen %s: %s is not an address of this host (%s). Listen on an address of this host: "
                "for a TD on QEMU user networking (an image built with --share-releaser-url "
                "http://10.0.2.2:PORT) that is 127.0.0.1:PORT, which the TD reaches at 10.0.2.2; behind NAT, "
                "0.0.0.0:PORT" % (listen, host, err))
    if err.errno == errno.EADDRINUSE:
        return "--listen %s: the port is already in use on this host (%s): another releaser?" % (listen, err)
    if err.errno == errno.EACCES:
        return "--listen %s: a port below 1024 needs privileges (%s)" % (listen, err)
    return "--listen %s: cannot listen there (%s)" % (listen, err)


def open_listener(listen):
    """The releaser's server bound to ``listen`` (ADDRESS:PORT), its request
    handler set later: bound first, so that an address this host cannot
    listen on stops the releaser before anything is fetched its cause named."""
    host, _, port = listen.rpartition(":")
    if not port.isdigit():
        raise SystemExit("--listen %r: ADDRESS:PORT" % listen)
    try:
        return releaser_server((host.strip("[]") or "127.0.0.1", int(port)), BaseHTTPRequestHandler)
    except OSError as err:
        raise SystemExit(listen_refusal(listen, err)) from None


class NonceBook:
    """Nonces this releaser issued: each good once, for TTL seconds.

    Bound to nothing - not to an enclave, not to a share name - because the
    releaser knows nothing about the caller when it hands one out, and does
    not need to: what the nonce proves is that the result was produced after
    the releaser was asked, and the signature under it says by whom.
    """

    TTL = 300
    MAX_OPEN = 4096  # an unauthenticated GET must not grow memory without bound
    # One address may hold this many at once: without it one caller could
    # take all 4096 and every node's boot would then wait out the TTL. A
    # boot asks one nonce per share; a host of many cVMs behind one address
    # (user networking) shares this bound.
    MAX_PER_ADDRESS = 64

    def __init__(self, ttl=TTL, clock=time.monotonic, max_open=MAX_OPEN, max_per_address=MAX_PER_ADDRESS):
        self.ttl, self.clock, self.max_open, self.max_per_address = ttl, clock, max_open, max_per_address
        self._open = {}  # nonce -> (expiry, address)
        self._per = {}   # address -> nonces open
        self._lock = threading.Lock()

    def _drop(self, nonce):
        exp, addr = self._open.pop(nonce)
        left = self._per.get(addr, 0) - 1
        if left > 0:
            self._per[addr] = left
        else:
            self._per.pop(addr, None)
        return exp

    def issue(self, address=None):
        """-> a fresh nonce for the caller at `address`, or None when too
        many are outstanding, in all or for that address."""
        with self._lock:
            now = self.clock()
            for n in [n for n, (exp, _a) in self._open.items() if exp <= now]:
                self._drop(n)
            if len(self._open) >= self.max_open or self._per.get(address, 0) >= self.max_per_address:
                return None
            # 32 bytes, 43 characters, from the one function that knows the
            # bound the service holds `AttestRequest.nonce` to.
            nonce = new_nonce(32)
            self._open[nonce] = (now + self.ttl, address)
            self._per[address] = self._per.get(address, 0) + 1
            return nonce

    def peek(self, nonce):
        """-> None when `nonce` is open and not expired, else why not.
        Spends nothing: asked before the revocation lookup, so that a
        replayed token costs no request to the control plane."""
        with self._lock:
            got = self._open.get(nonce) if isinstance(nonce, str) else None
            if got is None:
                return "the nonce is not one this releaser issued, or it was already spent"
            if got[0] <= self.clock():
                return "the nonce expired %ds ago" % int(self.clock() - got[0])
            return None

    def spend(self, nonce):
        """-> None when `nonce` was open and is now spent, else why not.

        Removed before the expiry is looked at, so an expired nonce is gone
        either way and a second presentation reads as "not issued".
        """
        with self._lock:
            exp = self._drop(nonce) if isinstance(nonce, str) and nonce in self._open else None
            if exp is None:
                return "the nonce is not one this releaser issued, or it was already spent"
            if exp <= self.clock():
                return "the nonce expired %ds ago" % int(self.clock() - exp)
            return None


def nonce_of(claims):
    """-> (nonce, None) or (None, why). The one nonce the result carries.

    The service writes the same value as `eat_nonce` (RFC 9711) and `nonce`.
    Both are read, and must agree: a token where they differ was not written
    by the service this releaser knows.
    """
    vals = [claims[k] for k in ("eat_nonce", "nonce") if claims.get(k) is not None]
    if not vals:
        return None, ("the token carries no nonce: the agent did not ask this releaser "
                      "for one (an older agent), or the result was replayed")
    if any(not isinstance(v, str) for v in vals) or len(set(vals)) != 1:
        return None, "eat_nonce and nonce are not one string"
    return vals[0], None


# A kid worth a network round trip: an RFC 7638 thumbprint is 43 characters of
# base64url. Anything else is refused without fetching, so a flood of invented
# kids costs nothing.
KID_SHAPE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")


def with_kid(url, kid):
    return "%s%skid=%s" % (url, "&" if "?" in url else "?", urllib.parse.quote(kid, safe=""))


# Said when both are given: one verifies the control plane, the other nothing.
TLS_ONE_OR_THE_OTHER = (
    "--insecure-jwks and --ca-cert: give one or the other. --ca-cert verifies the control plane's "
    "certificate against your CA; --insecure-jwks verifies no certificate at all (testing only)")


def tls_context(insecure, cafile):
    """-> the TLS context the evidence is fetched with.

    None for the system's trust store; the CA in `cafile` (PEM) for a control
    plane under a private CA; no verification at all
    with `insecure`. Both together are refused, and an unreadable CA file is
    named, at start, before anything is fetched.
    """
    if insecure and cafile:
        raise SystemExit(TLS_ONE_OR_THE_OTHER)
    if insecure:
        # Testing only, said by the option's name: no certificate verified.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if cafile:
        try:
            return ssl.create_default_context(cafile=cafile)
        except OSError as e:  # a missing file, or one with no certificate (ssl.SSLError)
            raise SystemExit("--ca-cert %s: not a readable PEM CA certificate: %s" % (cafile, e))
    return None


# Said when one of the pair is given without the other.
RELEASE_PAIR = (
    "--release-key and --release-statements go together: the key verifies the statements, the "
    "statements name the decision-plane measurements the key's holder released (or --release-key "
    "with --release-log, the public log of those statements)")

# Said when neither a measurement nor a release key is given.
NO_DECISION_PLANE = (
    "--signer-evidence needs at least one --decision-plane-measurement, or --release-key with "
    "--release-statements: without either, it would prove only that SOME code runs in a TEE")


def load_release_keys(paths):
    """The pinned release keys, read at start: each a PEM P-256 public key.
    An unreadable or wrong key stops the releaser, named."""
    keys = []
    for path in paths:
        try:
            with open(path, "rb") as fh:
                keys.append(load_public_key(fh.read()))
        except (OSError, ValueError) as e:
            raise SystemExit("--release-key %s: %s" % (path, e)) from None
    return keys


class ReleaseStatements:
    """The decision-plane measurements the statements at `path` name, under
    `keys`: read again at every call, so that a statement added after a
    deployment is taken, and one removed is dropped, without a restart."""

    # A full read (every statement verified, every refusal logged) at most
    # this often while the files stay as they were: the releaser asks for
    # the measurements before every token, an anonymous caller's included.
    REREAD_EVERY = 60

    def __init__(self, path, keys, log=None):
        self.path, self.keys = path, list(keys)
        self.log = log or sys.stderr.write
        self.last_refused = []
        self._seen = None  # (fingerprint, monotonic time, result) of the last full read
        self._seen_lock = threading.Lock()

    def _fingerprint(self):
        """What a change of the statements moves: each candidate file's name,
        size, modification time and inode (the directory's own entry for one
        file). None when it cannot be read, which forces a full read."""
        try:
            p = pathlib.Path(self.path)
            files = sorted(p.glob("*" + STATEMENT_SUFFIX)) if p.is_dir() else [p]
            if len(files) > MAX_STATEMENT_FILES:
                return None
            out = []
            for f in files:
                st = f.stat()
                out.append((f.name, st.st_size, st.st_mtime_ns, st.st_ino))
            return tuple(out)
        except OSError:
            return None

    def measurements(self):
        """-> {measurement: where it was named}. A refused statement is logged
        and widens nothing; an unreadable path names nothing. Read again in
        full when a statement file is added, removed or changed (name, size,
        modification time, inode), and at least every REREAD_EVERY seconds;
        otherwise the last full read's answer."""
        fp = self._fingerprint()
        with self._seen_lock:
            seen = self._seen
            if (fp is not None and seen is not None and seen[0] == fp
                    and time.monotonic() - seen[1] < self.REREAD_EVERY):
                return dict(seen[2])
        out = self._read()
        with self._seen_lock:
            self._seen = (fp, time.monotonic(), dict(out)) if fp is not None else None
        return out

    def _read(self):
        try:
            accepted, refused = read_statements(self.path, self.keys)
        except OSError as e:
            self.log("release statements at %s not readable: %s\n" % (self.path, e))
            self.last_refused = [(self.path, str(e))]
            return {}
        self.last_refused = refused
        for f, why in refused:
            self.log("release statement %s refused: %s\n" % (f, why))
        out = {}
        # A measurement any statement read retires is accepted from none
        # (occam.release_statement.retired_measurements).
        retired = retired_measurements(rel for _f, rel in accepted)
        for f, rel in accepted:
            if rel.decision_plane_measurement in retired:
                self.log("release statement %s not accepted: its decision plane %s is retired by a statement\n"
                         % (f, rel.decision_plane_measurement[:16]))
                continue
            out.setdefault(rel.decision_plane_measurement,
                           "release statement %s (commit %s, released %s)"
                           % (getattr(f, "name", f), rel.commit[:12], rel.released_at))
        return out


# Said when both sources of statements are given.
RELEASE_ONE_SOURCE = (
    "--release-statements and --release-log are two sources of the same statements: give one (the log, "
    "which proves each statement published)")

# Said when --min-statement-age is given without the log that dates a statement.
MIN_AGE_NEEDS_LOG = (
    "--min-statement-age needs --release-log: only the log says since when a statement is published")

# Said when --min-statement-age is given without the file that keeps this
# releaser's own first sight of each statement: a head's issued_at alone is
# the release key holder's word, and a holder can backdate it.
MIN_AGE_NEEDS_STATE = (
    "--min-statement-age needs --release-log-state FILE: the age counts from when this releaser first saw "
    "a statement, which only that file remembers across a restart; a head's issued_at alone is the release "
    "key holder's word and can be backdated")

# Said when --release-log-state is given without the log.
STATE_NEEDS_LOG = "--release-log-state needs --release-log"

# The reader's own retirement of old entries.
MIN_INDEX_NEEDS_LOG = "--release-log-min-index needs --release-log"
MIN_INDEX_NEEDS_STATE = (
    "--release-log-min-index needs --release-log-state FILE: the floor is kept there so that it only moves "
    "forward; without it a restart with a lower value would accept the entries again")
MAX_AGE_NEEDS_LOG = "--max-statement-age needs --release-log: only the log says since when a statement is published"

# Said at start without --min-dp-snp-tcb.
NO_DP_TCB_FLOOR = (
    "  WARNING: no --min-dp-snp-tcb: the decision plane's own SEV-SNP TCB is held to no floor of yours "
    "(its committed, launch and signing-key levels unchecked); pass bl,tee,snp,ucode[,fmc]\n")


def max_statement_age_arg(text):
    """--max-statement-age DAYS: 1 to 3650."""
    try:
        days = float(text)
        check_max_age_days(days)
    except ValueError:
        raise argparse.ArgumentTypeError("%r: a number of days from 1 to 3650" % text) from None
    return days


def min_index_arg(text):
    """--release-log-min-index N: an entry index, 0 or more."""
    try:
        return check_min_index(int(text))
    except ValueError:
        raise argparse.ArgumentTypeError("%r: an entry index of the release log, 0 or more" % text) from None

STATE_VERSION = rl_state_version
# How often a running releaser reads the log on its own: the ONLY reads of
# the log while it serves. A statement published ahead of its
# decision plane is first seen when it is published.
LOG_POLL_SECS = 3600
# The read on demand: when the decision plane's
# genuine evidence (AMD's chain and signature verified) names a measurement
# the last read did not accept - the case right after every deploy, the new
# statement published minutes after the new guests start - the log is read
# again at once, before the claim is answered, at most once every
# FORCED_READ_EVERY seconds whatever asks (the poll's read counts too). 30 s
# is the evidence's own per-kid gap (TeeSigner.REFRESH_EVERY): a booting cVM
# (five claims 10 s apart) gets a fresh read at its first claim and again at
# its fourth, and nobody gets more than 120 reads of the bucket an hour. The
# read is bounded by FORCED_READ_BUDGET_SECS in all, each GET by
# FORCED_READ_GET_TIMEOUT: with the evidence's two fetches of 10 s each, a
# claim is answered within 50 s, under the agent's 60 s request bound.
FORCED_READ_EVERY = 30
FORCED_READ_BUDGET_SECS = 30
FORCED_READ_GET_TIMEOUT = 10


class ReleaseLogStateError(OccamError):
    """A --release-log-state file that cannot be read as this releaser wrote it."""


_utc_text = state_time_text


class ReleaseLog:
    """The decision-plane measurements the release log at `path` publishes,
    under `keys`: a statement accepted once it is under a signed head (and,
    with `min_age_secs`, once both the first head covering it and this
    releaser's own first sight of it are at least that old), and the log
    held to the newest head accepted before.

    The log is read, whole and verified, by :meth:`refresh`: once at start
    and then by the poll thread (:meth:`start_polling`, every
    ``LOG_POLL_SECS``), and by :meth:`read_now`, which the evidence refresh
    calls only when the decision plane's genuine evidence names a
    measurement the last read did not accept, at most once every
    ``FORCED_READ_EVERY`` seconds, so that a claim right after a deploy is
    not refused until the next poll. :meth:`measurements`, which every
    evidence refresh asks, returns the set the last read accepted and reads
    nothing, so that an unauthenticated ``POST /share`` naming an unknown kid
    cannot make the releaser fetch and verify the whole log under its lock.

    `state`, a file path, keeps this releaser's first sight of each statement
    (by leaf hash) and the newest head accepted, across a restart
    (:func:`occam.release_log.load_state`, the format a Relying Party's
    :func:`occam.release_log.trusted_measurements` keeps too). When it does
    not exist yet, the statements in the log at the first read count from
    their head's time (trust on first use of the log as it is then), which
    the releaser says loudly: a state removed between two runs resets that
    memory. Every statement that appears later counts from when it was first
    seen. Without `state` the same is kept in memory only."""

    def __init__(self, path, keys, min_age_secs=0, log=None, now=None, state=None, get=None, clock=None,
                 min_index=0, max_age_secs=None):
        self.path, self.keys, self.min_age_secs = path, list(keys), min_age_secs
        # Entries below min_index are never
        # accepted (kept in the state, only forward), and none older than
        # max_age_secs (None: no limit).
        self.min_index = check_min_index(min_index)
        self.max_age_secs = max_age_secs
        self.excluded = []  # (index, Release, why) the last read left out
        self._own_get = get is None  # the https getter, whose single request read_now bounds
        self.get = get or release_log_https_get
        self.clock = clock or time.monotonic
        self._last_read = float("-inf")  # clock() at the end of the last read, poll's or on demand
        self.held_back = set()  # measurements under a head, held by --min-statement-age at the last read
        self.log = log or sys.stderr.write
        self.now = now or (lambda: datetime.datetime.now(datetime.timezone.utc))
        self.last_refused = []
        self.held = None  # (tree_size, root_hash) of the newest head accepted
        self.first_seen = {}  # leaf hash (hex) -> when this releaser first saw it under a head
        self.bootstrap = True  # the first read takes the log as it is (trust on first use)
        self.state = state
        self._current = {}  # what the last refresh accepted
        # measurement -> the newest issued_at of the first heads covering the
        # entries that name it, among those the last read accepted: so that
        # --max-statement-age ages a measurement out between two reads.
        self._issued = {}
        self._lock = threading.Lock()
        if state is not None:
            self._load_state()

    def _load_state(self):
        try:
            got = load_state(self.state, with_min_index=True)
        except OSError as e:
            raise ReleaseLogStateError("--release-log-state %s: %s" % (self.state, e)) from None
        except ValueError as e:
            raise ReleaseLogStateError("--release-log-state %s: not a state this releaser wrote (%s); move it "
                                       "aside to start again from the log as it is" % (self.state, e)) from None
        if got is None:
            self.log("release log: NO STATE at %s: starting from the log as it is now (trust on first use: "
                     "every statement in it counts from its head's issued_at). If an earlier run of this "
                     "releaser wrote that file, it was removed: stop now and restore it, or a backdated "
                     "statement is taken as old\n" % self.state)
            return
        self.held, self.first_seen, kept = got
        if kept > self.min_index:
            # The floor only moves forward: a lower --release-log-min-index
            # given at a restart does not lower it.
            self.log("release log: --release-log-min-index %d is below the %d the state keeps: %d applied\n"
                     % (self.min_index, kept, kept))
            self.min_index = kept
        self.bootstrap = False

    def _save_state(self):
        save_state(self.state, self.held, self.first_seen, self.min_index)

    def _read(self, now, get=None):
        """The log at `path`: a directory, or the https address
        of its published copy, fetched whole into a temporary directory at
        each read and verified there (occam.release_log.fetch_log)."""
        if str(self.path).startswith("https://"):
            with tempfile.TemporaryDirectory(prefix="occam-release-log-") as t:
                return fetch_log(self.path, os.path.join(t, "log"), self.keys, get=get or self.get, now=now)
        return read_log(self.path, self.keys, now=now)

    def _bounded_get(self, budget):
        """self.get under a deadline `budget` seconds away: refused once it
        has passed, and each request of the default getter bounded by what
        is left (at most FORCED_READ_GET_TIMEOUT)."""
        end = self.clock() + budget

        def get(url):
            left = end - self.clock()
            if left <= 0:
                raise ReleaseLogError("log", "%s: the read on demand took more than %d s" % (url, budget))
            if self._own_get:
                return self.get(url, timeout=min(left, FORCED_READ_GET_TIMEOUT))
            return self.get(url)
        return get

    def measurements(self):
        """-> {measurement: where it was published}, as the last
        :meth:`refresh` accepted it ({} before the first, and after a
        refusal of the log), less any that --max-statement-age has aged out
        since: an age passes without a read. Reads nothing."""
        current, issued = dict(self._current), self._issued
        if self.max_age_secs is None:
            return current
        now = self.now()
        return {m: w for m, w in current.items()
                if m not in issued or (now - issued[m]).total_seconds() <= self.max_age_secs}

    def refresh(self):
        """Read the log, verify it and keep what it publishes; -> the new
        {measurement: where}, {} on any refusal of the log."""
        with self._lock:
            self._current = self._measurements()
            self._last_read = self.clock()
            return dict(self._current)

    def read_now(self, wanted, every=FORCED_READ_EVERY, budget=FORCED_READ_BUDGET_SECS):
        """The read on demand: the log read again
        at once because the decision plane's genuine evidence names
        `wanted` (hex), a measurement the last read did not accept. At most
        one read every `every` seconds, whatever asks: inside that window it
        reads nothing, and a caller arriving while a read is in flight waits
        for it and takes its set. The read is bounded by `budget` seconds.
        Every rule of :meth:`refresh` holds (each statement verified under
        the release key, the log held to the state's newest head, a fork or a
        state not written refusing every measurement, the minimum age counted
        from first sight), with one difference: a log that cannot be read or
        does not verify keeps the set of the read before, which a later read
        may replace; it never widens it. One line logged per call. -> True
        when `wanted` is accepted after it."""
        wanted = wanted.lower()
        with self._lock:
            ago = self.clock() - self._last_read
            if ago < every:
                ok = wanted in self._current
                self.log("release log not read again for decision plane %s: read %.0f s ago (at most once "
                         "every %d s); %s\n" % (wanted[:16], ago, every,
                                                "accepted by that read" if ok else "not accepted by that read"))
                return ok
            try:
                got = self._measurements(get=self._bounded_get(budget), keep_on_read_failure=True)
            finally:
                self._last_read = self.clock()
            if got is None:
                ok = wanted in self._current
                self.log("release log read again for decision plane %s: the log could not be read or did not "
                         "verify (%s); the previous set kept (%d measurement(s)), %s\n"
                         % (wanted[:16], self.last_refused[0][1] if self.last_refused else "?",
                            len(self._current), "accepted" if ok else "still refused"))
                return ok
            self._current = got
            if wanted in got:
                outcome = "now accepted (%s)" % got[wanted]
            elif wanted in self.held_back:
                outcome = "in the log, still refused: held by --min-statement-age"
            else:
                outcome = "still refused: no statement in the log names it"
            self.log("release log read again for decision plane %s (its evidence named a measurement not "
                     "accepted): %d measurement(s) accepted, %s\n" % (wanted[:16], len(got), outcome))
            return wanted in got

    def _measurements(self, get=None, keep_on_read_failure=False):
        now = self.now()
        try:
            rlog = self._read(now, get)
        except (ReleaseLogError, OSError) as e:
            self.log("release log at %s refused: %s\n" % (self.path, e))
            self.last_refused = [(self.path, str(e))]
            return None if keep_on_read_failure else {}
        newest = rlog.newest
        hashes = rlog.leaf_hashes()
        if self.held is not None:
            size, root = self.held
            if extends_problem(rlog, self.held):
                why = ("the log no longer extends the head of size %d (root %s) this releaser accepted: a "
                       "rewritten or forked log; every measurement refused until it extends that head again"
                       % (size, root))
                self.log("release log at %s refused: %s\n" % (self.path, why))
                self.last_refused = [(self.path, why)]
                return {}
        record_first_sight(rlog, now, self.first_seen, self.bootstrap)
        self.bootstrap = False
        self.held = (newest.tree_size, newest.root_hash)
        if self.state is not None:
            try:
                self._save_state()
            except OSError as e:
                why = "--release-log-state %s not written (%s): every measurement refused" % (self.state, e)
                self.log("release log at %s refused: %s\n" % (self.path, why))
                self.last_refused = [(self.path, why)]
                return {}
        self.last_refused = []
        out = {}
        # The one rule (occam.release_log.accepted_statements), aged from the
        # later of the head's time and this releaser's first sight.
        excluded = []
        accepted, held = accepted_statements(rlog, now, self.min_age_secs, first_seen=self.first_seen,
                                             min_index=self.min_index, max_age_secs=self.max_age_secs,
                                             excluded=excluded)
        self.excluded = excluded
        for i, rel, why in excluded:
            self.last_refused.append(("entry %d" % i, why))
            self.log("release log entry %d (decision plane %s) not accepted: %s\n"
                     % (i, rel.decision_plane_measurement[:16], why))
        self.held_back = {rel.decision_plane_measurement for _i, rel, _since, _age in held}
        for i, rel, since, age in held:
            why = ("in the log since %s (its head issued %s, first seen here %s), %.1f day(s), under the "
                   "%.1f --min-statement-age asks"
                   % (_utc_text(since), rlog.published_at(i).issued_at, _utc_text(self.first_seen[hashes[i].hex()]),
                      age / 86400, self.min_age_secs / 86400))
            self.last_refused.append(("entry %d" % i, why))
            self.log("release log entry %d (decision plane %s) not yet accepted: %s\n"
                     % (i, rel.decision_plane_measurement[:16], why))
        issued = {}
        for i, rel, _since in accepted:
            at = rlog.published_at(i).issued()
            m = rel.decision_plane_measurement
            issued[m] = max(issued.get(m, at), at)
        self._issued = issued
        for i, rel, since in accepted:
            out.setdefault(rel.decision_plane_measurement,
                           "release log entry %d (commit %s, released %s, in the log since %s)"
                           % (i, rel.commit[:12], rel.released_at, _utc_text(since)))
        return out

    def start_polling(self, every=LOG_POLL_SECS):
        """Read the log every `every` seconds in a daemon thread, so that a
        statement is first seen when it is published. Returns the thread."""
        def loop():
            while True:
                time.sleep(every)
                try:
                    self.refresh()
                except Exception as e:  # noqa: BLE001 - a poll never kills the releaser
                    self.log("release log poll failed: %s\n" % e)
        t = threading.Thread(target=loop, name="release-log-poll", daemon=True)
        t.start()
        return t


def min_statement_age_arg(text):
    try:
        days = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError("%r is not a number of days" % text) from None
    if days != days or not 0 <= days <= 365:
        raise argparse.ArgumentTypeError("a number of days from 0 to 365")
    return days


def check_release_options(args):
    """The combination rules of --decision-plane-measurement, --release-key,
    --release-statements, --release-log and --min-statement-age, at start,
    before anything is read or fetched."""
    keys = getattr(args, "release_key", None) or []
    statements = getattr(args, "release_statements", None)
    log_dir = getattr(args, "release_log", None)
    if statements and log_dir:
        raise SystemExit(RELEASE_ONE_SOURCE)
    if getattr(args, "min_statement_age", 0) and not log_dir:
        raise SystemExit(MIN_AGE_NEEDS_LOG)
    if getattr(args, "release_log_state", None) and not log_dir:
        raise SystemExit(STATE_NEEDS_LOG)
    if getattr(args, "min_statement_age", 0) and not getattr(args, "release_log_state", None):
        raise SystemExit(MIN_AGE_NEEDS_STATE)
    if getattr(args, "release_log_min_index", 0) and not log_dir:
        raise SystemExit(MIN_INDEX_NEEDS_LOG)
    if getattr(args, "release_log_min_index", 0) and not getattr(args, "release_log_state", None):
        raise SystemExit(MIN_INDEX_NEEDS_STATE)
    if getattr(args, "max_statement_age", None) is not None and not log_dir:
        raise SystemExit(MAX_AGE_NEEDS_LOG)
    if bool(keys) != bool(statements or log_dir):
        raise SystemExit(RELEASE_PAIR)
    if not args.decision_plane_measurement and not keys:
        raise SystemExit(NO_DECISION_PLANE)


class TeeSigner:
    """The keys measured decision planes prove they hold, each verified before use."""

    REFRESH_EVERY = 30  # seconds before the same kid may cost another fetch
    MIN_GAP = 2         # seconds between any two fetches
    MAX_KEYS = 8        # replicas x reboots worth remembering

    def __init__(self, url, measurements, insecure, cafile=None, statements=None, dp_snp_tcb=None):
        self.url, self.measurements, self.insecure = url, measurements, insecure
        # --min-dp-snp-tcb: the floor every
        # decision-plane evidence is held to, pinned or named by a statement.
        self.dp_snp_tcb = dp_snp_tcb
        # A ReleaseStatements, read again at every verification.
        self.statements = statements
        self.named = {}
        self.key_measurement = {}  # kid -> the measurement its evidence proved
        self.context = tls_context(insecure, cafile)
        self.keys = {}  # kid -> jwk, oldest first
        self.tried = {}
        self.last = float("-inf")
        # The keys and the fetch times are this object's, shared by every
        # request thread: the lock guards them, and is never held across a
        # fetch, so a slow control plane does not hold up the shares of keys
        # already verified.
        self._local = threading.local()
        self._lock = threading.RLock()
        self.refresh(force=True)

    @property
    def _refresh_trusted(self):
        """The trusted measurements of the refresh this thread runs (None outside one)."""
        return getattr(self.__dict__.get("_local"), "trusted", None)

    @_refresh_trusted.setter
    def _refresh_trusted(self, value):
        self.__dict__.setdefault("_local", threading.local()).trusted = value

    @property
    def jwks(self):
        """The keys a token may be verified with NOW: before they are
        returned, every cached key is held to the measurements trusted at
        this moment (:meth:`forget_unstated`), so that a decision plane
        retired, or aged out, since its key was verified is refused even
        while its running guests keep presenting the same kid."""
        with self._lock:
            self.forget_unstated()
            return {"keys": list(self.keys.values())}

    def revocation_base(self):
        """The control plane the revocation lookup is asked of: --signer-evidence
        without its `/.well-known/signer-evidence` path (and any query), the
        root where api-gw mounts the public lookup too."""
        parts = urllib.parse.urlsplit(self.url)
        path = parts.path
        if path.endswith(SIGNER_EVIDENCE_PATH):
            path = path[: -len(SIGNER_EVIDENCE_PATH)]
        else:
            path = ""
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path.rstrip("/"), "", ""))

    def revocation_refusal(self, claims):
        """None when the control plane answers `not_listed` for the token's
        jti; the reason otherwise, a revoked result and no answer alike."""
        base = self.revocation_base()
        try:
            check_url(base)  # https, or http to a loopback address only
            status = _result_revocation_at(base, claims.get("jti"), timeout=10, context=self.context)
        except (RevocationCheckFailed, VerificationError, ValueError) as e:
            return "revocation status unknown, refused (fail closed): %s" % e
        if status.revoked:
            return "the result %s is revoked (%s at %s)" % (status.subject, status.reason, status.revoked_at)
        return None

    def _fetch(self, url):
        status, body = https_fetch(url, timeout=10, limit=MAX_PUBLIC_BYTES, context=self.context)
        if status != 200:
            raise OSError("%s answered %d" % (url, status))  # a refusal of the fetch, as a network one
        return body

    def trusted_measurements(self):
        """The measurements a decision plane's evidence may prove: those
        pinned by value, and those a valid release statement names now."""
        trusted = [m.lower() for m in self.measurements]
        self.named = self.statements.measurements() if self.statements is not None else {}
        return trusted + [m for m in self.named if m not in trusted]

    def forget_unstated(self):
        """With release statements: forget the keys of a decision plane no
        statement names any more (a statement removed to retire it), so
        that its running guests are refused too, not only its next boot.
        Measurements pinned by value never change while the releaser runs:
        without statements this forgets nothing."""
        if self.statements is None:
            return
        trusted = set(self._trusted())
        with self._lock:
            for kid, meas in list(self.key_measurement.items()):
                if meas not in trusted:
                    self.keys.pop(kid, None)
                    self.key_measurement.pop(kid, None)
                    sys.stderr.write("signer key %s forgotten: no release statement names its measurement %s "
                                     "now\n" % (kid, meas))

    def _trusted(self):
        """The trusted measurements of the refresh in progress, computed once
        for it, or now outside one."""
        t = self._refresh_trusted
        return t if t is not None else self.trusted_measurements()

    def _verify(self, evidence):
        trusted = self._trusted()
        if not trusted:
            raise VerificationError("no decision-plane measurement is trusted: no --decision-plane-measurement, "
                                    "and no release statement under your key verifies")
        floor = getattr(self, "dp_snp_tcb", None)
        if floor is None:
            return verify_signer_evidence(evidence, trusted_measurements=trusted)
        return verify_signer_evidence(evidence, trusted_measurements=trusted, snp_tcb_floor=floor)

    def _verify_after_log_read(self, evidence, untrusted):
        """Genuine evidence of a measurement not trusted: with a release log, read it again now
        (:meth:`ReleaseLog.read_now`, at most once every FORCED_READ_EVERY
        seconds), then verify the same evidence once more under the
        measurements trusted after it. Without a log, or when the read still
        does not name the measurement, the refusal stands as it was."""
        read_now = getattr(self.statements, "read_now", None)
        if read_now is None or not read_now(untrusted.measurement.hex()):
            raise untrusted
        self._refresh_trusted = self.trusted_measurements()
        self.forget_unstated()
        return self._verify(evidence)

    def _refusal_types(self):
        return (VerificationError, OSError, ValueError)

    def _may_fetch(self, kid):
        now = time.monotonic()
        if now - self.last < self.MIN_GAP:
            return False
        if now - self.tried.get(kid, float("-inf")) < self.REFRESH_EVERY:
            return False
        if len(self.tried) > 256:
            self.tried.clear()
        self.last, self.tried[kid] = now, now
        return True

    def refresh(self, kid=None, force=False):
        """Fetch and verify evidence; -> True when a key under `kid` is now trusted.

        With a kid, `?kid=<kid>` first - the HA contract, where each replica's
        evidence is served by its kid - then the plain URL. A refusal leaves
        the keys already verified as they were: never widened, and never
        emptied by a bad document.
        """
        if not force:
            if kid is not None and not (isinstance(kid, str) and KID_SHAPE.match(kid)):
                return False
            with self._lock:
                if not self._may_fetch(kid):
                    return False
        refused = self._refusal_types()
        # Once per refresh, whatever the URLs asked, kept for this thread.
        # With a release log this reads the poll's cached set, never the log.
        # The fetches and the verification run outside the lock; only
        # installing a key takes it.
        self._refresh_trusted = self.trusted_measurements()
        try:
            return self._refresh(kid, force, refused)
        finally:
            self._refresh_trusted = None

    def _refresh(self, kid, force, refused):
        self.forget_unstated()
        urls = [self.url] if kid is None else [with_kid(self.url, kid), self.url]
        why = None
        for url in urls:
            try:
                evidence = self._fetch(url)
                try:
                    key = self._verify(evidence)
                except UntrustedMeasurement as e:
                    key = self._verify_after_log_read(evidence, e)
            except refused as e:
                why = "%s: %s" % (url, e)
                sys.stderr.write("signer evidence not usable from %s\n" % why)
                continue
            with self._lock:
                self.keys.pop(key.kid, None)
                self.keys[key.kid] = key.jwk
                self.key_measurement[key.kid] = key.report.measurement.hex()
                while len(self.keys) > self.MAX_KEYS:
                    self.keys.pop(next(iter(self.keys)))
            meas = key.report.measurement.hex()
            sys.stderr.write("signer evidence verified: kid %s, measurement %s%s\n"
                             % (key.kid, meas, ", named by " + self.named[meas] if meas in self.named else ""))
            if kid is None or key.kid == kid:
                return True
            why = "%s served evidence for kid %s, not %s" % (url, key.kid, kid)
        if force:
            raise SystemExit("the decision plane's evidence does not verify: %s" % why)
        return False


def kid_of(token):
    """The ``kid`` of a token's header, or None when it has none or does not decode."""
    try:
        kid = _decode_jws(token)[2].get("kid")
    except VerificationError:
        return None
    return kid if isinstance(kid, str) else None


def make_handler(shares, args, tee, nonces):
    """The request handler: tokens under `tee`'s verified keys, nonces from `nonces`.

    Both are required: there is no path that trusts a fixed JWKS, skips the
    nonce or answers the share in the clear.
    """
    if tee is None or nonces is None:
        raise ValueError("the releaser needs a TeeSigner and a NonceBook")
    class Handler(BaseHTTPRequestHandler):
        # Per-connection socket timeout: without it, a connection that sends
        # nothing, or a node that dies mid-POST, holds its handler forever.
        timeout = REQUEST_TIMEOUT_SECS

        def log_message(self, fmt, *a):
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % a))

        def _json(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):  # noqa: N802 - BaseHTTPRequestHandler's spelling
            if self.path.rstrip("/") == "/nonce":
                nonce = nonces.issue(self.client_address[0])
                if nonce is None:
                    return self._json(503, {"error": "too many nonces outstanding; retry"})
                return self._json(200, {"nonce": nonce, "expires_in": nonces.ttl})
            # 405 with a sentence, not the stock 501.
            #
            # Something will probe this port - a readiness check, a browser, a
            # curious operator - and "Unsupported method ('GET')" repeated in
            # the log says nothing about what the port is for. This does.
            self._json(405, {
                "error": "GET /nonce, then POST /share with {name, attestation_jwt}",
                "service": "occam share releaser",
            })

        def do_POST(self):  # noqa: N802 - BaseHTTPRequestHandler's spelling
            if self.path.rstrip("/") != "/share":
                return self._json(404, {"error": "not found"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                return self._json(400, {"error": "body is not JSON"})
            if n < 0 or n > MAX_BODY_BYTES:
                return self._json(413, {"error": "a request body is at most %d bytes" % MAX_BODY_BYTES})
            try:
                req = json.loads(self.rfile.read(n))
            except Exception:
                return self._json(400, {"error": "body is not JSON"})
            if not isinstance(req, dict):
                return self._json(400, {"error": "body is not a JSON object"})

            name = req.get("name")
            if not isinstance(name, str) or name not in shares:
                # Same refusal as a failed verification, deliberately: telling
                # a caller which names exist turns this into a directory.
                sys.stderr.write("refused: no share named %r\n" % name)
                return self._json(403, {"error": "refused"})

            token = req.get("attestation_jwt")
            if not isinstance(token, str):
                token = ""
            # A kid the verified key does not carry: the guest may have
            # rebooted. Re-verify its evidence, then decide on that key.
            # tee.jwks holds every cached key to the decision planes trusted
            # now: a retired one's key is forgotten here, before the token.
            kid = kid_of(token)
            jwks = tee.jwks
            if not _has_key(jwks, kid):
                tee.refresh(kid)
                jwks = tee.jwks
            claims, why = verify_eat(
                token, jwks, args.audience, args.tenant, args.measurement,
                issuer=getattr(args, "issuer", None),
            )
            if claims is not None and args.policy_signer:
                why = check_policy_claim(claims, args.policy_signer, args.min_set_epoch)
                if why:
                    claims = None
            # The tenant's SEV-SNP TCB floor, before the
            # nonce: a result refused for its TCB spends none.
            snp_floor = getattr(args, "min_snp_tcb", None)
            if claims is not None and snp_floor:
                why = snp_tcb_refusal(claims, snp_floor)
                if why:
                    claims = None
            # The platform's posture against the security bulletins, before
            # the nonce: a result refused for it spends none.
            show = getattr(args, "show_advisories", False)
            if claims is not None and show:
                sys.stderr.write("advisories of %s (attestation %s): %s\n"
                                 % (claims.get("enclave_id") or claims.get("ueid"), claims.get("jti"),
                                    advisories_text(claims)))
            if claims is not None:
                why = posture_refusal(claims, getattr(args, "refuse_advisory", None),
                                      getattr(args, "require_posture", None))
                if why:
                    claims = None
            # The GPU requirement, before the nonce: a
            # result refused for its GPUs spends none.
            gpu_count = getattr(args, "require_gpu", None)
            gpu_shares = getattr(args, "gpu_share", None) or []
            needs_gpus = bool(gpu_count) and (not gpu_shares or name in gpu_shares)
            if claims is not None and needs_gpus:
                why = gpu_refusal(claims, gpu_count, getattr(args, "gpu_hwmodel", None) or [])
                if why:
                    claims = None
            # The nonce looked at, not spent, before the revocation lookup:
            # a replayed token (its nonce spent, foreign or expired) costs no
            # request to the control plane.
            if claims is not None:
                nonce, why = nonce_of(claims)
                why = why or nonces.peek(nonce)
                if why:
                    claims = None
            # Revocation, last before the nonce: a revoked result, or one
            # whose status the control plane does not answer, spends none.
            if claims is not None:
                why = tee.revocation_refusal(claims)
                if why:
                    claims = None
            if claims is not None:
                # Last of the checks on the token, so a forged or foreign
                # token never spends a nonce; first before the release, so a
                # genuine one spends it whatever happens next.
                nonce, why = nonce_of(claims)
                why = why or nonces.spend(nonce)
                if why:
                    claims = None
            if claims is None:
                sys.stderr.write("refused %r: %s\n" % (name, why))
                return self._json(403, {"error": "refused"})

            # Wrapped, never in the clear. A valid result is not a secret: it
            # is stored, and served to an administrator, so answering the
            # share to whoever presents one handed it to an operator who also
            # holds OKMS - and so the whole key. The share goes
            # to the key the enclave's quote committed to, named in a result
            # the measured decision plane signed.
            wrapped, why = wrap_for_enclave(claims, req.get("recipient_pubkey_b64"),
                                            shares[name], req.get("recipient_pubkey_xwing_b64"),
                                            getattr(args, "require_wrap_v2", False),
                                            req.get("recipient_pubkey_mlkem1024p384_b64"),
                                            getattr(args, "require_wrap_v3", False))
            if wrapped is None:
                sys.stderr.write("refused %r: %s\n" % (name, why))
                return self._json(403, {"error": "refused"})
            if not snp_floor:
                tcb_note = ""
            elif snp_floor_applies(claims):
                tcb_note = ", SEV-SNP committed TCB >= %s" % snp_tcb_floor_text(snp_floor)
            else:
                tcb_note = ", a TDX result: --min-snp-tcb not applied"
            sys.stderr.write(
                "released %r to enclave %s (attestation %s), wrapped to its quote-bound key%s%s\n"
                % (name, claims.get("enclave_id") or claims.get("ueid"), claims.get("jti"),
                   ", with %d GPU(s) verified" % len(claims.get("gpu_claims") or [])
                   if needs_gpus else "", tcb_note)
            )
            return self._json(200, {"wrapped": wrapped})

    return Handler


# Said instead of argparse's "unrecognized arguments", so that a command line
# naming the removed option learns why it stopped working.
JWKS_REMOVED = (
    "--jwks was removed: it released the share in the clear and trusted "
    "every key the operator publishes, including the OKMS key the operator can sign "
    "with, so the 2-of-2 split protected nothing against the operator. Use "
    "--signer-evidence https://<cp>/.well-known/signer-evidence with "
    "--decision-plane-measurement <96 hex>: the share is then answered only against a "
    "key a measured decision plane proved it holds, wrapped to the enclave's quote-bound key")


def refuse_removed_options(argv):
    """Refuse --jwks and its flag before argparse sees them, whatever else is given."""
    removed = ("--jwks", "--i-accept-that-the-operator-can-sign")
    for a in argv:
        if a.split("=", 1)[0] in removed:
            raise SystemExit(JWKS_REMOVED)


def check_gpu_options(args, shares):
    """Refuse GPU options that say nothing, at start, before anything is fetched.

    --gpu-hwmodel or --gpu-share without --require-gpu would read as a GPU
    requirement and impose none; a --gpu-share naming no --share would leave
    the share meant to require the GPUs without the requirement.
    """
    if not args.require_gpu:
        for option, given in (("--gpu-hwmodel", args.gpu_hwmodel), ("--gpu-share", args.gpu_share)):
            if given:
                raise SystemExit("%s needs --require-gpu N: alone it requires no GPU" % option)
        return
    unknown = [n for n in args.gpu_share if n not in shares]
    if unknown:
        raise SystemExit("--gpu-share %s names no --share: the share meant to require the GPUs "
                         "would be served without the requirement" % ", ".join(unknown))


#: Said when --customer-keys lacks the checks that, in that mode, only this
#: releaser makes: oCCAM holds no share of a customer-key image,
#: so nothing behind this releaser stops a whole key going to another image or
#: another tenant.
CUSTOMER_KEYS_NEED = (
    "--customer-keys needs --tenant, --measurement and --policy-signer: the files served are whole keys, "
    "oCCAM holds no share of them, and this releaser is the only gate. Without --measurement any passing cVM "
    "of the tenant gets them, whatever image it runs; without --tenant, any tenant's cVM on that control "
    "plane; without --policy-signer, a result under any policy the operator wrote, not one your key signed")


def check_customer_keys(args):
    """Refuse --customer-keys without the tenant, the measurement and the
    tenant's policy signer, at start."""
    if args.customer_keys and (not args.tenant or not args.measurement or not args.policy_signer):
        raise SystemExit(CUSTOMER_KEYS_NEED)


@_cli.interruptible
def main(argv=None):
    """The releaser's command line; ``argv`` defaults to ``sys.argv[1:]``.
    Serves until interrupted (``occam-image releaser`` calls it with the
    argument list it built from ``registration.json``)."""
    argv = list(sys.argv[1:] if argv is None else argv)
    refuse_removed_options(argv)
    ap = argparse.ArgumentParser(
        description=__doc__.split("\n")[0],
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--signer-evidence", metavar="URL", required=True,
                    help="https://<cp>/.well-known/signer-evidence: accept ONLY the key a measured "
                         "decision plane proves it holds (needs --decision-plane-measurement)")
    ap.add_argument("--decision-plane-measurement", action="append", default=[], metavar="HEX96",
                    help="a 48-byte decision-plane measurement you accept (repeatable)")
    ap.add_argument("--release-key", action="append", default=[], metavar="FILE",
                    help="a release key's public half (PEM, P-256; repeatable, e.g. across a rotation): accept "
                         "every decision-plane measurement a release statement it signed names (needs "
                         "--release-statements)")
    ap.add_argument("--release-statements", metavar="PATH",
                    help="a release statement (DSSE, occam.release_statement), or a directory of *.dsse.json, "
                         "read again at every evidence refresh (needs --release-key)")
    ap.add_argument("--release-log", metavar="DIR|URL",
                    help="the release log (occam.release_log: entries/, heads/), a directory or the https address "
                         "of its published copy (the discovery document's release_log), in place of "
                         "--release-statements: a statement accepted only once published under a signed head, "
                         "the log held append-only; read at start, every hour by a poll, and at once (at most "
                         "every 30 s) when the decision plane's genuine evidence names a measurement not yet "
                         "accepted (needs --release-key)")
    ap.add_argument("--min-statement-age", type=min_statement_age_arg, default=0, metavar="DAYS",
                    help="with --release-log: accept a decision-plane measurement only once its statement has "
                         "been in the log this many days, counted from the later of its head's issued_at and "
                         "this releaser's first sight of it (needs --release-log-state; default 0, off)")
    ap.add_argument("--release-log-state", metavar="FILE",
                    help="with --release-log: the file (written 0600) keeping when this releaser first saw "
                         "each statement and the newest head it accepted, across restarts; required with "
                         "--min-statement-age. Created at the first read: the statements then in the log "
                         "count from their head's time (trust on first use)")
    ap.add_argument("--release-log-min-index", type=min_index_arg, default=0, metavar="N",
                    help="with --release-log and --release-log-state: accept no entry of the log below index N "
                         "(your own retirement of old decision planes); kept in the state file, so it only "
                         "moves forward (default 0)")
    ap.add_argument("--max-statement-age", type=max_statement_age_arg, default=None, metavar="DAYS",
                    help="with --release-log: accept no statement whose first head is older than DAYS "
                         "(1 to 3650; default: no limit)")
    ap.add_argument("--min-dp-snp-tcb", type=snp_tcb_floor_arg, metavar="BL,TEE,SNP,UCODE[,FMC]",
                    help="hold every decision-plane evidence (pinned or named by a release statement) to this "
                         "SEV-SNP TCB floor: its committed and launch levels and its VCEK's level, component by "
                         "component, FMC when both name one (occam.signer_evidence.snp_tcb_problem)")
    ap.add_argument("--policy-signer", metavar="THUMBPRINT",
                    help="require the token's `policy` claim to be signed under this RFC 7638 thumbprint")
    ap.add_argument("--min-set-epoch", type=int, default=1,
                    help="with --policy-signer: the oldest policy-set epoch accepted (default 1)")
    ap.add_argument("--audience", required=True, help="the aud your tokens carry")
    ap.add_argument("--issuer", default=None,
                    help="the iss your tokens carry (https://<domain>/api); checked when given")
    ap.add_argument("--tenant", "--tenant-id", dest="tenant", help="refuse tokens for any other tenant")
    ap.add_argument("--measurement", action="append", default=[], type=measurement_arg,
                    help="accept only these measurements, whole: 96 hex for SEV-SNP and TDX, "
                         "64 for a 32-byte value (repeatable)")
    ap.add_argument("--share", action="append", required=True, metavar="NAME=FILE",
                    help="a share to serve, base64url in FILE (repeatable)")
    ap.add_argument("--listen", default="127.0.0.1:8099",
                    help="ADDRESS:PORT the releaser binds, as the cVMs reach it (default: %(default)s)")
    ap.add_argument("--ca-cert", metavar="FILE",
                    help="the control plane's CA certificate (PEM), when a private CA issued its TLS "
                         "certificate: the signer evidence is fetched verifying it against this CA")
    ap.add_argument("--insecure-jwks", action="store_true",
                    help="skip TLS verification when fetching the signer evidence (testing only; "
                         "the name predates the removal of --jwks)")
    ap.add_argument("--min-snp-tcb", type=snp_tcb_floor_arg, metavar="BL,TEE,SNP,UCODE[,FMC]",
                    help="answer a share only on a SEV-SNP result whose committed TCB "
                         "(cpu_claims.snp_tcb.committed) meets this floor, component by component, "
                         "FMC when both name one (occam.verify.require_snp_tcb); a TDX result is "
                         "not held to it. Or a level per generation, Turin=0,0,1,71;Siena=0,0,30,0: "
                         "each result held to its platform's, a platform not named refused")
    ap.add_argument("--show-advisories", action="store_true",
                    help="print each verified result's security advisories (cpu_claims.tcb_posture, recomputed "
                         "against this SDK's baseline: occam.tcb_posture.list_advisories); refuses nothing")
    ap.add_argument("--refuse-advisory", action="append", default=[], metavar="ID",
                    help="answer a share only on a result whose platform meets this security bulletin "
                         "(AMD-SB-3059 for instance; repeatable): occam.verify.require_tcb_posture")
    ap.add_argument("--require-posture", choices=["current"],
                    help="current: answer a share only on a platform current on every bulletin of the "
                         "baseline; unknown (a generation a bulletin gives no value for) is refused")
    ap.add_argument("--require-wrap-v2", action="store_true",
                    help="answer a share only to an enclave whose verdict names its X-Wing key "
                         "(enclave_encryption_key_xwing), wrapped with secret_wrap v2 (HPKE, X-Wing, "
                         "hybrid post-quantum); an older agent that registers no X-Wing key gets nothing. Without "
                         "it a share is wrapped v2 whenever the verdict names an X-Wing key, v1 otherwise")
    ap.add_argument("--require-wrap-v3", action="store_true",
                    help="answer a share only to an enclave whose verdict names its MLKEM1024-P384 key "
                         "(enclave_encryption_key_mlkem1024p384), wrapped with secret_wrap v3 (HPKE, "
                         "ML-KEM-1024 and P-384, hybrid post-quantum, the CNSA 2.0 parameter set); an older "
                         "agent that registers no such key gets nothing. Without it a share is wrapped v3 "
                         "whenever the verdict names that key")
    ap.add_argument("--require-gpu", type=gpu_count_arg, metavar="N",
                    help="answer a share only on a result whose GPUs the service verified (NRAS or its own verification), at least N "
                         "(1 to 16; occam.verify.require_gpu): a GPU image's weights share")
    ap.add_argument("--gpu-hwmodel", action="append", default=[], metavar="H",
                    help="with --require-gpu: a chip name you accept, NRAS's hwmodel compared exactly "
                         "(repeatable; GB100 in NVIDIA's published Blackwell vectors; pin one only "
                         "once read from your own GPUs); none accepts any")
    ap.add_argument("--customer-keys", action="store_true",
                    help="the files given with --share are WHOLE keys of a customer-key image (occam-image "
                         "--key-mode customer), of which oCCAM holds no share: requires --tenant, "
                         "--measurement and --policy-signer, this releaser being the only gate (occam-image releaser "
                         "passes all four)")
    ap.add_argument("--gpu-share", action="append", default=[], metavar="NAME",
                    help="with --require-gpu: the shares that require the GPUs (repeatable); "
                         "without it, every share")
    args = _cli.finish(ap, "occam-share-releaser").parse_args(argv)
    if args.insecure_jwks and args.ca_cert:
        raise SystemExit(TLS_ONE_OR_THE_OTHER)  # before a share is read
    _cli.warn_insecure(args, "insecure_jwks", _cli.INSECURE_JWKS_WARNING)
    check_release_options(args)
    check_customer_keys(args)  # before a share is read
    release_keys = load_release_keys(args.release_key)

    # measurement_arg has already refused every other length, and lowercased.

    shares = {}
    for entry in args.share:
        name, _, path = entry.partition("=")
        if not name or not path:
            raise SystemExit("--share takes NAME=FILE, got %r" % entry)
        shares[name] = open(path, encoding="utf-8").read().strip()
    check_gpu_options(args, shares)

    statements = None
    if release_keys:
        if args.release_log:
            try:
                statements = ReleaseLog(args.release_log, release_keys, int(args.min_statement_age * 86400),
                                        state=args.release_log_state, min_index=args.release_log_min_index,
                                        max_age_secs=check_max_age_days(args.max_statement_age))
            except ReleaseLogStateError as e:
                raise SystemExit(str(e)) from None
            where = "--release-log %s" % args.release_log
        else:
            statements = ReleaseStatements(args.release_statements, release_keys)
            where = "--release-statements %s" % args.release_statements
        # The log's first read; afterwards only its poll reads it.
        named = statements.refresh() if args.release_log else statements.measurements()
        if not named and not args.decision_plane_measurement:
            raise SystemExit("%s: no release statement verifies under your --release-key%s"
                             % (where, "".join("; %s: %s" % (f, why) for f, why in statements.last_refused)))
        if args.release_log:
            statements.start_polling()
    # The address first: one this host cannot listen on is
    # named now, not after the evidence has been fetched and verified. The
    # port is held meanwhile; a connection waits in the kernel's queue and is
    # served once the handler is set below.
    srv = open_listener(args.listen)
    # Verified at startup, and again only for a kid it does not know - each
    # time against AMD's chain and your measurement list, never on the word
    # of whoever serves the document.
    try:
        tee = TeeSigner(args.signer_evidence, args.decision_plane_measurement, args.insecure_jwks,
                        cafile=args.ca_cert, statements=statements, dp_snp_tcb=args.min_dp_snp_tcb)
    except BaseException:
        srv.server_close()
        raise

    sys.stderr.write(
        "share-releaser: %d share(s), %d verified signer key(s), audience %s, tenant %s\n"
        % (len(shares), len(tee.keys), args.audience, args.tenant or "(any)")
    )
    sys.stderr.write("  listening on %s\n" % args.listen)
    if args.ca_cert:
        sys.stderr.write("  the control plane's certificate verified against the CA in %s\n" % args.ca_cert)
    if release_keys:
        sys.stderr.write("  decision-plane measurements named by release statements in %s, under %d release "
                         "key(s)%s; %s\n"
                         % (args.release_log or args.release_statements, len(release_keys),
                            ", AND the %d pinned by value" % len(args.decision_plane_measurement)
                            if args.decision_plane_measurement else "",
                            "the log read every %d s by a poll, and at once (at most every %d s) for a decision "
                            "plane not yet accepted" % (LOG_POLL_SECS, FORCED_READ_EVERY)
                            if args.release_log else "read again at every evidence refresh"))
    if not args.measurement:
        sys.stderr.write(
            "  no --measurement given: any enclave whose attestation passed, in\n"
            "  %s, gets the share. Name the measurements you expect.\n"
            % ("tenant %s" % args.tenant if args.tenant else "ANY tenant")
        )
    if not args.tenant:
        sys.stderr.write("  WARNING: no --tenant given: a result for any tenant of this control plane is "
                         "accepted; pass --tenant <your tenant id>\n")
    if args.customer_keys:
        sys.stderr.write("  customer keys: each --share is a WHOLE key, oCCAM holds no share; only tenant %s and "
                         "the measurements named get them\n" % args.tenant)
    if args.policy_signer:
        sys.stderr.write("  requiring a signed policy under %s, epoch >= %d\n"
                         % (args.policy_signer, args.min_set_epoch))
    if args.min_dp_snp_tcb:
        sys.stderr.write("  holding the decision plane's own SEV-SNP TCB to >= %s (committed, launch, its VCEK)\n"
                         % snp_tcb_floor_text(args.min_dp_snp_tcb))
    else:
        sys.stderr.write(NO_DP_TCB_FLOOR)
    if args.release_log_min_index or args.max_statement_age is not None:
        sys.stderr.write("  release log entries accepted from index %d, %s\n"
                         % (statements.min_index if statements is not None else args.release_log_min_index,
                            "at most %g day(s) old" % args.max_statement_age
                            if args.max_statement_age is not None else "of any age"))
    if args.min_snp_tcb:
        sys.stderr.write("  requiring a SEV-SNP committed TCB >= %s (component by component; "
                         "a TDX result is not held to it)\n" % snp_tcb_floor_text(args.min_snp_tcb))
    if args.refuse_advisory or args.require_posture or args.show_advisories:
        base = tcb_posture.packaged_baseline()
        sys.stderr.write("  security-bulletin baseline revision %d (sha256 %s)%s%s%s\n"
                         % (base.revision, base.digest,
                            ", requiring %s met" % ", ".join(args.refuse_advisory) if args.refuse_advisory else "",
                            ", requiring a current posture" if args.require_posture else "",
                            ", showing each result's advisories" if args.show_advisories else ""))
        check_posture_options(args)
    if args.require_wrap_v2:
        sys.stderr.write("  requiring secret_wrap v2: a verdict naming no X-Wing key gets nothing\n")
    if args.require_wrap_v3:
        sys.stderr.write("  requiring secret_wrap v3: a verdict naming no MLKEM1024-P384 key gets nothing\n")
    if args.require_gpu:
        sys.stderr.write("  requiring >= %d GPU(s) verified (hwmodel %s) for %s\n"
                         % (args.require_gpu, ", ".join(args.gpu_hwmodel) or "any",
                            "share(s) " + ", ".join(args.gpu_share) if args.gpu_share else "every share"))
    sys.stderr.write("  requiring a nonce from GET /nonce in every token (%ds, single use)\n"
                     % NonceBook.TTL)
    srv.RequestHandlerClass = make_handler(shares, args, tee, NonceBook())
    srv.serve_forever()


if __name__ == "__main__":
    main()
