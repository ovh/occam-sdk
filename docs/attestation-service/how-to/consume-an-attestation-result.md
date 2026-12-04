---
title: "Consume an attestation result"
excerpt: "The Relying Party side - the part most integrations get wrong"
updated: 2026-11-11
status: built
---

# Consume an attestation result

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

**Purpose:** validate an Attestation Result - an ES256 JWT - and make a trust
decision from it, offline, with no credential on the oCCAM service.
**Who:** the Relying Party: your service, your releaser, or a third party the
workload hands its result to.

> **Status: built.** Every check below runs against the deployed service.
> Results issued on SEV-SNP hardware have been verified with the Python SDK
> (1.1.0, the current release, installed from its signed release), and the
> TDX claims `cpu_claims.tdx` and `cpu_claims.intel_tcb` were observed on a
> live TDX result - including results signed inside
> the measured decision-plane guests and checked against that guest's key
> alone, results carrying a tenant-signed `policy` claim, and both answers of
> the public revocation lookup. What is not yet available - the agent's
> local socket in a cVM image, a published Rust crate - is listed under
> [Not yet available](#not-yet-available). Read
> [the EAT profile](../reference/eat-profile.md) for what a result asserts,
> and what it does not.

This is the page to get right. A Relying Party that validates badly turns a
cryptographic proof into a decorative one, and the failure is silent -
everything keeps working, and nothing is being proven.

## Before you start

- An attestation result, as a JWT. Your workload obtains it (the agent
  receives it in its `/v1/attest` response) and presents it to you.
- The service's discovery document, `$OCCAM/.well-known/attestation-service`,
  and network reach to the URLs it names.
- A JWT library that verifies signatures - not a base64 decoder - or the
  [Python SDK](../../sdk-python/README.md), whose `occam.verify` makes the
  checks below with one dependency, `cryptography` (≥ 50.0.1).
- A nonce you generated for this attestation, if you want freshness (check 3).
- The list of measurements you approve, and, if the tenant signs its
  policies, its key's thumbprint - your own decisions, never read from the
  service.

## In one command

The SDK ships the whole sequence as a script; it is the fastest way to see
what each check says about a real token:

```bash
# any machine with the checkout (examples/ is in the SDK's sdist, not in the wheel)
python examples/relying_party_verify.py \
    --issuer "$ISSUER" \
    --token-file result.jwt \
    --nonce "$NONCE_YOU_ISSUED" \
    --measurement <96 hex: a build you approve> \
    --policy-signer <thumbprint> --min-set-epoch <N> \
    --check-revocation
```

`--issuer` is the discovery document's `issuer` (with its `/api` suffix);
`--audience` defaults to the document's `audience`; `--no-nonce` replaces
`--nonce` when you knowingly accept a replayable result;
`--policy-digest NAME=<64 hex>` repeats. Expected output:

```text
service      oCCAM Attestation Service <version>, region eu-west-gra
result key   tee  (run verify_decision_plane.py: the JWKS alone does not prove this)
policy       <name> digest <first 16 hex>… epoch <N>
enclave      <enclave id>
tee / meas.  SEV_SNP <96 hex>
tcb_status   NotPublished  (not UpToDate: NotPublished = AMD publishes none; Unknown = a fault)
revocation   not_listed
ACCEPTED
```

Exit 0 means every requested check passed; 1 prints `REFUSED: <the rule that
failed>`; 2 is a usage error. The script verifies against the published
JWKS; with `result_signer = tee`, first run
[Verify the decision plane](verify-the-decision-plane.md) and verify against
the key it returns. The rest of this page is what the script does, check by
check, for your own code.

## What you are validating

A JWT signed **ES256**. Which key signs it is published as `result_signer`:

| `result_signer` | The key | Verify against |
|---|---|---|
| `okms` | a regional key in OVHcloud KMS - only when the deployment writes `OCCAM_RESULT_SIGNER=okms` (the chart does, for the api-gw pods) | `/.well-known/jwks.json` |
| `tee` | a key generated inside a measured decision-plane guest, one per guest - api-gw's default; a process with no SEV-SNP report then refuses to start rather than fall back | the key `/.well-known/signer-evidence?kid=<kid>` proves - and no other. See [Verify the decision plane](verify-the-decision-plane.md) |

You never query oCCAM's database, and you do not need access to the tenant
the result belongs to. Verification is offline, and a result can be handed to
a third party who can check it independently.

**Read the issuer and the audience from the discovery document.** The issuer
is `https://<domain>/api` by default - **not** the bare endpoint - and the
audience is a deployment-wide **list**, `audience`. The well-known routes are
served both at the root and under the issuer's path, so
`{iss}/.well-known/jwks.json` works.

```bash
curl -s "$OCCAM/.well-known/attestation-service" | jq '{issuer, audience, jwks_uri, revocation_uri, result_signer}'
```

## The claims you will read

```text
iss, sub (enclave id), jti, iat, nbf, exp, aud[] the envelope; nbf = iat
eat_profile, ueid, eat_nonce                     RFC 9711
nonce                                            same value as eat_nonce, when one was supplied
region, tee_type, enclave_id, tenant_id
cpu_claims.tee                                   SEV_SNP | TDX
cpu_claims.measurement                           hex, whole - 96 for SEV-SNP/TDX (EAT profile v2;
                                                 an older v1 result carries the first 64)
cpu_claims.tcb_status                            UpToDate | SwHardeningNeeded | NotPublished | Unknown | …
cpu_claims.snp_tcb                               SEV-SNP TCB: reported, current, committed, launch
cpu_claims.intel_tcb                             TDX: what Intel's verdict rests on - fmspc, pce_id, pce_svn,
                                                 sgx_tcb_components, tee_tcb_svn (TDX), tcb_info, level, tdx_module
                                                 (TDX), qe_status
cpu_claims.tdx                                   TDX: mrtd, rtmr0..rtmr3, lower-case hex; measurement is the digest of
                                                 mrtd and rtmr0-2
gpu_claims                                       null on a CPU result and on a CPU-only composite one (v2);
                                                 an array, one per GPU NRAS accepted, under /eat/profile/v3
                                                 check it with require_gpu
policy_result                                    pass (a failed attestation issues no result)
policy_id
policy                                           {id, name, digest, set_epoch, signer} - signed mode only
enclave_encryption_key                           the key the quote commits to, when the agent sent one
```

There is **no top-level `measurement`**, `signer`, `svn` or `tcb_date`. A
Relying Party reading the flat shape gets `KeyError` at best and fails open at
worst. `nbf`, equal to `iat`, is in every result; a result issued by an older service carries none.

`exp` is `iat` plus the lifetime of the policy that decided -
`attestation_ttl_secs`, which the policy API refuses outside [60, 86400] s;
an older row stored outside it is still clamped into that range at issue, and 3600 s applies
only when the policy's row cannot be read. Read `exp`; never assume the hour.

An enclave bound to no policy, of a tenant that signs none, is refused -
"no policy applies to this enclave: attach one, or sign a policy set" - so
a result always says `pass`. An older service passed such an enclave with
`policy_result: no-policy`; a `no-policy` token can only be one of those.

## The checks

Skip any one of them and the guarantee is void. In order of how often they
are missed:

### 1. Pin the algorithm

```python
claims = jwt.decode(token, key, algorithms=["ES256"])   # never from the header
```

Reading `alg` from the token lets the token choose how it is verified, which
is how `alg: none` and HMAC-with-the-public-key confusions happen.

### 2. Check `iss` and `aud`

Pin the `issuer` and require your own identifier in `aud`, both from the
discovery document. A result issued for another service is a valid token that
says nothing about **your** trust decision.

### 3. Check the nonce you generated

```python
if claims.get("eat_nonce") != my_nonce:
    raise ValueError("the result does not carry the nonce I drew")
```

The difference between "this enclave attested successfully at some point"
and "this enclave is attesting to me, now". Your nonce reaches a result only
through the agent's `/v1/attest` body - there is no operator endpoint that
injects one - so your workload has to pass it to its agent. Without it, a
result is replayable for its whole lifetime. The evidence itself is fresh
regardless: every report commits to a server nonce spent once.

**Getting your nonce into a result, today.** Two paths are observed. The
share releaser's: a releaser serves `GET /nonce`, the agent attests afresh
with that nonce for each secret it asks for, and the releaser refuses a
result whose `eat_nonce` it did not issue - see
[Release a secret](release-a-secret.md#splitting-the-secret-so-occam-cannot-release-it-alone).
The same pattern fits any release service of yours that the agent calls. For
a workload that wants a nonce-bound result for some other Relying Party, the
agent's local workload socket, off unless the agent's environment sets
`OCCAM_AGENT_SOCKET=/run/occam/agent.sock` (and, optionally,
`OCCAM_AGENT_SOCKET_GROUP=<group>`): a Unix socket, mode 0660, where a
process on the node sends `POST /attest {"nonce":"<11 to 86 characters of base64url, 8-64 bytes>"}`
and receives `200 {attestation_jwt, attestation_id, tcb_status, nonce}`
with your nonce as `eat_nonce`, or `422` for a nonce outside that bound.
Observed: a 3-byte nonce refused `422`, two nonces each carried by its
own verified result. Without a nonce of yours,
accept the result knowing it is replayable until `exp`.

### 4. Check the verdict and the substance

```python
if claims["policy_result"] != "pass":
    raise ValueError("the policy did not pass")
if claims["cpu_claims"]["measurement"] not in APPROVED_MEASUREMENTS:
    raise ValueError("not a measurement I approved")
if claims["cpu_claims"]["tcb_status"] not in ACCEPTED_TCB_STATUSES:
    raise ValueError("a TCB status I do not accept")
```

- **`no-policy` is not `pass`.** The service no longer issues it (an
  unbound enclave of an unsigned tenant is refused), but an older token may still carry it: it
  meant nothing beyond the enrolment whitelist was judged. Refuse it.
- **Decide your TCB statuses explicitly.** Every SEV-SNP result carries
  `NotPublished` - AMD publishes no signed TCB document - so requiring
  `UpToDate` refuses every token this deployment issues. Accept
  `NotPublished` and `Unknown` **separately**: the first is a fact about the
  manufacturer, the second means this service failed to obtain a status that
  exists, and accepting it is accepting a broken verifier. The serde spelling
  is `SwHardeningNeeded`, lower-case `w`. `cpu_claims.snp_tcb` carries the
  levels if you want your own floor; the Python SDK's
  `occam.verify.require_snp_tcb` applies one with the operator floor's rule.
- **On TDX, `cpu_claims.intel_tcb` says what the one word rests on** -
  observed live on a TDX result; it is absent on SEV-SNP and from an older verifier, so read it with `.get()` and
  treat its absence as "not available", not as a pass. `level` is the published Intel
  level the platform matched (the one `tcb_status` was computed from), with
  Intel's `status` verbatim, its `tcb_date` and its `advisory_ids` (omitted
  when empty); `tcb_info` names the document (`issue_date`, `next_update`,
  `tcb_evaluation_data_number`); on TDX `tdx_module` is the module's level;
  `qe_status` is the Quoting Enclave's verdict. Your own rule, for example:

  ```python
  intel = claims["cpu_claims"].get("intel_tcb")
  if intel is not None:
      if set(intel["level"].get("advisory_ids", [])) & REFUSED_ADVISORIES:
          raise ValueError("an advisory I refuse applies to this platform")
      if intel["level"].get("tcb_date", "") < OLDEST_TCB_DATE:   # RFC 3339, compares as text
          raise ValueError("the platform's TCB level is older than I accept")
  ```

  The field list is in [the EAT profile](../reference/eat-profile.md#claims-specific-to-this-profile).
- **On TDX, the measurement is the TD measurement, and `cpu_claims.tdx`
  says what it covers** - *an older service put the MRTD alone in
  `measurement` and emitted no `tdx`.* `measurement` is
  `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` - firmware,
  launch configuration, kernel, command line and initrd - and `tdx` carries
  the five registers (RTMR3 too, covered by nothing). Pin the TD
  measurement; when a TD stops matching, the registers say which part moved
  (a kernel update moves RTMR1). The Python SDK checks the two agree:

  ```python
  from occam.tdx_measurement import claims_agree
  if claims["cpu_claims"]["tee"] == "TDX" and "tdx" in claims["cpu_claims"]:
      if not claims_agree(claims["cpu_claims"]):
          raise ValueError("the measurement is not the one of the registers the result carries")
  ```

  `claims_agree` returns `False` when `tdx` is absent: absence proves nothing.
- Checking the measurement again is defence in depth against a policy being
  loosened without your knowledge, and costs nothing.

### 5. Check the signed policy, if the tenant signs its policies

```python
pol = claims.get("policy")
if pol is None:                                    # absent = unsigned mode
    raise ValueError("the result names no signed policy")
if pol["signer"] != TENANT_KEY_THUMBPRINT:          # a key registered in the tenant's place
    raise ValueError("the policy set was not signed by the tenant's key")
if pol["set_epoch"] < MIN_EPOCH:                    # a rollback to an older set
    raise ValueError("an older policy set than the one I pinned")
if pol["digest"] != SIGNED_DIGESTS.get(pol["name"]):  # the policy you expected
    raise ValueError("not the policy I expected")
```

With the SDK, `occam.require_signed_policy(result, signer=…, digests=…,
min_set_epoch=…)` makes the same four checks. Why each pin exists is in
[Sign your policies](sign-your-policies.md#what-a-relying-party-pins).

### 6. Check revocation

```bash
test "$(curl -s "$OCCAM/.well-known/revocations/$JTI" | jq -r .status)" \
     = revoked && echo REVOKED
```

Read `status`, not the status code: every answer is a `200`. `not_listed` is
**not** an endorsement - it means *oCCAM has not revoked this `jti`*, and it
is also the answer for a `jti` that was never issued, deliberately, so the
endpoint is not an oracle. A `503` means the list could not be read: that is
"unknown", not "not revoked". Both answers have been watched on the live
deployment. The shell line above treats a failed `curl` as not revoked; in
Python, `occam.check_revocation(result)` (run against the live service) makes the call and raises `RevocationCheckFailed`
on a `503`, any other status, or a body that is not the service's answer about
that `jti`.

**`exp` is not enough.** An enclave can be revoked while a result it holds is
unexpired. Short lifetimes bound the damage; the revocation check removes it.

## If you terminate mTLS from an agent yourself

The checks above are about a **token**. If your service also accepts a TLS
connection from an oCCAM agent and validates its client certificate, you hold
a second object, and chain validation is not its check: a certificate stays
valid under the tenant CA for its whole TTL.

```bash
SERIAL=$(openssl x509 -in "$PEER_CERT" -noout -serial | cut -d= -f2)
test "$(curl -s "$OCCAM/.well-known/revocations/certificates/$SERIAL" \
        | jq -r .status)" = revoked && echo REVOKED
```

Same rules as the `jti` lookup; the SDK's
`check_certificate_revocation(issuer, serial)` takes the serial as an integer
from `cryptography.x509` or as OpenSSL's hex, and fails closed the same way
(run against the live service). A `revoked` answer is cacheable for five
minutes; `not_listed` is `no-store`. Lower case, `0x`, `:` separators and zero
padding are all normalised - about one serial in 128 is 19 octets rather
than 20, because DER drops a leading zero octet.

A re-issue (a renewal, or a restarted agent re-enrolling) revokes the
certificates it supersedes, with `revoked_by =
enrollment-svc:superseded-at-renewal`, so a superseded certificate answers
`revoked` here.

This lookup was observed on the live deployment for a superseded
certificate, answering `{"status":"revoked", …}` (a superseded certificate's
reason reads `superseded`). How a certificate gets revoked is in
[Revoke an enclave](revoke-an-enclave.md#revoking-a-single-certificate).

## A complete verifier

### Python SDK

```python
import json, urllib.request
from occam import VerifyOptions, audience_from_discovery, check_revocation, fetch_jwks, verify_result, VerificationError

meta = json.load(urllib.request.urlopen(f"{OCCAM}/.well-known/attestation-service"))
ISSUER, AUDIENCE = meta["issuer"], audience_from_discovery(meta)   # None if it lists several: pick yours
_jwks = fetch_jwks(ISSUER)                       # cache it; refresh on an unknown kid

def trust(token: str, nonce: str) -> dict:
    # refuses a result whose policy_result is not pass (occam.verify.PolicyNotPassed)
    r = verify_result(token, _jwks, VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=nonce))
    if r.measurement not in APPROVED:            # read from cpu_claims
        raise VerificationError("measurement not approved")
    if r.tcb_status not in ACCEPTED_TCB_STATUSES:
        raise VerificationError(r.tcb_status)
    if check_revocation(r).revoked:              # no answer raises RevocationCheckFailed
        raise VerificationError("revoked")
    return r.other
```

In `tee` mode, build `_jwks` from the key the signer evidence proves, not from
`fetch_jwks` - see
[Verify the decision plane](verify-the-decision-plane.md#4-verify-results-against-that-key-and-that-key-only).

`verify()` pins ES256 (and refuses `none`), requires the pinned `iss`, your
`aud`, an integer `exp`, and - when you pass one - the `nonce`. It keeps
claims it does not know in `result.other`. `result.measurement` and
`result.tcb_status` are read from `cpu_claims`, where the service writes them;
`result.signed_policy` is the `policy` claim. `result.signer` is `None`: the
service emits no top-level `signer`, and the tenant's key is
`result.signed_policy["signer"]`.

### PyJWT

```python
import jwt
from jwt import PyJWKClient

_jwks = PyJWKClient(meta["jwks_uri"], cache_keys=True)

def trust(token: str, nonce: str) -> dict:
    key = _jwks.get_signing_key_from_jwt(token).key
    claims = jwt.decode(
        token, key,
        algorithms=["ES256"],                                   # 1. pinned
        audience=meta["audience"][0], issuer=meta["issuer"],    # 2. ours
        options={"require": ["exp", "iss", "aud", "sub", "jti"]},
    )
    if claims.get("eat_nonce") != nonce:                         # 3. freshness
        raise Untrusted("nonce mismatch")
    if claims["policy_result"] != "pass":                        # 4. verdict
        raise Untrusted(claims["policy_result"])
    if claims["cpu_claims"]["measurement"] not in APPROVED:
        raise Untrusted("measurement not approved")
    if is_revoked(claims["jti"]):                                # 6. revocation
        raise Untrusted("revoked")
    return claims
```

`options={"require": [...]}` matters: an absent claim is not a claim that
passed, and libraries differ on whether they enforce a missing `exp`.

### Rust - `occam-verify`

**Not distributed publicly.** `occam-verify` is the service's own Rust
Relying Party client, the *independent* reimplementation the secret-release
path is cross-checked against. It is not published, in a registry or in a
public repository: the Python SDK is the Relying Party library you can
depend on. Its interface, for an operator who ships it to you:

```rust
use occam_verify::{verify, RevocationCheck, VerifyOptions};

let result = verify(token, &cached_jwks, &VerifyOptions {
    issuer: discovered_issuer.clone(),          // from /.well-known/attestation-service
    audience: my_audience.clone(),
    expected_nonce: Some(my_nonce.clone()),     // no Default: this is a decision
})?;
let url = RevocationCheck::for_result(&result).url;   // check 6 is yours to fetch
```

It reads `eat_nonce` and does no networking (a public release and a
signer-evidence check are under [Not yet available](#not-yet-available)).
For `result_signer = tee`, verify
the signer evidence with the Python SDK first, then pass the one key it
returns to this crate as the JWKS.

## Caching, and what not to cache

**Cache the key set.** The JWKS is served with a one-hour cache in `okms` mode
and five minutes in `tee` mode; refresh on an unknown `kid`. In `tee` mode
each guest's key changes at every boot of that guest: on an unknown `kid`,
re-run the evidence check for that `kid`, never just accept the new key.

**Do not cache the verdict** longer than the result's remaining lifetime, and
key it on the `jti` so a revocation check can invalidate it.

## Failure modes, and what each one should mean

| Situation | What it means | What to do |
|---|---|---|
| Signature invalid | Forged, corrupted, or signed by a key you do not trust | Refuse. Do not retry. Alert |
| `kid` unknown | Key rotation, a guest reboot in `tee` mode, another guest, or the wrong issuer | Refresh the JWKS - or verify that `kid`'s signer evidence - once, then refuse |
| `exp` passed | A stale result | Request a fresh attestation |
| `aud` mismatch | A result for someone else | Refuse, and alert: it usually means a token was relayed |
| `nonce` mismatch | Replay, or a bug in your own request path | Refuse |
| `policy_result` anything but `pass` | A failed attestation issues no result, so this is not a token this service issues today | Refuse. The tenant reads why an attestation failed in `fail_reason` (`GET /api/v1/attestations`, `GET /api/v1/enclaves/{id}/history`) |
| `policy_result: no-policy` | A token issued by an older service: nothing but the enrolment whitelist was judged | Refuse |
| `policy` absent where you require it | The tenant is not (or no longer) in signed mode | Refuse |
| `tcb_status: Unknown` | oCCAM could not obtain a status that exists | Refuse. Fail-closed working as designed |
| Revocation lookup answers `revoked` | The enclave was revoked, or the certificate superseded or revoked | Refuse; cache the answer up to five minutes |
| Revocation lookup answers `503`, or `RevocationCheckFailed` | The list could not be read: unknown, not "not revoked" | Refuse, or retry; never accept on it |
| `claims_agree` is `False` on a TDX result | `cpu_claims.tdx` is absent (an older verifier) or does not hash to `measurement` | Refuse when you require the registers |
| `UnknownSignerKid` in `tee` mode | No live guest recorded that `kid` (`404 OCCAM_ERR_015`) | Refuse; the guest that signed it is gone, ask for a fresh result |
| `UntrustedMeasurement` in `tee` mode | The guest that signed is genuine but of a build you do not pin (often the previous one, for a few minutes after a deployment) | Refuse; ask for a fresh result, or pin the new build once recomputed |
| JWKS unreachable | oCCAM or the network is down | Serve from cache if fresh; otherwise **refuse rather than degrade** |

The last row is the design decision worth making explicitly and writing
down. Everything else follows from it.

## Security notes

- **The JWKS says which key signed, not who can use it.** With
  `result_signer = okms` the key is in OVHcloud KMS and the operator can sign
  with it. Only the [decision-plane evidence](verify-the-decision-plane.md)
  takes the operator out of the signing path.
- **A result is evidence, not a credential.** It is stored in cleartext and
  readable by an administrator (`GET /api/v1/attestations/{id}/jwt`); a
  secret released against it is wrapped to the enclave's key, so possessing
  a result opens nothing. Do not use one as a bearer token for your own API.
- **Pin, do not discover, what matters.** The discovery document is the
  operator's statement; take the issuer and audience from it once, and keep
  the approved measurements, the TCB statuses you accept and the tenant's
  key thumbprint in your own configuration.
- **Fail closed everywhere.** An absent claim, an unreadable revocation list
  and an unreachable JWKS are refusals, not passes.

## Go further

- [Attestation result claims](../reference/attestation-result-claims.md)
- [Verify the decision plane](verify-the-decision-plane.md) - who holds the key
- [Sign your policies](sign-your-policies.md) - the `policy` claim
- [Release a secret against an attestation](release-a-secret.md)
- [Revoke an enclave](revoke-an-enclave.md)
- [The Python SDK kit](../../sdk-python/README.md) - `04-verify-results`
- [API reference - Attestation Results and Revocation](../reference/api-reference.md#attestation-results)
- [Statuses](../reference/statuses.md)

## Not yet available

- **The agent's local socket in a cVM image.** The
  socket ([check 3](#3-check-the-nonce-you-generated)) is off unless the
  agent's environment sets `OCCAM_AGENT_SOCKET` (`/etc/occam/agent.env`), and
  `occam-image build` has no option that sets it in a cVM's measured
  `agent.env`. It was observed once, on a guest launched from the
  repository's scripts, with the variable set in the guest's service manager
  for that run. Tracked in the
  [capability matrix](../../as-built/capability-matrix.md) (Relying Party
  nonce) and `workload_socket.rs`.
- **A public release of `occam-verify`.** The crate is in no registry and
  no public repository; use the Python SDK, or the checks above in your own
  language.
- **Signer-evidence verification in Rust.** `occam-verify` does not
  check the decision plane's evidence; the Python SDK is the only
  implementation. Tracked in the
  [capability matrix](../../as-built/capability-matrix.md).
- **A verified TCB verdict on SEV-SNP.** Every SEV-SNP result carries
  `NotPublished`, because AMD publishes no signed TCB status document - not a
  missing feature of this service, but no `UpToDate` will appear on SEV-SNP.
  Use `cpu_claims.snp_tcb` for your own floor (`occam.verify.require_snp_tcb`,
  or `--min-snp-tcb` on your share releaser for a split secret). See
  [Statuses](../reference/statuses.md).
