---
title: "oCCAM - Attestation result claims"
excerpt: "The result token, field by field, and where it must go to be interoperable"
updated: 2026-12-03
status: built
---

# Attestation result claims

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

The Attestation Result oCCAM issues, claim by claim: its type, when it is
present, what it means and what a Relying Party does with it. The
verification procedure and what the result does not assert are in
[the EAT profile](eat-profile.md).

This page documents the token **as emitted** (`occam_shared::types::AttestationClaims`,
`api-gw/src/jwt.rs`, `rest/attest.rs`); what the target asked for and the
service does not emit is listed under [Not yet available](#not-yet-available).

## Before you start

| You need | Where it comes from |
|---|---|
| An Attestation Result | Issued on every passing `POST /v1/attest`, persisted with its `jti` and expiry, and served to the tenant by `GET /api/v1/attestations/{id}/jwt` (audited `attestation.jwt_accessed`) |
| The issuer, audience and signing mode | `GET $OCCAM/.well-known/attestation-service` - `issuer`, `audience`, `result_signer` |
| Optional: the Python SDK, `occam-sdk` 1.1.0 | `occam.verify.verify` returns an `AttestationResult` with `measurement`, `tcb_status`, `tdx` and `signed_policy` read from where the service writes them |

## Reading a result

1. **Get one** with a tenant token:

   ```bash
   curl -s "$OCCAM/api/v1/attestations/$ATTESTATION_ID/jwt" \
     -H "Authorization: Bearer $TOKEN"
   ```

   SDK: `client.get_attestation_jwt(attestation_id)`.

2. **Verify it before reading any claim** - signature, `iss`, `aud`, `exp`,
   `nonce` - as [the EAT profile](eat-profile.md#verifying-a-result) sets
   out. SDK: `occam.verify.verify(token, jwks, VerifyOptions(issuer=…,
   audience=…, expected_nonce=…))`.

3. **Read the payload.** Abridged, a SEV-SNP result of a tenant that signs
   its policies:

   ```json
   { "iss": "https://…/api", "sub": "<enclave id>", "jti": "<uuid>",
     "iat": 1759564800, "nbf": 1759564800, "exp": 1759568400,
     "aud": ["https://…/api"], "region": "eu-west-gra",
     "tee_type": "SEV_SNP", "enclave_id": "<enclave id>", "tenant_id": "<uuid>",
     "ueid": "01<enclave id, hex, no dashes>",
     "eat_profile": "https://…/api/eat/profile/v2",
     "nonce": "<your nonce>", "eat_nonce": "<your nonce>",
     "cpu_claims": { "tee": "SEV_SNP", "tcb_status": "NotPublished",
                     "measurement": "<96 hex>", "snp_tcb": { … } },
     "gpu_claims": null,
     "policy_result": "pass", "policy_id": "<uuid>",
     "policy": { "id": "…", "name": "prod", "digest": "…", "set_epoch": 12, "signer": "…" },
     "enclave_encryption_key": "BJx3…" }
   ```

## What the token is

A JWT signed **ES256**. Which key signs it is a deployment mode, and the
discovery document `/.well-known/attestation-service` says which one in
`result_signer`:

| `result_signer` | The signing key | `kid` |
|---|---|---|
| `okms` (written explicitly on the api-gw pods by the chart; api-gw's own default is `tee`) | `REGION_<region>_JWT_SIGN`, in OVHcloud KMS. The private half never leaves OKMS - and whoever holds this control plane's OKMS credentials can use it | the key name |
| `tee` | A P-256 key generated inside a measured SEV-SNP decision-plane guest that runs `api-gw`, `verifier-svc` and `policy-engine`, bound into that guest's report and published at `/.well-known/signer-evidence`. **Each guest has its own key, and it changes at every boot** | the RFC 7638 thumbprint of the key |

The public half is at `$OCCAM/.well-known/jwks.json` in both modes; in `tee`
mode the JWKS lists every live guest's key and deliberately not the OKMS one.
A Relying Party that wants the `tee` property verifies the signer evidence for
the result's `kid` first (`/.well-known/signer-evidence?kid=`) - see
[the attested decision plane](attested-decision-plane.md) - and then accepts
the result under that key only.

Validation is offline: a Relying Party checks a signature and reads claims,
without querying oCCAM and without access to the tenant.

## Standard claims

| Claim | Type | Present | Meaning |
|---|---|---|---|
| `iss` | string | always | The issuing control plane - the discovery document's `issuer`, with its `/api` suffix. Pin it |
| `sub` | string | always | The enclave id |
| `aud` | array of strings | always | Who this result is **for**: `OCCAM_ATTESTATION_AUDIENCE` (comma-separated, defaulting to the issuer), configured per deployment and published as the discovery document's `audience`. Not set from the request. Refuse a result that does not name you |
| `iat` | number | always | Issued at, Unix seconds |
| `nbf` | number | always | Not before, equal to `iat` (a v1 result may carry none) |
| `exp` | number | always | Expiry. `exp − iat` is the deciding policy's `attestation_ttl_secs`, 60 to 86400 s: the policy API refuses any other value, an older row is clamped into the range at issuance, and 3600 is the fallback when the deciding policy's row cannot be read (`result_ttl_secs`). Read it; never assume the hour. The bounds and the default are published as `result_lifetime` in the discovery document and the EAT profile |
| `jti` | UUID string | always | The result's id - the handle for [revocation](api-reference.md#revocation) |

All seven are required by the served profile (`claims_required`, with `ueid`
and `eat_profile`). Enforce their presence explicitly rather than relying on
library defaults, which differ.

## EAT claims (RFC 9711)

| Claim | Type | Present | Meaning |
|---|---|---|---|
| `eat_profile` | string | always | `{iss}/eat/profile/v2`, built from the issuer so it resolves in every deployment. See [the EAT profile](eat-profile.md) |
| `ueid` | string | always | `01` (type RAND) followed by the enclave UUID in hex, without dashes |
| `eat_nonce` | string | when a nonce was supplied | The Relying Party's nonce. Skipped when absent, not `null` |
| `eat_nonce_bound` | boolean | when the quote committed to `eat_nonce` | `true`: the enclave's quote committed to the Relying Party's nonce (attestation binding v2). Absent, never `false`, on a result of an agent built before it. See [the EAT profile](eat-profile.md#the-nonce-in-the-quote) |

## Identity claims

| Claim | Type | Present | Meaning |
|---|---|---|---|
| `enclave_id` | UUID string | always | Equal to `sub` |
| `tenant_id` | UUID string | always | The tenant whose fleet the enclave belongs to |
| `region` | string | always | The region that appraised it, e.g. `eu-west-gra` |
| `tee_type` | string | always | The TEE verified: `SEV_SNP` or `TDX` for every result an agent obtains today (the TEE it enrolled as), or a composite type (see [GPU claims](#gpu-claims)). `SGX` is not supported |

## Freshness

| Claim | Type | Present | Meaning |
|---|---|---|---|
| `nonce` | string | when a nonce was supplied | The value the Relying Party supplied, echoed - the same value as `eat_nonce`, under the proprietary name kept for existing Relying Parties. **This is what makes the result about *now***. Skipped when absent |

A result without a nonce the Relying Party chose is replayable for its
whole lifetime. Requiring it is the single most effective check a Relying
Party makes.

> **Two nonces, two jobs.** The service's own nonce - `POST /v1/nonce`,
> single-use, 300 s - makes the *evidence* fresh: the quote commits to
> `SHA256(nonce ‖ enclave_id)`, and the service spends each nonce exactly once
> in a single `UPDATE` whose `WHERE` holds every condition, so two concurrent
> submissions cannot both succeed across replicas. The quote's 64-byte user
> data is that binding followed either by 32 zero bytes or, when the agent
> sends its encryption key, by `SHA256(encryption_pubkey)`
> (`occam_shared::attest_binding::attest_user_data_with_key`).
>
> The `nonce` claim is the **Relying Party's** nonce, which proves freshness
> to *you*. The emitted token carries it as `nonce` and as `eat_nonce`. The
> agent obtains one from a configured share releaser for each secret it
> claims (observed on every share release). A result
> the agent obtains for itself in its periodic cycle carries none.
>
> A result whose quote committed to your nonce says so: `eat_nonce_bound: true` (present only when true). An agent that relays your nonce declares attestation binding v2 and its quote commits to `SHA256("occam/attest-binding/v2\0" ‖ u32_be(len) ‖ server_nonce ‖ enclave_id ‖ u32_be(len) ‖ your nonce)`; the service checks that commitment before it signs. Without the claim, the result was obtained by an agent built before binding v2: the service echoed your nonce, the hardware did not sign it, and its freshness rests on the service's database. Require `eat_nonce_bound` (`VerifyOptions(require_bound_nonce=True)` in the Python SDK, `occam_verify::require_bound_nonce` in Rust) once the enclaves you trust run a current agent.
>
> **Its form** is 11 to 86 characters of base64url without padding, the
> canonical encoding of 8 to 64 bytes (RFC 9711 section 4.1); draw 32 random
> bytes, or call `occam.relying_party_nonce.new()`. The service answers any
> other `400 OCCAM_ERR_014` before it spends the server nonce, naming the
> rule broken and the bound, by the function the agent checks with
> (`occam_shared::relying_party_nonce`); an older version of the service
> signs the value as given. The agent's own refusal (`422` on its socket)
> was observed; the service's `400` cannot be provoked on a live node. See [the EAT profile](eat-profile.md#the-nonce-you-supply).

## Appraisal claims

The appraisal is **nested**: there is no top-level `measurement`,
`tcb_status`, `signer`, `svn` or `tcb_date`. A Relying Party that reads a
flat shape reads nothing and, if careless, fails open.

| Claim | Type | Present | Meaning |
|---|---|---|---|
| `cpu_claims.tee` | string | always | The TEE of the CPU evidence, as `tee_type` |
| `cpu_claims.measurement` | hex string | always | *Which software.* SEV-SNP: the report's `MEASUREMENT`. TDX: the **TD measurement** `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` (not the MRTD alone). Lowercase hex of the **whole** digest, 96 characters for SEV-SNP and TDX, under EAT profile v2; a v1 result carries the first 64 hex. Compare it whole |
| `cpu_claims.tcb_status` | string | always | `UpToDate`, `SwHardeningNeeded`, `ConfigurationNeeded`, `ConfigurationAndSwHardeningNeeded`, `OutOfDate`, `Revoked`, `Unknown`, `NotPublished`. **PascalCase, and `Sw` not `SW`** - `TcbStatus` carries no serde rename. See [Statuses](statuses.md#tcb-status) |
| `cpu_claims.snp_tcb` | object | SEV-SNP | The report's four TCB levels - `reported`, `current`, `committed`, `launch` - each `{bl, tee, snp, ucode}`, plus `fmc` on Turin (EPYC 9005) only - the FMC SPL, absent (never `null` or `0`) on Milan and Genoa, so their results keep four fields; and `signing`, the level of the VCEK that verified the report's signature (observed on a real SEV-SNP result), absent (never `null`) from a result of a service that predates it |
| `cpu_claims.intel_tcb` | object | TDX | What Intel's verdict rests on - see below |
| `cpu_claims.tcb_posture` | object | when the service computed one | The platform's firmware against oCCAM's curated bulletin baseline: `{baseline: {revision, digest} or null, generation (SEV-SNP: Milan, Genoa, Turin, AMD KDS's name, a Siena part reading Genoa), platform (optional, a label: SEV-SNP Milan, Genoa, Siena or Turin from the report's CPUID, TDX the Xeon family of the FMSPC: Sapphire Rapids, Emerald Rapids, Granite Rapids, ...), level, verdict, advisories}`. `verdict` `current` (every bulletin gives a value for this generation and each is met), `behind` (one is not), `unknown` (no bulletin, one without a value for this generation, or no baseline: never `current` for lack of data). SEV-SNP judges the lowest of `snp_tcb.committed`, `launch` and `signing` (`level` `lowest_of_committed_launch_signing`), one advisory per bulletin `{id, status met, behind or no_value, missing}`; TDX is judged exactly as SEV-SNP against the baseline's Intel entries (`level` `pck_and_tee_tcb_svn`: the PCK certificate's sixteen SGX components and PCESVN and the TD report's `TEE_TCB_SVN`, as `intel_tcb` carries them), one advisory per Intel entry `{id, status met, behind or no_value, missing}`, `missing` naming the TDX parts below (`sgx`, `pcesvn`, `tdx`, `tdx_module`) with the value required, an FMSPC the baseline does not cover `unknown`, `of_interest` never written; Intel's `tcb_status` is not the posture's input. A claim with `level` `intel_tcb_level` stays readable in stored records. **A warning by itself**: no result is refused for it unless the deciding policy sets `tcb_posture_required` ([Requiring the firmware posture](../how-to/define-an-attestation-policy.md#requiring-the-firmware-posture), refusal code `tcb_posture_behind`); it states compliance with oCCAM's baseline, not AMD's or Intel's word. The baseline in service is the discovery document's `tcb_baseline`. Absent (never `null`) from a result of a service that predates it |
| `cpu_claims.tdx` | object | TDX | The registers `measurement` is the digest of - see below |
| `gpu_claims` | `null` or array | always | `null` on every CPU result and on a CPU-only composite result (profile v2); an array on a composite result under EAT profile v3: see [GPU claims](#gpu-claims) |
| `policy_result` | string | always | `pass`. **A result is issued only when the attestation passed**, so `fail` never reaches a token - the reason lives on the attestation record's `fail_reason`. An enclave no policy decides is refused; an older version of the service passed it as `no-policy`, with the nil UUID in `policy_id` |
| `policy_id` | UUID string | always | The policy that decided |
| `policy` | object | tenant signs its policies | The tenant-signed policy that decided. Skipped when absent, not `null`. See [The `policy` claim](#the-policy-claim) |
| `enclave_encryption_key` | string | agent sent its key | The enclave's encryption public key, which the attestation quote committed to. Skipped when absent. See [below](#the-enclave_encryption_key-claim) |

> **`tcb_status` is a real verdict, and "no verdict" has two values.**
>
> - **`NotPublished`** means the manufacturer publishes no TCB status for this
>   platform - a fact about AMD. **Every SEV-SNP result carries it.**
>   `standard`, the schema default, passes it; `strict` refuses it.
> - **`Unknown`** means a status exists and this service did not obtain it -
>   a fault, refused by `strict` and `standard` alike.
>
> Whether a status is refused is a *policy* decision, not a property of the
> emitter, and a Relying Party must handle every value and decide for
> itself. On Intel the value is Intel's own verdict, from its signed
> `tcbInfo` and QE identity (no subscription key is needed) -
> `UpToDate` observed on live TDX attestations. That verdict is read from
> Intel's standard TCB information, which lags the early one Intel
> publishes new levels in first: `UpToDate` does not say the platform meets
> every advisory Intel has published (see `tcb_posture`). On SEV-SNP the
> real control is `OCCAM_SNP_MIN_TCB`; see
> [the TCB lock](tee-support-matrix.md#the-tcb-lock).
>
> The emitted token also carries `cpu_claims.snp_tcb` on SEV-SNP: the four
> TCB levels the report contains - `reported`, `current`, `committed`,
> `launch` - each decoded into `bl`, `tee`, `snp`, `ucode`, and on Turin
> `fmc` too (the FMC SPL the verifier compares and floors - absent on Milan and
> Genoa, and on any result of an older service). That is what makes
> `tcb_status` auditable rather than merely opposable: one word forces a
> Relying Party to accept this service's policy, the numbers let it apply its
> own.
>
> On TDX the same role falls to `cpu_claims.intel_tcb`. It names what Intel's verdict rests on: the platform's
> `fmspc`, `pce_id`, `pce_svn` and `sgx_tcb_components` from the PCK
> certificate (validated to the pinned Intel root); on TDX the TD report's
> `tee_tcb_svn`; the TCB info document read (`tcb_info`: `id`, `issue_date`,
> `next_update`, `tcb_evaluation_data_number`); the published `level` matched -
> the one `tcb_status` was computed from - with Intel's `status` verbatim,
> its `tcb_date` and its `advisory_ids` (omitted when empty); on TDX the
> `tdx_module` level (`version`, `svn`, `status`, `tcb_date`); and the Quoting
> Enclave's `qe_status`. Absent on SEV-SNP and from an older verifier. The
> full example is in [the EAT profile](eat-profile.md#claims-specific-to-this-profile).
> From a version-5 quote (a TD report 1.5),
> `tee_tcb_svn`, `level` and `tdx_module` are those
> of the TCB the TD was launched under; `tcb_status` also weighs
> `TEE_TCB_SVN2`, the TCB it runs under now, which no claim carries.

> **`cpu_claims.tdx` - a TDX result's registers.** Observed on live TD
> results, the RTMRs read inside the TD equal to the quote's. An object
> `{ mrtd, rtmr0, rtmr1, rtmr2, rtmr3 }`, each 96 lower-case hex characters,
> read from the TD report the quote carries. On TDX, `cpu_claims.measurement`
> is their digest: `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖
> RTMR2)` (`occam_shared::tdx_td_measurement`). MRTD is the firmware (TDVF);
> RTMR0 the launch configuration (TD HOB and the ACPI tables QEMU builds:
> memory, vCPUs, devices); RTMR1 the kernel; RTMR2 its command line and
> initrd. **RTMR3 is carried and covered by nothing**: the running TD may
> extend it itself. The registers are there so a mismatch can be attributed
> to one register - a kernel change moves RTMR1, a different launch line
> RTMR0. Absent on SEV-SNP and from an older verifier (absent, never
> `null`). The Python SDK reads it as `AttestationResult.tdx`, and
> `occam.tdx_measurement.claims_agree(cpu_claims)` checks that `measurement`
> is the digest of these registers - `False` when `tdx` is absent, since
> absence proves nothing. That module is an independent implementation of
> the digest, written from this description, carrying the same vectors.

A Relying Party should check `measurement` against its own approved list as
well as trusting `policy_result` - cheap defence in depth against a policy
being loosened without its knowledge. Compare it whole: a Relying Party that
pinned a 64-hex SEV-SNP value re-pins the 96-hex one, and a 64-hex value in a v2 SEV-SNP result is malformed.

`signer` and `svn` have no emitted equivalent; `tcb_date` has one only
inside `intel_tcb` (`level.tcb_date`).

## The `policy` claim

Emitted, and observed in results signed inside the
decision-plane guest and verified against that guest's key alone. Part of
[the attested decision plane](attested-decision-plane.md).

```json
"policy": {
  "id":        "8c1e…",
  "name":      "signed-prod",
  "digest":    "55be94e2…",
  "set_epoch": 1,
  "signer":    "rPirROoJ…"
}
```

| Field | Type | Meaning |
|---|---|---|
| `id` | UUID | The id the service stores the policy under. Informational: the service assigns it, and it is not part of what the tenant signed |
| `name` | string | The policy's identity **in the document the tenant signed** |
| `digest` | hex string | `SHA-256("occam/policy/sha256/v2\0" ‖ policy)` over the policy as signed, each measurement length-prefixed (the `v1` domain is refused). `sign-whitelist.py sign-policies` prints it at signing time. **Pin it** |
| `set_epoch` | integer | The epoch of the signed set. **Pin a minimum** to catch the operator replaying an older signed set |
| `signer` | string | RFC 7638 thumbprint of the tenant key that signed the set. **Pin it** to catch a key registered in the tenant's place |

Field names are those of `occam_shared::types::SignedPolicyClaim`; the layout
of the signed bytes is in `occam_shared::policy_set`. How a tenant produces the
signature is in [Sign your policies](../how-to/sign-your-policies.md).

**When it is present, and when it is not.**

- A tenant that has registered a signing key (`PUT /api/v1/whitelist/key`) is
  decided **only** by the policy set it signed: the policy whose MRENCLAVE
  whitelist contains the quote's measurement (all 48 bytes)
  governs, `enclaves.policy_id` is ignored, and an enclave no signed policy
  covers is refused. Every result such a tenant receives carries `policy`,
  and the enclave record names the same policy as `evaluated_policy_id` /
  `evaluated_policy_name`.
- A tenant with no key keeps the older rule - the policy bound to the enclave,
  or none - and **the claim is absent from the token**: the field is skipped
  when empty (`skip_serializing_if`), not serialised as `null`. A Relying
  Party should still treat a missing key and an explicit `null` alike.

**What a Relying Party does with it.** A Relying Party that requires signed
policies refuses a result **without** a `policy` claim, and compares `digest`,
`signer` and `set_epoch` with the values the tenant published. The guest
cannot stop the operator rewriting a policy row in PostgreSQL; it refuses such
a row (measured: `fail_reason = "the policy-set signature does not verify over
the policies as stored…"`) and names in the signed result what it did apply,
so a swap the refusal cannot catch - a replayed older set, a key registered in
the tenant's place - is visible to whoever pins these three values.

**Secret release uses it too.** For a tenant with a key, a secret is released
only under a result whose `policy.id` is the policy the secret is bound to
(`rest/secrets.rs`, `signed_policy_allows`). Deployed; the accepting path
runs in every disk-bound and `occam-image` boot, the refusal
path is unit-tested only; see [Not yet available](#not-yet-available).

## The `enclave_encryption_key` claim

Emitted, and observed: the decision-plane guests issue results carrying the
claim, and a disk-bound node's share releases and split-key cVMs' releasers
(SEV-SNP and Intel TDX) serve their shares wrapped to it.

```json
"enclave_encryption_key": "BJx3…"
```

| | |
|---|---|
| Encoding | Uncompressed SEC1 P-256 point, 65 bytes, base64url without padding - the same encoding as `recipient_pubkey_b64` and as a wrapped secret's `epk` |
| Present when | The agent sent `encryption_pubkey` in `POST /v1/attest` **and** the quote verified against `SHA256(server_nonce ‖ enclave_id) ‖ SHA256(encryption_pubkey)`. The service writes the claim only for a verified quote, so the key it names is one the hardware report vouches for |
| Absent when | The agent sent no key and the quote carried the zero tail. Skipped when empty (`skip_serializing_if`), not `null` |
| Refused | A request whose `encryption_pubkey` is not base64url, not 65 bytes starting `0x04`, or not a point on P-256 is a `400 ValidationFailed`; so is a valid key other than the one the enclave registered at enrolment. It never falls back to the unkeyed binding: that fallback would let a caller strip the key and still attest |

**What it is for.** A customer's share releaser wraps its share of a split
secret to this key, and to no other. Results are stored and served to an
administrator by `GET /api/v1/attestations/{id}/jwt`, and oCCAM's own share
sits under an OKMS key the operator holds; a share answered in the clear to
whoever presents a valid result would let an operator rebuild the secret.
With the key named in a result the measured decision plane signs, a stolen
result obtains nothing but a ciphertext for the enclave.
The share releaser - `occam-share-releaser` (`occam.share_releaser`, in the
Python SDK; `share-releaser.py` is its checkout shim) - run with
`--signer-evidence` answers only `{"wrapped": …}`,
only when the request's `recipient_pubkey_b64` equals this claim, and refuses
a result without it. The wrapping scheme is `occam_shared::secret_wrap`; the
customer-side half is `occam.secret_wrap` in the Python SDK.

**`enclave_encryption_key_xwing`** (deployed; a v2 release not yet observed):
the enclave's X-Wing public key (1216 bytes, base64url), present
exactly when the attestation request sent `encryption_pubkey_xwing` beside
`encryption_pubkey` and the quote committed to both
(`attest_binding::committed_keys`), held to the X-Wing key the enclave
registered at enrolment. Absent otherwise, and then not serialised, so a
result without it keeps its bytes. When it is present a share releaser wraps
to it with `secret_wrap` v2 (HPKE, X-Wing, hybrid post-quantum), never v1:
`occam-share-releaser` requires the request's `recipient_pubkey_xwing_b64` to
equal it, and with `--require-wrap-v2` refuses a result without it.

**`enclave_encryption_key_mlkem1024p384`**: the enclave's MLKEM1024-P384 public key (1665 bytes: the
ML-KEM-1024 encapsulation key, then the uncompressed P-384 point,
base64url), present exactly when the attestation request sent
`encryption_pubkey_mlkem1024p384` and the quote committed to every key
(`attest_binding::committed_keys`, the set v2), held to the key the enclave
registered at enrolment; an enclave that registered one must name it. Absent
otherwise, and then not serialised. When it is present a release, and a
share releaser, wrap to it with `secret_wrap` v3 (HPKE, MLKEM1024-P384,
HKDF-SHA384, AES-256-GCM), never v2 or v1: `occam-share-releaser` requires
the request's `recipient_pubkey_mlkem1024p384_b64` to equal it, and with
`--require-wrap-v3` refuses a result without it.

**The key is the registered one.** The service checks
that the quote committed to the key **and** that it equals the key the
enrolment quote committed to, stored in `enclaves.encryption_pubkey`:
`/v1/attest` refuses another key (400), and a secret release refuses (403) a
result naming another key. Either way the key is whatever the measured
software in the enclave chose - which is why the claim is worth something only
alongside a measurement you pin. The agent, for its part, refuses a share
answered in the clear (`share_b64`). The releaser has no mode that ignores
the key and answers in the clear.

## GPU claims

`gpu_claims` is serialised on every result. It is `null` on a CPU result,
and on a composite result whose attestation sent no GPU evidence (a CPU-only
result): that one names profile v2, its `tee_type` the composite and its
`cpu_claims.tee` the CPU half. The agent reads its GPUs through NVML, so a
composite node that runs normally sends its GPUs' evidence; a GPU image's
initramfs is what obtains a CPU-only result.

A composite result, `SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU`
(verified on hardware: eight GPUs, `hwmodel` `GB110`), names EAT
profile v3 and carries one object per GPU NVIDIA's NRAS accepted, in the
order the agent sent its evidence: `index`, `gpu_id` (an opaque version 8
UUID per enclave and index), `hwmodel` (NRAS's chip name, not the product),
`driver_version`, `vbios_version`, `tcb_status` (`UpToDate`),
`verdict_source` (`nras`, or `local` under route B, the service's own
verification, which the operator selects), `ocsp_status` (`good`),
`rim_driver_ok` and `rim_vbios_ok` (`true`). Its `cpu_claims.tee` is the CPU
type the quote was verified as. The element type is
`occam_shared::types::GpuClaims`. Every key, and what v3 does not assert, is
in [the EAT profile](eat-profile.md#profile-v3-a-composite-results-gpus).

## Standards alignment

| Provider | Result format |
|---|---|
| Azure Attestation | JWT with a published EAT profile (RFC 9711) |
| GCP Confidential Space | JWT OIDC with EAT-derived claims, `eat_nonce`, a UEID |
| Intel Trust Authority | JWT with a published public EAT profile |
| Confidential Containers Trustee | EAR mandatory, with an AR4SI trust vector over eight TCB facets |
| AWS | CBOR/COSE, no IETF alignment |
| oCCAM | **JWT with a published, dereferenceable EAT profile** - `eat_profile`, `ueid`, `eat_nonce`, `aud`, `nonce` - plus the proprietary claims above |

The profile is served at `/eat/profile/v2`, its URI built from the token's
own `iss` so it resolves in every deployment, air-gapped included; v2, where
`cpu_claims.measurement` is the whole digest, is in force,
and `/eat/profile/v1` stays served as superseded. Describe oCCAM results as
*aligned with* RFC 9711. RFC 9334 (RATS) and RFC 9711 (EAT) are published
RFCs; EAR (`draft-ietf-rats-ear-04`) and CoRIM are not, so never write "EAR
compliant".

## The emitter

- **Hashing and signature format.** The signing *input* is sent to the
  signer, so it is hashed exactly once, and the signature is normalised to
  the raw `r‖s` JWS form. Verifiers that share no code with the service -
  the Python SDK, its share releaser `occam-share-releaser` included -
  verify real results.
- **Signing key and key reuse.** In `okms` mode the result-signing key
  `REGION_<region>_JWT_SIGN` is never accepted as an API credential, so a
  result is not an API token in either mode. In `tee` mode results are
  signed by a guest's key and the OKMS key signs nothing. `okms` is how
  the chart deploys the api-gw pods; api-gw's own default is `tee`, and a
  process left on `tee` outside an SEV-SNP guest refuses to start.

## When a claim is missing or wrong

| What you see | Meaning | What to do |
|---|---|---|
| No `cpu_claims.measurement` at the top level | Expected: the appraisal is nested | Read `cpu_claims.measurement` |
| A 64-hex `measurement` on SEV-SNP or TDX | A v1 result | Refuse it, or ask for a fresh result |
| `tcb_status` `Unknown` | The verifier failed to obtain a status that exists | Refuse it unless you run `permissive` |
| `tcb_status` `NotPublished` on SEV-SNP | Expected on every SEV-SNP result | Judge the platform from `snp_tcb` |
| No `policy` claim | The tenant does not sign its policies | Refuse it if you require signed policies |
| `policy.signer`, `digest` or `set_epoch` other than pinned | A substituted key, a changed policy or a replayed set | Refuse it and alert the tenant |
| No `enclave_encryption_key` | The agent sent no key | A releaser that wraps must refuse it |
| No `cpu_claims.tdx` on a TDX result | An older verifier | `claims_agree` answers `False`; refuse or ask again |
| `policy_result` `no-policy` | A result from an older version of the service | Refuse it |

## Security notes

- **Verify before you read.** No claim means anything until the signature,
  `iss`, `aud`, `exp` and your `nonce` are checked
  ([the EAT profile](eat-profile.md#verifying-a-result)).
- **Check `measurement` yourself** against your own approved list, whole,
  as well as trusting `policy_result`: cheap defence against a policy
  loosened without your knowledge.
- **Wrap to `enclave_encryption_key` and nothing else.** It is worth what
  your measurement pin is worth: the key is whatever the measured software
  chose.
- **`gpu_claims: null` attests no GPU**, on a composite `tee_type` too: a
  CPU-only composite result unlocks a GPU image's root and
  `/data`, never a secret that requires GPU evidence. A composite result
  with GPUs attests them through NRAS: check them with
  `occam.require_gpu`, never by reading `tee_type` alone.

## Go further

- [EAT profile](eat-profile.md) - the verification procedure and what is not asserted
- [Consume an attestation result](../how-to/consume-an-attestation-result.md)
- [Statuses](statuses.md#tcb-status)
- [TEE support matrix](tee-support-matrix.md)
- [The attested decision plane](attested-decision-plane.md)
- [Sign your policies](../how-to/sign-your-policies.md)

## Not yet available

- **The flat claims of the former target** - top-level `measurement`,
  `signer` (`MRSIGNER`/`ID_KEY_DIGEST`), `svn` and `tcb_date`. The emitted
  token nests the appraisal under `cpu_claims` deliberately; `signer` and
  `svn` have no emitted equivalent, and `tcb_date` exists only as
  `cpu_claims.intel_tcb.level.tcb_date` on TDX. Not planned. Tracked in
  [known gaps 04](../../as-built/known-gaps.md#04---ship-the-products-output).
- **GPU claims beyond their first observation, and this service's own GPU
  verification.** A composite result carries `gpu_claims` (see
  [GPU claims](#gpu-claims)), from the evidence the agent reads through
  NVML; composite results have been verified on hardware (a TD with eight
  B300, `TDX_WITH_NVIDIA_GPU`). Not verified yet: a
  `SEV_SNP_WITH_NVIDIA_GPU` result. What a GPU claim asserts was verified by
  NVIDIA's NRAS (`verdict_source` `nras`, route A): the RIMs' signatures and
  the comparison of the firmware measurements with their reference values
  are NRAS's (`rim_driver_ok`, `rim_vbios_ok`), and this service does not
  verify a GPU's SPDM signature itself (`gpu_spdm_signature: "not
  verified"`). Its own verification, route B (RIM, OCSP, measurements
  compared), is available and selected by the operator, verified on
  hardware with eight B300 (`verdict_source` `local`). Of the former
  target's keys, `uuid` (a hardware identity, replaced by the opaque
  `gpu_id`), `cc_mode`, `firmware_version`, `spdm_verified` and a
  `co_attestation` flag are not emitted. See
  [TEE support matrix](tee-support-matrix.md#nvidia-gpu-confidential-computing).
- **An output aligned with `draft-ietf-rats-ear-04`**: an EAR with an AR4SI
  trust vector (instance identity, configuration, executables, file system,
  hardware, runtime opaque, storage opaque, sourced data) instead of one
  pass/fail. No hyperscaler and not Intel emits one. Not started; tracked in
  [known gaps 04](../../as-built/known-gaps.md#04---ship-the-products-output).
- **The signed-policy condition of a secret release** (a result's
  `policy.id` must be the secret's policy, for a tenant with a key) watched
  refusing on hardware: its accepting path runs in every disk-bound and
  `occam-image` boot, its refusal path is unit-tested only. See
  [the attested decision plane](attested-decision-plane.md).
- **The service's `400` on a Relying Party nonce out of bound, watched**:
  deployed (`400 OCCAM_ERR_014` outside the bound, before the server nonce
  is spent); it cannot be provoked on a live node, since an agent's
  certificate never leaves its memory and the agent refuses such a nonce
  itself. The agent's local workload socket (`OCCAM_AGENT_SOCKET`) has been
  observed refusing a 3-byte nonce `422`. Tracked in the
  [capability matrix](../../as-built/capability-matrix.md) (Relying Party
  nonce).
- **The share releaser's refusal of a bearer asking for its own key**
  demonstrated against the live guest: covered by offline test cases only.
