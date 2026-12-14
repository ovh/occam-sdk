---
title: "Attestation Service - EAT profile v2"
excerpt: "The normative profile the Attestation Result names in its eat_profile claim"
updated: 2026-12-03
status: built
---

# EAT profile v2

The normative profile (RFC 9711) every oCCAM Attestation Result names: how
the token is encoded and signed, which claims it must carry, what a Relying
Party checks, and what the result does **not** assert.

## Before you start

| You need | Where it comes from |
|---|---|
| The issuer you pin, `$ISSUER` | The discovery document's `issuer` - `GET $OCCAM/.well-known/attestation-service` (it carries an `/api` suffix) |
| The audience to require | The same document's `audience` |
| An Attestation Result | From the workload you are appraising, or `GET /api/v1/attestations/{id}/jwt` with a tenant token |
| Optional: the Python SDK, `occam-sdk` 1.1.0 | `occam.verify` and `occam.signer_evidence` verify a result with no credential ([SDK kit](../../sdk-python/04-verify-results.md)) |

## Fetching the profile

1. Read the profile URI from the token - the `eat_profile` claim - or build
   it from the issuer:

   ```bash
   curl -s "$ISSUER/eat/profile/v2"
   ```

2. Expected (abridged; served by `rest/well_known.rs`, public, no
   credential, `Cache-Control: public, max-age=3600`, no CORS header):

   ```json
   { "profile": "…/eat/profile/v2", "specification": "RFC 9711",
     "serialization": "JWT", "signing_algorithm": "ES256",
     "signature_encoding": "raw r||s, 64 bytes, base64url (not DER)",
     "key_discovery": "…/.well-known/jwks.json",
     "nesting": false, "encryption": false,
     "unrecognized_claims": "must be ignored",
     "claims_required": ["iss","sub","jti","iat","nbf","exp","aud","ueid","eat_profile"],
     "claims_recommended": ["eat_nonce","policy_result","tee_type","region","tenant_id"],
     "ueid_type": "0x01 RAND, followed by the enclave UUID",
     "measurement": { "claim": "cpu_claims.measurement", "comparison": "exact: …", … },
     "supersedes": "…/eat/profile/v1",
     "result_lifetime": { "min_secs": 60, "max_secs": 86400,
                          "default_secs": 3600, "set_by": "…", "per_result": "…" },
     "revocation": { "uri": "…/.well-known/revocations/{jti}", "note": "…" },
     "not_asserted": [ … ] }
   ```

   `result_lifetime` bounds every result's lifetime and names the default
   (see [Lifetime](#lifetime)); a result's own is `exp − iat`. An older
   version of the service serves `token_lifetime_secs: 3600` in its place, a
   constant that is not the lifetime of a result a policy decided. `GET /eat/profile/v1` answers
   `status`, `superseded_by` and `difference`.

## The profile URI

Every Attestation Result oCCAM issues carries

```json
"eat_profile": "https://<domain>/api/eat/profile/v2"
```

> **v2 is in force.** Results issued under the previous version
> name `/eat/profile/v1`, under which `cpu_claims.measurement` is the first
> 32 bytes (64 hex) of a SEV-SNP or TDX measurement. v2 changes that one
> thing: the claim carries the **whole**
> digest - see [v2 and v1](#v2-and-v1).

with everything before `/eat/profile/v2` being the token's own `iss`, `/api`
suffix included: the URI is built from the issuer (`jwt::eat_profile_uri`),
so it resolves in every deployment without depending on a domain the chart
does not own.

**This page is that profile.** RFC 9711 requires a profile to be identified by
a URI that a Relying Party can dereference, and the service serves a
machine-readable form of this page at that path (`GET /eat/profile/v2` under
the issuer's `/api` prefix, and at the root; public, no CORS header). Through
the deployment's ingress only the `/api` copy - the URI the token names -
reaches the service: the root path belongs to the dashboard.
`GET /eat/profile/v1` stays served, and answers that it is superseded and by
what.

## v2 and v1

| | v1 (superseded) | v2 |
|---|---|---|
| `cpu_claims.measurement` on SEV-SNP and TDX | the first 32 bytes of the 48-byte SHA-384 digest, 64 hex | the whole digest, 96 hex |
| comparison against a whitelist | a 32-byte prefix | exact: equal only when the length and every byte are |
| `policy.digest` | `SHA-256("occam/policy/sha256/v1\0" ‖ policy)` | `SHA-256("occam/policy/sha256/v2\0" ‖ policy)`, measurements length-prefixed: every pinned digest changes |

The served v2 document states the rule in its `measurement` object and names
v1 in `supersedes`; the served v1 document carries `superseded_by` and the
difference, so a Relying Party holding a result issued before the cutover can
still dereference its profile. **A Relying Party that pinned a 64-hex SEV-SNP
or TDX measurement must pin the full 96-hex value**, and one that pinned a
`policy.digest` must pin the new one the tenant publishes after re-signing.

## What a profile has to settle

RFC 9711 section 7 lists the choices a profile must remove. Here they are, in
that order, so a Relying Party can implement against this page alone.

| Question | This profile |
|---|---|
| Serialization | **JWT** (JSON, RFC 7519). No CWT, no CBOR |
| Signing | **JWS `ES256`** - ECDSA P-256 with SHA-256, RFC 7515 |
| Signature encoding | Raw `r‖s`, 64 bytes, base64url. **Not** DER |
| Key identification | `kid` in the header, resolved through `/.well-known/jwks.json`. With `result_signer = okms` the `kid` is the OKMS key name, `REGION_<region>_JWT_SIGN`; with `result_signer = tee` it is the RFC 7638 thumbprint of a key generated in a measured decision-plane guest - one per guest, changing at every boot |
| Nesting | None. A result is a single JWT; the appraisal is a JSON object inside it (`cpu_claims`), not a nested token |
| Detached claims | Not used |
| Encryption | None. A result carries no confidential value |
| Unrecognized claims | A verifier **must** ignore claims it does not know |

## Claims a Relying Party must check

These are mandatory in every result (the served profile's `claims_required`).
A result missing any of them is malformed and must be rejected.

| Claim | RFC | Meaning here |
|---|---|---|
| `iss` | 7519 | The regional control plane's URL. Pin it |
| `sub` | 7519 | The enclave id |
| `jti` | 7519 | Result id. The handle for revocation |
| `iat`, `exp` | 7519 | `exp − iat` is the deciding policy's `attestation_ttl_secs`, 60 to 86400 seconds. See [Lifetime](#lifetime) |
| `nbf` | 7519 | Not before: equal to `iat`. Required; a result issued under v1 may carry none |
| `aud` | 7519 | An array: **who this result is for.** Reject if you are not in it. The value to require is the discovery document's `audience` |
| `ueid` | 9711 sec. 4.2.1 | The attester's stable identity: `01` (type RAND) followed by the enclave UUID in hex, without dashes |
| `eat_profile` | 9711 sec. 4.3.2 | This document's URI |

## Claims a Relying Party should check

| Claim | Meaning | Why it matters |
|---|---|---|
| `eat_nonce` | 9711 sec. 4.1 - echoes the nonce you supplied ([its form](#the-nonce-you-supply)) | **Without it a result is replayable until `exp`.** Send a nonce |
| `eat_nonce_bound` | `true` when the enclave's quote committed to `eat_nonce` (attestation binding v2); absent otherwise, never `false` | **Without it your nonce is an echo**, its freshness resting on the service's database. Require it once your enclaves run a current agent ([the binding](#the-nonce-in-the-quote)) |
| `policy_result` | `pass` | See below |
| `tee_type` | Which TEE was verified (`SEV_SNP`, `TDX`, …; `SGX` is not supported) | Decides how much `cpu_claims` is worth |
| `region` | Which region verified it | |
| `tenant_id` | Whose fleet the enclave belongs to | |
| `policy` | The tenant-signed policy that decided - `{id, name, digest, set_epoch, signer}` | **Present only for a tenant that signs its policies**, and absent - not `null` - otherwise. Pin `digest`, `signer` and a minimum `set_epoch`; a Relying Party that requires signed policies refuses a result without it. See [the claim](attestation-result-claims.md#the-policy-claim) |
| `enclave_encryption_key` | The enclave's encryption public key - uncompressed SEC1 P-256, base64url - that the attestation quote committed to (`SHA256` of it is the second half of the quote's user data) | **Wrap anything you release to this key and no other.** Present only when the agent sent its key; absent - not `null` - otherwise, and a releaser that wraps must refuse such a result. See [the claim](attestation-result-claims.md#the-enclave_encryption_key-claim) |
| `enclave_encryption_key_xwing`, `enclave_encryption_key_mlkem1024p384` | The enclave's hybrid post-quantum public keys, X-Wing (ML-KEM-768 + X25519) and MLKEM1024-P384 (ML-KEM-1024 + P-384), each present only when the agent sent it and the quote committed to every key sent | **Wrap to the strongest key the result names**: MLKEM1024-P384, else X-Wing, else the P-256 key; an enclave that registered a post-quantum key must name it, and a release to it is never wrapped in a weaker form. See [the claim](attestation-result-claims.md#the-enclave_encryption_key-claim) |

`policy_result` is `pass` on every result that exists: a result is issued
only for an attestation that passed, so `fail` never reaches a token, and an
enclave that no policy decides is refused. A result
issued by an older version of the service may say `no-policy`: the enclave was bound to no policy **and**
its tenant signs none, and it passed on the verifier's verdict alone - refuse
it.

`nonce` is present alongside `eat_nonce`, carrying the same value under the
proprietary name. It is kept so existing Relying Parties do not break.
**`eat_nonce` is the normative one.** The token also carries `enclave_id`
(equal to `sub`) and `policy_id` (the policy that decided; the nil UUID only
in a `no-policy` result of an older version).

### The nonce you supply

A nonce the result can carry is **11 to 86 characters of the base64url
alphabet (`A-Z`, `a-z`, `0-9`, `-`, `_`) without padding, the canonical
encoding of 8 to 64 bytes**: RFC 9711's bound for a nonce as bytes, written
as text inside the 8 to 88 it allows a JSON token. Canonical means never
4n+1 characters, and the bits the last character carries past the last byte
all zero. Draw 32 random bytes (43 characters), as a share releaser's
`GET /nonce` does, or call `occam.relying_party_nonce.new()` in the Python
SDK.

The service checks it before it spends the agent's server nonce, and answers
any other `400 OCCAM_ERR_014`, its message naming the rule broken and the
bound; the agent's workload socket refuses it `422` before it takes a quote.
One function decides on both (`occam_shared::relying_party_nonce`).
The socket's `422` has been observed on a 3-byte nonce; the service's `400`
cannot be provoked on a live node, since an agent's certificate never leaves
its memory and the agent refuses such a nonce itself. An older version of
the service signs any string it is sent into `eat_nonce` and `nonce`.

### The nonce in the quote

A result whose quote committed to your nonce says so: `eat_nonce_bound: true` (present only when true). An agent that relays your nonce declares attestation binding v2 and its quote commits to `SHA256("occam/attest-binding/v2\0" ‖ u32_be(len) ‖ server_nonce ‖ enclave_id ‖ u32_be(len) ‖ your nonce)`; the service checks that commitment before it signs. Without the claim, the result was obtained by an agent built before binding v2: the service echoed your nonce, the hardware did not sign it, and its freshness rests on the service's database. Require `eat_nonce_bound` (`VerifyOptions(require_bound_nonce=True)` in the Python SDK, `occam_verify::require_bound_nonce` in Rust) once the enclaves you trust run a current agent.

The discovery document's `eat_nonce_binding` and this profile's `eat_nonce_bound` say the same, and name the deployment's setting `OCCAM_UNBOUND_RP_NONCE`: `accept` (the default, while images built before binding v2 are in service) verifies such an agent's request and leaves the claim out; `refuse` answers it `400 OCCAM_ERR_014`. A request that declares binding v2 without a nonce, or an unknown binding version, is refused `400` too, before the agent's server nonce is spent. The binding is `occam_shared::attest_binding`; the SDK's `occam.attest_binding` is its independent half, both held to the same vectors.

## Claims specific to this profile

`cpu_claims` is an object, not an EAT-registered claim:

```json
"cpu_claims": {
  "tee": "SEV_SNP",
  "tcb_status": "NotPublished",
  "measurement": "…",
  "snp_tcb": { "reported":  {"bl":…,"tee":…,"snp":…,"ucode":…},
               "current":   {"bl":…,"tee":…,"snp":…,"ucode":…},
               "committed": {"bl":…,"tee":…,"snp":…,"ucode":…},
               "launch":    {"bl":…,"tee":…,"snp":…,"ucode":…},
               "signing":   {"bl":…,"tee":…,"snp":…,"ucode":…} }
}
```

On Turin (EPYC 9005) each level also carries `"fmc"`, the FMC SPL - the
fifth component Turin's TCB_VERSION has, which the verifier compares and
floors like the four others. The key is absent, never `null`
or `0`, on Milan and Genoa, which have no FMC: their results keep the shape
above. A Relying Party flooring the FMC tests for the key first.

On TDX the same object carries `intel_tcb` instead of `snp_tcb`.
The values below are those of the real
Xeon 6527P quote and Intel collateral committed in
`verifier-svc/tests/fixtures/intel/live/`, which a verifier test asserts:

```json
"cpu_claims": {
  "tee": "TDX",
  "tcb_status": "UpToDate",
  "measurement": "…",
  "intel_tcb": {
    "fmspc": "70a06d070000",
    "pce_id": "0000", "pce_svn": 13,
    "sgx_tcb_components": [8,8,2,2,7,1,0,2,0,0,0,0,0,0,0,0],
    "tee_tcb_svn": "09030800000000000000000000000000",
    "tcb_info": { "id": "TDX", "issue_date": "2026-09-30T10:28:38Z",
                  "next_update": "2026-10-30T10:28:38Z",
                  "tcb_evaluation_data_number": 20 },
    "level": { "status": "UpToDate", "tcb_date": "2025-08-13T00:00:00Z" },
    "tdx_module": { "version": 3, "svn": 9, "status": "UpToDate",
                    "tcb_date": "2025-08-13T00:00:00Z" },
    "qe_status": "UpToDate"
  }
}
```

| Field | What it is |
|---|---|
| `fmspc`, `pce_id`, `pce_svn`, `sgx_tcb_components` | The platform family and SVNs, read from the PCK certificate the quote carries, validated to the pinned Intel root (lower-case hex; 16 components). `sgx_tcb_components` is Intel's name: a TDX TCB level is graded on them, though SGX is not supported |
| `tee_tcb_svn` | TDX only: the TD report's `TEE_TCB_SVN`, hex - `[0]` the TDX module's SVN, `[1]` its major version. From a version-5 quote (a TD report 1.5) it is the TCB the TD was launched under, and `level` and `tdx_module` are that TCB's: `tcb_status` also weighs `TEE_TCB_SVN2`, the TCB the TD runs under now, which no claim carries |
| `tcb_info` | The Intel TCB info document the verdict was read from: `id` (`TDX`), `issue_date`, `next_update` (the verifier refuses it past this), `tcb_evaluation_data_number` when Intel gives one |
| `level` | The published level the platform matched - the same match `tcb_status` was computed from: `status` verbatim from Intel - so `SWHardeningNeeded` with a capital `W` here, unlike `tcb_status` - `tcb_date`, `advisory_ids` (`INTEL-SA-…`, omitted when empty) |
| `tdx_module` | TDX with a module major version: the module identity level matched, `version`, `svn`, `status`, `tcb_date` |
| `qe_status` | The Quoting Enclave identity's verdict on the QE report |

A TDX result also carries `tdx` beside `intel_tcb`:

```json
"tdx": { "mrtd": "261f1a73…48d7", "rtmr0": "59a28f4f…3b0f",
         "rtmr1": "23d0103e…701d", "rtmr2": "f81bf242…1d96",
         "rtmr3": "…" }
```

Each register is 96 lower-case hex characters. With it, TDX's
`measurement` is the TD measurement `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖
RTMR0 ‖ RTMR1 ‖ RTMR2)` - `05e849fd…4073a` for the registers above, those of
the Xeon 6527P quote - and `rtmr3`, which the running TD may extend, is
covered by nothing. The registers say which one a mismatch is in; the Python
SDK's `occam.tdx_measurement.claims_agree` recomputes the digest
independently. Absent on SEV-SNP and from an older verifier.

**`measurement` lives here and nowhere else.** There is no top-level
`measurement` claim, and no top-level `signer`, `svn` or `tcb_date` either.
A Relying Party written against a flat shape reads nothing and, if it is
careless, fails open. `snp_tcb` is present on SEV-SNP only; `intel_tcb` on TDX
only, and absent from an older verifier and when
verifier-svc's answer could not be read as that shape (api-gw drops it whole
rather than half-read); `tdx` on TDX only, absent from an older verifier. `measurement` is
lowercase hex of the whole digest: 96 characters for SEV-SNP and TDX.
Compare it with your pinned value whole - never a prefix.

> **`tcb_status` - what you will see.** The verifier does not pass the quote's
> own assertion through, and there is no hardcoded `UpToDate`; a test fails if
> one returns.
>
> - **On SEV-SNP: `NotPublished`, on every result.** AMD publishes no signed
>   equivalent of Intel's TCB document, so this is the correct answer rather
>   than a gap. **Do not gate on `== "UpToDate"`** - it will never be true on
>   this path - and do not treat `NotPublished` as a failure either: a
>   `standard` policy passes it deliberately and `policy_result` already
>   carries the service's verdict. Keep refusing `Unknown`, which means only
>   that the verifier failed to obtain a status that exists.
> - **On TDX: Intel's signed verdict** (no PCS subscription key is needed);
>   only `UpToDate` and `SwHardeningNeeded` reach a token. `UpToDate` is
>   observed on live TDs. On TDX `cpu_claims.measurement` is the TD
>   measurement, `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖
>   RTMR2)`, not the MRTD alone, which covers the firmware only, not the
>   kernel, initrd or command line; the five registers are in
>   `cpu_claims.tdx` (see
>   [attestation result claims](attestation-result-claims.md)). (SGX is not
>   supported.)
>
> **Judge the platform for yourself from `snp_tcb`.** The four TCB levels the
> report carries are emitted decoded (with `fmc` in each on Turin): `reported` is the level the VCEK was
> derived for, `current` what the platform runs now, `committed` the floor the
> firmware promises never to drop below, `launch` the level this guest booted
> at. The service's own floor, `OCCAM_SNP_MIN_TCB`, is compared against
> `committed`, and it has been watched refusing. A fifth level, `signing`
> (observed on a real SEV-SNP result), is the TCB level of the
> VCEK that verified the report's signature, the `current` or the `reported`
> one; the operator's floor is held to it too. It is absent (never `null`)
> from a result of a service that predates it; hold your floor to it when
> present (`occam.verify.require_snp_tcb` does, in occam-sdk 1.1.0).
>
> **`tcb_posture`, a warning**. A result may also carry
> `cpu_claims.tcb_posture`: the service's judgement of the platform's
> firmware against oCCAM's bulletin baseline (published in the discovery
> document as `tcb_baseline`, with the floor in force as `snp_tcb_floor`):
> `current`, `behind` with the bulletins and the components missing, or
> `unknown`, never `current` for lack of data, and `platform`, the processor
> family the verifier read (SEV-SNP Milan, Genoa, Siena or Turin from the
> report's CPUID, TDX the Xeon family of the FMSPC), a label. By itself it refuses
> nothing (a policy that sets `tcb_posture_required` makes it refuse); the
> profile documents (`/eat/profile/v2`, `/v3`) describe it under
> `tcb_posture`. It is a reading of oCCAM's baseline, which a person keeps
> from AMD's bulletins, never AMD's own statement. On TDX the posture is
> judged like SEV-SNP's against the baseline's Intel entries, read from
> Intel's early TCB information (`level` `pck_and_tee_tcb_svn`), with
> `tcb_status` left Intel's word from the standard feed; a stored claim of
> before, Intel's verdict (`level` `intel_tcb_level`), still reads.
>
> **On TDX, judge it from `intel_tcb`**. `tcb_status` is one word; `intel_tcb` says what it rests on - which
> TCB info document (`issue_date`, `next_update`, evaluation data number), the
> level matched with Intel's own word for it, its `tcb_date` and the advisories
> it is affected by, the TDX module's level and the Quoting Enclave's verdict.
> Apply your own rule from it - refuse a listed advisory, or a `tcb_date` older
> than one you accept - instead of trusting `tcb_status`.
>
> Note the spelling of the other values: `SwHardeningNeeded`, lowercase `w`.
> `TcbStatus` carries no serde rename, so the enum's capitalisation is what
> lands in the token.

`gpu_claims` is always present and always `null` in a v2 result: see [What
this profile does not assert](#what-this-profile-does-not-assert). A composite
result with GPUs names [profile v3](#profile-v3-a-composite-results-gpus)
instead.
A composite result without GPUs (a CPU-only result) is a v2
result: its `gpu_claims` `null`, its `cpu_claims.tee` the CPU half.

## Profile v3: a composite result's GPUs

**Deployed, and verified on hardware**: a TD with eight NVIDIA HGX B300,
`TDX_WITH_NVIDIA_GPU`, profile v3, eight `gpu_claims`, `hwmodel` `GB110`.

A result of `SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU` names
`https://<domain>/api/eat/profile/v3`, which the discovery document names as
`eat_profile_gpu` (its `eat_profile` stays v2, the profile every CPU result
names). v3 extends v2: every rule above holds. It adds:

- **`tee_type`** is the composite; **`cpu_claims.tee`** the CPU type the quote
  was verified as (`SEV_SNP` or `TDX`), and every other `cpu_claims` field is
  that CPU half's.
- **`gpu_claims`** is an array, one object per GPU, in the order the agent
  sent its evidence, 1 to 16. **All or nothing**: a result is issued only
  when NVIDIA's NRAS accepted every GPU and `occam_shared::gpu_tcb` gave each
  `UpToDate` before any policy; a refused GPU issues no result.
- **A composite attestation that sent no GPU evidence** is not a v3 result: it is
  a CPU-only result, the composite `tee_type`, `cpu_claims.tee` the CPU half,
  `gpu_claims` `null`, under profile **v2**, whose `not_asserted` already says
  the GPU state is not verified. A Relying Party that requires GPUs requires
  GPU claims (`occam.require_gpu` refuses it on its profile).

| Key | Value |
|---|---|
| `index` | integer 0 to 255: the index the agent declared (NVML's) |
| `gpu_id` | a version 8 UUID, `SHA-256("occam/gpu-id/v1\0" ‖ enclave id ‖ u8(index))`, its first 16 bytes: opaque, never the GPU's hardware identity or serial number |
| `hwmodel` | the chip's name, **not the product**: NRAS's `hwmodel` verbatim under route A, the first word of the device chain's second certificate's common name under route B (the form NRAS gives); `GB100` in NVIDIA's published Blackwell vectors, `GB110` observed on a B300 |
| `driver_version`, `vbios_version` | NRAS's `x-nvidia-gpu-driver-version` and `-vbios-version` under route A, `null` when NRAS gave none; the report's own DRIVER_VERSION and VBIOS_VERSION under route B |
| `tcb_status` | `UpToDate`, the only status of an accepted GPU |
| `verdict_source` | the route the deployment selects (`OCCAM_GPU_ROUTE`): `nras` (route A, NVIDIA's NRAS, the default) or `local` (route B, this service's own verification, selected by the operator; verified on hardware with eight B300) |
| `ocsp_status` | `good`: the device certificate's OCSP status |
| `rim_driver_ok`, `rim_vbios_ok` | `true`: each RIM verified and the measurements equal its references |

The served v3 document says the same in `gpu_claims.items`, and how the GPUs
are verified in `gpu_verification`, the object the discovery document carries
as `caveats.gpu_verification`: route A, the NRAS URL called, what this service
checks of NRAS's answer (its ES384 signatures under NRAS's keys, issuer,
window, `eat_nonce`, one token per GPU) and what NRAS checks (each report's
signature, nonce and FWID, the device chain to NVIDIA's root and its OCSP
status, both RIMs, the measurements), the dependency (NRAS unreachable: `503
OCCAM_ERR_012`, nothing recorded, no verdict cached), air-gap (every composite
attestation `503`), what NVIDIA receives (each GPU's report and certificate
chain and the GPU nonce, never workload data; NRAS collects the caller's IP
address and the GPU's identity with its certificates), and what the frozen
`gpu_spdm_signature: "not verified"` means for a composite result: this
service's own verification, which it does not make under route A; NRAS
verified it (neither v2 surface changes).

v3's `not_asserted` names what a composite result does not establish:
NVSwitch state (each GPU is attested alone), NVLink encryption (no
NRAS claim states it), HBM encryption (NVIDIA documents none for the
B300), the GPUs' CC and devtools modes (no NRAS claim is read for them),
the GPU product model (`hwmodel` names the chip), and that this service
verified the GPU evidence itself (NRAS did; this service verified NRAS's
signed answer); its last entry follows the mode, as v2's. A policy's GPU fields are
evaluated on the GPUs the verifier accepted (count, model, TCB status,
VBIOS list, driver floor); the CC and devtools modes are not, no source
this service verifies carrying them.

A Relying Party checks a composite result as v2, then its GPUs: the Python
SDK's `occam.require_gpu(result, min_count=, hwmodels=)` and
`occam-verify`'s `require_gpu` refuse a result that is not a
composite, not v3, whose `cpu_claims.tee` is not the composite's CPU half,
with fewer GPUs than you require, an index twice, a `gpu_id` other than the
one of its enclave and index (recomputed), a verdict field other than the
accepted one, or a chip you do not accept.

## Lifetime

`exp − iat` is the `attestation_ttl_secs` of the policy that decided - the
signed policy for a tenant with a policy key, otherwise the enclave's bound
policy - 60 to 86400 seconds. The policy API refuses any other value (400);
a row stored by an older version with a value outside that range is
clamped into it at issuance (`result_ttl_secs` in
`api-gw/src/rest/attest.rs`), and 3600 is the fallback when the deciding
policy's row cannot be read. **Read `exp` from each token.**

The profile and the discovery document publish these bounds as
`result_lifetime`: `min_secs` and `max_secs` (60 and 86400), `default_secs`
(3600, what a policy written without `attestation_ttl_secs` is given and the
fallback above), read from the code that issues
(`occam_shared::policy_rules`). `max_secs` is the longest a revoked result
stays valid for a Relying Party that does not consult the revocation list.
An older version of the service served `token_lifetime_secs: 3600` in the
profile instead, a constant that does not describe a result a policy
decided, and nothing in the discovery document.

That lifetime is also the **revocation window**: revoking an enclave adds its
unexpired `jti`s to the revocation list, and a Relying Party that does not
consult that list keeps accepting an already-revoked result until it expires.
A shorter lifetime shortens the window and makes the service more
load-bearing on your critical path - the two are the same knob, and the
tenant sets it in the policy. Two ways to consult the list:

- `GET /.well-known/revocations/{jti}` - one lookup, public, no
  credentials, and it sends `Access-Control-Allow-Origin: *` so a browser
  can make it. **Use this one.** Both of its answers were watched against the
  live deployment: a `jti` nobody ever issued answered
  `{"status":"not_listed","revoked":false}`, and a revoked one answered
  `status: revoked` with `revoked_at`, `reason` and `result_expires_at`.
- `GET /api/v1/revocations/stream` - SSE, your tenant only, bearer token
  (read it with `fetch`; `EventSource` cannot send the header). Every frame is
  `event: revocation`, an `id` (the revocation time in Unix microseconds) and
  `data: {"enclave_id", "reason", "revoked_at"}` - no `jti`, so it tells you
  *which enclave*, and the lookup above tells you about *your result*. The
  server re-reads the durable list every 10 s, so another replica's
  revocations arrive within 10 s; send `Last-Event-ID` to resume, and expect a
  frame more than once. Observed delivering through the ingress on the live
  service (see [the revocation streams](api-reference.md#the-revocation-streams)).

Two things about the lookup that matter to how you code it:

**Read `status`, not the HTTP code.** A `jti` nobody revoked answers `200`
too. `404` would leak whether a `jti` was ever issued, and a never-issued
`jti` and a valid one must be indistinguishable.

**`not_listed` is not an endorsement.** The list holds only the unexpired
results of revoked enclaves, so absence means *this control plane has not
revoked this `jti`* and nothing more - keep checking the signature, `iss`,
`aud` and `exp` yourself. It is named `not_listed` rather than `valid` for
exactly that reason. Caching is asymmetric for the same reason: a revoked
verdict is cacheable because revocation is terminal, a `not_listed` is
`no-store` because a cached negative reopens the window this closes. And
`503` means "unknown", never "fine".

Checking `exp` alone is not enough for anything the lifetime matters to.

## What this profile does not assert

A profile that lists only what it guarantees is half a profile. These are the
things a reader could reasonably assume and would be wrong to. The served
profile's `not_asserted` list carries four of these rows - platform TCB
freshness, GPU firmware integrity, GPU reference values and the
`AMD_MI300X` GPU state - and a fifth that follows the mode
(`rest/well_known.rs`, `not_asserted`).

| Not asserted | State |
|---|---|
| Platform TCB freshness | Served as "SEV_SNP platform TCB freshness (AMD publishes none: tcb_status is NotPublished)". On SEV-SNP AMD publishes nothing signed to compare against; on TDX the verdict is Intel's signed one - observed `UpToDate` on live TDX attestations - from Intel's standard TCB information, which can lag advisories Intel has published in its early feed |
| Anything about a GPU | A v2 result never carries a GPU: `gpu_claims` is `null`, on a CPU result and on a CPU-only composite result alike, and a GPU-only type is refused. A composite result under [profile v3](#profile-v3-a-composite-results-gpus) carries the GPUs NRAS accepted, with its own `not_asserted` |
| GPU firmware integrity | On the co-attestation path, the SPDM transcript's ECDSA P-384 signature is **not verified**, only structure, nonce freshness and the RIM byte hash |
| GPU reference values | Firmware measurements are never compared against the RIM's reference values, and the RIM's own NVIDIA signature is never checked |
| `AMD_MI300X` GPU state | Served as "AMD_MI300X GPU state (the type is refused: no verifier of its evidence)": the type is refused. An older version served "AMD_MI300X GPU state (verified as a SEV-SNP quote only)", verifying such a quote as a SEV-SNP quote: **the GPU was not attested** |
| Measurement equality on SEV-SNP and TDX - under v1 only | Under v1, the 48-byte digest was truncated to 32 bytes before comparison against a whitelist, so what was enforced was a 32-byte **prefix** match. Under v2 the comparison is over all 48 bytes and this row no longer applies to a v2 result |
| That the agent is inside the measurement | Only if the guest was launched with measured direct boot. The service enforces none of it, and the two cases are the same 48 bytes. A `source = build` whitelist row computed by `POST /enclaves/mrenclaves/compute` with `kernel_sha256` is what ties a measurement to a kernel and initrd |
| That the verifier itself runs in a TEE | **Not by the token.** With `result_signer = okms` - how the chart deploys the api-gw pods - it does not, and the served list says "that the verifier itself runs in a TEE". With `result_signer = tee` the deciding services run in measured SEV-SNP guests, but the token cannot prove that about itself: [`/.well-known/signer-evidence?kid=`](attested-decision-plane.md) does, once you have compared its measurement with a build you trust, and the served list says "that the signing guest runs a build you trust (check its signer evidence)". See [Verify the decision plane](../how-to/verify-the-decision-plane.md) and [Trusting the verifier](trusting-the-verifier.md) |
| That the policy was the tenant's | Only when `policy` is present, and only against the `digest`, `signer` and `set_epoch` you pinned. Without the claim, the policy was whatever the database said |
| That `enclave_encryption_key` is the key registered at enrolment | **Asserted**: `/v1/attest` refuses (400) a key other than `enclaves.encryption_pubkey`, which the enrolment quote committed to, and a release refuses (403) a result naming another key. Either way it is the key the measured enclave software chose - worth what your measurement pin is worth |
| That a result was not also issued to someone else | Results are entered in no transparency log and carry no receipt |

These are why `/.well-known/attestation-service` separates the TEE types
whose evidence is cryptographically verified (`tee_types_verified`) from
those it merely accepts (`tee_types_unverified_gpu`).

## Verifying a result

0. If you require the `tee` property: read the result's header `kid`, fetch
   `/.well-known/signer-evidence?kid=<kid>`, verify it -
   `occam.signer_evidence.verify_signer_evidence(..., expected_kid=kid)` in
   the Python SDK does the checks, and `expected_kid` catches a server that
   ignores the parameter - against **your own** list of trusted
   decision-plane measurements (every guest of a deployment runs one
   measurement), and keep the key it returns.
   Skip `/.well-known/jwks.json` entirely.
1. Otherwise fetch `/.well-known/jwks.json` from the `iss` you pinned.
   Resolve `kid`.
2. Check the JWS: `ES256`, signature as raw `r‖s`, under that key and no other.
3. Check `aud` contains you, `exp` is in the future and `nbf` is not.
4. Check `eat_nonce` equals the nonce you sent.
5. Check `policy_result == "pass"` (a result of an older version may say
   `no-policy`: refuse it unless you decided that is enough).
6. If the tenant signs its policies, check `policy` is present and its
   `digest`, `signer` and `set_epoch` match what you pinned.
7. Look up `jti` in the revocation list.

Steps 4 and 7 are the two most often skipped, and each one alone makes the
result replayable. Step 0 decides whether the operator could have signed the
result; step 6, whether it could have chosen the policy.
In the [Python SDK](../../sdk-python/README.md), `occam.verify.verify`
does steps 2-4 - and `iss` - and hands back `policy_result` for step 5;
`occam.verify.revocation_url` builds the step 7 lookup, and
`occam.verify.check_revocation` makes it, raising
`RevocationCheckFailed` when there is no answer rather than reading silence
as "not revoked". Step 6 is `result.signed_policy` (the `policy` claim, or `None`) and
`occam.require_signed_policy(result, signer=…)`, which refuses a result whose
policy is absent or was signed under another key. The SDK reads
`measurement` and `tcb_status` from `cpu_claims` and accepts a list-valued
`audience`, which is the shape the service emits.

### When a check fails

The messages are those `occam.verify.verify` and
`occam.verify.require_signed_policy` raise as `VerificationError`; any
conforming verifier refuses at the same points.

| Refusal | Meaning | Fix |
|---|---|---|
| `alg is '…'; this profile admits only ES256` | Not a token of this profile, or a downgraded one | Refuse it; never fall back to another algorithm |
| `no published key carries kid '…'` | The `kid` is not in the JWKS you fetched. In `tee` mode a guest's key changes at every boot | Re-fetch the JWKS, or the signer evidence for that `kid`; a `404 OCCAM_ERR_015` on `signer-evidence?kid=` means no live guest holds it |
| `no published key verifies this signature` | The token was altered, or signed by a key this issuer does not publish | Refuse it |
| `iss is '…', not '…' which you pinned` | Issued by another control plane, or your pinned value lacks the `/api` suffix | Pin the discovery document's `issuer` |
| `aud is […] and does not contain '…'` / `aud is empty …` | Issued for another Relying Party | Refuse it; require the discovery document's `audience` |
| `the result expired N s ago` / `is not valid yet` | Outside `nbf`..`exp` (two minutes of leeway by default) | Ask for a fresh attestation; check your clock |
| `nonce does not match: …` | Not produced for your request - possibly a replay | Refuse it and ask again with a new nonce |
| `policy_result is '…', not pass` | A `no-policy` result from an older version | Refuse it unless you decided otherwise |
| `the result carries no policy claim: no signed policy decided it` | The tenant does not sign its policies, or the service stopped enforcing them | Refuse it if you require signed policies |
| `policy.signer is '…', not the key you pin` (and the digest and epoch checks) | A key registered in the tenant's place, a changed policy, or a replayed older set | Refuse it and alert the tenant |
| Revocation lookup `status: revoked` | The enclave was revoked while the result was live | Refuse it; `reason` says whether a replacement will come |
| Revocation lookup `503` (`RevocationCheckFailed` in the SDK) | The list could not be read | Treat as unknown, never as "not revoked" |

## Security notes

- **The token cannot prove where it was signed.** With `result_signer =
  okms` whoever holds the control plane's OKMS credentials can sign one;
  with `tee`, only the signer evidence checked against **your own** list of
  decision-plane builds proves it (step 0).
- **Pin `iss`, `aud`, and - for a tenant that signs its policies -
  `policy.signer`, `policy.digest` and a minimum `set_epoch`.** Each pin
  closes a different substitution.
- **Send a nonce and look up the `jti`.** Without step 4 a result is
  replayable until `exp`; without step 7 a revoked result is accepted until
  `exp`. The policy's `attestation_ttl_secs` is your revocation window.
- **Compare `measurement` whole**, 96 hex on SEV-SNP and TDX; a prefix
  comparison is the v1 defect.
- **Ignore claims you do not know**, and never read a flat `measurement` or
  `tcb_status`: they do not exist, and reading nothing can fail open.

## Go further

- [Attestation result claims](attestation-result-claims.md) - every claim, field by field
- [API reference](api-reference.md) - the endpoints named above
- [Consume an attestation result](../how-to/consume-an-attestation-result.md)
- [Verify the decision plane](../how-to/verify-the-decision-plane.md)
- [Statuses](statuses.md#tcb-status) - every `tcb_status` value
- [Limitations](limitations.md) - what the service does not do

## Not yet available

- **The service's own `400` on a Relying Party nonce out of bound,
  observed.** Deployed (11 to 86 characters, canonical base64url of 8 to 64
  bytes); it cannot be provoked on a live node, since an agent's
  certificate never leaves its memory and the agent refuses such a nonce
  itself (`422` on its socket, observed). Tracked in the
  [capability matrix](../../as-built/capability-matrix.md) (Relying Party
  nonce).
- **GPU claims beyond Intel TDX.** [Profile v3](#profile-v3-a-composite-results-gpus)
  is deployed and a composite result has been verified on hardware (Intel
  TDX, eight B300); no `SEV_SNP_WITH_NVIDIA_GPU` result has been. See
  [Attestation result claims](attestation-result-claims.md#not-yet-available).
- **An output aligned with `draft-ietf-rats-ear-04`** (an EAR with an AR4SI
  trust vector). Not started; see
  [Attestation result claims](attestation-result-claims.md#not-yet-available).
- **A transparency log** of issued results. Not planned.
