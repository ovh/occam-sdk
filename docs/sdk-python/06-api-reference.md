---
title: "SDK reference"
excerpt: "Every public symbol and command of the SDK (the package ovhcloud-occam), its signature as the code declares it, and one example"
updated: 2026-12-18
status: built
---

# SDK reference

> **Status: built.** The signatures below are read from the code
> (the package's `occam/*.py`) of the release this page is published with,
> whose version `occam.__version__` gives. A released wheel, installed in a
> fresh environment, was run against the live service. 1.1.0 was the first
> public release; what each release changed is in the SDK's `CHANGELOG.md`. A
> method or a command that has not run against the live service says so in
> its row, or is listed in [Not yet available](#not-yet-available); the
> service currently deployed carries every route this page names.

**This page is for** a developer writing against the SDK: every public
symbol, its exact signature, what it returns or raises, and the HTTP call
behind each client method. For the order in which to use them, follow the
kit's pages 2 to 5.

## Install and import

`pip install ovhcloud-occam` from PyPI, or a checkout of the public
repository `occam-sdk` ([Install](02-install-and-authenticate.md));
Python ≥ 3.10, `cryptography>=50.0.1`, and the `image` extra
(`sev-snp-measure==0.0.13`) for `occam-image verify` on SEV-SNP.

```python
import occam                                   # the names under "occam (top level)"
from occam import tenant_signing, secret_split, secret_wrap, signer_evidence
from occam import tdx_measurement, tdx_image
from occam import enrolment_credential, firmware
from occam.enable_signed_policies import enable_signed_policies
```

`occam.__version__` is the installed release's version (`occam-image
--version` prints it with the image builder's). Fourteen console commands
come with the package (its `[project.scripts]`): `occam-image`
(`occam.image:main`), `occam-credential` (`occam.credential_cli:main`),
`occam-firmware` (`occam.firmware:main`), `occam-share-releaser`
(`occam.share_releaser:main`), `occam-k8s-controller`
(`occam.k8s_controller:main`), `occam-k8s` (`occam.k8s:main`),
`occam-ci-proxy` (`occam.ci_proxy:main`),
`occam-dp-bundle` (`occam.dp_bundle:main`: `fetch` with `--cp` or
`--base-url`, `verify`, `command`; `sev-snp-measure` from the `image` extra),
`occam-release-log` (`occam.release_log:main`: `fetch` the release log
from its published copy, `verify` a log directory),
`occam-host` (`occam.host:main`: `audit`, `configure`, `scripts`, `version`;
[The `occam-host` command](#the-occam-host-command)),
`occam-agent` (`occam.agent_package:main`), `occam-secret`
(`occam.secret_cli:main`), `occam-keys` (`occam.keys_cli:main`) and
`occam-doctor` (`occam.doctor:main`), each described under
[Every command](#every-command).
Six other modules also
run with `python -m`: `occam.k8s_node` and `occam.inference_node` (`apply`,
`pins`), `occam.ci_api_keys` (`new`, `fingerprint`, `check`, `sign`),
`occam.tdx_image`, `occam.tcb_posture` (`required`), and `occam.k8s_join` (`exec-k3s`, `net-config`,
`ca-check`: the node's side, run inside a node image, not on your machine).

**Which version against which service.** Use the latest release on PyPI
([Install](02-install-and-authenticate.md)): only the latest receives
fixes.

## `occam` (top level)

Re-exports exactly the 43 names of `occam.__all__`, from `occam.client`:
`AUDIT_KEY_DESTROYED_MARKER`, `AUDIT_LEGACY_DETAILS_MARKER`,
`CA_ROTATION_MODES`, `FAIL_CODES`, `ROOT_ROTATION_MODES`,
`REVOCATION_REASONS`, `SIGNATURE_RETRIES` and `OccamClient`; from
`occam.fail_codes`: `explain_fail_code`; from `occam.measurement`:
`MEASUREMENT_HEX_LENGTHS` and `measurement_hex`; from `occam.verify`:
`RELEASE_RECEIPT_TYP`, `AttestationResult`, `ReleaseReceipt`,
`ResultLifetime`, `RevocationStatus`, `VerifyOptions`,
`audience_from_discovery`, `check_certificate_revocation`,
`check_revocation`, `discover`, `fetch_jwks`,
`release_receipt_name_commitment`, `require_gpu`, `require_signed_policy`,
`parse_snp_tcb_floor_by_generation`, `require_snp_tcb`, `snp_platform_of`,
`require_tcb_posture`, `result_lifetime_from_discovery`, `revocation_url`,
`verify_release_receipt` and `verify_result` (`occam.verify.verify`); and
ten error classes, `ApiError`, `AuthError`, `NotFound`,
`OccamConnectionError`, `OccamError`, `PolicyNotPassed`,
`RevocationCheckFailed`, `SignatureNotConfirmed`, `StreamEnded` and
`VerificationError` (each in [Errors](#errors-occamerrors),
`PolicyNotPassed` defined in `occam.verify`). `occam.verify` stays the
module: its `verify` is exported as `verify_result`.
`occam.relying_party_nonce` (`new`, `check`,
`require`, `NonceRefused`; the form the service carries a Relying Party
nonce in, 11 to 86 characters of base64url) is imported with the package.
`occam.signer_evidence`, `occam.tenant_signing`, `occam.secret_split`,
`occam.secret_wrap`, `occam.tdx_measurement`, `occam.tdx_image`,
`occam.enable_signed_policies`, `occam.enrolment_credential`,
`occam.firmware`, `occam.image`, `occam.share_releaser` and
`occam.attest_binding` (the quote's binding of a Relying Party nonce) must
be imported explicitly.
Importing `occam.verify` needs no credential, on purpose.

| Symbol | Signature | Example |
|---|---|---|
| `measurement_hex` | `measurement_hex(value: str, what: str = "measurement") -> str`: strips, lowercases, and refuses anything but 64 hex (SHA-256, a 32-byte value) or 96 (SHA-384, SEV-SNP and TDX) with a `ValueError` naming the length. Nothing is truncated or padded | `measurement_hex(m["mrenclave"])` |
| `MEASUREMENT_HEX_LENGTHS` | `(64, 96)` | |
| `AUDIT_KEY_DESTROYED_MARKER` | `"key-destroyed: details unreadable"` - what a listing and `export_audit_csv` carry in `details` for an entry of a deleted tenant whose encryption key was destroyed in OKMS; counted in `details_withheld` like the format-1 entries | `[r for r in rows if r["details"] == AUDIT_KEY_DESTROYED_MARKER]` |
| `AUDIT_LEGACY_DETAILS_MARKER` | `"legacy-format-1: details not exported"` - what `export_audit_csv` writes in `details` for an entry written in the service's first audit format (legacy format 1), exported unopened; count those rows by `details_withheld`, not by this text | `[r for r in rows if r["details"] == AUDIT_LEGACY_DETAILS_MARKER]` |
| `occam.measurement.measurement_arg` | the same as an `argparse` `type=`, used by the examples' `--measurement` | `ap.add_argument("--measurement", type=measurement_arg)` |

## Errors, `occam.errors`

| Class | Raised when | Attributes |
|---|---|---|
| `OccamError` | base of all below | none |
| `ApiError(status, message, *, error_code=None, request_id=None, method=None, path=None)` | the service answered a non-2xx; `status == 0` for an unreachable plane or an answer the SDK refuses as malformed (a list without `data`, a certificate listing that is not an array, an audit export that is not `text/csv`, a `fail_code=` listing holding another code) | `.status`, `.message`, `.error_code` (`OCCAM_ERR_0xx`), `.request_id` (give it to the operator), `.method`, `.path`, `.explanation` and `.remedy` (what the code means and what to do, from `occam.error_codes`; `None` for no code or one a newer service sends that the table lacks). The message is the service's, unchanged |
| `NotFound` | subclass of `ApiError`, for 404 | as `ApiError` |
| `AuthError(message, *, cause=None, remedy=None, http_status=None, oauth_error=None, oauth_description=None)` | the token endpoint refused or was unreachable, or no secret was given | `.cause`, a stable code: `wrong_secret`, `service_account_disabled`, `unknown_or_disabled_client` (no such client or a disabled one: Keycloak's one answer for both), `grant_not_allowed`, `invalid_grant`, `invalid_scope`, `unsupported_grant_type`, `no_secret`, `unreachable`, `bad_answer`, `authorization_server_error`, `unclassified`; `.remedy`, what to do; `.http_status`, `.oauth_error`, `.oauth_description`, the answer as sent. The message keeps the raw answer ([Install, step 2](02-install-and-authenticate.md#2-authenticate-to-the-api)) |
| `OccamConnectionError` | subclass of `ApiError` and `AuthError`: the control plane or its authorization server not reached | `.status == 0`, `.cause == "unreachable"`, `.remedy` |
| `VerificationError` | a token, a signed-policy claim or a signer evidence did not verify, or a discovery document or a network helper's base URL was refused; the message names the rule | none |
| `RevocationCheckFailed(message, *, status=None)` | subclass of `VerificationError`: a revocation lookup gave no answer - a 503, any other status, the service not reached, or a body that is not its answer about the object asked. Never to be read as not revoked | `.status` (the HTTP status, or `None`) |
| `StreamEnded` | the server closed the revocation stream, which never ends on its own; reconnect with `Last-Event-ID` | none |
| `PolicyNotPassed(policy_result, fail_code=None)` | subclass of `VerificationError`, defined in `occam.verify`: `verify_result` read a genuine result whose `policy_result` is not `pass`, the service having refused the enclave (`VerifyOptions(allow_failed=True)` returns such a result to inspect it instead) | `.policy_result`, `.fail_code` (`None` when absent) |
| `SignatureNotConfirmed(message, *, what, tenant_id, epoch, state=None, cause=None, unsigned=None, remedy="")` | `submit_policy_signature_confirmed` or `submit_whitelist_signature_confirmed`: a submission had no answer, or a 502, 503 or 504, and reading the state back did not show it stored (the retries spent, the state unreadable, or another signature moved the epoch). A 4xx of the first submission is raised as the `ApiError` it is ([A signature confirmed through a transient failure](#a-signature-confirmed-through-a-transient-failure)) | `.what` (`"policy set"` or `"enrolment whitelist"`), `.tenant_id`, `.epoch`, `.state` (the last state read back, or `None`), `.cause`, `.unsigned` (`True` when that state matches no signature), `.remedy` |

```python
try:
    client.get_enclave(eid)
except occam.NotFound:
    ...
except occam.ApiError as e:
    print(e.status, e.error_code, e.request_id)
```

`occam.client.token_refusal(status, raw, *, grant="client_credentials", secret="") -> AuthError`
classifies an authorization server's refusal the way the client does (`raw`
its body as text; `secret` only to say whether it carries whitespace, never
written into the error).

### `OCCAM_ERR_*` codes, `occam.error_codes`

| Symbol | Signature | Example |
|---|---|---|
| `ERROR_CODES` | `Mapping[str, ErrorCodeInfo]`, the service's 18 codes in order | `ERROR_CODES["OCCAM_ERR_016"].remedy` |
| `ErrorCodeInfo` | frozen dataclass `(code, name, meaning, remedy)` | `info.name == "AuditUnavailable"` |
| `explain` | `explain(code: str | None) -> ErrorCodeInfo | None`; `None` for an unknown code, never a guess | `explain(e.error_code)` |

The table of [Troubleshooting](07-troubleshooting.md#error-codes-a-tenant-meets)
is this one: the SDK's test holds its rows to `ERROR_CODES`.

Every exception class the SDK defines derives from `OccamError`, each in its
module's section (`ImageError`, `K8sError`, `FirmwareError`, `ReleaseLogError`,
...), and so do `dp_bundle.BundleError`, `release_log.FetchAbsent`,
`k8s_secret_signature.SignatureRefused` (still a `ValueError` too) and the
share releaser's `ReleaseLogStateError`. One exception,
on purpose: `occam.k8s_join`'s `JoinRefused`, `JoinIncomplete`, `NetRefused`,
`NetIncomplete` and `ServerUnavailable` are plain `Exception`s. That file's
exact bytes are copied into each Kubernetes node as
`/usr/lib/occam-k8s/k8s_join.py`, measured with the node's root, where it
runs alone on the standard library and cannot import `occam.errors`; catch
them by name. Those five are the only exceptions.

## Relying Party, `occam.verify`

| Symbol | Signature | Example |
|---|---|---|
| `VerifyOptions` | `VerifyOptions(issuer: str, audience: str, expected_nonce: Optional[str], leeway_seconds: int = 120, allow_failed: bool = False, require_bound_nonce: bool = False)`, frozen; `require_bound_nonce=True` requires `eat_nonce_bound: true` (the quote committed to your nonce) and needs `expected_nonce` (`ValueError` without it); `allow_failed=True` returns a genuine result whose `policy_result` is not `pass` instead of refusing it. `ValueError` at construction for an issuer that is not a non-empty string (a `None` would turn the `iss` pin off), an audience that is neither a string nor `None`, a nonce that is neither a string nor `None`; a `None` or empty audience is refused by `verify` as a `VerificationError`, so `audience_from_discovery(disco)` returning `None` is refused where it is used | `VerifyOptions(issuer=ISS, audience=audience_from_discovery(disco), expected_nonce=None)` |
| `verify` | `verify(token: str, jwks: bytes, options: VerifyOptions, *, now: Optional[int] = None) -> AttestationResult`; exported at the package level as `occam.verify_result` (`occam.verify` is this module). Refuses a result whose `policy_result` is not `pass` unless `allow_failed`, and `iat` or `nbf` present and null, an `iss`, `sub` or `jti` that is not a string | `r = occam.verify_result(jwt, fetch_jwks(ISS), opts)` |
| `PolicyNotPassed` | a `VerificationError`: a genuine result the service signed for an enclave it refused; `.policy_result`, `.fail_code` | `except PolicyNotPassed as e: print(e.fail_code)` |
| `AttestationResult` | dataclass: `iss, sub, jti, iat, exp, aud: list[str]` (required), then `tee_type, measurement, signer, tcb_status, nonce, policy_id, policy_result, region` (each `None` by default) and `other: dict` (empty by default); `.nonce_bound` is `True` when the result says `eat_nonce_bound: true` and carries `eat_nonce`. `measurement` is the whole digest in hex: 96 for SEV-SNP and TDX under EAT profile v2 (a v1 result, from an older service, carries the first 64 hex of a SEV-SNP measurement) | `r.measurement` |
| `AttestationResult.from_claims` | classmethod, `from_claims(claims: dict[str, Any]) -> AttestationResult`: the construction `verify` returns, for claims the caller **already verified** itself (the share releaser does); it checks nothing, never a substitute for `verify` | `AttestationResult.from_claims(claims)` |
| `AttestationResult.is_composite`, `.cpu_tee`, `.gpu_claims` | properties: whether `tee_type` is `SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU`; `cpu_claims.tee`, the CPU type the quote was verified as (a composite's CPU half), or `None`; the `gpu_claims` list, one object per GPU, or `None` when the claim is `null`, absent or not a list of objects. Read, never trusted: `require_gpu` checks each object | `r.cpu_tee == "TDX"` |
| `AttestationResult.tcb_status_is_verified` | property, `True` only for `UpToDate` | `r.tcb_status_is_verified` |
| `AttestationResult.tdx` | property: `cpu_claims.tdx` - `{mrtd, rtmr0, rtmr1, rtmr2, rtmr3}`, lower-case hex - or `None` for SEV-SNP | `r.tdx["rtmr1"]` |
| `AttestationResult.intel_tcb` | property: `cpu_claims.intel_tcb` on TDX - `fmspc`, `pce_id`, `pce_svn`, `sgx_tcb_components`, `tee_tcb_svn`, `tcb_info` {`id`, `issue_date`, `next_update`, `tcb_evaluation_data_number`}, `level` {Intel's `status`, `tcb_date`, `advisory_ids`}, `tdx_module`, `qe_status` - or `None` (SEV-SNP) | `r.intel_tcb["level"]["advisory_ids"]` |
| `AttestationResult.snp_tcb` | property: `cpu_claims.snp_tcb` on SEV-SNP - `reported`, `current`, `committed`, `launch`, each `{bl, tee, snp, ucode}` - or `None` (TDX) | `r.snp_tcb["committed"]["snp"]` |
| `audience_from_discovery` | `audience_from_discovery(doc: dict[str, Any]) -> Optional[str]`: the discovery document's `audience` (a list) as one string; one element gives it, several or none give `None` | `aud = audience_from_discovery(disco) or MY_AUDIENCE` |
| `AttestationResult.signed_policy` | property, the `policy` claim or `None` | `r.signed_policy["digest"]` |
| `require_signed_policy` | `require_signed_policy(result, *, signer: str, digests: Optional[dict[str, str]] = None, min_set_epoch: Optional[int] = None) -> dict` | `require_signed_policy(r, signer=SIGNER, digests={"prod": D}, min_set_epoch=3)` |
| `require_gpu` | `require_gpu(result, *, min_count: int, hwmodels: Optional[Collection[str]] = None) -> list[dict]` | `require_gpu(r, min_count=8)`: a composite result under EAT profile v3, at least 8 GPUs, each `gpu_id` recomputed, each `UpToDate`, `good`, both RIMs verified; with `hwmodels=`, each chip's name (NRAS's `hwmodel`: `GB100` in NVIDIA's published Blackwell vectors, a B300's observed as `GB110`) in the set, compared exactly (`GB` or `gb100` does not accept `GB100`); `VerificationError` naming the rule otherwise |
| `require_snp_tcb` | `require_snp_tcb(result, floor: str \| Mapping[str, int]) -> dict` | `require_snp_tcb(r, "0,0,6,0")`: a SEV-SNP result (`SEV_SNP` or `SEV_SNP_WITH_NVIDIA_GPU`) whose `cpu_claims.snp_tcb.committed` meets your floor, component by component as the service's `TcbVersion::at_least`, the FMC compared only when both name one; returns a copy of `committed`. `ValueError` for a malformed floor (read first), `VerificationError` for another type (TDX included), no `snp_tcb`, a component absent or out of 0 to 255, or one below your floor. Since occam-sdk 1.1.0 it also holds `snp_tcb.signing`, the level of the key that signed the report, when the result names it (a malformed `signing` refused); a result of a service without that field is held at `committed` only: [Trusting the verifier](../attestation-service/reference/trusting-the-verifier.md). `occam.verify.parse_snp_tcb_floor("bl,tee,snp,ucode[,fmc]")` reads a floor (the form of the service's `OCCAM_SNP_MIN_TCB`). A floor per generation, `"Turin=0,0,1,71;Siena=0,0,30,0"` (the service's other form), holds the result to the level of its platform (`snp_platform_of`) and refuses a platform the floor does not name or a result naming none |
| `parse_snp_tcb_floor_by_generation` | `parse_snp_tcb_floor_by_generation(spec: str) -> dict` | `{None: level}` for one level, `{generation: level}` for `Name=bl,tee,snp,ucode[,fmc]` entries separated by `;`, each name one of `Milan`, `Genoa`, `Siena`, `Turin` once, FMC for Turin only; `ValueError` otherwise. The service's rule, held to its vectors |
| `snp_platform_of` | `snp_platform_of(result) -> str \| None` | the processor platform a result names, `cpu_claims.tcb_posture.platform` (SEV-SNP `Milan`, `Genoa`, `Siena`, `Turin`; TDX the Xeon family of the FMSPC), the KDS `generation` in its place on an older SEV-SNP result, else `None`. A label only |
| `require_tcb_posture` | `require_tcb_posture(result, *, current: bool = False, advisories: Collection[str] = (), baseline: Optional[Baseline] = None, generation: Optional[str] = None) -> PostureView` | `require_tcb_posture(r, advisories=["AMD-SB-3059"])`: the platform's posture against the security bulletins, read from `cpu_claims.tcb_posture` and recomputed from the result's TCB levels (on TDX, as the deployed service judges it: `cpu_claims.intel_tcb`'s PCK SVNs and `TEE_TCB_SVN` against the baseline's Intel entries, never Intel's `tcb_status`, so a TD Intel calls `UpToDate` is still `behind` when it is below an `INTEL-SA` entry of the baseline; an `INTEL-SA` advisory of the baseline is `met` when the result's FMSPC reaches its fix; a TD on an FMSPC the baseline does not cover is `unknown`, which `current=True` refuses; a stored TDX claim of an earlier service, Intel's verdict, still reads, an advisory it lists `behind` refused) against `baseline`, the one the SDK ships by default; `current=True` refuses anything but `current`, each advisory must be `met`. `behind` when either side says so; a claim that disagrees with the recomputation under the same baseline refused; the SEV-SNP generation is `generation`, else the one the claim names; with neither, the claim is accepted only if judged with your very baseline. `ValueError` when nothing is required, `VerificationError` naming the missing components and the firmware to install |
| `AttestationResult.tcb_posture`, `.advisories()` | property: `cpu_claims.tcb_posture` (`{baseline: {revision, digest}, generation?, level, verdict, advisories: [{id, status, missing?, of_interest?}]}`, `level` `lowest_of_committed_launch_signing`, `lowest_of_committed_launch`, `pck_and_tee_tcb_svn` (TDX judged like SEV-SNP, `missing` naming `sgx`, `pcesvn`, `tdx`, `tdx_module`; what the service writes for a TD) or `intel_tcb_level` (Intel's verdict, written by an earlier service and found only in results stored before it changed; `of_interest` only there)) or `None`; method: the advisories the result names (from the claim, or for TDX from `intel_tcb.level.advisory_ids`), each an `occam.tcb_posture.Advisory` with its CVEs and page | `[a.id for a in r.advisories() if a.status == "behind"]` |
| `verify_release_receipt` | `verify_release_receipt(token: str, jwks: bytes, *, issuer: str) -> ReleaseReceipt` | `verify_release_receipt(answer["receipt"], json.dumps({"keys": [key.jwk]}).encode(), issuer=ISS)`: a release receipt, `typ` `occam-release-receipt+jwt`, ES256 under the key its `kid` names (take it from that key's evidence verified with `verify_signer_evidence`, never from a key set the operator publishes), `iss` yours, `receipt` `occam/release-receipt/v1`, exactly version 1's claims, each in its shape; no clock read (a receipt does not expire). `VerificationError` naming the rule otherwise |
| `ReleaseReceipt` | frozen dataclass: `kid, issuer, issued_at, jti, tenant_id, enclave_id, result_jti, tee_type, measurement, secret_name_sha256, kind, gpus`; `.names(name) -> bool` compares the commitment in constant time | `receipt.names("db-password") and receipt.result_jti == r.jti` |
| `release_receipt_name_commitment` | `release_receipt_name_commitment(name: str) -> str`: SHA-256 of the name in UTF-8, lowercase hex | `release_receipt_name_commitment("aa76c16f3689-root")` |
| `RELEASE_RECEIPT_TYP`, `RELEASE_RECEIPT_VERSION` | `"occam-release-receipt+jwt"`, the receipt's header `typ` (which `verify` refuses on a result); `"occam/release-receipt/v1"`, its `receipt` claim (the first top level, the second `occam.verify` only) | none |
| `fetch_jwks` | `fetch_jwks(issuer: str, *, timeout: float = 10.0, allow_http: bool = False) -> bytes`, `GET {issuer}/.well-known/jwks.json`; `VerificationError` for a non-`https` issuer unless `allow_http=True` | `jwks = fetch_jwks(ISS)` |
| `revocation_url` | `revocation_url(result) -> str`, built and not called | `revocation_url(r)` |
| `check_revocation` | `check_revocation(result: AttestationResult, *, timeout: float = 10.0, allow_http: bool = False, context: Optional[ssl.SSLContext] = None) -> RevocationStatus` (`context`: for a control plane under a private CA, as `fetch_signer_evidence` takes it): the network call `revocation_url` leaves to you, `GET {iss}/.well-known/revocations/{jti}`, no credential. Raises `RevocationCheckFailed` for no answer, `VerificationError` for a non-`https` `iss` or a `jti` that is not a UUID | `if check_revocation(r).revoked: refuse()` |
| `check_certificate_revocation` | `check_certificate_revocation(issuer: str, serial: int \| str, *, timeout: float = 10.0, allow_http: bool = False) -> RevocationStatus`: `GET {issuer}/.well-known/revocations/certificates/{serial}` for an agent's client certificate; `serial` is `cert.serial_number` or OpenSSL's hex (colons, `0x`, leading zero octets accepted by the service). A serial the service refuses (400) or that is not hex is a `ValueError` | `check_certificate_revocation(ISS, peer_cert.serial_number)` |
| `RevocationStatus` | frozen dataclass: `subject` (the `jti`, or the serial in canonical uppercase hex, as the service echoed it and checked against the question), `status` (`revoked` or `not_listed`), `revoked_at`, `reason`, `expires_at` (a `jti`'s `result_expires_at`, a certificate's `notAfter`; `None` for `not_listed`), property `.revoked` | `s.reason` |
| `discover` | `discover(issuer: str, *, timeout: float = 10.0, allow_http: bool = False) -> dict`: `GET {issuer}/.well-known/attestation-service`, the document as the service writes it. `VerificationError` unless its `issuer` equals the one asked, its `audience` is a list of strings and it has a `jwks_uri` | `audience_from_discovery(discover(ISS))` |
| constants | `COMPOSITE_CPU_TEE` (each composite type's CPU half), `SEV_SNP_TEE_TYPES`, `TDX_TEE_TYPES`, `SNP_TCB_COMPONENTS` (`("bl", "tee", "snp", "ucode")`), `GPU_VERDICT_SOURCES` (`("nras", "local")`), `EAT_PROFILE_V3_PATH` (`"/eat/profile/v3"`); `occam.verify` only | none |
| `ResultLifetime` | frozen dataclass `(min_secs: int, max_secs: int, default_secs: int)`: every result's `exp - iat` lies in `[min_secs, max_secs]`; `max_secs` is how long a revoked result stays valid for a Relying Party that does not look up revocation; `default_secs` is what a policy written without `attestation_ttl_secs` is given | `lifetime.max_secs` |
| `result_lifetime_from_discovery` | `result_lifetime_from_discovery(doc: dict[str, Any]) -> Optional[ResultLifetime]`: the discovery document's `result_lifetime`; `None` from a service that publishes none (an older one); `VerificationError` for an object that is not three non-negative integers with `min_secs <= default_secs <= max_secs` | `result_lifetime_from_discovery(discover(ISS))` |

`verify` refuses anything but `alg = ES256`, a release receipt (its header
`typ` `occam-release-receipt+jwt`: the same key signs
both, never with the same meaning), a `kid` absent from the JWKS, a
signature that is not 64 bytes, a foreign `iss`, an `aud` without yours,
expiry beyond the leeway, a `nbf`/`iat` in the future beyond the leeway, and
a nonce different from `expected_nonce` when that is not `None`. Unknown
claims go to `.other` and are not refused. With `require_bound_nonce=True` it also
refuses a result without `eat_nonce_bound: true`; with any options it
refuses an `eat_nonce_bound` that is not a boolean, or `true` without a
`eat_nonce` equal to the expected nonce. `require_signed_policy` first
requires `policy_result == "pass"`, then the claim's presence, then
`signer`, then the name and digest, then the epoch.

`.measurement` and `.tcb_status` read `cpu_claims.measurement` and
`cpu_claims.tcb_status`, where the service writes them, and fall back to a
top-level claim. `.signer` reads a top-level claim the service does not emit, so it is
`None`; the tenant's signer is `r.signed_policy["signer"]`. See
[Verify results](04-verify-results.md).

`check_revocation` and `check_certificate_revocation` return the service's
word and nothing else: `not_listed` is also the answer for a `jti` or a
serial the service never issued. Everything that is not a 200 carrying the
service's answer about **the object asked** raises: a `revoked` that
contradicts `status`, an echo of another `jti` or serial, a `not_listed`
carrying `reason` or dates. Every Relying Party fetch - `discover`,
`fetch_jwks`, `fetch_signer_evidence`, `check_revocation`,
`check_certificate_revocation` - refuses a non-`https` base URL with
`VerificationError`, before any request, unless `allow_http=True` (a local
test server). A caller of `fetch_jwks` or `fetch_signer_evidence`
that uses `http://` must pass `allow_http=True`. One exception, deliberate: the share releaser's
`--signer-evidence` keeps any scheme, because the evidence it fetches is
verified against AMD's root and the pinned `--decision-plane-measurement`
values, so the transport adds nothing.

## Relying Party nonce, `occam.relying_party_nonce`

The form a Relying Party nonce must have for the
service to carry it as `nonce` and `eat_nonce`: 11 to 86 characters of
base64url without padding, the canonical encoding of 8 to 64 bytes. The
customer-side, independent half of `occam_shared::relying_party_nonce`;
both are held to the same vectors. Standard library only.

| Symbol | Signature | Example |
|---|---|---|
| `new` | `new(nbytes: int = 32) -> str`: a fresh nonce of `nbytes` random bytes, 43 characters by default (what a share releaser's `GET /nonce` answers); `ValueError` outside 8 to 64 | `nonce = new()` |
| `check` | `check(nonce: str) -> Optional[str]`: `None` when the service will carry it, else the first rule it breaks, `"alphabet"`, `"length"` or `"encoding"`; `TypeError` for anything but a `str` | `assert check(nonce) is None` |
| `require` | `require(nonce: str) -> str`: the nonce itself, or `NonceRefused` | `require(their_nonce)` |
| `NonceRefused` | subclass of `OccamError` and `ValueError`, `.refusal` the rule it breaks; the message states the bound and never repeats the nonce | `except NonceRefused as e: e.refusal` |
| constants | `MIN_BYTES` (8), `MAX_BYTES` (64), `MIN_CHARS` (11), `MAX_CHARS` (86), `ALPHABET`, `REFUSALS` (`("alphabet", "length", "encoding")`) | none |

## The nonce in the quote, `occam.attest_binding`

Attestation binding v2: the block an agent's quote commits to when it relays
a Relying Party nonce. The customer-side, independent half of
`occam_shared::attest_binding`; both are held to the same vectors.
Standard library only.

| Symbol | Signature | Example |
|---|---|---|
| `attest_binding_v1` | `attest_binding_v1(server_nonce: str, enclave_id) -> bytes`: `SHA256(server_nonce text ‖ enclave_id)`, the first half of a v1 block | none |
| `attest_binding_v2` | `attest_binding_v2(server_nonce: str, enclave_id, rp_nonce: str) -> bytes`: `SHA256("occam/attest-binding/v2\0" ‖ u32_be(len) ‖ server_nonce ‖ enclave_id ‖ u32_be(len) ‖ rp_nonce)` | none |
| `with_relying_party_nonce` | `with_relying_party_nonce(block: bytes, server_nonce: str, enclave_id, rp_nonce: str) -> bytes`: a 64-byte v1 block with its first half replaced by the v2 head, the second half kept | none |
| `nonce_bound` | `nonce_bound(claims) -> bool`: `True` only when `eat_nonce_bound` is `True` and `eat_nonce` is a string; `AttestationResult.nonce_bound` reads it | none |
| constants | `BINDING_V2_DOMAIN`, `BINDING_V2` (2), `BOUND_CLAIM` (`"eat_nonce_bound"`) | none |

`enclave_id` is a `uuid.UUID` or its string.

## Firmware posture, `occam.tcb_posture`

oCCAM's security-bulletin baseline (schema `occam-tcb-baseline/v1`) and the
posture a result names against it, read independently of the service.
Standard library only.

| Symbol | Signature | Example |
|---|---|---|
| `packaged_baseline`, `load_baseline` | `packaged_baseline() -> Baseline`: the baseline this SDK release ships; `load_baseline(data: bytes \| str) -> Baseline`: yours, every key checked (`ValueError` naming the rule). `Baseline`: `revision, issued, digest` (SHA-256 of the bytes, the digest a claim names), `amd` entries (`id, cves, published, summary, source, fixed` per generation `{firmware, sev_firmware, min}`), `intel_of_interest`, and since revision 3 `tdx_platforms` (`{fmspc: {tcb_evaluation, tdx_modules, source}}`) and `intel_tdx` (`IntelEntry`: `id, cves, published, summary, source, fixed` per covered FMSPC, a `TdxFix` `{tcb_date, tcb_evaluation, min}`, `min` naming `sgx`, `pcesvn`, `tdx`, `tdx_module`), `.entry(id)` (an `IntelEntry` for an Intel advisory) | `packaged_baseline().entry("AMD-SB-3059").fixed["Turin"].min == {"snp": 8}` |
| `required_tcb` | `required_tcb(baseline, generation) -> (dict, list[str])`: the TCB a platform of that generation needs to meet every bulletin, and the bulletins that give no value for it | `required_tcb(b, "Turin")` |
| `snp_posture`, `tdx_posture` | `snp_posture(baseline, generation, levels) -> dict` (`levels` is `cpu_claims.snp_tcb`), `tdx_posture(baseline, intel_tcb) -> dict` (`intel_tcb` is `cpu_claims.intel_tcb`, its FMSPC, PCK SGX components, PCESVN and `tee_tcb_svn`; an FMSPC not covered gives `unknown`): the claim recomputed, by one verdict rule | `snp_posture(b, "Turin", r.snp_tcb)["verdict"]`, `tdx_posture(b, r.intel_tcb)["verdict"]` |
| `read_claim` | `read_claim(value) -> Posture`: a claim read and checked (an unknown key ignored, a known one malformed refused) | `read_claim(r.tcb_posture).verdict` |
| `list_advisories` | `list_advisories(result, baseline=None, *, generation=None) -> list[Advisory]`: each bulletin as the claim and the recomputation say it; `Advisory`: `id, status, cves, url, missing, claim_status, recomputed_status, firmware, sev_firmware, of_interest`, `tcb_date` (TDX: the date of Intel's level that fixes it), `.disagrees` | `[a for a in list_advisories(r) if a.disagrees]` |
| `generation_baseline`, `right_firmware` | `generation_baseline(baseline, generation) -> Optional[dict]`: the component-wise highest `min` of every bulletin giving a value for that generation, `None` when none does; `right_firmware(baseline) -> list[dict]`: per generation (`Milan`, `Genoa`, `Turin`) that TCB, the firmware (PI) and SEV firmware names its bulletins give, the bulletins naming it and those without a value; `tdx_platform_min(baseline, fmspc) -> Optional[dict]` and `right_tdx(baseline) -> list[dict]`: the same for Intel TDX, per covered FMSPC | `right_firmware(packaged_baseline())`, `right_tdx(packaged_baseline())` |
| `BaselineRefused` | a `ValueError` raised by `load_baseline`, `.code` the rule (`schema`, `revision`, `min_value`, `fmc_not_turin`, `carriage_return`, ...) | `except BaselineRefused as e: e.code` |

## TDX measurement, `occam.tdx_measurement`

The customer-side, independent implementation of
`occam_shared::tdx_td_measurement`: a TDX whitelist value is
`SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`, RTMR3 left
out. Both sides carry the vector of a real Xeon 6527P quote. Standard library
only.

| Symbol | Signature | Example |
|---|---|---|
| `td_measurement` | `td_measurement(mrtd, rtmr0, rtmr1, rtmr2) -> str`: each 48 bytes or 96 hex, `ValueError` otherwise; the TD measurement, 96 lower-case hex | `td_measurement(r["mrtd"], r["rtmr0"], r["rtmr1"], r["rtmr2"])` |
| `registers_from_quote` | `registers_from_quote(quote: bytes) -> dict[str, str]`: `mrtd`, `rtmr0`..`rtmr3` of a TDX quote v4, or v5 with a TD report 1.5 (body type 3, read after its 6-byte body descriptor); reads the bytes, **verifies nothing**; `ValueError` for anything else, naming a version-5 body's type and size | `registers_from_quote(open("quote.bin", "rb").read())` |
| `td_measurement_from_quote` | `td_measurement_from_quote(quote: bytes) -> str`: the value to register for the TD that produced it | `client.add_measurement(None, td_measurement_from_quote(q), source="observed")` |
| `claims_agree` | `claims_agree(cpu_claims: Mapping) -> bool`: whether `measurement` is the digest of `tdx`'s registers; `False` when `tdx` is absent or malformed | `claims_agree(r.other["cpu_claims"])` |
| constants | `DOMAIN` (`b"occam/tdx-td/v1\0"`), `REGISTER_LEN` (48) | none |

## TDX image inputs, `occam.tdx_image`

Observed against the live service (`onboard_tenant.py --tdx-image`: a
running TD's value computed and stored `source = build`; and
through `occam-image register` with `root_hash`). What `compute_measurement(tee_type="TDX")`
sends in place of the kernel and the initrd: their digests, computed on your
machine. Standard library only, and it can be loaded by path,
so a TDX host needs no `cryptography`. The registers themselves are computed
by the service (`occam_shared::tdx_launch`): this is the input side, a fact
about the PE and ACPI formats, not a second implementation of the binding.

| Symbol | What | Example |
|---|---|---|
| `authenticode_sha384` | the Authenticode SHA-384 of a PE image (the kernel's EFI stub), as edk2 measures it into RTMR1: everything but the checksum, the certificate table entry and the certificates; `ValueError` for a file that is not a PE image | `authenticode_sha384(open("vmlinuz", "rb").read())` |
| `kernel_authenticode_sha384` | the same, hex, from bytes or a path; the kernel as given - Ubuntu's QEMU 10.1 does not patch a TD kernel (measured) | `kernel_authenticode_sha384("vmlinuz-measured")` |
| `initrd_sha384` | SHA-384 of the initrd, hex, from bytes or a path | `initrd_sha384("initrd-measured.img")` |
| `acpi_digests` | `acpi_digests(acpi_dir) -> dict[str, str]`: SHA-384 of `table-loader.bin`, `rsdp.bin` and `acpi-tables.bin` in a directory of the TDX host's ACPI blobs (the host's operator generates them), keyed as `ACPI_FILES` names them (`acpi_table_loader_sha384`, `acpi_rsdp_sha384`, `acpi_tables_sha384`) | `acpi_digests("acpi")` |
| `image_inputs` | `image_inputs(*, kernel, initrd, acpi_dir, cmdline: str, memory: str, ovmf=None, root_hash=None) -> dict`: every `/compute?tee_type=TDX` input but the firmware (`version`, `memory`, `cmdline`, the kernel and initrd digests, the three ACPI digests), plus `ovmf_sha256` when `ovmf` is given and `root_hash` when given | `image_inputs(kernel=k, initrd=i, acpi_dir="acpi", cmdline=c, memory="8G")` |
| `write_image_file` / `read_image_file` | `write_image_file(path, inputs)` writes it as JSON; `read_image_file(path) -> dict` reads it back and refuses (`ValueError`, naming the field) a version other than `IMAGE_FILE_VERSION` (1), a digest that is not 96 lower-case hex, an empty command line or a memory without its unit | `client.compute_measurement("OVMF.fd", tee_type="TDX", image="tdx-image.json")` |

On a TDX host, `python3 occam/tdx_image.py --kernel … --initrd … --acpi-dir
… --cmdline '…' --memory 8G [--ovmf OVMF.fd] [--root-hash HEX] --out
tdx-image.json` writes the image file without `cryptography`; carry it to the
machine that holds your credentials.

## Signer evidence, `occam.signer_evidence`

| Symbol | Signature | Example |
|---|---|---|
| `verify_signer_evidence` | `verify_signer_evidence(evidence: bytes, *, trusted_measurements: Collection[Union[bytes, str]], vcek_der: Optional[bytes] = None, cert_chain_pem: Optional[bytes] = None, expected_kid: Optional[str] = None, snp_tcb_floor: Union[str, Mapping[str, int], None] = None) -> SignerKey`; `expected_kid` refuses evidence whose computed RFC 7638 thumbprint is another key's; `snp_tcb_floor` (1.1.0) holds the decision plane's own report to a SEV-SNP floor `bl,tee,snp,ucode[,fmc]` with `require_snp_tcb`'s rule, on its committed TCB, its launch TCB and the level of the VCEK that signed it, and refuses a current level below the reported or the committed one; the reported TCB is not held (it legitimately lags). A genuine report of a measurement not in `trusted_measurements` raises `UntrustedMeasurement` | `k = verify_signer_evidence(doc, trusted_measurements=[M96HEX], expected_kid=kid, snp_tcb_floor="0,0,6,0")` |
| `fetch_signer_evidence` | `fetch_signer_evidence(issuer: str, kid: Optional[str] = None, *, timeout: float = 10.0, allow_http: bool = False, context: Optional[ssl.SSLContext] = None) -> bytes` (`allow_http`: a non-`https` issuer is a `VerificationError` without it; `context`: a control plane under a private CA, `ssl.create_default_context(cafile="ca.pem")`): `GET {issuer}/.well-known/signer-evidence`, or `?kid=<kid>` for one key among several decision-plane guests. Raises `VerificationError` on a 404 without `kid` or whose body says `result_signer: okms`, `UnknownSignerKid` on any other 404 with `kid`, `ValueError` on an empty `kid`. It does not verify: pass the same `kid` as `expected_kid` | `doc = fetch_signer_evidence(ISS, header_kid)` |
| `UnknownSignerKid` | subclass of `VerificationError`, `.kid`: no key of this service has that `kid` (a guest restarted since, or a forged header). Refuse the result | `except UnknownSignerKid: refuse()` |
| `UntrustedMeasurement` | subclass of `VerificationError` (1.1.0), `.measurement` (48 bytes): a genuine report (AMD's chain and signature verified) whose measurement you do not trust; the message is `VerificationError`'s, so catching that sees no difference. The share releasers read the release log again on it | `except UntrustedMeasurement as e: e.measurement.hex()` |
| `SignerKey` | frozen dataclass `(kid: str, jwk: dict, report: SnpReport)` | `json.dumps({"keys": [k.jwk]})` |
| `SnpReport` | frozen dataclass `(version, policy, measurement: bytes, report_data: bytes, reported_tcb: bytes, chip_id: bytes, product: str, current_tcb=None, committed_tcb=None, launch_tcb=None, cpuid=None, vcek_tcb=None, vmpl=0)` (the last six 1.1.0, defaulted so a report composed by a caller still builds; `verify_signer_evidence` refuses a `vmpl` other than 0, as the service does) | `k.report.product == "Turin"` |
| `verify_snp_report` | `verify_snp_report(report: bytes, vcek_der: bytes, cert_chain_pem: bytes, *, now: Optional[datetime] = None) -> SnpReport`: chain, signature, version, and the ARK's, ASK's and VCEK's validity windows at `now` (the call's time by default): a certificate outside its window is refused | `verify_snp_report(raw, vcek, chain)` |
| `snp_tcb_problem` | `snp_tcb_problem(parsed: SnpReport, floor: Union[str, Mapping[str, int]]) -> Optional[str]` (1.1.0): the one rule `snp_tcb_floor=` applies, `None` when the report meets the floor, else why not | `assert snp_tcb_problem(k.report, "0,0,6,0") is None` |
| `evidence_measurement` | `evidence_measurement(evidence: bytes) -> bytes`: the 48-byte measurement of an evidence document's report, read once AMD's chain and the signature hold - **nothing else is checked**. For trust on first use only (`occam-image releaser --decision-plane-measurement-from-cp`); then call `verify_signer_evidence` with it | `m = evidence_measurement(fetch_signer_evidence(ISS))` |
| `jwk_thumbprint` | `jwk_thumbprint(jwk: dict) -> str`, RFC 7638 | `jwk_thumbprint(k.jwk) == k.kid` |
| `binding_for_jwk` | `binding_for_jwk(jwk: dict) -> bytes`, the 64 `REPORT_DATA` bytes for this key | `binding_for_jwk(k.jwk) == k.report.report_data` |
| `BINDING` | `"occam/result-signer/v1"` | none |
| `AMD_ARK_SPKI_SHA256` | `{"Milan": …, "Genoa": …, "Turin": …}`, SHA-256 of each ARK's public key, pinned | compare with AMD's publication yourself, out of band |

## Tenant signing, `occam.tenant_signing` (on your machine)

Keys and identity:

| Symbol | Signature | Example |
|---|---|---|
| `generate_key` | `generate_key() -> EllipticCurvePrivateKey` (P-256) | `key = generate_key()` |
| `private_key_pem` | `private_key_pem(key, password: Optional[bytes] = None) -> bytes`, PKCS#8 | `private_key_pem(key, b"pw")` |
| `load_key_pem` | `load_key_pem(pem: bytes, password=None)`; refuses non-P-256 | `load_key_pem(data, b"pw")` |
| `load_key_file` | `load_key_file(path, password=None)` | `load_key_file("tenant.pem", b"pw")` |
| `prove_possession` | `prove_possession(key) -> str`: signs a fresh random challenge (never sent) with `key`, verifies it with the derived public key, returns `public_sec1_hex(key)`; `ValueError` for a key that is not P-256 or does not verify | `pub = prove_possession(load_key_file("tenant.pem", b"pw"))` |
| `public_sec1` | `public_sec1(key) -> bytes`, `0x04 ‖ X ‖ Y` (65 bytes) | `public_sec1(key)` |
| `public_sec1_hex` | `public_sec1_hex(key) -> str`, the `public_key` of `PUT /whitelist/key` | `client.set_whitelist_key(public_sec1_hex(key), 1)` |
| `signer_thumbprint` | `signer_thumbprint(public_key) -> str` (a private or public key object, or the SEC1 point as bytes or hex), RFC 7638, what a Relying Party pins | `SIGNER = signer_thumbprint(key)` |

Signing (each returns a hex DER signature):

| Symbol | Signature | Example |
|---|---|---|
| `sign_whitelist` | `sign_whitelist(key, tenant, epoch: int, measurements) -> str`; measurements are 32 or 48 bytes, or 64 or 96 hex, each written `len ‖ digest`, sorted by that encoding and deduplicated inside (set signature v2) | `sign_whitelist(key, T, 2, [m])` |
| `sign_policy_set` | `sign_policy_set(key, tenant, epoch: int, policies) -> str`; **all** policies, sorted by name, unique names | `sign_policy_set(key, T, 2, defs)` |
| `sign_key_rotation` | `sign_key_rotation(outgoing_key, incoming_public_key, tenant, key_epoch: int) -> str` | `sign_key_rotation(old, new, T, 2)` |
| `policy_digest` | `policy_digest(pol) -> str`, `SHA-256(DOMAIN_POLICY ‖ encode_policy(pol))` | `policy_digest(defs[0])` |
| `policy_digests` | `policy_digests(policies) -> dict[str, str]` | compare with `client.get_policy_signature()["policies"]` |
| `create_policy_body` | `create_policy_body(pol, *, tenant_id=None) -> dict`, the `POST /policies` body for this definition | `client.create_policy(create_policy_body(defs[0]))` |
| `occam.policy_gpu.gpu_part` | `gpu_part(*, required=True, models=(), min_count=0, isolation_modes=(), min_driver_version=None, vbios_versions=()) -> dict`, the `gpu` of a definition held to the service's rules, `ValueError` otherwise; `check_tee_types(tee_types)` refuses a policy naming any type but the composite ones; `is_driver_version(s)` and `is_vbios_version(s)` the service's readings of the two versions; `add_arguments(parser)` and `from_args(a)` the examples' `--gpu-*` options (a group), `from_args` the `gpu` they describe or `None`, `given(a)` whether any was given, `describe(gpu)` one line for a tool's output; `COMPOSITE_TEE_TYPES`, `GPU_MODELS` (`("B300",)`), `GPU_ISOLATION_MODES` (`("dedicated", "multi_gpu")`), `DEFAULT_GPU_MODEL` | `defn["gpu"] = gpu_part(min_count=8, isolation_modes=["multi_gpu"], min_driver_version="595.58.03", vbios_versions=["97.10.86.00.0B"])` |

Raw bytes, for audits and cross-implementation tests: `set_signing_input(tenant,
epoch, measurements)`, `rotation_signing_input(tenant, key_epoch, outgoing,
incoming)`, `policy_set_signing_input(tenant, epoch, policies)`,
`encode_policy(pol) -> bytes`, `sign(key, message) -> bytes` (DER),
`verify_signature(public_key, message, signature) -> bool` (DER or 64-byte
`r‖s`, bytes or hex), and the domain tags `DOMAIN_SET`
(`occam/whitelist-set/ecdsa-p256/v2\0`), `DOMAIN_KEYROT`
(`occam/whitelist-keyrot/ecdsa-p256/v1\0`, unchanged), `DOMAIN_POLICY_SET`
(`occam/policy-set/ecdsa-p256/v2\0`), `DOMAIN_POLICY`
(`occam/policy/sha256/v2\0`), and `DIGEST_LENGTHS` (`(32, 48)`, the
measurement lengths in bytes). The three `v2` tags are for the
full-length measurements the current service uses; it refuses `v1`.

```python
msg = tenant_signing.set_signing_input(T, 2, [m])
if not tenant_signing.verify_signature(tenant_signing.public_sec1(key), msg, tenant_signing.sign(key, msg)):
    raise RuntimeError("the signature does not verify")
```

A **policy definition** is a `dict`. Required: `name`, `tee_types`
(`SEV_SNP`, `TDX`), `mrenclave_whitelist` (list of whole measurements: 96 hex for SEV-SNP and TDX, 64 for a 32-byte value), `tcb_policy`
(`permissive` | `standard` | `strict`), `attestation_ttl_secs` (60 to
86400; the service refuses a value outside with `400`) and
`cert_ttl_secs`. Optional: `mrsigner_whitelist` (`[]`), `min_isvsvn` (0),
`require_split_secret` (`tenant_signing.DEFAULT_REQUIRE_SPLIT_SECRET`,
`True`: the value the service stores for a policy created without it,
`occam_shared::default_require_split_secret`, so a
definition that omits it digests like the stored row),
`require_measured_root` (`tenant_signing.DEFAULT_REQUIRE_MEASURED_ROOT`,
`False`, `occam_shared::default_require_measured_root`; encoded as the
trailer `0xFE 0x01` only when true, so a definition without it digests
exactly as one written before the field existed), `retired` (`False`; true for a policy retired
with `retire_policy`, encoded as the trailer `0xFE 0x02`, after `0xFE 0x01`,
only when true; not part of `create_policy_body`), `k8s_allowlist`
(`None`; the Kubernetes allowlist, a mapping or its JSON text,
encoded as its `canonical_k8s_allowlist` bytes in the trailer `0xFE 0x06`,
after every other, with their length; `create_policy_body` always sends
it, `""` for none; `canonical_k8s_allowlist(doc) -> bytes` the
bytes, `read_k8s_allowlist(path) -> dict` a file read as it reads them,
`K8S_ALLOWLIST_SCHEMA` (`"occam-k8s-allowlist/v1"`) and
`K8S_ALLOWLIST_MAX_BYTES` (1 MiB) the NRI plugin's bounds) and `gpu` (`None`, or
a dict with
`allowed_models`, `cc_mode_required`, `min_driver_version`,
`allowed_firmware_versions`, `isolation_modes`, `co_attestation_required`,
`spdm_required`, and, each a trailer written only off its default,
`dev_mode_refused` (`True`), `min_count` (0, at most `GPU_MIN_COUNT_MAX`,
16; `ValueError` otherwise) and `required` (`True`); the defaults are
`tenant_signing.DEFAULT_GPU_*`), and `tcb_posture_required`
(`"none"` by default, `"current"`, `"advisories"` or `"report"`) with
`tcb_posture_advisories` (`[]`; with `"advisories"`, 1 to 32 bulletin
ids such as `AMD-SB-3059`, or with `"report"`, 0 to 32, sorted and
deduplicated when encoded): the firmware posture the policy requires
(`"report"`: judged as `"current"`, or as the advisories when it names
some, never refused, its outcome recorded as `posture_compliance` on each
attestation record), encoded as the trailer `0xFE 0x07`
only when the mode is not `none`, checked by
`tcb_posture_requirement(pol) -> (mode, advisories)` (`ValueError` naming
the rule); `create_policy_body` always sends both, `none` and `[]`
included, so that a `PUT` leaves the row equal to the definition signed
([Requiring the firmware posture](../attestation-service/how-to/define-an-attestation-policy.md#requiring-the-firmware-posture)). A `tenant` is a UUID or its string. The byte layout is
`occam_shared::policy_set`'s, checked against shared test vectors.

## Safe enablement, `occam.enable_signed_policies`

| Symbol | Signature | Example |
|---|---|---|
| `enable_signed_policies` | `enable_signed_policies(client, key, definitions, *, tenant_id=None, create_missing=True, log=lambda m: None, key_file=None, key_password=None) -> EnableResult`; with `key_file`, the file is loaded again and must hold `key` and sign, before anything is written | `out = enable_signed_policies(client, key, defs, key_file="tenant.pem", key_password=pw, log=print)` |
| `EnableResult` | dataclass `(tenant_id: str, set_epoch: int, signer: str, digests: dict[str, str], created: list[str] = [])` | `out.signer, out.digests` |
| `EnableRefused` | `OccamError`; raised **before** the key is registered unless the message says `AFTER the key was registered` | `except EnableRefused as e: ...` |

Order: prove the key signs (and, with `key_file`, that the file holds it) →
refuse a tenant with a key or with foreign policies → create the
missing ones → compare digests with the stored rows → `PUT /whitelist/key`
→ `POST /policies/signature` → read back and require
`signature_matches_current_set` and your signer.

## Split secrets, `occam.secret_split`

| Symbol | Signature | Example |
|---|---|---|
| `split` | `split(secret: bytes) -> Shares`; refuses empty and > `MAX_SECRET_LEN` | `s = split(data)` |
| `Shares` | frozen dataclass `(held: bytes, kept: bytes)`; `.held_b64`, `.kept_b64`; `repr` hides the bytes | `client.put_secret(n, s.held_b64, pid, is_share=True)` |
| `combine` | `combine(held: bytes, kept: bytes) -> bytes`, what the agent does, for tests | `combine(s.held, s.kept) == data` |
| `b64u`, `unb64u` | base64url without padding, and back (padding tolerated) | `b64u(b"x")` |
| `MAX_SECRET_LEN` | `65536` | none |

## Wrapping to an enclave, `occam.secret_wrap`

ECIES over P-256, the scheme of `occam_shared::secret_wrap`, written from its
documentation: the customer-side independent half, like
the Rust `occam-verify` client. Its user is a share releaser, wrapping to the
result's `enclave_encryption_key` claim. Interop with the Rust unwrap is
**measured**: the agent opens the shares a releaser wraps with it.

| Symbol | Signature | Example |
|---|---|---|
| `wrap` | `wrap(recipient_pubkey: bytes, plaintext: bytes) -> dict[str, Any]`; `{"v": 1, "epk", "nonce", "ct"}`, base64url without padding, `ct` with the GCM tag appended; a fresh ephemeral key and nonce every call; `VerificationError` if the key is not a 65-byte point on P-256 | `{"wrapped": wrap(unb64u(result.other["enclave_encryption_key"]), share)}` |
| `unwrap` | `unwrap(private_key: ec.EllipticCurvePrivateKey, wrapped: dict[str, Any]) -> bytes`; one `VerificationError` for every failed step - unknown version, malformed field, tag that does not verify | `unwrap(k, w) == share` |
| `public_point` | `public_point(private_key: ec.EllipticCurvePrivateKey) -> bytes`, the uncompressed SEC1 point, 65 bytes | `wrap(public_point(k), b"x")` |
| `DOMAIN` | `b"occam/secret-wrap/v1"`, the HKDF info prefix | none |
| `PUBKEY_LEN` | `65` | none |
| `wrap_v2` | `wrap_v2(recipient_pubkey: bytes, plaintext: bytes) -> dict[str, Any]`: `{"v": 2, "enc", "ct"}`, HPKE base mode, single-shot, X-Wing (KEM 0x647a), HKDF-SHA256, AES-256-GCM through `cryptography`'s own HPKE; `info` = `DOMAIN_V2` then the 1216-byte key, the AAD empty; `VerificationError` if the key is not an X-Wing key | `wrap_v2(unb64u(result.other["enclave_encryption_key_xwing"]), share)` |
| `unwrap_v2` | `unwrap_v2(seed: bytes, wrapped: dict[str, Any]) -> bytes`, the recipient's side, the 32-byte X-Wing seed; one `VerificationError` for every failed step | `unwrap_v2(seed, w) == share` |
| `wrap_for` | `wrap_for(p256_pubkey, xwing_pubkey, plaintext, mlkem1024p384_pubkey=None) -> dict or None`: v3 whenever an MLKEM1024-P384 key is given (never v2 or v1 then), else v2 whenever an X-Wing key is given (never v1 then), v1 to the P-256 key otherwise, `None` without any; `occam_shared::secret_wrap::wrap_for`'s choice | `wrap_for(p, x, share)["v"] == 2` |
| `xwing_public_key` | `xwing_public_key(seed: bytes) -> bytes`, the 1216-byte public key of a seed | none |
| `DOMAIN_V2`, `XWING_PUBKEY_LEN` | `b"occam/secret-wrap/v2"`, `1216` | none |
| `VERSION`, `VERSION_V2`, `XWING_ENC_LEN`, `XWING_SEED_LEN` | `1`, `2` (the wire's `v`), `1120` (a v2 `enc`), `32` | none |
| `wrap_v3` | `wrap_v3(recipient_pubkey: bytes, plaintext: bytes) -> dict[str, Any]`: `{"v": 3, "enc", "ct"}`, HPKE base mode, single-shot, MLKEM1024-P384 (KEM 0x0051), HKDF-SHA384, AES-256-GCM through `cryptography`'s own HPKE; `info` = `DOMAIN_V3` then the 1665-byte key, the AAD empty; `VerificationError` if the key is not such a key | `wrap_v3(unb64u(result.other["enclave_encryption_key_mlkem1024p384"]), share)` |
| `unwrap_v3` | `unwrap_v3(seed: bytes, wrapped: dict[str, Any]) -> bytes`, the recipient's side, the 32-byte seed; one `VerificationError` for every failed step | `unwrap_v3(seed, w) == share` |
| `mlkem1024p384_public_key` | `mlkem1024p384_public_key(seed: bytes) -> bytes`, the 1665-byte public key of a seed | none |
| `DOMAIN_V3`, `MLKEM1024P384_PUBKEY_LEN` | `b"occam/secret-wrap/v3"`, `1665` | none |

`OccamClient.get_secret_wrap_policy(tenant_id)` and
`require_secret_wrap_v2(tenant_id, *, force=False)` read
and set the tenant's requirement of v2 (`GET`/`PUT
/tenants/{id}/secret-wrap-policy`, one-way; every tenant from 2027-01-01).
`require_secret_wrap_v3(tenant_id, *, force=False)` sets the requirement of
v3 the same way (one-way, no date for every tenant; v2 left as it is).

## Enrolment credentials, `occam.enrolment_credential` (on your machine)

What admits an agent's enrolment into your tenant: a
P-256 key drawn **here**, whose public half alone is registered, handed to
the guest outside its measurement as one string,
`occam-ec1.<id>.<base64url scalar>` - a **secret**. The independent customer
half of `occam_shared::enrolment_credential`; both carry the same vectors.

| Symbol | Signature | Example |
|---|---|---|
| `issue` | `issue(tenant, *, expires_at=None, lifetime_secs=None, max_nodes=None, measurements=(), label="", tenant_key=None) -> IssuedCredential`: draws a credential and builds its registration. An expiry is required (`expires_at` in Unix seconds, or `lifetime_secs` from now), one year at most (`ValueError` otherwise). With `tenant_key` - the key registered with `PUT /whitelist/key`, required for a tenant that signs - the request carries your signature over `tenant_signing_input` | `issued = issue(T, lifetime_secs=30 * 86400, max_nodes=1, tenant_key=k)` |
| `IssuedCredential` | `credential_id`, `credential` (the **secret** string), `public_key` (65 bytes), `expires_at`, `max_nodes`, `measurements`, `request` (the body of `POST /api/v1/enrolment-credentials`), `tenant_id`; `.meta()`, the sidecar's fields (no secret) | `issued.meta()["credential_id"]` |
| `write_credential_file` | `write_credential_file(path, issued) -> None`: the credential at `path`, created 0600 before anything is written, and its sidecar `<path>.meta`, 0644 | `write_credential_file("/root/node.credential", issued)` |
| `read_meta` | `read_meta(path) -> dict[str, str]`: a sidecar (`<file>.meta`, or the path itself when it ends in `.meta`), `key=value` lines, never executed | `read_meta("/root/node.credential")` |
| `resign_signature` | `resign_signature(meta, tenant_key) -> bytes`: your signature under your **current** key over the credential your sidecar records, for `PUT /enrolment-credentials/{id}/signature` after a key rotation; a sidecar written by an earlier release that lacks these fields is refused (`ValueError`) rather than completed from the service's listing | `resign_signature(read_meta(p), new_key)` |
| `generate`, `format_credential`, `parse`, `public_key_of` | `generate() -> (UUID, EllipticCurvePrivateKey)`; `format_credential(credential_id, key) -> str`; `parse(text) -> (UUID, key)`, any deviation from the format refused as the agent refuses it; `public_key_of(text) -> bytes`, what is registered | `cid, key = parse(text)` |
| `tenant_signing_input`, `authorization_input` | `tenant_signing_input(tenant, credential_id, public_key, expires_at, max_nodes=None, measurements=()) -> bytes`, what the tenant signs; `authorization_input(credential_id, binding) -> bytes`, what the agent signs at enrolment over the 32-byte enrolment binding v2 | none |
| constants | `CREDENTIAL_PREFIX` `"occam-ec1"`, `DOMAIN_TENANT`, `DOMAIN_AUTHORIZATION`, `MAX_LIFETIME_SECS` (one year), `DEFAULT_CUTOVER` (`1796083200`, the cutover of 2026-12-01T00:00Z: every tenant requires one from then), `DEFAULT_ENROLMENT_CREDENTIAL_REQUIRED` (`True` for a newly created tenant) | none |

## Firmware, `occam.firmware`

Observed against the live service (both firmwares of the reference
profiles published by the control plane). The firmware a launch measurement is computed against,
listed, fetched and verified by hashing from the control plane's public
`/.well-known/firmware`, and published by its operator. Integrity, not
provenance: rebuild per the entry's `build_recipe` to establish the second.
Over `https://` only unless `allow_http=True` (a local test).

| Symbol | Signature | Example |
|---|---|---|
| `list_firmware` | `list_firmware(endpoint, *, timeout=30.0, context=None, allow_http=False) -> list[dict]`: every field of every entry checked (`sha256`, `name`, `tee_type`, `size`, `version`, `build_recipe`, `profiles`, `published_at`, `download_uri`); a malformed listing raises `FirmwareError`, never `[]` | `list_firmware("https://cp.example")` |
| `fetch_firmware` | `fetch_firmware(endpoint, ref, *, timeout=60.0, context=None, allow_http=False) -> (entry, bytes)`: `ref` a published name or a SHA-256; the bytes refused unless they hash to that address and weigh the listed size | `entry, data = fetch_firmware(cp, "amdsev-release-6abc1c0658-1eb00a4e")` |
| `fetch_to_file`, `write_verified` | `fetch_to_file(endpoint, ref, out, **kw) -> entry`; `write_verified(data, sha256, out) -> Path` | `fetch_to_file(cp, sha, "OVMF.fd")` |
| `cached_firmware` | `cached_firmware(endpoint, ref, *, cache=None, **kw) -> (Path, entry or None)`: a cached file is used only when `ref` is a SHA-256 and the file hashes to it, hashed again at every call; what `occam-image --firmware` calls | `path, _ = cached_firmware(cp, sha)` |
| `verify_file`, `sha256_file`, `sha256_hex`, `is_sha256`, `find`, `profiles_using` | `verify_file(path, sha256) -> str`; `find(entries, ref) -> dict` (a SHA-256 in either case, or a name); `profiles_using(sha256, profiles_dir) -> list[str]` | `verify_file("OVMF.fd", sha)` |
| `publication`, `check_publication` | what `OccamClient.publish_firmware` sends and how it reads the answer | none |
| `checked_sha256`, `check_usage`, `check_unpublication` | a firmware address checked and lowered; the usage answer and the unpublication's answer held to the firmware asked about | `checked_sha256(sha)` |
| `default_cache_dir` | `default_cache_dir() -> Path`: `~/.cache/occam/firmware`, where `cached_firmware` keeps one file per firmware, named by its SHA-256, when no `cache` is given | none |
| constants | `FIRMWARE_PATH` (`/.well-known/firmware`), `ENTRY_FIELDS` (the nine fields above), `USAGE_FIELDS` (the usage answer's keys), `STATUSES` (`in_service`, `superseded_in_use`, `superseded_unused`), `TEE_TYPES` (`("SEV_SNP", "TDX")`), `MAX_SIZE` (8 MiB), `OPERATOR_CLIENT` (`"occam-operator-cli"`, the client `occam-firmware publish` authenticates as by default) | none |
| `FirmwareError` | an `OccamError`: a malformed listing, bytes that are not the address, an `http://` endpoint | none |

## Revocation stream, `occam.revocation_stream`

*run by `occam-k8s-controller` against a live cluster.* The client
half of the revocation stream's wire format, the same format every reader of
the stream reads.

| Symbol | What it is | Example |
|---|---|---|
| `STREAM_PATH`, `EVENT_NAME`, `KEEP_ALIVE_SECS`, `MISSED_KEEP_ALIVES`, `IDLE_TIMEOUT_SECS`, `RETRY_MS` | `"/api/v1/revocations/stream"`, `"revocation"`, 15, 3, 45 (the product of the two), 5000 | `rs.IDLE_TIMEOUT_SECS` |
| `Revocation(enclave_id, reason, revoked_at, event_id=None)` | one frame: `enclave_id` canonical, `reason` and `revoked_at` `""` when absent, `event_id` the frame's `id:` | `rev.enclave_id` |
| `EventStreamParser()` | the WHATWG event-stream grammar: `push(text)` returns the dispatched `Message(event, data, last_event_id)`s; `comments`, `retry_ms`, `last_event_id` | `EventStreamParser().push(chunk)` |
| `decode_data(data)` | `(enclave_id, reason, revoked_at)` of a frame's `data:`, only `enclave_id` required; `ValueError` otherwise | `rs.decode_data(msg.data)` |
| `revocation_of(message)` | the `Revocation` a message carries, `None` for another event name, `ValueError` on a revocation frame that does not decode | `rs.revocation_of(msg)` |
| `RevocationStream` | what `open_revocation_stream` returns: iterate it; `hello_seen`, `retry_ms`, `on_hello`, `on_bad_frame`, `close()` | `with stream: ...` |
| `MAX_LINE_CHARS`, `MAX_MESSAGE_CHARS` | 64 Ki and 256 Ki characters (1.1.0): a longer line, or a message's data longer than that, ends the stream (`StreamEnded`); connect again | none |
| `HELLO_COMMENT` | `"connected"`, the comment the server sends first (`hello_seen`, `on_hello`) | none |

## Release statements, `occam.release_statement`

A signed release
statement: an in-toto Statement v1 in a DSSE envelope naming the decision
plane's measurement, the commit, the date, the images a release puts in
service and, optionally, the decision-plane measurements it retires; signed
ECDSA P-256 offline by the operator's release key.

| Symbol | Signature | Example |
|---|---|---|
| `Release`, `Image` | frozen dataclasses `Release(decision_plane_measurement, commit, released_at, images=(), retires=())`, `Image(image_id, measurement, root_hash)` | `rel.decision_plane_measurement` |
| `verify` | `verify(envelope, keys) -> Release`: the statement once verified under one of `keys` (P-256 public keys); `ReleaseStatementError` (`.code` one of `REFUSALS`) otherwise | `verify(open(f).read(), [load_public_key(pem)])` |
| `read_statements` | `read_statements(path, keys) -> (accepted, refused)`: one file, or a directory's `*.dsse.json`, each `(path, Release)` or `(path, reason)` | `ok, bad = read_statements("statements/", keys)` |
| `retired_measurements` | `retired_measurements(releases) -> frozenset[str]` (1.1.0): the union of every statement's `retires`, whatever the order: a retirement is permanent | `retired_measurements(r for _, r in ok)` |
| `sign`, `load_private_key` | `sign(release, private_key) -> dict`, the envelope (RFC 6979); the release key from its PKCS#8 PEM. The operator's, offline | none |
| `load_public_key`, `key_id` | a pinned release key from its PEM (P-256 only); its RFC 7638 thumbprint, the envelope's `keyid` | `key_id(load_public_key(pem))` |
| `statement_of`, `payload_of`, `canonical_json`, `pae`, `envelope_text` | the Statement, its canonical bytes, DSSE's pre-authentication encoding, the envelope as a file holds it | none |
| constants | `VERSION`, `STATEMENT_TYPE`, `PREDICATE_TYPE`, `PAYLOAD_TYPE`, `DECISION_PLANE_SUBJECT`, `IMAGE_SUBJECT_PREFIX`, `DIGEST_NAME`, `STATEMENT_SUFFIX` (`.dsse.json`), `MAX_IMAGES` (64), `MAX_RETIRES` (64), `MAX_STATEMENT_BYTES`, `MAX_STATEMENT_FILES` (1024), `REFUSALS` | none |

A reader reads a statement that carries `retires`: every decision-plane
measurement it names is no longer accepted, whatever statement named it,
before or after it.

## Release log, `occam.release_log` and `occam-release-log`

1.1.0. The public,
append-only log of release statements: RFC 9162's Merkle tree over the
statements' envelopes, its tree heads DSSE envelopes signed by the release
key. The
published copy is in the deployment's bucket, the discovery document's
`release_log`.

| Symbol | Signature | Example |
|---|---|---|
| `trusted_measurements` | `trusted_measurements(log_or_url, keys, *, min_age_days=0, now=None, get=None, state=None, min_index=0, max_age_days=None) -> list[str]`: the decision-plane measurements of the statements under a verified head, less every retired one; `min_age_days > 0` requires `state=` (the reader's first sights; refused otherwise); `min_index` and `max_age_days` (1.1.0) leave old entries out; a log that does not verify raises | `verify_signer_evidence(doc, trusted_measurements=trusted_measurements(URL, keys))` |
| `fetch_log` | `fetch_log(base_url, out, keys, get=..., now=None) -> Log` (`get` the getter, https by default): downloads the published log over https into `out`, entries probed until the first absent one, verified whole before it is kept | `fetch_log(URL, "log", keys)` |
| `read_log` | `read_log(directory, keys, now=None, skew_secs=300) -> Log`: a log directory, every entry and head verified; a file not named `NNNNNN.dsse.json` ignored with a warning | `read_log("log", keys)` |
| `Log`, `Head` | `Log(entries, heads)` (`.newest`, `.leaf_hashes()`, `.published_at(index)`, `.published()`), frozen `Head(tree_size, root_hash, issued_at)` (`.root`, `.issued()`) | `log.heads[-1].tree_size` |
| `accepted_statements` | the one rule of a statement's acceptance (age, first sight, `min_index`, `max_age_secs`, retirements), shared with the share releasers | none |
| `load_state`, `save_state`, `record_first_sight`, `extends_problem`, `state_time_text`, `state_time_of` | the reader's state file (`occam/release-log-state/v1`, 0600, written whole or not at all): the newest head accepted, each statement's first sight and (1.1.0) `min_index` | none |
| `check_min_index`, `check_max_age_days` | the bounds of `--release-log-min-index` and `--max-statement-age` (1 to 3650 days) | none |
| `verify_head`, `verify_inclusion`, `verify_inclusion_bundle`, `verify_consistency`, `verify_consistency_file` | a signed head; an inclusion proof, alone or as the bundle the operator's release-log tool writes; a consistency proof, alone or as a file | `verify_inclusion_bundle(stmt, bundle, keys)` |
| `leaf_hash`, `entry_leaf`, `mth`, `inclusion_proof`, `consistency_proof`, `head_of`, `inclusion_bundle`, `sign_head` | RFC 9162's tree, and the operator's half (`sign_head`) | none |
| `ReleaseLogError`, `FetchAbsent` | a head, a proof or a log refused (a `VerificationError`, `.code` one of `REFUSALS`); a getter's absent object (404 or 403; an `OccamError`, and not a refusal of the log) | none |
| constants | `ORIGIN`, `HEAD_VERSION`, `HEAD_PAYLOAD_TYPE`, `INCLUSION_VERSION`, `CONSISTENCY_VERSION`, `STATE_VERSION`, `STATE_TIME`, `ENTRIES_DIR`, `HEADS_DIR`, `MAX_TREE_SIZE`, `MAX_PROOF`, `MAX_HEAD_BYTES`, `MAX_FETCH_ENTRIES`, `REFUSALS` | none |

`occam-release-log fetch --url URL --out DIR --release-key PEM` and
`occam-release-log verify --log DIR --release-key PEM` do the same from a
shell (`--release-key` required, repeatable). Every refusal, an unreadable
`--release-key` included, is one line
`occam-release-log: REFUSED <reason>` on stderr and exit 1.

## Launch bundle, `occam.dp_bundle` and `occam-dp-bundle`

1.1.0. The decision plane's launch bundle: the firmware,
kernel, initramfs and command line its guests were measured with, each held
to a manifest (`occam-dp-bundle/v1`), so that you recompute the measurement
yourself. `occam-dp-bundle fetch (--cp https://<domain> | --base-url URL)
[--measurement HEX96] --out DIR [--sev-snp-measure PATH]` (`--base-url`
needs `--measurement`), `verify DIR [--measurement HEX96] [--sev-snp-measure
PATH]`, `command DIR [--sev-snp-measure PATH]` (prints the `sev-snp-measure`
command, naming PATH when one is given, the bare name otherwise); exit 1 with
the reason on a refusal; [Verify results](04-verify-results.md#the-decision-planes-measurement).

| Symbol | Signature | Example |
|---|---|---|
| `discover` | `discover(cp, measurement=None, get=...) -> dict`: the control plane's record (`GET /.well-known/decision-plane-bundle`), its URL held to https and `/<measurement>/`, its manifest to `manifest_problem` | `rec = discover("https://<domain>")` |
| `fetch` | `fetch(base_url, measurement, out, get=..., record=None) -> Path` (`get` the getter, https by default; pass `record` by keyword): each file bounded by and held to the manifest's size and SHA-256; with `record`, the bucket's manifest held to the recorded one first | `d = fetch(base_of(rec), M, Path("b"), record=rec)` |
| `verify` | `verify(d, pinned, tool="sev-snp-measure", run=subprocess.run) -> list[str]`: the files, your pinned value and virtee's `sev-snp-measure` (the `image` extra) held to the manifest's measurement | `verify(d, M, default_measure_tool())` |
| `base_of`, `record_body`, `manifest_problem`, `measure_argv`, `default_measure_tool` | the base URL of a record; the body `record_decision_plane_bundle` sends; the manifest's rules (`MAX_VCPUS`, `MAX_CMDLINE`, `MAX_VCPU_TYPE`); the `sev-snp-measure` command; that tool beside the interpreter, else on `PATH` | none |
| `make`, `render`, `read_env` | the operator's: the bundle written from a decision-plane build | none |
| `load`, `sha256` | `load(d) -> dict`, a bundle directory's manifest; `sha256(path) -> str` | none |
| constants | `SCHEMA` (`"occam-dp-bundle/v1"`), `WELL_KNOWN` (`/.well-known/decision-plane-bundle`), `FILES` (`("OVMF.fd", "initrd.img", "vmlinuz")`), `MANIFEST`, `SUMS`, `VCPUS` (2), `VCPU_TYPE` (`"EPYC-v4"`), `MAX_MANIFEST` (64 KiB), `MAX_FILE` (1 GiB) | none |
| `BundleError` | a bundle, a record or a file refused; an `OccamError` | none |

## Confidential inference

MLKEM1024-P384 only (HKDF-SHA384, AES-256-GCM), the API key list signed. The procedure is
[chapter 12](12-confidential-inference-proxy.md); `occam-ci-proxy --gateway
URL --issuer URL --audience A (--decision-plane-measurement HEX96 ... |
--release-key F --release-statements PATH) [--min-dp-snp-tcb FLOOR]
[--image-measurement HEX ...] --tee-type T ... --tcb-status S ... [--require-gpu N
[--gpu-hwmodel H ...]] [--policy-id ID] [--listen 127.0.0.1:PORT] [--ca-cert F]
[--reverify-secs 60] [--max-result-age 120] [--check]` (`--listen` defaults
to `127.0.0.1:8088`; the parser also takes pinned values and release
statements together, their measurements added).

| Module | Public symbols |
|---|---|
| `occam.inference_binding` | `ci_key_nonce(key_config, *, not_after, client_nonce) -> bytes`, the nonce a gateway's result carries; `eat_nonce(nonce) -> str`; `BindingRefused` (`.refusal` one of `REFUSALS`); `CI_KEY_NONCE_DOMAIN`, `NONCE_LEN` (32), `EAT_NONCE_CHARS` (43), `MAX_KEY_CONFIG_BYTES` (2048) |
| `occam.ohttp` | RFC 9458 and 9292: `parse_key_config`, `KeyConfig`, `encapsulate_request`, `ClientResponseContext`, `encode_request`, `decode_response`, `check_available` (raises `OhttpError` on a `cryptography` without ML-KEM-1024), and the gateway's half for tests (`decapsulate_request`, `GatewayResponseContext`, `decode_request`, `encode_response`, `BinaryRequest`, `BinaryResponse`); the chunked response of a streamed answer (`ChunkedResponseReader(secret, enc, aead_id, *, kdf_id)`, `open_chunked_response`, `ChunkSealer(secret, enc, aead_id, response_nonce, *, kdf_id)`, `StreamTruncated`, `CHUNKED_RESPONSE_TYPE`, `MAX_CHUNK_CIPHERTEXT`; the response keys derived with the suite's KDF); `OhttpError`, `BinaryHttpError`; `SUITE` (`KEM_MLKEM1024_P384`, `KDF_HKDF_SHA384`, `AEAD_AES_256_GCM`), `KDF_HKDF_SHA256`, `AEAD_AES_128_GCM` |
| `occam.hpke_mlkem1024p384` | HPKE base mode with MLKEM1024-P384 over `cryptography`: `MLKEM1024_P384` (an `MlKem1024P384Kem`), `key_schedule`, `setup_base_sender`, `setup_base_receiver`, `labeled_extract(..., *, kdf_id)`, `labeled_expand(..., *, kdf_id)`, `Context` (`seal`, `open`, `export`), `HpkeError`; `KEM_MLKEM1024_P384`, `KDF_HKDF_SHA256`, `KDF_HKDF_SHA384`, `AEAD_AES_128_GCM`, `AEAD_AES_256_GCM`, `AEAD_CHACHA20_POLY1305` |
| `occam.ci_wire` | the gateway's three routes (`KEYS_PATH`, `ATTESTATION_PATH`, `OHTTP_PATH`): `GatewayClient(base_url, *, timeout=30.0, context=None, allow_http=False)` (`keys()`, `attestation(key_id, nonce)`, `ohttp(enc_request)`, `ohttp_exchange(enc_request) -> OhttpAnswer`), `GatewayKey`, `OhttpAnswer`, `GatewayError`, `KeyRefused`, `OHTTP_KEY_PROBLEM` |
| `occam.ci_proxy` | `ProxyPolicy` (every value yours: issuer, audience, decision-plane and image measurements, TEE types, TCB statuses, GPUs, policy id, result age, release statements and keys, and since 1.1.0 `dp_snp_tcb_floor`; built with `ProxyPolicy.of(...)`, which checks every value, `.pins()` the measurements in force), `verify_gateway_key(gateway, policy, *, now=None, allow_http=False, context=None, log=None) -> VerifiedKey`, `Proxy` (`current_key`, `forget_key`, `forward`), `serve(proxy, host, port)` (loopback only), `ProxyRefused`, `Streamed`, `error_event`, `ROUTES`, `main` |
| `occam.ci_api_keys` | `sign` 1.1.0: `fingerprint(key) -> str`, `new_key() -> str`, `parse_list(text: bytes) -> list[str]` (the gateway's rules), `render_list(fingerprints, *, comment=None) -> bytes`, `sign(key, image_id, text, *, last_epoch=None, now_ms=None) -> (bytes, int)` (the list signed by the tenant's policy key for one image, and its epoch); `ApiKeyListError`; `SECRET_NAME` (`"ci-api-keys"`), `MAX_KEY_BYTES`, `MAX_KEYS`, `MAX_LIST_BYTES`; `python -m occam.ci_api_keys new \| fingerprint \| check \| sign` (`sign --last-epoch N`: the last epoch signed for this image's list, the new one above it) |
| `occam.inference_node` | the recipe: `python -m occam.inference_node apply --out OUT --gateway G --model M (--policy-signer THUMBPRINT \| --no-api-keys) ...` (CPU) or `apply --gpu --profile P --qcow2 F --qcow2-sha256 HEX --vllm-tree F --vllm-tree-sha256 HEX --model DIR ...`, and `pins`. **Since 1.1.0** `--policy-signer` is required when the image carries API keys, and an image without API keys needs `--no-api-keys`. Other options of `apply`: `--model-alias` (the name `GET /v1/models` answers, the file's name by default), `--ctx-size` (the CPU recipe's context size, 2048 by default), `--max-model-len` (vLLM's context length with `--gpu`, 32768 by default), `--trusted-proxy CIDR` (repeatable: an address whose `X-Forwarded-For` the gateway believes, your ingress's), `--llama-tarball` and `--libgomp-deb` (local copies of the pinned llama.cpp release and libgomp package, each held to its pin, instead of downloading them). Its functions (`recipe_files`, `recipe_files_gpu`, `render_gateway_env`, `render_policy_env`, `apply_gpu`, the checks and argv builders) are the recipe's, `InferenceNodeError` its refusal |

## GPU binding, `occam.gpu_binding`

The CPU-GPU binding, the independent half of
`occam_shared::gpu_binding`:
`gpu_nonce(server_nonce, enclave_id) -> bytes` and `gpu_nonce_hex`,
`evidence_digest(evidences) -> bytes`, `attest_user_data_with_gpu(server_nonce,
enclave_id, encryption_pubkey, evidence_digest) -> bytes`, `gpu_id(enclave_id,
index) -> UUID` (what `require_gpu` recomputes), and `GPU_NONCE_DOMAIN`,
`EVIDENCE_DOMAIN`, `ATTEST_GPU_DOMAIN`, `GPU_ID_DOMAIN`, `GPU_NONCE_LEN` (32).

## Confidential Kubernetes modules

The commands are `occam-k8s` and `occam-k8s-controller` below; these are
the modules they and a Relying Party use.

| Module | Public symbols |
|---|---|
| `occam.k8s_binding` | `cluster_id(ca_certificate_der) -> bytes`, `pod_nonce(cluster_id, *, namespace, pod_uid, pod_key_spki_der, images) -> bytes`, `wg_peer_nonce(cluster_id, *, node_name, wg_public_key) -> bytes`, `eat_nonce`, `is_image_digest`, `BindingRefused`; `POD_NONCE_DOMAIN`, `WG_PEER_NONCE_DOMAIN`, `CLUSTER_ID_LEN`, `NONCE_LEN`, `EAT_NONCE_CHARS`, `IMAGE_DIGEST_PREFIX`, `WG_PUBLIC_KEY_LEN`, `REFUSALS` |
| `occam.k8s_pod` | `request_pod_attestation(pod_key_spki_der, *, socket_path="/run/occam-pod/pod.sock", timeout=75.0) -> PodAttestation` (in the pod), `verify_pod_result(token, *, signer, issuer, audience, cluster_ca_der, namespace, pod_uid, pod_key_spki_der, images, node_measurements, snp_tcb_floor, ...) -> PodVerification` (at the Relying Party: what the server declared and what the node enforced listed apart, with `limits`), `PodAttestationRefused`; `examples/k8s_pod_identity.py pod\|verify` runs both ends |
| `occam.k8s_join` | the join secret (`OCCAM-K8S-JOIN/1`) and network secret (`OCCAM-K8S-NET/2`, its WireGuard preshared key roots `wg-psk=` and `peer-without-psk=` lines; `OCCAM-K8S-NET/1` for a pool built before) formats, one file on both ends: `render`, `parse`, `Join`, `render_net`, `parse_net`, `Net`, `WgPskRoot`, `parse_wg_psk`, `ca_digest` (the one rule of "the same cluster CA"), `ca_bundle_problem`, `single_ca_der`, `fetch_cacerts`, and the node's side (`exec_k3s`, `ca_check`, `net_config`, `read_env`); `JoinRefused`, `JoinIncomplete`, `NetRefused`, `NetIncomplete`, `ServerUnavailable` |
| `occam.k8s_secret_signature` (1.1.0) | the envelope `OCCAM-K8S-SIGNED/1` a node's join, network and pod secrets and an inference image's API key list are stored as, signed by the tenant's policy key: `sign(key, image_id, kind, epoch, payload) -> bytes`, `verify(data, image_id, kind, pinned_thumbprint) -> Envelope`, `signing_input(image_id, kind, epoch, payload) -> bytes`, `parse`, `judge(floor, epoch, digest)`, `next_epoch`, `payload_digest`, `thumbprint_of_point`, `pod_kind(name)`, `is_kind`, `kind_of_stored_name`, `Envelope`, `SignatureRefused` (`.code`; an `OccamError` and a `ValueError`); `KINDS` (`k8s-join`, `k8s-net`, `ci-api-keys`; a pod's is `pod-<NAME>`), `DOMAIN`, `CI_API_KEYS_KIND`, `CI_API_KEYS_DOMAIN`, `POD_KIND_PREFIX`, `POD_SECRET_NAME`, `HEADER`, `MAX_PAYLOAD_BYTES`, `MAX_ENVELOPE_BYTES`, `MAX_EPOCH` |
| `occam.k8s_node` | the `k8s-node` recipe: `python -m occam.k8s_node apply --out OUT --nri F [--allowlist F] --csi-provider F --csi-driver F --policy-signer THUMBPRINT [--policy-min-epoch N] [--dp-snp-tcb-floor FLOOR] [--workload-images F] ...` and `pins`; `render_policy_env(signer, min_epoch=0, dp_snp_tcb=None)`, `dp_snp_tcb_line` (1.1.0), `recipe_files`, the pins and the guestfish argv builders; `K8sNodeError` |
| `occam.k8s`, `occam.k8s_host`, `occam.k8s_upgrade` | the `occam-k8s` command's implementation (its subcommands' `cmd_*`, the pool file's `new_pool`, `load_pool`, `save_pool`, `validate_pool`, the launcher's scripts, `upgrade`'s state); used by the command, not a stable library surface |
| `occam.k8s_controller` | `occam-k8s-controller`'s `Controller`, `StreamReader`, `Kubectl` (`node`, `nodes`, `cordon`, `drain`), `run`, `NodeState`, `Outcome`, `STATES`, `agent_node_id`, `kubernetes_node_name`, `NODE_NAME_PATTERN`, `token_claims`, `token_refusal`, `KubernetesError` |

## The API client, `occam.client.OccamClient`

```python
OccamClient(endpoint: str, *, client_id: str, client_secret: str | None = None,
            token_url: str | None = None, access_token: str | None = None, verify_tls: bool = True,
            username: str | None = None, password: str | None = None,
            ca_cert: str | os.PathLike[str] | None = None)
```

`client_id` is required: your tenant's OAuth client, as your operator gave
it (there is no default). `endpoint` is
`https`: a plain `http` endpoint raises `ValueError`, except a loopback
address (`127.0.0.0/8`, `::1`, `localhost`) for a local test server. The
client never follows a redirect, since every call carries the token, and
reads at most 64 MiB of an answer (512 MiB for the audit log's CSV export).

`ca_cert` is the control plane's CA
certificate, a PEM file, for a control plane whose certificate is not
publicly trusted: every call - the token request included - is verified
against that CA alone, rather than not at all with `verify_tls=False`. The
two together raise `ValueError`.

`username` and `password` switch from `client_credentials` to the
OAuth password grant, for an authorization server whose client offers it;
`OCCAM_CLIENT_SECRET` is never sent with it. No client of an oCCAM
deployment offers it: `occam-dashboard` refuses it
(`unauthorized_client`; the dashboard signs a person in with the
authorization code flow and PKCE), and the operator's tools authenticate as the
confidential client `occam-operator-cli` with `client_credentials`.
`authenticate()` fetches the token now instead of at the first call, and
raises `AuthError` for a refused credential before anything else happens;
it runs in every tool that writes.

**Two spellings of a TEE type, on purpose.** What you **write** - a policy's
`tee_types`, and what the agent and the result claims carry - is the
underscore form, `SEV_SNP`. What the **listings return** - `list_enclaves`,
`list_attestations`, the dashboard - is the hyphen form, `SEV-SNP`: the
service turns one into the other, because the
dashboard and the Terraform provider are keyed on it. Compare with
`t.replace("-", "_")` when you match the two. Measured: the same enclave is
`SEV_SNP` in the agent's log and `SEV-SNP` in `list_attestations`. A policy
write accepts the hyphen form too, so a policy read with
`get_policy` can be written back with `update_policy` as it is.

`client_secret` defaults to `$OCCAM_CLIENT_SECRET`. `token_url` defaults to
`{endpoint}/auth/realms/occam/protocol/openid-connect/token`. The token is
renewed 60 s before expiry, and `access_token` is used as is and never
renewed. Every `tenant_id=` is ignored for a tenant-scoped identity and
required on writes for an administrator. Paginated lists are read to the end
(pages of 100). A list without `data` raises `ApiError`. A method documented
as returning `dict` returns the handler's JSON body as is.

| Method | HTTP | Returns / notes | Example |
|---|---|---|---|
| `authenticate()` | `POST {token_url}`, the token endpoint | `None`. Obtains the token now rather than at the first call: a refused or missing credential raises `AuthError` before anything is read or sent. Does nothing for a client built with `access_token=` | `client.authenticate()` |
| `list_tenants(*, include_deleted=False)` | `GET /api/v1/tenants[?include_deleted=true]` | yours, or all for an administrator; `include_deleted=True` also lists an administrator the tenants marked deleted, each with its `deleted_at`; an older service ignores it | `client.list_tenants()` |
| `restore_tenant(tenant_id)` | `POST /api/v1/tenants/{id}/restore` | **Administrator only.** 409 when the tenant is not deleted or OKMS no longer holds one of its keys; audited first (`tenant.restored`). `id`, `name`, `status`, `not_restored` (its enclaves stay revoked; what a purge deleted does not come back) | `client.restore_tenant(T)` |
| `tenant_inventory(tenant_id)` | `GET /api/v1/tenants/{id}/inventory` | 1.1.0. **Administrator only.** `tenant`, `kinds` (each `kind`, `count`, at most 50 `items`, `truncated`, `fate`, `error`: a kind not read has `count` `None` and says why), `recent_enclaves`, `refusals` per mode | `client.tenant_inventory(T)` |
| `purge_tenant(tenant_id, mode, confirm_name, *, force_recent=False, acknowledge_keys_lost=False)` | `POST /api/v1/tenants/{id}/purge` | 1.1.0, `acknowledge_keys_lost` 1.1.1. **Administrator only, irreversible.** `mode` `archive` (everything revoked, deleted, retired or destroyed, rows and audit trail kept) or `delete` (rows deleted too but the audit log), `ValueError` otherwise and nothing sent; `confirm_name` the tenant's name; `force_recent` purges a tenant one of whose enclaves attested in the last hour; `acknowledge_keys_lost` (`delete` only, `ValueError` otherwise) purges a tenant whose OKMS keys are gone, its audit trail deleted instead of archived once OKMS answers each key absent; 409 when refused, 400 for a name that does not match; audited first (`tenant.purge_requested`). Returns the job | `client.purge_tenant(T, "archive", "acme")` |
| `tenant_purge_status(tenant_id)`, `wait_for_tenant_purge(tenant_id, *, timeout=1800.0, interval=5.0)` | `GET /api/v1/tenants/{id}/purge` | 1.1.0. The newest job (`state` `running`, `failed` or `done`, `step`, `steps`, `last_error`); `NotFound` when none; the wait ends on `done` or `failed`, `TimeoutError` after `timeout` | `client.wait_for_tenant_purge(T)` |
| `cleanup_plan(tenant_id=None)` | `GET /api/v1/cleanup` | Read only: a list, per tenant, `unused_measurements`, `orphan_policies` (with the `secrets` they hold), `orphan_secrets`, `undecided_policies`; the operator's cleanup tool and the dashboard act on it through the audited routes | `client.cleanup_plan(T)` |
| `get_tenant(tenant_id)` | `GET /api/v1/tenants/{id}` | `NotFound` if absent | `client.get_tenant(T)` |
| `create_tenant(name, region=None)` | `POST /api/v1/tenants` | **administrator only**; `region` like `eu-west-gra`, default the plane's; `keys_complete` `false` means some OKMS keys (`keys_failed`) were not created: `provision_tenant_keys` creates them | `client.create_tenant("acme")` |
| `delete_tenant(tenant_id)` | `DELETE /api/v1/tenants/{id}` | **administrator only**; its KMS keys are kept. A retry that meets 404 after a lost answer returns `{"status": "deleted", "answer_lost": true}` with the four revocation counts `None` ([retries](#timeouts-retries-occamconnectionerror)) | `client.delete_tenant(T)` |
| `provision_tenant_keys(tenant_id)` | `POST /api/v1/tenants/{id}/provision-keys` | an administrator, or the tenant's own client for its own tenant (403 for another, `NotFound` for a tenant absent or deleted): creates the tenant's OKMS keys that are missing (PKI CA, encryption, audit HMAC, whitelist MAC), the repair of a tenant whose `keys_complete` is `false`. Audited first (503 `OCCAM_ERR_016`, nothing created, retried within `retries`). 200 `{tenant_id, keys, pki_ca, encryption, audit_hmac}`, `keys` one `{key, status}` each, `status` `created`, `already_exists` or `error`: **a 200 does not say every key exists**; `OccamClient.kms_keys_failed(answer)` lists the `error` ones, call again for them | `OccamClient.kms_keys_failed(client.provision_tenant_keys(T))` |
| `list_kms_keys()` | `GET /api/v1/kms/keys` | a list: your tenant's keys and the region's shared ones (every key for an administrator), each `id` (the OKMS id, else the registry's), `name`, `key_type` (`signing`, `encryption`, `wrapping`, `sealing`), `algorithm`, `scope` (`region`, `tenant`), `tenant_id`, `tenant_name` (tenant keys only), `region`, `status`, `created_at`, and `usage_count`, `version` the service does not track (0, 1). Read from the service's registry, not asked of OKMS. No method rotates or destroys a key: every in-place rotation is refused (409; a tenant CA is rotated by `POST /pki/rotate`), and a destruction is an administrator's irreversible act this SDK does not offer | `client.list_kms_keys()` |
| `get_kms_info()` | `GET /api/v1/kms/info` | `{region, endpoint_url?}`: the service's OKMS region, and its endpoint when configured | `client.get_kms_info()["region"]` |
| `hardening_report(tenant_id)` | `GET /api/v1/tenants/{id}/hardening` | The tenant itself or an administrator (403 otherwise, `NotFound` for no tenant, 503 when a read failed): `tenant_id`, `hardened` (all five sections `on`), `missing`, `signed_whitelist` {`key_registered`, `required`, `signature_matches_current_set`, `on`}, `signed_policy_set` {`state` ∈ `verified`, `no_key`, `not_signed`, `invalid`, `unreadable`; `epoch`; `on`}, `split_secrets` {`whole`, `shares`, `policies_not_requiring_split`, `on`}, `result_signer` {`mode` `tee`/`okms`, `on`}, `enrolment_credentials` {`required`, `legacy_certificates_7d`, `expiring_in_use`, `not_signed_under_current_key`, `on`}, and `transparency` {`secrets_readable_by_operator`, `decision_plane_bundle`, `not_checked`, `on`, `missing`}, counted in neither `hardened` nor `missing` (absent from an older service). The service's reading of its own database - **not evidence**; a body without a boolean `hardened` raises `ApiError` | `client.hardening_report(T)["missing"]` |
| `get_stale_revocation(tenant_id)` | `GET /api/v1/tenants/{id}/stale-revocation` | both calls run against the live service (`NotFound` from an older service): `tenant_id`, `auto_revoke_stale_after_secs` (`None`: off, the default), `stale_enclaves`, `min_secs`, `max_secs` | `client.get_stale_revocation(T)["auto_revoke_stale_after_secs"]` |
| `set_stale_revocation(tenant_id, after_secs, *, force=False)` | `PUT /api/v1/tenants/{id}/stale-revocation` | as above. Seconds, or `None` to turn it off, sent as an explicit `null`; outside the service's bounds `ApiError` 400; 409 when the value would revoke at once, unless `force`; audited first. Once on, each enclave left `stale` and unheard for longer is revoked `stale_heartbeat` and its node refused until an administrator reinstates it; a value that is not an `int` raises `TypeError` before anything is sent | `client.set_stale_revocation(T, 86400)` |
| `issue_enrolment_credential(*, tenant_id, expires_at=None, lifetime_secs=None, max_nodes=None, measurements=(), label="", tenant_key=None)` | `POST /api/v1/enrolment-credentials` | Draws the credential **here** (`occam.enrolment_credential.issue`) and registers its public key only; returns the `IssuedCredential`, whose `.credential` is the secret to hand to the guest (`write_credential_file`). A tenant that signs must pass `tenant_key` (400 without it, 403 with another key) | `issued = client.issue_enrolment_credential(tenant_id=T, lifetime_secs=86400, max_nodes=1)` |
| `list_enrolment_credentials(tenant_id=None)` | `GET /api/v1/enrolment-credentials` | every page (an older service that does not page answers its 500 newest): `id`, `tenant_id`, `label`, `public_key_sha256`, `expires_at`, `max_nodes`, `measurements`, `signed`, `nodes_admitted`, `last_used_at`, `created_at`, `created_by`, `revoked_at`, `revoked_by`, `status` (`active`, `exhausted`, `expired`, `revoked`); no key is returned | `client.list_enrolment_credentials()` |
| `revoke_enrolment_credential(credential_id, *, revoke_enclaves=False)` | `DELETE /api/v1/enrolment-credentials/{id}` | 200 `{credential, enclaves_revoked}`; final and idempotent. Live enclaves keep running and renew; `revoke_enclaves=True` revokes every enclave it admitted too, each node refused until reinstated | `client.revoke_enrolment_credential(c, revoke_enclaves=True)` |
| `resign_enrolment_credential(credential_id, tenant_signature)` | `PUT /api/v1/enrolment-credentials/{id}/signature` | After a key rotation; build the signature with `resign_signature` from your own sidecar. 403 when it does not verify under the current key, 409 for a revoked credential or a tenant with no key | `client.resign_enrolment_credential(c, sig)` |
| `get_enrolment_policy(tenant_id)` | `GET /api/v1/tenants/{id}/enrolment-policy` | `enrolment_credential_required`, `effective_required` (with the cutover), `cutover`, `legacy_certificates_recent`, `legacy_certificates_7d` | `client.get_enrolment_policy(T)` |
| `require_enrolment_credential(tenant_id, *, force=False)` | `PUT /api/v1/tenants/{id}/enrolment-policy` | One-way. 409 while certificates were issued without a credential in the last four hours, unless `force`; 409 for any attempt to turn it off. Audited first | `client.require_enrolment_credential(T)` |
| `list_firmware()` | `GET /.well-known/firmware` | Public: sent without the bearer token; every field checked (`occam.firmware.list_firmware`), a malformed listing raises `FirmwareError`. `https://` only unless the client was built with `verify_tls=False` | `client.list_firmware()` |
| `fetch_firmware(ref)` | `GET /.well-known/firmware/{sha256}` | `(entry, bytes)`, refused unless the bytes hash to the address and weigh the listed size | `entry, data = client.fetch_firmware(name)` |
| `publish_firmware(firmware, *, name, tee_type, version, build_recipe, profiles=())` | `PUT /api/v1/firmware/{sha256}` | **Administrators only.** `{firmware, created, profiles_updated}`; the same bytes and description again change nothing, a new `profiles` list replaces the old one, anything else for the same bytes or a name given to other bytes is 409. Audited first (`firmware.published`) | `client.publish_firmware("OVMF.fd", name=n, tee_type="SEV_SNP", version=v, build_recipe=r)` |
| `firmware_usage(sha256)` | `GET /api/v1/firmware/{sha256}/usage` | *Written, not run against the service.* `{firmware, status, newest_for_tee, measurements, enclaves, not_recorded_measurements, not_recorded_enclaves, not_recorded_unattributed, unpublish}`: the whitelist rows computed with this firmware and the enclaves running them, apart the rows of its TEE that name no firmware; `status` `in_service`, `superseded_in_use` or `superseded_unused`; `unpublish` for an administrator reading the whole fleet, else `None`. A tenant reads its own rows | `client.firmware_usage(sha)["status"]` |
| `unpublish_firmware(sha256, *, acknowledge_not_recorded=False)` | `DELETE /api/v1/firmware/{sha256}` | *Written, not run against the service.* **Administrators only.** Audited first (`firmware.unpublished`); 409, naming why, while a launch profile names it, while it is the newest of its TEE, while a whitelist row of any tenant names it, and while rows of its TEE naming no firmware exist unless acknowledged. `{sha256, name, unpublished}`; a retry that meets 404 after a lost answer returns them with `name` `None` and `answer_lost: true` ([retries](#timeouts-retries-occamconnectionerror)) | `client.unpublish_firmware(sha)` |
| `get_decision_plane_bundle(measurement=None)` | `GET /.well-known/decision-plane-bundle` | 1.1.0. Public: sent without the token. The record of the decision plane in service's launch bundle (`measurement`, `url`, `manifest`, `manifest_sha256`, `commit`, `recorded_at`, `in_service`); `NotFound` when none. The operator's word for where the bytes are: `occam.dp_bundle.fetch` and `verify` are the check | `client.get_decision_plane_bundle()` |
| `list_decision_plane_bundles()` | `GET /api/v1/decision-plane/bundles` | 1.1.0. **Administrators only.** Every record, newest first | `client.list_decision_plane_bundles()` |
| `record_decision_plane_bundle(bundle_dir, url)` | `PUT /api/v1/decision-plane/bundles/{measurement}` | 1.1.0. **Administrators only.** `manifest.json` sent as written, `url` https ending `/<measurement>/`; `{bundle, created}`, the same again `created: false`, anything else 409; audited first (`decision_plane.bundle_recorded`). The operator's bundle publication calls it | `client.record_decision_plane_bundle(d, url)` |
| `supersede_decision_plane_bundle(bundle_dir, url, reason)` | `POST /api/v1/decision-plane/bundles/{measurement}/supersede` | 1.1.0. **Administrators only.** A record written wrong is superseded, never rewritten: the new one in force, the first kept, `superseded_at` on every route; `reason` one line, 1 to 512 characters; 404 nothing recorded, 409 the same manifest at the same URL; audited first (`decision_plane.bundle_superseded`). `{bundle}` | `client.supersede_decision_plane_bundle(d, url, "wrong bucket")` |
| `get_policy_key_mode(policy_id)`, `declare_policy_key_mode(policy_id, key_mode)` | `GET`, `PUT /api/v1/policies/{id}/key-mode` | 1.1.0. `whole`, `split` or `customer`, declared once (`occam-image register` does, right after it writes the image's policy); **declared, not attested**; a `customer` policy takes no secret (409), and is declared so only while it holds none. `key_mode` is the mode in force, `superseded_at` when it was last superseded | `client.declare_policy_key_mode(pid, "customer")` |
| `get_policy_image_kind(policy_id)`, `declare_policy_image_kind(policy_id, kind="k8s_node")` | `GET`, `PUT /api/v1/policies/{id}/image-kind` | 1.1.0. What a pool's image policy `image-<id>` is: `k8s_node`, declared once by `occam-k8s register` (or `occam-k8s declare-kubernetes` for a pool registered before); **declared, not attested**; its one reader is the derived `role` of the listings, so that a node of a pool in the customer key mode, whose join secret oCCAM does not hold, is listed `k8s_node`. A kind not in `IMAGE_KINDS` is a `ValueError` before anything is sent; a policy not named `image-<12 hex>` 400, a retired one 409, another kind 409; audited `policy.image_kind_declared` | `client.declare_policy_image_kind(pid)` |
| `supersede_policy_key_mode(policy_id, key_mode, reason)` | `POST /api/v1/policies/{id}/key-mode/supersede` | 1.1.0. A declaration written wrong replaced by another mode, appended, never rewritten; `reason` one line of 1 to 512 characters (`ValueError` before anything is sent); refused while the policy holds a secret (409), over a retired policy, to the mode in force, or without a declaration (404); audited `policy.key_mode_superseded` | `client.supersede_policy_key_mode(pid, "whole", "customer declared by mistake")` |
| `list_measurements(tenant_id=None)` | `GET /api/v1/enclaves/mrenclaves` | `tenant_id, mrenclave, source, source_ref, created_at`, `root_hash` (the dm-verity root hash recorded by `compute_measurement(root_hash=)`, `None` when none was established) and `enclaves_using`, the number of enclaves, not revoked, whose last attestation passed with it; **absent means not established, not 0** (observed on the live service). `stale_enclaves` (observed on the live service): those of them whose status is `stale`, each `id`, `node_id`, `last_attestation` | `client.list_measurements()` |
| `add_measurement(tenant_id, mrenclave, *, source=None, source_ref=None)` | `POST /api/v1/enclaves/mrenclaves` | 201; `tenant_id` is **positional first** (pass `None` as a tenant); `build` needs `source_ref`. `mrenclave` is sent whole, 96 hex for SEV-SNP and TDX or 64 for a 32-byte value; `ValueError` for any other length. A 64-hex SEV-SNP value is still accepted and matches no SEV-SNP report | `client.add_measurement(None, m, source="observed")` |
| `compute_measurement(firmware, *, tee_type="SEV_SNP", vcpus=None, vcpu_type=None, kernel=None, initrd=None, cmdline=None, kernel_sha256=None, initrd_sha256=None, sev_features=None, tenant_id=None, root_hash=None, memory=None, acpi_dir=None, image=None, vcpu_sig=None, vmm=None)` (`vcpus` required for SEV-SNP, and exactly one of `vcpu_type` and `vcpu_sig`, the CPU signature of a guest started with `-cpu host`, such as OpenStack Nova's; `occam.image.vcpu_sig(family, model, stepping)` computes it) | `POST /api/v1/enclaves/mrenclaves/compute` | 201, `source = build`; **approves the value on the whitelist in the same call**; `mrenclave` (the whole launch digest, 96 hex: all 48 bytes are stored), `digest_full` (equal to `mrenclave`, kept by the service for one release), `covers`, `source_ref`, `root_hash`, `transcript`, `added` (whether the row is new). The firmware goes raw in the body (8 MiB at most); the kernel and initrd are hashed locally and never sent. `root_hash`: the service answers 400 unless `cmdline` carries exactly `roothash=<root_hash>`. `ValueError` for `kernel` with `kernel_sha256`, `initrd`/`cmdline`/`root_hash` without a kernel, or a `root_hash` that is not 64 hex. **`tee_type="TDX"`** (observed on the live service): `memory` (QEMU's `-m` with its unit), `kernel`, `initrd`, `cmdline` and `acpi_dir` required, the digests computed locally with `occam.tdx_image`; `vcpus`/`vcpu_type` and the SEV-SNP arguments refused for TDX, `vcpus`/`vcpu_type` required for SEV-SNP; the answer adds `tee_type`, `registers` and `events`. `vmm="cloud-hypervisor"` (SEV-SNP; deployed, observed for one image on one host, with its `root_hash` and `require_measured_root` in force): a Cloud Hypervisor launch of an IGVM stage0, `firmware` the raw stage0, `vcpus` and a kernel required, `vcpu_type`/`vcpu_sig` refused (no CPU signature enters that measurement), `sev_features` 1 or absent; `vmm` with TDX, or another value, is a `ValueError`; `"qemu"` (the default) is not sent. `image=` (a path or the dict of `occam.tdx_image.image_inputs`) carries those inputs instead; it is refused beside `memory`/`kernel`/`initrd`/`cmdline`/`acpi_dir`, and with a firmware other than the one the file recorded. `root_hash` with TDX: the same rule on the `-append` string, given directly or carried by the image file; a value beside the file that differs from it is a `ValueError` (observed on the live service: `occam-image register` of a TDX image, the value computed with its root hash) | [Enrol, step 2](03-enrol-your-enclave.md) |
| `remove_measurement(mrenclave, *, tenant_id=None)` | `DELETE /api/v1/enclaves/mrenclaves/{m}` | 200 `{removed, mrenclave, audited}`, 404 if absent; 64 or 96 hex, as the whitelist lists it - 64 is how a pre-cutover SEV-SNP row is withdrawn; under a required gate 2, **every enrolment of the tenant is refused until you re-sign**. An administrator must pass `tenant_id` (400 otherwise). `audited` is always `true`: the entry is written first, and without it nothing is removed (`503` `OCCAM_ERR_016`). A retry that meets 404 after a lost answer returns those keys with `answer_lost: true` ([retries](#timeouts-retries-occamconnectionerror)) | `client.remove_measurement(m)` |
| `get_whitelist_signature(tenant_id=None)` | `GET /api/v1/whitelist/signature` | `public_key, key_epoch, set_epoch, measurement_count, require_signed_whitelist, signature_matches_current_set` | `client.get_whitelist_signature()["set_epoch"]` |
| `set_whitelist_key(public_key, key_epoch, *, rotation_signature=None, tenant_id=None)` | `PUT /api/v1/whitelist/key` | prefer `register_whitelist_key_from_private`, which proves you hold the private key first. **Switches signed policies on**; a rotation needs `rotation_signature`. `{tenant_id, key_epoch, first_registration, enrolment_credentials_to_resign}`: the last counts your live enrolment credentials the new key does not sign, each refused at its node's next enrolment until `resign_enrolment_credential` (`None` when the service could not count them) | `client.set_whitelist_key(pub, 2, rotation_signature=sig)` |
| `register_whitelist_key_from_private(key_file, *, password=None, key_epoch=None, rotation_signature=None, tenant_id=None)` | `GET /api/v1/whitelist/signature`, then `PUT /api/v1/whitelist/key` | the safe way to register the key: the file is loaded and made to sign (`prove_possession`) before any request; the same key already registered sends nothing and returns the state with `already_registered: true`; another key registered without `rotation_signature` is a `ValueError` before anything is sent; `key_epoch` defaults to the stored one plus one. Returns the registration's answer with `public_key` and `signer` added. **Switches signed policies on**, as `set_whitelist_key` does | `client.register_whitelist_key_from_private("tenant.pem", password=pw)` |
| `check_setup(*, tenant_id=None, key_file=None, key_password=None, secret_source=None)` | `GET` only (and the token request) | `list[occam.doctor.SetupCheck]`, one per check of `occam.doctor.CHECKS` in order: `configuration`, `token`, `tenant`, `service`, `signing_key`, `local_key`, `whitelist`, `policy_set`, `enrolment`; each `.name`, `.status` (`PASS`, `WARN`, `FAIL`, `SKIP`), `.detail`, `.remedy` (on a WARN or a FAIL), `.code` (an `AuthError.cause`, an `OCCAM_ERR_*` or the doctor's own); `enrolment` is a `WARN` (`credential_expiring`) when an active credential expires within 14 days (`occam.doctor.CREDENTIAL_WARN_DAYS`); what `occam-doctor` prints | `[c for c in client.check_setup() if c.status == "FAIL"]` |
| `submit_whitelist_signature(epoch, signature, *, tenant_id=None)` | `POST /api/v1/whitelist/signature` | `{tenant_id, epoch, measurement_count}` | `client.submit_whitelist_signature(e, sig)` |
| `submit_whitelist_signature_confirmed(epoch, signature, *, tenant_id=None, retries=None, remedy=None, log=None)` | `POST /api/v1/whitelist/signature`, then `GET` after a failure | the submission's answer; or, found stored by reading back, the state with `set_epoch` and `confirmed_by_read: true`. Made sure it is stored through a lost answer or a 502, 503, 504 ([below](#a-signature-confirmed-through-a-transient-failure)) | `client.submit_whitelist_signature_confirmed(e, sig)` |
| `require_signed_whitelist(required, *, tenant_id=None)` | `PUT /api/v1/whitelist/signature/required` | 409 until a signature covers the set; 409 on `False` once it is on and your key is registered | `client.require_signed_whitelist(True)` |
| `list_policies(tenant_id=None)` | `GET /api/v1/policies` | whitelists are `null` in the list: read them with `get_policy` | `client.list_policies()` |
| `get_policy(policy_id)` | `GET /api/v1/policies/{id}` | with whitelists | `client.get_policy(pid)` |
| `create_policy(body, *, acknowledge_unsigned=False)` | `POST /api/v1/policies` | 201; 409 if the name exists, or for a signing tenant without `acknowledge_unsigned=True` (the service refuses `409 OCCAM_ERR_009`); 400 for an `attestation_ttl_secs` outside 60 to 86400 | `client.create_policy(ts.create_policy_body(d))` |
| `update_policy(policy_id, body, *, acknowledge_unsigned=False)` | `PUT /api/v1/policies/{id}` | whitelists **replaced**; signed tenant: 409 unless `acknowledge_unsigned=True`, and re-sign at once (`examples/resign_policies.py --apply` does both) | `client.update_policy(pid, ts.create_policy_body(d))` |
| `delete_policy(policy_id, *, acknowledge_unsigned=False)` | `DELETE /api/v1/policies/{id}` | 204; 409 if referenced - retire it instead; for a signing tenant 409 unless `acknowledge_unsigned=True` (`examples/resign_policies.py --delete` deletes and signs). A retry that meets 404 after a lost answer returns `{"deleted": True, "answer_lost": True}`, an inference ([retries](#timeouts-retries-occamconnectionerror)); `None` otherwise | `client.delete_policy(pid)` |
| `retire_policy(policy_id, *, acknowledge_unsigned=False)` | `POST /api/v1/policies/{id}/retire` | 200, the policy with `active: false` and `retired_at`; one-way, idempotent, audited first. A signed tenant then signs its set with `"retired": true` (a retirement observed idempotent on the live service) | `client.retire_policy(pid)` |
| `validate_policy(policy_id)` | `POST /api/v1/policies/{id}/validate` | `{valid, errors}` | `client.validate_policy(pid)` |
| `get_policy_signature(tenant_id=None)` | `GET /api/v1/policies/signature` | `tenant_id, signer, set_epoch, signature_matches_current_set, policies: [{name, digest}]` | `client.get_policy_signature()` |
| `submit_policy_signature(epoch, signature, *, tenant_id=None)` | `POST /api/v1/policies/signature` | `{tenant_id, set_epoch, policy_count, signer}` | `client.submit_policy_signature(e, sig)` |
| `submit_policy_signature_confirmed(epoch, signature, *, tenant_id=None, retries=None, remedy=None, log=None)` | `POST /api/v1/policies/signature`, then `GET` after a failure | the submission's answer; or, found stored by reading back, the state with `set_epoch`, `policy_count` and `confirmed_by_read: true`. Use it after any policy write with `acknowledge_unsigned=True` ([below](#a-signature-confirmed-through-a-transient-failure)) | `client.submit_policy_signature_confirmed(e, sig)` |
| `list_enclaves(status=None, *, tenant_id=None, tee_type=None, search=None, key_mode=None)` | `GET /api/v1/enclaves` | `id, tenant_id, name, node_id, tee_type, status, region, tcb_status, last_attestation, policy_id, policy_name` (the **attached** policy, `null` under signed policies), `evaluated_policy_id, evaluated_policy_name` (the policy that decided the last attestation), `created_at, updated_at`, and `role` (`k8s_node`, `cvm_image`, `cvm_ch_image`, `cvm_nova_image`, `cvm_nova`, `cvm_agent`, `disk_bound_node`, `lab` or `unknown`: what the enclave is, DERIVED by the service from the hostname inside `node_id` (`cvm_ch_image` an `occam-image` cVM launched by Cloud Hypervisor, its node id `cvm_image`'s and its newest passing measurement one your whitelist holds from `/compute?vmm=cloud-hypervisor`; `cvm_nova` an OpenStack Nova guest whose agent the installer set up, its node id starting `occam-openstack-`: memory encrypted, the OS on its disk not measured; `cvm_nova_image` a cVM built by `occam-image --target nova` and launched by Nova, its node id starting `occam-nova-image-`: memory encrypted, OS measured, `/data` encrypted; `cvm_agent` a confidential VM of your own image on any other hypervisor whose agent the installer set up, its node id starting `occam-vm-`: memory encrypted, the OS on its disk not measured, not an oCCAM image) and whether your tenant stores the image's `<id>-k8s-join` or declared its policy `image-<id>` `k8s_node`, never attested, in no signed result and read by no decision; `None` from an older service), and `key_custody` (`{mode, policy_id, declared_mode, whole_secrets, share_secrets, derived_not_attested}`, `mode` one of `customer` (oCCAM stores nothing), `split` (shares only, oCCAM holds one share of a 2-of-2), `whole` (at least one whole secret, readable by the operator) or `none`; DERIVED by the service from the policy attached to the enclave, else the one that decided its last attestation, its declared key mode and the secrets stored under it, never attested; absent from an older service), and `tcb_posture` (the firmware posture of the enclave's newest passing record, `None` when it has none; the service's stored reading, absent from an older service; the service's `?tcb_posture=` filter is not passed by this method) | `client.list_enclaves("verified")` |
| `get_enclave(enclave_id)` | `GET /api/v1/enclaves/{id}` | one enclave, `role` included | `client.get_enclave(eid)` |
| `enclave_history(enclave_id, *, limit=None, offset=0, since=None, until=None)` | `GET /api/v1/enclaves/{id}/history?limit=&offset=&from=&to=` | a list, newest first: `id, enclave_id, passed, status, tcb_status, created_at, latency_ms, fail_reason, fail_code, tcb_posture` - `fail_reason` why it failed, `fail_code` its stable code (one of `FAIL_CODES`), both `None` when it passed. Without `limit`, every record from `offset`, 100 per request until a shorter page (the service answers 50 when asked for no limit, at most 100, and no total); with `limit` (1 to 100), that one page. An enclave attesting every minute holds about 1440 records a day: read a page at a time to find one record (`occam-k8s status` does, for the newest passing one), or one period: `since` and `until` are filtered by the service (`?from=`, `?to=`), the records attested from `since` (included) and before `until` (not included), each an aware `datetime` or an RFC 3339 date-time with its offset, either alone leaving the other side open, `limit` and `offset` then paging within the period. A naive `datetime`, a date alone and a `since` that is not before `until` are a `ValueError`. Every record returned is held to the period, and a service that ignores it (an older one) raises `ApiError` | `client.enclave_history(eid, since="2026-10-05T00:00:00Z", until="2026-10-06T00:00:00Z")` |
| `set_enclave_policy(enclave_id, policy_id)` | `PUT /api/v1/enclaves/{id}/policy` | `policy_id` `None` detaches; unsigned mode only; no effect under a signed set | `client.set_enclave_policy(eid, pid)` |
| `request_reattestation(enclave_id)` | `POST /api/v1/enclaves/{id}/re-attest` | 202 `{re_attest_requested: true}` | `client.request_reattestation(eid)` |
| `revoke_enclave(enclave_id, reason="admin_revoked")` | `POST /api/v1/enclaves/{id}/revoke` | 200 `{revoked: true, audited: true}`; `reason` ∈ `REVOCATION_REASONS`, `ValueError` otherwise. `audited` is always `true`: the entry is written first, and when audit-svc cannot store it nothing is revoked (`ApiError` 503, `OCCAM_ERR_016`). The revocation is sticky to the node: its node id (TEE type, measurement, signer and hostname) is refused at enrolment (`OCCAM_ERR_010`) until an administrator calls `reinstate_enclave` | `client.revoke_enclave(eid, "policy_violation")` |
| `reinstate_enclave(enclave_id)` | `POST /api/v1/enclaves/{id}/reinstate` | 200 `{enclave_id, tenant_id, node_id, revocations_reinstated, enclave_revoked, audited}`: readmits the node of a revoked enclave; the enclave itself stays revoked and the node enrols again as a new one. **Administrators only** (403 otherwise); 404 when no revocation of that enclave is recorded, 409 when the node has none outstanding; audited first (`enclave.node_reinstated`, 503 `OCCAM_ERR_016` without the entry). Run against the live service | `admin.reinstate_enclave(eid)` |
| `list_certificates(tenant_id=None)` | `GET /api/v1/pki/certs` | the issued agent certificates, newest first, every page (100 rows a request; an older service that does not page answers its 100 newest), revoked and superseded ones included: `id` (the certificate row's, **not** an enclave id), `serial_number` (what `revoke_certificate` takes), `enclave_id`, `tenant_id`, `subject`, `issuer`, `not_before`, `not_after`, `issued_at`, `fingerprint` (`null`), `type`, `status` (`active`, `expired`, `revoked`), `revoked_at`, `revoke_reason` (`superseded` for the one a renewal replaced). A bare array; any other shape is an `ApiError`, never `[]`. `issuer` is the issuing CA's subject and `ca_epoch` its epoch (`issuer` is `occam-pki` from an older service) | `client.list_certificates()` |
| `get_ca(tenant_id=None)` | `GET /api/v1/pki/ca` | the tenant's live CA: `ca_cert` (base64url DER), `key_id`, `expires_at`; also `epoch`, `subject`, `previous` (the CAs a planned rotation retired that are still trusted, each with `trusted_until`) and `bundle_pem`. `NotFound` before the tenant's first enrolment | `client.get_ca()["key_id"]` |
| `rotate_ca(mode, *, from_epoch, tenant_id=None)` | `POST /api/v1/pki/rotate` | observed on the live service - a `planned` then a `compromise` rotation, and the same request sent again refused `409`, sent with `curl`, not through this method (an older service answers `501`). `mode` ∈ `CA_ROTATION_MODES` (`planned`, `compromise`), `ValueError` otherwise and nothing sent. `from_epoch` (required by the service) is the epoch of the CA rotated from, `get_ca()["epoch"]`: an integer from 1, `ValueError` otherwise and nothing sent; a CA no longer at it is a 409 naming the epoch in force, and nothing rotates - the same call made again after a lost answer rotates once. A new key and a new CA; `planned` keeps the previous CA trusted until its last certificate expires, `compromise` revokes every certificate of the tenant at once. 200 `{tenant_id, mode, previous, current, certificates_revoked, audited}`; `NotFound` without a CA yet; 409 when another rotation committed first, or - for a tenant's own caller - once two keys earlier rotations retired are still in OKMS (an administrator deletes them, or rotates itself); audited first (503 `OCCAM_ERR_016`) | `client.rotate_ca("planned", from_epoch=client.get_ca()["epoch"])` |
| `get_roots()`, `rotate_root(mode, *, from_epoch)`, `retire_root(epoch)` | `GET /api/v1/pki/root`, `POST /api/v1/pki/root/rotate`, `POST /api/v1/pki/root/retire` | 1.1.0; a `planned` rotation observed on the live service. `get_roots()`: `{region, current, previous, bundle_pem}`, the live root first and each root a rotation retired still trusted until its `trusted_until`; `NotFound` before the first enrolment, and from an older service. `rotate_root` and `retire_root` are an **administrator's**: `mode` in `occam.client.ROOT_ROTATION_MODES` (`planned`, `compromise`), `from_epoch` the live root's epoch (`ValueError` otherwise, nothing sent; another epoch a 409 naming the one in force); `planned` re-issues every live tenant CA under the new root, nothing revoked, the old root trusted until retired; `compromise` revokes every unrevoked certificate of the region. `retire_root(epoch)` is refused 409 while an unrevoked, unexpired agent certificate still chains to that root. Each audited first (503 `OCCAM_ERR_016`); the ingress trusts a new root only once the operator's deployment updates it (`next_step`). The agents' renewals under a new root and a retirement not yet observed | `client.rotate_root("planned", from_epoch=client.get_roots()["current"]["epoch"])` |
| `certificate_revocation(serial)` | `GET /.well-known/revocations/certificates/{serial}` | The **public** lookup at the client's endpoint, sent without the token: a `RevocationStatus`, or `RevocationCheckFailed` - the same function as `occam.verify.check_certificate_revocation` | `client.certificate_revocation(c["serial_number"]).revoked` |
| `revoke_certificate(serial, reason="admin_revoked")` | `POST /api/v1/pki/certificates/{serial}/revoke` | 200 `{revoked: true, serial, enclave_id}`; ONE certificate - the enclave stays enrolled; `reason` ∈ `REVOCATION_REASONS`, `ValueError` otherwise; an unknown, another tenant's or an already revoked serial is `NotFound`; audited first, `503` `OCCAM_ERR_016` and nothing revoked without the entry | `client.revoke_certificate(c["serial_number"])` |
| `delete_enclave(enclave_id)` | `DELETE /api/v1/enclaves/{id}` | 200 `{id, deleted, revocation_retained}`; revoked ones only (409 otherwise); revocations kept, so the public lookup still answers `revoked`. A retry that meets 404 after a lost answer returns those keys with `answer_lost: true` ([retries](#timeouts-retries-occamconnectionerror)) | `client.delete_enclave(eid)` |
| `list_revocations(tenant_id=None)` | `GET /api/v1/revocations` | *run by `occam-k8s-controller` against a live cluster.* The revocation list, newest first, every page (an older service that does not page answers its 100 newest rows): `jti` (`None` on the enclave's own row), `enclave_id`, `tenant_id`, `enclave_name` (the enclave's `node_id`, `None` once its row is deleted), `reason`, `revoked_at`. A response without `data` is an `ApiError`, never `[]` | `client.list_revocations()` |
| `open_revocation_stream(*, last_event_id=None, idle_timeout=45)` | `GET /api/v1/revocations/stream` | *run by `occam-k8s-controller` against a live cluster.* An open `occam.revocation_stream.RevocationStream`, iterated as `Revocation`s; the **token's tenant's** revocations only (an administrator's token hears the system tenant's). `last_event_id` is the last frame's `event_id`, sent as `Last-Event-ID` (the server replays at most an hour); 45 s without a byte raises `TimeoutError` while iterating, the server closing it `StreamEnded`; a refusal is an `ApiError` (`NotFound` for 404), an answer that is not `text/event-stream` an `ApiError` naming it | `for rev in client.open_revocation_stream(): print(rev.enclave_id)` |
| `list_attestations(*, tenant_id=None, status=None, tee_type=None, latest=None, fail_code=None, since=None, until=None)` | `GET /api/v1/attestations` | `status` is `pass` or `fail`. Every page by default; `latest=n` (1 to 100, `ValueError` otherwise) is one request for the `n` newest (`sort_by=created_at&sort_order=desc`). Each record carries `fail_reason` and `fail_code`: the refusal's stable code, one of `FAIL_CODES`, `None` on a pass; `role`, the enclave's derived role as on `list_enclaves` (`unknown` for a deleted enclave's record); and `tcb_posture`, the result's `cpu_claims.tcb_posture` as stored, `None` when there is none (the service's `?tcb_posture=`, `?advisory=` and `?enclave_id=` filters are not passed by this method). `fail_code=` lists the refusals of one code; every record returned is held to it, and a service that ignores the filter (an older one) raises `ApiError`; a value that is not a code is the service's `400 OCCAM_ERR_014`. `since=` and `until=` list one period, as `enclave_history` reads them (`?from=`, `?to=`; with `latest=n`, the `n` newest of the period), every record held to it | `client.list_attestations(fail_code="measurement_not_whitelisted")` |
| `get_attestation(attestation_id)` | `GET /api/v1/attestations/{id}` | one record, `fail_reason`, `fail_code` and `role` included | `client.get_attestation(aid)` |
| `get_attestation_jwt(attestation_id)` | `GET /api/v1/attestations/{id}/jwt` | the JWT string; **verify it** anyway | `client.get_attestation_jwt(aid)` |
| `verify_audit_chain(tenant_id, *, from_seq=None, verify_legacy=False, expected_head=None, to_seq=None, expected_prev_hmac=None)` | `POST /api/v1/audit/verify` | administrator only. `verdict` `intact`, `broken` (`broken_at_seq`) or `unverifiable`; `valid` true only for `intact`. `from_seq` walks from that entry, takes its link to earlier ones as given, and the answer carries `anchored_at_seq`. Entries written in the service's earliest audit format stay unverifiable: start after them. A 503 is a walk that could not run, not a verdict. `expected_head` (`matched` and `missing` observed on the live service): a `head` `{seq, hmac}` kept off the service from an earlier answer; the answer's `expected_head` is `matched`, `purged`, `missing` or `differs`, the last two a break. Keep the new `head` at every check. Since 1.1.0 one call is one page of at most 10,000 entries: `complete`, `next_from_seq`, `last_seq` and `last_hmac` say where the next starts (`to_seq`, `expected_prev_hmac` anchor it), and a page alone is never `valid` | `client.verify_audit_chain(tid, from_seq=n)` |
| `verify_audit_chain_all(tenant_id, *, verify_legacy=False, expected_head=None, max_pages=10000)` | `POST /api/v1/audit/verify`, page after page | 1.1.0. Administrator only. Walks every page, each after the first anchored on the previous page's `last_hmac`; `valid` only when every page was intact and the walk reached the end (`pages`, the counts summed). Against an older service the first answer is the whole walk, as before | `client.verify_audit_chain_all(tid)["valid"]` |
| `list_audit(*, tenant_id=None, action=None, actor_type=None, enclave_id=None, limit=None, offset=0)` | `GET /api/v1/audit` | Newest first, details **decrypted** by audit-svc; a tenant sees its own entries, an administrator the fleet or `tenant_id`'s. Each entry: `id` (the entry's `seq`, a string), `timestamp`, `actor` (the actor's **id**), `action` (dot notation, `enclave.revoked`), `resource_type`, `resource_id` (enclave id or `""`), `details` (JSON text, or audit-svc's base64url of a non-JSON plaintext), `ip_address` (always `""`); no tenant. The service filters in SQL and refuses an unknown `action` or `actor_type` with 400 (observed live); the SDK also re-applies `action`/`enclave_id` to every page, which is harmless against it. `actor_type` ∉ `admin`, `user`, `client`, `agent`, `system` is a `ValueError` (`user` a tenant user, `client` a service account such as `occam-automation`; older entries record both as `admin`). `limit` (1 to 200) takes one page; without it every page is walked | `client.list_audit(action="policy.created")` |
| `export_audit_csv(*, tenant_id=None, action=None, actor_type=None, enclave_id=None)` | `GET /api/v1/audit/export.csv` | `{"csv": str, "truncated": bool, "filename": str \| None}`: the file (header `id,timestamp,actor,action,resource_type,resource_id,details`, every field quoted), `truncated` from `X-Occam-Export-Truncated` (true at the service's cap of 50,000 entries). Audited before it is sent (`503 OCCAM_ERR_016` and no file without the entry). An answer that is not `text/csv` or lacks the header raises `ApiError`. Filters as `list_audit`. Entries in the first audit format (`details_format = 1`, one OKMS call each to open) are exported unopened; against an older service, a full export over thousands of them answers 503 `OCCAM_ERR_012`: filter it, or walk `list_audit`. The answer also carries `details_withheld` (`int`, from `X-Occam-Export-Details-Withheld`; `None` from a service without it, a value that is not a whole number raises `ApiError`) - those entries exported unopened with `AUDIT_LEGACY_DETAILS_MARKER` in `details` | `open("audit.csv", "w").write(client.export_audit_csv()["csv"])` |
| `start_audit_export(destination, *, format="csv", from_=None, to=None, tenant_id=None)` | `POST /api/v1/audit/export` | 202 `{job_id, status: "pending", format, message}`: archival to **your** S3 bucket or syslog host (`destination`: `{"type": "s3", "bucket", "prefix", "region", "endpoint"?}` or `{"type": "syslog", "host", "port", "use_tls", "facility"?}`), nothing downloaded. One tenant per job: an administrator names `tenant_id` (400 otherwise); `format` `csv`/`json`; `from_`/`to` RFC 3339 (a `datetime` must be aware, `ValueError` otherwise); `format` other than `csv`/`json` is a `ValueError`. Audited first. An audit-svc answer naming no job is a 502. Not yet run against the live service | `client.start_audit_export({"type": "s3", ...}, tenant_id=T)` |
| `audit_export(job_id, *, tenant_id=None)` | `GET /api/v1/audit/export/{job_id}` | audit-svc's `JobStatus`: `job_id`, `tenant_id`, `status` (`pending`, `running`, `completed`, `failed`), `entries_exported`, `total_entries`, `destination`, `created_at`, `completed_at`, `error`. A tenant reads its own jobs; an administrator the named tenant's, or any naming none. An unknown id is `NotFound`. The service keeps job states in its database, read by every replica (an older service held them in one replica's memory, so a restart forgot them). Not yet run against the live service | `client.audit_export(job_id)["status"]` |
| `list_secrets(tenant_id=None)` | `GET /api/v1/secrets` | names, policy and timestamps, never values; every page, by tenant then name (100 rows a request; a service that does not page answers every row at once) | `client.list_secrets()` |
| `put_secret(name, value_b64, policy_id, *, is_share=False, tenant_id=None, require_gpu_evidence=None, acknowledge_operator_access=False)` | `PUT /api/v1/secrets/{name}` | 204; base64url value; `acknowledge_operator_access=True` required for a whole secret and refused on a share, `400 OCCAM_ERR_014` otherwise (the operator can open a whole secret through OKMS without any attestation), sent only when true; `name` 1 to 192 characters of `A-Z a-z 0-9 . _ -`, the first a letter or a digit, else `ValueError` before anything is sent (1.1.0: `occam.client.secret_name_problem(name)`, `SECRET_NAME_MAX_LEN`; the service refuses the same); `400 OCCAM_ERR_014` for a whole secret under `require_split_secret`; `require_gpu_evidence` sent only when given, `True` releases only on GPU claims (condition 13), `False` over a stored `True` a `409`; audited (`secret.stored`), `503 OCCAM_ERR_016` and nothing stored without the entry | `client.put_secret("k", b64u(v), pid)` |
| `release_secret(name, attestation_jwt)` | `POST /api/v1/secrets/{name}/release` | operator route; `wrapped` or `value_b64`, and `receipt`, the release receipt to check with `verify_release_receipt`; every refusal is the same 403, a result naming an encryption key other than the enclave's registered one included | `client.release_secret("k", jwt)` |
| `delete_secret(name, *, tenant_id=None)` | `DELETE /api/v1/secrets/{name}` | 204; an administrator names the tenant (409 if ambiguous); audited (`secret.deleted`). A retry that meets 404 after a lost answer returns `{"deleted": True, "answer_lost": True}`, an inference ([above](#timeouts-retries-occamconnectionerror)); `None` otherwise | `client.delete_secret("k")` |

`REVOCATION_REASONS = ("admin_revoked", "tcb_out_of_date", "tcb_revoked",
"stale_heartbeat", "policy_violation")` - the reasons a **request** may
give. A reader also meets `superseded`, the reason a renewal writes on the
certificate it replaces; the service refuses it as a request reason
(`400`), so it is not in the tuple.

`FAIL_CODES` - the refusal codes of
`occam_shared::fail_code::FailCode` (37,
`tcb_posture_behind` among them, `unclassified` the last; among them `tee_type_refused` and the GPU codes, such as
`gpu_count_below_minimum`, `gpu_devtools_mode_refused`,
`gpu_tcb_status_not_accepted` and `gpu_driver_version_unreadable`), in its
order, the same as the `FailCode` enum of `openapi.json`: what `fail_code` carries on a refused
record. Branch on it, never on `fail_reason`; read a code the tuple lacks (a
newer service's) as `unclassified`. Each code's cause and fix:
[Statuses - Refusal codes](../attestation-service/reference/statuses.md#refusal-codes).

`CA_ROTATION_MODES = ("planned", "compromise")` - what `rotate_ca` accepts
(`occam_shared::ca_rotation::RotationMode`).

**Not covered, deliberately:** the enclave's own mTLS routes (`/v1/enroll`,
`/v1/enroll/nonce` - the enrolment nonce -
`/v1/nonce`, `/v1/attest`, `/v1/heartbeat`, `/v1/secrets/{name}/release`),
which the agent calls; the agent's revocation stream
(`/v1/events/revocations`; the tenant's, `/api/v1/revocations/stream`, and
the list `GET /api/v1/revocations` are covered, above); and the
operator surfaces (dashboard, audit purge `DELETE /audit`, KMS,
PKI other than the certificate listing and revocation, collateral). For the full HTTP contract see the
[API reference](../attestation-service/reference/api-reference.md), generated
from the handlers. Where this SDK and the handlers disagree, the handlers
are right.

## Examples

Runnable scripts in `examples/`, shipped in the
sdist. Each reads its secrets from files (first line: `--client-secret-file`,
`--key-password-file`); given no `--client-secret-file`, a script that
calls the API falls back to `OCCAM_CLIENT_SECRET` (`OccamClient`'s
default). `--client-id`, your OAuth client, is required by every script that
calls the API: none assumes a client.

| Script | Does | Run against |
|---|---|---|
| `relying_party_web.py --issuer … --measurement <96 hex> [--audience …] [--jwks-file F] [--listen ADDR:PORT]` | a web service (standard library) serving `GET /protected` only to a workload presenting a result bound to a nonce it issued (`GET /nonce`: two minutes, once, at most 10 000 outstanding, then `503`), with a measurement you accept; it exits 2 when no `--audience` is given and the discovery document names no single one | the stub control plane, by the SDK's tests |
| `cvm_app.py [--secret NAME] [--relying-party URL]` | inside the cVM, standard library only: reads `/run/occam/secrets/NAME`, asks the agent's workload socket (`POST /attest {"nonce"}`) for a result bound to the Relying Party's nonce, presents it | a fake agent socket and `relying_party_web.py`, by the SDK's tests |
| `revocation_consumer.py --cp … --client-id … --client-secret-file … [--once]` | the durable revocation list, then the stream, reconnecting with `Last-Event-ID` | the stub control plane |
| `audit_export.py --cp … --client-id … --client-secret-file … --out F [--action A]` | `export_audit_csv` to a 0600 file; exit 3 when truncated | the stub control plane |
| `rotate_and_renew.py --cp … --client-id … --client-secret-file … --credential F … [--key K] [--within-days 7] [--rotate-ca planned]` | renews credentials expiring soon (`occam-credential renew`), rotates the tenant CA | its due rule, by the SDK's tests; never run against the service |
| `inference_client.py --proxy URL --api-key-file F --model M QUESTION` | one question through `occam-ci-proxy`'s OpenAI-compatible API | a fake proxy |
| `ci/github-actions.yml` | a CI job: `occam-image verify`, then `verify_decision_plane.py` and `relying_party_verify.py` | not run |
| `relying_party_verify.py --issuer … --token-file … (--nonce … or --no-nonce) [--audience …] [--measurement <96 or 64 hex, whole>] [--policy-signer … --policy-digest name=… --min-set-epoch …] [--check-revocation] [--allow-http]` | discovery → JWKS → `verify` → checks | a local issuer only. `--audience` defaults to the discovery document's (`audience_from_discovery`) |
| `verify_decision_plane.py --issuer … --measurement <96 hex> … [--min-dp-snp-tcb BL,TEE,SNP,UCODE[,FMC]] [--token-file … --audience … --nonce … or --no-nonce] [--allow-http]` | the signer evidence of the result header's `kid` with `--token-file` (the guest that signed it), of the answering guest without; then the result against that key only | a local stub only, for its refusals (a plain-`http` issuer, an `okms` document); its accepting path has not run |
| `onboard_tenant.py --cp … --client-id ID [--tenant-id …] [--client-secret-file F] --key … [--key-password-file F] [--create-key] --policies … --policy … [--tcb-policy …] [--tee-type SEV_SNP\|TDX] (--measurement HEX \| (--ovmf … \| --firmware REF) [--kernel … --initrd … --cmdline …] [--vcpus … --vcpu-type …] [--memory … --acpi-dir …] [--tdx-image F] [--root-hash HEX] [--require-measured-root]) [--require-signed-whitelist] [--issue-credential F [--credential-lifetime 30d] [--credential-max-nodes 1] [--credential-label L] [--replace-credential]] [--gpu-required [--gpu-model M]... [--gpu-min-count N] [--gpu-isolation K]... [--gpu-min-driver X] [--gpu-vbios V]...] [--insecure] [--retries N]` | measure (or take an `observed` value with `--measurement`) → define → sign in the safe order; `--policies` a list or `{"policies": [...]}`, written back in its own shape; secrets from files; `--firmware` fetches the published firmware in place of `--ovmf`; `--issue-credential` also issues the image's enrolment credential, written 0600 with its `.meta` | run against the live service on SEV-SNP and on TDX (`--tdx-image`) |
| `withdraw_measurement.py --cp … --client-id ID [--tenant-id …] [--client-secret-file F] --key … [--key-password-file F] --policies … (--measurement <96 hex, or 64 for a pre-cutover row> \| --unused [--keep HEX …] [--apply]) [--revoke-stale] [--retire-emptied [--abandon-secret NAME …]] [--vouch-row HEX …] [--insecure] [--retries N]` | check `enclaves_using` and that no policy would be emptied; a stale enclave stops it unless `--revoke-stale`, which re-reads each (still `stale`), revokes it and reads the count again (0); a policy the value is the only measurement of stops it unless `--retire-emptied`, which **retires** that policy (one-way, value kept, `"retired": true` written back) - refused (exit 3, nothing changed) while it holds a secret not named with `--abandon-secret`; a retired policy is left as it is → policies, set re-signed → row removed, whitelist re-signed | run against the live service, `--revoke-stale` and `--retire-emptied` included |
| `retire_policy.py --cp … --client-id ID [--tenant-id …] [--client-secret-file F] --key … [--key-password-file F] --policies … --policy NAME [--insecure] [--retries N]` | retire the policy (`POST /policies/{id}/retire`) → `"retired": true` written to your file at once → for a signed tenant, digests compared and the set re-signed at the next epoch | run against the live service (an image's policy retired and the set re-signed) |
| `resign_policies.py --cp … --client-id ID [--tenant-id …] [--client-secret-file F] --key … [--key-password-file F] --policies … [--apply NAME … \| --delete NAME] [--drop-deleted-retired] [--dry-run] [--insecure] [--retries N]` | sign the stored set again when every stored policy is your definition; `--apply NAME` (repeatable) creates or updates that policy from your file, `--delete NAME` deletes it, and the set is signed at once; `--drop-deleted-retired` drops from your file a retired policy the service no longer holds | run against the live service (it signed a stored set again, ending the refusals after a policy was deleted from the dashboard) |
| `set_policy_gpu.py --cp … --client-id ID [--tenant-id …] [--client-secret-file F] --key … [--key-password-file F] --policies … --policy NAME (--gpu-required [--gpu-model M]... [--gpu-min-count N] [--gpu-isolation K]... [--gpu-min-driver X] [--gpu-vbios V]... \| --remove) [--dry-run] [--insecure]` | set, change or remove an existing policy's GPU part in your file, then write it and sign the set with `resign_policies.py --apply`'s code; the file written back once that succeeded; refused for a policy naming any type but the composite ones | a local stub of the service only |
| `release_split_secret.py store --cp … --name … --policy-id … --client-id ID [--tenant-id …] [--client-secret-file F] --in … --kept-out … [--require-gpu-evidence] [--insecure]` / `release --issuer … [--audience …] --token-file … (--nonce … or --no-nonce) --kept … --out … [--tenant …] [--measurement …] [--policy-signer …] [--require-gpu N [--gpu-hwmodel H]...] [--check-revocation] [--allow-http]` | split and store (`--require-gpu-evidence`: read back, deleted again on a service that does not hold it); verify and write your share (`--require-gpu`: `occam.verify.require_gpu`) | a local issuer only (the GPU options against the composite fixture's claims) |
| `k8s_pod_identity.py pod [--socket /run/occam-pod/pod.sock] --out F --key-out F` / `verify --issuer … --audience … --decision-plane-measurement HEX96 … --answer F --cluster-ca F --namespace … --pod-uid … --pod-key-spki F --image … --node-measurement … [--snp-tcb-floor FLOOR] [--min-dp-snp-tcb FLOOR]` | in the pod, asks the node for the pod's result (`request_pod_attestation`); at the Relying Party, verifies it (`verify_pod_result`) | see `occam.k8s_pod` above |
| `occam_image.py <build\|register\|verify\|releaser\|profiles\|nova-profile\|nova-commands\|weights> …` | the same as the `occam-image` command, from a checkout | see [`occam-image`](#the-occam-image-command) |

## The `occam-image` command

`occam.image`, installed as `occam-image`. Builds, verifies and registers a
cVM (Confidential VM) image from an Ubuntu cloud QCOW2, and runs the share
releaser for a split-key image. The full procedure, its outputs and its
refusals are on [Build a cVM image](10-build-a-confidential-vm-image.md).
`occam-image --version` prints the SDK's version and the image builder's
(`occam-image <version> (builder <version>)`).

| Subcommand | Arguments, as the parser declares them | Does |
|---|---|---|
| `build` | `--qcow2 F --profile NAME\|FILE --key-mode whole\|split\|customer\|okms [--acknowledge-operator-access] --cp URL --tenant UUID --region REGION --agent F --out DIR` (all required), and `--ovmf F` or `--firmware [REF]`, `[--ca-cert F] [--share-releaser-url URL] [--split-signer THUMBPRINT] [--data-size 4G] [--kernel-version V] [--image-id 12HEX] [--net dhcp\|static:<cidr>,<gw>,<dns>] [--ephemeral] [--target image-guest\|nova [--nova-custom-cpu]] [--build-container] [--container-image I] [--docker docker] [--uid N] [--gid N] [--dry-run] [--secret NAME=PATH]… [--secret-value NAME=FILE]… [--plain-volume NAME=PATH:SIZE[:follow-symlinks]]… [--weights-size S \| --weights-image F --weights-root-hash HEX [--weights-cpu-dev]]`; with `--key-mode okms`, `--okms-url URL --okms-key-id UUID --okms-client-cert F --okms-client-key F [--okms-ca-cert F \| --okms-insecure-http]` and `--build-container` | runs the pinned builder container (`--privileged`) over the QCOW2; `--dry-run` prints the `docker` command; `--secret` names an application secret the running agent claims, checked by the builder's own rule before any container; since 1.1.0: `--key-mode whole` refused without `--acknowledge-operator-access` (the operator can open a key stored whole), `--key-mode customer` (oCCAM stores no value; needs `--share-releaser-url`, refused on a GPU profile), and `--secret-value NAME=FILE`, an application secret's value read here so that its commitment is measured into the image; without it that secret is measured as uncommitted, a value the host can still substitute in the key modes split and customer. `--split-signer THUMBPRINT` (split mode): your tenant key's RFC 7638 thumbprint, measured, so that the cVM takes an application secret given no `--secret-value` only signed by that key, which `register` does; required in that mode for such a secret. `--key-mode okms` (**experimental**, built and tested against a test OKMS only, never run against an OVHcloud OKMS): oCCAM stores nothing, the image's keys travel in the image encrypted under your OKMS key (`--okms-key-id`, one per image), which releases them to an attested cVM; `--okms-ca-cert` is required for an `https` OKMS, `--okms-insecure-http` admits an `http` one for testing only. `--target nova`: an OpenStack Nova direct kernel boot (SEV-SNP, `--net dhcp`), the manifest naming the Glance images and properties, the enrolment credential the instance's user data; `--nova-custom-cpu` for a profile naming `snp.vcpu_type`, the compute host running Nova's `cpu_mode = custom` with that model (without it such a profile is refused; Nova's default `-cpu host` needs a profile with `snp.vcpu_sig`, `nova-profile`). |
| `verify` | `OUT [--ovmf F \| --firmware [REF] [--cp URL] [--ca-cert F \| --insecure]] [--independent [--tdx-measure PATH]] [--json]` | recomputes what can be recomputed from the outputs; with the firmware, the measurement (`sev-snp-measure` for SEV-SNP, needs the `image` extra; the builder's `tdx_launch` for TDX). `--firmware` takes the control plane from the image's `manifest.json` unless `--cp` is given. `--independent` also recomputes the measurement with a tool oCCAM did not write: virtee's `tdx-measure` for TDX, register by register (`sev-snp-measure` is already one for SEV-SNP); `--tdx-measure PATH` names that binary when it is not on `PATH`. `--json` (1.1.2) prints the checks as a JSON list of `{"status", "name", "detail"}` (`status` `PASS`, `FAIL`, ...; `detail` empty when there is none) instead of the text lines; the exit code is unchanged, 1 when a check is `FAIL`, else 0 |
| `register` | `OUT --cp URL --client-secret-file F --key tenant.pem --policies F` (required), and `--ovmf F` or `--firmware [REF]`, `--client-id ID` (required), `[--tenant-id UUID (or --tenant)] [--key-password-file F] [--tcb-policy standard] [--listen ADDR:PORT] [--ca-cert F \| --insecure] [--replace-secrets] [--kept-elsewhere] [--credential-out F [--credential-lifetime 30d] [--credential-max-nodes N]] [--secret-value NAME=FILE]… [--ci-api-keys-unsigned] [--weights-cpu-dev] [--okms-min-snp-tcb BL,TEE,SNP,UCODE[,FMC]] [--retries N]` | has the **service** compute the measurement (`source = build` with `root_hash`), refuses a value different from the builder's and a `--cp` other than the image's, signs policy `image-<id>` and both sets, uploads the disk keys and the application secrets' values as `<id>-NAME`, writes `OUT/registration.json`; `--credential-out` issues the image's enrolment credential; requires only the files it reads (`manifest.json`, `cmdline`, `vmlinuz`, `initrd.img`, the key files it uploads), checks a split image's `keys/*.kept` before writing anything, and `--kept-elsewhere` skips that check where your shares are not kept (refused for a whole-key image); `--ca-cert` reaches a control plane under a private CA - the token request, every call and `--firmware` through it, the releaser commands it prints carrying it - and is refused with `--insecure`; since 1.1.0: a whole image's keys stored with `acknowledge_operator_access`, a `customer` image's stored nowhere (an image whose `<id>-*` secrets the service holds refused, an application secret's value written to `keys/NAME.kept`), the image's key mode declared on `image-<id>` before anything is stored, a `--secret-value` whose commitment is not the manifest's refused before anything is written, and `--secret-value ci-api-keys=FILE` signed with `--key` before it is stored (`--ci-api-keys-unsigned` stores it as given, for an inference image built before 1.1.0); `--okms-min-snp-tcb`, for an `okms` image (SEV-SNP), writes that committed TCB floor into `OUT/okms-policy.json`, the policy to set on your OKMS key |
| `releaser` | `OUT (--decision-plane-measurement HEX96 … \| --decision-plane-measurement-from-cp \| --release-key F … (--release-statements PATH \| --release-log DIR\|URL [--min-statement-age DAYS --release-log-state F] [--release-log-min-index N] [--max-statement-age DAYS])) [--min-dp-snp-tcb BL,TEE,SNP,UCODE[,FMC]] [--listen ADDR:PORT] [--print-systemd-unit] [--ca-cert F] [--gpu-hwmodel H]… [--min-snp-tcb BL,TEE,SNP,UCODE[,FMC]] [--show-advisories] [--refuse-advisory ID]… [--require-posture current]` | runs `occam-share-releaser` for a split image from `OUT/registration.json` and `OUT/keys/*.kept`, the application secrets' shares included; `--listen` defaults to the host and port of the image's `--share-releaser-url`; `--decision-plane-measurement-from-cp` is trust on first use (`evidence_measurement`) - prefer pinning; `--ca-cert` fetches the decision plane's evidence through that CA, in the trust on first use and in the share releaser it starts, and the printed unit carries it as an absolute path; for a `customer` image (1.1.0) it passes `--customer-keys`, `--tenant`, `--measurement` and `--policy-signer` and refuses `--decision-plane-measurement-from-cp`; `--release-key` and the release log as for `occam-share-releaser` below; `--min-snp-tcb` (a SEV-SNP image; refused for a TDX one), `--show-advisories`, `--refuse-advisory ID` and `--require-posture current` are handed to the share releaser, as for `occam-share-releaser` |
| `profiles` | `[--json]` | lists the launch profiles (the checkout's, else the package's copy); `--json` (1.1.2) prints them as a JSON list, each profile as the SDK reads it (`name`, `tee`, `vcpus`, `memory`, `ovmf` with its `sha256` and `source`, `snp`, `tdx`, `version`, `gpu` for a GPU profile, ...), and each TDX profile with `tdx_launch_problem`: `null` when its ACPI digests are an image launch, else the sentence the text listing prints after `REFUSED -` |
| `weights pack` | `--model-dir DIR --out weights.img [--key-mode split\|whole] [--build-container] [--container-image I] [--docker docker] [--uid N] [--gid N] [--dry-run]` | the model owner's sealed weights volume for a GPU image; [Build a cVM image](10-build-a-confidential-vm-image.md) |
| `nova-profile` | `--name NAME --vcpus N --memory SIZE --family F --model M --stepping S --out FILE` (all required) | writes a SEV-SNP launch profile for an OpenStack Nova compute host (`-cpu host`): `--family`, `--model` and `--stepping` read from the compute host's `/proc/cpuinfo`, `--vcpus` the flavor's, `--memory` with its unit (not measured); `--out` must not exist |
| `nova-commands` | `OUT [--flavor F] [--network N] [--server NAME] [--credential FILE]` | prints the shell script that uploads an image built `--target nova` to Glance and launches a cVM: `--flavor` (its vCPUs the profile's, an ephemeral disk), `--network` (DHCP, a router for metadata), `--server` the server's name, `--credential` the enrolment credential handed as the instance's user data |

Since 1.1.2, `build` and `weights pack` (not with `--dry-run`) look for
`--docker` on `PATH` before anything else and stop with `docker not found on
PATH: install Docker or pass --docker` when it is not there. When Docker
cannot be reached (the daemon not running, or its socket not readable by
this user) they stop with `Docker is not running or not reachable (docker
said: ...): start it, or check that this user may use it`, Docker's own
words in the parentheses; a builder image that is not on the machine is
still `no container image ...: build it with --build-container, or load
it`. A value refused while reading the inputs (a `ValueError`) stops the
command with `[occam-image] STOPPED: <reason>` and exit 1, as every other
refusal does, instead of a traceback. The builder container itself is built
with `BUILDX_NO_DEFAULT_ATTESTATIONS=1` (printed on its `docker build`
line), so that its image id, which the image records as the builder
container's, is the same at every build of the same recipe, also under
Docker's containerd image store. `--cp` of `build`, `register` and `verify` defaults to
`OCCAM_CP`, `--client-id` of `register` to `OCCAM_CLIENT_ID`; `--insecure`
prints its warning line ([Every command](#every-command)).

## The `occam-share-releaser` command

`occam.share_releaser`, installed as `occam-share-releaser`
(`python -m occam.share_releaser` runs the same code). The reference
releaser of your kept shares: options and behaviour on
[Release secrets](05-release-secrets.md#serve-your-share-only-against-a-result-you-verified-and-wrap-it).
Required: `--signer-evidence URL`, at least one `--decision-plane-measurement
HEX96` or one `--release-key FILE` (below; either, or both), `--audience`,
and one or more `--share NAME=FILE`. Optional: `--issuer URL`, the `iss`
your results carry (`https://<domain>/api`), checked only when given (an
absent `--issuer` leaves `iss` unchecked), `--policy-signer`, `--min-set-epoch` (default 1), `--tenant`,
`--measurement` (repeatable), `--listen` (default `127.0.0.1:8099`),
`--ca-cert FILE` (the control plane's CA, when a private CA issued
its certificate), `--insecure-jwks` (labs; refused with `--ca-cert`),
`--customer-keys` (1.1.0: the files are a `customer`
image's whole keys, so `--tenant`, `--measurement` and
`--policy-signer` are required), `--show-advisories`, `--refuse-advisory ID`
(repeatable) and `--require-posture current` (the platform's posture against
the security bulletins, `occam.verify.require_tcb_posture`). A
command line carrying the removed `--jwks` is refused at start with the
reason. In place of a pinned measurement: `--release-key
FILE` with `--release-statements PATH`, or, since 1.1.0,
`--release-key FILE` with `--release-log DIR|URL`, the public log of those
statements (`occam.release_log`: a statement accepted only once it is in the
log under a signed head, the log refused whole if it is not append-only),
and `--min-statement-age DAYS` (with `--release-log` and
`--release-log-state FILE` only, 0 to 365, default 0, off: a measurement
accepted only once its statement has been in the log that many days, counted
from the later of its head's `issued_at` and the releaser's first sight of
it, which the state file keeps across restarts with the newest head
accepted; the log is read every hour, and at once, at most every 30 s, when
the decision plane's evidence names a measurement not yet accepted). Since
1.1.0: `--release-log-min-index N` (with
`--release-log-state`, kept there, only forward) and `--max-statement-age
DAYS` (1 to 3650) leave old entries out; a statement's `retires` withdraws a
decision plane for good; `--min-dp-snp-tcb
bl,tee,snp,ucode[,fmc]` holds every decision-plane evidence to a SEV-SNP
floor (also on `occam-image releaser` and `occam-ci-proxy`, and
`verify_signer_evidence(snp_tcb_floor=...)`); without `--min-dp-snp-tcb`
the releaser prints a warning at start. `--require-wrap-v2` refuses
a v1 wrap, `--require-wrap-v3` a v2 or v1 one; `--require-gpu N`, `--gpu-hwmodel H` and `--gpu-share NAME`
answer a share only on a result whose GPUs were verified;
`--min-snp-tcb` holds the cVM's own SEV-SNP result to your floor.
The release-log options are built and tested; a published log exists (the
release key and its statements, in the regional bucket), and no customer's
releaser has yet been observed running against it.

## Timeouts, retries, `OccamConnectionError`

`OccamClient(endpoint, *, ..., timeout=30.0, retries=0, rate_limited_waits=2)`:
`timeout` bounds each request, in seconds; `retries` (0 to 10) sends an
idempotent request (`GET`, `HEAD`, `PUT`, `DELETE`, and the token request)
again when no answer came or the answer was 502, 503 or 504, waiting 0.5 s,
then 1 s, 2 s, ...; a `POST` is sent again, within `retries`, only on a 503
whose `error_code` says the service did nothing: `OCCAM_ERR_016` (the
action's audit entry could not be stored, and no action is performed
without it) or `OCCAM_ERR_011` (the rate limiter could not decide, before
any handler ran). Any other answer to a `POST` is raised at once.

`rate_limited_waits` (0 to 10, 2 by default) is how many times a request
refused **429** (rate limited, `OCCAM_ERR_011`) waits for the answer's
`Retry-After` and is sent again, whatever its method, since the limiter
refuses before any handler runs. The wait is the service's 60 s, at most
120 s, 60 s when the answer names none. It is counted apart from `retries`,
so it applies with `retries=0`. A paged listing (`list_enclaves`,
`list_attestations`, `list_audit`, ...) waits on the page refused and goes on
from it, keeping the rows already read; with the waits spent the 429 is
raised. The service allows 600 requests a minute per OAuth client and
subject: several tools sharing one client share that budget.

A `DELETE` sent again (with `retries`) that answers 404 after an attempt
whose answer was lost is reported as done, and always marked: `delete_secret`
and `delete_policy` return `{"deleted": True, "answer_lost": True}` (and
`None` when the service answered the deletion); `delete_enclave`,
`delete_tenant`, `remove_measurement` and `unpublish_firmware` return their
usual keys with `answer_lost: True` (each method's row says which).
`answer_lost` is an inference, never the service's word: the object is
absent now, and the lost attempt may have deleted it, or it may never have
existed (a wrong identifier, or another tenant's object, reads the same).
Check the identifier when you see it.

An answer is lost when the request was sent whole and no answer was read
(the connection closed or reset, a read that timed out), or when the answer
was a 504. A 404 stays `NotFound` to the first attempt, after an attempt
that never left (a name not resolved, a connection refused or timed out, a
TLS failure, a failure while sending), after a 502 (what an ingress answers
when it reached no backend) and after a 503, the service's own answer, even
in the rare case where the deletion had been committed before it.

A server not reached raises
`occam.OccamConnectionError` (`status` 0), a subclass of `ApiError` and of
`AuthError`, where an unreachable server raised `ApiError(0)` or
`AuthError` before. The SDK's commands and examples build their client with
`retries=occam.SIGNATURE_RETRIES` (7, about a minute of waits) and take
`--retries N` (0 turns it off); `OccamClient`'s own default stays 0.

### A signature confirmed through a transient failure

A signature submission is a `POST`. After a policy written with
`acknowledge_unsigned=True`, or a measurement added or removed under a signed
whitelist, a lost answer or a 502, 503 or 504 on the signature used to leave
the set changed and not signed: every attestation (the policy set), or every
enrolment that requires a signed whitelist (the whitelist), refused until
someone signed again. `submit_policy_signature_confirmed` and
`submit_whitelist_signature_confirmed` close that:

- after such a failure they read the state back (a `GET`, retried by the
  client): the epoch in force equal to the one signed and
  `signature_matches_current_set` true means the submission landed, and it
  is not sent again;
- an epoch still below it means nothing was stored: the SAME signature is
  sent again at the SAME epoch, after 0.5 s, 1 s, 2 s, ..., up to `retries`
  times (the client's by default). A new signature at another epoch is never
  made;
- a refusal (a 4xx) of the first submission is raised as the `ApiError` it
  is: nothing was stored;
- anything else (the epoch moved past yours, the state unreadable, a
  resubmission refused, the retries spent) raises
  `occam.SignatureNotConfirmed`, an `OccamError` whose message says whether
  the set is CHANGED AND NOT SIGNED, what is refused meanwhile, and the
  `remedy` you passed (the command that finishes the work). Its attributes:
  `what` (`"policy set"` or `"enrolment whitelist"`), `tenant_id`, `epoch`,
  `state` (the last state read), `cause` (the last error), `unsigned`
  (`True`, `False`, or `None` when unknown), `remedy`.

Every SDK tool that writes then signs uses them (`occam-image register`,
`occam-k8s`, the withdrawal, `enable_signed_policies`, the examples); when it
stops with something unsigned it names the command to run again, which
writes nothing twice and signs what the service holds.

## The test kit, `occam.testing`

`load_vectors()` returns `Vectors` (`amd_report`, `amd_vcek`,
`amd_cert_chain`: a genuine AMD SEV-SNP report and its collateral;
`sample`: a result, a composite result and a release receipt signed by a
published sample key, with `issuer`, `audience`, `nonce`, `verify_at`,
`jwks`; `release_log`). `sample_jwks(*, trust_sample_key)` returns the sample
key set only when `trust_sample_key` is `True`. `StubControlPlane(*,
client_id="occam-test", client_secret="stub-secret", tenant_id=...,
audience="https://rp.example.net", region="eu-west-gra", result_ttl=3600)`,
a context manager, serves the routes [Test your code](13-test-kit.md) lists;
`url`, `issuer`, `jwks`, `verify_options(nonce)`, `client(**kw)`,
`add_enclave(...)`, `issue_result(enclave_id, *, nonce=None,
policy_result="pass", now=None)`, `revoke(enclave_id, reason=...)`,
`fail(method, path, status, times=1)`, `requests`.

## Every command

Every console script takes `--version` (the SDK's version; `occam-image
--version` prints its builder's), names itself in its usage line even when
run as `python -m occam.<module>`, and ends its `--help` (and each
subcommand's) with examples. Every command that calls the API requires
`--client-id`, your tenant's OAuth client: none defaults to the operator's.

Since 1.1.2:

- **`OCCAM_CP` and `OCCAM_CLIENT_ID`.** Where a command takes them, `--cp`
  defaults to the environment variable `OCCAM_CP` and `--client-id` to
  `OCCAM_CLIENT_ID`, the way `--client-secret-file` falls back to
  `OCCAM_CLIENT_SECRET`. A flag given on the command line wins over the
  variable; an empty variable counts as unset; an option that was required
  stays required when neither is given (`--help` says `default:
  OCCAM_CP` or `OCCAM_CLIENT_ID`). A value taken from a variable is said
  on standard error, one line each: `control plane from OCCAM_CP: <url>`,
  `client id from OCCAM_CLIENT_ID: <id>`; nothing is said of a flag. A
  control plane `occam-image register` or `verify` refuses (not the one the
  image was built for) is named by where it came from: `OCCAM_CP <url> is
  not the control plane image ...` or `--cp <url> is not ...`. `OCCAM_CP`
  is read by `occam-agent
  fetch`, `occam-credential` (every subcommand), `occam-doctor`,
  `occam-firmware list`, `fetch`, `publish`, `usage` and `unpublish`,
  `occam-image build`, `register` and `verify`, `occam-k8s node-image
  build` and `occam-k8s-controller`. It is not read by `occam-firmware
  verify` (`--sha256` or `--cp`, one or the other, so never implied),
  `occam-dp-bundle`, `occam-host configure --openstack`,
  `occam-release-log`, `occam-share-releaser`, nor by the `occam-k8s`
  commands that take the control plane from the pool's `pool.json`.
  `OCCAM_CLIENT_ID` is read by `occam-credential`, `occam-doctor`,
  `occam-image register`, every `occam-k8s` command that calls the API, and
  `occam-k8s-controller`; not by `occam-firmware`, whose `--client-id` is
  an administrator's client. The SDK's classes read neither: `OccamClient`
  takes its endpoint and `client_id` as arguments.
- **`--tenant` and `--tenant-id` are one option**, either spelling, where a
  command names the tenant it acts on or reads: `occam-credential issue`,
  `list`, `require` and `policy`, `occam-doctor`, `occam-image register`,
  every `occam-k8s` command that calls the API, `occam-k8s-controller` and
  `occam-share-releaser`. Not on `occam-image build` and `occam-k8s
  node-image build`, whose `--tenant` is the tenant measured into the
  image: `--tenant-id` is refused there (exit 2).
- **Ctrl-C** stops every console script with `interrupted` on standard
  error and exit status **130** (128 + SIGINT), not a Python traceback,
  but the two long-running services, which stop cleanly with exit **0** on
  Ctrl-C: `occam-ci-proxy` once it listens, and `occam-k8s-controller`
  once it watches (without `--once`; also on SIGTERM; exit 1 when its
  stream reader had died before). What a command was doing is cut where it
  was: run it again (the commands that write then sign say how to finish,
  above).
- **`--insecure`** (a lab only) prints one line on standard error when a
  command runs with it: `warning: --insecure: TLS certificates are not
  verified, the server is not authenticated (testing only)`. Every command
  that takes `--insecure` prints it (`occam-credential`, `occam-doctor`,
  `occam-firmware`, `occam-image register` and `verify`, `occam-k8s`,
  `occam-k8s-controller`), and `occam-share-releaser --insecure-jwks` its
  own: `warning: --insecure-jwks: TLS certificates are not verified when
  the signer evidence is fetched, the control plane is not authenticated
  (testing only)`; standard output is unchanged. `--insecure` with
  `--ca-cert` is refused with one sentence, the same in every command that
  takes both, before the warning is printed: `--insecure and --ca-cert:
  give one or the other. ...` (exit 1, `occam-doctor` and
  `occam-k8s-controller` 2).
- **The public downloads are sent again on a transient failure**: the agent
  package (`occam-agent fetch`, `occam.agent_package.fetch`), the release
  log (`occam-release-log`, `occam.release_log`, the share releaser's
  `--release-log URL`) and the decision plane's launch bundle
  (`occam-dp-bundle`, `occam.dp_bundle`). Each `GET` is sent at most twice
  more, after 1 s then 3 s, and only when no answer came (a connection
  refused or reset, a timeout) or the answer was 502, 503 or 504; never on
  another status (a 403 or 404 at once), a refused redirect, a TLS failure
  (a certificate not verified, a handshake refused) or a body too large. The API client's own retries are `retries=` (below), unchanged.

## The `occam-agent` command

`occam.agent_package`: `occam-agent fetch --cp https://<domain>
--signing-key-sha256 HEX --out FILE [--agent-version V] [--arch amd64]
[--deb-out FILE] [--ca-cert FILE]` downloads the agent package the control
plane serves (`/agent/latest`, `/agent/signing-key.pem`,
`/agent/<V>/CHECKSUMS.txt`, `CHECKSUMS.sig` and
`occam-agent_<V>_<arch>.deb`), refuses a signing key whose SHA-256 is not the
fingerprint your operator gave you, verifies the ECDSA P-256 signature over
`CHECKSUMS.txt`, requires the package's SHA-256 to be the one listed for it
exactly once, then writes `usr/bin/occam-agent` from the package to `--out`
(0755) and, with `--deb-out`, the verified package. Nothing is written
before every check holds; an existing file is never overwritten. A package
whose data archive is zstd needs Python 3.14 or the `zstd` command. Exit 0,
1 refused or unreachable, 2 usage. `occam.agent_package.fetch(cp,
signing_key_sha256, *, version="latest", arch="amd64", ca_cert=None)` returns
an `AgentPackage` (`version`, `deb`, `deb_sha256`, `binary`,
`binary_sha256`, `signing_key_sha256`).

## The `occam-secret` command

`occam.secret_cli`, over `occam.secret_split`: `occam-secret split [--in
FILE] --held-out FILE --kept-out FILE` splits a secret (standard input by
default) 2-of-2 on your machine and writes the two shares in base64url, one
line, each 0600 and never over an existing file: `--held-out` to store with
oCCAM as a share (`put_secret(..., is_share=True)`), `--kept-out` to keep.
`occam-secret combine --held FILE --kept FILE [--out FILE]` recombines them,
for testing.

## The `occam-keys` command

`occam.keys_cli`, over `occam.tenant_signing`: `occam-keys genkey --out
tenant.pem --password-file tenant.pass [--new-password]` creates the tenant
signing key (P-256, encrypted PKCS#8, 0600, never over an existing file) and
prints its public key and signer thumbprint; `--new-password` draws the
password and writes it to `--password-file` first. It reads the file back
with its password and makes it sign before it says the key is written, then
prints `occam.keys_cli.BACKUP_REMINDER`: the file and its password are the
only way to sign for your tenant, to back up before registering. `occam-keys
show tenant.pem [--password-file F] [--json]` prints them for an existing key;
with `--json` (1.1.2), one JSON object, `{"public_key_sec1": "<130 hex>",
"signer_thumbprint": "<thumbprint>"}`, the same values as
`occam.tenant_signing.public_sec1_hex` and `signer_thumbprint`.

## The `occam-doctor` command

`occam.doctor`: `occam-doctor --cp https://<domain> --client-id ID
--client-secret-file F [--key tenant.pem [--key-password-file F]] [--tenant
UUID] [--ca-cert F | --insecure] [--timeout S] [--json]` prints
`OccamClient.check_setup()`, one line per check with what to do under each
WARN and FAIL, then a count of each status, and exits 0 when no check
failed (a WARN does not fail), 1 otherwise. `--tenant` is for an
administrator's client (its token names no tenant). `--json` prints the
checks as a list of `{name, status, detail, remedy, code}`. Only `GET`
requests, and the token request.

Since 1.1.2 `--cp` defaults to `OCCAM_CP` and `--client-id` to
`OCCAM_CLIENT_ID` (a flag wins), `--tenant-id` is the same option as
`--tenant`, and `--insecure` prints its warning line on standard error
([Every command](#every-command)).

## The `occam-credential` command

`occam.credential_cli`: the tenant's enrolment credentials from the
command line, each subcommand one of the client methods above. Common:
`--cp https://<domain>` (required), `--client-secret-file` (a file holding
your tenant's OAuth client secret, the one of `--client-id`; else
`OCCAM_CLIENT_SECRET`), `--client-id` (required: your tenant's own OAuth
client), `--insecure` (a lab only).

- `issue --tenant T --expires 30d --out FILE [--max-nodes N] [--measurement HEX]… [--label L] [--key tenant.pem [--key-password-file F]]`:
  draws the credential here, registers its public key, writes it 0600 with
  its sidecar. `--expires` is `<n>s|m|h|d`, from 1s to 365 days
  (`enrolment_credential.MAX_LIFETIME_SECS`): a longer one
  is refused when the command line is read (exit 2, `a credential lives from
  1s to 365d`), on `issue` and `renew` alike; `--key` is
  required for a tenant that signs.
- `renew --credential FILE --expires 30d [--label L] [--key …] [--keep-previous]`: the
  successor (same tenant, bound and scope, from the sidecar), then the
  previous one revoked unless `--keep-previous`.
- `resign --credential FILE --key CURRENT.pem [--key-password-file F]`: after a key rotation.
- `list [--tenant T]`, `revoke ID [--revoke-enclaves]`,
  `require --tenant T [--force]` (one-way), `policy --tenant T`.

Exit 1 with the reason on a refusal; the credential is never printed.

Since 1.1.2:

- `--ca-cert FILE` (common to every subcommand): the control plane's CA
  certificate (PEM), when a private CA issued its TLS certificate; the
  token request and every call go through it. Refused with `--insecure`
  (exit 1, `[!!] --insecure and --ca-cert: give one or the other. ...`),
  before anything is sent.
- `list --json` and `policy --json`: the listing (a JSON list, one object
  per credential, `credential_id` among its keys) and the policy (a JSON
  object, `tenant_id` among its keys). Both already print JSON; the flag
  says so to a script and changes nothing in the output.
- `--tenant-id` is the same option as `--tenant` (`issue`, `list`,
  `require`, `policy`); `--cp` defaults to `OCCAM_CP`, `--client-id` to
  `OCCAM_CLIENT_ID`, a flag winning ([Every command](#every-command)).

## The `occam-firmware` command

`occam.firmware`: `list [--json]`, `fetch REF --out FILE`
(verified by hashing), `verify FILE [REF] [--sha256 HEX]` (offline with
`--sha256`, against the listing with `--cp`), and `publish --file OVMF.fd
--tee-type SEV_SNP|TDX --name N --version V --build-recipe R [--profiles
a,b | --profiles-from DIR] [--env-file ENV |
--client-secret-file F | --username U --password-file F] [--client-id ID]`
(an administrator: `occam-operator-cli`, its secret
`OCCAM_OPERATOR_CLI_SECRET` of the deployment's `.env`, client_credentials;
`occam-dashboard` refuses the password grant). Two more operator
subcommands, with the same administrator options: `usage SHA256 [--json]`
(who runs on a firmware) and `unpublish SHA256 --yes
[--acknowledge-not-recorded]` (a superseded firmware nothing uses; nothing is
sent without `--yes`). Every subcommand that reaches the service takes `--cp`,
`--ca-cert`, `--insecure` and `--allow-http`.

## The `occam-host` command

`occam.host`, run on the TEE server itself (Linux, as root), with the host
scripts the package carries (`occam/_host/`, run by the `bash` on `PATH`).
It never reboots and never touches the BIOS. The procedure:
[Check and prepare a TEE server](../attestation-service/how-to/check-and-prepare-a-server.md).

- `audit [--openstack] [--json]`: read-only. The platform audit (CPU,
  kernel and its command line, the SEV-SNP or TDX state the kernel
  reports, on a TDX host SGX, the registration with Intel and the quote
  service, swap, the network services attestation needs, and since 1.1.2
  section 9e, *Unattended upgrades (needrestart)*: PASS when
  `/etc/needrestart/conf.d/occam.conf` keeps needrestart from restarting an
  `occam-*` service after an unattended upgrade, INFO when needrestart is
  not installed, WARN when the file is missing or differs, never a FAIL),
  then what is left to do (on AMD each item `OK`, `TODO`, `REBOOT`, `BIOS`
  or `REFUSED`, a `needrestart` item among them).
  It ends with one verdict: `oCCAM READY - TEE type: <type>`, `oCCAM NOT
  READY`, or `oCCAM PARTIAL` (no failed check, no TEE device yet). `--json`
  prints one JSON document instead of the report: `verdict` (`READY`, `NOT
  READY`, `PARTIAL`, or `unknown` when no verdict line was read),
  `tee_type`, `counts`, `findings` (each FAIL and WARN line), `items` and
  `left` (the AMD check's: `[]` and `null` on Intel) and `tcb_posture` (the
  platform against the security bulletins, `null` when not judged). Exit 0
  only when the audit said `oCCAM READY` and the check ran to its end.
  `--openstack`: an OpenStack Nova SEV-SNP compute host (AMD only).
- `configure [--openstack --cp URL] [--dry-run | --yes]`: prints its plan
  (the platform script's dry run) and changes nothing without `--yes`;
  with `--yes`, as root, the plan again, then applied. `--dry-run` prints
  the plan alone. Without either it prints the plan and exits non-zero.
  `--openstack` requires `--cp https://<domain>`, the control plane the
  AmdSev firmware of a Nova-launched cVM is fetched from (`occam-firmware`,
  verified by its SHA-256); `--cp` without `--openstack` is refused. Its
  exit status is the scripts'. Run it again after the reboot it asks for.
  Since 1.1.2, on AMD (with or without `--openstack`) it writes
  `/etc/needrestart/conf.d/occam.conf` when needrestart is installed and
  the file is missing or differs (the dry run prints its text); on Intel it
  does not, and the audit's WARN gives the line to write by hand.
- `scripts --out DIR [--force]`: writes the host scripts and the cVM
  launcher `image-guest.sh` to `DIR`, to read or run by hand (`sudo
  ./host-tee.sh --audit`); a file of the same name that differs is
  overwritten only with `--force`.
- `version`: the SDK's version and each script's SHA-256.

## The `occam-k8s-controller` command

`occam.k8s_controller`, *run against the service and a k3s server, a
revoked node seen cordoned (as the server declares it)*. For a pool of confidential Kubernetes
nodes (cK8S: the node is the enclave, the Kubernetes server is untrusted):
it listens to your tenant's revocation stream as your tenant, finds the
Kubernetes node of each revoked enclave by its node id (the image node's
`OCCAM_NODE_ID`, read back out of the stored `node_id` by `agent_node_id`),
and asks `kubectl` to cordon then drain it. What protects your workloads is
the node's own fence; the cordon and the drain free the capacity, and the
server may ignore them. Required: `--cp`, `--tenant`, `--client-id` (your own
client: its token must name `--tenant` as `tenant_id` and carry no
`occam-admin` role, or it is refused at start, an administrator's stream
being the system tenant's), `--client-secret-file` (only its owner may read
it). Optional: `--ca-cert`, `--insecure` (a lab only), `--kubectl`, `--kubeconfig`,
`--context`, `--node-name-pattern`, `--drain-timeout` (120), `--skip-wait-seconds`
(60: kubectl stops waiting for a pod that far past its deletion time, as on a
node whose own fence stopped its kubelet), `--force-unmanaged`,
`--resync-secs` (300), `--once`, `--dry-run`. Run it outside the cluster, never
with its secret in a Kubernetes Secret. It runs `kubectl get`, `cordon` and
`drain` only: no CRD, no uncordon, no node deletion. A node an administrator
reinstated (a new enclave, not revoked, with the same node id) is left alone.

## The `occam-k8s` command

`occam.k8s` and `occam.k8s_host`, *run against the service, SEV-SNP
and Intel TDX VM hosts and a k3s server: `node-image build`, `register`,
`credential issue`, `node add`, `status`, `node remove` and `net set`
observed; the other subcommands never run against the service*. A pool of
confidential Kubernetes nodes (cK8S: the node is the enclave), SEV-SNP or
Intel TDX, in a directory (`--pool`). Subcommands: `node-image build` (the
`k8s-node` recipe, then `occam-image build` and `verify`; the recipe's
`--nri` (required), `--allowlist`, `--csi-provider`, `--csi-driver`,
`--occam-k8s-wg`, `--policy-signer`, `--policy-min-epoch`,
`--dp-snp-tcb-floor`, `--qcow2`, `--qcow2-sha256`, `--k3s`, `--k3s-images`,
`--cache`, and `--workload-images FILE`, an OCI image archive put
in the node's measured root for k3s to import, never pulled; and, of
`occam-image build`'s options, `--profile`, `--key-mode`, `--cp`, `--tenant`,
`--region`, `--agent` (these six required), `--ovmf`, `--firmware`,
`--share-releaser-url`, `--acknowledge-operator-access`, `--net`,
`--data-size`, `--image-id`, `--build-container`, `--container-image`,
`--docker`, `--ca-cert`, `--dry-run`), `register` (of `occam-image
register`'s options `--key`, `--key-password-file`, `--policies`, `--ovmf`,
`--firmware`, `--tcb-policy`, `--listen`, `--replace-secrets`,
`--kept-elsewhere`; and `--allowlist FILE`, the network secret's
`--decision-plane-measurement`, `--peer-measurement`, `--peer-without-psk`,
`--wg-psk-from`, `--rotate-wg-psk`, `--cluster-cidr`,
`--egress-registry`, and `--join-server`, `--join-token`, `--join-ca`, three files, all or
none: the join secret `<id>-k8s-join`, its token's CA hash held to the CA file
by `occam.k8s.token_ca_hash_problem` before anything is sent), `credential
issue` (`--nodes` and `--key` required, `--lifetime` 30d,
`--key-password-file`, `--out`) and `credential revoke` (`--id`,
`--revoke-enclaves`), `node add` (`--count`, `--host`, `--host-image-dir`,
`--host-instances-dir`, `--image-guest`, `--ovmf`, `--bridge` for TDX,
`--credential`, `--wait-secs` 600, `--ssh`, `--dry-run`), `node remove`
(`NODE` or `--slot N`, `--forget`, `--keep-instance`,
`--revoke-credential-if-empty`, `--ssh`) and `status` (`--kubectl`,
`--kubeconfig`, `--context`, `--json`; with `--kubectl`, the nodes the server
declares that are another image's of the same cluster listed apart as
`other_images`, never flagged), `net set` (the network secret `<id>-k8s-net` stored again alone,
`--decision-plane-measurement` (1 to 8, required), `--peer-measurement` (0 to
15, the full list each time), `--cluster-cidr` and `--egress-registry` kept
from the last store when not given, `--peer-without-psk` (the recorded ones
still among the peers when not given), `--wg-psk-from POOL` (another pool's
WireGuard preshared key roots), `--rotate-wg-psk` (a new root in use two
hours later), `--releaser-stopped` for a split image;
after each deployment of oCCAM, or to admit another pool's nodes as WireGuard
peers; recorded in `pool.json` as `registered.net`), `join rotate|status`
(`rotate --join-server F --join-token F --join-ca F --key F
[--releaser-stopped]`, `status [--json]`), `allowlist set`
(`--allowlist FILE` or `--clear`, `--policies`, `--key`), `pod-secret
put|delete|list` (`put --name N --file F [--replace] [--key F]
[--legacy-unsigned]`, `delete --name N`),
`csi-driver manifest`, and `upgrade` (`--pool` the pool replaced, `--to` a new pool built, registered and given a
credential, `--host`, `--host-image-dir`, `--host-instances-dir`,
`--image-guest`, `--ovmf`, `--bridge`, `--credential` and `--wait-secs` as
`node add` for the new nodes, `--key`, `--key-password-file`, `--policies`,
`--kubectl` (`--kubeconfig`, `--context`, `--ready-secs` 600, `--drain-timeout`
120, `--no-drain`) or `--no-wait-ready`, one of the two required,
`--to-another-cluster`, `--ssh`, `--dry-run`: each node replaced, waited
`verified` in oCCAM, the only condition of the old one's removal, its newest
passed result naming the new image's measurement, then the old pool's
credentials revoked and its measurement withdrawn by
`occam.measurement_withdrawal`; the same command resumes after a stop, and a
replacement that will never be verified (given up with `node remove --pool
NEW --slot N`, recorded `failed`, or revoked in oCCAM) is stopped, recorded
`failed` and replaced by another at the next run,
`occam.k8s_upgrade.replacement_gone`; `upgrade --pool OLD --abandon
[--dry-run]`, 1.1.0, gives up an upgrade no step has removed an old node in,
its replacements removed and the old nodes untouched), and
`declare-kubernetes --pool DIR` (1.1.0: the pool's image policy
declared a Kubernetes image, for a pool registered before; `register` does
it itself).

**What these commands require** (the SDK's `CHANGELOG.md`, *1.1.0*):
`node-image build` and `python -m occam.k8s_node apply` require
`--policy-signer THUMBPRINT` (a node without a pinned tenant key
takes neither its join nor its network secret; required in every key mode;
`occam-k8s node-image build` without it is a usage
error of the command line, exit 2) and take an optional
`--dp-snp-tcb-floor BL,TEE,SNP,UCODE[,FMC]` (measured into the
node, its agent holds the decision plane's evidence it verifies WireGuard
peers with to that floor; without it no node measurement moves and the
recipe says the node applies no floor); the root `--allowlist` is optional
on every node; `--key-mode whole` needs `--acknowledge-operator-access`, and
`--key-mode customer` (with `--share-releaser-url`) stores no secret of the
pool on oCCAM. `register`, `join rotate` and `net set` sign the join and
network secrets with the tenant key (`occam.k8s_secret_signature`), so
`join rotate` and `net set` require `--key` (and `--key-password-file` for
an encrypted key); `net set --legacy-unsigned` writes an unsigned network
secret for a pool built before, while it is replaced. `pod-secret put`
signs the value too and requires `--key` on a pool built since;
`--legacy-unsigned` for a pool built before. `upgrade` no longer has
argparse require `--to`, `--host`, `--host-image-dir`, `--image-guest`,
`--ovmf`, `--key` and `--policies`: without `--abandon` a missing one is a
usage error (exit 2) before anything is read or sent. Every
subcommand that calls the
service takes `--client-secret-file`, `--client-id` (required),
`--tenant-id`, `--ca-cert`, `--insecure` and `--retries N` (0 to 10,
default 7: a request sent again on no answer or a 502, 503 or 504, never on
a 4xx, a signature read back before it is sent again at the same epoch;
0 turns it off); the control plane is the one the
image was built for. Exit 0, 1 with `STOPPED` and the reason, 2 on a usage
error. What the Kubernetes API declares is labelled `declared by the
Kubernetes server, not attested` and decides nothing. `occam.k8s_controller.Kubectl.nodes`
reads it (`kubectl get nodes -l occam.ovhcloud.com/node=occam -o json`).
[A pool of confidential Kubernetes nodes](11-kubernetes-nodes.md) is the procedure.

## Withdrawing a measurement

`occam.measurement_withdrawal`, the one
implementation of the withdrawal of a measurement from a tenant, policies
first (a policy the value is the only measurement of retired with
`retire_emptied`), then the whitelist, both signed sets re-signed.
`examples/withdraw_measurement.py` is a command line over it. A policy set
left unsigned whose stored digests are not your file's, with nothing to
touch, is refused `set_unsigned` (exit 1); the same set whose digests are
your file's is signed again; a whitelist row written between the check and
the removal is refused `whitelist_unexpected` (exit 1). `occam-k8s upgrade`
calls it.

- `withdraw_measurement(client, key, policies, measurement, *, tenant_id=None,
  revoke_stale=False, retire_emptied=False, abandon_secrets=(),
  allowed_rows=None, log=say) -> WithdrawResult`: `policies` is your definitions file (a JSON list or
  `{"policies": [...]}`), written back when a policy is retired or updated.
  `WithdrawResult`: `measurement`, `revoked_stale` (the stale enclaves
  revoked), `retired`, `updated` (policy names), `policy_set_epoch` and
  `whitelist_epoch` (`None` when that set was not re-signed).
- `withdraw_measurements(client, key, policies, measurements, *, ...)`
 , the same parameters with a list of
  values: every value checked first (the first refusal stops the run,
  nothing changed when it comes at the check), the policies listing any of
  them updated or retired and the policy set signed once, then every row
  removed and the whitelist signed once. `withdraw_measurement` is this with
  one value. The result's `measurements` lists the values.
  `examples/withdraw_measurement.py --unused [--keep HEX ...] [--apply]`
  chooses the values (every row no enclave uses, but a `--keep`, a row
  whose usage is not reported, a value of a policy holding a secret not named
  with `--abandon-secret`, and without `--retire-emptied` a value that would
  empty a policy), prints that plan and calls it only with `--apply`.
- `WithdrawRefused(OccamError)`: `.reason`, one of `REASONS`
  (`bad_measurement`, `not_signer`, `not_listed`, `no_usage`, `stale_unknown`,
  `live_enclaves`, `stale_enclaves`, `only_measurement`, `policy_missing`,
  `secrets_held`, `came_back`, `usage_after_revoke`, `digests_differ`,
  `whitelist_mismatch`, `set_unsigned`, `whitelist_unexpected`), and `.exit_code`, 3 for `secrets_held` (a
  retirement that would leave a secret nobody named in `abandon_secrets`
  unreleasable; nothing changed), 1 otherwise. The client's own `ApiError`
  is not wrapped.
- A run stopped between a write and its signature (a policy retired or
  updated and the policy set not signed yet; the value removed and the
  whitelist not signed yet) leaves the tenant's attestations, or its
  enrolments, refused. `withdraw_measurement` first reads the policy set's
  `signature_matches_current_set`: `false` with the service storing exactly
  the policies of `policies`, the set is signed again at the next epoch even
  when nothing is left to touch; `false` otherwise, `set_unsigned` before
  anything changes. `reseal(client, key, policies, *, allowed_rows,
  tenant_id=None, log=say) -> WithdrawResult` is that check alone, for a
  caller that finds the value already off the whitelist: it signs again a
  policy set or a whitelist left unsigned, and changes no policy and no row.
- A whitelist row is signed only when it was read as vouched for: step 2
  signs the rows read at step 0, less the value; `reseal` signs only when
  every row held is in `allowed_rows` (required: the rows the caller read
  before the withdrawal, less the value); `withdraw_measurement(...,
  allowed_rows=...)` refuses at step 0, before anything changes, a row
  outside them under a whitelist the tenant has not signed. Each refuses
  `whitelist_unexpected`: a row written meanwhile is never signed with the
  tenant's key. Since 1.1.0, under a
  whitelist the tenant has not signed at step 0
  (`signature_matches_current_set` false, for instance a row an operator
  wrote with `acknowledge_unsigned` before the run), `allowed_rows=None`
  vouches for no row: any row left after the withdrawal refuses
  `whitelist_unexpected` at step 0, every such row named in full. Name the rows you
  checked (`allowed_rows`, or `examples/withdraw_measurement.py --vouch-row
  HEX`), or sign the whitelist yourself first (`occam.tenant_signing.sign_whitelist`).
  Under a signed whitelist nothing changes. Each row a signature covers is
  logged in full (`  signed <hex>`).
- `LIVE_ENCLAVES_TEXT`: the sentence of the `live_enclaves` refusal, which
  operators' scripts match to retry while an old node still heartbeats.
- `normalise_measurement(measurement) -> str`: the value as the whitelist
  lists it, lower case, 64 or 96 hex, else `WithdrawRefused`
  (`bad_measurement`).

## Errors and refusals

| Raised | When | What to do |
|---|---|---|
| `ValueError` | the SDK refused your input before sending anything (a measurement's length, an unknown revocation reason, SEV-SNP arguments with `tee_type="TDX"`, a naive `datetime`) | read the message: it names the argument |
| `AuthError` | the token endpoint refused or was unreachable | [Install, errors](02-install-and-authenticate.md#errors-and-refusals) |
| `ApiError` / `NotFound` | the service answered non-2xx (`.status`, `.error_code`, `.request_id`) | [Troubleshooting](07-troubleshooting.md#error-codes-a-tenant-meets) |
| `VerificationError`, `RevocationCheckFailed`, `UnknownSignerKid` | a check of a result, a policy claim, a revocation answer or a signer evidence failed | refuse; [Troubleshooting](07-troubleshooting.md#verification-verificationerror) |
| `EnableRefused` | a precondition of `enable_signed_policies` did not hold | [Troubleshooting](07-troubleshooting.md#safe-enablement-enablerefused) |
| any other `OccamError` | a module's own refusal (`ImageError`, `K8sError`, `BundleError`, `SignatureRefused`, `FirmwareError`, ...) | read the message; `except occam.OccamError` catches them all |
| `occam.k8s_join`'s `JoinRefused`, `JoinIncomplete`, `NetRefused`, `NetIncomplete`, `ServerUnavailable` | a join or network secret refused | catch them by name: they are not `OccamError`s ([Errors](#errors-occamerrors)) |

## Security notes

- The Relying Party modules (`occam.verify`, `occam.signer_evidence`) need
  no credential: never give a Relying Party an `OccamClient`.
- `verify_tls=False` and the examples' `--insecure` disable certificate
  checking: labs only.
- `evidence_measurement` and `--decision-plane-measurement-from-cp` trust
  the operator's current decision plane, whatever its build; pin a value you
  reproduced or received out of band instead.
- `get_attestation_jwt` returns a token from the service: verify it like any
  other.

## Related pages

- [API reference](../attestation-service/reference/api-reference.md) - the
  HTTP contract behind every method
- [Troubleshooting](07-troubleshooting.md) - every message, with its source
- [Limits and guarantees](08-limits-and-guarantees.md)

## Not yet available

- **`rotate_ca`, and the CA rotation's fields in `get_ca` (`epoch`,
  `subject`, `previous`, `bundle_pem`) and `list_certificates` (`issuer` as
  the CA's subject, `ca_epoch`), against the live service**: built and
  tested; the service side was observed through `curl` (a planned
  and a compromise rotation, a request sent again refused `409`,
  `GET /pki/ca` read); these methods have not run against it. See
  [Keys and trust](../attestation-service/reference/keys-and-trust.md#5ter-rotating-a-tenant-ca).
- **`since=` and `until=` of `enclave_history` and `list_attestations`
  against the live service**: built and tested against a stand-in that
  filters as the service's handler is written; neither the methods nor the
  service's `?from=` and `?to=` have been observed on the live service.
- **`list_attestations(fail_code=…)` against the live service**: built
  and tested. The service side is observed - the records'
  `fail_code` and the `?fail_code=` filter read through this SDK's
  transport, against its `FAIL_CODES` - but the method itself has not run
  against it. (`occam.relying_party_nonce` and
  `result_lifetime_from_discovery` have.)
- **`start_audit_export` and `audit_export` against the live service.**
  Tested against a stub in the handlers' shape; never run live.
- **`release_split_secret.py store` against the live service.**
  `relying_party_verify.py`, `verify_decision_plane.py`, the `release` of
  `release_split_secret.py` and `occam-doctor` have run against a live
  control plane and passed; `store` writes a secret and has not.
- **`occam-image register --kept-elsewhere` against the live
  service.** Tested against stubs only; `register` sends what it sends
  without the option, and only its checks of the local files differ.
- **The methods and commands 1.1.0 adds against the live service**, but
  for what the release's wheel was run against the live service with:
  `verify_audit_chain_all`,
  `tenant_inventory`, `purge_tenant`, the bundle and key-mode
  supersessions, `declare_policy_image_kind`, `occam-k8s upgrade --abandon`
  and `declare-kubernetes`, `occam.inference_node apply --policy-signer`
  and a releaser with `--release-log-min-index`, `--max-statement-age` or
  `--min-dp-snp-tcb` were tested against stubs in the service's shapes, not
  run against the service by a customer.
- **`occam.firmware` and `occam-firmware`** (list, fetch and verify the
  firmware the control plane publishes; `--firmware` in `occam-image` and
  `onboard_tenant.py`): built and tested; the service side is
  observed, and `occam-image --firmware`'s fetch has run against it; the
  other commands have not been run by a customer. Described in the SDK's
  `README.md` and in
  [Obtain and verify the firmware](../attestation-service/how-to/obtain-and-verify-firmware.md).
