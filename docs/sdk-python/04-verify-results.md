---
title: "Verify results"
excerpt: "Relying Party: verify an Attestation Result with public GETs only, pin the signed policy, look up revocation, and check the key that signed it"
updated: 2026-12-18
status: built
---

# Verify results

> **Status: built.** Verified against the live control plane: the checks
> below accepted a genuine result of the enclave of
> [Enrol your enclave](03-enrol-your-enclave.md) and refused a tampered
> token and a build that was not the tenant's; `discover`,
> `check_revocation`, `check_certificate_revocation` and
> `result_lifetime_from_discovery` answered against the service with the
> 1.1.0 wheel; with several decision-plane guests, the signer-evidence check
> by `kid` accepted only the key the result named. `occam.signer_evidence`
> is also tested against a **real** AMD EPYC (Turin) report.

**This page is for** a Relying Party - any service that must decide whether
to trust a workload: verify an Attestation Result with public `GET`s only,
pin the policy you signed, look up revocation, and check who holds the key
that signed it.

## Before you start

- `occam-sdk` installed ([Install](02-install-and-authenticate.md)). A
  Relying Party needs **no** credential: do not give it one.
- From the tenant (often yourself): the issuer (`https://<domain>/api`), the
  tenant id, the 96-hex measurements of its builds, the tenant key's
  thumbprint (`signer`), the policy digests and the minimum `set_epoch`.
- In `tee` mode, the decision-plane measurement, recomputed by you from the
  operator's launch bundle ([below](#the-decision-planes-measurement)) or
  taken from the operator's publication.
- A result to check: `client.get_attestation_jwt(id)` on the tenant side, or
  the token your workload hands you.

## What a Relying Party needs

Nothing secret. Two public documents under the issuer, and a few decisions
that are yours:

```text
 Relying Party                                  oCCAM (public, no credential)
 ─────────────                                  ─────────────────────────────
 GET /.well-known/attestation-service ────────► issuer, audience[], result_signer,
                                                jwks_uri, revocation_uri,
                                                signer_evidence_by_kid_uri
 GET {issuer}/.well-known/jwks.json ──────────► the result key(s)
   verify(token, jwks, VerifyOptions(issuer, audience, expected_nonce))
     ES256 only, kid, signature, iss, aud, exp/iat (+leeway), nonce
   policy_result == "pass"
   cpu_claims.measurement ∈ YOUR builds
   tenant_id == yours
   require_signed_policy(signer, digests, min_set_epoch)
 GET {issuer}/.well-known/revocations/{jti} ──► revoked | not_listed
 (tee mode) GET …/signer-evidence?kid=<kid> ──► report + jwk: verify, then trust ONLY that key
```

## The check, in full

```python
# the Relying Party; no credential anywhere
import time
from occam import (VerificationError, VerifyOptions, audience_from_discovery, check_revocation,
                   discover, fetch_jwks, require_signed_policy, verify_result)

ISSUER = "https://<domain>/api"   # https://<domain>/api by default: never guess it
disco = discover(ISSUER)                          # refused unless disco["issuer"] == ISSUER
AUDIENCE = audience_from_discovery(disco)         # published as a list; the default is [issuer]
if not AUDIENCE:
    raise SystemExit("several audiences, or none: choose yours and set it here")

MY_TENANT = "<your tenant uuid>"
MY_BUILDS = {"<96 hex: m['mrenclave'] from compute_measurement>"}
SIGNER = "<your tenant key's signer_thumbprint>"
DIGESTS = {"prod": "<policy_digest of your 'prod' definition>"}
MIN_EPOCH = 1                                     # the set_epoch you last signed
MAX_AGE = 300                                     # seconds; see "The nonce" below

def trust(token: str) -> dict:
    result = verify_result(token, fetch_jwks(ISSUER),   # refuses a result that is not a pass
                           VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=None))
    if result.other.get("tenant_id") != MY_TENANT:
        raise VerificationError("a result for another tenant")
    if (result.measurement or "").lower() not in MY_BUILDS:          # read from cpu_claims
        raise VerificationError(f"measurement {result.measurement} is not one of my builds")
    if result.tcb_status not in ("NotPublished", "UpToDate"):
        raise VerificationError(f"tcb_status {result.tcb_status}")   # Unknown = a fault
    if time.time() - result.iat > MAX_AGE:
        raise VerificationError("result older than I accept")
    claim = require_signed_policy(result, signer=SIGNER, digests=DIGESTS, min_set_epoch=MIN_EPOCH)
    revocation = check_revocation(result)          # no answer raises RevocationCheckFailed
    if revocation.revoked:
        raise VerificationError(f"revoked: {revocation.reason} at {revocation.revoked_at}")
    return {"enclave": result.sub, "policy": claim["name"], "epoch": claim["set_epoch"]}
```

Each step, and why:

- **`VerifyOptions` has no default** for `issuer`, `audience` or
  `expected_nonce`, the same rule as the Rust `occam-verify`: a defaulted
  field is a decision nobody made. `leeway_seconds` defaults to 120, clock
  tolerance rather than a security decision.
- **`verify_result` accepts ES256 only.** It refuses `none`, `HS256` and any other
  `alg` whatever the header says, and it looks the key up by `kid`. A
  refusal is a `VerificationError` whose message **names the rule** (see
  [Troubleshooting](07-troubleshooting.md) for every message).
  `occam.verify_result` is the package-level name of `occam.verify.verify`;
  `occam.verify` is the module, which also holds `VerifyOptions`,
  `require_gpu` and the other checks.
- **A result that is not a pass is refused.** The service also signs a
  result for an enclave it refused (`policy_result` `fail`): it is genuine
  and says "refused". `verify_result` raises `occam.verify.PolicyNotPassed`
  (a `VerificationError`, naming the result's `fail_code`) for any
  `policy_result` other than `pass`; `VerifyOptions(..., allow_failed=True)`
  returns such a result, to inspect a refusal.
- **https only.** `fetch_jwks`, `discover`, `check_revocation` and
  `fetch_signer_evidence` refuse a plain `http` URL (`allow_http=True` is
  for a local test server), follow no redirect to plain `http`, and read at
  most 1 MiB of an answer.
- **`aud`** is set per **deployment** (`OCCAM_ATTESTATION_AUDIENCE`, default
  the issuer), not per Relying Party. Read it from the discovery document,
  which publishes a list: `audience_from_discovery` returns its one element,
  and `None` when there are several or none, so that you choose.
  Guessing the control plane's URL fails: the issuer carries `/api`.
- **How long a result can live**: `result_lifetime_from_discovery(disco)`
  returns `ResultLifetime(min_secs, max_secs,
  default_secs)` - every result's `exp − iat` lies between the first two,
  and `max_secs` is how long a revoked result stays valid for a Relying
  Party that does not look up revocation. The service publishes it
  (60 to 86400 s, 3600 by default).
  `None` from an older service, whose EAT profile says
  `token_lifetime_secs: 3600` instead: that constant is not a result's
  lifetime. Read each result's own from `exp` and `iat`.
- **The measurement** is the whole digest in hex - 96 characters for
  SEV-SNP and TDX - in `cpu_claims`, under EAT profile v2 (a result from an
  older service may carry only the first 64 hex of a SEV-SNP measurement).
  Compare it whole with your builds, never a prefix.
  `result.measurement` reads it there, and
  `result.tcb_status` likewise. `policy_result == "pass"` alone would
  delegate the decision entirely to whoever can edit the policy.
  `result.signer` reads a top-level claim the service does not emit and is
  `None`: the tenant's signer is `result.signed_policy["signer"]`, which
  `require_signed_policy` checks for you.
- **`tcb_status`**: on SEV-SNP it is `NotPublished` on every result, because
  AMD publishes no TCB statement. Do **not** require `UpToDate` (it never
  comes on this path), and refuse `Unknown`, which means a fetch fault. To
  apply your own floor, read the decoded AMD levels in
  `cpu_claims.snp_tcb` (`reported`, `current`, `committed`, `launch`, each
  `{bl, tee, snp, ucode}`) - `result.snp_tcb`. On TDX,
  `result.intel_tcb` is what Intel's verdict rests on: the `level` matched
  (Intel's `status`, `tcb_date`, `advisory_ids`), the `tcb_info` document's
  dates, `tdx_module` and `qe_status`; refuse a listed advisory or a
  `tcb_date` older than you accept from it. On TDX, `tcb_status` is Intel's
  verdict from its standard TCB information, so `UpToDate` is the value to
  require there for `tcb_status`; it does not say the platform meets every
  advisory Intel has published, since Intel publishes new levels first in
  an early feed the standard one lags (the posture below is where that
  shows). On SEV-SNP `result.intel_tcb` is `None`, which is an
  absence, not a pass.
- **`measurement` on TDX** is the TD measurement, `SHA-384("occam/tdx-td/v1\0"
  ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`, and `result.tdx` the five registers
  (`mrtd`, `rtmr0`..`rtmr3`, lower-case hex); a result from an older
  service may carry the MRTD alone and no `tdx`. Pin the TD measurement;
  `occam.tdx_measurement.claims_agree(result.other["cpu_claims"])`
  recomputes it from the registers, independently of the service, and is
  `False` when they are absent. When a TD stops matching, the registers say
  which part moved (RTMR1: the kernel; RTMR2: command line or initrd;
  RTMR0: the launch configuration). RTMR3 is covered by nothing.
- **`require_signed_policy`** refuses when the `policy` claim is absent:
  your tenant signs its policies, so a result without the claim means the
  key was removed or the service stopped applying them. It then checks
  `signer` (a key registered in your place shows here), the digest you
  signed for that name (a policy you did not intend for this workload), and
  `set_epoch ≥ MIN_EPOCH`. The service records its epoch floor where the
  application's database role cannot lower it through its grants, and
  reads it after a restart; every service pins its search path at
  connection, so that role cannot hide the table behind one of its own. A
  replay is refused after a restart (verified); the database superuser
  could still lower the floor, so pin the epoch all the same.
- **A SEV-SNP TCB floor of your own**: `require_snp_tcb(result, "0,0,6,0")`
  holds `cpu_claims.snp_tcb.committed`
  to it, component by component, the rule of the operator's floor, and
  (1.1.0) `snp_tcb.signing` too, the level of the key
  that signed the report, when the result names it; it refuses a TDX result,
  so call it for your SEV-SNP results. A result of a service without
  `signing` is held at `committed` only:
  [Trusting the verifier](../attestation-service/reference/trusting-the-verifier.md).
  AMD numbers each processor generation on a scale of its own, so the floor
  may also name a level per generation, as the region's does:
  `require_snp_tcb(result, "Turin=0,0,1,71;Siena=0,0,30,0")` holds the result
  to the level of its platform (`occam.snp_platform_of(result)`, read from
  `cpu_claims.tcb_posture.platform`: Milan, Genoa, Siena or Turin) and refuses
  a platform your floor does not name.
  The region's minimum per generation: [the table below](#the-minimum-sev-snp-tcb-per-processor-generation).
- **Which platform ran it**: `occam.snp_platform_of(result)` names the
  processor family the verifier read, SEV-SNP `Milan`, `Genoa`, `Siena` or
  `Turin`, TDX the Xeon family of the FMSPC (`Sapphire Rapids`,
  `Emerald Rapids`, `Granite Rapids`, ...); `None` on a result of a service
  that predates the claim (on SEV-SNP the KDS generation then stands in,
  where a Siena part reads `Genoa`). A label: nothing is decided on it.
- **Is the platform patched?** AMD publishes no TCB status for SEV-SNP;
  its security bulletins say, per processor generation, the TCB level that
  fixes them (AMD-SB-3059: `TCB[SNP] = 8` on Turin, with the firmware
  package TurinPI_1.0.0.C). oCCAM keeps those values in a bulletin baseline,
  which this SDK ships, and a result names the platform's posture against it,
  `cpu_claims.tcb_posture`: `current`, `behind` or `unknown` (a generation a
  bulletin gives no value for is never `current`), and per bulletin `met`,
  `behind` with the components it misses, or `no_value`. A bulletin that
  leaves a generation out, AMD believing it not affected, says so in the
  baseline (`not_affected`), and that generation is `met` on it. On SEV-SNP the
  level judged is the lowest of `committed`, `launch` and `signing`, so a
  guest started before a firmware update stays `behind` until relaunched. On
  TDX, the service judges exactly as SEV-SNP,
  against the baseline's Intel entries (the level that fixes each `INTEL-SA`
  advisory per platform family, FMSPC, read from Intel's early TCB
  information): the level judged is the PCK certificate's SGX components and
  PCESVN and the TD report's `TEE_TCB_SVN` (`level` `pck_and_tee_tcb_svn`),
  `missing` names the TDX parts below (`sgx`, `pcesvn`, `tdx`,
  `tdx_module`), and an FMSPC the baseline does not cover is `unknown`. The
  SDK reads both forms (a stored result of before carries Intel's verdict,
  `level` `intel_tcb_level`), and its recomputation of a TDX result is the
  new rule.
  `result.advisories()` lists what the result says;
  `occam.tcb_posture.list_advisories(result)` recomputes it from the
  result's own TCB levels against the baseline you hold and reports a claim
  that disagrees; `require_tcb_posture(result, advisories=["AMD-SB-3059"])`
  or `require_tcb_posture(result, current=True)` refuses a platform behind,
  naming the components it misses and the firmware to install. The posture
  states compliance with oCCAM's baseline, which a person keeps from the
  vendors' bulletins: it is not a statement by AMD or Intel. The claim names
  the processor generation (`Turin`, `Genoa`, `Milan`) the recomputation
  uses; a result of a service that does not write the claim yet is
  recomputed only when you pass it, `generation="Turin"`.

  ```python
  # the Relying Party
  from occam.tcb_posture import list_advisories
  from occam.verify import require_tcb_posture

  for a in list_advisories(result):
      print(a.id, a.status, a.missing, a.firmware, a.url)   # AMD-SB-3059 behind {'snp': 8} TurinPI_1.0.0.C ...
  require_tcb_posture(result, advisories=["AMD-SB-3059"])  # VerificationError when behind
  ```
- **Revocation** is a public `GET`. `revocation_url` builds it and does not
  call it, so `verify` works offline; `check_revocation` is the
  call, and returns a `RevocationStatus`. `not_listed` means "this control
  plane has not revoked this `jti`". It is also the answer for a `jti` that
  was never issued, so it is not an endorsement. No answer is not that
  answer: a 503 (the service cannot read its list and says so), any other
  status, or a body that is not the service's answer about this `jti`
  raises `RevocationCheckFailed`, a `VerificationError`, so `trust` above
  refuses. A result lives for the
  deciding policy's `attestation_ttl_secs` (within [60, 86400] s; 3600 s
  when its row could not be read): read `exp`. `nbf` equals `iat` in every
  result; `verify` refuses
  an `nbf` in the future beyond the leeway. If you skip the lookup, a revoked
  result stays valid for you until `exp`. Certificates have their own
  lookup, `/.well-known/revocations/certificates/{serial}`:
  `check_certificate_revocation(ISSUER, peer_cert.serial_number)` if you
  terminate an agent's mTLS yourself - chain validation accepts a
  superseded certificate until its `notAfter`, this lookup does not.
- **`discover`** refuses a document whose `issuer` is not the one you
  asked, an `audience` that is not a list, and a document without
  `jwks_uri`. Served at the domain's root, the document names
  `https://<domain>/api`: that is the `iss` of every result, and the value
  to pin.

## The minimum SEV-SNP TCB per processor generation

The service refuses, before any policy, a SEV-SNP platform below the minimum
of its own processor generation (`OCCAM_ERR_008`). The minimum is the
region's, and it rises: the operator raises it once the region's hosts run a
newer AMD firmware, so a platform admitted today can be refused after the
next raise. **The value in force is always the one the service publishes**,
`snp_tcb_floor.by_generation` in its discovery document:

```bash
curl -s https://<endpoint>/.well-known/attestation-service | python -m json.tool
```

This table is that value for each region, checked against the running
service before every SDK release; a raise moves it in the next release.

<!-- snp-floor-table region=eu-west-gra -->
| Generation | Processors (CPUID family, models) | Minimum TCB in `eu-west-gra` (`bl,tee,snp,ucode[,fmc]`) | AMD-SB-3059 fixed at (bulletin baseline) |
|---|---|---|---|
| Turin | EPYC 9005 (1Ah, 00h-1Fh) | `0,0,1,71` | `snp=8` (TurinPI_1.0.0.C) |
| Genoa | EPYC 9004 (19h, 10h-1Fh) | `0,0,30,0` | `snp=30` (GenoaPI_1.0.0.K) |
| Siena | EPYC 8004, and Bergamo EPYC 97x4 (19h, A0h-AFh) | `0,0,30,0` | no value in the bulletin |
| Milan | EPYC 7003 (19h, 00h-0Fh) | `0,0,31,0` | `snp=31` (MilanPI-SP3_1.0.0.L) |
| Venice | EPYC 9006 | refused: not admitted | - |
<!-- /snp-floor-table -->

Read it so:

- **The minimum is what the region admits at all, not "patched".** Each
  component is compared on its own (`bl` boot loader, `tee` PSP OS, `snp`
  SEV-SNP firmware, `ucode` microcode, `fmc` Turin's first mutable code);
  the level held is the lowest of the report's `committed`, `launch` and
  `signing`. A platform at the minimum can still be behind a security
  bulletin: on Turin the minimum's `snp=1` is below AMD-SB-3059's `snp=8`,
  so such a result passes and its `cpu_claims.tcb_posture` says `behind`.
  `require_tcb_posture(result, advisories=["AMD-SB-3059"])` (below) refuses
  it on your side.
- **A generation has its own scale**: `snp=30` on Genoa and `snp=1` on Turin
  say nothing of each other. A generation the region does not name is
  refused (`snp_generation_not_admitted`), Venice among them.
- **Siena** is a generation of its own for the minimum and the platform
  shown, while AMD KDS issues its keys under Genoa's root.
- **Your own minimum** can only be stricter: pass the region's value, or a
  higher one, to `require_snp_tcb`, e.g.
  `require_snp_tcb(result, "Turin=0,0,8,71;Genoa=0,0,30,0")`.

## The nonce, and why the example passes `None`

`expected_nonce` binds a result to **your** request. `POST /v1/attest`
accepts a `nonce` and the service echoes it into `nonce` and `eat_nonce`,
under its signature. Which results carry one:

- **The periodic results**, the ones `list_attestations` and
  `get_attestation_jwt` return: **none**. The agent attests on its own
  schedule and has no nonce of yours to send. For these, `None` is the only
  value that works, and it means you accept a result that can be replayed
  for its lifetime.
- **A result your share releaser asked for**: the agent fetches a nonce from
  the releaser's `GET /nonce`, attests afresh with it, and
  `occam-share-releaser` refuses a token whose `eat_nonce` it did not issue
  or has already spent. Verified.
- **A result for your workload's own Relying Party**, carrying a nonce you
  chose, through the agent's workload socket (`OCCAM_AGENT_SOCKET`: a local
  Unix socket, served only when the agent is started with it set, where a
  workload posts `POST /attest` with `{"nonce": …}`). Verified on real
  hardware: two nonces in two results verified with a published key, each
  carrying its own.

**The form a nonce must have** (enforced by the service and the agent):
11 to 86 characters of base64url without padding, the
canonical encoding of 8 to 64 bytes. Draw one with
`occam.relying_party_nonce.new()` (32 random bytes, 43 characters - what a
share releaser issues), and `occam.relying_party_nonce.check(nonce)` names
the rule another breaks (`"alphabet"`, `"length"` or `"encoding"`). The
service refuses any other `400 OCCAM_ERR_014` before the agent's quote is
spent, and the agent's socket answers `422` (a 3-byte nonce, for example);
the SDK's check is a separate implementation of that rule, held to the
service's vectors.

```python
from occam import relying_party_nonce as rpn
nonce = rpn.new()                      # hand it to the workload; rpn.check(nonce) is None
result = verify_result(token, fetch_jwks(ISSUER),
                       VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=nonce))
```

**Require that the hardware signed your nonce.** `eat_nonce` equal to yours
says the service echoed it. An agent with attestation binding v2 also
commits its quote to your nonce, the service checks that commitment before
it signs, and the result says `eat_nonce_bound: true`
(`result.nonce_bound`). A result from an agent built before carries your
nonce as an echo only: its freshness then rests on a single-use row of the
service's database, which the operator can write. Once the enclaves you
trust run a current agent, require the claim:

```python
opts = VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=nonce,
                     require_bound_nonce=True)   # refuses a result without eat_nonce_bound
```

`require_bound_nonce=True` without `expected_nonce` is a `ValueError`. Even
without it, `verify` refuses a result that says `eat_nonce_bound` without
carrying a nonce, or with a value that is not a boolean.
`occam.attest_binding` computes the v2 block (`attest_binding_v2`,
`with_relying_party_nonce`), an implementation of its own held to the
service's vectors.

What bounds replay when there is no nonce: the evidence behind every result
is fresh (each report commits to a server nonce spent once), the result
expires, and you can check `iat` against a maximum age of your own
(`MAX_AGE` above) and look up revocation. A Relying Party nonce is echoed by
the service, **not bound into the quote**: it proves when the result was
issued for you, while the quote of the same request commits to the server
nonce.

## The same check from the command line

```bash
# the Relying Party
python examples/relying_party_verify.py \
    --issuer https://<domain>/api \
    --token-file result.jwt --no-nonce \
    --measurement "<96 hex: one of your builds>" \
    --policy-signer "$SIGNER" --policy-digest "prod=$DIGEST" --min-set-epoch 1 \
    --check-revocation
```

`--audience` defaults to the discovery document's, through
`audience_from_discovery`; pass it when that document lists several, or
none. `--measurement` repeats, one accepted build each. `--nonce` takes the
nonce you issued, in place of `--no-nonce`. **Expected output:** exit status
0 when every requested check passed; otherwise the `VerificationError`
message naming the rule that failed, and a non-zero status.

## The decision plane's measurement

**Recommended: take it from the release log.** In `tee` mode you trust a
decision plane by its measurement, and every deployment of oCCAM moves it.
The operator signs, offline, a release statement naming each new
measurement and appends it to a public, append-only log, published in the
deployment's Object Storage bucket under Object Lock, `https://<storage-host>/release-log/` (the discovery
document names it as `release_log`). That address is a base for the SDK, not a page: the bucket cannot be listed, so it
answers `AccessDenied` in a browser, while each file under it (`release-key.pub.pem`, `heads/NNNNNN.dsse.json`,
`entries/NNNNNN.dsse.json`) answers; the SDK probes those names and never lists. Pin the release key once; the log then
gives the measurements to trust, in one call:

```python
# the Relying Party
from occam import release_log, release_statement
keys = [release_statement.load_public_key(open("release-key.pub.pem", "rb").read())]
LOG = "https://<storage-host>/release-log/"
TRUSTED = release_log.trusted_measurements(LOG, keys, min_age_days=7, state="release-log-reader-state.json")
```

It fetches the log, verifies every entry and every head under your key
(each head's root recomputed from the entries), and returns the
measurements of the statements under a verified head, sorted; `min_age_days`
leaves out a statement whose first head is younger (the share releasers'
rule, `occam.release_log.accepted_statements`). A
`min_age_days` above 0 requires `state`, a file the call keeps (0600, the
releaser's `--release-log-state` format): a head's date is the release key
holder's word, which a thief of the key backdates, so the age counts from
the later of that date and this reader's first sight of the statement, and
a log that no longer extends the head it last accepted is refused. Without
a minimum age no state is needed, and the answer is the log as served now
(an older copy at worst, when entries are withheld: fewer decision planes,
never another). A redirect is followed to https only. A log that does not verify raises
`ReleaseLogError`: refuse then, never fall back to the service's word.
`occam-release-log fetch --url https://<storage-host>/release-log/ --out DIR --release-key release-key.pub.pem`
does the same from a shell and keeps a copy. In occam-sdk 1.1.0; built and
tested on the log's first entries.

Take the release key's public half once, from the bucket
(`https://<storage-host>/release-log/release-key.pub.pem`), and **compare its key id
with one you obtained outside the control plane** (the operator's
announcement, your contract): `python -c "from occam import release_statement as r;
print(r.key_id(r.load_public_key(open('release-key.pub.pem','rb').read())))"` must print
`0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY`. The bucket and the control plane are the operator's: neither alone
vouches for the key.

**By value (the fallback).** Pin a measurement you reproduced, re-pinned
after each deployment; a pinned value is
only worth what you know of it. Each deploy of the operator's
publishes, for its measurement, the bytes it is the digest of: the firmware, the kernel,
the initramfs and the command line its guests were launched with. They sit
in an Object Storage bucket under Object Lock, where nothing published can
be changed or deleted, named by the measurement. `occam-dp-bundle` fetches
a bundle and recomputes the measurement with virtee's `sev-snp-measure`,
not with oCCAM's code:

```
# the SDK with its image extra, from PyPI (or: pip install '.[image]' in a checkout)
pip install 'ovhcloud-occam[image]'
# https://<storage-host>/decision-plane: the base of the address GET /.well-known/decision-plane-bundle
# records for the bundle (or: occam-dp-bundle fetch --cp https://<domain>, which reads it there)
occam-dp-bundle fetch --base-url https://<storage-host>/decision-plane \
    --measurement <the value you pin> --out ./dp-bundles
```

It holds each file to the manifest's size and SHA-256 as it arrives, the
bundle to the value you pin, and the value to `sev-snp-measure`'s answer;
any difference is a refusal. `occam-dp-bundle verify DIR --measurement HEX`
checks a directory you already have, and `occam-dp-bundle command DIR`
prints the `sev-snp-measure` command to run it yourself. In Python:
`d = occam.dp_bundle.fetch(base_url, measurement, out)` (the bundle's
directory, `out/<measurement>`) then `occam.dp_bundle.verify(d,
pinned=measurement)`, which returns the lines to print and raises
`BundleError` on the first failure.

**Where the bundle is, from the control plane.** The
control plane records each publication and answers, without a credential,
`GET /.well-known/decision-plane-bundle` (the decision plane in service, or
`?measurement=` the one you ask), which the discovery document names as
`decision_plane_bundle`. So:

```
occam-dp-bundle fetch --cp https://<domain> --measurement <the value you pin> --out ./dp-bundles
```

reads the record (`occam.dp_bundle.discover`), then fetches and verifies as
above, the bucket's `manifest.json` first held to the record (its SHA-256
the record's `manifest_sha256`, its content the record's `manifest`): a
manifest changed after its publication was recorded is refused before any
other file is read (`occam.dp_bundle.fetch(..., record=)`). Give `--measurement`: without it the bundle is checked against the
value the control plane names, which only shows it is self-consistent, and
the command says so. The record proves that an administrator recorded this
address; the bytes recomputing YOUR value is the proof. The hardening report
says, in `transparency.decision_plane_bundle`, whether every decision plane
in service has its bundle recorded, and in
`transparency.secrets_readable_by_operator` how many of your secrets are
stored whole (the operator can read those).

What it proves: which bytes that measurement stands for, which you can read
(`cpio -t < initrd.img`). What it does not: that those bytes come from
oCCAM's sources (the operator's nightly gate rebuilds the archive equal to
the one in service, but no second machine has), nor that the operator runs
them (the guests' SEV-SNP report, verified below, says that).

**Verified**: every deploy publishes its bundle, and `occam-dp-bundle fetch
--cp`, run from outside the operator's infrastructure in a fresh virtual
environment, recomputed the measurement in service equal to the one pinned.

**The same, on a page.** The service serves a public page,
`https://<domain>/transparency`, that
reads this record in your browser, links each file of the bundle, marks what
is published today and what is not, and gives the commands of this section
filled with the service's address. It recomputes nothing: the commands are
the check.

## Who holds the key that signed it

`verify` proves the result was signed by a key in the JWKS. It says nothing
about **who can use that key**. Read `result_signer` in the discovery
document:

- **`okms`**. The key is in OVHcloud KMS, and whoever holds the
  control plane's OKMS credentials, the operator included, can sign a result
  for a quote nobody verified. `fetch_signer_evidence` raises
  `VerificationError` on the `404`. There is nothing more to check. Your
  trust in the verdict is trust in the operator.
- **`tee`**. Each result key was generated inside a measured SEV-SNP guest
  that runs `api-gw`, `verifier-svc` and `policy-engine`. There may be
  several guests (high availability), each with its own key, all booting
  one image and so one measurement. Check the guest that signed **this**
  result, by the `kid` in its header:

```python
import base64, json
from occam.signer_evidence import UnknownSignerKid, fetch_signer_evidence, verify_signer_evidence

TRUSTED = release_log.trusted_measurements(LOG, keys)   # above; or ["<96 hex you recomputed>"]

kid = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))["kid"]
try:
    key = verify_signer_evidence(fetch_signer_evidence(ISSUER, kid),
                                 trusted_measurements=TRUSTED, expected_kid=kid)
except UnknownSignerKid:
    raise VerificationError("no key of this service has that kid: refuse the result")
jwks = json.dumps({"keys": [key.jwk]}).encode()     # this key and NOTHING else
result = verify_result(token, jwks, VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=None))
```

`verify_signer_evidence` checks, in order: the AMD chain (ARK pinned by the
SHA-256 of its public key, for Milan, Genoa and Turin), the report signature
under the VCEK (P-384), the report version (2 to 5), a guest policy with
neither `DEBUG` nor `MIGRATE_MA`, `MEASUREMENT` ∈ **your** list (48 bytes,
no default), `REPORT_DATA == SHA-512("occam/result-signer/v1\0" ‖ 0x04 ‖ X ‖ Y)`
of the JWK, `kid` as the RFC 7638 thumbprint, and last `expected_kid`
against that computed thumbprint. Since 1.1.0 it also checks the three
certificates' validity windows and, with `snp_tcb_floor="bl,tee,snp,ucode[,fmc]"`,
holds the decision plane's committed and launch TCB and the level of the
VCEK that signed to your floor (`--min-dp-snp-tcb` on the releasers). It
uses nothing of oCCAM's. It returns `SignerKey(kid, jwk, report)`.

- **Ask by `kid`.** `fetch_signer_evidence(issuer, kid)` calls
  `GET /.well-known/signer-evidence?kid=<kid>`; a `404` is
  `UnknownSignerKid`. Without a `kid` the service answers the evidence of
  whichever guest took the request, and a result signed by the other guest
  does not verify against it. `expected_kid` is what refuses a server that
  ignored the parameter and answered another key. Verified with two guests:
  only the key the result named was accepted, and an untrusted measurement,
  an unknown kid and the same token against the OKMS key alone were each
  refused.
- **Where the trusted measurement comes from.** The release log, above;
  or, by value, recompute it with
  `sev-snp-measure` from the decision-plane artefacts: AmdSev OVMF, kernel,
  initramfs, command line, vCPU count and type. Every decision-plane guest
  boots the same initramfs, so you trust **one** value (verified: two
  guests on one measurement); each guest's own address is
  outside the measurement and confined by the guest to the measured network.
  The value changes with every rebuild of the decision plane: take it from
  the operator's publication after each one, never from an example. The
  check proves the key belongs to *that* build, not that the build matches
  the source (see *Not yet available*).
- **A key changes at every boot** of its guest. On an unknown `kid`, fetch
  the evidence again and redo the whole check. The document is cached 300 s.
  A guest silent for more than ten minutes drops out of the JWKS and out of
  `?kid=`.
- **Trust only that key.** Accepting the published JWKS as well would let an
  OKMS key sign beside it, and would make the check decorative.
- `examples/verify_decision_plane.py` does the check from a shell:
  `--issuer`, `--measurement <96 hex>` (repeatable), and optionally
  `--min-dp-snp-tcb` (1.1.0), `--token-file`, `--audience` (default: the discovery document's) and
  `--nonce` or `--no-nonce`. With `--token-file` it asks for the evidence
  of the key the result's header names (`?kid=`), so the guest that signed
  is the one checked; without it, the evidence of whichever guest answers.
- The discovery document's `caveats` follow the mode: `verifier_in_tee` is
  `true` under `tee`, and `caveats.tcb_status` is an **object**
  (`SEV_SNP: "NotPublished"`, `TDX`, `fault: "Unknown"`, with notes). The
  document also lists `tee_types_verified` (`SEV_SNP`, `TDX`),
  `tee_types_unverified_gpu`, `tee_types_gpu_not_observed` (the two
  composite types) and `tee_types_refused`: refuse any
  result whose `tee_type` is not in the first list, unless it is a composite
  one whose GPUs you require with `occam.require_gpu`
  ([below](#a-composite-result-gpus)). Still read `result_signer` and
  the evidence, not a caveat: a caveat is the operator's statement, the
  evidence is AMD's.

What even `tee` does not prove: which tenant an enclave belongs to, which
enclave is calling (the ingress terminates mTLS), the server nonce's
freshness and the time all still come from outside the guest. See
[Limits and guarantees](08-limits-and-guarantees.md).

## A composite result (GPUs)

*The service side is deployed; a composite result has been verified on
NVIDIA HGX B300 hardware (below).*

A VM with NVIDIA GPUs attests under a composite type,
`SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU`. Its result comes in two
shapes, and **only one of them attests a GPU**:

| The result | `eat_profile` | `cpu_claims.tee` | `gpu_claims` | What it says |
|---|---|---|---|---|
| with GPUs | `.../eat/profile/v3`, the discovery document's `eat_profile_gpu` | the CPU half, `SEV_SNP` or `TDX` | one object per GPU NVIDIA's NRAS accepted | the CPU quote verified, then every GPU by NRAS, all or nothing |
| CPU-only | `.../eat/profile/v2`, the discovery's `eat_profile` | the CPU half | `null` | the CPU quote alone: the attestation sent no GPU evidence (a GPU image's initramfs does not) |

A Relying Party that accepts a composite `tee_type` without checking
`gpu_claims` accepts a VM whose GPUs nobody verified. Check them after
`occam.verify_result`:

```python
import occam

result = occam.verify_result(token, jwks, opts)     # as above
gpus = occam.require_gpu(result, min_count=8)        # an HGX node: its 8 GPUs
for g in gpus:
    print(g["index"], g["hwmodel"], g["driver_version"], g["vbios_version"])
```

`require_gpu` refuses, with a `VerificationError` naming the rule: a type
that is not a composite, a profile other than v3 (so every CPU-only result),
a `cpu_claims.tee` that is not the composite's CPU half, no GPU claims, fewer
than `min_count`, an index that repeats, a `gpu_id` that is not the one of
this enclave and index (it recomputes it with `occam.gpu_binding.gpu_id`),
a `tcb_status` other than `UpToDate`, an `ocsp_status` other than `good`, a
RIM flag not exactly `true`, an unknown `verdict_source`, and with
`hwmodels=` a chip name you did not list. Pin `hwmodels` only once you have
read it from your own GPUs: `GB100` is the name in NVIDIA's published
Blackwell vectors, and a B300's has been seen as `GB110`. What it does not
check: the GPUs' CC and devtools modes, NVLink and HBM encryption, the
NVSwitches, the product model (the v3 profile's `not_asserted` lists them).

The discovery document lists the two composites under
`tee_types_gpu_not_observed`, not `tee_types_verified`: admitted, their
verification written and deployed. A composite result has been verified on
real hardware (an Intel TDX TD with eight NVIDIA B300, verified by NRAS); no
`SEV_SNP_WITH_NVIDIA_GPU` result has, and the GPU path has run on one
machine only. Say so to whoever relies on
a composite result.

**How long a GPU result vouches.** A composite result lives as every result
does: the deciding policy's `attestation_ttl_secs`, 3 600 s by default (what
`occam-image register` writes for an image's policy), 60 to 86 400. It
vouches for the GPUs as NRAS found them for that whole time: shorten it in
your image's policy for a GPU workload, and check `exp`.

## Errors and refusals

Every refusal is a `VerificationError` (or a subclass) whose message names
the rule. The ones a Relying Party meets most:

| Message | Meaning | What to do |
|---|---|---|
| `iss is '…', not '…' which you pinned` | the issuer you pinned is not the result's | pin `https://<domain>/api`, the `issuer` of the discovery document |
| `aud is [...] and does not contain '…'` | your audience is not in `aud` | use `audience_from_discovery(disco)`; brackets on both sides mean you passed the whole array |
| `no published key carries kid '…'` | unknown key | refetch the JWKS; in `tee` mode redo the evidence check (keys change at every guest boot) |
| `the result expired N s ago` | past `exp` plus the 120 s leeway | ask for a fresh result |
| `nonce does not match: this result was not produced for your request` | a nonce other than yours, or none | periodic results carry none: pass `expected_nonce=None` for them |
| `the result carries no policy claim: no signed policy decided it` | the tenant is not in signed mode, or its key was removed | refuse |
| `policy.signer is '…', not the key you pin` | another key signed the policy set | refuse and investigate |
| `policy '…' is none of those you accept` | a signed policy whose name is not in your `digests` decided the result (the first refusal after a second policy is added) | add its name and digest to `digests` if you accept it; otherwise refuse |
| `policy.digest of '…' is not the one you signed` | a policy you did not sign for this workload | refuse |
| `policy.set_epoch is N, below M` | an older signed set was replayed | refuse |
| `RevocationCheckFailed: … The revocation status is unknown, which is not the same as not revoked` | the lookup gave no answer | retry later; do not accept meanwhile |
| `UnknownSignerKid`: `no signing key of this service carries the kid '…'` | no live decision-plane guest holds that key | refuse the result |
| `the measurement … is none of the ones you accept` (signer evidence) | the decision plane is not the build you trust | refuse; check the operator's publication |

All messages, with their exact source: [Troubleshooting](07-troubleshooting.md#verification-verificationerror).

## Security notes

- **Never stop at `policy_result == "pass"`.** Compare the measurement with
  your builds, the tenant with yours, and the signed `policy` with what you
  signed; otherwise whoever can edit a policy decides for you.
- **Pin `min_set_epoch`.** The epoch floor the service records (verified
  refusing a replay after a restart) still leaves the database superuser able to lower it.
- **In `tee` mode, trust only the key the evidence proves**, never the
  published JWKS alongside it.
- **Check revocation, and treat no answer as a refusal.** A periodic result
  carries no nonce and can be replayed until `exp`: bound its age yourself
  (`MAX_AGE`).

## Related pages

- [Consume an attestation result](../attestation-service/how-to/consume-an-attestation-result.md),
  the same checks without the SDK
- [Verify the decision plane](../attestation-service/how-to/verify-the-decision-plane.md)
- [High availability](../attestation-service/reference/high-availability.md)
- [The EAT profile](../attestation-service/reference/eat-profile.md)
- [Release secrets](05-release-secrets.md) - the same checks inside a share
  releaser
- [A pool of confidential Kubernetes nodes](11-kubernetes-nodes.md#8-a-pods-attested-identity) -
  the same checks for a pod's result (`occam.k8s_pod.verify_pod_result`)

## Not yet available

- **An independent rebuild of the decision-plane image.** Nobody but the
  operator has rebuilt it, so its measurement is something the operator
  publishes. Its three binaries can be rebuilt by anyone from the public
  sources of each deployed version, `https://github.com/ovh/occam-transparency`
  (tag `dp-` and the measurement's first 12 hex, its README the commands).
  Tracked in [Limits and guarantees](08-limits-and-guarantees.md).
- **`examples/verify_decision_plane.py` without `--token-file`, with
  several guests.** Both `relying_party_verify.py` and
  `verify_decision_plane.py` have run against a live control plane and
  accepted (the result's revocation checked; the result signed inside the
  guest). Without a result, `verify_decision_plane.py` checks the guest that
  answered only; and when the discovery document's `audience` lists several entries it needs
  `--audience`: without it, it passes no audience and every token is refused
  (`aud is [...] and does not contain None`).
- **Revocation of the VCEK inside `occam.signer_evidence`.** Nothing there
  reads AMD's CRL. A TCB floor is yours to give (`snp_tcb_floor=`, 1.1.0);
  without one none is applied.
