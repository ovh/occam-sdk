---
title: "Attestation Service - trusting the verifier"
excerpt: "The strongest objection to a host-operated attestation service, and what oCCAM can and cannot answer"
updated: 2026-11-30
status: built
---

# Trusting the verifier

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

This page answers one question: how much must you trust OVHcloud, which
operates this attestation service, and which checks let you trust it less.
Each answer names the check you run yourself and what a refusal means.

## Before you start

- You consume Attestation Results, or release a secret on them
  ([Consume an attestation result](../how-to/consume-an-attestation-result.md)).
- For the checks below: `occam-sdk` 1.1.0 installed
  ([SDK, chapter 2](../../sdk-python/02-install-and-authenticate.md)), the issuer URL
  of your control plane, and your own list of decision-plane measurements
  you trust ([Verify the decision plane](../how-to/verify-the-decision-plane.md)).

## The objection

The objection is not ours, and it is not weak. IONOS states it plainly in
its own confidential-computing documentation:

> **IONOS CLOUD cannot operate this service on your behalf**, as doing so
> would undermine the zero-trust key-release model.

That is a refusal on principle, from a European competitor, about exactly
the product this service is. It deserves an answer rather than a slogan, and
the answer has to include the parts that do not favour us.

### Why the objection is serious

Confidential computing exists to take the operator out of your trust
boundary. An attestation service decides whether a workload is trustworthy.
If the operator runs that service, the operator decides. Put like that, a
host-operated verifier seems to hand back exactly what the TEE took away.

The sharpest version of the argument is Intel's, not IONOS's. Intel Trust
Authority's whole pitch is that the verifier is run by **someone other than
the cloud provider**: attestation as an independent service. On that
framing, independence is the feature, and a verifier operated by OVHcloud
starts at a disadvantage that no engineering can remove.

We will not argue our way out of that. What follows is what actually
reduces the trust you have to place in us, and then what does not.

## What you do not have to trust us about

**The signing key, if you require the `tee` mode.** A deployment can sign
results with a key generated inside a measured SEV-SNP guest. That guest
runs the three services that decide: `api-gw`, `verifier-svc` and
`policy-engine`. It publishes its report, bound to the key, at
`/.well-known/signer-evidence`. You verify the report against AMD's root and
against **your own** list of trusted measurements, then accept results under
that key and no other. Several guests run at once, each with its own key and
all of one measurement: `?kid=<kid>` fetches the evidence for the key a
result names. The discovery document's `result_signer` field says which mode
a deployment runs, but it is the evidence, not the field, that proves it.
Observed on AMD EPYC (Turin) hardware: a result signed in a guest verified against that
guest's key alone, a pod-signed result was refused by the same check, and
with two guests the SDK accepted only the key of the guest the result named.

```python
from occam.signer_evidence import fetch_signer_evidence, verify_signer_evidence

kid = "<the kid in your result's JWT header>"
evidence = fetch_signer_evidence("https://<domain>/api", kid)
key = verify_signer_evidence(evidence,
                             trusted_measurements=["<96 hex you trust>"],
                             expected_kid=kid)
# key is the one public key to verify that result with; anything else raises
```

A guest also applies this rule to the other guests: it accepts a result
another guest signed only after that guest's report verified to the AMD root,
of its own measurement, bound to the key. A row in the database lists a key;
it never admits one.

In `okms` mode - how the api-gw pods are deployed, since the chart writes
it - the private half of the regional signing key
(`REGION_<region>_JWT_SIGN`) lives in OVHcloud KMS and never enters the
service. `api-gw` can ask OKMS for a signature. It cannot read or export the
key. A compromise of the service does not give an attacker a key to keep.
But anyone who holds the OKMS credentials can ask for a signature, and that
includes the operator.

**The policy, if you sign it.** Once a tenant registers a signing key, only
the policy set it signed decides its attestations. The quote's measurement
selects the policy, and every result names that policy in its `policy`
claim: `digest`, `set_epoch`, and `signer`, which is your key's thumbprint.
A policy row changed in PostgreSQL was refused, and the refusal
was recorded with its reason. Pin those three values, and any policy we swap
becomes visible to you in a token we cannot forge:

```python
from occam.verify import require_signed_policy
require_signed_policy(result, signer="<your key's RFC 7638 thumbprint>",
                      digests={"<policy name>": "<digest>"}, min_set_epoch=<N>)
```

Your public key is not ours to replace either. Each registration is a link of
an INSERT-only chain (`whitelist_keys`), every later link signed by the key
before it, and every reader verifies the chain; a key written into the
tenant row by hand is refused (observed on the running service). See [Sign your policies](../how-to/sign-your-policies.md).

An older set you once signed is the replay that remains. An older service
refused one only while `policy-engine` kept running, so a restart reopened
it. **Today (a rollback refused after a restart observed):** the highest
epoch ever put in force for your tenant is recorded in `policy_set_epoch_floor`, a
table our application's database role can only append to by its grants;
every load and every secret release refuses an epoch below it, after a
restart too, and a submission must sign above it. Our database superuser
can still lower that record, and a backup restored from before your last
signature brings an older one back. Our application's role also owns the
database, so it can create a schema of its own, where a table of the same
name would hide the record from our services: each service pins its search path to `public` when it
connects, and the role's own settings cannot move that. The role
can still drop the database or change another of its settings, which is a
denial and not a substitution. That is why `min_set_epoch` stays in the
check above: it is what makes any of these rollbacks visible to you.

**Our answers.** An Attestation Result is a standard signed JWT, not a
message you have to believe. You fetch the public key from
`/.well-known/jwks.json` (or, in `tee` mode, from the signer evidence),
verify the `ES256` signature yourself and read the claims. Any JWT library
can do this offline, without asking us again. Our own test suite checks this
by validating a result with a third-party library instead of our own code.
If our API says "verified" and the token does not verify, the token is what
counts.

**Which roots we trust.** The manufacturer roots are pinned in the binary
(`verifier-svc/anchors/`) and anchored on their **public keys**, not their
names, so a certificate that merely carries Intel's or AMD's distinguished
name is refused. The SHA-256 digests of the anchor files as committed (for
AMD, each file is the ASK and ARK pair KDS serves) are recorded in
`verifier-svc/src/anchors.rs`; the root certificates in those files are what
you compare with the fingerprints the manufacturers publish.

**Whether a result is still good.** Revocation is a public endpoint,
`/.well-known/revocations/{jti}`, with no credential. It sends CORS headers,
so a browser can call it. You do not need our permission to check, and you
do not have to take a stale result on trust. Both of its answers have been
observed against the live deployment, a `jti` never issued and a revoked
one. That matters, because an endpoint only ever seen giving one answer
cannot be told apart from one that always gives that answer.

**That we are not holding your secret.** This is the strongest structural
answer a host-operated service has. Split your secret 2-of-2
(`occam.secret_split` or `split-secret.py`, on a machine we do not
run). Store one share here, declared as a share, and keep the other behind a
releaser you run (`occam-share-releaser`, from the SDK, or
`occam-image releaser` for a cVM (Confidential VM) image). A release by oCCAM alone then gives uniformly
random bytes of the right length. A policy can *require* the split:
`require_split_secret` defaults to `true`, and a whole secret stored under
such a policy is refused.

Run your releaser in `--signer-evidence` mode. It then accepts only results
signed by a key that a measured decision plane proves it holds, verifying the
report itself through the Python SDK, not through our code. It accepts only
tokens carrying a nonce it issued (`GET /nonce`, single use). It answers only
with its share **wrapped** to the enclave's encryption key, which the
attestation quote committed to and the guest-signed result names in
`enclave_encryption_key`. A result copied out of our database therefore gets
a ciphertext only that enclave can open. **We judge; you release.** Observed
on AMD EPYC (Turin) hardware with two decision-plane guests: the releaser
served its share wrapped to the quote-bound key, and the agent recombined
the secret, for disk-bound nodes and for split-key cVMs. The releaser has no other mode, and the
agent refuses a share answered in the clear from any releaser. See
[Release a secret](../how-to/release-a-secret.md#splitting-the-secret-so-occam-cannot-release-it-alone).

**The code.** The repository is Apache-2.0, and every claim on these pages
that names a file can be checked against it. Whether and where it is
published is not settled ([FAQ](../faq.md#is-occam-open-source)): without a
copy of it, these file references cannot be checked yet.

**The evidence itself.** This is the answer that actually meets IONOS's
objection: **you can re-verify the quote yourself.** A TEE quote and its
manufacturer collateral are both public artefacts. Ask your enclave for a
quote, submit it to us, and check it independently with AMD's `sev-guest`
tooling or Intel's DCAP libraries. If our verdict and yours ever differ, ours
is wrong. Nothing in the design forces you to accept our appraisal as the
only one, and that is the difference between a verifier and an oracle.

**Who is calling, as far as the host's own processes go.** The guests take
an agent's identity from the ingress's client-certificate headers only when
the peer presents the ingress's own client certificate (CN
`occam-ingress-proxy`). Observed: agent headers forged from the host and
sent straight to both guests were refused `503`. Root on the host
can still read that certificate's Secret; see below.

## What you do have to trust us about

None of these is small.

**In the default deployment, the decision plane runs as ordinary pods.** With
`result_signer = okms`, which the chart writes on the pods, an operator with enough access,
or one compelled to cooperate, could sign a result for a quote nobody
verified. Re-verifying the quote yourself catches a *wrong* verdict. It does
not catch a result minted for evidence that was never presented. That is the
whole of IONOS's objection, and in `okms` mode it stands.

**In `tee` mode, the trust narrows to what the guest is given.** Moving
`verifier-svc` alone would not help: the verifier signs nothing, `api-gw`
does. So the three deciding services and the result key run together in the
measured guest. What the guest still takes from outside is listed in
[the attested decision plane](attested-decision-plane.md#phase-3---the-inputs-that-still-come-from-outside):

- which tenant an enclave belongs to;
- which enclave is calling, because mTLS ends at the ingress, and root on
  the host can read the ingress's client certificate (improvement I2);
- the server nonce's freshness;
- the time (SEV-SNP has no trusted clock).

Agent certificates are minted outside the guest, by `enrollment-svc` under an
OKMS key (improvement I1), although passing an attestation still takes a
report signed by AMD silicon for a measurement the tenant approved. Each
guest's key changes at every boot. The decision-plane image is built
reproducibly, but only the operator's host has rebuilt it, so its
measurement is a number the operator published, which you recompute with
`sev-snp-measure` from the launch bundle the operator publishes. Its three
binaries can be rebuilt by anyone: the sources of each deployed version are
public, in `https://github.com/ovh/occam-transparency` (tag `dp-` and the
measurement's first 12 hex), with the procedure that rebuilds them byte for
byte ([Verify the decision plane](../how-to/verify-the-decision-plane.md#2-decide-which-measurements-you-trust)). The guests run RELEASE firmware
(`build-amdsev-ovmf.sh`) and are all one measurement.

Microsoft Azure Attestation runs inside a TEE and publishes receipts. oCCAM
has the first half, as an option, and not the second.

**Results are entered in no transparency log.** There are no receipts for
results and no append-only public record of the results we signed. A signed
result proves that we said it. It does not prove that we did not say
something different to somebody else; SCITT receipts (IETF) address exactly
this. The release log is append-only and public, but it records the decision
plane's release statements, not results.

**`tcb_status` is not a verdict anybody gave, on SEV-SNP.** AMD publishes
no signed TCB-status document, so SEV-SNP results carry `NotPublished`.
`standard` accepts it and `strict` refuses it. `Unknown` means a status
exists and was not obtained: it is a fault, and every policy except
`permissive` refuses it. On TDX the verdict **is** Intel's: the verifier
fetches and verifies Intel's signed TCB info, QE identity and CRLs
(`intel_collateral`), with no subscription key required, and a TD of ours
attests `UpToDate` through the deployed control plane (observed, on the TD
measurement over MRTD and RTMR0-2).
The result carries what that verdict rests on (`cpu_claims.intel_tcb`: the
level matched, its `tcb_date` and `advisory_ids`, the TCB info document, the
TDX module's level), so on Intel too you can apply your own rule instead of
accepting ours.

On AMD, then, the only control on the platform's patch level is
`OCCAM_SNP_MIN_TCB`. That is a floor **we** set, compared against the
report's **committed** TCB, alongside the report's own consistency rules
`reported ≤ current` and `current ≥ committed`. We put the report's four TCB
versions in the result (`cpu_claims.snp_tcb`: `reported`, `current`,
`committed` and `launch`, each with its patch levels, the FMC's too on
Turin) precisely so that you can apply your own floor instead of accepting
ours. If you gate on
the patch level, gate on those numbers. See
[the TCB lock](tee-support-matrix.md#the-tcb-lock).

The Python SDK does it for you:
`occam.verify.require_snp_tcb(result, "0,0,6,0")` holds `committed` to
your floor with the service's own rule - component by component, never
lexicographically, the FMC compared only when both your floor and the
result name one - and refuses a SEV-SNP result that carries no `snp_tcb`.
Which secret it protects depends on who releases it:

- **A split secret**: start your share releaser with
  `--min-snp-tcb bl,tee,snp,ucode[,fmc]` (`occam-share-releaser`, or
  `occam-image releaser` for a cVM image). Your share is then answered only
  on a SEV-SNP result that meets your floor; without your share the secret
  does not exist. A TDX result is not held to it: on Intel, Intel's verdict
  applies.
- **A whole secret**, which oCCAM releases alone, is held to the operator's
  floor only. There is no tenant floor on that path.

`committed` is the last level to move after a firmware update. In AMD's
SEV-SNP firmware ABI (publication 56860), loading a new firmware into a
running host (a hot load, `DOWNLOAD_FIRMWARE_EX`) raises `current`, and
`committed` rises only when the operator then commits that firmware
(`SNP_COMMIT`). Between the two, `current` (and `reported`, when the host
reports the new level) can show the new SNP level while `committed` still
shows the old one, and a floor at the new level refuses that host. Read
`cpu_claims.snp_tcb.committed` in a fresh result before you raise your
floor, and ask the operator to commit the firmware if it lags. (From AMD's
ABI document; not provoked on our hardware.)

The level of the key that signed. A SEV-SNP report may be
signed by the VCEK of its `reported` level, which can be lower than
`current`, and the signer writes `committed`: a floor held at `committed`
alone lets a holder of the VCEK of an older level, above the operator's
floor and below yours, sign a report that claims a `committed` level at
your floor. The service holds its own floor at `committed` and at the level
of the key that signed, and it names that level in the result, as
`cpu_claims.snp_tcb.signing` (observed in a real SEV-SNP result):
`require_snp_tcb` and `--min-snp-tcb` of the SDK (occam-sdk 1.1.0; an
older SDK holds `committed` only) hold
your floor to it too, component by component, so such a report is refused,
and a healthy host whose `reported` level lags while its `current` key signs
is not (observed on Turin: `reported` microcode 0, the platform at 71).

A result of an older service carries no `signing` (the
key is absent, never `null`), and is held at `committed` only: the gap
stays open for it. For such a result, the service accepting only the VCEK
of the report's own `current` or `reported` level, holding
`cpu_claims.snp_tcb.reported` to your floor yourself refuses an older key's
report, at the price of refusing a host whose `reported` level lags; the
SDK does not do that.

**The audit trail can be recomputed only by us.** The chain MAC is a
deterministic HMAC-SHA256 under a per-tenant key that OKMS wraps
(`T_<region>_<tid8>_HMAC`). `POST /api/v1/audit/verify` is admin-only and
recomputes it. Entries written under the earlier non-deterministic scheme are
counted in **`entries_unverifiable`**, never in `entries_verified`. The key is ours, so the
chain proves to you that entries were not edited *by someone without our KMS
access*. It does not prove that we did not edit them.

**The audit details are readable by us.** Each entry's details are sealed
under a per-tenant audit data key that OKMS wraps under
`T_<region>_<tid8>_ENC` (older entries are sealed directly under that key).
audit-svc unwraps it and keeps it in memory for at most 15 minutes: whoever
reads audit-svc's memory in that window reads that tenant's details without
asking OKMS. audit-svc can decrypt them on its own authority either way.

## Checks you run yourself, and what a refusal means

| Check | How | A refusal means |
|---|---|---|
| The result's signature, issuer, audience, lifetime and nonce | `occam.verify.verify(token, jwks, VerifyOptions(issuer=…, audience=…, expected_nonce=…))` | The token was not issued by this control plane for you, or has expired, or was issued before your nonce existed |
| The key that signed it was born in a measured guest you trust | `verify_signer_evidence(evidence, trusted_measurements=[…], expected_kid=kid)` | `UnknownSignerKid` from `fetch_signer_evidence`: no live guest holds that key - refuse the result. A `VerificationError` naming `okms`: the deployment signs with an OKMS key and has no evidence |
| The policy that decided is one you signed | `occam.verify.require_signed_policy(result, signer=…, digests=…, min_set_epoch=…)` | The policy was swapped, a key registered in your place, or an older signed set replayed |
| The result is not revoked | `occam.verify.check_revocation(result)`, or `GET /.well-known/revocations/{jti}` | `revoked`: refuse. `RevocationCheckFailed` (or a `503`): the answer is unknown, not fine |
| The quote itself | AMD `sev-guest` tooling or Intel DCAP, on the quote your enclave produced | Our verdict is wrong; tell us, and trust yours |

## What the alternative costs

IONOS's position is coherent, and it helps to be clear about what it leaves
the customer holding. Refusing to operate the service does not remove the
need for one: somebody still has to appraise the evidence and decide whether
to release the key. So the customer runs a verifier themselves, and IONOS's
own documentation points at `snpguard-server`, a research prototype, for the
job.

That is a real trade, not a free win. You gain independence, and you take on
running a verifier, mirroring manufacturer collateral, tracking TCB
advisories and being the availability of your own key release. For some
threat models that is exactly the right trade. For most teams, it is how key
release ends up disabled six months later.

The honest positioning is not "we are safer than IONOS". It is this:

> A managed verifier is the right default for teams that would otherwise
> run no verifier at all, provided its results can be checked independently
> and it says plainly what it has not proven. Where the operator is inside
> your threat model, require the `tee` signer, sign your own policies, split
> your secrets and run your releaser in `--signer-evidence` mode, or run a
> verifier yourself. Until oCCAM publishes receipts, and until the inputs
> listed above stop coming from the operator, running your own verifier is
> the only option that removes us entirely.

The split secret narrows the gap. It does not close it. It takes the *key*
out of our hands even while the *verdict* stays in them. So the remaining
trust is no longer "they hold your key and decide whether to hand it over".
It is "they decide, and their decision is one of two inputs to a release you
also control". That is a materially different exposure. It is still not
IONOS's property, which holds without anyone configuring anything. And in
`okms` mode it does nothing against a verifier compelled to mint a verdict:
your releaser would verify that verdict's signature perfectly. In `tee` mode
with `--signer-evidence`, a minted verdict needs a key that only a measured
guest holds.

## What closes the gap today

In the order that adds trust fastest, what exists:

1. **The decision plane in a TEE**, as an option: `api-gw`, `verifier-svc`
   and `policy-engine` in measured SEV-SNP guests, several at once, each
   signing with a key generated inside it and publishing its report.
2. **Policies the tenant signs**, and a tenant key the database cannot
   replace.
3. **Intel's TCB verdict on TDX**, and the four AMD TCB versions in every
   SEV-SNP result for you to judge.
4. **A re-verification path that uses none of our code**:
   [Verify the decision plane](../how-to/verify-the-decision-plane.md) and
   the [Python SDK kit](../../sdk-python/README.md), whose
   `occam.signer_evidence` checks a guest against AMD's root alone.

## Security notes

- In `okms` mode none of the guest-based answers apply: the operator can
  sign a result. Refuse `okms` results if the operator is in your threat
  model; `fetch_signer_evidence` tells you which mode you face.
- Pin measurements, not keys: a guest's key changes at every boot.
- A split secret takes the key out of our hands; it does not take the
  verdict. Combine it with the `tee` signer and a signed policy.

## Not yet available

- **Receipts in an append-only log**, so that every signed result is also a
  public one. Not started; it is what would answer the objection rather than
  narrow it. Tracked as phase 5 of
  [the attested decision plane](attested-decision-plane.md#not-yet-available).
- **`tee` as the default deployment.** The chart writes `okms` on the api-gw
  pods; `tee` is reached by routing the Service to the guests.
- **A rebuild of the decision-plane image by a second machine**, so that
  its measurement is more than a number the operator published. Its three
  binaries rebuild from `occam-transparency`; no rebuild by a third party is
  recorded yet.
- **Improvements I1 to I5** - enrolment and CA in the guest, mTLS terminated
  in the guest, an attestation-gated result key, the tenant key in the
  tenant's own KMS, and the release refusal under a signed policy exercised
  on hardware: [the attested decision plane](attested-decision-plane.md#not-yet-available).
- **A recorded verification of a whole live chain.** The route,
  `POST /api/v1/audit/verify`, is built and deployed, and has run against
  the live chain over a recent stretch only: a tenant's chain verified from
  a recent entry, `intact`, its head kept and read back `matched`, a
  fabricated head `missing` and a forged one `differs`. No verification
  from a chain's first entry is recorded.
- **An out-of-band comparison of the pinned AMD and Intel roots** with the
  fingerprints the manufacturers publish: `verifier-svc/src/anchors.rs`
  (*Provenance*) records the digests of the files as fetched, and that
  they were never compared.

## Go further

- [Keys and trust](keys-and-trust.md): every key, who can use it
- [The attested decision plane](attested-decision-plane.md): the guests and
  what they still take from outside

- [Limitations](limitations.md): everything this service does not do
- [EAT profile](eat-profile.md): what a result asserts, and what it does not
- [TEE support matrix](tee-support-matrix.md): what is verified, TEE by TEE
- [Consume an attestation result](../how-to/consume-an-attestation-result.md)
