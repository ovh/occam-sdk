---
title: "oCCAM - FAQ"
excerpt: "The questions people actually ask, including the awkward ones"
updated: 2026-12-03
status: built
---

# FAQ

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** Every answer describes the service as deployed, for AMD
> SEV-SNP and Intel TDX. What the product does not do yet is gathered under
> [Not yet available](#not-yet-available), and the
> [capability matrix](../as-built/capability-matrix.md) carries the evidence
> behind each answer.

The questions customers and reviewers actually ask, the awkward ones
included, each answered in a few lines with a link to the page that has the
detail.

## Getting started

### I am a customer. Where do I start?

With the [Python SDK kit](../sdk-python/README.md) (`occam-sdk` 1.1.0),
whose start page says what to ask the operator for and the order of its
chapters, and which gives you the Relying Party checks (`occam.verify`,
`occam.signer_evidence`), the tenant-side signing (`occam.tenant_signing`,
`occam.enable_signed_policies`, `occam.secret_split`), the API calls
(`occam.OccamClient`) and the image builder (`occam-image`) without writing
HTTP by hand. Then the journey that fits, or both:

- **A cVM built from your image.** `occam-image` turns your Ubuntu cloud
  QCOW2 into a cVM whose disks open only after it attests:
  [kit chapter 10](../sdk-python/10-build-a-confidential-vm-image.md) and
  [Build a cVM image](how-to/build-a-confidential-vm-image.md).
- **An enclave on a TEE node you run.** The oCCAM agent, in a SEV-SNP or TDX
  guest you launch, enrols and attests: the [Quickstart](quickstart.md),
  which takes one cVM from a measured image to a validated result, then
  [kit chapter 3](../sdk-python/03-enrol-your-enclave.md) and
  [Enroll a TEE node](how-to/enroll-a-tee-node.md).

What you need from the operator: the endpoint for your region, a tenant id,
an OAuth client (its id and secret) whose service account carries that
tenant id, and the agent signing-key fingerprint. The operator creates that client with its onboarding
tool or in Keycloak by hand; its id is yours to pass, `occam-automation` being only the
deployment's own.

### Which hardware can I attest?

- **AMD SEV-SNP** - observed end to end on an EPYC 9135 Turin: report
  versions 2 to 5, the measurement computed by the service from your image.
- **Intel TDX** - observed end to end on a Xeon Gold 6542Y: a TD enrols and
  attests every cycle with Intel's verdict `UpToDate`. Its measurement is the
  **TD measurement**, `SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖
  RTMR2)`, which covers the firmware, the launch configuration, the kernel,
  the command line and the initrd, and the service computes it from the
  image (`/compute?tee_type=TDX`, `source = build`) as it does for SEV-SNP.

Intel SGX is not supported. NVIDIA B300 GPUs are attested only inside a
composite type, verified by NVIDIA's NRAS; a composite CPU+GPU
attestation has been observed (eight B300 under Intel TDX), and
what is not yet observed is listed under
[Not yet available](#not-yet-available).

## What oCCAM is

### Does oCCAM encrypt my workload's memory?

No. Your **CPU** does. SEV-SNP encrypts the whole VM's RAM, and TDX encrypts
a trust domain's RAM. You get that by booting on the right hardware with the
right firmware settings.

oCCAM gives you the reason to believe you actually did. Without
attestation, memory encryption is a property you hope you have.

### So what do I get that I would not get by just booting a cVM?

Proof, in a form you can act on. A cVM that cannot attest is
indistinguishable from a normal VM claiming to be one - and from your
application's point of view, from an emulator. Attestation converts "we
configured it correctly" into a signed statement a third party can check.

### Does attestation mean my workload is secure?

No, and this is the most consequential misunderstanding about the whole
technology. Attestation proves three things: genuine silicon, firmware at an
acceptable level, and the exact binary you approved. It says nothing about
whether that binary has bugs, what it does at runtime, or what is in memory
later.

An attested workload with an SQL injection is an attested workload with an
SQL injection.

### Can OVHcloud read my workload's memory?

Not through oCCAM, and not through the hypervisor either - that is the
hardware's job and it holds regardless of what oCCAM does. oCCAM never sees
your workload's data; it sees quotes, measurements and firmware version
numbers.

What oCCAM does hold is metadata: which enclaves exist, what they measured,
when they attested, and the audit trail. That is per tenant, and the
sensitive columns and every audit entry's details are sealed under the
tenant's own keys in OKMS - keys the operator's OKMS credentials can use, so
they protect against a copy of the database, not against the operator.

### Is the encryption safe against a future quantum computer?

Partly. The threat is *harvest now, decrypt later*: traffic recorded today
and opened once a quantum computer can break X25519 or P-256. Two channels
have a hybrid post-quantum key agreement:

- **Released secrets** (`secret_wrap` v2): HPKE with X-Wing (ML-KEM-768 +
  X25519), HKDF-SHA256, AES-256-GCM, to a second key the enclave's agent
  generates in memory and registers at enrolment. A release to an enclave that registered an X-Wing key is
  wrapped in v2, and its agent refuses a v1 wrap beside it; an older
  agent still gets ECIES P-256 (v1). A tenant can require v2, and from
  2027-01-01 every tenant does. Deployed, no v3 release observed yet: v3,
  HPKE MLKEM1024-P384 (ML-KEM-1024, the parameter set CNSA 2.0 approves,
  with P-384) to a further key the agent registers, never v2 or v1 then; a
  tenant can require it.
- **Confidential inference**: prompts and answers encrypted end to end with
  HPKE MLKEM1024-P384 only (ML-KEM-1024 + P-384, HKDF-SHA384, AES-256-GCM;
  X-Wing before it, now refused), to a key born in the attested VM (built
  and tested; a question answered end to end through the gateway in a TD
  on HGX B300 under X-Wing, outside a measured image; not offered as a
  service).

X-Wing stays secret as long as either ML-KEM-768 or X25519 holds. TLS
offers the hybrid `X25519MLKEM768` first, at the service's ingress and
between the services (observed); a client
that offers only classical groups is served in X25519. The ingress also
offers `SecP384r1MLKEM1024` (deployed, not yet observed). Confidential
Kubernetes traffic between nodes (WireGuard) is still X25519 alone.
Signatures (Attestation Results, receipts, your policy signatures,
certificates) stay classical on purpose: a signature is checked when it is
used, so a quantum computer later cannot make a past verification accept.
AES-256 at rest keeps about 128 bits against a quantum computer. See
[Keys and trust, post-quantum cryptography](reference/keys-and-trust.md#post-quantum-cryptography-where-it-stands).

### How is this different from IONOS's confidential VMs?

IONOS sells the substrate and explicitly declines to be the verifier -
*"IONOS CLOUD cannot operate this service on your behalf"*, on the grounds
that doing so would undermine the zero-trust key-release model. You deploy
and operate your own attestation service, and they hand you the plumbing:
a launch-artifacts partition, a signed measurement, an open-source OVMF, and
disk keys released as part of a measured boot.

Their position is coherent and worth taking seriously. The trade-off is
concrete: you own an availability-critical service (their own
documentation notes that if it is unreachable, the VM cannot retrieve its
disk keys), you own the CA, and you own the collateral caching against
Intel, AMD and NVIDIA. oCCAM's bet is that most customers would rather that
be operated, regionally and sovereignly, than build it themselves - and
that the ones who would rather not can still verify every result
independently, because a result is a signed token and not an API answer.

**Their strongest point is that they hold no key**, so there is nothing to
compel, subpoena or steal from them. oCCAM answers it in four ways, each observed on hardware:

- **A secret can be split 2-of-2**, one share stored here and one held by a
  share releaser you run (`occam-share-releaser`, in the SDK), so a release from oCCAM
  alone yields uniformly random bytes. Your releaser verifies the Attestation
  Result itself and hands its share over on the strength of that verdict;
  with `--signer-evidence`, which it requires, it first checks the signing
  guest's SEV-SNP evidence, requires a nonce it issued itself, and wraps its
  share to the enclave key the quote commits to. oCCAM judges; you release. See
  [Release a secret](how-to/release-a-secret.md#splitting-the-secret-so-occam-cannot-release-it-alone).
- **The split is the default.** A policy's `require_split_secret` is `true`
  unless set otherwise, and the control plane then refuses a secret not
  declared a share - before the KMS call, so a refused secret is never
  encrypted and never reaches the database, failing closed on a database
  error. A share and a secret are the same bytes, so the service refuses what
  is not *declared* a share; it cannot verify the claim, and it says so on
  release.
- **Your whitelist and your policies are signed by you**, with a key oCCAM
  never holds. An operator who adds a measurement causes a refusal (gate 2),
  and an operator who rewrites a policy row causes a refusal recorded with its
  reason. See [Sign your policies](how-to/sign-your-policies.md).
- **The key that signs results can be born in a measured guest.** With
  `result_signer = tee`, the code that decides and the result keys run inside
  SEV-SNP decision-plane guests - several, each with its own key, all booted
  from one image and so one measurement, on RELEASE firmware - and a Relying
  Party checks the key a result names against AMD's root. See
  [Verify the decision plane](how-to/verify-the-decision-plane.md).

**Your own VM's disks can be bound to its attestation too**, which is what
IONOS's launch-artifacts partition gives.
[`occam-image`](how-to/build-a-confidential-vm-image.md) converts your Ubuntu
cloud QCOW2 into a cVM (Confidential VM) whose LUKS2 root, checked by
dm-verity, and LUKS2 `/data` open only after the cVM attests - with the keys whole (readable by the
operator, acknowledged at build), or split 2-of-2
between oCCAM and a share releaser you run (`occam-image releaser`), wrapped
to the key the quote commits to, or (key mode `customer`, written and
tested, never run on a host) held whole by your releaser alone. Observed on SEV-SNP in both modes (two
builds of the same inputs identical; the releaser down leaves the disks
locked; one flipped bit in the root refused by dm-verity), and on Intel TDX
in both modes. The same
mechanism for a node built from the
repository's scripts is [Bind a node's disk](how-to/bind-a-node-disk.md)
(`disk-bound-check.sh` 10 passed, 0 failed, key rotation included). Limits:
opt-in, no offline mode (every boot needs the control plane, and in split
mode your releaser), and a rollback of old `/data` sectors is not detected.

What that does **not** do is make the two positions identical. Theirs is
structural: it holds without anyone configuring anything. Ours holds for a
customer who signs, splits and runs a releaser - the defaults push that way,
and `GET /api/v1/tenants/{id}/hardening` shows which protections are on -
but a customer who turns them off is exactly where their argument places
them. IONOS is further along at shipping confidential compute; oCCAM
occupies a layer they have chosen not to, and has closed most of the
distance their "we hold no key" argument opens - not all of it, and not
structurally.

## Choosing and configuring

### Which TEE should I use?

| If you need | Use |
|---|---|
| An existing application, unmodified, in a cVM | **AMD SEV-SNP** or **Intel TDX** - lift and shift, at the cost of trusting your whole guest OS |
| A cVM whose disks open only after it attests | Either, with [`occam-image`](how-to/build-a-confidential-vm-image.md) |
| Confidential AI inference or training with GPUs | **Intel TDX with NVIDIA B300** (`TDX_WITH_NVIDIA_GPU`): a composite attestation has been observed on one host, and a GPU image built with `occam-image` booted there with its eight GPUs attested, the ready state set by the agent and its weights key released on GPU evidence (observed). Not yet observed: confidential inference end to end, and the CC and devtools mode enforced (see [Not yet available](#not-yet-available)) |

SEV-SNP and TDX ask almost nothing of your application and put the entire
guest inside the trust boundary. A process-level enclave such as Intel SGX
is not an option here.

### Which TCB policy should I choose?

**`standard` on SEV-SNP**, and for most things. `strict` only on a platform
whose manufacturer publishes a TCB status - which, on SEV-SNP, is not the
case: `strict` refuses every SEV-SNP attestation. On Intel TDX it is: Intel
publishes a verdict, and `strict` accepts a TDX attestation whose verdict is
`UpToDate` - the verdict observed on the TD, under a `standard` policy.
`permissive` only as an
explicit, time-boxed decision during a migration - never as a default,
because it tolerates known-outdated firmware and accepts `Unknown`.

Why: AMD publishes no signed TCB document, so a SEV-SNP result carries
`tcb_status = NotPublished`. `standard` accepts it; `strict` refuses it,
because proof the TCB is current cannot exist where there is nothing to prove
it against. A passing SEV-SNP attestation therefore does not imply a verified
TCB verdict. What constrains the platform's patch level is `reported ≤
current` inside the report and `OCCAM_SNP_MIN_TCB`, an operator floor compared
against the committed TCB and watched refusing - and those are what
`standard` trusts when it accepts `NotPublished`. The floor is a setting of
each verifier: the decision-plane guests, which decide in `tee` mode, carry
one only when built with it; without one, the report's own consistency is
the only check there
([Limitations](reference/limitations.md#the-attested-decision-plane-and-signed-policies)).
The four TCB levels are in every result (`cpu_claims.snp_tcb`) for a Relying
Party that wants its own floor.

`Unknown` is different: a status that exists and was not obtained. It is a
fault, only `permissive` accepts it, and the verifier never upgrades it to
`UpToDate`.

On Intel, the verifier takes the FMSPC from the quote's PCK certificate,
fetches Intel's signed TCB info and QE identity, validates their chain to the
pinned Intel root and their signatures, checks the PCK and root CRLs, and
takes the worst of the platform, QE and (TDX) module levels. No PCS endpoint
needs a subscription key. Every absence is `Unknown`, refused. On a live TD
this answered `UpToDate`. There is no operator floor over Intel's verdict;
for a Relying Party that wants its own, the result carries what the verdict
rests on in `cpu_claims.intel_tcb` - the level matched with Intel's
`status`, its `tcb_date` and `advisory_ids`, the TCB info document's dates,
the TDX module's level and the QE's verdict. See
[the TCB lock](reference/tee-support-matrix.md#the-tcb-lock).

### Should I whitelist measurements or signers?

**Measurements** (`mrenclave_whitelist`), in practice. They approve specific
builds - the tightest control, and the most work, because every rebuild is a
whitelist and policy update; publish them from your build pipeline. For a
tenant with signed policies the measurement whitelist is also what selects
the policy, so a signed policy needs one.

The signer whitelist (`mrsigner_whitelist`) matches what the verifier reads
as the signer: on SEV-SNP the report's `ID_KEY_DIGEST`, which is non-zero
only when the guest is launched with an ID block signed by your key; on TDX
the quote's `MROWNER`. Use it only if your launch sets one. On TDX it never
admits on its own (*not deployed yet*): `MROWNER` is a value the host passes,
which no key signs, so a TDX result is refused under a policy that lists no
measurement, whatever its signer list. A policy needs at
least one of the two lists; oCCAM refuses one with neither, and an empty list
is a configuration error, not a wildcard. On SEV-SNP it was observed: a guest launched with an ID block passed under a
policy naming its key, and the same guest without the block was refused
`MRSIGNER not in whitelist`. Launching with an ID block also makes the guest
a new node (the node id includes the signer), which an enrolment
credential's node count has to leave room for.

### Can I change a policy on a running enclave?

Yes, and the change applies at the next attestation cycle rather than
immediately. Tightening a policy will therefore start failing enclaves on
their next cycle rather than at the moment you save it. Plan the sequence:
publish the new measurement, add it to the whitelist, roll the workload,
then remove the old measurement.

With **signed policies**, any change to a policy breaks the set's signature,
and every attestation of the tenant is refused until you re-sign - a window
you keep short by editing, signing and submitting back to back. See
[Changing a policy later](how-to/sign-your-policies.md#changing-a-policy-later).

## Operating

### What happens when I upgrade my workload?

Its measurement changes, your whitelist no longer matches, and attestation
fails. This is the mechanism working, and it is the single most common
cause of a confidential workload failing to start after an upgrade.

Add the new measurement to the policy **before** rolling, keep both
whitelisted during the roll, then remove the old one. Publish measurements
from your build pipeline; treat them as a build artefact. Removing a
measurement changes the set your whitelist signature covers: with gate 2
required, every enrolment of the tenant is refused (`403 OCCAM_ERR_007`)
until you sign the new set. `GET /api/v1/enclaves/mrenclaves` reports
`enclaves_using` for each measurement, and the dashboard's Measurements page
shows what uses one. With gate 2 required the dashboard does not withdraw:
it cannot re-sign, since your key is not on the server, and it gives the
command to run where your key is:

```bash
# the machine that holds your tenant key
python examples/withdraw_measurement.py \
    --cp https://<domain> --client-id <your client id> --client-secret-file client_secret \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --measurement <hex>
```

It removes the value from your policies, re-signs the policy set, withdraws
the measurement and re-signs the whitelist. The SDK's `examples/` come with
its sdist or a checkout at its tag, not with the wheel. `--client-id` names the OAuth
client your secret belongs to, the one the operator handed over with it (by
default `occam-` followed by your tenant's name in lower case, any other
character a hyphen): left out, the
tool stops and names the missing option. Without gate 2 the dashboard asks for an explicit
acknowledgement.

### What happens if oCCAM is unavailable?

Depends what you gated on it. Already-issued results stay valid until they
expire, so a running workload keeps working; but nothing new can attest,
and anything gated on a fresh attestation will not start - a disk-bound
node included.

If you gate workload startup on attestation - which is the point - oCCAM is
on your critical path. Several decision-plane guests can sign at once, but
the rest of the deployment is one region on one machine, with one replica
per service, and its availability is not yet measured (see
[Not yet available](#not-yet-available)). See
[High availability](reference/high-availability.md).

### What if oCCAM cannot reach AMD or Intel?

It fails closed rather than guessing, so attestations start failing. That is
the correct behaviour and it will look like an outage.

Collateral is cached, so an interruption is absorbed: AMD VCEKs are kept for
seven days in memory **and** in a table all verifier replicas share, sealed
under a regional OKMS key, so a restart does not empty the cache. A platform
the cache has never seen cannot attest while AMD is unreachable. On Intel, a
missing TCB info, QE identity or CRL makes the verdict `Unknown`, which is
refused. For environments where the manufacturers are permanently
unreachable, see [Run air-gapped](how-to/run-air-gapped.md).

### An enclave went STALE. What do I do?

Nothing, usually. `STALE` means one of two things: nothing was heard from
the node for `OCCAM_HEARTBEAT_STALE_AFTER_SECS` (default 300 s), or its
last attestation **failed**. A successful attestation returns it to
`VERIFIED`. The first is a normal consequence of a reboot or a network
blip; the second is worth looking at.

**There is no grace period, and no automatic transition to `REVOKED` unless
the tenant opted in.** A stale enclave stays stale indefinitely, unless its
tenant set the opt-in rule (observed):
`PUT /api/v1/tenants/{id}/stale-revocation` with an hour to 365 days, after
which enrollment-svc revokes, as `stale_heartbeat`, an enclave left `stale`
and unheard for longer - audited first, its node refused until an
administrator reinstates it ([Revoke an enclave](how-to/revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in)).
Without it, if you want a vanished node to stop being trusted, revoke it. Same for a TCB advisory:
nothing ingests them and nothing revokes on one. A node that nobody revoked
keeps its credential until it expires, and the certificate TTL -
`cert_ttl_secs`, 4 hours by default - is the bound on it.

### Why is REVOKED terminal?

Because the reasons for revocation are the kind you do not want undone by a
heartbeat. A node revoked because its firmware carries a published
vulnerability should not return to service because it came back online.
The revocation also sticks to the **node**: its next enrolment is refused
(`403 OCCAM_ERR_010`) until an administrator calls
`POST /api/v1/enclaves/{id}/reinstate` (audited, `enclave.node_reinstated`);
it then re-enrols as a new enclave and is appraised against the current
policy. A silently un-revoked node is what this prevents. The refused
agent exits `79` and is not restarted, so restart it after the
reinstatement.

### If I revoke an enclave, do its outstanding results stop working?

**Those are two separate operations, and this is the trap.** Revoking an
enclave stops it obtaining new results. Results already issued remain
cryptographically valid until they expire - a Relying Party that only
checks `exp` will keep trusting them.

That is why results are short-lived (the deciding policy's
`attestation_ttl_secs`, at most a day), and why a Relying Party should check
the revocation status of the `jti` rather than relying on expiry alone. See
[Revoke an enclave](how-to/revoke-an-enclave.md).

## Relying Party integration

### How do I validate a result?

As a JWT, against `/.well-known/jwks.json`, with **the algorithm pinned to
ES256** and `aud`, `iss`, `exp` and `nbf` checked - and your own `nonce`
when you supplied one (the share releaser does). Do not decode without
verifying; do not accept the token's own `alg` header. With the SDK,
`occam.verify` does this, `require_signed_policy` checks the policy you
signed and `check_revocation` the `jti`.

Full procedure in
[Consume an attestation result](how-to/consume-an-attestation-result.md).

### Do I have to trust oCCAM to validate a result?

Only to sign it. You validate a signature against a published public key
and read claims - you never query oCCAM's database, and you can validate a
result for a tenant you have no access to. That is the property that makes
a token the right shape for this, and it is also what lets you hand a
result to an auditor.

What you do trust is that oCCAM appraised the evidence correctly - and, in
`okms` mode, that nobody holding its OKMS credentials signed a result for
evidence nobody verified.

The second can be removed. With `result_signer = tee`, `api-gw`,
`verifier-svc` and `policy-engine` run inside measured SEV-SNP guests, each
generating its result key at boot and binding it into its report, and you
check the key a result names (`/.well-known/signer-evidence?kid=`) against
AMD's root before trusting anything it signs. Some of its inputs still come
from outside the guests - which tenant an enclave belongs to, which enclave
is calling, nonce freshness, the time. Receipts in a public append-only log
are not offered (see [Not yet available](#not-yet-available)).

### Can my browser-based service validate a result?

Yes. The public routes a web Relying Party needs send the CORS headers
themselves: `GET /.well-known/jwks.json`,
`GET /.well-known/revocations/{jti}` and `GET /.well-known/signer-evidence`
answer with `Access-Control-Allow-Origin: *`, and the revocation lookup adds
`Access-Control-Allow-Methods: GET, OPTIONS`.

The key set and the revocation answer are deliberately served the same way,
because a browser that could read one and not the other would verify
signatures and skip revocation - the worse half of the job. `*` is correct
here only because those routes carry no credentials and no cookies; **no
authenticated route is reachable cross-origin**, and there is no preflight
handler.

### Does oCCAM emit an EAT or an EAR?

**An EAT.** Every result carries `eat_profile`, `ueid` (the enclave UUID,
RAND-prefixed) and, when a nonce was supplied, `eat_nonce`, and the profile
URI is relative to the token's own `iss` and **dereferences** - the service
serves it at `/eat/profile/v2`, as RFC 9711 requires of a profile
identifier. The page is [the EAT profile](reference/eat-profile.md); v2 is
the one where `cpu_claims.measurement` carries the whole SEV-SNP or TDX
digest, and `/eat/profile/v1` stays served as superseded for older results.
The proprietary claims are there alongside, so existing Relying Parties do
not break. `eat_nonce` is the normative one.

**Not an EAR.** EAR (`draft-ietf-rats-ear-04`) is **not** an RFC: it is a
Standards Track draft, blocked on `draft-ietf-rats-ar4si`, and oCCAM does
not emit it (see [Not yet available](#not-yet-available)). Anything
claiming "EAR compliant" today is overstating it.

### Can oCCAM release a secret directly?

**Yes, measured on real hardware.** `PUT /api/v1/secrets/{name}` stores a
secret against a policy; `POST /v1/secrets/{name}/release` releases it to an
enclave presenting an Attestation Result and its own client certificate. The
result is verified under the key its `kid` names - the control plane's own,
or a live decision-plane guest's. The secret comes back **wrapped to the
P-256 key the enclave's enrolment quote committed to**, so it crosses the
network readable by that enclave alone. That is not a protection against
the operator for a secret stored **whole**: it is sealed under your
tenant's OKMS key, which OKMS opens for the control plane without any
attestation, so the operator can read it; the decision plane's enclave
protects the verdict, not the secrets. The service refuses a whole store
without `acknowledge_operator_access: true` (built and tested, not yet
deployed). The same result is refused (`403`) for a secret naming a
different policy.

By default a policy **refuses to hold a whole secret at all**
(`require_split_secret`), so what oCCAM stores is one share of a 2-of-2
split and a release by oCCAM alone yields uniformly random bytes. In the
image key mode `customer` (observed: an
image booted with both disk keys handed over by its releaser alone, none of
them in oCCAM's audit, and refused with the releaser stopped) oCCAM stores no
value at all and your releaser holds each key whole. In the image key mode
`okms` (not available yet: built and tested against a fake OKMS only, it
needs an attested release OKMS does not offer yet) oCCAM stores nothing
either and your own OKMS releases each key to the attested cVM. See
[Release a secret against an attestation](how-to/release-a-secret.md).

## Awkward but fair

### Can I use oCCAM in production today?

**Yes.** Every blocking item of the operator's
production-readiness list - security, product and distribution - is closed
or accepted, each on an observation on hardware, a published document or a
recorded decision.

What the answer rests on:

- **Evidence is verified.** On TDX the attestation key is bound to the
  Quoting Enclave's report; on TDX and SEV-SNP alike the service verifies the
  signature and validates a real
  RFC 5280 certification path to a manufacturer root pinned in the binary and
  anchored on its public key rather than its name.
- **A signed result is issued**, as an ES256 JWT with `aud`, `jti` and the
  EAT claims, persisted and revocable, and third-party JWT libraries validate
  it.
- **The SEV-SNP path is observed end to end**: enrolment → attestation →
  signed policy evaluation → secret release (whole and split, wrapped to the
  quote-bound key) → disk binding and cVM images, with the result
  keys in measured guests.
- **The TDX path is observed end to end** for enrolment and attestation on
  the TD measurement computed from the image, Intel's verdict `UpToDate`, and
  for cVM images, whole-key and split-key with its enrolment
  credential, through `switch_root` to the running agent
  attesting.
- **A customer's path is observed end to end.** A newly created tenant
  followed the [Python SDK kit](../sdk-python/README.md)
  alone to a whole-key and then a split-key cVM
  `verified`, each admitted by its enrolment credential, under policies it
  signed and a whitelist signature it required; a Relying Party without any
  credential then verified one of its results, the signing guest's evidence
  included. The frictions it met were fixed in the SDK.
- The agent **refuses to fabricate**: where no hardware quote can be
  produced, it fails.

Its limits, in the order that matters:

1. **It is one region on one machine.** Several decision-plane guests can
   sign at once, but every other service has one replica on one node, the
   SEV-SNP ASIDs on that host are shared by every guest, availability is
   announced (99.5 %) and not yet measured, and the nightly encrypted
   database dump has never run on a server.
2. **Each TEE is exercised on one machine.** One EPYC 9135 Turin for
   SEV-SNP, one Xeon Gold 6542Y for TDX. Other hardware has not been tried.
3. **The TCB status on SEV-SNP is a floor, not a verdict.** AMD publishes
   none, so results say `NotPublished`, and what constrains the platform is
   the operator floor `OCCAM_SNP_MIN_TCB` (`0,0,1,71` on the operator's
   deployment, in the decision-plane guests too; a level per generation is written (Turin `0,0,1,71`, Genoa and Siena `0,0,30,0`, Milan `0,0,31,0`) and not deployed yet): read it in the
   discovery document's `snp_tcb_floor`, or apply your own to
   `cpu_claims.snp_tcb` (`occam.verify.require_snp_tcb` takes one level or
   a level per generation).
4. **Some of what is deployed has not been watched working** - among them
   the audit entry of a revocation route read back naming its caller (that
   of an automatic revocation was: `enclave.revoked` under the system actor
   `enrollment-svc:stale-revocation`, stored before the revocation), a GPU report
   refused, an agent surviving a burst of `401`s. The
   [capability matrix](../as-built/capability-matrix.md) says which, row by
   row.
5. **Tenancy has three layers, not four.** Row Level Security is absent by
   decision - `BYPASSRLS`, with the decision and what turning it on would
   require written into the schema - and isolation is the explicit
   `WHERE tenant_id = $n` in every query.
6. **Onboarding is partly manual.** The operator creates your tenant, its
   own OAuth client and, if you ask, a dashboard sign-in with one tool,
   and hands the secret and the SDK over privately.
7. **The next tier of the list is closed too.** What the list keeps open
   blocks nothing: lower-priority items, among them the Terraform
   provider's setting for the automatic revocation, not yet run against the
   service. A deployment cut off from the network has been
   observed, and a deleted tenant's OKMS keys are destroyed, after its audit
   is archived, by the purge route `POST /api/v1/tenants/{id}/purge`. A TDX
   host's quoting service that stops after seven days is restarted by a
   watchdog within a minute of its first failed quote. The list names each
   item with what it still needs.

See [the capability matrix](../as-built/capability-matrix.md), which carries
the file and line behind each statement.

### Why does the documentation say things the code does not do?

It should not, and this documentation set is built so that it is caught when
it does: a target set and an as-built set, a `status:` field on every page so
a reader always knows which one they are holding, and a capability matrix
that carries the file and line behind each claim and wins every
disagreement.

### Is oCCAM open source?

The repository is Apache-2.0. Whether and where it is published is not
settled, and the competitive analysis in the repository treats "openness to
be defined" as an open question rather than a commitment. The Python SDK is
private: it is on no public package index.

## Go further

- [Overview](overview.md)
- [Concepts](concepts.md)
- [Limitations](reference/limitations.md)
- [As-built capability matrix](../as-built/capability-matrix.md)

## Not yet available

- **GPU attestation beyond its first observation.** A composite type
  (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`) is admitted only with its
  GPUs verified by NVIDIA's NRAS, its result carrying
  `gpu_claims` under EAT profile v3. **A composite CPU+GPU attestation has
  been observed** (on HGX B300: a TD with eight NVIDIA B300,
  `TDX_WITH_NVIDIA_GPU`, the eight GPUs verified by NRAS, `hwmodel` `GB110`,
  and a policy's signed GPU constraints in force and accepting). Also
  observed on the same hardware: the agent setting the GPUs' ready state
  itself after a passing composite result, through a root helper; this
  service's own GPU verification (route B: NVIDIA's RIMs, OCSP and the
  measurements, no NRAS), a policy's GPU
  part refusing a VBIOS off its list (`gpu_requirement_not_met`), NRAS cut
  answered `503 OCCAM_ERR_012` with the agent backing off, and a GPU image
  built with `occam-image` (its TD measurement computed by the service,
  `source = build`) booting with its eight GPUs, its weights key released on
  GPU evidence and its weights volume opened. Not yet observed: a
  `SEV_SNP_WITH_NVIDIA_GPU` enclave, route B in air-gap mode, the GPUs' CC
  and devtools mode enforced by the policy (not enforced; a devtools
  GPU was refused by route A (NRAS) and by route B, its
  measurements differing from NVIDIA's RIMs), confidential inference end to end (the GPUs compute right under
  CC with PyTorch and `transformers`; vLLM 0.32.0 computes wrong on these
  GPUs), and a signed release statement. A GPU report alone is refused
  (`NVIDIA_B300_CC`, under `tee_types_refused`); without GPU evidence a composite attestation is a CPU-only
  result. `NVIDIA_H100_CC`, `NVIDIA_H200_CC`, `NVIDIA_B100_CC` and
  `NVIDIA_B200_CC` are not TEE types, and B300 is the only GPU model a
  policy may list.
  [TEE support matrix](reference/tee-support-matrix.md).
- **Intel SGX.** Not supported; process-level enclaves are out of scope.
- **An EAR output** (`draft-ietf-rats-ear-04`), and **receipts in a public
  append-only log** of the kind Azure MAA publishes.
- **Measured availability and high availability beyond the decision plane.**
  An availability probe runs every minute and no figure exists until it has a
  month of lines. [High availability](reference/high-availability.md).
- **Automatic revocation** on a vendor TCB advisory; of a node silent for
  long, the tenant's opt-in is deployed and was observed revoking. [Limitations](reference/limitations.md).
- **On TDX:** two TDs of one image at once, and an application secret
  released to a TD, are not yet observed (a
  whole-key image and a split-key one with its enrolment
  credential were, each running system attesting after
  `switch_root`).
  [Build a cVM image](how-to/build-a-confidential-vm-image.md).
- **The SDK on a public package index.**

---

**Questions?** Access [OVHcloud support](https://help.ovhcloud.com/).
