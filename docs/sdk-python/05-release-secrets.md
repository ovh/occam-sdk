---
title: "Release secrets"
excerpt: "Store a secret under a policy so that only your attested enclave obtains it, wrapped to its own key, and split it so that oCCAM holds only half"
updated: 2026-11-30
status: built
---

# Release secrets

> **Status: built.** Verified end to end on AMD SEV-SNP hardware, following
> this page, for a tenant with signed policies: a secret stored whole with `put_secret`
> and released to the enclave wrapped to its key; the same secret split with
> `occam.secret_split`, oCCAM's share stored with `is_share=True` and
> recombined by the agent with the share your releaser served wrapped to the
> enclave's quote-bound key; `require_split_secret` turned on in the signed
> set and a whole secret refused with `OCCAM_ERR_014`. The same split release
> runs on every boot of a disk-bound node and of a cVM.

**This page is for** the tenant who must hand a secret to its enclave and to
nothing else: store it under a policy, let the agent claim it wrapped to its
own key, and split it 2-of-2 so that oCCAM alone holds only random bytes.
A cVM image built in the key mode `customer` stores no secret at oCCAM at
all: your releaser (`occam-image releaser`, with `--customer-keys` below)
holds each key whole and hands it over after verifying the cVM's result, and
no release receipt exists for it
([Build a cVM image, 4c](10-build-a-confidential-vm-image.md#4c-customer-mode-occam-holds-no-key)).
An image built in the key mode `okms` (not available yet: built and tested
against a fake OKMS only) needs no releaser and stores nothing at oCCAM:
your own OKMS releases its keys to the attested cVM
([Build a cVM image](10-build-a-confidential-vm-image.md)).

## Before you start

- An enclave in `verified` under a policy you know the id of
  ([Enrol your enclave](03-enrol-your-enclave.md)); under signed policies,
  its `evaluated_policy_id`.
- An `OccamClient` for your tenant ([Install](02-install-and-authenticate.md)).
- For a split secret: a host of yours, reachable by the enclave and not run
  by oCCAM, for the share releaser, and the decision-plane measurement the
  operator publishes (`tee` mode).

## How a release works

```text
 YOU (SDK)                         oCCAM                             YOUR ENCLAVE (agent)
 ─────────                         ─────                             ────────────────────
 put_secret(name, value, policy) ► PUT /api/v1/secrets/{name}
                                   encrypted under your tenant's
                                   OKMS key, bound to `policy`
                                                                     attests: fresh result (JWT)
                                   POST /v1/secrets/{name}/release ◄ mTLS + {attestation_jwt}
                                   1 result verifies under the key its kid names: this
                                     guest's, or (tee mode) another guest's whose SEV-SNP
                                     report this guest verified to AMD's root, with the
                                     same measurement; live, iss and aud this service's
                                   2 the calling certificate IS the enclave the result names
                                   3 not revoked
                                   4 the secret is this tenant's and its policy is the one
                                     the result passed (signed mode: policy.id in the claim)
                                   5 the key the result names is the one the enclave
                                     registered at enrolment
                                   any failure → the same 403, no detail
                                   wrap to the enclave's encryption key ────► wrapped {v, epk, nonce, ct}
                                   (ECIES P-256 + AES-GCM, the key its         unwrap in memory,
                                    enrolment quote committed to)              write 0400 on tmpfs
```

A current agent also registers an MLKEM1024-P384 key (ML-KEM-1024 and
P-384, post-quantum): its enclave gets `secret_wrap` v3 instead, `{v: 3, enc,
ct}` (HPKE, MLKEM1024-P384, HKDF-SHA384, AES-256-GCM), never v2 or v1
(deployed; a v3 release has not yet been read back). An enclave whose agent
registered an X-Wing key (ML-KEM-768 and X25519) and no MLKEM1024-P384 key
gets `secret_wrap` v2, `{v: 2, enc, ct}` (HPKE, X-Wing), never v1; the P-256
form above is for an agent that registered neither.

The secret is wrapped to the **enclave's own key**, the one bound into its
enrolment report by enrolment binding v2 (with a server nonce). Neither the
transport, nor a logging proxy, nor oCCAM's own responses carry it readable.
A result whose `enclave_encryption_key` is not the key the enclave
registered is refused (`403`), and `/v1/attest` already refuses (`400`) a
request naming another key, so such a result is not issued. A result signed
by a decision-plane key that is merely listed in the database, without its
verified evidence, is refused (condition 1).

## 1. Store a secret

```python
# your machine
from occam.secret_split import b64u

client.put_secret("db-password", b64u(b"<the secret>"), policy_id="<uuid>",
                  acknowledge_operator_access=True)   # 204
print(client.list_secrets())             # names, policy and timestamps; never values
```

- `value_b64` is **base64url without padding**. `b64u` produces it.
- `policy_id` decides who gets it. **Signed tenant:** use the id of the
  signed policy that selects your enclave (`client.list_policies()`, the
  enclave's `evaluated_policy_id`, or the `policy.id` in its results).
  **Unsigned tenant:** the policy attached to the enclave. An enclave with no
  policy attached is refused at attestation.
- A whole secret is accepted only under a policy with
  `require_split_secret = false`. That is why the manual policy of
  [Enrol your enclave](03-enrol-your-enclave.md) sets it explicitly: a policy
  created without the field requires a split. **A policy created by
  `examples/onboard_tenant.py` requires the split** (it uses the SDK default,
  `True`): this `put_secret` is then refused - go to [§3](#3-split-it-so-occam-holds-only-half).
- The value is encrypted under your tenant's OKMS key before it reaches the
  database. The name is logged, never the value. **oCCAM can decrypt it**,
  which is what the split below removes: OKMS opens that key for the control
  plane's certificate without any attestation, so its operator can read a
  whole secret. **The service requires you to say you accept that**,
  `acknowledge_operator_access=True` (the SDK's keyword since occam-sdk
  1.1.0): a whole store without it, or a share with it, is refused `400`
  `OCCAM_ERR_014` before anything is written.
- Storing and deleting a secret are audited (`secret.stored`,
  `secret.deleted`), and so is every release. The entry is written first:
  when audit-svc cannot store it, nothing is stored, deleted or released
  (`503`, `OCCAM_ERR_016`).

**Expected output:** `put_secret` returns nothing (`204`); `list_secrets()`
lists the name with its `policy_id` and timestamps, never the value.

## 2. Let the agent claim it

In the guest's `/etc/occam/agent.env`:

```bash
# inside the cVM
OCCAM_SECRETS=db-password=/run/occam/secrets/db-password     # name=path, comma-separated
```

`name?=path` marks a secret as optional: its absence does not stop the
agent. At start, after enrolment and before its heartbeat loop, the agent
takes a **fresh** attestation, calls `POST /v1/secrets/{name}/release` with
its mTLS certificate and writes the unwrapped value to the path, mode `0400`,
owned by the agent's user. `/run` is tmpfs, and the agent refuses to start
while swap is active, so the value cannot reach a disk. The agent
**refuses** a secret released in the clear (`value_b64`), because it
registered an encryption key and the wrapped form was due.

**In a cVM built by `occam-image`** there is no file to edit: the image's
`agent.env` is part of its verified root, and the cVM has no login. Name the
secret at build, `occam-image build … --secret db-password=/run/occam/secrets/db-password`,
and store its value bound to the image's policy with `occam-image register …
--secret-value db-password=FILE` (in split mode as two shares, yours kept for
the releaser). The service holds it as `<image id>-db-password`: each image
has its own copy, registered with it: [Build a cVM image, step 4b](10-build-a-confidential-vm-image.md#4b-application-secrets).
Verified on AMD SEV-SNP hardware in a whole-key cVM (`secret released`,
then `secret written` to the path, on the serial console) and in a
split-key one (your releaser, started without `--listen`, listened on the
image's address and served the secret's share, which the agent
recombined). Not yet verified on Intel TDX.

`client.release_secret(name, jwt)` is the **operator-token** route to the
same handler (`POST /api/v1/secrets/{name}/release`). It returns
`wrapped`, or `value_b64` for an enclave that registered no key. Use it to
test the rule, not to deliver secrets: whatever holds the bearer token then
holds the response.

**The release receipt** (the SDK's `verify_release_receipt`). The answer
also carries `receipt`, the control plane's signed statement of this release
(the enclave, the result it was released on, its measurement, a SHA-256
commitment to the name, `share` or `whole`), signed by the key that signs
the results. Check it under that key, taken from its evidence verified to
AMD's root:

```python
# your machine
import base64
import json
from occam import verify_release_receipt
from occam.signer_evidence import fetch_signer_evidence, verify_signer_evidence

# ISSUER, TRUSTED: as in chapter 4; jwt: a result of the enclave, still live
answer = client.release_secret("db-password", jwt)
kid = json.loads(base64.urlsafe_b64decode(answer["receipt"].split(".")[0] + "=="))["kid"]
# the decision planes the release log publishes (chapter 4), or [DP_MEASUREMENT] pinned by value
key = verify_signer_evidence(fetch_signer_evidence(ISSUER, kid), trusted_measurements=TRUSTED,
                             expected_kid=kid)
receipt = verify_release_receipt(answer["receipt"], json.dumps({"keys": [key.jwk]}).encode(), issuer=ISSUER)
if not (receipt.names("db-password") and receipt.kind == "whole"):
    raise RuntimeError("the receipt is not the one of this release")
```

It does not attest the half of a split secret your releaser hands over:
that signs nothing.

## 3. Split it, so oCCAM holds only half

A secret oCCAM holds whole is a secret oCCAM can be compelled or compromised
into releasing. Split 2-of-2 on **your** machine:

```text
 your machine:   secret = held XOR kept
                 held ──► put_secret(..., is_share=True) ──► oCCAM
                 kept ──► your releaser, and nowhere else

 enclave ──EAT, mTLS──────────► oCCAM ──────────► held, wrapped to the enclave's key
 enclave ──GET /nonce─────────► your releaser
 enclave ──EAT carrying it────► your releaser ──► kept, wrapped to the key the EAT names
 enclave: secret = held XOR kept, in memory
```

```python
# your machine, never the control plane: a service that split for you would have held it whole
from occam import secret_split

shares = secret_split.split(open("secret.bin", "rb").read())    # refuses empty, max 64 KiB
client.put_secret("db-password", shares.held_b64, policy_id="<uuid>", is_share=True)
# write shares.kept_b64 to your releaser's store; never log it (repr() hides it)
```

Delete `held.b64` once it is stored with oCCAM: the two files together are
the whole secret.

`occam.secret_split` implements the scheme of the service's own split,
independently; the tests recombine shares across the two.
`examples/release_split_secret.py
store --cp … --name … --policy-id … --in secret.bin --kept-out kept.b64`
does the split and the upload in one step and writes your share `0600`; pass
your own client with `--client-id` and `--client-secret-file`.

Each share alone is uniformly random: whoever holds one learns the length
and nothing else. **Two mistakes void it:** splitting two secrets against
the same `held` (`split` draws `held` itself and offers no way to supply
one), and treating your share as harmless. It is half the secret.

### Serve your share only against a result you verified, and wrap it

The agent first asks your releaser for a nonce (`GET {OCCAM_SHARE_RELEASER_URL}/nonce`),
takes a fresh attestation carrying it, then calls
`POST {OCCAM_SHARE_RELEASER_URL}/share` with `{name, attestation_jwt,
recipient_pubkey_b64}`. It accepts `{"wrapped": …}` only, and **refuses** a
share answered in the clear (`{"share_b64": …}`).

**Why the share must be wrapped, and to which key.** A valid result is not a
secret: oCCAM stores it and serves it to an administrator
(`GET /api/v1/attestations/{id}/jwt`), and oCCAM's `held` share sits under an
OKMS key the operator holds. A releaser that answers `share_b64` to whoever
presents a valid result therefore lets an operator who is both administrator
and OKMS holder rebuild your secret. The key to wrap to is **not**
`recipient_pubkey_b64` alone, since any caller can name its own, but the
result's `enclave_encryption_key` claim: the key the enclave's attestation
quote committed to, in a result the measured decision plane signed. Serve
only when the two are equal:

```python
# your releaser host
from occam import secret_wrap
from occam.secret_split import unb64u

# result: what occam.verify.verify returned; unknown claims are in .other
named = result.other.get("enclave_encryption_key")    # absent: refuse
if not named or request["recipient_pubkey_b64"] != named:
    refuse()
answer = {"wrapped": secret_wrap.wrap(unb64u(named), kept_share_bytes)}
```

The reference releaser, `occam-share-releaser` (installed with the SDK;
`python -m occam.share_releaser` runs the same code):

```bash
# your releaser host; https://<storage-host>/release-log/ stands for the address
# the discovery document's release_log key gives
occam-share-releaser \
    --signer-evidence "https://<domain>/api/.well-known/signer-evidence" \
    --release-key release-key.pub.pem --release-log https://<storage-host>/release-log/ \
    --policy-signer "$SIGNER" --min-set-epoch <the set_epoch you last signed> \
    --audience "$AUDIENCE" --tenant "$TENANT" \
    --measurement <96 hex: your build> \
    --share db-password=kept.b64 --listen 0.0.0.0:8099
```

| Option | Required | Meaning |
|---|---|---|
| `--signer-evidence URL` | yes | the control plane's `/.well-known/signer-evidence`; only a key a measured decision plane proves it holds is accepted |
| `--decision-plane-measurement HEX96` | one of this or `--release-key` | a decision-plane measurement you accept (repeatable; one value today for every guest): the fallback, re-pinned after each deployment of oCCAM |
| `--audience` | yes | the `aud` your tokens carry (`audience_from_discovery`) |
| `--tenant` | no | refuse tokens for any other tenant |
| `--policy-signer THUMBPRINT`, `--min-set-epoch N` | no (recommended) | require the `policy` claim signed under your key at an epoch of at least `N` (default 1) |
| `--measurement HEX` | no (recommended) | the enclave builds that get the share, whole (96 hex; repeatable). Without it the releaser warns `no --measurement given: any enclave whose attestation passed, in this tenant, gets the share` |
| `--share NAME=FILE` | yes | a share to serve, base64url in `FILE` (repeatable) |
| `--listen ADDR:PORT` | no | default `127.0.0.1:8099` |
| `--ca-cert FILE` | no | the control plane's CA certificate (PEM), when a private CA issued its TLS certificate: the evidence is fetched verifying the certificate against it; refused with `--insecure-jwks` |
| `--insecure-jwks` | no | skip TLS verification when fetching the evidence: labs only |
| `--release-key FILE` with `--release-log DIR\|URL` (or `--release-statements PATH`) | recommended | in place of a pinned `--decision-plane-measurement`, accept every decision-plane measurement a release statement signed by that key names, with `--release-log` only once the statement is in the public release log under a signed head, so a deployment of oCCAM needs no re-pin; `--min-statement-age DAYS` with `--release-log-state FILE` waits that long. The key in service: key id `0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY`, compared with one you obtained outside the control plane; the log: `https://<storage-host>/release-log/`; both, and the key's public half, per region in [What you pin](trust-anchors.md). Written and tested, never run by a customer's releaser yet ([API reference](06-api-reference.md#the-occam-share-releaser-command)) |
| `--customer-keys` | no | 1.1.0: the files are the whole keys of a `customer` image, of which oCCAM holds nothing; requires `--tenant`, `--measurement` and `--policy-signer`, this releaser being the only gate ([Build a cVM image](10-build-a-confidential-vm-image.md)) |
| `--min-dp-snp-tcb BL,TEE,SNP,UCODE[,FMC]` | recommended | 1.1.0: hold the decision plane's own SEV-SNP evidence, every measurement pinned or named by a statement, to your floor: its committed and launch levels and the level of the VCEK that signed (`occam.signer_evidence.snp_tcb_problem`, the rule of `require_snp_tcb`); refused at start when malformed; without it the releaser warns at start. The certificates' validity windows are checked in every case |
| `--release-log-min-index N`, `--max-statement-age DAYS` | no | 1.1.0, with `--release-log`: accept no log entry below index N (needs `--release-log-state`, which keeps it so that it only moves forward), none whose first head is older than DAYS (1 to 3650). A statement the operator signs with `retires` withdraws a decision plane for good, in the log and in `--release-statements` alike |
| `--refuse-advisory ID` | no | answer the share only on a result whose platform meets this security bulletin, `AMD-SB-3059` for instance (repeatable): the posture the result names, recomputed against the bulletin baseline your SDK ships (`occam.verify.require_tcb_posture`); a claim that disagrees with the recomputation under the same baseline is refused; checked before the nonce is spent ([Verify results](04-verify-results.md)) |
| `--require-posture current` | no | answer the share only on a platform current on every bulletin of the baseline; `unknown` (a generation a bulletin gives no value for, or, on Intel TDX, an FMSPC the baseline does not cover) is refused |
| `--show-advisories` | no | print each verified result's advisories (`AMD-SB-3059 behind (snp>=8)`); refuses nothing |
| `--min-snp-tcb BL,TEE,SNP,UCODE[,FMC]` or `NAME=...;...` | no | answer the share only on a SEV-SNP result whose `cpu_claims.snp_tcb.committed`, and (1.1.0) `signing` when the result names it, meet your floor, component by component, the FMC when both name one (`occam.verify.require_snp_tcb`); refused at start when malformed; a result without `snp_tcb` or of no type refused; a TDX result not held to it. Your floor for a split secret; a whole secret is held to the operator's floor only. Or a level per generation, `Turin=0,0,1,71;Siena=0,0,30,0`: each result is held to its platform's level, and a platform the floor does not name is refused. Its limit: [Trusting the verifier](../attestation-service/reference/trusting-the-verifier.md) |

For an image built with `occam-image`, `occam-image releaser OUT
--decision-plane-measurement HEX` builds this command line from the image's
`registration.json` ([Build a cVM (Confidential VM) image](10-build-a-confidential-vm-image.md)).

```bash
# inside the cVM, /etc/occam/agent.env
OCCAM_SECRETS=db-password=/run/occam/secrets/db-password
OCCAM_SHARE_RELEASER_URL=http://<releaser>:8099
```

The releaser:

- verifies each decision-plane guest's SNP evidence with
  `occam.signer_evidence` against the measurements you pass, and accepts a
  token only under a key so verified. It keeps up to eight verified guest
  keys and fetches an unknown one by `?kid=`;
- requires `policy_result = pass`, your `--audience` and `--tenant`, and,
  with `--policy-signer`, the `policy` claim signed under your key at an
  epoch of at least `--min-set-epoch`; `--measurement` (repeatable) also
  pins the enclave builds it serves;
- serves `GET /nonce` (32 random bytes, base64url, single use, 300 s) and
  refuses a token whose `eat_nonce` it did not issue or has already spent,
  so a result releases once rather than for its lifetime; at most 4096
  nonces are open, and at most 64 per caller address
  (`503` beyond), so one caller cannot hold them all;
- with `--release-log`, reads the log at start, then every hour, and
  (occam-sdk 1.1.0) at once, at most every 30 s, when the decision
  plane's evidence, AMD's chain and signature verified, names a measurement
  not yet accepted: after a deploy a claim is answered as soon as the new
  statement is published, not at the next hourly read (with
  `--min-statement-age`, once it has aged); a token naming an unknown `kid`
  alone makes it fetch that guest's evidence, never the log;
- answers **only** `{"wrapped": …}` with `occam.secret_wrap`, to the
  strongest key the result names, and only when the request's recipient key
  equals it; a result naming no key is refused. A result from a current
  agent names `enclave_encryption_key_mlkem1024p384`: the share goes to that
  key with `secret_wrap` v3 (HPKE, MLKEM1024-P384), never v2 or v1, and only
  when `recipient_pubkey_mlkem1024p384_b64` equals it; `--require-wrap-v3`
  refuses a result that names none. A result naming
  `enclave_encryption_key_xwing` and no MLKEM1024-P384 key gets `secret_wrap`
  v2 (HPKE, X-Wing), never v1, only when `recipient_pubkey_xwing_b64` equals
  it (`--require-wrap-v2` refuses a result that names neither); a result
  naming only `enclave_encryption_key` gets ECIES P-256 (v1), only when
  `recipient_pubkey_b64` equals it;
- asks the control plane whether the result is revoked before it spends the
  token's nonce: `GET <cp>/.well-known/revocations/{jti}`, public, on the
  control plane `--signer-evidence` names, and refuses a revoked result and
  no answer alike (fail closed);
- logs `requiring a nonce from GET /nonce in every token (300s, single use)`
  at start: that line is the **expected output** of a releaser ready to
  serve.

An agent too old to ask for a nonce is refused by this releaser, and this
agent cannot claim through a releaser too old to serve `GET /nonce`
(`the share releaser refused a nonce (HTTP …)`).

#### A share that requires the GPUs

oCCAM's share can require GPU evidence: `put_secret(...,
require_gpu_evidence=True)`, or `examples/release_split_secret.py store
--require-gpu-evidence`, which reads the row back and deletes the share again
on a service that does not hold the requirement, both in the tenant it stored
the share in (`--tenant-id` for an administrator). When that read or delete
fails, it exits 1 and says the share may still be stored without the
requirement, with the `DELETE /api/v1/secrets/<name>` that removes it. The service then releases
it only on a composite result carrying the GPUs NVIDIA's NRAS verified
(release condition 13). Your half holds the same rule on its
own: `occam-share-releaser --require-gpu N [--gpu-hwmodel H] [--gpu-share
NAME]`, or `release_split_secret.py release --require-gpu N [--gpu-hwmodel
H]`, both through `occam.verify.require_gpu`. The two are independent
halves: each refuses a CPU-only result for its share. `hwmodel` names the
chip, not the product.

**There is no `--jwks` mode.** It trusted every key the operator publishes,
the OKMS key included, and answered in the clear; it was removed. A command
line that still passes `--jwks` or
`--i-accept-that-the-operator-can-sign` is refused at start with the reason;
replace it with `--signer-evidence` and `--decision-plane-measurement`.

The agent refuses a share marked `is_share` when no releaser is configured.
Proceeding would hand the workload random bytes of the right length.

**What the reference releaser is not**, by its own header: production. It
has no TLS, no rate limiting, and it holds your share in memory in the
clear. It does check revocation, fail closed: before it spends a token's
nonce it asks the public `GET <cp>/.well-known/revocations/{jti}` lookup of
the control plane `--signer-evidence` names, and refuses a revoked result
(`refused 'NAME': the result … is revoked (…)`) and no answer alike (not
reached, a status other than 200, a body that is not the service's answer
about that jti, a jti that is not a UUID: `refused 'NAME': revocation status
unknown, refused (fail closed): …`). So the releaser's host must reach the
control plane: while it cannot, every share is refused. The answer is the
operator's statement: it stops a result the operator withdrew, not the
operator; that is the signer evidence's job. Read it, then replace it with your own
service that makes the checks of [Verify results](04-verify-results.md) and
answers `wrapped` to the key the result names.
`examples/release_split_secret.py release` makes those checks with the SDK
and writes your share to a file (it is not a server). With
`--check-revocation` it calls `check_revocation`: a revoked result, and a
lookup that gives no answer, both keep the share where it is.

## 4. Make the split mandatory

```python
from occam import tenant_signing as ts
policy["require_split_secret"] = True          # in YOUR file
client.update_policy(policy_id, ts.create_policy_body(policy),
                     acknowledge_unsigned=True)   # signed tenant: 409 without it; you re-sign just below

# signed tenant: re-sign the set now (every attestation is refused until you do)
state = client.get_policy_signature()
epoch = state["set_epoch"] + 1
client.submit_policy_signature(epoch, ts.sign_policy_set(key, state["tenant_id"], epoch, policies))
if not client.get_policy_signature()["signature_matches_current_set"]:
    raise RuntimeError("the signature does not cover the policy set the service holds")
# the digest of "prod" changed: give your Relying Parties the new one
print(ts.policy_digests(policies), epoch)
```

`policies` is the **whole** list from your file, `policy` one element of it:
the set is signed as a whole, and a signature over part of it is refused.
For a tenant that signs its policies the service refuses the update
(`409`, `OCCAM_ERR_009`) unless `acknowledge_unsigned=True` says you sign
the set again at once; for an unsigned tenant the flag changes nothing.
`examples/resign_policies.py --apply <name>` does the update and the
signature in one step.
Verified: epoch 1 → 2, the next attestation passed under the re-signed
`prod`, and a whole secret stored under it was refused with
`OCCAM_ERR_014`. A Relying Party pinning the old digest refuses from now on,
which is the point of pinning it: update `DIGESTS` and `MIN_EPOCH` there too
([Verify results](04-verify-results.md)), and your releaser's
`--min-set-epoch`.

From then on, a `put_secret` naming that policy without `is_share=True` is
refused with `400`, `OCCAM_ERR_014`: the message says the policy requires
a split secret, to split it on your own machine (`occam.secret_split`), store
the share oCCAM keeps with `is_share=true` and serve the other from your own
releaser, since a secret stored whole can be released by the service alone,
which is what the split exists to prevent. The check runs before any KMS call and fails
closed (a database error answers `503`, `OCCAM_ERR_012`). A policy created without the field
stores `true` (`occam_shared::default_require_split_secret`); an update
without it keeps the stored value. The check **cannot verify** the
declaration, since a share and a secret are the same bytes: it moves the
property from offered to required by policy, not to proven. Secrets stored
whole before the flag was set stay as they were. Store them again as shares.

## Errors and refusals

| What you see | Cause | Fix |
|---|---|---|
| agent: release `403`, `OCCAM_ERR_002`, `Attestation does not authorise this secret` | any of the conditions above. Which one is deliberately not said | check the secret's `policy_id` against the policy that decides the enclave (signed: its `evaluated_policy_id`, or the `policy.id` of its results) and that the enclave is not revoked. The operator's log has the reason |
| release `403` with a result issued before the policy's last `PUT`, or before a rotation of your policy key | a result issued before its policy last changed releases nothing (release condition 14), nor one whose `policy.signer` is not your key in force (condition 15) | let the enclave attest again (its agent does at its next claim); after a key rotation, sign the policy set under the new key first |
| `put_secret` `400` `OCCAM_ERR_014` | the policy requires a split | split, and store `held` with `is_share=True` |
| `put_secret` `400` `OCCAM_ERR_014`, "A secret stored whole ... can open without any attestation" | a whole secret without `acknowledge_operator_access=True` | split it and store the share, or pass the flag to accept that the operator can read it |
| `put_secret` `400` `OCCAM_ERR_014`, "acknowledge_operator_access is for a secret stored whole only" | the flag on a share | leave it out |
| `put_secret` raises `ValueError` before anything is sent | the name is not 1 to 192 characters of `A-Z a-z 0-9 . _ -` starting with a letter or a digit (1.1.0; the service applies the same rule, `400` `OCCAM_ERR_014`) | rename the secret (`occam.client.secret_name_problem(name)` says why) |
| `put_secret(..., require_gpu_evidence=False)` `409` | the secret requires GPU evidence, and a store never lowers it | delete the secret and store it again without it: both audited. A store that does not name the field keeps the requirement |
| release `403` on a secret that requires GPU evidence (`list_secrets()` says `require_gpu_evidence: true`) | release condition 13: the result carries no GPU claims (a CPU result, or a composite attestation that sent no GPU evidence), or fewer than the policy's `gpu_min_count` | attest with the GPUs' evidence (the running system's agent of a GPU image does, with NVML); a releaser started with `--require-gpu` refuses the same result for its share |
| `release_split_secret.py store --require-gpu-evidence` exits 1, `oCCAM does not hold require_gpu_evidence` | the service predates GPU-bound secrets and ignores the field: it would release the share on a CPU-only result; or the secrets listed in the tenant do not include the share, so the requirement cannot be confirmed. The share was deleted again | delete your kept share, or store again once the service is updated |
| `release_split_secret.py store --require-gpu-evidence` exits 1, `could not check that oCCAM holds require_gpu_evidence` | the read back or the delete failed: the share may still be stored without the requirement, so released on a CPU-only result | delete it with the `DELETE` the message names (or `OccamClient.delete_secret`), then your kept share |
| agent: `the share releaser refused a nonce (HTTP …)` | the releaser predates `GET /nonce` | update the releaser |
| agent: `the share releaser refused (HTTP …)` | your releaser's own verdict | read your releaser's log |
| releaser log: `refused '<name>': the SEV-SNP TCB does not meet --min-snp-tcb: snp_tcb.committed.<component> is …, below the … of your floor` | the host's committed TCB is below the floor you started the releaser with. After a firmware hot load, `committed` stays at the old level until the operator commits the new firmware (AMD's `SNP_COMMIT`), while `current` and `reported` may already show the new one | ask the operator to patch the host's firmware or microcode and, after a hot load, to commit it; read `snp_tcb.committed` in a fresh result before raising your floor; or start the releaser with the floor you accept |
| agent refuses a cleartext release | the control plane answered `value_b64` to an agent that holds a key | ask the operator: a downgrade or a lost key |
| agent refuses the releaser's `share_b64` | your releaser answered your share in the clear (current agents refuse it) | wrap it to the result's `enclave_encryption_key` (`occam.secret_wrap`), as `occam-share-releaser` does |
| `503`, `OCCAM_ERR_016` on store, delete or release | audit-svc could not store the entry; nothing was done | retry once audit-svc is back |
| a secret-bound workload stops after revocation | expected: a revoked enclave's release is refused, and the revocation is sticky to the node: the same node id (TEE type, measurement, signer and hostname) is refused at enrolment (`OCCAM_ERR_010`) until an administrator reinstates it; its agent then exits 79 and is not restarted (built and tested, not yet verified on real hardware). `occam-share-releaser` refuses a revoked result too: it asks the control plane's revocation lookup before it spends a token's nonce | re-enrol a healthy image, or have the node reinstated (`client.reinstate_enclave(id)`, administrator) and restart its agent |
| releaser log: `refused '<name>': the result … is revoked (…)` | the operator revoked the result (an enclave revoked between issue and use) | re-enrol a healthy image, or have the node reinstated, then a fresh result is answered |
| releaser log: `refused '<name>': revocation status unknown, refused (fail closed): …` | the releaser's host did not get the control plane's answer about the result: not reached, a status other than 200, a body that is not the service's answer about that jti, or a jti that is not a UUID | let the releaser's host reach the control plane `--signer-evidence` names (the same address, `/.well-known/revocations/{jti}`), with the same `--ca-cert` |
| releaser exits at start, `--jwks was removed …` | a command line written for the removed mode | `--signer-evidence` and `--decision-plane-measurement`, as above |
| releaser answers the agent `403 {"error": "refused"}` | one of its checks failed; the reason is in its own log | read the releaser's log; check `--measurement`, `--tenant`, `--policy-signer`/`--min-set-epoch` against the enclave's result |

## Security notes

- **A whole secret is one oCCAM can release.** It sits under your tenant's
  OKMS key, which the operator holds. Split anything the operator must not
  be able to obtain, and leave `require_split_secret` at its default, `true`.
- **Split on your machine**, never on a machine oCCAM runs on, and never
  reuse a `held` share for two secrets. Delete `held.b64` once stored: the
  two files together are the secret.
- **Your kept share is half the secret.** Keep it `0600`, never log it, and
  serve it only wrapped to the result's `enclave_encryption_key`, never in
  the clear and never to `recipient_pubkey_b64` alone.
- **Pin what your releaser accepts**: the decision-plane measurement, your
  `--policy-signer` and `--min-set-epoch`, your `--tenant` and your builds
  (`--measurement`). A releaser that pins none of them serves any enclave
  that passed in your tenant.
- **The reference releaser is not production**: no TLS, no rate limiting.
  Its revocation lookup is fail closed: it refuses every share while the
  control plane does not answer. Run it behind your own TLS, or write your own with
  the checks of [Verify results](04-verify-results.md).

## Related pages

- [Bind a node's disk](09-bind-a-node-disk.md): the 2-of-2 split applied to a
  node's `/data` key, with your own share releaser, rotation and revocation
- [Build a cVM image](10-build-a-confidential-vm-image.md):
  `occam-image releaser` for a split-key image
- [Release a secret](../attestation-service/how-to/release-a-secret.md),
  with the `curl` calls
- [SDK reference](06-api-reference.md): `put_secret`, `secret_split`,
  `secret_wrap`, `occam-share-releaser`

## Not yet available

- **A release refused because the result's signed `policy.id` is not the
  secret's policy, verified against the live service.** The rule is in the
  handler and exercised in its accepting direction
  ([Limits and guarantees](08-limits-and-guarantees.md)).
- **A release refused because the result was signed by a decision-plane key
  listed without verified evidence, verified against the live service.**
  Deployed and tested; the accepting path is verified.
- **`examples/release_split_secret.py store` against the live service.**
  Its `release` has run against a live control plane (the result verified,
  the share written byte for byte); `store`, which writes a secret, has not.
