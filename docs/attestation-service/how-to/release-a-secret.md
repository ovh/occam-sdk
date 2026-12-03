---
title: "Release a secret against an attestation"
excerpt: "Closing the loop, so a key only ever reaches an enclave that passed - and, split 2-of-2, never through oCCAM alone"
updated: 2026-11-11
status: built
---

# Release a secret against an attestation

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

**Purpose:** make a secret - a disk key, a database credential, model
weights - reachable **only** by a workload that has just proven what it is,
wrapped to a key that exists only inside that TEE.
**Who:** the tenant who owns the secret (storing it), the agent on the TEE
node (claiming it), and, for a split secret, the customer's own releaser.

> **Status: built.** Measured end to end on SEV-SNP hardware: a secret
> released wrapped to the enclave's own key; a secret split 2-of-2, oCCAM
> releasing its share and the customer's `--signer-evidence` releaser the
> other, recombined byte for byte in the guest; a policy requiring the split,
> refusing a whole secret (`400 OCCAM_ERR_014`) and accepting a declared
> share; and a release under a tenant-signed policy, through a releaser
> pinning the decision plane's measurement, both shares wrapped to the key
> the quote commits to. Also verified: a disk-bound node's `/data` opened by
> a released 2-of-2 key through the decision plane (with a releaser that is
> down and a node of another measurement both refused), and the
> cVM (Confidential VM) images of `occam-image` unlocked the same way on SEV-SNP
> (split and whole) and on Intel TDX (whole and split key). What is not yet
> available - a releaser that checks revocation, two refusal cases not
> verified live - is listed under [Not yet available](#not-yet-available).

For a node's disk (a verified root, a LUKS2 volume opened by a 2-of-2 key,
rotating that key) see [Bind a node's disk](bind-a-node-disk.md); for your
own QCOW2 turned into a cVM that unlocks only after it attests, see
[Build a cVM image](build-a-confidential-vm-image.md). Both are
built on this page.

## Why this is the step that matters

An attestation result nobody acts on is a log line. The value appears when
something is gated on it: the workload cannot obtain what it needs until it
has proven it is the workload you approved, on genuine hardware, with
current firmware. Root on the hypervisor then no longer yields the disk key,
because the key is released against a measurement the attacker cannot
produce without your build.

## How it works

```text
workload (agent)            oCCAM                         OKMS
   |  Attestation Result      |                             |
   |  (quote committed to     |                             |
   |   its encryption key)    |                             |
   |------------------------->| 1-3 verify the result under |
   |                          |     the key its kid names;  |
   |                          |     exp, aud, iss           |
   |                          | 3b  the caller is the       |
   |                          |     enclave it names (mTLS),|
   |                          |     or of its tenant        |
   |                          | 4   not revoked             |
   |                          | 5-6 same tenant, and the    |
   |                          |     secret's policy is the  |
   |                          |     one the result passed   |
   |                          |     (the signed one, in     |
   |                          |     signed mode)            |
   |                          | 10  a share, if the policy  |
   |                          |     now requires a split    |
   |                          |  decrypt the stored value   |
   |                          |---------------------------->|
   |  secret, wrapped to the  |<----------------------------|
   |  enclave's key (ECIES)   |                             |
   |<-------------------------|  audit secret.released, then answer
```

Two properties are the whole point:

**The secret is wrapped to the enclave's own public key.** The agent
registers a P-256 encryption key at enrolment; the enrolment quote commits
to it (binding v2, `occam_shared::enrolment_binding`, with a server nonce),
and every attestation quote commits to it again by
`SHA256(encryption_pubkey)` (`occam_shared::attest_binding`). The result
names it as `enclave_encryption_key`. The two commitments are compared:
`/v1/attest` refuses with `400` an encryption key other than the one
registered at enrolment, and a release refuses with `403` a result whose
`enclave_encryption_key` is not the enclave's registered key. So the secret
is decryptable only *inside* the TEE that produced the quote - not by a
logging proxy, a TLS terminator, or oCCAM itself. The scheme is
`occam_shared::secret_wrap` (v1: ephemeral ECDH P-256, HKDF-SHA256,
AES-256-GCM); `occam-verify` and the SDK's `occam.secret_wrap` are
independent implementations of it. **v2**: an enclave whose agent registered an X-Wing key beside its
P-256 key receives `{"v": 2, "enc", "ct"}`, HPKE with X-Wing (ML-KEM-768 +
X25519), HKDF-SHA256 and AES-256-GCM, a hybrid post-quantum wrap a recording
of the TLS session cannot open later; never v1 then. A tenant may require v2
(`PUT /tenants/{id}/secret-wrap-policy`, one-way), and from 2027-01-01 every
tenant does: an enclave without an X-Wing key then receives nothing.
**v3** (written and tested, not yet deployed): an enclave whose agent also registered an MLKEM1024-P384 key (ML-KEM-1024, the parameter set CNSA 2.0 approves, with P-384; 1665 bytes) receives `{"v": 3, "enc", "ct"}`, HPKE with MLKEM1024-P384, HKDF-SHA384 and AES-256-GCM, never v2 or v1 then. A tenant may require v3 (`require_secret_wrap_v3` on the same route, one-way); no date requires it for every tenant.

**The release condition is a policy, not application code.** Which secret
a workload may obtain is bound to an attestation policy, so loosening it is
a policy change - signed by the tenant in signed mode, audited either way -
not a code change in whatever service holds the secret.

## Before you start

- A **tenant token** (`$TOKEN`): a tenant-scoped OAuth client, or an
  administrator's token, which must then name `tenant_id` in every write.
- A **policy** that admits the workload, and its id (`$POLICY_ID`) - see
  [Define an attestation policy](define-an-attestation-policy.md). In signed
  mode, the policy must be in the set you signed -
  [Sign your policies](sign-your-policies.md).
- An **enrolled agent** on the TEE node, from a release that registers an
  encryption key at enrolment (every current agent does).
- For a split secret (the default): a machine of **yours** to split on, a
  host for your releaser that the node can reach, and the Python SDK 1.1.0
  on both (see
  [Install and authenticate](../../sdk-python/02-install-and-authenticate.md)),
  plus the **decision-plane measurement** you trust - see
  [Verify the decision plane](verify-the-decision-plane.md). The releaser
  needs a control plane with `result_signer = tee`.

## Splitting the secret, so oCCAM cannot release it alone

Some providers decline to operate an attestation service at all, because
the operator would then hold a key. Splitting the secret makes
the same thing true here without giving up the managed service:

```text
   you            secret = held XOR kept
                  |-- held  --> stored with oCCAM, is_share: true
                  `-- kept  --> your releaser, and nowhere else

   enclave  --EAT-->  oCCAM         -->  held, wrapped to the enclave's key
            --EAT-->  your releaser -->  kept, wrapped to the same key
            secret = held XOR kept   (in the TEE, on tmpfs)
```

A share is uniformly random and as long as the secret, so a release from
oCCAM alone yields nothing. oCCAM still does the part you cannot do yourself -
decide whether the enclave is what it claims - and says so in a signed
result your releaser verifies itself. **The host judges; you release.**
A new policy requires this (`require_split_secret` defaults to `true`, see
[below](#making-the-split-mandatory-require_split_secret)).

### 1. Split it on your own machine

```bash
# your own machine - neither the control plane nor the TEE node
python split-secret.py split --in secret.bin --held-out held.b64 --kept-out kept.b64
```

Both files are created `0600` and never overwritten. `held.b64` is oCCAM's
share, `kept.b64` yours; together they are the whole secret, so delete
`held.b64` once it is stored. There is deliberately **no endpoint that
splits for you**: a service that received the whole secret in order to split
it has held the whole secret. `split-secret.py` and the SDK's
`occam.secret_split` are the customer-side halves of
`occam_shared::secret_split`, written apart from it on purpose.

### 2. Store oCCAM's share

```bash
# your own machine
curl -X PUT "$OCCAM/api/v1/secrets/db-password" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"value_b64\":\"$(cat held.b64)\",\"policy_id\":\"$POLICY_ID\",\"is_share\":true}"
```

Expected: `204 No Content`. `value_b64` is base64url **without** padding.
An administrator adds `"tenant_id":"<uuid>"`; a tenant token's own tenant is
used and the field ignored. The value is sealed under the tenant's OKMS key
before it reaches the database; the audit entry `secret.stored` (written
**before** the row) names the secret, its policy and `is_share` - never the
value. A second `PUT` of the same name overwrites it.

Steps 1 and 2 in one call of the SDK, on your own machine, with the client
the operator handed over to you (your share is written first, so a refused
`PUT` leaves you holding it):

```python
# your own machine, never the control plane
import os
from occam import OccamClient, secret_split

shares = secret_split.split(open("secret.bin", "rb").read())    # refuses empty, max 64 KiB
fd = os.open("kept.b64", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "w") as fh:
    fh.write(shares.kept_b64 + "\n")
client = OccamClient("https://<domain>", client_id="<your client id>",
                     client_secret=open("client_secret").readline().strip())
client.put_secret("db-password", shares.held_b64, policy_id="<policy uuid>", is_share=True)
```

`examples/release_split_secret.py store` does the same in one command,
with `--client-id <your client id> --client-secret-file client_secret` for
the client of your own.
`store --require-gpu-evidence` has oCCAM release its share only on
a result whose GPUs NVIDIA's NRAS verified, reads the row back and deletes
the share again on a service that does not hold the requirement (both in the
tenant it stored the share in; a failed read or delete exits 1 naming the
`DELETE` that removes the share); `release
--require-gpu N [--gpu-hwmodel H]` holds your half to the same rule.

This service cannot check `is_share` - a share and a secret are the same
bytes. It records what it was told and repeats it on every release
(`"is_share": true`), so nothing downstream has to guess.

### 3. Run your releaser

The releaser ships in the SDK as `occam-share-releaser`
(also `python -m occam.share_releaser`, or `python share-releaser.py`
from a checkout). It verifies the result itself - the token's ES256 check is
standard-library Python - and accepts only a result signed by a key that a
measured decision-plane guest proves it holds:

```bash
# your releaser host; https://<storage-host>/release-log/ stands for the address
# the discovery document's release_log key gives
ISSUER=$(curl -s "$OCCAM/.well-known/attestation-service" | jq -r .issuer)
occam-share-releaser \
  --signer-evidence "$ISSUER/.well-known/signer-evidence" \
  --release-key release-key.pub.pem --release-log https://<storage-host>/release-log/ \
  --audience "$(curl -s "$OCCAM/.well-known/attestation-service" | jq -r '.audience[0]')" \
  --tenant <tenant uuid> \
  --measurement <96 hex: your workload's measurement> \
  --policy-signer <RFC 7638 thumbprint of your tenant key> --min-set-epoch <N> \
  --share db-password=kept.b64 \
  --listen 0.0.0.0:8099
```

Expected on its standard error:

```text
share-releaser: 1 share(s), 1 verified signer key(s), audience https://<domain>/api, tenant <uuid>
  requiring a signed policy under <thumbprint>, epoch >= <N>
  requiring a nonce from GET /nonce in every token (300s, single use)
```

| Option | Meaning |
|---|---|
| `--min-dp-snp-tcb BL,TEE,SNP,UCODE[,FMC]` | occam-sdk 1.1.0. Hold the decision plane's own SEV-SNP evidence to your floor: its committed and launch levels and its VCEK's level, component by component (the reported level is not held), and refuse a current level below the reported or the committed one; the AMD certificates are also held to their validity windows, with or without a floor. Recommended; without it the releaser warns at start |
| `--release-log-min-index N`, `--max-statement-age DAYS` | occam-sdk 1.1.0, with `--release-log`: no log entry below index N (kept in `--release-log-state`, only forward), none older than DAYS (1 to 3650). The operator can also retire a decision plane with a signed statement naming it in `retires`, applied at once and for good; an SDK before 1.1.0 refuses a log holding one, so upgrade every releaser |
| `--signer-evidence URL` | **Required.** The control plane's `/.well-known/signer-evidence`. Verified against AMD's pinned root at start-up, and again for every `kid` it does not know (`?kid=<kid>`, then the plain URL); up to eight verified keys kept |
| `--decision-plane-measurement HEX96` | **Required, repeatable**, unless `--release-key` is given (the fallback). The decision-plane builds you trust: one value for every instance, two during a switch-over, re-pinned after each deployment |
| `--release-key FILE`, with `--release-statements PATH` or `--release-log DIR` | accept every decision-plane measurement a release statement signed by that key names, with `--release-log` only once it is in the public log under a signed head (`--min-statement-age DAYS` with `--release-log-state FILE` waits that long). **Recommended**: a deployment of oCCAM then needs no re-pin. `--release-log` takes a directory or the log's https address, `https://<storage-host>/release-log/`; the key in service has the key id `0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY`, to compare with one you obtained outside the control plane. Since 1.1.0, a statement the log does not yet accept read again at once when the decision plane's evidence names it (at most one read every 30 s) |
| `--customer-keys` | occam-sdk 1.1.0: the files are a `customer` image's whole keys, of which oCCAM holds nothing; requires `--tenant`, `--measurement` and `--policy-signer` ([Build a cVM image](build-a-confidential-vm-image.md)) |
| `--audience` | **Required.** The `aud` your results carry - read it from the discovery document: the issuer carries an `/api` suffix, and a releaser that guesses refuses every token |
| `--tenant` | Refuse results of any other tenant |
| `--measurement` | Repeatable. Compared whole with `cpu_claims.measurement`: 96 hex (SEV-SNP, TDX) or 64 (a 32-byte value); any other length is refused at start. Without it, **any** enclave of the tenant that passed gets the share, and the releaser says so |
| `--policy-signer`, `--min-set-epoch` | Require the `policy` claim of a tenant-signed set, under your key, at an epoch no older than `N` (default 1) |
| `--share NAME=FILE` | **Required, repeatable.** A share to serve, base64url in `FILE` |
| `--listen HOST:PORT` | Default `127.0.0.1:8099` |
| `--ca-cert FILE` | the control plane's CA certificate (PEM), when a private CA issued its TLS certificate; the evidence is fetched verifying the certificate against it. Refused with `--insecure-jwks` |
| `--insecure-jwks` | Skip TLS verification when fetching the evidence. Test deployments only |

Its protocol, for an agent or your own client:

- `GET /nonce` → `200 {"nonce": <base64url of 32 random bytes>, "expires_in": 300}`.
  Single use, held in memory (a restart forgets them - the safe direction);
  past 4096 outstanding it answers `503`.
- `POST /share {"name", "attestation_jwt", "recipient_pubkey_b64"}` →
  `200 {"wrapped": {v, epk, nonce, ct}}`, ECIES to the result's
  `enclave_encryption_key`, and only when `recipient_pubkey_b64` equals it.
  The result's `eat_nonce` must be one this releaser issued less than 300 s
  ago and has not spent; it is spent by the first token that passes every
  check, so **a result is good for one release**, not for its lifetime.
- Every refusal is `403 {"error": "refused"}` - an unknown name included,
  so the port is not a directory - with the reason on the releaser's
  standard error. It logs each release as
  `released '<name>' to enclave <id> (attestation <jti>), wrapped to its quote-bound key`.

For an image built with `occam-image`, `occam-image releaser OUT` starts the
same program with the arguments computed from the image's registration -
see [Build a cVM image](build-a-confidential-vm-image.md). For
a disk-bound node, `disk-bound-releaser.sh` runs it with every
guest's measurement computed rather than typed.

There is no other mode. `--jwks` (which trusted every key the operator
publishes, OKMS key included, and answered the share in the clear) was
removed; the releaser refuses it at start and says why.

### 4. Point the agent at both

```bash
# TEE node - the agent's environment
OCCAM_SECRETS=db-password=/run/occam/secrets/db-password
OCCAM_SHARE_RELEASER_URL=http://<releaser>:8099
```

`OCCAM_SECRETS` is a comma-separated list of `name=path`, or `name?=path`
for a secret that may be absent (the next disk key during a rotation). With
a releaser configured, the agent asks it for one nonce per secret, attests
afresh with that nonce, claims oCCAM's share over mTLS at
`POST /v1/secrets/{name}/release`, presents the same result to the
releaser, unwraps both inside the TEE and writes the XOR. `/run` is tmpfs,
the agent refuses to start while swap is active, and the file is created
`0400` before any byte reaches it.

### 5. Check it

```bash
# TEE node
ls -l /run/occam/secrets/          # -r-------- … db-password
# your own machine
curl -s "$OCCAM/api/v1/audit?action=secret.released&limit=5" \
  -H "Authorization: Bearer $TOKEN" | jq '.data[] | {timestamp, actor, resource_id, details}'
```

The `secret.released` entry is written before the bytes leave: its `actor`
and `resource_id` are the enclave's id, and its `details` are
`name:<secret> policy:<id> jti:<jti> kind:share by:<caller>` (or
`kind:whole`; `by:` the enclave id of an agent, or the `sub` of a user or
client), which the listing gives as base64url, as it gives every plaintext
that is not JSON.
On the releaser, the `released …` line above.

## A cVM image in the key mode customer: oCCAM stores nothing

A cVM image built with `occam-image build --key-mode customer` takes the
other path to its end: oCCAM stores **no** secret of the image, not even a
share. `occam-image register` signs the image's policy and stores nothing
(it refuses an image whose `<image id>-*` secrets the service already holds,
and the policy, declared `customer`, then refuses any secret stored under it
with `409`); each disk key and application secret stays whole in your
`keys/<k>.kept`. At boot the cVM's agent never calls
`POST /v1/secrets/{name}/release`: it asks **your releaser** alone
(`occam-image releaser`, which runs `occam-share-releaser --customer-keys
--tenant ... --measurement ... --policy-signer ...`), which verifies the
cVM's attestation result itself, and the decision plane that signed it
against the measurement you pinned or the operator's signed release log
(`--release-key`, `--release-log`), then hands each key over whole, wrapped
to the cVM's quote-bound key. oCCAM attests and releases nothing, so no
[release receipt](#the-release-receipt) exists for such a cVM, and your
releaser checks no revocation (a result lives at most its policy's
`attestation_ttl_secs`). Verified on SEV-SNP and Intel TDX (both disk keys
handed over by the customer's releaser alone, none released by oCCAM;
refused with the releaser stopped). How to choose between the three
modes: [Build a cVM image, whole, split or customer](build-a-confidential-vm-image.md#whole-split-or-customer).

## A whole secret, released by oCCAM alone

Under a policy with `require_split_secret: false`, oCCAM holds the whole
secret and the release needs no releaser. Simpler, and weaker: this service
alone can then release it (see [Security notes](#security-notes)), and its
operator can read it: the secret is sealed under your tenant's OKMS key,
which OKMS opens for the control plane's certificate without any
attestation. So the store must say you accept that,
`"acknowledge_operator_access": true`; without it, and with it on a share,
the store is refused `400 OCCAM_ERR_014` before anything is written (both
refusals verified against a live service).

```bash
# your own machine
VALUE=$(base64 -w0 < secret.bin | tr '+/' '-_' | tr -d '=')
curl -X PUT "$OCCAM/api/v1/secrets/test-disk-key" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"value_b64\":\"$VALUE\",\"policy_id\":\"$POLICY_ID\",\"acknowledge_operator_access\":true}"
```

Then `OCCAM_SECRETS=test-disk-key=/run/occam/secrets/test-disk-key` on the
node, without `OCCAM_SHARE_RELEASER_URL`.

### The release call, as it is served

The agent makes it; this is what it sends:

```bash
# TEE node, presenting the agent's own client certificate
curl --cert agent.crt --key agent.key -X POST "$OCCAM/v1/secrets/test-disk-key/release" \
  -H 'Content-Type: application/json' \
  -d "{\"attestation_jwt\":\"$RESULT_JWT\"}"
```

```json
{
  "wrapped": { "v": 1, "epk": "BD35…", "nonce": "2t_sMn3hN13J18OM", "ct": "pF14…" },
  "enclave_id": "01a0aa7d-…",
  "policy_id": "baeb3285-…",
  "is_share": false,
  "receipt": "eyJhbGciOiJFUzI1NiIs…"
}
```

`epk` is an ephemeral P-256 public key, uncompressed (it starts with
`0x04`), so every release is a fresh ECDH; `ct` is the ciphertext and its
16-byte GCM tag. `is_share` is always present. `value_b64` (the secret in
the clear, TLS only) replaces `wrapped` only for an enclave that registered
no encryption key - no current agent; the agent treats a cleartext answer
as a failure.

**Two routes serve the same handler**, and which one you use decides who
can call it:

| Route | Authenticated by | Who calls it |
|---|---|---|
| `POST /v1/secrets/{name}/release` | The agent's client certificate (agent mTLS Ingress, beside `/v1/attest`) | **The enclave itself**. Extra condition: the certificate must belong to the enclave the result names |
| `POST /api/v1/secrets/{name}/release` | A bearer token | Something acting on the enclave's behalf (the SDK's `OccamClient.release_secret`) |

**The result is verified under the key it names**: the control plane's own,
or, in `tee` mode, another decision-plane guest's - admitted only after
verifier-svc has checked that guest's SEV-SNP report to the AMD root, its
measurement equals this guest's, and its `REPORT_DATA` commits to the key
- then its `exp`, that its `aud` holds this
control plane's issuer, and that its `iss` is this issuer.

**The result is evidence, not a credential.** It travels in the body; the
caller still authenticates normally, and only as someone the result may be
presented by: an agent only its own enclave's result (mTLS), a user or
client of a tenant only a result of that tenant, an administrator any. A
user of another tenant holding your result gets the same `403` for every
name (verified against a live service): it can neither trigger your
releases nor learn which of your secret names exist. Presenting it as
`Authorization: Bearer` does not work, by design: a result is issued for a
Relying Party audience, the gateway requires its own, and a result - stored
in cleartext and readable at `GET /api/v1/attestations/{id}/jwt` - must not
be replayable as an API token.

**The refusal is the interesting half.** Verified against a live
deployment: a second policy with identical content, a second secret naming
it, claimed with the same result - valid in every respect, same enclave and
tenant, unexpired, unrevoked:

```text
403  OCCAM_ERR_002  "Attestation does not authorise this secret"
```

It attests a different policy, so it releases nothing. In signed mode the
condition is read from the result's signed `policy` claim: its `id` must be
the secret's policy, and a result with no signed policy releases nothing.
Every refusal is this same `403`; which condition failed is not said, so the
endpoint is not an oracle for policies and secret names.

### The release receipt

Every `200` carries `receipt`: the control plane's signed statement that it released
this secret, to this enclave, on this result. A compact JWS, ES256, signed
by **the key that signs the Attestation Results** (in `tee` mode the key
born in the decision-plane guest's encrypted memory and bound to its SEV-SNP
report, [keys and trust, 2ter](../reference/keys-and-trust.md#2ter-the-result-keys-born-in-the-guests)),
under its own header type:

```text
header  {"alg":"ES256","kid":"<the result key's kid>","typ":"occam-release-receipt+jwt"}
payload {"iss":"https://<domain>/api","iat":1792224000,"jti":"<the receipt's id>",
         "receipt":"occam/release-receipt/v1","tenant_id":"…","enclave_id":"…",
         "result_jti":"<the result it was released on>","tee_type":"SEV_SNP",
         "measurement":"<that result's cpu_claims.measurement>",
         "secret_name_sha256":"<SHA-256 of the name, lowercase hex>",
         "kind":"share","gpus":8}
```

Both JSON texts are compact, their keys in this order; `gpus` is written
only for a result that carries GPU claims (a GPU image's weights key);
`kind` is `share` or `whole`. Nothing in it is secret: no value, no share, no
policy, no region, no node. The secret's name appears only as the SHA-256 of
its UTF-8 bytes, which keeps it out of a public page's clear text and hides
nothing from whoever can guess it (a cVM's `<image id>-root`).

**Verify it** with the SDK, under the key its `kid` names, taken from that
key's evidence verified to AMD's root, never from a key set the operator
publishes:

```python
# your own machine
from occam import verify_release_receipt
from occam.signer_evidence import fetch_signer_evidence, verify_signer_evidence

kid = ...  # the receipt's header kid
evidence = fetch_signer_evidence("https://<domain>/api", kid)
key = verify_signer_evidence(evidence, trusted_measurements=[DECISION_PLANE_MEASUREMENT], expected_kid=kid)
receipt = verify_release_receipt(answer["receipt"], json.dumps({"keys": [key.jwk]}).encode(),
                                 issuer="https://<domain>/api")
if not (receipt.names("test-disk-key") and receipt.result_jti == result.jti):
    raise RuntimeError("the receipt is not the one of this release")
```

It refuses another `typ`, a missing `kid`, a key you do not hold, a
signature that does not verify, another issuer, another format marker, a
claim more or less than version 1's, and claims out of their shape (UUIDs,
lowercase hex of the measurement's length, `kind`, `gpus` from 1 to 16).
It reads no clock: a receipt states a past fact and does not expire.

**What it does not attest.** The customer's half of a split secret: that
half leaves your own releaser, which signs nothing. A receipt of kind
`share` says that the control plane released ITS share.

**A receipt is not a result.** Same key, never the same meaning: a receipt
has no `aud`, no `exp`, no `eat_profile`, no `cpu_claims`; the service
refuses its `typ` where a result is presented, and so do
`occam.verify.verify` and `occam-verify`.

## Making the split mandatory: `require_split_secret`

A policy refuses to hold a whole secret, **by default**: a
`POST /api/v1/policies` that omits `require_split_secret` stores `true`
(`occam_shared::default_require_split_secret`; the column default, the
dashboard's editor and the SDK's `tenant_signing.DEFAULT_REQUIRE_SPLIT_SECRET`
follow it), and a `PUT` that omits it keeps the stored value. To store whole
secrets under a policy, send `"require_split_secret": false` explicitly; to
require the split on a policy that allowed whole secrets, `true`, as below.
In signed mode, write the value in your definition file and apply it with
`resign_policies.py --apply <name>` instead: a `PUT` alone is refused
`409 OCCAM_ERR_009` (see
[Sign your policies](sign-your-policies.md#changing-a-policy-later)).
The dashboard's policy editor warns as soon as *Require a split secret* is
unticked: a whole secret stored
under that policy is readable by the operator, and the page links to the
*Transparency* page (*Transparence* when the dashboard is in French). It shows too the key mode `occam-image register`
declared for an image's policy (`whole`, `split` or `customer`), labelled
declared, not attested.

```bash
# your own machine - a tenant that does not sign its policies
curl -X PUT "$OCCAM/api/v1/policies/$POLICY_ID" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"payments-snp","tee_types":["SEV_SNP"],"mrenclave_whitelist":["<96 hex>"],"require_split_secret":true,"tcb_policy":"standard","attestation_ttl_secs":600,"cert_ttl_secs":14400}'
```

With it set, a `PUT /api/v1/secrets/{name}` naming that policy and not
declaring `is_share: true` answers:

```text
400  OCCAM_ERR_014  "This policy requires a split secret. Split it on your own
                     machine with split-secret.py, store the share oCCAM
                     keeps with is_share=true, and serve the other from your own
                     releaser. …"
```

- **Checked before the KMS call**: a refused secret is never encrypted and
  never reaches the database.
- **Fails closed**: a database error reading the flag answers `500`.
- **It cannot check the claim**: it refuses what is not *declared* a share.
  The property moves from "offered" to "required by policy", not to
  "cryptographically verified".
- **It is checked again at release**: turning it on for an existing
  policy refuses the next write, and also the release of every whole secret
  already stored under it - the same undifferentiated `403`. Re-store
  existing whole secrets as shares before you turn it on.

Verified in both directions against a live deployment: a whole secret
refused `400`, the same `PUT` declared a share accepted.

## Fronting it with your own release service

When you already have a release service, or want the decision in your own
code, apply the same rules - it is the shape the share releaser takes:

1. **Your workload attests and presents the result** to your service.
2. **Validate it fully** - every check of
   [Consume an attestation result](consume-an-attestation-result.md),
   against the key [the decision-plane evidence](verify-the-decision-plane.md)
   proves, with **your own nonce** (issue it as the releaser does: without
   it a captured result is a reusable release credential).
3. **Map measurement to permitted secrets** explicitly:

   ```python
   RELEASE = {"<96 hex: approved image>": ["disk-key", "db-credential"]}
   def release(result_jwt, nonce, key_id):
       r = verify(result_jwt, trusted_key_jwks, VerifyOptions(issuer=ISSUER, audience=AUD, expected_nonce=nonce))
       if key_id not in RELEASE.get(r.measurement, []):      # read from cpu_claims
           raise Forbidden()
       recipient = r.other["enclave_encryption_key"]         # from the signed result, never the request
       return occam.secret_wrap.wrap(base64url_decode(recipient), kms_unwrap(key_id))
   ```

   The measurement is `cpu_claims.measurement`; there is no top-level
   `measurement` claim.
4. **Wrap to the enclave's key from the evidence** - the result's
   `enclave_encryption_key`, which the quote commits to - never to a key the
   caller supplies beside it.
5. **Log every release** with the measurement, the enclave, the key and the
   nonce.

## Managing stored secrets

| Call | Answer |
|---|---|
| `GET /api/v1/secrets[?tenant_id=]` | `200 {"data": [{tenant_id, name, policy_id, created_at, updated_at, require_gpu_evidence, is_share}]}` - never the value or the ciphertext. SDK: `list_secrets()` |
| `PUT /api/v1/secrets/{name}` | `204`; overwrites a secret of the same name. SDK: `put_secret(name, value_b64, policy_id, is_share=…, require_gpu_evidence=…, acknowledge_operator_access=…)`; a whole secret (`is_share` false) requires `acknowledge_operator_access: true`. The name: 1 to 192 characters of `A-Z a-z 0-9 . _ -`, the first a letter or a digit, else `400 OCCAM_ERR_014` before anything is read (occam-sdk 1.1.0's `put_secret` refuses it before sending). `require_gpu_evidence`: `true` releases the secret only on a result whose GPUs NVIDIA's NRAS verified (release condition 13); absent keeps what is stored; `false` over `true` is a `409` |
| `DELETE /api/v1/secrets/{name}[?tenant_id=]` | `204`, audited `secret.deleted` first. `404` if no such secret; `409` for an administrator naming no tenant when several tenants hold that name. SDK: `delete_secret(name)` |
| `GET /api/v1/cleanup[?tenant_id=]` | The secrets nothing can claim, beside the measurements and policies nothing uses: a secret is **orphan** when its policy is retired, or when none of its policy's measurements is whitelisted or used and no enclave is attached to its policy. A secret whose measurement is still whitelisted is kept (a cVM switched off claims its disk keys at its next boot). SDK: `cleanup_plan()` |

The dashboard's **Secrets** page lists them as one table:
each row's tenant, policy (marked when retired), the image its name carries
(`<12 hex>-...`), whether it is a share, whether it requires GPU evidence, and
whether it is usable or orphan (the service's rule above, on hover); the
usable ones by default, the orphan ones on asking. Rows are selected (all of
those shown at once) and deleted one audited request each, every refusal
listed with its code. Deleting a share deletes oCCAM's half only; the other is
yours. When a secret was last released is not shown: no route exposes it. On
the control-plane host, `clean-unused.py` deletes the orphan secrets of
every tenant in one run (plan first, `--apply` to act, `--keep-secret NAME`).

Each secret stored whole carries a badge **readable by the operator** (*lisible par l'opérateur* in French), and the page counts them
per tenant above the table: OKMS opens a whole secret for the operator
without any attestation, which a share (2-of-2) does not allow. A row of a
service older than `is_share` is not counted. The hardening summary of a
tenant (Tenants page) shows the same count under *Transparency*, apart
from the protections it counts.

## Errors and refusals

**Storing** (`PUT /api/v1/secrets/{name}`):

| Answer | Meaning | What to do |
|---|---|---|
| `400 OCCAM_ERR_014` "This policy requires a split secret…" | The policy has `require_split_secret` and the body does not declare `is_share: true` | Split it ([above](#splitting-the-secret-so-occam-cannot-release-it-alone)), or set the policy's flag to `false` deliberately |
| `400 OCCAM_ERR_014` "No such policy for this tenant" | `policy_id` is unknown, or another tenant's | Use one of your policies (`GET /api/v1/policies`) |
| `409 OCCAM_ERR_017` "the policy is retired …" | The policy is retired: it takes no new secret, and releases none | Bind the secret to another policy |
| `400 OCCAM_ERR_014` (administrator) | An administrator named no `tenant_id` | Add `"tenant_id"` |
| `400 OCCAM_ERR_001` "value_b64 is not base64url" | Padding or the `+/` alphabet | Encode base64url without `=` |
| `404 OCCAM_ERR_014` "No such tenant" | The tenant has no region on record | Check the tenant id |
| `500` "Could not check the policy" | The policy's flag could not be read: fails closed | Retry |
| `503 OCCAM_ERR_012` "KMS unavailable" | OKMS did not seal it; nothing stored | Retry |
| `500 OCCAM_ERR_012` "Could not store the secret" | Sealed and audited, but the database write failed: nothing stored, and the `secret.stored` entry already written precedes no row | Retry |
| `503 OCCAM_ERR_016` | The audit entry could not be stored; nothing stored | Retry once audit-svc is back |

**Releasing** (`POST …/secrets/{name}/release`):

| Answer | Meaning | What to do |
|---|---|---|
| `403 OCCAM_ERR_002` "Attestation does not authorise this secret" | One of: signature (unknown or unproven `kid`), expired, `aud` or `iss` not this control plane, another enclave's result on the mTLS path, a result of another tenant than the caller's (not an administrator), revoked, no such secret for the tenant, a whole secret under a policy that requires a split one, a different policy (or not the signed one), the policy retired, a signed policy no longer the one in force (the tenant's set re-signed since the result, or the policy changed), `enclave_encryption_key` not the registered key. Deliberately undifferentiated | Attest afresh and retry; if it persists, check the secret's `policy_id` against the policy that decided (`evaluated_policy_id` on the enclave) |
| `503 OCCAM_ERR_012` "Revocation list unavailable" | The revocation list could not be read: unable to check is not "not revoked" | Retry |
| `503 OCCAM_ERR_012` "Could not read the secret" | The secret's row and its policy's could not be read (a fault, not a refusal; an older service answered `403`): nothing released | Retry; the operator's log names the database error |
| `503 OCCAM_ERR_012` "Policy store unavailable" | Signed mode: the tenant's epoch in force or the signed policy could not be read again | Retry |
| `503 OCCAM_ERR_012` "KMS unavailable" / "Could not protect the secret" | OKMS did not open it, or the wrap failed: never degraded to cleartext | Retry |
| `503 OCCAM_ERR_012` "Could not determine how to protect the secret" | The enclave's encryption-key lookup failed: nothing released | Retry |
| `503 OCCAM_ERR_016` | The `secret.released` entry could not be stored: nothing released | Retry; safe |

**The releaser** answers every refusal `403 {"error":"refused"}` and logs
the reason (`refused '<name>': <why>`): a wrong signer key, measurement,
tenant, audience, policy signer or epoch; no nonce, an unknown, expired or
spent one; no `enclave_encryption_key`, or a `recipient_pubkey_b64` that
differs from it. `GET /nonce` answers `503` past 4096 outstanding nonces;
any other `GET` answers `405` with a sentence naming the protocol.

**The agent** writes nothing and logs the reason:

| Agent log | Meaning |
|---|---|
| `the control plane refused to release <name> (HTTP 403 Forbidden). It does not say which condition failed, by design` | oCCAM's refusal - see the table above |
| `the share releaser at <url> did not answer` / `… did not answer GET /nonce` | The releaser is down or unreachable (the node or image stays locked) |
| `the share releaser refused (HTTP 403 Forbidden). …` | Your releaser's refusal; read its log |
| `<name> is one share of a split secret and no releaser is configured…` | Set `OCCAM_SHARE_RELEASER_URL`; handing the workload half a secret is refused |
| `the share releaser answered the kept share of <name> in the clear (share_b64)…` | A releaser that does not wrap; the agent refuses a share in the clear |
| `the control plane released <name> in the clear…` | A cleartext answer to an agent that registered a key: refused |
| `the share releaser refused a nonce (HTTP 405 Method Not Allowed)…` | A releaser older than the nonce protocol; upgrade it (an agent older than it sends no nonce and a current releaser refuses it: "the token carries no nonce") |

## Security notes

- **Who can release your secret.** Whole, under a policy with
  `require_split_secret: false`, the operator can: oCCAM's copy is sealed
  under an OKMS key the operator holds, and results are readable by an
  administrator. Split, with a `--signer-evidence` releaser, neither half
  suffices: oCCAM's share alone is random, and your releaser accepts only a
  result signed by a key a measured decision-plane guest proves it holds,
  and wraps your share to a key only the enclave can use - so a stolen
  result obtains a ciphertext. The releaser verifies a result only under
  keys whose decision-plane evidence it has verified itself; a result
  signed under any other key, the OKMS key included, is refused. This
  refusal is tested; it has not yet been verified against a live result
  signed by the OKMS key.
- **A releaser of your own that trusts the JWKS reopens the hole.** The
  JWKS of an `okms` control plane contains a key the operator can sign
  with; wrapping to the result's key does not help when the result itself
  could have been signed by the operator. Pin the decision-plane evidence.
- **The property is configured, not structural.** It holds if you split,
  keep your share, and run a `--signer-evidence` releaser; a policy with
  `require_split_secret` (the default) makes splitting the only way to store
  a secret. Know which one you have chosen.
- **`value_b64` still exists**, for an enclave that registered no key. A
  caller requiring the strong form must check for `wrapped` and refuse the
  answer otherwise; the agent does.
- **Lose `kept.b64` and the secret is gone**: oCCAM's share alone
  reconstructs nothing, by design. Back it up like the secret itself.

## Mistakes that void the guarantee

| Mistake | Consequence |
|---|---|
| Releasing over TLS to a party that attested, without wrapping to the enclave key | Anything terminating TLS sees the secret |
| Taking the recipient key from the request rather than from the result | A replayed result releases the secret to an attacker's key |
| No nonce check | The result is a release credential for its whole lifetime |
| Trusting the published JWKS in your releaser | The operator's OKMS key can sign a `pass` for you |
| Long-lived secrets released once and cached | A revoked enclave keeps working; re-release on a schedule shorter than your revocation tolerance |
| Releasing on `policy_result: pass` alone, without the measurement | You delegated the decision to whoever can edit the policy |
| Reading `claims["measurement"]` | There is no such claim; it is `cpu_claims.measurement` |

## Go further

- [Consume an attestation result](consume-an-attestation-result.md) - the
  validation a releaser performs
- [Verify the decision plane](verify-the-decision-plane.md) - the key a
  `--signer-evidence` releaser trusts
- [Define an attestation policy](define-an-attestation-policy.md) - where
  `require_split_secret` is set
- [Sign your policies](sign-your-policies.md) - the `policy` claim a release
  is held to in signed mode
- [Bind a node's disk to its attestation](bind-a-node-disk.md) and
  [Build a cVM image](build-a-confidential-vm-image.md) - this
  page applied to a disk
- [Revoke an enclave](revoke-an-enclave.md)
- [The SDK kit](../../sdk-python/README.md) - releasing and splitting a secret
- [API reference](../reference/api-reference.md)

## Not yet available

- **Revocation at the releaser.** `occam-share-releaser` does not call the
  public `GET /.well-known/revocations/{jti}`; its single-use nonce limits a
  result to one release, but a result revoked between issue and use is
  accepted. Add the lookup to your own releaser if you need it (the SDK's
  `examples/release_split_secret.py release --check-revocation` shows it).
  Tracked in the releaser's own docstring (`occam/share_releaser.py`, "Not
  checked: revocation").
- **Two refusals not verified live**: a releaser given another tenant's
  result, and a releaser refusing a request whose `recipient_pubkey_b64` is
  not the result's `enclave_encryption_key` (a bearer asking for its own
  key). Both are tested, not yet demonstrated against a live guest.
