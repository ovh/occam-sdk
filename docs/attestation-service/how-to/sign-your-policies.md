---
title: "Sign your policies"
excerpt: "Make the policy that decides your attestations one you signed, so an operator who rewrites a row gets a refusal instead of a pass"
updated: 2026-12-01
status: built
---

# Sign your policies

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** Observed on an EPYC 9135 Turin, through the
> attested decision-plane guests: signed policies enabled, the next
> attestation **passed** and carried the `policy` claim; a `tcb_policy`
> rewritten directly in PostgreSQL was **refused** and recorded with its
> reason; restoring the row made it pass again. Through the
> [SDK kit](../../sdk-python/README.md), signed policies were enabled from a
> separate machine holding the tenant key, authenticated as the tenant's
> own OAuth client, and secrets were released under the signed policy. The
> tenant key is read from an append-only chain
> every reader verifies (observed: the tenant's chain ends with its key, and
> its policies and whitelist verify under it). What is not yet available is
> listed in [Not yet available](#not-yet-available).

**Purpose:** have every attestation of your tenant decided by a policy you
signed with a key oCCAM never holds, and be able to check, in each result,
which policy that was.

## Why this exists

A policy is a row in PostgreSQL, and so is the `enclaves.policy_id` that binds
an enclave to it. The operator of the control plane can write both. Without a
signature, a correct verifier applies faithfully whatever it finds there.

With signed policies:

1. you sign **every** policy of your tenant, as one set, at one epoch, with
   your tenant key - the same P-256 key that signs your enrolment whitelist
   (gate 2);
2. the policy that governs an enclave is **selected by the quote**: the one
   whose `mrenclave_whitelist` contains the enclave's measurement, all 48
   bytes. `enclaves.policy_id` stops deciding anything; the enclave views show
   the selected policy as `evaluated_policy_id` and `evaluated_policy_name`;
3. an enclave that no signed policy covers is **refused**;
4. a row that no longer matches your signature is **refused**, and the
   attestation record carries the reason;
5. every result names what was applied, in a claim you can pin:

```json
"policy": {
  "id":        "<uuid the service stores it under>",
  "name":      "signed-prod",
  "digest":    "<64 hex: SHA-256 of the policy as you signed it>",
  "set_epoch": 1,
  "signer":    "<RFC 7638 thumbprint of your tenant key>"
}
```

The service never hands you bytes to sign. You build them from **your own
file** with the SDK's `occam.tenant_signing` (or its front end,
`sign-whitelist.py sign-policies`), an implementation independent of
the service's (`occam_shared::policy_set`); the service recomputes the same
bytes from its rows and verifies your signature over them. The set is signed
under `occam/policy-set/ecdsa-p256/v2\0`, each digest is
`SHA-256("occam/policy/sha256/v2\0" ‖ policy)`, every measurement
length-prefixed. A v1 signature is not accepted: a set signed before the
full-length measurement change is re-signed - see
[the cutover](../../sdk-python/03-enrol-your-enclave.md#after-the-full-length-cutover).

```text
  your machine                          oCCAM control plane
  ─────────────                         ───────────────────
  policies.json  (your definition)
  tenant.pem     (never leaves)
       │
       │ occam.tenant_signing / sign-whitelist.py sign-policies
       ▼
  signature + one digest per policy ──► POST /api/v1/policies/signature
                                          verified over the ROWS it holds
                                               │
                     agent quote ─────────────►│ select the policy whose
                                               │ whitelist holds the measurement
                                               │ re-verify the set, evaluate
                                               ▼
                                        Attestation Result
                                          policy: {id, name, digest,
                                                   set_epoch, signer}
                                               │
  Relying Party pins signer, digest, ◄─────────┘
  a minimum set_epoch
```

## Before you start

- **The switch is the key.** From the moment `PUT /api/v1/whitelist/key`
  stores your public key, your tenant is decided **only** by a signed set, and
  until a signature exists at the epoch in force **every attestation of the
  tenant is refused**. The procedures below make that window zero-length.
- **If your tenant already registered a key for gate 2**, it is already in
  signed mode: the same key switches both. Go to
  [Doing it by hand](#doing-it-by-hand), steps 1-4 and the signature of
  step 5, at `epoch = set_epoch + 1`.
- **A credential for your tenant**: its OAuth client secret in a file
  (`client_secret`, first line), used as `OccamClient(OCCAM, client_id=…,
  client_secret=…)`. The client the operator made for your tenant is
  `occam-<your tenant>`, passed as `client_id=` and as each tool's
  `--client-id`: the SDK requires it and assumes none.
- **The measurement your image produces, registered with `source = build`** -
  see [Put the agent inside the measurement](measure-the-agent.md).
- **The Python SDK** (`occam-sdk` 1.1.0, with `cryptography` ≥ 50.0.1), on
  **your** machine - not the control plane's. Signing needs a per-signature
  nonce, which is why no step hand-rolls ECDSA.

## Turn it on: one command

`examples/onboard_tenant.py` measures an image, adds it to a policy of
**your** file, creates the policies, compares digests, registers the key and
signs - in the order that refuses nothing - then signs the enrolment
whitelist:

```bash
# your machine, the one that holds the tenant key
python examples/onboard_tenant.py \
    --cp "$OCCAM" --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem [--key-password-file tenant.pass | --create-key] \
    --policies policies.json --policy signed-prod \
    --ovmf OVMF.fd --kernel vmlinuz --initrd initrd.img \
    --cmdline '<the measured command line>' --vcpus 4 --vcpu-type EPYC-v4 \
    [--require-signed-whitelist]
```

For Intel TDX, add `--tee-type TDX` and the TDX inputs - see
[Put the agent inside the measurement](measure-the-agent.md#on-intel-tdx).
`--create-key` writes a new key, mode `0600`, if `tenant.pem` does not
exist: **keep it**. Losing it means you cannot re-sign, and rotating needs
the outgoing key: the only recovery is a new tenant
([keys and trust](../reference/keys-and-trust.md)). With `--key-password-file`, the new key is encrypted under
that password, and every later run passes the same file; without it the key
is written unencrypted. The client secret and the key's
password are read from files (first line), never from the environment. `--policies` is read as a list or as `{"policies": [...]}`
and written back in the shape it was read in.

What it does, in order:

| # | Step | If it fails |
|---|---|---|
| 1 | `POST /api/v1/enclaves/mrenclaves/compute`: the service computes the measurement, stores it `source = build` | stops; nothing else changed |
| 2 | Adds the measurement to `--policy` in your file (creating the policy with `tee_types` of `--tee-type`, `tcb_policy` of `--tcb-policy`, default `standard`) | stops |
| 3 | No key yet: creates the policies from your file, compares each digest with the one `GET /api/v1/policies/signature` computes over the stored rows, then `PUT /api/v1/whitelist/key` and at once `POST /api/v1/policies/signature`. Key already registered: updates the policy and re-signs at the next epoch | a digest mismatch stops **before any key exists**; no attestation affected |
| 4 | Signs the enrolment whitelist (gate 2) with the set **your file** approves; stops and names any measurement the service holds that you did not approve | stops before signing it; it also stops when your file approves a measurement the service no longer holds (withdrawn elsewhere, for instance from the dashboard): remove it from the file and run again |
| 5 | With `--require-signed-whitelist`, makes enrolment demand that signature | - |

It does **not** attach a policy to an enclave (under a signed set the quote's
measurement selects), enrol an agent, or prove that the image you uploaded is
the one your build produced.

From Python, the same order for **all** your definitions:

```python
from occam import OccamClient
from occam import tenant_signing as ts
from occam.enable_signed_policies import enable_signed_policies

client = OccamClient(OCCAM, client_secret=CLIENT_SECRET, client_id=CLIENT_ID)
key = ts.load_key_file("tenant.pem", password)
result = enable_signed_policies(client, key, definitions)   # raises EnableRefused before any key
print(result.signer, result.digests)                        # what a Relying Party pins
```

`enable-signed-policies.py` (`--tenant`, `--name`, `--key-dir`, `--env`,
`--cp`) does the same for one policy, authenticated as the deployment's
**administrator** from `.env`: an operator-assisted tool. Run on
the control-plane server it keeps the tenant key there, which is the opposite
of what this feature is for; prefer the two paths above.

Expected at the end of either: `signature_matches_current_set: true` on
`GET /api/v1/policies/signature`, and the next attestation of the tenant
carrying a `policy` claim that names your signer and digest.

## Doing it by hand

The same order with nothing but `curl` and the signing tool, and a token for
your tenant in `$TOKEN` (an administrator passes `tenant_id` explicitly; a
tenant-scoped token acts on its own tenant).

**1. Read the state.**

```bash
curl -s "$OCCAM/api/v1/policies/signature?tenant_id=$TENANT" \
  -H "Authorization: Bearer $TOKEN"
```

Expected (`200`):

```json
{
  "tenant_id": "<uuid>",
  "signer": null,
  "set_epoch": 0,
  "signature_matches_current_set": false,
  "policies": [ { "name": "signed-prod", "digest": "<64 hex>" } ]
}
```

`signer` is `null` for a tenant with no key; `set_epoch` is the epoch in
force; `policies[]` lists each stored policy's `name` and the `digest` the
service computes over it.

**2. Write your definition.** A file you own. Strings in the spellings the
service stores: TEE types `SEV_SNP` or `TDX`; `tcb_policy` in lower case.
Measurements whole: 96 hex characters for SEV-SNP and TDX - a 64-hex value
selects no enclave.

```json
{
  "policies": [
    {
      "name": "signed-prod",
      "tee_types": ["SEV_SNP"],
      "mrenclave_whitelist": ["<96 hex: the SEV-SNP measurement>"],
      "mrsigner_whitelist": [],
      "min_isvsvn": 0,
      "tcb_policy": "standard",
      "require_split_secret": true,
      "attestation_ttl_secs": 3600,
      "cert_ttl_secs": 14400,
      "gpu": null
    }
  ]
}
```

Create each policy through `POST /api/v1/policies` with the same values if it
does not exist yet (`occam.tenant_signing.create_policy_body(definition)`
builds that body from the file). **Write every field.** An absent
`require_split_secret` is `true` on both sides
(`occam_shared::default_require_split_secret`,
`tenant_signing.DEFAULT_REQUIRE_SPLIT_SECRET`), but a row created with
`false` digests differently from a file that leaves the field out. The set
covers **every** policy of the tenant: a policy that exists in the service
and not in your file makes the signature fail, which is the point.

**3. Sign.**

```bash
# your machine
python sign-whitelist.py genkey --out tenant.pem        # once
python sign-whitelist.py pubkey --key tenant.pem        # SEC1 hex, to register
python sign-whitelist.py sign-policies --key tenant.pem \
    --tenant "$TENANT" --epoch <set_epoch + 1> --file policies.json
```

It prints one digest per policy and the signature. From Python:
`ts.policy_digests(definitions)` and
`ts.sign_policy_set(key, TENANT, epoch, definitions)`.
`sign-whitelist.py` reads only an unencrypted key: it has no password
option. A key encrypted with `--key-password-file` (what `onboard_tenant.py`
writes with it) is loaded with `ts.load_key_file("tenant.pem", password)` and
signed from Python wherever this page names `sign-whitelist.py`
(`ts.sign_policy_set`, `ts.sign_whitelist`, `ts.sign_key_rotation`).

**4. Compare, before registering anything.** Every digest printed must equal
the `digest` the service returned for that name in step 1. If one differs,
stop: nothing is registered and nothing is refused. The usual cause is a
field your file and the stored row disagree on - compare with
`GET /api/v1/policies/{id}`.

**5. Key, then signature, back to back.**

```bash
curl -X PUT "$OCCAM/api/v1/whitelist/key" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"tenant_id":"'"$TENANT"'","public_key":"<SEC1 hex>","key_epoch":1}'

curl -X POST "$OCCAM/api/v1/policies/signature" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"tenant_id":"'"$TENANT"'","epoch":<set_epoch + 1>,"signature":"<hex>"}'
```

SDK: `client.set_whitelist_key(...)`, then
`client.submit_policy_signature_confirmed(epoch, signature)`
(`submit_policy_signature` sends the `POST` once and no more). The signature
is verified over the rows as stored, never over anything you send. Expected (`200`):

```json
{ "tenant_id": "<uuid>", "set_epoch": 1, "policy_count": 1, "signer": "<thumbprint>" }
```

**6. Read it back.** Step 1 again: `signature_matches_current_set` must be
`true`, and `signer` your key's thumbprint.

## Changing a policy later

Any change to a policy row - or a new policy - breaks the signature over the
set, and **every attestation of the tenant is refused** until a new signature
at `set_epoch + 1` is submitted. No order avoids this window, because the
service verifies over the rows it holds and they cannot hold the new values
before they are written. Keep it short:

1. edit your file;
2. apply the same change through the API (`PUT /api/v1/policies/{id}`, which
   replaces the policy - send every field - with `?acknowledge_unsigned=true`,
   below);
3. `sign-policies` at `set_epoch + 1`, compare the digests, submit.

`signature_matches_current_set: false` on `GET /api/v1/policies/signature`
tells you the window is open. `examples/resign_policies.py --apply <name>`
does the three steps in one run for any policy of your file, created or
changed; `examples/onboard_tenant.py` (a new measurement) and
`examples/withdraw_measurement.py` (a withdrawn one) do them for their own
change.

```bash
# your machine
python examples/resign_policies.py --cp "$OCCAM" \
    --client-secret-file client_secret --client-id <your client id> --key tenant.pem \
    --key-password-file tenant.pass --policies policies.json \
    --apply <name> [--dry-run]
```

**A write that would open the window is refused unless you say you close
it** *(a create, an update and a deletion observed refused)*. For a tenant that signs
its policies, `POST /api/v1/policies`, `PUT /api/v1/policies/{id}`, `POST
/api/v1/policies/{id}/retire` (of a policy still in force) and `DELETE
/api/v1/policies/{id}` answer `409 OCCAM_ERR_009` ("This tenant signs its
policies: …", naming the tool that writes and signs at once) unless the
request carries `?acknowledge_unsigned=true`: the caller's statement that it
signs the set again at once. Every SDK tool that writes and then signs sends
it, and only those. Why: deleting a policy of a signing tenant from the
dashboard leaves a stored set that no longer verifies against the signature
in force, and every attestation of the tenant is refused until
`resign_policies.py` signs the stored set again. For such a tenant the dashboard now shows the
definition to put in your file and the command, instead of saving, retiring
or deleting: it never signs. **Deleting** a policy of such a tenant is
`resign_policies.py --delete <name>`: it checks that the store is your file,
deletes, drops the policy from your file and signs the rest.

**A transient failure on the signature** *(written and tested against
stubs; not provoked on the live service)*. A lost answer, or a 502, 503 or
504, on the signature right after a write is exactly when the window must
not stay open. Every SDK tool that writes then signs submits through
`submit_policy_signature_confirmed` (and `submit_whitelist_signature_confirmed`
for gate 2): it reads `GET /api/v1/policies/signature` back, takes "the epoch
in force is the one I signed and `signature_matches_current_set` is `true`"
as the signature stored, and otherwise sends the SAME signature at the SAME
epoch again, after 0.5 s, 1 s, 2 s, ..., `--retries` times (7 by default,
about a minute; `--retries 0` turns it off). It never signs at a second
epoch, and a 4xx is final. When it gives up it says `... is CHANGED AND NOT
SIGNED: every attestation of the tenant is refused until it is` and names
the command that finishes it: the same command again, which writes nothing
twice and signs what the service holds.

**Recovering a set left unsigned** - by a write made some other way, or by a
service that did not yet refuse it: `resign_policies.py` alone signs the
stored set again at the next epoch, only when your key is the signer and
every stored policy is your definition (the same names, the same digests);
`--drop-deleted-retired` drops from your file a retired policy the service no
longer holds. It never signs a policy you did not define.

**A Kubernetes allowlist is signed too** *(deployed; never run in a node:
no node observed so far pins a tenant key)*. A policy may carry `k8s_allowlist`, the
allowlist (`occam-k8s-allowlist/v1`) the confidential Kubernetes nodes of its
image enforce. Write it in your definition as the document itself; the SDK
signs its canonical bytes (`occam.tenant_signing.canonical_k8s_allowlist`)
as the trailer `0xFE 0x06`, their length and the bytes, after every other,
only when the policy has one, so no digest signed before moved. A node whose
root pins your key loads it only once your signature verifies there.
`occam-k8s allowlist set` writes it and signs the set
(`11-kubernetes-nodes.md`, section 7).

**A firmware posture requirement is signed too** *(deployed, `report` included)*. A
policy may carry `tcb_posture_required` (`none`, `current`, `advisories` or
`report`)
and `tcb_posture_advisories` ([Define an attestation
policy](define-an-attestation-policy.md#requiring-the-firmware-posture)).
Write both in your definition; the SDK signs them as the trailer `0xFE 0x07`
after every other, only when the requirement is not `none`, so no digest
signed before moved, and its `create_policy_body` always sends both fields
so that the stored policy is the one you signed. `report` has a mode byte of
its own: moving a policy from logging to blocking, or back, is a change you
sign.

**Retiring a policy is a change too** *(observed, by
`withdraw_measurement.py --retire-emptied`)*. A policy that cannot be deleted is retired with `POST
/api/v1/policies/{id}/retire`; the flag is part of what you sign - the trailer
`0xFE 0x02`, written only for a retired policy - so keep the policy in your
file with `"retired": true` and sign again. `examples/retire_policy.py` does
the three steps; `withdraw_measurement.py --retire-emptied` does it for a
policy a withdrawal would empty. Because it is signed, an operator who clears
`retired_at` in the database, or retires a policy you did not, makes the
stored set differ from your signature, and every new attestation of the
tenant is refused rather than governed by a policy you ended. A result issued
before the retirement releases no secret either *(deployed, not
provoked live)*: a release re-reads the policy the result names and
requires your set's epoch to be still the result's `set_epoch` and the row to
encode to its `digest`, so a `retired_at` cleared by the database's owner
releases nothing. Re-signing your set therefore also ends the release power
of the results issued before it, until each enclave's next attestation (the
agent attests every minute). Every tool that re-signs does this:
the SDK's `examples/onboard_tenant.py` and `examples/withdraw_measurement.py`,
`provision-disk-bound-node.py --replace-measurement`,
`occam-image register`, `sign-whitelist.py sign-policies`, and a policy
edited or retired through the API and signed again. A release attempted in that
window is refused with the uniform 403; a Relying Party that keeps a result
for its whole lifetime (`GET /attestations/{id}/jwt`, then a release) fetches
a newer result after a re-signing. A database fault while the policy is
re-read is a 503, to retry.

**The same cost exists for gate 2, in both directions.** Adding a measurement
to the enrolment whitelist *or withdrawing one* breaks its signature, and
**every** enrolment and renewal of the tenant is refused with
`403 OCCAM_ERR_007` until you re-sign the new set
(`sign-whitelist.py sign-set --key tenant.pem --tenant "$TENANT" --epoch <next> --measurement <hex> …`,
then `POST /api/v1/whitelist/signature`;
`signature_matches_current_set` on `GET /api/v1/whitelist/signature` shows
it). Re-sign at once: a fleet left in that state loses its credentials at its
next renewal. To withdraw a measurement, run where your key is:

```bash
# your machine
python examples/withdraw_measurement.py --cp "$OCCAM" --client-id <your client id> \
    --client-secret-file client_secret --key tenant.pem \
    --key-password-file tenant.pass --policies policies.json \
    --measurement <96 hex> [--revoke-stale]
```

It removes the value from your policies, re-signs the policy set, withdraws
it and re-signs the whitelist in one run; it refuses while a live enclave
still uses the value, and `--revoke-stale` revokes the stale ones first. The
dashboard's Measurements page gives this command and disables its Withdraw
button for such a tenant: it cannot re-sign, your key is not on the server.

## Rotating your key

The stored key changes only when the **outgoing** key authorises the
incoming one; a `PUT /api/v1/whitelist/key` without `rotation_signature` on a
tenant that has a key is refused `400`, and one signed by another key `403`.
Every accepted key is appended to the tenant's key chain, and every reader
verifies the chain before trusting the key.

```bash
# your machine: the outgoing key signs the incoming one at the next key epoch
python sign-whitelist.py sign-rotation --key tenant.pem \
    --new-key tenant-next.pem --tenant "$TENANT" --key-epoch <key_epoch + 1>

curl -X PUT "$OCCAM/api/v1/whitelist/key" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"tenant_id":"'"$TENANT"'","public_key":"<new SEC1 hex>","key_epoch":<key_epoch + 1>,"rotation_signature":"<hex>"}'
```

SDK: `ts.sign_key_rotation(outgoing_key, incoming_public_key, TENANT, key_epoch)`.
After the rotation the old key verifies nothing: sign the policy set **and**
the whitelist under the new key at once, then give your Relying Parties the
new `signer` thumbprint.

## What a Relying Party pins

A signed set is only as useful as the checks made on it. In the result:

| Pin | Catches |
|---|---|
| `policy` **present** | an operator who removed your key and put the tenant back in unsigned mode: the result then omits the `policy` claim (the service never writes `null`) - treat an absent or `null` claim as a refusal if you require signed policies |
| `policy.signer` = your key's thumbprint | a key registered in your place |
| `policy.set_epoch` ≥ the epoch you last signed | a rollback to an older signed set - including one the service's own recorded floor cannot see: a floor the database superuser lowered, or a backup restored from before your last signature |
| `policy.digest` for `policy.name` = the digest you signed | a result decided under a policy you did not intend for this workload |
| `policy_result == "pass"` | the verdict itself |

With the Python SDK, after `verify()`:

```python
from occam import require_signed_policy

pol = require_signed_policy(
    result,
    signer=MY_TENANT_KEY_THUMBPRINT,   # occam.tenant_signing.signer_thumbprint
    digests=SIGNED_DIGESTS,            # {name: digest}, occam.tenant_signing.policy_digests
    min_set_epoch=MIN_EPOCH,
)                                      # raises VerificationError on any mismatch or absence
```

The claim itself is `result.signed_policy`. See
[Consume an attestation result](consume-an-attestation-result.md).

## If it goes wrong

The reason an attestation failed is returned as `fail_reason` by
`GET /api/v1/enclaves/{id}/history` (`client.enclave_history(enclave_id)`)
and `GET /api/v1/attestations`.

**At signature time:**

| Answer | Meaning | Fix |
|---|---|---|
| `400 OCCAM_ERR_014` "This tenant has no signing key. Register one with PUT /whitelist/key first…" | `POST /policies/signature` before any key | Step 5: key first, then signature |
| `400 OCCAM_ERR_014` "epoch must be greater than N: an older signed set would otherwise replay" | The epoch is not above the one in force | Sign again at `set_epoch + 1` |
| `400 OCCAM_ERR_014` "epoch must be greater than M: the epoch in force, N, is below M, the highest epoch already put in force for this tenant, so an older signed set was put back…" | Someone with write access to the database put your tenant back on an older signed set: `set_epoch` is below the highest epoch ever put in force, which the service records and the application's role cannot lower through its grants | Investigate with the operator. Then compare the digests `GET /api/v1/policies/signature` lists with your file, restore what differs (`PUT /api/v1/policies/{id}?acknowledge_unsigned=true`), and sign your file by hand at the epoch the message names (`sign-whitelist.py sign-policies --epoch <M + 1>`). Every tool that signs at `set_epoch + 1` (`resign_policies.py`, `retire_policy.py`, `onboard_tenant.py`, `enable-signed-policies.py`, `occam-image register`) is refused until then, on purpose: a person looks first |
| `403 OCCAM_ERR_014` "The signature does not verify over the policies as they now stand…" | Your file and the stored rows differ, or a policy exists that your file does not hold | Compare digests (step 4); nothing was stored |
| `409 OCCAM_ERR_014` "A signature at epoch N is already stored and was never put in force…" | A signature left by an older build at that epoch | Sign again at `N + 1` |
| `409 OCCAM_ERR_014` "A signature at epoch N is already stored, and this submission stored nothing…" | A signature is stored at that epoch, and the service could not read its state afterwards to say whose | Read `GET /api/v1/policies/signature`, then act as for the row below |
| `409 OCCAM_ERR_014` "Epoch N is no longer above the epoch in force and every epoch already put in force for this tenant: another submission went first…" | Two submissions read the same `set_epoch`, and the other was put in force first - at a higher epoch, or at the same one, whose signature it then holds; the epoch only moves forward | Nothing was stored. Read `GET /api/v1/policies/signature`: if `signature_matches_current_set` is `true` and its digests are yours, the set you meant is in force and you are done; if not, sign your file again above its `set_epoch` |
| `400` "…the new one must be authorised by the outgoing key: pass rotation_signature…" | `PUT /whitelist/key` on a tenant that has a key | [Rotate](#rotating-your-key) with `sign-rotation` |
| `403` "The rotation is not signed by the outgoing key" | `rotation_signature` from another key, or for another `key_epoch` | Sign with the key in force, at `key_epoch + 1` |
| `400`, `OCCAM_ERR_014`, "key_epoch must be greater than N; a rotation that does not advance it replays" | `PUT /whitelist/key` with a `key_epoch` not above the stored one (checked before the signature) | Rotate at `key_epoch + 1`, reading the current value from `GET /api/v1/whitelist/signature` |
| `503 OCCAM_ERR_016` | audit-svc could not record the submission, so nothing was put in force | Retry once audit-svc is back |
| `SignatureNotConfirmed`: "the policy set signature ... at epoch N: ...; the policy set is CHANGED AND NOT SIGNED: every attestation of the tenant is refused until it is. To finish: ..." | A tool wrote a policy, then its signature had no answer or a 502, 503 or 504 for longer than its `--retries`, or the epoch moved meanwhile | Run the command it names (the same command again) once the service answers; if it says another signature moved the epoch, read `GET /api/v1/policies/signature` first |
| `onboard_tenant.py` / `enable_signed_policies` raises before any key | A digest differs between your file and the service | Nothing was registered; correct the field named |

**When writing a policy**:

| Answer | Meaning | Fix |
|---|---|---|
| `409 OCCAM_ERR_009` "This tenant signs its policies: …" | A create, update, retirement or deletion without `acknowledge_unsigned=true` | Make the change where your key is: `resign_policies.py --apply <name>` (create, update), `retire_policy.py`, `resign_policies.py --delete <name>` |

**At attestation time** (`fail_reason`):

| `fail_reason` | Meaning | Fix |
|---|---|---|
| `the policy-set signature does not verify over the policies as stored: …` | A row changed after you signed | Check the row is what you meant (`GET /api/v1/policies/{id}`), then re-sign at `set_epoch + 1`: `examples/resign_policies.py` does it when every stored policy is your definition |
| `the tenant has a policy key and no signed policy set at epoch N` | A key is registered and no set signed at the epoch in force | Submit a policy-set signature |
| `no policy the tenant signed lists this measurement` | The enclave's measurement is in no signed policy's `mrenclave_whitelist` | The image changed, or the policy lists another build: add the measurement to your file and re-sign |
| `several signed policies list this measurement (…)` | Two signed policies claim one measurement | Keep it in one |
| `policy-set epoch N is older than epoch M, already accepted for this tenant…` | An older signed set is being replayed: your stored epoch was rolled back below the highest one accepted. Every load and every release refuses it, after a restart too | Ask the operator, then recover as for the `400` above |
| `two policies are named "…"; a signed set needs unique names` | Duplicate names | Rename one |

**At enrolment:** every enrolment fails `403 OCCAM_ERR_007` - gate 2: the
whitelist changed since you signed it. Re-sign with `sign-whitelist.py
sign-set`; if you did not change it, someone else did. The same `403`
answers an older signed whitelist put back in force below the epoch already
accepted (observed), and enrollment-svc then
logs `GATE 2: THE WHITELIST EPOCH IN FORCE IS BELOW ITS RECORDED FLOOR`:
someone rolled it back, so read the set before you sign anything.

## Security notes

- **The key never leaves your machine.** Every path on this page signs where
  the key is; `enable-signed-policies.py` run on the control-plane
  server would put it there - do not.
- **Signing does not close everything.** Which tenant an enclave belongs to
  and which enclave is calling still come from PostgreSQL and from the
  ingress's client-certificate header - see
  [the attested decision plane](../reference/attested-decision-plane.md).
- **The key that signs the result matters too.** In `okms` mode an operator
  holding the OKMS credentials can sign a result naming any `policy` claim. A
  signed policy proves what was applied only if you also trust the key that
  signed the result: see [Verify the decision plane](verify-the-decision-plane.md).
- **Initial trust in your key is the channel's.** The first
  `PUT /whitelist/key` is accepted from an authenticated caller; after it the
  operator can no longer change the key alone. Pin `policy.signer`.

## Go further

- [Define an attestation policy](define-an-attestation-policy.md) - the fields
- [Put the agent inside the measurement](measure-the-agent.md) - the values
  your policies list
- [Consume an attestation result](consume-an-attestation-result.md) - the other
  checks a Relying Party makes
- [The attested decision plane](../reference/attested-decision-plane.md) - the
  byte layout in `occam_shared::policy_set`
- [API reference](../reference/api-reference.md) - `GET`/`POST
  /api/v1/policies/signature`, `PUT /api/v1/whitelist/key`

## Not yet available

- **A rollback by the database superuser or an older backup, refused.**
  The highest epoch put in force is recorded in `policy_set_epoch_floor`, a table the application's
  database role may only append to by its grants, in the transaction that
  puts the epoch in force; every load and every release refuses an epoch
  below it, naming the rollback, and a submission must sign above it. An
  older signed epoch written back was refused after every evaluator
  restarted (observed). The database superuser can still lower that
  record, and a backup restored from before your last signature brings the
  older floor back with it. The application's role also owns the database
  and may create a schema of its own, where a table of the same name would
  hide the record from the services: every service pins its search path to `public` when it
  connects, which the role's own settings cannot move. The role can still
  drop the database or change another of its settings, a denial and not a
  substitution. `policy.set_epoch` in the result is what makes any of these
  rollbacks visible, so pin a minimum. Tracked in the capability matrix,
  *Tenant-signed policy sets*, **Limits**.
- **Signing through your own KMS.** The key is a PEM file on your machine;
  KMS-backed signing is listed in
  [known gaps](../../as-built/known-gaps.md), not scheduled.
- **A rewritten key column, watched refused.** The tenant's key chain is
  deployed and observed verifying; a column rewritten behind it has been
  tested, not observed live.
