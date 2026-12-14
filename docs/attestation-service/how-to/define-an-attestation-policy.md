---
title: "Define an attestation policy"
excerpt: "Deciding what trusted means for your workload, and keeping it true across upgrades"
updated: 2026-12-01
status: built
---

# Define an attestation policy

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** Policies are created, stored and **applied on every
> attestation**: `api-gw` asks `policy-engine` before it issues a result, a
> verdict of `fail` fails the attestation, and a policy engine that cannot
> decide (unreachable, or answering `503`) issues no result either: the agent
> is answered `503` `OCCAM_ERR_012`, nothing is recorded and the enclave's
> status does not move. Verified on hardware: a signed policy selected by the
> quote's measurement decided a SEV-SNP enclave on all 48 bytes, a
> `tcb_policy` rewritten in the database was refused, `require_measured_root`
> refused an image without a root hash and passed one with it; an attached
> policy turned `pass` into `fail` and back as its whitelist changed; a TDX
> enclave attests `UpToDate` under a policy whose `tee_types` holds `TDX`.
> What is not yet available is listed in
> [Not yet available](#not-yet-available).

**Purpose:** say what you accept as trustworthy - which hardware, which
image, how current its firmware must be, how long a result lives - in a form
the service enforces on every attestation of your enclaves.

## Before you start

- **A token for your tenant**, `$TOKEN` below: your tenant's OAuth client
  (client credentials), or an administrator's token, which must then pass
  `tenant_id` in every write. See
  [Enroll a TEE node](enroll-a-tee-node.md#before-you-start). With the SDK:
  `OccamClient(OCCAM, client_secret=…, client_id=…)` - your client's id,
  which the SDK requires: it assumes none.
- **The measurements you approve**, computed from your images - see
  [Put the agent inside the measurement](measure-the-agent.md). A
  measurement is 96 hex characters on SEV-SNP and TDX.
- **Whether your tenant signs its policies.** It does once it has registered
  a signing key; then only a policy set **you signed** decides, and the
  procedure is [Sign your policies](sign-your-policies.md). This page
  describes the fields either way.

## Which policy decides an attestation

| Your tenant | The policy applied | An enclave no policy covers |
|---|---|---|
| **Signs its policies** (has a key, `PUT /api/v1/whitelist/key`) | The signed policy whose `mrenclave_whitelist` holds the quote's measurement. `enclaves.policy_id` decides nothing | Refused: `no policy the tenant signed lists this measurement` |
| **Does not sign** | The policy attached to the enclave with `PUT /api/v1/enclaves/{id}/policy` | Refused: `no policy applies to this enclave: attach one, or sign a policy set` |

The enclave views name the policy that decided the last attestation,
attached or selected by measurement, as `evaluated_policy_id` and
`evaluated_policy_name`.

## What a policy decides

| Field | Type, default | What it decides |
|---|---|---|
| `name` | string, required, 1-256 characters, unique in the tenant | What the policy is called; in a signed set, what a result's `policy.name` names |
| `tenant_id` | UUID | Required from an administrator, ignored from a tenant-scoped token |
| `tee_types` | list, at least one | Which hardware is acceptable: `SEV_SNP`, `TDX`, or a composite type, `SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU` (a CPU quote and its GPUs, see [below](#requiring-attested-gpus)) (case-insensitive on input, stored upper case). An unknown spelling is refused, `SGX` included |
| `mrenclave_whitelist` | list of hex | *Which image*: approved measurements, at full length - 96 hex for SEV-SNP and TDX. In a signed tenant, also *which policy* governs an enclave |
| `mrsigner_whitelist` | list of hex | *Who signed it*: SEV-SNP `ID_KEY_DIGEST`, TDX `MROWNER`, 96 hex. When both lists are non-empty, both must match. A TDX result is never admitted on this list alone: list its TD measurement too ([step 1](#1-choose-between-measurements-and-signers); *not deployed yet*) |
| `min_isvsvn` | 0-32767, absent = no floor | The security-version floor, so a rollback is refused: SEV-SNP `GUEST_SVN`; on TDX the first two bytes of `TEE_TCB_SVN` |
| `tcb_policy` | `strict`, `standard` (default), `permissive`, lowercase | What to do about firmware the manufacturer does not rate current - see [step 2](#what-each-value-means). Any other spelling (`Strict` included) is refused `400 OCCAM_ERR_014` naming the three values |
| `attestation_ttl_secs` | 60-86400, default 3600 | How long a result is valid (`exp - iat`) - and so the revocation window of a Relying Party that does not look revocations up |
| `cert_ttl_secs` | > 0, default 14400 | How long an agent certificate is valid: in a signed tenant, from the signed policy the measurement selects, at enrolment and at each renewal; otherwise when the certificate is **re-issued** for an enclave this policy is **attached** to. Raised to 3600 at issue if lower |
| `require_split_secret` | bool, `true` when omitted on create | Whether a whole secret may be stored under this policy - see [Release a secret](release-a-secret.md#making-the-split-mandatory-require_split_secret) |
| `require_measured_root` | bool, `false` when omitted on create | Whether the measurement must have been registered with a verified dm-verity root hash - see [below](#requiring-a-measured-root-filesystem) |
| `gpu_*` | see [Requiring attested GPUs](#requiring-attested-gpus) and [Not yet available](#not-yet-available) | GPU constraints; stored and evaluated on the GPUs the verifier accepted; the CC and devtools mode not enforced |

On `PUT /api/v1/policies/{id}` the body is the same and **replaces** the
policy: send the whitelists again (a list read back from `GET /policies`
carries `null` whitelists - read one policy with `GET /policies/{id}`). An
absent `require_split_secret` or `require_measured_root` on `PUT` keeps the
stored value. The other fields do **not**: an absent `tcb_policy` on `PUT`
is written `standard`, an absent `attestation_ttl_secs` or `cert_ttl_secs`
their defaults, over whatever was stored - a `strict` policy updated with a
body that leaves `tcb_policy` out becomes `standard`. Send every field.

These rules are `occam_shared::policy_rules::validate_policy_spec`, applied
by both writers of the `policies` table.

### A measurement is carried whole

A digest is compared at its full length: **96 hex characters** (48 bytes) for
a SEV-SNP `MEASUREMENT` or `ID_KEY_DIGEST` and for a TDX measurement or
`MROWNER`; 64 for a 32-byte SHA-256 value (today a GPU measurement). Any
other length is refused. Two digests are equal only when their lengths and
every byte are: a 64-hex value never matches a SEV-SNP or TDX report, and no
prefix comparison exists. A whitelist written by an older deployment may
hold 64-hex values that match nothing; the steps to redo it are in [the cutover](../../sdk-python/03-enrol-your-enclave.md#after-the-full-length-cutover).

**A TDX measurement is the TD measurement**, not the MRTD:
`SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)` - firmware,
launch configuration, kernel, command line and initrd in one 48-byte value.
A TDX entry holding an MRTD matches nothing (refused `403 OCCAM_ERR_007` at
enrolment). Compute it from the image with
`/compute?tee_type=TDX`, or read it from a quote with
`occam.tdx_measurement.td_measurement_from_quote`.

The tenant's **enrolment whitelist** (`/api/v1/enclaves/mrenclaves`) takes
the same values and is a different list: it decides who may **enrol**; a
policy decides whether an **attestation** passes. A measurement is normally
on both - see
[Enroll a TEE node](enroll-a-tee-node.md#2-register-the-image-measurement).

## 1. Choose between measurements and signers

**Measurements** (`mrenclave_whitelist`) approve specific builds: the
tightest control, and every rebuild is a policy update. It is also what
selects the policy in a signed tenant, where **a policy with an empty
`mrenclave_whitelist` governs nothing** - it can never be selected. This is
the path verified on SEV-SNP and TDX.

**Signers** (`mrsigner_whitelist`) approve a signing identity and trust it to
produce only approved images: on SEV-SNP the key of the ID block the guest
was launched with, on TDX the TD's `MROWNER`. It survives rebuilds; the trust
boundary moves to your signing infrastructure. **On TDX a signer list never
admits on its own** (*written, not deployed yet*): `MROWNER` is a value the
host passes when it creates the TD, which no key signs and which says nothing
of the code the TD runs, so a host could launch any TD with your `MROWNER`.
A TDX result (a `TDX_WITH_NVIDIA_GPU` one included) under a policy whose
`mrenclave_whitelist` is empty is refused `TD measurement required: ...`
(`measurement_not_whitelisted`); list the TD measurement, and the signer list
then narrows it further. SEV-SNP is unchanged: its `ID_KEY_DIGEST` is the
key that signed the ID block over the measurement. A guest launched without an ID
block reports an all-zero `ID_KEY_DIGEST`, so a signer whitelist admits
nothing for it. Verified on SEV-SNP: a guest launched with an ID block
passed under a policy naming the block's key, and without the block was
refused `MRSIGNER not in whitelist` (`signer_not_whitelisted`).

An ID block also changes the guest's **node identity**: the node id hashes
the signer with the TEE type, the measurement and the hostname, so the same
guest with and without a block are two nodes. An enrolment credential with
`--max-nodes 1` already spent on one refuses the other (the agent exits 79):
issue one with room for both ([Enroll a TEE node](enroll-a-tee-node.md)).

A policy with **neither** list is refused at creation. An empty whitelist is
a configuration error, not a wildcard.

## 2. Create it

```bash
curl -X POST "$OCCAM/api/v1/policies" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{
    "tenant_id": "<tenant uuid - required from an administrator>",
    "name": "payments-snp",
    "tee_types": ["SEV_SNP"],
    "mrenclave_whitelist": ["<96 hex: the SEV-SNP measurement>"],
    "min_isvsvn": 0,
    "tcb_policy": "standard",
    "require_split_secret": true,
    "attestation_ttl_secs": 3600,
    "cert_ttl_secs": 14400
  }'
```

With the SDK: `client.create_policy({...})` with the same body, or, for a
policy you will sign, `occam.tenant_signing.create_policy_body(definition)`
built from your own file.

Expected: `201` and the policy, its `id` included:

```json
{
  "id": "<uuid>",
  "tenant_id": "<uuid>",
  "name": "payments-snp",
  "tee_types": ["SEV_SNP"],
  "tcb_policy": "standard",
  "attestation_ttl_secs": 3600,
  "cert_ttl_secs": 14400,
  "require_split_secret": true,
  "require_measured_root": false,
  "min_isvsvn": 0,
  "mrenclave_whitelist": ["<96 hex>"],
  "active": true,
  "…": "…"
}
```

Keep the `id` as `$POLICY`. For a TDX image the same body names
`"tee_types": ["TDX"]` and the TD measurement.

**From the dashboard, by choosing an enclave**: in the policy editor, under the
*MRENCLAVE Whitelist*, **Choose an enclave...** lists the enclaves of the
policy's tenant (an administrator sees the tenant of the policy edited,
never another's), revoked ones left out, each with its name, role, TEE type,
status, the first 12 hex characters of its measurement and its last
attestation. Choosing one adds its whole measurement to the list, once. An
enclave whose TEE type the policy does not name, or whose measurement is
already listed, cannot be chosen and says why. *Only enclaves without a
policy* keeps the enclaves whose measurement no policy in force of the
tenant lists (this one counted as the form holds it); a policy that names
the enclave by its signer is not read, and an enclave whose coverage could
not be established is left out and counted. The measurement shown is the
one the enclave's newest passed result names, as `GET /enclaves` serves it
in `measurement`: an enclave that never passed has none there, so paste its
measurement as before. The filter reads at most 50 policies' whitelists. Nothing is applied until you save,
and the save is the editor's: for a tenant that signs its policies, the
definition and the command to run where the key is, since a write from the
dashboard would leave its signed set unsigned and refuse every attestation
of the tenant until it is signed again.

### What each value means

- **`tcb_policy: standard` on AMD.** AMD publishes no TCB document, so the
  status of every SEV-SNP report is `NotPublished` and there is nothing to
  prove currency against. `strict` means "proven current", that proof cannot
  exist on AMD, and `strict` therefore refuses **every** SEV-SNP attestation.
  `standard` accepts `NotPublished`; `permissive` also accepts `Unknown` - a
  status that exists and could not be obtained, a fault - and is not a setting
  for production. On AMD the operator's `OCCAM_SNP_MIN_TCB` floor on the
  committed TCB (a level per processor generation where the region names
  one, published as the discovery document's `snp_tcb_floor`) is what constrains firmware (verified refusing on real
  hardware). For your split secrets, your own share releaser adds your
  floor (`--min-snp-tcb`, `occam.verify.require_snp_tcb`);
  a whole secret, released by oCCAM alone, is held to the
  operator's floor only. See
  [Trusting the verifier](../reference/trusting-the-verifier.md), which also
  says the one limit of a tenant floor and how to close it.
- **`tcb_policy: strict` on Intel.** Intel publishes a verdict per platform;
  a TDX attestation has been verified `UpToDate`, which `strict` accepts. Only
  `UpToDate` and `SwHardeningNeeded` pass on TDX, whatever the policy; there
  is no operator floor over Intel's verdict. The result carries what the
  verdict rests on in `cpu_claims.intel_tcb`. See
  [Statuses](../reference/statuses.md#tcb-status).
- **`cert_ttl_secs: 14400`**, the default. A value under 3600 is accepted on
  write but raised to 3600 when a certificate is issued, and
  `POST /policies/{id}/validate` reports it: under that floor every
  re-enrolment would fall inside the 30-minute renewal window
  (`occam_shared::cert_lifetime`). In a signed tenant it applies at
  enrolment and at each renewal, from the signed policy the measurement
  selects; otherwise on
  a re-issue, from the policy **attached** to the enclave. A first
  certificate of an unsigned tenant, an enclave with no attached policy, and
  a signed set that does not verify or selects nothing get the deployment
  default, 4 h.
- **`require_split_secret: true`**, the default, written out. It changes what
  the product guarantees rather than what it checks: the control plane
  refuses to hold a secret under this policy that is not declared a share,
  and to release a whole secret stored under it before it was turned on. Send `false` to
  allow whole secrets.

### Requiring a measured root filesystem

With `"require_measured_root": true`, an attestation passes only if the
tenant's enrolment-whitelist row for the quote's measurement records a
`root_hash` covered by the row's MAC (gate 1). Otherwise it fails with:

```
the measurement's root filesystem was not established as dm-verity-measured at registration
```

A row gets a `root_hash` in one way only:
`POST /api/v1/enclaves/mrenclaves/compute?root_hash=<64 hex>` (the SDK's
`compute_measurement(..., root_hash=…)`, `onboard_tenant.py --root-hash`),
which requires a kernel and exactly one `roothash=<root_hash>` token on the
measured command line, and answers 400 otherwise - on SEV-SNP and on the TDX
build route alike. `POST /api/v1/enclaves/mrenclaves` cannot set it.

Verified on hardware: a disk-bound node passes every check under a policy
requiring it, and an image with no root hash was refused with the message
above. In a signed policy set the field is a
trailer written only when it is `true`, so every policy signed before it
existed keeps its digest; a row flipped in the database breaks the signature
like any other change.

What it establishes: the measured command line names this root hash, and the
measurement pins the kernel, the initramfs and that command line. What it
does not: that the initramfs enforces dm-verity with that hash (the service
is sent the initramfs's digest only), or anything about a writable volume.
The images of [Bind a node's disk](bind-a-node-disk.md#a-measured-root-optional)
and [`occam-image`](build-a-confidential-vm-image.md) do enforce it.

### Requiring attested GPUs

A composite TEE type (`TDX_WITH_NVIDIA_GPU`, `SEV_SNP_WITH_NVIDIA_GPU`)
admits a result whose GPUs NVIDIA's NRAS verified. It does **not** by itself
require GPUs: a composite attestation that carries no GPU evidence is a
CPU-only result, and a policy without a GPU part passes it. **No GPU
requirement: GPU evidence is checked by NRAS when sent, but not required by
this policy.** To require them, give the policy a GPU part with
`gpu_required` true. The service's rules for that part
(`occam_shared::policy_rules::validate_policy_spec`, `400` otherwise): at
least one model, `B300` the only one; `gpu_min_count` 0 to 16; a driver floor
of one to four decimal numbers separated by dots (`595.58.03`); each VBIOS
version one to six hexadecimal numbers separated by dots (`97.10.86.00.0B`);
`gpu_co_attestation_required` and `gpu_spdm_required` true. The service
accepts a GPU requirement on a policy naming `SEV_SNP` or `TDX` too, and
every result of those types the policy decides is then refused (`GPU
required by policy but no GPU report provided`): they carry no GPU. The
dashboard says so; the SDK's tools refuse a GPU requirement on a policy that
names anything but composite types.

An example policy, `tdx-b300-gpu`, for eight B300 in a TD, its GPU part as
it sits in the tenant's policies file (the four keys left out are written
at their defaults, the same signed bytes):

```json
"gpu": {"required": true, "allowed_models": ["B300"], "min_count": 8,
        "isolation_modes": ["multi_gpu"], "min_driver_version": "595.58.03",
        "allowed_firmware_versions": ["97.10.86.00.0B"]}
```

**From the dashboard**: open the policy (or **Create Policy**), tick
`TDX-WITH-NVIDIA-GPU` under *TEE Types*, untick `TDX` or `SEV-SNP` unless the
policy must also admit CPU results. Ticking the first composite type turns
**Require GPU attestation** on with `B300` as its model. Then set *Minimum
number of GPUs* to `8`, tick *Multi-GPU*, type `595.58.03` as the minimum
driver version and add `97.10.86.00.0B` as an allowed firmware version. A
line under *TEE Types* states the GPU part, or says *No GPU requirement* for a
composite policy without one; a value the service would refuse is named and
disables the button. For a tenant that signs its policies the button is
**Apply where the key is**: it prints the definition, GPU part included in
the policies file's shape, and the `examples/resign_policies.py --apply`
command to run where the tenant key is; paste the definition into your
`policies.json` in place of the old one, then run the command.

**From the SDK**, where the tenant key
is. For a policy that exists, `examples/set_policy_gpu.py` changes its GPU
part in your `policies.json`, writes the policy and signs the set in one run
(the code of `resign_policies.py --apply`):

```bash
python examples/set_policy_gpu.py --cp "$OCCAM" \
  --client-id occam-<customer> --client-secret-file client_secret --key tenant.pem --key-password-file tenant.pass \
  --policies policies.json --policy tdx-b300-gpu \
  --gpu-required --gpu-min-count 8 --gpu-isolation multi_gpu \
  --gpu-min-driver 595.58.03 --gpu-vbios 97.10.86.00.0B
```

`--gpu-model` is repeatable and `B300` when none is given, `--gpu-isolation`
and `--gpu-vbios` are repeatable, `--dry-run` writes and signs nothing, and
`--remove` takes the GPU part off. It refuses a policy that names a
type other than the composite ones. For a new image, `examples/onboard_tenant.py --tee-type
TDX_WITH_NVIDIA_GPU --measurement <96 hex>` takes the same `--gpu-*` options
and writes the part into the policy it creates or extends. In code,
`occam.policy_gpu.gpu_part(...)` builds the `gpu` of a definition and
`occam.tenant_signing.create_policy_body` sends it.

## 3. Check it before it decides anything

```bash
curl -X POST "$OCCAM/api/v1/policies/$POLICY/validate" \
  -H "Authorization: Bearer $TOKEN"
```

Expected: `200 {"valid": true, "errors": []}`. It takes no body and checks the
policy **as stored** - not an unsaved form - for internal coherence: a name, a
TEE type, positive lifetimes, and a `cert_ttl_secs` of at least 3600. The
dashboard's policy editor offers it as **Dry-run**; the SDK as
`client.validate_policy(policy_id)`.

## 4. Put it in force, and watch the next cycle

**In a signed tenant there is nothing to attach**: the quote's measurement
selects the policy. Creating or editing a policy breaks the set's signature,
and every attestation of the tenant is refused until you re-sign - see
[Sign your policies](sign-your-policies.md#changing-a-policy-later).

**In an unsigned tenant**, a policy decides nothing until it is attached to
the enclave, and nothing attaches one for you:

```bash
curl -X PUT "$OCCAM/api/v1/enclaves/$ENCLAVE/policy" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"policy_id":"'"$POLICY"'"}'
```

SDK: `client.set_enclave_policy(enclave_id, policy_id)`. The policy must
belong to the enclave's own tenant. `{"policy_id": null}` detaches it, and
the enclave's next attestation is refused. Verified: `fail` once a policy
naming a previous image was attached, `pass` once it named the running image.

A policy change applies at the **next attestation**, not on save - the agent
attests about every minute. Watch it:

```bash
curl -s "$OCCAM/api/v1/attestations?limit=20" \
  -H "Authorization: Bearer $TOKEN" \
  | jq '.data[] | {enclave_id, passed, tcb_status, policy_id, fail_reason, created_at}'
```

`fail_reason` is `null` on a pass and names the refusal otherwise; one
enclave's history is `GET /api/v1/enclaves/{id}/history`
(`client.enclave_history(enclave_id)`).

## Surviving an upgrade

The most common way a confidential workload breaks: its measurement changes
on every rebuild, so a naive upgrade fails attestation for the whole fleet at
once. The sequence that works:

1. **Publish** the new measurement from your build pipeline, registered with
   `/compute` - a release artefact, alongside the image digest.
2. **Add** it to the policy's `mrenclave_whitelist` and to the tenant's
   enrolment whitelist, keeping the old one. Both are now valid.
3. **Roll** the workload. Old and new nodes both attest throughout.
4. **Verify** no enclave still uses the old measurement.
   `GET /api/v1/enclaves/mrenclaves` (`client.list_measurements()`, and the
   dashboard's Measurements page) carries for each value `enclaves_using` -
   live enclaves whose last attestation passed with it; absent when it could
   not be counted, which is not 0 - and `stale_enclaves`, those of them that
   stopped sending heartbeats.
5. **Remove** the old measurement from the policy **and** from the enrolment
   whitelist (`DELETE /api/v1/enclaves/mrenclaves/{hex}`, with `?tenant_id=`
   from an administrator token). Forgetting this step means a rollback to a
   superseded - possibly vulnerable - image still attests.

In a signed tenant, steps 2 and 5 are edits to **your** policy file, each
followed by a signature at the next epoch. `examples/onboard_tenant.py` does
step 2 (measure, add, re-sign the policy set and the whitelist), and
`examples/withdraw_measurement.py` does step 5 (refusing while a live enclave
uses the value; `--revoke-stale` revokes the stale ones first), re-signing
both sets in one run. `withdraw_measurement.py --unused` (tested, not yet
run against a live service) withdraws every value
no enclave uses at once: it prints its plan and changes nothing, then with
`--apply` signs the policy set once and the whitelist once; it keeps a value
named with `--keep`, one listed by a policy that holds a stored secret, and,
without `--retire-emptied`, one that would empty a policy. The Measurements
page lists those values and prints that command.

> **Under gate 2 (a signed enrolment whitelist), steps 2 and 5 each refuse
> every enrolment until you re-sign.** Adding or withdrawing a measurement
> changes the set your signature covers: `signature_matches_current_set` on
> `GET /api/v1/whitelist/signature` turns `false`, and every enrolment and
> renewal of the tenant is refused with `403 OCCAM_ERR_007` until the new set
> is signed. The two example scripts re-sign at once; the dashboard's
> Measurements page cannot (your key is not on the server), so for such a
> tenant it disables Withdraw and gives the command instead.

**Clean unused, as the operator.** An administrator's Measurements and Policies
pages carry a *Clean unused* action per tenant, from the service's plan
(`GET /api/v1/cleanup`): the measurements no enclave uses, and the policies in
force none of whose measurements is used and to which no enclave is attached
(one holding a stored secret is left out). For a tenant that signs nothing,
each value is removed and each policy retired by its own audited request. For
a tenant that signs, the same happens only after the operator ticks that the
tenant is then refused - every enrolment after a removal, every attestation
after a retirement - until you sign again; the dialog prints the command
that does it with your key instead (`withdraw_measurement.py --unused --apply`,
`retire_policy.py`). The operator narrows your trusted set this way, never
widens it, and each entry says `forced_by_operator:true`. On the
control-plane host, `clean-unused.py` does the same for every tenant,
signing again with a tenant's key when its kit is there.

The whitelist check runs **before** a certificate is re-issued, so removing a
measurement also stops nodes already running it from renewing. Revoke the
enclaves you want gone at once rather than waiting for their certificates to
expire - see [Revoke an enclave](revoke-an-enclave.md).

## Retiring a policy

*Verified on a deployment: a retirement, repeated idempotently, and the
`409 OCCAM_ERR_017` of a `PUT`, a secret and an enclave attachment under
it; and, an image's own policy retired, the next attestation recorded
`fail` with `policy_retired` and the agent's exit 77, not restarted. Not
yet verified live: the `403` of an enrolment or a renewal, and a refused
release.*

A policy that has decided anything cannot be deleted: enclaves, attestation
records and stored secrets reference it, and that history is kept on purpose
(`DELETE /api/v1/policies/{id}` answers `409`). Nor can its last measurement
be withdrawn - a policy that names nothing is refused. To end such a policy,
**retire** it:

```bash
# A tenant that signs its policies: retire, mark it in YOUR file, sign again
python examples/retire_policy.py --cp "$OCCAM" \
    --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --policy prod
```

```python
# A tenant that signs nothing: the retirement is in force at once
client.retire_policy(policy_id)
```

A retired policy keeps its row, its history and its whitelist, and from then
on:

| What | Under a retired policy |
|---|---|
| An attestation it would decide | fails, recorded with a `fail_reason` starting "the policy is retired"; answered `403 OCCAM_ERR_017`, on which the agent exits 77 at once and is not restarted (an older service answered `200` with `success: false`, and the agent stopped only when its renewal was refused) |
| An enrolment or renewal it governs | refused, `403 OCCAM_ERR_017`; the agent exits 77 and is not restarted (a disk-bound node powers off) - attach another policy or list the measurement in one in force, then `systemctl restart occam-agent` or boot the node again |
| A secret bound to it | not released (the release route's uniform `403`), even to a result issued before the retirement |
| A `PUT`, a new secret, attaching it to an enclave | refused, `409 OCCAM_ERR_017` |
| `GET /policies` | still listed, `active: false` and `retired_at` set - it is still part of your signed set |

**It is one-way.** No route clears `retired_at`, and the database refuses a
statement that would. To admit a value again, create a new policy under
another name. In a signed set a retired policy is never selected: a value it
lists alongside a policy in force is governed by the one in force.

**For a tenant that signs its policies, the retirement is signed.** It is the
trailer `0xFE 0x02` of that policy's bytes (after `0xFE 0x01` when it also
requires a measured root), written only for a retired policy, so no policy
signed before it changes digest. Write `"retired": true` in your definition
and sign the set again - `retire_policy.py` does both; until the new set is
signed, every attestation of the tenant is refused, as after any policy
change. Signed, a retirement cannot be undone by the operator either: a
`retired_at` cleared in the database no longer matches your signature.

**When a withdrawal would empty a policy**, `withdraw_measurement.py
--retire-emptied` retires that policy instead of stopping, keeps the value in
it, writes it back with `"retired": true` and signs the set. Without the flag
it stops and names the flag. **A policy that holds a stored secret is not
retired by the flag alone**: its secrets would never be released again, so
the tool refuses before changing anything (exit 3, with the
`retire_policy.py` command) until you name each of them with
`--abandon-secret NAME`, or retire the policy yourself with that command.
The dashboard retires directly only a policy of a
tenant that signs nothing; for one that signs, it shows the command above -
it never signs.

**For a tenant that signs its policies, every write is made where the key
is** *(a create, an update and a deletion verified refused)*. A create, an update, a retirement or
a deletion without `?acknowledge_unsigned=true` is refused `409
OCCAM_ERR_009`: accepted, it would leave the stored set unsigned and refuse
every attestation of the tenant until it is signed again. Make the change
in your policies file, then:

```bash
python examples/resign_policies.py --cp "$OCCAM" \
    --client-secret-file client_secret --client-id <your client id> \
    --key tenant.pem --key-password-file tenant.pass \
    --policies policies.json --apply <name>     # or --delete <name>
```

It holds every other policy to your file (the same names, the same digests),
writes the one named and signs the set at once. The dashboard shows this
command, and the definition to put in your file, instead of saving. See
[Sign your policies](sign-your-policies.md#changing-a-policy-later).

## Handling a TCB advisory

<a id="handling-a-tcb-advisory-under-a-strict-policy"></a>

**Nothing in this service revokes anything on a TCB advisory.** There is no
advisory ingestion. An affected enclave's next attestation *fails*, which
moves it to `stale`; it is not revoked, and nothing escalates `stale` to
`revoked` while its agent still heartbeats (a tenant's opt-in revocation of
enclaves left stale takes only enclaves no longer heard). Revocation is an administrative act. The procedure is yours:

1. **Watch Intel's and AMD's advisory feeds.** Nothing here does it for you.
2. Confirm the scope - which platforms, which TCB components.
3. Patch firmware or microcode on the affected hosts.
4. Watch the next attestation cycle. On TDX, Intel's verdict moves with its
   TCB information and the policy applies it; on SEV-SNP, the lever is the
   operator's `OCCAM_SNP_MIN_TCB`, compared with the report's committed TCB -
   `strict` is not one there, since it refuses every SEV-SNP report - and,
   for the share of a split secret, your releaser's `--min-snp-tcb`: start
   it again with the new floor once the hosts are patched and the firmware
   committed. A firmware loaded into a running host (a hot load) raises
   `current`, and `reported` may follow, but `committed` rises only when the
   operator commits it (AMD's `SNP_COMMIT`): read
   `cpu_claims.snp_tcb.committed` in a fresh result before raising your
   floor, or your releaser refuses a host that is patched and not yet
   committed.
5. **Revoke explicitly** the nodes you decide not to patch - see
   [Revoke an enclave](revoke-an-enclave.md). A revoked node stays refused at
   enrolment until an administrator reinstates it.
6. If patching cannot happen inside your window, moving a policy to a looser
   `tcb_policy` is a **deliberate, time-boxed, documented** risk acceptance.
   Write down when it goes back.

### Requiring the firmware posture

Every result carries the platform's firmware posture against the service's
bulletin baseline, `cpu_claims.tcb_posture`: `current`, `behind` or
`unknown`, and a status per bulletin. By itself it refuses nothing. A policy
makes it decide with `tcb_posture_required` (the four modes deployed; no `report` record observed yet):

- `none`, the default: the posture is never read.
- `current`: an attestation passes only when the verdict is `current`. A
  posture `behind` or `unknown`, and a result that carries none, are refused.
  It follows the baseline in force, so a new bulletin can start refusing your
  nodes until their hosts are patched.
- `advisories`, with `tcb_posture_advisories` naming them (for example
  `["AMD-SB-3059"]`): an attestation passes only when each named bulletin is
  listed `met`. A new bulletin does not move it. On Intel TDX the posture
  is judged like a SEV-SNP one against the baseline's Intel entries
  (`INTEL-SA-...`): a named Intel advisory is `met` once the node's
  platform reaches the level that fixes it.

Intel's `tcb_status` (`UpToDate`, `OutOfDate`, ...) is a different thing:
it is Intel's verdict from its standard TCB information, which lags the
early one the baseline's Intel entries are read from, and it is what the
`standard` and `strict` policies decide on. A TDX platform Intel calls
`UpToDate` can be `behind` on the posture.
- `report`, with or without `tcb_posture_advisories`: judged exactly as
  `current` (no advisory named) or as `advisories` (some named), but never
  refused. Each attestation record carries the outcome as
  `posture_compliance` (`met`, and the reason when not met), the service
  logs each one not met, `GET /api/v1/attestations?posture_compliance=non_compliant`
  lists them, and the dashboard marks them "non-compliant (logged)". Use it
  to see which nodes a blocking requirement would refuse before you turn it
  on. The outcome is not in the signed attestation result.

A refusal has the code `tcb_posture_behind`, and its reason names the
bulletin. The requirement is part of what you sign: change it, then sign
your policies again ([Sign your policies](sign-your-policies.md)).

## If it is refused

**At write time** (`POST` or `PUT /api/v1/policies`):

| Answer | Meaning | Fix |
|---|---|---|
| `400 OCCAM_ERR_014` "a policy must name at least one approved measurement or signing identity…" | Both whitelists empty | Name a measurement or a signer |
| `400 OCCAM_ERR_014` `"<x>" is not a TEE type this service knows` | A misspelt or unsupported TEE type (`SGX` among them) | `SEV_SNP` or `TDX` |
| `400 OCCAM_ERR_014` `mrenclave_whitelist[i]: …` | An entry that is not 64 or 96 hex characters | Send the whole digest |
| `400 OCCAM_ERR_014` "Attestation TTL must be between 60 and 86400 seconds; got N" | `attestation_ttl_secs` out of range | 60 to 86400 |
| `400 OCCAM_ERR_014` "Certificate TTL must be greater than zero" / "exceeds maximum (31536000 secs)" | `cert_ttl_secs` out of range | 3600 or more |
| `400 OCCAM_ERR_014` "min_isvsvn must be between 0 and 32767, got N" | Floor out of range | 0 to 32767 |
| `400 OCCAM_ERR_014` "Policy name must not exceed 256 characters" | Name too long | Shorten it |
| `400 OCCAM_ERR_014` "An administrator must name the tenant this belongs to…" | An administrator token without `tenant_id` | Pass `tenant_id` |
| `404 OCCAM_ERR_014` "No such tenant" from an administrator naming a `tenant_id` | The tenant does not exist: the API finds no tenant to seal the whitelists for and stops before the audit entry and the insert. Nothing is created | Name an existing tenant (`GET /api/v1/tenants`) |
| `409` "Policy name already exists for this tenant" | Names are unique per tenant | Pick another name, or `PUT` the existing one |
| `409 OCCAM_ERR_009` "This tenant signs its policies: …" | A tenant that signs its policies, and no `?acknowledge_unsigned=true` | Make the change where your key is: `resign_policies.py --apply <name>` ([above](#retiring-a-policy)) |
| `400 OCCAM_ERR_014` naming `strict`, `standard`, `permissive` | `tcb_policy` is another spelling (`Strict` included). An older service answered `500` "Internal error" | Use one of the three lowercase spellings |
| `503 OCCAM_ERR_016` | audit-svc could not record the change, so nothing was written | Retry once audit-svc is back |

**At attestation time** - `fail_reason` on `GET /api/v1/attestations` and
`GET /api/v1/enclaves/{id}/history`:

| `fail_reason` | Meaning | Fix |
|---|---|---|
| `no policy applies to this enclave: attach one, or sign a policy set` | Unsigned tenant, no policy attached | Attach one ([step 4](#4-put-it-in-force-and-watch-the-next-cycle)) |
| `no policy the tenant signed lists this measurement` | Signed tenant: the measurement is in no signed policy's `mrenclave_whitelist` | Add it to your file and re-sign |
| `several signed policies list this measurement (…); the tenant must make exactly one do` | Two signed policies claim the same measurement | Keep it in one |
| `TEE type not allowed by policy` | The enclave's TEE type is not in `tee_types` | Add it (`onboard_tenant.py --tee-type TDX` does) |
| `MRENCLAVE not in whitelist` / `MRSIGNER not in whitelist` | The attached policy does not name this image or signer | Add the measurement; check the guest boots the image you registered |
| `ISV SVN below minimum required` | The report's security version is below `min_isvsvn` | Raise the image's SVN, or lower the floor deliberately |
| `TCB status not acceptable per policy` | `strict` on SEV-SNP (`NotPublished`), or a TCB status the policy does not accept | `standard` on SEV-SNP; on TDX, Intel's update |
| `the measurement's root filesystem was not established as dm-verity-measured at registration` | `require_measured_root` and no verified root hash on the row | Register with `/compute?root_hash=` |
| A message naming the policy-set signature or epoch | Signed tenant: a row changed since you signed, or no signature at the epoch in force | See [Sign your policies](sign-your-policies.md#if-it-goes-wrong) |

## Security notes

- **An empty whitelist is refused, never a wildcard**, at write time and again
  at evaluation.
- **In an unsigned tenant, the policy row and `enclaves.policy_id` are rows
  the operator of the control plane can write.** If that matters to you, sign
  your policies: then a changed row is refused, and each result names the
  policy applied in a claim a Relying Party can pin.
- **A policy change applies at the next attestation.** A Relying Party that
  caches a result keeps it for `attestation_ttl_secs`; keep it short where
  revocation matters, or have the Relying Party check revocation.
- **`permissive` accepts `Unknown`**, a status the service failed to obtain.
  Use it to diagnose, never in production.

## Go further

- [Sign your policies](sign-your-policies.md) - the policy set your key signs
- [Put the agent inside the measurement](measure-the-agent.md) - where the
  measurements come from
- [Concepts - TCB policy](../concepts.md#tcb-policy)
- [TEE support matrix](../reference/tee-support-matrix.md) - which fields are
  meaningful per TEE
- [API reference](../reference/api-reference.md) and the
  [endpoint reference](../reference/api-endpoints.html)
- [Limitations](../reference/limitations.md)

## Not yet available

- **GPU constraints: the CC and devtools mode are not enforced.** The
  policy is handed the GPUs the verifier accepted, one fact per GPU: the
  count, the model (the chip `GB110` read as `B300`; any other chip matches
  no listed model), the TCB status, the VBIOS list and the driver floor
  apply; `gpu_cc_mode_required` and `gpu_dev_mode_refused` stay unenforced,
  no source this service verifies carrying a GPU's mode. The number of GPUs
  is also held at release (condition 13 of a secret stored with
  `require_gpu_evidence`). A GPU report alone is refused. **Verified on an
  HGX B300 host**: with VBIOS 97.10.86.00.0B (its RIM published by NVIDIA
  for chip SKU 887R), a TD's eight B300 verified by NRAS, and its
  attestation passing under a policy whose signed GPU part reads
  `{"required": true, "allowed_models": ["B300"], "min_count": 8,
  "isolation_modes": ["multi_gpu"], "min_driver_version": "595.58.03",
  "allowed_firmware_versions": ["97.10.86.00.0B"]}`: the constraints were in
  force on a real attestation and accepted it. **Verified refusing**: the
  same policy's VBIOS list set to `97.10.86.00.0A` alone (with
  `set_policy_gpu.py`), attestations refused `gpu_requirement_not_met`, then
  passing again once `97.10.86.00.0B` was put back. A VBIOS for which NVIDIA
  publishes no RIM on that chip SKU is refused `gpu_tcb_unknown` before any
  policy. `B300` is the only model `gpu_allowed_models` may name, an unknown
  one refused (`400` naming it) rather than dropped; `mig` is refused on
  write and on read, the isolation kind being read from the number of GPUs
  (one is `dedicated`); three fields complete the GPU part,
  `gpu_constrained` (the constraints without requiring a GPU),
  `gpu_min_count` (0 to 16; 8 for an HGX node; a result that carries fewer
  GPUs is refused, and a result without a GPU is refused by `gpu_required`
  only, never by the count) and `gpu_dev_mode_refused` (true by default),
  signed as the trailers `0xFE 0x05`, `0xFE 0x04` and its byte, and
  `0xFE 0x03`, each only off its default so that no signed digest moves; a
  driver floor and the VBIOS list are compared as numbers, component by
  component; `gpu_co_attestation_required` and `gpu_spdm_required` are
  ignored by the evaluator and must be `true` when a GPU constraint applies
  (`400` otherwise), a stored row never rewritten. Four refusals have codes
  of their own: `gpu_count_below_minimum`, `gpu_devtools_mode_refused`,
  `gpu_tcb_status_not_accepted`, `gpu_driver_version_unreadable`. A policy
  may also carry `k8s_allowlist`, the Kubernetes allowlist its image's nodes
  enforce, signed as the trailer `0xFE 0x06` (`sign-your-policies.md`; not
  yet run in a node), and `tcb_posture_required` with
  `tcb_posture_advisories`, the firmware posture requirement, signed as the
  trailer `0xFE 0x07` after every other. Tracked in the
  capability matrix, *GPU TCB*, and the discovery document's
  `tee_types_unverified_gpu` / `tee_types_refused`. The dashboard's policy
  editor lets you tick `SEV-SNP`, `TDX` and the two composite types,
  turning *Require GPU attestation* on when the first composite is ticked,
  and keeps `NVIDIA-B300-CC` and `AMD-MI300X` greyed out, labelled *refused
  by the service*; the older NVIDIA types are no longer offered (the
  editor's GPU part has not yet been used against a live service; the same
  part written in the policies file and `set_policy_gpu.py` have). A policy
  that already names one of them shows it, says what the service does with
  it, and keeps it as stored when saved; removing it is a button of its
  own. The API refuses `NVIDIA_H100_CC`, `NVIDIA_H200_CC`, `NVIDIA_B100_CC`
  and `NVIDIA_B200_CC` as unknown types, so a policy still naming one is
  answered `400` when saved.
- **Signer whitelists on TDX, or on a cVM.** Verified on SEV-SNP with a
  guest launched by `snp-lab.sh --id-block` (the line
  sev-snp-measure's `snp-create-id-block` prints). No TD with a non-zero
  `MROWNER` has been attested yet, and `image-guest.sh
  --id-block`, which launches an `occam-image` cVM with an ID block, has not
  yet been run.
- **Every refusal under a retired policy, verified live.** Retiring is
  verified: a retirement, its idempotence, the three `409`s, a policy
  retired in its signed set by `withdraw_measurement.py --retire-emptied`,
  and the attestation's refusal, through the recorded `policy_retired` and
  the agent's exit 77. The `403` of an enrolment or a renewal and a refused
  release have not been verified live.
- **Simulating an appraisal against an existing enclave.**
  `POST /policies/{id}/validate` checks the policy against itself only.
- **A result lifetime verified live.** `attestation_ttl_secs` is built and
  tested, and has not been read off a live result under a non-default value
  (capability matrix, *Result lifetime*). `cert_ttl_secs` has: 3600 s at
  enrolment and at each renewal under a signed policy (capability matrix,
  *Certificate lifetime*).
- **A withdrawn measurement stopping a running node's renewal, verified on a
  deployment.** Covered by the server test
  `a_withdrawn_measurement_stops_renewing`; what has been verified live is
  the refusal of an enrolment, not a renewal.
