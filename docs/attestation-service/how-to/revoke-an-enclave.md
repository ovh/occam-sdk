---
title: "Revoke an enclave"
excerpt: "Stopping a workload being trusted - the enclave, its results, its node, or one certificate"
updated: 2026-11-11
status: built
---

# Revoke an enclave

**Purpose:** stop a workload being trusted - no new result, no admission on
the mTLS path, its outstanding results published as revoked, its node
refused at enrolment - and know exactly what that does and does not reach.
**Who:** the tenant (or an administrator acting for it); reinstating a node
is an administrator's call.

> **Status: built.** Observed on the live deployment: a revoked enclave
> stops being admitted on the mTLS path within ten seconds; its unexpired
> results are published `revoked` at the public
> `GET /.well-known/revocations/{jti}` (both answers watched); a revocation
> answers `{"revoked": true, "audited": true}` on both routes; the event
> reaches a live agent, which shuts itself down (1.5 s after the call, in an
> SEV-SNP guest), and the tenant's bearer stream; every renewal revokes the
> certificate it supersedes; and a revoked node is refused at enrolment
> until reinstated. What is deployed but not yet observed - the
> per-certificate `POST` route and, for a revocation made through the API,
> the caller's name read back from a live audit entry - is listed under
> [Not yet available](#not-yet-available).
> The tenant's opt-in revocation of enclaves left stale
> ([below](#revoke-enclaves-left-stale-automatically-opt-in)) was observed
> revoking. Nothing else revokes on its
> own.

## The distinction that catches people

Revoking an enclave stops it **obtaining new** results. Results it already
holds stay **cryptographically valid until they expire** - they are signed
tokens, and a database row does not change a signature. So there are four
objects, and one call reaches most of them:

| Object | What revoking does | How |
|---|---|---|
| The enclave | No new results; refused on the mTLS path within 10 s; terminal | `POST /api/v1/enclaves/{id}/revoke` |
| Its outstanding results | Every unexpired `jti` goes on the revocation list; Relying Parties **that check** see `revoked` | The same call |
| Its agent certificates | Every one not yet revoked is revoked with the enclave's reason, so `GET /.well-known/revocations/certificates/{serial}` answers `revoked` for it and a later deletion of the enclave keeps its row (not yet deployed; before, they stayed unrevoked and that lookup answered `not_listed`) | The same call |
| Its node | The node id (TEE type, measurement, signer and hostname) is refused at enrolment (`OCCAM_ERR_010`) until an administrator reinstates it | The same call (a database trigger) |
| One certificate | That certificate stops being admitted; the enclave stays enrolled | `POST /api/v1/pki/certificates/{serial}/revoke` |

For a Relying Party that does **not** look revocations up, a result's
lifetime remains the revocation window: the deciding policy's
`attestation_ttl_secs`, 60 to 86400 s. The lookup is offered, not imposed -
see [Consume an attestation result](consume-an-attestation-result.md#6-check-revocation).

## Before you start

- A **tenant token** (`$TOKEN`), or an administrator's; for reinstating a
  node, an **administrator token** (`$ADMIN_TOKEN`).
- The enclave's `id` (step 1).
- For a suspected compromise, read
  [If you suspect a compromise](#if-you-suspect-a-compromise) first:
  revocation alone is not containment.

## 1. Find the enclave

```bash
# your own machine
curl -s "$OCCAM/api/v1/enclaves?limit=100" -H "Authorization: Bearer $TOKEN" \
  | jq '.data[] | select(.node_id=="node-042") | {id, status, tee_type}'
```

With the SDK: `OccamClient.list_enclaves()`.

## 2. Revoke it

```bash
# your own machine
curl -X POST "$OCCAM/api/v1/enclaves/$ENCLAVE/revoke" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"reason": "admin_revoked"}'
```

Expected: `200 {"revoked": true, "audited": true}`.

`reason` is a closed set - `admin_revoked`, `tcb_out_of_date`, `tcb_revoked`,
`stale_heartbeat`, `policy_violation`; any other value does not parse
(`422`). `superseded` is refused with `400`:
it is the service's own reason for a certificate a renewal replaced.
With the SDK: `OccamClient.revoke_enclave(enclave_id, reason)`, the set in
`occam.REVOCATION_REASONS`; the dashboard's Enclaves page does the same.
The Enclaves page also revokes several
at once: tick the rows (or *Select all on this page*), then *Revoke
selected*, one reason for all. It sends this same request once per enclave,
in order, so each is audited and decided on its own; a refusal is listed
with its error code and message and the others go on. *Delete selected*
does the same for revoked enclaves only, through `DELETE
/api/v1/enclaves/{id}`, which refuses a live one (`409`).

What happens, in order:

1. The `enclave.revoked` audit entry is written **first**. It names the
   caller (the token's `sub`, or the enclave id of an agent) and carries
   `reason=<reason>` only: it is written before the revocation, so it
   describes the request, not how many results the blacklist then withdrew.
   That count is in the service log, and appears as one row per `jti` in `GET /api/v1/revocations` (step 3). Without it nothing is revoked
   and the answer is `503 OCCAM_ERR_016` - retry once audit-svc is back - so
   `audited` is always `true`.
2. The status becomes `revoked`, every certificate of the enclave not yet
   revoked is revoked with the same reason and the caller as `revoked_by`,
   and every unexpired result is written to the revocation list, each row
   naming the caller (`revoked_by`); the row the database trigger adds for
   the enclave itself names the database role (`db:occam` through the API).
   The three are one transaction (not yet deployed): if
   any of them fails nothing is revoked and the call fails, so calling it
   again does all of it. Until then the results were listed after the
   status had changed, and a failure there was only logged.
3. The node id is recorded in `node_revocations` (see
   [A revoked node stays refused](#a-revoked-node-stays-refused)).
4. A `revocation` event is published on the notification stream.

`DELETE /api/v1/pki/certs/{certId}` - the PKI page's revoke of a whole
enclave - is **the same revocation under another name**: it takes an
**enclave** id (a listing's `enclave_id`, not its `id`, which answers
`404`), takes no body, uses the reason `admin_revoked`, and answers
`200 {"revoked": true, "cert_id": …, "audited": true}`. Observed on the live
service on a disk-bound node's enclave: revoked, its newest result published
`revoked`, the event received on the tenant's stream.

## 3. Confirm it

```bash
# your own machine
curl -s "$OCCAM/api/v1/enclaves/$ENCLAVE" -H "Authorization: Bearer $TOKEN" | jq '{status, updated_at}'

curl -s "$OCCAM/api/v1/revocations" -H "Authorization: Bearer $TOKEN" \
  | jq '.data[] | select(.enclave_id=="'"$ENCLAVE"'") | {jti, reason, revoked_at}'

curl -s "$OCCAM/api/v1/audit?action=enclave.revoked&limit=10" -H "Authorization: Bearer $TOKEN" \
  | jq '.data[] | {timestamp, actor, action, resource_id, details}'
```

Expected: `"status": "revoked"`; one revocation row per blacklisted `jti`
and one with no `jti` for the enclave itself; an audit entry whose `actor`
is the caller's id, whose `resource_id` is the enclave, and whose `details`
read `reason=admin_revoked`. From outside, with no
credential, any of those `jti`:

```bash
# anywhere
curl -s "$OCCAM/.well-known/revocations/$JTI" | jq
# {"jti":"…","status":"revoked","revoked":true,"revoked_at":"…","reason":"admin_revoked","result_expires_at":"…"}
```

### What the agent and your subscribers see

`GET /api/v1/revocations/stream` (a bearer token) and
`GET /v1/events/revocations` (an agent's client certificate) serve one
server-sent-event stream: `event: revocation` frames carrying
`{"enclave_id","reason","revoked_at"}`, a `: keep-alive` comment after 15 s
of silence, and a replay from `Last-Event-ID` on reconnect (up to an hour).
A bearer subscriber sees its own tenant's revocations - an administrator
token without a `tenant_id` claim is the system tenant's and hears no other
tenant's; open the stream with the tenant's own OAuth client, or read
`GET /api/v1/revocations?tenant_id=` for the cross-tenant view. An agent
sees only its own enclave's. Each replica pushes its own revocations at
once and re-reads the durable list every 10 s, so a revocation made through
another replica still arrives.

The agent shuts down on its own revocation. Observed: an agent in an
SEV-SNP guest logged `REVOCATION RECEIVED - clearing identity and shutting
down` 1.5 s after its enclave was revoked, cleared its mTLS identity,
zeroized its secrets and exited non-zero. Its restart then tries to
re-enrol under a new enclave id, which the node rule below refuses with
`OCCAM_ERR_010`. What stops a revoked enclave regardless of the stream
is the admission check on the mTLS path, within ten seconds.

The exit on a revocation heard at run time is `1`, which systemd restarts,
on purpose: a certificate revoked without its enclave - one certificate, or
every certificate of the tenant after a compromise rotation of its CA - is
recovered by enrolling again. When the enclave itself is revoked, that
restart meets `OCCAM_ERR_010`, and the agent then exits **`79`**, the
status of a definitive admission refusal, which its unit does not restart
(`RestartPreventExitStatus=79`, as for a refused enrolment credential): the
unit settles in `failed`, and its last ERROR line carries
`refusal=enclave_revoked` with the way out. A renewal refused
`OCCAM_ERR_010` stops the agent the same way. An older agent exits `1` on
`OCCAM_ERR_010` instead, and systemd enrols it again about every 5 s, each
attempt refused, for as long as the machine runs: stop its unit
(`systemctl stop occam-agent`) or the machine.

## Revoking a single certificate

Revoking the enclave is the big hammer. The case it cannot express: one
certificate you want dead on an enclave nobody wants revoked - a key copied
off a node, say. Every certificate of an enclave names the same enclave, so
only the serial tells them apart.

```bash
# The serial, from the certificate itself...
SERIAL=$(openssl x509 -in /etc/occam/agent.crt -noout -serial | cut -d= -f2)
# ...or from the listing of issued certificates (newest first, one page of at
# most 500; add &offset=500 for the next)
curl -s "$OCCAM/api/v1/pki/certs?limit=500" -H "Authorization: Bearer $TOKEN" \
  | jq '.[] | select(.enclave_id=="'"$ENCLAVE"'") | {serial_number, status, not_after, revoke_reason}'

curl -X POST "$OCCAM/api/v1/pki/certificates/$SERIAL/revoke" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"reason": "admin_revoked"}'
```

Expected: `200 {"revoked": true, "serial": "<hex>", "enclave_id": "<uuid>"}`.
The enclave stays enrolled and its other certificates keep working; the
named certificate stops being admitted on the mTLS path within ten seconds.
The serial is hexadecimal, at most 20 octets, as `openssl x509 -serial`
prints it; leading zero octets are ignored. Audited `cert.revoked` first
(`503 OCCAM_ERR_016` without it), with the serial and the reason; the actor
and reason are also on the certificate's row. SDK:
`OccamClient.revoke_certificate(serial, reason)` and `list_certificates()`.
**Deployed; this `POST` has not yet been observed on the live
deployment** - revoke a test certificate and watch the lookup below answer
`revoked` before you plan an incident response around it.

`GET /api/v1/pki/certs` (also `/api/v1/pki/certificates`) answers a **bare
array** of issued certificates - one per enrolment and per renewal, revoked
and superseded included - each with `id` (the certificate row, **not** an
enclave id), `serial_number` (what the route above takes), `enclave_id`,
`tenant_id`, `subject`, `issuer` (the issuing tenant CA's subject),
`ca_epoch` (that CA's epoch, 1 until the tenant's first CA rotation),
`not_before`, `not_after`, `issued_at`,
`fingerprint` (`null`), `type`, `status` (`active`, `expired`, `revoked`),
`revoked_at` and `revoke_reason`.

Confirm from outside, with no credential:

```bash
# anywhere
curl -s "$OCCAM/.well-known/revocations/certificates/$SERIAL" | jq
```

Read `status`, not the HTTP code. `not_listed` means "we have not revoked
it" - and is also the answer for a serial never issued; a `503` is
"unknown", never "not revoked". A `revoked` answer is cacheable for five
minutes, `not_listed` is `no-store`.

**Renewals revoke what they supersede.** Every re-issue - a renewal, or a
restarted agent re-enrolling - revokes the enclave's earlier certificates
with the reason `superseded` and
`revoked_by = enrollment-svc:superseded-at-renewal`; a failure there is
logged and does not fail the re-issue. Observed: every renewal revoked the
certificate before it, only the newest stayed live, and a superseded serial
answered `revoked` at the public lookup.

**Retention.** An `agent_certificates` row is deleted 90 days past its
expiry (or past the revocation of an already-expired certificate) by an
hourly sweep that writes one `pki.certificates_purged` audit entry per
tenant first. The revocation of a certificate still valid is never deleted.
No route deletes a certificate row on request, so the dashboard offers none.

**In the dashboard**, the PKI page
shows each certificate's state (*Active*, *Expiring soon*, *Expired*,
*Revoked* with its reason, *Superseded*) and the state of its enclave as the
Enclaves page shows it (*verified*, *stale*, *enrolled*, *revoked*, or
*deleted* when the complete enclave listing no longer names it, *unknown*
when the listing is not complete). Tick rows, or *Select those without an
active enclave* (the certificates whose enclave is revoked or deleted),
then *Revoke selected*: one request of the route above per certificate
still admitted, in order, one reason for all, each audited. *Delete their
revoked enclaves* deletes each revoked enclave of the selection through
`DELETE /api/v1/enclaves/{id}`, which removes its certificates that were not
revoked and keeps the revoked ones.

## A revoked node stays refused

Every revocation of an enclave - by the API, the dashboard, the SDK or
`DELETE /api/v1/pki/certs/{certId}` - records its **node id** (derived from
the TEE type, the measurement, the signer and the hostname) in
`node_revocations`, through a database
trigger. enrollment-svc refuses that node's enrolments with
`OCCAM_ERR_010` while the record stands, and a revoked enclave answers
`OCCAM_ERR_010` everywhere.

To return the node to service, an **administrator** reinstates it:

```bash
# your own machine
curl -X POST "$OCCAM/api/v1/enclaves/$ENCLAVE/reinstate" \
  -H "Authorization: Bearer $ADMIN_TOKEN"
```

Expected: `200 {"enclave_id", "tenant_id", "node_id",
"revocations_reinstated", "enclave_revoked": true, "audited": true}`,
audited `enclave.node_reinstated` first. SDK:
`OccamClient.reinstate_enclave(enclave_id)`. It un-revokes nothing: the
enclave, its certificates and its results stay revoked, and the node's next
enrolment is a **new** enclave, appraised afresh against the current policy -
what you want after patching. It works on an enclave since deleted. A
tenant cannot lift the refusal of a node (`403`).

The node id is only as good as its inputs: the TEE type and the measurement
are attested; the signer is too, but it is the key of whatever SEV-SNP ID
block (or the TDX MROWNER) the launcher passes, all zeros without one, and
the hostname is the agent's own claim. So a revoked machine relaunched under
another hostname, or with an ID block of any key, enrols as a new node,
which an enrolment credential with a free node slot admits. To keep an **image** out, also withdraw its
measurement (below) or, in signed mode, re-sign a policy set that no longer
covers it - the tenant's own revocation, which the operator cannot undo.

## What a revocation reaches, and what it does not

The model, as built:

- **Revoking an enclave stops that instance.** It is keyed on the node id,
  whose node name the guest chooses (`OCCAM_NODE_ID` in the agent's
  configuration). A confidential VM built by `occam-image` draws a new
  instance suffix at **every boot** (by design, so that two
  VMs of one image are two nodes), so on such a VM revoking the enclave
  stops the current boot only: its next boot is a new node, admitted if a
  credential with a free node slot still covers its measurement. A node
  with a stable name (an agent installed by the installer, the disk-bound
  node) is refused `OCCAM_ERR_010` until an administrator reinstates it, and
  its agent exits `79` (above).
- **Revoking an enrolment credential closes entry only.** A node it admitted
  keeps attesting, and renews its certificate over mTLS without the
  credential; the credential is asked again only at the next enrolment (a
  reboot, a restart of the agent). To stop the nodes it admitted as well,
  revoke it with `--revoke-enclaves` (`occam-credential revoke <id>
  --revoke-enclaves`, the dashboard's checkbox, Terraform's
  `revoke_enclaves_on_destroy`): the kill switch of a credential. It
  finds (written, not yet deployed) every enclave the
  credential admitted however long ago (each renewal of its certificate
  names the credential), and an enrolment on the credential still in flight
  when it is revoked is refused rather than recorded after the sweep.
- **A VM keeps its disks open after its agent exits.** Neither a revocation
  nor the agent's exit stops the machine: an `occam-image` VM's `/init`
  powers off only when the keys are refused at boot, and the disk-bound
  node's root powers off on `77` and `79` and after repeated exits. Whoever
  runs the VM stops it.
- **To ban an image or a measurement**, withdraw the measurement
  (`withdraw_measurement.py --revoke-stale`, gate 2) or retire the policy
  that lists it, **and** revoke every enrolment credential that lists it,
  **and** stop the VMs running it. Revoking enclaves one by one does not
  keep an image out.
- **Your share releaser sees a result's revocation, not a machine's.**
  `occam-share-releaser` and `occam-image releaser` ask the public lookup
  `GET /.well-known/revocations/{jti}` before every release, so a result
  issued before the enclave was revoked is refused (and so is a lookup that
  does not answer). A machine admitted again under a new node id has new,
  unrevoked results and gets its shares. The control plane's own release
  checks the enclave; your releaser checks the result.

## Why `revoked` is terminal

There is no transition back. A successful heartbeat does not un-revoke: the
reasons an enclave gets revoked - a firmware advisory, a suspected
compromise, a decommission - are exactly the ones you do not want reversed
by the node coming back online.

## Deleting a revoked enclave

`DELETE /api/v1/enclaves/{id}` removes an enclave **once it is revoked**:
`200 {"id", "deleted": true, "revocation_retained": true}`, audited
`enclave.deleted` first. A live one is refused with `409`. Deleted: the
enclave row, its attestation records and nonces, and its unrevoked
certificates. Kept: the revocation list, revoked certificates and the audit
trail - without that, deleting would un-revoke, and the public lookup would
answer `not_listed` for results that were revoked.

## Decommissioning a node properly

The order matters, and the uninstaller does not do the first step:

1. **Revoke the enclave** through the API (step 2).
2. **Then** uninstall the agent:

   ```bash
   # the node being decommissioned
   curl -sfL "$OCCAM/agent/uninstall.sh" | sudo bash
   ```

Uninstalling does not revoke: a node uninstalled without step 1 keeps a
valid certificate until it expires (4 h by default) and goes `stale`, not
`revoked`.

## Revoke enclaves left stale, automatically (opt-in)

> **Status: deployed and observed** (on a throwaway tenant): the setting
> turned on at 3600 s by the tenant's own client, its
> `tenant.stale_revocation_changed` entry written first; a cVM stopped, its
> enclave `stale` five minutes later, then revoked `stale_heartbeat` by the
> sweep an hour after that (22 s after it was due), the `enclave.revoked`
> entry of `enrollment-svc:stale-revocation` stored before the revocation.
> Not watched: the hold-back while no enclave of any tenant is heard, the
> `409` of a value that would revoke at once, and the reinstatement of a node
> it revoked. On an older service, `GET`/`PUT
> /api/v1/tenants/{id}/stale-revocation` answer `404`, and nothing revokes
> on its own.

An enclave that stops heartbeating goes `stale` after
`OCCAM_HEARTBEAT_STALE_AFTER_SECS` (300 s by default) and stays there until
it comes back or someone revokes it. A tenant can ask the service to revoke
such enclaves itself:

```bash
# your own machine
curl -X PUT "$OCCAM/api/v1/tenants/$TENANT/stale-revocation" \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"auto_revoke_stale_after_secs": 86400}'
```

Expected: `200 {"tenant_id", "auto_revoke_stale_after_secs": 86400,
"stale_enclaves", "min_secs": 3600, "max_secs": 31536000}`; `GET` on the
same path reads it. SDK: `OccamClient.set_stale_revocation(tenant_id,
86400)` and `get_stale_revocation(tenant_id)`; dashboard: a tenant's details
on the Tenants page, which ask for a confirmation before turning it on;
Terraform (written and tested against a stub, never run against
a control plane): `occam_tenant`'s `auto_revoke_stale_after_secs`, unset
being off, and `force_stale_revocation` for the `409` below
(`terraform-provider-occam/README.md`).

- **Off by default.** Every tenant starts at `null`, and a tenant that never
  sets it is never touched - not listed, not revoked.
  `{"auto_revoke_stale_after_secs": null}` turns it off again. The field is
  required: a body without it is refused `400`, never read as "off".
- **From one hour to 365 days**, in seconds; `400` outside, and the
  database refuses a value outside them too.
- **What it revokes:** each enclave of the tenant - an active tenant - that
  is `stale` and unheard for longer than the setting, as `stale_heartbeat`,
  through the same write as step 2: its unexpired results go on the
  revocation list, the event reaches the streams within 10 s, and **its
  node is refused at enrolment until an administrator reinstates it**
  ([above](#a-revoked-node-stays-refused)). That is the trade the tenant
  makes: a node switched off, or cut off from the control plane, for longer
  than the setting needs an administrator before it can come back - hence
  the floor of an hour.
- **When:** enrollment-svc sweeps every minute, one replica at a time.
  "Unheard" is measured on the enclave row's last change, which is when the
  liveness reaper marked it `stale`; so the revocation comes five to seven
  minutes after the setting has passed since the last heartbeat, never
  earlier. A heartbeat in between - a `stale` enclave's included - starts
  the wait again, and an enclave left `stale` by a failed attestation while
  its agent still heartbeats is never revoked by this.
- **Held back when the control plane hears nobody.** Silence is measured
  from the control plane's side, so an ingress down or a partition in front
  of it makes every agent look silent at once. The sweep therefore revokes
  nothing while no enclave of any tenant has been heard in ten minutes, says
  so in enrollment-svc's log, and looks again a minute later. The cost: a
  fleet whose every enclave is silent - a fleet of one node, say - is never
  revoked by this.
- **Audited first:** one `enclave.revoked` entry per enclave, actor type
  `system`, actor `enrollment-svc:stale-revocation`, details
  `reason=stale_heartbeat requested: stale and unheard since <instant> for
  more than the tenant's auto_revoke_stale_after_secs=<n>`. No entry, no
  revocation: the enclave is listed again at the next sweep. The setting's
  own changes are `tenant.stale_revocation_changed`
  (`auto_revoke_stale_after_secs: <old> -> <new> force=… due_now=…`, `off`
  for `null`), written before the change.
- **A value that would revoke at once** - enclaves of the tenant already
  stale for longer - is refused `409` with their count, unless
  `"force": true`, which the entry records.
- **Who:** the tenant, or an administrator for it; another tenant's id is
  `404`.
- **What it does not do:** ingest vendor TCB advisories. Nothing revokes an
  enclave because Intel or AMD published one
  ([Define an attestation policy](define-an-attestation-policy.md#handling-a-tcb-advisory)).

## If you suspect a compromise

Revocation alone is not containment. In order:

1. **Revoke the enclave**, so it gets nothing new and every unexpired result
   is published revoked.
2. **Rotate the secrets it could reach.** The blacklist stops only a Relying
   Party that consults it; assume anything the node could obtain is
   compromised.
3. **Withdraw its measurement**, so a rebuilt node of the same image cannot
   enrol. Where your tenant key is, one command removes the value from your
   policies, re-signs the policy set, withdraws it from the whitelist and
   re-signs the whitelist:

   ```bash
   # your own machine - the one holding the tenant key
   python examples/withdraw_measurement.py --cp "$OCCAM" --client-id <your client id> \
       --client-secret-file client_secret --key tenant.pem --key-password-file tenant.pass \
       --policies policies.json --measurement <96 hex> [--revoke-stale]
   ```

   It stops while an enclave not revoked still passes with the value; with
   `--revoke-stale` it first revokes the listed enclaves that stopped
   sending heartbeats. Without signed policies, the bare call is
   `DELETE /api/v1/enclaves/mrenclaves/{hex}` (with `?tenant_id=` from an
   administrator token - one that names no tenant is refused `400`); it
   answers `audited: true` like a revocation (observed). **Under gate 2,
   withdrawing a row breaks your whitelist signature**: every enrolment and
   renewal of the tenant is refused `403 OCCAM_ERR_007` until the new set is
   re-signed, which is why the dashboard's Measurements page disables
   Withdraw for such a tenant and gives the command above.
4. **Read the audit trail** for what it attested and when
   (`GET /api/v1/audit?enclave_id=…`, `GET /api/v1/enclaves/{id}/history`).
5. **Think about the tenant CA** if the node's key material may have leaked.
   A leaked **agent** key is answered by the revocations above: the node's
   certificates stop being admitted. A suspicion on the **tenant CA's** key
   is answered by rotating the CA in compromise mode -
   `POST /api/v1/pki/rotate {"mode": "compromise", "from_epoch": <the CA's epoch>}`: a new key and a new CA,
   and every certificate of the tenant revoked at once, each agent enrolling
   again with its enrolment credential. **Deployed and observed** on a
   throwaway tenant: the agent
   was told on its revocation stream 9 s after the compromise rotation and
   enrolled again with its credential 14 s after. The regional root's
   rotation is an administrator's (`POST /api/v1/pki/root/rotate`, deployed;
   a compromise rotation of the root not yet observed).

## Errors and refusals

| Answer | Meaning | What to do |
|---|---|---|
| `200 {"revoked": true, "audited": true}` | Revoked, audit entry stored | - |
| `400 OCCAM_ERR_014` on `reason` | `superseded`: the service's own reason, not a caller's | Use another reason |
| `422` (plain-text body) | A `reason` outside the closed set on `POST …/revoke` | Send one of `occam.REVOCATION_REASONS` |
| `415` / `400` (plain-text body) | No `Content-Type: application/json` (`415`), or an empty or malformed JSON body (`400`) on `POST …/revoke` | Send `{"reason": "…"}` as JSON |
| `400 OCCAM_ERR_014` on a serial | Not hexadecimal, or longer than 20 octets | Pass what `openssl x509 -noout -serial` prints |
| `404 OCCAM_ERR_005` "Enclave not found or already revoked" | Unknown id, another tenant's, or already revoked | Check the id; an enclave is revoked once |
| `404` "Certificate not found, not yours, or already revoked" | One answer for the three, by design | Check the serial in `GET /api/v1/pki/certs` |
| `404` on `DELETE /pki/certs/{certId}` | You passed the certificate row's `id`, not its `enclave_id` | Use `enclave_id` |
| `503 OCCAM_ERR_016` | The audit entry could not be stored: nothing was revoked, reinstated or deleted | Retry once audit-svc is back |
| `500 OCCAM_ERR_012` "Internal error" | The database refused | Retry |
| `403 OCCAM_ERR_004` on `/reinstate` | Not an administrator: a tenant cannot lift a node's refusal | Ask an administrator |
| `404` on `/reinstate` | No revocation of this enclave is on record | - |
| `409` on `/reinstate` | The node is already reinstated | - |
| `409` on `DELETE /api/v1/enclaves/{id}` | The enclave is not revoked | Revoke it first |
| `OCCAM_ERR_010` at enrolment or on `/v1/*` | The enclave or its node is revoked. The agent exits `79` on it at an enrolment or a renewal, and its unit does not restart it | Reinstate the node (administrator), then `systemctl restart occam-agent` (or boot the machine again): it enrols as a new enclave. Or give the machine another node id with a valid enrolment credential |

## Security notes

- **`exp` is not revocation.** A Relying Party that reads only `exp` trusts
  a revoked enclave until its results expire. Look the `jti` up, and fail
  closed on a `503`.
- **The node rule rests on what the launcher chooses.** The hostname in the
  node id is the agent's own claim, and its signer the ID block (SEV-SNP) or
  MROWNER (TDX) it is launched with; withdraw the measurement to keep an
  image out for sure.
- **A revocation is attributable.** The audit entry names the caller, and
  the database trigger records the role that wrote each row, so a
  revocation made outside the API (psql) shows as `db:postgres`.
- **Nothing revokes on its own** (below) but what the tenant asked for: the
  opt-in revocation of enclaves left stale (observed), each one
  audited under the sweep's name. A revocation is a decision someone makes
  and is accountable for.

## Go further

- [Consume an attestation result](consume-an-attestation-result.md) - the
  revocation check on the Relying Party side
- [Release a secret](release-a-secret.md) - a release refuses a revoked
  result
- [Statuses](../reference/statuses.md) - `active`, `stale`, `revoked`
- [Sign your policies](sign-your-policies.md) - the tenant's own
  withdrawal, which the operator cannot undo
- [API reference - Revocation](../reference/api-reference.md)
- [Limitations](../reference/limitations.md)

## Not yet available

- **Automatic revocation's hold-back, and revocation on a vendor advisory.**
  The tenant's opt-in revocation of enclaves left stale
  ([above](#revoke-enclaves-left-stale-automatically-opt-in)) was observed
  revoking; its hold-back while no enclave of any tenant is
  heard, the `409` of a value that would revoke at once and the
  reinstatement of a node it revoked have not been watched.
  Without the opt-in, an enclave that stops heartbeating goes `stale` after
  `OCCAM_HEARTBEAT_STALE_AFTER_SECS` (default 300 s) and stays there. Nothing ingests TCB
  advisories, and nothing will on this setting (under `strict`, an affected
  enclave fails its next attestation and goes `stale`; it is revoked only
  if its agent then stops heartbeating and the tenant opted in). Tracked in
  [known gaps](../../as-built/known-gaps.md) and
  [Define an attestation policy](define-an-attestation-policy.md#handling-a-tcb-advisory).
- **An observed per-certificate revocation.** `POST
  /api/v1/pki/certificates/{serial}/revoke` is built, tested and deployed;
  no run against the live deployment is recorded. Tracked in
  the [capability matrix](../../as-built/capability-matrix.md)
  (per-certificate revocation).
- **The caller's name read back from a live audit entry** of a revocation
  made through the API (the sweep's own `enclave.revoked` entries, actor
  `enrollment-svc:stale-revocation`, were read), and a
  revocation event arriving in the dashboard: both deployed, neither
  watched. A node that already holds a credential being refused at renewal
  after its measurement is withdrawn is built and tested, not watched on a
  deployment - revoke it explicitly. Tracked in the
  [capability matrix](../../as-built/capability-matrix.md).
