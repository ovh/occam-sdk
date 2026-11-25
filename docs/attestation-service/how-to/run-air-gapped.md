---
title: "Run air-gapped"
excerpt: "Attesting when Intel's and AMD's collateral services are unreachable"
updated: 2026-10-23
status: built
---

# Run air-gapped

**Purpose:** keep attesting where the manufacturers' collateral services
(AMD KDS, Intel PCS) cannot be reached, with a refusal that is immediate and
explicit rather than a timeout.
**Who:** the operator of the control plane (administrator token).

> **Status: observed on AMD EPYC (Turin) and Intel Xeon hardware**, with the TCP
> egress of the decision-plane guests and of the pods cut except to the
> regional OKMS: air-gap turned on through the API (both guests at once, the
> audit entry written); ten minutes of attestations from cache - an SEV-SNP
> guest, a disk-bound SEV-SNP node and an Intel TDX TD, ten passes each, no
> failure, no collateral fetched, no connection attempted; the verifier pods
> restarted and an enrolment served from the shared VCEK cache; then the
> cache emptied and an enrolment refused 0.4 s after it was asked, with the
> air-gap reason; and everything restored. One limit of that run: the
> cluster's network-policy controller put its own rule back ahead of the cut
> several times, so the pods' egress was not certainly cut for about a
> minute in all; the decision-plane guests, which verify every attestation,
> stayed cut throughout. The switch is one row in `system_settings` read by every
> verifier replica; the SEV-SNP VCEK cache is shared by all replicas and
> survives a restart. What is still missing is listed under
> [Not yet available](#not-yet-available).

## Why this is needed

Appraising evidence needs data from the manufacturer: AMD's KDS for the VCEK
and its CRL, Intel's PCS for the signed TCB information, the QE identity and
the revocation lists (a TDX quote carries its own PCK certificate chain). oCCAM fetches and caches them, and
**fails closed** on collateral it cannot obtain - so in a sovereign zone, a
defence network or a site with no egress, unreachable collateral looks
exactly like a total attestation outage.

Air-gap mode makes that refusal explicit: the fetcher returns an error
**before any network I/O**, so a cache hit verifies normally and a cache miss
fails the attestation at once rather than after a timeout.

## What air-gap mode is, exactly

One boolean, in one row, honoured by every verifier replica
(`verifier-svc/src/settings_store.rs`):

| | |
|---|---|
| Where it lives | `system_settings`, one row |
| Who reads it | every `verifier-svc` replica, on a poll |
| Poll interval | `OCCAM_AIR_GAP_POLL_SECS`, default **15 s** |
| Lease | `OCCAM_AIR_GAP_LEASE_SECS`, default **60 s** |
| On a database outage | the last known value stands for the lease, then the replica **assumes air-gap** |
| At startup | a verifier that cannot read the row **refuses to start** |
| `COLLATERAL_FETCH_DISABLED` | seeds a fresh install, and can only ever turn air-gap **on** - never off |

- **Propagation is up to one poll interval.** The replica that served the
  `POST` honours it at once; the others within 15 s by default. Fifteen
  seconds of one replica still reaching AMD KDS is a real window.
- **The lease fails in the safe direction.** A replica that cannot read the
  row keeps its last value for 60 s, then flips air-gap **on**: a database
  that cannot answer must never silently mean "the fleet is online".
  `OCCAM_AIR_GAP_LEASE_SECS=0` flips on the first failed read.
- **A restart does not revert it.** The stored row wins over the
  environment, except that `COLLATERAL_FETCH_DISABLED` can still force
  air-gap on - and writes through, so there is one value afterwards. Left
  set in the Deployment, it re-arms air-gap at every restart, loudly in the
  log.

## Before you start

- An **administrator token** (`$TOKEN`). The two `POST`s are admin-only at
  the gateway (`403 OCCAM_ERR_004` otherwise); the two `GET`s answer any
  authenticated caller. The verifier endpoints behind them require
  `OCCAM_INTERNAL_TOKEN`, like every internal route.
- A **populated cache** before you switch - step 3. A platform the cache has
  never seen cannot attest in air-gap mode.
- A **regional OKMS inside the gap**: results are signed, cache entries
  sealed and tenant data opened through it (see
  [What air-gap mode does not change](#what-air-gap-mode-does-not-change)).

## 1. See what the verifier actually calls

```bash
# your own machine
curl -s "$OCCAM/api/v1/settings/collateral-endpoints" -H "Authorization: Bearer $TOKEN" | jq
```

A **report, not a configuration**, answered by `verifier-svc` from the same
constants its fetchers use - `kdsintf.amd.com`,
`api.trustedservices.intel.com` - with `air_gap_mode`, which hosts are
`consulted` in this deployment, and why not where they are not. NVIDIA's
attestation service (`nras.attestation.nvidia.com`) and its JWKS are
listed, `consulted: true`: a composite's GPUs are verified there.

There is **no endpoint that redirects a vendor URL at a mirror** you
control: the URLs are compile-time constants, and the `collateral_endpoints`
table is read by no verifier. A mirror is a DNS or egress-proxy
interception outside this service.

## 2. Warm the cache

Attest every platform you need while fetching is still allowed: one
successful attestation per SEV-SNP platform puts its VCEK in the cache. (A
TDX quote carries its own PCK certificate chain; what TDX needs from Intel
is cached differently, below.) The VCEK cache has two layers
(`verifier-svc/src/pck_cache.rs`):

| Layer | What | Survives |
|---|---|---|
| L1 | a map in each verifier process | nothing - emptied on restart |
| L2 | the `pck_cache` table, entries sealed under `REGION_<region>_PCK_ENC` through OKMS | restarts; shared by all replicas |

Both expire entries after **7 days**. An SEV-SNP platform that attested within the
last week keeps attesting in air-gap mode, across restarts and on every
replica. There is **no supported way to warm the cache while fetching is
blocked** - no import of collateral from outside - so plan to leave the gap
at least once a week.

Intel's TCB info, QE identity and CRLs (TDX) are cached **in process memory
only** (`verifier-svc/src/intel_collateral.rs`: documents 1 h, CRLs 6 h):
while air-gapped, a verified copy is reused while current and a cached copy
of any age is still held to its `nextUpdate`; a stale or missing one yields
`tcb_status: Unknown`, which no policy but `permissive` accepts. A restart
of verifier-svc empties it.

## 3. Enable it

```bash
# your own machine
curl -X POST "$OCCAM/api/v1/settings/air-gap/enable" -H "Authorization: Bearer $TOKEN"
curl -s "$OCCAM/api/v1/settings/air-gap" -H "Authorization: Bearer $TOKEN"
```

Expected: `{"air_gap_mode": true, "message": "…"}`, the status
`verifier-svc` returned. When the gateway cannot reach `verifier-svc`, or
cannot read its answer, `GET /api/v1/settings/air-gap` answers `503
OCCAM_ERR_012`: the mode is unknown. An older gateway answered `200` with
`{"air_gap_mode": false, "message": "verifier-svc unreachable"}`, a
`false` that meant nothing was known. ● Both decision-plane guests, asked
directly, were observed reporting air-gap on at once.
The audit entry `settings.air_gap.enabled` is
written **first**, against the region's system tenant; without it the
switch is refused with `503 OCCAM_ERR_016` and nothing changes. A failed
*write* of the row also changes nothing, not even on the replica that served
it - one replica flipped while the stored setting says otherwise is the
state this design prevents.

`verifier-svc`'s own answer carries two more fields that the gateway does
not relay: `persisted` (whether it rests on a successful read of the row)
and `lease_age_secs` (which grows while the database is not answering). To
diagnose a database outage, ask `verifier-svc` directly from inside the
cluster.

## 4. Leave it

```bash
# your own machine
curl -X POST "$OCCAM/api/v1/settings/air-gap/disable" -H "Authorization: Bearer $TOKEN"
```

Audited `settings.air_gap.disabled`, first. It has no effect while
`COLLATERAL_FETCH_DISABLED` is set in a verifier's environment: that
replica re-arms air-gap at its next start.

## Errors and refusals

| Answer | Meaning | What to do |
|---|---|---|
| `403 OCCAM_ERR_004` "Admin privilege required" (the two `POST`s) | Not an administrator token | Use one |
| `503 OCCAM_ERR_016` | The audit entry could not be stored; the setting is unchanged | Retry once audit-svc is back |
| `503 OCCAM_ERR_012` "verifier-svc unreachable" (the two `POST`s) | The gateway could not reach the verifier | Check `verifier-svc`; nothing changed |
| `503 OCCAM_ERR_012` (`GET`; an older gateway, `200 {"air_gap_mode": false, "message": "verifier-svc unreachable"}`) | The gateway could not reach the verifier, or could not read its answer: the mode is unknown | Check `verifier-svc`, then read the state again |
| `502 OCCAM_ERR_012` "Invalid response from verifier-svc" | The verifier answered something unreadable | Check its logs; read the state again |
| The verifier's own `503` (relayed) | The row could not be written; nothing changed, on any replica | Check the database, retry |
| An SEV-SNP attestation refused on missing collateral | A VCEK cache miss in air-gap mode: the platform was not attested in the last 7 days | Leave the gap, attest the platform, come back |
| `tcb_status: Unknown`, refused by `standard`/`strict` (TDX) | Intel's TCB info or QE identity is not cached or past its `nextUpdate` | Leave the gap long enough to refresh it |

## What air-gap mode does not change

- **The appraisal itself.** Same signature checks, same policy evaluation,
  same fail-closed behaviour. It changes whether collateral may be fetched,
  not what is verified.
- **Result signing.** In `okms` mode the result key is in OKMS; in `tee`
  mode it is born in the decision-plane guest, which still needs OKMS for
  everything else. If the gap cuts OKMS off, the service cannot sign
  results, seal cache entries or open tenant data at all.
- **The Relying Party contract.** Results validate the same way, against
  the same keys.
- **Intel TDX.** TDX attestations complete against the deployed control
  plane with fetching allowed (the TD measurement over MRTD and RTMR0-2). No
  Intel PCS subscription key is needed. Air-gap mode blocks the Intel fetches like any other.
- **GPUs.** verifier-svc refuses a GPU report on its own. A composite
  attestation's GPUs are verified by NVIDIA's NRAS (observed online, eight
  B300), which air-gap mode never calls: a composite
  attestation carrying GPU evidence is answered `503 OCCAM_ERR_012`, nothing
  recorded, under route A. The service's own RIM and OCSP route (route B,
  `OCCAM_GPU_ROUTE=local`, observed online verifying eight B300) serves from
  its cache in air-gap mode; that air-gap behaviour is not observed. NRAS
  cut while air-gap mode is off was observed: the attestation answered
  `503 OCCAM_ERR_012`, nothing recorded, the agent backing off and passing
  again once NRAS was back.
  One without GPU evidence asks NRAS nothing: a CPU-only result, which
  never releases a secret that requires GPU
  evidence, a GPU image's weights key among them.

## Security notes

- **You cut yourself off from the notifications that make collateral
  matter.** Somebody has to watch Intel's and AMD's advisory feeds out of
  band, or a `strict` policy quietly enforces a stale floor.
- **Certificate revocation lists are fail-open when they cannot be
  fetched** - AMD's CRL of revoked ASKs (KDS rate-limits hard) and Intel's
  PCK and CA CRLs alike - so in air-gap mode a revoked ASK or PCK certificate is not
  detected once the cached list is gone.
- **The safe direction is "on".** Every ambiguity - a database that does
  not answer, the environment variable left set - turns air-gap on, never
  off. Plan for attestations failing, not for collateral silently fetched.

## Go further

- [Concepts - TCB policy](../concepts.md#tcb-policy) - why fail-closed
- [TEE support matrix](../reference/tee-support-matrix.md) - what
  collateral each TEE needs
- [Statuses](../reference/statuses.md) - `NotPublished` and `Unknown`
- [High availability](../reference/high-availability.md) - the rest of the
  per-replica state
- [Limitations](../reference/limitations.md)

## Not yet available

- **A run cut off from everything but OKMS for longer than a test.** The
  observed run lasted about twelve minutes air-gapped; the lease (a
  database that does not answer) and the 7-day expiry of the VCEK cache
  are tested, not observed. Tracked in the
  [capability matrix](../../as-built/capability-matrix.md) (air-gap mode).
- **Importing collateral into the gap.** There is no way to load a VCEK or
  Intel's TCB documents from outside; the cache is warmed
  only by attesting with fetching allowed.
- **A configurable mirror.** Vendor URLs are compile-time constants; the
  `collateral_endpoints` table is read by nothing.
- **A durable Intel collateral cache.** Intel's TCB info, QE identity and
  CRLs live in each verifier's memory and are lost at a restart; only the
  SEV-SNP VCEK cache is shared and persisted, so no TDX attestation survives
  a verifier restart inside the gap.
