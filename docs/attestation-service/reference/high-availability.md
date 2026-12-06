---
title: "oCCAM - High availability"
excerpt: "Designing for a service on your workload's critical path: what an outage stops, what runs as several instances, and what is still single"
updated: 2026-10-11
status: built
---

# High availability

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** Everything this page describes runs today: the attested
> decision plane as several SEV-SNP guests of one measurement behind one
> Service (observed on AMD EPYC hardware), the single-node control plane around it
> (section 4 says what is single), and the availability probe. A
> multi-replica control plane and an
> availability figure do not exist yet; they are listed under
> [Not yet available](#not-yet-available).

This page tells you how to design a workload that depends on oCCAM: which
outage stops what, how your lifetimes set the blast radius, what redundancy
exists today and how an operator runs it. Read it before you gate a start or
a secret release on an Attestation Result.

## Before you start

- Know which of your paths are gated on attestation: a workload start
  ([Consume an attestation result](../how-to/consume-an-attestation-result.md)),
  a secret ([Release a secret](../how-to/release-a-secret.md)), a disk
  ([Bind a node's disk](../how-to/bind-a-node-disk.md),
  [Build a cVM (Confidential VM) image](../how-to/build-a-confidential-vm-image.md)).
- Know which signer your results come from (`result_signer` in
  `GET /.well-known/attestation-service`). Several instances exist only in
  `tee` mode.
- The operator commands in section 3 run on the **SNP host** or the
  **control-plane server**, as each block says. A customer never runs them.

## 1. The dependency you are creating

If you gate a workload's startup on attestation, which is the point of
attestation, then oCCAM is on that workload's critical path. If you gate a
**secret release** on it, oCCAM is on the path of everything that needs the
secret.

This is not unique to oCCAM. IONOS documents the same property plainly for
its customer-operated equivalent: *"Every VM start requires a network
connection to the attestation service. If unreachable, the VM cannot
retrieve disk keys."* What differs is who operates the service. oCCAM's
disk-bound node and every cVM have the same property: every
boot needs the control plane, and in split-key mode the customer's share
releaser as well. Neither has an offline mode.

Decide deliberately, and write the decision down:

| Choice | Consequence |
|---|---|
| **Fail closed**: no attestation, no start | The strongest guarantee. An oCCAM outage is a workload outage |
| **Fail open**: start anyway, attest later | Availability is preserved. **You have removed the guarantee**, and an attacker who can cause an outage can bypass attestation |
| **Grace window**: start on a recent valid result, refuse beyond it | The usual answer. The window is your exposure, so size it explicitly |

Most designs should take the third. The one thing not to do is take the
second by accident, which is what happens when nobody chooses.

## 2. What an outage stops, and what it does not

An oCCAM outage does not affect a **running** workload. Its result stays
valid until it expires, and so does its certificate. What stops is anything
that needs something *new*: a fresh attestation, a node enrolling or
renewing, a secret released again, a disk-bound node or image VM booting.

So your lifetimes set the blast radius of an outage. Longer lifetimes mean
more tolerance of an outage and a longer revocation window. One knob
controls both:

| Lifetime | Default | Range | Set by | Code |
|---|---|---|---|---|
| Agent certificate | 14400 s (4 h) | floored at 3600 s | the governing policy's `cert_ttl_secs`: for a signing tenant from the first enrolment (the signed policy the measurement selects), otherwise the attached policy's from the first renewal on | `occam_shared::cert_lifetime` (`DEFAULT_TTL_SECS`, `RENEWAL_WINDOW_SECS` = 30 min) |
| Attestation Result | 3600 s when the policy's row cannot be read | 60 to 86400 s; the policy API answers `400` outside it, and an older stored value is clamped at issuance | the deciding policy's `attestation_ttl_secs` | `result_ttl_secs` in `api-gw/src/rest/attest.rs` |

The agent renews its certificate in place in the last 30 minutes, and the
renewal revokes the certificate it supersedes (observed on running nodes:
one new certificate each, no re-enrolment).
Each certificate can also be revoked on its own
([Revoke an enclave](../how-to/revoke-an-enclave.md)).

> **The verifier needs the database at startup.** A `verifier-svc` replica
> that cannot read the stored air-gap setting **refuses to start**, on
> purpose: a verifier that cannot learn whether the fleet is air-gapped must
> not serve. Once running, it holds the value on a lease and assumes air-gap
> when the lease expires. So a database outage pushes a running fleet towards
> refusing attestations, not towards fetching collateral it should not, and it
> stops a rollout from completing. Both are the safe direction. Know them
> before you plan a maintenance window. See
> [Run air-gapped](../how-to/run-air-gapped.md).

## 3. The decision plane as several guests

With `result_signer = tee`, `api-gw`, `verifier-svc` and `policy-engine` run
inside measured SEV-SNP guests. Several guests serve at once behind the one
`occam-api-gw` Service, all booted from **one archive** and so of **one
measurement**, each with its own result key.

### How an operator runs it

1. **Build the archive once** (SNP host, from `/opt/occam`; the kernel and
   its modules come from the Ubuntu packages pinned in
   `dp-kernel.pin.json`):

   ```bash
   # SNP host
   sudo ./build-decision-plane-initrd.sh --trusted-proxies 192.168.100.1/32 --dns <resolver>
   ```

   The archive measures the guests' network and gateway (`--guest-net`,
   default `192.168.100.0/24`), not any guest's address: `--guest-cidr` is
   refused with the reason.
2. **Admit the guests' addresses to PostgreSQL** (control-plane server):

   ```bash
   # control-plane server
   ./06-deploy.sh --deploy --decision-plane-guests 192.168.100.3/32,192.168.100.4/32
   ```

   The list is kept in `.env` as
   `OCCAM_DECISION_PLANE_GUEST_CIDR` and rendered as
   `decisionPlane.guestCidr`.
3. **Launch each instance** (SNP host). Instance *N* takes the address
   `192.168.100.(3+N)` from its credentials disk:

   ```bash
   # SNP host
   sudo ./decision-plane-guest.sh --creds-from-cluster
   sudo ./decision-plane-guest.sh --instance 1 --creds-from-cluster
   ```

   Each launch recomputes the measurement with `sev-snp-measure` and checks
   the guest's signer evidence with the Python SDK against it, as a Relying
   Party would. `DP_MAX_GUESTS` (default 2) refuses a third live guest; raise
   it on a host with enough SNP ASIDs and memory.
4. **Route the Service to the guests** (SNP host):

   ```bash
   # SNP host
   sudo ./decision-plane-route.sh --to-guest
   sudo ./decision-plane-route.sh --status
   ```

   `--to-guest` removes the Service's selector and writes the EndpointSlice
   `occam-api-gw-guests` with every verified guest that answers, and records
   them in `.env` as `OCCAM_DECISION_PLANE_GUEST_ENDPOINTS`, so a
   deploy keeps the routing. `--status` prints the Service's selector, its
   endpoints, that `.env` line and the `result_signer` the public discovery
   document reports. Right after `--to-guest` the discovery document can say
   `okms` for a few seconds while the ingress picks up the endpoints; run
   `--status` again before concluding. `--to-pods` goes back.
   Before it routes, `--to-guest` waits until every running guest has been up
   for the ingress's idle-connection timeout (60 s, set explicitly for Traefik) and 5 s, the pods
   serving meanwhile: the ingress may still hold a connection to the guest that
   had an address before, which the relaunched guest answers by closing it, and
   the ingress does not retry a `POST`, which would otherwise fail with a
   `502`.

`sudo ./occam-snp.sh dp rebuild` runs steps 1, 3
and 4 in one command, with guards against a stale archive.

### What the guests do between themselves

- Each guest's `api-gw` writes its evidence document (report, JWK, VCEK and
  chain) into `decision_plane_signers` at start-up, retries every 10 s until
  the write succeeds, then rewrites it every 60 s.
- The JWKS lists the answering guest's key first, then every guest seen in
  the last 600 s (`SIGNER_LIVENESS_SECS`).
  `GET /.well-known/signer-evidence?kid=<kid>` serves any live guest's
  evidence, whichever guest takes the request, and `404` for any other kid.
- A secret release verifies the result under the key its `kid` names, so it
  works whichever guest signed the result. A guest admits another guest's
  key only after `verifier-svc` has verified that guest's SEV-SNP report to
  the AMD root, the report's measurement equals its own, and its
  `REPORT_DATA` commits to the key (`occam_shared::result_signer_binding`).
  A row in the database alone admits nothing.

**Observed on AMD EPYC (Turin) hardware.** Two guests ran one measurement
on RELEASE firmware, with disk-bound nodes booting through them: both keys
in the JWKS, `?kid=` `200` for each and `404` for an unknown kid, and the
routing held across a redeploy.

### What several guests do not give you

| Behaviour | Consequence | What to do |
|---|---|---|
| A dead guest stays in the EndpointSlice until `--to-guest` runs again. A guard that removes it, puts back a guest it removed that answers again, and routes to the pods when none is left is written and not deployed (never run on a host) | Requests routed to it fail. With the guard, and no guest left, results are signed by the OKMS key (`result_signer` `okms`) until the operator relaunches the guests | Run `decision-plane-route.sh --status`, then `--to-guest` |
| A guest silent for 600 s drops out of the JWKS | Results it signed no longer match any evidence and fail closed, even before they expire | Size result lifetimes knowing a guest can disappear |
| A restart gives that guest a new key | A Relying Party that pinned the key must fetch the evidence again | Pin the **measurement**, and fetch evidence by `?kid=` |
| A rebuild of the archive is a new measurement | Every Relying Party re-pins | Re-publish the measurement after each `dp rebuild` |

## 4. What is single today

| Component | Instances | If it is lost |
|---|---|---|
| api-gw (pods, `okms` mode) | 1 | No enrolment, attestation, release or administration through the pods |
| Decision-plane guests (`tee` mode) | up to `DP_MAX_GUESTS` (2) | The surviving guest serves once the dead one is taken out of the EndpointSlice |
| enrollment-svc | 1 | No enrolment and no renewal: running agents keep their certificates until they expire |
| audit-svc | 1 | Every audited action - administration, enrolment, attestation results, releases - answers `503` `OCCAM_ERR_016` and does nothing |
| verifier-svc, policy-engine (pods) | 1 each | No attestation through the pods; each guest carries its own copy |
| PostgreSQL (CloudNativePG `occam-db`) | 1, on `local-path` storage | Everything stops; a running verifier drifts towards refusing (air-gap assumed) |
| Keycloak | 1 | Bearer calls answer `503` with `Retry-After` once no signing key is cached; agents and public routes are not affected |
| The ingress (Traefik) | 1 | Nothing is reachable from outside |
| OKMS | the regional OVHcloud service | No signature (in `okms` mode), no seal or unseal, no new certificate |
| Your share releaser (split mode) | yours | No split secret, no split-key disk opens |

`06-deploy.sh` sets `database.instances=1`, `pdb.enabled=false` and one
replica for each of the five services, whatever the regional values file
says, and imports images into the node's own container store, which rules
out a second node.

**Regions are independent.** No shared database, control plane or
dependency between regions - and so **a revocation in one region does not
reach another**. A Relying Party that accepts results from several regions
checks each region's revocation endpoint.

## 5. Measuring availability

**An availability of 99.5 % is announced and has not been measured.** A
probe runs every minute on the control-plane server
(`occam-availability-probe.{service,timer}`, running
`/usr/local/lib/occam/availability-probe.py`). No figure exists until it
has about a month of lines.

```bash
# any machine with Python 3.12 and network access
python availability-probe.py probe --domain <domain> --out probe.jsonl
python availability-probe.py report --in probe.jsonl --by day
```

Each probe fetches `/.well-known/attestation-service`,
`/.well-known/jwks.json` and `/.well-known/signer-evidence`, and a minute
counts as up only if all three pass. `report` groups by `day`, `week` or
`month` (`--target` defaults to 99.5 %), once with unobserved minutes left
out and once with them counted as down. At 99.5 % the budget is 7 min 12 s a
day, 50 min 24 s a week and 3 h 36 min in 30 days. The probe does not test
the agent's mTLS routes or the dashboard, so it is not availability as an
agent sees it.

## 6. Designing around it

- **Assume a single point of failure.** Give your Relying Parties a grace
  window, and decide explicitly what happens when it closes.
- **Set lifetimes deliberately.** They are both your outage tolerance and
  your revocation window. `GET /.well-known/revocations/{jti}` is public,
  unauthenticated and CORS-enabled, so a Relying Party that calls it can
  afford a longer result lifetime than one that does not.
- **Build on the durable paths.** Per-replica memory holds the rate limiter,
  the co-attestation nonce store, the collateral L1 cache and the revocation
  broadcast. What is durable: the attestation nonce (spent by one
  conditional `UPDATE`), the VCEK L2 cache (`pck_cache`), and revocations
  (`GET /api/v1/revocations` and the public lookups, which read
  `revocation_list`). The revocation streams re-read that table every 10 s,
  so another instance's revocation arrives within 10 s.
- **Monitor from outside the cluster.** `/readyz` checks the database only
  (in all five services), no probe checks OKMS or Keycloak, and `/readyz` is
  not routed from outside. Probe the public routes, as
  `occam-availability-probe.timer` does, and alert on real request outcomes.
- **Run your share releaser as a service you keep up.** In split mode it is
  on the path of every release and every boot (`occam-image releaser OUT
  --print-systemd-unit` prints a unit for an image).

## Errors and refusals an outage produces

| What you see | Meaning | What to do |
|---|---|---|
| `503` `OCCAM_ERR_016` on an administrative call, an enrolment, an attestation or a release | audit-svc cannot store the action's audit entry, so the action is not performed | Retry later; nothing was done, so retrying is safe |
| `503` with `Retry-After` on a bearer call | Keycloak is unreachable and api-gw holds no cached signing key | Wait the `Retry-After` delay, then retry |
| `503` `OCCAM_ERR_012` | A KMS call failed - and, today, also some database failures, or a policy engine that could not decide an attestation (nothing recorded) | Retry with backoff and a cap: a database fault answers the same code |
| `403` at secret release for a result signed by a guest that stopped | The guest left the JWKS 600 s after its last evidence write, so its key is no longer admitted | Attest again; the new result is signed by a live guest |
| A deployment's verifier does not start | It cannot read the stored air-gap setting from PostgreSQL, and refuses to serve rather than guess | Restore the database; see [Run air-gapped](../how-to/run-air-gapped.md) |
| `decision-plane-guest.sh` stops with `… decision-plane guests already run, and DP_MAX_GUESTS=2` | The ASID budget of the host is taken | Stop a guest, or raise `DP_MAX_GUESTS` on a host with more SNP ASIDs |

## Security notes

- **Do not fail open by accident.** Starting without attestation during an
  outage removes the guarantee, and an attacker who can cause the outage then
  bypasses attestation. If you choose a grace window, write its length down.
- **Being listed is not being trusted.** Several guests mean several keys in
  the JWKS; a Relying Party accepts a key only after checking its own
  evidence against its own measurement list
  ([Verify the decision plane](../how-to/verify-the-decision-plane.md)).
- **Revocation does not cross regions.** An enclave revoked in `eu-west-gra`
  is still accepted by a Relying Party that only consults another region.

## Not yet available

- **A multi-replica control plane.** The chart has replicas, disruption
  budgets, topology spread and a three-instance database; `06-deploy.sh`
  overrides all of them with a single-node profile. Tracked in
  [Known gaps 06](../../as-built/known-gaps.md#06---make-it-operable).
- **A second node.** Images are imported into the node's container store
  (`docker save | k3s ctr images import`); there is no registry. Known gaps 06.
- **Replicated database storage.** CloudNativePG runs on `local-path`
  volumes; a lost node is not recoverable. Known gaps 06.
- **Autoscaling.** The chart has no HorizontalPodAutoscaler. Known gaps 06.
- **Readiness that covers OKMS and Keycloak.** Known gaps 06.
- **Automatic removal of a dead decision-plane guest from routing.** Only
  `decision-plane-route.sh --to-guest` rewrites the EndpointSlice.
- **More than two decision-plane guests**, set by `DP_MAX_GUESTS`; a third
  guest is untried rather than impossible.
- **Cross-region revocation, replication or federation.** Regions are
  independent by design; nothing links them.
- **An availability figure.** The probe needs about a month of lines.

## Go further

- [Consume an attestation result](../how-to/consume-an-attestation-result.md):
  the failure-mode table, which is the Relying Party half of this page
- [The attested decision plane](attested-decision-plane.md): the guests, their
  keys and their measurements
- [Run air-gapped](../how-to/run-air-gapped.md)
- [Limitations](limitations.md): everything else the service does not do
- [Known gaps 06](../../as-built/known-gaps.md#06---make-it-operable)
