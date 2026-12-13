---
title: "Attestation Service - the attested decision plane"
excerpt: "Putting the code that decides, and the key that signs, where the operator cannot reach them - and every input that still comes from outside"
updated: 2026-11-30
status: built
---

# The attested decision plane

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

The decision plane is the code that decides an attestation and the key that
signs the result. This page describes how oCCAM runs both inside measured
SEV-SNP guests, what a Relying Party checks, and every input the guests still
take from outside.

**What is observed**, on AMD EPYC 9135 (Turin) hardware hosting the control
plane and the guests:

- the guests boot by measured direct boot on RELEASE firmware, and
  `sev-snp-measure` recomputes their launch measurement from the artefacts;
- the Python SDK accepts each guest's key against its evidence; results
  signed in a guest verify against that key alone, and a pod-signed result is
  refused by the same check;
- tenant-signed policies decide, and a row tampered in PostgreSQL is refused;
- two guests serve at once, booted from one archive, so **one** measurement
  for both, and disk-bound nodes boot and release their keys through them,
  after every rebuild of the archive;
- the guests believe agent identity headers only from a peer presenting the
  ingress's client certificate (CN `occam-ingress-proxy`): headers forged
  from the host were refused `503`.

## Before you start

- **Relying Party:** you need `occam-sdk` 1.1.0 (or your own SEV-SNP
  verifier) and your own list of decision-plane measurements you trust. The
  procedure is [Verify the decision plane](../how-to/verify-the-decision-plane.md).
- **Operator:** an SNP host with a measured AmdSev OVMF
  (`build-amdsev-ovmf.sh`); the commands are in [High availability, section 3](high-availability.md#3-the-decision-plane-as-several-guests).
- Results are signed in a guest only when the deployment routes the
  `occam-api-gw` Service to the guests: check `result_signer` in
  `GET /.well-known/attestation-service`, then prove it with the evidence.

## Why the verifier is the wrong thing to move

[Trusting the verifier](trusting-the-verifier.md) names the remaining
trust: an operator "could make it sign a result for a quote it never
verified". The obvious answer, running `verifier-svc` in a TEE, does not
touch it, because **`verifier-svc` does not sign anything**. `api-gw` does,
through OKMS, with `REGION_<region>_JWT_SIGN` (`KeyRef::jwt_signing`).
Whoever holds `api-gw`'s OKMS credentials can sign a result for any quote,
whether the verifier is attested or not.

So what has to move is the pair that actually decides: the code that
appraises the evidence and applies the policy, **and** a key that only that
code can use. That means three services in one measured guest, `api-gw`,
`verifier-svc` and `policy-engine`, and a signing key generated inside it.

```text
 Relying Party / agent
        |  HTTPS (and agent mTLS, terminated here)
        v
 Traefik --------> Service occam-api-gw (no selector)
                        |
                        |   the ingress presents its own client certificate,
                        |   CN occam-ingress-proxy: a guest believes agent
                        |   headers from no other peer
                        v
            EndpointSlice occam-api-gw-guests   (written by decision-plane-route.sh --to-guest,
                        |                         kept by 06-deploy.sh via decisionPlane.guestEndpoints)
          +-------------+--------------+
          v                            v
 +-- guest 0, 192.168.100.3 ----+  +-- guest 1, 192.168.100.4 ----+   SNP host bridge
 | api-gw :8446   result key K0 |  | api-gw :8446   result key K1 |   192.168.100.0/24
 | verifier-svc   loopback only |  | verifier-svc   loopback only |
 | policy-engine  loopback only |  | policy-engine  loopback only |
 | measurement M (one archive)  |  | measurement M (one archive)  |
 | address from its creds disk  |  | address from its creds disk  |
 +------+---------------+-------+  +-------+---------------+------+
        |  K1 admitted by guest 0 only on guest 1's report: AMD chain, |
        |  measurement M, REPORT_DATA bound to K1 (and K0 likewise)    |
        |               |                  |               |
        v               v                  v               v
   PostgreSQL: decision_plane_signers      OKMS: tenant keys (_ENC ...),
   (each guest's evidence, every 60 s),    never the result keys
   policies, whitelists, nonces
```

## What a Relying Party checks

```text
GET /.well-known/signer-evidence[?kid=<kid>]
  report      raw SEV-SNP report, as the Secure Processor returned it
  jwk         the P-256 key that signs results
  vcek        the VCEK that signed the report      ┐ AMD's, so carrying
  cert_chain  ASK then ARK                          ┘ them costs nothing

1. ARK (pinned by public key) → ASK → VCEK → report signature
2. report.POLICY has neither DEBUG nor MIGRATE_MA
3. report.MEASUREMENT ∈ the builds you trust
4. report.REPORT_DATA == SHA-512("occam/result-signer/v1\0" ‖ 0x04 ‖ X ‖ Y)
5. jwk.kid == RFC 7638 thumbprint of jwk (== the kid you asked for)
6. then: verify results against that key, and that key only
```

Step 2 matters. A guest launched with `DEBUG` lets the host read its memory,
and a migration agent can export it. Either way the key can be extracted, and
a report that says so is honestly describing a guest whose key proves
nothing.

Step 6 is the easiest to get wrong. In `tee` mode the JWKS lists the guests'
keys and **deliberately omits** the OKMS key. A Relying Party that also
trusted keys from anywhere else would let the OKMS key sign beside them, and
steps 1 to 5 would mean nothing. Being listed in the JWKS is not an
endorsement: check every key you accept against its own evidence.

`occam.signer_evidence.verify_signer_evidence` in the Python SDK performs
all six steps without any of the service's code. `fetch_signer_evidence(issuer, kid)`
sends `?kid=`, and `expected_kid=` refuses evidence under a different
thumbprint, which catches a server that ignores the parameter.
`occam-verify` does none of these checks.

## Phase 1 - the key and its evidence

| Piece | Where |
|---|---|
| The binding, in one implementation | `occam_shared::result_signer_binding` |
| configfs-tsm, shared by the agent and the decision plane | `occam_shared::tsm_report` |
| `OCCAM_RESULT_SIGNER=okms\|tee`, with no fallback between them: any other value stops api-gw, and so does `tee` without a report | `api-gw/src/result_signer.rs` |
| The JWKS lists result keys only | `api-gw/src/jwks.rs` |
| `/.well-known/signer-evidence`, 404 in `okms` mode | `api-gw/src/rest/well_known.rs` |
| Collateral for the guest's own report, verified first | `verifier-svc`: `POST /collateral/snp` |
| The Relying Party check, independent of the service | `occam/signer_evidence.py` |

In both modes, the discovery document (`/.well-known/attestation-service`)
publishes `result_signer`, `signer_evidence_uri` and
`signer_evidence_by_kid_uri`. Its `caveats` follow the running mode:
`verifier_in_tee` is `true` in `tee` mode, and `verifier_in_tee_proof` says
the value is a claim and the evidence is the proof. It remains the operator's
statement.

`REGION_<region>_JWT_SIGN` signs results in `okms` mode. An older service
also accepted it as an ES256 machine credential; that branch is gone, so a
result is never an API credential.

## Phase 2 - the guest

| Piece | Where |
|---|---|
| The initramfs, which is the whole root filesystem | `build-decision-plane-initrd.sh` - takes the guest kernel and its modules from the Ubuntu packages pinned in `dp-kernel.pin.json` (each `.deb` held to its SHA-256 and size, the kernel image to its own SHA-256, `dp-kernel.py`), never from a network peer, or `--kernel` and `--modules` given by hand |
| Its `/init`: modules, network, credentials, the three services, no restart | `decision-plane-init.sh` |
| Measured firmware, RELEASE by default (`--debug` for DEBUG) | `build-amdsev-ovmf.sh` |
| Launch, then check the guest the way a Relying Party would | `decision-plane-guest.sh [--instance N] --creds-from-cluster` |
| Route the `occam-api-gw` Service to the guests, and back | `decision-plane-route.sh --to-guest \| --to-pods \| --status \| --verify-latest` |

**There is no root filesystem.** An unmeasured root filesystem could carry
an SSH key, a systemd unit or a replaced libc, and any of them could read the
signing key out of memory. So the measured initramfs is the root: a static
busybox, the three binaries and the libraries they link, the kernel modules
the guest needs, and no sshd, no getty and no login.

**Measured**, because each of these decides a verdict or where a call goes:

- `OCCAM_RESULT_SIGNER=tee`;
- `VERIFIER_SVC_URL` and `POLICY_ENGINE_URL` under their usual service names,
  which a measured `/etc/hosts` resolves to `127.0.0.1`, so nothing outside
  the guest can answer them;
- a measured `nsswitch.conf` with `hosts: files dns`, because without one
  glibc asks DNS first, and DNS is the operator's;
- the issuer, the audience, the trusted proxies, the region (read from
  `.env`, never defaulted), the SNP TCB floor, the single-socket
  rule and the guests' network and gateway (`--guest-net`, default
  `192.168.100.0/24`). The guest's own address is not measured: it is
  injected, below, and checked against the measured network, which is what
  lets every instance share one measurement.

`verifier-svc` and `policy-engine` listen on loopback only.

**Injected**, because the archive is published and these are the operator's
own credentials to the operator's own infrastructure: the database password,
the OKMS client certificate, the internal token and the TLS leaves. The goal
is not to keep them from the operator. The goal is to stop them changing a
verdict. They arrive on an unmeasured credentials disk. `/init` exports from
it only the names on a list that is itself measured, and **refuses to boot**
on any other name. A disk that sets `VERIFIER_SVC_URL` stops the guest
instead of redirecting it. The disk may add `/etc/hosts` entries only for
the services that stay in Kubernetes, never a loopback address. The loader
matches names literally, not as patterns. It also refuses a hosts file holding any byte other than printable ASCII, a space, a
tab or a newline (glibc splits `/etc/hosts` on a vertical tab, a form feed
and a carriage return too, which the loader did not: a name hidden behind
one was never compared), an address that is not a dotted IPv4 one, an
address with no name, a name that is not `[a-z0-9.-]+`, and any name the
measured `/etc/hosts` already carries, whatever the list says; what it
appends is written again from the checked words. And `/init` starts api-gw
only once `verifier-svc` and the policy engine listen on their loopback
ports, stopping the guest if either does not within 120 s or stops
listening later. The disk also carries the
instance's `address`, written by `decision-plane-guest.sh --instance N` as
`192.168.100.(3+N)/<prefix>`; `/init` refuses one outside the measured
network, with another prefix, or equal to the network, broadcast or gateway
address. A host that writes another address gets
a guest that is unreachable or collides on the bridge - availability, which
the operator holds anyway - not a different measurement.

The guest reaches PostgreSQL only when the chart's `decisionPlane.guestCidr`
admits its address (`networkpolicy-decision-plane.yaml`), rendered from
`06-deploy.sh --decision-plane-guests <list>`, a comma-separated list of
/32 addresses kept in `.env` as `OCCAM_DECISION_PLANE_GUEST_CIDR`.

`decision-plane-guest.sh` then does, on the SNP host, what no test can. It
fetches `/.well-known/signer-evidence` from the running guest, recomputes
the launch measurement from the artefacts with `sev-snp-measure` (not this
product's code), and runs the Python SDK's check against **that** value.
Reading the trusted measurement off the report instead would accept whatever
had booted.

**Routing.** `decision-plane-route.sh --to-guest` keeps the `occam-api-gw`
Service's name, ClusterIP and port, removes its selector, and writes the
EndpointSlice `occam-api-gw-guests` itself. That slice lists every guest
that `decision-plane-guest.sh` verified and that answers `/healthz`, at
`192.168.100.(3+N):8446`. It deletes the slices the Kubernetes controllers
would otherwise keep pointing at the pod. The script records the guests in
`OCCAM_DECISION_PLANE_GUEST_ENDPOINTS` in `.env`, and
`06-deploy.sh` renders them as `decisionPlane.guestEndpoints`, so a
deploy keeps the routing. `--to-pods` restores the selector. The api-gw pods
keep running throughout, so going back costs one command and no deploy.
Before it routes, `--to-guest` waits until every running guest has been up
for the ingress's idle-connection timeout (60 s, set explicitly for Traefik) and 5 s, the pods
serving meanwhile: the ingress may still hold a connection to the guest that
had an address before, which the relaunched guest answers by closing it, and
the ingress does not retry a `POST`, which would otherwise fail with a
`502`.

Observed on AMD EPYC (Turin) hardware:

| | |
|---|---|
| firmware | RELEASE `OVMF.fd` from `build-amdsev-ovmf.sh`, sha256 `1eb00a4e…034d7a`, edk2 `6abc1c06`, `publishable: yes (RELEASE)` |
| guests | instances 0 (`192.168.100.3`) and 1 (`192.168.100.4`) booted from one archive, one measurement, each with its own key; discovery `result_signer = tee` |
| Relying Party check | Turin ARK, report v5, no DEBUG or MIGRATE_MA, binding and `kid`; `decision-plane-guest.sh` recomputes the measurement with `sev-snp-measure` at each launch |
| keys created outside the naming convention | none |

Every rebuild of the archive is a new measurement, to be re-published and
re-pinned by every Relying Party. Two ways to check it without the
operator's word are in service: the operator's launch bundle, the bytes each
measurement is the digest of, published once under Object Lock by every
deploy and recomputed with `occam-dp-bundle` (observed from a machine
outside the service,
[Verify the decision plane](../how-to/verify-the-decision-plane.md#2-decide-which-measurements-you-trust));
and the release log, signed release statements a releaser accepts in place
of a pinned value (`--release-key` with `--release-log`): the release key
exists and the log holds signed statements, published in the regional
bucket. No releaser has yet been
observed requiring the log.

## Phase 3 - the inputs that still come from outside

A measured guest decides correctly on what it is given. Much of what it is
given is written by the operator:

| Input | Where it comes from | Closed by |
|---|---|---|
| The quote | the agent | the AMD signature |
| Manufacturer collateral | AMD KDS | AMD's signatures |
| The MRENCLAVE whitelist, at **enrolment** | PostgreSQL | the tenant's signature (gate 2), when `require_signed_whitelist` is on |
| The policy's **content** | PostgreSQL | **A**, for a tenant with a registered key: the tenant signs the set, and a changed row is refused |
| Which policy governs an enclave | PostgreSQL (`enclaves.policy_id`) | **A**, for a tenant with a registered key: the quote's measurement selects the policy, and an enclave no policy covers is refused. For a tenant without a key, `policy_id` still decides, and `NULL` means **no policy applies**: the attestation is refused |
| The tenant's public key | PostgreSQL (`whitelist_keys`, `tenants.whitelist_pubkey`) | the INSERT-only key chain, each later link signed by the key before it; a column that differs from the chain's end is refused. The **first** link is unsigned, so a key registered for a tenant that has none is visible only to a Relying Party pinning `signer` |
| Which tenant an enclave belongs to | PostgreSQL | nothing yet |
| Which enclave is calling | the client-certificate headers the ingress (Traefik) sets after it terminates mTLS | partly: a guest believes them only from a peer presenting the ingress's client certificate (CN `occam-ingress-proxy`), so other processes on the host cannot assert an identity; root on the host can read that certificate. Closing it needs mTLS terminated inside the guest (I2) |
| The server nonce's freshness | PostgreSQL (`attestation_nonces`) | nothing yet: the guest would have to issue and spend nonces it can authenticate |
| The Relying Party's nonce | echoed into the result as `eat_nonce` | **the quote, for an agent with attestation binding v2**: its quote commits to the nonce, the guest checks it before signing, and the result says `eat_nonce_bound: true`. An agent built before is echoed, without the claim, while `OCCAM_UNBOUND_RP_NONCE` (measured) is `accept`; its result then proves when it was issued, not when the evidence was produced |
| The time | the host's clock, through kvmclock | nothing: SEV-SNP has no trusted time source, and the clock decides `iat` and `exp`, certificate validity and CRL freshness |

Each "nothing yet" is a place where a correct guest signs a correct verdict
about a false premise. The measurement makes the guest honest. It does not
make its database honest.

### The principle phase 3 rests on

The operator can rewrite every value in PostgreSQL: a policy row, the
`policy_id` that binds it, the tenant's registered public key, the flag
saying a signature is required, and the epoch saying which signature is
current. A guest that took any of them as an anchor of trust would move the
trust back into the database.

So the guest does two things and no more. It **applies only what the tenant
signed**, and it **says in the signed result what it applied**: which policy,
by digest, at which epoch, under which tenant key. The Relying Party
compares those values with its own pins. The guest cannot stop the operator
from swapping a row, but it makes every swap visible in a token the operator
cannot forge.

### A - Policies the tenant signs

**How it is built.** The signed bytes are a length-prefixed binary layout,
not canonical JSON. This follows the gate 2 pattern, because JSON
canonicalisation is where two implementations most often disagree. In those
bytes a policy is identified by its **name**, never by the UUID the service
assigned, so the tenant can build them from its own file. The layout is
documented in `occam_shared::policy_set`:

```text
set    = tenant_id (16) ‖ epoch (i64 BE) ‖ count (u32 BE) ‖ policy…   sorted by name
signed = "occam/policy-set/ecdsa-p256/v2\0" ‖ set                     ECDSA P-256
digest = SHA-256("occam/policy/sha256/v2\0" ‖ policy)                 named in the result
```

Each measurement in a policy is written `len ‖ digest` (32 or 48 bytes), and
a v1 signature is refused.

Each policy covers the TEE types, the MRENCLAVE and MRSIGNER lists,
`min_isvsvn`, `tcb_policy`, `require_split_secret`, `attestation_ttl_secs`,
`cert_ttl_secs` and the GPU block. The tenant signs with
`sign-whitelist.py sign-policies`, which is an independent
implementation, held to the same test vectors as the service's. The service verifies over its stored rows through one loader,
`occam_shared::policy_set_store`, which `api-gw` and `policy-engine` share.
`policy-engine`'s `POST /api/v1/policies/signed-evaluate` makes the
decision, keeps the epoch floor in memory, judges the policy it selected in
the verified set (every rule read from it, never from the `policies` row
again), and verifies the set a second time after evaluating, so a set
signed again meanwhile withholds the decision. The floor is also recorded in
`policy_set_epoch_floor`, which the application's database role can only
append to by its grants, read with the epoch in force by every load and
every release, and raised into each guest's memory when it starts.

**What is signed.** A *policy set*, not a single policy: every policy of the
tenant, at one epoch, under the tenant key that gate 2 registers
(ECDSA P-256, with each rotation signed by the outgoing key, read as the end
of the INSERT-only chain `whitelist_keys` with every link verified; the
chain was observed ending with the tenant's key on the running service).
Each policy's MRENCLAVE list is its selector. The policy that
governs an enclave is **the one whose selector contains the enclave's
measurement**, all 48 bytes, compared exactly. None means refused
(`Uncovered`), and more than one means refused (`Ambiguous`). For such a
tenant, `enclaves.policy_id` decides nothing. The enclave and result views
name the policy that decided the last attestation, as `evaluated_policy_id`
and `evaluated_policy_name` (deployed).

**The switch is the key.** From the moment `PUT /api/v1/whitelist/key`
stores the key, only a signed set decides the tenant, and every attestation
is refused until a signature exists at the epoch in force.
The SDK's `occam.enable_signed_policies` therefore does everything that can fail
first (the policy, the signature, comparing the digests with
`GET /api/v1/policies/signature`), then registers the key and submits the
signature one straight after the other.

**Measured on AMD EPYC (Turin) hardware**, through a decision-plane guest,
for one tenant:

| What was done | What happened |
|---|---|
| Turning signed policies on | The service's digest over its row and the tool's digest over the tenant's file agreed before the key was registered. The signature was accepted at epoch 1, and `signature_matches_current_set = true` |
| The agent attests | **passed**. The result, verified against the guest's key alone, carries `policy: {id, name, digest, set_epoch, signer}` |
| The operator sets that row's `tcb_policy` to `permissive` in PostgreSQL | **refused**, recorded as `result = fail` with `fail_reason = "the policy-set signature does not verify over the policies as stored…"` |
| The original value restored | **passed** again, with the same claim |

**What A does not close.** The epoch is stored in PostgreSQL, so the
operator can roll the tenant back to an older signed set. In an older
service the in-memory floor (`EpochFloor`) stopped that only while
`policy-engine` kept running. Today (a rollback refused after every
evaluator restarted, both guests included, observed) the floor recorded in `policy_set_epoch_floor` refuses it after a restart too,
whatever the application's database role writes through its grants; the
database superuser can still lower it. The application's role, which owns
the database, could also hide the table behind one of its own on a search
path; every service, in the pods and in the guests, pins its search path to `public` at connection. The
key is stored there too, so the operator can register a key of its own for a
tenant that has none. A Relying Party that pins `signer` and a minimum
`set_epoch` sees both, which is why both are in the result.

**Gate 2 has a consequence the operator must know.** With
`require_signed_whitelist` on, withdrawing a measurement from the whitelist
makes `signature_matches_current_set` false. From then on, every enrolment of
the tenant is refused (`OCCAM_ERR_007`) until the tenant signs the new set.
The dashboard's Measurements page names the policies and live enclaves that
use a measurement (`enclaves_using` on `GET /api/v1/enclaves/mrenclaves`,
observed on the live service). For such a tenant it does not withdraw: it
cannot re-sign, the tenant key not being on the server, and it gives the
command to run where the key is, the SDK's
`examples/withdraw_measurement.py`, which
removes the value from the tenant's policies, re-signs the policy set,
withdraws it and re-signs the whitelist. The route
`DELETE /api/v1/enclaves/mrenclaves/{hex}` withdraws without re-signing.

**Secret release** requires, for a tenant with a key, a result whose
`policy` claim names the policy the secret is bound to
(`signed_policy_allows`). This is the one rule the service enforces without
a Relying Party. The accepting path runs in every disk-bound and
`occam-image` boot on hardware; the refusal path has not been run on
hardware (I5, below).

### Where phase 3 stops, and why

Phase 3 closes with A. Here is what the operator can and cannot do:

| The operator tries to | Outcome |
|---|---|
| forge an Attestation Result | impossible in `tee` mode: results are signed by a key born in a measured guest, which a Relying Party verifies against the SEV-SNP report |
| change or detach a tenant's policy | refused, and recorded with the reason (A) |
| widen the enrolment whitelist | refused when gate 2 is required |
| issue an agent certificate for an enclave id | **still possible**: see I1 under [Not yet available](#not-yet-available) |
| list a key of its own in `decision_plane_signers` so that a guest accepts a forged result at release | refused: a guest admits another guest's key only on that guest's verified report (Phase 4) |

A certificate the operator mints is not a quote. Passing an attestation
still takes a report signed by AMD silicon, bound to the server nonce and
the enclave id, for a measurement the tenant signed. Secrets are wrapped to
the enclave's key, not to whoever holds the certificate. So enrolment in the
guest (B) and mTLS in the guest (C) are improvements, listed with their value
under [Not yet available](#not-yet-available), not a phase that has to end
before this one counts as done.

Decisions taken for A:

| # | Question | Decision |
|---|---|---|
| D1 | The same tenant key as gate 2, or a second one? | **The same**: one ceremony, one rotation chain, one thumbprint to pin. The domain tag keeps the two apart |
| D2 | Bind by measurement selector, or keep `enclaves.policy_id` and sign it? | **Selector**: enclave ids are minted at enrolment and cannot appear in a document signed before it |
| D3 | An enclave that no signed policy covers | **Refused**, not `no-policy`, for tenants with a registered key. Tenants without one are decided by the policy bound to the enclave, and their result carries no `policy` claim (omitted, not `null`); an enclave bound to none is refused too |

## Phase 4 - more than one guest

Each guest's key is generated at boot and dies with it. Guests do not hand a
key to each other. Every guest keeps its own key and **publishes** it:

- Each `tee` api-gw upserts its full evidence document (report, JWK, VCEK
  and chain) into the `decision_plane_signers` table. It does this at
  start-up, retries every 10 s until the write succeeds, then repeats every
  60 s (`result_signer::publish_evidence_forever`).
- `GET /.well-known/signer-evidence?kid=<kid>` serves the stored evidence of
  any guest seen in the last 600 s (`SIGNER_LIVENESS_SECS`). For any other
  kid, or a malformed one, it answers 404, without a `result_signer` field
  so that the answer cannot be mistaken for `okms` mode. Without `kid`, or
  with its own, a guest answers with its own evidence.
- The JWKS lists the answering guest's key first, then each live guest's
  key whose `kid` is the RFC 7638 thumbprint of its own stored JWK, once
  each.
- A secret release verifies the result under the key its `kid` names: the
  guest's own key, or another live guest's listed key (that lookup is built,
  tested and deployed). An `okms` control plane trusts its own key alone.

PostgreSQL can safely carry this **for a Relying Party**, because the
evidence verifies itself against AMD: a row the operator wrote cannot make a
key pass the Relying Party's check. For the guests themselves a row is not
enough either, since the application's database role can write the table. So
a guest admits another guest's listed key only after

1. `verifier-svc` has verified that guest's SEV-SNP report to the AMD root
   (`POST /collateral/snp`, which also returns the report's measurement and
   `REPORT_DATA`);
2. the report's measurement equals the guest's own;
3. the report's `REPORT_DATA` commits to the key
   (`occam_shared::result_signer_binding`, the same function the key's owner
   used).

A positive verdict is cached 600 s. The release path also requires `iss` to
be this issuer. Comparison 2 is why every guest boots one archive: a guest
whose image differs refuses, and is refused by, the others. The measurement
`verifier-svc` returns is also stored in the table's `measurement` column,
which is never served: a Relying Party reads the measurement from the signed
report.

**Observed on AMD EPYC (Turin) hardware.** Two guests on RELEASE firmware
ran one measurement, and secret releases through them succeeded: both kids in the JWKS; `?kid=` answering `200` for each kid
whichever guest took the request, and `404` for an unknown kid; the routing
held across a redeploy; and the SDK's signer-evidence check accepted only
the key of the guest the result named.

What it costs:

- **A rebuild is a new measurement.** Every instance boots the one archive
  `build-decision-plane-initrd.sh` writes (`--guest-cidr` is refused, since
  the address is no longer measured), and a Relying Party pins one value -
  again after each rebuild.
- **A guest silent for ten minutes drops out**, and results it signed can no
  longer be matched to evidence. That fails closed.
- **A dead guest stays routed** until `decision-plane-route.sh --to-guest`
  runs again. A guard that removes it from the route, puts back a guest it
  removed that answers again, and routes to the pods when no guest is left
  (results then signed by the OKMS key, `result_signer` `okms`) is written
  and not deployed: it has never run on a host. Nothing relaunches a guest.
- **Two guests at most by default** (`DP_MAX_GUESTS`, default 2), which
  an operator raises on a host with enough SNP ASIDs and memory.

## Errors and refusals

| Where | What you see | Meaning | Fix |
|---|---|---|---|
| `GET /.well-known/signer-evidence` | `404` with `result_signer: okms` | The answering control plane signs with an OKMS key; there is no evidence | Treat results as operator-signed, or use a deployment routed to the guests |
| `GET /.well-known/signer-evidence?kid=` | `404` without `result_signer` | No guest seen in the last 600 s holds that key (or the kid is malformed) | Refuse the result; attest again for a fresh one |
| `verify_signer_evidence` | `VerificationError` naming the measurement | The guest booted an image that is not in your list | Recompute the measurement from the published artefacts before adding it |
| `verify_signer_evidence` | `VerificationError` naming DEBUG or MIGRATE_MA | The guest's memory is readable by the host or exportable; its key proves nothing | Refuse; never trust such a guest |
| `verify_signer_evidence` | `VerificationError` naming the `kid` | The service returned evidence for another key than the one you asked for | Refuse the result |
| Policy evaluation | `fail_reason` "no policy the tenant signed lists this measurement" | `Uncovered`: no signed policy selects the quote's measurement | Add the measurement to one policy and re-sign the set |
| Policy evaluation | `fail_reason` "several signed policies list this measurement (…)" | `Ambiguous`: more than one does | Keep the measurement in exactly one policy and re-sign |
| Policy evaluation | `fail_reason` "the policy-set signature does not verify over the policies as stored…" | A stored policy differs from what the tenant signed | Investigate the change; re-sign only what you meant |
| Enrolment | `403` `OCCAM_ERR_007` | Gate 2: the tenant's whitelist signature no longer matches the set | Re-sign the whitelist where the tenant key is |
| Secret release | `403` | Among other conditions: the result's `kid` names no admitted key, or its `policy` claim does not name the secret's policy | Attest again; check the secret's policy |
| Guest boot | the guest halts at `/init` | The credentials disk carries a name outside the measured list, or an address outside the measured network | Rebuild the credentials disk with `decision-plane-guest.sh` |
| `build-decision-plane-initrd.sh` | `--guest-cidr is gone …` | The address is not measured any more | Build once with `--guest-net`; give each instance its address with `--instance N` |

## Security notes

- **In `tee` mode, trust no key from anywhere but the evidence.** A Relying
  Party that also accepts keys from the JWKS alone lets the OKMS key sign
  beside the guests.
- **The measurement is the anchor; the key is not.** Keys change at every
  boot; the measurement changes only with the image.
- **What the guest takes on trust** is listed in Phase 3. A correct guest can
  sign a correct verdict about a false premise written into PostgreSQL;
  pinning `signer` and `set_epoch` makes the policy half of that visible.

## Who attests the attester

A Relying Party does, with AMD's root. There is no circularity to break. The
Relying Party checks the decision plane's own report against the ARK it
pins, not through oCCAM's verifier. `verifier-svc` also verifies the report
before handing out the collateral, but no Relying Party rests on that check:
a verifier vouching for its own guest would be the service vouching for
itself. (The guests do rest on it among themselves, to admit each other's
keys: [Phase 4](#phase-4---more-than-one-guest).)

What the Relying Party must trust instead is narrower and can be checked:
that the published measurement is a build of this repository. That is what a
reproducible build is for, and the decision-plane image does not have one
yet (below): its measurement is a number the operator published, which you
recompute with `sev-snp-measure` from artefacts the operator supplies (the
launch bundle, `occam-dp-bundle fetch`, published by every deploy).
The build packs the archive deterministically (modes
normalised, times 0, paths sorted, owners 0:0, inodes renumbered) and writes
a manifest of every input beside it. The sources of each deployed version
and the procedure that rebuilds its three binaries are public, in the
`occam-transparency` repository (`https://github.com/ovh/occam-transparency`):
one commit per deployed version, tagged `dp-` and the first 12 hexadecimal
characters of its measurement, whose `MANIFEST.json` names the commit the
release log's statement names, the measurement and the three binaries'
SHA-256. Its `README.md` gives the commands: fetch the launch bundle,
extract the binaries from its archive, rebuild them from the tag (Python 3,
git and, by rustup, Rust 1.100.0), compare. The deploy builds the three binaries from the commit, and a nightly
check on the operator's host rebuilds the archive equal to the one in
service (observed). No second machine has rebuilt it
yet, and the Ubuntu inputs are recorded, not pinned.

## Not yet available

Each item is recorded and not scheduled unless it says otherwise.

| # | What | What it would close | Why it is not there |
|---|---|---|---|
| - | **Receipts** (phase 5): an append-only log of every signed result | the operator saying something different to somebody else, undetected | Not written. Its narrower cousin, the release log of the decision-plane measurements (RFC 9162, heads signed by the offline release key), is in service: the release key exists, signed statements are published in the regional bucket; no releaser observed requiring it |
| - | **`tee` as the default deployment** | results signed by an OKMS key the operator can use | The chart writes `okms` on the api-gw pods; `tee` is a routing choice (`decision-plane-route.sh --to-guest`) |
| - | **A reproducible build of the decision-plane image** | a measurement that is only the operator's number | Partly there: the deploy builds the binaries from the commit and a nightly check on the operator's host rebuilds the archive equal to the one in service (observed); the binaries rebuild byte for byte from `occam-transparency`'s export of a commit (measured on one machine; the repository's first push not yet observed); no second machine has reproduced the archive, and the Ubuntu inputs are recorded, not pinned |
| - | **Agent packages served from the guest** | the `/agent/*` downloads being served outside the measured guest | Not built. What refuses a substituted agent is the launch measurement of a measured direct boot, not the download |
| I1 | **Enrolment and a CA born in the guest**: `enrollment-svc` joins the three services, agent certificates signed by a CA key generated in the guest and bound into the report | the operator minting an agent certificate | A CA that changes at every boot (agents re-enrol on restart), or a CA key sealed with `SNP_GET_DERIVED_KEY`, which configfs-tsm does not offer |
| I2 | **mTLS terminated in the guest** (`ssl-passthrough` on its own host name) | the proxy, and root on the host, asserting an identity | A second host name and certificate; worth little without I1 |
| I3 | **The guest's result key in OKMS, released only on attestation** (*Secure Key Release*) | a result key that changes at every boot | Whether OKMS offers attestation-gated release is not known |
| I4 | **The tenant's policy key in the tenant's own KMS** | a private key kept in a PEM file | `sign-whitelist.py` and the SDK sign from a file |
| I5 | **The refusal path of secret release under a signed policy, run on hardware** | a rule seen accepting, never seen refusing | One refusal run; unit-tested only |

## Go further

- [Verify the decision plane](../how-to/verify-the-decision-plane.md): the
  Relying Party's steps
- [Trusting the verifier](trusting-the-verifier.md): the objection this page
  answers
- [Keys and trust](keys-and-trust.md): every key the service holds
- [High availability](high-availability.md): several guests, and what they do
  not do
- [EAT profile](eat-profile.md): what a result asserts
