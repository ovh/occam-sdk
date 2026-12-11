---
title: "As-built - how long NVIDIA's collateral is cached"
excerpt: "Route B's cache of NVIDIA RIMs and OCSP answers: what is kept, for how long, and under which terms"
updated: 2026-10-23
status: built
---

# How long NVIDIA's collateral is cached

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

**State: built and tested, deployed; route B has verified the eight GPUs of
an NVIDIA HGX B300 host with this cache (observed), but it is not the route
in force by default.** This page describes what route B does once a
deployment selects it (`OCCAM_GPU_ROUTE=local`); by default the service runs
route A, NVIDIA's NRAS, which this service never caches. Route B in air-gap
mode, serving from this cache alone, is not observed.

Route B verifies a composite attestation's GPU evidence in the service
itself, with two NVIDIA services: the **RIM service**
(`https://rim.attestation.nvidia.com/v1/rim/{id}`, the reference integrity
manifests of a driver or a VBIOS) and NVIDIA's **OCSP responder**
(`https://ocsp.ndis.nvidia.com`, the revocation status of the GPUs'
certificates and of the RIMs' signers). What they answer is kept in the
table `nvidia_collateral_cache` of the control plane's database, shared by
every verifier replica, and nothing else from NVIDIA is kept.

## Cache frequency, by type

| Collateral | Kept until | Typical value (measured) | Asked again |
|---|---|---|---|
| A RIM (the RIM service's answer) | the earliest `notAfter` of its signing chain | from months to years (for example, the signer of one driver RIM was valid for about a year) | when its row has expired or no longer verifies |
| An OCSP answer | its `nextUpdate` | 24 hours after `thisUpdate` | when its row has expired or no longer verifies |
| A RIM the service does not publish (`404`) | not kept | - | at every attestation that needs it |
| An OCSP answer `unknown`, or one without `nextUpdate` | not kept | - | at every attestation that needs it |
| A GPU verdict | never kept | - | every verdict is computed again |

A cache that cannot be read (a database error, or no answer within 2 s)
decides nothing: the attestation is answered 503 and recorded nowhere, and
the agent tries again; it never refuses a GPU for a row the database did not
return.

Every row is verified again on every read (a RIM's XML signature and its
chain to NVIDIA's pinned CoRIM signing root; an OCSP answer's signature,
CertID and validity window, at the time of the read): a row is never
believed for being in the table. NVIDIA may update a RIM or a certificate's
status more often than these durations: a revocation NVIDIA publishes is
seen at the next fetch, at the latest when the cached answer reaches its
`nextUpdate`.

## Air-gap mode

In air-gap mode route B fetches nothing: the cache alone serves, and a RIM
or an OCSP answer not in it refuses the GPU, recorded `gpu_tcb_unknown`. Since NVIDIA's OCSP answers live
24 hours, a deployment kept in air-gap mode for longer refuses every GPU
once they lapse.

## Licence

> NVIDIA's RIM service and OCSP responder are NVIDIA services, used under
> NVIDIA's terms of service. Those terms (the Product-Specific Terms for NVIDIA
> Confidential Computing, "Last Modified: September 04, 2026", clause
> 1.7.4) ask a service that caches their outputs to keep
> a public page saying how often it does so, that NVIDIA may update them
> more often, with a link to NVIDIA's documentation, and to pass
> revocations on: this page is that statement. The durations above are the bounds this service applies; NVIDIA
> may update its collateral more often. NVIDIA's documentation of its
> attestation services: <https://docs.nvidia.com/nvtrust/>.
>
> The answers committed to this repository as test vectors
> (`collateral-20261015/`,
> each verified before it was written, with its manifest naming its source,
> its time and its SHA-256) are outputs of those services; they are
> vectors, never served as collateral.

## Where it lives

- The table and its grant: `migrations/v0001.sql`
  (`nvidia_collateral_cache`, `SELECT, INSERT, UPDATE, DELETE` for
  verifier-svc's role `occam_verifier`).
- The fetch, the audit entry before use, the cache: verifier-svc's
  `nvidia_collateral.rs`; the route: `local_route.rs`.
