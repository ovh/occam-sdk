---
title: "oCCAM SDK kit for Python: start here"
excerpt: "What you are handed, who does what, and the path from an empty tenant to a verified enclave and a released secret"
updated: 2026-12-08
status: built
---

# oCCAM SDK kit for Python

> **Status: built.** Every step of this kit has run through the SDK against
> the live control plane on real hardware: steps 1 to 9 on AMD SEV-SNP
> (AMD EPYC, Turin), Intel TDX enrolment and attestation (Intel Xeon), and
> step 10 from a `pip`-installed `occam-sdk` on both. The current release,
> 1.1.0, installed from its wheel, passes the SDK's end-to-end checks against
> the live service. What is not yet available is listed at the end of this
> page and of each page.

## What works today

Each capability of the SDK has one of three statuses, and every page of this
kit says the same:

- **Observed**: run through the SDK against the live service, on real AMD
  SEV-SNP or Intel TDX hardware, with the result checked.
- **Built and tested**: its automated tests pass, but it has not yet run end
  to end on real hardware, or not yet by a customer. Expect rough edges.
- **Experimental**: built against a stand-in only, or its contract may still
  change. Do not depend on it.

| Capability | Where | Status |
|---|---|---|
| Verify an Attestation Result and who signed it, offline or as a Relying Party | [chapter 4](04-verify-results.md), `occam.verify`, `occam.signer_evidence` | **Observed** |
| Onboard a tenant, sign your whitelist and policy set | [chapters 2 and 3](03-enrol-your-enclave.md) | **Observed** |
| Enrol and attest an enclave | [chapter 3](03-enrol-your-enclave.md) | **Observed** on SEV-SNP and TDX |
| Release a secret, whole or split with your share releaser | [chapter 5](05-release-secrets.md) | **Observed** |
| The share releaser refusing a revoked result | [chapter 5](05-release-secrets.md) | **Built and tested**; the refusal not yet provoked against the live service |
| A disk-bound node (`/data` opened after attestation) | [chapter 9](09-bind-a-node-disk.md) | **Observed** on SEV-SNP; not built for TDX |
| Build a cVM image with `occam-image`, keys whole, split or `customer` | [chapter 10](10-build-a-confidential-vm-image.md) | **Observed** on SEV-SNP and TDX |
| Recompute an image's launch measurement with an independent open-source tool, `occam-image verify --independent` (virtee's `sev-snp-measure`, `tdx-measure`) | [chapter 10](10-build-a-confidential-vm-image.md#2a-recompute-the-measurement-with-an-independent-tool) | **Observed** on TDX images (four registers equal); `tdx-measure` installed by you |
| Key mode `okms` (keys released by your own OKMS) | [chapter 10](10-build-a-confidential-vm-image.md) | **Experimental**: tested against a fake OKMS only |
| A GPU attested inside a composite type (NVIDIA B300) | [Limits and guarantees](08-limits-and-guarantees.md) | **Observed** (a TD with eight B300) |
| `occam-host`: audit and prepare a SEV-SNP or TDX host, its packaged launcher | [Install](02-install-and-authenticate.md) | **Built and tested**; not yet run on a host from the package |
| A pool of confidential Kubernetes nodes, `occam-k8s` | [chapter 11](11-kubernetes-nodes.md) | **Built and tested**; nodes joined and attesting on the operator's clusters, not yet run by a customer; pod identity, pod secrets, the node mesh and the signed allowlist not yet observed in a node |
| Confidential inference from an OpenAI client, `occam-ci-proxy` | [chapter 12](12-confidential-inference-proxy.md) | **Experimental**: tested against a gateway in tests, never run end to end |
| Test your own code offline, `occam.testing` | [chapter 13](13-test-kit.md) | **Observed**: the shipped AMD report is genuine; the stub control plane is a stand-in made for your tests |

The other deliverables (the Rust library `occam-verify`, the Terraform
provider) and their maturity: [Client deliverables](../attestation-service/reference/client-deliverables.md).

**This page is for** the team that receives the kit: what oCCAM is, who
holds what, what you need from the operator, and the order of the pages.

## What oCCAM is

oCCAM is an attestation service for cVMs. An agent inside your
AMD SEV-SNP guest or Intel TDX trust domain proves to oCCAM, with a report
signed by the CPU (the AMD Secure Processor, or Intel's TD Quoting Enclave),
which image it booted. oCCAM checks that report against the vendor's root of
trust, against the measurements **you** approved and against a policy
**you** signed. It then issues a signed Attestation Result (an EAT, JWT
ES256) that anyone can verify, and releases your secrets only to an enclave
that passed. It is operated by OVHcloud, in region `eu-west-gra`, and is in
production.

## Who does what

| Party | Who | Holds | Does |
|---|---|---|---|
| **Operator** | OVHcloud | the control plane, its OKMS credentials, PostgreSQL | creates your tenant, gives you its id and an API client, runs the service |
| **Tenant**, which is you | your team | **your tenant key** (P-256, never sent to oCCAM), your image, your policy file, your half of a split secret, your share releaser | measures the image, signs what you approve, runs the guest with the agent inside |
| **Relying Party** | any service that must trust your workload, often yours | nothing secret | verifies results with public `GET`s only |
| **Agent** | runs inside your guest | keys that never leave the guest's memory | enrols, attests, fetches secrets over mTLS |

The split between those columns is the product. oCCAM decides whether an
enclave is what it claims. It cannot widen what you signed without the
widening being refused. With a split secret, it cannot release your secret
on its own.

```text
 YOUR MACHINE (tenant)        oCCAM CONTROL PLANE (eu-west-gra)                  AMD KDS / Intel PCS
 ─────────────────────        ─────────────────────────────────                  ───────────────────
 tenant.pem (P-256) ─never─X
 policies.json
 occam SDK ─ HTTPS + OAuth ─► ingress ─► decision plane: api-gw, verifier-svc,
   compute_measurement                   policy-engine
   sign whitelist, policies                okms mode: pods on the cluster
   put_secret (a share)                    tee mode: measured SEV-SNP guests,
                                           one result key each, one measurement
                                              │  └─► verifier-svc ─────────────► VCEK, TCB info
                                              └───► enrollment-svc ─► tenant CA (OKMS)
                              PostgreSQL: whitelist (gate-1 MAC, gate-2 signature),
                              signed policy set, secrets (OKMS-encrypted),
                              decision_plane_signers (tee mode)
 YOUR SEV-SNP OR TDX HOST
 ────────────────────────
 guest, measured direct boot
   firmware + kernel + initrd + cmdline
   agent (inside the initrd) ── mTLS ──► /v1/enroll/nonce  /v1/enroll
                                         /v1/nonce  /v1/attest  /v1/heartbeat
                                         /v1/secrets/{name}/release
                                                 │ Attestation Result (JWT ES256)
 YOUR SHARE RELEASER ◄── result + nonce ─────────┤ kept share, wrapped to the
   (occam-share-releaser)                        │ enclave's quote-bound key
 RELYING PARTY ◄─────────────────────────────────┘
   occam.verify            public: /.well-known/attestation-service
   occam.signer_evidence           /.well-known/jwks.json
                                   /.well-known/signer-evidence[?kid=…]
                                   /.well-known/revocations/{jti}
```

## The path through this kit

| # | Page | You come out with |
|---|---|---|
| 0 | [Getting started](00-getting-started.md) | a genuine AMD report and a signed result verified offline in five minutes, then your tenant's API, then a confidential VM |
| 1 | [Concepts](01-concepts.md) | the words the rest uses, and where each trust boundary is |
| 2 | [Install and authenticate](02-install-and-authenticate.md) | the SDK installed, a working `OccamClient`, your tenant key |
| 3 | [Enrol your enclave](03-enrol-your-enclave.md) | a measured image, a signed whitelist and policy set, an enclave in `verified` |
| 4 | [Verify results](04-verify-results.md) | a Relying Party check that refuses what it should |
| 5 | [Release secrets](05-release-secrets.md) | a secret only your attested enclave can obtain, optionally split so that oCCAM holds half |
| 6 | [SDK reference](06-api-reference.md) | every public symbol and command of `occam-sdk` 1.1.0 |
| 7 | [Troubleshooting](07-troubleshooting.md) | the real error texts, what causes each, and the fix |
| 8 | [Limits and guarantees](08-limits-and-guarantees.md) | what is measured, what is not, and what the operator can and cannot do |
| 9 | [Bind a node's disk](09-bind-a-node-disk.md) | optional: a node whose `/data` opens only after it attests, its key split 2-of-2 with your releaser, rotated and revoked by you |
| 10 | [Build a cVM image](10-build-a-confidential-vm-image.md) | optional: your Ubuntu cloud QCOW2 turned by `occam-image` into a cVM (Confidential VM) whose encrypted, dm-verity-checked root and encrypted `/data` open only after it attests, its keys whole, split 2-of-2 or held by your releaser alone (key mode `customer`), and a fourth, `okms`, released by your own OKMS, not available yet (built and tested against a fake OKMS only) - whole, split and `customer` keys verified on real hardware, SEV-SNP and TDX |
| 11 | [A pool of confidential Kubernetes nodes](11-kubernetes-nodes.md) | occam-sdk 1.1.0, run so far by the operator, not yet by a customer: `occam-k8s` builds a node image, registers it with its join secret, issues its credential, launches, lists and removes N nodes on your VM host, SEV-SNP or TDX, the Kubernetes server never trusted |
| - | [What you pin](trust-anchors.md) | the endpoint of each region, the agent package's signing key, the release log and its key: the values published outside the service, to check the service against |
| 13 | [Test your code](13-test-kit.md) | `occam.testing`: the offline vectors and an in-process stub control plane for your own tests, the client's timeout and retries, and the runnable examples that use them |
| 12 | [Confidential inference from an OpenAI client](12-confidential-inference-proxy.md) | occam-sdk 1.1.0, its `Proxy` driven against a gateway, the command itself not yet run end to end: `occam-ci-proxy` on 127.0.0.1, your OpenAI client's `base_url` changed, every request encrypted to a key born in an attested VM, sent only after that VM is verified |

## What you need before you start

**From the operator** (none of it is a secret except the client secret):

- nothing for the **SDK** itself: you take it from the public repository,
  `https://github.com/ovh/occam-sdk`, as the release's wheel
  `occam_sdk-1.1.0-py3-none-any.whl`, checked against the `SHA256SUMS` file
  published beside it, or as a checkout ([Install](02-install-and-authenticate.md)).
  The example scripts the kit runs (`examples/onboard_tenant.py` and the
  others) are not in the wheel: they are in the checkout and in the
  release's sdist `occam_sdk-1.1.0.tar.gz`;
- the **endpoint**, for example `https://<domain>`: the address of each
  region is published in [What you pin](trust-anchors.md), beside the other
  values you check the service against;
- your **tenant id**, a UUID;
- an **OAuth client id and secret** bound to your tenant (its service
  account carries your `tenant_id` claim). A deployment creates one such
  client, `occam-automation`, bound to its first tenant; for any further
  customer the operator creates the client from its dashboard or with its
  onboarding tool, names it `occam-<your tenant>` and hands you
  `onboarding.json` (no secret in it) beside the secret file. The secret is
  shown to the operator once and kept nowhere: a lost one is replaced, never
  sent again.
  Pass your client id as `client_id=` and `--client-id` everywhere: the SDK
  its commands and its examples require it, and none assumes a client;
- optionally a **dashboard sign-in**: your e-mail and a temporary password,
  which Keycloak's login page, where the dashboard's *Sign in* button sends
  you, asks you to replace at the first sign-in
  ([Troubleshooting](07-troubleshooting.md#authentication));
- the **agent signing-key fingerprint**, to pin the agent package at
  install: published in [What you pin](trust-anchors.md), which is where you
  compare it;
- the **region name**: `eu-west-gra`, lower case. There is no default
  anywhere in the product;
- in `tee` mode, the **decision plane** you accept: the release log and the
  key that signs it ([What you pin](trust-anchors.md)), so that your releaser
  accepts each new decision plane the log names; or one measurement you pin
  yourself, the same for every decision-plane guest, to be replaced after
  each deployment.

**On your side:**

- **Python 3.10 or later** (`requires-python = ">=3.10"`) and
  `cryptography>=50.0.1`, the SDK's only dependency (plus `sev-snp-measure`
  0.0.13 with the `image` extra, for `occam-image verify` on SEV-SNP and
  `occam-dp-bundle`);
- **a confidential-computing host** that launches guests by **measured direct
  boot** (QEMU `-kernel/-initrd/-append`):
  - **AMD SEV-SNP**: `kernel-hashes=on` and an OVMF built from
    `OvmfPkg/AmdSev/AmdSevX64.dsc`, the only kind that reserves the hashes
    table. `sudo occam-host audit` on the host says whether
    SEV-SNP is really available;
  - **Intel TDX**: a host whose TDs obtain a quote from Intel's Quote
    Generation Service (`sudo occam-host audit` says so) and a
    TDX-capable OVMF;
- a machine for your **tenant key** that is **not** one oCCAM runs on. The
  guarantees of gate 2 and of signed policies hold only if the key never
  touches the control plane.

**TEE types.** `SEV_SNP` and `TDX` are verified against the vendor's root
(the discovery document's `tee_types_verified`). A TDX measurement is the TD
measurement over MRTD and RTMR0-2, computed by the service from your image
(`source = build`) or read from a running TD (`source = observed`). Intel SGX
is not supported. A GPU is attested only inside a composite type
(`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`), by NVIDIA's NRAS, and has
been verified on real hardware: a TD with eight NVIDIA B300
(`TDX_WITH_NVIDIA_GPU`) passed, its result under EAT profile v3 with eight
`gpu_claims`, `hwmodel` `GB110`. The discovery document lists the composites
under `tee_types_gpu_not_observed` (a historical name), and a GPU-only type
under `tee_types_refused`. See
[Limits and guarantees](08-limits-and-guarantees.md).

## Where the code is

- The SDK: [its README](../../README.md), with
  runnable examples in its `examples/` directory.
- The SDK's own commands (1.1.0): `occam-image`, which builds, verifies and
  registers a cVM image and runs the releaser for it (step 10),
  `occam-share-releaser`, the reference share releaser (step 5),
  `occam-credential`, your nodes' enrolment credentials (step 3), and
  `occam-firmware`, the firmware the control plane publishes; and
  `occam-k8s`, `occam-k8s-controller` (chapter 11),
  `occam-ci-proxy` (chapter 12), `occam-dp-bundle`
  and `occam-release-log`, which fetch the decision plane's launch bundle
  and the release log and verify them (chapter 4).
- The tenant's own signing and splitting: `occam.tenant_signing` and
  `occam.secret_split`, on your machine; the disk-bound node of step 9 is
  provisioned with the operator's tool.
- Which deliverable to use for what - this SDK, the Rust Relying Party
  library `occam-verify`, the Terraform provider and these tools, with the
  maturity of each: [Client deliverables](../attestation-service/reference/client-deliverables.md).
- The HTTP contract: [API reference](../attestation-service/reference/api-reference.md)
  and [`openapi.json`](../attestation-service/reference/openapi.json),
  generated from the handlers.

## Security notes

- **Three roles, three trust levels.** A Relying Party needs no credential
  and must not be given one; the tenant key stays on your machine; the OAuth
  client secret lives in a `0600` file, never in source or in an environment
  variable you export.
- **What you pin is what protects you**: your build measurements, your
  tenant key's thumbprint (`policy.signer`), your policy digests and a
  minimum `set_epoch`, and, in `tee` mode, the decision-plane measurement.
  A Relying Party that pins none of them trusts the operator entirely.
- **Read [Limits and guarantees](08-limits-and-guarantees.md) before you
  promise anything** to your own customers: it lists what the operator can
  still do.

## Not yet available

- **A package on PyPI.** The name `occam-sdk` is not published there yet;
  its releases are signed git tags of the public repository, the latest
  `occam-sdk-v1.1.0`. Install from the release's wheel or from a checkout
  ([Install](02-install-and-authenticate.md)).
- **The `examples/` scripts other than `onboard_tenant.py`,
  `withdraw_measurement.py`, `retire_policy.py`, `resign_policies.py`,
  `occam_image.py`, `relying_party_verify.py`, `verify_decision_plane.py`
  and `release_split_secret.py release` against the live service.** Those
  have run live and passed; `release_split_secret.py store`, which writes a
  secret, has not.
  Tracked in
  [SDK reference](06-api-reference.md#examples).
- **Intel TDX for a disk-bound node.** Not built; see
  [Limits and guarantees](08-limits-and-guarantees.md). A split-key TDX
  cVM image is available ([chapter 10](10-build-a-confidential-vm-image.md)).
  The decision plane runs on AMD SEV-SNP only, by design: it attests TDX
  nodes like SEV-SNP ones.
