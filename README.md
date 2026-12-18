<p align="center">
  <img src="https://raw.githubusercontent.com/ovh/occam-sdk/main/assets/occam-logo.png" alt="oCCAM" width="132">
</p>

<h1 align="center">occam-sdk</h1>

<p align="center">
  <b>Prove what runs before you trust it with a secret.</b><br>
  The Python SDK for oCCAM, the OVHcloud Confidential Computing Attestation Manager.
</p>

[![Status: alpha](https://img.shields.io/badge/status-alpha-orange)](https://github.com/ovh/occam-sdk/blob/main/CHANGELOG.md)
[![TEE: AMD SEV-SNP](https://img.shields.io/badge/TEE-AMD%20SEV--SNP-green)](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/README.md)
[![TEE: Intel TDX](https://img.shields.io/badge/TEE-Intel%20TDX-0071C5)](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/README.md)
[![GPU: NVIDIA confidential computing](https://img.shields.io/badge/GPU-NVIDIA%20CC-76B900)](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/README.md)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)](https://pypi.org/project/ovhcloud-occam/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue)](https://github.com/ovh/occam-sdk/blob/main/LICENSE)
[![RATS: RFC 9334](https://img.shields.io/badge/RATS-RFC%209334-orange)](https://www.rfc-editor.org/rfc/rfc9334)

> oCCAM's motto: the simplest and most direct service for attestation.

**The problem.** An ordinary cloud sees everything you send it: your data, your keys, your prompts.
You take the operator's word that nobody looks, and that includes us, who run oCCAM.

**What oCCAM changes.** Your workload runs in a confidential VM whose memory the processor encrypts,
and no secret reaches it until the chip's signed measurement of what booted matches the value you
approved. You do not have to take the verifier's word either: anyone can recompute its measurement
from the published launch bundle, rebuild its binaries from the sources each version publishes in
[github.com/ovh/occam-transparency](https://github.com/ovh/occam-transparency), and every release of
it is written in a signed, append-only log, so the operator cannot quietly serve you a build the log
does not hold.

**What you still trust.** The AMD, Intel and NVIDIA silicon and their keys. Side channels,
availability and keys you choose to let the service store whole are outside what this proves
([limitations](https://github.com/ovh/occam-sdk/blob/main/docs/attestation-service/reference/limitations.md)). You can see the whole chain checked in your browser on a
region's demo page, `https://<domain>/demo`.

## What oCCAM is

oCCAM is OVHcloud's sovereign **attestation service** for Confidential Computing.

A confidential workload runs in a TEE (an AMD SEV-SNP virtual machine or an Intel TDX trust domain)
whose memory the host cannot read. That protection is worth something only if it can be checked: a
genuine TEE, current firmware, exactly the image you approved. oCCAM checks, and acts on the answer.

The workload sends a hardware quote. oCCAM verifies it against the CPU manufacturer's root of trust,
the measurements you approved and your policy, and returns an **Attestation Result**: a signed token
(EAT, ES256 JWT) that anyone can verify with a public key and no oCCAM account. Then it issues the
workload's identity and releases the secrets your policy allows. On a confidential VM holding NVIDIA
GPUs, the GPUs' evidence is verified with the CPU quote.

## What this SDK gives you

Everything a tenant and a Relying Party need on **their own** side, in one `pip install`:

- **Verify** an attestation result offline: its signature, issuer, audience, nonce and lifetime, and
  that the key which signed it was born in an attested decision-plane guest. No oCCAM account needed.
- **Sign what you approve** (your policies, your whitelist, your enrolment credentials) with a key
  that never leaves your machine.
- **Build a confidential VM** from an ordinary QCOW2 with `occam-image`, and recompute its launch
  measurement yourself before you register it. On SEV-SNP the service also computes the measurement
  of a launch by Cloud Hypervisor from Oak's stage0 (`compute_measurement(..., vmm="cloud-hypervisor")`).
- **Check the firmware against security bulletins**: each result names its platform's posture
  (`current`, `behind` or `unknown`, per AMD or Intel bulletin), which `occam.tcb_posture` recomputes
  from the result's own TCB levels against the baseline the SDK ships, for AMD SEV-SNP and Intel TDX;
  `occam.verify.require_tcb_posture` and your signed policy can refuse a platform behind.
- **Keep your secrets yours**: release them through the service after attestation, split them so
  that the service never holds a whole key, or serve them entirely from your side with your own
  releaser.
- **Check and prepare a server** for AMD SEV-SNP or Intel TDX with `occam-host`.
- **Drive the service** (tenants, policies, enclaves, secrets, audit) from Python or the command line.
- **Try it offline in five minutes**: the package ships a genuine AMD attestation report and a stub
  control plane (`occam.testing`), so the first track of the
  [getting started](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/00-getting-started.md) page runs without an account.

> **Alpha.** occam-sdk is in alpha, as the oCCAM service is: interfaces can still change between
> releases. The [SDK guide](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/README.md) says what is observed on real hardware
> and what is not yet.

## Getting started

The service's endpoint for each region, the agent package's signing key and
the key of its release log are published in this repository, not by the
service: [What you pin](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/trust-anchors.md).

Start with [Getting started](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/00-getting-started.md):
verify a genuine AMD report and a signed result offline in five minutes,
with the sample vectors the package ships (`occam.testing`), then call your
tenant's API, then build a confidential VM.

## Install

The SDK is published on PyPI as
[`ovhcloud-occam`](https://pypi.org/project/ovhcloud-occam/) (the import name
stays `occam`):

```bash
python3 -m venv .venv && . .venv/bin/activate
python -m pip install ovhcloud-occam              # verification, signing, the API client
python -m pip install 'ovhcloud-occam[image]'     # adds sev-snp-measure, to recompute SEV-SNP measurements
```

PyPI shows the SHA-256 of each file of a release on the project's
*Download files* page, and `pip` checks what it downloads against the hash
the index gives.

It can also be installed from a checkout of the public repository,
[github.com/ovh/occam-sdk](https://github.com/ovh/occam-sdk) (the repository
is `occam-sdk`, the package `ovhcloud-occam`), at the release's signed tag:

```bash
git clone --branch occam-sdk-v1.1.2 https://github.com/ovh/occam-sdk
python -m pip install './occam-sdk[image]'
```

Python 3.10 or later (tested on 3.12, on Linux and Windows). One required dependency, `cryptography>=50.0.1`
(ES256, the AMD certificate chain, the tenant's signatures, ML-KEM-768 and ML-KEM-1024). The
API client uses the standard library only, so the SDK imposes no HTTP
client on your project. Verification, signing and the API client run on any
operating system; `occam-image` (which runs the image builder in Docker) and
`occam-host` (which checks and prepares a TEE server) run on Linux.

## Verify a result

Verify a result with the key the decision plane proved, in its SEV-SNP
evidence, it was born with, never with the key set the operator publishes:
an operator who holds the service's own signing credentials could sign with
those. Draw a nonce for each request, so that a captured result cannot be
replayed to you.

```python
import base64
import json

from occam import VerificationError, VerifyOptions, check_revocation, discover, verify_result
from occam import relying_party_nonce
from occam.signer_evidence import fetch_signer_evidence, verify_signer_evidence

ISSUER = "https://<your oCCAM endpoint>/api"
AUDIENCE = "<the audience the discovery document lists>"
DECISION_PLANE = ["<96 hex: a decision-plane measurement you recomputed or obtained out of band>"]
MY_BUILDS = {"<96 hex: your image's measurement>"}

doc = discover(ISSUER)                    # refused unless doc["issuer"] == ISSUER
nonce = relying_party_nonce.new()         # hand it to the workload; its result must carry it

# ... the workload returns `token`, a result carrying your nonce ...

kid = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))["kid"]
signer = verify_signer_evidence(fetch_signer_evidence(ISSUER, kid),
                                trusted_measurements=DECISION_PLANE, expected_kid=kid)
result = verify_result(token, json.dumps({"keys": [signer.jwk]}).encode(),
                       VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=nonce))
if (result.measurement or "").lower() not in MY_BUILDS:    # compare the whole digest
    raise VerificationError(f"measurement {result.measurement} is not one of my builds")
if check_revocation(result).revoked:
    raise VerificationError("the result was revoked")
```

`verify_result` (the function `occam.verify.verify`; `occam.verify` is the
module, with `VerifyOptions`, `require_gpu`, `require_snp_tcb` and the other
checks) accepts ES256 only, checks your issuer, your audience, the expiry and
your nonce, and refuses a result whose `policy_result` is not `pass`
(`occam.verify.PolicyNotPassed`; `VerifyOptions(..., allow_failed=True)`
returns it, to inspect a refusal). Every refusal is a `VerificationError`
naming the rule that failed. `VerifyOptions(..., require_bound_nonce=True)`
also requires `eat_nonce_bound: true`: the enclave's quote committed to
your nonce, not only the service's echo of it. `verify_signer_evidence` checks the AMD
certificate chain to its pinned root, the report's signature and policy, that
the measurement is one you trust and that the report binds the key.

Every request the SDK makes is https: no redirect to `http` or carrying your
token to another host is followed, and answers are read up to a bound. A
plain `http` URL is refused, with two exceptions for a local test server.
The Relying Party helpers (`occam.discover`, `occam.fetch_jwks`,
`occam.check_revocation`, `occam.check_certificate_revocation`) refuse every
`http` URL unless you pass `allow_http=True`, a loopback address included.
`OccamClient` and the commands admit `http` to a loopback address only
(`127.0.0.0/8`, `::1`, `localhost`), where the request never leaves the
machine.

## What is in the package

| Module | What it does |
|---|---|
| `occam.verify` | verify a result; `require_signed_policy`, `require_gpu`, `require_snp_tcb`, release receipts, revocation lookups, discovery |
| `occam.signer_evidence` | verify the SEV-SNP evidence that binds the result-signing key to a decision-plane guest |
| `occam.client` (`OccamClient`) | the control plane's REST API: tenants (and their OKMS keys), policies, whitelist, enclaves, secrets, audit, certificates; a request refused 429 waits for its `Retry-After` and is sent again |
| `occam.tenant_signing` | the tenant's key and everything it signs (policy set, whitelist) |
| `occam.enrolment_credential` | the credentials that admit a node into your tenant |
| `occam.image` | build, verify and register a confidential VM image |
| `occam.secret_wrap`, `occam.secret_split` | how a secret is wrapped to an enclave's key, and split 2-of-2 |
| `occam.share_releaser` | serve your half of a split secret, to attested enclaves only |
| `occam.split_signature` | a split secret's value signed by your tenant key, so that the share holder cannot change it (`occam-image build --split-signer`) |
| `occam.relying_party_nonce`, `occam.attest_binding` | your nonce, and the block an enclave's quote commits to when it relays it (attestation binding v2, `require_bound_nonce`) |
| `occam.release_statement`, `occam.release_log` | signed release statements and their append-only log |
| `occam.dp_bundle` | fetch and verify the decision plane's launch bundle, and recompute its measurement |
| `occam.gpu_binding`, `occam.policy_gpu` | GPU attestation bindings and policy parts |
| `occam.k8s`, `occam.k8s_node`, `occam.k8s_pod`, `occam.k8s_controller` | confidential Kubernetes nodes: images, pools, pod identity, revocation |
| `occam.ci_proxy`, `occam.ohttp`, `occam.hpke_mlkem1024p384`, `occam.inference_node` | confidential inference: an OpenAI-compatible local proxy over HPKE (MLKEM1024-P384: ML-KEM-1024 + P-384, HKDF-SHA384, AES-256-GCM) |
| `occam.tdx_measurement`, `occam.tdx_image` | Intel TDX: the TD measurement oCCAM approves (one SHA-384 over MRTD and RTMR0 to RTMR2) and the image digests it is computed from (kernel, initrd, ACPI tables). SEV-SNP needs no module of its own: its measurement is computed by `sev-snp-measure`, the `[image]` extra |
| `occam.tdx_xcheck` | Intel TDX: the launch registers recomputed by virtee's `tdx-measure`, a tool oCCAM did not write (`occam-image verify --independent`; not shipped: `occam.tdx_xcheck.install_command()` prints the `cargo install` of the pinned revision) |
| `occam.firmware` | fetch and verify, by SHA-256, the published firmware (OVMF) a SEV-SNP or TDX launch measurement starts from |
| `occam.testing` | offline vectors (a genuine AMD SEV-SNP report, results signed by a published sample key) and an in-process stub control plane, for your own tests |
| `occam.host` | check a TEE server (AMD SEV-SNP or Intel TDX) and, on request, prepare its operating system |

## Command-line tools

| Command | What it does |
|---|---|
| `occam-image` | build, verify and register a confidential VM image; serve its keys |
| `occam-credential` | issue and revoke enrolment credentials |
| `occam-share-releaser` | serve your share of split secrets to attested enclaves |
| `occam-firmware` | fetch and verify the firmware a profile names |
| `occam-dp-bundle` | fetch, verify and recompute the decision plane's launch bundle |
| `occam-release-log` | read and verify the release log |
| `occam-k8s` | build, register and run a pool of confidential Kubernetes nodes |
| `occam-k8s-controller` | cordon and drain the node of a revoked enclave |
| `occam-ci-proxy` | a local OpenAI-compatible endpoint for confidential inference |
| `occam-host` | on your TEE server, as root: `audit` (read-only, ends `oCCAM READY`, `oCCAM NOT READY` or `oCCAM PARTIAL`: no failed check, no TEE device yet), `configure` (prints its plan, applies it only with `--yes`; never reboots, never touches the BIOS), `scripts`, `version` |
| `occam-agent` | `fetch`: download the agent package the control plane serves, verify its signature against the signing-key fingerprint your operator gave you, write the agent binary |
| `occam-secret` | `split` a secret 2-of-2 on your machine (a share for oCCAM, a share you keep), `combine` two shares |
| `occam-keys` | `genkey`: create your tenant signing key (read back and checked to sign, with a reminder to back it up); `show`: print its public key and thumbprint |
| `occam-doctor` | a read-only diagnosis of your setup: configuration, token (with the cause of a refusal), tenant, service, signing key and your key file, signed whitelist and policy set, enrolment credentials (a warning when one expires within 14 days); exit 1 on any failure, `--json` |

Each takes `--help`, which ends with examples, and `--version`. Every
command that calls the API requires `--client-id`, your OAuth client;
`OCCAM_CP` and `OCCAM_CLIENT_ID` give `--cp` and `--client-id` to the
commands that take them, a flag on the command line winning, and a value
taken from a variable is said on standard error. Ctrl-C stops a command
with exit status 130, but `occam-ci-proxy` and `occam-k8s-controller`
serving, which stop cleanly with exit 0. The full list of options, and which command
reads which variable: the API reference's *Every command*.

## Documentation

**For an AI agent**: [AGENTS.md](https://github.com/ovh/occam-sdk/blob/main/AGENTS.md) says what to
install, what each task calls, the rules never to break and the actions that wait for a human, every
name in it held to the code by a test.

The customer guide, from concepts to troubleshooting, with the full API
reference:
[the SDK guide](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/README.md).
What changed in each version: [CHANGELOG.md](https://github.com/ovh/occam-sdk/blob/main/CHANGELOG.md).

## Security and contributing

Report a vulnerability privately, never in an issue:
[SECURITY.md](https://github.com/ovh/occam-sdk/blob/main/SECURITY.md).
How issues and pull requests are handled: [CONTRIBUTING.md](https://github.com/ovh/occam-sdk/blob/main/CONTRIBUTING.md).
How we behave with each other: [CODE_OF_CONDUCT.md](https://github.com/ovh/occam-sdk/blob/main/CODE_OF_CONDUCT.md).

## Licence

Apache License 2.0 ([LICENSE](https://github.com/ovh/occam-sdk/blob/main/LICENSE)).
