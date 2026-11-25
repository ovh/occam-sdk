# occam-sdk

The Python SDK for [oCCAM](https://github.com/ovh/occam-sdk/blob/main/docs/attestation-service/overview.md), OVHcloud's
attestation service for confidential computing (AMD SEV-SNP, Intel TDX, and
NVIDIA GPUs in confidential computing mode).

It is everything a tenant and a Relying Party need on **their own** side:

- **verify** an attestation result: its signature, issuer, audience, nonce,
  lifetime, and that the key which signed it was born in an attested
  decision-plane guest;
- **sign what the tenant approves** (its policies, its whitelist, its
  enrolment credentials) with a key that never leaves the tenant's machine;
- **build, verify and register a confidential VM image** (cVM) from a QCOW2,
  and recompute its launch measurement locally;
- **release secrets** through the service, or keep them entirely on your side
  with your own share releaser;
- **drive the control plane** (tenants, policies, enclaves, secrets, audit)
  from Python or from the command line.

## Install

```bash
pip install occam-sdk               # verification, signing, the admin client
pip install 'occam-sdk[image]'      # adds sev-snp-measure, to recompute SEV-SNP measurements
```

Python 3.10 or later. One required dependency, `cryptography>=50.0.1`
(ES256, the AMD certificate chain, the tenant's signatures, ML-KEM-768). The
admin client uses the standard library only, so the SDK imposes no HTTP
client on your project.

## Verify a result

```python
from occam import VerifyOptions, audience_from_discovery, check_revocation, discover, fetch_jwks, verify

ISSUER = "https://<your oCCAM endpoint>/api"
doc = discover(ISSUER)                       # refused unless doc["issuer"] == ISSUER
audience = audience_from_discovery(doc)

result = verify(token, fetch_jwks(ISSUER),
                VerifyOptions(issuer=ISSUER, audience=audience, expected_nonce=None))
assert result.policy_result == "pass"
assert result.measurement in MY_TRUSTED_MEASUREMENTS   # compare the whole digest
assert not check_revocation(result).revoked
```

`verify` checks ES256 only, your issuer, your audience, the expiry and, when
you pass one, your nonce, and raises `VerificationError` naming the rule that
failed. To check **who** signed the result (a key born inside an attested
decision-plane guest, not one the operator holds), see
`occam.signer_evidence.verify_signer_evidence` and the guide below.

## What is in the package

| Module | What it does |
|---|---|
| `occam.verify` | verify a result; `require_signed_policy`, `require_gpu`, `require_snp_tcb`, release receipts, revocation lookups, discovery |
| `occam.signer_evidence` | verify the SEV-SNP evidence that binds the result-signing key to a decision-plane guest |
| `occam.client` (`OccamClient`) | the control plane's REST API: tenants, policies, whitelist, enclaves, secrets, audit, certificates |
| `occam.tenant_signing` | the tenant's key and everything it signs (policy set, whitelist) |
| `occam.enrolment_credential` | the credentials that admit a node into your tenant |
| `occam.image` | build, verify and register a confidential VM image |
| `occam.secret_wrap`, `occam.secret_split` | how a secret is wrapped to an enclave's key, and split 2-of-2 |
| `occam.share_releaser` | serve your half of a split secret, to attested enclaves only |
| `occam.release_statement`, `occam.release_log` | signed release statements and their append-only log |
| `occam.dp_bundle` | fetch and verify the decision plane's launch bundle, and recompute its measurement |
| `occam.gpu_binding`, `occam.policy_gpu` | GPU attestation bindings and policy parts |
| `occam.k8s`, `occam.k8s_node`, `occam.k8s_pod`, `occam.k8s_controller` | confidential Kubernetes nodes: images, pools, pod identity, revocation |
| `occam.ci_proxy`, `occam.ohttp`, `occam.hpke_xwing`, `occam.inference_node` | confidential inference: an OpenAI-compatible local proxy over HPKE (X-Wing) |
| `occam.tdx_measurement`, `occam.tdx_image` | Intel TDX: the TD measurement oCCAM approves (one SHA-384 over MRTD and RTMR0 to RTMR2) and the image digests it is computed from (kernel, initrd, ACPI tables). SEV-SNP needs no module of its own: its measurement is computed by `sev-snp-measure`, the `[image]` extra |
| `occam.firmware` | fetch and verify, by SHA-256, the published firmware (OVMF) a SEV-SNP or TDX launch measurement starts from |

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

Each takes `--help`.

## Documentation

The customer guide, from concepts to troubleshooting, with the full API
reference:
[the SDK guide](https://github.com/ovh/occam-sdk/blob/main/docs/sdk-python/README.md).
What changed in each version: [CHANGELOG.md](https://github.com/ovh/occam-sdk/blob/main/CHANGELOG.md).

## Security and contributing

Report a vulnerability privately, never in an issue:
[SECURITY.md](https://github.com/ovh/occam-sdk/blob/main/SECURITY.md).
How issues and pull requests are handled:
[CONTRIBUTING.md](https://github.com/ovh/occam-sdk/blob/main/CONTRIBUTING.md).

## Licence

Apache License 2.0 (`LICENSE`).
