# Changelog

All notable changes to `occam-sdk`. The format follows
[Keep a Changelog](https://keepachangelog.com/), and versions follow
[Semantic Versioning](https://semver.org/).

## Unreleased

Nothing yet.

## 1.1.0

The first public release.

### Verification (Relying Party)

- `occam.verify`: ES256 attestation results checked against your issuer,
  audience, nonce and expiry; typed claims (`AttestationResult`), SEV-SNP and
  TDX TCB details, GPU claims.
- `require_signed_policy`, `require_gpu`, `require_snp_tcb`: hold a result to
  a policy your tenant signed, to verified GPUs, to your own SEV-SNP TCB
  floor.
- `occam.signer_evidence`: verify that the key which signed a result was born
  in an attested decision-plane guest (SEV-SNP evidence to AMD's root).
- Revocation lookups for results and agent certificates, discovery,
  release receipts, the published result lifetime.

### Tenant side

- `occam.tenant_signing`: the tenant's key and the signed policy set and
  whitelist; `occam.enrolment_credential` and `occam-credential`.
- `OccamClient`: the control plane's REST API (tenants, policies, whitelist,
  enclaves, secrets, audit, certificates, firmware).
- `occam.secret_wrap` (HPKE with X-Wing, post-quantum) and `occam.secret_split`.

### Confidential VM images

- `occam-image`: build a confidential VM image from a QCOW2 (encrypted and
  integrity-protected root, LUKS2 data volume, optional plain volumes),
  verify it, recompute its launch measurement, register it, and serve its
  keys; key modes `whole`, `split`, `customer` and `okms`.
- `occam-share-releaser`: serve your share of split secrets to attested
  enclaves only, optionally bound to a release log.
- `occam.release_statement`, `occam.release_log`, `occam.dp_bundle`: signed
  release statements, their append-only log, and the decision plane's launch
  bundle recomputed on your machine.

### Confidential Kubernetes and inference

- `occam-k8s`, `occam.k8s_node`, `occam.k8s_pod`, `occam-k8s-controller`:
  pools of confidential Kubernetes nodes, attested pod identity, signed join
  and network secrets, revocation handling.
- `occam-ci-proxy`, `occam.ohttp`, `occam.hpke_xwing`: an OpenAI-compatible
  local endpoint whose requests are encrypted end to end to an attested
  inference VM.
