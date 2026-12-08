# occam-sdk documentation

Start with the **SDK guide**, then use the **service reference** when you
need the details of what the service checks and answers.

## The SDK guide

[sdk-python/README.md](sdk-python/README.md): what you are handed, who does
what, and the path from an empty tenant to a verified enclave and a released
secret. Start with [Getting started](sdk-python/00-getting-started.md), the
shortest path to a first verified result, then the chapters:

1. [Concepts](sdk-python/01-concepts.md)
2. [Install and authenticate](sdk-python/02-install-and-authenticate.md)
3. [Enrol your enclave](sdk-python/03-enrol-your-enclave.md)
4. [Verify results](sdk-python/04-verify-results.md)
5. [Release secrets](sdk-python/05-release-secrets.md)
6. [API reference of the SDK](sdk-python/06-api-reference.md)
7. [Troubleshooting](sdk-python/07-troubleshooting.md)
8. [Limits and guarantees](sdk-python/08-limits-and-guarantees.md)
9. [Bind a node's disk](sdk-python/09-bind-a-node-disk.md)
10. [Build a confidential VM image](sdk-python/10-build-a-confidential-vm-image.md)
11. [Kubernetes nodes](sdk-python/11-kubernetes-nodes.md)
12. [Confidential inference proxy](sdk-python/12-confidential-inference-proxy.md)
13. [Test kit](sdk-python/13-test-kit.md)

**[What you pin](sdk-python/trust-anchors.md)**: the endpoint of each region,
the agent package's signing key, the release log and its key, published here
rather than by the service, so that you check the service against them.

## The attestation service

What the service is and how to use it, independently of the language:

- [Overview](attestation-service/overview.md),
  [concepts](attestation-service/concepts.md),
  [quickstart](attestation-service/quickstart.md),
  [FAQ](attestation-service/faq.md);
- task guides under [attestation-service/how-to/](attestation-service/how-to/);
- the reference: [REST API](attestation-service/reference/api-reference.md)
  (and [openapi.json](attestation-service/reference/openapi.json)),
  [attestation result claims](attestation-service/reference/attestation-result-claims.md),
  [EAT profile](attestation-service/reference/eat-profile.md),
  [keys and trust](attestation-service/reference/keys-and-trust.md),
  [trusting the verifier](attestation-service/reference/trusting-the-verifier.md),
  [TEE support](attestation-service/reference/tee-support-matrix.md),
  [limitations](attestation-service/reference/limitations.md).

The sources of each deployed version of the service's decision plane, with
the procedure that rebuilds its binaries byte for byte, are in the public
repository [github.com/ovh/occam-transparency](https://github.com/ovh/occam-transparency)
(one tag `dp-<first 12 hex of the measurement>` per version):
[Verify the decision plane](attestation-service/how-to/verify-the-decision-plane.md)
says what that proves.

## What works today

[as-built/what-works-today.md](as-built/what-works-today.md) says what has
been observed working, [as-built/known-gaps.md](as-built/known-gaps.md) what
is not there yet, and
[as-built/capability-matrix.md](as-built/capability-matrix.md) both side by
side.
