---
title: "Getting started"
excerpt: "Three short tracks from nothing to a first success: verify a result offline in five minutes, call your tenant's API, then build a confidential VM"
updated: 2026-11-28
status: built
---

# Getting started

> **Status: built.** Track A runs offline from the installed package: its
> commands are run exactly as written here by the SDK's test suite, which
> compares their output with the output shown. Tracks B and C need a control
> plane and the credentials your operator gives you.

> **Alpha.** occam-sdk is in alpha, as the oCCAM service is: interfaces can
> still change between releases.

**This page is for** your first hour with the SDK. Pick the track that matches
what you have:

| Track | You need | You come out with |
|---|---|---|
| [A. Verify a result, offline](#a-verify-a-result-offline-5-minutes) | Python 3.10+, the SDK | a genuine AMD report and a signed result verified on your machine, no network |
| [B. Your tenant's API](#b-your-tenants-api) | the endpoint, a client id and secret from your operator | your enclaves listed and the newest result verified online |
| [C. A confidential VM](#c-a-confidential-vm) | B, plus a Linux machine with Docker and a TEE host | your own image measured, registered and attested |

Install the SDK first: `python -m pip install ovhcloud-occam` from PyPI, or
take the wheel of the release from the public repository,
`https://github.com/ovh/occam-sdk`, and check it against the `SHA256SUMS`
file published beside it, or run `python -m pip install .` in a checkout of
that repository ([Install](02-install-and-authenticate.md)):

```bash
sha256sum -c SHA256SUMS --ignore-missing         # ovhcloud_occam-1.1.0-py3-none-any.whl: OK
python -m venv .venv && . .venv/bin/activate     # Windows: .venv\Scripts\activate
python -m pip install ovhcloud_occam-1.1.0-py3-none-any.whl
python -c "import occam; print(occam.__version__)"   # 1.1.0
```

## A. Verify a result, offline (5 minutes)

The package ships sample vectors (`occam.testing`): a **genuine** AMD SEV-SNP
attestation report of an AMD EPYC 9135 (Turin) with the AMD certificates that
verify it, and an attestation result and a release receipt signed by a
**sample key**. Nothing leaves your machine and no operator is involved.

The sample key's private half is published, so anyone can sign with it. The
SDK hands its key set only to a caller that says it trusts it,
`trust_sample_key=True`: that is fine for learning and for your own tests,
never in production. A real result is verified against the decision plane's
key, which you take from its AMD-signed evidence (track B, step 3), never
from a sample.

Save this as `track_a.py` and run `python track_a.py`:

```python
import occam
from occam import signer_evidence, testing

v = testing.load_vectors()

# 1. A genuine AMD SEV-SNP report, verified to AMD's root key, which the SDK pins.
report = signer_evidence.verify_snp_report(v.amd_report, v.amd_vcek, v.amd_cert_chain)
print("AMD report verified:", report.product, "version", report.version)

# 2. A sample attestation result, signed by the published sample key.
s = v.sample
jwks = testing.sample_jwks(trust_sample_key=True)
options = occam.VerifyOptions(issuer=s["issuer"], audience=s["audience"], expected_nonce=s["nonce"])
result = occam.verify_result(s["result"], jwks, options, now=s["verify_at"])
print("result verified:", result.tee_type, result.policy_result, "measurement", result.measurement[:16] + "...")

# 3. One character changed in the signature: refused.
forged = s["result"][:-2] + ("A" if s["result"][-2] != "A" else "B") + s["result"][-1]
try:
    occam.verify_result(forged, jwks, options, now=s["verify_at"])
except occam.VerificationError as e:
    print("forged result refused:", e)

# 4. The release receipt: the decision plane's signed statement of a release.
r = s["release_receipt"]
receipt = occam.verify_release_receipt(r["token"], jwks, issuer=r["issuer"])
print("receipt verified:", receipt.kind, "of", r["secret_name"], receipt.names(r["secret_name"]))
```

Expected output:

```text
AMD report verified: Turin version 4
result verified: SEV_SNP pass measurement 5a5a5a5a5a5a5a5a...
forged result refused: no published key verifies this signature
receipt verified: share of 0123456789ab-root True
```

`cryptography` may also print a `CryptographyDeprecationWarning` about the
VCEK's serial number on standard error: AMD issues VCEKs whose serial is not
positive, which RFC 5280 disallows and `cryptography` still accepts.

What each step proved:

1. the report was signed by an AMD processor whose certificate chains to the
   AMD root key the SDK pins by its public key, not by its name;
2. the result was signed by the key you trusted, names your issuer and your
   audience, carries your nonce, and its policy passed (`verify_result`
   refuses a failed one unless you ask to inspect it); `now=` verifies the
   sample at the instant it was valid, since a result lives an hour;
3. any change to a signed byte is refused, with the rule that failed;
4. a release receipt verifies the same way, offline (it does not expire).

The sample also carries a composite result (an AMD SEV-SNP guest with two
NVIDIA GPUs): `v.sample["composite"]`, verified the same way, then
`occam.require_gpu(result, min_count=2)`. Your own tests can start an
in-process stub control plane: [Test your code](13-test-kit.md).

## B. Your tenant's API

From your operator: the **endpoint** (`https://<domain>`), your **OAuth
client id** (`occam-<your tenant>`) and its **secret** in a file only you can
read, and the **decision plane's measurement** you accept (from its launch
bundle, which `occam-dp-bundle` recomputes, or as published out of band:
[Verify results](04-verify-results.md#the-decision-planes-measurement)).

```python
import base64, json, pathlib
import occam
from occam import signer_evidence

ENDPOINT = "https://<domain>"            # the control plane your operator named
ISSUER = ENDPOINT + "/api"
DP_MEASUREMENT = "<96 hex>"              # the decision-plane build you accept

client = occam.OccamClient(
    ENDPOINT,
    client_id="occam-<your tenant>",
    client_secret=pathlib.Path("client_secret").read_text().strip(),
)

# 1. Your enclaves.
for e in client.list_enclaves():
    print(e["name"], e["tee_type"], e["status"])

# 2. The discovery document: public, no credential.
doc = occam.discover(ISSUER)
print(doc["name"], doc["region"], "results signed in:", doc["result_signer"])

# 3. The newest passing result, and the key that signed it, proved born in a
#    measured SEV-SNP guest. The kid is read from the result's header: each
#    decision-plane guest has its own key, and without the kid the service
#    answers with the evidence of whichever guest the request reaches.
newest = client.list_attestations(status="pass", latest=1)[0]
token = client.get_attestation_jwt(newest["id"])
kid = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))["kid"]
key = signer_evidence.verify_signer_evidence(
    signer_evidence.fetch_signer_evidence(ISSUER, kid),
    trusted_measurements=[DP_MEASUREMENT], expected_kid=kid)
jwks = json.dumps({"keys": [key.jwk]}).encode()      # this key, and only this key

# 4. The result, verified against that key.
result = occam.verify_result(token, jwks, occam.VerifyOptions(
    issuer=ISSUER, audience=occam.audience_from_discovery(doc), expected_nonce=None))
print("verified:", result.sub, result.tee_type, result.measurement)
```

Expected output, with your own names and values:

```text
my-vm SEV_SNP verified
oCCAM eu-west-gra results signed in: tee
verified: 0195...  SEV_SNP 3cfd...
```

A periodic result carries no nonce of yours, hence `expected_nonce=None`
above: it proves what the enclave was at its last attestation, and a captured
copy stays valid for its lifetime. To prove what it is **now**, ask the
workload for a result bound to a nonce you draw
(`occam.relying_party_nonce.new()`): the application inside the cVM obtains
it from its agent's socket (`examples/cvm_app.py`, below). If the discovery
document says `result_signer: okms`, step 3's evidence check does not apply: the key is held in
the operator's KMS and the JWKS is the only source (`occam.fetch_jwks`).

## C. A confidential VM

[Build a cVM image](10-build-a-confidential-vm-image.md) turns your Ubuntu
cloud QCOW2 into a confidential VM whose disks open only after it attests.
Have these ready before you start:

- track B working (an `OccamClient` that authenticates);
- your tenant key `tenant.pem` and its password, created on your machine
  (`occam-keys genkey --out tenant.pem --password-file tenant.pass
  --new-password`, [Install and authenticate](02-install-and-authenticate.md));
- signed policies on your tenant ([Enrol your enclave](03-enrol-your-enclave.md));
- the SDK installed with its `image` extra
  (`pip install "ovhcloud_occam-1.1.0-py3-none-any.whl[image]"`, or `pip install ".[image]"`
  in a checkout);
- a Linux machine with Docker that can run a `--privileged` container;
- the launch profile's firmware (`occam-image build --firmware` fetches and
  checks it) and the agent binary (`occam-agent fetch --cp https://<domain>
  --signing-key-sha256 <fingerprint> --out occam-agent`, checked against the
  signing-key fingerprint [What you pin](trust-anchors.md) publishes);
- an AMD SEV-SNP or Intel TDX host to boot the image on.

## What you need from your operator

Track A needs nothing but the package. For the rest, your operator gives
you:

- the **endpoint** (`https://<domain>`), your **tenant id** and an **OAuth
  client**: its id (`occam-<your tenant>`) and its secret. Every command and
  example that calls the API takes the client as `--client-id` and assumes
  none;
- the **agent package's signing-key fingerprint**, also published, with the
  endpoint of each region and the release log's key, in
  [What you pin](trust-anchors.md): compare what you are given with it.
  `occam-agent fetch --cp
  https://<domain> --signing-key-sha256 <fingerprint> --out occam-agent`
  downloads the agent package the control plane serves, verifies it against
  that fingerprint and writes the agent binary `occam-image build` takes;
- the **trust anchors** you pin and can check yourself: the published
  firmware (`occam-firmware list`, `fetch`, `verify`), the decision plane's
  measurement (`occam-dp-bundle` recomputes it from the published launch
  bundle) and the release key, with which `occam-release-log` verifies the
  log of the decision plane's releases
  ([Verify results](04-verify-results.md#the-decision-planes-measurement)).

What the SDK does not hand you today:

- **No builder container is published.** `occam-image build
  --build-container` builds it on your machine, from the files the package
  carries.
- **Booting a cVM needs a TEE host**, an AMD SEV-SNP or Intel TDX server.
  `occam-host audit` checks one and `occam-host configure` prepares its
  operating system; `occam-host scripts --out DIR` writes the host scripts
  and the launcher `image-guest.sh` the package carries
  ([Check and prepare a TEE server](../attestation-service/how-to/check-and-prepare-a-server.md)).
- **The confidential Kubernetes node binaries and the inference gateway are
  not distributed in a release yet.** `occam-k8s node-image build` and
  `python -m occam.inference_node apply` take them as files, each held to
  the SHA-256 the SDK pins: ask your operator for them.
- **`--key-mode okms` is experimental**: it has never run against an
  OVHcloud OKMS.

## Where next

- [Concepts](01-concepts.md), then the [kit](README.md) in order.
- The runnable examples in the SDK's `examples/` directory: a Relying Party
  check in a web service (`relying_party_web.py`), an application inside the
  cVM reading its secrets and asking its agent for a nonce-bound result
  (`cvm_app.py`), the revocation stream (`revocation_consumer.py`), the audit
  export (`audit_export.py`), credential renewal and tenant CA rotation
  (`rotate_and_renew.py`), a pod in confidential Kubernetes
  (`k8s_pod_identity.py`), a confidential inference client
  (`inference_client.py`), a CI job (`ci/github-actions.yml`).
- [Test your code](13-test-kit.md): `occam.testing`, the vectors and the stub
  control plane.
