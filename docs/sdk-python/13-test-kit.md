---
title: "Test your code: occam.testing"
excerpt: "The offline vectors the package ships and an in-process stub control plane, to test a Relying Party, a tenant tool or a cVM application without a control plane"
updated: 2026-12-05
status: built
---

# Test your code: `occam.testing`

> **Status: built.** The vectors and the stub ship in the package and are
> exercised by the SDK's own test suite, the runnable examples included. The
> stub is a test double: nothing it signs means anything outside your tests.

**This page is for** a team writing tests for code that uses the SDK: a
Relying Party, a tool that drives your tenant, an application inside a cVM.
Two things, both in the installed package, no network:

- **vectors**: a genuine AMD SEV-SNP report with the AMD certificates that
  verify it, and results signed by a published sample key;
- **a stub control plane**: an HTTP server on `127.0.0.1` that answers the
  routes your code calls, in the service's shapes.

## The vectors

```python
from occam import testing

v = testing.load_vectors()
v.amd_report, v.amd_vcek, v.amd_cert_chain   # a genuine SEV-SNP report (AMD EPYC 9135, Turin), DER VCEK, PEM chain
v.sample["result"], v.sample["composite"], v.sample["release_receipt"]
jwks = testing.sample_jwks(trust_sample_key=True)   # the sample key's key set
```

| Vector | What it is | Verify it with |
|---|---|---|
| `amd_report`, `amd_vcek`, `amd_cert_chain` | a report an AMD processor signed, its VCEK and the ASK/ARK chain, as AMD's KDS serves them | `occam.signer_evidence.verify_snp_report(...)` |
| `sample["result"]` | an SEV-SNP attestation result, profile v2, nonce `sample["nonce"]` | `occam.verify_result(token, jwks, VerifyOptions(...), now=sample["verify_at"])` |
| `sample["composite"]` | a composite result with two NVIDIA GPUs, profile v3 | the same, then `occam.require_gpu(result, min_count=2)` |
| `sample["release_receipt"]` | a release receipt for the share of `0123456789ab-root` | `occam.verify_release_receipt(token, jwks, issuer=...)` |
| `release_log` | RFC 9162 release log vectors (test keys) | `occam.release_log` |

The sample key's private half is published, which is why `sample_jwks`
refuses to return it unless you pass `trust_sample_key=True`. The genuine
report is not bound to the sample key: a decision plane binds its own key to
its own report, which no sample can reproduce without the hardware. Results
expire after an hour: verify the samples at `now=sample["verify_at"]`. The
[getting-started page](00-getting-started.md#a-verify-a-result-offline-5-minutes)
runs them.

## The stub control plane

```python
import occam
from occam import testing

def test_my_relying_party():
    with testing.StubControlPlane() as cp:
        enclave = cp.add_enclave(name="my-vm", measurement="ab" * 48)
        token = cp.issue_result(enclave["id"], nonce="bm9uY2UtMDAwMDAx")
        result = occam.verify_result(token, cp.jwks, cp.verify_options("bm9uY2UtMDAwMDAx"))
        assert result.measurement == "ab" * 48

def test_my_tenant_tool():
    with testing.StubControlPlane() as cp:
        cp.add_enclave(name="my-vm")
        client = occam.OccamClient(cp.url, client_id=cp.client_id, client_secret=cp.client_secret)
        assert [e["name"] for e in client.list_enclaves()] == ["my-vm"]
```

What it serves, on plain HTTP to `127.0.0.1` (the SDK admits http to a
loopback address; a public helper such as `occam.discover` needs
`allow_http=True`):

| Route | Answers |
|---|---|
| `POST /auth/realms/occam/protocol/openid-connect/token` | a token for `cp.client_id` and `cp.client_secret` only; as Keycloak answers, `invalid_client` for another client id and `unauthorized_client` for a wrong secret |
| `GET /api/.well-known/attestation-service`, `/jwks.json` | the discovery document (`result_signer` `okms`) and the stub's key set |
| `GET /api/.well-known/revocations/{jti}` | `not_listed`, or `revoked` after `cp.revoke(enclave_id)` |
| `GET /api/v1/enclaves[/{id}]` | the enclaves `cp.add_enclave` added, paginated |
| `GET /api/v1/attestations`, `/{id}/jwt` | one record per `cp.issue_result`, newest first with `latest=` |
| `GET /api/v1/revocations`, `/revocations/stream` | the revocations, and an event stream that replays them then closes |
| `GET`, `PUT`, `DELETE /api/v1/secrets[/{name}]` | the service's rule on whole and shared secrets (`acknowledge_operator_access`) |
| `POST /api/v1/secrets/{name}/release` | the value (unwrapped) on a result the stub issued, passed, not expired, not revoked; the same 403 otherwise |
| `GET /api/v1/audit`, `/audit/export.csv` | an entry per secret stored, released or refused, and per export |

Useful handles: `cp.url`, `cp.issuer`, `cp.jwks`, `cp.verify_options(nonce)`,
`cp.client(**kw)` (an authenticated `OccamClient`), `cp.add_enclave(...)`,
`cp.issue_result(enclave_id, nonce=..., policy_result="pass")`,
`cp.revoke(enclave_id, reason=...)`, `cp.fail(method, path, status, times)`
(the next requests answer that status: test your retries), `cp.requests`
(every request served).

What it is not: it verifies no evidence, holds no TEE key and offers no
signer evidence (`result_signer` is `okms`); a release returns the value in
the clear, where the service wraps it to the enclave's key. Test your
verification of the signer evidence with the genuine report above and your
own code's error paths, never with the stub.

## Timeouts, retries and an unreachable server

`OccamClient(endpoint, ..., timeout=30, retries=0, rate_limited_waits=2)`:
`timeout` bounds each request; `retries` sends an idempotent request (`GET`,
`HEAD`, `PUT`, `DELETE`) again when no answer came or the answer was 502,
503 or 504, the waits doubling from half a second. A `POST` (a release, a
revocation, an issuance) is sent again, within `retries`, only on a 503
whose `error_code` is `OCCAM_ERR_016` or `OCCAM_ERR_011`, the two answers
that say the service did nothing; any other answer to a `POST` is raised at
once.

`rate_limited_waits` is counted apart and applies with `retries=0`: a
request refused **429** waits for the answer's `Retry-After` (at most 120 s,
60 s when it names none) and is sent again, whatever its method, a `POST`
included, since the limiter refuses before any handler runs. By default a
call can therefore wait two minutes twice before the 429 is raised: pass
`rate_limited_waits=0` in a test that must not wait, or where your own code
handles the 429.

A `DELETE` sent again that answers 404 after an attempt whose answer was
lost (the request sent and no answer read, or a 504) is reported as done
and marked `answer_lost: True`, an inference and not the service's answer;
a 404 in any other case stays `NotFound`
([API reference](06-api-reference.md#timeouts-retries-occamconnectionerror)).

A server that cannot be reached raises
`occam.OccamConnectionError` (status 0), a subclass of both `ApiError` and
`AuthError`, the classes code written before it already catches:

```python
client = occam.OccamClient(endpoint, client_id="occam-<your tenant>", client_secret=secret, retries=2)
try:
    client.list_enclaves()
except occam.OccamConnectionError:
    ...   # not reached: retry later
except occam.ApiError as e:
    ...   # the service answered and refused: e.status, e.error_code
```

## Examples that use it

The SDK's `examples/` directory, each run by the SDK's tests against the
stub or a fake:

| Example | What it shows |
|---|---|
| `relying_party_web.py` | a web service (standard library) that serves a route only to an attested workload: a nonce, the result bound to it, the measurement you accept |
| `cvm_app.py` | inside the cVM: read `/run/occam/secrets/<name>`, ask the agent's socket for a result bound to a nonce, prove itself to the service above |
| `revocation_consumer.py` | follow the revocation stream, reconnecting with `Last-Event-ID`, the durable list read again at each reconnection |
| `audit_export.py` | export the audit log to CSV and fail when the file was truncated |
| `rotate_and_renew.py` | renew enrolment credentials before they expire, rotate the tenant CA |
| `k8s_pod_identity.py` | a pod's attested identity in confidential Kubernetes, both ends |
| `inference_client.py` | a question through the confidential inference proxy, OpenAI API |
| `ci/github-actions.yml` | a CI job: `occam-image verify`, then a Relying Party check of the deployed workload |
