---
title: "Confidential inference from an OpenAI client"
excerpt: "occam-ci-proxy: an OpenAI-compatible API on 127.0.0.1 that verifies the inference VM, then encrypts each request end to end to a key born in it - your client changes only its base_url"
updated: 2026-12-03
status: built
---

# Confidential inference from an OpenAI client

> **Status: built; the command not yet run against a real gateway.**
> `occam-ci-proxy` is built and tested against a stub gateway. Its Python classes
> (`occam.ci_proxy.ProxyPolicy` and `Proxy`) have been run once against a
> real inference gateway on NVIDIA HGX B300 hardware: the gateway's key
> accepted (an Intel TDX TD with eight GPUs, `UpToDate`), a question
> answered sealed end to end, and nothing sent when another image
> measurement was pinned (`measurement`, `502`). That gateway was not inside
> a measured image and was reached over plain HTTP, which the command
> refuses (`--gateway` is `https://` only). The wire protocol is
> `occam-ci/v1`. Nothing on this page is in production.
>
> **Post-quantum.** The one suite is MLKEM1024-P384 (HPKE KEM `0x0051`, a
> hybrid of ML-KEM-1024 and P-384), HKDF-SHA384, AES-256-GCM: a recording
> of your requests stays closed as long as either half holds. There is no
> fallback: neither X-Wing (ML-KEM-768 and X25519) nor DHKEM(P-256) is
> accepted by the gateway or the proxy; the proxy refuses a gateway
> publishing either (`key_suite`). Built and tested, not yet run against a deployed
> gateway; the run on B300 hardware described above was made with X-Wing.

**This page is for** a developer whose application already calls an
OpenAI-compatible API and who must send prompts to a model running in a
confidential VM without the operator, or anything on the way, reading them.

## In two minutes

1. Install the SDK with its `ci` extra (now empty, kept so that this line
   still works; MLKEM1024-P384 needs `cryptography` with ML-KEM-1024, which
   every wheel of the SDK's floor has):

   ```
   pip install 'ovhcloud_occam-<version>-py3-none-any.whl[ci]'     # the release's wheel; or '.[ci]' in a checkout
   ```

2. Start the proxy on your own machine, with the values you pin (below):

   ```
   occam-ci-proxy --gateway https://<inference gateway> \
     --issuer https://<domain>/api --audience <audience> \
     --decision-plane-measurement <96 hex> \
     --image-measurement <96 hex> \
     --tee-type TDX_WITH_NVIDIA_GPU --tcb-status UpToDate --require-gpu 8
   ```

   `--check` verifies the gateway once, prints the verdict and exits.

3. Point your client at it. Only `base_url` changes:

   ```python
   from openai import OpenAI

   client = OpenAI(base_url="http://127.0.0.1:8088/v1", api_key="<your inference API key>")
   answer = client.chat.completions.create(
       model="<model>", messages=[{"role": "user", "content": "Hello"}]
   )
   ```

Served: `GET /v1/models`, `POST /v1/chat/completions`, `POST
/v1/completions`, `POST /v1/embeddings`. The proxy listens on a loopback
address only.

Streaming (`stream=True` on a chat or a completion) is in occam-sdk
1.1.0, and needs an inference gateway that supports it; an SDK without
streaming support refuses it with a `400` before anything leaves your
machine. The gateway answers the server-sent
events as a chunked OHTTP response (`draft-ietf-ohai-chunked-ohttp-05`), each
chunk sealed to your request's own context and numbered; the proxy writes the
events to your client as each chunk opens. If the stream is cut on the way
(the ingress, a dropped connection), or a chunk does not open (altered, out
of order), the proxy ends your client's stream with one `event: error`
(`stream_truncated`, `stream_refused`) and closes it: a cut stream is never
handed to you as a complete answer, also when a connection closes inside
the HTTP transfer itself, before its last chunk. Built and tested, not yet run against a deployed
gateway.

## What it checks before it sends anything

For each key it encrypts to, and before the first byte of a request is sent:

| Check | Refusal code |
|---|---|
| At least one decision-plane and one image measurement are pinned by value or named by a valid release statement | `pins` |
| The gateway's key uses the one accepted suite: MLKEM1024-P384 (KEM `0x0051`), HKDF-SHA384, AES-256-GCM (X-Wing `0x647a` and DHKEM(P-256) are not accepted) | `key_suite`, `key_config` |
| The key is not past its `not_after` | `key_expired` |
| An attestation result is asked with a nonce the proxy has just drawn, bound to the key configuration and its `not_after` | `gateway`, `binding` |
| The key that signed the result was born in the oCCAM decision plane: its SEV-SNP report verified to AMD's root, a decision-plane measurement you pinned, the key bound to the report. The control plane's published key set is never used | `signer` |
| The result's signature, issuer, audience and expiry; its nonce is the binding of **this** key configuration with **your** nonce, so the result is about the key you are about to encrypt to, and was produced after you asked | `result`, `eat_nonce` |
| The result is at most 120 seconds old | `stale` |
| Its TEE type, its image measurement, its TCB status and policy verdict are the ones you accept (and its policy, if you pin one) | `tee_type`, `measurement`, `tcb_status`, `policy_result`, `policy_id` |
| With `--require-gpu N`: a composite result whose GPUs NVIDIA's attestation accepted, at least N of them | `gpu` |
| The result is not revoked; an unanswered lookup refuses too | `revoked`, `revocation_unknown` |

A refusal is answered to your application as HTTP `502` with
`{"error": {"code": "<refusal code>", ...}}`, and nothing of your request is
sent. The proxy verifies the key again every 60 seconds, at its `not_after`,
and after any gateway error.

Then each request (its body and your `Authorization` header, nothing else)
is encrypted with Oblivious HTTP (RFC 9458) to that key, and the answer is
decrypted with the state of that request only. On the network, and at the
operator's ingress, only ciphertext travels.

## Your API key

The inference gateway checks your API key itself, inside the encrypted
request: the operator's ingress never sees it, and the inference server
behind the gateway never receives it. The gateway holds only the SHA-256
fingerprints of the keys the image's owner accepts. Its answers, relayed by
the proxy as they come:

| Status | `code` | Meaning |
|---|---|---|
| `401` | `api_key_missing` | no `api_key` given, or not one the gateway reads (1 to 512 visible ASCII characters) |
| `401` | `api_key_refused` | the key is not on the owner's list |
| `503` | `api_keys_unavailable` | the gateway has no list it can read: it serves no one until the owner fixes it, or, when the agent removed the list after two failed refreshes in a row, until a refresh claims it again |

The image's owner makes a key and its list with `python -m occam.ci_api_keys
new --list keys.txt` (the key printed once, the list holding only its
fingerprint) and stores the list as the image's application secret
`ci-api-keys`; a key added or removed takes effect at the agent's next
refresh of the list, within an hour (the recipe's `OCCAM_SECRET_REFRESH_SECS`,
3600 s), without a new image. When a refresh cannot claim the list again (the
release refused or out of reach, the secret deleted, a list the agent
refuses), the previous list stays in force for that interval only: after two
failed refreshes in a row the agent removes the list, and the gateway answers
every request `503 api_keys_unavailable` until a refresh claims it again. A
key removed therefore stops working within two intervals (two hours) at most,
at the cost of the gateway's availability while the list cannot be claimed.
This bound holds from the agent package that carries it on; an older agent
keeps the previous list for as long as its refreshes fail. The gateway of an image whose recipe was applied with
`--no-api-keys` (a public demonstration) checks none.

**The list is signed by the image's owner** (since occam-sdk 1.1.0): the
image's recipe pins the owner's tenant key
(`python -m occam.inference_node apply ... --policy-signer <RFC 7638
thumbprint>`, required when the image carries API keys), and the image's
agent takes a list only signed by that key for that image, at an epoch above
the last it took; an unsigned, foreign or older list is refused and the
previous one kept (until the second refusal in a row, when the list is
removed as above), so the host that carries a releaser cannot impose its own
list. `occam-image register --secret-value ci-api-keys=FILE` signs the list
with `--key` before it is stored (or `python -m occam.ci_api_keys sign`);
`--ci-api-keys-unsigned` stores it as given, only for an image built before
1.1.0, whose agent takes the list as is. Verified on real hardware: an
image built with `--policy-signer` took its signed list, then refused an
unsigned one and kept the previous list.

## The values you pin

| Option | What it is | Where it comes from |
|---|---|---|
| `--issuer` | the control plane's issuer, `https://<domain>/api` | the operator |
| `--audience` | the audience its results name | the discovery document, `https://<domain>/api/.well-known/attestation-service` (`audience`) |
| `--decision-plane-measurement` | the measurement of the decision plane whose signing keys you accept | a build you reproduced, or the value the operator publishes; every deployment of oCCAM changes it, so update it then |
| `--image-measurement` | the measurement of the inference image | the image's owner, who built and registered it |
| `--tee-type`, `--tcb-status` | what you accept: `TDX_WITH_NVIDIA_GPU` or `SEV_SNP_WITH_NVIDIA_GPU` with GPUs, `TDX` or `SEV_SNP` without; `UpToDate`, and `NotPublished` for SEV-SNP | your decision |
| `--require-gpu`, `--gpu-hwmodel` | the fewest GPUs, and the chips you accept | your decision |
| `--refuse-advisory ID` (optional, repeatable) | accept the inference VM only when its platform meets this security bulletin, `AMD-SB-3059` for instance (`occam.verify.require_tcb_posture`, refusal rule `tcb_posture`). On an Intel TDX VM an `INTEL-SA` advisory is judged against the level that fixes it on the VM's platform (Intel advisories since baseline revision 3; this SDK ships revision 4); a result of an older service named Intel's verdict, its advisories each `behind` | your decision |
| `--require-posture current` (optional) | accept only a platform current on every bulletin of the baseline the SDK ships (on Intel TDX: every Intel entry of the baseline met, an FMSPC it does not cover `unknown` and refused; a result of an older service, which named Intel's verdict, is current only when that verdict is `UpToDate` and lists no advisory) | your decision |
| `--show-advisories` (optional) | name each accepted key's advisories in the proxy's log; refuses nothing | off |
| `--min-dp-snp-tcb BL,TEE,SNP,UCODE[,FMC]` (1.1.0, optional) | a floor for the decision plane's own SEV-SNP evidence: its committed and launch TCB and its VCEK's level | your decision; without it no such floor applies |
| `--policy-id` (optional) | the policy the result must name | the image's owner |

Nothing defaults to acceptance: each measurement is pinned by value or named
by a release statement (below), and a missing or malformed pin stops the
proxy at start.

## What it does not prove

- That the gateway's private key never left the VM: the result proves that a
  VM of the measurement you pinned asked, just now, for a verdict over this
  key. That the gateway keeps its key in memory is a property of its
  measured code, which the image's owner publishes for review.
- Anything about your network address: the operator still sees which
  address sends requests, when, and how large they are.
- Freshness between two verifications: a key is used for up to 60 seconds
  after the result that vouched for it.

## Following a new deployment: release statements

Every deployment of oCCAM changes the decision plane's measurement. Instead
of pinning it by value, you can pin the operator's release key and point the
proxy at the signed release statements it publishes:

```
occam-ci-proxy ... --release-key release-key.pem --release-statements statements/
```

The statements (`*.dsse.json`) are read again at every verification. The
decision-plane and image measurements a statement names are accepted once
its signature verifies under the key you pinned; a statement that does not
verify widens nothing and is named in the proxy's log. Values pinned by
value stay accepted beside them.

The proxy reads statements, not the release log: copy the statements of the
public log (`https://<storage-host>/release-log/entries/`, under the address the discovery
document's `release_log` key gives, each a statement byte for byte;
`occam-release-log fetch` verifies the copy first) into that directory. A
statement only the log has is one shown to every reader; the proxy itself
does not check that a statement is in the log.
