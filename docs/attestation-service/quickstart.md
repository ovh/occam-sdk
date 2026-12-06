---
title: "oCCAM - Quickstart"
excerpt: "One cVM enrolled, judged by a policy you signed, and its signed result validated the way a Relying Party would"
updated: 2026-12-01
status: built
---

# Quickstart

> **Status: built.** This is the path of the
> [Python SDK kit](../sdk-python/README.md), condensed, and every step ran
> through the SDK against the deployed control plane on real SEV-SNP hardware
> (observed on an EPYC 9135 Turin, from a fresh install): the
> service computed an image measurement equal to what the silicon reported,
> signed policies and gate 2 were enabled from the tenant's own machine, the
> enclave reached `verified` under the signed policy, and the Relying Party
> check accepted the genuine result and refused a tampered token and a
> foreign build - with `result_signer = tee` and two decision-plane guests
> too. The enrolment credential of step 5, which a new tenant requires,
> was added to the path afterwards. What is not part of this path
> yet is under
> [Not yet available](#not-yet-available).

**Why:** on an ordinary cloud machine, whoever runs the host can see what
you send it: your data, your keys, your prompts. You would take the
operator's word, ours included, that nobody looks. A cVM's memory is
encrypted by the processor, and its chip signs a measurement, a fingerprint,
of what booted. That fingerprint matters only once it is compared with a
value you chose: this page makes oCCAM compare it with the measurement you
signed, and lets anyone check the signed answer without trusting oCCAM's
operator.

**Objective:** register a cVM with oCCAM, have its attestations
judged by a policy **you** signed, obtain a signed attestation result, and
validate it the way a Relying Party would. About thirty minutes once you have
a measured image.

This page follows an **AMD SEV-SNP** guest. An **Intel TDX** guest takes the
same steps, with a TD measurement in step 3
([Enroll a TEE node - Intel TDX](how-to/enroll-a-tee-node.md#intel-tdx)); a
whole VM image whose disks open only after it attests is
[`occam-image`](how-to/build-a-confidential-vm-image.md).

```text
  1 discover ──► 2 SDK + tenant key ──► 3 measure image ──► 4 sign policies + whitelist
                   (your machine)          (service computes    (your key, your machine,
                                            the digest)          in the order that refuses nothing)
                                                                          │
                                                                          ▼
  8 decision-plane key ◄── 7 validate result ◄── 6 enrolled → verified ◄── 5 install agent
    (tee mode, by kid)       (Relying Party)       (agent attests)          (in the guest)
```

## Requirements

**From the operator** - none of it secret except the client secret:

- the **endpoint** for your region, e.g. `https://<domain>`,
  `$OCCAM` below;
- your **tenant id** (a UUID, `$TENANT`) and an **OAuth client id and secret**
  whose service account carries that `tenant_id` - one the operator made
  with its onboarding tool is named
  `occam-<your tenant>`. Pass your client id as `client_id=` below and as
  `--client-id` to the tools: the SDK requires it and assumes no client;
- the **agent signing-key fingerprint** the operator's deployment printed, to
  pin the agent package (`$OCCAM_SIGNING_KEY_SHA256` below);
- the region name, `eu-west-gra`, lower case.

**On your side:**

- **your own machine** - not one oCCAM runs on - with Python 3.10 or later,
  `curl` and `jq`. The tenant key is created and kept there;
- an **SNP host** where `sudo occam-host audit` (the SDK's, see
  [Check and prepare a TEE server](how-to/check-and-prepare-a-server.md))
  prints
  `oCCAM READY - TEE type: SEV_SNP`;
- a guest image launched by **measured direct boot** (AmdSev OVMF, QEMU
  `-kernel`/`-initrd`/`-append` with `kernel-hashes=on`), with the agent
  inside the initrd, so the measurement covers your kernel, initrd, command
  line and agent, not only the firmware. See
  [Put the agent inside the measurement](how-to/measure-the-agent.md).

**Tested reference platform** - the SEV-SNP host the service is observed on:

| | |
|---|---|
| CPU | AMD EPYC 9135 (Turin), 1 socket |
| Host OS / kernel | Ubuntu 24.04.5 LTS, kernel `7.0.0-38-generic` (an SNP host needs 6.11 or later), command line `mem_encrypt=on kvm_amd.sev=1 kvm_amd.sev_es=1` - **never `iommu=pt`**, which turns SEV-SNP off |
| SEV firmware | API 1.58 build 6 |
| Guest stack | QEMU 10.0.0; OVMF AmdSev **RELEASE**, edk2 `edk2-stable202611` (`556dcfb466`), SHA-256 `9bc9ce1f…28e6` |

Other hardware may work; none has been tried.

## 1. Discover the service

```bash
# your machine
curl -s "$OCCAM/.well-known/attestation-service" \
  | jq '{issuer, audience, jwks_uri, revocation_uri, result_signer, signer_evidence_by_kid_uri}'
```

Expected output (shape; your values differ):

```json
{
  "issuer": "https://<domain>/api",
  "audience": ["https://<domain>/api"],
  "jwks_uri": "https://<domain>/api/.well-known/jwks.json",
  "revocation_uri": "https://<domain>/api/.well-known/revocations/{jti}",
  "result_signer": "tee",
  "signer_evidence_by_kid_uri": "https://<domain>/api/.well-known/signer-evidence?kid={kid}"
}
```

Keep `issuer` and `audience` - a Relying Party pins both. **`issuer` is not
`$OCCAM`**: it carries an `/api` suffix by default, and a Relying Party that
guesses refuses every token. `audience` is a **list** (by default
`[issuer]`). `result_signer` says whether results are signed by an OKMS key
(`okms`) or by keys born in measured SEV-SNP guests (`tee`, step 8). The same
document lists `tee_types_verified` (`SEV_SNP`, `TDX`) and, separately, the
CPU+GPU types admitted with GPUs NVIDIA's NRAS verified
(`tee_types_gpu_not_observed`, a name kept from before a composite
attestation was first observed, with eight B300 under Intel TDX) and the
refused ones (`tee_types_refused`).

## 2. Install the SDK, authenticate, create your tenant key

`occam-sdk` 1.1.0 is not published on PyPI yet: install it from the public
repository, `https://github.com/ovh/occam-sdk`, as the release's wheel
checked against the `SHA256SUMS` file published beside it, or with
`pip install .` in a checkout. Its
one dependency is `cryptography>=50.0.1`; Python 3.10 or later. Details in
[Install and authenticate](../sdk-python/02-install-and-authenticate.md).

```bash
# your machine
python -m venv .venv && . .venv/bin/activate        # Windows: .venv\Scripts\activate
sha256sum -c SHA256SUMS --ignore-missing                  # occam_sdk-1.1.0-py3-none-any.whl: OK
python -m pip install occam_sdk-1.1.0-py3-none-any.whl    # or: python -m pip install . from a checkout of occam-sdk
python -c "import occam; print(occam.__version__)"  # 1.1.0
```

```python
# your machine
# tenant.pass: the key's password, one line, 0600 - e.g. `openssl rand -base64 24 > tenant.pass`
import os
from pathlib import Path
from occam import OccamClient
from occam import tenant_signing as ts

client = OccamClient(os.environ["OCCAM"],                          # the endpoint you were given
                     client_id="<your client id>",                  # required: your OAuth client
                     client_secret=open("client_secret").read().strip())  # a 0600 file
client.authenticate()                                               # AuthError now, on a wrong secret
print(client.list_tenants())                                        # your tenant, and only yours

key = ts.generate_key()                                             # P-256; it never leaves this machine
fd = os.open("tenant.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as fh:
    fh.write(ts.private_key_pem(key, password=Path("tenant.pass").read_text().strip().encode()))
print("signer:", ts.signer_thumbprint(key))                         # what Relying Parties pin
```

The tools of steps 4 and 5 read that password from `tenant.pass`
(`--key-password-file`).

`OccamClient` uses the `client_credentials` grant against
`{endpoint}/auth/realms/occam/protocol/openid-connect/token` and renews the
token 60 seconds before it expires; `username=`/`password=` use the password
grant instead (the operator's route). A tenant-scoped token acts on its own
tenant only. Without `client_secret`, the SDK reads `OCCAM_CLIENT_SECRET`
from the environment; prefer the file, which no child process inherits.
**Do not register the key yet**: registering it switches the tenant to
signed policies at once.

## 3. Have the service compute the image measurement

```python
# your machine, with the image artefacts
m = client.compute_measurement(
    "OVMF.fd",
    kernel="vmlinuz-measured", initrd="initrd-measured.img",
    cmdline="<exactly the -append the guest will get>",
    vcpus=4, vcpu_type="EPYC-v4",            # exactly QEMU's -smp and -cpu
)
print(m["mrenclave"], m["covers"])           # 96 hex; "OVMF, kernel, initrd, cmdline, VMSA"
```

`POST /api/v1/enclaves/mrenclaves/compute` receives the OVMF raw and the
SHA-256 of the kernel and initrd (the SDK hashes them locally), computes the
SEV-SNP launch digest, and stores **all 48 bytes** on your whitelist with
`source = build`, the value the verifier compares; `mrenclave` is its 96 hex,
and `digest_full` is kept equal to it. The response also carries
`transcript`, every intermediate value, to compare line by line with
`sev-snp-measure` if your own computation disagrees. If `covers` says
`OVMF and VMSA only - no kernel, no initrd, no agent`, you omitted the kernel
and the value constrains nothing you care about. A node's own report of its
measurement is never evidence, and is never added to a whitelist
automatically.

For a TDX guest, call the same method with `tee_type="TDX"`, `memory="8G"`
(QEMU's `-m`), `kernel`, `initrd`, `cmdline` and `acpi_dir` (the three ACPI
blobs generated with your host's QEMU), or with `image=` the file
`occam.tdx_image` wrote; see
[Enroll a TEE node - Intel TDX](how-to/enroll-a-tee-node.md#intel-tdx).

## 4. Sign your policies and your whitelist

This is what makes the verdict yours rather than a database row's. Everything
that can fail happens **before** the key is registered:

```python
# your machine
from occam.enable_signed_policies import enable_signed_policies

policies = [{                                   # YOUR definitions; keep them in a file you own
    "name": "prod",
    "tee_types": ["SEV_SNP"],
    "mrenclave_whitelist": [m["mrenclave"]],
    "mrsigner_whitelist": [],
    "min_isvsvn": 0,
    "tcb_policy": "standard",                   # strict refuses every SEV-SNP result (NotPublished)
    "require_split_secret": True,               # the default
    "attestation_ttl_secs": 3600,               # the result's lifetime, 60..86400 (outside: 400)
    "cert_ttl_secs": 14400,                     # under 3600 is raised to 3600 at issue
    "gpu": None,
}]
out = enable_signed_policies(client, key, policies, log=print)
print(out.signer, out.set_epoch, out.digests)   # what your Relying Parties pin
# keep `policies` in a file (policies.json): every later change re-signs ALL of them

# gate 2: sign exactly the measurements you approve, then require the signature
approved = {h.lower() for p in policies for h in p["mrenclave_whitelist"]}
held = {r["mrenclave"].lower() for r in client.list_measurements()}
if held != approved:      # never sign a set you did not approve
    raise SystemExit(f"the service holds {sorted(held - approved)} beyond what you approve, "
                     f"and lacks {sorted(approved - held)}")
epoch = client.get_whitelist_signature()["set_epoch"] + 1
client.submit_whitelist_signature(epoch, ts.sign_whitelist(key, out.tenant_id, epoch, sorted(approved)))
client.require_signed_whitelist(True)
```

`enable_signed_policies` creates the policy from your definition, compares
your digest with the one `GET /api/v1/policies/signature` computes over the
**stored** row, and only then registers the key (`PUT /api/v1/whitelist/key`)
and the set signature (`POST /api/v1/policies/signature`), back to back. A
mismatch stops before the key, with nothing refused. From here on the quote's
measurement selects the policy, an enclave no signed policy covers is
refused, a policy row changed behind your back is refused, and a measurement
added behind your back refuses every enrolment (`403 OCCAM_ERR_007`) until
you re-sign.

`examples/onboard_tenant.py` (in the occam-sdk sdist) does steps 3 and 4 in
one command (`--cp`, `--client-secret-file`, `--client-id`, `--key`,
`--key-password-file`, `--policies`, `--policy`, `--ovmf`, `--kernel`,
`--initrd`, `--cmdline`, `--vcpus`, `--vcpu-type`,
`--require-signed-whitelist`); it comes with the checkout or the sdist
`occam_sdk-1.1.0.tar.gz`, not with the wheel. The same order with `curl` and
`occam.tenant_signing` is in
[Sign your policies - doing it by hand](how-to/sign-your-policies.md#doing-it-by-hand).

> **The unsigned alternative** - `POST /api/v1/policies`, then
> `PUT /api/v1/enclaves/{id}/policy` after enrolment - is in
> [Enroll a TEE node, step 3](how-to/enroll-a-tee-node.md#3-decide-which-policy-will-judge-it).
> Skip the attachment and every attestation of the enclave is refused - "no
> policy applies to this enclave: attach one, or sign a policy set".

## 5. Install the agent in the guest

The measurement says what runs, not for whom: a node is admitted into your
tenant by an **enrolment credential** you issue, which a new tenant
requires. Issue one on your machine for the measurement of step 3
(`--key`, because your tenant signs):

```bash
# your machine
occam-credential issue --cp "$OCCAM" --client-id "<your client id>" --client-secret-file client_secret \
    --tenant "$TENANT" --expires 30d --max-nodes 1 --measurement "<step 3's mrenclave>" \
    --key tenant.pem --key-password-file tenant.pass --out node.credential
```

`node.credential` (0600, one line `occam-ec1.…`) is a secret: copy it into
the guest and delete your copy; keep its sidecar `node.credential.meta` (no
secret in it), which renewing it reads. The details, and how to renew it, are in
[Enroll a TEE node, step 3b](how-to/enroll-a-tee-node.md#3b-issue-the-nodes-enrolment-credential).

```bash
# inside the cVM
# <region-name>: your oCCAM region, e.g. eu-west-gra
curl -sfL "$OCCAM/agent/install.sh" | sudo bash -s -- \
    --cp-endpoint "$OCCAM" --region <region-name> --tenant-id "$TENANT" \
    --enrolment-credential-file node.credential \
    --version <x.y.z> --signing-key-sha256 "$OCCAM_SIGNING_KEY_SHA256"
```

Install on a normal boot of the guest: on a boot that came through the
measured initrd the installer refuses, because the package would overwrite
the measured agent. The agent you built the measured initrd from was
installed this way already (the initrd builder copies the guest's
`/usr/bin/occam-agent`); the installer is idempotent, and run again it puts
the credential in place. Then relaunch the guest by measured direct boot, with the
agent inside the initrd. The agent enrols at once: it asks an enrolment nonce
(`POST /v1/enroll/nonce`), then sends a report committing to that nonce, its
CSR and its encryption key, with its credential's signature over that same
binding, checked against the credential and your whitelist (and your
whitelist signature) before any certificate is issued. A missing or refused
credential is answered `403 OCCAM_ERR_018`, and the agent exits 79 and is
not restarted. An agent too old to
ask for that nonce is refused (`400`): install the current version. Pin the
signing key, or the package signature proves nothing against whoever serves
it; name the version, because `latest` falls back silently when the lookup
fails (`curl -s "$OCCAM/agent/latest"` prints the one the control plane
serves). For a TD add `--tee-type TDX`. The sequence, and what each refusal
means, are in [Enroll a TEE node](how-to/enroll-a-tee-node.md).

Check it on the guest:

```bash
# inside the cVM
sudo systemctl status occam-agent --no-pager
sudo journalctl -u occam-agent -n 20 --no-pager
```

Expected: the service `active (running)`, and an `Attestation passed` line
at every cycle once enrolment succeeded.

## 6. Watch it enrol and attest

```python
# your machine
for e in client.list_enclaves():
    print(e["id"], e["node_id"], e["status"], e["tcb_status"], e["evaluated_policy_name"])

rec = client.list_attestations(status="pass", latest=1)[0]    # newest first, one request
token = client.get_attestation_jwt(rec["id"])                 # validate it: step 7
```

Expected output (shape):

```text
01a0…  <node id>  verified  NotPublished  prod
```

`enrolled`, then `verified` after the first passing attestation; a heartbeat
alone does not promote it. `tcb_status` is `NotPublished` on every SEV-SNP
enclave (`UpToDate` is what a TD shows when Intel says so). Under signed policies there is nothing to attach:
`policy_name` (the attached policy) stays `null`, and `evaluated_policy_name`
names the signed policy the measurement selected. Each attestation starts
with a server nonce (`POST /v1/nonce`, spent once) that the report commits to
as `SHA256(server_nonce ‖ enclave_id)`, followed by the hash of the agent's
encryption key when it sends one, so a report cannot be replayed.
`client.request_reattestation(id)` (`POST /api/v1/enclaves/{id}/re-attest`,
`202 {"re_attest_requested": true}`) asks for one on the agent's next cycle.

## 7. Validate the result as a Relying Party

Your workload normally hands you the token; an operator reads one with
`GET /api/v1/attestations/{id}/jwt`. **Validate it, do not decode it.** No
credential is needed:

```python
# the Relying Party
import json, time, urllib.request
from occam import (VerificationError, VerifyOptions, audience_from_discovery, fetch_jwks,
                   check_revocation, require_signed_policy, verify_result)

get = lambda url: json.load(urllib.request.urlopen(url, timeout=10))
disco = get(f"{OCCAM}/.well-known/attestation-service")
ISSUER, AUDIENCE = disco["issuer"], audience_from_discovery(disco)   # None if several: choose yours

result = verify_result(token, fetch_jwks(ISSUER),                  # refuses a result that is not a pass
                       VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=None))
if result.other.get("tenant_id") != MY_TENANT:
    raise VerificationError("a result for another tenant")
if (result.measurement or "").lower() not in MY_BUILDS:             # read from cpu_claims
    raise VerificationError(f"measurement {result.measurement} is not one of my builds")
if result.tcb_status not in ("NotPublished", "UpToDate"):           # Unknown is a fault
    raise VerificationError(f"tcb_status {result.tcb_status}")
if time.time() - result.iat > MAX_AGE:                              # no RP nonce yet: bound the age
    raise VerificationError("result older than I accept")
require_signed_policy(result, signer=SIGNER, digests=DIGESTS, min_set_epoch=MIN_EPOCH)
if check_revocation(result).revoked:                                # no answer raises RevocationCheckFailed
    raise VerificationError("revoked")
```

`verify_result()` (the module's `occam.verify.verify`) accepts ES256 only,
looks the key up by `kid`, and refuses an `iss` you did not pin, an `aud`
that does not name you, an expired result and a result whose
`policy_result` is not `pass`.
`require_signed_policy` refuses a result without the `policy` claim, or signed
by a key other than yours, or for a digest or epoch you do not accept.
`result.measurement` and `result.tcb_status` read `cpu_claims`, where the
service writes them; the four SEV-SNP TCB levels are in `cpu_claims.snp_tcb`
if you want your own floor (`result.snp_tcb`), and on TDX what
Intel's verdict rests on is in `cpu_claims.intel_tcb` (`result.intel_tcb`).
On SEV-SNP every result carries `NotPublished`, because AMD publishes no TCB
document. Read `exp` rather than assuming an hour: it is the deciding
policy's `attestation_ttl_secs`.

`expected_nonce=None` accepts a result that can be replayed for its
lifetime, which is why the age check is there; a nonce you supply is bound
by the share releaser path ([Release a secret](how-to/release-a-secret.md)),
or, for a process on the node, by the agent's local socket: an agent started
with `OCCAM_AGENT_SOCKET` (opt-in) serves one where the workload posts
`{"nonce": …}` and receives a result carrying it as `nonce` and `eat_nonce`
(observed; [capability matrix](../as-built/capability-matrix.md),
Relying Party nonce).
See [Verify results](../sdk-python/04-verify-results.md) and
[Consume an attestation result](how-to/consume-an-attestation-result.md) for
the failure modes, caching and the certificate-serial lookup.

## 8. In `tee` mode: check who signed it

If `result_signer` is `tee`, check the key before you trust anything it
signed - with AMD's root and nothing of oCCAM's. Several guests may sign, each
with its own key, so ask for the one the result names:

```python
# the Relying Party
import base64
from occam.signer_evidence import UnknownSignerKid, fetch_signer_evidence, verify_signer_evidence

kid = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))["kid"]
key = verify_signer_evidence(fetch_signer_evidence(ISSUER, kid),      # GET …/signer-evidence?kid=
                             trusted_measurements=[TRUSTED_DECISION_PLANE_MEASUREMENT],
                             expected_kid=kid)                        # UnknownSignerKid on a 404
result = verify_result(token, json.dumps({"keys": [key.jwk]}).encode(),   # that key ONLY
                       VerifyOptions(issuer=ISSUER, audience=AUDIENCE, expected_nonce=None))
```

It checks the AMD chain, the report signature, a guest policy without
`DEBUG` or `MIGRATE_MA`, the measurement against **your** list (48 bytes),
and that `REPORT_DATA` binds this key. Where the trusted measurement comes
from, and what this does not prove, is in
[Verify the decision plane](how-to/verify-the-decision-plane.md). In `okms`
mode there is no evidence (`404`): the key is in OVHcloud KMS, usable by
whoever holds the control plane's credentials.

## If something fails

| Step | What you see | Meaning | Fix |
|---|---|---|---|
| 2 | `AuthError: the authorization server answered 401: … unauthorized_client … Invalid client or Invalid client credentials` | Wrong secret | The secret file must hold the secret only, no final newline; otherwise check it with the operator |
| 2 | `AuthError: … unauthorized_client … Client not enabled to retrieve service account` | The client exists, the secret is right, its service account is disabled | The operator enables the service account on that client |
| 2 | `AuthError: … invalid_client …` | No client with this id, or the client is disabled | Check the client id with the operator |
| 3 | `ValueError: vcpus and vcpu_type are required for SEV_SNP` | The shape is part of the measurement | Pass exactly QEMU's `-smp` and `-cpu` |
| 3 | `ValueError: initrd or cmdline without a kernel: …` | Without a kernel only the firmware is measured | Pass the kernel too |
| 3 | `covers` is `OVMF and VMSA only - no kernel, no initrd, no agent` | The guest is not booted by measured direct boot | [Put the agent inside the measurement](how-to/measure-the-agent.md) |
| 4 | `EnableRefused: the digests differ, the signature would be refused. No key registered, …` | The policy row the service stores differs from your definition | Read the `(signed, stored)` pairs, fix your definition, rerun; nothing was refused |
| 4 | `EnableRefused: the tenant already has a key …` | Signed policies are already on | Change policies with [Changing a policy later](how-to/sign-your-policies.md#changing-a-policy-later) |
| 4 | `EnableRefused: the tenant has policies you did not define: […]` | The signed set covers **all** the tenant's policies | Add them to your definitions, or delete them first |
| 4 | `403` on `submit_whitelist_signature` | The set you signed is not the set the service holds | Sign exactly `list_measurements()`, which the `assert` above checks |
| 5 | Enrolment `403 OCCAM_ERR_007` | The measurement is not on your whitelist, or gate 2 is required and your signature no longer covers the set | Compare step 3's `mrenclave` with the guest's launch; re-sign after any change |
| 5 | Enrolment `403 OCCAM_ERR_018`; the agent exits 79 and is not restarted | No enrolment credential, or one the service refuses: unknown, revoked, expired, outside its measurements or its nodes used up. To know which, read the cause in your tenant's own audit: `client.list_audit(action="enrollment.rejected")` (or `GET /api/v1/audit?action=enrollment.rejected`); each entry's `details` is base64url text without padding, which decodes to `enrolment_credential: <cause> credential=<id>`, the cause one of `credential_required`, `credential_unknown`, `revoked`, `expired`, `signature`, `possession`, `scope`, `max_nodes`, `tenant_mismatch`. `occam-credential list` gives each credential's `status` (`active`, `exhausted`, `expired`, `revoked`) and `nodes_admitted`. A credential id the service does not know is filed under the system tenant, so you see no entry for it: ask the operator | Issue one for this measurement, put it at `/etc/occam/enrolment.credential` (`root:occamgrp`, 0640), then `sudo systemctl restart occam-agent` |
| 5 | Enrolment `403 OCCAM_ERR_010` | This node was revoked; the revocation sticks to it. The agent exits `79` on it and systemd does not restart it | An administrator calls `POST /api/v1/enclaves/{id}/reinstate`, then `sudo systemctl restart occam-agent` |
| 5 | Enrolment `400 OCCAM_ERR_014` | The agent sent no enrolment nonce, or an unusable one - or its `--tenant-id` names another tenant than its credential's | Install the current agent, with the tenant the credential was issued for |
| 5 | Enrolment `409 OCCAM_ERR_006` Node already enrolled | Two first enrolments of the same node raced, and the database's unique constraint caught the second | Retry: a re-enrolment of an enrolled node is re-issued a certificate. Do not revoke the enclave to get around it - a revocation sticks to the node (`OCCAM_ERR_010`) |
| 5 | The installer refuses on the guest | The guest booted through the measured initrd | Install on a normal boot, then relaunch measured |
| 5 | The installer refuses with `this run has no terminal to ask on`, or stops right after `Swap is ENABLED` | Swap must be off. A piped install asks on your terminal, and refuses with this message when there is none; an older installer could not ask and stopped there silently | `sudo swapoff -a`, remove swap from `/etc/fstab`, run it again |
| 6 | Enclave `stale` | No heartbeat for 300 s, or the last attestation failed | `client.enclave_history(e["id"], limit=1)[0]["fail_reason"]` (the enclave's own newest attestation) says which rule; "no policy applies to this enclave" means no signed policy lists its measurement |
| 7 | `VerificationError: iss is …, not … which you pinned` | You pinned `$OCCAM` | Pin `issuer` from step 1 |
| 7 | `VerificationError: no published key carries kid …` | In `tee` mode, a guest's key you did not fetch, or an old token | Do step 8; fetch the JWKS again |
| 7 | `VerificationError: the result carries no policy claim: no signed policy decided it` | The tenant does not sign its policies | Step 4 |
| 7 | `RevocationCheckFailed` | The lookup was not answered: the status is unknown | Fail closed; retry later |
| 8 | `UnknownSignerKid` | The service has no evidence for that `kid` (`404`): a guest not seen for ten minutes, or `okms` mode | Check `result_signer`; refuse the token |
| any | `503 OCCAM_ERR_016` | The audit entry could not be stored, so the action was **not** performed | Retry; nothing happened |

Every API error carries a `request_id` and an `error_code`: give support
both, with the time and the route; each error is logged under its
`request_id` (the gateway's own included). No error message names a
measurement or a rule, by design.

## Security notes

- **Your tenant key never leaves your machine.** Create it there, encrypt it
  with a password from your secret store, and never copy it to the control
  plane or the guest: whoever holds it can approve a measurement.
- **Pin the agent package's signing key** (`--signing-key-sha256`); the
  launch measurement is what finally stops a substituted agent, the pin stops
  it earlier.
- **Validate, never decode.** Pin `iss`, `aud`, ES256, the signer of the
  `policy` claim and the measurements you accept; check revocation; in `tee`
  mode, verify the signer evidence against **your** list of decision-plane
  measurements, not the one the service publishes.
- **Bound the age** of a result you did not bind to a nonce.

## What you have now

A node whose hardware identity and image were verified before it received any
credential; a policy and a whitelist you signed, which the operator cannot
change without producing a refusal; and a token your service validates
without trusting oCCAM's database.

What you do **not** have yet is anything gated on it. The next step is
[Release a secret against an attestation](how-to/release-a-secret.md) - and,
since a policy requires it by default,
[split it](how-to/release-a-secret.md#splitting-the-secret-so-occam-cannot-release-it-alone)
so that this service cannot release it alone. Beyond that,
[bind a node's disk](how-to/bind-a-node-disk.md) to its attestation, or
[build a whole cVM (Confidential VM) image](how-to/build-a-confidential-vm-image.md)
whose disks open only after it attests.

## Go further

- [Concepts](concepts.md) - the actors and trust boundaries
- [The Python SDK kit](../sdk-python/README.md) - every step in full
- [Enroll a TEE node](how-to/enroll-a-tee-node.md) - the sequence and every refusal
- [Sign your policies](how-to/sign-your-policies.md)
- [Consume an attestation result](how-to/consume-an-attestation-result.md)
- [Limitations](reference/limitations.md)

## Not yet available

- **The SDK on PyPI.** The name `occam-sdk` is not published there yet:
  the release's wheel or a checkout of the public repository.

---

**Questions?** Access [OVHcloud support](https://help.ovhcloud.com/).
