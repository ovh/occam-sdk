# Changelog

All notable changes to `occam-sdk`. The format follows
[Keep a Changelog](https://keepachangelog.com/), and versions follow
[Semantic Versioning](https://semver.org/).

## 1.1.0

The first public release.

**Alpha.** occam-sdk is in alpha, as the oCCAM service is: interfaces can
still change between releases.

### What you need from your operator

The SDK is the customer's side of a service your operator runs. To use it
against a control plane you need, from the operator:

- the **endpoint** (`https://<domain>`), your **tenant id** and an **OAuth
  client** (its id, `occam-<your tenant>`, and its secret). Every command
  and example that calls the API takes the client as `--client-id`, and
  assumes none;
- the **agent package's signing-key fingerprint**: `occam-agent fetch`
  downloads the agent package the control plane serves and verifies it
  against that fingerprint;
- the **trust anchors** you pin: the published firmware's name or SHA-256,
  the decision plane's measurement (or the release key, with the release
  log), as `occam-firmware`, `occam-dp-bundle` and `occam-release-log` let
  you check them.

What this release does not hand you:

- **No builder container is published.** `occam-image build
  --build-container` builds it on your machine, from the files the package
  carries.
- **Booting a cVM needs a TEE host.** `occam-host` checks and prepares an
  AMD SEV-SNP or Intel TDX server; `occam-host scripts --out DIR` writes the
  host scripts and the launcher `image-guest.sh` the package carries.
- **The confidential Kubernetes node binaries and the inference gateway are
  not distributed in a release yet.** `occam-k8s node-image build` and
  `python -m occam.inference_node apply` take them as files, held to the
  SHA-256 the SDK pins: ask your operator for them.
- **`--key-mode okms` is experimental**: it has never run against an
  OVHcloud OKMS.

### Verification (Relying Party)

- `occam.verify`: ES256 attestation results checked against your issuer,
  audience, nonce and expiry; typed claims (`AttestationResult`), SEV-SNP and
  TDX TCB details, GPU claims. The function is exported at the package level
  as `occam.verify_result`; `occam.verify` is always the module
  (`occam.verify.require_gpu(...)`, `occam.verify.verify(...)`).
- A genuine result whose `policy_result` is not `pass` is refused
  (`occam.verify.PolicyNotPassed`, naming the result's `fail_code`);
  `VerifyOptions(..., allow_failed=True)` returns it, to inspect a refusal.
- A token, a claim or a signer evidence document of the wrong shape raises
  `VerificationError` and nothing else, and base64url is decoded strictly
  wherever a document is verified.
- `require_signed_policy`, `require_gpu`, `require_snp_tcb`: hold a result to
  a policy your tenant signed, to verified GPUs, to your own SEV-SNP TCB
  floor.
- `occam.signer_evidence`: verify that the key which signed a result was born
  in an attested decision-plane guest (SEV-SNP evidence to AMD's root).
- Revocation lookups for results and agent certificates, discovery,
  release receipts, the published result lifetime.
- `occam.relying_party_nonce`: the nonce a result can carry for you
  (`occam.relying_party_nonce.new()` works after a bare `import occam`).

### Transport

- Every request the SDK sends is https only. A redirect to plain http is
  never followed, and a request that carries a token or a secret is never
  redirected. Answers are bounded: 1 MiB for a public document (a key set,
  signer evidence, a revocation answer, the discovery document), 64 MiB for
  an API answer, 512 MiB for the audit log's CSV export; a larger one is
  refused unread.
- Plain `http` is admitted for a local test server only: the Relying Party
  helpers (`discover`, `fetch_jwks`, the revocation lookups) take
  `allow_http=True` and refuse every `http` URL without it; `OccamClient`
  and the commands admit `http` to a loopback address (`127.0.0.0/8`, `::1`,
  `localhost`) and to nothing else.
- `OccamClient(..., timeout=30, retries=0)`: `retries` sends an idempotent
  request again on no answer or a 502, 503 or 504, the waits doubling from
  half a second; a `POST` is never sent twice. A server that cannot be
  reached raises `occam.OccamConnectionError` (status 0), a subclass of
  `ApiError` and `AuthError`.

### Tenant side

- `occam.tenant_signing`: the tenant's key and the signed policy set and
  whitelist; `occam.enrolment_credential` and `occam-credential`.
- `OccamClient`: the control plane's REST API (tenants, policies, whitelist,
  enclaves, secrets, audit, certificates, firmware). It requires
  `client_id`, the OAuth client your operator gave you (unless you pass
  `access_token`).
- `OccamClient.get_enclave_measurement(enclave_id)`: an enclave's
  measurement, the tenant's whitelist row of it and the published firmware
  it was computed with; `list_enclaves(key_mode=)`: the key mode declared
  for each enclave's policy (`whole`, `split`, `customer` or `undeclared`).
- `OccamClient.firmware_usage(sha256)` and, for an administrator,
  `unpublish_firmware(sha256, acknowledge_not_recorded=False)`: which
  measurements and enclaves run on a published firmware, and the withdrawal
  of a superseded one (`occam-firmware usage`, `occam-firmware unpublish
  --yes`, operator commands).
- For an administrator, `OccamClient.create_api_client(tenant_id)`,
  `rotate_api_client_secret(tenant_id)` and `api_client_status(tenant_id)`:
  a tenant's OAuth client made by the service, proved bound to that tenant
  alone, its secret returned once with the onboarding document to hand over.
- The `role` an enclave or attestation record carries is a label the service
  derives, never attested: `cvm_image` for a cVM built by `occam-image`,
  `cvm_nova_image` for one built with `--target nova`, `cvm_nova` for a cVM
  of an OpenStack Nova host whose agent the installer set up, `cvm_agent`
  for a confidential VM of your own image on any other hypervisor whose
  agent the installer set up (not an oCCAM image), `k8s_node`,
  `disk_bound_node`, `lab`, `unknown`.
- `occam.secret_wrap` (HPKE with X-Wing, post-quantum) and
  `occam.secret_split`.
- The enrolment credential (`occam-credential issue --out`) and the kept
  shares and keys `occam-image` and `occam-k8s` write are created 0600,
  written to a new file beside the target and renamed over it; a path that
  is a symbolic link is refused.

### Commands

- Thirteen commands: `occam-image`, `occam-credential`, `occam-firmware`,
  `occam-share-releaser`, `occam-k8s`, `occam-k8s-controller`,
  `occam-ci-proxy`, `occam-dp-bundle`, `occam-release-log`, `occam-host`,
  `occam-agent`, `occam-secret`, `occam-keys`. Each takes `--version` (the
  SDK's; `occam-image` also names its builder's, `occam-image 1.1.0 (builder
  0.3.0)`), names itself in its usage line (also when run as `python -m
  occam.<module>`), describes itself in full, and ends its `--help`, and
  each subcommand's, with examples.
- Every command and example that calls the API requires `--client-id`, your
  OAuth client: none falls back on a client.
- `occam-agent fetch` downloads the agent package the control plane serves,
  verifies it against the signing-key fingerprint your operator gave you
  (the signing key's SHA-256, the signature over `CHECKSUMS.txt`, the
  package's SHA-256 listed there) and writes the agent binary for
  `occam-image build`; `occam-secret split|combine` splits a secret 2-of-2
  on your machine; `occam-keys genkey|show` creates your tenant signing key
  and prints its public key and thumbprint.
- `occam-host`: check a TEE server and, on request, prepare its operating
  system, on the server itself as root. `audit` is read-only: the platform
  audit (ending `oCCAM READY - TEE type: SEV_SNP` or `TDX`, or `oCCAM NOT
  READY`), then what is left, each item `OK`, `TODO`, `REBOOT`, `BIOS` or
  `REFUSED`; `--json` prints one document. `configure` prints its plan and
  applies it only with `--yes`: on AMD SEV-SNP the kernel, the command line,
  swap and AMD's QEMU, on Intel TDX Intel's DCAP packages, the registration,
  the quote service and its watchdog, the command line and swap;
  `--openstack --cp URL` prepares an OpenStack Nova SEV-SNP compute host,
  its firmware fetched with `occam-firmware`. It never reboots and never
  touches the BIOS. `scripts --out DIR` writes the bash scripts it runs
  and the cVM launcher `image-guest.sh`, which the package carries, each
  with its SHA-256.

### Confidential VM images

- `occam-image`: build a confidential VM image from a QCOW2 (encrypted and
  integrity-protected root, LUKS2 data volume, optional plain volumes),
  verify it, recompute its launch measurement, register it, and serve its
  keys; key modes `whole`, `split`, `customer` and `okms` (experimental).
  `occam-image build --help` groups its options.
- `occam-image build --target nova`: a confidential VM image for an
  OpenStack Nova direct kernel boot (SEV-SNP, DHCP): the manifest's `nova`
  names the Glance kernel, ramdisk and root images and their properties,
  `os_command_line` the measured command line; the flavor's ephemeral disk
  is `/data`, and the enrolment credential is the instance's user data, read
  from the metadata service. Refused with a static network, a GPU profile, a
  weights volume, plain volumes or TDX, and with a profile naming
  `vcpu_type` (Nova's guests run `-cpu host`) unless `--nova-custom-cpu`
  says the compute host runs Nova's `cpu_mode = custom` with that model.
  Its `root.img` is a GPT disk whose one partition holds the encrypted root,
  uploaded to Glance as `raw`; `occam-image verify` checks that layout.
- `occam-image nova-profile`: a SEV-SNP launch profile for a compute host
  whose guests run `-cpu host`, from the flavor's vCPUs and the host's
  family, model and stepping; `occam-image nova-commands OUT`: the shell
  script that uploads such an image to Glance and launches one cVM. A launch
  profile's `snp` names its vCPUs either `vcpu_type` (QEMU's `-cpu` model)
  or `vcpu_sig` (CPUID leaf 1 EAX); `OccamClient.compute_measurement` takes
  `vcpu_sig`, and `occam.image.vcpu_sig` computes it.
- `examples/onboard_tenant.py --tee-type SEV_SNP --measurement`: register the
  launch digest a guest reported (observed), for a launch the service cannot
  compute.
- `occam-share-releaser`: serve your share of split secrets to attested
  enclaves only, optionally bound to a release log. It verifies a token with
  the checks of `occam.verify.verify`; `--issuer URL` also checks `iss`.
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
- `python -m occam.inference_node`: the recipe of a confidential inference
  image (llama.cpp `b12774` on a CPU, vLLM on GPUs).

### Testing your own code

- `occam.testing`, offline vectors shipped in the package: a genuine AMD
  SEV-SNP attestation report (AMD EPYC 9135, Turin) with the AMD
  certificates that verify it, an attestation result, a composite result
  and a release receipt signed by a published sample key, and release log
  vectors. `occam.testing.load_vectors()` reads them;
  `occam.testing.sample_jwks(trust_sample_key=True)` hands out the sample
  key's key set only when you say you trust it. The getting-started guide's
  first track verifies them with no network.
- `occam.testing.StubControlPlane`: an in-process stub of the control plane
  on 127.0.0.1 for your own tests (token, discovery, key set, revocation
  lookup, enclaves, attestations and their results, revocations and their
  stream, secrets stored, released and refused, the audit log and its CSV
  export), with `issue_result`, `revoke` and `fail` to drive it. Not a
  verifier: it signs with a key of its own and offers no TEE evidence.
- Examples, each run by the SDK's tests: `relying_party_web.py` (a web
  service that serves a route only to an attested workload), `cvm_app.py`
  (inside the cVM: a secret read, a nonce-bound result from the agent's
  socket), `revocation_consumer.py`, `audit_export.py`,
  `rotate_and_renew.py`, `inference_client.py` and `ci/github-actions.yml`.

### The package

- The supported surface is declared: every public module lists it in
  `__all__`, and a name with a leading underscore, a module whose name
  starts with one and the package data under `occam/_*/` are internal.
  `occam.release_statement.sign` and `load_private_key`,
  `occam.dp_bundle.make` and `occam-firmware publish` are operator tools,
  outside the customer's surface.
- The package ships `py.typed`, the full Apache-2.0 licence text and a
  `NOTICE` naming the provenance of the AMD material it bundles; its
  classifiers name the platforms and the Python version it is tested on
  (Linux and Windows, Python 3.12) and its status, alpha. `occam-image` and
  `occam-host` run on Linux.
- Docstrings, comments and messages point at nothing outside this
  repository, in the modules and in the files the package carries into an
  image (the image builder, the guest scripts, the Kubernetes node and
  inference recipes, the host scripts, the launch profiles); an error
  message says what to do in your terms (ask your operator, run an SDK
  command).
