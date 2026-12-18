# Changelog

All notable changes to `occam-sdk`. The format follows
[Keep a Changelog](https://keepachangelog.com/), and versions follow
[Semantic Versioning](https://semver.org/).

## 1.1.2

**Alpha.** Interfaces can still change between releases. Nothing below
changes a method, a module or a result; what a script that drives the
commands may notice is said under *Command line*.

### Confidential VM images

- **The builder container is reproducible under Docker's containerd image
  store.** `occam-image build --build-container` and `occam-image weights
  pack --build-container` now build it with `BUILDX_NO_DEFAULT_ATTESTATIONS=1`
  (shown on the `docker build` line). With BuildKit's default provenance
  attestation, the builder's image id, which the image records as its
  builder container, moved at every build under the containerd image store,
  and with it the image's measurement, so two builds of one recipe never
  matched. Docker's classic image store was not affected. An image already
  built and registered keeps working and needs nothing. One built under the
  containerd image store cannot be reproduced byte for byte: to have an
  image whose measurement a rebuild confirms, build it again with this
  release and register that build.
- `build` and `weights pack` check Docker before they start, in a sentence:
  `docker not found on PATH: install Docker or pass --docker`, or `Docker is
  not running or not reachable (docker said: ...): start it, or check that
  this user may use it`.
- `occam-image profiles --json` prints the launch profiles as a JSON list,
  each TDX profile with `tdx_launch_problem` (`null` when its ACPI digests
  are an image launch). `occam-image verify --json` prints the checks as a
  JSON list of `{status, name, detail}`; its exit code is unchanged.
- A value refused while reading the inputs stops `occam-image` with
  `[occam-image] STOPPED: <reason>` and exit 1, like every other refusal,
  instead of a traceback.

### Servers (`occam-host`)

- **needrestart never restarts an oCCAM service.** After an unattended
  upgrade, needrestart restarts the services still using a replaced
  library, and could restart an `occam-*` unit: a releaser stopped, a cVM's
  launcher run again. `occam-host configure` on an AMD SEV-SNP server (and
  with `--openstack`) now writes `/etc/needrestart/conf.d/occam.conf` when
  needrestart is installed, and the server's check lists a `needrestart`
  item. `occam-host audit` has a new section, *9e. Unattended upgrades
  (needrestart)*, in both modes: PASS with the file, INFO without
  needrestart, a WARN when the file is missing or differs (never a FAIL).
  On an Intel TDX server `configure` does not write it: the WARN gives the
  one line to write by hand. The check compares the file's rules, not its
  comments and blank lines: that one line alone is a PASS, any other rule
  a WARN.

### API client

- **`occam.fail_codes`** says what each attestation `fail_code` means: its
  cause, the remedy, whether retrying can help and who acts (the tenant,
  the node owner or the operator). `occam.fail_codes.explain(code)`, also
  `occam.explain_fail_code`, returns a `FailCodeInfo`, or `None` for a code
  this release does not know (read it as `unclassified`). The
  troubleshooting chapter's table of refusal codes is the same table.

### Command line

- **`OCCAM_CP` and `OCCAM_CLIENT_ID`** give `--cp` and `--client-id` to the
  commands that take them, as `OCCAM_CLIENT_SECRET` gives the secret: `--cp`
  to `occam-agent fetch`, `occam-credential`, `occam-doctor`,
  `occam-firmware` (but `verify`), `occam-image build`, `register` and
  `verify`, `occam-k8s node-image build` and `occam-k8s-controller`;
  `--client-id` to `occam-credential`, `occam-doctor`, `occam-image
  register`, every `occam-k8s` command that calls the API and
  `occam-k8s-controller`. A flag on the command line wins. A value taken
  from a variable is said on standard error, `control plane from OCCAM_CP:
  <url>` or `client id from OCCAM_CLIENT_ID: <id>`: the control plane is
  where the client secret is sent, and what `occam-image build` measures.
  A control plane refused as not the image's is named `OCCAM_CP` when the
  variable gave it. A command that refused a missing `--cp` or `--client-id` now
  runs with the variable when it is set in its environment.
- **`--tenant` and `--tenant-id` are one option** in `occam-credential`,
  `occam-doctor`, `occam-image register`, `occam-k8s` (every command that
  calls the API), `occam-k8s-controller` and `occam-share-releaser`. Not in
  `occam-image build` and `occam-k8s node-image build`, whose `--tenant` is
  measured into the image.
- `occam-credential --ca-cert FILE` reaches a control plane under a private
  CA; refused with `--insecure`. `occam-credential list --json` and
  `policy --json` say that their output is JSON (it already was).
  `occam-keys show --json` prints the public key and the signer thumbprint
  as one JSON object.
- **Ctrl-C** stops every command with `interrupted` on standard error and
  exit status 130, not a traceback, but the two long-running services,
  which stop cleanly with exit 0 on Ctrl-C: `occam-ci-proxy` once it
  listens, `occam-k8s-controller` once it watches (without `--once`).
- **`--insecure`** prints one warning line on standard error in every
  command that takes it, and `occam-share-releaser --insecure-jwks` one of
  its own; standard output is unchanged. A script that reads standard error
  sees that line. `--insecure` with `--ca-cert` is refused with one
  sentence, the same in `occam-credential`, `occam-doctor`,
  `occam-firmware`, `occam-image`, `occam-k8s` and `occam-k8s-controller`,
  before the warning: `--insecure and --ca-cert: give one or the other.
  ...` (`occam-doctor` refuses it as a usage error, exit 2, before any
  check).
- `occam-image verify --firmware --json`: the firmware's line goes to
  standard error, standard output holding the JSON alone.
- The public downloads, the agent package (`occam-agent fetch`), the
  release log and the decision plane's launch bundle, are sent again at most
  twice, after 1 s then 3 s, when no answer came or the answer was 502, 503
  or 504; never on another status, nor on a TLS failure (a certificate not
  verified, a handshake refused).

### Documentation

- PyPI (`pip install ovhcloud-occam`) is the install route the guide gives;
  a checkout of the public repository at a release's tag still installs.
- The API reference is complete for every command and option, `occam-host`
  included; `AGENTS.md` lists every command, the service's error codes, and
  the exit codes (130 included).

## 1.1.1

**Alpha.** Interfaces can still change between releases; the one change
below that breaks a caller says so.

### Verification (Relying Party)

- **Require that the hardware signed your nonce.**
  `VerifyOptions(..., require_bound_nonce=True)` refuses a result without
  `eat_nonce_bound: true`, the claim the service writes when the enclave's
  quote committed to your nonce (attestation binding v2); it needs
  `expected_nonce`. Without it, `verify` still refuses an `eat_nonce_bound`
  that is not a boolean, or `true` without the expected `eat_nonce`.
  `AttestationResult.nonce_bound` reads the claim. A result from an agent
  built before binding v2 carries your nonce as an echo only.
- **`occam.attest_binding`**: the v2 block an agent's quote commits to
  when it relays a Relying Party nonce (`attest_binding_v2`,
  `with_relying_party_nonce`, `nonce_bound`), an implementation of its
  own held to the service's vectors (`tests/vectors/attest_binding_v2.json`).
- **A SEV-SNP floor per processor generation.** AMD numbers each
  generation's TCB on a scale of its own, so `require_snp_tcb` (and
  `occam-share-releaser --min-snp-tcb`) also takes the service's
  per-generation form, `"Turin=0,0,1,71;Siena=0,0,30,0"`: the result is held
  to the level of its platform, and refused when your floor does not name it
  or the result names none. `parse_snp_tcb_floor_by_generation` reads that
  form (the service's rule, held to its vectors, section
  `floor_by_generation`).
- **`occam.snp_platform_of(result)`** names the processor platform the
  verifier read, `cpu_claims.tcb_posture.platform`: SEV-SNP `Milan`,
  `Genoa`, `Siena` or `Turin`, TDX the Xeon family of the FMSPC
  (`Sapphire Rapids`, `Emerald Rapids`, `Granite Rapids`, ...); on a result
  of an older service, AMD KDS's generation (a Siena part reads `Genoa`).
  `occam.tcb_posture.Posture.platform` carries it too.

### Confidential VM images

- **A split value is signed by your tenant key.** XOR carries no integrity:
  the operator holds one share and could change the recombined value by
  changing it. `occam-image build --split-signer THUMBPRINT` (key mode
  split) measures your tenant key's thumbprint as `OCCAM_SPLIT_SIGNER`, and
  the image's agent then takes an application secret built without
  `--secret-value` only as your signed value for its stored name; `register`
  signs each such value with `--key` before splitting it, at an epoch above
  the last `registration.json` records, and refuses a `--key` the image does
  not pin. A split build with such a secret requires `--split-signer`
  (the Kubernetes join and network secrets and the API key list, already
  signed in their own format, excepted). The format is the new module
  `occam.split_signature` (`sign`, `verify`, `parse`), held to the shared
  vectors `tests/vectors/split_signature.json` with the service's agent.
  An image built before keeps working, unsigned: rebuild it with
  `--split-signer` and register it again to be covered. Breaking for a
  split build with an uncommitted secret, which now names the signer.
- The builder container's base moved to a newer `ubuntu:24.04` and its apt
  snapshot forward, and the container upgrades its packages from that
  snapshot before installing its tools, so it no longer carries the glibc,
  OpenSSL, util-linux, tar and zstd versions with published fixes. The build
  stays reproducible (the snapshot is fixed); the builder is `occam-image
  0.4.1`, whose snapshot also carries the fixed `libstdc++6`
  (CVE-2026-102010), and images built with it get new ids and measurements.
- The builder container's base image is pinned by its digest by default.

### API client

- `OccamClient.purge_tenant(..., acknowledge_keys_lost=True)` (mode
  `delete` only) purges a tenant whose OKMS keys are gone: its audit trail,
  which nothing can open any more, is deleted instead of archived, once OKMS
  confirms every key absent. A `ValueError` with mode `archive`.

### Confidential Kubernetes nodes

- The node's oCCAM binaries (`occam-k8s-wg`, `occam-csi-provider`,
  `occam-nri`, `occam-csi-driver`) are rebuilt with Go 1.27.5 and pinned
  again: a node image built with this release has new ids and measurements.

## 1.1.0

The first public release.

**Alpha.** occam-sdk is in alpha, as the oCCAM service is: interfaces can
still change between releases.

### Packaging

- **The PyPI distribution is `ovhcloud-occam`.** It is renamed
  from `occam-sdk` to `ovhcloud-occam`: `pip install ovhcloud-occam`, and
  `pip install 'ovhcloud-occam[image]'` for the `image` extra. The wheel and
  the sdist are named `ovhcloud_occam-<version>-…`. The import name stays
  `occam`, and the repository and its tags stay `occam-sdk`. An environment
  that installed `occam-sdk` from a wheel uninstalls it before installing
  `ovhcloud-occam`: both carry the `occam` package.

- **`AGENTS.md`, for an AI agent using the SDK.** At the repository's root
  and in the sdist: what to install, what each task calls (verify a result,
  call the API, read a refusal, approve images, secrets, confidential
  inference), the rules an agent never breaks, how to run the commands
  unattended, and the actions that wait for a human's yes.
  `tests/test_agents_md.py` holds every name, keyword, command, flag and
  chapter it cites to the code, and runs its offline recipes.

### Onboarding

- **A platform's TCB refusal says why.** `OCCAM_ERR_008`'s explanation in
  `occam.error_codes` now says what the service's message names: Intel's
  status and the part behind (platform level, TDX module, Quoting Enclave,
  advisories), Intel's collateral not obtained, or the SEV-SNP level
  against the operator's floor, and that no policy admits the platform,
  `permissive` included.
- **A lost tenant key is a new tenant, and every message says so.** The
  key is write-once by design: no route removes it, a rotation needs the
  outgoing key, and the operator can do neither. `occam-keys genkey`'s
  reminder, `occam-doctor`'s `key_not_registered_one` advice and
  `examples/onboard_tenant.py --create-key` said "ask the operator" or "only
  the operator can"; they now say the recovery is a new tenant, and warn
  against creating the key on a machine you will not keep. Page 03 of the
  guide has a section, *If your key is lost*: what keeps running, what is
  refused (with each refusal's text), and how to start over.
- **`occam-doctor`** (and `OccamClient.check_setup()`): a read-only
  diagnosis of your setup, in order: configuration, token, the tenant your
  token carries, the service and its version, your signing key registered,
  your key file being that key (`--key`), the signed whitelist, the signed
  policy set, and whether an enrolment credential is required and one is
  active. Each check is `PASS`, `WARN`, `FAIL` or `SKIP` with a one-line
  detail and, on a WARN or a FAIL, what to do; a check that needs a failed
  one is `SKIP`. `enrolment` is a `WARN` (code `credential_expiring`) when an
  active credential expires within 14 days (`CREDENTIAL_WARN_DAYS`): a node
  that boots after its credential's expiry is refused. Only `GET` requests
  and the token request. Exit 0 without a FAIL (a WARN does not fail), 1
  otherwise; `--json`; the summary line counts the WARNs too. The whitelist and policy-set checks read the service's
  `signature_matches_current_set`: the signatures are not served, so they
  are not verified here.
- **`AuthError` says the cause and the remedy.** New attributes `cause` (a
  stable code: `wrong_secret`, `service_account_disabled`,
  `unknown_or_disabled_client`, `grant_not_allowed`, `invalid_grant`,
  `invalid_scope`, `unsupported_grant_type`, `no_secret`, `unreachable`,
  `bad_answer`, `authorization_server_error`, `unclassified`), `remedy`,
  `http_status`, `oauth_error` and `oauth_description`, from the RFC 6749
  `error` and Keycloak's `error_description`. A wrong secret is Keycloak's
  `unauthorized_client`; `invalid_client` is an unknown client or a disabled
  one, which Keycloak does not tell apart, and the remedy names both. The
  message keeps the raw answer, after the same prefix as before.
  `OccamConnectionError` carries `cause` `unreachable`. The class hierarchy
  is unchanged. `occam.client.token_refusal` is the classifier.
- **`OCCAM_ERR_*` explained**: `occam.error_codes` (`ERROR_CODES`,
  `ErrorCodeInfo`, `explain`) gives each of the service's 18 codes its name,
  its meaning and what to do; `ApiError` carries them as `explanation` and
  `remedy` (`None` for a code the table does not know). The message is
  unchanged.
- **The tenant key is registered from its private file.**
  `OccamClient.register_whitelist_key_from_private(key_file, ...)` loads the
  file, makes it sign a fresh challenge and checks the signature with the
  derived public key (`tenant_signing.prove_possession`) before anything is
  sent; it sends nothing for a key already registered and refuses a
  replacement without its rotation signature. `enable_signed_policies` takes
  `key_file` and `key_password` and refuses, before anything is written, a
  file that does not hold the key. `set_whitelist_key` is unchanged; its
  documentation points to the safer method. A registered key whose private
  half nobody holds locks the tenant out of new whitelists, policy sets and
  enrolment credentials.
- `occam-keys genkey` reads the key file back with its password and makes it
  sign before saying it is written, then reminds you that the file and its
  password are the only way to sign for your tenant, to back up before
  registering it.
- The test kit's token endpoint answers as Keycloak does: `invalid_client`
  for another client id, `unauthorized_client` for a wrong secret.
- `examples/verify_decision_plane.py --token-file` asks for the evidence of
  the key the result's header names (`?kid=`): with several decision-plane
  guests, each signing with its own key, it refused a result signed by the
  guest that did not answer the evidence request.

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

- **`import occam` refuses a `cryptography` below 50.0.1**, the floor
  `pyproject.toml` declares, with an `ImportError` naming the version found,
  the interpreter and the floor. Below it the SDK imported and then refused
  a valid SEV-SNP proof as `unreadable certificates` (an AMD certificate
  signed with RSA-PSS, read by `cryptography` 41).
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
- `VerifyOptions` raises `ValueError` for an issuer that is not a
  non-empty string (a `None` would turn the `iss` pin off) and for an
  audience or nonce of another type; a `None` or empty audience is refused
  by `verify` as a `VerificationError`. `verify` refuses `iat` or `nbf`
  present and null, and an `iss`, `sub` or `jti` that is not a string.
- `verify_signer_evidence` refuses a decision-plane report whose VMPL is not
  0, as the service refuses one; `SnpReport.vmpl` carries it.
- `occam.verify.parse_snp_tcb_floor` (and so `--min-snp-tcb`) reads a floor
  exactly as the service reads `OCCAM_SNP_MIN_TCB`: a component may carry a
  leading `+` and Unicode white space around it.

### Firmware posture

- **A generation a bulletin does not affect.** An AMD entry of the baseline
  may name `not_affected`: the processor generations the bulletin leaves
  out, AMD believing them not affected (AMD-SB-3058 names Turin only). Such
  a generation is `met` on that bulletin instead of `no_value`, so a Milan
  or Genoa platform can be `current` once every bulletin that does name it
  is met. `occam.tcb_posture` reads and checks the key as the service does
  (a known generation, never one the entry fixes), `required_tcb` and
  `right_firmware` leave such a generation out of a bulletin's requirement
  (`bulletins_not_affected`), and `occam-host audit` prints `[PASS] ... not
  affected`. The baseline shipped today names none: the first revision
  that does takes effect with it.
- **Baseline revision 4** is the packaged baseline: it
  adds AMD-SB-3037, AMD-SB-3054 and AMD-SB-3058 beside AMD-SB-3059, so
  `right_firmware` names a newer firmware for Milan and Turin, and a
  platform `current` under revision 3 may be `behind` under it. A result
  the service judged with revision 3 is recomputed by this reader with
  revision 4 and the two baselines are named in the difference; pass
  `baseline=` to judge with another file.
- `occam-host audit` read the OKMS client certificate's date, and each
  decision-plane guest's, as unread: under the audit's `IFS` the verdict
  and the day count came back in one word. Both are read again; an
  expiring or expired certificate is reported.
- `occam.tcb_posture` reads oCCAM's security-bulletin baseline (schema
  `occam-tcb-baseline/v1`, revision 4, shipped as package data and read with
  `packaged_baseline()`; earlier revisions still load) and the posture claim
  a result carries, `cpu_claims.tcb_posture` (`current`, `behind` or
  `unknown`, and per bulletin `met`, `behind` with what it misses, or
  `no_value`), and recomputes it from the result's own TCB levels. On AMD
  SEV-SNP the level judged is the lowest of `committed`, `launch` and
  `signing`. `AttestationResult.tcb_posture` and
  `AttestationResult.advisories()` read what the result says;
  `occam.tcb_posture.list_advisories(result, baseline=None)` says each
  bulletin as the claim and the recomputation say it, a disagreement
  reported, never silently preferred; `occam.verify.require_tcb_posture(
  result, current=..., advisories=...)` refuses a platform behind, naming
  what it misses and the firmware to install.
- On Intel TDX the SDK judges a platform exactly as a SEV-SNP one, against
  the baseline's Intel entries: `intel.tdx_platforms` (the FMSPCs covered,
  with Intel's TCB evaluation and the TDX modules read) and `intel.tdx`
  (Intel advisories, each with the level that fixes it per covered FMSPC:
  `sgx` sixteen SVNs, `pcesvn`, `tdx` sixteen SVNs, `tdx_module` per
  module). `occam.tcb_posture.tdx_posture(baseline, intel_tcb)` reads
  `cpu_claims.intel_tcb` (the FMSPC, the PCK's SGX components and PCESVN,
  the TD report's `TEE_TCB_SVN`) and returns a claim with `level`
  `pck_and_tee_tcb_svn`, each advisory `met`, `behind` (with `missing`
  naming the TDX parts below) or `no_value`; an FMSPC the baseline does not
  cover is `unknown`. `tdx_platform_min(baseline, fmspc)`,
  `right_tdx(baseline)`, `Advisory.tcb_date` and `python -m
  occam.tcb_posture required` give the level each covered FMSPC needs.
  `require_tcb_posture(result, advisories=["INTEL-SA-..."])` accepts an
  Intel advisory of the baseline the result's FMSPC meets; Intel's
  `tcb_status` is never read for the posture. A TDX result whose posture is
  Intel's verdict (`level` `intel_tcb_level`, from a service that does not
  judge TDX against the baseline: `current` only when Intel's `tcbStatus` is
  `UpToDate`, Intel's advisories each listed `behind`) is read too, and
  recomputed against the baseline's Intel entries.
- `--show-advisories`, `--refuse-advisory ID` (repeatable) and
  `--require-posture current` on `occam-share-releaser`, `occam-image
  releaser` (handed on to the share releaser and its printed unit) and
  `occam-ci-proxy` (refusal rule `tcb_posture`).
- `occam-host audit` judges the server's own platform TCB against the same
  baseline (`snphost show tcb` when snphost is installed, nothing installed
  by the audit): one line per bulletin, a WARN naming the firmware to
  install when the platform is behind, and `--json` carries it as
  `tcb_posture`.
- **A signed policy can require the firmware posture.** A policy definition
  takes `tcb_posture_required` (`none` by default, `current`, `advisories`
  or `report`) and, with `advisories` or `report`, `tcb_posture_advisories`
  (the bulletin ids, for example `AMD-SB-3059`, at most 32). `current`
  refuses a result whose posture is `behind`, `unknown` or absent;
  `advisories` refuses one unless each named bulletin is `met`; `report` is
  judged as `current` (no advisory) or as `advisories` (some) and never
  refuses: the service records the outcome on each attestation record
  (`posture_compliance`) and logs the ones not met.
  `occam.tenant_signing.encode_policy` signs the requirement as a trailer
  written only when the mode is not `none`, each mode with its own byte, so
  a policy without it keeps its digest and its signature and moving a policy
  between logging and blocking changes its digest; `create_policy_body`
  always sends both fields (`none` and `[]` included), so that a `PUT`
  leaves the row equal to the definition signed;
  `tenant_signing.tcb_posture_requirement` checks them (an unknown mode,
  advisories with `none` or `current`, `advisories` with none, an id that is
  not 1 to 64 letters, digits, `.`, `_` or `-`, or more than 32 ids are
  refused). `TCB_POSTURE_MODES` names the four. A refusal's code is
  `tcb_posture_behind`, in `occam.FAIL_CODES`.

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
- `OccamClient(..., timeout=30, retries=0, rate_limited_waits=2)`: `retries`
  sends an idempotent request again on no answer or a 502, 503 or 504, the
  waits doubling from half a second; a `POST` is sent again, within
  `retries`, only on a 503 whose `error_code` says the service did nothing
  (`OCCAM_ERR_016`, the audit entry not stored, or `OCCAM_ERR_011`, the rate
  limiter unable to decide), any other answer to a `POST` raised at once. A
  server that cannot be reached raises `occam.OccamConnectionError` (status
  0), a subclass of `ApiError` and `AuthError`.
- A request refused 429 (rate limited) waits for the answer's `Retry-After`
  (the service's 60 s, at most 120 s, 60 s when it names none) and is sent
  again, whatever its method, up to `rate_limited_waits` times (2 by
  default, 0 to 10, counted apart from `retries`): the limiter refuses
  before any handler runs. A paged listing waits on the page refused and
  goes on from it, keeping the rows already read, where it used to raise and
  lose them.
- A `DELETE` sent again that answers 404 after an attempt whose answer was
  lost is reported as done, and always marked `answer_lost: True`:
  `delete_secret` and `delete_policy` return `{"deleted": True,
  "answer_lost": True}` (they return `None` when the service answered the
  deletion), `delete_enclave`, `delete_tenant`, `remove_measurement` and
  `unpublish_firmware` their usual keys with it. It is an inference, not the
  service's answer: the object is absent now, and that attempt may have
  deleted it or it may never have existed. An answer is lost when the
  request was sent whole and no answer was read, or when the answer was a
  504. A 404 to the first attempt, after an attempt that never left (a name
  not resolved, a connection refused or timed out, a TLS failure), after a
  502 or after a 503 stays `NotFound`.

### Tenant side

- `occam.tenant_signing`: the tenant's key and the signed policy set and
  whitelist; `occam.enrolment_credential` and `occam-credential`.
- `OccamClient`: the control plane's REST API (tenants, policies, whitelist,
  enclaves, secrets, audit, certificates, firmware). It requires
  `client_id`, the OAuth client your operator gave you (unless you pass
  `access_token`).
- `OccamClient.enclave_history(enclave_id, *, limit=None, offset=0)`: every
  record, a page of 100 at a time, where it returned the newest 50 without
  saying so; `limit` (1 to 100) and `offset` read one page. `occam-k8s
  status` reads a page at a time until the newest passing attestation, where
  it reported `no passed attestation` for a node whose last 50 failed. It
  reads at most a node's newest 1000 records (ten requests a node, on a
  budget of 600 requests a minute per OAuth client) and then says `no passed
  attestation in the newest 1000 records`.
- `OccamClient.enclave_history(..., since=, until=)` and
  `OccamClient.list_attestations(..., since=, until=)`: the records of one
  period, filtered by the service (`?from=`, `?to=` of `GET
  /enclaves/{id}/history` and `GET /attestations`): attested from `since`
  (included) and before `until` (not included), each an aware `datetime` or
  an RFC 3339 date-time with its offset, either alone leaving the other
  side open. A naive `datetime`, a date alone and a `since` that is not
  before `until` are a `ValueError` before any request. Every record
  returned is checked to lie in the period: a service that predates the
  filter ignores it and answers its newest records, which raises `ApiError`
  instead of passing for the period asked for. Not run against the live
  service.
- `OccamClient.provision_tenant_keys(tenant_id)` (`POST
  /tenants/{id}/provision-keys`, the tenant itself or an administrator)
  creates a tenant's missing OKMS keys, `OccamClient.kms_keys_failed(answer)`
  names those still not created; `list_kms_keys()` (`GET /kms/keys`, your
  tenant's keys and the region's) and `get_kms_info()` (`GET /kms/info`).
  No method rotates or destroys a key: the service refuses every in-place
  rotation, and a destruction is an administrator's irreversible act.
- `list_certificates`, `list_revocations` and `list_enrolment_credentials`
  read every page (`offset`, 100 rows a request), where they returned the
  service's newest 100, 100 and 500 rows and nothing older. A service that
  does not page these lists still answers its one window, read once. A
  certificate issued while `list_certificates` reads moves the rows down by
  one: the rows read twice are dropped and no older certificate is lost.
- `list_secrets` reads every page too (`offset`, 100 rows a request): the
  service now answers the stored secrets a page at a time, 500 rows at
  most, by tenant then name, with `total`. A service that does not page
  this list answers every row at once, read once. An SDK older than this
  one reads the first 500 and nothing says the list was cut. The test
  kit's `GET /api/v1/secrets` pages the same way.
- `OccamClient.get_enclave_measurement(enclave_id)`: an enclave's
  measurement, the tenant's whitelist row of it and the published firmware
  it was computed with; `list_enclaves(key_mode=)`: the key mode declared
  for each enclave's policy (`whole`, `split`, `customer` or `undeclared`).
- `OccamClient.firmware_usage(sha256)` and, for an administrator,
  `unpublish_firmware(sha256, acknowledge_not_recorded=False)`: which
  measurements and enclaves run on a published firmware, and the withdrawal
  of a superseded one (`occam-firmware usage`, `occam-firmware unpublish
  --yes`, operator commands).
- `occam-firmware verify OVMF.fd --cp https://<domain> <name>`: the name
  given after the options is the firmware to compare with, as the command's
  help shows (some Python releases refused it as an unrecognized argument);
  any other extra word is still refused.
- For an administrator, `OccamClient.create_api_client(tenant_id)`,
  `rotate_api_client_secret(tenant_id)` and `api_client_status(tenant_id)`:
  a tenant's OAuth client made by the service, proved bound to that tenant
  alone, its secret returned once with the onboarding document to hand over.
- The `role` an enclave or attestation record carries is a label the service
  derives, never attested: `cvm_image` for a cVM built by `occam-image`,
  `cvm_nova_image` for one built with `--target nova`, `cvm_nova` for a cVM
  of an OpenStack Nova host whose agent the installer set up, `cvm_agent`
  for a confidential VM of your own image on any other hypervisor whose
  agent the installer set up (not an oCCAM image), `cvm_ch_image` for an
  `occam-image` cVM launched by Cloud Hypervisor (told from `cvm_image` by
  the measurement of the enclave's newest passing result, a value your
  whitelist holds from `compute_measurement(..., vmm="cloud-hypervisor")`;
  a service that does not tell them apart shows such a cVM `cvm_image`),
  `k8s_node`, `disk_bound_node`, `lab`, `unknown`. The SDK passes the value
  through unchanged: code that matches the roles exhaustively meets a new
  one.
- `occam.secret_wrap`, a released secret's three forms: v3 (`wrap_v3`,
  `unwrap_v3`, `mlkem1024p384_public_key`, `DOMAIN_V3`,
  `MLKEM1024P384_PUBKEY_LEN`: HPKE base mode, single-shot, MLKEM1024-P384,
  ML-KEM-1024 with P-384, HKDF-SHA384, AES-256-GCM, through `cryptography`'s
  own HPKE, held to draft-ietf-hpke-pq-05 Appendix A.6), v2 (HPKE with
  X-Wing, ML-KEM-768 with X25519, HKDF-SHA256) and v1 (ECIES over P-256).
  `wrap_for(p256_pubkey, xwing_pubkey, plaintext, mlkem1024p384_pubkey=None)`
  chooses: v3 whenever an MLKEM1024-P384 key is given (never v2 or v1
  then), else v2 whenever an X-Wing key is given (never v1 then), else v1.
  The `okms` key mode uses X-Wing. And `occam.secret_split`.
  `occam.okms_release.Client` follows no redirect and reads at most 1 MiB
  of an OKMS answer; `key_policy` holds the committed SEV-SNP TCB only.
- `OccamClient.require_secret_wrap_v3`; `get_secret_wrap_policy` returns
  `require_secret_wrap_v3` and `enclaves_without_mlkem1024p384_key` from a
  service that has them.
- `OccamClient.submit_policy_signature_confirmed` and
  `submit_whitelist_signature_confirmed`: a signature is a `POST`, never
  sent twice; after a lost answer or a `502`, `503` or `504` they read the
  signature state back. The epoch in force equal to the one signed and
  `signature_matches_current_set` true means the submission landed; an
  epoch still below it means nothing was stored, and the SAME signature is
  sent again at the SAME epoch after a wait (half a second, doubling), up to
  `retries` times. A new signature at another epoch is never made, a `4xx`
  is raised at once, and another signature moving the epoch stops. When it
  cannot be shown stored, `occam.SignatureNotConfirmed` (an `OccamError`)
  says whether the set is changed and not signed, what is refused meanwhile
  and how to finish (`remedy`); its attributes carry the epoch, the last
  state read and the last error.
- `occam.SIGNATURE_RETRIES` (7: waits from half a second, doubling, about a
  minute in all) is the `retries` the SDK's commands and examples build
  their client with (`OccamClient`'s own default stays 0). Every caller signs
  through the two methods above: `occam-image register`, `occam-k8s` (every
  command that calls the API), `occam.measurement_withdrawal` (and
  `occam-k8s upgrade` through it), `occam.enable_signed_policies`, and the
  examples `onboard_tenant.py`, `withdraw_measurement.py`,
  `resign_policies.py` and `retire_policy.py`. Each command line takes
  `--retries N` (0 to 10, 0 turns it off); when one stops with something
  changed and not signed, it says so and names the command that finishes it
  (the same command again). A `DELETE` sent again after a transient failure
  whose first one landed answers `404`: the withdrawal's measurement removal
  and `occam-k8s pod-secret delete` take it as done.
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
  audit (ending `oCCAM READY - TEE type: SEV_SNP` or `TDX`, `oCCAM NOT
  READY` or `oCCAM PARTIAL`), then what is left, each item `OK`, `TODO`,
  `REBOOT`, `BIOS` or `REFUSED` (read from the SEV-SNP check: none on
  Intel); it exits 0 only on `oCCAM READY`. On Intel TDX a host is READY
  only with SGX and SGX launch control present, its registration with Intel
  `complete` and `qgsd` active. `--json` prints one document, with the
  verdict, each item and each FAIL and WARN line of the audit
  (`findings`). `configure` prints its plan and
  applies it only with `--yes`: on AMD SEV-SNP the kernel, the command line,
  swap and AMD's QEMU, on Intel TDX Intel's DCAP packages (its apt key
  accepted only under the fingerprint `occam-host` pins, which needs `gpg`),
  swap and the command line, the registration (naming the BIOS settings
  when it is not complete), the quote service and its watchdog;
  `--openstack --cp URL` prepares an OpenStack Nova SEV-SNP compute host,
  its firmware fetched with `occam-firmware`. It never reboots and never
  touches the BIOS. `scripts --out DIR` writes the bash scripts it runs
  and the cVM launcher `image-guest.sh`, which the package carries, each
  with its SHA-256. `image-guest.sh` reads nothing beside itself: for a TD
  it reads the quote service's transport from `/etc/qgs.conf`.
- `occam-agent fetch` and `occam-ci-proxy`: an unreadable `--ca-cert` is a
  one-line error, exit 2.

### Confidential VM images

- `image-guest.sh --stop` recognises a running cVM whichever path form of
  its `out/` directory launched it (a symbolic link or the real directory),
  and finds it even when its `guest.pid` is missing. It removes the
  credentials disk and `guest.pid` only once the cVM's QEMU has stopped, and
  a second launch is refused with the running cVM's PID and the command that
  stops it. The builder's digest changes, so images built with this version
  get new ids and measurements.
- `occam-image`: build a confidential VM image from a QCOW2 (encrypted and
  integrity-protected root, LUKS2 data volume, optional plain volumes),
  verify it, recompute its launch measurement, register it, and serve its
  keys; key modes `whole`, `split`, `customer` and `okms` (experimental).
  `occam-image build --help` groups its options.
- `occam-image verify --independent [--tdx-measure PATH]`: the launch
  measurement recomputed by a tool oCCAM did not write. Intel TDX: virtee's
  `tdx-measure` (`occam.tdx_xcheck`, the pinned revision
  `TDX_MEASURE_REV`), given the profile's QEMU and OVMF versions, compared
  with oCCAM's value register by register (MRTD, RTMR0 to RTMR2), then the TD
  measurement composed from the tool's registers against the manifest's; a
  profile published without its ACPI tables gives SKIP on RTMR0, and a
  missing tool SKIP with its install command. SEV-SNP: `sev-snp-measure`,
  already what `verify` runs, labelled as independent.
- A TDX launch profile may be published with its ACPI tables in
  `acpi/<profile name>/` beside it (`table-loader.bin`, `rsdp.bin`,
  `acpi-tables.bin`), which `verify --independent` then uses for RTMR0. A
  profile read with such a directory is refused when a table is missing or
  does not hash to the profile's `tdx.acpi` digest; one without it is read as
  before. The profile `tdx-u2510-4c-8g` ships with its three tables, so
  `verify --independent` compares RTMR0 for an image built under it.
- `occam-image register --credential-out` prints the credential's expiry:
  each boot of an image enrols as a new node, so a boot or reboot after it
  is refused (`OCCAM_ERR_018`, exit 79), and the line says how to renew it
  (`occam-credential renew ... --keep-previous`, then the file the host
  attaches replaced, then the previous credential revoked).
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
- `OccamClient.compute_measurement(..., vmm="cloud-hypervisor")`: the
  service computes the SEV-SNP launch digest of a guest Cloud Hypervisor
  launches from an IGVM file built from Oak's stage0, `firmware` being the
  raw stage0 (never the IGVM file). `vcpus` and a kernel are required;
  `vcpu_type` and `vcpu_sig` are refused, since that launch's save areas
  carry no CPU signature; `sev_features` is 1 or absent. `VMM_QEMU` (the
  default, not sent, so a QEMU call keeps its bytes) and
  `VMM_CLOUD_HYPERVISOR` name the two. A service without this parameter
  answers 400. The launch profile `snp-ch-stage0-2c-2g` (`snp.vmm`
  `cloud-hypervisor`, the stage0 pinned by SHA-256, no CPU model or
  signature); `occam.image.profile_vmm` names a profile's launcher,
  `snp_cpu_kwargs` sends it, `occam-image build` refuses such a profile (it
  computes QEMU measurements only) and `occam-image verify` says SKIP for
  its measurement. `examples/onboard_tenant.py --vmm cloud-hypervisor`
  registers an image built under a QEMU profile for its Cloud Hypervisor
  launch, `source = build`, with its root hash.
- `occam-share-releaser`: serve your share of split secrets to attested
  enclaves only, optionally bound to a release log. It verifies a token with
  the checks of `occam.verify.verify`; `--issuer URL` also checks `iss`. It
  wraps the share to the strongest key the result names: to
  `enclave_encryption_key_mlkem1024p384` with `secret_wrap` v3, only when
  the request's `recipient_pubkey_mlkem1024p384_b64` equals it
  (`--require-wrap-v3` refuses a result that names none), else X-Wing (v2)
  or P-256 (v1) the same way.
- `occam-share-releaser` holds every cached signer key to the measurements
  trusted at the moment a token arrives: a decision plane retired by a
  statement, or aged out of the log, is refused even while its running
  guests present the key verified before. With `--release-statements` the
  directory is verified again when a statement file is added, changed or
  removed, and at least every minute. The evidence is fetched and verified
  outside the lock that guards the keys. Without `--tenant` its banner says
  it serves ANY tenant of the control plane, with a warning.
- `occam-image releaser --print-systemd-unit` with `--release-log-state`
  makes the state file's directory writable (`ReadWritePaths=`), and refuses
  a state file inside OUT, which the unit keeps read-only.
- `occam-share-releaser` (and so `occam-image releaser`) asks the public
  revocation lookup, `GET <cp>/.well-known/revocations/{jti}` on the control
  plane `--signer-evidence` names, before it spends a token's nonce, and
  refuses a revoked result and no answer alike (not reached, a status other
  than 200, a body that is not the service's answer about that jti, a jti
  that is not a UUID): its host must reach the control plane. The answer is
  the operator's statement: it stops a result the operator withdrew, not the
  operator. The lookup is asked only for a nonce it issued and has not
  spent, so a replayed token costs no request to the control plane.
- `occam.release_statement`, `occam.release_log`, `occam.dp_bundle`: signed
  release statements, their append-only log, and the decision plane's launch
  bundle recomputed on your machine.

### Confidential Kubernetes and inference

- `occam-k8s`, `occam.k8s_node`, `occam.k8s_pod`, `occam-k8s-controller`:
  pools of confidential Kubernetes nodes, attested pod identity, signed join
  and network secrets, revocation handling.
- A WireGuard preshared key per pair of confidential Kubernetes nodes: the
  network secret `OCCAM-K8S-NET/2` (`occam.k8s_join`: `wg-psk=` and
  `peer-without-psk=` lines, `WgPskRoot`, `parse_wg_psk`; the node's
  `net-config` refuses `OCCAM-K8S-NET/1`, `net-no-psk`), and in
  `occam-k8s register` and `net set` the roots kept in
  `image/keys/wg-psk.json`, `--wg-psk-from`, `--rotate-wg-psk`,
  `--peer-without-psk`. Each pair derives its key (HKDF-SHA384) from the
  root in use, on the node, in `occam-k8s-wg`. A node image takes only an
  `OCCAM-K8S-NET/2` network secret, and its nodes have no WireGuard session
  with the nodes of a pool whose image takes `OCCAM-K8S-NET/1` unless the
  network secret names their measurement with `--peer-without-psk`:
  `occam-k8s upgrade` moves such a pool, and refuses two pools whose nodes
  would have no session (chapter 11 of the documentation).
- `occam-ci-proxy`, `occam.ohttp`, `occam.hpke_mlkem1024p384`: an
  OpenAI-compatible local endpoint whose requests are encrypted end to end
  to an attested inference VM. One HPKE suite: MLKEM1024-P384 (HPKE KEM
  `0x0051`: ML-KEM-1024, the parameter set CNSA 2.0 approves, with P-384),
  HKDF-SHA384, AES-256-GCM. `occam-ci-proxy` refuses a gateway key
  configuration of another suite, X-Wing (`0x647a`) or one offering
  HKDF-SHA256 included (`key_suite`). The OHTTP response keys are derived
  with the suite's KDF (RFC 9458 section 4.4), HKDF-SHA384.
- `occam.hpke_mlkem1024p384`: `MLKEM1024_P384` and `MlKem1024P384Kem` (Npk
  and Nenc 1665 bytes, a 32-byte seed as private key, the seed read as
  `secret_wrap` v3 reads it), `KDF_HKDF_SHA384`; `labeled_extract` and
  `labeled_expand` take a required `kdf_id` keyword; a `Context` carries its
  `kdf_id`. RFC 9180's key schedule and exporter over `cryptography`'s
  ML-KEM-1024 and P-384 (its own `KEM.MLKEM1024_P384` HPKE is single-shot,
  without the exporter OHTTP needs), held to draft-ietf-hpke-pq-05 Appendix
  A.6, exactly this suite, and to `cryptography`'s single-shot HPKE both
  ways.
- `occam.ohttp`: `SUITE` is `(0x0051, 0x0002, 0x0002)`;
  `KEM_MLKEM1024_P384` and `KDF_HKDF_SHA384`; a key configuration of the
  suite is 1674 bytes; `ChunkedResponseReader` and `ChunkSealer` take a
  required `kdf_id` keyword.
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
- The test suite stops at collection when the installed `cryptography` is
  below the floor `pyproject.toml` declares.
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
  command). Where a message tells you to install the SDK, it names this
  repository, `github.com/ovh/occam-sdk`, never a package index.
- The README names the public repository of the decision plane's sources,
  `github.com/ovh/occam-transparency` (one tag `dp-<first 12 hex of the
  measurement>` per deployed version), from which its binaries rebuild byte
  for byte.
