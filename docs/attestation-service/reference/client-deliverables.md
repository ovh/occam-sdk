---
title: "oCCAM - Client deliverables"
excerpt: "What a customer is handed, who each piece is for, what it does and does not do, how to get it, how mature it is, and which one to use for what"
updated: 2026-11-30
status: built
---

# Client deliverables

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

> **Status: built.** Every deliverable on this page exists and is described
> as it is today, with the source of each maturity claim. Two of them have
> parts that have never met the live service: they are named in their
> section and listed under [Not yet available](#not-yet-available).

oCCAM is a service you call over HTTPS. What runs on **your** side is a
small set of deliverables, each for one kind of user. This page says, for
each: who it is for, what it does, what it does not do, the language, how
to get it, and how far it has been tested. Start with the
[table below](#i-want-to-x-i-use-y) if you know what you want to do.

## Before you start

- **Only the SDK is on a package index.** The SDK is on PyPI as
  `ovhcloud-occam`, and in its public repository,
  `https://github.com/ovh/occam-sdk`. `occam-verify` is not on crates.io, the
  Terraform provider is not on the Terraform Registry: they are handed to you
  by the operator.
- "Observed against the live service" below means run against a deployed
  control plane on real hardware (AMD SEV-SNP, EPYC 9135 Turin; Intel TDX).
  "Tested" alone means tested against fixtures or a stub of the service.
- The evidence behind each line is in the
  [capability matrix](../../as-built/capability-matrix.md), which is right
  when it and this page disagree.

## At a glance

| Deliverable | For | Language | What it is | How you get it | Maturity |
|---|---|---|---|---|---|
| [Python SDK, `occam-sdk`](#the-python-sdk-occam-sdk) | tenant operator, Relying Party, image author | Python 3.10+ | the main client: verify results, sign what you approve, drive the API, build cVM images, serve your shares | the wheel from the operator, or `pip` from the signed tag `occam-sdk-v1.1.1` | **1.1.0**; its installed wheel observed against the live service |
| [`occam-verify`](#occam-verify-rust-relying-party) | Relying Party written in Rust | Rust | a library: verify an Attestation Result, unwrap a released secret, no networking | a `git` dependency on the public repository `occam-transparency`, tag `dp-<measurement>` | built and unit-tested; not packaged; **no `tee` signer check at the tag `occam-v1.2.0`** |
| [Terraform provider](#the-terraform-provider) | DevOps, infrastructure as code | Go | tenants, whitelist entries and enrolment credentials as Terraform resources | a versioned binary and its checksum from the operator, installed in Terraform's local mirror | tested; one resource and one data source observed against the live service |
| [Customer tools](#the-customer-tools) | tenant operator | Python, shell | single-purpose scripts: sign, split, release a share, provision a disk-bound node | the `files/` of the customer documentation, or the repository | each tested by its own suite; most are front ends over the SDK |
| [The agent](#the-agent-and-the-dashboard) | nobody installs it by hand on a measured image | Rust | runs inside your guest: enrols, attests, fetches secrets | served by the control plane; built into the image | observed on SEV-SNP and TDX |
| [The dashboard](#the-agent-and-the-dashboard) | operator, tenant users | TypeScript (React) | web UI over the same API | `https://<domain>`, sign-in given by the operator | tested, deployed |

## I want to X: I use Y

| I want to | I use | Who |
|---|---|---|
| Verify an Attestation Result in Python, including **who holds the key** that signed it (`tee` mode) | `occam.verify` and `occam.signer_evidence` (SDK) | Relying Party |
| Verify an Attestation Result in a Rust service | `occam-verify` `verify()`, **plus** the SDK's signer-evidence check run once per key, or a pinned `okms` key | Relying Party |
| Check whether a result was revoked | `occam.verify.check_revocation` (SDK), or `occam_verify::RevocationCheck::for_result` for the URL (Rust) | Relying Party |
| Open a secret released to an enclave, outside the agent | `occam.secret_wrap` (SDK) or `occam_verify::unwrap_secret` (Rust) | whoever holds the enclave's key |
| Register an image's measurement, computed by the service from the image | `OccamClient.compute_measurement` (SDK), or `examples/onboard_tenant.py` | tenant operator |
| Sign my whitelist and my policy set with a key oCCAM never sees | `occam.tenant_signing` (SDK), or `sign-whitelist.py` (`sign-set`, `sign-policies`, `sign-rotation`) | tenant operator |
| Turn on signed policies for a tenant without refusing an attestation on the way | `occam.enable_signed_policies` (SDK) | tenant operator |
| Issue, renew, revoke an enrolment credential, or require one | `occam-credential` (SDK), or the `occam_enrolment_credential` resource (Terraform) | tenant operator, DevOps |
| Split a secret 2-of-2 so oCCAM never holds it whole | `occam.secret_split` (SDK), or `split-secret.py` | tenant operator |
| Serve my half of a split secret only to an attested enclave | `occam-share-releaser` (SDK), or `occam-image releaser` for a registered image | tenant operator |
| Turn my Ubuntu cloud QCOW2 into a cVM whose disks open only after it attests | `occam-image build`, `verify`, `register`, `releaser` (SDK, `[image]` extra) | image author |
| Fetch and check the firmware a measurement starts with | `occam-firmware list`, `fetch`, `verify` (SDK) | image author, tenant operator |
| Check my TEE server, and prepare its operating system | `occam-host audit`, `configure` (SDK), on the server as root | server operator |
| Bind a node's `/data` to its attestation (reference procedure) | `provision-disk-bound-node.py`, on your own SEV-SNP host | tenant operator |
| Keep my tenants, whitelist entries and enrolment credentials in version control | the Terraform provider | DevOps |
| Look at my enclaves, policies, measurements and audit log | the dashboard | tenant users, operator |
| Get the agent into my guest | build it into the image: `occam-image build --agent` (cVM), or `build-measured-initrd.sh --agent` (measured direct boot) | image author |

## The Python SDK, `occam-sdk`

**For** the tenant operator (on its own machine), the Relying Party, and
the image author. It is the main deliverable: every journey of the
[SDK kit](../../sdk-python/README.md) runs through it.

**What it does.** Three roles, kept apart in its modules
([its README](../../../README.md)):

| Role | Modules | Needs |
|---|---|---|
| Relying Party | `occam.verify` (result, revocation, discovery), `occam.signer_evidence` (the `tee` signer's SEV-SNP evidence to AMD's root), `occam.relying_party_nonce` | nothing secret: public `GET`s only |
| Tenant, on its own machine | `occam.tenant_signing`, `occam.secret_split`, `occam.secret_wrap`, `occam.enrolment_credential`, `occam.measurement`, `occam.tdx_measurement`, `occam.tdx_image` | the tenant's P-256 key, which oCCAM never sees |
| Tenant, against the API | `occam.client.OccamClient`, `occam.enable_signed_policies` | an OAuth client bound to the tenant |

And these commands, installed with the package:

| Command | What it does |
|---|---|
| `occam-image` | `build` (the pinned builder container over your QCOW2), `verify`, `register`, `releaser`, `profiles`: a cVM image whose LUKS2 + dm-verity root and LUKS2 `/data` open only after it attests ([chapter 10](../../sdk-python/10-build-a-confidential-vm-image.md)) |
| `occam-credential` | `issue`, `renew`, `resign`, `list`, `revoke`, `require`, `policy`: enrolment credentials drawn on your machine and signed with your key |
| `occam-firmware` | `list`, `fetch`, `verify` (and `publish`, the operator's): the OVMF a launch measurement starts with, checked by SHA-256 ([Obtain and verify the firmware](../how-to/obtain-and-verify-firmware.md)) |
| `occam-share-releaser` | serves your share of a split secret, wrapped to the quote-bound key of an enclave whose result it verified, after checking the decision plane's evidence |
| `occam-host` | `audit` (read-only), `configure` (the plan, then with `--yes` the kernel, command line, swap and on Intel the quote service; never a reboot, never the BIOS), `scripts`, `version`, on your TEE server as root ([Check and prepare a TEE server](../how-to/check-and-prepare-a-server.md)) |

The sdist and the repository also carry example scripts
(`examples/onboard_tenant.py`, `relying_party_verify.py`,
`release_split_secret.py`, `withdraw_measurement.py`, `retire_policy.py`,
`resign_policies.py`, `verify_decision_plane.py`); the wheel does not.

**What it does not do.** It runs nothing inside your guest (that is the
agent). It never sends your tenant key or your kept share to oCCAM. It does
not publish anything on your behalf. `fetch_jwks`
and `discover` take no TLS context: a Relying Party behind a private CA
installs its own opener.

**Language and dependencies.** Python 3.10 or later, one dependency,
`cryptography>=50.0.1`; the `[image]` extra adds `sev-snp-measure==0.0.13`
for `occam-image verify`'s SEV-SNP recomputation.

**How you get it.** From the public repository,
`https://github.com/ovh/occam-sdk`: the release `occam-sdk-v1.1.1` holds the
wheel `ovhcloud_occam-1.1.1-py3-none-any.whl`, the sdist `ovhcloud_occam-1.1.1.tar.gz`
(which carries the examples) and a `SHA256SUMS` file naming both, which you
check them against before installing
([chapter 2](../../sdk-python/02-install-and-authenticate.md)); or
`pip install .` in a checkout at the signed tag `occam-sdk-v1.1.1`. Or from
PyPI: `pip install ovhcloud-occam`.

**Maturity.**

- Version **1.1.1**, from the signed tag `occam-sdk-v1.1.1`, its API (the
  SDK's README) under semantic versioning, the classifier `Alpha`: the SDK
  is in alpha, as the service is, and its interfaces can still change
  between releases. 1.1.0 was the first public release; what it requires of a
  caller (the
  changelog's *1.1.0*;
  1.1.1 adds that a split build with an application secret not given by
  value names `--split-signer`):
  `put_secret` stores a whole secret only with
  `acknowledge_operator_access=True` and refuses a name outside 1 to 192
  characters of `A-Z a-z 0-9 . _ -`; `occam.inference_node apply` requires
  `--policy-signer` when the image carries API keys (`--no-api-keys`
  otherwise); `occam-image register --secret-value ci-api-keys=FILE` signs
  the list (`--ci-api-keys-unsigned` for an image built before);
  `verify_snp_report` holds the AMD certificates to their validity windows;
  a release statement may carry `retires`, which an SDK before 1.1.0
  refuses, so upgrade every releaser that follows the release log.
- New on the releasers (`occam-share-releaser`, `occam-image releaser`):
  `--min-dp-snp-tcb` (the decision plane's own SEV-SNP evidence held to
  your TCB floor), `--release-log-min-index` and `--max-statement-age`
  ([Release a secret](../how-to/release-a-secret.md)).
- Its test suite passes on the source tree, and against the installed
  wheel run outside a checkout (but for the tests that read the sources).
- Against the live service: the release's wheel, installed in a fresh
  virtual environment, passes the SDK's live checks against a deployed
  control plane. Every chapter of the kit has run through the SDK on real
  hardware ([kit start page](../../sdk-python/README.md)).
- What each release added and what it did not test are in its
  changelog.

## `occam-verify` (Rust Relying Party)

**For** a Relying Party whose service is written in Rust.

**What it does.** A library (`occam-verify`,
its README) with two functions: `verify()` checks an Attestation Result
(ES256 JWT, EAT profile) against the JWKS body you fetched: `kid`, the
signature with ES256 pinned, `iss`, `aud`, `exp`, your `eat_nonce` and
`policy_result == "pass"`; `unwrap_secret()` opens a secret released to an
enclave, for whoever holds the enclave's encryption private key.
`RevocationCheck::for_result` builds the revocation lookup URL. It does no
networking: you fetch, it checks.

It is an **independent implementation**: it does not depend on the
service's own crate except to cross-check in its tests, so that the service
and a third party agreeing is evidence rather than one piece of code
agreeing with itself.

**What it does not do.** At the tag `occam-v1.2.0` it does **not** verify
the SEV-SNP evidence of the key that signs results in `tee` mode: `verify()`
trusts whatever key the JWKS lists. The Python SDK's `occam.signer_evidence`
does that check; a Rust Relying Party runs it once per signing key, or pins
the key another way
([Verify the decision plane](../how-to/verify-the-decision-plane.md)). A
later version of the crate adds that check
(`signer_evidence::verify_signer_evidence` and `verify_with_signer_key`,
with the AMD certificates' validity windows and an optional TCB floor) and
`unwrap_secret_v2` for a `secret_wrap` v2 release, but no tag carries it
yet. It does not fetch the revocation answer for you.

**How you get it.** Not on crates.io, never packaged. A `git` dependency on
the public repository
[github.com/ovh/occam-transparency](https://github.com/ovh/occam-transparency),
pinned to the tag of the decision-plane version you rely on:

```toml
[dependencies]
occam-verify = { git = "https://github.com/ovh/occam-transparency", tag = "dp-<first 12 hex of the measurement>" }
```

**Maturity.** Built and unit-tested, compiled by every release build and
linted with the workspace. It has never been packaged
(its README,
*Publishing status*; the capability matrix, `occam-verify` row).
The results it verifies have been issued by the live service attesting a
real SEV-SNP guest.

## The Terraform provider

**For** DevOps teams that keep a tenant's trust decisions in version
control, with a reviewer on each change.

**What it manages** (`internal/provider/provider.go`):

| | |
|---|---|
| `occam_tenant` | a tenant (needs an administrator credential), and its automatic revocation of stale enclaves (`auto_revoke_stale_after_secs`, `force_stale_revocation`) |
| `occam_measurement` | one whitelist entry |
| `occam_enrolment_credential` | one enrolment credential: the key drawn where Terraform runs, signed with the tenant key, written to a file and never to state |
| `occam_enclaves` *(data source)* | the enclaves that enrolled |
| `occam_enrolment_policy` *(data source)* | whether the tenant requires an enrolment credential |

**What it does not do.** No policy resource: policies are written through
the API or the dashboard and signed with your key. No resource for the
enrolment requirement, which is one-way (`occam-credential require`). No
enclave resource: an enclave appears when an agent enrols, it is not
declared. It never signs the whitelist or the policy set: that is done
with a key oCCAM must never hold, by the SDK or `sign-whitelist.py`.

**Language.** Go (`go 1.27.0`, toolchain `go1.27.5`).

**How you get it.** Not on the Terraform Registry, and its source is in
no public repository: the operator hands it to you, a binary per platform
you run Terraform on, named with its version
(`terraform-provider-occam_v<version>`), with a `SHA256SUMS` file sent by
the channel you trust for your other credentials. Check the binary against
it (`sha256sum -c SHA256SUMS --ignore-missing`), put it in Terraform's
implicit local mirror,
`~/.terraform.d/plugins/registry.terraform.io/ovh/occam/<version>/<os>_<arch>/`
(on Windows under `%APPDATA%/terraform.d/plugins/`), and pin that
version in `required_providers` (`source = "ovh/occam"`, `version = "=
<version>"`); `terraform init` records its hash in `.terraform.lock.hcl`,
which you commit. A binary that reports its version as `dev` was not built
for a hand-over: ask for a versioned one. The resources, the configuration
and the examples: its README.

**Maturity.**

- Its test suite passes on Windows under Go 1.27.4, and passed on Linux
  under Go 1.26.9 with a
  real Terraform 1.16.5; unit tests answer with the JSON the service's
  handlers write, and four tests drive a real Terraform against an
  in-process stub
  (its README,
  *Building and testing*).
- Against the live service: `run-acceptance.sh` passed: one enrolment
  credential registered,
  read back and revoked through `occam_enrolment_credential`, and the
  `occam_enrolment_policy` data source read
  (its README,
  *The acceptance run*).
- **Never against the live service:** `occam_tenant` (its automatic
  revocation setting included), `occam_measurement`, `occam_enclaves`, a
  credential re-signed or replaced. The capability matrix rates it
  "partial - tested".

## The customer tools

Scripts the customer documentation hands out under `files/`. Most are
command-line front ends over the SDK; prefer the SDK where it does the same.

| Tool | For | What it does | Relation to the SDK | Tested |
|---|---|---|---|---|
| `sign-whitelist.py` | tenant operator, on its own machine | `genkey`, `pubkey`, `sign-set` (gate-2 whitelist signature), `sign-policies` (the signed policy set), `sign-rotation` (a new key authorised by the old) | a CLI that imports `occam.tenant_signing`: one implementation of the signed bytes | against the vectors the service carries |
| `split-secret.py` | tenant operator | `split` a secret into two XOR shares (one for oCCAM, one you keep), `combine` them | a separate, standard-library implementation on purpose, checked against `occam.secret_split` | the SDK's `test_secret_split.py`, which runs the tool |
| `share-releaser.py` | tenant operator | the share releaser | a shim over `occam.share_releaser` (`occam-share-releaser`): no code of its own | its own test suites |
| `provision-disk-bound-node.py` | tenant operator, on its own SEV-SNP host | registers a disk-bound node's image (the service computes the measurement), signs, stores oCCAM's share of the disk key; `--rotate-key`, `--finalize-rotation`, `--issue-credential` | uses the SDK | its own suite, against a stub; the whole procedure observed on real SEV-SNP hardware ([Bind a node's disk](../how-to/bind-a-node-disk.md)). Runs alone, with the SDK installed |

**Not a customer tool:** `enable-signed-policies.py` is
operator-assisted. It turns on signed policies for one policy,
authenticated as the deployment's **administrator** from its
`.env`, and run on the control-plane server it keeps the tenant
key there; it is not handed out under `files/`. Its customer counterpart is
the SDK's `occam.enable_signed_policies.enable_signed_policies`, which signs
on your machine and authenticates with your own OAuth client
([Sign your policies](../how-to/sign-your-policies.md)).

The customer documentation also hands out host scripts for a customer's own
TEE host (the host scripts `host-tee.sh`, `host-audit.sh`, `host-snp.sh`
and `host-tdx.sh` the SDK's `occam-host` runs, `build-amdsev-ovmf.sh`,
`build-measured-initrd.sh`, `image-guest.sh`); they are described in the
how-to that uses each ([Check and prepare a TEE server](../how-to/check-and-prepare-a-server.md)
for the first four).

## The agent and the dashboard

Not deliverables you integrate, named here to place them.

- **The agent** (`occam-agent`, Rust) runs **inside your guest**: it
  enrols, attests every minute and fetches secrets over mTLS. It is served
  by the control plane (`/agent/install.sh`, the signed package under
  `/agent/<version>/`), and on a measured image it is **inside the
  measurement**: built into the initrd by `occam-image build --agent` or
  `build-measured-initrd.sh --agent`, never installed by hand afterwards
  (the installer refuses to run on a measured-boot guest). See
  [Put the agent inside the measurement](../how-to/measure-the-agent.md).
- **The dashboard** (React, TypeScript) is the web UI over the same API, at
  your endpoint, for the operator and a tenant's users. It shows and edits;
  it never signs with your key (a withdrawal it flags is done with the SDK).

## Not yet available

- **A release on a public package index.** `occam-verify` and the provider
  are on no public index yet (the SDK is on PyPI, as `ovhcloud-occam`). See
  each one's README.
- **The signer-evidence check in Rust.** `occam-verify` does not verify the
  `tee` signer's SEV-SNP evidence; a Rust Relying Party uses the SDK for it.
  Tracked in [Consume an attestation result](../how-to/consume-an-attestation-result.md#not-yet-available).
- **The Terraform provider against the live service beyond credentials.**
  `occam_tenant` (its automatic revocation setting included),
  `occam_measurement` and `occam_enclaves` have run against a stub only.

---

**Questions?** Access [OVHcloud support](https://help.ovhcloud.com/).
