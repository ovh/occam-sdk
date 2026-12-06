---
title: "Verify the decision plane"
excerpt: "Check, with AMD's root and nothing of oCCAM's, that the key signing your Attestation Results was born inside a measured SEV-SNP guest"
updated: 2026-11-30
status: built
---

# Verify the decision plane

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands,
> and, to rebuild the decision plane's binaries, the public
> `occam-transparency` repository (section 2).

**Purpose:** decide whether to trust the key that signs your Attestation
Results, from evidence you check yourself against AMD's root - and then
trust **only** that key.
**Who:** a Relying Party, or the releaser that guards your secret.

> **Status: built.** Observed on SEV-SNP hardware (EPYC 9135 Turin, RELEASE
> AmdSev firmware): the decision-plane guests boot by measured direct boot,
> `sev-snp-measure` recomputes their launch measurement from the artefacts
> and it matches the report, and the Python SDK accepts each guest's
> result-signing key (AMD chain to the pinned ARK, report signature, guest
> policy, measurement, binding, `kid`); `signer-evidence?kid=` answers `200`
> for each live guest and `404` for an unknown `kid`; a result signed in a
> guest verifies against that key alone, and one signed by the OKMS key is
> refused by the same check. Every guest boots one archive and is **one**
> measurement - observed with two guests, a disk-bound node's full check
> passing through them. What is not yet available is listed under
> [Not yet available](#not-yet-available); read
> [what this does not prove](#what-this-does-not-prove) before you rely on it.

## Why the JWKS is not enough

Checking a result's signature against `/.well-known/jwks.json` proves the
result was signed by a key in that set. It says nothing about **who can use
that key**. With `result_signer = okms` - the mode of the api-gw pods - the key lives in OVHcloud KMS and whoever
holds the control plane's OKMS credentials - the operator - can sign a result
for a quote nobody verified.

With `result_signer = tee`, `api-gw`, `verifier-svc` and `policy-engine` run
inside a measured SEV-SNP guest whose root filesystem is its measured
initramfs (no sshd, no getty, credentials on a disk whose accepted names are
themselves measured). `api-gw` generates the result-signing key inside the
guest at boot, and asks the Secure Processor for a report whose `REPORT_DATA`
commits to it:

```text
REPORT_DATA = SHA-512( "occam/result-signer/v1\0" ‖ 0x04 ‖ X ‖ Y )
```

where `X ‖ Y` are the P-256 public key's coordinates
(`occam_shared::result_signer_binding`; the SDK's `occam.signer_evidence` is
the independent Relying Party half). The report, the key and AMD's
certificates are served at `/.well-known/signer-evidence`.

Several guests can run at once - instance *N* at `192.168.100.(3+N)` - each
with **its own key**. Every guest records its evidence in the
`decision_plane_signers` table, so the JWKS lists every live guest's key and
`/.well-known/signer-evidence?kid=<kid>` answers for any of them, whichever
guest the request lands on.

**One measurement for every instance** (observed). The image measures the
guests' network and gateway; each instance's address arrives on its
unmeasured credentials disk, and the guest's `/init` refuses one outside the
measured network. Every instance boots the same archive, so you pin **one**
value.

**Between guests.** A guest that verifies a result another guest signed (a
release, for example) admits that guest's key only after verifier-svc has
verified the other guest's SEV-SNP report to the AMD root, the report's
measurement equals its own, and its `REPORT_DATA` commits to the key; it
never trusts the key's row in `decision_plane_signers` alone, which the
service's database role can write. Your own check below never relies on
that table either: it verifies the evidence itself.

```text
 Relying Party                          oCCAM (tee mode)                 AMD
 ─────────────                          ────────────────                 ───
 GET /.well-known/attestation-service ─►  result_signer = "tee"
 result's JWS header ─► kid
 GET /.well-known/signer-evidence?kid= ─► { report, jwk, kid,
                                            vcek, cert_chain }
   │
   │ 1. ARK (pinned by public key) → ASK → VCEK ───────────────── AMD's root
   │ 2. report signature under the VCEK
   │ 3. POLICY has neither DEBUG nor MIGRATE_MA
   │ 4. MEASUREMENT ∈ the decision-plane builds YOU trust (one value for
   │    every guest)
   │ 5. REPORT_DATA == SHA-512(tag ‖ 0x04 ‖ X ‖ Y) of the jwk
   │ 6. kid == RFC 7638 thumbprint of the jwk == the kid you asked for
   ▼
 trusted key set = { that jwk }  and nothing else
   │
   └─► verify the Attestation Result against it
```

## Before you start

- The control plane's issuer - read it from `/.well-known/attestation-service`,
  never guess it: it carries an `/api` suffix by default.
- The Python SDK (1.1.0) and `cryptography` ≥ 50.0.1 - see the
  [SDK kit](../../sdk-python/README.md). Nothing else: the check uses AMD's
  pinned roots and no oCCAM component.
- **The 48-byte launch measurement of the decision-plane build you trust**
  (96 hex; one for every guest, and two during a switch-over between
  builds). This is your decision and has no default: without it, the check
  below would prove only that *some* code runs in a TEE.

## In one command

```bash
# any machine with the checkout (examples/ is in the SDK's sdist, not in the wheel)
python examples/verify_decision_plane.py \
    --issuer "$ISSUER" \
    --measurement <96 hex: the decision-plane build you trust> \
    --token-file result.jwt --nonce "$NONCE_YOU_ISSUED"
```

`--measurement` repeats; `--audience` defaults to the discovery document's;
`--no-nonce` replaces `--nonce` when you accept a replayable result. Expected
output:

```text
signer key   kid <RFC 7638 thumbprint>
guest        measurement <96 hex>
             report v5, product Turin, reported TCB <16 hex>
result       pass for enclave <enclave id>, signed inside the guest
ACCEPTED
```

Exit 0 is ACCEPTED, 1 `REFUSED: <the step that failed>`, 2 a usage error,
3 `result_signer = 'okms'` (nothing to verify). The script checks the
evidence of **the guest that answered**; with several guests, a result signed
by the other one is then refused with "no published key carries kid".
Steps 3 and 4 below fetch the evidence by the result's own `kid`, which is
what your code should do.

## 1. Ask which signer is in use

```bash
curl -s "$OCCAM/.well-known/attestation-service" \
  | jq '{issuer, result_signer, signer_evidence_uri, signer_evidence_by_kid_uri, audience, caveats}'
```

`result_signer` is `okms` or `tee`. It is the service's **claim** and you do
not stop at it. In `okms` mode `signer-evidence` answers `404`, with a body
saying the results are signed by an OKMS key - there is nothing to verify, and
the SDK raises an error that says so rather than reporting an outage.

`caveats.verifier_in_tee` follows the mode (`true` in `tee` mode), and
`caveats.verifier_in_tee_proof` says what proves it: in `tee` mode, "claimed,
not proven by this document" - the evidence is the proof. Either way it is
the operator's statement; the check below is yours.

## 2. Decide which measurements you trust

Recompute each from the decision-plane artefacts - the AmdSev OVMF, the
kernel, the initramfs archive, the command line, the vCPU count and type -
with a tool that is **not** oCCAM's:

```bash
# any Linux machine with the artefacts
pip install sev-snp-measure
sev-snp-measure --mode snp --vcpus 2 --vcpu-type EPYC-v4 \
    --ovmf OVMF.fd --kernel decision-plane-vmlinuz --initrd decision-plane-initrd.img \
    --append "<the exact command line>"
```

**The recommended source: the release log.** Rather than recomputing each
new build by hand, pin the operator's release key once and take the
measurements its signed statements publish in the release log
(`https://<storage-host>/release-log/`, the address the discovery document's `release_log` key gives, under Object Lock, append-only, every head signed;
a base address for tools, not a page: the bucket cannot be listed, so that address opened in a browser answers
`AccessDenied`, while each file under it, `release-key.pub.pem`, `heads/NNNNNN.dsse.json`, `entries/NNNNNN.dsse.json`, answers):
`occam.release_log.trusted_measurements(LOG, keys)` in code, `--release-key`
with `--release-log` on a share releaser. Take the release key's public half once, from the bucket
(`https://<storage-host>/release-log/release-key.pub.pem`), and **compare its key id
with one you obtained outside the control plane** (the operator's
announcement, your contract): `python -c "from occam import release_statement as r;
print(r.key_id(r.load_public_key(open('release-key.pub.pem','rb').read())))"` must print
`0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY`. The bucket and the control plane are the operator's: neither alone
vouches for the key. What the log adds to
the operator's word: a statement shown to you alone is one the published
log lacks, and with a minimum age you have that long to reproduce a new
measurement (below) before you accept it.

**Where each input comes from today:**

- **From the control plane, without asking anyone:** the firmware it
  publishes - `GET /.well-known/firmware` lists each with its SHA-256 and a
  `download_uri`, but does not say which one the decision plane boots - and
  the measurement the running decision plane proves, read from its evidence
  once AMD's chain and the report's signature hold:
  `occam.signer_evidence.evidence_measurement(fetch_signer_evidence(ISSUER))`
  (for a split image, `occam-image releaser OUT
  --decision-plane-measurement-from-cp` does the same and prints the value
  to pin). That is **trust on first use**: it tells you which build runs
  now, not that it is a build you accept.
- **From this repository:** the command line, `console=ttyS0 rdinit=/init
  panic=-1`, as `build-decision-plane-initrd.sh` writes it,
  and the launch shape below.
- **From the operator's launch bundle** (published by every deploy;
  recomputed independently from it, observed): for each
  measurement, the firmware,
  kernel, initramfs and command line the guests were launched with, in an
  Object Storage bucket under Object Lock, named by the measurement.
  The SDK with its `image` extra (installed from its public repository,
  `https://github.com/ovh/occam-sdk`:
  [Install and authenticate](../../sdk-python/02-install-and-authenticate.md)),
  then `occam-dp-bundle fetch --base-url
  https://<storage-host>/decision-plane
  --measurement <hex> --out DIR` holds each file to the bundle's manifest
  and recomputes the measurement with virtee's `sev-snp-measure`;
  `occam-dp-bundle command DIR` prints the command to run yourself
  ([Verify results](../../sdk-python/04-verify-results.md#the-decision-planes-measurement)).
  It proves which bytes the measurement stands for, not that they come from
  the sources.
  The service's public page `https://<domain>/transparency` reads the
  control plane's record of the bundle in your browser, links each file,
  and gives these commands filled with the service's address; it recomputes
  nothing. It is oCCAM's public entry in each region: when no
  verifier is in service it shows the newest recorded bundle
  (`GET /.well-known/decision-plane-bundle?latest=1`), amber, and says so; and
  a copy of it, as the measured decision plane serves it, is kept in the
  same bucket under Object Lock at
  `https://<bucket>/transparency/<measurement>/index.html`, with the
  bundle's record beside it. The copy's bytes occur inside the bundle's
  `occam-api-gw` (the page is compiled in), which you can check on the
  bundle's `initrd.img`.
- **From the public `occam-transparency` repository**
  (`https://github.com/ovh/occam-transparency`): the sources of each
  deployed version, one commit per version tagged `dp-` and the first 12
  hexadecimal characters of its measurement, its `MANIFEST.json` naming the
  oCCAM commit the release log's statement names, and the procedure that
  rebuilds the three decision-plane binaries (`occam-api-gw`,
  `occam-verifier-svc`, `occam-policy-engine`) byte for byte. Its
  `README.md` gives the commands: extract the three binaries from the
  bundle's `initrd.img` (its `dp-archive.py extract`), rebuild
  them from the tag (its `build-dp-binaries.py`, Linux x86-64, git, Rust
  1.100.0), and compare their SHA-256. That ties the measured binaries to
  public sources; the archive's other members (the guest kernel's modules,
  busybox, the measured configuration) are read from the bundle, not
  rebuilt.
- **From the operator only, until a bundle is published:** the kernel and
  the initramfs archive - no endpoint serves them - and which firmware the
  guests boot. The archive
  cannot be rebuilt from the repository alone: it holds the operator's
  release binaries, the guest kernel's modules and the deployment's own
  configuration (among others the region, issuer, audience and trusted
  proxies, the SEV-SNP TCB floor, the guests' network and gateway, and the
  administrators' JWKS), all measured.
- **Published nowhere:** the current decision-plane measurement as a value
  of record. A measurement printed in this documentation is an example.

`decision-plane-guest.sh` launches with two vCPUs of type `EPYC-v4`. The value
changes with any change to the archive - the region, the issuer and the
guests' network and gateway are measured configuration - and with the
firmware: a RELEASE and a DEBUG OVMF give different measurements, and a
DEBUG one is a test value, never one to publish. Every guest instance boots
the same archive, so you trust one measurement for all of them. **Do not
copy an example value from any page into production.**

> **What you are trusting here, stated plainly:** that the artefacts are a
> build of the published sources. The archive is built with fixed mtimes, sorted
> files, `gzip -n` and `cpio --reproducible`, but nobody else has rebuilt the
> decision-plane image, so the artefacts and their measurement are something
> the operator publishes; its three binaries you can rebuild yourself from
> `occam-transparency` (section 2). The check below then proves that the key belongs to
> *that* build - not that the build is what the source says.

## 3. Verify the evidence for the key that signed your result

Each result names its signer in the JWS header's `kid`. Fetch that guest's
evidence and require the thumbprint you asked for:

```python
import base64, json, urllib.request
from occam.signer_evidence import fetch_signer_evidence, verify_signer_evidence

meta = json.load(urllib.request.urlopen(f"{OCCAM}/.well-known/attestation-service"))
ISSUER = meta["issuer"]
if meta["result_signer"] != "tee":
    raise SystemExit("this service does not sign its results in an attested guest")

header = json.loads(base64.urlsafe_b64decode(token.split(".")[0] + "=="))
kid = header["kid"]
key = verify_signer_evidence(
    fetch_signer_evidence(ISSUER, kid),                        # GET …/signer-evidence?kid=<kid>
    trusted_measurements=TRUSTED_DECISION_PLANE_MEASUREMENTS,  # 48 bytes or 96 hex: the build(s) you trust
    expected_kid=kid,                                          # catches a server ignoring ?kid=
)
print(key.kid, key.report.product, key.report.version)
```

A `kid` no live guest recorded answers `404`, raised as `UnknownSignerKid`.
`fetch_signer_evidence(ISSUER)` without a `kid` returns the evidence of the
guest that answered.

`verify_signer_evidence` raises `VerificationError` at the first step that
does not hold, naming it. It uses AMD's pinned ARKs and nothing of the
service's; it does not call `verifier-svc`.

## 4. Verify results against that key, and that key only

```python
from occam import VerifyOptions, verify_result

jwks = json.dumps({"keys": [key.jwk]}).encode()      # NOT the published JWKS
result = verify_result(token, jwks, VerifyOptions(
    issuer=ISSUER, audience=MY_AUDIENCE, expected_nonce=my_nonce))
```

This is the step most easily got wrong. In `tee` mode the published JWKS lists
the live guests' keys and deliberately omits the OKMS one; a Relying Party
that also trusts keys from anywhere else lets the OKMS key sign beside them,
and steps 1 to 3 become decoration.

Then make the other checks of
[Consume an attestation result](consume-an-attestation-result.md) - and, if the
tenant signs its policies, the `policy` claim of
[Sign your policies](sign-your-policies.md#what-a-relying-party-pins). The two
compose: the evidence proves which code decided, the `policy` claim says what
that code applied.

## 5. When the key changes

A guest's key is generated at every boot and dies with it, so its `kid`
changes at every restart, and each guest has its own (one measurement for
all of them, not their keys). `signer-evidence` is
served with `Cache-Control: public, max-age=300` for that reason (the JWKS
too, in `tee` mode). On a result whose `kid` you do not know, fetch the
evidence by that `kid` and **run the whole check again**; never accept a new
key without it. Keep the keys you verified keyed by `kid`.

## For the operator: building and routing the guests

This section is for whoever runs the control plane; a Relying Party does not
need it. Everything runs on the SNP host, from the repository root. The
whole sequence - send the API back to the pods, stop every guest, build the
archive, launch each guest from it (each launch recomputes the measurement
and verifies the guest as a Relying Party would), and route the API to the
guests - is one command:

```bash
# SNP host
sudo ./occam-snp.sh dp rebuild     # or: after-deploy, which also rebuilds the other guests
```

The steps it runs, for doing them by hand, are below.

**The kernel and its modules come from pinned packages**:
`build-decision-plane-initrd.sh` downloads `linux-image-<release>`,
`linux-modules-<release>` and `linux-modules-extra-<release>` as
`dp-kernel.pin.json` names them, refuses any byte whose SHA-256
is not the pin's, and extracts them with `dpkg-deb -x`. A Relying Party
rebuilding the archive fetches the same packages with
`python3 dp-kernel.py fetch` at the published commit.

```bash
# SNP host - build the guest archive (region and issuer from .env)
sudo ./build-amdsev-ovmf.sh        # RELEASE by default; ends "publishable: yes (RELEASE)"
sudo ./build-decision-plane-initrd.sh --trusted-proxies 192.168.100.1/32 --dns <resolver>
# once, for every instance: the network (--guest-net, default 192.168.100.0/24)
# is measured; each instance's address goes on its credentials disk

# SNP host - launch each from that archive, recompute its measurement, verify it as a Relying Party
sudo ./decision-plane-guest.sh --creds-from-cluster
sudo ./decision-plane-guest.sh --instance 1 --creds-from-cluster

# SNP host - send the API to the guests, check the first result each signs, or go back
sudo ./decision-plane-route.sh --to-guest
sudo ./decision-plane-route.sh --status
sudo ./decision-plane-route.sh --verify-latest
sudo ./decision-plane-route.sh --to-pods
```

`decision-plane-guest.sh` looks for `/opt/AMDSEV/ovmf/Build/AmdSev/RELEASE_GCC/FV/OVMF.fd`
(then `RELEASE_GCC5`) unless `OVMF=` names one, and warns on a `DEBUG_` path.
`DP_MAX_GUESTS` (default 2) refuses a third live guest; raise it on a host
with enough SEV-SNP ASIDs and memory.

`--to-guest` removes the `occam-api-gw` Service's selector and writes an
EndpointSlice, `occam-api-gw-guests`, listing every guest that
`decision-plane-guest.sh` verified and that answers `/healthz`, on port 8446.
It records them in `.env` as `OCCAM_DECISION_PLANE_GUEST_ENDPOINTS`,
which `06-deploy.sh` renders, so a deploy keeps the routing.
Before it routes, `--to-guest` waits until every running guest has been up
for the ingress's idle-connection timeout (60 s by default) and 5 s, the pods
serving meanwhile: the ingress may still hold a connection to the guest that
had an address before, which the relaunched guest answers by closing it, and
the ingress does not retry a `POST` (such a request would fail `502`).
`--to-pods` puts the selector back and empties it. `--verify-latest` checks
each routed guest's evidence with the Python SDK, then the newest Attestation
Result signed by that key, against that key alone; right after a relaunch
there is none yet, and it says so and exits 1.

The guests reach PostgreSQL only if the chart admits their addresses:
`./06-deploy.sh --deploy --decision-plane-guests
192.168.100.3/32,192.168.100.4/32`, a comma-separated list of `/32`s rendered
as `decisionPlane.guestCidr` and kept in `.env`
(`OCCAM_DECISION_PLANE_GUEST_CIDR`) for later deploys.

## Refusals and what they mean

`verify_signer_evidence` raises `VerificationError` at the first step that
fails, with these messages:

| Message (abridged) | Meaning | What to do |
|---|---|---|
| `this control plane signs with an OKMS key: it has no TEE evidence to provide` | `result_signer = okms`: `signer-evidence` answers `404` | Nothing to verify; the operator can sign. Decide whether you accept that |
| `UnknownSignerKid` | `?kid=` answered `404 OCCAM_ERR_015`: no live guest recorded that key | The guest that signed is gone (rebooted or stopped). Ask for a fresh result |
| `UntrustedMeasurement` (`the measurement ... is none of the ones you accept`) | A genuine report of a measurement you did not pin; its `measurement` attribute holds it | Refuse. Right after a deployment the previous build's guests are still listed for a few minutes: a result they signed is refused until a fresh one comes. Otherwise recompute and pin the new build |
| `the chain's ARK is none of the ones we pin` | The chain does not end at an AMD root | Refuse. Not AMD hardware, or a forged chain |
| `the ARK → ASK → VCEK chain does not verify` / `the report signature does not verify under the VCEK` | The report is not signed by that chip | Refuse |
| `report version … outside …` | A report layout this SDK does not read | Upgrade the SDK; refuse meanwhile |
| `policy DEBUG: …` / `policy MIGRATE_MA: …` | The host can read or export the guest | Refuse: the key is not confined |
| `the measurement … is none of the ones you accept` | Not a build you trust - or a new build you have not re-pinned (with the release log: one whose statement is not published yet, or younger than your minimum age) | Recompute the new build's measurement and decide; never pin it from the service |
| `REPORT_DATA does not bind this key` | A genuine report, but not for this key | Refuse |
| `the published kid is not the key's RFC 7638 thumbprint` / `the evidence is for key …, not for …` | The document is inconsistent, or the server ignored `?kid=` | Refuse |
| `trusted_measurements is empty` / `an SEV-SNP measurement is 48 bytes` | Your configuration | Pass 48-byte values (96 hex) |
| `503` from `signer-evidence` | The other guests' evidence cannot be read now | Retry; do not fall back to the JWKS |

## What this does not prove

- **That the guest decided on true premises.** Which tenant an enclave belongs
  to, which enclave is calling (the client-certificate header set by the
  ingress after it terminates mTLS), the server nonce's freshness and the time
  still come from outside the guest. The tenant's policies can be closed with
  [signed policy sets](sign-your-policies.md); the rest is listed in
  [the attested decision plane](../reference/attested-decision-plane.md).
- **Availability.** Nothing restarts a dead service inside a guest or a dead
  guest; a guest that stops keeps its share of the traffic until
  `decision-plane-route.sh --to-guest` is run again. With every routed guest
  down, the API is down until `--to-pods`. A guard that takes a dead guest
  out of the route, and routes to the pods when none is left, is written and
  not deployed: with it, results are then signed by the OKMS key, which the
  check above refuses, as it must.
- **Anything about what the service said to someone else.** That needs an
  append-only log, not built.
- **That the operator cannot reach the guests' inputs.** A guest believes
  agent headers only from a peer that
  presents the ingress's client certificate (CN `occam-ingress-proxy`) -
  the source address alone, the SNP host's bridge `192.168.100.1`, is
  shared by every process and pod on the host and is not enough (observed:
  forged headers sent from the host to both guests answered `503`). Root on
  the host still reads every Kubernetes Secret, that certificate's key
  included.

## Go further

- [The attested decision plane](../reference/attested-decision-plane.md) - the
  design, the measured values, and each input that still comes from outside
- [High availability](../reference/high-availability.md)
- [Trusting the verifier](../reference/trusting-the-verifier.md) - the objection
  this answers, and the residual trust
- [Keys and trust](../reference/keys-and-trust.md)
- [Consume an attestation result](consume-an-attestation-result.md) - the
  checks that follow this one
- [Release a secret](release-a-secret.md) - a releaser that pins the
  decision plane

## Not yet available

- **A second builder of the decision-plane image.** The archive is built
  reproducibly, and the operator's nightly gate rebuilds it equal to
  the one in service (observed), but nobody outside the
  operator has rebuilt it, so the measurement you pin is the operator's
  publication. The three binaries inside it can be rebuilt by anyone from
  the public `occam-transparency` repository (section 2); repacking the
  whole archive around them is an operator tool, and no rebuild by a third
  party is recorded yet.
- **A releaser observed requiring the release log.** The launch bundle
  (above) is published by every deploy, and signed release statements are
  in a public log in the regional bucket, which
  a releaser accepts in place of a pinned value (`--release-key`,
  `--release-log`); no releaser has yet been observed doing so. Tracked in the
  [capability matrix](../../as-built/capability-matrix.md) (decision-plane
  guest image).
- **An observed refusal between guests.** A guest refusing a result signed
  by a key listed in `decision_plane_signers` without valid evidence is
  deployed and unit-tested, not yet observed live. Tracked in
  [known gaps](../../as-built/known-gaps.md).
- **Automatic failover.** A stopped guest stays in the routing until the
  operator runs `decision-plane-route.sh --to-guest` again; nothing restarts
  a guest. A guard that removes it from the routing is written, not
  deployed. Tracked in [High availability](../reference/high-availability.md).
- **The checks in Rust.** `occam-verify` does none of them; the
  Python SDK is the only implementation.
- **An append-only log of what the service said to others** - not
  built. Tracked in
  [the attested decision plane](../reference/attested-decision-plane.md).
