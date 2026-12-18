---
title: "What you pin: the service's published values, region by region"
excerpt: "The endpoint, the agent package's signing key, the release log and its key: the values you check what the service serves against, published here rather than by the service itself"
updated: 2026-12-08
status: built
---

# What you pin: the service's published values

> **Status: built.** Every value below is the one the service serves today,
> read from it and compared before this page was published; a tool holds the
> page to the service before each publication of this repository.

Some checks are only worth something if the value they check against does
not come from the server being checked: an agent package verified with a
key the same server hands you proves nothing, nor does a decision plane
accepted because the decision plane says so. This page is where those
values are published, in this repository, a channel separate from the
control plane: every change to it is a signed commit, visible in its
history.

**If a value you are handed, or one the service serves, differs from this
page, stop and ask your operator.** Never take the new one on the strength of
the server alone.

## Region `eu-west-gra`

| What | Value | Where you use it |
|---|---|---|
| Region name | `eu-west-gra` | `--region` of `occam-image build`, the agent's installer; lower case, no default anywhere |
| Endpoint | `https://occam-eu-west-gra.occam-lab.ovh` | `OccamClient(...)`, every `--cp` ([Install and authenticate](02-install-and-authenticate.md#2-authenticate-to-the-api)) |
| Issuer of your results | `https://occam-eu-west-gra.occam-lab.ovh/api` | a Relying Party's check ([Verify results](04-verify-results.md)) |
| Agent package signing key, SHA-256 | `6faebd078c2727e542d4815b32e1e3b9b2713060d41842d3b3298dcbafe8f35d` | `occam-agent fetch --signing-key-sha256` before `occam-image build` ([Build a cVM image](10-build-a-confidential-vm-image.md#before-you-start)), `install.sh --signing-key-sha256` ([Enrol your enclave](03-enrol-your-enclave.md#5-install-the-agent-boot-measured-and-let-it-enrol)) |
| Release log | `https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/release-log/` | `occam-image releaser --release-log`, `occam-share-releaser --release-log` ([Release secrets](05-release-secrets.md)) |
| Release key id | `0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY` | the key behind `--release-key`: the releaser accepts the decision planes it signed |

The release key's public half, which `--release-key` takes as a file
(`release-key.pub.pem`):

```text
-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqNmSYMbDoUNLpCVWmZyPvP/LcdgX
EIeUSUBtmAH0qJqROGCB7HZpnki0kSBtQekbc+84Up3FzWhcYVuIeDegBg==
-----END PUBLIC KEY-----
```

The same values in one block, for a script:

```text
region: eu-west-gra
endpoint: https://occam-eu-west-gra.occam-lab.ovh
agent_signing_key_sha256: 6faebd078c2727e542d4815b32e1e3b9b2713060d41842d3b3298dcbafe8f35d
release_log: https://occam-storage-eu-west-gra.s3.gra.io.cloud.ovh.net/release-log/
release_key_id: 0GfOzvpPnWnPSIsGajqnbYzo-CK9ya7uY2Ja-qu33hY
```

Other regions will each have a section of their own here, with their own
values; none is open yet.

## What is not on this page, and where it is

- **The decision plane's measurement.** It moves at every deployment of
  the service, so it is not pinned here: each new measurement is named by a
  statement the release key signs, in the release log above. A releaser
  given `--release-key` and `--release-log` accepts every measurement the
  log names and no other, and needs nothing from you after a deployment
  ([Build a cVM image](10-build-a-confidential-vm-image.md#4-split-mode-your-share-releaser)).
  You can recompute a measurement from the launch bundle the service
  publishes ([Verify the decision plane](../attestation-service/how-to/verify-the-decision-plane.md)),
  and rebuild its binaries from the sources published in
  [github.com/ovh/occam-transparency](https://github.com/ovh/occam-transparency).
- **The firmware's digests.** Each launch profile this package ships names its
  firmware's SHA-256 (`occam-image profiles`), and `--firmware` refuses any
  other file ([Obtain and verify the firmware](../attestation-service/how-to/obtain-and-verify-firmware.md)).
- **Your own values**: your tenant id, your OAuth client id and secret
  (`onboarding.json` and `client_secret`), handed over by your operator; your
  tenant key's thumbprint, which only you hold.

## Check them yourself

```bash
# your machine
OCCAM=https://occam-eu-west-gra.occam-lab.ovh

# the endpoint and the release log, as the service's discovery document states them
curl -fsS "$OCCAM/.well-known/attestation-service" | python -c \
  "import json,sys; d=json.load(sys.stdin); print(d['issuer'], d['region'], d['release_log'])"

# the agent package's signing key, as the service serves it: its SHA-256 must be the one above
curl -fsS "$OCCAM/agent/signing-key.pem" | sha256sum

# the release key: its id must be the one above
python -c "from occam import release_statement as r; \
print(r.key_id(r.load_public_key(open('release-key.pub.pem','rb').read())))"
```

`occam-agent fetch` makes the first of those checks for you: its
`--signing-key-sha256` is required. The agent installer, `install.sh`, makes
it only when given `--signing-key-sha256`; without it the installer trusts
the key the server sends, says so in a warning, and the check proves
nothing.

## When a value changes

A value changes here first, in a signed commit of this repository, and the
operator tells you. A key replaced on the service but not here is refused by
your tools, which is the point: ask before you accept it.
