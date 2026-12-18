---
title: "Install and authenticate"
excerpt: "Install the SDK (the package ovhcloud-occam), obtain a client_credentials token for your tenant, and create the tenant key that never leaves your machine"
updated: 2026-12-18
status: built
---

# Install and authenticate

> **Status: built.** Verified: `occam-sdk` installed with `pip` into a
> virtual environment outside the repository on an AMD SEV-SNP host and an
> Intel TDX host, an `OccamClient` authenticated with `client_credentials`
> against the live control plane, and the tenant key created on a separate
> machine, as this page describes. Each release's test suite passes, and a
> released wheel, installed in a fresh virtual environment, passed the SDK's
> end-to-end checks against the live service.

**This page is for** the tenant's first hour: install the SDK, get a token
for your tenant, and create the P-256 key that signs what you approve and
never leaves your machine.

## Before you start

- Python **3.10 or later** with the `venv` module. On Ubuntu, `python3 -m
  venv` needs the distribution's package (`sudo apt install
  python3.13-venv`, or the version your `python3` is): it was missing on a
  stock Ubuntu 25.10.
- From the operator: the **endpoint**, your **tenant id**, and an **OAuth
  client id and secret** bound to your tenant
  ([README](README.md#what-you-need-before-you-start)). This kit writes the
  endpoint `https://<domain>` throughout: replace it with the one you were
  given.
- The SDK: the package `ovhcloud-occam` from PyPI, or a checkout of the
  public repository `https://github.com/ovh/occam-sdk` (the repository is
  named `occam-sdk`, the package you install `ovhcloud-occam`).
- For the example scripts the kit runs (`examples/onboard_tenant.py`,
  `examples/withdraw_measurement.py` and the others): a checkout of that
  repository at the release's tag (`occam-sdk-v<version>`). The wheel does
  not carry them.
- **On Windows**, a file the SDK writes "mode 0600" (a key, a credential, a
  share) gets the ACL of the directory it is written in, not that mode: keep
  your secrets in a directory only you can read.

## 1. Install the SDK

The SDK has one dependency, `cryptography>=50.0.1`; `OccamClient` uses the
standard library only. It is published on PyPI as `ovhcloud-occam`, its
sources in the public repository, `https://github.com/ovh/occam-sdk`.
Install it one of these two ways, and from nowhere else.

**From PyPI** (the package is `ovhcloud-occam`; `occam-sdk` is the
repository's name, not a package to install):

```bash
# your machine
python3 -m venv .venv && . .venv/bin/activate       # Windows: py -m venv .venv; .venv\Scripts\activate
python -m pip install 'ovhcloud-occam[image]'
```

PyPI shows the SHA-256 of each file of a release on the project's
*Download files* page, and `pip` checks what it downloads against the hash
the index gives. No page of this guide states a hash.

**From a checkout of the public occam-sdk repository** (the SDK at its root):

```bash
# your machine, at the checkout's root
python3 -m venv .venv && . .venv/bin/activate
python -m pip install '.[image]'
```

The `image` extra adds `sev-snp-measure` 0.0.13, which `occam-image verify`
uses to recompute an SEV-SNP launch measurement with code that shares
nothing with oCCAM ([Build a cVM (Confidential VM) image](10-build-a-confidential-vm-image.md)).
Leave it out if you will not build images: everything else works without it.

**Expected output:**

```bash
python -c "import occam; print(occam.__version__)"   # the latest release on PyPI
occam-image --help                                   # build, register, profiles, nova-profile, nova-commands, weights, releaser, verify
occam-credential --help                              # issue, renew, resign, list, revoke, require, policy
occam-firmware --help                                # list, fetch, verify (publish is the operator's)
occam-share-releaser --help                          # the reference share releaser
occam-k8s --help                                     # a pool of confidential Kubernetes nodes (chapter 11)
occam-k8s-controller --help                          # the Kubernetes node of a revoked enclave
occam-ci-proxy --help                                # confidential inference (chapter 12)
occam-dp-bundle --help                               # the decision plane's launch bundle (chapter 4)
occam-release-log --help                             # the release log (chapter 4)
occam-host --help                                    # check and prepare a TEE server (on the server, as root)
occam-agent --help                                   # fetch the agent package, its signature checked
occam-secret --help                                  # split, combine
occam-keys --help                                    # genkey, show: your tenant signing key
occam-doctor --help                                  # a read-only diagnosis of your setup
```

**On macOS, python.org's interpreter ships no CA bundle.** Until one is
installed, every HTTPS call fails before it leaves the machine:
`CERTIFICATE_VERIFY_FAILED: unable to get local issuer certificate`. Run
`/Applications/Python 3.x/Install Certificates.command`, or
`python -m pip install certifi` and
`export SSL_CERT_FILE=$(python -m certifi)`. The service is not at fault -
it serves a complete chain, and `curl` reaches it from the same machine -
and the offline track needs no fix. Measured on macOS 26.7.3 with Python
3.12.1 from python.org.

**Build a wheel yourself.** The release's own wheel is the one on PyPI; to
build one from a checkout:

```bash
# any machine with the checkout
python -m pip install build
python -m build --outdir dist .
# dist/ovhcloud_occam-<version>-py3-none-any.whl   dist/ovhcloud_occam-<version>.tar.gz
```

The wheel carries `LICENSE` and the image builder's assets
(`occam/_image_assets/`), so `occam-image` works without a checkout, the
Kubernetes node recipe (`occam/_k8s_node/`), the NRI plugin's allowlist
schema (`occam/_k8s_schema/`) and the confidential inference node recipe
(`occam/_inference_node/`). The sdist carries `examples/`, `README.md` and
`CHANGELOG.md`, and **no tests**. Run the tests from the checkout:

```bash
# the checkout's root
python -m pytest tests -q     # every test passes on the release's tree (a few skip)
```

**Which version against which service.** Use the latest release on PyPI
(`python -m pip install --upgrade ovhcloud-occam`) against the deployed
service: only the latest release receives fixes. Versions before 1.1.0, the
first public release, were never published and do not work against the
deployed service.

Three roles, and your share releaser. Only the tenant facing the API (the
third row) needs an oCCAM credential:

| You are | Import | Needs |
|---|---|---|
| a Relying Party | `occam.verify`, `occam.signer_evidence`, `occam.relying_party_nonce` | nothing: public `GET`s |
| the tenant, on your own machine | `occam.tenant_signing`, `occam.secret_split`, `occam.secret_wrap`, `occam.enrolment_credential`, `occam.tdx_measurement`, `occam.tdx_image` | your tenant key (signing only) |
| the tenant, against the API | `occam.OccamClient`, `occam.enable_signed_policies` (with your tenant key), and the `occam-image register` and `occam-credential` commands | an OAuth client for your tenant |
| your share releaser | `occam-share-releaser` / `occam.share_releaser` | your kept shares; no oCCAM credential |

## 2. Authenticate to the API

The operator gives you an endpoint (each region's is published in
[What you pin](trust-anchors.md)), your tenant id and a **confidential
OAuth client** whose service account carries your `tenant_id` claim. The
deployment's own such client is `occam-automation` (the operator's). `OccamClient` takes no
default `client_id`: pass yours. A client the operator made for you is named `occam-<your tenant>` - the
`onboarding.json` handed over with the secret file says which - and every
`OccamClient` and every `--client-id` of the SDK's tools must name it.

```python
from pathlib import Path
from occam import OccamClient

client = OccamClient(
    "https://<domain>",       # the endpoint you were given
    client_secret=Path("client_secret").read_text().strip(),  # a 0600 file, never in source
    client_id="occam-acme",                           # the id you were given: required
)
client.authenticate()                                 # fails now, with AuthError, on a wrong secret
print(client.list_tenants())                          # your tenant, and only yours
```

**Expected output:** a list holding one dictionary, your tenant
(`id`, `name`, `region`, …). An `AuthError` here means the token endpoint
refused; nothing reached the API.

What happens:

- `OccamClient` posts `grant_type=client_credentials` to
  `{endpoint}/auth/realms/occam/protocol/openid-connect/token` (override
  it with `token_url=`), keeps the token, and renews it **60 seconds before**
  it expires. `authenticate()` obtains it at once rather than at the first
  call. If you already hold a token, `access_token=` uses it as is and never
  renews it: when it expires, calls answer `401`.
- Keep the secret in a file only you can read (`chmod 600`), as the
  repository's tools do (`--client-secret-file`). `client_secret` also falls
  back to the `OCCAM_CLIENT_SECRET` environment variable, which exports the
  secret to every child process; prefer the file. With neither, the first call
  raises `AuthError`.
- **The commands' environment variables** (since 1.1.2). Besides
  `OCCAM_CLIENT_SECRET`, the commands read `OCCAM_CP` as the default of
  `--cp` and `OCCAM_CLIENT_ID` as the default of `--client-id`, so that a
  shell session names your control plane and client once:

  ```bash
  # your machine
  export OCCAM_CP=https://<domain>
  export OCCAM_CLIENT_ID=occam-<customer>
  occam-doctor --client-secret-file client.secret
  ```

  A flag on the command line wins over the variable, and an empty variable
  counts as unset. A value taken from a variable is said on standard error,
  `control plane from OCCAM_CP: <url>` or `client id from OCCAM_CLIENT_ID:
  <id>`: the control plane is where your client secret is sent, and what
  `occam-image build` measures into an image. They are read by the commands only, not by
  `OccamClient`, and not by every command: `OCCAM_CP` by `occam-agent
  fetch`, `occam-credential`, `occam-doctor`, `occam-firmware` (but
  `verify`), `occam-image build`, `register` and `verify`, `occam-k8s
  node-image build` and `occam-k8s-controller`; `OCCAM_CLIENT_ID` by
  `occam-credential`, `occam-doctor`, `occam-image register`, every
  `occam-k8s` command that calls the API and `occam-k8s-controller`. The list, and the commands that read neither:
  [API reference, Every command](06-api-reference.md#every-command).
- **A secret lost or exposed**: oCCAM keeps no copy it can send you again.
  Ask the operator for a new one: the regeneration stops the previous secret
  at once, on every machine that holds it (a token already issued with it
  stays valid until it expires, minutes). Replace the file everywhere the
  client is used, then check with `client.authenticate()`.
- `username=` and `password=` switch to the OAuth password grant, for an
  authorization server that offers it; `OCCAM_CLIENT_SECRET` is never sent
  with it. An oCCAM deployment's own clients do not: the
  dashboard's client `occam-dashboard` signs a person in on Keycloak's login
  page (the authorization code flow with PKCE) and refuses the password grant
  (`unauthorized_client`), and the operator's tools use their own confidential
  client. Yours is `client_credentials`.
- `verify_tls=False` exists for labs only. The API writes your whitelist, so
  a control plane whose certificate you do not check is one whose answers
  you cannot believe. A control plane under a private CA is checked against
  that CA instead: `ca_cert="ca.pem"`;
  on the command line `--ca-cert ca.pem`, which `occam-image register` and
  `releaser` and `occam-share-releaser` take.

**What a tenant-scoped identity can do.** `api-gw` confines every request to
the `tenant_id` in your token. The `tenant_id=` parameter the SDK methods
take is **ignored** for you: you act on your own tenant. An administrator
token (role `occam-admin`) must pass `tenant_id` on every write, or gets
`400`; a measurement removal without it is refused the same way. Creating and deleting tenants are
administrator-only (`403` otherwise). The SDK covers the tenant's own audit
log and certificates; it does not cover the operator surfaces (KMS, PKI
administration, collateral, audit purge).

The token call is the same as this, which is useful when the SDK says
`AuthError` and you want the raw answer:

```bash
# your machine; tr drops the file's final newline, which curl would otherwise send
OCCAM=https://<domain>
tr -d '\r\n' < client_secret | curl -s -X POST "$OCCAM/auth/realms/occam/protocol/openid-connect/token" \
  -d grant_type=client_credentials -d client_id=occam-acme \
  --data-urlencode client_secret@-                      # your client id, as above
```

Keycloak answers `401` and tells three states apart (observed on Keycloak
26.8.2): `unauthorized_client` with "Invalid client or Invalid
client credentials" for a **wrong secret**; `unauthorized_client` with
"Client not enabled to retrieve service account" for the right secret on a
client whose service account is disabled; `invalid_client` for a client id
that does not exist or a client that is disabled, whatever the secret. Read
`error_description` as well as `error`.

The SDK reads them for you. `AuthError` keeps that body in its message and
adds two attributes to branch on: `cause`, a stable short code, and `remedy`,
what to do (also `http_status`, `oauth_error` and `oauth_description`, the
answer as Keycloak sent it):

| `cause` | Keycloak's answer | What it means |
|---|---|---|
| `wrong_secret` | `unauthorized_client`, "Invalid client or Invalid client credentials" | the client exists and is enabled, the secret was not accepted |
| `service_account_disabled` | `unauthorized_client`, "Client not enabled to retrieve service account" | the secret is right, the client's service account is disabled: only the operator can enable it |
| `unknown_or_disabled_client` | `invalid_client` | no client with this id, **or** a disabled client: Keycloak gives the same answer for both, so the remedy names both |
| `grant_not_allowed` | any other `unauthorized_client` | the client may not use this grant |
| `invalid_grant`, `invalid_scope`, `unsupported_grant_type` | the RFC 6749 error of that name | the password grant's credentials, a scope, a `token_url` that is not the realm's |
| `no_secret` | (nothing sent) | no secret given |
| `unreachable` | (no answer) | `OccamConnectionError`: the server was not reached |
| `bad_answer`, `authorization_server_error`, `unclassified` | a 200 that is not a token, a 5xx, anything else | no diagnosis is guessed from an answer the SDK does not recognise |

```python
from occam import AuthError
try:
    client.authenticate()
except AuthError as e:
    print(e.cause, "-", e.remedy)
```

### Check your whole setup: `occam-doctor`

`occam-doctor` (and `OccamClient.check_setup()`) runs the checks a new tenant
needs, in order, and says for each `PASS`, `WARN`, `FAIL` or `SKIP`, with what
to do on a `WARN` or a `FAIL`: the configuration, the token (with the cause above), the tenant
your token carries, the service and its version, your signing key registered,
your key file being that key (with `--key`), your signed whitelist and policy
set, and whether you need an enrolment credential and hold an active one
(`WARN` when an active credential expires within 14 days: a node that boots
or reboots after its credential's expiry is refused, and the remedy says how
to renew it). It sends only `GET` requests (and the token request): nothing
is written.

```bash
# your machine
occam-doctor --cp https://<domain> --client-id occam-acme --client-secret-file client_secret \
  --key tenant.pem --key-password-file tenant.pass
```

**Expected output:** one line per check, `PASS` for each, and a last line
such as `9 PASS, 0 FAIL, 0 SKIP, 0 WARN`; exit status 0 (a `WARN` does not
fail). `--json` prints the checks as
a JSON list. A check that needs an earlier one that failed is `SKIP`, naming
it. The whitelist and policy-set checks are the service's reading
(`signature_matches_current_set`): the signatures themselves are not served.
`occam-doctor` is tested against a local stub in the service's shapes and
has run against a live control plane: every check `PASS` for a tenant's
client, `local_key` `SKIP` without `--key`.

## 3. Create your tenant key

One ECDSA P-256 key signs your enrolment whitelist (gate 2), your policy set
and, later, the rotation to its successor. **It must never leave your
machine.** The property it buys, that oCCAM cannot widen what you approved,
holds only if oCCAM never holds it.

From the command line:

```bash
# your machine, not the control plane
occam-keys genkey --out tenant.pem --password-file tenant.pass --new-password
```

It draws a password into `tenant.pass`, writes `tenant.pem` (encrypted
PKCS#8), both 0600 and never over an existing file, and prints the public
key and the signer thumbprint. Without `--new-password` it takes the
password you wrote in `tenant.pass`. Before it says the key is written, it
reads `tenant.pem` back with its password and makes it sign; then it prints a
reminder: this file and its password are the **only way to sign** for your
tenant, back both up now, apart from each other, because once the public key
is registered, losing either locks the tenant out of new whitelists, policy
sets and enrolment credentials. Nobody can reset or replace a lost key, the
operator included: the recovery is a new tenant
([Enrol, *If your key is lost*](03-enrol-your-enclave.md#if-your-key-is-lost)).
So create it on a machine you keep, never on a throwaway VM or a CI runner
without secret storage. `occam-keys show tenant.pem
--password-file tenant.pass` prints the key's values again later. The same
from Python:

```python
# your machine, not the control plane
# tenant.pass: the key's password, one line, 0600 - e.g. `openssl rand -base64 24 > tenant.pass`
import os
from pathlib import Path
from occam import tenant_signing as ts

key = ts.generate_key()
fd = os.open("tenant.pem", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, "wb") as fh:
    fh.write(ts.private_key_pem(key, password=Path("tenant.pass").read_text().strip().encode()))

print("public key (SEC1, 130 hex):", ts.public_sec1_hex(key))
print("signer thumbprint (RFC 7638):", ts.signer_thumbprint(key))
```

- **On Windows the `0o600` above does nothing**: `os.open` ignores POSIX
  modes there, and the file inherits your profile directory's ACL (Git Bash
  shows it `-rw-r--r--`). Restrict it yourself, and prefer an encrypted PEM
  there more than anywhere:

  ```powershell
  icacls tenant.pem /inheritance:r /grant:r "$($env:USERNAME):(R,W)"
  ```
- `private_key_pem(key, password=None)` writes PKCS#8, encrypted when you give
  a password. `load_key_file("tenant.pem", password=...)` reads it back and
  refuses anything that is not P-256.
- The **thumbprint** is what each Relying Party pins. It is the `signer`
  that `GET /api/v1/policies/signature` returns and that every result's
  `policy` claim carries once signed policies are on.
- **Do not register the key yet.** Registering it (`PUT /whitelist/key`)
  switches your tenant to signed policies at once, and every attestation is
  refused until a policy-set signature exists.
  [Enrol your enclave](03-enrol-your-enclave.md) does it in the order that
  refuses nothing. **Register it from the file**:
  `enable_signed_policies(client, key, policies, key_file="tenant.pem",
  key_password=...)`, or `client.register_whitelist_key_from_private("tenant.pem",
  password=...)` for the key alone. Both load the file, make it sign a fresh
  challenge and check the signature with the public key derived from it
  before anything is sent, so the key registered is one you hold.
  `set_whitelist_key(public_key, ...)` still takes a bare public key, and
  cannot know whether anyone holds its private half.
- **Losing it** (the file or its password) means you can no longer sign or
  rotate: no new whitelist, no policy change, no credential signed by it. A
  rotation must be signed by the outgoing key, and nothing resets the key,
  neither a route nor the operator. **The only recovery today is a new
  tenant**: the operator purges this one and onboards you again, and you
  start over as on a first day, a new key registered, every node enrolled
  again, every secret and share stored again, every Relying Party given
  the new tenant. Keep a copy of the key and of its password where you keep
  your other recovery material. `occam-doctor --cp https://<domain>
  --client-id occam-<customer> --client-secret-file client_secret --key
  tenant.pem` checks that your file is still the registered key.
- The same operations are functions of `occam.tenant_signing`
  (`generate_key`, `public_key`, the whitelist, policy-set and rotation
  signatures); [the SDK reference](06-api-reference.md) lists them.

**Where the key lives is your decision.** A file on your machine is what the
SDK supports. Never keep it on a machine oCCAM runs on, the control-plane
server included: that is the opposite of the property.

**Expected output:** a `tenant.pem` readable by you only, a 130-hex public
key starting `04`, and a 43-character base64url thumbprint. Write the
thumbprint down: your Relying Parties and your share releaser pin it.

## Errors and refusals

| What you see | Cause | Fix |
|---|---|---|
| `pip install occam-sdk` finds no package | the package is published on PyPI as `ovhcloud-occam` | `pip install ovhcloud-occam`, as in step 1 |
| `python3 -m venv` fails on Debian or Ubuntu, naming `ensurepip` (the distribution's message) | the distribution's `venv` package is missing | `sudo apt install python3.<minor>-venv` |
| `occam-image verify` says `SKIP expected measurement` on SEV-SNP | installed without the `image` extra | reinstall with `[image]` |
| `AuthError: no client secret: pass client_secret (…) or set OCCAM_CLIENT_SECRET.` (`cause` `no_secret`) | no secret given | pass `client_secret=` read from your `0600` file |
| `AuthError: the authorization server answered 401: {"error":"unauthorized_client","error_description":"Invalid client or Invalid client credentials"} - the client exists and is enabled, but this secret was not accepted. …` (`cause` `wrong_secret`) | wrong client secret, often with a final newline or a space copied with it | read it from the file the operator gave, without its final newline; otherwise ask the operator |
| `AuthError: … unauthorized_client … "Client not enabled to retrieve service account"` (`cause` `service_account_disabled`) | the client exists, the secret is right, its service account is disabled | the operator enables its service account |
| `AuthError: … {"error":"invalid_client"…}` (`cause` `unknown_or_disabled_client`) | no client with this id, or the client is disabled (one answer for both) | check the client id; otherwise ask the operator whether the client exists and is enabled |
| `AuthError: the authorization server is unreachable: …` (`cause` `unreachable`) | wrong endpoint or `token_url` | the default is `{endpoint}/auth/realms/occam/protocol/openid-connect/token` |
| `ValueError: the password grant needs both username and password` | one of the two given | pass both, or neither |
| `ApiError 401`, `OCCAM_ERR_002` | an `access_token=` that expired (it is never renewed), or a token from another realm | let the SDK obtain tokens itself |
| `ApiError 403`, `OCCAM_ERR_004`, on `create_tenant` / `delete_tenant` | a tenant-scoped identity | tenants are created by the operator |
| `ApiError 503` with `Retry-After` on every call | Keycloak unreachable and no cached signing keys at api-gw | retry after the delay; tell the operator |

Every message, with its source, is on [Troubleshooting](07-troubleshooting.md).

## Security notes

- The client secret writes your whitelist and your secrets: keep it in a
  `0600` file, pass it with `client_secret=`, and prefer that to
  `OCCAM_CLIENT_SECRET`, which every child process inherits.
- `verify_tls=False` disables certificate checking on every call; use it in
  a lab only.
- The tenant key is the root of gate 2 and of your signed policies. Encrypt
  it (`private_key_pem(key, password=…)`), keep the password in a separate
  `0600` file, and keep both off every machine oCCAM runs on.
- Install the SDK from PyPI as `ovhcloud-occam` (the SHA-256 of each file
  is on the project's *Download files* page) or from a checkout of the
  public repository. If someone else built a wheel, compare its SHA-256
  with a value they gave you through another channel before installing it.

## Related pages

- [Enrol your enclave](03-enrol-your-enclave.md) - the next step
- [SDK reference](06-api-reference.md) - `OccamClient` and `tenant_signing`
  in full
- [API reference](../attestation-service/reference/api-reference.md) - who
  may call what

## Not yet available

- **Signing with a key held in your own KMS or HSM.** The SDK signs with a
  PEM file only. Recorded in [Known gaps](../as-built/known-gaps.md), not
  scheduled.
