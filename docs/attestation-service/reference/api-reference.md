---
title: "Attestation Service - API reference"
excerpt: "Every path, who may call it, and what it refuses"
updated: 2026-12-08
status: built
---

# API reference

> **Operator files.** A script, a tool or a source file this page names by its
> file name alone (a `.sh`, `.py` or `.rs` file, a runbook's `.md`) belongs to the
> operator: it is in the service's own repository, not in the public
> `occam-sdk` repository. What a customer runs is the SDK and its commands.

Who may call which route of the oCCAM control plane, what each route does,
and why it refuses. Every route, field and code on this page is read from the
handlers in `src/` and the generated contract.

## Before you start

| You need | Where it comes from |
|---|---|
| The control plane's base URL, `$OCCAM` | Your region's endpoint. Its discovery document names its `issuer` (see [Public endpoints](#public-endpoints)) |
| A tenant credential for `/api/v1/*` | A Keycloak OAuth client of your tenant and its secret - `occam-<your tenant>`, made by the operator (`occam-automation` is the deployment's own tenant's; the SDK assumes no client) - or an access token obtained by your own pipeline |
| Nothing, for `/.well-known/*` and `/eat/profile/*` | They are public |
| An enrolled agent's client certificate, for `/v1/*` | The agent obtains it itself at enrolment ([Enroll a TEE node](../how-to/enroll-a-tee-node.md)); you never call these routes by hand |
| Optional: the Python SDK, `occam-sdk` 1.1.0 | `occam-sdk`; `occam.client.OccamClient` wraps the tenant API, `occam.verify` the public one ([SDK kit](../../sdk-python/README.md)) |

## Your first calls

1. **Read the discovery document** - public, no credential:

   ```bash
   curl -s "$OCCAM/.well-known/attestation-service"
   ```

   Expected: a JSON object with `issuer`, `jwks_uri`, `audience`,
   `result_signer` (`okms` or `tee`), `tee_types_verified`
   (`["SEV_SNP", "TDX"]`) and `caveats`. With the SDK:
   `occam.verify.discover(issuer)`.

2. **Get a token** from the deployment's Keycloak with your tenant's client
   (`occam-acme` below stands for the client id you were given):

   ```bash
   TOKEN=$(curl -s "$OCCAM/auth/realms/occam/protocol/openid-connect/token" \
     -d grant_type=client_credentials -d client_id=occam-acme \
     --data-urlencode "client_secret=$OCCAM_CLIENT_SECRET" | jq -r .access_token)
   ```

   This is the token URL `OccamClient` uses by default
   (`OccamClient(endpoint, client_secret=…, client_id=…)`; it renews the token
   a minute before expiry). A wrong secret is Keycloak's `unauthorized_client` ("Invalid
   client or Invalid client credentials"), an unknown or disabled client its
   `invalid_client`, not an oCCAM error; the SDK's `AuthError.cause` names each.

3. **Call the tenant API**:

   ```bash
   curl -s "$OCCAM/api/v1/enclaves?status=verified&limit=50" \
     -H "Authorization: Bearer $TOKEN"
   ```

   Expected: `{"data": [ {enclave}… ], "total": N, "offset": 0, "limit": 50}`.
   With the SDK, `client.list_enclaves(status="verified")` follows every page.
   A `401` with `OCCAM_ERR_002` means the token is missing, expired or not
   for this realm.

4. **Verify a result you were given**, without any credential: see
   [Attestation Results](#attestation-results) and
   [Consume an attestation result](../how-to/consume-an-attestation-result.md).

## Where this page sits

> **Four documents, and each answers a different question.** Reach for the
> right one rather than the nearest.
>
> | | Answers | Written or generated |
> |---|---|---|
> | **This page** - [`api-reference.html`](api-reference.html) | *Why* - who may call what, why an endpoint refuses, what a field means | Written by a person |
> | [**`api-endpoints.html`**](api-endpoints.html) | *What* - every endpoint, its parameters, its responses, an example | Generated from the contract |
> | [**`openapi.json`**](openapi.json) | The machine contract a client generator reads | Generated |
> | The conformance suite, `mod.rs` | Whether the contract still matches the code | `cargo test -p occam-api-gw --bins`, on the server |
>
> The endpoint browser is **generated on purpose**: a hand-written endpoint
> list would be a third description of one API. Regenerate both HTML pages
> with:
>
> ```
> python md_to_html.py product-documentation/attestation-service/reference/api-reference.md --template api
> OCCAM_ROOT=$(pwd) python gen-api-html.py
> ```

Base path, for every call on this page:

```
https://<domain>           your control plane, the address your operator gives you
```

`openapi.json` declares it as the server `https://{domain}`; its default is a
placeholder, `occam.example.net`. Take the base URL from your operator and the issuer
from its discovery document: the issuer - and so every `iss`, `jwks_uri` and
`eat_profile` - carries an `/api` suffix, and the public documents are served
both at the root and under that prefix (see [Public endpoints](#public-endpoints)).

**The machine-readable contract is [openapi.json](openapi.json)** - OpenAPI
3.1: **78 paths, 93 operations, 96 named schemas**, an example on the 88
successful responses that carry a body, and **58 tenant paths
(`/api/v1/*`)**. Recount with
`OCCAM_ROOT=$(pwd) python gen-openapi.py` rather than copying the
numbers.

**What the router serves and the contract does not name:**

| Route | Why it is missing |
|---|---|
| Seven `GET /agent/*` routes | Deliberately: `install.sh`, `uninstall.sh`, `latest`, `signing-key.pem`, `{version}/CHECKSUMS.txt`, `{version}/CHECKSUMS.sig`, `{version}/{filename}` (`rest/agent.rs`). A package-distribution surface, public, served before any enrolment |

The contract is **checked against the code**. The conformance suite in
`mod.rs` asserts:

| Check | Why it exists |
|---|---|
| Every path is served by the router, and no route exists without being written down (`TENANT_ROUTE_COUNT` = 58, `DOCUMENTED_PATHS`) | A route renamed on one side fails a build instead of being found by a customer |
| Every enum matches what serde actually writes | `TcbStatus` has no `rename_all`, so it is PascalCase - `SwHardeningNeeded`, never `SWHardeningNeeded` |
| Every documented default is read from the code's own `default_` function | Otherwise the test compares a literal to a literal |
| Every operation has a summary, a description and a 2xx example | The example is the part a reader copies |
| Authenticated operations document a 401; public ones must not | Telling a reader to send a credential that is never read is its own defect |
| Every path addressing one resource documents a 404 | Two exemptions, both written down in the test |
| **No response schema or example carries a secret**, except the one release endpoint whose purpose is to return one | A secret in a schema leaks into every generated client and every example somebody copies |
| No example contains a PEM private-key header | A private key was once committed to this repository |

Adding a variant to `TeeType`, `TcbStatus`, `EnclaveStatus`,
`RevocationReason` or `OccamErrorCode` fails the suite until the spec lists
it: the lists are checked for exhaustiveness by a `match`, so the compiler
enforces it rather than a reviewer.

Two further checks run outside the Rust build:

- **Field names of the agent-plane bodies.** `gen-openapi.py` reads the
  fields of `AttestRequest`, `AttestResponse`, `EnrollRequest`,
  `EnrollResponse`, `HeartbeatRequest`, `HeartbeatResponse`,
  `HardeningReport` and the revocation stream's frame out of the Rust source,
  compares their names and which are required, and **refuses to write a
  document that disagrees**. It reads source text, so it is a heuristic; no
  Rust test serialises each struct.
- **Success codes.** `OCCAM_ROOT=$(pwd) python check-status-drift.py`
  compares every declared 2xx with the literal the handler returns: 72
  operations compared, 12 skipped (no single literal 2xx, or none declared,
  each named), all agreeing.

**What the spec does not do:** it is not generated from the handlers.
`gen-openapi.py` writes it from declarations a person read off the Rust
structs, so the checks above are what keep it honest.

## Who may call what

Distinct callers, distinct mechanisms. An agent cannot reach the tenant API,
and a human cannot submit a quote.

| Caller | Mechanism | Reaches |
|---|---|---|
| A person, or a machine client such as the Python SDK's `occam.client` | `Authorization: Bearer` - a Keycloak **RS256** token: a person's from the dashboard's sign-in (the authorization code flow with PKCE; an older service used the password grant), or `client_credentials` (the tenant's own client, `occam-<tenant>`; `occam-automation` for the deployment's own tenant; `occam-operator-cli` for the operator's tools) | `/api/v1/*` |
| A node that has not enrolled yet | none - the quote is what authorises it; rate-limited | `/v1/enroll/nonce`, `/v1/enroll` |
| An enrolled agent | mTLS client certificate, terminated at the ingress | `/v1/nonce`, `/v1/attest`, `/v1/heartbeat`, `/v1/events/revocations`, `/v1/secrets/{name}/release`, `/v1/enroll/renew`, `/v1/policy-set`, `/v1/k8s/pod-secret-requests` |
| A control-plane service | `Authorization: Bearer $OCCAM_INTERNAL_TOKEN`, the calling service's own (a token shared by every service is refused), each callee accepting its callers' alone | the internal routers of `audit-svc`, `policy-engine`, `verifier-svc`, `enrollment-svc` |
| Anyone | none | `/.well-known/*`, `/eat/profile/v2`, `/eat/profile/v3` and the superseded `/eat/profile/v1`, `/healthz`, `/readyz`, `/metrics`, `/agent/*` |

**What a bearer token must carry** (`keycloak_identity` in
`middleware/auth.rs`). A Keycloak token is verified as RS256 against the
realm's keys and must carry `iss` (the realm,
`https://<domain>/auth/realms/occam`), an `aud` naming `occam-api` or
`occam-dashboard` (`OCCAM_JWT_AUDIENCES`),
`exp` and `sub`. The tenant is its `tenant_id` claim, a UUID: a token without
one is a `401`, unless its `realm_access.roles` holds `occam-admin`, which
makes it an administrator (`is_admin`) scoped to the system tenant. No OAuth
scope is read. The client the operator makes for your tenant writes `aud`
`occam-api` and your `tenant_id` into every token; a token your own pipeline
obtains needs the same claims. Keycloak's RS256 is the only bearer: an ES256
token, which an older service accepted as an OKMS-signed machine credential,
is a `401`.

**From outside, the ingress routes `/api`, `/v1`, `/agent`, `/.well-known` and
Keycloak's `/auth`, and nothing else** (`controlPlane.apiGateway.ingress` in
the chart; every other path reaches the dashboard). `/demo` joins them: the chart's defaults route it to api-gw (`GET /demo/v1/feed`
observed answering from outside). `/healthz`, `/readyz` and
`/metrics` are therefore not reachable from outside, and the EAT profile is
read under the issuer, `$OCCAM/api/eat/profile/v2` - the URI a result names -
not at the root.

The agent's identity is the certificate subject the ingress verified -
`ssl-client-verify: SUCCESS` with `ssl-client-subject-dn` holding
`CN=<enclave_id>` and `O=<tenant_id>` - believed only from a peer inside
`OCCAM_TRUSTED_PROXIES`, and that peer must also present the ingress's
client certificate, CN `occam-ingress-proxy`, verified against the internal
CA (`OCCAM_TRUSTED_PROXY_CN`) - because on the SNP host every process and pod
reaches the decision-plane guests from the same address. Observed on the
live service: agent headers forged from the host and sent straight to both
guests were answered `503`. `/v1/attest` **rejects a body whose `enclave_id`
does not match the certificate** (`403`). Every agent request also needs the
certificate itself (`ssl-client-cert`, forwarded by
`auth-tls-pass-certificate-to-upstream: "true"`), whose serial is checked
against `agent_certificates`; without it the request is a `401`.

**`401` is a verdict, `503` is not.** An agent request is `401`
`OCCAM_ERR_002` only when the answer is known: no serial, a serial not
recorded, a revoked certificate, a revoked or unknown enclave. When the
enclave or certificate lookup cannot reach the database, or the headers come
from a peer that fails either proxy test above, the answer is `503`
`OCCAM_ERR_012` with `Retry-After: 10`, never cached: retry it, it says
nothing about the agent's identity, and the agent does not count it as a
refusal. (The `503` on an unreachable database was observed on the live service: with
the database fenced three minutes, an agent was answered `503`
`OCCAM_ERR_012` seven times and no `401`, and attested again after it.)

The internal token proves a caller is a control-plane service. It does not
prove *which* one, and carries no tenant claim - so a compromised
control-plane service can still ask for any tenant. Closing that needs
per-service mTLS; see [Limitations](limitations.md).

## The shapes

There is no single envelope. Three shapes recur.

**A page** - `GET /enclaves`, `GET /attestations` and `GET /policies`:
`{"data": [ … ], "total": N, "offset": 0, "limit": 50}`. `limit` defaults to
50 and is capped at 100; pass `offset` to read the next page (the SDK's
`list_enclaves`, `list_attestations` and `list_policies` follow every page).
`GET /audit` answers the same shape, `limit` 100 by default and 200 at most.
`GET /tenants` answers it with every row at once (`offset` 0, `limit` equal to
`total`). `GET /revocations` (`limit` 100 by default) and
`GET /enrolment-credentials` (`limit` 500 by default) answer a page too, 500
rows at most, `offset` reaching the older ones (the SDK's `list_revocations`
and `list_enrolment_credentials` follow every page). `GET /enclaves/mrenclaves`
and `GET /secrets` answer `{"data": [ … ]}`, unpaged; `GET /pki/certs` (`limit`
100 by default, 500 at most, and `offset`; the SDK's `list_certificates`
follows every page) and `GET /enclaves/{id}/history` (`limit` and `offset` as
on a page) are bare arrays.

**A period** - `GET /attestations` and `GET /enclaves/{id}/history` take
`from` and `to`, applied before the page is cut: the records attested at or
after `from` and before `to`, each an RFC 3339 date-time with its offset
(`2026-10-05T00:00:00Z`; in a query string the `+` of an offset is written
`%2B`), either alone leaving the other side open. Anything else, and a
`from` that is not before `to`, is `400 OCCAM_ERR_014` naming the parameter.
The SDK's `enclave_history` and `list_attestations` send them as `since=`
and `until=`. *Written and tested on the SDK's side; the service's side is
not built and not deployed yet: a service without it ignores both
parameters, which the SDK reports as an error.*

**An empty list means there is nothing.** `GET /tenants`,
`GET /enclaves/mrenclaves`, `GET /revocations`, `GET /kms/keys` and
`GET /dashboard/stats` answer `503` `OCCAM_ERR_012` when the database cannot be
read, where an older service answered `200` with an empty list, or zeros.

**A resource** - `GET`/`POST` on `/api/v1/*` collections, snake_case like
everything this API writes (the enclave record, `EnclaveResponse` in
`rest/enclaves.rs`):

```json
{ "id": "…", "tenant_id": "…", "name": "…", "node_id": "…", "role": "cvm_image", "tee_type": "SEV_SNP",
  "status": "verified", "region": "eu-west-gra", "tcb_status": "NotPublished",
  "last_attestation": "…", "policy_id": null, "policy_name": null,
  "evaluated_policy_id": "…", "evaluated_policy_name": "prod",
  "key_custody": { "mode": "split", "policy_id": "…", "declared_mode": "split",
                   "whole_secrets": 0, "share_secrets": 2, "derived_not_attested": true },
  "created_at": "…", "updated_at": "…" }
```

`policy_id`/`policy_name` are the policy **attached** to the enclave;
`evaluated_policy_id`/`evaluated_policy_name` are the policy that decided its
**last attestation** - attached, or selected by the quote's measurement for a
tenant that signs its policies, where nothing is attached (built, tested and
deployed).

`role` says what the enclave is: `k8s_node`
(a cVM of an image whose join secret `<image id>-k8s-join` the tenant
stores, or whose policy `image-<image id>` is declared `k8s_node` with `PUT
/policies/{id}/image-kind`: a pool in the customer key
mode stores no join secret), `cvm_image` (another cVM built by `occam-image`, hostname
`occam-image-<12 hex>-<instance>`; formerly `cvm`), `cvm_ch_image` (the same
`occam-image` cVM launched by Cloud Hypervisor: the same hostname, and the
measurement of its newest passing result is one your whitelist holds from
`POST /enclaves/mrenclaves/compute?vmm=cloud-hypervisor`; memory encrypted, OS
measured, `/data` encrypted; deployed and observed), `cvm_nova` (a cVM of an
OpenStack Nova host whose agent the installer set up: hostname starting
`occam-openstack-`: memory encrypted, the OS on its disk not measured), `cvm_nova_image` (a
cVM built by `occam-image --target nova` and launched by OpenStack Nova: hostname
`occam-nova-image-<12 hex>-<instance>`, memory encrypted, OS measured, `/data` encrypted; deployed
and observed on a Nova host), `cvm_agent` (a confidential VM of your own image on any other
hypervisor whose agent the installer set up: hostname starting `occam-vm-`,
memory encrypted, the OS on its disk not measured; not an oCCAM image),
`disk_bound_node`, `lab` (hostname
`occam-snp-guest` or `occam-tdx-lab`) or `unknown`. It is **derived, not
attested**: `occam_shared::enclave_role` reads it, when the listing is read,
from the hostname inside `node_id` (the agent's declaration), the
tenant's secrets, its declared image kinds and, for `cvm_ch_image`, the
whitelist row of the enclave's measurement. A label for a person; nothing decides on it, and no signed
result carries it. Each record of `GET /attestations` carries its enclave's
`role` too, `unknown` once the enclave is deleted.

The dashboard shows each role under a label of its own; the API and the SDK
carry the value:

| Dashboard label (English / French) | `role` | Whose image | OS measured |
|---|---|---|---|
| cK8S node / Nœud cK8S | `k8s_node` | `occam-image`, a confidential Kubernetes pool | yes |
| oCCAM cVM / cVM oCCAM | `cvm_image` | `occam-image` | yes |
| oCCAM CH cVM / cVM CH oCCAM | `cvm_ch_image` | `occam-image`, launched by Cloud Hypervisor | yes |
| Nova cVM sec / cVM Nova sec | `cvm_nova_image` | `occam-image --target nova`, launched by OpenStack Nova | yes |
| Nova cVM std / cVM Nova std | `cvm_nova` | yours, on an OpenStack Nova host, the agent installed | no |
| cVM (agent) | `cvm_agent` | yours, on any other hypervisor, the agent installed | no |
| Disk-bound node / Nœud disque lié | `disk_bound_node` | the operator's node whose disk opens after attestation | yes |
| Lab | `lab` | the operator's laboratory VM | yes |
| Unknown / Inconnu | `unknown` | no rule recognises the node's name | - |

`key_custody` says how the
enclave's keys and secrets are held: `mode` is `customer` (oCCAM stores
nothing, the customer's releaser holds every key), `split` (shares only:
oCCAM holds one share of a 2-of-2 split), `whole` (at least one whole
secret is stored, which the operator can read; a mix of whole secrets and
shares is `whole`) or `none` (nothing stored, or no policy known), with
`whole_secrets`, `share_secrets`, the policy's `declared_mode` and the
`policy_id` read: the policy attached to the enclave, else the one that
decided its last attestation. What is stored comes before what is declared.
It is **derived, not attested** (`derived_not_attested: true`): api-gw's
`rest::key_custody` reads it, when the listing is read, from the policy's
declared key mode and the secrets stored under it. A label for a person;
nothing decides on it, and no signed result carries it.

**An error** - on the tenant API, `occam_shared::ErrorResponse`:

```json
{
  "error_code":  "OCCAM_ERR_002",
  "message":     "Authentication required",
  "request_id":  "dbcbf025-3742-48e3-b89e-6d61be787c7e"
}
```

`request_id` is drawn afresh for each error answer, and the message
deliberately says nothing more. **api-gw logs it**: one line
per error answered, with the status, the `error_code`, the method and the
path (`middleware/error_log.rs`; a `429`'s line at debug level, the rate
limiter logging each of its refusals). enrollment-svc logs the one of each
refusal it answers, which `/v1/enroll`, `/v1/enroll/renew` and
`POST /pki/rotate` relay. In a support request, give it with the time and the
route.

**Exceptions.** `/v1/enroll` is a proxy: the enrollment service's own
refusals come back as the JSON envelope above, relayed with their status; the
proxy's own failures - a body over 64 KiB (`413`), the enrollment service
unreachable (`502`) - are plain text. A client of that route branches on the
HTTP status first. The error bodies of `/.well-known/jwks.json`,
`/.well-known/signer-evidence` and the `502` and `503` of
`POST /settings/air-gap/{enable,disable}` carry `error_code` and `message` and
**no `request_id`**.

**What one tenant stores is bounded.** A write past one of the tenant's
ceilings answers `409 OCCAM_ERR_014`, the message naming what the tenant
holds and the ceiling, and nothing is written: 2000 policies
(retired ones included, `POST /policies`), 10 000 secrets (`PUT /secrets/{name}`
under a new name), 20 000 whitelisted measurements (`POST /enclaves/mrenclaves`
and `/compute` for a new value), 1000 live enrolment credentials (unrevoked,
unexpired: `POST /enrolment-credentials`), 20 000 enrolment credentials in
all, and 64 MiB of Kubernetes allowlists over all the tenant's policies
(`POST /policies`, `PUT /policies/{id}`). Free room by deleting, withdrawing
or revoking what the tenant no longer uses. One ceiling has no such remedy:
a revoked or expired enrolment credential keeps its row and still counts
toward the 20 000, so a tenant that reaches it asks the operator. A write
that meets many concurrent writes of the same tenant can answer
`503 OCCAM_ERR_012` with nothing written: send it again.

**No error message ever contains a measurement.** Not `MRENCLAVE`, not
`MRSIGNER`, not a policy rule, not a KMS reference: a verifier that explains
*why* a quote failed is an oracle for building one that passes.

## Tenant API

Under `/api/v1`, bearer token, scoped to the authenticated tenant.

**Signatures are made on your machine.** The bytes a tenant signs for
`POST /whitelist/signature`, `PUT /whitelist/key` (a rotation),
`POST /policies/signature` and an enrolment credential's `tenant_signature`
are binary layouts this page does not restate. Produce them with the Python
SDK - `occam.tenant_signing` (`sign_whitelist`, `sign_key_rotation`,
`sign_policy_set`) and `occam-credential issue` - or the repository's
`sign-whitelist.py`
(`sign-set`, `sign-rotation`, `sign-policies`), and send what they print.

| Path | Verbs | What it is |
|---|---|---|
| `/tenants` | `GET`, `POST` | Tenants. `POST` requires `is_admin`, answers `201`, and provisions the tenant's **four** OKMS keys - PKI CA, encryption, audit HMAC and whitelist MAC - of which the response's `kms_keys` reports three (`pki_ca`, `encryption`, `audit_hmac`). An optional `region` is validated by the rule every service applies to `OCCAM_REGION`. Not idempotent on the name: a name already taken is a `500` (`tenants.name` is `UNIQUE`, the `INSERT` has no `ON CONFLICT`). `node_id` is accepted and ignored |
| `/tenants/{id}` | `GET`, `DELETE` | One tenant: `GET` your own, or any with `is_admin` (`403 OCCAM_ERR_004` otherwise). `DELETE` requires `is_admin`; audited `tenant.deleted` first, it marks the tenant `deleted` (`GET /tenants` no longer lists it), revokes its enclaves and its enrolment credentials (each audited `enrolment_credential.revoked` first; a restore does not bring them back) and answers `200 {"status": "deleted", "enclaves_revoked", "enclaves_not_revoked", "enrolment_credentials_revoked", "enrolment_credentials_not_revoked"}`; the agent routes refuse every enclave whose tenant's status is not `active` (`suspended`, `pending_deletion` and `deleted` alike, the tenant API's rule), so an enclave counted in `enclaves_not_revoked` is refused all the same (written, not yet deployed; the deployed service refuses `deleted` only); its OKMS keys are not destroyed. There is no `PUT` |
| `/tenants/{id}/provision-keys` | `POST` | Re-run key provisioning, idempotent. An administrator, or the tenant itself |
| `/tenants/{id}/restore` | `POST` | **Restore a tenant marked deleted**: `is_admin` only; a purged tenant (`purge_mode` set) is refused `409`; `active` again only while OKMS still holds its four keys (`409` naming a key gone, or for a tenant not deleted), audited `tenant.restored` first. `200 {id, name, status, not_restored}`: its enclaves stay revoked, and the secrets, policies, measurements and OAuth client a purge deleted are not restored (the operator recreates the client). `GET /tenants?include_deleted=true` lists the deleted ones to an administrator. SDK: `restore_tenant`, `list_tenants(include_deleted=True)` |
| `/tenants/{id}/inventory` | `GET` | **What a tenant holds**: `is_admin` only. By kind, each counted and at most 50 named, with what each purge mode does to it: OKMS keys, enclaves, agent certificates, enrolment credentials, secrets, policies, measurements, attestation records, audit entries (kept), OAuth clients and dashboard users (read from Keycloak by the api-gw pods only; a kind not read says why in `error`, `count` null). `refusals` says what a purge of each mode would be refused for. SDK: `tenant_inventory` |
| `/api-clients/{id}` | `GET`, `POST` | **A tenant's API access**: `is_admin` only, served by the control plane's api-gw pods (`503` elsewhere). `GET` names the client the dashboard's *Create API access* would make and the tenant's OAuth clients, never a secret. `POST` makes the tenant's OAuth client (`client_credentials` only, bound to that tenant), proves its token sees that tenant alone and is not an administrator (deleted again otherwise), and answers `201 {client_id, client_secret, onboarding}`, the secret once; `409` when the tenant has a client already. Audited `tenant.api_client_created` first. SDK: `api_client_status`, `create_api_client` |
| `/api-clients/{id}/secret` | `POST` | **A new secret for that client**, once, the previous one stopping at once; `404` without a client. Audited `tenant.api_client_secret_rotated` first. SDK: `rotate_api_client_secret` |
| `/tenants/{id}/purge` | `GET`, `POST` | **Purge a tenant, irreversibly**: `is_admin` only. `POST {"mode": "archive" \| "delete", "confirm_name": "<the tenant's name>", "force_recent": false}` starts a job (`202`), resumes a failed one of that mode (`202`) or answers the running one (`200`). Archive: the tenant soft-deleted, its enclaves, agent certificates and enrolment credentials revoked, secrets deleted, policies retired, measurements withdrawn, its audit trail archived under the system tenant's key so that it stays readable, its OKMS keys destroyed, its OAuth client and dashboard users deleted. Delete: the same, then its rows deleted but the audit log. Each step audited first; a purged tenant is never restored. `400` when the name typed differs, `409` for the system, deployment or demo tenant, a tenant purged already, or an enclave that attested within the hour without `force_recent`. `"acknowledge_keys_lost": true` (mode `delete` only) purges a deleted tenant whose OKMS keys are gone: its audit trail, which nothing can open, is deleted instead of archived, once OKMS answers each of its keys absent. `GET` answers the newest job, every step with its state. SDK: `purge_tenant`, `tenant_purge_status` |
| `/cleanup` | `GET` | **What nothing uses, per tenant**, read only: unused measurements, orphan policies (with the secrets they hold), orphan secrets (their policy retired, or no measurement of it whitelisted or used and no enclave attached; a secret whose measurement is still whitelisted is kept) and undecided policies, with `signs_whitelist` and `signs_policies`. An administrator's fleet or `?tenant_id=`; anyone else its own. The dashboard's *Clean unused* and the operator's cleanup tool act on it through the audited routes. SDK: `cleanup_plan` |
| `/tenants/{id}/hardening` | `GET` | **Which anti-host properties are on** for the tenant. See [Hardening report](#hardening-report) |
| `/tenants/{id}/secret-wrap-policy` | `GET`, `PUT` | Whether a release to the tenant requires **`secret_wrap` v2** (HPKE with X-Wing, hybrid post-quantum): `require_secret_wrap_v2` (the setting, `false` by default), `effective_required` (with the cutover), `cutover` (2027-01-01T00:00Z, from which every tenant requires it), `enclaves_without_xwing_key` (live enclaves whose agent registered no X-Wing key, which receive nothing once v2 is required). `PUT {"require_secret_wrap_v2": true, "force": false}` turns it on - **one-way** (`false` is `409`, and a trigger holds it); `409` while `enclaves_without_xwing_key` is not zero unless `force`. And **`secret_wrap` v3** (HPKE with MLKEM1024-P384): `require_secret_wrap_v3` and `enclaves_without_mlkem1024p384_key` in the answer, `PUT {"require_secret_wrap_v3": true}` the same way (one-way, `409` while live enclaves hold no MLKEM1024-P384 key unless `force`, no date for every tenant); each field of the body is optional, a body naming neither is `400`. Audited `tenant.secret_wrap_policy_changed` first. Your tenant, or any with `is_admin`; another is `404`. SDK: `get_secret_wrap_policy`, `require_secret_wrap_v2`, `require_secret_wrap_v3` |
| `/tenants/{id}/enrolment-policy` | `GET`, `PUT` | Whether an enrolment into the tenant needs one of its **enrolment credentials**: `enrolment_credential_required` (the setting - `true` for a tenant created by the current service, `false` for an older one), `effective_required` (with the cutover), `cutover` (2026-12-01T00:00Z, from which every tenant requires one), `legacy_certificates_recent` and `legacy_certificates_7d` (certificates issued without a credential in four hours and in seven days). `PUT {"enrolment_credential_required": true, "force": false}` turns it on - **one-way** (`false` is `409`, and a trigger holds it); `409` while `legacy_certificates_recent` is not zero (agents that renew through `/v1/enroll` would be refused at their next renewal) unless `force`. Audited `tenant.enrolment_policy_changed` first. Your tenant, or any with `is_admin`; another is `404`. SDK: `get_enrolment_policy`, `require_enrolment_credential` |
| `/tenants/{id}/stale-revocation` | `GET`, `PUT` | Whether the tenant's **enclaves left stale too long are revoked automatically** *(observed on the live service: the setting, its audit entry, and an enclave revoked by the sweep; the hold-back and the `409` not provoked)*: `auto_revoke_stale_after_secs` (`null`, the default: never), `stale_enclaves` (the tenant's enclaves `stale` now), `min_secs` 3600 and `max_secs` 31536000. `PUT {"auto_revoke_stale_after_secs": 86400, "force": false}` turns it on or changes it, `null` turns it off; the field is required (`400` when absent, or outside the bounds); `409` when the value would revoke enclaves of the tenant at the next sweep, unless `force`. Audited `tenant.stale_revocation_changed` first. Once on, enrollment-svc revokes, as `stale_heartbeat`, each enclave `stale` and unheard for longer - audited `enclave.revoked` first, its results blacklisted, **its node refused until an administrator reinstates it** - and holds back while no enclave of any tenant has been heard in ten minutes. Your tenant, or any with `is_admin`; another is `404`. SDK: `get_stale_revocation`, `set_stale_revocation`. [Revoke an enclave](../how-to/revoke-an-enclave.md#revoke-enclaves-left-stale-automatically-opt-in) |
| `/enrolment-credentials` | `GET`, `POST` | The tenant's **enrolment credentials** - what admits a node's enrolment into the tenant. `POST` registers the **public** half of a P-256 key the tenant drew on its own machine: `{id, public_key (130 hex, 04…), expires_at (≤ 365 days), max_nodes?, measurements?, label?, tenant_signature?}`, `201`. `tenant_signature` is required for a tenant that signs (gate 2) and re-verified at every enrolment. `409` for an id or key already registered. Audited `enrolment_credential.created` first. `GET` answers a page, `{"data": […], "total", "offset", "limit"}` (500 rows by default and at most, `offset` for the next): `id`, `label`, `public_key_sha256`, `expires_at`, `max_nodes`, `measurements`, `signed`, `nodes_admitted`, `last_used_at`, `created_by`, `revoked_at`, `status` (`active`, `exhausted`, `expired`, `revoked`) - no key. See [Enrolment credentials](#enrolment-credentials). SDK: `issue_enrolment_credential`, `list_enrolment_credentials`; CLI `occam-credential` |
| `/enrolment-credentials/{id}` | `DELETE` | Revoke one - final, idempotent, no signature needed. `?revoke_enclaves=true` revokes every enclave it admitted too (each through the one revocation path, so each **node** stays refused at enrolment until an administrator reinstates it - a disk-bound node included, whatever credential it is given next). `200 {credential, enclaves_revoked}`. Audited `enrolment_credential.revoked` first. SDK: `revoke_enrolment_credential` |
| `/enrolment-credentials/{id}/signature` | `PUT` | **Re-sign one** after the tenant's key rotation (`PUT /whitelist/key`): a credential signed under the outgoing key is refused at its node's next enrolment. `{"tenant_signature": "<hex, DER or r‖s>"}`, the tenant's signature over the credential as stored, under its **current** key, verified before the signature column alone is written; `200` with the credential. `400` for a signature that is not hex or not 64 to 72 bytes, `403` for one that does not verify, `409` for a revoked credential or a tenant with no signing key, `404` for another tenant's. Audited `enrolment_credential.resigned` first. The hardening report counts the credentials still to re-sign. SDK: `resign_enrolment_credential`; CLI `occam-credential resign` |
| `/enclaves` | `GET` | The fleet. `limit` clamped to 1-100; `search`, `tee_type`, `status`, `key_mode` (`whole`, `split`, `customer` or `undeclared`: the key mode declared for the enclave's policy, not attested), `tcb_posture` (`current`, `behind`, `unknown` or `not_assessed`: the firmware posture of the enclave's newest passing record, none for `not_assessed`), `sort_by`, `sort_order` are applied in SQL. Each enclave carries `tcb_posture`, that record's posture or `null` |
| `/enclaves/{id}` | `GET`, `DELETE` | One enclave. An enclave leaves the fleet by being **revoked**; once revoked it can be deleted, which removes the enclave row, its attestation records, its nonces and any **unrevoked** certificate, and keeps the revocation list, the **revoked** certificates and the audit trail - those are what the public lookups answer from. A live enclave is refused with `409` |
| `/enclaves/{id}/history` | `GET` | Its attestation records, newest first, each with `fail_reason`, `fail_code` and `tcb_posture`; `?from=` and `?to=` read one [period](#the-shapes) (*not deployed yet*) |
| `/enclaves/{id}/measurement` | `GET` | The measurement its newest passing result names, the tenant's whitelist row of it (`source`, `source_ref`, root hash, approval time) and the published firmware the row was computed with (`firmware`, and `firmware_link`: `published`, `not_published`, `not_recorded`, `not_whitelisted`, `no_measurement`). Read from data the service holds; no decision reads it |
| `/enclaves/{id}/re-attest` | `POST` | `202 {"re_attest_requested": true}`: sets a `verified` or `stale` enclave back to `enrolled` and audits `enclave.re_attest_requested`. Nothing contacts the agent; its next periodic attestation decides |
| `/enclaves/{id}/revoke` | `POST` | See [Revocation](#revocation) - it does more than set a status |
| `/enclaves/{id}/reinstate` | `POST` | `is_admin` only, audited `enclave.node_reinstated`. Readmits the **node** of a revoked enclave - its node id (TEE type, measurement, signer and hostname), which a revocation makes refused at enrolment (`403 OCCAM_ERR_010`). The enclave itself stays `revoked`; the node enrols again as a new enclave - restart its agent (`systemctl restart occam-agent`), which exits 79 on `OCCAM_ERR_010` and is not restarted by its unit. See [Revocation](#revocation) |
| `/enclaves/{id}/policy` | `PUT` | Attach or detach the policy evaluated at attestation. `null` detaches - and, for a tenant that signs no policy set, an enclave with no policy is **refused** at its next attestation, "no policy applies to this enclave: attach one, or sign a policy set". Not consulted for a tenant that signs its policies, where the measurement selects the policy |
| `/revocations` | `GET` | The revocation list, newest first. `?tenant_id=` for an administrator's cross-tenant view |
| `/enclaves/mrenclaves` | `GET` | The MRENCLAVE whitelist - the measurements this tenant will enrol, with `source` and `source_ref`. Each row carries `enclaves_using`: the tenant's enclaves, not revoked, whose last attestation passed with that measurement (read from the stored result's `cpu_claims.measurement`); absent when it could not be established, which is not `0`. It counts `stale` enclaves, which `stale_enclaves` lists (`id`, `node_id`, `last_attestation`): a node switched off or one superseded by a rebuild, which only the tenant can tell apart. Both observed on the live service. SDK: `list_measurements` |
| `/enclaves/mrenclaves` | `POST` | Approve one: the whole measurement, 96 hex characters for SEV-SNP and TDX or 64 for a 32-byte value (today a GPU measurement), any other length refused. A 64-hex SEV-SNP row is accepted and matches nothing. `source` `observed` (the default) or `imported`, and `build` only with a `source_ref`. A `source_ref` that contains `OVMF sha256 ` or starts with `computed by api-gw:` is refused `400`: the service writes both itself, for a measurement it computed, and reads them back. Audited first; `201 {"tenant_id", "mrenclave", "added", "source", "source_ref"}`, `added` `false` when the value was already approved. SDK: `add_measurement` |
| `/enclaves/mrenclaves/compute` | `POST` | **Approve an image, not a number.** The service computes the launch measurement itself from the image artefacts and stores it `source = build` on its own authority. **SEV-SNP** (`tee_type` absent or `SEV_SNP`): the firmware (OVMF) is the raw request body; `vcpus` is required, and exactly one of `vcpu_type` (QEMU's `-cpu` model) and `vcpu_sig` (the CPU signature itself, CPUID leaf 1 EAX, for a guest QEMU starts with `-cpu host`, such as OpenStack Nova's host-passthrough; observed on an OpenStack Nova host) (a missing one, or both, is `400 OCCAM_ERR_014`), `sev_features`, `kernel_sha256`, `initrd_sha256`, `cmdline` optional. The answer's `mrenclave` is the whole 48-byte digest, 96 hex (`digest_full` repeats it). Omitting `kernel_sha256` computes a `-bios` digest that constrains no kernel and no agent, and the response says which it computed. Observed on the live service: the computed value equalled the silicon's report, all 48 bytes. **`tee_type=TDX`**: the OVMF is the body and the query is `memory` (QEMU's `-m` with a mandatory unit, `8G` - a bare number is refused), `kernel_authenticode_sha384`, `initrd_sha384`, `cmdline` (the `-append` string exactly, without the ` initrd=initrd` edk2 appends, which the service adds), `acpi_table_loader_sha384`, `acpi_rsdp_sha384`, `acpi_tables_sha384` (96 hex each), all required; the SEV-SNP parameters are refused for TDX and the TDX ones for SEV-SNP, each with a `400` naming it. The service computes MRTD and RTMR0-2 (`occam_shared::tdx_launch`), assumes an empty variable store (no `NvVars`), and stores the TD measurement with `source_ref` `computed by api-gw: TDX, OVMF sha256 …, memory …, …`; the `201` adds `tee_type`, `registers` `{mrtd, rtmr0, rtmr1, rtmr2}` and `events` `[{register, event, digest}]`. Observed: a TD's measurement computed and stored `source = build`. **Optional `root_hash`, both TEEs** (`occam_shared::measured_root`): exactly one `roothash=<root_hash>` token in `cmdline` - on SEV-SNP a kernel is also required; on TDX the appended ` initrd=initrd` is not a token - else `400` and nothing stored. The row then records `root_hash` under a MAC that covers it, `covers` ends in `root filesystem (dm-verity)`, and a policy with `require_measured_root` can pass it. It checks the command line, not that the initrd enforces dm-verity. Observed on SEV-SNP (a disk-bound node) and on TDX (an `occam-image` TD). `GET /enclaves/mrenclaves` reports `root_hash`, `null` when none was established; `POST /enclaves/mrenclaves` cannot set it. **`vmm=cloud-hypervisor`** (SEV-SNP; deployed and observed on one host: an `occam-image` cVM registered `source = build` with its root hash, launched under Cloud Hypervisor with `require_measured_root` in force, its attestation passed; snapshots are refused by Cloud Hypervisor under SEV-SNP): the launch digest of a guest Cloud Hypervisor v55.0 launches from an IGVM stage0, the body the raw stage0 (never the IGVM file); `vcpus` and `kernel_sha256` required, `vcpu_type` and `vcpu_sig` refused (that launch's save areas carry `rdx` 0, so no CPU signature enters its measurement), `sev_features` 1 or absent, `root_hash` checked as above; refused with TDX. SDK: `compute_measurement` (`vmm=`) |
| `/enclaves/mrenclaves/{mrenclave}` | `DELETE` | Withdraw one. Decides what may enrol **next**; enrolled agents keep their certificates. An administrator **must** pass `?tenant_id=` (`400` otherwise; observed on the live service). `200 {"removed", "mrenclave", "audited"}`; `audited` is always `true`: the entry is written first, and without it nothing is withdrawn (`503 OCCAM_ERR_016`). SDK: `remove_measurement`; the SDK's `examples/withdraw_measurement.py --revoke-stale` withdraws and re-signs in one step. **Under a required signed whitelist (gate 2) any withdrawal makes `signature_matches_current_set` false, and every enrolment of the tenant is refused (`403 OCCAM_ERR_007`) until the tenant re-signs.** The dashboard's Measurements page shows `enclaves_using` and warns before a withdrawal |
| `/whitelist/signature` | `GET` | Gate 2's state. Read `signature_matches_current_set` before requiring it: a signature stops matching the moment a measurement is added or withdrawn, and while the epoch in force is below the tenant's recorded floor, an older signed whitelist put back. `409` "The tenant's whitelist key does not hold: <reason>" when the key chain does not (see `PUT /whitelist/key`) |
| `/whitelist/signature` | `POST` | Submit a set signed by the tenant's own key. Verified against the rows in the table, never against a count the caller supplies (`403` when it does not verify over them). The `epoch` must be above the one in force and above the highest epoch ever put in force for the tenant (`whitelist_epoch_floor`, append-only by grant), else `400` naming the epoch to sign; a submission another went ahead of is `409` and stores nothing. An older signed whitelist put back in the database is refused at enrolment (`403 OCCAM_ERR_007`; observed on the live service). `409` "The tenant's whitelist key does not hold: <reason>" when the key chain does not (see `PUT /whitelist/key`) |
| `/whitelist/signature/required` | `PUT` | Demand gate 2, or stop. **Refused while no signature matches the current set** - turning it on first would refuse every enrolment for the tenant. **Turning it off is refused (`409`) once it is on and the tenant's key is registered**: that is what the operator gate 2 resists would do. `409` "The tenant's whitelist key does not hold: <reason>" when the key chain does not (see `PUT /whitelist/key`) |
| `/whitelist/key` | `PUT` | Register or rotate the tenant's signing key. A rotation must be signed by the **outgoing** key. Registering a key is also the switch to signed policies. **The key is the end of a signed chain** (observed on the live service): each registration appends a link to `whitelist_keys` - INSERT only, by grant - in the same transaction as the cache column `tenants.whitelist_pubkey`, a rotation storing its `rotation_signature`. Every reader (gate 2 at enrolment, the signed policy set, the hardening report, these routes) takes the key from the chain: the first link unsigned, every later one at a greater epoch and signed by the key before it; a column naming another key is refused, never trusted. After a rotation, a result issued under the set the outgoing key signed releases no secret (release condition 15; written, not yet deployed): sign the set under the new key, then the enclaves attest again. SDK: `set_whitelist_key`. `409` "The tenant's whitelist key does not hold: <reason>" when the key chain does not (see `PUT /whitelist/key`) |
| `/policies/signature` | `GET` | The signed policy set: the tenant key's thumbprint, the epoch in force, whether the signature verifies over the policies **as they are now**, and each policy's digest to compare with what the signing tool printed. `503` `OCCAM_ERR_012` when the tenant's key chain does not hold or cannot be read: the message is generic, the reason is in api-gw's log |
| `/policies/signature` | `POST` | Submit a policy set signed by the tenant key gate 2 registered: `{ "epoch": <strictly greater than the one in force>, "signature": "<hex, raw r‖s or DER>" }`, plus `tenant_id` for an administrator acting on another tenant. Verified over the stored policies, never over anything the caller sends. See [Signed policy sets](#signed-policy-sets). `503` `OCCAM_ERR_012` when the tenant's key chain does not hold or cannot be read: the message is generic, the reason is in api-gw's log |
| `/policies` | `GET`, `POST` | Attestation policies. `tee_types` takes `TeeType`'s spelling (`SEV_SNP`) or the `-` form a policy is read back in (`SEV-SNP`), so a policy read can be written back as it is. `require_split_secret` absent on `POST` means **`true`** (`occam_shared::default_require_split_secret`): send `false` to store whole secrets. `require_measured_root` absent means **`false`** (`occam_shared::default_require_measured_root`; its refusal observed live): when `true`, an attestation passes only for a measurement whose whitelist row records a `root_hash` verifying under gate 1, else `fail_reason` "the measurement's root filesystem was not established as dm-verity-measured at registration". `attestation_ttl_secs` sets the lifetime of the results the policy decides: 60 to 86400, any other value refused `400` (a row stored with another value is clamped into that range at issuance). SDK: `list_policies`, `create_policy` |
| `/policies/{id}` | `GET`, `PUT`, `DELETE` | One policy. `PUT` replaces every field, defaults included, **except `require_split_secret` and `require_measured_root`, which absent keep their stored values**. `DELETE` only removes a policy nothing references: an enclave, an attestation record or a stored secret that names it makes it a `409` - retire it instead. Every policy carries `retired_at` (`null` while in force) and `active` (`false` once retired); a `PUT` of a retired policy is `409 OCCAM_ERR_017` *(observed on the live service)*. A policy may carry `k8s_allowlist`, the Kubernetes allowlist signed into it (the canonical `occam-k8s-allowlist/v1` text, at most 1 MiB, in a body of at most 3.25 MiB on the policy routes; absent on `PUT` keeps it, `""` clears it; every read names `k8s_allowlist_sha256`, and `GET /policies/{id}` the text). For a tenant that signs its policies, a `POST`, `PUT`, retirement or `DELETE` is `409 OCCAM_ERR_009` unless `?acknowledge_unsigned=true` says the caller signs the set again at once - `examples/resign_policies.py --apply` / `--delete` *(the `POST`, `PUT` and `DELETE` refusals observed on the live service)*. A `PUT` moves the policy's `updated_at`, and a result issued in an earlier second releases no secret any more (release condition 14; written, not yet deployed): the enclaves take a new result at their next attestation |
| `/policies/{id}/validate` | `POST` | Check a stored policy's own fields - a name, at least one TEE type, `attestation_ttl_secs` above 0, `cert_ttl_secs` at least 3600 - and change nothing: `200 {"valid", "errors"}`, `errors` naming each field refused. It evaluates no attestation result |
| `/policies/{id}/retire` | `POST` | **Retire a policy** *(a retirement, its idempotence and the three `409`s observed on the live service, the refusals of an enrolment, a renewal and a release under a retired policy not yet provoked live)*: the row and its history stay; from then on it admits, decides and releases nothing - an attestation it would decide fails ("the policy is retired …"; answered `403 OCCAM_ERR_017` by `/v1/attest`, on which the agent exits 77, observed through the recorded `policy_retired` and the agent's exit 77), an enrolment or renewal it governs is `403 OCCAM_ERR_017`, its secrets are not released, and no `PUT`, secret or enclave attachment is accepted for it (`409 OCCAM_ERR_017`). Audited `policy.retired` first (`503 OCCAM_ERR_016` and nothing changes without it). Idempotent: `200` with the policy (whitelists `null`) and its first `retired_at`. **One-way.** For a tenant that signs its policies, retirement is in the signed set: write `"retired": true` in the definition and sign again - until then every attestation of the tenant is refused. SDK: `retire_policy`, `examples/retire_policy.py` (retire and sign), `examples/withdraw_measurement.py --retire-emptied` |
| `/policies/{id}/key-mode` | `GET`, `PUT` | **The key mode of a policy's image** - `whole`, `split` or `customer`, declared once by `occam-image register` before any secret is stored (`PUT {"key_mode": ...}`; the same mode again `created: false`, another `409`, `customer` over stored secrets `409`, audited `policy.key_mode_declared`). **Declared, not attested**, outside the signed policy set. A policy declared `customer` takes no secret (`PUT /secrets/{name}` `409`; `503` when the mode cannot be read); the count and the write run under one per-policy lock the store takes too. `key_mode` `null` when nothing was declared; it is the mode IN FORCE, the newest supersession's, else the declaration's, with `superseded_at` |
| `/policies/{id}/image-kind` | `GET`, `PUT` | **What a policy's image is** - `k8s_node`, declared once by `occam-k8s register` for a pool's image policy `image-<id>`, whatever its key mode (`PUT {"kind": "k8s_node"}`; the same kind again `created: false`, another `409`, a policy not named `image-<12 hex>` `400`, a retired policy `409`, audited `policy.image_kind_declared`). **Declared, not attested**, outside the signed policy set; its one reader is the derived `role` of the enclave and attestation listings. `kind` `null` when nothing was declared |
| `/policies/{id}/key-mode/supersede` | `POST` | **Supersede the key mode of a policy's image** - a declaration written wrong (a `customer` that leaves the image's policy refusing every secret) is superseded, never rewritten: body `{"key_mode", "reason"}` (1 to 512 characters, one line), the tenant or an administrator, appended (`SELECT, INSERT` only), the mode now in force answered with `superseded_at`. `400` before anything is read; `404` no mode declared; `409` a retired policy, the mode in force already, or a policy that holds a secret (whatever the two modes). Audited first `policy.key_mode_superseded`. Declared, not attested |
| `/attestations` | `GET`, `DELETE` | The records; `GET ?fail_code=measurement_not_whitelisted` lists the refusals of one [code](statuses.md#refusal-codes), `400 OCCAM_ERR_014` for a value that is not one (*the filter observed on the live service*); `?tcb_posture=current|behind|unknown` and `?advisory=AMD-SB-3059` list the records whose stored firmware posture has that verdict, or names that bulletin `behind` (`400 OCCAM_ERR_014` otherwise). `?from=` and `?to=` list one [period](#the-shapes) (*not deployed yet*). Each record carries `tcb_posture`, the result's `cpu_claims.tcb_posture`, `null` when there is none. `?from=` and `?to=` list one [period](#the-shapes) (*not deployed yet*). `DELETE` purges, requires `is_admin`, every tenant's records or one tenant's with `?tenant_id=`, and answers `200 {"deleted", "retained_live", "retained_refusals", "purge_recorded"}`: records with a live Attestation Result and refusals of the last 7 days are kept; the purge is recorded with each tenant whose records went, and no audit purge deletes that record |
| `/attestations/{id}` | `GET` | One attestation record: `passed`, `tcb_status`, `policy_id`, `latency_ms`, `fail_reason` (why it failed; null when it passed), `fail_code` (its stable code - [Refusal codes](statuses.md#refusal-codes)), … |
| `/attestations/{id}/jwt` | `GET` | Its Attestation Result, if one was issued; audited as `attestation.jwt_accessed` |
| `/secrets` | `GET` | The names stored, the policy each is bound to. Never a value |
| `/secrets/{name}` | `PUT`, `DELETE` | Store (`204`) or remove a secret under a policy. `{ "value_b64", "policy_id", "is_share", "require_gpu_evidence", "acknowledge_operator_access" }`; a name outside 1 to 192 characters of `A-Z a-z 0-9 . _ -` starting with a letter or a digit is a `400 OCCAM_ERR_014`, decided first (the name is written into the space-separated audit details; a secret stored under another name before is still released and deleted, its entries writing each byte outside the alphabet as `%XX`); a whole secret (`is_share` false) without `"acknowledge_operator_access": true`, or that flag on a share, is a `400 OCCAM_ERR_014` before anything is written (a whole secret without the flag observed refused `400 OCCAM_ERR_014`: the operator can open a whole secret through OKMS without any attestation, so the caller must say it accepts that, or store a 2-of-2 share); a whole secret under a policy with `require_split_secret` is a `400`; under a retired policy, a `409 OCCAM_ERR_017` (observed on the live service); `require_gpu_evidence: false` over a stored `true`, a `409 OCCAM_ERR_014` (absent keeps the stored value). Both audited first, `secret.stored` and `secret.deleted`; without the entry nothing is stored or deleted (`503 OCCAM_ERR_016`) |
| `/secrets/{name}/release` | `POST` | See [Conditional release](#conditional-secret-release) |
| `/audit` | `GET`, `DELETE` | The audit trail, newest first, details decrypted - opened locally with the tenant's audit data key for entries in the current format (`details_format = 2`), by one OKMS call each for older ones (`limit` at most 200, default 100). A tenant sees its own; an administrator the fleet, or one tenant with `?tenant_id=`. Filters `action` (dot notation), `actor_type` (`admin`, `user`, `client`, `agent`, `system`; an older service recorded every tenant user's and tenant client's entry as `admin`) and `enclave_id`: applied by audit-svc in SQL before it pages, `total` counts the matches, and a value that names nothing is `400 OCCAM_ERR_014` (a filtered page and the `400` observed live). SDK: `list_audit`. Each entry is `{id, timestamp, actor, action, resource_type, resource_id, details, ip_address}` - `id` is the entry's sequence number as a string, `actor` the actor's id, `ip_address` always empty. `DELETE` requires `is_admin`, answers `200 {"deleted", "by_tenant", "request_id", "purge_recorded"}`, never deletes the records of purges, and records itself as `audit.logs_purged` with each tenant whose entries went |
| `/audit/verify` | `POST` | Walk and recompute the chain. Requires `is_admin` and `?tenant_id=`. See [Verifying the audit chain](#verifying-the-audit-chain) |
| `/audit/export` | `POST` | Start an **archival** job: one tenant's trail to an S3 bucket or a syslog host named in `destination` (absent: `501`). A tenant exports its own; an administrator names the tenant with `?tenant_id=` (`400` otherwise). Audited first. `202 {"job_id", "status", "format", "message"}`; `job_id` is audit-svc's id for the job, and an answer that names none is `502`. Job states are kept in the database and read by every audit-svc replica; the export runs on the replica that was asked, and a job whose replica stopped before finishing it is answered `failed` an hour after it started. SDK: `start_audit_export` |
| `/audit/export.csv` | `GET` | The trail as a **file**, synchronously - the only endpoint that returns one. Scoped and filtered like `GET /audit`, up to 50,000 entries, paged by audit-svc's filtered `total`; `X-Occam-Export-Truncated: true` only when more matched than the file holds. Audited before it is sent. Entries in the older format (`details_format = 1`, one OKMS call each, which made a large export run out of time on an older service) are exported without being opened - their other columns as stored, `legacy-format-1: details not exported` in `details` - and counted in `X-Occam-Export-Details-Withheld` and in the export's audit entry; entries written since are exported as before. SDK: `export_audit_csv` (`details_withheld`) |
| `/audit/export/{jobId}` | `GET` | Its state: audit-svc's answer passed through, `{"data": JobStatus, "request_id"}`. A tenant reads its own jobs; an administrator the named tenant's (`?tenant_id=`), or any job naming none. SDK: `audit_export`. Another tenant's job and an unknown one are `404`; a store that cannot be read is `503`, never `404` |
| `/pki/ca` | `GET` | The tenant's live CA - `ca_cert` (base64url DER), `key_id`, `expires_at`; also `epoch`, `subject`, `previous` (the CAs a planned rotation retired that are still trusted, each with `trusted_until`) and `bundle_pem`. A tenant reads its own; an administrator names it with `?tenant_id=` (`400` otherwise); `404` before the tenant's first enrolment. SDK: `get_ca` |
| `/pki/certs` | `GET` | The issued agent certificates: a **bare array**, newest first, one page of `limit` rows (100 by default, 500 at most) after `offset`, one row per certificate issued - revoked and superseded ones included - read from `agent_certificates`. Fields: `id` (the certificate row's, **not** an enclave id), `serial_number` (canonical uppercase hex, what `POST /pki/certificates/{serial}/revoke` takes), `enclave_id`, `tenant_id`, `subject`, `issuer` (the issuing tenant CA's subject; `occam-pki` on an older service), `ca_epoch` (that CA's epoch), `not_before`, `not_after`, `issued_at`, `fingerprint` (always `null`: the DER is not stored), `type`, `status` (`active`, `expired`, `revoked`), `revoked_at`, `revoke_reason` (`superseded` for one a renewal replaced). `?tenant_id=` for an administrator. SDK: `list_certificates`. `/pki/certificates` is the same handler under an older name |
| `/pki/certs/{certId}` | `DELETE` | Despite the name, `certId` is an **enclave** id - a listing's `enclave_id`, not its `id`, which answers `404` - and this revokes the *enclave* through the same function as `POST /enclaves/{id}/revoke`, reason `admin_revoked`: results blacklisted, event pushed, caller audited. `200 {"revoked", "cert_id", "audited"}` (observed on the live service: revoked, `audited: true`, the newest result published `revoked`, the event received on the tenant's stream). There is no `GET` on a single certificate |
| `/pki/certificates/{serial}/revoke` | `POST` | Revoke **one certificate**, leaving the enclave enrolled. See [Revoking a certificate](#revoking-a-certificate) |
| `/pki/rotate` | `POST` | **Rotates the tenant CA** *(observed on the live service: planned, then after a compromise, and the same request sent again refused `409`; an older service answered `501`)* - body `{"mode": "planned" | "compromise", "from_epoch": <GET /pki/ca's epoch>}`, nothing else (`from_epoch` required: another epoch than the live CA's rotates nothing, `409` naming the epoch in force, so the same request sent twice rotates once) - creating a new key under the next epoch's name and a new CA signed by the regional root; `planned` keeps the previous CA trusted until its last certificate expires, `compromise` also revokes every certificate of the tenant at once. A tenant rotates its own CA - `409` once two keys earlier rotations retired are still in OKMS, which an administrator deletes; an administrator, never bounded, names the tenant with `?tenant_id=` (`400` otherwise; `403` for a tenant naming another). Audited first (`pki.rotation`; `503 OCCAM_ERR_016` and nothing rotated without it); `404` when the tenant has no CA yet, `409` when the live CA is not at `from_epoch` or another rotation committed first. `200` with the CA retired and the CA installed. SDK: `rotate_ca`. The **regional root** is rotated by `/pki/root/rotate` below; `OCCAM_PKI_ROOT_ROTATE=1` on `enrollment-svc` only moves an older install's root away from its legacy name, at start-up |
| `/pki/root` | `GET` | **The region's trusted roots** *(observed on the live service: a planned rotation, epoch 1 to 2, agents renewed under the new root, the old root untrusted at its horizon)* - the live root (`current`: `epoch`, `key_ref`, `subject`, `sha256`, `root_cert`) and each root a rotation retired that is not retired yet (`previous`, each until its `trusted_until`), with `bundle_pem`, all of them, the live one first: what the ingress's `ca.crt` holds. `404` before the first enrolment. SDK: `get_roots` (occam-sdk 1.1.0) |
| `/pki/root/rotate` | `POST` | **Rotates the regional root**, administrator only *(a planned rotation observed on the live service, `200`, epoch 1 to 2, every tenant CA re-issued; a compromise rotation never run)* - body `{"mode": "planned" | "compromise", "from_epoch": <GET /pki/root's current.epoch>}`, nothing else. A new key `REGION_<region>_E<n>_ROOT_PKI` and a new root, every live tenant CA re-issued under it with its key, epoch and subject; `planned` keeps the old root trusted until its last certificate expires or `/pki/root/retire`, `compromise` trusts it until now and revokes every certificate of the region. Audited first (`pki.root_rotation`; `503 OCCAM_ERR_016` and nothing rotated without it); `409` when the live root is not at `from_epoch`, or a tenant CA was created or rotated meanwhile; `403` for anyone but an administrator. Then the operator updates the ingress's trusted roots (`next_step`). SDK: `rotate_root` (occam-sdk 1.1.0) |
| `/pki/root/retire` | `POST` | **Ends a retired root's trust**, administrator only *(asked after the old root's horizon, answered `409` "not trusted any more", observed; a `200` during an overlap not observed)* - body `{"epoch": <n>}`. Audited first (`pki.root_retired`); `409` for the live root, a root no longer trusted, or while an unrevoked, unexpired certificate still chains to it (counted). Then the operator updates the ingress's trusted roots. SDK: `retire_root` (occam-sdk 1.1.0) |
| `/kms/info`, `/kms/keys` | `GET` | Key metadata. Never key material. `/kms/info` answers `{region, endpoint_url}` (`endpoint_url` absent when none is configured); `/kms/keys` a bare array of key records (`id`, `name`, `key_type`, `algorithm`, `scope`, `tenant_id`, …): your tenant's keys and the region's |
| `/kms/keys/{keyName}/rotate` | `POST` | **Refused, `409`, for every key**, with the reason for the key's family: no key this product creates is rotated in place. The ownership check comes first (`403` for another tenant's key). The reasons, by name suffix: `_PKI` (its certificates name its public key), `_JWT_SIGN` (pinned by every Relying Party), `_HMAC`/`_WLMAC` (every row MACed under it), `_ENC` (OKMS's handling of the previous version unmeasured), anything else (not a key this product creates); `409 OCCAM_ERR_014`, OKMS not asked, no audit entry. Observed on the live service: a tenant `_PKI` key answered `409` with its reason. The regional root is rotated by `/pki/root/rotate`, not here |
| `/kms/keys/{keyName}` | `DELETE` | Destroy one key in OKMS and remove its registry row; `200 {key_name, status: "deleted"}`. `is_admin` only (`403 OCCAM_ERR_003`). `409` while a region still provisions the key or a tenant still uses it (a root retired by a rotation *can* be deleted, the live one cannot), and - not provoked live - for a tenant's old audit MAC key `T_<tid8>_HMAC` while that tenant still has `mac_scheme = 1` entries, which only that key can verify; `404` for a name not in the registry; `503` when OKMS refuses, and the row is kept; `500` when OKMS destroyed it and the registry row survived |
| `/region/keys` | `GET` | Regional key metadata: `{region, regional_keys: [{ref, key_type, purpose}]}` - the result-signing key `REGION_<region>_JWT_SIGN` and the PCK and RIM cache keys, by reference |
| `/dashboard/stats` | `GET` | Counters for the console (`active_enclaves`, `attestations_24h`, `revocations_24h`, `enclaves_by_posture`: active enclaves by the TCB posture verdict of their newest passing record, …); its shape is the console's, not a contract |
| `/settings/air-gap` | `GET` | Whether collateral fetching is blocked: `{air_gap_mode, message}`, asked of verifier-svc. When verifier-svc does not answer, or its answer does not read, the mode is unknown: `503` `OCCAM_ERR_012` (an older service answered `200` with `air_gap_mode: false`) |
| `/settings/collateral-endpoints` | `GET` | The manufacturer endpoints the verifier uses, read-only: verifier-svc's own report, relayed as it is - `{air_gap_mode, endpoints: [{manufacturer, service_name, url, spec_version, spec_url, tee_types, consulted, products, note}]}`; `503 OCCAM_ERR_012` when verifier-svc does not answer or its answer cannot be read |
| `/settings/air-gap/{enable\|disable}` | `POST` | Toggle it. `is_admin` only (`403 OCCAM_ERR_004`); audited first. Answers `{air_gap_mode, message}` with verifier-svc's status; `502` when its answer cannot be read, `503` when it cannot be reached |
| `/firmware/{sha256}` | `PUT` | **Publish a firmware** *(observed on the live service)* - the OVMF launch measurements are computed against, then served to anyone at `/.well-known/firmware`. `is_admin` only (`403 OCCAM_ERR_004`). The body is the file, raw (`application/octet-stream`, 8 MiB at most); `{sha256}` is its SHA-256, which the body must hash to; the query is `name`, `tee_type` (`SEV_SNP` or `TDX`), `version`, `build_recipe` and optional `profiles` (comma-separated). `400` for a malformed field, a body that does not hash to the path, or one that is not a firmware for `tee_type` (SEV metadata, or TDVF metadata, read with the product's parsers). Audited `firmware.published` first, under the system tenant. `200 {firmware, created, profiles_updated}`: the same bytes and description again change nothing, a new `profiles` list replaces the old one, anything else for the same bytes - or the name of other bytes - is `409`. See [Obtain and verify the firmware](../how-to/obtain-and-verify-firmware.md) |
| `/firmware/{sha256}` | `DELETE` | **Unpublish a superseded firmware** *(deployed; observed unpublishing a superseded SEV-SNP firmware)* - `is_admin` only (`403 OCCAM_ERR_004`). Audited `firmware.unpublished` first, under the system tenant. Refused `409 OCCAM_ERR_014`, naming why, while a launch profile names the firmware, while it is the newest published for its TEE, while any whitelist row of any tenant was computed with it, and while rows of its TEE naming no firmware exist unless `?acknowledge_not_recorded=true`. `200 {sha256, name, unpublished}` |
| `/firmware/{sha256}/usage` | `GET` | **Who runs on a firmware** *(deployed)* - the whitelist rows computed with it, the enclaves running them, and apart the rows of its TEE that name no firmware (never attributed by a guess); `status` (`in_service`, `superseded_in_use`, `superseded_unused`) and, for an administrator reading the whole fleet, `unpublish` (whether the `DELETE` would be accepted). A tenant reads its own rows. `404 OCCAM_ERR_015` for nothing published |
| `/decision-plane/bundles` | `GET` | **Every recorded decision-plane launch bundle**, newest first. Administrators only; `503` when unreadable |
| `/tcb/posture` | `GET` | **The fleet's firmware posture** *(deployed)* - administrators only (`403 OCCAM_ERR_004`: a platform id across tenants says which cVMs share a host). `{baseline, snp_tcb_floor, window_secs, truncated, platforms, counts}`: the bulletin baseline and the SEV-SNP floor as the discovery document publishes them; each platform seen in the last day (`platform_id`, `tee_type`, `generation`, `verdict`, `level`, `baseline`, `advisories`, `snp_tcb`, `last_seen`, `enclaves`, `tenants`), worst first, with every enclave whose newest record is on it (`verdict`, `behind`: a guest behind on a platform that is current was launched before a fix); the enclaves' counts by verdict. This view refuses nothing; a posture refuses an attestation only under a policy's `tcb_posture_required` ([Define an attestation policy](../how-to/define-an-attestation-policy.md#requiring-the-firmware-posture)). `503` when the records cannot be read |
| `/tcb/watch` | `GET` | **The bulletin watch's status** *(deployed; a report of the watch observed)* - administrators only. The newest report the operator's daily bulletin watch posted, its `state` (`current`, `proposals_pending`, `degraded`, `unreachable`, `disabled_air_gap`, or the control plane's own `late` when no report came for more than 26 h and `never_reported`), `chain` (whether it names the report stored before it), each pending proposal with the vendor's page derived from its id, and the report itself: per source its addresses, counts and last error's kind and HTTP code, the configuration in effect (recipients masked). The stored bytes are hashed again before they are served (`500` on a mismatch). `503` when unreadable |
| `/tcb/watch` | `POST` | **Report a run of the bulletin watch** *(deployed)* - body `occam-tcb-watch-report/v1`, at most 64 KiB, every field held to its shape (`400` otherwise: an unknown key, an address off the watch's source hosts, an id or a state off its rule); no text of a vendor's page. Administrators only (the watch posts as `occam-operator-cli`), audited `tcb_watch.reported` first; stored append-only, keyed by the SHA-256 of the bytes (`200 {report_sha256, created, received_at}`; `control_plane_mails`, true when the control plane sends the watch's mail; and the optional `bulletin_records` and `captures`, the digests of what the watch posted beside it) |
| `/tcb/watch/mail` | `GET` `PUT` `DELETE` | **The bulletin watch's mail settings** *(deployed; no mail sent through them observed yet)* - administrators only. `GET`: the recipients, the sender, the SMTP server, its port and TLS mode (`starttls` or `implicit`; plain SMTP is never used), the user, whether a password is stored (`password_set`: the password itself is never returned), who sends the watch's mail (`control_plane`, `host` or `none`), the last mail sent and the last failure. `PUT`: every field held to its rule (`400` otherwise; the SMTP server is a fully qualified DNS name: an IP address, a single-label name, `localhost` and a cluster-internal name ending in `.svc` or `.cluster.local` are refused *(written and tested, not deployed)*); the password write-only, sealed under the control plane's key and bound to its server and user, so changing either requires it again; audited first. `DELETE`: the control plane's mail off, the password removed, audited (`204`) |
| `/tcb/watch/mail/test` | `POST` | **Send a test mail** *(deployed, not yet observed)* - administrators only, with the settings in force, one a minute (`429` otherwise, `409` with no settings), audited first: `200 {sent, error_kind, message}`, `error_kind` one of `connect`, `tls`, `auth`, `send`, `config`, `kms` and `message` a fixed sentence for that kind, never the SMTP server's own words *(written and tested, not deployed: the deployed service answers the server's text, clipped)*. The server's name is resolved once per mail and the connection goes to the address checked: a name that resolves to a loopback, private, shared, link-local or unspecified address gets no connection and the mail fails `connect`, unless the deployment admits an internal relay *(written and tested, not deployed)* |
| `/tcb/watch/bulletins` | `POST` | **Post the watch's bulletin records** *(deployed, not yet observed)* - administrators only (the watch posts as `occam-operator-cli`). `{schema, records}`, 1 to 200 records of `occam-tcb-bulletin-record/v1`, fields only (ids, dates, CVEs and their CVSS, the fix per generation as the bulletin states it), each held to its rule (`400` otherwise); audited first; stored append-only, keyed by the SHA-256 of the record's canonical bytes (`200 {records: [{id, record_sha256, created}]}`) |
| `/tcb/vulnerabilities` | `GET` | **The bulletins, their exposure and the action they call for** *(deployed, not yet observed)* - administrators only. Every SEV-SNP and TDX bulletin the watch read (`?include_archived=true` for the archived too): its CVEs and highest CVSS, the fix per generation, the live enclaves it makes vulnerable (`exposure`: `vulnerable`, `none`, `unknown`, `no_enclave`, with the counts), the action (`patch_required` naming the platforms and the firmware, `fix_not_published`, `to_assess`, `nothing_to_do`), its status (`new`, `on_hold`, `archived`, `approved_for_baseline`, or `in_baseline` when the baseline in service holds it) and the counts of the header. `truncated` is `true` when the service stopped reading at its limit (2,000 bulletins, 5,000 live enclaves), and `records_unreadable` counts the bulletins left out because their stored record no longer reads: in both cases the list and the counts are partial *(both written and tested, not deployed)*. Information only: refuses nothing. `503` when unreadable |
| `/tcb/vulnerabilities/{bulletin}` | `GET` | **One bulletin** *(deployed, not yet observed)* - administrators only. Its row, each enclave it concerns with its level against the bulletin's minimum, every record stored (its revision history), every status change, its captures. The enclaves come one page at a time (`?limit=`, 100 by default and 500 at most, and `?offset=`), `enclaves_total` saying how many there are; the row's exposure counts every live enclave whatever the page *(written and tested, not deployed: the deployed service judges the first 5,000 live enclaves only)*. `404` when the watch has no record of it |
| `/tcb/vulnerabilities/{bulletin}/status` | `POST` | **Archive, put on hold, approve for the baseline, reopen** *(deployed, not yet observed)* - administrators only. `{status, note, record_sha256}`, a note required to archive or put on hold, `record_sha256` (the row's) required to approve: an approval holds for the record that was read, is refused `409` when the bulletin has a newer one, and lapses (`approval_lapsed`, the status `new` again) when the watch stores another afterwards *(the record key: built, not deployed)*; audited first; `200 {id, status, at, record_sha256}` |
| `/tcb/watch/captures/{capture}` | `GET`, `PUT` | **A bulletin's capture** *(deployed, not yet observed)* - administrators only (the watch). `GET` says whether it is held; `PUT` stores an AMD bulletin page, an Intel CSAF document or a CVE record, at most 2 MiB, its SHA-256 the path's, sealed at rest; audited first |
| `/tcb/watch/captures/{capture}/read` | `GET` | **Read a capture as text** *(deployed, not yet observed)* - administrators only, audited first: the page's extracted text, or a JSON document's fields; never a vendor's HTML. `500` when the bytes opened no longer hash to their key |
| `/tcb/watch/captures/{capture}/download` | `GET` | **Download a capture** *(deployed, not yet observed)* - administrators only, audited first: the exact bytes as `application/octet-stream`, an attachment |
| `/tcb/watch/captures/purge` | `POST` | **The captures' retention** *(deployed, not yet observed)* - administrators only (the watch, each run), audited first: 365 days, the newest capture of a bulletin in the baseline or not archived kept. When the bulletins could not all be read (more than the view reads, or a stored record that no longer verifies), nothing is deleted and the answer is `503` *(written and tested, not deployed)* |
| `/tcb/baseline/next`, `/tcb/baseline/next/file`, `/tcb/baseline/next/diff` | `GET` | **The baseline's next revision, prepared** *(deployed, not yet observed)* - administrators only. The baseline in service with the approved bulletins applied, revision + 1: the file, its SHA-256, whether the reader accepts it, the diff, the CHANGELOG line, the enclave verdicts it would move, and every requirement it would lower against the baseline in service (`lowered`, *built, not deployed*); the file and the diff as attachments (`409` when nothing is approved). It is not put in service here: the baseline is compiled into the decision plane and measured, so the operator writes it into the checkout (`bulletin-watch.py apply-approved`), commits and deploys |
| `/decision-plane/bundles/{measurement}` | `PUT` | **Record a decision-plane bundle's publication** *(observed on the live service: a bundle recorded, `created: new`)* - body `{manifest_json, url}`: `manifest.json` as published (`occam-dp-bundle/v1`, its bounds those of `occam.dp_bundle`) and its https address, exactly `<prefix>/<measurement>/` under the deployment's bundle bucket (`OCCAM_DP_BUNDLE_URL_PREFIX`, measured into the decision plane; a deployment without one records nothing). Administrators only, audited `decision_plane.bundle_recorded` first; written once (the same again `created: false`, anything else `409`). The operator's publishing tool calls it after its read-back |
| `/decision-plane/bundles/{measurement}/supersede` | `POST` | **Supersede a bundle's record** - body `{manifest_json, url, reason}`, the same rules and a reason of one line (512 characters at most). Administrators only, audited `decision_plane.bundle_superseded` first; `404` when nothing is recorded, `409` when the record in force already names it. Appended, never rewritten: every route then answers the new record, its time in `superseded_at`. `200 {bundle}` |
| `/revocations/stream` | `GET` | SSE, filtered to your tenant - an administrator's too: an administrator token without a `tenant_id` claim is the system tenant's and does not hear another tenant's revocations (use `GET /revocations?tenant_id=`). **Needs a bearer token, which `EventSource` cannot send**: read it with `fetch`. See [The revocation streams](#the-revocation-streams) |
| `/auth/session` | `POST` | Records the start of an admin session: one `admin.session.started` audit entry, and `204` with no body; `503 OCCAM_ERR_016` when the entry cannot be stored |

**Every audited action writes its audit entry first.** When
audit-svc cannot store it, the action is **not performed** and the answer is
`503 OCCAM_ERR_016` (`AuditUnavailable`); retrying is safe. That covers
tenants, policies, measurements, KMS keys, revocations, reinstatements,
secrets (store, delete, release), signatures, the air-gap switch, audit export
and purges, the attestation purge, JWT access, admin sessions, enrolment
credentials and the tenant's enrolment and stale-revocation settings, policy
retirements, CA rotations, certificate revocations and a firmware publication on this API,
and enrolment and attestation results behind it - one entry per recorded
attestation, `attestation.completed` or `attestation.failed`, stored by
api-gw before the record (an older service had verifier-svc store a second
one): **while audit-svc is down,
nothing audited happens**. An entry may therefore name a request that then
failed (`… requested`), never an action without its entry. `audited` in a
revocation or removal answer is always `true`. One exception, by design: an
enrolment refused before the service knows its tenant writes no entry - see
[Which enrolment refusals are audited](#which-enrolment-refusals-are-audited).

## Agent API

The routes an agent uses. Every one but `/v1/enroll` and `/v1/enroll/nonce`
requires the agent's mTLS client certificate - `/v1/enroll/renew` included;
these two cannot, because a node
enrolling has no certificate yet - it is mounted outside every authentication layer,
rate-limited, and **the quote is what authorises it** (`main.rs`, the
`enrollment` group; `security: []` in `openapi.json`).

The bodies are snake_case, read from `occam_shared::types` and
`rest/attest.rs`.

| Path | Verb | Credential | What it does |
|---|---|---|---|
| `/v1/enroll/nonce` | `POST` | none; rate-limited | A server nonce for **one** enrolment, valid 300 s. No body. `200 { "nonce": [32 integers], "expires_in": 300 }`. Proxied to `enrollment-svc`, which stores nothing when it issues one. See [Enrolment](#enrolment) |
| `/v1/enroll` | `POST` | none - the quote, and the tenant's enrolment credential | Bootstrap: quote + PKCS#10 + the enrolment nonce (+ `enrolment_authorization`) in, certificate + CA chain out, **`200`**. Proxied to `enrollment-svc`. The tenant is the credential's; without one, `X-Tenant-Id`'s for a tenant that does not require one, until 2026-12-01. See [Enrolment credentials](#enrolment-credentials) |
| `/v1/enroll/renew` | `POST` | mTLS - the certificate it renews | Renew the certificate *(observed on the live service, certificates recorded `issued_via = renewal_mtls`, also across a tenant CA rotation)*: the same body as `/v1/enroll` without a credential; the quote must derive the certificate's own enclave and pass every enrolment gate. `200` with the new certificate. An agent answered `404`/`405` here renews through `/v1/enroll` |
| `/v1/nonce` | `POST` | mTLS | A single-use server nonce for this enclave, valid 300 s. `{ "nonce": "<base64url, 32 bytes>", "expires_in": 300 }` |
| `/v1/attest` | `POST` | mTLS | Submit a quote bound to that nonce. Returns the Attestation Result |
| `/v1/heartbeat` | `POST` | mTLS | Liveness, and the next attestation interval: `60` when `ok`; a revoked enclave gets `200 {ok: false, next_attest_in_secs: 0}`. A heartbeat never promotes an enclave to `verified` |
| `/v1/policy-set` | `GET` | mTLS | *(Built and deployed, not yet called by a node.)* The tenant's signed policy set as the service verified it, for a confidential Kubernetes node's agent, which verifies it again under the tenant key its measured root pins before it hands the node's signed allowlist to the NRI plugin. `404` when the tenant signs nothing, `409 OCCAM_ERR_009` when the set does not verify, `503 OCCAM_ERR_012` on a database or OKMS outage; not audited (a read) |
| `/v1/events/revocations` | `GET` | mTLS | SSE stream of **its own enclave's** revocation, closed by the server once that frame is sent. See [The revocation streams](#the-revocation-streams) |
| `/v1/secrets/{name}/release` | `POST` | mTLS | Claim a secret against its own Attestation Result |
| `/v1/k8s/pod-secret-requests` | `POST` | mTLS | *(Built and deployed, not yet called.)* A confidential Kubernetes node's agent records a pod's secret volume **before** it claims anything: audited `secret.pod_release_requested` first, then `204`; `503 OCCAM_ERR_016` when the entry cannot be stored, and the agent then claims nothing. The body names the pod as the Kubernetes server declared it (namespace, name, UID, service account), the volume, the allowlist's secret volume, the stored names `<image id>-pod-<NAME>`, the allowlist's SHA-256 and the node's decision. Each secret is then claimed by `/v1/secrets/{name}/release`, unchanged |

```text
agent                                   api-gw / verifier-svc / policy-engine
  |  POST /v1/enroll/nonce               <-- {nonce, expires_in: 300}  (no credential)
  |  quote committing to enrolment_binding_v2(nonce, csr, encryption_pubkey)
  |  POST /v1/enroll  {quote, csr, encryption_pubkey, enrolment_nonce, ...}
  |  --> nonce checked (ours, not expired), quote verified against the v2 binding,
  |      nonce spent once, measurement on the tenant whitelist (gate 1, gate 2
  |      if required)
  |  <-- {enclave_id, tenant_id, certificate, ca_cert, cert_ttl}
  |
  |  every cycle, over mTLS with that certificate:
  |  POST /v1/nonce                      <-- {nonce, expires_in: 300}
  |  quote committing to attest_binding(nonce, enclave_id)
  |      || SHA256(encryption_pubkey)    (or 32 zero bytes without a key)
  |  POST /v1/attest {enclave_id, quote, tee_type, server_nonce, nonce?,
  |                   encryption_pubkey?}
  |  --> verify (AMD chain, signature, binding, TCB) -> nonce spent once
  |      -> policy (the signed set when the tenant has a key, else the bound one)
  |  <-- {success, attestation_id, tcb_status, jwt, ttl_secs, fail_code}
  |      jwt names enclave_encryption_key when the quote committed to it
  |  POST /v1/heartbeat {enclave_id, status}  <-- {ok, next_attest_in_secs}
```

Observed end to end on both CPU TEEs this service verifies. **SEV-SNP**
(EPYC 9135): enrolment with the server nonce, periodic
attestation, renewal and secret release, through both decision-plane guests.
**Intel TDX** (Xeon Gold 6542Y): a TD enrolled and attests every minute with Intel's verdict
`UpToDate`. A TDX whitelist value is the **TD measurement**,
`SHA-384("occam/tdx-td/v1\0" ‖ MRTD ‖ RTMR0 ‖ RTMR1 ‖ RTMR2)`: a TD whose
MRTD alone was registered was refused `403 OCCAM_ERR_007`, and enrolled once
its TD measurement was registered. See the [TEE support
matrix](tee-support-matrix.md).

### Enrolment

`POST /v1/enroll` takes the agent's **PKCS#10 certification request**. The
request's self-signature is verified before anything is issued - the proof of
possession. It is checked before the enrolment nonce is spent, at enrolment and renewal
(the `400` not yet observed against the service):
a CSR that is not PKCS#10 or whose self-signature fails is `400
OCCAM_ERR_001`, the message starting `CSR refused:`, nothing audited and no
node counted on the credential; an older service answers it `503
OCCAM_ERR_012` after the nonce is spent.

What goes in: `quote`, `node_id`, `tee_type`, `csr` (DER, PKCS#10),
`enrolment_nonce` (required - see below), and optionally
`enrolment_authorization` (the proof of an enrolment credential - see
[Enrolment credentials](#enrolment-credentials)),
`tenant_id`, `encryption_pubkey` (an uncompressed SEC1 P-256 point -
the key a released secret is wrapped to, covered by the enrolment binding so
it cannot be substituted; omit it to register none - an empty array is refused
`400 OCCAM_ERR_001` with the reason, not provoked
live; an older service accepted it and replaced a stored key with nothing),
`encryption_pubkey_xwing` (the agent's
X-Wing public key, 1216 bytes, beside the P-256 key; a release then wraps
with `secret_wrap` v2, never v1; refused `400` when empty, sent without
`encryption_pubkey`, or not an X-Wing key), `encryption_pubkey_mlkem1024p384` (the
agent's MLKEM1024-P384 public key, 1665 bytes; a release then wraps with
`secret_wrap` v3, never v2 or v1; refused `400` when empty, sent without
`encryption_pubkey`, or not such a key)
and `bootstrap_token`. A bootstrap token's signed
payload is `{"exp":<unix seconds>,"jti":"<1 to 128 bytes, unique per token>"}`:
an expired token, one without both fields, and a `jti` already spent are
refused, so each token enrols once.

**The enrolment nonce.** Before
building its quote, the agent calls `POST /v1/enroll/nonce` and binds the
answer into the quote's user data:
`SHA256("occam/enrolment/v2\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖
encryption_pubkey)`, then 32 zero bytes
(`occam_shared::enrolment_binding::enrolment_user_data_v2`); it sends the
nonce back as `enrolment_nonce`, a JSON array of 32 integers. With
`encryption_pubkey_xwing` the binding is **v3**:
`SHA256("occam/enrolment/v3\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖
u32_be(len p256) ‖ encryption_pubkey ‖ u32_be(len xwing) ‖
encryption_pubkey_xwing)`, then 32 zero bytes
(`enrolment_user_data_for`), and a credential's proof signs that binding. With
`encryption_pubkey_mlkem1024p384` the binding is **v4**:
`SHA256("occam/enrolment/v4\0" ‖ nonce ‖ u32_be(len csr) ‖ csr ‖
u32_be(len p256) ‖ encryption_pubkey ‖ u32_be(len xwing) ‖
encryption_pubkey_xwing (empty when not sent) ‖ u32_be(len mlkem) ‖
encryption_pubkey_mlkem1024p384)`, then 32 zero bytes. The service
checks the nonce **before** verifying the quote, and spends it once the quote
has verified, before anything is issued:

| Answer | Meaning | Fix |
|---|---|---|
| `400 OCCAM_ERR_014` "enrolment needs a server nonce (POST /v1/enroll/nonce): this agent predates it" | `enrolment_nonce` absent: the agent predates the nonce (observed live) | Upgrade the agent; there is no transition period |
| `400 OCCAM_ERR_014`, the message naming the reason | Not 32 bytes, not issued by this deployment (a forged one observed live), older than 300 s, or more than 30 s in the future | Ask for a new nonce |
| `403 OCCAM_ERR_002` "Enrolment nonce already spent: ask POST /v1/enroll/nonce for a new one" | A replayed enrolment, or the retry of one whose answer was lost | Ask for a new nonce |

**When the quote is refused.** enrollment-svc reads verifier-svc's answer by its
status and its code (an older service answered every one of these `400 OCCAM_ERR_001`):

| Answer | Meaning | Fix |
|---|---|---|
| `400 OCCAM_ERR_001` "Quote verification failed" | the report did not verify: bad chain or signature, binding mismatch, a report version outside 2 to 5, an `encryption_pubkey` that is empty or not a P-256 point; or the request names a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`), answered with a sentence that says so. A refusal of the platform's TCB is `OCCAM_ERR_008` and a verifier that cannot decide is `503`, not this code. A CSR that is not PKCS#10, or whose self-signature fails, is this code, with a message that starts `CSR refused:` and names the cause, answered before the enrolment nonce is spent, nothing audited and no node counted on the credential, at enrolment and renewal alike; an older service answers it `503 OCCAM_ERR_012` after the nonce is spent (the quote binds the CSR, so only a broken agent sends one) | Give the operator the `request_id` |
| `400 OCCAM_ERR_008`, a sentence that names the status and its cause ([below](#when-the-platforms-tcb-is-refused)) | The platform's TCB, not its quote: on Intel TDX, Intel's verdict for the platform (its PCK) or its TDX module is `OutOfDate` or another status the verifier never accepts, whatever the policy, or none could be had; on AMD SEV-SNP, the committed, launch or signing VCEK's TCB is below `OCCAM_SNP_MIN_TCB`, or the VCEK is revoked | What the sentence says: update the platform's firmware (BIOS, microcode, TDX module), or ask the operator when it names the service's side. The unit restarts the agent every 5 s and each attempt is refused the same way until the firmware changes; under `--claim-once` it exits 1 and the measured boot stops |
| `503 OCCAM_ERR_012` "Service temporarily unavailable" | verifier-svc unreachable, or unable to decide (collateral, PCK cache, KMS, an internal fault): the service's fault | None in the guest: the agent retries, and `--claim-once` exits 75 |
| `503 OCCAM_ERR_016` | verifier-svc could not store its audit entry | As above |

None of these spends the nonce, and none is audited (next section).

#### When the platform's TCB is refused

The verifier checks the platform's TCB before any policy: on Intel TDX it
accepts Intel's `UpToDate` and `SwHardeningNeeded` only, on AMD SEV-SNP a TCB
at or above the operator's floor (`OCCAM_SNP_MIN_TCB`) whose VCEK AMD has not
revoked. No policy loosens this, `permissive` included.

AMD numbers each processor generation's TCB on a scale of its own (a Siena
part's microcode 28 is not a Turin part's 71), so a region's floor names a
level **per generation**: the discovery document publishes it as
`snp_tcb_floor.by_generation` (in `eu-west-gra`: Turin `0,0,1,71`, Genoa and
Siena `0,0,30,0`, Milan `0,0,31,0`, the levels of AMD-SB-3059's fix where the
baseline names one). A platform is held to its own generation's level, read
from the report's CPUID: Milan (EPYC 7003), Genoa (EPYC 9004), Siena (EPYC
8004; Bergamo, EPYC 97x4, has the same CPUID model) and Turin (EPYC 9005). A
generation the floor does not name, and a processor this verifier does not
know (Venice, EPYC 9006, has no CPUID model, KDS product or AMD root pinned
here yet), is refused. A floor of one level (`bl,tee,snp,ucode`) still holds
every generation to it. The
`message` of the `400 OCCAM_ERR_008` says which case it is and what is behind,
and ends with:

> No policy can admit it: the verifier checks the platform's TCB before any policy, whatever its level, permissive included


| The sentence starts | What it means | What to do |
|---|---|---|
| "Intel's TCB status for this platform (FMSPC ...) is OutOfDate: platform level ..., TDX module major version ... SVN ... ..., Quoting Enclave ...; advisories INTEL-SA-..." | Intel graded the platform against a level it publishes. Each part carries Intel's own verdict, so the one that is not `UpToDate` is the part behind: the platform level (BIOS and microcode), the TDX module, or the Quoting Enclave. The advisories are the Intel security advisories the matched level is affected by | Update the host's BIOS, microcode and TDX module to the level Intel lists as `UpToDate`, then enrol again |
| "Intel's TCB status for this platform is Unknown: the platform is below every TCB level Intel publishes for its FMSPC" | Intel's TCB information for the platform was obtained and verified, and the platform matches none of its levels | Update the host's BIOS, microcode and TDX module |
| "Intel's TCB status for this platform could not be obtained (Unknown)" | The verifier could not fetch or verify Intel's collateral for this platform. The service's side, not the platform's | Ask the operator, with the time and the `request_id` |
| "Intel's TCB status for this platform is Revoked" | Intel revoked the platform's PCK certificate or the CA that issued it | Ask Intel's support for the platform |
| "The platform's TCB is OutOfDate: the TCB the platform's firmware committed to is below this region's floor for AMD Siena (EPYC 8004; ...) (platform bl=12 tee=0 snp=28 ucode=28 against the floor bl=0 tee=0 snp=30 ucode=0; behind: snp 28 < 30). Update the host's BIOS until ..." | SEV-SNP: the committed TCB, read against the floor of the platform's own generation; `behind` lists each component below it, with the minimum to reach. "the TCB the guest was launched under" and "the TCB of the VCEK that signed the report" are the two other levels held to it. A service of an earlier release, or a floor of one level, says "below the operator's floor" and names no generation | Update the host's BIOS until its SEV-SNP firmware (`snp`) and microcode (`ucode`) reach the floor, commit that TCB on the host (`SNP_COMMIT`: the older firmware can then no longer run SEV-SNP guests, the anti-rollback guarantee), then relaunch the guest, whose launch TCB is held to the floor too. Or ask the operator |
| "The platform's TCB is Unknown: This region admits SEV-SNP platforms of the generations Turin (EPYC 9005), ..., each held to a floor of its own; this platform is an AMD Milan (EPYC 7003), which it does not admit" | SEV-SNP: the region's floor names no level for this platform's generation, or the report names no generation this verifier knows (a version-2 report, or a newer processor, Venice among them, not yet supported) | Ask the operator: a generation is admitted by a release that names its floor (and, for a new processor, its CPUID model, AMD KDS product and AMD root) |
| "The platform's TCB is Revoked: AMD revoked the VCEK that signed the report" | SEV-SNP: AMD revoked the signing key | Update the host's SEV-SNP firmware |

An attestation refused for its TCB is recorded with the same sentence in its
`fail_reason`, behind `Verification failed (OCCAM_ERR_008): `, and its
`fail_code` is `platform_tcb_rejected`. A service of an earlier release
answered the enrolment with one fixed sentence that named every case at once,
and recorded the attestation as `Verification failed (OCCAM_ERR_008)` alone.

#### Which enrolment refusals are audited

An enrolment refused before this service knows its tenant writes no audit entry, by design: an entry is filed under a tenant, and nothing before the quote authenticates the request. That is a refused TEE type (`AMD_MI300X`, `NVIDIA_B300_CC`), an empty `encryption_pubkey`, an enrolment nonce absent, unusable or expired (`OCCAM_ERR_014`), the quote, the platform's TCB or a verifier fault (`OCCAM_ERR_001`, `OCCAM_ERR_008`, `503`), an `encryption_pubkey` that is not a P-256 point, a nonce already spent (`OCCAM_ERR_002`), a tenant named that does not exist (`OCCAM_ERR_003`), and the auto-provisioning refusals. `enrollment.rejected` records the refusals after it: `OCCAM_ERR_007` (the whitelist), `OCCAM_ERR_010` (a revoked node), `OCCAM_ERR_017` (a retired policy), `OCCAM_ERR_018` (the credential) and a credential of another tenant (`400 OCCAM_ERR_014`); when that entry cannot be stored the answer is `503 OCCAM_ERR_016`.

A quote that fails verification does not spend the nonce; a refusal after it
(a measurement not approved, a revoked node) does. Ask for a new nonce for
every attempt, renewal included. The older binding,
`SHA256(csr ‖ encryption_pubkey)` alone (v1), is refused. The nonce
binds the enrolment to *now*; it does not bind it to a node or tenant - the
quote does that - and it does not keep the operator out, who holds the key the
nonces are tagged with and already runs the CA.

### Enrolment credentials

*The refusal without a credential observed on the live service - exit 79, not restarted, audited, no certificate issued.* An enrolment is admitted into a
tenant by a credential the tenant issued, not by the tenant the agent names.
On an older service a measurement anyone could reproduce enrolled into every tenant
whose whitelist held it, and a copy naming a known node's hostname was
re-issued that enclave's certificate and replaced its encryption key.

- **The key is the tenant's.** `occam-credential issue` draws a
  P-256 key on the tenant's machine and registers its public half
  (`POST /api/v1/enrolment-credentials`). The guest receives one line,
  `occam-ec1.<id>.<base64url scalar>`, outside its measurement, at
  `OCCAM_ENROLMENT_CREDENTIAL_FILE` (default `/etc/occam/enrolment.credential`;
  `0600` for the agent's user, or `root:<its group>` `0640`).
- **The proof.** The agent sends `enrolment_authorization: {credential_id,
  signature}`, a DER ECDSA signature over `"occam/enrolment-auth/v1\0" ‖
  credential_id ‖ enrolment_binding_v2(nonce, csr, encryption_pubkey)` - the 32
  bytes its quote commits to (`occam_shared::enrolment_credential`; the SDK's
  `occam.enrolment_credential` is the independent customer half). It cannot be
  moved onto another quote, CSR, key or nonce.
- **Judged after the quote**: known, unrevoked, unexpired, the tenant's
  signature when the tenant signs, the possession; then the whitelist, then the
  credential's measurements, then its `max_nodes` - distinct node ids, a reboot
  of the same node not counted twice. `X-Tenant-Id` or a body `tenant_id`
  naming another tenant is `400 OCCAM_ERR_014`.
- **Renewal** is `POST /v1/enroll/renew`, authenticated by the certificate,
  with no credential.

| Answer | Meaning | Fix |
|---|---|---|
| `403 OCCAM_ERR_018` "Enrolment not authorised: present a valid enrolment credential this tenant issued (OCCAM_ENROLMENT_CREDENTIAL_FILE)" | No credential to a tenant that requires one, or one unknown, revoked, expired, unsigned by a tenant that signs, outside its measurements, exhausted, or proved over another binding. One message whatever the cause. To read it, read the cause in your tenant's own audit: `client.list_audit(action="enrollment.rejected")` (or `GET /api/v1/audit?action=enrollment.rejected`); each entry's `details` is base64url text without padding, which decodes to `enrolment_credential: <cause> credential=<id>`, the cause one of `credential_required`, `credential_unknown`, `revoked`, `expired`, `signature`, `possession`, `scope`, `max_nodes`, `tenant_mismatch`. `occam-credential list` gives each credential's `status` (`active`, `exhausted`, `expired`, `revoked`) and `nodes_admitted`. A credential id the service does not know is filed under the system tenant, so you see no entry for it: ask the operator | Issue a valid credential and put it in the guest's file. The agent exits **79** and is not restarted |
| `400 OCCAM_ERR_014` "The request names another tenant than its enrolment credential" | `X-Tenant-Id` (or the body's `tenant_id`) names another tenant | Fix the agent's `OCCAM_TENANT_ID`, or drop it |

During the transition an enrolment without a credential into a tenant that
does not require one is admitted as before and audited
`enrollment.legacy_tenant_asserted`; its certificate is recorded
`issued_via = legacy`, which the hardening report counts.

What comes back:

| Field | Notes |
|---|---|
| `enclave_id` | Minted here. It is in the certificate's subject, so it exists before the identity is signed |
| `tenant_id` | The tenant it was enrolled under |
| `certificate` | DER, issued by the tenant CA |
| `ca_cert` | PEM bundle: **the tenant CA, then the regional root that signed it**, in that order |
| `cert_ttl` | Seconds: `notAfter − notBefore` of the certificate returned. The governing policy's `cert_ttl_secs`, raised to 3600 if below (`occam_shared::cert_lifetime::effective_ttl_secs`): for a tenant that signs its policies, the signed policy the measurement selects, at a first enrolment too; otherwise the policy attached to the enclave, which a first enrolment does not have yet. `CERT_TTL_SECS` (14400 by default) when no policy governs it |

**Every byte field - `quote`, `csr`, `encryption_pubkey`, `enrolment_nonce`,
`enrolment_authorization.signature`, `certificate`, `ca_cert` - is a JSON
array of integers**, which is what serde writes for a `Vec<u8>`; `ca_cert` holds the bytes of the PEM text. **The tenant is the
credential's** when one is presented. Without one,
`enrollment-svc` took it from the `X-Tenant-Id` header, which the agent
sends and `api-gw` relayed unchanged (`rest/enrollment_proxy.rs`), until the
cutover of 2026-12-01T00:00Z; since then the header is neither relayed nor
read, and an enrolment without a credential is refused `400 OCCAM_ERR_001`
(`Quote verification failed`, auto-provisioning being off) before its quote
is verified; **the body's `tenant_id` chooses nothing** (naming
another tenant than the credential's, as the header can, is the `400`
above). Naming a tenant admits nothing by itself: that tenant's whitelist
must still hold the quote's measurement, and a tenant that requires a
credential refuses an enrolment without one (`403 OCCAM_ERR_018`). With
neither, a tenant is auto-provisioned only where the operator opted in
(`OCCAM_ALLOW_AUTO_PROVISION=true`, which the deployment never sets) and the
body carries a valid `bootstrap_token`; otherwise the enrolment is refused
(`400 OCCAM_ERR_001`). The proxy caps the
body at **64 KiB** and answers a larger one with a plain-text `413`;
`enrollment-svc`'s own refusals are the JSON error body (`400` malformed quote
or CSR, `400` an absent or unusable enrolment nonce, `403` measurement not
approved, `403 OCCAM_ERR_002` an enrolment nonce already spent, `403 OCCAM_ERR_010` a revoked enclave
or a revoked node id - on which the agent exits 79, not restarted - `409` already enrolled, `503` KMS or
audit - `OCCAM_ERR_016`: the enrolment's audit entry could not be stored, and
nothing was issued).

**A renewal revokes the certificate it supersedes**: after the new
certificate is recorded, that enclave's unrevoked certificates issued no later
than it are revoked, with `revoke_reason = superseded` and
`revoked_by = enrollment-svc:superseded-at-renewal`; `superseded` is the
renewal's reason and no caller's (a request giving it is refused `400`).
Observed on the live service: nodes renewed in place, one new certificate row
each, the previous one revoked `superseded`.
A failure to revoke does not fail the renewal; it is logged and recorded in
the audit entry. A renewal is audited `cert.renewed` (near expiry, or a stale
enclave); a re-issue to a known node far from expiry - a reboot, a restarted
agent - is `cert.reissued`.

A Relying Party pins the **regional root**, not the tenant CA. Onboarding a
tenant adds no anchor for anybody to pin. During a root rotation's overlap
two roots are trusted: `GET /pki/root` lists them, and `ca_cert` ends with
the root that signed the tenant CA.

### Attestation

`POST /v1/attest`:

```json
{
  "enclave_id":   "…", "quote": [ … ], "tee_type": "SEV_SNP",
  "server_nonce": "from POST /v1/nonce - required",
  "user_data":    [ … ],
  "nonce":        "supplied by your relying party, echoed into the result",
  "binding_version": "optional - 2 when the quote commits to nonce too (binding v2)",
  "encryption_pubkey": "optional - the enrolment encryption key, SEC1, base64url",
  "co_attestation":    "optional - GPU evidence, see below (composite TEE types only)"
}
```

`server_nonce` is **required**, and the quote must commit to
`SHA256(server_nonce ‖ enclave_id)` - the base64url text of the nonce, not its
decoded bytes - through `occam_shared::attest_binding`, the one function the
agent builds with and the service verifies with. With `binding_version: 2`
the first half commits to `nonce` too,
`SHA256("occam/attest-binding/v2\0" ‖ u32_be(len) ‖ server_nonce ‖ enclave_id ‖
u32_be(len) ‖ nonce)`, and the result says `eat_nonce_bound: true`; v2
without `nonce`, any other version, and (under `OCCAM_UNBOUND_RP_NONCE=refuse`)
a `nonce` without v2 are `400 OCCAM_ERR_014`, before the server nonce is spent. The nonce is spent by a
single `UPDATE` whose `WHERE` holds every condition, so it is accepted exactly
once across replicas; an unknown, expired, spent or foreign nonce is the same
`403`. `user_data` is recorded and never trusted: the service computes the
expected block itself.

**`tee_type` must be the TEE the enclave enrolled as**: another is a
`400 ValidationFailed`, `tee_type is not the TEE type this enclave enrolled
as`, before anything is verified, and the quote is verified as
`enclaves.tee_type`. A GPU-only type (`NVIDIA_B300_CC`; on an older service also `NVIDIA_H100_CC`,
`NVIDIA_H200_CC`, `NVIDIA_B100_CC` and `NVIDIA_B200_CC`, no TEE types now) is
refused by verifier-svc, because a GPU report alone binds no nonce of this
service; that refusal is met at `/v1/enroll`, as the `400 OCCAM_ERR_001` of
any quote that does not verify, with a message naming the way out - a
co-attestation (`SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU`). No
enclave can therefore be enrolled as a GPU-only type, and on `/v1/attest` a
GPU-only `tee_type` is the same `400 ValidationFailed` as any `tee_type`
other than the enclave's.

**`co_attestation`, the evidence of the enclave's GPUs**. Optional, absent for a CPU
agent:

```json
"co_attestation": { "gpu_evidence": [
  { "index": 0, "report": "<base64url>", "cert_chain": "<base64url>",
    "nonce": "<64 lowercase hex>", "arch": "BLACKWELL" } ] }
```

`report` is the GPU's attestation report and `cert_chain` its certificate
chain (PEM), both in base64url without padding - the only bytes of this API
not written as arrays of integers. `arch` is `BLACKWELL` only: an HGX B300
holds Blackwell GPUs only; any other value is refused. `nonce` is the GPU
nonce the GPUs were asked to sign, `SHA256("occam/gpu-nonce/v1\0" ‖
server_nonce ‖ enclave_id)` in hex; the service derives its own and compares.
These rules are checked **before the server nonce is spent**, in this order,
the first broken being a `400 ValidationFailed` that names the rule, the
evidence's position and the bound: the enclave's type is
`SEV_SNP_WITH_NVIDIA_GPU` or `TDX_WITH_NVIDIA_GPU`; `encryption_pubkey` is
present; 1 to 16 evidences; indices strictly ascending; `arch` `BLACKWELL`;
the nonce; a report of 1 to 12 288 bytes (16 384 characters) and a chain of
1 to 9 216 bytes (12 288 characters), canonical base64url. An unknown key or
an index above 255 is a plain-text `422`. With evidence, the quote must
commit to `SHA256(server_nonce ‖ enclave_id) ‖ SHA256("occam/attest-gpu/v1\0"
‖ encryption_pubkey ‖ evidence_digest)`, the digest over the decoded reports
and chains in the order sent (`occam_shared::gpu_binding`). The set is verified by NVIDIA's NRAS once the
CPU quote verifies (observed on the live service: eight B300 under Intel TDX),
and the result carries one `gpu_claims` object per GPU under EAT profile v3; a
composite attestation without evidence is a CPU-only result (the composite
`tee_type`, `gpu_claims` null, EAT profile v2; an older service recorded it
`fail` with `fail_code` `gpu_evidence_missing`); a refusal of NRAS's answer is
`nras_answer_unverified` (NRAS's `400`, `413` or `422` among them), a
GPU's one of the four `gpu_*` codes; NRAS unavailable (unreachable, past
verifier-svc's bounds of 5 s and 2 s for its keys, a `408`, `429` or `5xx`,
a `401` to `407` or `415` denying the service's request, another `4xx`) is a
`503 OCCAM_ERR_012` with `Retry-After`, nothing recorded.
The body limit stays 2 MiB.

The response body is `{success, attestation_id, tcb_status, jwt, ttl_secs,
fail_code}`; it carries no failure sentence. The reason of a failed
attestation is on its record, `fail_reason` of `GET /attestations/{id}`;
`fail_code` is that refusal's stable code, `null` on a pass; an older service answers the first five
fields. See [Statuses - Refusal codes](statuses.md#refusal-codes).

**`encryption_pubkey`** is optional: the enclave's encryption public key - the
uncompressed SEC1 P-256 point it generated at enrolment, base64url. When it is
sent, the quote's 64-byte user data must be
`SHA256(server_nonce ‖ enclave_id) ‖ SHA256(encryption_pubkey)`
(`attest_binding::attest_user_data_with_key`) instead of the binding followed
by 32 zero bytes, and the Attestation Result names the key in its
`enclave_encryption_key` claim. A value that does not decode, is not 65 bytes
starting `0x04`, or is not on P-256 is a `400 ValidationFailed` - never a
silent fallback to the unkeyed binding - and so is a valid key other than the
one the enclave registered at enrolment (`enclaves.encryption_pubkey`, which
the enrolment quote committed to). The agent sends its key on both of its
attestation paths - the periodic one and the one before a secret claim - so
that a share releaser can wrap to it. Observed on the live service: results
carrying the claim were issued, and the share releaser wrapped to it.

Send a `nonce` as well whenever a relying party gave you one. It is the
relying party's freshness, echoed into the result's `nonce` and `eat_nonce`
claims. Without it the result is replayable to that party until it expires.
Its form is **11 to 86 characters of base64url without padding, the
canonical encoding of 8 to 64 bytes** (RFC 9711 section 4.1): never 4n+1
characters, and the bits the last character carries past the last byte all
zero. Any other is a `400 OCCAM_ERR_014`
before the server nonce is spent, its message naming the rule broken and the
bound (`occam_shared::relying_party_nonce`, the check the agent applies too,
before it asks for a server nonce: observed refusing a 3-byte nonce `422` on
its workload socket). The service's own `400` cannot be provoked from
outside: only an enrolled agent calls this route, and it sends only nonces
of that form.

```json
{ "success": true, "attestation_id": "…", "tcb_status": "NotPublished",
  "jwt": "eyJ…", "ttl_secs": 3600, "fail_code": null }
```

**`ttl_secs`** - the result's `exp − iat` - is the deciding policy's
`attestation_ttl_secs` (the signed policy for a tenant with a policy key,
otherwise the enclave's bound policy), 60 to 86400 - the policy API refuses
any other value, and an older row outside it is clamped into that range
(`result_ttl_secs` in `rest/attest.rs`). For a tenant with a policy key the
value is the one the tenant signed, read from the verified policy and never
from the stored row again (written, not yet built or
deployed). 3600 is the fallback when the deciding policy's row cannot be
read. An enclave no policy decides is
refused, so no result is issued without one.

`jwt` is always present in the body, and `null` when no result was issued - a
failed verification, a refused policy, or a signing failure. **`success:
false` and `jwt: null` are not the same information**: the first says the
attestation did not pass, the second that no signed statement exists about it
either way.

A policy verdict of `fail` fails the attestation, and so does a policy
engine's answer that cannot be read (a `500`, an answer not understood): an
attestation whose policy was not applied has not been checked against
anything you asked for. **A policy engine that cannot decide** - unreachable,
or answering `503` because the policy could not be read - issues no result
either, but is answered `503 OCCAM_ERR_012` with `Retry-After: 10`: nothing is recorded, the enclave's status does not
move, and nothing is on the audit file for the attempt; the server
nonce is spent, and the agent retries at its next cycle.

### TCB status

| `tcb_status` | Meaning | `standard` | `strict` |
|---|---|---|---|
| `NotPublished` | The manufacturer publishes no status. **Every SEV-SNP attestation**: AMD has no equivalent of Intel's `/tcb?fmspc=`, and issuing a VCEK is not an assertion that a TCB is current | accepted | refused |
| `Unknown` | A status exists and was not obtained - a fault, fails closed | refused | refused |
| `UpToDate` | Intel's signed verdict, TCB info (Intel's standard feed) matched to the PCK certificate; not a statement that the platform meets every advisory Intel has published (the early feed can be ahead) | accepted | accepted |
| `SwHardeningNeeded` | Intel's signed verdict | accepted | refused |
| the rest | `ConfigurationNeeded`, `ConfigurationAndSwHardeningNeeded`, `OutOfDate`, `Revoked` | refused | refused |

Only `permissive` accepts `Unknown` (`TcbPolicy::accepts` in
`occam_shared::types`). What constrains an SNP platform instead is `reported
≤ current` and the operator floor `OCCAM_SNP_MIN_TCB` against the committed
TCB, measured refusing on real hardware. The Intel rows are Intel's verdict:
`UpToDate` observed on a live TDX attestation through this service. There
is no operator floor over Intel's verdict; a Relying Party that wants one
applies it to `cpu_claims.intel_tcb` (the level's `tcb_date` and
`advisory_ids`), observed on a live TDX result. The Intel PCS subscription
key is optional; no endpoint the verifier reads needs one (measured). The
full table is in [Statuses](statuses.md#tcb-status).

### Signed policy sets

A policy row and the binding `enclaves.policy_id` live in PostgreSQL, which
the operator can write. A tenant can take that decision out of the operator's
hands:

```text
tenant (its own machine)                       oCCAM
  sign-whitelist.py sign-policies
    signs ALL its policies at one epoch        GET /api/v1/policies/signature
    domain "occam/policy-set/ecdsa-p256/v2\0"    -> signer, set_epoch, each digest,
    policies sorted by name, length-prefixed     signature_matches_current_set
    same P-256 key as gate 2                   POST /api/v1/policies/signature
  ------------------------------------------>    {epoch, signature}
                                                 verified over the rows it holds
  at attestation, for a tenant with a key:
    the whole measurement selects the ONE signed policy whose MRENCLAVE whitelist lists it
    no signed policy lists it           -> refused, recorded with fail_reason
    signature no longer verifies        -> every attestation of the tenant refused
    enclaves.policy_id                  -> not consulted
  the result carries
    "policy": {id, name, digest, set_epoch, signer}
  the enclave record carries
    evaluated_policy_id, evaluated_policy_name
```

`digest` is `SHA-256("occam/policy/sha256/v2\0" ‖ policy)`, measurements
length-prefixed, the value `sign-policies` printed. A signature under the
older `v1` domains is refused. `signer` is the RFC 7638 thumbprint of the tenant
key. **A Relying Party pins both, and a minimum `set_epoch`**: the service
cannot detect a rollback the database superuser makes or a key registered in
the tenant's place, and the claim is what makes either visible. The highest epoch put in
force is recorded in `policy_set_epoch_floor`, append-only for the
application's database role by its grants, and every load and release
refuses an epoch below it after a restart too (observed on the live service) -
a floor the database superuser can still lower, so the pin stays. Every
service pins its search path at connection, so the application's role, which
owns the database, cannot hide the floor behind a table of its own. A tenant with no registered
key keeps the older rule and its results carry no `policy` claim (omitted, not
`null`).

**The switch is the key**, registered with `PUT /whitelist/key`: from that
moment only a signed set decides, and every attestation of the tenant is
refused until a signature is in force. The SDK's
`occam.enable_signed_policies` does the steps in the order that refuses
nothing (as the operator's tool does for one policy): sign, compare the digests with
`GET /policies/signature`, then register the key and submit the signature
back to back, then require `signature_matches_current_set`.

**Observed** on the live service: a pass carrying the
claim; `tcb_policy` altered in SQL → refused and recorded with `fail_reason`;
restored → pass.

## Attestation Results

The result is an ES256 JWT. The discovery document's `result_signer` says
which key signed it - `okms`, which this control plane's operator can use, or
`tee`, a key generated inside a measured SEV-SNP guest - and a `tee` claim is
proved by `/.well-known/signer-evidence`, not by the field.

```text
Relying Party
  1. GET /.well-known/attestation-service   -> issuer, audience, jwks_uri, result_signer
  2. result_signer = tee ?
       GET /.well-known/signer-evidence?kid=<the result's header kid>
                                            -> SNP report + JWK + VCEK + ASK/ARK
       verify: AMD chain, report signature, no DEBUG / MIGRATE_MA,
               MEASUREMENT in YOUR list of builds, REPORT_DATA binding, kid
       -> accept that result under THAT key only
     result_signer = okms ?
       GET /.well-known/jwks.json           -> a key the operator can use
  3. verify the JWS (ES256), iss, aud = audience, exp, nonce
  4. optional: GET /.well-known/revocations/{jti}
  5. tenant signs its policies ? check policy.signer, policy.digest, policy.set_epoch
```

The Python SDK does steps 2 and 3 without a credential -
`occam.signer_evidence.verify_signer_evidence` (with `expected_kid=`) and
`occam.verify`; see the [SDK kit](../../sdk-python/README.md).

Claims are documented field by field in [Attestation Result
claims](attestation-result-claims.md), and the verification rules in [the EAT
profile](eat-profile.md). These decide whether you should trust one:

| Claim | Why you check it |
|---|---|
| `aud` | An array. A result with an empty audience is valid against every verifier. Refuse a token that does not name you. Take the value from the discovery document's `audience`, not from the control plane's URL |
| `nonce` / `eat_nonce` | Binds the result to *your* request. Without it, valid until `exp` and replayable throughout |
| `jti` | What you query to learn it was revoked |
| `policy_result` | `pass` - a result is issued only for an attestation that passed, so `fail` never reaches a token, and an enclave no policy decides is refused. Refuse any other value |
| `nbf` | Equal to `iat`; required by the EAT profile |
| `policy` | `{id, name, digest, set_epoch, signer}` when the tenant signs its policies, absent otherwise (skipped, not `null`). See [Signed policy sets](#signed-policy-sets) |
| `enclave_encryption_key` | The key the attestation quote committed to, when the agent sent one; absent otherwise. It is the key the enclave registered at enrolment: another is refused at `/v1/attest`. **Anything you release to the enclave, wrap to this key.** See [the claim](attestation-result-claims.md#the-enclave_encryption_key-claim) |
| `cpu_claims` | `{tee, tcb_status, measurement, …}` - the measurement is here and nowhere else. `snp_tcb` (the four SEV-SNP TCB levels, each `{bl, tee, snp, ucode}` and `fmc` on Turin only; and `signing`, the level of the VCEK that signed, observed on a real SEV-SNP result, absent from an older service's result) on SEV-SNP only. On TDX, `intel_tcb` (what Intel's verdict rests on: FMSPC, PCE and SGX TCB SVNs, `tee_tcb_svn`, the TCB info document, the level matched with Intel's `status`, `tcb_date` and `advisory_ids`, the TDX module level, `qe_status`) and `tdx` (`{mrtd, rtmr0, rtmr1, rtmr2, rtmr3}`, the registers whose digest `measurement` is; RTMR3 covered by nothing), both observed on live TDX results. See [Attestation result claims](attestation-result-claims.md) |

The token also carries `eat_profile`, `ueid` and `eat_nonce` from
[RFC 9711](https://www.rfc-editor.org/rfc/rfc9711.html). The profile URI is
served by this API at `/eat/profile/v2`, where `cpu_claims.measurement` is
the whole digest (96 hex on SEV-SNP and TDX); `/eat/profile/v1`, whose
measurement was the first 64 hex, stays served as superseded. The results are
described as *aligned with* EAT; see [EAT profile](eat-profile.md) for what
the profile does not assert.

## Hardening report

`GET /api/v1/tenants/{id}/hardening` says in one call whether the five
properties that make this service opposable to its own operator are in force
for a tenant (`rest/hardening.rs`; observed on the live service;
SDK `hardening_report`):

```json
{ "tenant_id": "…", "hardened": false,
  "missing": ["signed_whitelist", "signed_policy_set", "result_signer"],
  "signed_whitelist":  { "key_registered": false, "required": false,
                         "signature_matches_current_set": false, "on": false },
  "signed_policy_set": { "state": "no_key", "epoch": null, "on": false },
  "split_secrets":     { "whole": 0, "shares": 0,
                         "policies_not_requiring_split": 0, "on": true },
  "result_signer":     { "mode": "okms", "on": false },
  "enrolment_credentials": { "required": true, "legacy_certificates_7d": 0,
                             "expiring_in_use": 0,
                             "not_signed_under_current_key": 0, "on": true },
  "transparency": { "secrets_readable_by_operator": 0,
                    "decision_plane_bundle": { "measurements": ["3c3c…"],
                                               "recorded": true, "urls": ["https://…/3c3c…/"] },
                    "not_checked": ["release_statement: …"],
                    "on": true, "missing": [] } }
```

| Section | `on` when |
|---|---|
| `signed_whitelist` | a key is registered, gate 2 is required, and the signature on record verifies over the whitelist as it is now, at an epoch not below the tenant's recorded floor |
| `signed_policy_set` | `state` is `verified`, read through `occam_shared::policy_set_store::load_verified` - the loader policy-engine applies. The other states are `no_key`, `not_signed`, `invalid` and `unreadable` |
| `split_secrets` | no secret is stored whole and no policy in force has `require_split_secret = false` (a retired policy stores and releases nothing, and is not counted) |
| `result_signer` | `mode` is `tee` - a property of the deployment, not of the tenant |
| `enrolment_credentials` | an enrolment needs the tenant's credential (its setting, or the cutover of 2026-12-01), no certificate was issued without one (`issued_via = legacy`) in seven days, and no live credential waits to be re-signed under the tenant's current key (`not_signed_under_current_key`, 0 for a tenant that does not sign; `PUT /enrolment-credentials/{id}/signature`). `expiring_in_use` counts credentials used in seven days that expire within fourteen - issue their successors; it does not turn the section off |

`hardened` is true only when all five are; `missing` names the others, in that
order. `transparency` is
**not counted in either**: what the tenant
can check without trusting the operator - `secrets_readable_by_operator` (its
secrets stored whole, which the operator can open), `decision_plane_bundle`
(`recorded` when every decision-plane measurement in service has a launch
bundle recorded, `GET /.well-known/decision-plane-bundle`), `not_checked` (a
signed release statement: the service records none, so it cannot say), with
its own `on` and `missing`. Your own tenant, or any with `is_admin` (`403 OCCAM_ERR_004`
otherwise); `404` for no such tenant; `503 OCCAM_ERR_012` when a database read
fails. A policy set that cannot be decrypted is **not** a `503`: it is `200`
with `state: "unreadable"`, which is what policy-engine meets and refuses on.

**This is not evidence against the operator.** It is the service's reading of
its own database, and an operator who can widen a whitelist can answer `true`
here. A Relying Party verifies the signed whitelist with the tenant's key, the
policy digest in the result, and `/.well-known/signer-evidence`. The route is
for the tenant who believes it is protected and is not.

## Revocation

`POST /api/v1/enclaves/{id}/revoke`, body `{"reason": "<RevocationReason>"}`,
does three things, and only the first is visible in the enclave's status:

1. the enclave becomes `revoked`, terminally;
2. every **unexpired** Attestation Result it holds is written to the revocation
   list;
3. a revocation event goes out on both SSE streams.

It answers `200 {"revoked": true, "audited": true}`: the audit entry is
written **before** the revocation, and when it cannot be stored nothing is
revoked (`503 OCCAM_ERR_016`), so `audited` is always `true`.
A reason `superseded` is refused (`400`): it is the renewal's. The audit entry
`enclave.revoked` names the caller and carries `reason=… results_blacklisted=…`,
and the database trigger records `revoked_by` as `db:<session_user>`.
`DELETE /pki/certs/{certId}` goes through the same function. Observed live:
a revocation answering `audited: true`, the enclave's newest result then
published `revoked`, and the event received by the agent and on the tenant's
stream. SDK: `revoke_enclave`.

**A revocation is sticky to the node.** Every revocation
path records the enclave's node id - TEE type, measurement, signer and
hostname - in
`node_revocations` (a trigger), and an enrolment under it is refused
`403 OCCAM_ERR_010` until an administrator calls
`POST /api/v1/enclaves/{id}/reinstate` (`is_admin` only, audited
`enclave.node_reinstated`; `404` when no revocation of that enclave is on
record, `409` when its node is already reinstated). The enclave stays
`revoked`, with its certificates and results; the node then enrols as a new
enclave once its agent is restarted: the agent exits 79 on `OCCAM_ERR_010`, which its unit does not restart. The
node id
is as strong as its parts: the hostname is the agent's own claim, measured
only where the image fixes it (the disk-bound node).

Expired results are not listed: a conforming verifier already refuses them.

`GET /.well-known/revocations/{jti}` - **public, no authentication, CORS `*`** -
answers whether one result is revoked. There are two answers:

```json
{ "jti": "…", "status": "revoked", "revoked": true,
  "revoked_at": "2026-09-07T09:14:02Z", "reason": "tcb_out_of_date",
  "result_expires_at": "2026-09-07T09:44:02Z" }
```

```json
{ "jti": "…", "status": "not_listed", "revoked": false }
```

**`not_listed` is not an endorsement.** The list holds only the
still-unexpired results of enclaves that were revoked, so absence from it
means *this control plane has not revoked that `jti`* and nothing more. It is
also the answer for a `jti` that was never issued, one whose enclave was
revoked after the result had already expired, and one issued by a different
deployment. Verify the signature, `iss`, `aud` and `exp` yourself.

`revoked` is the same fact as a boolean, derived from `status` in one place in
the handler.

**What it will not tell you.** One `jti` per request; no collection form and
no filter - the tenant-scoped list is `GET /api/v1/revocations`, behind
authentication. A `jti` you guessed answers `not_listed` byte for byte
identically to one that exists and is valid, which is why this path answers
`200` rather than `404` for a `jti` it has never seen.

`reason` is published and the tenant is not. The five values describe *your*
token: `tcb_out_of_date` says expect a re-attested replacement,
`admin_revoked` says do not.

**Expired entries are still served.** `revocation_list` carries no expiry of
its own; the result's `exp` comes back as `result_expires_at` while the
attestation record survives. The growth is bounded at the other end: a revoke
blacklists only results that are unexpired at that moment.

Caching follows the same asymmetry. A `revoked` answer is monotone and is
served `Cache-Control: public, max-age=300`; a `not_listed` answer is
`no-store`, because caching a negative re-opens the window this endpoint
exists to close.

**A revocation list that cannot be read answers `503`, never `not_listed`.**
Treat `503` as "unknown", not as "not revoked".

Checking is offered, not imposed. Until you call it, the result's lifetime -
`exp − iat`, the deciding policy's `attestation_ttl_secs`, 60 to 86400 s -
*is* your revocation window. Size the policy as if it were the
only control, because for a relying party that does not poll, it is.

### The revocation streams

One handler serves `GET /api/v1/revocations/stream` (bearer token) and
`GET /v1/events/revocations` (the agent's client certificate). Observed
delivering through the ingress: a `revocation` event on the bearer stream
opened with the tenant's OAuth client, and at a live agent, which logged
`REVOCATION RECEIVED - clearing identity and shutting down` 1.5 s after its
enclave was revoked:

```text
: connected
retry:5000

event: revocation
id: 1757000000000000
data: {"enclave_id":"11111111-2222-4333-8444-555555555555","reason":"tcb_revoked","revoked_at":"2025-09-04T15:33:20Z"}

```

- **Every frame** is `event: revocation`, an `id` - `revoked_at` in Unix
  microseconds - and one `data:` line with exactly `enclave_id`, `reason` and
  `revoked_at` (`RevocationStreamFrame` in `openapi.json`). There is no `jti`.
  The format is written once, `occam_shared::revocation_stream`, with one
  fixture the server, agent and dashboard tests all read.
  A `: keep-alive` comment follows every 15 s of silence.
- **Scope.** A bearer-token subscriber sees its own tenant's revocations,
  an administrator included: an administrator token without a `tenant_id`
  claim is the **system** tenant's, and does not hear another tenant's
  revocations. The cross-tenant view is
  `GET /api/v1/revocations?tenant_id=`; to listen to one tenant, open the
  stream with that tenant's OAuth client (observed this way). An agent sees **only its own
  enclave's** revocation, and the server closes the stream after sending it.
  That includes (observed on the live service, the frame 9 s after the rotation) the revocation of its
  enclave's certificates by a CA compromise rotation (`POST /pki/rotate`,
  `compromise`): a frame in the same format, its enclave and
  `admin_revoked`, after which the agent enrols again with its enrolment
  credential. A tenant's stream carries none for a compromise, which
  revokes certificates and leaves every enclave enrolled.
- **Two sources.** The in-process broadcast (revocations through this
  replica) and `revocation_list`, re-read every 10 s - so a revocation through
  another replica arrives within 10 s.
- **Resume.** Send `Last-Event-ID` with the last `id` seen: the stream replays
  what came after it, with 10 s of overlap, at most one hour back. Delivery is
  **at least once** - key on `enclave_id`. A subscriber that does not read a
  frame for 30 s is disconnected and resumes the same way.
- **Headers.** `Content-Type: text/event-stream`, `Cache-Control: no-cache`,
  `X-Accel-Buffering: no`.
- **A browser cannot use `EventSource`** on the tenant stream: it cannot send
  `Authorization`, and every attempt is a `401`. The dashboard reads it with
  `fetch`.

## Revoking a certificate

Revoking an *enclave* is the big hammer: the node is no longer trusted and
nothing it holds should work again. Revoking **one certificate** is the
smaller case - a superseded certificate, a leaked key - and leaves the enclave
enrolled.

`agent_certificates` records every leaf as it is issued - serial, enclave,
tenant, subject, validity - on both issue paths, first enrolment and re-issue.
A certificate that cannot be recorded is not handed out: a certificate nothing
can revoke is also a certificate nothing will admit.

```bash
curl -X POST "$OCCAM/api/v1/pki/certificates/$SERIAL/revoke" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"reason": "admin_revoked"}'
```

```json
{ "revoked": true, "serial": "7F112233445566778899AABBCCDDEEFF00112233",
  "enclave_id": "3f2a9c14-7b58-4e21-9f0d-6c8b1a2d4e59" }
```

`reason` takes the same five values as an enclave revocation - `admin_revoked`,
`tcb_out_of_date`, `tcb_revoked`, `stale_heartbeat`, `policy_violation` - and
nothing else.

The enclave stays enrolled and its current certificate keeps working. The
named certificate stops being admitted on the mTLS path within ten seconds,
the admission cache's TTL. SDK: `revoke_certificate`. (This route has not been
exercised against a live agent; see [Not yet available](#not-yet-available).)

Revoking an already-revoked certificate answers `404`, not `200`: the instant
and reason of the *first* revocation are the record, and a retry must not
overwrite them. `404` is also the answer for a serial that does not exist and
for one belonging to another tenant.

### Where a serial comes from, and how to spell it

Use the form `openssl x509 -noout -serial` prints:

```bash
openssl x509 -in /etc/occam/agent.crt -noout -serial
# serial=7F112233445566778899AABBCCDDEEFF00112233
```

`GET /pki/certs` lists each certificate's `serial_number` in that form.

Lower case, a leading `0x`, `:` separators and zero padding are all accepted
and normalised. A serial is stored as the DER INTEGER's content octets, and DER
drops a leading zero octet - about **one certificate in 128** has 19 octets,
not 20 - so a padded and an unpadded spelling ask the same question.

Rejected with `400`: a non-hex character, an odd number of digits, zero, and
anything longer than 20 octets.

### What it deliberately does not do

It writes **no** `revocation_list` row, sends **no** SSE event and moves **no**
revocation metric: all three say "an enclave was revoked", which did not
happen.

It **does** write an audit entry, `cert.revoked` - distinct from
`enclave.revoked` (`AuditAction::CertRevoked`, `rest/pki.rs`), first: without
it nothing is revoked (`503 OCCAM_ERR_016`). The actor,
instant and reason are also on the `agent_certificates` row. A reason
`superseded` is refused (`400`): only a renewal writes it.

**Retention**: an `agent_certificates` row 90 days past
its certificate's expiry - or past the revocation of an already expired
certificate - is deleted by enrollment-svc's hourly sweep, audited first per
tenant (`pki.certificates_purged`). The revocation of a certificate that is
still valid is never deleted.

### Asking about a certificate without a credential

`GET /.well-known/revocations/certificates/{serial}` - **public, no
authentication, CORS `*`** - is the companion to the `jti` lookup, for the
client certificate an agent presents when a Relying Party terminates mTLS
itself. SDK: `occam.verify.check_certificate_revocation` (observed on the live
service on a listed serial).

```json
{ "serial": "7F11...2233", "status": "revoked", "revoked": true,
  "revoked_at": "2026-09-07T09:14:02Z", "reason": "admin_revoked",
  "expires_at": "2026-09-07T09:44:02Z" }
```

```json
{ "serial": "7F11...2233", "status": "not_listed", "revoked": false }
```

**Chain validation is not an answer to this question.** A superseded
certificate is signed by our CA and inside its validity window; only this
endpoint says otherwise.

**`not_listed` carries more weight here than on the `jti` lookup.** This table
holds *every* certificate this PKI has issued and has not yet dropped under
retention (which drops a row only 90 days past its certificate's expiry), so
`not_listed` is the answer
for a serial that was never issued **and** for one that was issued and is
good - byte for byte the same body: exactly `serial`, `status`, `revoked`.
`expires_at` appears only on a `revoked` answer.

Caching is the same asymmetry as the `jti` lookup: `revoked` is served
`public, max-age=300`; `not_listed` is `no-store`. A table that cannot be read
answers **`503`**, never `not_listed`.

### What an agent must send

api-gw checks the certificate as well as the enclave on every mTLS request,
and reads the serial off the certificate the ingress forwards. That needs
`auth-tls-pass-certificate-to-upstream: "true"` on the agent Ingress - it is
**security configuration**. Without it there is no serial, and an agent with
no serial is refused with `401`. A serial the control plane has no record of
issuing is refused the same way.

## Verifying the audit chain

`POST /audit/verify?tenant_id=<uuid>` walks one tenant's trail in sequence
order, checks that each entry links to its predecessor, and recomputes each
entry's MAC - a deterministic HMAC-SHA256 under an OKMS-wrapped key, unwrapped
once per walk. It requires `is_admin` (`403 OCCAM_ERR_004` otherwise) and a
`tenant_id`: a chain is per-tenant.

**The verdict has three values, not two.**

| `verdict` | `valid` | `broken_at_seq` | What it means |
|---|---|---|---|
| `intact` | `true` | `null` | Every entry was recomputed and matched |
| `broken` | `false` | the sequence number | An entry did not match, or did not link. Something edited the table |
| `unverifiable` | `false` | `null` | Nothing was found broken, and some entries could not be checked at all |

`unverifiable` is for entries under the legacy scheme, whose `hmac` column
holds `KMS.encrypt(SHA256(entry))` - a JWE with a fresh content-encryption key
per call, so not a function of the entry. Those entries are counted in
`entries_unverifiable`, never in `entries_verified`, and `valid` is `false`
for them: "I could not check this" is not reported as "I checked this".

Adding `&verify_legacy=true` checks those entries the old way, by asking OKMS
to decrypt each stored token - **one HTTPS round trip per entry**; the service
refuses above 500 of them.

Adding `&from_seq=<n>` starts the walk at entry `n` instead of the start of
the chain, and takes that entry's stored link as given. The answer then
carries `anchored_at_seq`, the first entry actually walked, and its verdict
covers that entry and what follows - **nothing before it**. It is for two
chains a walk from the start cannot pass: one whose head was purged (it reads
`broken` at its first surviving entry), and one holding entries written
by an older service, which were MACed with a timestamp and a `seq` that are not
the stored ones and stay unverifiable. Without `from_seq` the field is absent
and the walk starts from the genesis value, so a deleted head still shows.

**Keeping the head (`matched` and `missing` observed on the live service).** A chain
shows an entry edited or removed from the middle, and cannot show entries
removed from its end: nothing follows the newest one to break. The answer
carries `head` - `{"seq", "hmac"}`, the newest entry and its MAC under the
tenant's chain key, which only audit-svc can compute - to keep **off this
database**. Presented on a later call as
`&expected_head_seq=<seq>&expected_head_hmac=<hmac>` (both or neither, `400`
otherwise), the answer's `expected_head` is `matched` (still there),
`purged` (removed by a recorded purge), `missing` or `differs` - the last two
make the verdict `broken`, whoever removed the rows, the database superuser
included. A head only covers removals back to it: entries written after it
and then removed are not seen, so keep the new head at every check and
present the previous one. A head on a `mac_scheme = 1` entry is compared on
its stored MAC only, and needs `verify_legacy=true`.

A `503` from this endpoint means the walk could not run - audit-svc or the KMS
was unreachable. It is not a verdict on the chain.

## Conditional secret release

Two paths, one handler:

| Path | Who calls it | Credential |
|---|---|---|
| `POST /v1/secrets/{name}/release` | the enclave itself | its mTLS client certificate |
| `POST /api/v1/secrets/{name}/release` | an operator, on the enclave's behalf | a bearer token |

```json
{ "attestation_jwt": "eyJ…" }
```

snake_case - `ReleaseRequest` in `rest/secrets.rs`.

**The Attestation Result is evidence, not a credential.** It travels in the
body on both paths. Presenting it as `Authorization: Bearer` fails by design:
a result is issued for a Relying Party audience and the gateway requires its
own.

Released only if **all fifteen** hold (`rest/secrets.rs`):

1. the token verifies under the key its header `kid` names - this control
   plane's own result-signing key, or in `tee` mode another live
   decision-plane guest's key from `decision_plane_signers`, **admitted only
   on its evidence**: verifier-svc verifies that guest's SEV-SNP report to
   the AMD root, its measurement must equal this guest's own and its
   `REPORT_DATA` must commit to the key (`result_signer_binding`); a positive
   verdict is cached 600 s. A row in `decision_plane_signers` alone admits
   nothing. An `okms` control plane trusts its own key alone, and a `tee` one
   never the OKMS key. Observed on the live service: two guests on one
   measurement, releases through both;
2. it has not expired;
3. its `aud` contains this control plane's issuer, **and its `iss` is this
   issuer**: a result is never released on the word of another issuer that
   names this one in `aud`;
4. its `jti` is not revoked;
5. its tenant owns the secret;
6. its `policy_result` is `pass` **against the policy the secret names**;
7. for a tenant that has registered a policy key, its `policy` claim names
   that same policy (`signed_policy_allows`; an unreadable key state assumes
   the stricter rule);
8. when it names an `enclave_encryption_key`, that key is the one the
   enclave registered at enrolment - the key the release wraps to; a result
   naming another is refused;
9. the caller may present this result: an agent only its own enclave's, a
   tenant's user or client only a result of its own tenant, an administrator
   any - a caller of another tenant gets the same 403 for every name;
10. when the secret's policy requires a split secret
    (`require_split_secret`), what is stored is a share: the requirement is
    read at release, from the policy as it is now;
11. the secret's policy is not retired, checked at release: a result issued
    under it before its retirement releases nothing either;
12. when the result names a signed policy, that policy is still the one in
    force: the tenant's epoch in force is the result's `set_epoch`, not below
    the tenant's recorded floor, and the
    policy row as it is now encodes to
    the result's `digest` (`occam_shared::policy_set_store::claim_still_in_force`);
13. when the secret requires GPU evidence (`require_gpu_evidence`), the result
    is of a composite type and carries `gpu_claims`, at least one and at least
    the deciding policy's `gpu_min_count` (observed on the live service: a GPU image's weights key released once, on a
    result carrying eight `gpu_claims`, after its initramfs's CPU-only result
    had released only the root and `/data` keys). A composite result carries GPU claims only when NVIDIA's
    NRAS verified every GPU it sent; a composite attestation without GPU
    evidence is a CPU-only result (`gpu_claims` null), which this condition
    refuses: the initramfs of a GPU image unlocks its root and `/data`, never
    its weights key (the two-step release). The `secret.released` entry then
    names ` gpu_evidence:true gpus:<n>`;
14. the result was not issued before its policy last changed: its `iat` is
    not before the policy row's `updated_at`, compared at the second (a
    result of the second of the change is not refused). Every change of the
    row moves it: a `PUT /policies/{id}`, whatever it changes (a measurement
    added as well as one removed), and a retirement. So after a policy edit
    the results issued under the old rules release nothing: an agent's next
    claim takes a new result, a Relying Party presenting a result asks for a
    new one. Until this condition a tenant that signs no policies tightened
    one and the results issued before kept releasing until they expired;
15. when the result names a signed policy, its `signer` is the RFC 7638
    thumbprint of the tenant's policy key in force now (read from the
    tenant's key chain): after a key rotation (`PUT /whitelist/key`), a
    result issued under the set the retired key signed releases nothing,
    until the tenant signs its set under the new key and the enclave attests
    again (new attestations are refused until that signature anyway).

Condition 9 is observed refusing a user of another tenant on the live
service; conditions 10 to 12 are built and tested, not provoked live;
conditions 14 and 15 are written, not yet built on the
server nor deployed. An older
service checked only the first eight, and answered a user of another tenant as
the result's tenant would be answered.

Condition 6 is what makes the release conditional rather than decorative - a
valid attestation that passed a *different* policy releases nothing.
Observed: `403 OCCAM_ERR_002`, against a result valid in every other respect.

**Condition 9 on the `/v1` path.** When the caller is an agent, the result must
be its own: the certificate names the enclave, and a result naming a different
one is refused. Between two enclaves of one tenant that is a real difference -
results are stored and served by an endpoint. A caller on `/api/v1` is held
to its tenant's results instead, an administrator to none.

```json
{ "wrapped": { "v": 1, "epk": "…", "nonce": "…", "ct": "…" },
  "enclave_id": "…", "policy_id": "…", "is_share": true,
  "receipt": "eyJhbGciOiJFUzI1NiIs…" }
```

Exactly one of `wrapped` and `value_b64` is present. `wrapped` is ECIES P-256
to the key the enrolment quote committed to (`occam_shared::secret_wrap`): the
plaintext never exists anywhere the operator can reach. `value_b64` is the
secret in the clear over TLS, and exists only for an enclave that registered
no `encryption_pubkey` at enrolment. **A caller that needs the strong form
checks for `wrapped` and refuses the response otherwise.** `is_share` is
always present: `true` means the bytes are one share of a 2-of-2 XOR split and
are useless without the share the customer kept (`split-secret.py`,
`occam_shared::secret_split`). Both observed on the live service, refusals
included.

**The release receipt** (observed on the live service, its receipts verified
by the SDK). Every `200`
also carries `receipt`, a compact JWS signed by the key that signs the
Attestation Results (`jwt::emit_release_receipt`, `rest/secrets.rs`), header
`{"alg":"ES256","kid":<kid>,"typ":"occam-release-receipt+jwt"}`, its claims
`ReleaseReceiptClaims` in `openapi.json` (`occam_shared::release_receipt`):
`iss`, `iat`, `jti`, `receipt` (`occam/release-receipt/v1`), `tenant_id`,
`enclave_id`, `result_jti` (the result it was released on), `tee_type`,
`measurement` (that result's `cpu_claims.measurement`), `secret_name_sha256`
(SHA-256 of the name in UTF-8, lowercase hex), `kind` (`whole` or `share`),
and `gpus` only for a result carrying GPU claims. Nothing secret. Signed after
the wrap and before the `secret.released` entry (a receipt the OKMS signer
cannot sign is a `503 OCCAM_ERR_012`, nothing released, nothing recorded),
stored after the entry in `release_receipts` (append-only by grant) for the
public feed `/demo/v1/feed`, a failed store logged and the release answered anyway. A token
whose header `typ` is a receipt's is refused where a result is presented.
SDK: `occam.verify_release_receipt`, under the key its `kid` names taken from
that key's verified evidence. It does not attest the customer's half of a
split secret, which the customer's releaser hands over and which signs
nothing.

**Every refusal answers the same `403 OCCAM_ERR_002` with no detail.** Which
condition failed is not the caller's business. The exceptions are faults, not
refusals: an unreadable revocation list and a KMS that cannot decrypt the
secret are `503`, and so is a release whose audit entry cannot be stored
(`OCCAM_ERR_016`, nothing released).

The secret is encrypted with the tenant's OKMS key before it reaches the
database, so a dump yields ciphertext. SDK: `put_secret`, `release_secret`;
see [Release a secret](../how-to/release-a-secret.md).

### The customer's half: the share releaser

The customer's share of a split secret goes through the customer's share
releaser, not through this API. The releaser is `occam-share-releaser`, the
console script of the Python SDK's `occam.share_releaser` (installed with
the SDK: [SDK, chapter 2](../../sdk-python/02-install-and-authenticate.md)). For a registered image,
`occam-image releaser OUT` starts it with the image's parameters.

- **`--signer-evidence`** (the mode to run): the releaser verifies the result
  under the decision-plane guest's attested key, requires in the result's
  `eat_nonce`/`nonce` a single-use nonce from its own `GET /nonce`, and
  answers only `{"wrapped": {v, epk, nonce, ct}}` - ECIES to the result's
  `enclave_encryption_key`, and only when the request's `recipient_pubkey_b64`
  equals it. A result naming no key is refused. A stored result replayed to it
  obtains a ciphertext only the enclave can open.
- **`--jwks`** is refused at start, with the reason: it trusted the OKMS key
  the operator can sign with and answered the share in the clear.
- **`--require-gpu N`**: a share is answered
  only on a result whose GPUs NVIDIA's NRAS verified, at least `N`
  (`occam.verify.require_gpu`: a composite type, EAT profile v3, each
  `gpu_id` recomputed, `UpToDate`, OCSP `good`, both RIMs verified);
  `--gpu-hwmodel H` (repeatable) pins the chip as NRAS names it, compared
  exactly; `--gpu-share NAME` (repeatable) limits the requirement to those
  shares. Checked before the nonce is spent. `occam-image releaser` serves a
  GPU image's weights share so: the independent half of condition 13.
- **`--min-snp-tcb bl,tee,snp,ucode[,fmc]`**: a share is answered only on a SEV-SNP result whose
  `cpu_claims.snp_tcb.committed`, and `signing` when the result names it
  (occam-sdk 1.1.0; an older SDK holds `committed` only), meet the tenant's floor, component by component, the FMC when both name one (`occam.verify.require_snp_tcb`, the
  rule of the operator's `OCCAM_SNP_MIN_TCB`). A malformed floor is refused at
  start; a SEV-SNP result without `snp_tcb`, or one of no type, is refused; a
  TDX result is not held to it. Checked after the policy claim and before the
  nonce is spent. A whole secret, released by this API alone, is held to the
  operator's floor only. `occam-image releaser --min-snp-tcb` hands it on.

The agent obtains a releaser nonce per secret and passes it to
`POST /v1/attest` as `nonce`, which this API echoes into the result. The
releaser's `GET /nonce` is not an oCCAM route and nothing in `openapi.json`
describes it. **Observed on the live service**: every share release wrapped to the
quote-bound key and opened by the agent. The service compares the quote-bound
key with `enclaves.encryption_pubkey` at `/v1/attest` and at release, and the
agent refuses a share answered in the clear (`share_b64`) from any releaser.

## Public endpoints

No authentication, and no rate limit but on `/demo/v1/feed` and `/demo` (the
per-address limiter of `/api/v1`). `Access-Control-Allow-Origin: *` is set
by the handlers of `/.well-known/jwks.json`, `/.well-known/signer-evidence`
(its error bodies included), both revocation lookups, both firmware
routes and the demo feed, so a browser-based relying party can reach them. **The discovery document and the `/eat/profile/*`
documents send no CORS header** (`rest/well_known.rs`); a browser verifier must fetch
those two another way.

Each `/.well-known/*` path and each `/eat/profile/*` is served twice: at the root,
which RFC 8615 expects, and under the issuer's path prefix (`/api`), which the
documents name. Through the deployment's ingress both copies of
`/.well-known/*` are reachable, and `/eat/profile/*` only under `/api`: the
root path belongs to the dashboard (see [Who may call what](#who-may-call-what)).

| Path | Returns |
|---|---|
| `/.well-known/attestation-service` | Discovery, with absolute URLs: `issuer`, `region`, `jwks_uri`, `revocation_uri`, `eat_profile`, `jwt_algorithm`, **`audience`** (the `aud` to require), **`result_signer`** (`okms` or `tee`), **`signer_evidence_uri`** and **`signer_evidence_by_kid_uri`** (`{issuer}/.well-known/signer-evidence?kid={kid}`), and **`firmware_uri`** (`{issuer}/.well-known/firmware`; observed on the live service). It reports the TEE types in four lists: `tee_types_verified` (`SEV_SNP`, `TDX`), whose quotes this service verifies; `tee_types_gpu_not_observed` (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`), the composites, admitted with their GPUs verified by NVIDIA's NRAS; **`tee_types_refused`** (`NVIDIA_B300_CC`, `AMD_MI300X`, read from `occam_shared::tee_type_refusal::REFUSED`; an older service listed other values here, among them `NVIDIA_H100_CC`, `NVIDIA_H200_CC`, `NVIDIA_B100_CC`, `NVIDIA_B200_CC`, which are no TEE types now); and `tee_types_unverified_gpu`, kept and empty. `caveats` follows the running mode: `verifier_in_tee` is `true` exactly when `result_signer = tee`; `verifier_in_tee_proof` says that is a claim this document does not prove; `tcb_status` is an **object** `{SEV_SNP: "NotPublished", SEV_SNP_note, TDX, fault: "Unknown", fault_note}`; `gpu_spdm_signature: "not verified"`; `database_inputs` names what is read from PostgreSQL. `caveats.intel_tcb_feed`, saying that a TDX `tcb_status` is Intel's verdict from its standard TCB information, which lags the evaluation Intel publishes early, so `UpToDate` there does not mean current; and the bulletin baseline `tcb_baseline` gains `tdx_platforms` (the Intel platform families, FMSPCs, its Intel entries were read for), `intel_tdx` (those entries, each with the level that fixes it per FMSPC) and `right_tdx` (per FMSPC, the level every entry requires). **`eat_profile_gpu`** and **`caveats.gpu_verification`**: the profile a composite result names (`/eat/profile/v3`, `eat_profile` staying v2), and how a composite's GPUs are verified - route A, NVIDIA's NRAS, its URL, what this service checks of its answer and what NRAS checks, the dependency (`503`, nothing recorded), air-gap, what NVIDIA receives (never workload data), and what `gpu_spdm_signature` means for a composite result. **`result_lifetime`** *(observed on the live service)*: `{min_secs: 60, max_secs: 86400, default_secs: 3600, set_by, per_result}` - the range a policy's `attestation_ttl_secs` is held to and clamped into, and the default a policy written without it is given; a bound, each result's own lifetime is `exp − iat`. `Cache-Control: public, max-age=3600`. Branch on `result_signer`, and prove it from the evidence |
| `/eat/profile/v3` | [EAT profile v3](eat-profile.md#profile-v3-a-composite-results-gpus), the profile a composite result (`SEV_SNP_WITH_NVIDIA_GPU`, `TDX_WITH_NVIDIA_GPU`) names: it extends v2 and documents `cpu_claims.tee` (the CPU half), `gpu_claims` (one object per GPU NRAS accepted, `items` key by key, 1 to 16, all or nothing), `gpu_verification`, and its own `not_asserted` (NVSwitch, NVLink and HBM encryption, the GPUs' CC and devtools modes, the product model, and that this service verified the GPU evidence itself). Same headers as v2 |
| `/eat/profile/v2` | [The EAT profile](eat-profile.md) every Attestation Result names in `eat_profile`, machine-readable, with `not_asserted` following the mode, a `measurement` object stating the full-length rule, and `supersedes` naming v1. `/eat/profile/v1` answers `superseded_by` and the difference, for results issued by an older service. Served here so it resolves in every deployment, including an air-gapped one. It carries the discovery document's **`result_lifetime`** *(observed on the live service)*, in place of the constant `token_lifetime_secs: 3600` an older service gave: a bound, while a result lives for its policy's `attestation_ttl_secs`: read `exp − iat` from the token |
| `/.well-known/jwks.json` | The key that verifies an Attestation Result. With `okms`, that one key, `Cache-Control: public, max-age=3600`. With `tee`: the answering guest's key first, then every other decision-plane guest's key seen in the last 600 s (`decision_plane_signers`), each `kid` once, `max-age=300`; never the OKMS key. **Listing is not endorsing** - verify each key against `signer-evidence?kid=` |
| `/.well-known/signer-evidence` | With `result_signer = tee`: `{binding, tee_type, kid, jwk, report, generated_at, vcek, cert_chain}` - the raw SEV-SNP report (base64url) whose `REPORT_DATA = SHA-512("occam/result-signer/v1\0" ‖ 0x04 ‖ X ‖ Y)` commits to `jwk`, with the VCEK and the ASK/ARK chain. `503` rather than an incomplete document when the AMD collateral for the guest's own report is not available yet. With `result_signer = okms`: **`404`**, with a `result_signer` field in the body. **`?kid=<kid>`**: the stored evidence of the guest whose key that is, if it recorded it in the last 600 s; otherwise - or for anything that is not 43 characters of base64url - `404 OCCAM_ERR_015` **with no `result_signer` field**, which is how a client tells an unknown `kid` from `okms` mode; `503` if the table cannot be read. Without `kid`, or with the answering guest's own, this guest's evidence. `Cache-Control: public, max-age=300` - the key changes at every boot of the guest |
| `/.well-known/revocations/{jti}` | Whether that result is revoked |
| `/.well-known/revocations/certificates/{serial}` | Whether that **certificate** is revoked |
| `/.well-known/firmware` | *(Observed on the live service.)* The firmware launch measurements are computed against, newest first: `{"data": [{sha256, name, tee_type, size, version, build_recipe, profiles, published_at, download_uri}]}`. `Cache-Control: public, max-age=300`, CORS `*`; `503`, never an empty list, when the table cannot be read. The discovery document names it as `firmware_uri`. See [Obtain and verify the firmware](../how-to/obtain-and-verify-firmware.md) |
| `/.well-known/firmware/{sha256}` | *(Observed on the live service.)* The bytes of one firmware, `application/octet-stream`, with `ETag: "<sha256>"`, `Repr-Digest: sha-256=:<base64>:` and `Cache-Control: public, max-age=31536000, immutable`: the URL is the hash, so **hash what you receive** and compare. The service hashes the stored bytes when it reads them and answers `500` rather than serve bytes that do not hash to their address; `404` for a hash nothing published, `400` for a path that is not 64 hex. It keeps the last eight images it verified in memory, and answers `304` with no body to an `If-None-Match` naming the `ETag` - for a published firmware only |
| `/.well-known/decision-plane-bundle` | *(Observed on the live service naming the bundle in service.)* Where the launch bundle of the decision plane in service is (`?measurement=<hex96>` for another): `{measurement, url, manifest, manifest_sha256, commit, recorded_at, in_service}`. `404` when nothing is recorded or no single measurement is in service, `400` a measurement not 96 hex, `503` a failed read. The operator's word for where the bytes are: `occam-dp-bundle fetch --cp https://<domain> --measurement <yours>` then `verify` recomputes the value you pin. Named by the discovery document's `decision_plane_bundle`, beside `release_log` (`null` until configured) |
| `/demo/v1/feed` | *(Observed answering on the live service.)* The public demo's read-only feed of **one tenant**, `OCCAM_DEMO_TENANT_ID` (measured into the decision-plane guests; unset, `404 OCCAM_ERR_015` and nothing read): its live enclaves (not revoked, heard from in the last hour, 32 at most) with `tee_type`, `status`, `tcb_status`, the newest result's `measurement`, `refusals` counted by `fail_code` and the 10 newest records (`attested_at`, `outcome`, `fail_code`, `policy_result`, `jti`), and the tenant's 50 newest `attestation.*`, `enrollment.*`, `enclave.revoked` and `secret.released` audit entries (`action`, `at`, `enclave_id`, `outcome`), and apart, in `releases`, its 10 newest `secret.released` entries (a cVM's disk keys are released at boot, and the minute's attestations push them out of `audit`; which secret stays sealed); `receipts`, its 10 newest release receipts (`at`, `enclave_id`, `kid`, `receipt`, the compact JWS the decision plane signed at the release, verifiable to AMD's root), and `signers`, the evidence document of every `kid` they name, whatever the guest's age; and `receipts_by_enclave` and `releases_by_enclave`, keyed by enclave id, for each enclave it lists its 4 newest release receipts and `secret.released` entries, so that the tenant's other VMs never push a demo VM's out of the feed. Never a `node_id`, hostname, address, region, audit actor or details, refusal sentence or Attestation Result. Not audited (a listing). Kept 10 s, `Cache-Control: public, max-age=10`, CORS `*`, **rate-limited** (200 a minute per address, then `429`); `503`, never an empty feed, when it cannot be read. Root only, not under the issuer's path |
| `/demo`, `/demo/` | The public demo's page: one HTML file compiled into api-gw and served byte for byte, `text/html`, with `Content-Security-Policy: default-src 'none'` (its scripts and style admitted by their SHA-256, `connect-src 'self'`, `img-src data:`, `frame-ancestors 'none'`), `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, no cookie. It verifies the decision-plane guests' signer evidence in the browser and reads the demo feed; served by the guests, it is part of their measurement, so each version of it moves that measurement. **Rate-limited** like the feed. Root only |
| `/healthz`, `/readyz` | Liveness and readiness. `/readyz` checks the database - on api-gw, and on audit-svc, enrollment-svc, policy-engine and verifier-svc. The ingress does not route either from outside |
| `/metrics` | Prometheus counters, gauges and durations, labelled by verdict and TEE type - among them `occam_enrollments_active_total{tee_type}`, `occam_pck_cache_entries_expiring_within_hours` and `occam_tls_cert_expiry_seconds{service}` (`pki-root`, `pki-tenant-ca`). No tenant id, enclave id or measurement. Not routed by the ingress from outside |
| `/agent/*` | The agent packages, their checksums and signature, the install and uninstall scripts. Not in `openapi.json`, deliberately |

### The attested decision plane

`result_signer` is the one field of the discovery document that changes what
a result is worth.

```text
result_signer = okms  (OCCAM_RESULT_SIGNER=okms, which the chart sets on the api-gw pods;
                       unset means tee, and outside an SEV-SNP guest api-gw does not start)
  api-gw pods ── sign with REGION_<region>_JWT_SIGN in OKMS
  whoever holds this control plane's OKMS credentials can sign a result

result_signer = tee   (decision-plane guests, routed by decision-plane-route.sh --to-guest)
  ┌──── guest 0: 192.168.100.3 ────┐   ┌──── guest 1: 192.168.100.4 ────┐
  │ measured SEV-SNP, RELEASE OVMF │   │ the same archive, the SAME      │
  │ api-gw · verifier-svc ·        │   │ measurement (the address comes  │
  │ policy-engine                  │   │ on an unmeasured credentials    │
  │ P-256 key born at boot         │   │ disk, inside a measured         │
  │ REPORT_DATA = SHA-512(domain ‖ │   │ network), its OWN key           │
  │   0x04 ‖ X ‖ Y)                │   │                                 │
  └──────────────┬─────────────────┘   └──────────────┬──────────────────┘
                 │ each records its evidence at start-up and every minute
                 ▼                                     ▼
        decision_plane_signers (PostgreSQL, in Kubernetes)
                 │
                 ├─ GET /.well-known/jwks.json        every live guest's key
                 └─ GET /.well-known/signer-evidence?kid=<kid>
                                  │
                                  ▼
  Relying Party: AMD chain → report signature → no DEBUG/MIGRATE_MA
                 → MEASUREMENT in ITS OWN list → binding → kid
```

The Service `occam-api-gw` is pointed at the guests by an EndpointSlice,
`occam-api-gw-guests`, that the operator's routing step
writes. **Observed on the live service**: two guests on RELEASE firmware, both
on one measurement (it moves whenever the guests' binaries change), both
`kid`s in the JWKS, `?kid=` answering `200` for each and `404` for an unknown
`kid`, the routing held across a deploy, and secret releases through them. A Relying Party therefore trusts one
measurement for every guest. What stays in
Kubernetes - PostgreSQL, enrolment and the tenant CAs, `audit-svc`, the mTLS
ingress - is outside the guest; see
[attested-decision-plane.md](attested-decision-plane.md) for the full account
and [High availability](high-availability.md).

Only **public** keys are served. No call on this API returns a private key:
the tenant CA keys and the regional root key exist only inside OKMS. The key
that signs results is in OKMS too with `result_signer = okms`; with
`result_signer = tee` it exists only in the memory of an SEV-SNP guest and is
generated at each boot.

## Errors

| Code | Meaning here | What to do |
|---|---|---|
| `400` | Invalid request: a malformed quote, a `value_b64` that is not base64url, an unusable `encryption_pubkey` or one other than the enclave's registered key on `/v1/attest`, a whole secret under `require_split_secret`, an `attestation_ttl_secs` outside 60..86400, a revocation reason `superseded`, an absent or unusable enrolment nonce on `/v1/enroll`, a `tee_type` on `/v1/attest` other than the enclave's, a `/compute` parameter that does not belong to the TEE named | Read `message`: it names the field. `AMD_MI300X` and `NVIDIA_B300_CC` are refused at `/v1/enroll` before the quote is read (`400 OCCAM_ERR_001`, with a sentence naming the type and what to enrol as), so no enclave enrols as one and on `/v1/attest` it is the `tee_type` mismatch above; a GPU host enrols as a composite type, on its CPU quote |
| `401` | No credential, one that does not verify, or an agent certificate that is revoked or unrecorded | Get a new token; for an agent, re-enrol |
| `403` | The credential may not do this - an `enclave_id` that does not match the certificate, an unusable server nonce, an enrolment nonce already spent, a measurement not approved (`OCCAM_ERR_007`), a revoked enclave or node at enrolment (`OCCAM_ERR_010`), a retired policy at enrolment, renewal or attestation (`OCCAM_ERR_017`; at attestation observed through the agent's exit 77), **every** refused secret release, an admin-only route | See [Statuses](statuses.md#error-codes) for the code; a refused release says nothing more by design |
| `404` | No such resource **for your tenant**, returned rather than `403` so the response does not confirm that an id exists | Check the id and the tenant the token belongs to |
| `409` | Already enrolled, a duplicate KMS key or policy name, a KMS key still in use, a live enclave asked to be deleted, every `POST /kms/keys/{keyName}/rotate` (with the reason), gate 2 turned off once a key is registered, a broken gate-2 key chain on the `/whitelist/*` routes, a signing tenant's policy written without `acknowledge_unsigned=true` (observed) | Read `message`; a broken key chain is a database edit to investigate, not to retry |
| `413` | Body too large: 256 KiB generally, 2 MiB on `/v1/attest`, 8 MiB on `POST /enclaves/mrenclaves/compute` and `PUT /firmware/{sha256}` (the firmware image), 64 KiB on the enrolment proxy. Plain text, never the JSON envelope (see below) | Send less |
| `415` | A JSON route called without `Content-Type: application/json` (plain text) | Send the header |
| `422` | A JSON body whose fields do not fit the route: a missing field, a wrong type, a value outside an enum - a revocation `reason` the API does not know, a `tee_type` it does not name (plain text) | Read the text: it names the field |
| `429` | Rate limited, per replica (`middleware/rate_limit.rs`): per 60 s, one table per class of route: the public pages and the demo feed 200 per address, the public reads (`/.well-known/*`, `/eat/profile/*`, the key set, the revocation lookups, the firmware, the launch bundle, `/agent/*`) 600 per address, the enrolment proxy 200 per address, the agents' routes 3000 per address then 120 per enclave, `/api/v1` 1200 per address then 600 per token subject; `Retry-After: 60` | Back off for the seconds `Retry-After` gives |
| `501` | `POST /audit/export` without a `destination` (an older service also answered it to `POST /pki/rotate`) | - |
| `502` | The enrolment proxy could not reach `enrollment-svc` (plain text); an audit export job answer that names no job | Retry later |
| `503` | A dependency is unavailable: OKMS, the database, the verifier, the policy engine, the revocation list, the AMD collateral for the signer evidence; audit-svc could not store the action's entry (`OCCAM_ERR_016`, **nothing was done**); Keycloak unreachable with no signing keys cached (`OCCAM_ERR_012`, `Retry-After`); an agent's lookup could not reach the database, or its headers came from an untrusted proxy peer (`OCCAM_ERR_012`, `Retry-After: 10`); the tenant's gate-2 key chain could not be established on `/policies/signature` | Retry after `Retry-After`. **Fail-closed: a `503` never means "allowed"** |

**Some refusals are the framework's, and plain text** - no `error_code`, no
`request_id`. api-gw installs no JSON rejection of its own, so axum 0.7's
defaults answer: a body that is not JSON `400` ("Failed to parse the request
body as JSON"), a missing `Content-Type: application/json` `415`, a JSON body
that does not fit the route's type `422` ("Failed to deserialize the JSON body
into the target type"), a query string or a path parameter that does not parse
`400` ("Failed to deserialize query string", "Invalid URL"), and a body over
the route's limit `413`; beyond 8 MiB the ingress answers the `413` itself, in
HTML. Branch on the HTTP status first, and parse the body as JSON only when it
says `application/json`.

Error codes are listed in [Statuses](statuses.md#error-codes).

## Security notes

- **Pin the regional root, the issuer and the audience**, never the tenant CA
  or the control plane's URL: the issuer carries an `/api` suffix, and the
  audience is whatever the discovery document says.
- **Branch on `result_signer`, and prove `tee` from the evidence.** In `okms`
  mode whoever holds this control plane's OKMS credentials can sign a result.
- **No error message contains a measurement, a policy rule or a key
  reference**, and every refused release is the same `403`: a verifier that
  explains a refusal is an oracle.
- **No call returns a private key.** The tenant CA keys and the regional root
  live in OKMS; a `tee` result-signing key lives only in a guest's memory.
- **The internal token proves a caller is a control-plane service, not which
  one**, and carries no tenant claim. See [Limitations](limitations.md).
- **The hardening report is the service's reading of its own database**, not
  evidence against the operator.

## Deliberately not on this API

- **Rotating a key in place** (`POST /kms/keys/{keyName}/rotate` refuses
  every key, with the reason).
- **Intel SGX**: not supported. The Intel PKI TDX needs, which Intel
  names after SGX, stays.
- **The `/agent/*` package routes in `openapi.json`**: a distribution surface,
  not part of the contract.

## Go further

- [Concepts](../concepts.md)
- [The Python SDK kit](../../sdk-python/README.md) - enrol an enclave and verify its results from a customer's side
- [The attested decision plane](attested-decision-plane.md)
- [Attestation Result claims](attestation-result-claims.md)
- [Statuses](statuses.md)
- [EAT profile](eat-profile.md) - what a Relying Party must check, and what the result does not assert
- [Limitations](limitations.md)
- [Consume an Attestation Result](../how-to/consume-an-attestation-result.md)
- [Release a secret](../how-to/release-a-secret.md)
- [TEE support matrix](tee-support-matrix.md)

## Not yet available

Built and deployed, with the behaviour above, but not yet observed on the
live service - or not built at all:

- **Refusals not yet observed live.** A result signed by a key listed in
  `decision_plane_signers` without valid evidence, refused; a `tenants.whitelist_pubkey` rewritten behind the
  key chain, refused; a GPU-only quote refused, and the `400` on a
  `tee_type` other than the enclave's; a replayed enrolment nonce
  (`403`) and an expired one (`400`). Each is unit-tested. Tracked in the
  [capability matrix](../../as-built/capability-matrix.md).
- **`POST /pki/certificates/{serial}/revoke` against a live agent.** The
  route is deployed; no certificate revocation has been observed cutting off
  a running agent. Tracked in the capability matrix.
- **The audit export job routes observed live** (`POST /audit/export` and
  `GET /audit/export/{jobId}` naming audit-svc's job). Tracked in the
  capability matrix.
- **The refusal of the signed-policy condition of a secret release**
  (condition 7) on hardware: its accepting path is measured, its refusal
  unit-tested only. Improvement I5 in
  [the attested decision plane](attested-decision-plane.md).
- **A revocation event observed arriving in the dashboard.** Observed on the
  stream and at the agent only.
- **Per-service mTLS** between control-plane services, so the internal token
  would say *which* service calls. [Limitations](limitations.md).
- **GPU attestation.** GPU types are structurally checked; no SPDM signature
  is verified by this service itself on the default route, and `AMD_MI300X` is refused.
  [TEE support matrix](tee-support-matrix.md#nvidia-gpu-confidential-computing).
- **A tenant's own CA rotation refused past two retired keys** (`409`):
  not observed. A `planned` and a `compromise` rotation, the compromise frame
  and the stale-`from_epoch` refusal were observed on the live service. Tracked in
  [known gaps](../../as-built/known-gaps.md).
- **The whitelist MAC key in `POST /tenants`'s `kms_keys`**: four keys are
  provisioned, three reported.
- **The service's own `400` on an `AttestRequest.nonce` out of bound**
  observed: only an enrolled agent calls `/v1/attest`,
  and it refuses such a nonce itself (`422` on its workload socket,
  observed). [EAT profile](eat-profile.md).
- **A Rust conformance test that serialises each agent-plane struct**: the
  generator reads the Rust source, a heuristic.
- **For the published firmware** (`/.well-known/firmware`,
  `PUT /api/v1/firmware/{sha256}`, observed on the live service): no
  rate limit on its download, no withdrawal, and no signature over the
  listing - the hash gives integrity, a rebuild provenance.
  [Obtain and verify the firmware](../how-to/obtain-and-verify-firmware.md).
