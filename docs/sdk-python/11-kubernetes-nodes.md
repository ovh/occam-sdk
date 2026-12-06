---
title: "A pool of confidential Kubernetes nodes"
excerpt: "occam-k8s: build a Kubernetes node image, register it with its join secret, issue its credential, launch N nodes on your VM host, list and remove them, upgrade the pool to a new image node by node - the Kubernetes server outside every enclave and never trusted"
updated: 2026-11-16
status: partial
---

# A pool of confidential Kubernetes nodes

**Purpose.** With `occam-k8s` (the SDK's `occam.k8s`), turn a QCOW2 into a
Kubernetes node image, register it with oCCAM together with the secret that
lets a node join your cluster, issue the enrolment credential its nodes boot
with, launch N nodes on the VM host you rent, list them, remove them, and
replace them node by node with the nodes of a new image.

> **Status: partial. Run by the operator against real clusters; not every
> part verified yet.** `occam-k8s` (with the signed join, network and pod secrets, the key mode customer,
> `upgrade --abandon` and the decision plane's TCB floor) is tested against
> an in-process stand-in of the service's routes and against fakes of `ssh`
> and `kubectl`. It has been run end to end against the service, AMD SEV-SNP
> and Intel TDX hosts, and a k3s server outside every enclave:
> `node-image build`, `register`, `credential issue`, `node add` (on the
> local host and over SSH), `status`, `node remove` and `net set` ran;
> SEV-SNP and Intel TDX nodes enrolled, attested and joined the cluster
> (`Ready`, as the server declares it); the node's NRI plugin refused a pod
> its allowlist does not describe and admitted one it does; a revoked node
> fenced itself; a pod's attested identity was asked and verified
> (section 8); a node's agent refused a WireGuard peer whose measurement its
> pool does not list; `upgrade` moved pools to the key mode customer; and a
> pod read a signed secret through its node's CSI driver, an unsigned and a
> replayed value refused (`pod-secret put`, section 10). **Not verified
> yet**: the runtime guard refusing an exec, a signed allowlist set and
> enforced (section 9, `allowlist set`), a WireGuard tunnel between two
> nodes, `join rotate`. Each section says which.

**This page is for** a tenant who already has the kit's first five pages
working (a tenant key, signed policies, an API client) and a Kubernetes
cluster whose server runs outside oCCAM.

## cK8S, in one paragraph

cK8S is oCCAM's confidential Kubernetes. The node is the enclave: each
Kubernetes node is a cVM of your image, enrolled in oCCAM like any other, and
a pod gets an attested identity from its node's agent, never enrolled itself.
The pods of one node are isolated from each other by the VM's kernel, not by
the processor: a pod that escapes its container reaches that node's other
pods, never outside the VM. A pod that must share its node with no other gets
a node of its own: a pool whose VMs run that pod only, held by a placement
rule (the pool's label and taint) and by the pool's allowlist, which admits
that pod's containers only. Nothing new is needed for it; such a one-pod pool
has not been run. The Kubernetes server is **outside every enclave
and is not trusted**: every guarantee is held in the node (its measured root,
its agent, its local fence) or by the Relying Party that verifies a result,
never by the Kubernetes API. So `occam-k8s status` shows what the Kubernetes
API says, labelled `declared by the Kubernetes server, not attested`, and never
decides anything on it. One tenant per pool. Nodes on AMD SEV-SNP and on Intel
TDX alike; the oCCAM control plane runs on AMD SEV-SNP and attests both.

## What is guaranteed, and by whom

Each guarantee is held by a component inside the node's measured root, or
by the oCCAM decision plane, or by you as the Relying Party, never by the
Kubernetes server. The last column says what has been seen on real nodes
(built and tested otherwise).

| What | Held by | Seen |
|---|---|---|
| Only nodes of your image's measurement join with your join secret | the oCCAM decision plane: `<id>-k8s-join` is released only under the image's signed policy, to an enclave whose quote it verified | nodes of the registered image joined |
| The join and network secrets a node uses are the ones you signed | the node: it takes either one only signed by the tenant key it pins (`--policy-signer`), for its own image, at an epoch not below the highest it accepted; the host that carries the releaser cannot substitute or replay one (section 2) | nodes joined on signed secrets; a substituted or replayed one not provoked |
| The node joins only the cluster your join secret names | the node: it pins the CA your join secret carries (`register`'s three files) for its agent's life, refuses a server that CA does not certify and a CA bundle holding a certificate it does not, before k3s starts and again on the bundle k3s writes (section 2) | the join to the right server; a refusal not provoked |
| No container runs unless your allowlist describes it, field by field (image digest, arguments, environment, mounts, user, capabilities, privileged, host network, IPC and PID, service-account token) | the NRI plugin `occam-nri` in the node's root, closed by default; its allowlist the root's, or the one your tenant signs (section 9) | a pod off the allowlist refused, an allowlisted one admitted, a host-network pod admitted under an entry that says so |
| No command runs inside a running container on the server's request (`kubectl exec`, `cp`, exec probes, exec lifecycle hooks) | the node's runtime guard, which refuses every exec | not provoked |
| A secret reaches only a container whose allowlist entry mounts its secret volume, in memory, read-only | the node's agent and its CSI driver (section 10), the NRI plugin at the container's creation | a pod read its signed secret; an unsigned value and an older one replayed refused by the node, the pod reading nothing. A pod outside its secret's condition not provoked |
| A pod's identity binds its namespace, UID, key and image digests to the node's attestation | the node's agent (section 8); you verify the EAT and recompute the nonce | a pod's EAT verified |
| A peer of the node's WireGuard mesh is a node of your pool | the node: each peer admitted on an EAT its agent verified, never on a key read from the Kubernetes API | a peer of another pool refused; no tunnel checked |
| A revoked node stops its pods and loses its secrets without waiting for the server | the node's local fence, bound to its agent | a revoked node's pods stopped |

**What the Kubernetes server can still do**: refuse service, schedule
nothing or schedule elsewhere (pin your workloads with the node label and
taint `occam.ovhcloud.com/node=occam`, and verify the pod's EAT: the label
is a convenience, the EAT the guarantee), stop any pod, ignore a cordon,
read the pods' metadata and spec values, see the network's metadata, reach a
pod's ports through a Service or its proxy (authenticate what your pods
serve), and declare anything about a node (`occam-k8s status` labels each such
value `declared by the Kubernetes server, not attested`). **What it cannot
do**, as built and tested (the first one verified on real nodes): start a container
your allowlist does not describe, change a field of an admitted container's spec, run a command
inside it, read its secrets, add a node of another image to your mesh, or
keep a revoked node's pods running.

**Known limits.**

- A pod names its image by digest, the exact digest of its allowlist entry
  (section 1): the pinned k3s gives the plugin no image digest, so the plugin
  reads the one the pod names; a tag is refused, an entry that names
  `image_config_digest` refuses the container, and an image of k3s's
  air-gap archive runs only under its name by digest on the node
  (section 1).
- The node's oCCAM binaries are not handed over with an SDK release yet: your
  operator gives you the four files the SDK pins (section 1); the recipe
  refuses any other file.
- Exec probes and exec lifecycle hooks fail on these nodes: the kubelet runs
  them through the same exec the runtime guard refuses (the CRI's
  `ExecSync`, which the NRI plugin never sees). Before that guard, a process
  the server had the kubelet start in an admitted container could have asked
  the node for a pod identity of its own; the guard closes it (built and
  tested; the guard is in the nodes, its refusal not provoked yet).
  Use `httpGet`, `tcpSocket` or `grpc` probes.
- The pods of one node are isolated by the VM's kernel, not the processor
  (section *cK8S, in one paragraph*): give a sensitive pod a pool of its own.
- The namespace, the pod name and the service account in a pod's identity and
  in its secret requests are the server's declarations: they only narrow what
  your allowlist admits, never widen it.
- Not held by the node's check of your server (section 2): the moment between
  k3s writing the server's CA bundle and the node reading it, and the CA the
  server authenticates itself with to the kubelet (`client-ca.crt`). That the
  server refuses a rotated token is your server's rule.

How the rest will be verified: an observation tool run by the operator
provokes each refusal above and its acceptance (an unknown measurement, a
missing join secret, another cluster's CA, an image off the allowlist, a
modified spec, an exec, a pod outside its secret's condition, a substituted
WireGuard peer, a revocation with the server stopped), and a nightly gate
rebuilds a node image twice and compares it. Of the tool, two checks have
run (the nodes verified and joined, and a pod's signed secret, section 10);
the others and the gate have not. This page will say what was seen.

## What a pool is

A directory you name with `--pool`, kept on your machine (mode 0700):

| File | What it holds |
|---|---|
| `pool.json` | the image's id, TEE, key mode and network, the registration, the credentials' ids and files, and each instance with the host it was launched on and its state (`verified`, `unverified`, `failed`). No secret, and never a guarantee: `status` asks oCCAM again |
| `node.qcow2` and `node.qcow2.k8s-node.json` | the recipe's output and its manifest |
| `image/` | `occam-image`'s output directory |
| `credentials/<id>.credential` | an enrolment credential (0600) and its `.meta` |

## 1. Build the node image

> **Whole mode lets the operator read the keys.** A key stored whole
> is sealed under your tenant's OKMS key, which OKMS opens for the
> control plane's client certificate without any attestation, and that
> certificate is on the operator's host: the enclave protects the
> verdict, not these keys ([*Two promises, two trust models*](../attestation-service/reference/architecture.md#5-trust-boundaries)).
> `node-image build` refuses `--key-mode whole` without `--acknowledge-operator-access`.
> Choose `--key-mode split` to keep the keys from the operator, or
> `--key-mode customer` (below) for oCCAM to store nothing of the pool.

A node runs k3s, its own oCCAM components and your pods: give it at least
4 vCPUs and 8 GiB. SEV-SNP nodes of 2 vCPUs and 2 GiB
(`snp-epyc-v4-2c-2g`) have been seen starving after a few days, their local
sockets timing out and their attestations late, without any process killed
for memory; nodes of 4 vCPUs and 8 GiB beside them did not. Build on
`snp-epyc-v4-4c-8g` (in the SDK after 1.1.0; with 1.1.0 pass the profile
file, `--profile ./snp-epyc-v4-4c-8g.json`, which your operator gives you) or a
copy of it with more (*Another shape* in the launch profiles' README).

```
# <region-name>: your oCCAM region, e.g. eu-west-gra
# ~/occam-k8s-binaries: the four node binaries your operator gave you (the SDK checks their pins)
occam-k8s node-image build --pool ~/pools/web --profile snp-epyc-v4-4c-8g --key-mode whole --acknowledge-operator-access \
    --cp https://<domain> --tenant <your tenant id> --region <region-name> \
    --agent occam-agent --firmware --net dhcp \
    --occam-k8s-wg ~/occam-k8s-binaries/occam-k8s-wg \
    --nri ~/occam-k8s-binaries/occam-nri --allowlist k8s-allowlist.json \
    --csi-provider ~/occam-k8s-binaries/occam-csi-provider \
    --csi-driver ~/occam-k8s-binaries/occam-csi-driver \
    --policy-signer <your tenant key's RFC 7638 thumbprint>
```

### The key mode customer: oCCAM stores no secret of the pool

> **Status: built and tested, released in occam-sdk 1.1.0; run by the
> operator on its own clusters, not yet by a customer.** The key mode itself
> is verified end to end for a confidential VM
> ([chapter 10](10-build-a-confidential-vm-image.md)).

With `--key-mode customer --share-releaser-url http://<your releaser, as the
nodes reach it on their bridge>:<port>`, each node claims every secret it
needs (its disk keys, the join secret, the network secret, and the hourly
refresh of the last two) from **your** releaser alone, never from oCCAM:

- `register` stores nothing on oCCAM: the join and network secrets are
  written whole to `<pool>/image/keys/k8s-join.kept` and `k8s-net.kept`
  (mode 0600) beside the disk keys' `root.kept` and `data.kept`, and the
  image's policy is declared `customer`, so the service refuses any secret
  under it.
- Run the pool's releaser where the nodes reach it, with the decision
  plane's measurement pinned (`--decision-plane-measurement`) or, better,
  read from the operator's offline-signed release log (`--release-key`,
  `--release-log`): `occam-image releaser <pool>/image --release-key
  release-key.pub.pem --release-log <the log's address> --listen
  <address>:<port>`. It runs `occam-share-releaser --customer-keys` with
  your tenant, the pool's measurement and your policy key, and hands the
  four files only to a node whose result it verified itself. A stopped
  releaser keeps every new boot locked and every refresh stale; whoever
  holds the `.kept` files holds the nodes' disks and your cluster's join
  token.
- `join rotate` and `net set` write the kept files and ask you to restart
  the releaser (it reads its files when it starts); no `--releaser-stopped`.
- `join status` has no record to read: oCCAM releases nothing of the pool;
  the releaser's own log is the record.
- `pod-secret put` is refused in this mode (a pod's secret held by your
  releaser is not built yet).
- A pool built whole or split moves to it with `upgrade` (section 7): build
  and register a customer-key pool, start its releaser, then `occam-k8s
  upgrade --pool OLD --to NEW`; the old image's secrets stay stored on
  oCCAM until you delete them (`OccamClient.delete_secret`).

`--csi-driver` is required. `--workload-images FILE` is
optional: an OCI image archive (a tar holding `oci-layout` and `index.json`,
every entry named and digested, 512 MiB at most) put into the node's
measured root under `/var/lib/rancher/k3s/agent/images/`, which k3s imports
at its start, never pulled; its images are on the node named by the digest
of their entry in the archive's index, the name a pod gives with
`imagePullPolicy: Never`. The archive is checked before anything is copied,
read back, and recorded in the manifest (`workload_images`); without the
option no node measurement moves. This way of carrying a pod's image to the
node has been verified on real nodes.

`--nri` is the NRI plugin `occam-nri`, which refuses in the node every
container your allowlist does not describe. It comes with `occam-k8s-wg`,
`occam-csi-provider` and `occam-csi-driver`, built reproducibly from the
source of the SDK's release (Go 1.26.9: two builds of one commit give one
file) and handed to you by your operator, and the recipe refuses
any `--nri` whose SHA-256 and size are not the ones the SDK pins, before it
runs it. `--allowlist` is your allowlist, every container your pods may run
(image digest, arguments, environment, mounts, user, host namespaces; the
format is `occam-k8s-allowlist/v1`, the NRI plugin's `allowlist.schema.json`); the
plugin itself checks it before anything is copied, and a file it refuses
stops the build with its reason. Host network, IPC and PID are judged from
the pod's sandbox, where the pinned k3s's containerd says them (each
container joins its sandbox's namespaces by path, host or not): a pod the
Kubernetes server sets to `hostNetwork`, `hostIPC` or `hostPID` is refused
unless its entry says `host_network`, `host_ipc` or `host_pid` true
(verified on real nodes: a host-network pod admitted under such an entry).
A node image built with an earlier `occam-nri` refused every host-network
pod and admitted one whose entry said false: build again with the SDK's
current pin. It is optional: every node pins your tenant key
(`--policy-signer`, required) and
enforces the allowlist your tenant signs into the image's policy (section 9).

On k3s v1.37.2+k3s1, the k3s the recipe pins (the same rule held on
v1.37.1+k3s1 and v1.36.4+k3s1), a pod must name its image by
digest: `image: registry.example/app@sha256:<64 lowercase hex>`, the exact
digest of its allowlist entry (an index digest and a platform manifest
digest are not interchangeable). That k3s's containerd tells the NRI plugin
no image, so the plugin reads the digest the pod names; a tag is refused,
and an entry that names `image_config_digest` refuses the container. This
rests on the node's measured kubelet and containerd pulling the image the
digest names. An image of k3s's air-gap archive is on the node named by
the digest of its entry in the archive's index.json (k3s tags every image it
imports so): busybox is
`docker.io/rancher/mirrored-library-busybox@sha256:101b4afd76732482eff9b95cae5f94bcf295e521fbec4e01b69c5421f3f3f3e5`,
which a pod names with `imagePullPolicy: Never`. Any other image must be
pulled by its digest from a registry the node reaches.

It applies the `k8s-node` recipe (k3s pinned by SHA-256, its air-gap images,
the kubelet's configuration, the local fence, `occam-k8s-wg`, the
component that keeps the nodes' WireGuard mesh, below, the node's
hardening: the NRI plugin and your allowlist, a runtime guard that refuses
every exec into a container, the kernel's modules locked before k3s starts,
the Secrets Store CSI provider `occam`, which gives a pod its secrets, and
the node's own CSI driver `secrets.occam.ovhcloud.com`, which mounts them,
section 10) to a copy of the
reference Ubuntu 24.04 base, or of your base with `--qcow2 FILE --qcow2-sha256
HEX`; then runs `occam-image build` with the image's two application secrets
(`--secret k8s-join=/run/occam/secrets/k8s-join --secret
k8s-net=/run/occam/secrets/k8s-net`), then `occam-image verify`.
`occam-k8s-wg`, `occam-csi-provider`, `occam-nri` and `occam-csi-driver` are
built reproducibly from the source of the SDK's release (Go: no path, no
build id) and handed to you by your operator, and the recipe refuses any file whose SHA-256 and size are not
the ones the SDK pins; nothing downloads them. One FAIL and no pool is written. On Linux, with `libguestfs-tools`
and Docker. A launch profile with GPUs is refused (GPU nodes are not
available yet). A pool image built by an older SDK without the nodes'
network (the join secret alone) is refused by `occam-k8s`: build it again,
then `register` it with `--decision-plane-measurement`.
Build with `--net dhcp` for a pool: a static address is measured, so every
node of the image would carry it, and `node add` then admits one node only.
`--policy-signer` (required: the RFC 7638 thumbprint of
your tenant key, `occam.tenant_signing.signer_thumbprint`) and
`--policy-min-epoch` pin your tenant key in the node (section 9): the node
enforces the allowlist that key signs, and takes its join and network
secrets only signed by it (section 2).
`--dp-snp-tcb-floor BL,TEE,SNP,UCODE[,FMC]` (optional, occam-sdk 1.1.0)
measures into the node a floor for the decision plane's own
SEV-SNP TCB: the node's agent holds the decision plane's evidence, with which
it verifies its WireGuard peers' results, to it (the rule of
`occam.signer_evidence.snp_tcb_problem`). Without it no node measurement
moves and the build says the node applies no such floor. Built and tested;
not yet run in a node.

## 2. Register it, with the join secret

On your cluster's server, the node token is
`/var/lib/rancher/k3s/server/node-token` and the cluster CA is
`/var/lib/rancher/k3s/server/tls/server-ca.crt`. Copy both to three files on
your machine, the token's readable by you alone:

```
printf 'https://10.0.0.5:6443\n' > join-server
install -m 0600 /dev/null join-token && cat node-token > join-token
cp server-ca.crt join-ca.crt
occam-k8s register --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret \
    --key tenant.pem --key-password-file tenant.pass --policies policies.json --firmware \
    --join-server join-server --join-token join-token --join-ca join-ca.crt \
    --decision-plane-measurement <the decision plane's measurement, 96 hex>
```

It runs `occam-image register` (the service computes the measurement, the
image's policy `image-<id>` is signed with your key) and stores the join
secret `<id>-k8s-join` from those three files, never from the command line,
so that the token stays out of your shell's history: whole, or as a 2-of-2
share with your half in `image/keys/k8s-join.kept`, as the image's own keys.
It reads the secret back from the service before its temporary copy is
shredded; your three files are never touched.

It signs the join secret and the network secret with
`--key` before anything is sent (as `join rotate` and `net set` do): the
stored value is an envelope, `OCCAM-K8S-SIGNED/1`, naming the image, the kind
(`k8s-join` or `k8s-net`), an epoch, your key and the signature over the
value (`occam.k8s_secret_signature`). A node takes either secret only signed
by the key it pins, for its own image, at an epoch not below the highest it
has accepted, and writes the value alone. A value is released to a node
wrapped to the node's public key, which anyone can wrap to: without your
signature, the host that carries your releaser's traffic could hand your
node another k3s server or other WireGuard pins. `occam-k8s` refuses a key
other than the one the pool's nodes pin, and a pool built by an older SDK
whose nodes pin no key: build a new pool and move to it with `occam-k8s
upgrade`. What the signature does not stop: a node that has never claimed
the secret takes any value you signed for its image; and a host that puts
back an older copy of the node's whole encrypted `/data` puts back the epoch
it remembers.

It also stores the network secret `<id>-k8s-net` (next section): the
decision-plane measurements a node accepts (`--decision-plane-measurement`, 1
to 8), the measurements it admits as its WireGuard peers (always the image's
own, and each `--peer-measurement`, up to 15 more), the cluster's pod network
(`--cluster-cidr`, k3s's `10.42.0.0/16` by default: give your k3s server's
own `cluster-cidr` when it has another, or the nodes leave every pod network
out of the mesh) and the registries its
egress rules allow (`--egress-registry HOST[:PORT]`, up to 16; none, and no
application image is pulled). Without `--decision-plane-measurement` and with
no network secret held, nothing is written. The decision plane's measurement
is the one oCCAM publishes for its current deployment (the link with
`#measurement=` it gives, or its signer evidence); **every deployment of
oCCAM moves it**: store the network secret again with `occam-k8s net set`
(below), or run `register` again with `--decision-plane-measurement` alone,
which does the same. A node reads no release log (the one that spares a
share releaser the re-pin, [chapter 10](10-build-a-confidential-vm-image.md#4-split-mode-your-share-releaser)):
take the new value from it with `occam.release_log.trusted_measurements`
before storing it (a running
node claims it again within the hour, and takes its decision-plane and peer
lines then, its pod network and registries at its agent's next start; until then it keeps each peer on the result
it was admitted with, until that result expires, even once the peer announces
a newer one the node refuses, and admits no new one; oCCAM's control plane
not answering meanwhile, about either result, cuts no such peer: only a
refusal, a revocation among them, does). A restart of oCCAM's
decision plane, measurement moved or not, cuts no admitted peer either: the
node's agent keeps the key a stopped decision-plane guest's evidence vouched
for, to verify again the results it admitted under it, until they expire.
That memory is the agent's: if a node's agent restarts after such a guest
stopped, the node cuts the peers whose results that guest signed until each
announces a newer one (at most half its result's life later), and, when the
measurement moved, until you have stored the network secret again.

### Store the network secret again: `net set`

```
occam-k8s net set --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret \
    --key tenant.pem --key-password-file tenant.pass \
    --decision-plane-measurement <the decision plane's measurement, 96 hex> \
    [--peer-measurement <another pool's measurement, 96 hex> ...] \n    [--peer-without-psk <the measurement of a pool built without preshared keys, 96 hex> ...] \n    [--wg-psk-from ~/pools/other] [--rotate-wg-psk]
```

It stores `<id>-k8s-net` again, alone, without registering the image again
(which would sign your policy set anew): the image's own measurement first,
as `register` writes it, then each `--peer-measurement` (0 to 15) and each
`--decision-plane-measurement` (1 to 8). Give the peers every time: they are
the full list. `--cluster-cidr` and `--egress-registry` keep the values
recorded at the last store when not given (a running node takes those two at
its agent's next start only). Two reasons to run it: after each deployment of
oCCAM, to give the nodes the decision plane's new measurement; and to admit
the nodes of another pool of the same cluster as WireGuard peers, by naming
that pool's measurement with `--peer-measurement` (a node refuses a peer
whose measurement its pool's network secret does not list: a SEV-SNP node
has been seen refusing the TDX node of another pool, `measurement_refused`,
until the second pool was registered naming the first as a peer and the
first pool's network secret was stored again with this command, naming the
second). It refuses, before anything is sent, a pool not
registered, a service that holds no network secret for the image, and a
split image whose releaser you have not declared stopped
(`--releaser-stopped`: the releaser reads its shares when it starts; start it
again afterwards). For a pool built by an older SDK, whose nodes pin no
key, `--legacy-unsigned` stores the value unsigned, as those nodes read it,
while you replace the pool; it is refused on a pool that pins a key. It reads the secret back, then records what it stored in
`pool.json` (`registered.net`: a record of your store, never what a node
holds). Running nodes claim the new value within the hour, or at once when
their agent restarts.

Before anything is sent, it checks that the token and the CA are of the same
cluster: the token's CA hash must be the SHA-256 of the CA file's bytes, or of
one of its certificates after the first (k3s's own rule). That check is an
early refusal, not a guarantee: k3s compares the hash itself when the node
joins.

What the node then checks on its own (nodes have joined through it; no
refusal provoked yet): before
k3s starts, it pins the CA of the join secret for its agent's life, reads
your server's `/cacerts` over TLS verified against that CA alone, and
refuses a server that CA does not certify, or a CA bundle with a certificate
your CA file does not hold; after k3s starts, it reads the CA bundle k3s
wrote for the kubelet and refuses it on the same rule. A refusal of trust
stops k3s and every pod on the node, and k3s stays stopped until the node's
oCCAM agent restarts; a server merely unreachable is retried every 5
seconds. Each refusal is one line on the node's serial console,
`occam-k8s: refused [<kind>]: ...`, naming what was refused. Put every
certificate the server will serve in `--join-ca`: an intermediate the file
lacks is refused.

`register` also declares the image's policy `image-<id>` an image of
Kubernetes nodes (occam-sdk 1.1.0; `PUT /api/v1/policies/{id}/image-kind`),
so that the service's listings show the pool's nodes as Kubernetes nodes
whatever the key mode: declared, not attested, nothing is decided on it. A
pool registered before is declared once with `occam-k8s declare-kubernetes
--pool DIR --client-secret-file F`.

### Rotate the join token

The token can change without a new image (no new measurement, the same
nodes):

```
# on your k3s server: the new token, then read it
k3s token rotate --new-token <new token>
install -m 0600 /dev/null join-token && cat /var/lib/rancher/k3s/server/node-token > join-token
# on your machine: the same server and CA files, the new token
occam-k8s join rotate --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret \
    --key tenant.pem --key-password-file tenant.pass \
    --join-server join-server --join-token join-token --join-ca join-ca.crt
occam-k8s join status --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
```

`join rotate` refuses a CA other than the one you registered (another CA is
another cluster): the token's CA hash first, then the CA file's certificates,
in order, as your nodes compare them, so give the CA file you registered (the
same certificates; their PEM line width does not matter). `register` with the
three join files on a pool already registered is held to the same rule. It
then stores the new value, reads it back and never prints the
token. Each running node claims it again within the hour and uses it at k3s's
next start; `join status` says, per node, whether its newest release of the
secret came after your rotation, as oCCAM's audit records it (not the node's
file). A k3s restarted on a node before that claim fails to join until it
comes, its pods running on. With a split image, stop the pool's releaser
first and give `--releaser-stopped`, then start it again: it reads its shares
only when it starts. That the server refuses the old token is your server's
rule; `occam-k8s` cannot check it. Each claim costs the node an attestation
and a signed release receipt per secret, every hour.

### The nodes' network

The nodes of a pool talk to each other only through WireGuard, and each node
decides **by itself** whom it admits as a peer:

- Each node's WireGuard key is born in the node and never leaves it. The
  node's oCCAM agent obtains a result whose `eat_nonce` binds the node's
  name, that key and your cluster's CA (`wg_peer_nonce`), and the node
  announces key, address and result in an annotation of its Kubernetes Node.
- That annotation is transport only. Another node admits the key after its
  own agent has verified the result: signed by a key the decision plane's
  signer evidence vouches for (AMD's root and the measurement you pinned,
  never the published key list), the nonce of that name and that key, your
  tenant, a measurement you listed as a peer, not revoked. A key the
  Kubernetes server substitutes changes the nonce and stays out.
- Pod traffic between nodes rides that tunnel (k3s's flannel in `host-gw`
  mode on the node's WireGuard interface, imposed by the node). k3s's own
  `wireguard-native` backend is not used: it takes its keys from the
  Kubernetes API, which the server controls.
- Each pair of nodes also mixes a preshared key into every WireGuard
  handshake (a pool built by this SDK version or later; not yet seen on
  running nodes): a key of its own, derived on each node (HKDF-SHA384) from
  a 32-byte root in your network secret and the pair's two WireGuard keys.
  The root reaches a node only once its agent attested, sealed with
  `secret_wrap` (ML-KEM-1024 with P-384 when the agent registered that key,
  X-Wing otherwise) and signed by your key, so a recording of today's
  traffic stays closed to someone who breaks X25519 later. `register`
  draws the root and keeps it in `image/keys/wg-psk.json` (0600; keep it as
  you keep your tenant key: whoever holds it derives every key of the
  cluster); every pool of one cluster carries the same roots (`net set
  --wg-psk-from <the other pool>`); `net set --rotate-wg-psk` adds a root
  in use two hours later (every node claims it within the hour) and the
  nodes switch at that second, by the clock the VM host gives them. A node
  of a pool built by an older SDK has no preshared key: while you replace
  such a pool, name its measurement with `--peer-without-psk` (beside
  `--peer-measurement`) in the new pool's network secret, and that link
  stays X25519 only; `upgrade` refuses to start without it. A node holding
  the root derives every pair's key of the cluster under it: a node
  compromised with its network secret opens the mesh's traffic under that
  root, as it already holds the mesh's other pins. In the key mode whole,
  oCCAM's operator can read the root, as any whole secret.
- Each node's own egress is closed but to oCCAM's control plane, your
  cluster's server, your share releaser and the registries you named (TCP,
  by address and port), plus DNS to the node's resolvers, DHCP, ICMP errors
  and the mesh's UDP port toward any address. Those destinations are names
  the node resolves through a DNS it does not trust: a resolver that lies
  opens the allowed port toward the address it names. No NTP leaves the
  node: its clock is the one the VM host gives it at boot, which the node
  does not trust either, and the results' validity windows are read on it.
- The nodes must reach each other directly on UDP port 51830, without NAT:
  each node announces as its WireGuard endpoint the local address of its
  route to your cluster's server. A node that reaches the server through a
  NAT, a tunnel or a proxy (a node on another VM host behind a port
  forward) announces an address the other nodes cannot reach, and its pods
  reach no pod of another node. In this version a pool spans one VM host's
  network: one cluster per host.
- A pod reaches the pool's pods only, and nothing outside the pool reaches a
  pod (no NodePort, no hostPort). So in this version no pod of the pool
  reaches your cluster's API or a DNS outside the pool: a CoreDNS in the
  pool cannot watch your Services nor forward a name, and the pool's pods
  have no working cluster DNS yet.
- Seen on real nodes: a node's agent refused a peer whose measurement its
  pool did not list (`occam-agent: WireGuard peer refused, ... code
  measurement_refused` on its console). A tunnel carrying pod traffic
  between two nodes has not been checked.
- A node whose Kubernetes server stops answering keeps no peer past the
  expiry of the result it was admitted on, and still hears a revocation
  (its agent verifies the peer again from the result it holds).
- What the server can still do: misroute or cut the mesh (a denial of
  service), never have a key admitted on its own. Inside one node, pod-to-pod
  traffic is not encrypted.
- What a node does not keep to its WireGuard component: any process of the
  group `occam-k8s` (every oCCAM component of the node) can have the node's
  agent attest a WireGuard key of its choice, and any caller of the agent's
  workload socket (`/run/occam/agent.sock`, `POST /attest`), which signs
  whatever nonce it is asked for, can have it attest that key for ANY node
  name of the pool: the result names no node. With a Kubernetes server that
  rewrites another node's annotation, such a process has its key admitted
  in that other node's place, inside your pool. Never relay a nonce from
  outside the node to that socket, and treat every member of `occam-k8s` as
  you treat the node.

## 3. Issue the pool's credential

```
occam-k8s credential issue --pool ~/pools/web --nodes 3 --lifetime 30d \
    --key tenant.pem --key-password-file tenant.pass --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
```

A credential scoped to the image's measurement and to N nodes, written 0600
under `credentials/`. **Each boot of a node is a new node**: three boots use
up a credential of three nodes. `occam-k8s credential revoke --pool
~/pools/web` revokes the pool's current one (`--revoke-enclaves` revokes the
nodes it admitted too).

## 4. Launch the nodes

Copy `image/` to your VM host (without `image/keys/`). The host needs the
launcher `image-guest.sh` and the profile's firmware: on the host,
`occam-host scripts --out /srv/occam/scripts` writes the launcher the SDK
carries, and `occam-firmware fetch --cp https://<domain> <the profile's
firmware> --out /srv/occam/OVMF.fd` fetches the firmware and checks its
SHA-256. Then, from your machine:

```
occam-k8s node add --pool ~/pools/web --count 3 --host root@<your VM host> \
    --host-image-dir /srv/occam/web-image --image-guest /srv/occam/scripts/image-guest.sh \
    --ovmf /srv/occam/OVMF.fd --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
```

It reaches the host over SSH in BatchMode (a key the host accepts, its host
key known; nothing interactive), checks there that the image directory holds
your pool's image and the profile's firmware, then launches one instance per
node with `image-guest.sh`: its own directory under `<host-image-dir>-instances`
(the image's files hard-linked, a fresh `data.img`), its own tap and MAC, the
enrolment credential sent through SSH's input only and shredded once the
guest has read it. When the VM host is the machine you run `occam-k8s` on,
pass `--host local`: the same scripts run there by `bash`, as root, with no
SSH. It waits for oCCAM to list each node `verified`, and stops
at the first failure. A launch that fails is cleaned up on the host at once
(the instance stopped, its tap and directory deleted) and its slot freed; a
node oCCAM does not list `verified` within `--wait-secs` keeps running,
recorded `unverified` (section 6 removes it). `--dry-run` prints every script
and runs nothing.

- **AMD SEV-SNP**: each node's tap joins the host bridge `br-snp`, which has no
  DHCP server of oCCAM's: serve DHCP there for a pool.
- **Intel TDX**: give `--bridge BR`, the host bridge each TD's tap joins
  (`image-guest.sh`'s `GUEST_NET=tap`), with DHCP or routing to the control
  plane: a TD without them is refused its keys whatever its measurement. Only
  QEMU's network backend changes, not the TD's devices: a TD launched on a
  tap has been verified to measure exactly the registered value (with the
  profile `tdx-u2510-4c-8g`; another profile or host is unverified). The
  host is prepared with `occam-host configure`
  ([check and prepare a server](../attestation-service/how-to/check-and-prepare-a-server.md)):
  `image-guest.sh` gives each TD the quote service's transport that
  `/etc/qgs.conf` names, and a TD whose quote service does not answer gets
  no quote and no keys. The profile's firmware is the `OVMF.fd` of Ubuntu's
  `ovmf 2025.02-8ubuntu3.2` (`83e3549c…d2be`), checked by its SHA-256: a
  host whose installed `ovmf` package is another version does not have it
  in `/usr/share/ovmf`.
- A split-key image: run its share releaser (`occam-image releaser`) first, or
  the nodes' disks stay locked and `node add` fails at its wait. Its nodes are
  on taps, so build it with a `--share-releaser-url` they reach (the bridge's
  address, `http://192.168.100.1:<port>` on `br-snp` for SEV-SNP): `node add`
  refuses an image built with `http://10.0.2.2:<port>`, the address of QEMU's
  user networking a single TD is given, or with a loopback, before anything
  is done.

## 5. See the pool

```
occam-k8s status --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret \
    --kubectl kubectl --kubeconfig ~/.kube/config
```

The nodes as oCCAM lists them: enclave, status, last attestation, TCB, the
measurement the newest passed result names (compared with the registered one;
the result's signature is not verified by `status`: a Relying Party verifies
with `occam.verify`), the revocations, the pool's credentials. With
`--kubectl`, what the Kubernetes API declares (`Ready`, unschedulable, the
kubelet's version), every value labelled `declared by the Kubernetes server,
not attested`, and the nodes the server declares with the oCCAM label that no
live enclave of the pool is (another image's nodes in the same cluster are
listed apart, `other_images`, never flagged). `--json` for a machine.

`status` looks for that newest passed result in a node's history a page of
100 records at a time, one request a page, and stops at ten pages: a node
with none among its newest 1000 records (about 16 hours of one attestation a
minute) is shown `no passed attestation in the newest 1000 records`, and
`no passed attestation` only when its whole history was read. The requests
count against your OAuth client's 600 a minute; `OccamClient.enclave_history`
reads further back.

## 6. Remove a node

```
occam-k8s node remove occam-image-<id>-<8 hex> --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
```

It revokes the node's enclave first (its agent is refused and exits, its local
fence stops the pods; `occam-k8s-controller`, if you run it, asks the
Kubernetes server to cordon and drain the node), then stops its instance and
removes its directory (`--keep-instance` keeps it), on the host it was
launched on, whatever host a later `node add` named (that host, read from
`pool.json`, is checked again first: a record edited there is refused before
anything is revoked). When no live node is left
it offers to revoke the pool's credential (`--revoke-credential-if-empty` does
it without asking).

A node oCCAM lists no enclave of (refused at enrolment, for instance by a
credential with no room left, or never `verified`) is stopped the same way,
nothing revoked: by its name, or by its instance's slot:

```
occam-k8s node remove --slot 3 --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
```

The host must still hold the instance; if it is gone from there (the host
itself gone, or cleaned up by hand), `--forget` records it removed without
touching any host.

A node removed does not come back on its own. But a new boot of the image
draws a new node id, which a credential with room admits: to keep an image
out, revoke its credentials and withdraw its measurement
(`withdraw_measurement.py --revoke-stale --retire-emptied`), which section 7
does for you when it replaces an image.

## 7. Upgrade the pool

A new version of k3s, or any change to the node image, is a new image and a
new measurement: a measured root is never updated in place. So the new image
is a new pool, made with sections 1 to 3 on a new directory, its image copied
to your VM host under its own directory; then `upgrade` replaces the old
pool's nodes with nodes of the new one, one at a time:

```
occam-k8s node-image build --pool ~/pools/web-2 ...                  # section 1
occam-k8s register --pool ~/pools/web-2 ... --policies policies.json  # section 2, the same files
occam-k8s credential issue --pool ~/pools/web-2 --nodes 3 ...         # section 3
occam-k8s upgrade --pool ~/pools/web --to ~/pools/web-2 --host root@<your VM host> \
    --host-image-dir /srv/occam/web-2-image --image-guest /srv/occam/scripts/image-guest.sh \
    --ovmf /srv/occam/OVMF.fd --key tenant.pem \
    --key-password-file tenant.pass --policies policies.json --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret \
    --no-wait-ready
```

For each node of the old pool: a node of the new image is launched as `node
add` launches one, oCCAM must list it `verified`, then (with `--kubectl`
instead of `--no-wait-ready`) the Kubernetes server must declare it `Ready`,
the old node is drained (best effort, never `--force`; `--no-drain` skips
it), the new node is read `verified` again, its newest passed result naming
the new image's measurement, and only then is the old node removed as
section 6 removes one. Only oCCAM's `verified` decides: `Ready` and the drain are what
the Kubernetes server declares, logged as such, and only pace the
replacement, so a server that lies can stop the upgrade, never have a node
removed without an attested replacement. One of `--kubectl` and
`--no-wait-ready` is required: without a kubectl for your cluster, pass
`--no-wait-ready`, and the replacement goes on oCCAM's `verified` alone.
`occam-k8s upgrade --pool OLD --abandon` (occam-sdk 1.1.0) gives up an
upgrade in progress while no old node has been removed yet: each replacement
it launched is removed, the old nodes untouched.

Pools have been moved this way with `--kubectl` (SEV-SNP and Intel TDX,
every step passed); `--no-wait-ready`, `--abandon` and a resumed run have
not been run yet.

Once every node is replaced, it revokes the old pool's credentials and
withdraws the old measurement: the old image's policy is retired (one-way),
its secrets are named as abandoned (they stay stored and are never released
again; the join secret among them holds your node token, so delete them with
`OccamClient.delete_secret` if they must go), the measurement leaves your
whitelist, and both signed sets are re-signed with `--key`. A secret of
another name under the old image's policy, or a live enclave of the old
measurement outside the pool, stops it there, saying why.

While it runs, both pools' share releasers run if the images are split-key.
It stops at the first failure, with the old node it was replacing intact, and
**the same command resumes** where it stopped (its state is in the old pool's
`pool.json`; a launch it did not see end is checked on the host first; a
stop between a change and its signature at the end, which leaves your
attestations or enrolments refused, is signed again by the next run and never
reported done). A new node whose console names a node the pool already holds
is refused and stopped, and so is a launch left half-way whose console names
another node of the upgrade, nothing revoked: the host is not trusted. A new
node that will never be verified (you gave it up with `node remove --pool
~/pools/web-2 --slot N`, it is recorded `failed`, or oCCAM lists it revoked:
a revoked node never attests again, a new boot of it is another node) is
stopped and recorded `failed`, and the next run launches another in its
place; the old node stays meanwhile (if it was drained for it, it stays
cordoned: `kubectl uncordon` gives it pods again). A node oCCAM lists
nowhere, `enrolled` or `stale` may still be verified: the run stops and the
next one waits for it again. One window is not resumed on its own: a run
killed after the service accepted the retirement of the old image's policy
and before `"retired": true` was written into your policy file leaves the
file unlike the service, and the next run refuses at its start; write
`"retired": true` into that policy's entry and run it again. It reads your whitelist's
rows at its start and signs no other row at the end: a row somebody wrote
during the upgrade stops it (`whitelist_unexpected`) and is never signed with
your key; check every row, then sign your whitelist yourself. Run one at a
time. Before anything, it refuses (nothing sent, nothing launched)
two pools of two tenants, two control planes, the same image, two clusters'
join secrets (`--to-another-cluster` if that is the point), a pool already
being upgraded to another one or a new pool itself being upgraded, a policy
file whose policies are not the ones the service holds or that lacks either
image's policy, a key that does not sign your policies, a whitelist you have
not signed, and a new credential without room for the nodes still to
launch. `--dry-run` prints the plan and the scripts and changes nothing.
Intel TDX nodes take `--bridge`, as in section 4; a SEV-SNP pool can be
replaced by a TDX one. Once done, `node add` on the old pool is refused (add
nodes to the new one), and `status` on the old pool shows the upgrade's line.

**The WireGuard mesh during an upgrade.** A node admits as peers only the
measurements its pool's network secret names (section 2: the image's own and
each `--peer-measurement`), read at its claim. Register the new pool with
`--peer-measurement <the old pool's measurement>` so that its nodes admit the
old ones; the old pool's running nodes do not learn the new measurement
before their next claim, so until the old nodes are gone their pods and the
new nodes' pods do not reach each other through the mesh, unless you store
the old pool's network secret again with the new measurement among its
peers (`occam-k8s net set --pool ~/pools/web --peer-measurement <the new
pool's measurement> ...`, section 2). `upgrade` checks none of this, but the
preshared keys (section 2, *The nodes' network*): it refuses to start when
the new pool's nodes would have no session with the old ones, that is, the
old pool built without preshared keys and its measurement not named with
`--peer-without-psk` in the new pool's network secret, or two pools whose
roots differ (`net set --pool <new> ... --wg-psk-from <old>`). Both
have been done in a real upgrade; pod traffic over the mesh was not checked.

## 8. A pod's attested identity

> **Status: verified in part.** The agent's pod socket and the CRI reader
> it asks are in the node image the recipe builds, with your allowlist. On a
> real cluster a pod asked its node's socket for its result, and the result
> was verified
> through the decision plane's signer evidence, its `eat_nonce` the pod nonce
> recomputed from the pod's namespace, UID, key and image digest. That check
> used `occam.k8s_binding`; `verify_pod_result` itself is tested against
> tokens in the service's shape and a stand-in of the socket, not yet run
> against a real result.

A pod is never enrolled. It asks its node's agent for a result whose
`eat_nonce` binds the cluster, its namespace and UID, a public key it holds
and the images of its running containers; the pod sends its key alone, the
node reads the rest (the caller's cgroup, the CRI, its allowlist, the join
secret). The allowlist is the one the node's NRI plugin enforces: its
measured root's, or, on a node that pins your tenant key (section 9), the
signed allowlist its agent last accepted. The pod mounts the socket's
directory read-only, and its allowlist entry names that mount:

```yaml
volumes:
  - name: occam-pod
    hostPath: {path: /run/occam-pod, type: Directory}
containers:
  - name: app
    volumeMounts: [{name: occam-pod, mountPath: /run/occam-pod, readOnly: true}]
```

```python
# in the pod
from occam.k8s_pod import request_pod_attestation
answer = request_pod_attestation(my_key_spki_der)       # POST /pod-attest

# at your Relying Party, with the decision plane's key verified first
from occam.k8s_pod import verify_pod_result
v = verify_pod_result(answer.attestation_jwt, signer=signer, issuer=ISSUER, audience=AUDIENCE,
                      cluster_ca_der=CLUSTER_CA_DER, namespace="inference", pod_uid=POD_UID,
                      pod_key_spki_der=my_key_spki_der, images=["sha256:..."],
                      node_measurements=[NODE_MEASUREMENT], snp_tcb_floor="1,0,10,71")
```

`verify_pod_result` recomputes the nonce, verifies the token with the one
key whose evidence held, requires `pass`, the node's measurement, your
SEV-SNP floor (or Intel's `UpToDate` for a TDX node) and a result not
revoked, asked live. What it does not prove: the namespace and the UID are
the Kubernetes server's (declared, bound by the node); your SEV-SNP floor
is held to `committed` and, when the result names it, to `signing`, the TCB
level of the key that signed the node's report (with occam-sdk 1.1.0 and a
service that names it; `committed` only otherwise); and the pod's possession of its key is for
you to prove, with a challenge it signs. `examples/k8s_pod_identity.py`
does both ends.

## 9. Sign the allowlist your nodes enforce

*Built and tested against stand-ins of the service; the service's half (its
agent route, `GET /v1/policy-set`) is in service. Nodes pin a tenant key and
run their pods; no signed allowlist has been set or enforced on one yet
(`allowlist set` not yet run against the service).*

Each node admits only the containers an allowlist describes
(`occam-k8s-allowlist/v1`): the one you sign into the image's policy, or,
while that policy carries none, the allowlist in the node's measured root,
which the node's agent then names explicitly. Every node pins your tenant
key, when you build its image:

```
occam-k8s node-image build --pool ~/pools/web ... \
    --policy-signer <your key's RFC 7638 thumbprint> --policy-min-epoch <the set's epoch in force>
```

The recipe writes both into `/etc/occam-k8s/k8s-policy.env`, measured with the
node. Then sign the allowlist into the image's policy `image-<id>`:

```
occam-k8s allowlist set --pool ~/pools/web --allowlist allowlist.json \
    --policies policies.json --key tenant.pem --client-id occam-<your tenant> --client-secret-file client_secret
```

It first checks the file against the node's own schema (the NRI plugin's
`allowlist.schema.json`, packaged in the SDK): a key the plugin does not
know, a field missing or of the wrong type stops it with nothing sent, since
a signed allowlist the nodes cannot load makes every one of them refuse every
new container. It then writes the allowlist, in its canonical form, into your policies file and
into the service, compares the digests the service stores with your file's
(a difference stops before anything is signed), then signs the set at the
next epoch. `--clear` takes it out; `register --allowlist FILE` does the same
right after the registration. A pool whose nodes pin no key (built by an
older SDK without `--policy-signer`) is refused: they never read a signed
allowlist.

Each node's agent reads the signed set at every heartbeat and trusts nothing
the service sends: the signature must verify under the key the node pins,
the epoch must not be below its own floor, and the policy is the one its
measured image id names. Only then does it hand the allowlist to the node's
NRI plugin; until it has, a pinned node refuses every container. The
allowlist is stored in clear by the service, which serves it to the nodes:
put no secret in it (application secrets go to pods another way).

Not covered: at the first load after a boot, an operator between the node and the control plane
can serve an older set you signed, at an epoch not below the minimum the node
pins, until a newer one reaches the node; and **that operator can hold a
newer allowlist back indefinitely** by blocking the node's requests for the
signed set while the node keeps attesting: the node keeps the allowlist it
has, with no time bound. Removing a compromised image from the allowlist can
therefore stay without effect without your seeing it. Its only signs today
are the agent's warnings in the node's journal; a freshness bound, or the
result's policy digest verified by the agent, are proposed to close it, not
built.

## What your workload must do on these nodes

The Kubernetes server is not trusted, so the node refuses what it could use
to reach into a pod (built and tested; the first rule verified on real
nodes, the others not provoked yet):

- every container of the pod is described by an entry of your allowlist, or
  it is not created;
- probes are `httpGet`, `tcpSocket` or `grpc`: an `exec` probe and an `exec`
  `postStart` or `preStop` hook fail, since they run a command inside the
  container (the node refuses every such exec, as it refuses `kubectl exec`
  and `kubectl cp`);
- `kubectl attach`, `port-forward`, `logs` and `debug` do not work: the
  kubelet's debug handlers are off. The node's own lines (its agent, k3s,
  the fence, the module latch) are on its serial console; a container's
  output stays inside the node, read by none of these commands;
- the pod names no RuntimeClass;
- a volume whose filesystem needs a kernel module the node did not load
  before its modules were locked (an NFS volume, for example) does not
  mount;
- the server can still stop any pod, and reach a pod's ports over the
  network (`kubectl port-forward` does not, a Service or the API server's
  proxy does): authenticate what your pods serve.

The node's kernel is your base's (the reference base's by default): its PCI
hotplug options are recorded in `node.qcow2.k8s-node.json`, never refused;
Ubuntu's generic kernel is expected to compile PCI hotplug in, and a base
whose kernel leaves it out is yours to bring.

## 10. A pod's secrets

*(Verified on a real cluster (AMD SEV-SNP, a whole-key pool): a secret
stored with `pod-secret put`, signed, read by a pod through the node's CSI
driver in front of a real kubelet; replaced with `--replace` and read by a
new pod; an unsigned value and the first value signed again at its old epoch
each refused by the node, the pod reading nothing. Not verified yet: a split
pool, a pod outside its secret volume's condition, the volume unmounted by
the fence.)*

A pod's secret is stored by the service under `<image id>-pod-<NAME>`, bound
to the pool's image policy, whole or, for a split image, as a share whose
other half stays with you:

```
occam-k8s pod-secret put    --pool ~/pools/web --name db-password --file ./db-password \
    --key ~/.occam/tenant.pem --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
occam-k8s pod-secret list   --pool ~/pools/web --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
occam-k8s pod-secret delete --pool ~/pools/web --name db-password --client-id occam-<your tenant> --client-secret-file ~/.occam/client_secret
```

`put` reads the secret back before it says so; your file is never shredded. In
split mode your share is written to `<pool>/image/keys/pod-<NAME>.kept` only
once the service holds its own, and `put` prints the `--share` line your
releaser needs. Stored per image: a new image needs its pod secrets stored
again. The service keeps one value per name, no version history.

**Signed by your key.** `put` signs the value with your
tenant key (`--key`, the key your pool's nodes pin) for the pool's image and
that secret's name, at a number (its epoch) above the last one you signed for
that name. A node takes the secret only so signed, and refuses a value
signed at a lower number than the one it already took: neither oCCAM nor the
host can hand your pod a value of their own, nor an older value you replaced.
A node's first mount of a name takes any value you signed for it. A pool
built before this version is refused a signed value (its nodes would hand
your pod the signed envelope): `put --legacy-unsigned`, without `--key`,
stores it unsigned while you replace that pool (`occam-k8s upgrade`). A signed
value is at most about 48 KiB.

**Replacing a secret.** In whole mode a new `put` replaces it. In split mode
a new `put` of a name that exists (the service lists it, or your `.kept` is
there) is refused unless you pass `--replace`: the pool's releaser
(`occam-share-releaser`) reads its `--share` files only when it starts, so
until it restarts it serves your old share, and a node mounting the secret
combines it with the service's new one into wrong bytes, with no error. Stop
the releaser, run `put --replace`, then start the releaser again (`put
--replace` says so before it stores anything, and again after).

The node decides who receives it, from its measured allowlist, never from the
Kubernetes server: a secret volume lists the secrets, their file names and
modes, and is mounted by an allowlist entry (so by an image digest):

```json
"secret_volumes": [{"id": "db-credentials",
                    "secrets": [{"name": "db-password", "path": "password", "mode": "0400"}],
                    "namespaces": ["prod"], "service_accounts": ["prod/app"]}]
```

```json
{"destination": "/var/run/secrets/db", "kind": "csi", "name": "db",
 "secret_volume": "db-credentials", "read_only": true}
```

and the pod names the node's CSI driver and the secret volume in an inline
volume, nothing else (no SecretProviderClass):

```yaml
volumes:
  - name: db
    csi:
      driver: secrets.occam.ovhcloud.com
      readOnly: true
      volumeAttributes:
        secretVolume: db-credentials
```

Your cluster needs the driver's `CSIDriver` object once, which you apply
yourself (no `occam-k8s` command writes to the Kubernetes API):

```
occam-k8s csi-driver manifest | kubectl apply -f -
```

It is an object of the Kubernetes server, which you do not trust: whatever
the server changes in it makes mounts fail (a service-account token handed
to the driver, a mount option, the object removed) or, with `podInfoOnMount`
false, lets the server write the pod's namespace and service account into the
pod's volume attributes itself, which it chooses anyway; it never hands a
secret to another pod, the pod's UID being taken from the path the node's
kubelet writes.

**Who in the container can read them.** The files belong to root
(`root:root`): a `0400` secret is readable by a container running as uid 0
only, `0440` by uid 0 or group 0, `0444` by any user. If your container runs
as another user, give its secrets `0444` in the allowlist (the volume is
mounted for that one pod only, read-only, in memory). Choosing the files'
owner in the allowlist is not offered.

`namespaces` and `service_accounts` only narrow: the Kubernetes server
chooses both, so they never admit a pod on their own. Each request is audited
(`secret.pod_release_requested`) before any secret is claimed, a refusal of
the node too.

**A new allowlist and the pods already running.** A mounted volume carries the
SHA-256 of the allowlist the node enforced when it was mounted, and the node
refuses to start a container on a volume mounted under another allowlist. A
container that restarts in the same pod does not mount again, so after
`occam-k8s allowlist set` (a new signed epoch) or a node image with another
allowlist, every container of a pod that mounts a secret volume is refused at
its next start, until the pod is recreated (`kubectl delete pod`, or a
rollout): recreate those pods after each allowlist change. Nothing leaks: the
refusal is the node's, closed.

The driver is the node's own, in its measured root: the upstream Secrets
Store CSI driver is not used, since it can copy a mounted secret into a
Kubernetes Secret the server reads, which no setting turns off. The node
mounts a secret volume read-only in memory and removes it when the pod
stops. A replaced secret reaches a pod when the pod is recreated (no
rotation). The node image carries your allowlist and the NRI plugin in its
root, and refuses every exec into a container (section 1), so a command the
server has the kubelet run in a container cannot read the secrets it mounts
(built and tested; that refusal not provoked in a node yet).

## What this page does not cover yet

- A GPU node: waits for the hardware.
- A pod as its own enclave (its own confidential VM): not planned; a
  sensitive pod gets a node of its own (section *cK8S, in one paragraph*).
- What remains to observe: see the status note at the top.
