"""The join secret of a confidential Kubernetes node, and the node's reader of
it.

The node is the enclave, and the
Kubernetes server is outside every enclave and not trusted. What lets a node
join is an application secret the tenant stores, ``<image id>-k8s-join``,
which the node's oCCAM agent claims once it has enrolled and attested
(``occam-image build --secret k8s-join=/run/occam/secrets/k8s-join``) and
writes into its RuntimeDirectory. This module is the ONE implementation of that
file's format, used on both ends: the SDK writes it (:func:`render`, for
``occam-k8s register``), and the k8s-node recipe copies these very
bytes into the node's measured root as ``/usr/lib/occam-k8s/k8s_join.py``,
whose ``exec-k3s`` (:func:`exec_k3s`) reads it and starts k3s. Standard
library only, no import of ``occam``: the node runs it as ``python3 -I``.

The format (ASCII, LF only, at most :data:`MAX_BYTES`), four parts in order::

    OCCAM-K8S-JOIN/1
    server=https://<host>:<port>
    token=K10<64 lowercase hex>::<credentials>
    -----BEGIN CERTIFICATE-----
    ...                              (1 to MAX_CERTS blocks)
    -----END CERTIFICATE-----
    END

The token MUST carry the cluster CA's hash (k3s's secure form,
``pkg/clientaccess/token.go:29-30`` and ``:223-257`` at v1.37.1+k3s1): without
it k3s trusts the first CA a server hands it and only warns
(``validateCAHash``, ``:392-408``). This module does not recompute that hash:
k3s compares it, and a second reading of k3s's format is a second chance to
misread it. So nothing here holds the token's
hash to the CA stored beside it: :func:`render` writes what the tenant gives.
The CA certificates are written to ``/run/occam-k3s/cluster-ca.pem``, which
``occam-k3s-agent.service`` gives k3s as its only roots for the join
(held for the join only, and only as far as the two agree): the
join reaches a server the stored CA certifies, or one whose ``/cacerts``
bundle has the token's hash (``getCACerts``, ``:412-439``, downloads that
bundle unverified when the stored CA does not certify the server, then
compares its hash, ``validateCACerts``, ``:154-157``). The tenant takes the
token and the CA from the same server (``node-token`` and ``server-ca.crt``);
``occam-k8s register`` holds the token's hash to the CA file before it stores
anything. The certificates are checked as PEM blocks of DER that
opens a SEQUENCE, not parsed as X.509 (k3s and Go's crypto/x509 do that).

The server's CA, held by the node
---------------------------------

After the join, k3s fetches ``/v1-k3s/server-ca.crt`` from the server at
every start and writes the body as sent to
``/var/lib/rancher/k3s/agent/server-ca.crt`` (``getHostFile``,
``pkg/agent/config/config.go:275-285``, called at ``:474-475`` from ``get``,
whose ``ParseAndValidateToken`` at ``:446`` runs at every start, at
v1.37.1+k3s1): the root of the kubeconfigs of the kubelet, kube-proxy and
k3s's controller. The server chooses that bundle (``File(ServerCA)``,
``pkg/server/handlers/router.go:42``, on the authenticated router; the
unauthenticated ``/cacerts``, ``:69``, serves the same file through
``CACerts``, ``handlers.go:36-50``, read once and kept). So the node holds it
twice, each certificate of a bundle required to be one the join secret pins
(:func:`ca_bundle_problem`: an inclusion of DER sets, at least one, nothing
but PEM certificate blocks, closed on any doubt):

- before k3s, :func:`exec_k3s` reads ``/cacerts`` itself
  (:func:`fetch_cacerts`: TLS verified against the pinned CA alone, the
  server's name or address checked) and refuses a server the pinned CA does
  not certify, or a bundle wider than the pin; it removes the previous
  ``server-ca.crt`` so that k3s's write is a creation and no older bundle
  stays;
- after, ``occam-k8s-ca-check.path`` (``PathChanged=`` on that file) runs
  ``k8s_join.py ca-check`` (:func:`ca_check`), which reads what k3s wrote.

A refusal of trust (``server-unverified``, ``server-ca-widened``,
``server-ca-written``, ``join-ca-changed``) starts
``occam-k8s-refuse.service``, which kills k3s and every pod
(``occam-k8s-fence.sh refuse``), and leaves a marker in
:data:`STATE_DIR`, under the agent's RuntimeDirectory: until the agent
restarts, every start of k3s is refused at once (``refused-this-run``). The
cluster CA is pinned for the agent's life at k3s's first start
(:data:`STATE_DIR`): a join secret refreshed with another CA is refused
(``join-ca-changed``), another CA being another cluster. "Another CA" is one
rule, :func:`ca_digest` (the SHA-256 of the CA's certificates' DER, in order,
each with its length), which ``occam-k8s register`` and ``occam-k8s join
rotate`` record and hold a new join secret to before they send it (the
token's hash alone is not enough: a bundle of several certificates keeps it
while its bytes change). The two other
readers of the join secret's CA hold to the pin too: :func:`net_config`
gives ``occam-k8s-wg`` the pinned CA (the cluster id of the WireGuard mesh)
once k3s has started, and the agent's pod socket takes the cluster id of a
pod's identity from the pin (``OCCAM_POD_JOIN_PIN``), so that neither names
another cluster than the one k3s and the kubelet trust. Every refusal is a
line ``occam-k8s: refused [<kind>]: <sentence>: <detail>`` on the console and
an exit code, the closed list :data:`REFUSALS`.

What it does not hold: the window between k3s's write and the check (an
inotify event, then a Python start), in which
the kubelet may already speak to the server (no container runs without the
NRI allowlist); ``client-ca.crt``, the CA the server
authenticates itself with to the kubelet, which the server chooses too (the
kubelet's debug handlers are off); and the token's refusal once rotated,
which the server decides.

The network secret
------------------

A second application secret, ``<image id>-k8s-net`` (``occam-image build
--secret k8s-net=/run/occam/secrets/k8s-net``), carries what the node's
WireGuard component (``occam-k8s-wg``) pins: the decision-plane measurements
whose signer evidence it accepts, the measurements it accepts for a peer, the
cluster's pod network and the registries its egress rules allow. Its format,
also one implementation here (:func:`parse_net`, :func:`render_net`), ASCII
and LF only, at most :data:`NET_MAX_BYTES`, its lines in this order::

    OCCAM-K8S-NET/2
    decision-plane=<96 lowercase hex>      (1 to 8, no duplicate)
    peer=<96 lowercase hex>                (1 to 16, no duplicate)
    peer-without-psk=<96 lowercase hex>    (0 to 15: a peer= line, never the first)
    cluster-cidr=<IPv4 network>            (exactly 1, prefix 8 to 24, no host bit)
    registry=<host>[:<port>]               (0 to 16, no duplicate)
    wg-psk=<epoch> <from> <64 lowercase hex>   (1 to 2)
    END

The ``wg-psk=`` lines are the roots of the mesh's WireGuard preshared keys:
a 32-byte random root each, its epoch (1 to 2^63 - 1) and the
Unix time it starts (``from``), the epochs and the froms going up. Each pair
of nodes derives its own key from the root in use
(``occam-k8s-wg``'s package ``internal/wgpsk``, the one implementation), so a
recording of the mesh's traffic stays closed to an attacker who later breaks
X25519 as long as the root does: it reaches the node only sealed with
``secret_wrap`` (v3, ML-KEM-1024 with P-384, or v2, X-Wing) and signed by the
tenant. A ``peer-without-psk=`` line names a peer measurement the node sets
without a preshared key: a pool built before the preshared keys, whose nodes have none,
while ``occam-k8s upgrade`` replaces it. ``OCCAM-K8S-NET/1`` (no such lines)
is what a pool built before the preshared keys reads: :func:`render_net` still writes it
for such a pool, and :func:`net_config` refuses it (``net-no-psk``).

Why a second secret, not lines of the join secret: it changes at every
deployment of oCCAM, which moves the decision plane's measurement, while the
k3s token does not; ``occam-k8s register --decision-plane-measurement`` stores
it again alone (a running node reads it at its next claim). What it
does not prove: it is delivered under the image's policy and is not measured,
so it is the tenant's statement of what to trust, as the join secret is; a
peer measurement it names admits that build, nothing more.

``k8s_join.py net-config`` (:func:`net_config`) reads the agent's
``/etc/occam/agent.env``, this boot's ``/run/occam-image/agent.env``, the join
secret and the network secret, and writes for ``occam-k8s-wg`` one canonical
JSON object on stdout; the cluster CA travels as the DER of its ONE
certificate (:func:`single_ca_der`), the input of
``occam_shared::k8s_binding::cluster_id``, which this module does not compute.

The agent claims both secrets again every hour
(``53-occam-k8s-refresh.conf``), and ``occam-k8s-net-refresh.path`` restarts
``occam-k8s-wg`` when the network secret changes: its ``decision-plane=``,
``peer=``, ``peer-without-psk=`` and ``wg-psk=`` lines are taken at once (the restarted component forgets every
peer and admits them again, one pass later), its ``cluster-cidr=`` and
``registry=`` lines at the agent's next start, :func:`net_config` keeping
those of its first read since then (:data:`NET_PIN_FILE`, under
``occam-k8s-net.service``'s RuntimeDirectory, gone with it when the agent
stops), since flannel and the egress rules were set from them.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import ssl
import subprocess
import sys
import time
from dataclasses import dataclass
from urllib.parse import urlsplit

HEADER = "OCCAM-K8S-JOIN/1"
JOIN_PATH = "/run/occam/secrets/k8s-join"
NODE_ENV = "/etc/occam-k8s/k8s-node.env"
IMAGE_AGENT_ENV = "/run/occam-image/agent.env"
OUT_DIR = "/run/occam-k3s"
TOKEN_FILE = OUT_DIR + "/token"
CA_FILE = OUT_DIR + "/cluster-ca.pem"
K3S = "/usr/local/bin/k3s"
K3S_CONFIG = "/etc/occam-k8s/k3s-agent.yaml"
#: The exit status that stops systemd from restarting k3s
#: (``RestartPreventExitStatus=78``, EX_CONFIG): a join that cannot be made.
EXIT_CONFIG = 78
#: The exit status of a refusal that may pass: the server
#: unreachable, a state file not written. ``Restart=always`` starts k3s
#: again 5 s later (``RestartSec=5``).
EXIT_TRANSIENT = 1
#: The file k3s writes the server's CA bundle to at every start, the root
#: of the kubelet's kubeconfig (``pkg/agent/config/config.go:474-475`` at
#: v1.37.1+k3s1, the default data directory): held by :func:`ca_check`.
K3S_SERVER_CA = "/var/lib/rancher/k3s/agent/server-ca.crt"
#: The node's join state, under the oCCAM agent's RuntimeDirectory
#: (``RuntimeDirectory=occam``, no ``RuntimeDirectoryPreserve``): removed
#: whenever the agent stops, so it lasts the agent's life, and the NRI
#: plugin's ``fixedProtected`` already keeps ``/run/occam`` out of every pod.
STATE_DIR = "/run/occam/k8s-join"
#: The cluster CA pinned at k3s's first start since the agent started.
PIN_NAME = "cluster-ca.pem"
#: Its path, which :func:`net_config` and the agent's pod socket
#: (``OCCAM_POD_JOIN_PIN``, the recipe's drop-in
#: ``51-occam-k8s-pod-socket.conf``) read.
PIN_FILE = STATE_DIR + "/" + PIN_NAME
#: The marker of a refusal of trust: k3s stays stopped until the agent
#: restarts (``refused-this-run``). It holds the refusal's line, never the
#: token.
REFUSED_NAME = "refused"
#: The unit a refusal of trust starts: ``occam-k8s-fence.sh refuse``.
REFUSE_UNIT = "occam-k8s-refuse.service"
SYSTEMCTL = "/bin/systemctl"
#: Seconds :func:`fetch_cacerts` gives the server.
CACERTS_TIMEOUT = 10
#: Reads :func:`ca_check` makes, a second apart, until two give the same
#: bytes: the check may start while k3s is still writing the file.
SETTLE_READS = 3
MAX_BYTES = 65536
MAX_CERTS = 8
INCOMPLETE_WAIT_SECS = 10
#: The node's Kubernetes name: the agent's ``OCCAM_NODE_ID`` unchanged, which
#: the image's init draws at every boot. The
#: same pattern as ``occam.k8s_controller.NODE_NAME_PATTERN`` (a test holds
#: them equal), the revocation controller reading the name back from it.
NODE_ID_RE = r"occam-image-[0-9a-f]{12}-[0-9a-f]{8}"
#: k3s's secure token, ``K10<sha256 of the CA, hex>::<credentials>``.
TOKEN_RE = r"K10[0-9a-f]{64}::[\x21-\x7e]+"
_CREDS_USER = re.compile(r"[\x21-\x39\x3b-\x7e]+:[\x21-\x7e]+")
_CREDS_BOOTSTRAP = re.compile(r"[a-z0-9]{6}\.[a-z0-9]{16}")
_HOST = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?")
_BEGIN = "-----BEGIN CERTIFICATE-----"
_END = "-----END CERTIFICATE-----"

NET_HEADER = "OCCAM-K8S-NET/1"
#: The network secret with the WireGuard preshared key roots, the
#: only one :func:`net_config` accepts.
NET_HEADER_V2 = "OCCAM-K8S-NET/2"
#: The most ``wg-psk=`` lines: the root in use and the next one.
NET_MAX_WG_PSK = 2
NET_PATH = "/run/occam/secrets/k8s-net"
NET_MAX_BYTES = 4096
#: The agent's measured environment, where ``OCCAM_CP_ENDPOINT`` is.
AGENT_ENV = "/etc/occam/agent.env"
#: The network secret's lines set when flannel and the egress rules were:
#: the ``cluster-cidr=`` and ``registry=`` lines of
#: :func:`net_config`'s first read since ``occam-k8s-net.service`` started,
#: in that unit's RuntimeDirectory (gone when it stops, with the agent it is
#: bound to), which ``occam-k8s-wg.service``, root, writes too.
NET_PIN_FILE = "/run/occam-k8s-net/net-boot.json"
NET_MAX_DECISION_PLANE = 8
NET_MAX_PEERS = 16
NET_MAX_REGISTRIES = 16
_MEASUREMENT = re.compile(r"[0-9a-f]{96}")
_NET_ORDER = ("decision-plane", "peer", "cluster-cidr", "registry")
_NET_ORDER_V2 = ("decision-plane", "peer", "peer-without-psk", "cluster-cidr", "registry", "wg-psk")
_WG_PSK = re.compile(r"([1-9][0-9]{0,18}) (0|[1-9][0-9]{0,18}) ([0-9a-f]{64})")


#: Every refusal of ``k8s_join.py``: ``kind`` ->
#: (exit status, the subcommand that gives it, whether it fences the node,
#: the sentence), a closed list. A fencing refusal is a refusal of trust: it
#: starts :data:`REFUSE_UNIT` and leaves the marker that keeps k3s stopped
#: until the agent restarts.
REFUSALS: dict[str, tuple[int, str, bool, str]] = {
    "role": (EXIT_CONFIG, "exec-k3s", False, "this recipe runs the agent role only (v1)"),
    "node-env-unreadable": (EXIT_CONFIG, "exec-k3s", False, "/etc/occam-k8s/k8s-node.env cannot be read"),
    "image-env-unreadable": (EXIT_CONFIG, "exec-k3s, net-config", False,
                             "this boot's /run/occam-image/agent.env cannot be read: no node id from /init"),
    "node-id": (EXIT_CONFIG, "exec-k3s, net-config", False, "the node id is not occam-image-<12 hex>-<8 hex>"),
    "join-missing": (EXIT_CONFIG, "exec-k3s, net-config", False,
                     "the join secret is missing or incomplete after 10 s: the oCCAM agent has not written "
                     "<image id>-k8s-join"),
    "join-unreadable": (EXIT_CONFIG, "exec-k3s, net-config", False, "the join secret cannot be read"),
    "join-invalid": (EXIT_CONFIG, "exec-k3s, net-config", False,
                     "the join secret is not an OCCAM-K8S-JOIN/1 file this node accepts"),
    "refused-this-run": (EXIT_CONFIG, "exec-k3s", False,
                         "a refusal of trust was recorded since the oCCAM agent started: k3s stays stopped until "
                         "the agent restarts"),
    "join-ca-changed": (EXIT_CONFIG, "exec-k3s", True,
                        "the join secret names another cluster CA than the one pinned since the oCCAM agent "
                        "started: another CA is another cluster"),
    "state-unwritable": (EXIT_TRANSIENT, "exec-k3s", False,
                         "the node's join state under /run/occam/k8s-join cannot be written: k3s starts again in 5 s"),
    "server-unverified": (EXIT_CONFIG, "exec-k3s", True,
                          "the server's TLS certificate is not one the pinned cluster CA certifies for the server's "
                          "address"),
    "server-unreachable": (EXIT_TRANSIENT, "exec-k3s", False,
                           "the server's /cacerts could not be read (no connection, a time-out, a TLS failure other "
                           "than the certificate's, a status other than 200): k3s starts again in 5 s"),
    "server-ca-widened": (EXIT_CONFIG, "exec-k3s", True,
                          "the server's /cacerts holds a certificate the join secret does not pin"),
    "server-ca-stale": (EXIT_TRANSIENT, "exec-k3s", False,
                        "the previous server-ca.crt could not be removed before k3s starts: k3s starts again in 5 s"),
    "server-ca-written": (EXIT_CONFIG, "ca-check", True,
                          "the server-ca.crt k3s wrote holds a certificate the join secret does not pin, or no "
                          "cluster CA was pinned"),
    "agent-env-unreadable": (EXIT_CONFIG, "net-config", False, "/etc/occam/agent.env cannot be read"),
    "cp-endpoint": (EXIT_CONFIG, "net-config", False, "OCCAM_CP_ENDPOINT is not an https URL"),
    "net-missing": (EXIT_CONFIG, "net-config", False,
                    "the network secret is missing, unreadable or incomplete after 10 s: the oCCAM agent has not "
                    "written <image id>-k8s-net"),
    "net-invalid": (EXIT_CONFIG, "net-config", False,
                    "the network secret is not an OCCAM-K8S-NET file this node accepts"),
    "net-no-psk": (EXIT_CONFIG, "net-config", False,
                   "the network secret is OCCAM-K8S-NET/1, with no WireGuard preshared key root: this node "
                   "requires OCCAM-K8S-NET/2 (occam-k8s net set on a pool built with the preshared keys)"),
    "join-not-one-ca": (EXIT_CONFIG, "net-config", False,
                        "the WireGuard mesh needs exactly one cluster CA certificate (the cluster id is the SHA-256 "
                        "of one certificate)"),
    "net-pin-unreadable": (EXIT_CONFIG, "net-config", False,
                           "the network lines kept since occam-k8s-net started cannot be read or written"),
    "ca-pin-unreadable": (EXIT_CONFIG, "net-config", False,
                          "the cluster CA pinned since the oCCAM agent started cannot be read as PEM certificates"),
}


def _start_refuse(say=None) -> None:
    """Start :data:`REFUSE_UNIT` without waiting for it: it kills k3s, the
    unit this process may be part of."""
    try:
        subprocess.run([SYSTEMCTL, "start", "--no-block", REFUSE_UNIT], check=False, timeout=30)
    except (OSError, subprocess.SubprocessError) as e:
        (say or _say)(f"FATAL: {REFUSE_UNIT} could not be started ({e}): stop the node")


def _refuse(kind: str, detail: str, *, say, state: str | None = None, start_refuse=None) -> int:
    """Say the refusal ``kind`` with ``detail`` (never the token), and return
    its exit status; for a fencing kind, write the marker under ``state``
    first, then start the fence's refusal."""
    code, _step, fenced, sentence = REFUSALS[kind]
    line = f"refused [{kind}]: {sentence}" + (f": {detail}" if detail else "")
    say(line)
    if fenced:
        if state is not None:
            try:
                os.makedirs(state, 0o700, exist_ok=True)
                _write(os.path.join(state, REFUSED_NAME), (line + "\n").encode("ascii", "replace"), 0o600)
            except OSError as e:
                say(f"the refusal could not be recorded in {state} ({e.strerror}): the fence runs anyway")
        (start_refuse or _start_refuse)()
    return code


@dataclass(frozen=True)
class Join:
    """A join secret as parsed: the server's URL, the token, and the cluster
    CA as the PEM bytes written to :data:`CA_FILE`."""

    server: str
    token: str
    ca_pem: bytes


class JoinRefused(Exception):
    """The file is complete and not a join secret this node accepts."""


class JoinIncomplete(Exception):
    """The file has no ``END`` line yet: the agent may still be writing it
    (it creates the file, then writes its bytes)."""


def _check_server(value: str) -> str:
    try:
        u = urlsplit(value)
        port = u.port
    except ValueError as e:
        raise JoinRefused(f"server {value!r}: not a URL ({e})") from None
    if u.scheme != "https":
        raise JoinRefused(f"server {value!r}: https only")
    if u.username is not None or u.password is not None:
        raise JoinRefused(f"server {value!r}: no user information")
    host = u.hostname or ""
    if not host:
        raise JoinRefused(f"server {value!r}: no host")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if _HOST.fullmatch(host) is None:
            raise JoinRefused(f"server {value!r}: the host is neither an address nor a DNS name") from None
    if port is None or not 1 <= port <= 65535:
        raise JoinRefused(f"server {value!r}: an explicit port, 1 to 65535")
    if u.path or u.query or u.fragment:
        raise JoinRefused(f"server {value!r}: no path, query or fragment")
    return value


def _check_token(value: str) -> str:
    if re.fullmatch(TOKEN_RE, value) is None:
        raise JoinRefused("token: not k3s's secure form K10<64 lowercase hex>::<credentials> "
                          "(the CA's hash is required)")
    creds = value.split("::", 1)[1]
    if _CREDS_USER.fullmatch(creds) is None and _CREDS_BOOTSTRAP.fullmatch(creds) is None:
        raise JoinRefused("token: the credentials are neither <user>:<password> nor a bootstrap token")
    return value


def _pem_der_list(lines: list[str]) -> list[bytes]:
    """The DER of each PEM certificate block of ``lines``, which must be such
    blocks and nothing else, 1 to :data:`MAX_CERTS`; :class:`JoinRefused`
    naming the rule otherwise."""
    if not lines:
        raise JoinRefused("no CA certificate")
    ders: list[bytes] = []
    blocks = 0
    i = 0
    while i < len(lines):
        if lines[i] != _BEGIN:
            raise JoinRefused(f"line {lines[i][:40]!r}: only {_BEGIN} blocks may follow the token")
        try:
            j = lines.index(_END, i + 1)
        except ValueError:
            raise JoinRefused("a certificate block has no end line") from None
        body = lines[i + 1:j]
        if not body:
            raise JoinRefused(f"certificate {blocks + 1}: an empty body")
        try:
            der = base64.b64decode("".join(body), validate=True)
        except ValueError:
            raise JoinRefused(f"certificate {blocks + 1}: invalid base64") from None
        if not der or der[0] != 0x30:
            raise JoinRefused(f"certificate {blocks + 1}: not DER (a SEQUENCE)")
        blocks += 1
        if blocks > MAX_CERTS:
            raise JoinRefused(f"more than {MAX_CERTS} CA certificates")
        ders.append(der)
        i = j + 1
    return ders


def _check_certs(lines: list[str]) -> bytes:
    _pem_der_list(lines)
    return ("\n".join(lines) + "\n").encode("ascii")


def _pem_ders(pem: bytes) -> list[bytes]:
    """The DER of each certificate of ``pem`` (PEM CERTIFICATE blocks and
    empty lines, nothing else), in order; :class:`JoinRefused` otherwise."""
    try:
        text = pem.decode("ascii")
    except UnicodeDecodeError:
        raise JoinRefused("not ASCII") from None
    return _pem_der_list([ln for ln in text.replace("\r\n", "\n").split("\n") if ln])


def ca_digest(ca_pem: bytes) -> str:
    """The identity of a cluster CA: the SHA-256, 64 lowercase hex,
    of each certificate's DER in order, each preceded by its length as four
    big-endian bytes. Two join secrets name the same cluster CA when, and
    only when, their digests are equal: the node compares its pin to a new
    join secret's CA by it (``join-ca-changed``), and ``occam-k8s register``
    and ``join rotate`` record it (``registered.join_ca_digest``) and refuse
    a new join secret whose digest differs before anything is sent, so that
    the SDK never stores a CA the node would refuse. The order counts: the
    first certificate is the cluster id's. Not k3s's token hash,
    which a bundle of several certificates keeps while the bundle changes.
    :class:`JoinRefused` when ``ca_pem`` is not PEM certificates."""
    h = hashlib.sha256()
    for der in _pem_ders(ca_pem):
        h.update(len(der).to_bytes(4, "big"))
        h.update(der)
    return h.hexdigest()


def _same_ca(pinned: bytes, ca_pem: bytes) -> bool:
    """Whether ``ca_pem`` is the CA ``pinned`` holds (:func:`ca_digest`);
    False when either is not PEM certificates: closed on doubt."""
    try:
        return ca_digest(pinned) == ca_digest(ca_pem)
    except JoinRefused:
        return False


def ca_bundle_problem(pinned_pem: bytes, bundle: bytes) -> str | None:
    """Why ``bundle`` (a CA bundle a server served or k3s wrote) is not held
    by the CA the join secret pins (``pinned_pem``, its PEM blocks), or None:
    printable ASCII and LF only, PEM certificate blocks and empty lines and
    nothing else, 1 to :data:`MAX_CERTS` of them, each certificate's DER
    one of the pinned certificates'. Closed on any
    doubt: a bundle that carries an intermediate the pin lacks is refused."""
    if len(bundle) > MAX_BYTES:
        return f"more than {MAX_BYTES} bytes"
    if any(b < 0x20 and b != 0x0A or b > 0x7E for b in bundle):
        return "only printable ASCII and LF (no CR, TAB, NUL or non-ASCII byte)"
    try:
        ders = _pem_der_list([ln for ln in bundle.decode("ascii").split("\n") if ln])
        pinned = set(_pem_der_list([ln for ln in pinned_pem.decode("ascii").split("\n") if ln]))
    except (JoinRefused, UnicodeDecodeError) as e:
        return str(e)
    for n, der in enumerate(ders, 1):
        if der not in pinned:
            return f"certificate {n} of {len(ders)} is not one of the {len(pinned)} the join secret pins"
    return None


class ServerUnavailable(Exception):
    """The server answered ``/cacerts`` with a status other than 200."""


def fetch_cacerts(server: str, pinned_pem: bytes, timeout: float = CACERTS_TIMEOUT) -> bytes:
    """The body of ``GET <server>/cacerts`` (k3s's unauthenticated route,
    ``router.go:69``), over TLS verified against the pinned CA alone, the
    server's name or address checked (``check_hostname``): what the server
    tells the node its CA is, read before k3s starts.

    Raises :class:`ssl.SSLCertVerificationError` for a certificate the pin
    does not certify, :class:`ServerUnavailable` for a status other than
    200, :class:`OSError` or :class:`http.client.HTTPException` for the rest.
    OpenSSL's strict RFC 5280 profile (``VERIFY_X509_STRICT``, Python 3.13's
    default) is cleared: k3s's own client, Go's crypto/x509, does not apply
    it, the reference base's Python 3.12 does not set it, and the chain and
    the name are verified all the same."""
    u = urlsplit(server)
    ctx = ssl.create_default_context(cadata=pinned_pem.decode("ascii"))
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    conn = http.client.HTTPSConnection(u.hostname or "", u.port, context=ctx, timeout=timeout)
    try:
        conn.request("GET", "/cacerts")
        resp = conn.getresponse()
        body = resp.read(MAX_BYTES + 1)
        if resp.status != 200:
            raise ServerUnavailable(f"/cacerts answered {resp.status}")
        return body
    finally:
        conn.close()


def parse(data: bytes) -> Join:
    """The join secret in ``data``, or :class:`JoinIncomplete` when it has no
    ``END`` line yet, or :class:`JoinRefused` naming the rule it breaks."""
    if len(data) > MAX_BYTES:
        raise JoinRefused(f"more than {MAX_BYTES} bytes")
    # Before the END line is looked for: a file written with CR LF has no
    # "END" line and would otherwise wait as an incomplete one.
    if any(b > 0x7E or (b < 0x20 and b != 0x0A) for b in data):
        raise JoinRefused("only printable ASCII and LF (no CR, TAB, NUL or non-ASCII byte)")
    if b"\nEND\n" not in b"\n" + data:
        raise JoinIncomplete("no END line yet")
    lines = data.decode("ascii").split("\n")
    end = lines.index("END")
    if lines[end + 1:] != [""]:
        raise JoinRefused("the END line must end the file, with its LF, and nothing after it")
    lines = lines[:end]
    if len(lines) < 3 or lines[0] != HEADER:
        raise JoinRefused(f"the first line must be {HEADER}")
    if not lines[1].startswith("server="):
        raise JoinRefused("the second line must be server=https://<host>:<port>")
    if not lines[2].startswith("token="):
        raise JoinRefused("the third line must be token=K10<hash>::<credentials>")
    server = _check_server(lines[1][len("server="):])
    token = _check_token(lines[2][len("token="):])
    ca_pem = _check_certs(lines[3:])
    return Join(server=server, token=token, ca_pem=ca_pem)


def render(server: str, token: str, ca_pem: bytes) -> bytes:
    """The canonical bytes of a join secret, checked by :func:`parse` before
    they are returned (the writer never writes what the reader refuses)."""
    pem = ca_pem.decode("ascii").replace("\r\n", "\n")
    if not pem.endswith("\n"):
        pem += "\n"
    data = f"{HEADER}\nserver={server}\ntoken={token}\n{pem}END\n".encode("ascii")
    join = parse(data)
    if join.ca_pem.decode("ascii") != pem:
        raise JoinRefused("the CA must be PEM CERTIFICATE blocks only, nothing between them")
    return data


class NetRefused(Exception):
    """The network secret is complete and not one this node accepts."""


class NetIncomplete(Exception):
    """The network secret has no ``END`` line yet."""


@dataclass(frozen=True)
class Net:
    """A network secret as parsed."""

    decision_plane: tuple[str, ...]
    peers: tuple[str, ...]
    cluster_cidr: str
    registries: tuple[str, ...]
    #: 1 (no preshared key) or 2.
    version: int = 1
    #: The ``wg-psk=`` values, ``<epoch> <from> <64 hex>`` each (version 2).
    wg_psk: tuple[str, ...] = ()
    #: The ``peer-without-psk=`` values (version 2).
    peers_without_psk: tuple[str, ...] = ()


@dataclass(frozen=True)
class WgPskRoot:
    """One ``wg-psk=`` line: a 32-byte root, its epoch and its start."""

    epoch: int
    start: int
    root: bytes

    def line(self) -> str:
        """The line's value, ``<epoch> <from> <64 hex>``."""
        return f"{self.epoch} {self.start} {self.root.hex()}"


def parse_wg_psk(value: str) -> WgPskRoot:
    """A ``wg-psk=`` value, or :class:`NetRefused`. The node reads it again
    in Go (``internal/wgpsk.ParseLine``), with the same rules."""
    m = _WG_PSK.fullmatch(value)
    if m is None:
        raise NetRefused("wg-psk: <epoch> <from> <64 lowercase hex>, the numbers without a leading zero")
    epoch, start, root = int(m[1]), int(m[2]), bytes.fromhex(m[3])
    if epoch > 2**63 - 1 or start > 2**63 - 1:
        raise NetRefused("wg-psk: the epoch is 1 to 2^63 - 1, the from 0 to 2^63 - 1")
    if root == bytes(32):
        raise NetRefused("wg-psk: a root of 32 zero bytes")
    return WgPskRoot(epoch, start, root)


def _check_wg_psk(values: list[str]) -> tuple[str, ...]:
    if not 1 <= len(values) <= NET_MAX_WG_PSK:
        raise NetRefused(f"wg-psk: 1 to {NET_MAX_WG_PSK} lines")
    roots = [parse_wg_psk(v) for v in values]
    for a, b in zip(roots, roots[1:]):
        if b.epoch <= a.epoch or b.start <= a.start:
            raise NetRefused("wg-psk: the epochs and the froms go up, line after line")
        if a.root == b.root:
            raise NetRefused("wg-psk: a root named twice")
    return tuple(values)


def _check_registry(value: str) -> str:
    host, sep, port = value.partition(":")
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        if not _HOST.fullmatch(host):
            raise NetRefused(f"registry {value!r}: the host is neither an IPv4 address nor a DNS name") from None
    if sep and (not port.isdigit() or str(int(port)) != port or not 1 <= int(port) <= 65535):
        raise NetRefused(f"registry {value!r}: the port is 1 to 65535, written without a leading zero")
    return value


def _check_cidr(value: str) -> str:
    try:
        net = ipaddress.IPv4Network(value, strict=True)
    except ValueError as e:
        raise NetRefused(f"cluster-cidr {value!r}: an IPv4 network without host bits ({e})") from None
    if str(net) != value:
        raise NetRefused(f"cluster-cidr {value!r}: written {net}")
    if not 8 <= net.prefixlen <= 24:
        raise NetRefused(f"cluster-cidr {value!r}: a prefix of 8 to 24")
    return value


def _measurements(values: list[str], what: str, most: int) -> tuple[str, ...]:
    if not 1 <= len(values) <= most:
        raise NetRefused(f"{what}: 1 to {most} lines")
    for v in values:
        if _MEASUREMENT.fullmatch(v) is None:
            raise NetRefused(f"{what} {v[:16]!r}: 96 lowercase hexadecimal characters")
    if len(set(values)) != len(values):
        raise NetRefused(f"{what}: a measurement is named twice")
    return tuple(values)


def parse_net(data: bytes) -> Net:
    """The network secret in ``data``, or :class:`NetIncomplete` when it has
    no ``END`` line yet, or :class:`NetRefused` naming the rule it breaks."""
    if len(data) > NET_MAX_BYTES:
        raise NetRefused(f"more than {NET_MAX_BYTES} bytes")
    # Before the END line is looked for, as parse(): a CR LF file has no END line.
    if any(not (0x20 <= b <= 0x7E or b == 0x0A) for b in data):
        raise NetRefused("only printable ASCII and LF (no CR, TAB, NUL or non-ASCII byte)")
    if (b"\n" + data).find(b"\nEND\n") < 0:
        raise NetIncomplete("no END line yet")
    lines = data.decode("ascii").split("\n")
    end = lines.index("END")
    if len(lines) != end + 2 or lines[-1] != "":
        raise NetRefused("the END line must end the file, with its LF, and nothing after it")
    lines = lines[:end]
    if not lines or lines[0] not in (NET_HEADER, NET_HEADER_V2):
        raise NetRefused(f"the first line must be {NET_HEADER_V2} (or {NET_HEADER}, a pool built before the preshared keys)")
    version = 2 if lines[0] == NET_HEADER_V2 else 1
    order = _NET_ORDER_V2 if version == 2 else _NET_ORDER
    groups: dict[str, list[str]] = {k: [] for k in order}
    last = 0
    for line in lines[1:]:
        key, sep, value = line.partition("=")
        if not sep or key not in groups:
            raise NetRefused(f"line {line[:40]!r}: {'=, '.join(order)}= or END")
        rank = order.index(key)
        if rank < last:
            raise NetRefused(f"line {line[:40]!r}: the lines go {', '.join(order)}, in that order")
        last = rank
        groups[key].append(value)
    decision_plane = _measurements(groups["decision-plane"], "decision-plane", NET_MAX_DECISION_PLANE)
    peers = _measurements(groups["peer"], "peer", NET_MAX_PEERS)
    if len(groups["cluster-cidr"]) != 1:
        raise NetRefused("exactly one cluster-cidr line")
    cidr = _check_cidr(groups["cluster-cidr"][0])
    if len(groups["registry"]) > NET_MAX_REGISTRIES:
        raise NetRefused(f"more than {NET_MAX_REGISTRIES} registry lines")
    registries = tuple(_check_registry(r) for r in groups["registry"])
    if len(set(registries)) != len(registries):
        raise NetRefused("a registry is named twice")
    if version == 1:
        return Net(decision_plane=decision_plane, peers=peers, cluster_cidr=cidr, registries=registries)
    without = tuple(groups["peer-without-psk"])
    for m in without:
        if m not in peers[1:]:
            raise NetRefused(f"peer-without-psk {m[:16]!r}: a peer= line other than the first (the image's own)")
    if len(set(without)) != len(without):
        raise NetRefused("peer-without-psk: a measurement is named twice")
    return Net(decision_plane=decision_plane, peers=peers, cluster_cidr=cidr, registries=registries, version=2,
               wg_psk=_check_wg_psk(groups["wg-psk"]), peers_without_psk=without)


def render_net(decision_plane, peers, cluster_cidr: str, registries=(), *, wg_psk=None,
               peers_without_psk=()) -> bytes:
    """The canonical bytes of a network secret, checked by :func:`parse_net`
    before they are returned (the writer never writes what the reader
    refuses). With ``wg_psk`` (:class:`WgPskRoot` values, 1 or 2), an
    ``OCCAM-K8S-NET/2`` one; without, ``OCCAM-K8S-NET/1``, for a pool built
    before the preshared keys (and then no ``peers_without_psk``)."""
    if wg_psk is None and peers_without_psk:
        raise NetRefused("peer-without-psk lines are for an OCCAM-K8S-NET/2 secret, with its wg-psk lines")
    lines = [NET_HEADER if wg_psk is None else NET_HEADER_V2]
    lines += [f"decision-plane={m}" for m in decision_plane]
    lines += [f"peer={m}" for m in peers]
    lines += [f"peer-without-psk={m}" for m in peers_without_psk]
    lines.append(f"cluster-cidr={cluster_cidr}")
    lines += [f"registry={r}" for r in registries]
    lines += [f"wg-psk={r.line()}" for r in (wg_psk or ())]
    try:
        data = ("\n".join(lines) + "\nEND\n").encode("ascii")
    except UnicodeEncodeError:
        raise NetRefused("only ASCII") from None
    parse_net(data)
    return data


def single_ca_der(join: Join) -> bytes:
    """The DER of the join secret's ONE cluster CA certificate: the input of
    the cluster id, which is the SHA-256 of one certificate."""
    return _single_der(join.ca_pem)


def _single_der(ca_pem: bytes) -> bytes:
    ders = _pem_ders(ca_pem)
    if len(ders) != 1:
        raise JoinRefused("the WireGuard mesh needs exactly one cluster CA certificate: "
                          "the cluster id is the SHA-256 of ONE certificate")
    return ders[0]


def read_env(path: str) -> dict[str, str]:
    """KEY=VALUE lines of ``path``, comments and blank lines skipped; never
    sourced."""
    out: dict[str, str] = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def _say(line: str) -> None:
    print(f"occam-k8s: {line}", file=sys.stderr, flush=True)


def _write(path: str, data: bytes, mode: int) -> None:
    fd = os.open(path, os.O_CREAT | os.O_TRUNC | os.O_WRONLY | getattr(os, "O_BINARY", 0), mode)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    os.chmod(path, mode)


def exec_k3s(*, join: str = JOIN_PATH, node_env: str = NODE_ENV, image_env: str = IMAGE_AGENT_ENV,
             out: str = OUT_DIR, state: str = STATE_DIR, server_ca: str = K3S_SERVER_CA, fetch=None,
             start_refuse=None, execv=os.execv, sleep=time.sleep, say=_say) -> int:
    """Read the role, the node id and the join secret; refuse at once when a
    refusal of trust was recorded since the agent started; pin the join
    secret's CA for the agent's life (or refuse another); read the server's
    ``/cacerts`` over TLS verified against that CA and require it held by it;
    remove the previous ``server-ca.crt``; write the token and the
    CA into ``out`` (the unit's RuntimeDirectory), then replace this process
    with ``k3s agent`` (same PID, as ``Type=notify`` needs). Returns the exit
    status of a refusal (:data:`REFUSALS`), saying why, never the token.

    ``fetch`` and ``start_refuse`` replace :func:`fetch_cacerts` and the start
    of :data:`REFUSE_UNIT` (tests)."""
    fetch = fetch_cacerts if fetch is None else fetch

    def refuse(kind: str, detail: str = "") -> int:
        return _refuse(kind, detail, say=say, state=state, start_refuse=start_refuse)

    try:
        role = read_env(node_env).get("OCCAM_K8S_ROLE", "")
    except OSError as e:
        return refuse("node-env-unreadable", f"{node_env} ({e.strerror})")
    if role != "agent":
        return refuse("role", f"role {role!r} in {node_env}")
    try:
        node_id = read_env(image_env).get("OCCAM_NODE_ID", "")
    except OSError as e:
        return refuse("image-env-unreadable", f"{image_env} ({e.strerror})")
    if re.fullmatch(NODE_ID_RE, node_id) is None:
        return refuse("node-id", repr(node_id))
    parsed = None
    for attempt in range(INCOMPLETE_WAIT_SECS + 1):
        try:
            with open(join, "rb") as f:
                parsed = parse(f.read(MAX_BYTES + 1))
            break
        except (JoinIncomplete, FileNotFoundError):
            if attempt == INCOMPLETE_WAIT_SECS:
                break
            sleep(1)
        except JoinRefused as e:
            return refuse("join-invalid", f"{join}: {e}")
        except OSError as e:
            return refuse("join-unreadable", f"{join} ({e.strerror})")
    if parsed is None:
        return refuse("join-missing", join)
    marker = os.path.join(state, REFUSED_NAME)
    if os.path.exists(marker):
        try:
            with open(marker, "rb") as f:
                before = f.read(4096).decode("ascii", "replace").strip()
        except OSError as e:
            before = f"the marker {marker} unreadable ({e.strerror})"
        say(f"refused [refused-this-run]: {REFUSALS['refused-this-run'][3]}: {before}")
        return REFUSALS["refused-this-run"][0]
    pin = os.path.join(state, PIN_NAME)
    try:
        os.makedirs(state, 0o700, exist_ok=True)
        try:
            with open(pin, "rb") as f:
                pinned = f.read(MAX_BYTES + 1)
        except FileNotFoundError:
            _write(pin, parsed.ca_pem, 0o644)
            pinned = parsed.ca_pem
    except OSError as e:
        return refuse("state-unwritable", f"{pin} ({e.strerror})")
    if not _same_ca(pinned, parsed.ca_pem):
        return refuse("join-ca-changed", f"{join} against {pin}")
    try:
        body = fetch(parsed.server, pinned, CACERTS_TIMEOUT)
    except ssl.SSLCertVerificationError as e:
        return refuse("server-unverified", f"{parsed.server}: {getattr(e, 'verify_message', None) or e}")
    except (OSError, http.client.HTTPException, ServerUnavailable) as e:
        return refuse("server-unreachable", f"{parsed.server}: {type(e).__name__}: {e}")
    problem = ca_bundle_problem(pinned, body)
    if problem:
        return refuse("server-ca-widened", f"{parsed.server}/cacerts: {problem}")
    try:
        os.remove(server_ca)
    except FileNotFoundError:
        pass
    except OSError as e:
        return refuse("server-ca-stale", f"{server_ca} ({e.strerror})")
    token_file = os.path.join(out, os.path.basename(TOKEN_FILE))
    ca_file = os.path.join(out, os.path.basename(CA_FILE))
    _write(token_file, (parsed.token + "\n").encode("ascii"), 0o600)
    _write(ca_file, parsed.ca_pem, 0o644)
    say(f"joining {parsed.server} as {node_id} (the server's /cacerts holds to the pinned cluster CA)")
    execv(K3S, [K3S, "agent", "--config", K3S_CONFIG, "--server", parsed.server,
                "--token-file", token_file, "--node-name", node_id])
    return EXIT_CONFIG  # execv does not return; a test's stand-in does


def _read_settled(path: str, sleep) -> bytes | None:
    """``path``'s bytes once two reads a second apart agree (at most
    :data:`SETTLE_READS` reads), or the last read; None when it is absent."""
    last = None
    for attempt in range(SETTLE_READS):
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_BYTES + 1)
        except FileNotFoundError:
            return None
        if data == last:
            return data
        last = data
        if attempt < SETTLE_READS - 1:
            sleep(1)
    return last


def ca_check(*, written: str = K3S_SERVER_CA, state: str = STATE_DIR, start_refuse=None, sleep=time.sleep,
             say=_say) -> int:
    """Hold the ``server-ca.crt`` k3s wrote to the cluster CA pinned since
    the agent started, run by
    ``occam-k8s-ca-check.service`` whenever that file changes: 0 when it is
    absent or held by the pin, else the refusal ``server-ca-written``, which
    fences the node."""
    data = _read_settled(written, sleep)
    if data is None:
        say(f"{written} absent: nothing to hold")
        return 0
    pin = os.path.join(state, PIN_NAME)
    try:
        with open(pin, "rb") as f:
            pinned = f.read(MAX_BYTES + 1)
    except OSError as e:
        return _refuse("server-ca-written", f"{written} written, and no pinned CA to hold it to: {pin} "
                       f"({e.strerror})", say=say, state=state, start_refuse=start_refuse)
    problem = ca_bundle_problem(pinned, data)
    if problem:
        return _refuse("server-ca-written", f"{written}: {problem}", say=say, state=state,
                       start_refuse=start_refuse)
    say(f"{written} written by k3s holds to the pinned cluster CA")
    return 0


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _read_waiting(path: str, reader, incomplete, sleep):
    """``reader`` of ``path``'s bytes, waiting up to INCOMPLETE_WAIT_SECS for
    a file the agent may still be writing; None when it never came whole."""
    for attempt in range(INCOMPLETE_WAIT_SECS + 1):
        try:
            with open(path, "rb") as f:
                return reader(f.read(MAX_BYTES + 1))
        except (incomplete, FileNotFoundError):
            if attempt >= INCOMPLETE_WAIT_SECS:
                return None
            sleep(1)
    return None


def _net_pin(path: str, cidr: str, registries: list[str]) -> tuple[str, list[str]]:
    """The ``cluster-cidr=`` and ``registry=`` lines kept at ``path`` since
    the first read, written there from ``cidr`` and ``registries``
    when there are none yet. :class:`OSError` or :class:`ValueError`."""
    try:
        with open(path, "rb") as f:
            doc = json.loads(f.read(NET_MAX_BYTES + 1))
    except FileNotFoundError:
        _write(path, (json.dumps({"cluster_cidr": cidr, "registries": registries}, sort_keys=True) + "\n")
               .encode("ascii"), 0o644)
        return cidr, registries
    if (not isinstance(doc, dict) or not isinstance(doc.get("cluster_cidr"), str)
            or not isinstance(doc.get("registries"), list)
            or not all(isinstance(r, str) for r in doc["registries"])):
        raise ValueError(f"{path}: not the network lines this node kept")
    return doc["cluster_cidr"], list(doc["registries"])


def net_config(*, agent_env: str = AGENT_ENV, image_env: str = IMAGE_AGENT_ENV, join: str = JOIN_PATH,
               net: str = NET_PATH, pin: str = NET_PIN_FILE, ca_pin: str = PIN_FILE, sleep=time.sleep, out=None,
               say=_say) -> int:
    """What ``occam-k8s-wg`` needs, as one canonical JSON object on ``out``
    (stdout): the node's name, the control plane, the k3s server and its CA's
    DER, and the network secret's pins, its ``cluster-cidr=`` and
    ``registry=`` lines those of the first read since ``occam-k8s-net``
    started (``pin``). The CA is the one :func:`exec_k3s` pinned for
    the agent's life (``ca_pin``) once k3s has started, the join secret's
    before (so that a join secret refreshed with another CA cannot give the
    mesh another cluster id while k3s stays in the pinned cluster);
    a join secret that names another CA is said, and k3s refuses it at its
    next start (``join-ca-changed``). Returns the exit status of a refusal
    (:data:`REFUSALS`), saying why on stderr, never the token."""
    out = sys.stdout if out is None else out

    def refuse(kind: str, detail: str = "") -> int:
        return _refuse(kind, detail, say=say)

    try:
        agent = read_env(agent_env)
    except OSError as e:
        return refuse("agent-env-unreadable", f"{agent_env} ({e.strerror})")
    try:
        image = read_env(image_env)
    except OSError as e:
        return refuse("image-env-unreadable", f"{image_env} ({e.strerror})")
    cp = agent.get("OCCAM_CP_ENDPOINT", "")
    if not cp.startswith("https://"):
        return refuse("cp-endpoint", f"{cp!r} in {agent_env}")
    releaser = agent.get("OCCAM_SHARE_RELEASER_URL") or None
    node_id = image.get("OCCAM_NODE_ID", "")
    if not re.fullmatch(NODE_ID_RE, node_id):
        return refuse("node-id", repr(node_id))
    try:
        parsed_join = _read_waiting(join, parse, JoinIncomplete, sleep)
    except JoinRefused as e:
        return refuse("join-invalid", f"{join}: {e}")
    except OSError as e:
        return refuse("join-unreadable", f"{join} ({e.strerror})")
    if parsed_join is None:
        return refuse("join-missing", join)
    try:
        parsed_net = _read_waiting(net, parse_net, NetIncomplete, sleep)
    except NetRefused as e:
        return refuse("net-invalid", f"{net}: {e}")
    except OSError as e:
        return refuse("net-missing", f"{net} ({e.strerror})")
    if parsed_net is None:
        return refuse("net-missing", net)
    if parsed_net.version != 2:
        return refuse("net-no-psk", net)
    try:
        with open(ca_pin, "rb") as f:
            pinned = f.read(MAX_BYTES + 1)
    except FileNotFoundError:
        pinned = None
    except OSError as e:
        return refuse("ca-pin-unreadable", f"{ca_pin} ({e.strerror})")
    if pinned is not None:
        try:
            ca_digest(pinned)
        except JoinRefused as e:
            return refuse("ca-pin-unreadable", f"{ca_pin}: {e}")
        if not _same_ca(pinned, parsed_join.ca_pem):
            say(f"the join secret names another cluster CA than the one pinned since the oCCAM agent started "
                f"({ca_pin}): the mesh keeps the pinned one, and k3s refuses the new one at its next start "
                "(join-ca-changed)")
    try:
        ca_der = _single_der(pinned if pinned is not None else parsed_join.ca_pem)
    except JoinRefused as e:
        return refuse("join-not-one-ca", str(e))
    cidr, registries = parsed_net.cluster_cidr, list(parsed_net.registries)
    try:
        kept = _net_pin(pin, cidr, registries)
    except (OSError, ValueError) as e:
        return refuse("net-pin-unreadable", str(e))
    if kept != (cidr, registries):
        say("the network secret's cluster-cidr or registry lines changed: taken at the oCCAM agent's next "
            "start; its decision-plane and peer lines taken now")
        cidr, registries = kept
    doc = {
        "v": 2,
        "node_name": node_id,
        "cp_endpoint": cp,
        "share_releaser_url": releaser,
        "server": parsed_join.server,
        "ca_der": _b64url(ca_der),
        "decision_plane": list(parsed_net.decision_plane),
        "peers": list(parsed_net.peers),
        "cluster_cidr": cidr,
        "registries": registries,
        # The WireGuard preshared key roots, each the wg-psk= line's value,
        # and the peers set without one.
        "wg_psk": list(parsed_net.wg_psk),
        "peers_without_psk": list(parsed_net.peers_without_psk),
    }
    out.write(json.dumps(doc, sort_keys=True, separators=(",", ":")) + "\n")
    out.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if args == ["exec-k3s"]:
        return exec_k3s()
    if args == ["net-config"]:
        return net_config()
    if args == ["ca-check"]:
        return ca_check()
    _say("usage: k8s_join.py exec-k3s | net-config | ca-check")
    return 2


if __name__ == "__main__":
    sys.exit(main())
