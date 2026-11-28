"""A pod's attested identity on a confidential Kubernetes node.

The node is the enclave, an oCCAM cVM that enrols and attests; a pod is never
enrolled. A pod asks its node's agent, through the pod socket (``/run/occam-pod/pod.sock``, mounted by one
read-only hostPath its allowlist entry names), for an Attestation Result whose
``eat_nonce`` is the pod nonce: the cluster, the pod's namespace and UID, the
public key the pod holds, and the images of its running containers
(``occam.k8s_binding.pod_nonce``). The pod sends its key alone; the node reads
the rest itself (the caller's cgroup, the CRI, its measured allowlist, the join
secret it claimed), and refuses a pod its allowlist does not admit.

Two halves here:

- :func:`request_pod_attestation`, in the pod: one ``POST /pod-attest`` on the
  socket, the agent's answer as a :class:`PodAttestation`, a refusal as
  :class:`PodAttestationRefused` (its HTTP status and the agent's code).
- :func:`verify_pod_result`, at the Relying Party: the result verified whole,
  in this order: the pod nonce recomputed with :mod:`occam.k8s_binding` (the
  independent half of the agent's ``occam_shared::k8s_binding``) from what the
  RP expects; the token verified with the ONE key whose signer evidence held
  (:func:`occam.signer_evidence.verify_signer_evidence`), never the JWKS; its
  ``nonce`` and ``eat_nonce`` equal to that nonce; ``policy_result`` ``pass``;
  the node's measurement one the RP accepts; for a SEV-SNP node the RP's TCB
  floor (:func:`occam.verify.require_snp_tcb`, required), for a TDX node
  Intel's ``UpToDate``; and the result not revoked, asked of the service live
  (:func:`occam.verify.check_revocation`: a service not reached raises, never
  reads as not revoked).

What a verified pod result proves, and what it does not:

- the namespace and the pod UID are the Kubernetes server's, which is
  untrusted: the node read them through the CRI and binds them, it did not
  attest them (:attr:`PodVerification.declared_by_server`);
- the images are what the node read and its measured allowlist admitted
  (:attr:`PodVerification.enforced_by_node`);
- a SEV-SNP floor is held at ``committed`` and at ``signing``, the TCB level
  of the key that signed the node's report; a result of a service that
  predates ``signing`` is held at ``committed`` only
  (:func:`occam.verify.require_snp_tcb`);
- possession of the pod's private key is NOT proven: the nonce is
  deterministic and the result can be replayed within its lifetime. The RP's
  protocol asks the pod to sign a challenge of its own with the key whose SPKI
  it passes here.
"""

from __future__ import annotations

import base64
import json
import socket
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from . import k8s_binding
from .errors import OccamError, VerificationError
from .signer_evidence import SignerKey
from .verify import (
    SEV_SNP_TEE_TYPES,
    TDX_TEE_TYPES,
    AttestationResult,
    RevocationStatus,
    VerifyOptions,
    check_revocation,
    require_snp_tcb,
    verify,
)

#: The pod socket's path in a pod that mounts the hostPath at the same place
#: (the k8s-node recipe's drop-in, ``51-occam-k8s-pod-socket.conf``).
DEFAULT_POD_SOCKET = "/run/occam-pod/pod.sock"
#: The fields of the agent's answer the Kubernetes server declared.
DECLARED_BY_SERVER = ("namespace", "pod_uid", "pod_name")
#: The largest answer read from the pod socket.
MAX_ANSWER_BYTES = 256 * 1024

LIMITS = (
    "namespace and pod_uid are declared by the Kubernetes server, which is not trusted: "
    "the node read them through the CRI and binds them, it does not attest them",
    "images are the manifest digests of the pod's running containers, as the node read them "
    "and its measured allowlist admitted them",
    "a SEV-SNP floor is held at cpu_claims.snp_tcb.committed and at signing, the "
    "TCB level of the key that signed the node's report; a result of a service that predates "
    "signing is held at committed only",
    "possession of the pod's private key is not proven by the result: ask the pod to sign a "
    "challenge of yours with that key",
    "a process the Kubernetes server started in an admitted container (an exec probe, an exec "
    "lifecycle hook: the CRI's ExecSync, which the kubelet runs with its debug handlers off) "
    "would join that container's cgroup, so the node would name it that pod and return a pod "
    "result for a key of its choosing; a challenge the pod signs would not help, since that "
    "process holds the private key of the key it sent; the node's occam-runc refuses every "
    "runc exec, the path ExecSync takes, a refusal tested but not yet proven in a running node",
)


__all__ = [
    "DECLARED_BY_SERVER",
    "DEFAULT_POD_SOCKET",
    "LIMITS",
    "MAX_ANSWER_BYTES",
    "PodAttestation",
    "PodAttestationRefused",
    "PodVerification",
    "request_pod_attestation",
    "verify_pod_result",
]


class PodAttestationRefused(OccamError):
    """The agent answered the pod with a refusal."""

    def __init__(self, status: int, refusal: str | None, error: str) -> None:
        self.status = status
        self.refusal = refusal
        self.error = error
        super().__init__(f"the pod socket answered {status} ({refusal or 'no code'}): {error}")


@dataclass(frozen=True)
class PodAttestation:
    """The agent's answer to ``POST /pod-attest``."""

    attestation_jwt: str
    attestation_id: str
    tcb_status: str
    eat_nonce: str
    cluster_id: str
    namespace: str
    pod_uid: str
    pod_name: str
    images: tuple[str, ...]
    declared_by_server: tuple[str, ...]
    queue_wait_ms: int
    attestation_ms: int


def _http_answer(raw: bytes) -> tuple[int, dict[str, Any]]:
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        raise OccamError("the pod socket's answer has no HTTP head")
    status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
    parts = status_line.split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
        raise OccamError(f"the pod socket's answer starts {status_line[:60]!r}")
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise OccamError("the pod socket's answer is not JSON") from None
    if not isinstance(doc, dict):
        raise OccamError("the pod socket's answer is not a JSON object")
    return int(parts[1]), doc


def _attestation(doc: dict[str, Any]) -> PodAttestation:
    texts = ("attestation_jwt", "attestation_id", "tcb_status", "eat_nonce", "cluster_id",
             "namespace", "pod_uid", "pod_name")
    for key in texts:
        if not isinstance(doc.get(key), str):
            raise OccamError(f"the pod socket's answer has no {key}")
    images, declared = doc.get("images"), doc.get("declared_by_server")
    if not isinstance(images, list) or not all(isinstance(i, str) for i in images):
        raise OccamError("the pod socket's answer has no images")
    if not isinstance(declared, list) or not all(isinstance(d, str) for d in declared):
        raise OccamError("the pod socket's answer has no declared_by_server")
    waits = [doc.get("queue_wait_ms"), doc.get("attestation_ms")]
    if not all(isinstance(w, int) and not isinstance(w, bool) for w in waits):
        raise OccamError("the pod socket's answer has no measured wait")
    return PodAttestation(
        **{k: doc[k] for k in texts},
        images=tuple(images),
        declared_by_server=tuple(declared),
        queue_wait_ms=waits[0],
        attestation_ms=waits[1],
    )


def request_pod_attestation(
    pod_key_spki_der: bytes, *, socket_path: str = DEFAULT_POD_SOCKET, timeout: float = 75.0
) -> PodAttestation:
    """Ask the node's agent for a result naming this pod (POSIX only).

    :param pod_key_spki_der: the DER SubjectPublicKeyInfo of a key this pod
        holds (1 to 1024 bytes), whose private half it keeps to answer a
        Relying Party's challenge.
    :param timeout: the agent queues requests and attests one at a time, 60 s
        at most each, and answers 503 after 120 s in its queue: 75 s covers
        one attestation and its wait behind another.
    :raises PodAttestationRefused: the agent's refusal (403: this pod is not
        admitted or not identified; 429: retry after the ``Retry-After`` the
        agent sent, 60 s; 503: the node is not ready, retry).
    :raises OccamError: the socket not reached, or an answer not the agent's.
    """
    key = base64.urlsafe_b64encode(bytes(pod_key_spki_der)).rstrip(b"=").decode("ascii")
    body = json.dumps({"pod_key_spki": key}).encode("ascii")
    request = (
        b"POST /pod-attest HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n"
        + f"Content-Length: {len(body)}\r\n\r\n".encode("ascii")
        + body
    )
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.settimeout(timeout)
            s.connect(socket_path)
            s.sendall(request)
            raw = b""
            while len(raw) <= MAX_ANSWER_BYTES:
                chunk = s.recv(65536)
                if not chunk:
                    break
                raw += chunk
    except OSError as exc:
        raise OccamError(f"the pod socket {socket_path} was not reached: {exc}") from exc
    status, doc = _http_answer(raw)
    if status != 200:
        raise PodAttestationRefused(status, doc.get("refusal"), str(doc.get("error", "")))
    return _attestation(doc)


@dataclass(frozen=True)
class PodVerification:
    """A pod result verified whole, and what it does not prove."""

    result: AttestationResult
    cluster_id: bytes
    eat_nonce: str
    namespace: str
    pod_uid: str
    images: tuple[str, ...]
    revocation: RevocationStatus
    #: Declared by the Kubernetes server, bound by the node, not attested.
    declared_by_server: tuple[str, ...] = ("namespace", "pod_uid")
    #: Read by the node and admitted by its measured allowlist.
    enforced_by_node: tuple[str, ...] = ("images",)
    limits: tuple[str, ...] = LIMITS


def verify_pod_result(
    token: str,
    *,
    signer: SignerKey,
    issuer: str,
    audience: str,
    cluster_ca_der: bytes,
    namespace: str,
    pod_uid: str,
    pod_key_spki_der: bytes,
    images: Sequence[str],
    node_measurements: Collection[str],
    snp_tcb_floor: str | Mapping[str, int] | None,
    timeout: float = 10.0,
    allow_http: bool = False,
    leeway_seconds: int = 120,
    now: int | None = None,
) -> PodVerification:
    """Verify a pod's Attestation Result as a Relying Party.

    :param signer: the result-signing key whose evidence you verified
        (:func:`occam.signer_evidence.verify_signer_evidence`): the result is
        verified with it alone, never with the JWKS.
    :param cluster_ca_der: the DER of the cluster CA you expect (one
        certificate: the one ``occam-k8s register`` stored in the join secret).
    :param namespace: the namespace you expect the pod in.
    :param pod_uid: the pod's UID you expect (from the pod, or the Kubernetes
        API: either way the server's word, which the node bound).
    :param pod_key_spki_der: the key the pod presented, whose possession you
        prove yourself with a challenge.
    :param images: the manifest digests (``sha256:<64 hex>``) of the pod's
        running containers you expect, in any order.
    :param node_measurements: the node measurements (96 hex) you accept.
    :param snp_tcb_floor: your SEV-SNP floor (``"bl,tee,snp,ucode[,fmc]"`` or
        a mapping), required for a SEV-SNP node; ``None`` refuses one.
    :raises VerificationError: at the first rule that does not hold;
        :class:`occam.errors.RevocationCheckFailed` (a subclass) when the
        service could not say whether the result was revoked.
    :raises occam.k8s_binding.BindingRefused: what you expect is not a pod
        nonce's input (an empty namespace, an image that is not a digest).
    """
    cluster = k8s_binding.cluster_id(cluster_ca_der)
    nonce = k8s_binding.pod_nonce(
        cluster, namespace=namespace, pod_uid=pod_uid, pod_key_spki_der=pod_key_spki_der, images=images
    )
    expected = k8s_binding.eat_nonce(nonce)
    jwk = dict(signer.jwk)
    jwk["kid"] = signer.kid
    jwks = json.dumps({"keys": [jwk]}).encode("ascii")
    result = verify(
        token,
        jwks,
        VerifyOptions(issuer=issuer, audience=audience, expected_nonce=expected, leeway_seconds=leeway_seconds),
        now=now,
    )
    if result.other.get("eat_nonce") != expected:
        raise VerificationError("eat_nonce is not the pod nonce of what you expect: another pod, key, image or cluster")
    # policy_result is pass: verify refuses any other.
    accepted = {m.lower() for m in node_measurements}
    if not result.measurement or result.measurement.lower() not in accepted:
        raise VerificationError(f"the node's measurement {result.measurement!r} is none of those you accept")
    if result.tee_type in SEV_SNP_TEE_TYPES:
        if snp_tcb_floor is None:
            raise VerificationError("a SEV-SNP node's result: your TCB floor is required (snp_tcb_floor)")
        require_snp_tcb(result, snp_tcb_floor)
    elif result.tee_type in TDX_TEE_TYPES:
        if result.tcb_status != "UpToDate":
            raise VerificationError(f"a TDX node's tcb_status is {result.tcb_status!r}, not UpToDate")
    else:
        raise VerificationError(f"tee_type is {result.tee_type!r}: neither a SEV-SNP nor a TDX node")
    revocation = check_revocation(result, timeout=timeout, allow_http=allow_http)
    if revocation.revoked:
        raise VerificationError(f"the result was revoked ({revocation.reason}) at {revocation.revoked_at}")
    return PodVerification(
        result=result,
        cluster_id=cluster,
        eat_nonce=expected,
        namespace=namespace,
        pod_uid=pod_uid,
        images=tuple(sorted(set(images))),
        revocation=revocation,
    )
