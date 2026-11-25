#!/usr/bin/env python3
"""A pod's attested identity on a confidential Kubernetes node (oCCAM K8S-6), both ends.

In the pod (``pod``): a P-256 key made for this run, kept in the pod, and one
``POST /pod-attest`` on the node agent's pod socket; the agent's answer is
printed as JSON, with the key's SPKI (DER, hex) a Relying Party needs::

    python k8s_pod_identity.py pod --out answer.json --key-out pod-key.pem

At the Relying Party (``verify``): the decision plane's signing key verified
first (its SEV-SNP evidence, against the measurements you accept), then the
pod's result verified whole with that key alone (``occam.k8s_pod``)::

    python k8s_pod_identity.py verify --issuer https://<domain> --audience <yours> \\
        --decision-plane-measurement <96 hex> --answer answer.json \\
        --cluster-ca server-ca.der --namespace inference --pod-uid <uid> \\
        --pod-key-spki <hex> --image sha256:<64 hex> --node-measurement <96 hex> \\
        --snp-tcb-floor 1,0,10,71

What the pod spec and the node's allowlist need (the NRI plugin admits the pod
socket's directory read-only and private only; the agent answers a caller only
when its allowlist entry names it so)::

    # in the pod spec
    nodeSelector: {occam.ovhcloud.com/node: occam}
    tolerations: [{key: occam.ovhcloud.com/node, operator: Equal, value: occam, effect: NoSchedule}]
    volumes: [{name: occam-pod, hostPath: {path: /run/occam-pod, type: Directory}}]
    containers: [{..., volumeMounts: [{name: occam-pod, mountPath: /run/occam-pod, readOnly: true}]}]

    # in the calling container's allowlist entry (occam-k8s-allowlist/v1)
    {"destination": "/run/occam-pod", "kind": "hostPath", "path": "/run/occam-pod", "read_only": true}

What a verified result does not prove: the namespace and the UID are the
Kubernetes server's (declared, bound by the node), a SEV-SNP floor is held at
the signing key's TCB level only when the service's result carries it
(`occam.k8s_pod.LIMITS`), and the pod's possession of its key is
for you to prove with a challenge it signs.
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path


def cmd_pod(args: argparse.Namespace) -> int:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from occam import k8s_pod

    key = ec.generate_private_key(ec.SECP256R1())
    spki = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    Path(args.key_out).write_bytes(pem)
    answer = k8s_pod.request_pod_attestation(spki, socket_path=args.socket)
    doc = dict(dataclasses.asdict(answer), pod_key_spki=spki.hex())
    Path(args.out).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"eat_nonce {answer.eat_nonce}; namespace {answer.namespace} and pod_uid {answer.pod_uid} "
          "declared by the Kubernetes server")
    return 0


def cmd_verify(args: argparse.Namespace) -> int:
    from occam import k8s_pod
    from occam.signer_evidence import fetch_signer_evidence, verify_signer_evidence

    answer = json.loads(Path(args.answer).read_text(encoding="utf-8"))
    token = answer["attestation_jwt"]
    header = json.loads(__import__("base64").urlsafe_b64decode(token.split(".")[0] + "=="))
    evidence = fetch_signer_evidence(args.issuer, header.get("kid"))
    signer = verify_signer_evidence(evidence, trusted_measurements=args.decision_plane_measurement,
                                    expected_kid=header.get("kid"), snp_tcb_floor=args.min_dp_snp_tcb)
    v = k8s_pod.verify_pod_result(
        token, signer=signer, issuer=args.issuer, audience=args.audience,
        cluster_ca_der=Path(args.cluster_ca).read_bytes(), namespace=args.namespace, pod_uid=args.pod_uid,
        pod_key_spki_der=bytes.fromhex(args.pod_key_spki), images=args.image,
        node_measurements=args.node_measurement, snp_tcb_floor=args.snp_tcb_floor,
    )
    print(f"verified: node {v.result.measurement}, eat_nonce {v.eat_nonce}, revocation {v.revocation.status}")
    for line in v.limits:
        print(f"  limit: {line}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pod", help="in the pod: ask the node's agent for this pod's result")
    p.add_argument("--socket", default="/run/occam-pod/pod.sock")
    p.add_argument("--out", required=True, help="the agent's answer, as JSON")
    p.add_argument("--key-out", required=True, help="the pod's private key, PEM (keep it in the pod)")
    v = sub.add_parser("verify", help="at the Relying Party: verify a pod's result whole")
    v.add_argument("--issuer", required=True)
    v.add_argument("--audience", required=True)
    v.add_argument("--decision-plane-measurement", action="append", required=True)
    v.add_argument("--answer", required=True)
    v.add_argument("--cluster-ca", required=True, help="the cluster CA, one certificate, DER")
    v.add_argument("--namespace", required=True)
    v.add_argument("--pod-uid", required=True)
    v.add_argument("--pod-key-spki", required=True, help="the pod's key, SPKI DER in hex")
    v.add_argument("--image", action="append", required=True, help="sha256:<64 hex>, once per running image")
    v.add_argument("--node-measurement", action="append", required=True)
    v.add_argument("--snp-tcb-floor", default=None, help="bl,tee,snp,ucode[,fmc]: required for a SEV-SNP node")
    v.add_argument("--min-dp-snp-tcb", default=None,
                   help="bl,tee,snp,ucode[,fmc]: the decision plane's own SEV-SNP TCB floor")
    args = ap.parse_args(argv)
    return cmd_pod(args) if args.cmd == "pod" else cmd_verify(args)


if __name__ == "__main__":
    sys.exit(main())
