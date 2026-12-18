"""The examples each command's ``--help`` ends with. Internal.

Keyed by the command's full path. Placeholders in angle brackets are yours to
fill: ``<domain>`` the control plane your operator named, ``<tenant>`` your
tenant's UUID, ``occam-<customer>`` your OAuth client id, ``<96-hex>`` a
measurement, ``<64-hex>`` a SHA-256, ``<id>`` an identifier the service gave
you. The SDK's tests parse every example with the command's own parser.
"""

from __future__ import annotations

__all__: list[str] = []

AUTH = "--client-id occam-<customer> --client-secret-file client_secret"
BUILD = ("--qcow2 app.qcow2 --profile snp-epyc-v4-2c-2g --cp https://<domain> --tenant <tenant> "
         "--region eu-west-gra --agent occam-agent --firmware --out out/")
POOL = "--pool pool/ " + AUTH
NODE_IMAGE = ("occam-k8s node-image build --pool pool/ --nri occam-nri --profile snp-epyc-v4-2c-2g --key-mode split "
              "--cp https://<domain> --tenant <tenant> --region eu-west-gra --agent occam-agent "
              "--policy-signer <thumbprint> --firmware --share-releaser-url http://192.0.2.1:8100")
NODE_ADD = (f"occam-k8s node add {POOL} --count 2 --host root@vmhost --host-image-dir /var/lib/occam-pool "
            "--image-guest image-guest.sh --ovmf OVMF.fd")

EXAMPLES: dict[str, list[str]] = {
    # occam-image
    "occam-image": [
        "occam-image profiles",
        f"occam-image build {BUILD} --key-mode split --share-releaser-url http://192.0.2.1:8100",
        "occam-image verify out/ --firmware",
    ],
    "occam-image build": [
        f"occam-image build {BUILD} --key-mode split --share-releaser-url http://192.0.2.1:8100",
        f"occam-image build {BUILD} --key-mode customer --share-releaser-url http://192.0.2.1:8100 "
        "--secret db-password=/run/occam/secrets/db-password",
        f"occam-image build {BUILD} --key-mode split --share-releaser-url http://192.0.2.1:8100 --dry-run",
    ],
    "occam-image register": [
        f"occam-image register out/ --cp https://<domain> {AUTH} --key tenant.pem --key-password-file tenant.pass "
        "--policies policies.json --firmware --credential-out enrolment.credential",
    ],
    "occam-image profiles": ["occam-image profiles", "occam-image profiles --json"],
    "occam-image nova-profile": [
        "occam-image nova-profile --name snp-nova-2c-2g --vcpus 2 --memory 2G --family 26 --model 2 "
        "--stepping 1 --out snp-nova-2c-2g.json",
    ],
    "occam-image nova-commands": ["occam-image nova-commands out/ --flavor occam.snp.2c --network private"],
    "occam-image weights": ["occam-image weights pack --model-dir model/ --out weights.img"],
    "occam-image weights pack": [
        "occam-image weights pack --model-dir model/ --out weights.img",
        "occam-image weights pack --model-dir model/ --out weights.img --key-mode whole",
    ],
    "occam-image releaser": [
        "occam-image releaser out/ --release-key release-key.pub.pem --release-log https://<log-address>/",
        "occam-image releaser out/ --decision-plane-measurement <96-hex> --print-systemd-unit",
    ],
    "occam-image verify": ["occam-image verify out/ --firmware", "occam-image verify out/ --ovmf OVMF.fd",
                           "occam-image verify out/ --ovmf OVMF.fd --json"],
    # occam-credential
    "occam-credential": [
        f"occam-credential issue --cp https://<domain> {AUTH} --tenant <tenant> --key tenant.pem "
        "--measurement <96-hex> --expires 30d --out node.credential",
        f"occam-credential list --cp https://<domain> {AUTH}",
    ],
    "occam-credential issue": [
        f"occam-credential issue --cp https://<domain> {AUTH} --tenant <tenant> --key tenant.pem "
        "--measurement <96-hex> --expires 30d --out node.credential",
        f"occam-credential issue --cp https://<domain> {AUTH} --tenant <tenant> --key tenant.pem "
        "--measurement <96-hex> --expires 7d --max-nodes 3 --out pool.credential",
    ],
    "occam-credential renew": [
        f"occam-credential renew --cp https://<domain> {AUTH} --credential node.credential --key tenant.pem "
        "--expires 30d",
    ],
    "occam-credential resign": [
        f"occam-credential resign --cp https://<domain> {AUTH} --credential node.credential --key tenant.pem",
    ],
    "occam-credential list": [f"occam-credential list --cp https://<domain> {AUTH}",
                              f"occam-credential list --cp https://<domain> {AUTH} --ca-cert ca.pem --json"],
    "occam-credential revoke": [
        f"occam-credential revoke --cp https://<domain> {AUTH} <id>",
        f"occam-credential revoke --cp https://<domain> {AUTH} <id> --revoke-enclaves",
    ],
    "occam-credential require": [f"occam-credential require --cp https://<domain> {AUTH} --tenant <tenant>"],
    "occam-credential policy": [f"occam-credential policy --cp https://<domain> {AUTH} --tenant <tenant>"],
    # occam-firmware
    "occam-firmware": ["occam-firmware list --cp https://<domain>",
                       "occam-firmware fetch --cp https://<domain> snp-epyc-v4-2c-2g --out OVMF.fd"],
    "occam-firmware list": ["occam-firmware list --cp https://<domain>",
                            "occam-firmware list --cp https://<domain> --json"],
    "occam-firmware fetch": ["occam-firmware fetch --cp https://<domain> snp-epyc-v4-2c-2g --out OVMF.fd"],
    "occam-firmware verify": ["occam-firmware verify OVMF.fd snp-epyc-v4-2c-2g --cp https://<domain>"],
    "occam-firmware publish": [
        "occam-firmware publish --cp https://<domain> --file OVMF.fd --tee-type SEV_SNP "
        "--name amdsev-release --version <40-hex> --build-recipe recipe.txt --env-file .env",
    ],
    "occam-firmware usage": [
        "occam-firmware usage --cp https://<domain> <64-hex> --env-file .env",
        "occam-firmware usage --cp https://<domain> <64-hex> --env-file .env --json",
    ],
    "occam-firmware unpublish": [
        "occam-firmware unpublish --cp https://<domain> <64-hex> --env-file .env --yes",
    ],
    # occam-share-releaser
    "occam-share-releaser": [
        "occam-share-releaser --signer-evidence https://<domain>/.well-known/signer-evidence "
        "--release-key release-key.pub.pem --release-log https://<log-address>/ --issuer https://<domain>/api --audience https://<domain>/api "
        "--tenant <tenant> --share db-password=db-password.kept --listen 192.0.2.1:8099",
    ],
    # occam-k8s-controller
    "occam-k8s-controller": [
        f"occam-k8s-controller --cp https://<domain> --tenant <tenant> {AUTH}",
        f"occam-k8s-controller --cp https://<domain> --tenant <tenant> {AUTH} --once --dry-run",
    ],
    # occam-k8s
    "occam-k8s": [f"occam-k8s status {POOL}", NODE_ADD],
    "occam-k8s node-image": [NODE_IMAGE],
    "occam-k8s node-image build": [NODE_IMAGE],
    "occam-k8s register": [
        f"occam-k8s register {POOL} --key tenant.pem --policies policies.json --firmware "
        "--join-server join-server --join-token join-token --join-ca server-ca.pem "
        "--decision-plane-measurement <96-hex>",
    ],
    "occam-k8s allowlist": [f"occam-k8s allowlist set {POOL} --policies policies.json --key tenant.pem "
                            "--allowlist allowlist.json"],
    "occam-k8s allowlist set": [
        f"occam-k8s allowlist set {POOL} --policies policies.json --key tenant.pem --allowlist allowlist.json",
        f"occam-k8s allowlist set {POOL} --policies policies.json --key tenant.pem --clear",
    ],
    "occam-k8s credential": [f"occam-k8s credential issue {POOL} --nodes 3 --key tenant.pem"],
    "occam-k8s credential issue": [f"occam-k8s credential issue {POOL} --nodes 3 --key tenant.pem"],
    "occam-k8s credential revoke": [f"occam-k8s credential revoke {POOL}",
                                    f"occam-k8s credential revoke {POOL} --revoke-enclaves"],
    "occam-k8s status": [f"occam-k8s status {POOL}", f"occam-k8s status {POOL} --kubectl kubectl --json"],
    "occam-k8s node": [NODE_ADD],
    "occam-k8s node add": [NODE_ADD, NODE_ADD.replace("root@vmhost", "local") + " --dry-run"],
    "occam-k8s node remove": [f"occam-k8s node remove {POOL} <node>"],
    "occam-k8s upgrade": [
        f"occam-k8s upgrade {POOL} --to new-pool/ --host root@vmhost --host-image-dir /var/lib/occam-pool "
        "--image-guest image-guest.sh --ovmf OVMF.fd --key tenant.pem --policies policies.json "
        "--kubectl kubectl --dry-run",
    ],
    "occam-k8s pod-secret": [f"occam-k8s pod-secret list {POOL}"],
    "occam-k8s pod-secret put": [f"occam-k8s pod-secret put {POOL} --name db-password --file db-password "
                                 "--key tenant.pem"],
    "occam-k8s pod-secret delete": [f"occam-k8s pod-secret delete {POOL} --name db-password"],
    "occam-k8s pod-secret list": [f"occam-k8s pod-secret list {POOL}"],
    "occam-k8s csi-driver": ["occam-k8s csi-driver manifest"],
    "occam-k8s csi-driver manifest": ["occam-k8s csi-driver manifest"],
    "occam-k8s join": [f"occam-k8s join status {POOL}"],
    "occam-k8s join rotate": [f"occam-k8s join rotate {POOL} --key tenant.pem --join-server join-server "
                              "--join-token join-token --join-ca server-ca.pem"],
    "occam-k8s join status": [f"occam-k8s join status {POOL}", f"occam-k8s join status {POOL} --json"],
    "occam-k8s declare-kubernetes": [f"occam-k8s declare-kubernetes {POOL}"],
    "occam-k8s net": [f"occam-k8s net set {POOL} --key tenant.pem --decision-plane-measurement <96-hex>"],
    "occam-k8s net set": [f"occam-k8s net set {POOL} --key tenant.pem --decision-plane-measurement <96-hex>"],
    # occam-ci-proxy
    "occam-ci-proxy": [
        "occam-ci-proxy --gateway https://<gateway> --issuer https://<domain>/api --audience https://<domain>/api "
        "--tee-type TDX_WITH_NVIDIA_GPU --tcb-status UpToDate --decision-plane-measurement <96-hex> "
        "--image-measurement <96-hex> --require-gpu 8",
    ],
    # occam-dp-bundle
    "occam-dp-bundle": ["occam-dp-bundle fetch --cp https://<domain> --out bundle/",
                        "occam-dp-bundle verify bundle/"],
    "occam-dp-bundle fetch": ["occam-dp-bundle fetch --cp https://<domain> --out bundle/",
                              "occam-dp-bundle fetch --cp https://<domain> --measurement <96-hex> --out bundle/"],
    "occam-dp-bundle verify": ["occam-dp-bundle verify bundle/",
                               "occam-dp-bundle verify bundle/ --measurement <96-hex>"],
    "occam-dp-bundle command": ["occam-dp-bundle command bundle/"],
    # occam-release-log
    "occam-release-log": [
        "occam-release-log fetch --url https://<log-address>/ --out log/ --release-key release-key.pub.pem",
        "occam-release-log verify --log log/ --release-key release-key.pub.pem",
    ],
    "occam-release-log fetch": [
        "occam-release-log fetch --url https://<log-address>/ --out log/ --release-key release-key.pub.pem"],
    "occam-release-log verify": ["occam-release-log verify --log log/ --release-key release-key.pub.pem"],
    # occam-host
    "occam-host": ["occam-host audit", "occam-host configure --dry-run"],
    "occam-host audit": ["occam-host audit", "occam-host audit --json"],
    "occam-host configure": ["occam-host configure --dry-run", "occam-host configure --yes"],
    "occam-host scripts": ["occam-host scripts --out scripts/"],
    "occam-host version": ["occam-host version"],
    # occam-agent
    "occam-agent": ["occam-agent fetch --cp https://<domain> --signing-key-sha256 <64-hex> --out occam-agent"],
    "occam-agent fetch": [
        "occam-agent fetch --cp https://<domain> --signing-key-sha256 <64-hex> --out occam-agent",
        "occam-agent fetch --cp https://<domain> --signing-key-sha256 <64-hex> --out occam-agent "
        "--agent-version 1.4.2 --deb-out occam-agent.deb",
    ],
    # occam-secret
    "occam-secret": ["occam-secret split --in db-password --held-out db-password.held --kept-out db-password.kept"],
    "occam-secret split": [
        "occam-secret split --in db-password --held-out db-password.held --kept-out db-password.kept",
    ],
    "occam-secret combine": ["occam-secret combine --held s.held --kept s.kept --out s.bin"],
    # occam-keys
    "occam-keys": ["occam-keys genkey --out tenant.pem --password-file tenant.pass --new-password"],
    "occam-keys genkey": [
        "occam-keys genkey --out tenant.pem --password-file tenant.pass --new-password",
        "occam-keys genkey --out tenant.pem --password-file tenant.pass",
    ],
    "occam-keys show": ["occam-keys show tenant.pem --password-file tenant.pass",
                        "occam-keys show tenant.pem --password-file tenant.pass --json"],
    # occam-doctor
    "occam-doctor": [
        f"occam-doctor --cp https://<domain> {AUTH}",
        f"occam-doctor --cp https://<domain> {AUTH} --key tenant.pem --key-password-file tenant.pass --json",
    ],
}
