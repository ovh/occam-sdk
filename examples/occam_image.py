#!/usr/bin/env python3
"""occam-image: build, register and verify a cVM (Confidential VM) image.

    python examples/occam_image.py build --qcow2 app.qcow2 --profile snp-epyc-v4-2c-2g \\
        --key-mode split --cp https://<control plane> --tenant <uuid> --region <region-name> \\
        --agent occam-agent --out out/ --share-releaser-url http://192.0.2.1:8099 [--dry-run]
    python examples/occam_image.py verify out/ --ovmf <the profile's OVMF>
    python examples/occam_image.py register out/ --cp https://<control plane> \\
        --client-id occam-<customer> --client-secret-file client_secret --key tenant.pem [--key-password-file tenant.pass] \\
        --policies policies.json --ovmf <the profile's OVMF>
    python examples/occam_image.py releaser out/ --decision-plane-measurement <96 hex> \\
        --listen 192.0.2.1:8099 [--print-systemd-unit]

    <region-name> is the oCCAM region of the control plane, e.g. eu-west-gra.
    python examples/occam_image.py profiles

The same as the `occam-image` command an installed SDK provides; the code is
`occam.image`.
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from occam.image import main  # noqa: E402 - after the path insert

if __name__ == "__main__":
    sys.exit(main())
