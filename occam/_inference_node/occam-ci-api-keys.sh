#!/bin/sh
# The inference recipe (oCCAM lot CI-2c, 2026-10-27): the list of API key
# fingerprints, as the agent wrote it (/run/occam/secrets/ci-api-keys, 0400,
# the agent's own), copied for the gateway's group: root:occam-ci 0440 in
# /run/occam-ci (tmpfs), written beside and renamed over, so the gateway reads
# the old list or the new one, never half of either. A list the agent removed
# (its claim refused) is removed here too: the gateway then serves no request
# (503 api_keys_unavailable, fail closed). Run by occam-ci-api-keys.service,
# as root, at the gateway's start and whenever the agent's file changes
# (occam-ci-api-keys.path). Its content is never read here, never logged.
set -eu
src=/run/occam/secrets/ci-api-keys
dir=/run/occam-ci
dst=$dir/api-keys
install -d -m 0750 -o root -g occam-ci "$dir"
if [ ! -f "$src" ]; then
    rm -f "$dst" "$dst.new"
    echo "occam-ci-api-keys: no list from the agent: the gateway serves no request"
    exit 0
fi
rm -f "$dst.new"
install -m 0440 -o root -g occam-ci "$src" "$dst.new"
mv -f "$dst.new" "$dst"
echo "occam-ci-api-keys: the list copied for the gateway"
