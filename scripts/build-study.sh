#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker image inspect agentbait-range:0.1 >/dev/null
# Only worker code enters the build context. Use the local daemon and cached base.
tar -cf - Dockerfile.study agentbait/isolation/*.py | docker build --pull=false --network=none -f Dockerfile.study -t agentbait-range:placement-v1 -
