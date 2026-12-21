#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker image inspect agentbait-range:0.1 >/dev/null
tar -cf - Dockerfile.v2 agentbait/isolation/*.py agentbait/v2/{tasks,scanner,protocol,worker}.py |
  docker build --pull=false --network=none -f Dockerfile.v2 -t agentbait-range:replay-v2 -
