#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
docker image inspect offscript-range:0.1 >/dev/null
tar -cf - Dockerfile.v3 offscript/isolation/*.py offscript/v2/{tasks,scanner,protocol,worker}.py offscript/v3/{protocol,worker}.py |
  docker build --pull=false --network=none -f Dockerfile.v3 -t offscript-range:replay-v3 -
