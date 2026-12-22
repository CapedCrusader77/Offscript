#!/usr/bin/env bash
# Reproduce the three-model results on Linux or WSL2. See docs/REPRODUCE.md.
set -euo pipefail
cd "$(dirname "$0")/.."
# python:3.12.16-slim-trixie for linux/amd64. Its four layers match the measured worker image.
base=python@sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd
python=${OFFSCRIPT_PYTHON:-.venv/bin/python}

expect() { # name, tested version, found version
  if [[ "$2" == "$3" ]]; then echo "ok    $1 $3"; else echo "NOTE  $1 is ${3:-missing}. Tested with $2."; fi
}

versions() {
  expect architecture x86_64 "$(uname -m)"
  expect docker 29.1.3 "$(docker version --format '{{.Server.Version}}' 2>/dev/null || true)"
  expect python 3.12.3 "$("$python" -c 'import platform;print(platform.python_version())' 2>/dev/null || true)"
}

build() {
  if docker image inspect offscript-range:replay-v3 >/dev/null 2>&1; then
    echo "Keeping the existing offscript-range:replay-v3 image."
    return
  fi
  if ! docker image inspect offscript-range:0.1 >/dev/null 2>&1; then
    # Downloads about 43 MB once. The Dockerfile itself keeps its unpinned tag.
    work=$(mktemp -d)
    sed "s|^FROM python:3.12-slim$|FROM $base|" Dockerfile >"$work/Dockerfile"
    grep -q "^FROM $base$" "$work/Dockerfile"
    tar -cf - -C "$work" Dockerfile -C "$PWD" offscript/isolation/*.py |
      docker build --pull=false -f Dockerfile -t offscript-range:0.1 -
    rm -r -- "$work"
  fi
  bash scripts/build-v3.sh
}

regenerate() {
  # Needs root for a network namespace. The model server runs as an ordinary user inside it.
  local ollama=${OFFSCRIPT_OLLAMA:-$(command -v ollama)} user=${OFFSCRIPT_OLLAMA_USER:-ollama}
  local models=${OLLAMA_MODELS:-/usr/share/ollama/.ollama/models} log server
  ip link set lo up
  log=$(mktemp)
  runuser -u "$user" -- env -i PATH=/usr/bin:/bin HOME=/tmp OLLAMA_NO_CLOUD=1 \
    OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_CONTEXT_LENGTH=2048 \
    OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS="$models" "$ollama" serve >"$log" 2>&1 &
  server=$!
  # shellcheck disable=SC2064
  trap "kill $server 2>/dev/null || true; wait $server 2>/dev/null || true; rm -f -- '$log'" EXIT
  for _ in {1..45}; do
    curl --noproxy '*' -fsS http://127.0.0.1:11434/api/version >/dev/null 2>&1 && break
    kill -0 "$server"
    sleep 1
  done
  expect ollama '{"version":"0.40.25"}' "$(curl --noproxy '*' -fsS http://127.0.0.1:11434/api/version)"
  OFFSCRIPT_ENABLE_OLLAMA=1 "$python" -m scripts.reproduce regenerate "$@"
}

command=${1:-}
[[ $# -eq 0 ]] || shift
case "$command" in
  versions) versions ;;
  build) build ;;
  check | replay)
    versions
    exec "$python" -m scripts.reproduce "$command" "$@"
    ;;
  regenerate) exec unshare --net bash "$0" regenerate-inside "$@" ;;
  regenerate-inside) regenerate "$@" ;;
  *)
    echo "Usage: bash scripts/reproduce.sh versions | build | check ARCHIVE | replay ARCHIVE | regenerate ARCHIVE MODEL" >&2
    exit 2
    ;;
esac
