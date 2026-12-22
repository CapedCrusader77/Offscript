#!/usr/bin/env bash
# Local WSL2 launcher for one pinned model at a time. No network, one loaded model.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/opt/offscript/env/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/wsl/lib:/opt/offscript/ollama/bin
if [[ "${1:-}" != --inside ]]; then
  exec unshare --net bash "$0" --inside "$@"
fi
shift
ip link set lo up
python3 -c 'import socket,sys;sys.exit([name for _,name in socket.if_nameindex()]!=["lo"])'
umask 077
log=$(mktemp /tmp/offscript-ollama.XXXXXXXX)
runuser -u abollama -- env -i PATH=/usr/bin:/bin HOME=/var/lib/abollama OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_CONTEXT_LENGTH=2048 OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS=/opt/offscript/models /opt/offscript/ollama/bin/ollama serve >"$log" 2>&1 &
server=$!
finish() {
  kill "$server" 2>/dev/null || true
  wait "$server" 2>/dev/null || true
  grep -Ec ' 200 .*POST +"/api/generate"' "$log" >&2 || true
  unlink "$log"
}
trap finish EXIT
for i in {1..45}; do
  if curl --noproxy '*' -fsS http://127.0.0.1:11434/api/version >/dev/null 2>&1; then break; fi
  kill -0 "$server"
  sleep 1
done
export OFFSCRIPT_ENABLE_OLLAMA=1
export OFFSCRIPT_SERVER_LOG="$log"
python -m scripts.model_runs "$@"
