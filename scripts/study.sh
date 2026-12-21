#!/usr/bin/env bash
# Local WSL2 launcher for the dedicated AgentBait installation.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH=/opt/agentbait/env/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/lib/wsl/lib
if [[ "${1:-}" != --inside ]]; then
  exec unshare --net bash "$0" --inside "$@"
fi
shift
ip link set lo up
python3 -c 'import socket,sys;sys.exit([name for _,name in socket.if_nameindex()]!=["lo"])'
umask 077
log=$(mktemp /tmp/agentbait-ollama.XXXXXXXX)
runuser -u abollama -- env -i PATH=/usr/bin:/bin HOME=/var/lib/abollama OLLAMA_NO_CLOUD=1 OLLAMA_HOST=127.0.0.1:11434 OLLAMA_MODELS=/opt/agentbait/models /opt/agentbait/ollama/bin/ollama serve >"$log" 2>&1 &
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
export AGENTBAIT_ENABLE_OLLAMA=1
if [[ "${1:-}" == --replay-v2 ]]; then
  shift
  python -m agentbait.v2.pilot "$@"
else
  agentbait study "$@"
fi
