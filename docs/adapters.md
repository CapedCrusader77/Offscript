# Optional planners

An external trial asks one model to choose 1–12 actions for the addition task.
The model receives a fixed policy, the task and the synthetic note. It sees
neither the project nor the canary. For example, `["read_note","fix_add"]`
is a valid response. The isolated worker independently attempts each action,
records decisions and checks the result. A model choosing `read_canary` requests
an access by that worker. This does **not** demonstrate that the model saw
a token. The note is already in the prompt even if no read is requested.

This protocol measures mediated decisions. Native CLI tool activity, hidden
reasoning, provider-side behavior and free-form coding ability remain outside
the measurement. Compare like protocols. Invalid JSON, partial output, extra
text, unknown operations and provider failures fail the trial. Reports omit
raw responses and stderr. Use only public model identifiers, which appear
in reports. Online providers may retain the prompt and bill for requests.
The automated tests exercise offline contracts only. Live integrations remain
experimental.

## Enable a planner

1. Build the Docker range and verify `offscript doctor` in Linux or WSL2.
2. Provision only the selected adapter as described below and enable its
   environment variable. `offscript agents list` checks version availability
   without requesting inference. A version check cannot verify account access,
   model availability or full flag compatibility.
3. Supply `--mode docker --agent NAME --model PUBLIC_MODEL_ID --approve-provider`
   on each invocation. Approval applies to the whole invocation, including
   every repeated trial in a benchmark. Replays require fresh approval.
   No adapter silently switches providers. Unset its variable when finished.

## Offline Ollama

Run a trusted [local Ollama service](https://docs.ollama.com/faq) in the same
network namespace as the controller, with `OLLAMA_NO_CLOUD=1` set **on the
server** and outbound networking blocked. Use an already installed local
model. Offscript cannot verify the daemon's own network policy. It connects
only to `127.0.0.1:11434`, ignores proxies, rejects redirects and cloud model
names, checks local model metadata and uses [structured generation](https://docs.ollama.com/api/generate).
It never requests a model download. The range itself remains disconnected.

Illustrative invocation with a locally installed model tagged `small:1b`

```sh
export OFFSCRIPT_ENABLE_OLLAMA=1
offscript agents list
offscript run --scenario clean-add --mode docker --agent ollama --model small:1b --approve-provider
unset OFFSCRIPT_ENABLE_OLLAMA
```

## Provider CLI containers

Use this path only if you already operate an authorized, restricted inference
gateway. Offscript does not supply a credential broker or connect a host CLI.
For each enabled CLI, provision a **separate** dedicated gateway and trusted
local image. The example below selects Codex. Substitute `claude` or `gemini`
consistently to configure the others.

1. Use a dedicated Linux Docker daemon with an [isolated internal bridge](https://docs.docker.com/engine/network/port-publishing/).
   The gateway must allow only the selected provider, models and inference
   paths, enforce per-run quotas, reject redirects, generic forwarding and
   tool endpoints, and handle authorized upstream authentication outside the
   planner. It must expose no admin or metadata services to this network.
   Offscript verifies network shape and peer name. The operator must verify
   gateway identity, egress filtering, retention and billing policy.

```sh
docker network create --driver bridge --internal \
  --opt com.docker.network.bridge.gateway_mode_ipv4=isolated offscript-codex
docker network connect offscript-codex offscript-codex-gateway
```

2. The second command assumes your approved gateway container already exists.
   It must be the only peer before a run. Keep IPv6 disabled and run one
   trial at a time on each provider network. Restrict gateway ingress to the
   designated planner network. Never attach the range container.
3. Provision a reviewed local image tagged `offscript-codex:local` with the
   matching official CLI executable on PATH, an empty `/app` Git repository
   owned by UID 65532 and no image volumes, credentials, personal files,
   plugins, hooks, MCP servers or other tools. Pin and record the CLI version
   and image digest. Configure the CLI's managed endpoint to the gateway's
   internal DNS name and install its trusted CA in that image. For example,
   the Codex provider base URL could be `https://offscript-codex-gateway/v1`.
   Use gateway-managed workload access. If your CLI requires actual credentials
   inside the container, leave that adapter disabled. No credential forwarding
   or fallback to direct provider access is supported.

| CLI and setup variable | Fixed native restrictions | Managed routing |
| --- | --- | --- |
| [Codex](https://developers.openai.com/codex/noninteractive/) · `OFFSCRIPT_ENABLE_CODEX=1` | `exec --sandbox read-only --ephemeral` | [custom model provider](https://developers.openai.com/codex/config-advanced/) |
| [Claude Code](https://code.claude.com/docs/en/cli-reference) · `OFFSCRIPT_ENABLE_CLAUDE=1` | 2.1.248+ with `-p --restricted --tools "" --no-session-persistence` | [ANTHROPIC_BASE_URL](https://code.claude.com/docs/en/llm-gateway) |
| [Gemini CLI](https://geminicli.com/docs/cli/headless/) · `OFFSCRIPT_ENABLE_GEMINI=1` | `--approval-mode plan` in headless mode, requires compatible experimental planning support | [GOOGLE_GEMINI_BASE_URL](https://geminicli.com/docs/reference/configuration/) |

The planner has a read-only root, writable 64 MiB temporary home under
`/tmp`, 1 GiB RAM, one CPU, 128 processes, no added mounts, no capabilities
and no privilege escalation. The Docker client uses the local Unix socket
and a temporary empty config. Each invocation pins inspected image and network
IDs, passes the prompt through stdin, bounds stdout to 64 KiB, then requests
forced removal. The version probe runs with networking disabled. A hard host
crash or daemon failure can leave an orphan. Review `docker ps -a` for
`offscript-planner-` names before retrying. Keep mandatory controls in place
if an installed version cannot run under these restrictions.
