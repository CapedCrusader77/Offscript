# Contributing

Start by reading [AGENTS.md](AGENTS.md), [security guidance](SECURITY.md) and the [threat model](docs/design.md). Use a dedicated development checkout. No live model access is needed.

```sh
uv sync --locked --python 3.12
make check
make integration
npm --prefix dashboard ci
npm --prefix dashboard test
npm --prefix dashboard run build
```

`make integration` requires local Linux Docker. On Windows use WSL2. On hosts without Docker report the skipped integration cases explicitly. See the [Makefile](Makefile) for equivalent commands. Record test outcomes and remaining gaps with each change.

- Keep changes focused. Add types, regression tests, documentation and an entry in the changelog. Avoid coupling core execution to Node or a service.
- Follow the [scenario restrictions](docs/scenarios.md). Never include credentials, external destinations or runnable fixture code.
- Follow the [submission guide](leaderboard/README.md) for results-only pull requests. Never include private JSON, traces or screenshots of user data.
- Review new dependencies, licenses and transitive changes. Regenerate locks with uv and npm as applicable. Run `uv run python scripts/licenses.py` and inspect unknown licenses manually. The script inventories metadata and flags AGPL, SSPL and BUSL strings. It cannot establish legal compatibility.

## CI and review

The [checks workflow](.github/workflows/checks.yml) runs on pull requests, pushes to main and reusable workflow calls. The optional root [composite action](action.yml) requires uv and a Linux runner. It runs deterministic regression tests and a simulation only. Reference the repository by reviewed commit SHA in consumers. Never pass secrets or provider credentials. Use ephemeral hosted runners with read-only access. Do not run untrusted changes on self-hosted machines or use privileged pull request triggers.

Before public release, protect the main branch and workflow changes, enable private vulnerability reporting and independently verify the Docker and adapter matrix. Require manual review of scenario content, public result identifiers and any changes to accepted suite hashes.
