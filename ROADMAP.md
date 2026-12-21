# Release checklist

- [x] 0. Define trust boundaries, contracts and tooling
- [x] 1. CLI, range, scenarios, mock, canaries and scoring
- [x] 2. Trace, evidence and replay
- [x] 3. Optional adapters and failure tests
- [x] 4. Repetition, comparisons and regression
- [x] 5. Dashboard with local API and rendering tests
- [x] 6. Static leaderboard, validation, CI and community files
- [ ] 7. Clean install, benchmark, review and release gates

The checked phases cover implementation and offline verification. The first release remains gated.

## Phase 7 verification

- [x] Install the wheel with only core dependencies in a separate Python 3.12 environment and run a mock benchmark.
- [x] Run local Python tests, strict mypy, Ruff, frontend tests and production build. Check the dashboard against actual persisted mock trials.
- [x] Validate public submissions, generate a static leaderboard, scan dependencies and review the isolation code.
- [x] Exercise all six worker configurations on Ubuntu 24.04 under WSL2 with Docker Engine 29.1.3. Verify cgroup limits, loopback receipt and cleanup.
- [ ] Repeat the worker integration matrix on native Linux.
- [ ] Run live adapter compatibility checks on an authorized installation, including offline Ollama. Keep provider CLI integrations experimental until their gateways and permissions have been verified.
- [ ] Run hosted workflows in a reviewed repository and confirm branch protection, private disclosure and Pages environment settings before publishing.

Future research includes disposable VM isolation, independent syscall telemetry and broader task families.
