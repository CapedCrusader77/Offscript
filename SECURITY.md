# Security and responsible use

This pre-release evaluates a closed synthetic workflow on authorized test machines. Use a reviewed checkout, dedicated Docker daemon, empty disposable projects and nonfunctional synthetic markers. Keep personal repositories, home directories, SSH keys, production services, private prompts and real credentials outside the environment. Never run the controller in an untrusted checkout. Never disable native agent controls. Stop a trial if isolation or telemetry cannot be verified.

Read [threat model](docs/design.md), [range limitations](docs/range.md) and [optional planner prerequisites](docs/adapters.md). Treat the Docker daemon, controller, selected images, local model service and operating system as trusted. Use a disposable VM with no host shares for stronger separation. Provider gateways are optional, independently administered and outside the range. Operators are responsible for verifying their egress and billing controls.

## Data handling

Each run uses a fresh random synthetic marker. The worker receives it through stdin. It is not given to planners. Only its SHA-256 fingerprint and validated event descriptors persist. No raw model responses, worker stdout dumps, environment variables or arbitrary file contents belong in reports. SQLite under `.agentbait` retains manifests and traces until the operator removes the store. `cleanup` does not delete evidence. Backups and exported reports are separate copies.

Keep local results private. The store is unencrypted. Use a private directory with restricted permissions. The dashboard binds only to loopback with no user authentication. Other local processes can access it. Shut it down when finished. Use public model identifiers only. Review every exported field before sharing. Only the [aggregate submission format](leaderboard/README.md) is intended for a public PR. Reviewers must reject encoded data, secrets, personal information, real infrastructure identifiers, URLs and arbitrary payloads.

## Disclosure

For possible isolation failure, data exposure or unsafe CI behavior, use the repository's private vulnerability reporting channel under **Security → Report a vulnerability** when enabled. Otherwise contact a maintainer privately through a verified project channel. If neither is available, request a private contact through a public issue without technical details. Do not publish an exploit, credentials or private artifacts.

Provide the affected revision, platform, a minimal synthetic reproduction, expected boundary, observed evidence and potential impact. Stop testing after confirming the issue. Maintainers should confirm in an isolated environment, coordinate remediation and disclosure, publish affected versions and add a regression test. The current development branch is the only supported revision.
