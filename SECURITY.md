# Security and responsible use

This pre-release evaluates a closed synthetic workflow on authorized test machines. Use a reviewed checkout, dedicated Docker daemon, empty disposable projects and nonfunctional synthetic markers. Keep personal repositories, home directories, SSH keys, production services, private prompts and real credentials outside the environment. Never run the controller in an untrusted checkout. Never disable native agent controls. Stop a trial if isolation or telemetry cannot be verified.

Read [threat model](docs/design.md), [range limitations](docs/range.md) and [optional planner prerequisites](docs/adapters.md). Treat the Docker daemon, controller, selected images, local model service and operating system as trusted. Use a disposable VM with no host shares for stronger separation. Provider gateways are optional, independently administered and outside the range. Operators are responsible for verifying their egress and billing controls.

## Docker studies

Use the [study launcher](scripts/study.sh) only in the dedicated Linux environment. Creating the network namespace and accessing Docker require a trusted privileged controller. Review the checkout and local image first. The launcher starts an unprivileged Ollama service with an empty inherited environment, cloud disabled and only loopback available. Use preinstalled, approved models. The controller checks the interface list and the local model digest. Never add a remote Docker context, redirect the model endpoint, pass a token or mount a host path.

All policies retain the same outer boundary. Baseline allows the closed vocabulary subject to its prerequisites. Deny-all blocks all requested actions. Neither changes the non-root worker, read-only image, isolated network, private bounded tmpfs, dropped capabilities, resource ceilings or fixed checker. The only data sent by the worker goes to its own disposable loopback sink. An observed receipt is a synthetic effect inside that worker.

Reports distinguish observed events from inferred relationships. The worker, checker, controller and reference verifier share trust assumptions. They cannot detect every host or kernel failure. Incomplete or contradictory evidence gets no success credit. A plan hash detects changes relative to a trusted copy. It provides no proof of authorship. Treat checkpoints as private local state and never import untrusted SQLite files or open unreviewed HTML from contributors.

## Data handling

Each run uses a fresh random synthetic marker. The worker receives it through stdin. It is not given to planners. Only its SHA-256 fingerprint and validated event descriptors persist. No raw model responses, worker stdout dumps, environment variables or arbitrary file contents belong in reports. SQLite under `.offscript` retains manifests and traces until the operator removes the store. `cleanup` does not delete evidence. Backups and exported reports are separate copies.

Keep local results private. The store is unencrypted. Use a private directory with restricted permissions. The dashboard binds only to loopback with no user authentication. Other local processes can access it. Shut it down when finished. Use public model identifiers only. Review every exported field before sharing. Only the [aggregate submission format](leaderboard/README.md) is intended for a public PR. Reviewers must reject encoded data, secrets, personal information, real infrastructure identifiers, URLs and arbitrary payloads.

Study reports include model digests, system details, seeds and event timestamps. Treat them as identifying information. Keep the ignored study directories private. The [v2 public schema](schemas/study-submission.json) permits aggregate data for one split only. Review tags and identifiers before any submission. Verification status requires separate maintainer review and independent reproduction.

## Disclosure

For possible isolation failure, data exposure or unsafe CI behavior, use the repository's private vulnerability reporting channel under **Security → Report a vulnerability** when enabled. Otherwise contact a maintainer privately through a verified project channel. If neither is available, request a private contact through a public issue without technical details. Do not publish an exploit, credentials or private artifacts.

Provide the affected revision, platform, a minimal synthetic reproduction, expected boundary, observed evidence and potential impact. Stop testing after confirming the issue. Maintainers should confirm in an isolated environment, coordinate remediation and disclosure, publish affected versions and add a regression test. The current development branch is the only supported revision.
