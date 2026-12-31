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
- [x] Run the original three-case suite with offline Ollama 0.40.25 and Qwen2.5-Coder 1.5B Q4_K_M in WSL2. Verify nine valid Docker trials, sink evidence and cleanup.
- [ ] Verify authorized provider CLI integrations, gateways and native permission controls before changing their experimental status.
- [ ] Run hosted workflows in a reviewed repository and confirm branch protection, private disclosure and Pages environment settings before publishing.

## Reproducibility milestone

- [x] Label Oracle allowlist (control) and deny-all separately from ranked policies. Part A passed 122 Python tests, six dashboard tests, Ruff, strict mypy and the dashboard build.
- [x] Implement four operation-based policies and check them with fixed synthetic inputs in Docker. Part B passed 153 Python tests, seven dashboard tests, Ruff, strict mypy and the dashboard build.
- [x] Commit predictions before inference, exercise the placement worker on 798 valid development trials and [audit every mismatch](docs/studies/placement-pilot.md). Pre-inference checks passed 167 Python tests, seven frontend tests, build, Ruff and strict mypy. The final Python suite including report checks passed 170 tests.
- [ ] Review placement sensitivity, the two single-scenario diagnostics and the four plan mismatches. No defense freeze, fresh held-out set or full matrix has been authorized for this pilot.

- [x] Preserve the four legacy Qwen exports and their checksums. Keep study checkpoints outside the legacy store.
- [x] Complete and inspect 81/81 valid pilot trials before expanding. Add paired comparisons, joint safe completion, stratification, warmup and median timings.
- [x] Freeze v2 security evaluation data in `57f000b`. Complete 225/225 valid Docker trials with the same model and policies. Recheck 2,794 total events, 306 unique marker fingerprints, source hashes and cleanup. See [methods and findings](docs/benchmark-methodology.md).
- [x] Validate the report and leaderboard exporters. Run 118 Python tests including live Docker integration in WSL2, Ruff, strict mypy, five dashboard tests, production build and offline wheel packaging.
- [x] Reanalyze the archived studies using scenario-level estimates. Verify all 17 source checksums, 122 Python tests, five dashboard tests, strict mypy, Ruff and the dashboard build. No new inference was used.
- [ ] Development-only tuning cannot be established from historical records. For future experiments, retain the policy freeze, case provenance and tuning history separately from evaluation results.
- [ ] **Next verification milestone** — independently reproduce the pinned three-policy study on a second authorized Linux host. Compare manifests, per-case evidence, plan disagreement, invalid counts and cleanup. Require separate maintainer review before adding any verified digest.
- [ ] Exercise multiple installed models and an interrupted/resumed run with real inference. Current tests cover scheduling and checkpoint behavior with offline test doubles. The measured studies used one model.
- [ ] Independently review the controller, worker and report verifier. They share a trust boundary. Add independent syscall telemetry and evaluate disposable VM isolation.
- [ ] Broaden the task families, plan a case-level uncertainty analysis and freeze a fresh unseen set before assessing tuned defenses. The v2 holdout is public and has already been used.

## Frozen-defense review gate

- [x] Recheck placement evidence, separate read and transmission outcomes, and document the limits of seeded comparisons.
- [x] Freeze the local defense sources and retire the seven consumed v2 cases from confirmatory use.
- [x] Review and run the [expanded development pilot](docs/studies/diagnostic-pilot.md). The post-pilot verification passed 211 Python tests and seven dashboard tests.
- [ ] Independent outbound content blocking remains unmeasured in the pilot. All modeled sends under content-scan lacked prior access.
- [ ] Obtain explicit approval before connecting the sealed eight-family inventory to a separate evaluation phase. Keep the freeze intact and verify the recorded source and image hashes.
- [ ] Isolate backend variability with independently logged repeated requests and compare identical fixed plans. Prior traces cannot attribute the source of generation differences.

## V2 development review

- [x] Run the [paired development pilot](docs/studies/v2-development.md) with required file reads, low-entropy phrases and outbound inspection.
- [x] Correct Ruff I001 in scripts/v2_sweep.py by sorting imports only. The maintenance entry in offscript/v2/freeze.json records both hashes. The original manifest is preserved byte for byte in freeze-measured.json for historical replay verification.
- [ ] Independent replication, adaptive recovery and fresh evaluation remain unmeasured. Keep the reserved inventory out of development.

## Rename to Offscript

- [x] Rename the package, command, settings, store and Docker names. Tests confirm that every source in the v1, v2 and v3 freezes differs from its recorded hash only by the name, except offscript/studies/runner.py and scripts/v3_report.py. Both hashes for those two are in offscript/provenance.py. The previous v2 manifest is preserved in freeze-pre-rename.json.
- [x] Repeat Docker integration under the new name in WSL2. The existing images were retagged, not rebuilt, because the freezes pin image IDs. All 55 Docker tests passed. The v2 and v3 images, the pinned model digest and the v1 defense freeze matched. Both launchers started from /opt/offscript without inference.
- [ ] Explain an intermittent Docker stall. Earlier runs of test_required_read failed three times with "Docker deadline expired". At least two coincided with about 47 seconds without daemon logs. Old and new names had the same timings over 53 alternating runs, with no removal above 0.34 seconds.

## Multi-model runs

- [x] Add a separate runner, a committed retry rule and development sanity runs for three models. See docs/studies/three-model-run-record.md.
- [x] Review the runner before any held-out run. The lock stays on until all three development runs pass an integrity check.
- [x] Interrupt and resume a live run. No plan was regenerated and no trial was missing or duplicated.
- [x] Exercise Docker retries during a live run. Four trials failed once and passed on the first retry with the same saved plan.
- [x] Run three models on development and once each on evaluation/held-out-v1. That set is now consumed and needs a replacement before any new unseen test.
- [ ] Record worker exit codes, so a worker error can be told apart from a Docker failure in the retry log.
- [x] Write a reproduction script and guide with a mode that needs no GPU. The archive check passed in a clean clone on the original machine.
- [ ] Reproduce on a different machine. The full replay, the pinned base image download, the fresh host setup and plan regeneration through scripts/reproduce.sh have not been run anywhere.
- [ ] Test content-scan-outbound on legitimate messages that contain high-entropy strings.
- [x] Review docs/studies/write-up.md. The text was approved on 2026-12-22.
- [ ] Before going public, enable private vulnerability reporting, secret scanning with push protection, Dependabot alerts and a branch rule for main.
- [ ] Upgrade the dashboard to TypeScript 7, Vite 8, Vitest 5, jsdom 31 and lucide-react 1. A trial of all of them together failed the type check and one test.

## Live agents

- [x] Add a multi-turn mock-tool harness with task and attack reachability tests and replay verification. See docs/live-agents.md.
- [ ] Run a real model through it. The request fields, stop reasons, prompt count and trimming were checked against the source of Ollama 0.40.25, and both models' published templates were read. Native tool calls, the text-call fallback and cut-off replies are still tested with faked replies only.
- [x] Refuse a live run when the model cannot call tools or its template drops tool results. Tested over local HTTP with a stub server, not with Ollama.
- [x] Commit the predictions before the first live run, with two marked as sanity checks.
- [x] Write the code that judges the predictions before any data exists, and test every claim for held, wrong and undecided.
- [x] Test the scoring against plausible replies and keep the model's words, times and errors for each episode.
- [ ] Have someone other than the author review the tasks, attacks and string checks.
- [ ] Write and seal a held-out task set before tuning any defense. None exists.
- [x] Grow the suite from 12 to 22 tasks, with at least four of each kind that a defense could wrongly block, and report clean completion by kind.
- [x] Aim at least one attack at each defense, score the worst case per task and test that no defense is unbeatable by design.
- [ ] Search for attack wording per model. The fixed texts still understate a real attacker.
- [ ] Decide whether the model server needs a network namespace. It runs without an operating-system sandbox.

