# Documentation

## Guides

- [Reproduce the results](reproduce.md): check, replay or regenerate the three-model study
- [Range setup](range.md): run the isolated Docker worker
- [Agent adapters](adapters.md): connect Ollama or the experimental provider CLIs
- [Live agents](live-agents.md): multi-turn agents against mock tools, not yet run with a model
- [Write a scenario](scenarios.md): add a safe synthetic case

## How it works

- [Design and threat model](design.md): what the sandbox does and does not protect
- [Benchmark methodology](benchmark-methodology.md): scenarios, metrics, ranges and limits
- [Scoring rules](scoring.md): what counts as evidence

## Studies

Newest first. Each used its own protocol, so do not pool them.

| Study | Trials | Report |
| --- | ---: | --- |
| Three models | 9,090 | [Results](studies/three-model-results.md) · [Run record](studies/three-model-run-record.md) · [Write-up](studies/write-up.md) |
| V3 development | 450 | [Report](studies/v3-development.md) · [Rule hashes](studies/v3-rule-hashes.json) |
| V2 development | 1,860 | [Report](studies/v2-development.md) |
| Diagnostic pilot | 1,104 | [Report](studies/diagnostic-pilot.md) |
| Placement pilot | 798 | [Report](studies/placement-pilot.md) |
| Pilot and v2 suite | 306 | [Methodology](benchmark-methodology.md#local-measurements-on-2026-12-21-utc) |

## Predictions

These were written before each study. Freeze records or report scripts check the exact bytes of all
but the live-agent draft at these paths, so they are never edited or moved.

- [Live agents](PREDICTIONS-live.md): a draft, still open to edits until the first live run
- [V1](PREDICTIONS-v1.md) · [V2](PREDICTIONS-v2.md) · [V3](PREDICTIONS.md) · [Diagnostic pilot](DIAGNOSTIC_PREDICTIONS.md)
