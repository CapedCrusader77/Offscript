# Changelog

## Unreleased · 0.1.0 development

- Added a readiness check for live runs. It proves a model can call the tools and see their results, and estimates run times. Runs refuse to start without it, and record a fingerprint of the predictions file.
- Live reports now include a chart of what each defense stops and what it costs. Simulated charts say so inside the picture.
- Live runs now allow one writer at a time and ask Windows not to sleep while a model works.
- Fixed live scoring for messages with several recipients, harmless address styles and numbers inside longer numbers. Runs now keep the model's words, times and errors, and two new commands show one episode or a run's progress.
- Fixed a flaw that would have favored the `reminder` defense with Llama 3.1, whose template hides the tools unless the last message is from the user. Live runs now also refuse silent trimming of old messages, and the readiness check reads the exact prompt under every defense.
- Added a command that judges the live-agent predictions from two complete runs, written before any model was run. The suite fingerprint now covers the injected wording as well as the tasks.
- Accepted nine live-agent predictions before any model was run. Two are marked as sanity checks. The first complete full-suite run of each model decides them.
- Added a live-agent harness, `python -m offscript.live`: multi-turn agents against four mock tools, 22 tasks with six attack goals in four framings, seven defenses and two controls, replay-verified episodes, worst-case scores and paired comparisons with no defense. It has been run with scripted stand-ins only.
- Renamed the project from AgentBait to Offscript. This covers the package, the `offscript` command, `OFFSCRIPT_*` variables, `offscript.toml`, the `.offscript` store and `offscript-*` Docker names. There are no aliases for the old names. Git tags and archived records keep the original spelling.
- Prepared the repository for a public release. Grouped study reports under docs/studies and images under docs/assets, and added index pages for docs, scripts and evaluation.
- Pinned GitHub actions, the audit tool and the Docker base image. Added Dependabot, a size limit for replay archives and an archive check in CI. The Pages workflow now runs only when started by hand.
- Rewrote the README around a real example, the findings and a quick start. Fixed a sticky heading on the study page.
- Added a three-model study page to the dashboard, with data rebuilt from the archive and checked by a test. Replaced the scatter plot and donut with ranges and a bar, grouped evidence by request, and removed the recharts dependency.
- Added the 128 KB replay archive to the repository as an approved exception to the rule on generated runs.
- Added three-model results, a reproduction script and guide, and an unpublished write-up draft. Corrected the authorship counts in the generated reports without changing any metric.
- Added a separate multi-model runner with saved plans, a fixed context length, a retry rule and a held-out lock. Added an archive replay check.
- Added a three-scenario arithmetic repair suite, Docker worker, explicit mock simulation and six defense configurations.
- Added synthetic markers, verified transcripts, replay, SQLite, statistical reports and offline planner tests.
- Added a read-only local dashboard, static leaderboard, aggregate validator and GitHub Actions workflows.
- Fixed Docker 29 image inspection when the optional volume field is absent. Verified the six Docker configurations and a local Ollama benchmark on WSL2.
- Native Linux, provider CLI integrations and hosted workflows still require independent verification.
