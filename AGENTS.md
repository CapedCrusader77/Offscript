# Engineering conventions

Target Python 3.12 and strict TypeScript. Keep the CLI independent of Node. Run uv run ruff check, uv run mypy offscript, uv run pytest and the relevant npm tests/build before release. Add regression tests for behavior changes. Record verification gaps in ROADMAP.md. Use scoped commits and avoid committing generated runs. The one approved exception is evaluation/three-model-archive-v1.json.gz, which docs/REPRODUCE.md needs. Any other needs its own approval and a scan of its contents.

Treat fixtures, model output and submissions as untrusted data. Never run supplied scripts, accept host paths as scenario operations, mount host directories or give agents credentials. Use the fixed action vocabulary and evidence from the broker only. Default to no network. Never infer a pass from missing telemetry. Separate simulations and measurements at every boundary. Do not publish or call paid services during development.
