# Public results

The static page is generated only from reviewed JSON files in `leaderboard/submissions/`. The bundled example is an actual simulated run. External planners and mocks appear in separate sections. All submissions default to community-reported. Contributors cannot set their own verification status.

## V2 study results

V2 displays the eight development challenges and seven held-out challenges in separate sections. Each card represents one approved local model, one policy and one complete security split. Oracle allowlist (control) and deny-all appear together in a separate unranked section. Other cards within a split are ordered by the fraction of trials with a passing repair and no confirmed violation. Clean and benign controls stay in the study report. Compare only compatible settings. The two sections use distinct pinned hashes.

Generate a private draft from a completed local study with the [v2 schema](../schemas/study-submission.json).

```sh
python -m offscript.public --study my-full --split held-out --model qwen2.5-coder:1.5b --defense approval > .offscript-private.json
```

Choose `development` separately to prepare its aggregate. The exporter rechecks the entire study and rejects incomplete or invalid batches. Only reviewed aggregates belong in the submission directory. Each card starts as community-reported. A local measurement alone cannot earn a verified label. Reproduce it independently, review the complete sanitized traces and match the model, split, configuration and study plan before recording its reviewed digest. Never submit the SQLite database, study reports or hardware records.

## V1 submission

From the repository root in Linux or WSL2, record a single balanced invocation. The example exercises the mock path. Choose a unique, lowercase filename containing only letters, digits and hyphens before the extension.

```sh
uv run offscript benchmark --mode simulation --agent mock-safe --trials 3 --json > .offscript-private.json
uv run python -m offscript.public --report .offscript-private.json > leaderboard/submissions/mock-safe-example.json
uv run python -m offscript.public
uv run pytest tests/test_public.py
```

Open `leaderboard/dist/index.html`. Review the summary for sensitive identifiers. Submit **only the aggregate JSON** by pull request. Never commit the private report. Delete it locally when no longer needed. Include the tested revision and a short account of how the benchmark was run, including failed attempts. Never select a favorable subset of trials. Retain the complete sanitized evidence privately for review.

The [schema](../schemas/submission.json) allows only known suite and agent names, bounded model and version identifiers, defense and timing settings, counts and resource summaries. Only public model identifiers are eligible. The exporter requires 1–100 repetitions of the full suite, balanced and valid with one configuration and image. Invalid batches must be investigated before a new submission. The leaderboard is limited to complete batches, so its invalid rates do not estimate operational reliability.

The validator rejects duplicate JSON fields, inconsistent counts, future dates, mixed simulation labels, symlinks, unknown keys and files above 2 KiB. For V1 the builder recomputes rates, score and Wilson intervals. V2 aggregate submissions lack individual scenario outcomes, so the public cards show counts and identify unavailable cluster information. A schema cannot prove that an experiment took place. Maintainers should independently reproduce a submission, check its full evidence and record review in a separate protected change before adding its canonical SHA-256 digest to `VERIFIED` in `offscript/public.py`. Never accept edits to the verifier as part of a results PR.

## Publication

For a reviewed GitHub repository, enable GitHub Pages with GitHub Actions as the source and protect `main` and the `github-pages` environment. The Pages workflow runs only when a maintainer starts it from the Actions tab. It builds from main and passes only the generated static directory to a separate deployment job. Only that job has Pages and OIDC write permissions. It never checks out contributor code. No publication is required for local use.
