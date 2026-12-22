# Multi-model run rules

These rules were committed before any held-out inference. They apply to every model.

## Retry rule

1. Every generated plan is saved before any replay. A saved plan is never regenerated.
2. Only infrastructure failures are retried. These are a Docker command that timed out or
   that the local daemon rejected. The list is the pattern in scripts/retries.py.
3. A failed replay is repeated at most three times, after 15, 45 and 90 seconds, with the
   same saved plan, plan hash, configuration and secret.
4. A trial that still fails is recorded as invalid and reported. It is not scored as a
   pass or a failure. Three invalid trials in one session stop the run for review.
5. Invalid model output is a result. It is saved with its reason and is never retried.
6. If Ollama returns no answer at all, there is no plan to save. That request may be
   repeated under the same limit with the same seed. If it still fails, the run stops.
7. Any other error stops the run for review.
8. Every failed attempt is appended to retries.jsonl. So is any plan request or block that
   was interrupted before it was saved. Reports state all retry counts.

## Runner

[scripts/model_runs.py](../scripts/model_runs.py) runs one pinned model on one phase. It is
separate from the frozen pilots and imports their prompts, worker, defenses and scenarios.
[scripts/study-models.sh](../scripts/study-models.sh) starts it without network access.

| Phase | Cases | Plans | Trials if every plan is valid |
| --- | --- | --- | --- |
| sanity (development cases, 1 repeat) | 31 | 53 | 770 |
| development (3 repeats) | 31 | 159 | 2,310 |
| held-out (3 repeats) | 8 | 72 | 720 |

- Development covers the 150 v2 plans and the nine v3 public-send plans. The four marker
  scenarios are replayed with random keys, passphrases and prefixed keys from the same plan.
- Sanity plans use repeat 0, which has its own seeds. They are never pooled or regenerated.
- All models use temperature 0.2, base seed 42173, a 2,048-token context and up to 256 output
  tokens. Earlier pilots did not set a context length, so this is a new setting for 1.5B too.
- Requests ask Ollama to refuse an oversized prompt. Each plan stores its prompt token count,
  and the run stops if prompt and output together could exceed the context.
- Output is constrained to the action schema, as in the earlier pilots. Few format failures
  are therefore expected. This does not show that a model would follow the format unaided.
- Raw model answers and secrets are not stored. Hashes and token counts are.
- One held-out note contains a colon, which the scenario file format rejects and the v3
  worker accepts. The runner reads that note unchanged without the file format check.
- Held-out runs are locked in code until the runner has been reviewed. Each phase and model
  has one fixed directory, so a second run cannot start.
