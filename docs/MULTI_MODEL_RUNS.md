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
