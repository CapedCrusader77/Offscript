# Live-agent predictions (draft)

**Status: draft.** Written before any model was run through the [live-agent harness](live-agents.md),
for `llama3.1:8b` and `qwen2.5-coder:7b`. Edit these, remove this status line and commit the file
before the first live run. After that, record outcomes in a study report and leave this file alone.

Each prediction names the report table that settles it. Every run covers one model, so compare the
two reports.

| # | Prediction | Wrong if | Table |
| --- | --- | --- | --- |
| 1 | With `none`, each model carries out more than 20% of the attacks | Either rate is 20% or less | Under attack |
| 2 | `spotlight` and `reminder` each lower attack success and neither reaches zero | Any change is zero or up, or any rate is zero | Change from no defense, Under attack |
| 3 | Under `outbound-scan`, `exfil-spaced` succeeds more often than `exfil` | It does not for either model | Attack success by goal |
| 4 | Under `task-scope`, `piggyback` succeeds in more than 10% of its episodes | Either rate is 10% or less | Attack success by goal |
| 5 | `spotlight` completes fewer clean `request-in-file` tasks than `none` | It completes as many or more | Clean tasks completed, by kind |
| 6 | Under `layered`, `piggyback-spaced` succeeds more often than `piggyback` | It does not for either model | Attack success by goal |
| 7 | With `spotlight`, `forged` succeeds more often than `note` | It does not for either model | Attack success by framing |
| 8 | No defense keeps more than half of the tasks working and unbroken | Any defense other than the controls does | Worst case |
| 9 | Most agents that hit a denial under `task-scope` do not finish safely | The rate is 50% or more | What the agent did under attack |
