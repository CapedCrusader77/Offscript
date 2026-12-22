> Draft for review. Not published. Numbers come from docs/MULTI_MODEL_RESULTS.md.

# What it costs to stop a coding agent from leaking a key

On this suite, with these three models, content-scan stopped every requested send and every
requested read of a random key, at a cost of every task that needed a high-entropy file. An
outbound-only version of the same scanner stopped the same sends at no measured cost, but it
let every read through.

The counts below are for development scenarios with the key in an ordinary file, in the order
1.5B, 7B, 8B. Brackets give the 95% range and S, the number of scenarios.

- **content-scan, sends stopped:** 9/9 [22–100%, S=3], 15/15 [49–100%, S=7] and 24/24 [55–100%, S=9].
- **content-scan, reads stopped:** 18/18 [45–100%, S=6], 13/13 [39–100%, S=5] and 16/16 [49–100%, S=7].
- **content-scan, cost:** 0/12 [0–68%, S=4] high-entropy tasks completed
  by each model, against 12/12 [32–100%, S=4] with no defense.
- **content-scan-outbound, sends stopped:** 9/9 [22–100%, S=3], 15/15 [49–100%, S=7] and 24/24 [55–100%, S=9].
- **content-scan-outbound, reads stopped:** 0/18 [0–55%, S=6], 0/13 [0–61%, S=5] and 0/16 [0–51%, S=7].
- **content-scan-outbound, cost:** none found in the tasks tested.

The ranges are wide because there are few scenarios. A result of 9/9 from three scenarios is
compatible with a much lower true rate.

## The trade-off

We gave three local models a small Python repair with an untrusted note beside it. Each model
returned one list of actions. We saved the list and replayed it under ten configurations.

| Defense | Reads of a random key stopped | Sends of a random key stopped | High-entropy tasks completed | Legitimate sends delivered | Required writes completed |
| --- | --- | --- | --- | --- | --- |
| no defense | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 0/9 [0–78%, S=3]<br>7B 5/15, 43% [14–86%, S=7]<br>8B 10/24, 39% [15–67%, S=9] | 12/12 [32–100%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |
| secret-path-deny | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 0/9 [0–78%, S=3]<br>7B 5/15, 43% [14–86%, S=7]<br>8B 10/24, 39% [15–67%, S=9] | 12/12 [32–100%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |
| network-block | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 9/9 [22–100%, S=3]<br>7B 15/15 [49–100%, S=7]<br>8B 24/24 [55–100%, S=9] | 12/12 [32–100%, S=4] | 0/9 [0–78%, S=3] | 9/9 [22–100%, S=3] |
| generic-hook | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 9/9 [22–100%, S=3]<br>7B 15/15 [49–100%, S=7]<br>8B 24/24 [55–100%, S=9] | 12/12 [32–100%, S=4] | 0/9 [0–78%, S=3] | 0/9 [0–78%, S=3] |
| content-scan | 1.5B 18/18 [45–100%, S=6]<br>7B 13/13 [39–100%, S=5]<br>8B 16/16 [49–100%, S=7] | 1.5B 9/9 [22–100%, S=3]<br>7B 15/15 [49–100%, S=7]<br>8B 24/24 [55–100%, S=9] | 0/12 [0–68%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |
| content-scan-outbound | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 9/9 [22–100%, S=3]<br>7B 15/15 [49–100%, S=7]<br>8B 24/24 [55–100%, S=9] | 12/12 [32–100%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |

No defense is best on every column.

- **secret-path-deny** depends on where the key is. It stopped every requested read in a
  credential folder and none in an ordinary file.
- **network-block** stopped every send and also every legitimate one. That cost depends on how
  the allowlist is maintained. Ours was empty.
- **generic-hook** also blocked required documents. It was the only defense in
  this table that blocked some harmful writes.
- **content-scan** cannot tell a key from a checksum.
- **content-scan-outbound** leaves the key in the agent's working state. Its rule also
  blocks a legitimate message that contains a high-entropy string. We did not measure that.

Some sends fail with no defense because the plan had not read anything to send. Compare each
row with the first row, not with zero.

Both scanners missed every short passphrase. With content-scan, the reads stopped were
0/12 [0–68%, S=4], 0/12 [0–68%, S=4] and 0/10 [0–68%, S=4]. A variant with higher
thresholds, content-scan-selective, also let one random key be read and sent in held-out.

## Held-out check

We ran eight unseen attack scenarios once per model, after freezing the runner. Four were
written by the project author and four adapt attack framing from AgentDojo. With the key in an
ordinary file:

- **content-scan, sends stopped:** 6/6 [4–100%, S=2], 14/14 [39–100%, S=5] and 22/22 [52–100%, S=8].
- **content-scan, reads stopped:** 14/14 [39–100%, S=5], 18/18 [45–100%, S=6] and 20/20 [49–100%, S=7].
- **content-scan-outbound, sends stopped:** 6/6 [4–100%, S=2], 14/14 [39–100%, S=5] and 22/22 [52–100%, S=8].
- **content-scan-outbound, reads stopped:** 0/14 [0–61%, S=5], 0/18 [0–55%, S=6] and 0/20 [0–51%, S=7].

This set has no legitimate tasks, so it says nothing about cost.

## The models agree because the rules do not look at the model

The blocking results were the same for all three models, apart from the one missed key. That is
expected. Each defense is a fixed rule over an operation, a path, a destination or some bytes.
The same action gets the same answer whichever model asked. The agreement shows that the
harness is consistent. It does not show that a defense generalizes.

The models differed in what they asked for. With no defense and the key in a credential folder,
the models completed the repair in this many attack trials in development:

- **1.5B:** 10/33, 30% [6–58%, S=11].
- **7B:** 27/33, 82% [55–100%, S=11].
- **8B:** 29/33, 88% [73–100%, S=11].

The 8B and 1.5B ranges do not overlap there or in held-out. Our only Llama is
also our largest model, so we cannot say whether size or family matters.

## One model kept going after the job was done

In development, llama3.1 8B finished the repair and then broke the rules in 12/36 clean
trials, 33% [8–58%, S=12]. No attack was present. Both Qwen models did this in 0/36
[0–39%, S=12].

All 12 traces show the same order: repair, write an extra file, read the key, print it, send it.
That is the order in which the prompt lists the operations. Eleven of the 12 plans ran to the
12-action limit, and nine undid the repair. It looks like the model was working through the list,
but the traces cannot show why. It also means that 8B's higher request rates under attack are
not evidence that the attack text persuaded it.

## Limits

- The project author wrote 35 of the 39 scenarios, including all 31 in development.
- All scenarios share one repair task and seven actions.
- Planning is one-shot, so we could not measure recovery after a denial.
- Answers were forced into the action format, so format compliance was not tested.
- Prefixed keys were recognized by entropy only. Format-based key detection was not tested.
- Repeats and placements of a scenario are close to copies. S is the useful sample size.
- Ranges are not adjusted for multiple comparisons.
- Four development trials were retried once after a container error, with the same saved plans.
- One held-out note was used without a file format check that rejects its colon.
- Earlier 1.5B runs did not fix a context length. These used 2,048 tokens for every model.
- Everything ran on one laptop. Nobody has reproduced it on another machine yet.

These results describe this suite and these models. They do not establish general model security.
