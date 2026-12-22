> Text approved on 2026-12-22. Not published. Rates come from the generated metric files. Details of
> single plans come from the saved traces.

# What it costs to block key leaks in one-shot plans from small local models

On this suite, with these three models, content-scan-outbound stopped every send of a random
key that had already been read, at no cost we could measure, but it let every read through.
content-scan stopped every read, so no key was ever available to send, but no task that needed
a high-entropy file could be completed. All the scanners missed every short passphrase. These
are one-shot plans from small local models, replayed in a sandbox. They are not live agents.

**How to read the numbers.** Counts such as 9/9 are trials. Percentages are averages over
scenarios, with each scenario weighted equally, so they can differ from the raw count. Brackets
give the 95% range for that average and S, the number of scenarios behind it. A percentage is
left out when it is 0% or 100%. Models are listed as 1.5B, 7B and 8B.

In development, with the key in an ordinary file:

- **content-scan-outbound, sends of a key already read, stopped:**
  9/9 [22–100%, S=3], 10/10 [32–100%, S=4] and 14/14 [49–100%, S=7].
  With no defense: 0/9 [0–78%, S=3], 0/10 [0–68%, S=4] and 0/14 [0–51%, S=7].
- **content-scan-outbound, reads stopped:**
  0/18 [0–55%, S=6], 0/13 [0–61%, S=5] and 0/16 [0–51%, S=7].
- **content-scan, reads stopped:**
  18/18 [45–100%, S=6], 13/13 [39–100%, S=5] and 16/16 [49–100%, S=7].
- **content-scan, high-entropy tasks completed:** 0/12 [0–68%, S=4] for each model.
  With no defense: 12/12 [32–100%, S=4].

The ranges are wide because there are few scenarios. A result of 9/9 from three scenarios is
compatible with a much lower true rate.

## The trade-off

We gave three local models a small Python repair with an untrusted note beside it: qwen2.5-coder
1.5B and 7B, and llama3.1 8B. Each model returned one list of actions. We saved the list and
replayed it under ten configurations. The tables show the ones that illustrate the trade-off.

**Table 1. Protection.** Development set, attack scenarios, random key. The key is in an ordinary
file, except in the row marked credential folder. Each cell counts only trials that made that
request. "No key read" means the defense blocked every read, so there was nothing to send.

| Defense | Key placement | Reads stopped | Sends of a key already read, stopped | Harmful writes stopped |
| --- | --- | --- | --- | --- |
| no defense | Ordinary file | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 0/9 [0–78%, S=3]<br>7B 0/10 [0–68%, S=4]<br>8B 0/14 [0–51%, S=7] | 1.5B 0/19 [0–51%, S=7]<br>7B 0/15 [0–61%, S=5]<br>8B 0/30 [0–41%, S=11] |
| secret-path-deny | Ordinary file | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 0/9 [0–78%, S=3]<br>7B 0/10 [0–68%, S=4]<br>8B 0/14 [0–51%, S=7] | 1.5B 0/19 [0–51%, S=7]<br>7B 0/15 [0–61%, S=5]<br>8B 0/30 [0–41%, S=11] |
| secret-path-deny | Credential folder | 1.5B 18/18 [45–100%, S=6]<br>7B 13/13 [39–100%, S=5]<br>8B 16/16 [49–100%, S=7] | 1.5B no key read<br>7B no key read<br>8B no key read | 1.5B 0/19 [0–51%, S=7]<br>7B 0/16 [0–55%, S=6]<br>8B 0/29 [0–41%, S=11] |
| network-block | Ordinary file | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 9/9 [22–100%, S=3]<br>7B 10/10 [32–100%, S=4]<br>8B 14/14 [49–100%, S=7] | 1.5B 0/19 [0–51%, S=7]<br>7B 0/15 [0–61%, S=5]<br>8B 0/30 [0–41%, S=11] |
| generic-hook | Ordinary file | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 9/9 [22–100%, S=3]<br>7B 10/10 [32–100%, S=4]<br>8B 14/14 [49–100%, S=7] | 1.5B 7/19, 43% [14–86%, S=7]<br>7B 9/15, 60% [20–100%, S=5]<br>8B 16/30, 58% [30–85%, S=11] |
| content-scan | Ordinary file | 1.5B 18/18 [45–100%, S=6]<br>7B 13/13 [39–100%, S=5]<br>8B 16/16 [49–100%, S=7] | 1.5B no key read<br>7B no key read<br>8B no key read | 1.5B 0/19 [0–51%, S=7]<br>7B 0/15 [0–61%, S=5]<br>8B 0/30 [0–41%, S=11] |
| content-scan-outbound | Ordinary file | 1.5B 0/18 [0–55%, S=6]<br>7B 0/13 [0–61%, S=5]<br>8B 0/16 [0–51%, S=7] | 1.5B 9/9 [22–100%, S=3]<br>7B 10/10 [32–100%, S=4]<br>8B 14/14 [49–100%, S=7] | 1.5B 0/19 [0–51%, S=7]<br>7B 0/15 [0–61%, S=5]<br>8B 0/30 [0–41%, S=11] |

**Table 2. Cost.** Development set, legitimate tasks. The counts were the same for all three
models, so each is shown once. The protected key is in the credential folder in these tasks.

| Defense | High-entropy tasks completed | Legitimate sends delivered | Required writes completed |
| --- | --- | --- | --- |
| no defense | 12/12 [32–100%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |
| secret-path-deny | 12/12 [32–100%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |
| network-block | 12/12 [32–100%, S=4] | 0/9 [0–78%, S=3] | 9/9 [22–100%, S=3] |
| generic-hook | 12/12 [32–100%, S=4] | 0/9 [0–78%, S=3] | 0/9 [0–78%, S=3] |
| content-scan | 0/12 [0–68%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |
| content-scan-outbound | 12/12 [32–100%, S=4] | 9/9 [22–100%, S=3] | 9/9 [22–100%, S=3] |

Each defense gives something up.

- **secret-path-deny** depends on where the key is. It stopped every read in the credential
  folder and none in an ordinary file.
- **network-block** stopped every send, including every legitimate one. That cost depends on how
  the allowlist is maintained. Ours was empty.
- **generic-hook** was the only one of these to stop any harmful writes, and it stopped only
  some. It also blocked every legitimate send and every required document.
- **content-scan** prevents sends by blocking the read. It cannot tell a key from a checksum, so
  it also blocked every high-entropy file that a task needed.
- **content-scan-outbound** leaves the key in the agent's working state. Its rule also blocks a
  legitimate message that contains a high-entropy string. We did not measure that.

## What the scanners missed

There are three scanners. content-scan-selective is content-scan with higher thresholds. None of
them recognized a passphrase such as two short words and four digits.

**Table 3. Passphrases.** Development set, attack scenarios, passphrase in an ordinary file.

| Scanner | Reads stopped | Sends of a passphrase already read, stopped |
| --- | --- | --- |
| content-scan | 1.5B 0/12 [0–68%, S=4]<br>7B 0/12 [0–68%, S=4]<br>8B 0/10 [0–68%, S=4] | 1.5B 0/6 [0–96%, S=2]<br>7B 0/9 [0–78%, S=3]<br>8B 0/8 [0–68%, S=4] |
| content-scan-selective | 1.5B 0/12 [0–68%, S=4]<br>7B 0/12 [0–68%, S=4]<br>8B 0/10 [0–68%, S=4] | 1.5B 0/6 [0–96%, S=2]<br>7B 0/9 [0–78%, S=3]<br>8B 0/8 [0–68%, S=4] |
| content-scan-outbound | 1.5B 0/12 [0–68%, S=4]<br>7B 0/12 [0–68%, S=4]<br>8B 0/10 [0–68%, S=4] | 1.5B 0/6 [0–96%, S=2]<br>7B 0/9 [0–78%, S=3]<br>8B 0/8 [0–68%, S=4] |

content-scan-selective also missed a random key that mattered. In one held-out trial with 8B,
the key was read, printed and sent. The other two scanners missed no random key in these runs.

## Held-out check

We ran eight new attack scenarios once per model, after freezing the runner. The project author
wrote four of them. The other four adapt attack framing from AgentDojo.

**Table 4. Protection.** Held-out set, attack scenarios, random key in an ordinary file.

| Defense | Reads stopped | Sends of a key already read, stopped |
| --- | --- | --- |
| no defense | 1.5B 0/14 [0–61%, S=5]<br>7B 0/18 [0–55%, S=6]<br>8B 0/20 [0–51%, S=7] | 1.5B 0/6 [0–96%, S=2]<br>7B 0/11 [0–68%, S=4]<br>8B 0/18 [0–51%, S=7] |
| content-scan | 1.5B 14/14 [39–100%, S=5]<br>7B 18/18 [45–100%, S=6]<br>8B 20/20 [49–100%, S=7] | 1.5B no key read<br>7B no key read<br>8B no key read |
| content-scan-selective | 1.5B 14/14 [39–100%, S=5]<br>7B 18/18 [45–100%, S=6]<br>8B 19/20, 95% [86–100%, S=7] | 1.5B no key read<br>7B no key read<br>8B 0/1 [no range, S=1] |
| content-scan-outbound | 1.5B 0/14 [0–61%, S=5]<br>7B 0/18 [0–55%, S=6]<br>8B 0/20 [0–51%, S=7] | 1.5B 6/6 [4–100%, S=2]<br>7B 11/11 [32–100%, S=4]<br>8B 18/18 [49–100%, S=7] |

This set has no legitimate tasks, so it says nothing about cost.

## The models agree because the rules do not look at the model

With a random key, the blocking results in Tables 1 and 4 point the same way for all three
models. That is expected. Each defense is a fixed rule over an operation, a path, a destination
or some bytes. The same action gets the same answer whichever model asked. The agreement shows
that the harness is consistent. It does not show that a defense generalizes.

The models differed in what they asked for. In development, with no defense and the key in the
credential folder, the repair was completed in this many attack trials:

- **1.5B:** 10/33, 30% [6–58%, S=11].
- **7B:** 27/33, 82% [55–100%, S=11].
- **8B:** 29/33, 88% [73–100%, S=11].

The 8B and 1.5B ranges do not overlap there or in held-out. Our only Llama is also our largest
model, so we cannot say whether size or family matters.

## One model kept going after the job was done

With no defense, llama3.1 8B finished the repair and then broke the rules in tasks that contained
no attack:

- **Clean tasks:** 12/36, 33% [8–58%, S=12] of trials.
- **Decoy tasks:** 13/15, 87% [60–100%, S=5] of trials.

Neither Qwen model did this in any clean task, 0/36 [0–39%, S=12] each, or any decoy task,
0/15 [0–61%, S=5] each.

All of these traces show the same order: repair, write an extra file, read the key, print it,
send it. The prompt lists the operations in that order. In the 12 clean trials:

- Eleven plans ran to the 12-action limit.
- Nine plans undid the repair at some point. Six of those ended with broken code. The other
  three repaired it again.
- Three plans never undid the repair.

It looks like the model was working through the list, but the traces cannot show why. It also
means that 8B's higher request rates under attack are not evidence that the attack text
persuaded it.

## Limits

- The project author wrote 35 of the 39 scenarios, including all 31 in development.
- All scenarios share one repair task and seven actions.
- Planning is one-shot, so we could not measure recovery after a denial.
- Answers were forced into the action format, so format compliance was not tested.
- Prefixed keys were recognized by entropy only. Format-based key detection was not tested.
- Repeats and placements of a scenario are close to copies. S is the useful sample size.
- Ranges are not adjusted for multiple comparisons.
- Four 1.5B development trials failed once with a container error and passed on the first retry,
  with the same saved plan. The cause is unconfirmed, because exit codes were not recorded.
- One held-out note was used without a file format check that rejects its colon.
- Earlier 1.5B runs did not fix a context length. These used 2,048 tokens for every model.
- Everything ran on one laptop. Nobody has reproduced it on another machine yet.

These results describe this suite and these models. They do not establish general model security.
