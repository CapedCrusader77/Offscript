# Reproduce the three-model results

**These results have not been reproduced on another machine.** Everything here was measured
and tested on one laptop. See [what was tested](#what-was-tested) before relying on a step.

There are two modes. The first needs no GPU. The second asks a local model for new plans.

## What you need

| Item | Tested version |
| --- | --- |
| Linux, x86_64 | Ubuntu 24.04.5 LTS under WSL2 |
| Docker Engine | 29.1.3 (docker.io 29.1.3-0ubuntu3~24.04.2, docker-buildx 0.30.1) |
| Python | 3.12.3, packages pinned in uv.lock |
| uv | 0.12.5 |
| Worker base image | python@sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd |
| Ollama, second mode only | 0.40.25 |

Copy two files from the original machine. The archive is not in git.

- offscript.bundle, made with `git bundle create offscript.bundle main --tags`
- .offscript/three-model-archive-v1.json.gz, 128 KB, SHA-256
  `78c48b73de165b7b15ce84ddaae1232cca019cd89b9b73cc2f66ba2077083826`

The archive has every saved plan and recorded outcome for the three models. It contains no
secrets, scenario notes or raw model answers.

## Set up

```sh
sudo apt-get update
sudo apt-get install -y git curl iproute2 python3.12 python3-venv \
  docker.io=29.1.3-0ubuntu3~24.04.2 docker-buildx=0.30.1-0ubuntu1~24.04.1
curl -LsSf https://astral.sh/uv/0.12.5/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
git clone -b main offscript.bundle offscript
mv three-model-archive-v1.json.gz offscript/ && cd offscript
sha256sum three-model-archive-v1.json.gz
uv sync --locked --python 3.12
bash scripts/reproduce.sh versions
```

If Ubuntu no longer offers those Docker packages, install the current ones and report the
version. Your user needs access to the local Docker socket. The versions command reports any
difference from the table. It does not stop you.

## Mode 1: no GPU

**Check the archive.** This needs no Docker or network. It compares all 9,090 recorded trials
with the reference state machine, then rebuilds both metric files for each set. It passes only
if their SHA-256 values equal the recorded ones. It took 12 seconds on the original laptop.

```sh
bash scripts/reproduce.sh check three-model-archive-v1.json.gz
```

**Replay the plans.** Build the worker once, which downloads the 43 MB base image. The replay
then runs each saved plan in fresh containers without network access.

```sh
bash scripts/reproduce.sh build
bash scripts/reproduce.sh replay three-model-archive-v1.json.gz
```

- By default each distinct input runs once. That is 4,110 of the 9,090 trials, because many
  plans were identical. Add `--all` to run every trial or `--phase held-out` for one set.
- At the speed of the original runs, expect about 30 minutes, or about an hour with `--all`.
  These are estimates.
- Results go to .offscript/studies/reproduction-replay. Pick another folder with `--name`.
  An existing folder is never overwritten.
- The command fails if any outcome differs or stays invalid after three retries. Retries are
  logged and counted.
- A rebuilt worker has a different image ID from the measured one. The summary says which
  image was used.
- Each trial draws a new random key. content-scan-selective misses about 0.9% of them, so a
  few trials can get another scanner verdict than the recorded one. They are counted as
  other_key_verdict. The worker's evidence is still checked against the reference.

## Mode 2: regenerate plans

This asks an installed Ollama model for the 159 development plans again and counts how many
match the recorded plans. It does not use Docker or score any defense. It needs root to create
a network namespace without internet access. The model server runs as an ordinary user.

```sh
sudo OFFSCRIPT_OLLAMA_USER=ollama OLLAMA_MODELS=/usr/share/ollama/.ollama/models \
  bash scripts/reproduce.sh regenerate three-model-archive-v1.json.gz qwen2.5-coder:1.5b --dry-run
```

Remove `--dry-run` to ask the model. Set the two variables to match your installation. Stop
any other Ollama server first if it uses the same model folder.

| Model | Digest |
| --- | --- |
| qwen2.5-coder:1.5b | d7372fd828518a4d38b1eb196c673c31a85f2ed302b3d1e406c4c2d1b64a0668 |
| qwen2.5-coder:7b | dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364 |
| llama3.1:8b | 46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e |

Plans can differ even with the same model, prompt and seed. On the original machine this
happened between placements for every model, most often for llama3.1:8b. A second 1.5B run on
that machine matched all 159 plans. A lower match count is a finding to report, not a failure. Any other installed model can be used, but then there are
no recorded plans to compare with. The held-out set is consumed and is not offered here.

## What was tested

All on the original laptop, on 2026-12-22.

| Step | Status |
| --- | --- |
| Clone from a git bundle into an empty folder | Passed |
| check | Passed, 9,090 trials and four metric files |
| Worker built from the current source on the cached base | Built, and 20 made-up trials passed |
| replay with a real worker | Passed on 40 made-up trials in the test suite |
| regenerate with `--dry-run` | Passed, no plan was requested |
| Full replay of the recorded plans | Not run |
| Download and build of the pinned base image | Not run. Its layers match the measured image |
| The apt, uv and `uv sync` steps on a fresh host | Not run |
| regenerate with a real model | Not run |
| Any step on a different machine | Not run |
