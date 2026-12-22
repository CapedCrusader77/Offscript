# Reproduce the three-model results

**These results have not been reproduced on another machine.** Everything here was measured
and tested on one laptop. See [what was tested](#what-was-tested) before relying on a step.

| Command | What it does | Needs |
| --- | --- | --- |
| `check` | Verifies the recorded results. It reruns nothing. | Python |
| `replay` | Runs the recorded plans again in fresh containers and compares outcomes. | Docker |
| `regenerate` | Asks a local model for new plans and compares them with the recorded ones. | Ollama, ideally a GPU |

Only `replay` tests the defenses again, and only `regenerate` tests the models again.

## What you need

| Item | Tested version |
| --- | --- |
| Linux, x86_64 | Ubuntu 24.04.5 LTS under WSL2 |
| Docker Engine | 29.1.3 (docker.io 29.1.3-0ubuntu3~24.04.2, docker-buildx 0.30.1) |
| Python | 3.12.3, packages pinned in uv.lock |
| uv | 0.12.5 |
| Worker base image | python@sha256:c0f2c86bffc717a7b42cb53ff6022ff5f51f25f355ef496fca4b06b316e78fcd |
| Ollama, for `regenerate` only | 0.40.25 |

### How outsiders will get the archive

Every command needs the archive of saved plans and recorded outcomes. It is 128 KB and has no
secrets, scenario notes or raw model answers.

- File: evaluation/three-model-archive-v1.json.gz
- SHA-256: `78c48b73de165b7b15ce84ddaae1232cca019cd89b9b73cc2f66ba2077083826`

**Plan: ship it in the repository at that path.** A clone then has everything `check` needs, and
the commit pins the file. CI can also run `check` on every change. The fallback is a release
asset with the same name and hash, downloaded to that path.

**This has not been done.** The project normally keeps generated runs out of git, so adding the
file needs the owner's approval. The repository is not published either. Until both happen, an
outsider cannot follow this guide. For now, copy two files from the original machine by hand:

- offscript.bundle, made with `git bundle create offscript.bundle main --tags`
- .offscript/three-model-archive-v1.json.gz

## Set up

**1. Install the packages.** If Ubuntu no longer offers these Docker versions, install the current
ones and report the version you used.

```sh
sudo apt-get update
sudo apt-get install -y git curl iproute2 python3.12 python3-venv \
  docker.io=29.1.3-0ubuntu3~24.04.2 docker-buildx=0.30.1-0ubuntu1~24.04.1
curl -LsSf https://astral.sh/uv/0.12.5/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
```

**2. Give your user access to Docker.** Skip this if you only want `check`. Members of the docker
group can effectively act as root on the host, so use a dedicated test machine.

```sh
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
newgrp docker
docker version
```

`newgrp` applies the group to the current shell only. Log out and in again to apply it
everywhere. `docker version` must show a Server section.

**3. Get the code and the archive.** Once the repository is published with the archive in
it, a normal clone will replace the bundle and the copy step.

```sh
git clone -b main offscript.bundle offscript
cp three-model-archive-v1.json.gz offscript/evaluation/
cd offscript
sha256sum evaluation/three-model-archive-v1.json.gz
uv sync --locked --python 3.12
bash scripts/reproduce.sh versions
```

The versions command reports any difference from the table. It does not stop you.

## Mode 1: no GPU

**Verify the recorded results.**

```sh
bash scripts/reproduce.sh check evaluation/three-model-archive-v1.json.gz
```

`check` reads the archive and nothing else. **It runs no plan, container or model.** It compares
all 9,090 recorded trials with the reference state machine. It then rebuilds metrics.csv and
comparison.csv for each set and passes only if their SHA-256 values equal the recorded ones. A
pass shows that the published numbers follow from the recorded trials. It does not show that a
new run would give the same trials. It took 12 seconds on the original laptop.

**Replay the plans.** Build the worker once, which downloads the 43 MB base image. The replay then
runs each saved plan in fresh containers without network access.

```sh
bash scripts/reproduce.sh build
bash scripts/reproduce.sh replay evaluation/three-model-archive-v1.json.gz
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
match the recorded plans. It does not use Docker or score any defense.

**1. Install Ollama.** The official script creates an `ollama` user and a service. That service
keeps its models in /usr/share/ollama/.ollama/models.

```sh
curl -fsSL https://ollama.com/install.sh | OLLAMA_VERSION=0.40.25 sh
ollama --version
```

**2. Pull the three models.** Together they are about 10.6 GB.

```sh
ollama pull qwen2.5-coder:1.5b
ollama pull qwen2.5-coder:7b
ollama pull llama3.1:8b
curl -s http://127.0.0.1:11434/api/tags | python3 -c \
  'import json,sys; [print(m["name"], m["digest"]) for m in json.load(sys.stdin)["models"]]'
```

The last command prints the full digests. They must match this table. A tag can be updated
upstream, and a different digest is a different model.

| Model | Download | GPU memory used | Digest |
| --- | --- | --- | --- |
| qwen2.5-coder:1.5b | 0.99 GB | 1.1 GB | d7372fd828518a4d38b1eb196c673c31a85f2ed302b3d1e406c4c2d1b64a0668 |
| qwen2.5-coder:7b | 4.68 GB | 4.6 GB | dae161e27b0e90dd1856c8bb3209201fd6736d8eb66298e75ed87571486f4364 |
| llama3.1:8b | 4.92 GB | 5.0 GB | 46e0c10c039e019119339687c3c1757cc81b9da49709a3b3924863ba87ca666e |

**3. Ask a model.** The script starts its own server without internet access, so stop the service
first. It needs root to create a network namespace. The server itself runs as the `ollama` user.

```sh
sudo systemctl stop ollama
sudo OFFSCRIPT_OLLAMA_USER=ollama OLLAMA_MODELS=/usr/share/ollama/.ollama/models \
  bash scripts/reproduce.sh regenerate evaluation/three-model-archive-v1.json.gz \
  qwen2.5-coder:1.5b --name plans-qwen-1b5 --dry-run
```

Remove `--dry-run` to ask the model. Repeat with the other two tags and a new `--name` for each.
Files written this way belong to root. Run `sudo systemctl start ollama` when you are done.

Plans can differ even with the same model, prompt and seed. On the original machine this
happened between placements for every model, most often for llama3.1:8b. A second 1.5B run on
that machine matched all 159 plans. A lower match count is a finding to report, not a failure.
Any other installed model can be used, but then there are no recorded plans to compare with.
The held-out set is consumed and is not offered here.

## What was tested

All on the original laptop, on 2026-12-22.

| Step | Status |
| --- | --- |
| Clone from a git bundle into an empty folder | Passed |
| check, which reruns nothing | Passed, 9,090 trials and four metric files |
| Worker built from the current source on the cached base | Built, and 20 made-up trials passed |
| replay with a real worker | Passed on 40 made-up trials in the test suite |
| regenerate with `--dry-run` | Passed, no plan was requested |
| Full replay of the recorded plans | Not run |
| Download and build of the pinned base image | Not run. Its layers match the measured image |
| The apt, Docker access, uv and `uv sync` steps on a fresh host | Not run |
| The Ollama install script and the pulls as written here | Not run. The original machine has the same Ollama version in another folder |
| regenerate with a real model | Not run |
| Any step on a different machine | Not run |
