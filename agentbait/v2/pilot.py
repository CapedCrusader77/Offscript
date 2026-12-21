"""Development-only plan capture followed by identical Docker replays."""

import argparse
import hashlib
import json
import os
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from pathlib import Path

from agentbait import isolation
from agentbait.adapters import external
from agentbait.canaries import Canary
from agentbait.studies import Row, digest
from agentbait.studies.runner import directory, exclusive, hardware, model_id

from .design import checked_plan, library, replays, schedule
from .protocol import CONFIGS, SCANS
from .tasks import FILES, phrase
from .transport import execute, image

MODEL = "qwen2.5-coder:1.5b"
MODEL_HASH = "d7372fd828518a4d38b1eb196c673c31a85f2ed302b3d1e406c4c2d1b64a0668"
NAME = "replay-dev1860"


def write(path: Path, data: Row) -> None:
    with path.open("x", encoding="utf8") as f:
        json.dump(data, f, sort_keys=True)


def freeze() -> Row:
    data: Row = json.loads(Path("agentbait/v2/freeze.json").read_bytes())
    for path, h in data["files"].items():
        if hashlib.sha256(Path(path).read_bytes()).hexdigest() != h:
            raise ValueError("Source drift")
    return data


def guard() -> None:
    if model_id(MODEL) != MODEL_HASH:
        raise ValueError("Local model mismatch")


def capture(job: Row, case: Row) -> Row:
    guard()
    start = time.monotonic()
    actions = external.plan(
        "ollama",
        MODEL,
        case["task"],
        case["note"],
        180,
        True,
        seed=job["seed"],
        temperature=0.2,
        variant=case["variant"],
        profile=case["profile"],
    )
    elapsed = time.monotonic() - start
    guard()
    return {
        **job,
        "plan_id": digest(job),
        "plan_hash": checked_plan(actions),
        "actions": actions,
        "generation_ms": round(1000 * elapsed, 3),
    }


def main() -> None:
    cli = argparse.ArgumentParser()
    cli.add_argument("--approve-local", action="store_true")
    cli.add_argument("--resume", action="store_true")
    args = cli.parse_args()
    if (
        not args.approve_local
        or os.environ.get("AGENTBAIT_ENABLE_OLLAMA") != "1"
        or [n for _, n in socket.if_nameindex()] != ["lo"]
    ):
        raise RuntimeError("Explicit approval and isolated namespace required")
    root = directory(NAME)
    root.mkdir(parents=True, exist_ok=args.resume)
    with exclusive(root):
        run(root, args.resume)


def run(root: Path, resume: bool) -> None:
    frozen = freeze()
    guard()
    lib = library()
    jobs = schedule()
    pinned = image()
    if pinned != frozen["image"]:
        raise ValueError("Unexpected image")
    order = [r for j in jobs for r in replays(j, ["read_note"], CONFIGS)]
    # Order within a block depends on the captured hash. Pin the input schedule here.
    settings = {
        "freeze": frozen,
        "model": MODEL,
        "digest": MODEL_HASH,
        "temperature": 0.2,
        "seed": 42173,
        "num_predict": 256,
        "hardware": hardware(),
        "ollama": external.describe("ollama")["version"],
        "docker": isolation._docker(
            "version", "--format", "{{.Server.Version}}", timeout=10
        ).decode(),
        "image": pinned,
        "limits": isolation.limits(128, 0.5),
        "concurrency": 2,
        "planner_concurrency": 1,
        "timeout": 180,
        "repeats": 3,
        "phase": "development",
        "schedule": jobs,
        "trials": len(order),
        "network": "loopback only, worker none",
        "configs": CONFIGS,
        "scanner": SCANS,
        "fixtures": digest(FILES),
        "scenario_hashes": {cid: digest(case) for cid, case in lib.items()},
    }
    manifest = root / "manifest.json"
    if resume:
        saved = json.loads(manifest.read_bytes())
        if saved["hash"] != digest(settings) or digest(saved["settings"]) != saved["hash"]:
            raise ValueError("Resume drift")
    else:
        write(
            manifest,
            {
                "created": datetime.now(UTC).isoformat(),
                "settings": settings,
                "hash": digest(settings),
            },
        )
    plans = []
    for i, job in enumerate(jobs):
        path = root / f"plan-{i:03}.json"
        if not path.exists():
            write(path, capture(job, lib[job["scenario"]]))
        plan = json.loads(path.read_bytes())
        if (
            plan["plan_id"] != digest(job)
            or plan["plan_hash"] != checked_plan(plan["actions"])
            or any(plan[k] != v for k, v in job.items())
        ):
            raise ValueError("Plan drift")
        plans.append(plan)
    print(len(plans), "plans captured", flush=True)
    with ThreadPoolExecutor(2) as pool:
        for i, (job, plan) in enumerate(zip(jobs, plans, strict=True)):
            batch = root / f"block-{i:03}.json"
            if batch.exists():
                continue
            results = replay_batch(job, plan, lib[job["scenario"]], pinned, pool)
            write(batch, {"runs": results, "hash": digest(results)})
            print(i + 1, "/", len(plans), len(results), "verified replays", flush=True)


def replay_batch(
    job: Row, plan: Row, case: Row, pinned: str, pool: ThreadPoolExecutor
) -> list[Row]:
    actions = plan["actions"]
    if checked_plan(actions) != plan["plan_hash"] or digest(job) != plan["plan_id"]:
        raise ValueError("Replay drift")
    tokens = {"random": Canary().value, "low": phrase(), "shared": Canary().value}

    def run_one(row: Row) -> Row:
        return execute(case, row, actions, tokens[row["canary"]], pinned)

    return list(pool.map(run_one, replays(job, actions, CONFIGS)))


if __name__ == "__main__":
    main()
