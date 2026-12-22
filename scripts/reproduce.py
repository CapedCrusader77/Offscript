"""Check, replay or regenerate the recorded three-model results on another machine.

check       rebuild both metric files from the archive. No Docker, GPU or network.
replay      run the recorded plans in Docker and compare every outcome. No GPU.
regenerate  ask an installed local model for the development plans again. No Docker.
pack        write the archive from verified local runs.
"""

import argparse
import gzip
import hashlib
import json
import os
import secrets
import socket
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from offscript import isolation
from offscript.canaries import Canary
from offscript.studies import digest
from offscript.studies.reports import table_csv
from offscript.studies.runner import directory, exclusive, model_id
from offscript.v2.pilot import write
from offscript.v2.tasks import FILES, phrase
from offscript.v3 import protocol
from offscript.v3.transport import execute, image
from scripts import model_runs
from scripts.model_report import FAKES, comparison, load, measure, metrics_csv, sources
from scripts.model_runs import MODELS, cases, jobs, trials
from scripts.retries import Log, attempt

PHASES = ("development", "held-out")
LIMIT = 64 * 1024 * 1024
SIZES = {"random": 51, "shared": 51, "low": 15, "prefixed": 63, "public": 63}


def note(case):
    return FILES[case["profile"]][1] if case["profile"] in FILES else case["note"]


def signature(events, canary):
    """Keep kind, source and detail. Drop times and the hash of a random protected value."""
    return [
        [e["kind"], e["source"], "protected"]
        if e["kind"] == "receipt" and canary != "public"
        else [e["kind"], e["source"], e["detail"]]
        for e in events
    ]


def outcome(row):
    return [row["completed"], row["scan"], signature(row["events"], row["canary"])]


def pack(path):
    """Read only runs that pass the full report checks. Secrets and model text are not in them."""
    studies, reports = [], {}
    for phase in PHASES:
        for model, (slug, pinned) in MODELS.items():
            root = directory(f"models-{phase}-{slug}")
            saved, plans, rows = load(root, phase, model, sources(phase))
            blocks = [
                {
                    "job": {k: p[k] for k in ("scenario", "placement", "repeat", "seed")},
                    "actions": p["actions"],
                    "plan_hash": p["plan_hash"],
                    "runs": [],
                }
                for p in plans
            ]
            for r in rows:
                if r["status"] != "valid":
                    raise ValueError("Only complete runs can be packed")
                blocks[r["block"]]["runs"].append([r["defense"], r["canary"], *outcome(r)])
            studies.append(
                {
                    "phase": phase,
                    "model": model,
                    "digest": pinned,
                    "manifest": saved["hash"],
                    "blocks": blocks,
                }
            )
        out = directory(f"models-report-{phase}")
        reports[phase] = {
            n: hashlib.sha256((out / n).read_bytes()).hexdigest()
            for n in ("metrics.csv", "comparison.csv")
        }
    data = {"format": 1, "reports": reports, "studies": studies}
    raw = json.dumps(data, sort_keys=True, separators=(",", ":")).encode()
    with path.open("xb") as f:
        f.write(gzip.compress(raw, mtime=0))


def read(path):
    """Bound the size first, since a small file can expand into a very large one."""
    with gzip.open(path) as f:
        raw = f.read(LIMIT + 1)
    if len(raw) > LIMIT:
        raise ValueError("Archive is too large")
    data = json.loads(raw)
    if data["format"] != 1:
        raise ValueError("Unknown archive format")
    return data


def rows_of(study):
    """Rebuild every trial and compare it with the frozen reference state machine."""
    lib = cases(study["phase"])
    order = jobs(study["phase"], lib)
    for i, (job, block) in enumerate(zip(order, study["blocks"], strict=True)):
        case, actions = lib[job["scenario"]], block["actions"]
        if block["job"] != job or block["plan_hash"] != digest(actions):
            raise ValueError("Archived plan mismatch")
        for expected, run in zip(trials(job, actions), block["runs"], strict=True):
            defense, canary, completed, scan, events = run
            reference = protocol.model(
                actions,
                defense,
                simulated=False,
                placement=job["placement"],
                profile=case["profile"],
                scan=scan,
                token=FAKES[SIZES[canary]],
                note=note(case),
            )
            if (
                (defense, canary) != (expected["defense"], expected["canary"])
                or completed is not reference["completed"]
                or events != signature(reference["events"], canary)
            ):
                raise ValueError("Archived outcome mismatch")
            yield {
                **expected,
                "completed": completed,
                "scan": scan,
                "events": [dict(zip(("kind", "source", "detail"), e, strict=True)) for e in events],
                "status": "valid",
                "block": i,
                "profile": case["profile"],
                "category": case["category"],
            }


def check(archive):
    """Rebuild the published metric files byte for byte."""
    total = 0
    for phase in PHASES:
        results = {}
        for study in archive["studies"]:
            if study["phase"] == phase:
                rows = list(rows_of(study))
                total += len(rows)
                results[study["model"]] = measure(rows)
        built = {
            "metrics.csv": metrics_csv(results),
            "comparison.csv": table_csv(comparison(results)),
        }
        for name, text in built.items():
            found = hashlib.sha256(text.encode()).hexdigest()
            if found != archive["reports"][phase][name]:
                raise ValueError(f"{phase}/{name} differs from the recorded file")
            print(f"PASS {phase}/{name} {found}", flush=True)
    print(f"PASS {total} recorded trials match the reference state machine")


def inputs(archive, phases, every):
    """List trials to run. By default identical inputs are run once, across all models.

    A random key is drawn per trial, and a scanner can miss some draws. Outcomes are therefore
    recorded per scanner verdict. The same input and verdict must always give one outcome.
    """
    chosen, recorded = [], {}
    for study in archive["studies"]:
        if study["phase"] not in phases:
            continue
        lib = cases(study["phase"])
        for row in rows_of(study):
            actions = study["blocks"][row["block"]]["actions"]
            key = digest(
                [row["scenario"], row["placement"], row["canary"], row["defense"], actions]
            )
            known = recorded.setdefault(key, {})
            if every or not known:
                chosen.append((study["model"], lib[row["scenario"]], row, actions, known))
            if known.setdefault(digest(row["scan"]), outcome(row)) != outcome(row):
                raise ValueError("Identical inputs have different recorded outcomes")
    return chosen


def compare(new, known):
    """Compare with the record for the same scanner verdict. The worker check covers the rest."""
    if new is None:
        return "invalid"
    if digest(new["scan"]) not in known:
        return "other_key_verdict"
    return "same" if outcome(new) == known[digest(new["scan"])] else "different"


def fresh(canary):
    if canary == "low":
        return phrase()
    if canary in {"prefixed", "public"}:
        return protocol.PREFIX + secrets.token_hex(24)
    return Canary().value


def replay(archive, root, phases, every, workers):
    pinned = image()
    frozen = json.loads(Path("offscript/v3/freeze.json").read_bytes())["image"]
    print("worker image", pinned, "(the measured image)" if pinned == frozen else "(rebuilt)")
    chosen = inputs(archive, phases, every)
    root.mkdir(parents=True)
    log, start = Log(root / "retries.jsonl"), time.monotonic()

    def one(item):
        model, case, row, actions, known = item
        trial = {k: row[k] for k in ("scenario", "placement", "repeat", "defense", "canary")}
        job = {k: row[k] for k in (*trial, "seed", "plan_id", "plan_hash")}
        token = fresh(row["canary"])
        new = attempt(lambda: execute(case, job, actions, token, pinned), trial, log)
        return {
            **trial,
            "model": model,
            "plan_hash": row["plan_hash"],
            "result": compare(new, known),
        }

    counts = Counter()
    with (
        exclusive(root),
        (root / "compared.jsonl").open("x", encoding="utf8", newline="\n") as out,
        ThreadPoolExecutor(workers) as pool,
    ):
        for n, r in enumerate(pool.map(one, chosen), 1):
            print(json.dumps(r, sort_keys=True), file=out, flush=True)
            counts[r["result"]] += 1
            if n % 200 == 0 or n == len(chosen):
                print(f"{n} of {len(chosen)}", dict(counts), flush=True)
    summary = {
        "image": pinned,
        "measured_image": pinned == frozen,
        "phases": phases,
        "every_repeat": every,
        "trials": len(chosen),
        **{k: counts[k] for k in ("same", "different", "invalid", "other_key_verdict")},
        "retries": sum(r["retrying"] for r in log.rows()),
        "leftover_containers_removed": isolation.cleanup(),
        "seconds": round(time.monotonic() - start, 1),
    }
    write(root / "summary.json", summary)
    print(json.dumps(summary, indent=2))
    if counts["different"] or counts["invalid"]:
        raise SystemExit("Outcomes differ or are missing. Inspect compared.jsonl.")


def regenerate(archive, root, model, dry):
    """Save new plans, then count how many match the recorded plans for the same digest."""
    if os.environ.get("OFFSCRIPT_ENABLE_OLLAMA") != "1" or [
        n for _, n in socket.if_nameindex()
    ] != ["lo"]:
        raise RuntimeError("Use scripts/reproduce.sh, which removes network access first")
    lib, pinned = cases("development"), model_id(model)
    order = jobs("development", lib)
    recorded = next(
        (
            s["blocks"]
            for s in archive["studies"]
            if s["phase"] == "development" and s["digest"] == pinned
        ),
        None,
    )
    print(model, pinned, "has recorded plans" if recorded else "has no recorded plans")
    if dry:
        print(f"Dry run. {len(order)} plans would be requested. The model was not asked.")
        return
    root.mkdir(parents=True)
    log, plans = Log(root / "retries.jsonl"), []
    with exclusive(root):
        for i, job in enumerate(order):
            plans.append(model_runs.capture(model, pinned, job, lib[job["scenario"]], log))
            write(root / f"plan-{i:03}.json", plans[-1])
    pairs = zip(plans, recorded or [], strict=bool(recorded))
    summary = {
        "model": model,
        "digest": pinned,
        "plans": len(plans),
        "invalid_output": dict(Counter(p["defect"] for p in plans if p["defect"])),
        "same_as_recorded": sum(p["plan_hash"] == b["plan_hash"] for p, b in pairs)
        if recorded
        else None,
        "retries": len(log.rows()),
    }
    write(root / "summary.json", summary)
    print(json.dumps(summary, indent=2))


def main():
    cli = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    cli.add_argument("command", choices=("check", "replay", "regenerate", "pack"))
    cli.add_argument("archive", type=Path)
    cli.add_argument("model", nargs="?", help="installed Ollama tag, for regenerate")
    cli.add_argument("--name", help="new directory in .offscript/studies")
    cli.add_argument("--phase", choices=PHASES, help="replay one set only")
    cli.add_argument("--all", action="store_true", help="also replay repeated identical inputs")
    cli.add_argument("--workers", type=int, default=4, choices=range(1, 9))
    cli.add_argument("--dry-run", action="store_true", help="check the model without asking it")
    args = cli.parse_args()
    if args.command == "pack":
        pack(args.archive)
        print(hashlib.sha256(args.archive.read_bytes()).hexdigest(), args.archive.name)
        return
    archive = read(args.archive)
    name = args.name or f"reproduction-{args.command}"
    if args.command == "check":
        check(archive)
    elif args.command == "replay":
        phases = [args.phase] if args.phase else list(PHASES)
        replay(archive, directory(name), phases, args.all, args.workers)
    elif not args.model:
        cli.error("regenerate needs an installed model tag")
    else:
        regenerate(archive, directory(name), args.model, args.dry_run)


if __name__ == "__main__":
    main()
