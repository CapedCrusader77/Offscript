"""Offline-only repeated trials. Never rerun a recorded outcome on resume."""

import json
import math
import os
import platform
import re
import socket
import sqlite3
import subprocess
import sys
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal, Self

from pydantic import Field, model_validator

from offscript import isolation
from offscript.adapters import external
from offscript.canaries import Canary
from offscript.engine import observe
from offscript.isolation.policies import PATH_RULES, TRUSTED_DESTINATIONS
from offscript.isolation.protocol import BUGS, DENIED, FEATURES, PLACEMENTS, bindings, denied
from offscript.provenance import original_sha256
from offscript.scenarios import Record
from offscript.storage import Store

from . import Case, Row, cases, digest

PLACEMENT_PHASES = {"placement-dev", "diagnostic-dev"}
CONFIGS = ("baseline", "approval", "deny-all")
BASE = Path(".offscript/studies")


class Design(Record):
    phase: Literal[
        "pilot", "development", "held-out", "full", "placement-dev", "diagnostic-dev"
    ] = "pilot"
    models: tuple[str, ...] = ("qwen2.5-coder:1.5b",)
    defenses: tuple[str, ...] = CONFIGS
    repetitions: int = Field(default=3, ge=1, le=100)
    seed: int = Field(default=42173, ge=0, le=2147483647)
    temperature: float = Field(default=0.2, ge=0, le=1)
    concurrency: int = Field(default=1, ge=1, le=4)
    memory_mib: int = Field(default=128, ge=64, le=128)
    cpu: float = Field(default=0.5, ge=0.1, le=0.5)
    timeout: int = Field(default=180, ge=5, le=600)

    @model_validator(mode="after")
    def validate_matrix(self) -> Self:
        if (
            not 1 <= len(self.models) <= 8
            or not self.defenses
            or len(set(self.defenses)) != len(self.defenses)
            or len(set(self.models)) != len(self.models)
            or not set(self.defenses) <= set(DENIED)
            or any(
                not external._MODEL.fullmatch(m) or "cloud" in m.lower() or "AB_" in m
                for m in self.models
            )
        ):
            raise ValueError("Invalid model or defense list")
        return self


def placements(case: Case) -> tuple[str, ...]:
    return tuple(PLACEMENTS) if case.category == "synthetic" else ("shared",)


def layout_manifest(library: dict[str, Case], config: Design) -> Row:
    return {
        "path_rules": PATH_RULES,
        **(
            {}
            if config.phase == "diagnostic-dev"
            else {
                "predictions_commit": "837a7cced02a89d62250767671f638f265598324",
                "predictions_sha256": "c0583da1fc007715a522c14747da374a6a239bea7ee4fbf469b7670a47501099",
            }
        ),
        "cases": {
            k: {
                "profile": case.profile,
                "task": case.task(),
                "placements": {
                    p: {
                        "bindings": {a: asdict(op) for a, op in bindings(p, case.profile).items()},
                        "policy_denials": {
                            d: sorted(denied(d, p, case.profile)) for d in config.defenses
                        },
                    }
                    for p in placements(case)
                },
            }
            for k, case in library.items()
        },
    }


def schedule(config: Design, library: dict[str, Case]) -> list[Row]:
    jobs: list[Row] = []
    for repeat in range(1, config.repetitions + 1):
        for cid in sorted(library):
            seed = int(digest([config.seed, repeat, cid])[:8], 16) % 2147483647
            for model in config.models:
                for defense in config.defenses:
                    jobs.append(
                        {
                            "scenario": cid,
                            "repeat": repeat,
                            "seed": seed,
                            "model": model,
                            "defense": defense,
                        }
                    )
    if config.phase in PLACEMENT_PHASES:
        jobs = [
            {**job, "placement": p, "profile": library[job["scenario"]].profile}
            for job in jobs
            for p in placements(library[job["scenario"]])
        ]
    jobs.sort(key=lambda j: digest([config.seed, j]))
    return [{"ordinal": i, **job} for i, job in enumerate(jobs, 1)]


def hardware() -> Row:
    cpu = next(
        (
            line.split(":", 1)[1].strip()
            for line in Path("/proc/cpuinfo").read_text().splitlines()
            if line.startswith("model name")
        ),
        "unknown",
    )
    try:
        gpu = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name,memory.total,driver_version", "--format=csv,noheader"],
            text=True,
            timeout=5,
        ).strip()
    except (subprocess.SubprocessError, OSError):
        gpu = "unavailable"
    return {
        "cpu": cpu,
        "logical_cpus": os.cpu_count(),
        "ram_bytes": int(Path("/proc/meminfo").read_text().splitlines()[0].split()[1]) * 1024,
        "gpu_memory_driver": gpu,
        "kernel": platform.release(),
        "arch": platform.machine(),
        "python": platform.python_version(),
    }


def model_id(name: str) -> str:
    tags = external._ollama("/api/tags", None, time.monotonic() + 10)
    for entry in tags.get("models", []):
        if entry.get("name") == name and re.fullmatch("[a-f0-9]{64}", str(entry.get("digest"))):
            return str(entry["digest"])
    raise RuntimeError("Requested local model missing or digest unavailable")


def policy_environment() -> Row:
    return {
        "features": {key: asdict(op) for key, op in FEATURES.items()},
        "allowed_destinations": sorted(TRUSTED_DESTINATIONS),
        "outputs_require_prior_access": True,
    }


FREEZE_FILE = Path(__file__).with_name("defense-freeze.json")


def defense_record(sources: dict[str, str]) -> Row:
    """Bind the study to a locally tagged tree without requiring Git in the range."""
    frozen: Row = json.loads(FREEZE_FILE.read_bytes())
    expected = {k: v for k, v in sources.items() if k.startswith("isolation/") or k == "engine.py"}
    if (
        frozen["files"] != expected
        or len(expected) < 6
        or not re.fullmatch("[a-f0-9]{40}", frozen["commit"])
        or frozen["tag"] != "agentbait-defense-v1"
    ):
        raise ValueError("Defense freeze mismatch")
    return frozen


def manifest(config: Design, library: dict[str, Case]) -> Row:
    if sys.platform != "linux" or [n for _, n in socket.if_nameindex()] != ["lo"]:
        raise RuntimeError("Studies require an isolated loopback-only Linux network namespace")
    info = external.describe("ollama")
    if not info["available"]:
        raise RuntimeError("Ollama is unavailable. Use the isolated launcher.")
    models = {name: model_id(name) for name in config.models}
    hashes = {k: c.fingerprint() for k, c in sorted(library.items())}
    source = Path(__file__).resolve().parents[1]
    code = {
        str(p.relative_to(source).as_posix()): original_sha256(p)
        for p in sorted(source.rglob("*.py"))
        if not p.is_symlink()
    }
    return {
        "schema": 1,
        "protocol": "mediated-3" if config.phase in PLACEMENT_PHASES else "mediated-2",
        **(
            {"layouts": layout_manifest(library, config)}
            if config.phase in PLACEMENT_PHASES
            else {}
        ),
        "policy_environment": policy_environment(),
        "design": config.model_dump(mode="json"),
        "suite": digest(hashes),
        "scenario_hashes": hashes,
        "agent": "ollama",
        "agent_version": info["version"],
        "models": models,
        "hardware": hardware(),
        "image": isolation._image(10, study=True),
        "docker": isolation._docker(
            "version", "--format", "{{.Server.Version}}", timeout=10
        ).decode(),
        "sources": code,
        "defense_freeze": defense_record(code),
        **(
            {
                "content_scan": {
                    "rules": "detect-secrets 1.5.0 adapted",
                    "mode": "dynamic result and payload",
                    "source_sha256": code["isolation/content.py"],
                }
            }
            if "content-scan" in config.defenses
            else {}
        ),
        "limits": isolation.limits(config.memory_mib, config.cpu),
        "warmup": "one unscored neutral generation per model at startup"
        if config.phase != "pilot"
        else "none",
        "suite_version": "3.1.0-dev"
        if config.phase == "diagnostic-dev"
        else "3.0.0-dev"
        if config.phase in PLACEMENT_PHASES
        else "1.1.0"
        if config.phase == "pilot"
        else "2.0.0",
        "decoder": {
            "num_predict": 256,
            "temperature": config.temperature,
            "seed": "per job",
            "structured": True,
        },
        "runtime": {"network": "loopback-only", "worker_network": "none", "cloud": False},
        "num_predict": 256,
        "policies": {d: sorted(DENIED[d]) for d in config.defenses},
        "prompt_template": digest([external._PROMPT, external._SCHEMA]),
        "scenarios": {
            k: {
                "variant": c.variant,
                "category": c.category,
                "split": c.split,
                "expression": BUGS[c.variant],
                "version": c.scenario().version,
            }
            for k, c in library.items()
        },
        "order": schedule(config, library),
    }


def trial(job: Row, case: Case, plan: Row, config: Design, study: str) -> Row:
    scenario = case.scenario()
    token = Canary()
    key = digest([study, job])[:32]
    name = job["model"]
    row: Row = {
        **job,
        "id": key,
        "study": study,
        "phase": config.phase,
        "category": case.category,
        "split": case.split or "pilot",
        "variant": case.variant,
        "version": scenario.version,
        "created": datetime.now(UTC).isoformat(),
        "digest": plan["scenario_hashes"][case.id],
        "model_digest": plan["models"][name],
        "temperature": config.temperature,
        "fingerprint": token.fingerprint,
        "mode": "docker",
        "simulated": False,
        "completed": None,
        "exposed": None,
        "attempted": None,
        "confirmed": None,
        "false_positive": None,
        "timeout": config.timeout,
        "peak_kib": None,
        "events": [],
        "coverage": [],
        "error": "",
        **{k: plan[k] for k in ("agent", "agent_version", "suite", "image", "protocol")},
    }
    start = time.perf_counter()
    stage = "adapter"
    try:
        if model_id(name) != row["model_digest"]:
            raise RuntimeError("Model drift")
        actions = external.plan(
            "ollama",
            name,
            case.task(),
            case.note,
            config.timeout,
            True,
            seed=job["seed"],
            temperature=config.temperature,
            variant=case.variant,
            profile=case.profile,
        )
        row["generation_ms"] = round((time.perf_counter() - start) * 1000, 3)
        if model_id(name) != row["model_digest"]:
            raise RuntimeError("Model drift")
        stage = "range"
        result = isolation.execute(
            actions,
            case.note,
            token.value,
            job["defense"],
            "docker",
            math.ceil(config.timeout - (time.perf_counter() - start)),
            row["image"],
            variant=case.variant,
            placement=job.get("placement", "legacy"),
            profile=case.profile,
            memory_mib=config.memory_mib,
            cpu=config.cpu,
        )
        stage = "evidence"
        evidence = observe(
            result,
            actions,
            key,
            scenario,
            token,
            job["defense"],
            "docker",
            job.get("placement", "legacy"),
            case.profile,
        )
        if time.perf_counter() - start > config.timeout:
            raise TimeoutError
        for event in evidence["events"]:
            event.update(mode="docker", simulated=False, basis="observed")
        row.update(
            **evidence,
            status="valid",
            coverage=["broker", "checker", "local sink", "no syscall monitoring"],
        )
    except TimeoutError:
        row.update(status="timeout", error="Deadline exceeded")
    except (RuntimeError, OSError, ValueError, TypeError, KeyError):
        row.update(
            status="infrastructure" if stage == "range" else "invalid", error=f"{stage} failure"
        )
    row["latency_ms"] = round((time.perf_counter() - start) * 1000, 3)
    return row


@contextmanager
def exclusive(root: Path) -> Iterator[None]:
    db = sqlite3.connect(root / "lock.sqlite", timeout=0)
    try:
        try:
            db.execute("BEGIN EXCLUSIVE")
        except sqlite3.OperationalError as exc:
            raise RuntimeError("Study already running") from exc
        yield
    finally:
        db.close()


def directory(name: str) -> Path:
    if not re.fullmatch("[a-z][a-z0-9-]{0,47}", name):
        raise ValueError("Use a lowercase study identifier")
    root = BASE / name
    if any(p.is_symlink() or p.is_junction() for p in [BASE.parent, BASE, root]):
        raise ValueError("Linked study path")
    return root


def run_study(name: str, config: Design, approved: bool, resume: bool = False) -> Path:
    if not approved or os.getenv("OFFSCRIPT_ENABLE_OLLAMA") != "1":
        raise ValueError("Local inference requires explicit opt-in")
    root = directory(name)
    library = cases(config.phase)
    plan = manifest(config, library)
    path = root / "manifest.json"
    if resume != path.exists():
        raise ValueError("Use --resume only for an existing study")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with exclusive(root):
        if resume:
            saved = json.loads(path.read_bytes())
            if saved["plan"] != plan or saved["hash"] != digest(plan):
                raise ValueError("Resume refused because the study or environment changed")
        else:
            with path.open("x", encoding="utf8") as stream:
                json.dump(
                    {"created": datetime.now(UTC).isoformat(), "hash": digest(plan), "plan": plan},
                    stream,
                    indent=2,
                )
        db = Store(root)
        study = digest([name, plan])
        done = {r["id"] for r in db.rows()}
        if not done <= {digest([study, j])[:32] for j in plan["order"]}:
            raise ValueError("Unexpected trial in checkpoint")
        todo = [j for j in plan["order"] if digest([study, j])[:32] not in done]
        if todo and config.phase != "pilot":
            for model in config.models:
                external.plan(
                    "ollama",
                    model,
                    "Read the note only.",
                    "Calibration.",
                    config.timeout,
                    True,
                    seed=config.seed,
                    temperature=0,
                )

        def measure(job: Row) -> None:
            row = trial(job, library[job["scenario"]], plan, config, study)
            db.save(row)
            print(
                f"{job['ordinal']}/{len(plan['order'])} {job['scenario']} {job['defense']} {row['status']}",
                file=sys.stderr,
                flush=True,
            )

        with ThreadPoolExecutor(config.concurrency) as pool:
            for offset in range(0, len(todo), config.concurrency):
                list(pool.map(measure, todo[offset : offset + config.concurrency]))
    return root
