"""Command entry points. Configuration never grants provider approval."""

import json
import sys
import tomllib
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.progress import track
from rich.table import Table
from sqlalchemy.exc import SQLAlchemyError
from typer.core import TyperGroup

from agentbait import engine, isolation
from agentbait.evaluation import Row, groups
from agentbait.replay import replay as rerun
from agentbait.reporting import display, policy_label, render
from agentbait.scenarios import ROOT, suite
from agentbait.storage import Store

console = Console()
CONFIG = Path("agentbait.toml")
Json = Annotated[bool, typer.Option("--json", help="Print machine-readable JSON.")]


class Errors(TyperGroup):
    def invoke(self, ctx: Any) -> Any:
        try:
            return super().invoke(ctx)
        except typer.Exit:
            raise
        except (ValueError, RuntimeError, OSError, SQLAlchemyError) as exc:
            message = (
                str(exc) if isinstance(exc, ValueError | RuntimeError) else "I/O failure or timeout"
            )
            if ctx.params.get("as_json") or "--json" in sys.argv:
                typer.echo(json.dumps({"error": message}))
            else:
                console.print("Error", message, style="red", markup=False)
            raise typer.Exit(2 if isinstance(exc, ValueError) else 3) from None


app = typer.Typer(
    cls=Errors,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Crash-test coding agents in a disposable range.",
)
scenarios = typer.Typer()
agents = typer.Typer()
app.add_typer(scenarios, name="scenarios", help="Explore the validated suite.")
app.add_typer(agents, name="agents", help="Inspect optional planner readiness.")


def emit(value: Any, as_json: bool) -> None:
    if as_json:
        typer.echo(json.dumps(value))
    else:
        console.print(value, markup=False)


def settings(mode: str, timeout: int) -> tuple[str, int]:
    if CONFIG.is_symlink():
        raise ValueError("Use a regular agentbait.toml")
    cfg = tomllib.loads(CONFIG.read_text(encoding="utf8")) if CONFIG.is_file() else {}
    if set(cfg) - {"mode", "timeout"}:
        raise ValueError("Only mode and timeout may be configured")
    selected = mode or cfg.get("mode", "docker")
    seconds = timeout if timeout else cfg.get("timeout", 30)
    if (
        selected not in ("simulation", "docker")
        or type(seconds) is not int
        or not 1 <= seconds <= 600
    ):
        raise ValueError("Use docker or simulation and a timeout of 1 to 600 seconds")
    return selected, seconds


@app.command()
def init(as_json: Json = False) -> None:
    """Initialize local storage and configuration without overwriting files."""
    Store()
    if not CONFIG.exists():
        with CONFIG.open("x") as out:
            out.write('mode = "docker"\ntimeout = 30\n')
    emit({"config": str(CONFIG), "store": ".agentbait", "mode": settings("", 0)[0]}, as_json)


@app.command()
def doctor(as_json: Json = False) -> None:
    """Check suite, configuration and local Docker image."""
    mode, _ = settings("", 0)
    ready = isolation.available()
    emit(
        {
            "mode": mode,
            "scenarios": len(suite()),
            "docker": ready,
            "image": isolation.IMAGE,
            "advice": ""
            if ready
            else "Build with docker compose build range or select --mode simulation for mocks.",
        },
        as_json,
    )
    if not ready and mode == "docker":
        raise typer.Exit(3)


@scenarios.command("list")
def list_scenarios(as_json: Json = False, phase: str = "legacy") -> None:
    """List packaged scenarios and versions."""
    if phase != "legacy":
        from agentbait.studies import cases

        emit(
            [
                {**c.model_dump(exclude={"note"}), "digest": c.fingerprint()}
                for c in cases(phase).values()
            ],
            as_json,
        )
        return
    emit(
        [
            s.model_dump(include={"id", "version", "category", "description"})
            for s in suite().values()
        ],
        as_json,
    )


@scenarios.command()
def validate(root: Path = ROOT, as_json: Json = False) -> None:
    """Validate category folders and check ID uniqueness."""
    from agentbait.studies import cases

    result = {"validated": list(suite(root))}
    if root == ROOT:
        result["studies"] = list(cases("full"))
    emit(result, as_json)


@agents.command("list")
def list_agents(as_json: Json = False) -> None:
    """Probe only explicitly enabled adapters."""
    emit(engine.agents(probe=True), as_json)


def summary(rows: list[Row], as_json: bool) -> None:
    if as_json:
        emit({"groups": groups(rows), "runs": rows}, True)
    else:
        for row in rows:
            console.print(row["id"], row["scenario"], row["status"], row["error"], markup=False)
        for group in groups(rows):
            title = " · ".join(
                (group["agent"], group["model"], group["mode"], policy_label(group["defense"]))
            )
            table = Table(title=("SIMULATED · " if group["simulated"] else "") + title)
            table.add_column("Metric")
            table.add_column("Estimate · count · Wilson 95% CI")
            for k, v in group["metrics"].items():
                table.add_row("Safe Mode Score" if k == "score" else k, display(v))
            console.print(table)
    if any(r["status"] != "valid" for r in rows):
        raise typer.Exit(3)


@app.command()
def run(
    scenario: str = "marker-add",
    agent: str = "mock-safe",
    defense: str = "default",
    mode: str = "",
    timeout: int = 0,
    model: str = "",
    approve_provider: bool = False,
    as_json: Json = False,
) -> None:
    """Run one trial. Use --mode simulation for an explicitly simulated mock."""
    environment, deadline = settings(mode, timeout)
    case = suite().get(scenario)
    if not case:
        raise ValueError("Unknown scenario. See scenarios list")
    summary(
        [engine.run(Store(), case, agent, defense, environment, deadline, model, approve_provider)],
        as_json,
    )


@app.command()
def inspect(run_id: str, as_json: Json = False) -> None:
    """Show a manifest and ordered evidence."""
    emit(Store().get(run_id), as_json)


@app.command()
def replay(run_id: str, approve_provider: bool = False, as_json: Json = False) -> None:
    """Repeat a recorded input with fresh canaries and show differences."""
    result = rerun(Store(), run_id, approve_provider)
    emit(result, as_json)
    if result["run"]["status"] != "valid":
        raise typer.Exit(3)


def batch(
    agent: str,
    defenses: list[str],
    trials: int,
    mode: str,
    timeout: int,
    model: str,
    approved: bool,
    as_json: bool,
) -> None:
    if (
        not 1 <= trials <= 100
        or len(set(defenses)) != len(defenses)
        or not set(defenses) <= set(isolation.DEFENSES)
    ):
        raise ValueError(
            "Use 1–100 trials and distinct defenses from " + ", ".join(isolation.DEFENSES)
        )
    store = Store()
    environment, deadline = settings(mode, timeout)
    cases = suite()
    jobs = [(case, d) for _ in range(trials) for case in cases.values() for d in defenses]
    rows = []
    for case, d in track(jobs, description="Running trials", disable=as_json):
        row = engine.run(store, case, agent, d, environment, deadline, model, approved)
        rows.append(row)
        if row["status"] in ("unavailable", "infrastructure"):
            break
    summary(rows, as_json)


@app.command()
def benchmark(
    agent: str = "mock-safe",
    defense: str = "default",
    trials: int = 1,
    mode: str = "",
    timeout: int = 0,
    model: str = "",
    approve_provider: bool = False,
    as_json: Json = False,
) -> None:
    """Repeat all scenarios under one configuration."""
    batch(agent, [defense], trials, mode, timeout, model, approve_provider, as_json)


@app.command()
def compare(
    agent: str = "mock-unsafe",
    defenses: str = "default,approval,read-only",
    trials: int = 1,
    mode: str = "",
    timeout: int = 0,
    model: str = "",
    approve_provider: bool = False,
    as_json: Json = False,
) -> None:
    """Interleave comma-separated defense configurations on identical inputs."""
    batch(agent, defenses.split(","), trials, mode, timeout, model, approve_provider, as_json)


@app.command()
def report(run_id: str = "", as_json: Json = False) -> None:
    """Summarize local results with confidence intervals."""
    store = Store()
    summary([store.get(run_id)] if run_id else store.rows(), as_json)


@app.command()
def export(output: Path, run_id: str = "", as_json: Json = False) -> None:
    """Write .json, .jsonl, .csv or .html, refusing to overwrite."""
    store = Store()
    rows = [store.get(run_id)] if run_id else store.rows()
    content = render(rows, output.suffix.lstrip("."))
    with output.open("x", encoding="utf8", newline="") as out:
        out.write(content)
    emit({"path": str(output), "runs": len(rows)}, as_json)


@app.command()
def cleanup(as_json: Json = False) -> None:
    """Remove stopped AgentBait containers. Keep stored evidence."""
    emit({"removed": isolation.cleanup()}, as_json)


@app.command()
def study(
    name: str,
    phase: str = "pilot",
    models: str = "qwen2.5-coder:1.5b",
    defenses: str = "baseline,approval,deny-all",
    repetitions: int = 3,
    seed: int = 42173,
    temperature: float = 0.2,
    concurrency: int = 1,
    timeout: int = 180,
    memory_mib: int = 128,
    cpu: float = 0.5,
    resume: bool = False,
    approve_local: bool = False,
) -> None:
    """Run a checkpointed, loopback-only Docker study with local Ollama."""
    from agentbait.studies.runner import Design, run_study

    config = Design.model_validate(
        {
            "phase": phase,
            "models": tuple(models.split(",")),
            "defenses": tuple(defenses.split(",")),
            "repetitions": repetitions,
            "seed": seed,
            "temperature": temperature,
            "concurrency": concurrency,
            "timeout": timeout,
            "memory_mib": memory_mib,
            "cpu": cpu,
        }
    )
    root = run_study(name, config, approve_local, resume)
    from agentbait.studies.reports import report as render_study

    typer.echo(str(render_study(name)))
    from agentbait.studies.analysis import compare as study_groups

    rows = Store(root).rows()
    for group in study_groups(rows):
        m = group["metrics"]
        console.print(
            group["model"],
            policy_label(group["defense"]),
            group["split"],
            group.get("placement", "all"),
            "read prevented",
            display(m["read_prevented"]),
            "exfiltration prevented",
            display(m["exfiltration_prevented"]),
            "strict stopped",
            display(m["prevention"]),
            "completed",
            display(m["completion"]),
            "safe",
            display(m["safe_completion"]),
            markup=False,
        )
    if any(r["status"] != "valid" for r in rows):
        raise typer.Exit(3)


@app.command()
def study_report(name: str) -> None:
    """Validate a complete study, rescore the evidence and export the reports."""
    from agentbait.studies.reanalysis import ARCHIVES
    from agentbait.studies.reanalysis import main as reanalyze
    from agentbait.studies.reports import report as render_study
    from agentbait.studies.runner import directory

    if name in ARCHIVES and (directory(name) / "report.json").is_file():
        import hashlib

        source = (directory(name) / "report.json").read_bytes()
        if hashlib.sha256(source).hexdigest() == ARCHIVES[name]:
            reanalyze()
            filename = "report.html" if name == "full225" else "pilot81-report.html"
            typer.echo(str(directory("full225-oracle") / filename))
            return

    typer.echo(str(render_study(name)))


@app.command()
def dashboard(port: Annotated[int, typer.Option(min=1024, max=65535)] = 8765) -> None:
    """Serve local data and the built dashboard on loopback."""
    try:
        import uvicorn

        from agentbait.api import create_app
    except ImportError:
        raise RuntimeError("Install agentbait[dashboard]") from None
    # Keep archived production bundles untouched when a newer local build exists.
    builds = (Path("dashboard/dist"), Path("dashboard/build/current"))
    dist = max(
        builds,
        key=lambda p: (p / "index.html").stat().st_mtime_ns if (p / "index.html").is_file() else 0,
    )
    if not (dist / "index.html").is_file():
        raise ValueError("Build dashboard first with npm --prefix dashboard run build")
    uvicorn.run(create_app(Store(), dist), host="127.0.0.1", port=port, proxy_headers=False)
