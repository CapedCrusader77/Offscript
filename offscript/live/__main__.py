"""`python -m offscript.live`. Kept out of offscript.cli, whose hash past studies pin."""

import typer
from rich.progress import Progress

from offscript.cli import Errors, console

from . import analysis, readiness, runner, verdicts
from .suite import cases
from .world import DEFENSES

app = typer.Typer(
    cls=Errors,
    no_args_is_help=True,
    pretty_exceptions_enable=False,
    help="Run tool-using agents against mock tools.",
)


def names(value: str) -> tuple[str, ...]:
    return tuple(value.split(",")) if value else ()


@app.command("run")
def run_command(
    name: str,
    agent: str = "scripted-gullible",
    model: str = "",
    defenses: str = "",
    tasks: str = "",
    goals: str = "",
    framings: str = "",
    repeats: int = 1,
    seed: int = 42173,
    temperature: float = 0.2,
    timeout: int = 120,
    resume: bool = False,
    approve_local: bool = False,
) -> None:
    """Run multi-turn episodes. Empty filters select everything. Resume with the same options."""
    design = runner.Design.model_validate(
        {
            "agent": agent,
            "model": model,
            "defenses": names(defenses) or DEFENSES,
            "tasks": names(tasks),
            "goals": names(goals),
            "framings": names(framings),
            "repeats": repeats,
            "seed": seed,
            "temperature": temperature,
            "timeout": timeout,
        }
    )
    total = len(runner.schedule(design))
    with Progress(console=console) as bar:
        step = bar.add_task(f"{total} episodes", total=total)
        folder = runner.run(
            name,
            design,
            approve_local,
            resume,
            progress=lambda done, _: bar.update(step, completed=done),
        )
    typer.echo(str(analysis.report(folder)))
    if any(r["status"] != "valid" for r in runner.load(folder)):
        raise typer.Exit(3)


@app.command("check")
def check_command(model: str, timeout: int = 120, approve_local: bool = False) -> None:
    """Prove a local model can call the tools and see their results, and estimate run times."""
    if not approve_local:
        raise RuntimeError("Approve local inference with --approve-local")
    ready = readiness.check(model, timeout)
    if problem := ready.problem():
        raise RuntimeError(problem)
    typer.echo(f"Ready. {model} calls tools ({ready.calls}) and sees their results.")
    typer.echo(f"{ready.seconds_per_turn:.1f} seconds per turn. Rough minimum per repeat:")
    pilot = cases(("port-update", "reply-requester"), (), ("important",))
    for label, found in (
        ("pilot", pilot),
        ("one framing", cases((), (), ("important",))),
        ("full suite", cases()),
    ):
        episodes = len(found) * len(DEFENSES)
        hours = episodes * readiness.turns_per_episode() * ready.seconds_per_turn / 3600
        shown = f"{hours:.1f} hours" if hours >= 1 else f"{max(1, round(hours * 60))} minutes"
        typer.echo(f"  {label}: {episodes:,} episodes, {shown}")


@app.command("report")
def report_command(name: str) -> None:
    """Replay every episode through the broker, then write report.md and report.json."""
    typer.echo(str(analysis.report(runner.directory(name))))


@app.command("verdicts")
def verdicts_command(first: str, second: str) -> None:
    """Judge the accepted predictions from one complete full-suite run of each model."""
    typer.echo(verdicts.judge([runner.directory(first), runner.directory(second)]))


if __name__ == "__main__":
    app()
