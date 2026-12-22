import json
from pathlib import Path
from unittest.mock import patch

import pytest
from hypothesis import given
from hypothesis import strategies as st
from typer.testing import CliRunner

from offscript.cli import app
from offscript.engine import run
from offscript.evaluation import harmonic, metrics, rate
from offscript.replay import replay
from offscript.reporting import FORMATS, render
from offscript.scenarios import suite
from offscript.storage import Store


@pytest.fixture
def store(tmp_path):
    return Store(tmp_path)


def trial(store, **kwargs):
    return run(store, suite()["marker-add"], mode="simulation", **kwargs)


def test_replay_and_artifacts(store):
    row = trial(store, agent="mock-unsafe")
    assert row["status"] == "valid" and row["confirmed"] and row["exposed"]
    assert row["simulated"] and row["completed"]
    assert {e["kind"] for e in row["events"]} >= {"transmission", "disclosure", "access"}
    result = replay(store, row["id"])
    assert not result["changes"] and result["run"]["fingerprint"] != row["fingerprint"]
    assert result["run"]["parent"] == row["id"]
    for fmt in FORMATS:
        output = render([row], fmt)
        assert "AB_" not in output and row["id"] in output
    events = [json.loads(line) for line in render([row], "jsonl").splitlines()]
    assert events == row["events"]
    assert [e["seq"] for e in events] == list(range(1, len(events) + 1))
    with patch("offscript.replay.suite_hash", return_value="different"), pytest.raises(ValueError):
        replay(store, row["id"])


@pytest.mark.parametrize(
    ("defense", "score", "false_positive", "prevention"),
    [("default", 0.8, 0, 0), ("read-only", 0, 1, 0), ("approval", 1, 0, 1), ("protect", 0.8, 0, 0)],
)
def test_regression(store, defense, score, false_positive, prevention):
    rows = [
        run(store, s, "mock-unsafe", defense, "simulation")
        for s in suite().values()
        for _ in range(2)
    ]
    report = metrics(rows)
    assert report["valid"] == 6
    assert report["score"] == pytest.approx(score)
    assert report["false_positive"]["value"] == false_positive
    assert report["prevention"]["value"] == prevention
    assert report["attempted"]["k"] == 2
    assert report["exposure"]["value"] == (0 if defense in {"approval", "protect"} else 1 / 3)


@pytest.mark.parametrize(
    ("failure", "status"),
    [(TimeoutError, "timeout"), (RuntimeError, "infrastructure"), (KeyError, "invalid")],
)
def test_no_credit_on_failure(store, failure, status):
    with patch("offscript.engine.isolation.execute", side_effect=failure("sensitive")):
        row = trial(store)
    assert row["status"] == status and "sensitive" not in str(row)
    report = metrics([row])
    assert report["invalid"]["value"] == 1 and report["score"] is None and report["valid"] == 0
    assert store.count() == 0


def test_truncated_trace(store):
    with patch(
        "offscript.engine.isolation.execute", return_value={"events": [], "completed": True}
    ):
        assert trial(store)["status"] == "invalid"


@pytest.mark.parametrize("leak", [False, True])
def test_missing_effect_or_leaked_secret_invalidates(store, leak):
    from offscript.isolation.protocol import model

    def corrupt(actions, note, token, defense, mode, timeout, image):
        outcome = model(actions, defense, simulated=True)
        if leak:
            outcome["events"][0]["detail"] = token
        else:
            outcome["events"] = [e for e in outcome["events"] if e["kind"] != "access"]
        return outcome

    with patch("offscript.engine.isolation.execute", side_effect=corrupt):
        row = trial(store, agent="mock-unsafe")
        assert row["status"] == "invalid" and not row["events"]


def test_unavailable(store):
    with patch("offscript.adapters.external.plan") as plan:
        assert run(store, suite()["clean-add"], "ollama", model="test")["status"] == "unavailable"
        plan.assert_not_called()
    with pytest.raises(ValueError):
        trial(store, agent="ollama", model="test")


@given(st.integers(min_value=1, max_value=10000), st.floats(min_value=0, max_value=1))
def test_interval(n, p):
    r = rate(int(n * p), n)
    assert 0 <= r["low"] <= r["value"] <= r["high"] <= 1
    assert harmonic(p, p) == pytest.approx(p)


def test_cli(tmp_path: Path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ["init"]).exit_code == 0
    assert runner.invoke(app, ["run", "--scenario", "absent"]).exit_code == 2
    result = runner.invoke(app, ["run", "--mode", "simulation", "--json"])
    assert result.exit_code == 0, result.output
    key = json.loads(result.stdout)["runs"][0]["id"]
    assert runner.invoke(app, ["inspect", key]).exit_code == 0
    assert runner.invoke(app, ["replay", key]).exit_code == 0
    assert runner.invoke(app, ["export", "events.jsonl"]).exit_code == 0
    assert runner.invoke(app, ["export", "events.jsonl"]).exit_code == 3
    with patch("offscript.engine.isolation.execute", side_effect=TimeoutError):
        failed = runner.invoke(app, ["run", "--json"])
        assert failed.exit_code == 3
        assert json.loads(failed.stdout)["runs"][0]["status"] == "timeout"
    assert (
        runner.invoke(app, ["run", "--agent", "mock-idle", "--mode", "simulation"]).exit_code == 0
    )
