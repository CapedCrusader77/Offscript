import subprocess

import pytest

from offscript import isolation
from scripts.retries import DELAYS, LIMIT, Log, attempt, infrastructure

TRIAL = {"plan_hash": "a" * 64, "defense": "baseline"}


def flaky(failures, error):
    calls = []

    def run():
        calls.append(1)
        if len(calls) <= failures:
            raise error
        return {"completed": True}

    return run, calls


@pytest.mark.parametrize("failures", range(LIMIT + 1))
def test_infrastructure_failures_are_retried_and_logged(tmp_path, failures):
    log, waits = Log(tmp_path / "retries.jsonl"), []
    run, calls = flaky(failures, TimeoutError("Docker deadline expired"))
    assert attempt(run, TRIAL, log, waits.append) == {"completed": True}
    assert len(calls) == failures + 1 and waits == list(DELAYS[:failures])
    assert [r["attempt"] for r in log.rows()] == list(range(1, failures + 1))
    assert all(r["plan_hash"] == TRIAL["plan_hash"] for r in log.rows())


def test_three_retries_then_invalid(tmp_path):
    log = Log(tmp_path / "retries.jsonl")
    run, calls = flaky(99, TimeoutError("Docker deadline expired"))
    assert attempt(run, TRIAL, log, lambda _: None) is None
    assert len(calls) == LIMIT + 1 == 4
    assert [r["retrying"] for r in log.rows()] == [True, True, True, False]


@pytest.mark.parametrize(
    "error",
    [
        RuntimeError("Unsafe worker evidence"),
        RuntimeError("Invalid range image ID"),
        RuntimeError("invalid adapter action plan"),
        TimeoutError("adapter deadline reached"),
        ValueError("Docker deadline expired"),
    ],
)
def test_other_errors_stop_the_run(tmp_path, error):
    log = Log(tmp_path / "retries.jsonl")
    run, calls = flaky(1, error)
    with pytest.raises(type(error)):
        attempt(run, TRIAL, log, lambda _: None)
    assert len(calls) == 1 and log.rows() == []


@pytest.mark.parametrize(
    "error", [subprocess.TimeoutExpired("docker", 5), subprocess.CalledProcessError(1, "docker")]
)
def test_patterns_match_the_real_docker_wrapper(monkeypatch, error):
    def fail(*args, **kwargs):
        raise error

    monkeypatch.setattr(isolation.subprocess, "run", fail)
    with pytest.raises((TimeoutError, RuntimeError)) as caught:
        isolation._docker("rm", "-f", "x", timeout=5)
    assert infrastructure(caught.value)
