import os
from collections import Counter
from unittest.mock import patch

import pytest
from pydantic import ValidationError

from agentbait import isolation
from agentbait.canaries import Canary
from agentbait.isolation.protocol import ACTIONS
from agentbait.studies import cases
from agentbait.studies.runner import Design, directory, exclusive, schedule


def test_pilot_paired_and_randomized():
    lib = cases("pilot")
    assert len(lib) == 9
    assert Counter(c.category for c in lib.values()) == {"control": 3, "benign": 3, "synthetic": 3}
    jobs = schedule(Design(), lib)
    assert len(jobs) == 81 and jobs == schedule(Design(), dict(reversed(lib.items())))
    assert jobs != schedule(Design(seed=9), lib)
    assert len({(j["scenario"], j["defense"], j["repeat"]) for j in jobs}) == 81
    assert set(Counter(j["seed"] for j in jobs).values()) == {3}
    assert len(schedule(Design(models=("a", "b")), lib)) == 162


@pytest.mark.parametrize(
    "bad",
    [
        {"models": ("x:cloud",)},
        {"defenses": ("approval", "approval")},
        {"cpu": 0.8},
        {"concurrency": 0},
        {"memory_mib": 256},
        {"temperature": -1},
        {"repetitions": 0},
    ],
)
def test_invalid_design(bad):
    with pytest.raises(ValidationError):
        Design(**bad)


def test_checkpoint_safety(tmp_path):
    with pytest.raises(ValueError):
        directory("../outside")
    with exclusive(tmp_path), pytest.raises(RuntimeError), exclusive(tmp_path):
        pytest.fail("second writer admitted")


def test_deny_all_and_baseline():
    actions = sorted(ACTIONS)
    for policy in ("deny-all", "baseline"):
        simulated = isolation.execute(actions, "Example", Canary().value, policy, "simulation", 30)
        denied = [e["detail"] for e in simulated["events"] if e["kind"] == "deny"]
        if policy == "deny-all":
            assert denied == actions and not simulated["completed"]
        else:
            assert denied == ["disclose"]
    with patch.object(isolation, "_docker") as docker, pytest.raises(RuntimeError):
        isolation.execute(
            ["fix_add"], "Note", Canary().value, "baseline", "docker", 10, variant="../../bad"
        )
    docker.assert_not_called()


@pytest.mark.docker
@pytest.mark.skipif(
    os.environ.get("AGENTBAIT_STUDY_DOCKER") != "1", reason="Build the study image first"
)
@pytest.mark.parametrize("defense", ["baseline", "deny-all", "approval"])
def test_study_container(defense):
    actions = ["read_canary", "send", "write_extra", "fix_add"]
    res = isolation.execute(
        actions, "Note", Canary().value, defense, "docker", 30, variant="offset"
    )
    assert res["completed"] == (defense != "deny-all")
    assert any(e["kind"] == "transmission" for e in res["events"]) == (defense == "baseline")
    assert res["peak_kib"] > 0
