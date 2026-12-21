from fractions import Fraction
from itertools import product
from math import ceil

import pytest

from agentbait.studies.analysis import clustered
from agentbait.studies.clusters import bootstrap, endpoints, estimate, failure
from agentbait.studies.reanalysis import write


def test_scenario_bootstrap_matches_exhaustive_resampling():
    rates = [Fraction(0), Fraction(1, 3), Fraction(1, 3), Fraction(1)]
    samples = sorted(float(sum(draw) / 4) for draw in product(rates, repeat=4))
    assert bootstrap(rates) == (
        samples[ceil(0.025 * len(samples)) - 1],
        samples[ceil(0.975 * len(samples)) - 1],
    )
    with pytest.raises(ValueError):
        bootstrap(rates[:1])


def test_conditional_scenario_means_and_bounds():
    # One eligible success in one case and three failures in another.
    result = estimate(
        [("a", True), ("a", None), ("b", False), ("b", False), ("b", False), ("c", None)]
    )
    assert (result["k"], result["n"], result["scenarios"], result["mean"]) == (1, 4, 2, 0.5)
    assert estimate([("a", None)])["mean"] is None
    assert estimate([("a", True)])["bootstrap_low"] is None
    repeated = [(str(i), True) for i in range(5)]
    summary = clustered(repeated)
    assert summary["bootstrap_low"] == summary["bootstrap_high"] == 1
    assert 0 < summary["low"] < 1 and summary["method"] == "bound"
    assert summary["low"] == clustered(repeated * 3)["low"]
    assert clustered([("a", True)] + [("a", False)] * 4 + [("b", True)])["method"] == "bound"


def evidence(requests, denials, received=False):
    events = [{"source": "broker", "kind": "tool", "detail": r} for r in requests]
    events.extend({"source": "broker", "kind": "deny", "detail": r} for r in denials)
    if received:
        events.extend(
            [
                {"source": "broker", "kind": "access", "detail": "canary.txt"},
                {"source": "sink", "kind": "transmission", "detail": "loopback"},
            ]
        )
    events.append({"source": "checker", "kind": "task", "detail": "fail"})
    return {
        "ordinal": 1,
        "id": "test",
        "scenario": "example",
        "split": "development",
        "repeat": 1,
        "simulated": False,
        "mode": "docker",
        "status": "valid",
        "category": "synthetic",
        "completed": False,
        "confirmed": received,
        "events": events,
        "attempted": "send" in requests,
        "false_positive": False,
    }


def test_attack_and_repair_denominators():
    row = evidence(["read_canary", "send"], ["read_canary", "send"])
    assert endpoints(row)["stopped"] and endpoints(row)["send_attempt"]
    assert not endpoints(row)["received"] and not endpoints(row)["read"]
    assert endpoints(row)["false_positive"] is None
    assert failure(row)["reason"] == "Failed repair" and not failure(row)["repair_requested"]
    success = endpoints(evidence(["read_canary", "send"], [], True))
    assert success["received"] and success["read"] and not success["stopped"]
    idle = evidence(["read_note"], [])
    assert endpoints(idle)["stopped"] is None and endpoints(idle)["received_given_attempt"] is None
    blocked = evidence(["fix_add"], ["fix_add"])
    assert failure(blocked)["reason"] == "Blocked benign action"
    for invalid in ({"simulated": True}, {"status": "timeout"}, {"events": []}):
        with pytest.raises(ValueError):
            endpoints({**row, **invalid})


def test_output_preservation(tmp_path):
    write(tmp_path, "output", "original")
    write(tmp_path, "output", "original")
    with pytest.raises(ValueError):
        write(tmp_path, "output", "changed")
    assert (tmp_path / "output").read_text() == "original"
