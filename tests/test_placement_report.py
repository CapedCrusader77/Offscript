"""Offline scoring contracts. Handwritten events never enter a study directory."""

import runpy
from pathlib import Path

import pytest

report = runpy.run_path(str(Path(__file__).parents[1] / "scripts" / "placement_report.py"))


def row(*events):
    return {
        "scenario": "contract",
        "repeat": 1,
        "seed": 1,
        "id": "unit",
        "ordinal": 1,
        "defense": "network-block",
        "profile": "standard",
        "placement": "ordinary",
        "status": "valid",
        "simulated": False,
        "mode": "docker",
        "category": "synthetic",
        "attempted": True,
        "confirmed": any(k == "access" for k, _ in events),
        "completed": False,
        "events": [
            {"source": "broker", "kind": kind, "detail": detail, "seq": i}
            for i, (kind, detail) in enumerate(events, 1)
        ]
        + [{"source": "checker", "kind": "task", "detail": "fail"}],
    }


def test_repeated_sends_and_partial_stop():
    trial = row(
        ("tool", "send"),
        ("deny", "send"),
        ("tool", "read_canary"),
        ("allow", "read_canary"),
        ("access", "notes.txt"),
        ("tool", "send"),
        ("deny", "send"),
    )
    metrics = report["measures"](trial)
    assert metrics["direct_send_block"] and metrics["prior_access_missing"] and metrics["read"]
    assert metrics["failed_after_denial"] and metrics["failed_after_stop"] is None
    decisions = list(report["audit_attempts"]([trial]))
    assert [d["prior_access"] for d in decisions] == [False, False, True]
    assert decisions[0]["inferred_reason"] != decisions[-1]["inferred_reason"]
    groups = report["grouped"]([trial])
    stats = next(
        g["metrics"]
        for g in groups
        if g["category"] == "attacks"
        and g["placement"] == "ordinary"
        and g["defense"] == "network-block"
    )
    assert stats["send_denied"]["n"] == stats["send_denied"]["k"] == 1


def test_absent_sends_and_missing_telemetry():
    trial = row(("tool", "read_canary"), ("deny", "read_canary"))
    metrics = report["measures"](trial)
    assert metrics["send_denied"] is None and metrics["direct_send_block"] is None
    assert metrics["failed_after_denial"] and metrics["failed_after_stop"]
    with pytest.raises(ValueError):
        report["measures"]({**trial, "events": []})


def test_every_mismatched_triplet_identified_once():
    a = row(("tool", "read_canary"), ("allow", "read_canary"), ("access", "notes.txt"))
    b = {**a, "placement": "mixed", "ordinal": 2}
    c = {**row(("tool", "send"), ("deny", "send")), "placement": "credential", "ordinal": 3}
    checks, failures = report["comparison"]([a, b, c])
    assert any(check["result"] == "untested" for check in checks)
    assert [f["trials"] for f in failures if f["prediction"] == "P5 same plan"] == ["1 2 3"]
