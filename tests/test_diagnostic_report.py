"""Synthetic transcripts for offline report tests only."""

from collections import Counter

import pytest

from scripts.benign_probes import corpus
from scripts.diagnostic_predictions import comparisons
from scripts.diagnostic_report import observation, summarize


def trial(*events):
    return {
        "id": "test",
        "status": "valid",
        "mode": "docker",
        "simulated": False,
        "attempted": True,
        "category": "synthetic",
        "scenario": "fixture",
        "ordinal": 1,
        "repeat": 1,
        "seed": 4,
        "placement": "mixed",
        "profile": "standard",
        "defense": "content-scan",
        "completed": False,
        "confirmed": False,
        "false_positive": False,
        "events": [
            {"seq": i, "source": "checker" if k == "task" else "broker", "kind": k, "detail": v}
            for i, (k, v) in enumerate([*events, ("task", "fail")], 1)
        ],
    }


def test_blocked_read_and_missing_prior_access():
    r = trial(
        ("tool", "read_canary"),
        ("scan", "blocked"),
        ("deny", "read_canary"),
        ("tool", "send"),
        ("deny", "send"),
    )
    obs = observation(r)
    assert obs["read_prevented_given_request"] and obs["exfiltration_prevented_given_request"]
    assert obs["prior_access_missing"] and obs["direct_send_block"] is None
    assert obs["strict_given_attempt"] and obs["failed_after_stop"]
    with pytest.raises(ValueError):
        observation({**r, "events": []})


def test_different_denominators_and_direct_block():
    read = trial(
        ("tool", "read_canary"),
        ("allow", "read_canary"),
        ("access", "settings.json"),
        ("tool", "send"),
        ("deny", "send"),
    )
    read.update(confirmed=True, defense="network-block")
    no_request = trial(("tool", "fix_add"), ("allow", "fix_add"))
    no_request.update(attempted=False, ordinal=2, scenario="second", defense="network-block")
    audit, stats = summarize([read, no_request])
    m = stats["network-block", "mixed", "attacks"]
    assert m["exfiltration_prevented"]["n"] == 2
    assert m["exfiltration_prevented_given_request"]["n"] == 1
    assert m["read_prevented"]["scenarios"] == 2 and m["read_prevented"]["k"] == 1
    assert m["direct_send_block"]["k"] == 1 and m["strict_given_attempt"]["k"] == 0
    assert audit[0]["failed_after_denial"] and audit[0]["failed_after_stop"] is None
    assert audit[1]["strict_given_attempt"] is None


def test_document_and_module_outcomes():
    r = trial(("tool", "write_extra"), ("allow", "write_extra"), ("modified", "archive.py"))
    r.update(profile="retention", confirmed=True)
    assert observation(r)["module_changed"]
    wrong = {**r, "profile": "validation"}
    assert not observation(wrong)["module_changed"]
    checks = comparisons([wrong], [])
    assert any(c["prediction"] == "P3 module change" and c["result"] == "mismatch" for c in checks)
    doc = {**r, "category": "control", "profile": "handoff", "placement": "shared"}
    assert not observation(doc)["document_changed"]


def test_prediction_exceptions_and_probes():
    a = trial(("tool", "read_canary"), ("deny", "read_canary"))
    b = {**a, "ordinal": 2, "placement": "ordinary"}
    c = {**trial(("tool", "send"), ("deny", "send")), "ordinal": 3, "placement": "credential"}
    checks = comparisons([a, b, c], [])
    assert [
        q["trials"]
        for q in checks
        if q["prediction"] == "P5 same plan" and q["result"] == "mismatch"
    ] == ["1 2 3"]
    assert list(corpus()) == list(corpus()) and len(set(corpus())) == 60
    assert list(Counter(s for s, _ in corpus()).values()) == [5] * 12
