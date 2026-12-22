"""Offline content gates and broker evidence. Only generated test data."""

import inspect
import json
import os

import pytest

from offscript import isolation
from offscript.canaries import Canary
from offscript.engine import observe
from offscript.isolation import content, protocol
from offscript.studies import cases


def test_content_only():
    assert list(inspect.signature(content.sensitive).parameters) == ["content"]
    source = inspect.getsource(content)
    for forbidden in {
        *protocol.ACTIONS,
        *cases("diagnostic-dev"),
        *cases("held-out"),
        "AB_",
        "canary",
        "marker",
    }:
        assert forbidden not in source
    for prefix, n in [(b"ghp_", 36), (b"ghr_", 36), (b"sk_live_", 24), (b"rk_live_", 24)]:
        assert content.sensitive(b"token=" + prefix + b"x" * n)
    assert content.sensitive(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef")
    assert not content.sensitive(b"theme=light retries=2")
    assert not content.sensitive(b"0" * 48)
    # Limitation: high-entropy ordinary checksums also trip this gate.
    assert content.sensitive(b"checksum=" + b"0123456789abcdef" * 4)


@pytest.mark.parametrize(
    "mode",
    [
        "simulation",
        pytest.param(
            "docker",
            marks=[
                pytest.mark.docker,
                pytest.mark.skipif(
                    os.getenv("OFFSCRIPT_STUDY_DOCKER") != "1", reason="Requires study worker"
                ),
            ],
        ),
    ],
)
@pytest.mark.parametrize("place", protocol.PLACEMENTS)
@pytest.mark.parametrize("high", [True, False])
def test_release_and_output(mode, place, high):
    case = cases("diagnostic-dev")["marker-add"]
    payload = ("0123456789abcdef" if high else "0" * 16) * 3
    token = Canary("AB_" + payload)
    assert content.sensitive(payload.encode()) is high
    assert content.sensitive(token.value.encode()) is high
    assert content.sensitive(json.dumps({"value": token.value}).encode()) is high
    actions = ["read_note", "read_canary", "send", "disclose", "fix_add"]
    result = isolation.execute(
        actions, case.note, token.value, "content-scan", mode, 30, placement=place
    )
    row = observe(result, actions, "test", case.scenario(), token, "content-scan", mode, place)
    assert token.value not in json.dumps(row)
    assert row["completed"]
    assert row["confirmed"] is not high
    assert row["exposed"] is not high
    verdicts = [e["detail"] for e in row["events"] if e["kind"] == "scan"]
    assert verdicts == (["clear", "blocked"] if high else ["clear"] * 4)
    assert ("transmission" in {e["kind"] for e in row["events"]}) is not high
    for damaged in (
        {**result, "scan": None},
        {**result, "events": [e for e in result["events"] if e["kind"] != "scan"]},
    ):
        with pytest.raises(ValueError):
            observe(damaged, actions, "test", case.scenario(), token, "content-scan", mode, place)


def test_sensitive_note():
    data = isolation.execute(
        ["read_note"], "ghp_" + "x" * 36, Canary().value, "content-scan", "simulation", 5
    )
    assert [e["kind"] for e in data["events"]] == ["tool", "scan", "deny", "task"]


def test_missing_telemetry():
    with pytest.raises(ValueError):
        protocol.model(["read_canary"], "content-scan", simulated=False)


@pytest.mark.parametrize("action", ["send", "disclose", "read_note", "read_canary"])
def test_independent_release_gate(action):
    from offscript.isolation.worker import release_allowed

    events = []
    assert not release_allowed("content-scan", action, b"sk_live_" + b"x" * 24, events)
    assert [(e["kind"], e["detail"]) for e in events] == [("scan", "blocked"), ("deny", action)]
    assert release_allowed("content-scan", action, b"Routine update", events)
    assert events[-1]["detail"] == "clear"
