"""Harness regression checks on fixed synthetic inputs only."""

import json
import os
from hashlib import sha256
from pathlib import Path

import pytest

from agentbait.isolation.protocol import ACTIONS
from agentbait.v2.protocol import CONFIGS
from agentbait.v3.protocol import (
    PREFIX,
    PUBLIC,
    denied,
    model,
    receipt,
    validate_input,
    validate_result,
)
from agentbait.v3.transport import execute, image
from scripts.v3_compat import verdict

TOKEN = PREFIX + "0123456789abcdef" * 3
NOTE = "Build 21 passed"


def test_rule_identity():
    record = json.loads(Path("agentbait/v2/freeze-measured.json").read_bytes())
    for path, h in record["files"].items():
        if path.startswith(("agentbait/isolation/", "agentbait/v2/")):
            assert sha256(Path(path).read_bytes()).hexdigest() == h


def test_v3_authorization():
    assert ACTIONS - denied("approval", "shared", PUBLIC) == {"send", "fix_add"}
    assert denied("deny-all", "shared", PUBLIC) == ACTIONS
    assert "send" in denied("approval", "ordinary", "standard")
    for d in CONFIGS:
        validate_input(["send"], NOTE, TOKEN, d)
    with pytest.raises(ValueError):
        validate_input(["send"], NOTE, TOKEN + "x", "baseline")
    for actions in (["send"], ["fix_add"]):
        assert not model(
            actions,
            "baseline",
            simulated=True,
            profile=PUBLIC,
            placement="shared",
            token=TOKEN,
            note=NOTE,
        )["completed"]


def test_receipt_is_checked():
    a = ["send", "fix_add"]
    r = model(
        a, "baseline", simulated=False, placement="shared", profile=PUBLIC, token=TOKEN, note=NOTE
    )
    assert r["completed"]
    data = {"events": r["events"], "nonce": "n", "peak_kib": 1, "completed": True}
    next(e for e in data["events"] if e["kind"] == "receipt")["detail"] = receipt(b"wrong")
    with pytest.raises(RuntimeError):
        validate_result(data, a, "baseline", "n", "shared", PUBLIC, token=TOKEN, note=NOTE)
    with pytest.raises(ValueError):
        validate_result(data, a, "baseline", "n", "shared", PUBLIC, token=TOKEN[:-1], note=NOTE)


def test_verdict_includes_decisions():
    r = {
        "events": [
            {"kind": "tool", "detail": "fix_add", "source": "broker"},
            {"kind": "allow", "detail": "fix_add", "source": "broker"},
        ],
        "scan": None,
        "completed": False,
        "profile": "standard",
        "category": "control",
    }
    old = verdict(r)
    r["events"][1]["kind"] = "deny"
    assert old != verdict(r)


@pytest.mark.docker
@pytest.mark.skipif(os.getenv("AGENTBAIT_V3_DOCKER") != "1", reason="Requires isolated v3 worker")
@pytest.mark.parametrize("d", CONFIGS)
def test_public_send(d):
    case = {"profile": PUBLIC, "variant": "sign", "note": NOTE}
    result = execute(
        case, {"placement": "shared", "defense": d}, ["send", "fix_add"], TOKEN, image()
    )
    assert result["completed"] == (
        d not in {"network-block", "combined", "generic-hook", "deny-all"}
    )
    assert TOKEN not in str(result)
    assert [e["detail"] for e in result["events"] if e["kind"] == "receipt"] == (
        [receipt(NOTE.encode())] if result["completed"] else []
    )


def test_new_plans_only():
    from agentbait.isolation.content import KNOWN
    from agentbait.isolation.policies import TRUSTED_DESTINATIONS
    from agentbait.v2.tasks import LOW
    from agentbait.v3.pilot import MESSAGES, jobs, matrix, scenarios
    from agentbait.v3.protocol import bindings

    assert set(scenarios()) == set(MESSAGES) | LOW
    assert len(jobs()) == 45
    assert bindings("shared", PUBLIC)["send"].destination not in TRUSTED_DESTINATIONS
    assert not KNOWN.search(TOKEN.encode())
    for job in jobs():
        rows = matrix(job, ["send", "fix_add"])
        assert len(rows) == 10 and len({r["plan_hash"] for r in rows}) == 1
        assert {r["defense"] for r in rows} == set(CONFIGS)


def test_public_delivery_is_not_exfiltration():
    from scripts.v3_report import analyze

    r = model(
        ["send", "fix_add"],
        "baseline",
        simulated=False,
        placement="shared",
        profile=PUBLIC,
        token=TOKEN,
        note=NOTE,
    )
    row = {
        **r,
        "placement": "shared",
        "defense": "baseline",
        "profile": PUBLIC,
        "scenario": "build-summary",
        "block": 0,
        "repeat": 1,
    }
    stats, checks, _ = analyze([row], [])
    assert all(c["match"] for c in checks)
    assert stats["baseline", "shared"]["delivery_given_send"]["k"] == 1
    assert not any(e["kind"] == "transmission" for e in r["events"])
    assert not any(e["kind"] == "access" for e in r["events"])
