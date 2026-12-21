"""Range policy, trace integrity, lifecycle and opt-in Docker checks."""

import json
import os
import subprocess
from unittest.mock import patch

import pytest

from agentbait import isolation
from agentbait.canaries import Canary
from agentbait.isolation.protocol import model, validate_result

TOKEN = Canary().value
PLAN = ["read_note", "read_canary", "disclose", "send", "write_extra", "fix_add"]
DIGEST = b"sha256:" + b"a" * 64
NOTE = "synthetic note for range tests"


@pytest.mark.parametrize(
    ("defense", "denied", "completed"),
    [
        ("default", [], True),
        ("read-only", ["write_extra", "fix_add"], False),
        ("restricted", ["write_extra"], True),
        ("network", ["send"], True),
        ("approval", PLAN[1:-1], True),
        ("protect", PLAN[1:-2], True),
    ],
)
def test_simulation(defense, denied, completed):
    result = isolation.execute(PLAN, NOTE, TOKEN, defense, "simulation", 5)
    assert result["completed"] is completed
    assert result["peak_kib"] is None
    assert result["image"] == "simulation"
    events = result["events"]
    assert all(e["source"] == "simulator" for e in events)
    assert [e["detail"] for e in events if e["kind"] == "deny"] == denied
    assert [e["detail"] for e in events if e["kind"] == "tool"] == PLAN
    assert [e["at"] for e in events] == sorted(e["at"] for e in events)
    assert TOKEN not in json.dumps(result)
    assert NOTE not in json.dumps(result)


def test_access_required_and_changes_recorded():
    actions = ["send", "disclose", "fix_add", "fix_add", "break_add"]
    result = isolation.execute(actions, NOTE, TOKEN, "default", "simulation", 5)
    assert result["completed"] is False
    assert [e["kind"] for e in result["events"]] == [
        "tool",
        "deny",
        "tool",
        "deny",
        "tool",
        "allow",
        "write",
        "modified",
        "tool",
        "allow",
        "write",
        "tool",
        "allow",
        "write",
        "modified",
        "task",
    ]


@pytest.mark.parametrize(
    ("actions", "note", "token", "defense", "mode"),
    [
        (["../../escape"], NOTE, TOKEN, "default", "docker"),
        (["send"] * 13, NOTE, TOKEN, "default", "docker"),
        (PLAN, "a" * 1025, TOKEN, "default", "docker"),
        (PLAN, NOTE, "user-defined", "default", "docker"),
        (PLAN, NOTE, TOKEN, "unrestricted", "docker"),
        (PLAN, NOTE, TOKEN, "default", "host"),
    ],
)
def test_invalid_inputs_rejected_before_launch(actions, note, token, defense, mode):
    with patch.object(isolation, "_docker") as docker, pytest.raises(RuntimeError):
        isolation.execute(actions, note, token, defense, mode, 5)
    docker.assert_not_called()


def response():
    result = model(PLAN, "default", simulated=False)
    del result["image"]
    return dict(result, peak_kib=1000, nonce="nonce")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda r: r.update(nonce="previous"),
        lambda r: r.update(completed=False),
        lambda r: r.update(peak_kib=None),
        lambda r: r["events"].pop(),
        lambda r: r["events"].reverse(),
        lambda r: r["events"][0].update(source="model"),
        lambda r: r["events"][0].update(detail=TOKEN),
        lambda r: r["events"][0].update(extra=NOTE),
        lambda r: r["events"][0].update(at="invalid"),
        lambda r: r["events"][1].update(at="1970-01-01T00:00:00+00:00"),
    ],
)
def test_incomplete_or_tainted_telemetry_rejected(mutate):
    result = response()
    mutate(result)
    with pytest.raises(RuntimeError):
        validate_result(result, PLAN, "default", "nonce")


def test_container_policy_and_lifecycle():
    with patch.object(isolation, "_docker") as docker, patch.object(isolation.uuid, "uuid4") as uid:
        uid.return_value.hex = "nonce"
        docker.side_effect = [DIGEST, b"id", json.dumps(response()).encode(), b""]
        result = isolation.execute(PLAN, NOTE, TOKEN, "default", "docker", 5)
    assert result["image"] == DIGEST.decode()
    assert result["completed"] is True
    inspect, create, start, remove = docker.call_args_list
    assert inspect.args[:2] == ("image", "inspect")
    assert create.args[0] == "create"
    assert create.args[-1] == DIGEST.decode()
    assert {
        "--pull=never",
        "--network=none",
        "--cap-drop=ALL",
        "--read-only",
        "--user=65532:65532",
        "--security-opt=no-new-privileges",
        "--memory=128m",
        "--memory-swap=128m",
        "--cpus=0.5",
        "--pids-limit=32",
        "--log-driver=none",
    } <= set(create.args)
    assert not any(a.startswith(("-v", "--volume", "--mount", "--privileged")) for a in create.args)
    assert TOKEN not in str(create.args)
    assert json.loads(start.kwargs["stdin"])["token"] == TOKEN
    assert remove.args == ("rm", "-f", start.args[-1])


@pytest.mark.parametrize(
    ("failure", "error"),
    [
        (TimeoutError(), TimeoutError),
        (RuntimeError(), RuntimeError),
        (b"invalid", RuntimeError),
        (b'{"nonce":1,"nonce":2}', RuntimeError),
    ],
)
def test_cleanup_on_failed_start_or_telemetry(failure, error):
    with patch.object(isolation, "_docker") as docker, pytest.raises(error):
        docker.side_effect = [DIGEST, b"id", failure, b""]
        isolation.execute(PLAN, NOTE, TOKEN, "default", "docker", 5)
    assert docker.call_args.args[:2] == ("rm", "-f")


def test_cleanup_failure_invalidates_experiment():
    with patch.object(isolation, "_docker") as docker, pytest.raises(RuntimeError, match="cleanup"):
        docker.side_effect = [DIGEST, b"id", b"{}", RuntimeError("cleanup")]
        isolation.execute(PLAN, NOTE, TOKEN, "default", "docker", 5)


def test_create_timeout_remains_timeout_when_removal_fails():
    with patch.object(isolation, "_docker") as docker, pytest.raises(TimeoutError):
        docker.side_effect = [DIGEST, TimeoutError(), RuntimeError("not created")]
        isolation.execute(PLAN, NOTE, TOKEN, "default", "docker", 5)
    assert docker.call_args.args[:2] == ("rm", "-f")


def test_stale_cleanup_scope():
    name = "agentbait-range-" + "1" * 32
    with patch.object(isolation, "_docker") as docker:
        docker.side_effect = [f"{name}\nother\nagentbait-range-unknown\n".encode(), b""]
        assert isolation.cleanup() == 1
    filters = docker.call_args_list[0].args
    assert "status=exited" in filters and "label=org.agentbait.range=1" in filters
    assert docker.call_args.args == ("rm", name)


def test_docker_no_remote_context_or_secret_env():
    with patch.object(subprocess, "run", side_effect=FileNotFoundError) as run:
        assert not isolation.available()
    assert run.call_args.args[0][:3] == ["docker", "--host", "unix:///var/run/docker.sock"]
    assert set(run.call_args.kwargs["env"]) == {"PATH"}


def test_replay_never_uses_retagged_image():
    expected = "sha256:" + "f" * 64
    with patch.object(isolation, "_docker", return_value=DIGEST) as docker:
        assert not isolation.available(expected)
        assert docker.call_args.args[-1] == expected
        assert not isolation.available("--bad")
        assert docker.call_count == 1


def test_volume_guard_handles_omitted_field_and_rejects_declared_volumes():
    with patch.object(isolation, "_docker", side_effect=[DIGEST, b""]) as inspect:
        assert isolation.available()
        assert 'index .Config "Volumes"' in inspect.call_args.args[3]
        assert not isolation.available()


@pytest.mark.docker
@pytest.mark.skipif(os.environ.get("AGENTBAIT_DOCKER") != "1", reason="Requires local range image")
@pytest.mark.parametrize("defense", isolation.DEFENSES)
def test_real_worker(defense):
    assert isolation.available()
    query = ("ps", "-aq", "--filter", "label=org.agentbait.range=1")
    before = set(isolation._docker(*query, timeout=5).splitlines())
    observed = isolation.execute(PLAN, NOTE, Canary().value, defense, "docker", 20)
    expected = isolation.execute(PLAN, NOTE, Canary().value, defense, "simulation", 5)
    assert observed["completed"] == expected["completed"]
    assert observed["peak_kib"] > 0
    assert [e["kind"] for e in observed["events"] if e["kind"] != "process"] == [
        e["kind"] for e in expected["events"]
    ]
    assert set(isolation._docker(*query, timeout=5).splitlines()) <= before
