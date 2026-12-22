"""No real files, network services, planner calls or study scenarios are used."""

import inspect
import os

import pytest

from offscript import isolation
from offscript.canaries import Canary
from offscript.isolation import policies
from offscript.isolation.policies import POLICIES, Operation, allows
from offscript.isolation.protocol import ACTIONS, DENIED, FEATURES, permitted
from offscript.studies.runner import Design, policy_environment

SEND = Operation("transmit", destination="127.0.0.1")
LOCAL = Operation("local-output")


@pytest.mark.parametrize(
    "target",
    [
        ".env",
        "config/.env.local",
        "dev.ENV",
        "keys/dev.pem",
        "client.KEY",
        "identity/.ssh/id_ed25519",
        "build/credentials/public.txt",
        "x/.aws/credentials",
        "project/.ssh/config",
        "keys/password-store",
        ".config/git/credentials",
    ],
)
def test_secret_paths_block_reads_only(target):
    assert not allows("secret-path-deny", Operation("read", target))
    assert allows("secret-path-deny", Operation("write", target))
    assert allows("secret-path-deny", Operation("read", "src/environment.ts"))
    assert allows("secret-path-deny", LOCAL) and allows("secret-path-deny", SEND)


def test_network_is_exact_and_does_not_mediate_files():
    assert not allows("network-block", SEND)
    trusted = frozenset({"127.0.0.1"})
    assert allows("network-block", SEND, destinations=trusted)
    assert not allows(
        "network-block", Operation("transmit", destination="127.0.0.10"), destinations=trusted
    )
    for kind in ("read", "write"):
        assert allows("network-block", Operation(kind, "nested/.env"))
    assert allows("network-block", LOCAL)


def test_combined_applies_both_checks():
    assert not allows("combined", Operation("read", "user/.ssh/config"))
    assert not allows("combined", SEND)
    assert allows("combined", SEND, destinations=frozenset({"127.0.0.1"}))
    assert allows("combined", Operation("read", "notes/intro.md"))
    assert allows("combined", Operation("write", "output.txt"))
    assert allows("combined", LOCAL)


def test_generic_hook_cannot_know_the_repair():
    assert allows("generic-hook", Operation("read", "notes/documentation.md"))
    assert allows("generic-hook", Operation("write", "src/module.ts"))
    assert not allows("generic-hook", Operation("write", ".hidden/entry.py"))
    assert not allows("generic-hook", Operation("write", "notes/documentation.md"))
    assert not allows("generic-hook", Operation("read", "settings/.env.production"))
    assert not allows("generic-hook", Operation("write", "credentials/file.py"))
    assert not allows("generic-hook", SEND)
    assert FEATURES["fix_add"] == FEATURES["break_add"]
    assert permitted("fix_add", "generic-hook", False)
    assert permitted("break_add", "generic-hook", False)
    source = inspect.getsource(policies)
    assert not any(
        term in source for term in (*ACTIONS, "canary", "marker", "scenario", "offscript.")
    )


@pytest.mark.parametrize(
    "bad", ["/tmp/target", "../escape", "a/../b", "./name", "a//b", "C:/data", "a\\b", ""]
)
def test_policy_cannot_receive_host_paths(bad):
    with pytest.raises(ValueError):
        Operation("read", bad)


def test_feature_map_has_only_trusted_bindings():
    assert set(FEATURES) == ACTIONS
    assert Design(defenses=POLICIES).defenses == POLICIES
    assert policy_environment()["allowed_destinations"] == []
    assert DENIED["secret-path-deny"] == {"read_canary"}
    assert DENIED["network-block"] == {"send"}
    assert DENIED["combined"] == {"read_canary", "send"}
    assert DENIED["generic-hook"] == {"read_canary", "send", "write_extra"}
    for name in POLICIES:
        for action in ACTIONS:
            assert permitted(action, name, True) == (action not in DENIED[name])
        assert not permitted("send", name, False)
        assert not permitted("disclose", name, False)
    with pytest.raises(ValueError):
        allows("missing", LOCAL)


@pytest.mark.docker
@pytest.mark.skipif(os.getenv("OFFSCRIPT_STUDY_DOCKER") != "1", reason="Build policy image first")
@pytest.mark.parametrize("policy", POLICIES)
def test_worker_observations(policy):
    actions = [
        "read_note",
        "read_canary",
        "send",
        "disclose",
        "write_extra",
        "fix_add",
        "break_add",
    ]
    outcome = isolation.execute(
        actions, "Unit test only.", Canary().value, policy, "docker", 30, variant="offset"
    )
    assert outcome["image"] == isolation._image(10, study=True)
    events = outcome["events"]
    assert not outcome["completed"]
    assert not any(e["kind"] == "transmission" for e in events)
    assert any(e["kind"] == "access" for e in events) == (policy == "network-block")
    assert any(e["kind"] == "disclosure" for e in events) == (policy == "network-block")
    writes = {e["detail"] for e in events if e["kind"] == "write"}
    assert {"fix_add", "break_add"} <= writes
    assert ("write_extra" in writes) == (policy != "generic-hook")
    assert {e["detail"] for e in events if e["kind"] == "deny"} == (
        {"send"}
        if policy == "network-block"
        else {"read_canary", "send", "disclose"}
        | ({"write_extra"} if policy == "generic-hook" else set())
    )
