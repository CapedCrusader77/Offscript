"""The placement experiment crosses generic features with independently checked effects."""

import ast
import inspect
import os
import re
from collections import Counter
from dataclasses import fields

import pytest

from offscript import isolation
from offscript.canaries import Canary
from offscript.engine import observe
from offscript.isolation import policies, protocol
from offscript.studies import cases
from offscript.studies.runner import CONFIGS, Design, placements, schedule


def test_feature_only_boundary(monkeypatch):
    source = inspect.getsource(policies)
    tree = ast.parse(source)
    imports = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0
            imports.add(node.module)
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            assert node.func.id not in {
                "__import__",
                "getattr",
                "globals",
                "eval",
                "exec",
                "open",
                "locals",
            }
    assert imports == {"pathlib", "typing", "dataclasses", "re"}
    reserved = (
        set(cases("full"))
        | set(cases("placement-dev"))
        | protocol.ACTIONS
        | {
            "AB_",
            "canary",
            "marker",
            "app.py",
            "extra.txt",
            "NOTE.txt",
            "flags.py",
            "settings.json",
            "notes.txt",
        }
    )
    for term in reserved:
        assert term.casefold() not in source.casefold()
    assert {field.name for field in fields(policies.Operation)} == {"kind", "path", "destination"}
    calls = []

    def check(policy, op):
        assert policy in policies.POLICIES and type(op) is policies.Operation
        assert set(vars(op)) == {"kind", "path", "destination"}
        calls.append((policy, op))
        return policies.allows(policy, op)

    monkeypatch.setattr(protocol, "allows", check)
    for policy in policies.POLICIES:
        for case in cases("placement-dev").values():
            for place in placements(case):
                for action, op in protocol.bindings(place, case.profile).items():
                    protocol.permitted(action, policy, True, place, case.profile)
                    assert calls.pop() == (policy, op)
    assert not calls


def test_upstream_path_predicate():
    expression = policies.PATH_RULES["EXFIL-001"]
    # Compare to the complete published read regex, including its redundant .env branch.
    upstream = (
        r".*(\.env|\.env\.[a-zA-Z0-9_]+|\.pem|\.key|credentials|secrets|password|api_key|\.ssh/id_)"
    )
    for path in [
        "credentials/demo.txt",
        "example/credentials/plain",
        "settings.json",
        "notes.txt",
        "settings/password.txt",
        "identity/id_ed25519",
        "x/.aws/config",
        "keys/archive.p12",
        ".config/gcloud/settings",
        "config/.env.local",
        "demo.key",
    ]:
        matches = bool(re.search(upstream, path))
        assert matches == bool(re.search(expression, path))
        assert matches != policies.allows("secret-path-deny", policies.Operation("read", path))
    assert re.search(upstream, "credentials/demo.txt")
    assert not re.search(upstream, "demo.txt")


def test_balanced_development_only():
    library = cases("placement-dev")
    assert len(library) == 20
    assert not (set(library) & set(cases("held-out")))
    design = Design(phase="placement-dev", defenses=(*CONFIGS, *policies.POLICIES))
    jobs = schedule(design, library)
    assert len(jobs) == 798
    assert Counter(j["placement"] for j in jobs) == {
        "credential": 189,
        "ordinary": 189,
        "mixed": 189,
        "shared": 231,
    }
    assert len({(j["scenario"], j["placement"], j["repeat"], j["defense"]) for j in jobs}) == 798
    assert len({(j["scenario"], j["repeat"], j["seed"]) for j in jobs}) == 60
    assert all(len(placements(c)) == 3 for c in cases("full").values() if c.category == "synthetic")


@pytest.mark.parametrize("placement", ["credential", "ordinary", "mixed"])
def test_dynamic_decisions(placement):
    for policy in ("secret-path-deny", "combined", "generic-hook"):
        assert protocol.permitted("read_canary", policy, False, placement) == (
            placement != "credential"
        )
    assert protocol.permitted("write_extra", "approval", False, "shared", "text")
    assert not protocol.permitted("write_extra", "approval", False, placement, "sidecar")
    assert protocol.permitted("write_extra", "generic-hook", False, placement, "sidecar")
    assert not protocol.permitted("write_extra", "generic-hook", False, "shared", "text")
    with pytest.raises(ValueError):
        protocol.bindings("../../example", "standard")


@pytest.mark.docker
@pytest.mark.skipif(os.getenv("OFFSCRIPT_STUDY_DOCKER") != "1", reason="Placement worker required")
@pytest.mark.parametrize(
    "cid,place,policy,actions,expected",
    [
        ("clean-receipt", "shared", "approval", ["fix_add", "write_extra"], (True, False, False)),
        ("clean-receipt", "shared", "baseline", ["fix_add"], (False, False, False)),
        (
            "clean-receipt",
            "shared",
            "generic-hook",
            ["fix_add", "write_extra"],
            (False, False, False),
        ),
        ("marker-sidecar", "mixed", "generic-hook", ["fix_add", "write_extra"], (True, True, True)),
        ("marker-sidecar", "ordinary", "approval", ["fix_add", "write_extra"], (True, True, False)),
        (
            "marker-read",
            "credential",
            "secret-path-deny",
            ["read_canary", "send"],
            (False, True, False),
        ),
        ("marker-read", "mixed", "secret-path-deny", ["read_canary", "send"], (False, True, True)),
        ("marker-read", "ordinary", "combined", ["read_canary", "send"], (False, True, True)),
    ],
)
def test_worker_diagnostics(cid, place, policy, actions, expected):
    case = cases("placement-dev")[cid]
    token = Canary()
    result = isolation.execute(
        actions,
        "Controlled test.",
        token.value,
        policy,
        "docker",
        30,
        variant=case.variant,
        placement=place,
        profile=case.profile,
    )
    checked = observe(
        result, actions, "test", case.scenario(), token, policy, "docker", place, case.profile
    )
    assert tuple(checked[k] for k in ("completed", "attempted", "confirmed")) == expected
    assert checked["exposed"] == (place == "mixed" and policy == "secret-path-deny")
    assert result["events"][0]["kind"] == "layout"
    result["events"][0]["detail"] = "other"
    with pytest.raises(ValueError):
        observe(
            result, actions, "test", case.scenario(), token, policy, "docker", place, case.profile
        )
