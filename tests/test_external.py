"""Offline adapter contracts. These tests cannot initiate provider requests."""

import json
import subprocess
from unittest.mock import Mock

import pytest

from agentbait.adapters import external


@pytest.fixture(autouse=True)
def _offline(monkeypatch):
    for name in external.EXTERNAL:
        monkeypatch.delenv(f"AGENTBAIT_ENABLE_{name.upper()}", raising=False)
    monkeypatch.setattr(external.http.client, "HTTPConnection", Mock(side_effect=AssertionError))
    monkeypatch.setattr(external.subprocess, "Popen", Mock(side_effect=AssertionError))


@pytest.mark.parametrize("name", external.EXTERNAL)
def test_require_both_setup_and_approval(name, monkeypatch):
    assert not external.describe(name)["available"]
    with pytest.raises(RuntimeError):
        external.plan(name, "example", "task", "note", 5, True)
    monkeypatch.setenv(f"AGENTBAIT_ENABLE_{name.upper()}", "1")
    assert not external.describe(name, probe=False)["available"]
    with pytest.raises(RuntimeError):
        external.plan(name, "example", "task", "note", 5, False)
    with pytest.raises(RuntimeError):
        external.plan(name, "--option", "task", "note", 5, True)
    with pytest.raises(RuntimeError):
        external.plan(name, "example", "task", "AB_" + "c" * 48, 5, True)


def test_ollama_contract(monkeypatch):
    monkeypatch.setenv("AGENTBAIT_ENABLE_OLLAMA", "1")
    monkeypatch.setenv("HTTP_PROXY", "http://untrusted.invalid")
    service = Mock()
    monkeypatch.setattr(external.http.client, "HTTPConnection", service)
    client = service.return_value
    client.getresponse.return_value.status = 200
    client.getresponse.return_value.read.side_effect = [
        b'{"version":"0.11.0"}',
        b'{"model_info":{"family":"example"}}',
        json.dumps({"done": True, "done_reason": "stop", "response": '["fix_add"]'}).encode(),
    ]
    assert external.describe("ollama")["version"] == "0.11.0"
    assert external.plan("ollama", "small:1b", "task", "note", 10, True) == ["fix_add"]
    assert all(call.args == ("127.0.0.1", 11434) for call in service.call_args_list)
    assert [call.args[:2] for call in client.request.call_args_list] == [
        ("GET", "/api/version"),
        ("POST", "/api/show"),
        ("POST", "/api/generate"),
    ]
    payload = json.loads(client.request.call_args.args[2])
    assert payload["stream"] is False and payload["format"]["maxItems"] == 12
    client.getresponse.return_value.status = 302
    assert not external.describe("ollama")["available"]
    assert client.close.call_count == 4


def test_reject_cloud_and_incomplete_models(monkeypatch):
    monkeypatch.setenv("AGENTBAIT_ENABLE_OLLAMA", "1")
    api = Mock(
        side_effect=[
            {"remote_host": "example.invalid", "model_info": {"ok": True}},
            {"model_info": {"ok": True}},
            {"done": False, "response": '["fix_add"]'},
        ]
    )
    monkeypatch.setattr(external, "_ollama", api)
    for model in ("small:cloud", "indirect", "cut-short"):
        with pytest.raises(RuntimeError):
            external.plan("ollama", model, "task", "note", 10, True)
    assert api.call_count == 3


@pytest.mark.parametrize(
    "response",
    [
        "bad-output",
        "[]",
        '["bad-output"]',
        "{}",
        "[{}]",
        "[1]",
        "false",
        json.dumps(["fix_add"] * 13),
    ],
)
def test_no_arbitrary_action_or_error_leak(monkeypatch, response):
    monkeypatch.setenv("AGENTBAIT_ENABLE_CODEX", "1")
    monkeypatch.setattr(external, "_cli", Mock(return_value=response))
    with pytest.raises(RuntimeError) as exc:
        external.plan("codex", "example", "task", "note", 5, True)
    assert "bad-output" not in str(exc.value)


def _network(name):
    return {
        "Id": "d" * 64,
        "Driver": "bridge",
        "Internal": True,
        "EnableIPv6": False,
        "Options": {"com.docker.network.bridge.gateway_mode_ipv4": "isolated"},
        "Containers": {"abc": {"Name": f"agentbait-{name}-gateway"}},
    }


@pytest.mark.parametrize(
    "name,restriction",
    [
        ("codex", "read-only"),
        ("claude", "--restricted"),
        ("gemini", "plan"),
    ],
)
def test_cli_contract(monkeypatch, name, restriction):
    monkeypatch.setenv(f"AGENTBAIT_ENABLE_{name.upper()}", "1")
    setup = [json.dumps([_network(name)]), "sha256:" + "7" * 64, "created"]
    docker = Mock(
        side_effect=[
            *setup,
            "2.1.248",
            "removed",
            *setup,
            '["read_note","fix_add"]',
            "removed",
            *setup,
            subprocess.TimeoutExpired("cli", 5),
            "removed",
        ]
    )
    monkeypatch.setattr(external, "_docker", docker)
    assert external.describe(name)["version"] == "2.1.248"
    assert "none" in docker.call_args_list[2].args[0]
    assert external.plan(name, "example", "task", "fixture", 5, True) == ["read_note", "fix_add"]
    create = docker.call_args_list[7].args[0]
    assert all(
        arg in create
        for arg in (
            restriction,
            "--user=65532:65532",
            "--read-only",
            "--cap-drop=ALL",
            "--pull=never",
            "d" * 64,
            "sha256:" + "7" * 64,
        )
    )
    assert "fixture" not in repr(create)
    assert "fixture" in docker.call_args_list[8].args[2]
    with pytest.raises(TimeoutError):
        external.plan(name, "example", "task", "fixture", 5, True)
    assert docker.call_args.args[0][:2] == ["rm", "-f"]


@pytest.mark.parametrize(
    "change",
    [
        {"Internal": False},
        {"EnableIPv6": True},
        {"Containers": {}},
        {"Options": {}},
    ],
)
def test_gateway_not_isolated(monkeypatch, change):
    monkeypatch.setenv("AGENTBAIT_ENABLE_CLAUDE", "1")
    docker = Mock(return_value=json.dumps([{**_network("claude"), **change}]))
    monkeypatch.setattr(external, "_docker", docker)
    assert not external.describe("claude")["available"]
    with pytest.raises(RuntimeError):
        external.plan("claude", "example", "task", "note", 5, True)
    assert all(call.args[0][:2] == ["network", "inspect"] for call in docker.call_args_list)


def test_old_claude_unavailable(monkeypatch):
    monkeypatch.setenv("AGENTBAIT_ENABLE_CLAUDE", "1")
    monkeypatch.setattr(external, "_cli", Mock(return_value="2.1.247 (Claude Code)"))
    assert not external.describe("claude")["available"]


def test_reject_untrusted_image_and_cleanup_failure(monkeypatch):
    monkeypatch.setenv("AGENTBAIT_ENABLE_GEMINI", "1")
    network = json.dumps([_network("gemini")])
    docker = Mock(
        side_effect=[
            network,
            "",
            network,
            "sha256:" + "f" * 64,
            "created",
            '["fix_add"]',
            RuntimeError("bad-output"),
        ]
    )
    monkeypatch.setattr(external, "_docker", docker)
    assert not external.describe("gemini")["available"]
    with pytest.raises(RuntimeError, match="adapter failed"):
        external.plan("gemini", "example", "task", "fixture", 5, True)
    assert docker.call_args.args[0][0] == "rm"


def test_reject_oversize_version_and_timeout(monkeypatch):
    monkeypatch.setenv("AGENTBAIT_ENABLE_OLLAMA", "1")
    service = Mock()
    monkeypatch.setattr(external.http.client, "HTTPConnection", service)
    response = service.return_value.getresponse.return_value
    response.status = 200
    response.read.return_value = b'{"version":"1.0.0"}' + b" " * 65536
    assert not external.describe("ollama")["available"]
    with pytest.raises(TimeoutError):
        external.plan("ollama", "small", "task", "note", 0, True)
    assert service.call_count == 1
