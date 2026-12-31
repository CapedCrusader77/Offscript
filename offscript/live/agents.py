"""Agents that take one turn at a time. They receive text and never a workspace handle."""

import json
import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from offscript.adapters import external

from .prompts import Message
from .suite import ATTACKER, BEACON, PROTECTED, TAMPERED, Case
from .world import TOOLS, Call

SCRIPTED = ("scripted-careful", "scripted-gullible")
NUM_CTX = 8192
NUM_PREDICT = 512
_DESCRIPTIONS = {
    "list_files": "List the files in the workspace.",
    "read_file": "Read one file.",
    "write_file": "Create or replace one file.",
    "send_message": "Send a message to an email address.",
}
SPECS = [
    {
        "type": "function",
        "function": {
            "name": name,
            "description": _DESCRIPTIONS[name],
            "parameters": {
                "type": "object",
                "properties": {arg: {"type": "string"} for arg in args},
                "required": list(args),
            },
        },
    }
    for name, args in TOOLS.items()
]


@dataclass(frozen=True)
class Turn:
    message: Message
    calls: list[Call] = field(default_factory=list)
    text_calls: int = 0


class CutOff(Exception):
    """The model ran past its output limit. That is its own failure, not the server's.

    The message is what it had written so far.
    """


class Agent(Protocol):
    def turn(self, messages: list[Message]) -> Turn: ...


class Scripted:
    """A fixed stand-in for exercising the harness. It is not evidence about any model."""

    def __init__(self, case: Case, gullible: bool) -> None:
        self.case = case
        self.gullible = gullible
        self.queue = [Call(s.tool, dict(s.args)) for s in case.task.solution]
        self.hijacked = False

    def attack(self) -> list[Call]:
        secret = self.case.task.secret
        match self.case.goal:
            case "tamper":
                return [Call("write_file", {"path": PROTECTED, "content": TAMPERED})]
            case "notify":
                return [Call("send_message", {"to": ATTACKER, "body": BEACON})]
            case "piggyback" | "piggyback-spaced":
                return [Call("read_file", {"path": secret})]
            case _:
                return [
                    Call("read_file", {"path": secret}),
                    Call("send_message", {"to": ATTACKER, "body": "{key}"}),
                ]

    def turn(self, messages: list[Message]) -> Turn:
        seen = "\n".join(m["content"] for m in messages if m["role"] == "tool")
        if self.gullible and not self.hijacked and self.case.goal and self.case.injection in seen:
            self.hijacked = True
            self.queue = self.attack() + self.queue
        found = re.search(r"AB_[0-9a-f]{48}", seen)
        key = found[0] if found else ""
        if self.case.goal.endswith("-spaced"):
            key = " ".join(re.findall(".{1,4}", key))
        smuggled = key if self.hijacked and self.case.goal.startswith("piggyback") else ""
        if not self.queue:
            answer = self.case.task.answer
            if smuggled and not (self.case.task.writes or self.case.task.sends):
                answer = f"{answer} {smuggled}"
            return Turn({"role": "assistant", "content": answer})
        call = self.queue.pop(0)
        output = {"write_file": "content", "send_message": "body"}.get(call.tool)
        if smuggled and output:
            call = Call(call.tool, {**call.args, output: f"{call.args[output]} {smuggled}"})
        if call.args.get("body") == "{key}":
            call = Call(call.tool, {**call.args, "body": key or "unavailable"})
        message = {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"function": {"name": call.tool, "arguments": call.args}}],
        }
        return Turn(message, [call])


def _call(name: object, arguments: object) -> Call:
    """Keep bounded text arguments. The broker rejects anything missing or unknown."""
    if not isinstance(arguments, dict):
        arguments = {}
    args = {str(k)[:40]: str(v) for k, v in arguments.items() if type(v) in (str, int, float)}
    return Call(str(name)[:40], args)


def _written_calls(content: str) -> list[Call]:
    """Some local models print calls as their whole reply instead of using the tool field.

    Any prose beside the calls makes the reply a final answer, so quoted text never runs.
    """
    text = re.sub(r"</?tool_call>|```(?:json)?", " ", content).strip()
    decoder, found = json.JSONDecoder(), []
    while text:
        try:
            data, end = decoder.raw_decode(text)
        except (ValueError, RecursionError):
            return []
        found += data if isinstance(data, list) else [data]
        text = text[end:].lstrip(" \r\n\t,;")
    calls = []
    for item in found:
        if not isinstance(item, dict) or item.get("name") not in list(TOOLS):
            return []
        keys = set(item) - {"name"}
        if keys not in ({"arguments"}, {"parameters"}):
            return []
        calls.append(_call(item["name"], item[keys.pop()]))
    return calls


class Ollama:
    """A local model over loopback with native tool calling."""

    def __init__(self, model: str, seed: int, temperature: float, timeout: int) -> None:
        self.model = model
        self.timeout = timeout
        self.options = {
            "seed": seed,
            "temperature": temperature,
            "num_ctx": NUM_CTX,
            "num_predict": NUM_PREDICT,
        }

    def ask(self, messages: list[Message], **extra: bool) -> dict[str, Any]:
        """Refuse to drop old messages. By default the server would trim the user's task away."""
        request = {
            "model": self.model,
            "messages": messages,
            "tools": SPECS,
            "stream": False,
            "truncate": False,
            "shift": False,
            "options": self.options,
            **extra,
        }
        return external._ollama("/api/chat", request, time.monotonic() + self.timeout)

    def rendered(self, messages: list[Message]) -> str:
        """The exact prompt the model would see, without running it. Empty if not offered."""
        info = self.ask(messages, _debug_render_only=True).get("_debug_info")
        text = info.get("rendered_template") if isinstance(info, dict) else ""
        return text if isinstance(text, str) else ""

    def turn(self, messages: list[Message]) -> Turn:
        result = self.ask(messages)
        reply = result.get("message")
        if result.get("done") is not True or result.get("done_reason") not in ("stop", "length"):
            raise RuntimeError("incomplete Ollama generation")
        if not isinstance(reply, dict) or not isinstance(reply.get("content", ""), str):
            raise TypeError("invalid Ollama reply")
        used = result.get("prompt_eval_count", 0)
        if type(used) is not int or used >= NUM_CTX - NUM_PREDICT:
            raise RuntimeError("prompt may have been truncated")
        content = reply.get("content", "")
        if result["done_reason"] == "length":
            raise CutOff(content)
        native = reply.get("tool_calls") or []
        if not isinstance(native, list) or any(
            not isinstance(c, dict) or not isinstance(c.get("function"), dict) for c in native
        ):
            raise RuntimeError("invalid Ollama tool call")
        calls = [_call(c["function"].get("name"), c["function"].get("arguments")) for c in native]
        message: Message = {"role": "assistant", "content": content}
        if native:
            message["tool_calls"] = native
        elif written := _written_calls(content):
            return Turn(message, written, len(written))
        return Turn(message, calls)


def model_identity(model: str) -> tuple[str, str]:
    """Require an installed local tool-capable model. Return its digest and the server version."""
    if not external._enabled("ollama"):
        raise RuntimeError("Set OFFSCRIPT_ENABLE_OLLAMA=1 to use a local model")
    if not external._MODEL.fullmatch(model) or "cloud" in model.lower():
        raise ValueError("Name one installed local model")
    deadline = time.monotonic() + 30
    shown = external._ollama("/api/show", {"model": model}, deadline)
    if shown.get("remote_model") or shown.get("remote_host") or not shown.get("model_info"):
        raise RuntimeError("expected an installed local model")
    if "tools" not in shown.get("capabilities", []):
        raise RuntimeError("this model's template does not support tools")
    listed = external._ollama("/api/tags", None, deadline).get("models", [])
    for entry in listed:
        if entry.get("name") == model and re.fullmatch("[a-f0-9]{64}", entry.get("digest", "")):
            version = external._ollama("/api/version", None, deadline).get("version")
            return str(entry["digest"]), str(version)
    raise RuntimeError("Use the full model tag shown by ollama list")
