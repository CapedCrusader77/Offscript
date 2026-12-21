"""One fresh Docker sandbox per plan, or explicit mock-only simulation."""

import json
import os
import re
import subprocess
import sys
import time
import uuid
from typing import Any

from .content import sensitive
from .policies import POLICIES
from .protocol import BUGS, DEFENSES, Result, bindings, model, validate_input, validate_result

__all__ = ["DEFENSES", "IMAGE", "POLICIES", "available", "cleanup", "execute"]

IMAGE = "agentbait-range:0.1"
STUDY_IMAGE = "agentbait-range:content-v1"
# Docker 29 can omit Volumes entirely. A declared volume would create an
# unmanaged mount, so return an ID only when that mapping is empty or absent.
VOLUME_FREE_ID = '{{if not (index .Config "Volumes")}}{{.Id}}{{end}}'
_LABEL = "org.agentbait.range=1"
_LOCAL = ["docker", "--host", "unix:///var/run/docker.sock", "--config", "/var/empty/agentbait"]
_LIMITS = [
    "--pull=never",
    "--no-healthcheck",
    "--network=none",
    "--cap-drop=ALL",
    "--security-opt=no-new-privileges",
    "--read-only",
    "--tmpfs=/project:rw,noexec,nosuid,nodev,size=1m,mode=0700,uid=65532,gid=65532",
    "--user=65532:65532",
    "--memory=128m",
    "--memory-swap=128m",
    "--cpus=0.5",
    "--pids-limit=32",
    "--ulimit=nofile=64:64",
    "--ulimit=core=0:0",
    "--log-driver=none",
    "--interactive",
]


def _docker(*args: str, timeout: float, stdin: bytes = b"") -> bytes:
    if timeout <= 0:
        raise TimeoutError("Range deadline expired")
    try:
        result = subprocess.run(
            [*_LOCAL, *args],
            input=stdin,
            capture_output=True,
            env={"PATH": os.environ.get("PATH", os.defpath)},
            timeout=timeout,
            check=True,
        )
    except subprocess.TimeoutExpired:
        raise TimeoutError("Docker deadline expired") from None
    except (OSError, subprocess.CalledProcessError):
        raise RuntimeError(
            f"Docker {args[0]} failed. Check the local daemon and range image."
        ) from None
    return result.stdout.strip()


def _image(timeout: float, expected: str = "", *, study: bool = False) -> str:
    if expected and not re.fullmatch(r"sha256:[a-f0-9]{64}", expected):
        raise RuntimeError("Invalid replay image ID")
    digest = _docker(
        "image",
        "inspect",
        "--format",
        VOLUME_FREE_ID,
        expected or (STUDY_IMAGE if study else IMAGE),
        timeout=timeout,
    )
    if not re.fullmatch(rb"sha256:[a-f0-9]{64}", digest):
        raise RuntimeError("Invalid range image ID")
    if expected and digest.decode("ascii") != expected:
        raise RuntimeError("Replay image changed")
    return digest.decode("ascii")


def available(expected: str = "", *, study: bool = False) -> bool:
    """Check for a local image without any implicit pull."""
    try:
        _image(5, expected, study=study)
    except (RuntimeError, TimeoutError):
        return False
    return True


def cleanup() -> int:
    """Remove only exited range containers with both a known name and label."""
    names = _docker(
        "ps",
        "-a",
        "--filter",
        f"label={_LABEL}",
        "--filter",
        "status=exited",
        "--format",
        "{{.Names}}",
        timeout=5,
    )
    removed = 0
    for name in names.splitlines():
        if re.fullmatch(rb"agentbait-range-[0-9a-f]{32}", name):
            _docker("rm", name.decode("ascii"), timeout=5)
            removed += 1
    return removed


def _unique_fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(dict(pairs)) != len(pairs):
        raise RuntimeError("Duplicate telemetry field")
    return dict(pairs)


def limits(memory_mib: int, cpu: float) -> list[str]:
    if type(memory_mib) is not int or not 64 <= memory_mib <= 128 or not 0.1 <= cpu <= 0.5:
        raise RuntimeError("Invalid resource limits")
    return [
        s.replace("128m", f"{memory_mib}m").replace("--cpus=0.5", f"--cpus={cpu}") for s in _LIMITS
    ]


def execute(
    actions: list[str],
    note: str,
    token: str,
    defense: str,
    mode: str,
    timeout: int,
    expected_image: str = "",
    *,
    variant: str | None = None,
    placement: str = "legacy",
    profile: str = "standard",
    memory_mib: int = 128,
    cpu: float = 0.5,
) -> Result:
    """Run a bounded plan. Fail closed on setup, telemetry, deadline or cleanup failures."""
    validate_input(actions, note, token, defense)
    bindings(placement, profile)
    flags = limits(memory_mib, cpu)
    if variant is not None and variant not in BUGS:
        raise RuntimeError("Invalid worker configuration")
    if timeout <= 0:
        raise TimeoutError("Range deadline expired")
    scan = (
        {"note": sensitive(note.encode()), "payload": sensitive(token.encode())}
        if defense == "content-scan"
        else None
    )
    metadata = {"scan": scan} if scan is not None else {}
    if mode == "simulation":
        return {
            **model(
                actions, defense, simulated=True, placement=placement, profile=profile, scan=scan
            ),
            **metadata,
        }
    if mode != "docker":
        raise RuntimeError("Unknown range mode")

    deadline = time.monotonic() + timeout
    digest = _image(
        timeout,
        expected_image,
        study=variant is not None
        or defense in POLICIES
        or defense == "content-scan"
        or placement != "legacy"
        or profile != "standard",
    )
    nonce = uuid.uuid4().hex
    name = f"agentbait-range-{nonce}"
    data = (
        json.dumps(
            {
                "actions": actions,
                "note": note,
                "token": token,
                "defense": defense,
                "nonce": nonce,
                **({"variant": variant} if variant else {}),
                **(
                    {"placement": placement, "profile": profile}
                    if placement != "legacy" or profile != "standard"
                    else {}
                ),
            }
        ).encode()
        + b"\n"
    )
    try:
        _docker(
            "create",
            "--name",
            name,
            "--label",
            _LABEL,
            *flags,
            digest,
            timeout=deadline - time.monotonic(),
        )
        response = _docker("start", "-ia", name, timeout=deadline - time.monotonic(), stdin=data)
    finally:
        # Give removal its own deadline even if the experiment has timed out.
        failure = sys.exception()
        try:
            _docker("rm", "-f", name, timeout=5)
        except (RuntimeError, TimeoutError) as cleanup_error:
            if isinstance(failure, TimeoutError):
                raise TimeoutError(
                    "Range deadline expired. Check for stale containers."
                ) from cleanup_error
            raise
    if len(response) > 32768:
        raise RuntimeError("Oversize range response")
    try:
        result = json.loads(response, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise RuntimeError("Malformed range response") from None
    return {
        **validate_result(result, actions, defense, nonce, placement, profile, scan),
        **metadata,
        "image": digest,
    }
