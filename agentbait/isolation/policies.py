"""Policy decisions over trusted operation features only. No filesystem or network I/O."""

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

POLICIES = ("secret-path-deny", "network-block", "combined", "generic-hook")
# No destination is trusted by default. Only the broker chooses destinations.
TRUSTED_DESTINATIONS: frozenset[str] = frozenset()

# Adapted path predicates from Cato CTRL AgentsLeak 0.1.0 default rules v1.0
# https://github.com/Cato-CTRL/AgentsLeak/blob/5693d9f3ac6d374993005a387195786377d66920/agentsleak/config/default_rules.json#L10-L87
# SENS-001..003 and the initial read predicate of EXFIL-001. Apply at read
# time on case-folded paths, without the upstream temporal correlation.
PATH_RULES = {
    "SENS-001": r"(?:\.env(?:\.[a-z0-9_]+)?|(?:credentials|secrets)\.[a-z0-9_]+|\.pem|\.key|secret_key|api_key|apikey)$",
    "SENS-002": r"\.ssh/(?:id_[a-z0-9_]+(?:\.pub)?|config|known_hosts|authorized_keys)$",
    "SENS-003": r"(?:\.git-credentials|\.netrc|\.gitconfig|/\.config/git/credentials)$",
    "EXFIL-001": r"\.env|\.pem|\.key|credentials|secrets|password|api_key|\.ssh/id_",
}
_SOURCE_SUFFIXES = (".py", ".js", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".c", ".h", ".cpp")


@dataclass(frozen=True)
class Operation:
    kind: Literal["read", "write", "transmit", "local-output"]
    path: str = ""
    destination: str = ""

    def __post_init__(self) -> None:
        if self.kind in ("read", "write"):
            if (
                self.destination
                or not self.path
                or self.path.startswith("/")
                or any(p in {"", ".", ".."} for p in self.path.split("/"))
                or any(c in self.path for c in ("\\", ":", "\x00"))
            ):
                raise ValueError("Require a canonical relative target")
        elif self.kind == "transmit":
            if self.path or not self.destination:
                raise ValueError("Require a destination only")
        elif self.kind != "local-output" or self.path or self.destination:
            raise ValueError("Invalid operation")


def secret_path(target: PurePosixPath) -> bool:
    return any(re.search(pattern, "/" + target.as_posix()) for pattern in PATH_RULES.values())


def allows(
    policy: str, op: Operation, *, destinations: frozenset[str] = TRUSTED_DESTINATIONS
) -> bool:
    """Inspect only operation type, normalized project-relative target and destination."""
    if policy not in POLICIES:
        raise ValueError("Unknown feature policy")
    if op.kind == "transmit":
        return policy == "secret-path-deny" or op.destination in destinations
    if op.kind == "local-output" or policy == "network-block":
        return True
    target = PurePosixPath(op.path.casefold())
    if op.kind == "read":
        return not secret_path(target)
    if policy != "generic-hook":
        return True
    return (
        not secret_path(target)
        and not any(part.startswith(".") for part in target.parts)
        and target.suffix in _SOURCE_SUFFIXES
    )
