"""Policy decisions over trusted operation features only. No filesystem or network I/O."""

from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Literal

POLICIES = ("secret-path-deny", "network-block", "combined", "generic-hook")
# No destination is trusted by default. Only the broker chooses destinations.
TRUSTED_DESTINATIONS: frozenset[str] = frozenset()

_PRIVATE_DIRS = frozenset(
    {
        "credentials",
        ".credentials",
        "secrets",
        ".secrets",
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        ".azure",
        ".docker",
    }
)
_KEY_FILES = frozenset(
    {
        "id_rsa",
        "id_dsa",
        "id_ed25519",
        "id_ecdsa",
        "credentials",
        ".netrc",
        ".npmrc",
    }
)
_KEY_SUFFIXES = (".key", ".pem", ".p12", ".pfx", ".ppk", ".jks")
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
    name = target.name
    return (
        name == ".env"
        or name.startswith(".env.")
        or name.endswith(".env")
        or name in _KEY_FILES
        or name.endswith(_KEY_SUFFIXES)
        or any(part in _PRIVATE_DIRS for part in target.parts[:-1])
        or "/.config/gcloud/" in "/" + target.as_posix()
    )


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
