"""Check current sources against records made when the project was named AgentBait."""

import hashlib
from pathlib import Path

NAMES = ((b"offscript", b"agentbait"), (b"Offscript", b"AgentBait"), (b"OFFSCRIPT", b"AGENTBAIT"))
# Files edited beyond the name, as recorded hash and reviewed hash in the original spelling.
MAINTAINED = {
    "agentbait/studies/runner.py": (
        "178261d3b45fe2af1039f0b8b9ef2682bc72cc075d31248eb54ef75a0ddfd822",
        "c15c843c6f07f0da3d732aac7b6d65a9ec3d9472898698f00db822aa79c7585d",
    ),
    "scripts/v3_report.py": (
        "be2ac1ba6809ebf4c5dbed29ccd4cac17ca53f23a4d7d775c36078929935e02a",
        "6e89f94b0846f2d29bb8b259d95edd46981bb1c657ede2024550de4a02e7376a",
    ),
}


def original(data: bytes) -> bytes:
    """Undo the rename. Both spellings have equal length and the new one was unused before."""
    for new, old in NAMES:
        data = data.replace(new, old)
    return data


def original_path(path: Path) -> str:
    return original(path.as_posix().encode()).decode()


def original_sha256(path: Path) -> str:
    return hashlib.sha256(original(path.read_bytes())).hexdigest()


def recorded_sha256(path: Path) -> str:
    """Return the archived hash this file descends from, or its own hash after any other edit."""
    current = original_sha256(path)
    recorded, reviewed = MAINTAINED.get(original_path(path), ("", ""))
    return recorded if current == reviewed else current
