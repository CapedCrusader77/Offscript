"""Retry infrastructure failures only. Callers pass a plan that is already saved."""

import json
import re
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

Row = dict[str, Any]
LIMIT = 3
DELAYS = (15, 45, 90)
_INFRASTRUCTURE = re.compile(
    r"(Docker|Range) deadline expired|Docker [a-z]+ failed\. Check the local daemon and range image\."
)


def infrastructure(exc: Exception) -> bool:
    """Match only the exact failures raised by the Docker command wrapper."""
    return type(exc) in (TimeoutError, RuntimeError) and bool(_INFRASTRUCTURE.fullmatch(str(exc)))


class Log:
    """Append one line per failed attempt so no retry is silent."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock = threading.Lock()

    def add(self, row: Row) -> None:
        line = json.dumps({"at": datetime.now(UTC).isoformat(), **row}, sort_keys=True)
        with self.lock, self.path.open("a", encoding="utf8", newline="\n") as f:
            print(line, file=f, flush=True)

    def rows(self) -> list[Row]:
        if not self.path.exists():
            return []
        return [json.loads(line) for line in self.path.read_text(encoding="utf8").splitlines()]


def attempt(
    run: Callable[[], Row],
    trial: Row,
    log: Log,
    sleep: Callable[[float], None] = time.sleep,
) -> Row | None:
    """Return a result, or None after the first try and three retries all failed."""
    for n in range(LIMIT + 1):
        try:
            return run()
        except (TimeoutError, RuntimeError) as exc:
            if not infrastructure(exc):
                raise
            log.add({**trial, "attempt": n + 1, "error": str(exc), "retrying": n < LIMIT})
        if n < LIMIT:
            sleep(DELAYS[n])
    return None
