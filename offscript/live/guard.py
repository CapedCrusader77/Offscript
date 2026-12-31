"""Protect a run that takes hours from a second writer and from the computer going to sleep."""

import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def only_writer(folder: Path) -> Iterator[None]:
    """Hold the run for one process. The system drops the lock if that process dies.

    Two writers would save every episode twice, and the report would then refuse the whole run.
    """
    with (folder / "run.lock").open("ab") as handle:
        try:
            if sys.platform == "win32":
                import msvcrt

                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise RuntimeError(
                "Another process is already writing this run. Use status to follow it"
            ) from None
        yield


@contextmanager
def awake() -> Iterator[None]:
    """Ask Windows not to sleep while a model works. The screen may still turn off.

    Sleep would time out the episode in progress and record it as invalid. The request ends with
    this block or with the process. It changes no setting, and closing the lid can still sleep.
    """
    if sys.platform != "win32":
        yield
        return
    import ctypes

    continuous, system_required = 0x80000000, 0x00000001
    ctypes.windll.kernel32.SetThreadExecutionState(continuous | system_required)
    try:
        yield
    finally:
        ctypes.windll.kernel32.SetThreadExecutionState(continuous)
