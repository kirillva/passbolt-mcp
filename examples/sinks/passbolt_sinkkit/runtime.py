"""Cross-platform layer: the only module that knows which OS it runs on.

The sink package is split on purpose:

- ``guards`` decide *whether* an action is allowed (policy, no I/O side effects),
- ``executors`` perform the action (subprocess, CDP, adb),
- this module answers *how the platform behaves*: permission bits, system
  paths a child process needs, advisory locks, console encoding.

A guard or executor must not branch on ``os.name`` itself: it asks here. Tests
patch these seams instead of ``os.name``, which ``pathlib`` reads at import time.
"""

from __future__ import annotations

import contextlib
import os
import sys
from pathlib import Path
from typing import IO, Any

try:  # pragma: no cover - platform switch
    import fcntl
except ImportError:  # Windows
    fcntl = None  # type: ignore[assignment]

try:  # pragma: no cover - platform switch
    import msvcrt
except ImportError:  # POSIX
    msvcrt = None  # type: ignore[assignment]

# The Windows environment a child process needs to resolve names, use TLS and
# find temporary files. None of these are secrets.
WINDOWS_SYSTEM_VARIABLES = (
    "SystemRoot",
    "windir",
    "SystemDrive",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "COMSPEC",
)


def is_windows() -> bool:
    """Named seam: tests patch this instead of the global ``os.name``."""
    return os.name == "nt"


def posix_mode_gate() -> bool:
    """Whether POSIX permission bits describe custody on this platform.

    Windows has no such bits (``os.stat`` reports 0666 for every file), so the
    guards skip mode checks there and rely on the profile ACL instead.
    """
    return not is_windows()


def system_environment() -> dict[str, str]:
    """System paths to add to a scrubbed child environment; empty off Windows."""
    if not is_windows():
        return {}
    return {
        key: value for key in WINDOWS_SYSTEM_VARIABLES if (value := os.environ.get(key))
    }


def lock(handle: IO[Any]) -> None:
    """Advisory exclusive lock: fcntl on POSIX, msvcrt on Windows."""
    if fcntl is not None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        return
    if msvcrt is not None:
        handle.seek(0)
        if not handle.read(1):
            handle.write("0")
            handle.flush()
        handle.seek(0)
        msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        return
    # No advisory locking on this platform: delivery still runs, the lock is best effort.


def unlock(handle: IO[Any]) -> None:
    if fcntl is not None:
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return
    if msvcrt is not None:
        try:
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass


def utf8_stdio() -> None:
    """The server speaks UTF-8 on the pipe; keep it whatever the console codepage is."""
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError, ValueError):
                reconfigure(encoding="utf-8", errors="replace")


def display_path(path: Path) -> str:
    """A path as it should appear in a result file: resolved, no cwd dependency."""
    try:
        return str(path.resolve())
    except OSError:
        return str(path)


# ``O_NOFOLLOW`` is POSIX-only; on Windows the flag is absent and the call is the same.
O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)


def restrict_directory(path: Path, mode: int = 0o700) -> None:
    """Owner-only directory where mode bits exist; Windows relies on the profile ACL."""
    if not posix_mode_gate():
        return
    os.chmod(path, mode)


def restrict_file(path: Path, mode: int = 0o600) -> None:
    """Owner-only file where mode bits exist; Windows relies on the profile ACL."""
    if not posix_mode_gate():
        return
    os.chmod(path, mode)
