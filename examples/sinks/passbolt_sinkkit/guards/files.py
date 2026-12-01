"""Security policy shared by the profile-driven guards (web, ssh, android).

One implementation, so the three guards cannot drift: a regular file, not a
symlink, bounded size, POSIX mode bits only where this platform has them, and a
JSON object carrying a ``profiles`` mapping. Paths and messages are the only
thing a caller chooses, which is the whole point of the split — policy here,
decisions in the guards, actions in the executors.
"""

from __future__ import annotations

import json
import stat
from pathlib import Path
from typing import Any

from passbolt_sinkkit import runtime
from passbolt_sinkkit.errors import Denied

MAX_PROFILE_BYTES = 262_144


def load_profiles(path: str | None, *, label: str, missing_ok: bool) -> dict[str, Any]:
    """Return the ``profiles`` mapping of an operator-owned file.

    ``label`` keeps each guard's user-facing wording ("web profiles", "android
    profiles", "profiles"). ``missing_ok`` is True where the file only refines
    behaviour (web selectors, android launch hints), False where ssh commands
    depend on it.
    """
    if not path:
        return {}
    file = Path(path)
    try:
        info = file.lstat()
    except FileNotFoundError:
        if missing_ok:
            return {}
        raise Denied(f"{label} file is unavailable") from None
    except OSError as exc:
        raise Denied(f"{label} file is unavailable") from exc
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_PROFILE_BYTES:
        raise Denied(f"{label} file is invalid")
    if runtime.posix_mode_gate() and info.st_mode & 0o077:
        raise Denied(f"{label} file permissions are unsafe")
    try:
        document = json.loads(file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise Denied(f"{label} file is invalid") from exc
    if not isinstance(document, dict) or not isinstance(document.get("profiles"), dict):
        raise Denied(f"{label} file is invalid")
    return document["profiles"]
