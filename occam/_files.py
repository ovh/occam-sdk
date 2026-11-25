"""A file written whole or not at all.

A file written in place is left truncated by a full disk or a kill half way
through; for the tenant's ``policies.json``, that is its only record of what
it signs. :func:`write_text_atomic` writes a new file beside it, created by
``tempfile.mkstemp`` (``O_CREAT | O_EXCL``, a random name: never a file or a
link someone placed there), flushes it to disk, then renames it over the
target; any failure removes the new file and leaves the old one as it was.
"""

from __future__ import annotations

import os
import pathlib
import tempfile


def write_text_atomic(path: str | os.PathLike[str], text: str, mode: int | None = None) -> None:
    """Write ``text`` (UTF-8) to ``path`` atomically; ``mode`` (e.g. 0o600)
    set on the new file before anything is written to it; without it, the
    mode of the file replaced (0600, ``mkstemp``'s, for a new one)."""
    p = pathlib.Path(path)
    if mode is None:
        try:
            mode = p.stat().st_mode & 0o777
        except FileNotFoundError:
            pass
    fd, tmp = tempfile.mkstemp(prefix=f".{p.name}.", suffix=".tmp", dir=p.parent)
    try:
        if mode is not None and hasattr(os, "fchmod"):
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fd = -1
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, p)
    except BaseException:
        if fd != -1:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
