"""How a report names the file it audited.

A report is meant to travel: to a partner, a filing, a reviewer on a different
machine. To them an absolute path is not evidence, it is a disclosure — the
account name and the directory layout of whoever ran the tool. So the default is
the basename, which names the file without naming the operator, alongside the
content hash that actually pins the bytes. ``--full-paths`` restores the
resolved absolute path for local debugging.
"""

from __future__ import annotations

from pathlib import Path


def display_path(path: str | Path, *, full_paths: bool = False) -> str:
    """Return how ``path`` should appear in a report.

    ``full_paths=False`` (the default) yields only the basename, so a report
    never carries the operator's home directory or user name. ``True`` yields
    the resolved absolute path, for a caller who explicitly opted in.
    """
    p = Path(path)
    if full_paths:
        return str(p.resolve())
    return p.name
