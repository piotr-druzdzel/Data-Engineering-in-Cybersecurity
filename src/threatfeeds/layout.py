"""Where every layer lives on disk, and the two write primitives everything goes through.

::

    data/
      bronze/<source>/<snapshot>.txt|csv|json    raw bytes, exactly as downloaded, never edited
      bronze/_quarantine/<source>/<snapshot>.*   downloads that failed validation, with the reason
      state/fetch_log.jsonl                      one line per check of every source
      silver/observations/source=<s>/snapshot=<t>/part.parquet + _SUCCESS.json
      gold/warehouse.duckdb                      rebuilt from silver on every build
      logs/<date>/<run_id>.jsonl                 structured events
      runs/<run_id>.json                         what a run did and which alerts it raised

A snapshot id is the UTC time of the download, ``YYYYMMDDTHHMMSSZ``, so names sort in time
order. Writers never leave a half-written file or partition behind: a crash leaves either the
old state or the new one.
"""

from __future__ import annotations

import shutil
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

SNAPSHOT_FORMAT = "%Y%m%dT%H%M%SZ"


def snapshot_id(moment: datetime) -> str:
    """The snapshot id for a download made at ``moment``."""
    return moment.astimezone(UTC).strftime(SNAPSHOT_FORMAT)


def snapshot_time(snapshot: str) -> datetime:
    """The download time encoded in a snapshot id."""
    return datetime.strptime(snapshot, SNAPSHOT_FORMAT).replace(tzinfo=UTC)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write a file so that readers see the old content or the new one, never a mix."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        tmp.write_bytes(data)
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def publish_directory(target: Path, fill: Callable[[Path], None]) -> bool:
    """Build a directory under a temporary name and rename it into place when complete.

    Returns ``False`` without calling ``fill`` if ``target`` already exists, which makes
    re-running a step harmless. If ``fill`` raises, nothing is left behind.
    """
    if target.exists():
        return False
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.{uuid.uuid4().hex}.tmp")
    tmp.mkdir()
    try:
        fill(tmp)
        tmp.rename(target)
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)
    return True


@dataclass(frozen=True, slots=True)
class Layout:
    """Paths of all layers under one data directory."""

    root: Path

    def bronze(self, source: str) -> Path:
        return self.root / "bronze" / source

    def quarantine(self, source: str) -> Path:
        return self.root / "bronze" / "_quarantine" / source

    @property
    def fetch_log(self) -> Path:
        return self.root / "state" / "fetch_log.jsonl"

    @property
    def silver(self) -> Path:
        return self.root / "silver" / "observations"

    def partition(self, source: str, snapshot: str) -> Path:
        return self.silver / f"source={source}" / f"snapshot={snapshot}"

    @property
    def warehouse(self) -> Path:
        return self.root / "gold" / "warehouse.duckdb"

    @property
    def logs(self) -> Path:
        return self.root / "logs"

    @property
    def runs(self) -> Path:
        return self.root / "runs"

    def snapshots(self, source: str) -> list[Path]:
        """Accepted raw snapshots of a source, oldest first."""
        folder = self.bronze(source)
        if not folder.is_dir():
            return []
        return sorted(p for p in folder.iterdir() if p.is_file() and not p.name.startswith("."))
