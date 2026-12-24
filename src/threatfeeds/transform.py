"""Silver: one Parquet partition per bronze snapshot, every line accounted for.

Each accepted snapshot that has no silver partition yet is parsed, every entry is normalised
and judged by :mod:`threatfeeds.quality`, and the result is written as
``silver/observations/source=<s>/snapshot=<t>/part.parquet`` next to a ``_SUCCESS.json``
with the line counts. Lines the parser could not use are kept too (status ``rejected``), so
the counts always add up to the file and nothing disappears unexplained.

A partition is published by renaming a finished temporary directory, so a crash never leaves
half a partition for the warehouse to read. Re-running the step skips every snapshot that
already has one.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections import Counter
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import pyarrow as pa
import pyarrow.parquet as pq

from threatfeeds.catalog import Source
from threatfeeds.events import EventLog
from threatfeeds.layout import Layout, publish_directory, snapshot_time
from threatfeeds.parsing import ParseError, parse
from threatfeeds.quality import assess

SCHEMA = pa.schema(
    [
        ("source", pa.string()),
        ("snapshot", pa.string()),
        ("snapshot_at", pa.timestamp("s", tz="UTC")),
        ("line_number", pa.int32()),
        ("raw_sha256", pa.string()),
        ("raw", pa.string()),
        ("category", pa.string()),
        ("rule", pa.string()),
        ("scope", pa.string()),
        ("indicator", pa.string()),
        ("indicator_type", pa.string()),
        ("status", pa.string()),
        ("reasons", pa.list_(pa.string())),
        ("attributes", pa.string()),
    ]
)


@dataclass
class SnapshotStats:
    """What a snapshot contained. Written as ``_SUCCESS.json`` next to the data."""

    source: str
    snapshot: str
    snapshot_at: str
    sha256: str
    bytes: int
    lines: int = 0
    blank: int = 0
    comments: int = 0
    entries: int = 0
    unparsed: int = 0
    statuses: dict[str, int] = field(default_factory=dict)
    reasons: dict[str, int] = field(default_factory=dict)
    duration_seconds: float = 0.0


def transform_snapshot(source: Source, path: Path, layout: Layout) -> SnapshotStats | None:
    """Write the silver partition for one bronze snapshot; ``None`` if it already exists."""
    started = time.perf_counter()
    snapshot = path.stem
    data = path.read_bytes()
    taken_at = snapshot_time(snapshot)
    stats = SnapshotStats(
        source.name,
        snapshot,
        taken_at.isoformat().replace("+00:00", "Z"),
        hashlib.sha256(data).hexdigest(),
        len(data),
    )
    columns: dict[str, list[object]] = {name: [] for name in SCHEMA.names}
    statuses: Counter[str] = Counter()
    reasons: Counter[str] = Counter()
    lines: set[int] = set()

    for item in parse(source, data):
        lines.add(item.line_number)
        if item.kind == "blank":
            stats.blank += 1
            continue
        if item.kind == "comment":
            stats.comments += 1
            continue
        row: tuple[str | None, str | None, str | None, str | None, str | None, str, list[str]]
        if item.kind == "entry":
            stats.entries += 1
            verdict = assess(item.token)
            row = (
                item.category,
                item.rule,
                item.scope,
                verdict.indicator,
                verdict.indicator_type,
                verdict.status,
                list(verdict.reasons),
            )
        else:
            stats.unparsed += 1
            row = (None, None, None, None, None, "rejected", [item.reason])
        statuses[row[5]] += 1
        reasons.update(row[6])
        for name, value in zip(
            ("category", "rule", "scope", "indicator", "indicator_type", "status", "reasons"),
            row,
            strict=True,
        ):
            columns[name].append(value)
        columns["source"].append(source.name)
        columns["snapshot"].append(snapshot)
        columns["snapshot_at"].append(taken_at)
        columns["line_number"].append(item.line_number)
        columns["raw_sha256"].append(hashlib.sha256(item.raw.encode("utf-8")).hexdigest())
        columns["raw"].append(item.raw)
        columns["attributes"].append(item.attributes)

    stats.lines = len(lines)
    stats.statuses = dict(sorted(statuses.items()))
    stats.reasons = dict(sorted(reasons.items()))
    table = pa.table(columns, schema=SCHEMA)

    def fill(folder: Path) -> None:
        pq.write_table(table, folder / "part.parquet", compression="zstd")
        stats.duration_seconds = round(time.perf_counter() - started, 3)
        payload = asdict(stats) | {"transformed_at": datetime.now(UTC).isoformat()}
        (folder / "_SUCCESS.json").write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )

    published = publish_directory(layout.partition(source.name, snapshot), fill)
    return stats if published else None


def pending(source: Source, layout: Layout) -> list[Path]:
    """Bronze snapshots of a source that have no silver partition yet."""
    return [
        p
        for p in layout.snapshots(source.name)
        if not layout.partition(source.name, p.stem).exists()
    ]


def transform_all(sources: list[Source], layout: Layout, events: EventLog) -> list[SnapshotStats]:
    """Transform every pending snapshot of every source. One bad snapshot stops only itself."""
    done: list[SnapshotStats] = []
    for source in sources:
        for path in pending(source, layout):
            try:
                stats = transform_snapshot(source, path, layout)
            except (ParseError, OSError, pa.ArrowException) as exc:
                events.error(
                    "transform",
                    "transform_failed",
                    f"{source.name}: snapshot {path.stem} could not be transformed",
                    source=source.name,
                    snapshot=path.stem,
                    reason=f"{type(exc).__name__}: {exc}",
                )
                continue
            if stats is None:
                continue
            done.append(stats)
            events.info(
                "transform",
                "partition_written",
                f"{source.name}: {stats.entries} entries from snapshot {stats.snapshot}",
                source=source.name,
                snapshot=stats.snapshot,
                lines=stats.lines,
                entries=stats.entries,
                unparsed=stats.unparsed,
                statuses=stats.statuses,
                duration_seconds=stats.duration_seconds,
            )
    return done
