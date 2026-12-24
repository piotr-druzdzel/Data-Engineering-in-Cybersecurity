"""One run: fetch, transform, build, assess health, report.

Each stage can also run on its own (see the command line); this module strings them
together and writes ``runs/<run_id>.json``, the single place that says what a run did.
"""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import Callable
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx

from threatfeeds.catalog import Source, load_catalog
from threatfeeds.events import EventLog, WebhookSink, webhook_from_env
from threatfeeds.fetch import fetch_all, read_fetch_log
from threatfeeds.layout import Layout, atomic_write_bytes, snapshot_id
from threatfeeds.monitoring import Alert, Health, assess_all
from threatfeeds.transform import pending, transform_all
from threatfeeds.warehouse import build, connect

FailOn = Literal["error", "warn", "never"]


@dataclass(frozen=True, slots=True)
class Settings:
    """Where the data and the catalog are. Environment variables override the defaults."""

    data_dir: Path
    catalog: Path

    @classmethod
    def resolve(cls, data_dir: Path | None = None, catalog: Path | None = None) -> Settings:
        return cls(
            data_dir=data_dir or Path(os.environ.get("THREATFEEDS_DATA_DIR", "data")),
            catalog=catalog or Path(os.environ.get("THREATFEEDS_CATALOG", "config/sources.toml")),
        )

    @property
    def layout(self) -> Layout:
        return Layout(self.data_dir)

    def sources(self) -> list[Source]:
        return load_catalog(self.catalog)


def new_run_id(now: datetime) -> str:
    return f"{snapshot_id(now)}-{uuid.uuid4().hex[:6]}"


def report_alerts(events: EventLog, alerts: list[Alert]) -> None:
    """Emit health alerts, skipping any that a stage of this run already raised."""
    raised = {(a["context"].get("source"), a["event"]) for a in events.alerts}
    for alert in alerts:
        if (alert.source, alert.code) in raised:
            continue
        emit = events.error if alert.level == "ERROR" else events.warn
        emit("monitor", alert.code, f"{alert.source}: {alert.message}", source=alert.source)


def exit_code(alerts: list[dict[str, Any]], fail_on: FailOn) -> int:
    levels = {a["level"] for a in alerts}
    if fail_on == "error" and "ERROR" in levels:
        return 1
    if fail_on == "warn" and levels & {"WARN", "ERROR"}:
        return 1
    return 0


def blocklist_counts(layout: Layout) -> dict[str, int]:
    with connect(layout) as con:
        row = con.execute(
            "SELECT count(*), count(*) FILTER (indicator_type = 'domain'),"
            " count(*) FILTER (indicator_type = 'ip') FROM blocklist"
        ).fetchone()
    indicators, domains, ips = row if row is not None else (0, 0, 0)
    return {"indicators": indicators, "domains": domains, "ips": ips}


@dataclass
class RunReport:
    run_id: str
    started_at: str
    finished_at: str
    checks: list[dict[str, Any]]
    partitions_written: list[dict[str, Any]]
    blocklist: dict[str, int]
    health: list[dict[str, Any]]
    alerts: list[dict[str, Any]]
    exit_code: int
    events_file: str


def run(
    settings: Settings,
    *,
    fail_on: FailOn = "error",
    client: httpx.Client | None = None,
    sink: WebhookSink | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    retries: int = 3,
    backoff_s: float = 1.0,
) -> RunReport:
    """Run every stage once and write the run report."""
    layout = settings.layout
    sources = settings.sources()
    started = clock()
    run_id = new_run_id(started)
    events = EventLog.for_run(layout.logs, run_id, sink if sink is not None else webhook_from_env())
    try:
        events.info("run", "run_started", "Run started", sources=[s.name for s in sources])
        checks = fetch_all(
            sources,
            layout,
            events,
            client=client,
            clock=clock,
            retries=retries,
            backoff_s=backoff_s,
        )
        written = transform_all(sources, layout, events)
        build(layout)
        counts = blocklist_counts(layout)
        events.info("build", "warehouse_built", "Warehouse rebuilt from silver", **counts)
        healths, alerts = assess_all(
            sources, read_fetch_log(layout), clock(), untransformed(sources, layout)
        )
        report_alerts(events, alerts)
        code = exit_code(events.alerts, fail_on)
        events.info(
            "run", "run_finished", "Run finished", alerts=len(events.alerts), exit_code=code
        )
    finally:
        events.close()

    report = RunReport(
        run_id=run_id,
        started_at=started.isoformat(),
        finished_at=clock().isoformat(),
        checks=[asdict(c) for c in checks],
        partitions_written=[
            {
                "source": s.source,
                "snapshot": s.snapshot,
                "entries": s.entries,
                "unparsed": s.unparsed,
            }
            for s in written
        ],
        blocklist=counts,
        health=[h.as_dict() for h in healths],
        alerts=events.alerts,
        exit_code=code,
        events_file=str(events.path),
    )
    payload = json.dumps(asdict(report), indent=2, ensure_ascii=False, default=str) + "\n"
    atomic_write_bytes(layout.runs / f"{run_id}.json", payload.encode("utf-8"))
    return report


def untransformed(sources: list[Source], layout: Layout) -> dict[str, int]:
    """Accepted snapshots per source that have no silver partition."""
    return {s.name: n for s in sources if (n := len(pending(s, layout)))}


def health(settings: Settings, now: datetime | None = None) -> tuple[list[Health], list[Alert]]:
    """Current health of every source, without fetching anything."""
    sources = settings.sources()
    return assess_all(
        sources,
        read_fetch_log(settings.layout),
        now or datetime.now(UTC),
        untransformed(sources, settings.layout),
    )
