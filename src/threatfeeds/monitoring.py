"""Health of every source, from the fetch log alone.

Two clocks are watched separately, because they fail in different ways:

* **our copy**: how long since a check of the source last succeeded (a new snapshot, or a
  confirmation that the content is unchanged). An unchanged feed is not stale; a feed we
  could not reach for a day is, whatever its content.
* **the feed itself**: when the feed *says* it was last updated, in its header. A list can be
  served perfectly every hour and still not have been maintained for years.

Alert levels: ``ERROR`` needs action now (the feed is down, a download was quarantined, our
copy is far too old); ``WARN`` is worth a look (getting old, or the feed looks abandoned).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from datetime import datetime
from typing import Any, Literal

from threatfeeds.catalog import Source
from threatfeeds.fetch import ACCEPTED

Level = Literal["WARN", "ERROR"]


@dataclass(frozen=True, slots=True)
class Alert:
    level: Level
    source: str
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class Health:
    """The state of one source as of a moment."""

    source: str
    last_check: str | None
    last_check_status: str | None
    last_success: str | None
    copy_age_hours: float | None
    declared_update: str | None
    feed_age_days: float | None
    entries: int | None
    status: Literal["ok", "warn", "error"]

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def _parse(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def assess_source(
    source: Source, log: list[dict[str, Any]], now: datetime, untransformed: int = 0
) -> tuple[Health, list[Alert]]:
    """Health and alerts of one source.

    ``untransformed`` is the number of accepted snapshots that have no silver partition: a
    transform that failed, which a later run did not repair either.
    """
    checks = [c for c in log if c["source"] == source.name]
    alerts: list[Alert] = []
    if untransformed:
        alerts.append(
            Alert(
                "ERROR",
                source.name,
                "transform_pending",
                f"{untransformed} accepted snapshot(s) have no silver partition (see transform_failed)",
            )
        )
    last = checks[-1] if checks else None
    success = next((c for c in reversed(checks) if c["status"] in ACCEPTED), None)

    if last is None:
        alerts.append(
            Alert("ERROR", source.name, "never_checked", "the source has never been fetched")
        )
    elif last["status"] == "failed":
        alerts.append(
            Alert("ERROR", source.name, "fetch_failed", f"last download failed: {last['reason']}")
        )
    elif last["status"] == "rejected":
        alerts.append(
            Alert(
                "ERROR",
                source.name,
                "snapshot_rejected",
                f"last download quarantined: {last['reason']}",
            )
        )

    copy_age = None
    if success is None:
        if last is not None:
            alerts.append(
                Alert("ERROR", source.name, "no_snapshot", "no download has ever been accepted")
            )
    else:
        copy_age = (now - datetime.fromisoformat(success["checked_at"])).total_seconds() / 3600
        if copy_age > source.freshness_hours:
            level: Level = "ERROR" if copy_age > 2 * source.freshness_hours else "WARN"
            alerts.append(
                Alert(
                    level,
                    source.name,
                    "copy_stale",
                    f"last successful check {copy_age:.1f} h ago (limit {source.freshness_hours:g} h)",
                )
            )

    feed_age = None
    declared = _parse(success.get("declared_update")) if success else None
    if declared is not None:
        feed_age = (now - declared).total_seconds() / 86400
        if feed_age > source.max_source_age_days:
            alerts.append(
                Alert(
                    "WARN",
                    source.name,
                    "feed_dormant",
                    f"the feed declares its last update on {declared:%Y-%m-%d}, {feed_age:.0f} days ago",
                )
            )

    worst: Literal["ok", "warn", "error"] = "ok"
    if any(a.level == "ERROR" for a in alerts):
        worst = "error"
    elif alerts:
        worst = "warn"
    health = Health(
        source=source.name,
        last_check=last["checked_at"] if last else None,
        last_check_status=last["status"] if last else None,
        last_success=success["checked_at"] if success else None,
        copy_age_hours=round(copy_age, 2) if copy_age is not None else None,
        declared_update=success.get("declared_update") if success else None,
        feed_age_days=round(feed_age, 1) if feed_age is not None else None,
        entries=success.get("entries") if success else None,
        status=worst,
    )
    return health, alerts


def assess_all(
    sources: list[Source],
    log: list[dict[str, Any]],
    now: datetime,
    untransformed: dict[str, int] | None = None,
) -> tuple[list[Health], list[Alert]]:
    healths: list[Health] = []
    alerts: list[Alert] = []
    for source in sources:
        health, found = assess_source(source, log, now, (untransformed or {}).get(source.name, 0))
        healths.append(health)
        alerts.extend(found)
    return healths, alerts
