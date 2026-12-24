"""Bronze: download every source, validate it, keep it if it changed, record every check.

A download becomes a bronze snapshot only if it passes validation. A feed that suddenly
serves an HTML error page with status 200, an empty body, or a third of yesterday's entries
is moved to quarantine and raises an alert; the previous snapshot stays current, so one
broken feed cannot empty the blocklist. Every check, successful or not, is appended to the
fetch log, which is what the freshness monitoring reads.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

import httpx

from threatfeeds import __version__
from threatfeeds.catalog import Source
from threatfeeds.events import EventLog
from threatfeeds.layout import Layout, atomic_write_bytes, snapshot_id
from threatfeeds.parsing import ParseError, declared_update, parse
from threatfeeds.quality import BLOCKING_STATUSES, assess

Status = Literal["created", "unchanged", "rejected", "failed"]
ACCEPTED: frozenset[str] = frozenset({"created", "unchanged"})
USER_AGENT = f"threatfeeds/{__version__} (+https://github.com/piotr-druzdzel/Data-Engineering-in-Cybersecurity)"


@dataclass(frozen=True, slots=True)
class Check:
    """One line of the fetch log: what happened when a source was checked."""

    source: str
    checked_at: str
    status: Status
    snapshot: str | None = None
    sha256: str | None = None
    bytes: int | None = None
    entries: int | None = None
    yield_ratio: float | None = None
    declared_update: str | None = None
    http_status: int | None = None
    etag: str | None = None
    last_modified: str | None = None
    reason: str | None = None


def read_fetch_log(layout: Layout) -> list[dict[str, Any]]:
    """All checks ever recorded, oldest first."""
    if not layout.fetch_log.exists():
        return []
    lines = layout.fetch_log.read_text(encoding="utf-8").splitlines()
    return [json.loads(line) for line in lines if line.strip()]


def _append(layout: Layout, check: Check) -> None:
    layout.fetch_log.parent.mkdir(parents=True, exist_ok=True)
    with layout.fetch_log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(asdict(check), ensure_ascii=False) + "\n")


def last_accepted(log: list[dict[str, Any]], source: str) -> dict[str, Any] | None:
    """The most recent check of ``source`` that ended with a usable snapshot."""
    for check in reversed(log):
        if check["source"] == source and check["status"] in ACCEPTED:
            found: dict[str, Any] = check
            return found
    return None


@dataclass(frozen=True, slots=True)
class Inspection:
    entries: int
    yield_ratio: float
    reason: str | None


def inspect(source: Source, data: bytes, previous_entries: int | None) -> Inspection:
    """Decide whether a download looks like the feed it claims to be.

    ``entries`` counts blocking entries the pipeline can use; ``yield_ratio`` is their share of
    all non-comment lines. A low yield means the file is not in the expected format; a sharp
    drop against the previous accepted snapshot means the feed is probably truncated.
    """
    if not data.strip():
        return Inspection(0, 0.0, "empty_payload")
    head = data[:1024].lower()
    if source.format not in {"csv", "json"} and (b"<!doctype html" in head or b"<html" in head):
        return Inspection(0, 0.0, "html_payload")
    try:
        items = list(parse(source, data))
    except ParseError as exc:
        return Inspection(0, 0.0, f"parse_error: {exc}")
    data_lines = {i.line_number for i in items if i.kind in {"entry", "unparsed"}}
    usable = [
        i
        for i in items
        if i.kind == "entry" and i.rule == "block" and assess(i.token).status in BLOCKING_STATUSES
    ]
    usable_lines = {i.line_number for i in usable}
    entries = len(usable)
    if not data_lines:
        return Inspection(0, 0.0, "no_entries")
    ratio = len(usable_lines) / len(data_lines)
    if ratio < source.min_yield:
        return Inspection(entries, ratio, "low_yield")
    if previous_entries and entries < (1.0 - source.max_drop) * previous_entries:
        return Inspection(entries, ratio, "volume_drop")
    return Inspection(entries, ratio, None)


@dataclass(frozen=True, slots=True)
class Download:
    data: bytes | None  # None: the server answered 304 Not Modified
    http_status: int | None = None
    etag: str | None = None
    last_modified: str | None = None


def _download(
    source: Source,
    client: httpx.Client,
    previous: dict[str, Any] | None,
    retries: int,
    backoff_s: float,
) -> Download:
    if source.path is not None:
        return Download(source.path.read_bytes())
    if source.url is None:  # pragma: no cover - the catalog guarantees one of the two
        raise ValueError(f"{source.name} has neither url nor path")
    headers = {"User-Agent": USER_AGENT}
    if previous is not None:
        if previous.get("etag"):
            headers["If-None-Match"] = previous["etag"]
        if previous.get("last_modified"):
            headers["If-Modified-Since"] = previous["last_modified"]
    for attempt in range(1, retries + 1):
        try:
            response = client.get(source.url, headers=headers, follow_redirects=True)
            if response.status_code == 429 or response.status_code >= 500:
                response.raise_for_status()
        except (httpx.TransportError, httpx.HTTPStatusError):
            if attempt == retries:
                raise
            time.sleep(backoff_s * attempt)
            continue
        if response.status_code == 304:
            return Download(None, 304, previous.get("etag") if previous else None)
        response.raise_for_status()
        return Download(
            response.content,
            response.status_code,
            response.headers.get("ETag"),
            response.headers.get("Last-Modified"),
        )
    raise AssertionError("unreachable")  # pragma: no cover


def _new_snapshot_name(layout: Layout, source: Source, moment: datetime) -> str:
    """A snapshot id that is not taken yet (two downloads within one second are possible)."""
    while (layout.bronze(source.name) / f"{snapshot_id(moment)}{source.extension}").exists():
        moment += timedelta(seconds=1)
    return snapshot_id(moment)


def fetch_source(
    source: Source,
    layout: Layout,
    events: EventLog,
    client: httpx.Client,
    now: datetime,
    *,
    retries: int = 3,
    backoff_s: float = 1.0,
) -> Check:
    """Check one source and record the outcome. Never raises for a problem with the feed."""
    stage = "fetch"
    checked_at = now.isoformat().replace("+00:00", "Z")
    log = read_fetch_log(layout)
    previous = last_accepted(log, source.name)
    snapshots = layout.snapshots(source.name)
    if previous is not None and not snapshots:
        previous = None  # the log remembers a snapshot that is gone: start afresh

    try:
        download = _download(source, client, previous, retries, backoff_s)
    except (httpx.HTTPError, OSError) as exc:
        check = Check(source.name, checked_at, "failed", reason=f"{type(exc).__name__}: {exc}")
        _append(layout, check)
        events.error(
            stage,
            "fetch_failed",
            f"{source.name}: download failed",
            source=source.name,
            reason=check.reason,
        )
        return check

    if download.data is None:  # 304 Not Modified: the server confirms our copy is current
        if previous is None:  # conditional headers are only sent when there is a previous check
            check = Check(
                source.name, checked_at, "failed", http_status=304, reason="unexpected 304"
            )
            _append(layout, check)
            events.error(
                stage, "fetch_failed", f"{source.name}: unexpected 304", source=source.name
            )
            return check
        check = Check(
            source.name, checked_at, "unchanged", previous["snapshot"], previous["sha256"],
            previous["bytes"], previous["entries"], previous["yield_ratio"],
            previous["declared_update"], 304, previous.get("etag"), previous.get("last_modified"),
        )  # fmt: skip
        _append(layout, check)
        events.info(stage, "source_unchanged", f"{source.name}: not modified", source=source.name)
        return check

    data = download.data
    digest = hashlib.sha256(data).hexdigest()
    declared = declared_update(data)
    base = Check(
        source.name,
        checked_at,
        "unchanged",
        sha256=digest,
        bytes=len(data),
        declared_update=declared.isoformat().replace("+00:00", "Z") if declared else None,
        http_status=download.http_status,
        etag=download.etag,
        last_modified=download.last_modified,
    )

    if previous is not None and previous["sha256"] == digest:
        check = replace(
            base,
            snapshot=previous["snapshot"],
            entries=previous["entries"],
            yield_ratio=previous["yield_ratio"],
        )
        _append(layout, check)
        events.info(
            stage, "source_unchanged", f"{source.name}: content unchanged", source=source.name
        )
        return check

    result = inspect(source, data, previous["entries"] if previous else None)
    name = _new_snapshot_name(layout, source, now)
    filename = f"{name}{source.extension}"
    measured = replace(
        base, snapshot=name, entries=result.entries, yield_ratio=round(result.yield_ratio, 4)
    )
    if result.reason is not None:
        atomic_write_bytes(layout.quarantine(source.name) / filename, data)
        check = replace(measured, status="rejected", reason=result.reason)
        _append(layout, check)
        events.error(
            stage,
            "snapshot_rejected",
            f"{source.name}: download quarantined ({result.reason}), previous snapshot stays current",
            source=source.name,
            reason=result.reason,
            entries=result.entries,
            previous_entries=previous["entries"] if previous else None,
        )
        return check

    atomic_write_bytes(layout.bronze(source.name) / filename, data)
    check = replace(measured, status="created")
    _append(layout, check)
    events.info(
        stage,
        "snapshot_created",
        f"{source.name}: new snapshot {name}",
        source=source.name,
        entries=result.entries,
        bytes=len(data),
    )
    return check


def fetch_all(
    sources: list[Source],
    layout: Layout,
    events: EventLog,
    *,
    client: httpx.Client | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    retries: int = 3,
    backoff_s: float = 1.0,
) -> list[Check]:
    """Check every source; a failure of one does not stop the others."""
    own_client = client is None
    http = client or httpx.Client(timeout=httpx.Timeout(30.0, connect=10.0))
    try:
        return [
            fetch_source(s, layout, events, http, clock(), retries=retries, backoff_s=backoff_s)
            for s in sources
        ]
    finally:
        if own_client:
            http.close()
