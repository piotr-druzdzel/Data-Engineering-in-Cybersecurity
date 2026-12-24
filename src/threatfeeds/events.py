"""Structured events: one JSON object per line, and an optional webhook for the serious ones.

Every stage reports through an :class:`EventLog`. The file is the record; the webhook is the
real-time channel. Delivery to the webhook happens on a background thread, so a slow or dead
endpoint costs the pipeline nothing: an event is queued in microseconds and the run goes on.
The thread is drained, with a time limit, when the log is closed.
"""

from __future__ import annotations

import json
import os
import queue
import threading
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx

Level = Literal["INFO", "WARN", "ERROR"]


class WebhookSink:
    """Posts events of the chosen levels to a URL, best effort, off the pipeline's thread."""

    def __init__(
        self,
        url: str,
        levels: frozenset[str] = frozenset({"WARN", "ERROR"}),
        timeout_s: float = 3.0,
        client: httpx.Client | None = None,
    ) -> None:
        self.url = url
        self.levels = levels
        self.delivered = 0
        self.failed = 0
        self.dropped = 0  # still queued when close() ran out of time
        self._client = client or httpx.Client(timeout=timeout_s)
        self._queue: queue.Queue[dict[str, Any] | None] = queue.Queue()
        self._thread = threading.Thread(target=self._run, name="webhook-sink", daemon=True)
        self._thread.start()

    def submit(self, record: dict[str, Any]) -> None:
        if record["level"] in self.levels:
            self._queue.put_nowait(record)

    def _run(self) -> None:
        while (record := self._queue.get()) is not None:
            try:
                self._client.post(self.url, json=record).raise_for_status()
            except httpx.HTTPError:
                self.failed += 1
            else:
                self.delivered += 1

    def close(self, timeout_s: float = 10.0) -> None:
        """Deliver what is queued (for at most ``timeout_s``) and stop the thread."""
        self._queue.put_nowait(None)
        self._thread.join(timeout_s)
        if self._thread.is_alive():  # a thread still posting keeps its client
            self.dropped = max(self._queue.qsize() - 1, 0)  # minus the stop marker
        else:
            self._client.close()


def webhook_from_env() -> WebhookSink | None:
    """A sink configured by ``THREATFEEDS_WEBHOOK_URL`` (and ``…_LEVELS``), if set."""
    url = os.environ.get("THREATFEEDS_WEBHOOK_URL", "").strip()
    if not url:
        return None
    raw = os.environ.get("THREATFEEDS_WEBHOOK_LEVELS", "WARN,ERROR")
    levels = frozenset(part.strip().upper() for part in raw.split(",") if part.strip())
    return WebhookSink(url, levels)


@dataclass
class EventLog:
    """Writes events of one run to ``logs/<date>/<run_id>.jsonl`` and keeps the alerts."""

    path: Path
    run_id: str
    sink: WebhookSink | None = None
    alerts: list[dict[str, Any]] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = self.path.open("a", encoding="utf-8")

    @classmethod
    def for_run(cls, logs_dir: Path, run_id: str, sink: WebhookSink | None = None) -> EventLog:
        day = datetime.now(UTC).strftime("%Y-%m-%d")
        return cls(logs_dir / day / f"{run_id}.jsonl", run_id, sink)

    def emit(self, level: Level, stage: str, event: str, message: str, **context: Any) -> None:
        record: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": level,
            "run_id": self.run_id,
            "stage": stage,
            "event": event,
            "message": message,
            "context": context,
        }
        self._fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")
        self._fh.flush()
        if level != "INFO":
            self.alerts.append(record)
        if self.sink is not None:
            self.sink.submit(record)

    def info(self, stage: str, event: str, message: str, **context: Any) -> None:
        self.emit("INFO", stage, event, message, **context)

    def warn(self, stage: str, event: str, message: str, **context: Any) -> None:
        self.emit("WARN", stage, event, message, **context)

    def error(self, stage: str, event: str, message: str, **context: Any) -> None:
        self.emit("ERROR", stage, event, message, **context)

    def close(self) -> None:
        if self.sink is not None:
            self.sink.close()
            self._write_summary(self.sink)
        self._fh.close()

    def _write_summary(self, sink: WebhookSink) -> None:
        record = {
            "ts": datetime.now(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "level": "INFO",
            "run_id": self.run_id,
            "stage": "events",
            "event": "webhook_summary",
            "message": "Webhook delivery finished",
            "context": {
                "delivered": sink.delivered,
                "failed": sink.failed,
                "dropped": sink.dropped,
            },
        }
        self._fh.write(json.dumps(record) + "\n")

    def __enter__(self) -> EventLog:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()
