from __future__ import annotations

import json
import threading
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import pytest

from conftest import source
from threatfeeds.events import EventLog, WebhookSink, webhook_from_env
from threatfeeds.monitoring import assess_source

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


def check(status: str, hours_ago: float, **fields: Any) -> dict[str, Any]:
    when = (NOW - timedelta(hours=hours_ago)).isoformat()
    return {"source": "feed", "checked_at": when, "status": status, "reason": None, **fields}


def codes(log: list[dict[str, Any]], **fields: Any) -> list[tuple[str, str]]:
    _, alerts = assess_source(source(**fields), log, NOW)
    return [(a.level, a.code) for a in alerts]


def test_a_healthy_source() -> None:
    health, alerts = assess_source(source(), [check("created", 2, entries=10)], NOW)
    assert alerts == []
    assert (health.status, health.copy_age_hours, health.entries) == ("ok", 2.0, 10)


def test_unchanged_content_is_fresh() -> None:
    log = [check("created", 24 * 30), check("unchanged", 1)]
    assert codes(log) == []


def test_our_copy_goes_stale_then_critical() -> None:
    assert codes([check("created", 30)]) == [("WARN", "copy_stale")]
    assert codes([check("created", 50)]) == [("ERROR", "copy_stale")]
    assert codes([check("created", 13)], freshness_hours=12) == [("WARN", "copy_stale")]


def test_failures_and_quarantine() -> None:
    assert codes([check("created", 2), check("failed", 1, reason="503")]) == [
        ("ERROR", "fetch_failed")
    ]
    rejected = [check("created", 2), check("rejected", 1, reason="html_payload")]
    assert codes(rejected) == [("ERROR", "snapshot_rejected")]
    assert codes([check("failed", 1, reason="DNS")]) == [
        ("ERROR", "fetch_failed"),
        ("ERROR", "no_snapshot"),
    ]
    assert codes([]) == [("ERROR", "never_checked")]


def test_an_untransformed_snapshot_is_an_error() -> None:
    _, alerts = assess_source(source(), [check("created", 1)], NOW, untransformed=2)
    assert [(a.level, a.code) for a in alerts] == [("ERROR", "transform_pending")]
    assert alerts[0].message.startswith("2 accepted snapshot(s)")


def test_a_dormant_feed() -> None:
    old = (NOW - timedelta(days=957)).isoformat()
    health, alerts = assess_source(source(), [check("unchanged", 1, declared_update=old)], NOW)
    assert [(a.level, a.code) for a in alerts] == [("WARN", "feed_dormant")]
    assert "957 days ago" in alerts[0].message
    assert (health.status, health.feed_age_days) == ("warn", 957.0)


class _Recorder(BaseHTTPRequestHandler):
    received: list[dict[str, Any]]
    delay_s: float = 0.0

    def do_POST(self) -> None:
        time.sleep(self.delay_s)
        body = self.rfile.read(int(self.headers["Content-Length"]))
        type(self).received.append(json.loads(body))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_: object) -> None:
        pass


@pytest.fixture
def slow_server() -> Iterator[tuple[str, type[_Recorder]]]:
    handler = type("SlowRecorder", (_Recorder,), {"received": [], "delay_s": 0.3})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}/hook", handler
    server.shutdown()
    server.server_close()


def test_webhook_does_not_slow_the_pipeline(
    tmp_path: Path, slow_server: tuple[str, type[_Recorder]]
) -> None:
    url, handler = slow_server
    sink = WebhookSink(url)
    log = EventLog(tmp_path / "events.jsonl", "run-1", sink)
    started = time.perf_counter()
    for i in range(3):
        log.error("fetch", "fetch_failed", f"failure {i}", source="feed")
    log.info("fetch", "snapshot_created", "not forwarded: INFO")
    assert time.perf_counter() - started < 0.2  # three posts take 0.9 s on this server
    log.close()
    assert [r["message"] for r in handler.received] == ["failure 0", "failure 1", "failure 2"]
    assert sink.delivered == 3
    lines = [json.loads(line) for line in (tmp_path / "events.jsonl").read_text().splitlines()]
    assert [line["event"] for line in lines][-1] == "webhook_summary"
    assert lines[-1]["context"] == {"delivered": 3, "failed": 0, "dropped": 0}
    assert len(log.alerts) == 3


def test_close_gives_up_after_its_time_limit(slow_server: tuple[str, type[_Recorder]]) -> None:
    url, _ = slow_server
    sink = WebhookSink(url)
    for i in range(5):
        sink.submit({"level": "ERROR", "message": str(i)})
    sink.close(timeout_s=0.1)  # each post takes 0.3 s
    assert sink.delivered == 0
    assert sink.dropped >= 3  # still queued; the one in flight may yet arrive


def test_an_unreachable_webhook_is_counted_not_raised(tmp_path: Path) -> None:
    sink = WebhookSink("http://127.0.0.1:9/nothing-listens-here", timeout_s=0.5)
    with EventLog(tmp_path / "events.jsonl", "run-2", sink) as log:
        log.warn("monitor", "copy_stale", "stale")
    assert (sink.delivered, sink.failed) == (0, 1)


def test_webhook_configuration_from_the_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("THREATFEEDS_WEBHOOK_URL", raising=False)
    assert webhook_from_env() is None
    monkeypatch.setenv("THREATFEEDS_WEBHOOK_URL", "http://127.0.0.1:9/hook")
    monkeypatch.setenv("THREATFEEDS_WEBHOOK_LEVELS", "info, error")
    sink = webhook_from_env()
    assert sink is not None and sink.levels == frozenset({"INFO", "ERROR"})
    sink.close()
