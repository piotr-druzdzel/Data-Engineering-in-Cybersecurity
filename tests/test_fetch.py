from __future__ import annotations

import pytest

from conftest import FIXTURES, Clock, FakeFeeds, source
from threatfeeds.events import EventLog
from threatfeeds.fetch import fetch_all, fetch_source, inspect, read_fetch_log
from threatfeeds.layout import Layout

GOOD = "".join(f"0.0.0.0 host{i}.example.com\n" for i in range(100))


def run(feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock, **fields: object) -> str:
    with feeds.client() as client:
        check = fetch_source(
            source(**{"format": "hosts", **fields}),
            layout,
            events,
            client,
            clock(),
            retries=3,
            backoff_s=0,
        )
    return check.status


def test_first_download_creates_a_snapshot(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", "# Date: 18 December 2026 03:38:43 (UTC)\n" + GOOD)
    assert run(feeds, layout, events, clock) == "created"
    [snapshot] = layout.snapshots("feed")
    assert snapshot.name == "20261201T060000Z.txt"
    [check] = read_fetch_log(layout)
    assert (check["entries"], check["yield_ratio"], check["declared_update"]) == (
        100,
        1.0,
        "2026-12-18T03:38:43Z",
    )
    assert feeds.requests[0].headers["User-Agent"].startswith("threatfeeds/")


def test_same_content_is_not_stored_twice(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", GOOD)
    run(feeds, layout, events, clock)
    clock.advance(hours=1)
    assert run(feeds, layout, events, clock) == "unchanged"
    assert len(layout.snapshots("feed")) == 1
    assert [c["status"] for c in read_fetch_log(layout)] == ["created", "unchanged"]


def test_conditional_request_and_304(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", GOOD, etag='"v1"')
    run(feeds, layout, events, clock)
    clock.advance(hours=1)
    assert run(feeds, layout, events, clock) == "unchanged"
    assert feeds.requests[1].headers["If-None-Match"] == '"v1"'
    last = read_fetch_log(layout)[-1]
    assert (last["http_status"], last["entries"], last["snapshot"]) == (
        304,
        100,
        "20261201T060000Z",
    )


def test_changed_content_creates_a_new_snapshot(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", GOOD)
    run(feeds, layout, events, clock)
    clock.advance(hours=6)
    feeds.serve("/feed", GOOD + "0.0.0.0 new.example.com\n")
    assert run(feeds, layout, events, clock) == "created"
    assert [p.stem for p in layout.snapshots("feed")] == ["20261201T060000Z", "20261201T120000Z"]


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ("<!DOCTYPE html><html><body>Service unavailable</body></html>", "html_payload"),
        ("   \n", "empty_payload"),
        ("# only comments\n# here\n", "no_entries"),
        ("".join(f"garbage line {i}\n" for i in range(50)) + GOOD[:200], "low_yield"),
    ],
)
def test_bad_downloads_are_quarantined(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock, body: str, reason: str
) -> None:
    feeds.serve("/feed", body)
    assert run(feeds, layout, events, clock) == "rejected"
    assert layout.snapshots("feed") == []
    assert len(list(layout.quarantine("feed").iterdir())) == 1
    assert read_fetch_log(layout)[-1]["reason"] == reason
    assert events.alerts[-1]["event"] == "snapshot_rejected"


def test_a_csv_without_its_indicator_column_is_quarantined(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", "domain,category\nevil.example,malware\n")
    assert run(feeds, layout, events, clock, format="csv") == "rejected"
    assert read_fetch_log(layout)[-1]["reason"].startswith("parse_error: feed: CSV header")


def test_a_sharp_drop_keeps_the_previous_snapshot(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", GOOD)
    run(feeds, layout, events, clock)
    clock.advance(hours=6)
    feeds.serve("/feed", GOOD[: len(GOOD) // 4])  # a truncated download: a quarter of the entries
    assert run(feeds, layout, events, clock) == "rejected"
    assert read_fetch_log(layout)[-1]["reason"] == "volume_drop"
    assert [p.stem for p in layout.snapshots("feed")] == ["20261201T060000Z"]


def test_transient_errors_are_retried(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", GOOD)
    feeds.fail("/feed", 503, 429)
    assert run(feeds, layout, events, clock) == "created"
    assert len(feeds.requests) == 3


def test_a_failing_source_does_not_stop_the_others(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/good", GOOD)
    feeds.fail("/down", 503, 503, 503)
    sources = [source(name="down", format="hosts"), source(name="good", format="hosts")]
    with feeds.client() as client:
        checks = fetch_all(sources, layout, events, client=client, clock=clock, backoff_s=0)
    assert [(c.source, c.status) for c in checks] == [("down", "failed"), ("good", "created")]
    assert "503" in (checks[0].reason or "")
    assert events.alerts[0]["event"] == "fetch_failed"


def test_not_found_is_a_failure_without_retries(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    assert run(feeds, layout, events, clock, name="missing") == "failed"
    assert len(feeds.requests) == 1


def test_local_file_sources(
    layout: Layout, events: EventLog, clock: Clock, feeds: FakeFeeds
) -> None:
    src = source(name="partner", format="csv", path=FIXTURES / "partner.csv")
    with feeds.client() as client:
        check = fetch_source(src, layout, events, client, clock())
    assert (check.status, check.entries) == ("created", 2)
    assert layout.snapshots("partner")[0].suffix == ".csv"
    missing = source(name="gone", format="csv", path=FIXTURES / "nope.csv")
    with feeds.client() as client:
        assert fetch_source(missing, layout, events, client, clock()).status == "failed"


def test_a_lost_snapshot_is_downloaded_again(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feeds.serve("/feed", GOOD, etag='"v1"')
    run(feeds, layout, events, clock)
    for path in layout.snapshots("feed"):
        path.unlink()
    clock.advance(hours=1)
    assert run(feeds, layout, events, clock) == "created"
    assert "If-None-Match" not in feeds.requests[1].headers


def test_inspect_counts_only_usable_blocking_entries() -> None:
    data = b"0.0.0.0 localhost\n0.0.0.0 a.example\n0.0.0.0 b.example\n"
    result = inspect(source(format="hosts"), data, previous_entries=None)
    assert (result.entries, round(result.yield_ratio, 3), result.reason) == (2, 0.667, None)
