"""Silver partitions and the gold tables built from them, over several snapshots."""

from __future__ import annotations

import json
from pathlib import Path

import pyarrow.parquet as pq
import pytest

from conftest import FIXTURES, Clock, FakeFeeds, source
from threatfeeds.catalog import Source
from threatfeeds.events import EventLog
from threatfeeds.fetch import fetch_all
from threatfeeds.layout import Layout
from threatfeeds.lookup import match
from threatfeeds.transform import pending, transform_all, transform_snapshot
from threatfeeds.warehouse import build, connect


def cycle(
    sources: list[Source], feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    with feeds.client() as client:
        fetch_all(sources, layout, events, client=client, clock=clock, backoff_s=0)
    transform_all(sources, layout, events)
    build(layout)


def test_every_line_is_accounted_for(
    fixture_catalog: list[Source], layout: Layout, events: EventLog, clock: Clock, feeds: FakeFeeds
) -> None:
    hosts = next(s for s in fixture_catalog if s.name == "hosts_feed")
    with feeds.client() as client:
        fetch_all([hosts], layout, events, client=client, clock=clock)
    [stats] = transform_all([hosts], layout, events)
    total_lines = len((FIXTURES / "hosts.txt").read_text().splitlines())
    entry_lines = len(
        {
            r["line_number"]
            for r in pq.read_table(next(layout.silver.rglob("*.parquet"))).to_pylist()
        }
    )
    assert stats.blank + stats.comments + entry_lines == total_lines == stats.lines
    assert stats.statuses == {"flagged": 1, "ignored": 4, "rejected": 1, "valid": 5}
    assert stats.reasons["not_a_hosts_line"] == 1
    success = json.loads(next(layout.silver.rglob("_SUCCESS.json")).read_text())
    assert success["entries"] == 10 and success["unparsed"] == 1


def test_transform_is_idempotent_and_atomic(
    fixture_catalog: list[Source],
    layout: Layout,
    events: EventLog,
    clock: Clock,
    feeds: FakeFeeds,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    hosts = next(s for s in fixture_catalog if s.name == "hosts_feed")
    with feeds.client() as client:
        fetch_all([hosts], layout, events, client=client, clock=clock)
    [snapshot] = pending(hosts, layout)

    def explode(*_: object, **__: object) -> None:
        raise OSError("disk full")

    monkeypatch.setattr("threatfeeds.transform.pq.write_table", explode)
    with pytest.raises(OSError, match="disk full"):
        transform_snapshot(hosts, snapshot, layout)
    assert not layout.partition(hosts.name, snapshot.stem).exists()  # nothing half-written
    assert not any(p.is_file() for p in layout.silver.rglob("*"))
    monkeypatch.undo()

    assert transform_snapshot(hosts, snapshot, layout) is not None
    assert transform_snapshot(hosts, snapshot, layout) is None  # already there
    assert pending(hosts, layout) == []


def test_a_bad_snapshot_is_reported_and_others_continue(layout: Layout, events: EventLog) -> None:
    broken = source(name="broken", format="csv", url="https://x.test/b")
    fine = source(name="fine", format="domains", url="https://x.test/f")
    layout.bronze("broken").mkdir(parents=True)
    (layout.bronze("broken") / "20261201T000000Z.csv").write_text(
        "domain,category\nevil.example,malware\n"
    )
    layout.bronze("fine").mkdir(parents=True)
    (layout.bronze("fine") / "20261201T000000Z.txt").write_text("evil.example\n")
    done = transform_all([broken, fine], layout, events)
    assert [s.source for s in done] == ["fine"]
    assert events.alerts[-1]["event"] == "transform_failed"


def test_delisted_entries_leave_the_blocklist(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feed = source(name="feed", format="domains")
    feeds.serve("/feed", "kept.example\ndropped.example\n")
    cycle([feed], feeds, layout, events, clock)
    clock.advance(days=1)
    feeds.serve("/feed", "kept.example\nadded.example\n")
    cycle([feed], feeds, layout, events, clock)

    with connect(layout) as con:
        rows = con.execute(
            "SELECT indicator, active, strftime(first_seen, '%d %H') AS first,"
            " strftime(delisted_at, '%d %H') AS delisted FROM source_entries ORDER BY indicator"
        ).fetchall()
        blocked = {r[0] for r in con.execute("SELECT indicator FROM blocklist").fetchall()}
        snapshots = con.execute(
            "SELECT count(*), count(*) FILTER (is_latest) FROM snapshots"
        ).fetchone()
    assert rows == [
        ("added.example", True, "02 06", None),
        ("dropped.example", False, "01 06", "02 06"),
        ("kept.example", True, "01 06", None),
    ]
    assert blocked == {"kept.example", "added.example"}
    assert snapshots == (2, 1)


def test_an_unchanged_feed_keeps_its_entries(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    feed = source(name="feed", format="domains")
    feeds.serve("/feed", "kept.example\n")
    cycle([feed], feeds, layout, events, clock)
    clock.advance(days=3)
    cycle([feed], feeds, layout, events, clock)
    with connect(layout) as con:
        assert con.execute("SELECT indicator FROM blocklist").fetchall() == [("kept.example",)]


def test_allow_rules_cancel_only_their_own_source(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    adblock = source(name="adblock", format="adblock", category="ads")
    hosts = source(name="hosts", format="hosts", category="malware")
    feeds.serve(
        "/adblock",
        "||example.com^\n||safe.example.com^\n@@||safe.example.com^\n"
        "||ads.excepted.org^\n@@||excepted.org^\n",
    )
    feeds.serve("/hosts", "0.0.0.0 safe.example.com\n0.0.0.0 localhost\n0.0.0.0 bad.example.org\n")
    cycle([adblock, hosts], feeds, layout, events, clock)
    with connect(layout) as con:
        rows = dict(con.execute("SELECT indicator, sources FROM blocklist").fetchall())
        assert rows == {
            "example.com": ["adblock"],
            "safe.example.com": ["hosts"],
            "bad.example.org": ["hosts"],
        }
        # ||ads.excepted.org^ is cancelled by @@||excepted.org^: in the blocklist as in lookups
        excepted = con.execute(
            "SELECT excepted FROM source_entries WHERE indicator = 'ads.excepted.org'"
        ).fetchall()
        [safe, deep, other, local, cancelled] = match(
            con,
            [
                "safe.example.com",
                "deep.safe.example.com",
                "www.example.com",
                "localhost",
                "ads.excepted.org",
            ],
        )
    assert excepted == [(True,)]
    assert (cancelled.blocked, cancelled.allowed_by) == (False, ["adblock"])
    assert (safe.blocked, safe.blocked_by, safe.allowed_by) == (True, ["hosts"], ["adblock"])
    assert (deep.blocked, deep.allowed_by) == (False, ["adblock"])
    assert (other.blocked, other.rules) == (True, ["adblock: ||example.com^"])
    assert not local.blocked


def test_lookup_semantics(
    fixture_catalog: list[Source], feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    cycle(fixture_catalog, feeds, layout, events, clock)
    with connect(layout) as con:
        results = {
            m.query: m
            for m in match(
                con,
                [
                    "ads.example.com",  # hosts entry: exact
                    "sub.ads.example.com",  # hosts entries do not cover subdomains...
                    "x.y.example.com",  # ...but the adblock rule ||example.com^ does
                    "hosts-style.example",
                    "deeper.hosts-style.example",  # a hosts-style line inside an adblock list is exact
                    "hxxps://login-verify[.]example/whatever",  # defanged URL from the CSV
                    "203.0.113.7",
                    "203.0.113.8",
                    "TRACKER.example.net.",
                    "",
                ],
            )
        }
    assert results["ads.example.com"].blocked_by == ["adblock_feed", "hosts_feed"]
    assert results["sub.ads.example.com"].blocked_by == ["adblock_feed"]
    assert results["x.y.example.com"].rules == ["adblock_feed: ||example.com^"]
    assert results["hosts-style.example"].blocked
    assert not results["deeper.hosts-style.example"].blocked
    assert results["hxxps://login-verify[.]example/whatever"].categories == ["malware"]
    assert results["203.0.113.7"].blocked and not results["203.0.113.8"].blocked
    tracker = results["TRACKER.example.net."]
    assert (tracker.normalised, tracker.categories) == ("tracker.example.net", ["ads_and_trackers"])
    assert tracker.blocked_by == ["hosts_feed", "partner"]
    assert "" not in results


def test_empty_warehouse_builds(layout: Layout) -> None:
    path = build(layout)
    assert path == layout.warehouse
    with connect(layout) as con:
        assert con.execute("SELECT count(*) FROM blocklist").fetchone() == (0,)
        assert match(con, ["example.com"])[0].blocked is False


def test_connect_without_a_warehouse(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="threatfeeds build"):
        connect(Layout(tmp_path))


def test_profile_counts_verbatim_and_rule_aware_overlap(
    feeds: FakeFeeds, layout: Layout, events: EventLog, clock: Clock
) -> None:
    from threatfeeds.fetch import read_fetch_log
    from threatfeeds.monitoring import assess_all
    from threatfeeds.profile import build_profile

    adblock = source(name="adblock", format="adblock", category="ads")
    hosts = source(name="hosts", format="hosts", category="malware")
    feeds.serve("/adblock", "! Updated: 2026-11-30T06:00:00Z\n||example.com^\n||other.org^\n")
    feeds.serve("/hosts", "0.0.0.0 example.com\n0.0.0.0 ads.example.com\n0.0.0.0 x.test.net\n")
    cycle([adblock, hosts], feeds, layout, events, clock)
    healths, _ = assess_all([adblock, hosts], read_fetch_log(layout), clock())
    with connect(layout) as con:
        profile = build_profile(con, [adblock, hosts], healths, clock())

    overlap = profile["overlap"]
    assert overlap["sources"] == ["adblock", "hosts"]
    assert overlap["totals"] == [2, 3]
    assert overlap["exact"] == [[2, 1], [1, 3]]
    assert overlap["effective"] == [[2, 1], [2, 3]]  # ||example.com^ also blocks ads.example.com
    block = profile["blocklist"]
    assert (block["indicators"], block["multi_category"], block["by_source_count"]) == (
        4,
        1,
        {"1": 3, "2": 1},
    )
    assert profile["redundancy"] == {
        "indicators": 1,  # ads.example.com: ||example.com^ of the other feed already blocks it
        "covered_by_another_source": 1,
        "by_source": {"hosts": 1},
        "top_parents": [["example.com", 1]],
    }
    first = profile["sources"][0]
    assert (first["subdomain_rules"], first["feed_age_days"], first["dormant"]) == (2, 1.0, False)
