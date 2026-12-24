"""What the data looks like: the numbers behind the README, written to ``results/profile.json``.

Everything is computed from the warehouse (current snapshots) and the fetch log, so the file
can be regenerated after any run with ``threatfeeds profile``.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

import duckdb

from threatfeeds.catalog import Source
from threatfeeds.monitoring import Health

BLOCKING = "e.active AND e.rule = 'block' AND e.status IN ('valid', 'flagged') AND NOT e.excepted"

COVERAGE_SQL = f"""
WITH a AS (
    SELECT DISTINCT e.source AS a_source, e.indicator, e.indicator_type
    FROM source_entries e WHERE {BLOCKING} AND e.source IN (SELECT name FROM compared)
),
candidates AS (
    SELECT a_source, indicator, unnest(
        CASE WHEN indicator_type = 'ip' THEN [indicator] ELSE suffixes(indicator) END
    ) AS candidate
    FROM a
),
hits AS (
    SELECT
        c.a_source, c.indicator, e.source AS b_source,
        bool_or(e.rule = 'block' AND e.indicator = c.indicator) AS exact,
        bool_or(e.rule = 'block') AS blocked,
        bool_or(e.rule = 'allow') AS allowed
    FROM candidates c
    JOIN source_entries e ON e.indicator = c.candidate
    WHERE e.active AND e.status IN ('valid', 'flagged')
      AND (e.indicator = c.indicator OR e.scope = 'subdomains')
      AND e.source IN (SELECT name FROM compared)
    GROUP BY ALL
)
SELECT a_source, b_source,
       count(*) FILTER (WHERE exact) AS exact,
       count(*) FILTER (WHERE blocked AND NOT allowed) AS effective
FROM hits GROUP BY ALL
"""  # noqa: S608 - constant SQL, no user input


def _rows(con: duckdb.DuckDBPyConnection, sql: str, *params: object) -> list[tuple[Any, ...]]:
    return con.execute(sql, list(params)).fetchall()


def _source_section(
    con: duckdb.DuckDBPyConnection, sources: list[Source], healths: dict[str, Health]
) -> list[dict[str, Any]]:
    latest = {
        r[0]: r
        for r in _rows(
            con,
            "SELECT source, snapshot, sha256, bytes, lines, blank, comments, entries, unparsed"
            " FROM snapshots WHERE is_latest",
        )
    }
    statuses: dict[str, dict[str, int]] = {}
    for source, status, n in _rows(
        con,
        "SELECT o.source, o.status, count(*) FROM observations o"
        " JOIN snapshots s USING (source, snapshot) WHERE s.is_latest GROUP BY ALL ORDER BY ALL",
    ):
        statuses.setdefault(source, {})[status] = n
    reasons: dict[str, dict[str, int]] = {}
    for source, reason, n in _rows(
        con,
        "SELECT source, reason, count(*) FROM ("
        " SELECT o.source, unnest(o.reasons) AS reason FROM observations o"
        " JOIN snapshots s USING (source, snapshot) WHERE s.is_latest)"
        " GROUP BY ALL ORDER BY ALL",
    ):
        reasons.setdefault(source, {})[reason] = n
    unique: dict[str, tuple[int, int, int, int]] = {
        r[0]: r[1:]
        for r in _rows(
            con,
            f"SELECT e.source, count(DISTINCT e.indicator),"  # noqa: S608
            f" count(DISTINCT e.indicator) FILTER (WHERE e.indicator_type = 'domain'),"
            f" count(DISTINCT e.indicator) FILTER (WHERE e.indicator_type = 'ip'),"
            f" count(DISTINCT e.indicator) FILTER (WHERE e.scope = 'subdomains')"
            f" FROM source_entries e WHERE {BLOCKING} GROUP BY ALL",
        )
    }
    categories: dict[str, list[str]] = {}
    for name, category in _rows(
        con,
        f"SELECT DISTINCT e.source, e.category FROM source_entries e WHERE {BLOCKING} ORDER BY ALL",  # noqa: S608
    ):
        categories.setdefault(name, []).append(category)
    allows = dict(
        _rows(
            con,
            "SELECT source, count(*) FROM source_entries WHERE active AND rule = 'allow' GROUP BY ALL",
        )
    )
    block_rows = dict(
        _rows(
            con,
            "SELECT o.source, count(*) FROM observations o JOIN snapshots s USING (source, snapshot)"
            " WHERE s.is_latest AND o.rule = 'block' AND o.status IN ('valid', 'flagged') GROUP BY ALL",
        )
    )
    section = []
    for source in sources:
        snap = latest.get(source.name)
        health = healths.get(source.name)
        blocking, domains, ips, subdomain_rules = unique.get(source.name, (0, 0, 0, 0))
        st = statuses.get(source.name, {})
        section.append(
            {
                "name": source.name,
                "category": source.category,
                "categories": categories.get(source.name, [source.category]),
                "format": source.format,
                "origin": "url" if source.url else "file",
                "location": source.location
                if source.url
                else source.path.name
                if source.path
                else "",
                "snapshot": snap[1] if snap else None,
                "sha256": snap[2] if snap else None,
                "bytes": snap[3] if snap else None,
                "lines": snap[4] if snap else 0,
                "blank": snap[5] if snap else 0,
                "comments": snap[6] if snap else 0,
                "entries": snap[7] if snap else 0,
                "unparsed": snap[8] if snap else 0,
                "statuses": {k: st.get(k, 0) for k in ("valid", "flagged", "ignored", "rejected")},
                "reasons": reasons.get(source.name, {}),
                "blocking_indicators": blocking,
                "domains": domains,
                "ips": ips,
                "subdomain_rules": subdomain_rules,
                "allow_rules": allows.get(source.name, 0),
                "duplicates": block_rows.get(source.name, 0) - blocking,
                "declared_update": health.declared_update if health else None,
                "feed_age_days": health.feed_age_days if health else None,
                "max_source_age_days": source.max_source_age_days,
                "dormant": bool(
                    health
                    and health.feed_age_days is not None
                    and health.feed_age_days > source.max_source_age_days
                ),
                "health": health.status if health else None,
            }
        )
    return section


def _overlap(con: duckdb.DuckDBPyConnection, names: list[str]) -> dict[str, Any]:
    if not names:
        return {"sources": [], "totals": [], "exact": [], "effective": []}
    con.execute("CREATE OR REPLACE TEMP TABLE compared (name VARCHAR)")
    con.executemany("INSERT INTO compared VALUES (?)", [[n] for n in names])
    totals = dict(
        _rows(
            con,
            f"SELECT e.source, count(DISTINCT e.indicator) FROM source_entries e"  # noqa: S608
            f" WHERE {BLOCKING} AND e.source IN (SELECT name FROM compared) GROUP BY ALL",
        )
    )
    found = {(a, b): (x, y) for a, b, x, y in _rows(con, COVERAGE_SQL)}
    exact = [[found.get((a, b), (0, 0))[0] for b in names] for a in names]
    effective = [[found.get((a, b), (0, 0))[1] for b in names] for a in names]
    return {
        "sources": names,
        "totals": [totals.get(n, 0) for n in names],
        "exact": exact,
        "effective": effective,
    }


REDUNDANCY_SQL = f"""
WITH covering AS (
    SELECT e.source, e.indicator FROM source_entries e
    WHERE {BLOCKING} AND e.scope = 'subdomains'
),
allows AS (
    SELECT source, indicator, scope FROM source_entries
    WHERE active AND rule = 'allow' AND status IN ('valid', 'flagged')
),
hits AS (
    SELECT b.indicator, b.sources, c.source AS covering_source, c.indicator AS parent
    FROM blocklist b, unnest(suffixes(b.indicator)[2:]) AS t(parent)
    JOIN covering c ON c.indicator = t.parent
    WHERE b.indicator_type = 'domain'
      AND NOT EXISTS (
          SELECT 1 FROM allows a
          WHERE a.source = c.source
            AND (a.indicator = b.indicator
                 OR (a.scope = 'subdomains' AND ends_with(b.indicator, '.' || a.indicator)))
      )
)
SELECT indicator, list_contains(sources, covering_source) AS own_list, parent FROM hits
"""  # noqa: S608 - constant SQL, no user input


def _redundancy(con: duckdb.DuckDBPyConnection, top: int = 10) -> dict[str, Any]:
    """Names on the blocklist that a rule for one of their parents already blocks.

    A list without them would block exactly the same names.
    """
    con.execute(f"CREATE OR REPLACE TEMP TABLE redundant AS {REDUNDANCY_SQL}")
    row = con.execute(
        "SELECT count(DISTINCT indicator),"
        " count(DISTINCT indicator) FILTER (WHERE NOT own_list) FROM redundant"
    ).fetchone()
    by_source = dict(
        _rows(
            con,
            "SELECT s, count(*) FROM (SELECT DISTINCT r.indicator, unnest(b.sources) AS s"
            " FROM redundant r JOIN blocklist b USING (indicator)) GROUP BY ALL ORDER BY 2 DESC, 1",
        )
    )
    parents = _rows(
        con,
        "SELECT parent, count(DISTINCT indicator) AS n FROM redundant"
        " GROUP BY ALL ORDER BY n DESC, parent LIMIT ?",
        top,
    )
    indicators, by_other = row if row is not None else (0, 0)
    return {
        "indicators": indicators,
        "covered_by_another_source": by_other,
        "by_source": by_source,
        "top_parents": [[p, n] for p, n in parents],
    }


def _blocklist(con: duckdb.DuckDBPyConnection) -> dict[str, Any]:
    row = con.execute(
        "SELECT count(*), count(*) FILTER (indicator_type = 'domain'),"
        " count(*) FILTER (indicator_type = 'ip'),"
        " count(*) FILTER (len(categories) > 1),"
        " count(*) FILTER (n_sources > 1),"
        " count(*) FILTER (covers_subdomains),"
        " count(*) FILTER (status = 'flagged')"
        " FROM blocklist"
    ).fetchone()
    if row is None:  # pragma: no cover - an aggregate always returns one row
        raise RuntimeError("blocklist summary returned no row")
    by_category = dict(
        _rows(
            con,
            "SELECT category, count(*) FROM (SELECT unnest(categories) AS category FROM blocklist)"
            " GROUP BY ALL ORDER BY ALL",
        )
    )
    by_sources = {
        str(k): v
        for k, v in _rows(
            con, "SELECT n_sources, count(*) FROM blocklist GROUP BY ALL ORDER BY ALL"
        )
    }
    return {
        "indicators": row[0],
        "domains": row[1],
        "ips": row[2],
        "multi_category": row[3],
        "multi_source": row[4],
        "covers_subdomains": row[5],
        "flagged": row[6],
        "by_category": by_category,
        "by_source_count": by_sources,
    }


def build_profile(
    con: duckdb.DuckDBPyConnection,
    sources: list[Source],
    healths: list[Health],
    generated_at: datetime,
) -> dict[str, Any]:
    """The full profile: per source, overlap between the public feeds, the combined list."""
    by_name = {h.source: h for h in healths}
    feeds = [s.name for s in sources if s.url is not None]
    return {
        "generated_at": generated_at.isoformat(timespec="seconds"),
        "sources": _source_section(con, sources, by_name),
        "overlap": _overlap(con, feeds),
        "blocklist": _blocklist(con),
        "redundancy": _redundancy(con),
        "health": [h.as_dict() for h in healths],
    }
