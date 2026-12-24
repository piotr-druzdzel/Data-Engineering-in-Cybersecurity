"""Gold: a DuckDB file rebuilt from silver on every build.

The warehouse holds no state of its own. ``build`` reads every silver partition and the
fetch log and writes a fresh database under a temporary name, then swaps it in, so readers
never see a half-built file and deleting it loses nothing.

Tables
------
``snapshots``       one row per source snapshot, with its line counts; ``is_latest`` marks
                    the snapshot currently in force for each source.
``source_entries``  one row per (source, category, indicator, rule, scope) ever seen:
                    when it first appeared, the snapshot that delisted it (if any),
                    whether it is ``active``, i.e. present in the source's latest snapshot,
                    and whether an exception rule of the same source cancels it.
``blocklist``       the current verdict: one row per indicator blocked by at least one
                    source today, with every category and source that blocks it. Entries a
                    source has dropped, exception (allow) rules of the same source, and
                    ``ignored``/``rejected`` entries are not in it.
``fetch_log``       every check of every source, from ``state/fetch_log.jsonl``.
``observations``    a view over all silver rows, for lineage questions.

The macro ``suffixes(domain)`` lists a name and all its parents; matching uses it to apply
rules that cover subdomains.
"""

from __future__ import annotations

from pathlib import Path

import duckdb

from threatfeeds.layout import Layout

SILVER_COLUMNS = """
    source VARCHAR, snapshot VARCHAR, snapshot_at TIMESTAMPTZ, line_number INTEGER,
    raw_sha256 VARCHAR, raw VARCHAR, category VARCHAR, rule VARCHAR, scope VARCHAR,
    indicator VARCHAR, indicator_type VARCHAR, status VARCHAR, reasons VARCHAR[],
    attributes VARCHAR
"""

FETCH_LOG_COLUMNS = {
    "source": "VARCHAR",
    "checked_at": "TIMESTAMPTZ",
    "status": "VARCHAR",
    "snapshot": "VARCHAR",
    "sha256": "VARCHAR",
    "bytes": "BIGINT",
    "entries": "BIGINT",
    "yield_ratio": "DOUBLE",
    "declared_update": "TIMESTAMPTZ",
    "http_status": "INTEGER",
    "etag": "VARCHAR",
    "last_modified": "VARCHAR",
    "reason": "VARCHAR",
}

STATS_COLUMNS = {
    "source": "VARCHAR",
    "snapshot": "VARCHAR",
    "snapshot_at": "VARCHAR",
    "sha256": "VARCHAR",
    "bytes": "BIGINT",
    "lines": "BIGINT",
    "blank": "BIGINT",
    "comments": "BIGINT",
    "entries": "BIGINT",
    "unparsed": "BIGINT",
}

MACROS = """
CREATE MACRO suffixes(d) AS
    list_transform(
        range(1, len(string_split(d, '.')) + 1),
        lambda i: array_to_string(string_split(d, '.')[i:], '.')
    );
"""

DERIVED = """
CREATE TABLE snapshots AS
SELECT
    source, snapshot, CAST(snapshot_at AS TIMESTAMPTZ) AS snapshot_at, sha256, bytes,
    lines, blank, comments, entries, unparsed,
    snapshot = max(snapshot) OVER (PARTITION BY source) AS is_latest,
    lead(CAST(snapshot_at AS TIMESTAMPTZ)) OVER (PARTITION BY source ORDER BY snapshot) AS next_snapshot_at
FROM snapshot_stats;

CREATE TABLE source_entries AS
WITH grouped AS (
    SELECT
        source, category, indicator, indicator_type, rule, scope,
        any_value(status) AS status,
        any_value(reasons) AS reasons,
        arg_max(attributes, snapshot) AS attributes,
        min(snapshot_at) AS first_seen,
        max(snapshot) AS last_snapshot,
        count(DISTINCT snapshot) AS n_snapshots
    FROM silver
    WHERE status <> 'rejected'
    GROUP BY ALL
)
, entries AS (
    SELECT
        g.source, g.category, g.indicator, g.indicator_type, g.rule, g.scope, g.status,
        g.reasons, g.attributes, g.first_seen, g.n_snapshots,
        s.next_snapshot_at AS delisted_at,
        s.is_latest AS active
    FROM grouped g
    JOIN snapshots s ON s.source = g.source AND s.snapshot = g.last_snapshot
),
allows AS (
    SELECT DISTINCT source, indicator, scope FROM entries
    WHERE active AND rule = 'allow' AND status IN ('valid', 'flagged')
)
-- An exception cancels its own source's blocks of the same name and, when it covers
-- subdomains, of every name under it: the same rule lookup.match() applies.
SELECT
    e.*,
    e.rule = 'block' AND EXISTS (
        SELECT 1 FROM allows a
        WHERE a.source = e.source
          AND (a.indicator = e.indicator
               OR (a.scope = 'subdomains' AND e.indicator_type = 'domain'
                   AND ends_with(e.indicator, '.' || a.indicator)))
    ) AS excepted
FROM entries e;

CREATE TABLE blocklist AS
WITH blocks AS (
    SELECT * FROM source_entries
    WHERE active AND rule = 'block' AND status IN ('valid', 'flagged') AND NOT excepted
)
SELECT
    b.indicator,
    any_value(b.indicator_type) AS indicator_type,
    list(DISTINCT b.category ORDER BY b.category) AS categories,
    list(DISTINCT b.source ORDER BY b.source) AS sources,
    count(DISTINCT b.source) AS n_sources,
    bool_or(b.scope = 'subdomains') AS covers_subdomains,
    any_value(b.status) AS status,
    any_value(b.reasons) AS reasons,
    min(b.first_seen) AS first_seen
FROM blocks b
GROUP BY b.indicator;
"""


def _sql_path(path: Path) -> str:
    return str(path.resolve()).replace("'", "''")


def build(layout: Layout) -> Path:
    """Rebuild ``gold/warehouse.duckdb`` from silver and the fetch log; return its path."""
    target = layout.warehouse
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name(f".{target.name}.building")
    for leftover in (tmp, tmp.with_name(tmp.name + ".wal")):
        leftover.unlink(missing_ok=True)

    parquet = sorted(layout.silver.glob("source=*/snapshot=*/part.parquet"))
    stats = sorted(layout.silver.glob("source=*/snapshot=*/_SUCCESS.json"))
    con = duckdb.connect(str(tmp))
    try:
        con.execute(MACROS)
        # The derived tables read silver through a view: nothing is copied into the file.
        if parquet:
            files = ", ".join(f"'{_sql_path(p)}'" for p in parquet)
            con.execute(f"CREATE VIEW silver AS SELECT * FROM read_parquet([{files}])")  # noqa: S608
            glob = _sql_path(layout.silver) + "/source=*/snapshot=*/part.parquet"
            con.execute(f"CREATE VIEW observations AS SELECT * FROM read_parquet('{glob}')")  # noqa: S608
        else:
            con.execute(f"CREATE TABLE observations_empty ({SILVER_COLUMNS})")
            con.execute("CREATE VIEW silver AS SELECT * FROM observations_empty")
            con.execute("CREATE VIEW observations AS SELECT * FROM observations_empty")
        stats_columns = ", ".join(f"{k} {v}" for k, v in STATS_COLUMNS.items())
        if stats:
            files = ", ".join(f"'{_sql_path(p)}'" for p in stats)
            spec = ", ".join(f"'{k}': '{v}'" for k, v in STATS_COLUMNS.items())
            con.execute(
                f"CREATE TABLE snapshot_stats AS SELECT * FROM read_json([{files}], columns = {{{spec}}})"  # noqa: S608
            )
        else:
            con.execute(f"CREATE TABLE snapshot_stats ({stats_columns})")
        columns = ", ".join(f"{k} {v}" for k, v in FETCH_LOG_COLUMNS.items())
        if layout.fetch_log.exists() and layout.fetch_log.stat().st_size > 0:
            spec = ", ".join(f"'{k}': '{v}'" for k, v in FETCH_LOG_COLUMNS.items())
            con.execute(
                f"CREATE TABLE fetch_log AS SELECT * FROM read_json('{_sql_path(layout.fetch_log)}',"  # noqa: S608
                f" format = 'newline_delimited', columns = {{{spec}}})"
            )
        else:
            con.execute(f"CREATE TABLE fetch_log ({columns})")
        con.execute(DERIVED)
        con.execute("DROP VIEW silver")
        con.execute("CHECKPOINT")
    finally:
        con.close()
    tmp.replace(target)
    return target


def connect(layout: Layout) -> duckdb.DuckDBPyConnection:
    """A read-only connection to the built warehouse."""
    if not layout.warehouse.exists():
        raise FileNotFoundError(f"no warehouse at {layout.warehouse}: run `threatfeeds build`")
    con = duckdb.connect(str(layout.warehouse), read_only=True)
    con.execute("SET TimeZone = 'UTC'")
    return con
