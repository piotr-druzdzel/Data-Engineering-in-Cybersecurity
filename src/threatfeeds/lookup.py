"""Answer "is this domain blocked, by whom, and why", for one name or a million.

Matching follows the rules' own semantics rather than comparing strings:

* a hosts entry, a plain domain line or a CSV/JSON record matches exactly that name;
* an adblock rule ``||example.com^`` matches ``example.com`` and every subdomain of it;
* an exception rule ``@@||…^`` of a source overrides that source's blocking rules, as an
  adblock engine would. It does not override other sources.

The candidate names (the query and each of its parents) are generated in SQL by the
``suffixes`` macro and joined against the active entries, so a batch of queries is one join.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field

import duckdb
import pyarrow as pa

from threatfeeds.quality import assess

MATCH_SQL = """
WITH candidates AS (
    SELECT q.query, q.normalised, q.indicator_type, unnest(
        CASE WHEN q.indicator_type = 'ip' THEN [q.normalised] ELSE suffixes(q.normalised) END
    ) AS candidate
    FROM queries q
    WHERE q.normalised <> ''
)
SELECT c.query, e.source, e.category, e.rule, e.indicator, e.scope
FROM candidates c
JOIN source_entries e ON e.indicator = c.candidate
WHERE e.active
  AND e.status IN ('valid', 'flagged')
  AND (e.indicator = c.normalised OR e.scope = 'subdomains')
ORDER BY c.query, e.source, length(e.indicator) DESC
"""


@dataclass
class Match:
    """The verdict for one query."""

    query: str
    normalised: str
    blocked: bool = False
    categories: list[str] = field(default_factory=list)
    blocked_by: list[str] = field(default_factory=list)
    allowed_by: list[str] = field(default_factory=list)
    rules: list[str] = field(default_factory=list)


def match(con: duckdb.DuckDBPyConnection, queries: Iterable[str]) -> list[Match]:
    """Verdicts for ``queries``, in input order (duplicates collapsed)."""
    unique = list(dict.fromkeys(q.strip() for q in queries if q.strip()))
    verdicts = {q: assess(q) for q in unique}
    table = pa.table(
        {
            "query": unique,
            "normalised": [verdicts[q].indicator for q in unique],
            "indicator_type": [verdicts[q].indicator_type for q in unique],
        }
    )
    results = {q: Match(q, verdicts[q].indicator) for q in unique}
    per_source: dict[tuple[str, str], dict[str, list[tuple[str, str, str]]]] = {}
    # A cursor of its own: the caller's connection may hold an unfinished result.
    cursor = con.cursor()
    try:
        cursor.register("queries", table)
        rows = cursor.execute(MATCH_SQL).fetchall()
    finally:
        cursor.close()
    for query, source, category, rule, indicator, scope in rows:
        bucket = per_source.setdefault((query, source), {"block": [], "allow": []})
        bucket[rule].append((category, indicator, scope))

    for (query, source), bucket in per_source.items():
        result = results[query]
        if bucket["allow"]:
            result.allowed_by.append(source)
            continue
        if bucket["block"]:
            result.blocked = True
            result.blocked_by.append(source)
            for category, indicator, scope in bucket["block"]:
                if category not in result.categories:
                    result.categories.append(category)
                pattern = f"||{indicator}^" if scope == "subdomains" else indicator
                result.rules.append(f"{source}: {pattern}")
    for result in results.values():
        result.categories.sort()
    return [results[q] for q in unique]
