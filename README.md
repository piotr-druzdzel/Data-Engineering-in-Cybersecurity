# Data engineering in cybersecurity: threatfeeds

A data pipeline for lists of harmful domains. It collects feeds that different maintainers publish in different formats, turns them into one model that can be queried, and watches the feeds themselves, because a blocklist fails quietly: it keeps being served after it stops being updated, and a broken download looks like a short list.

![Bar chart: unique indicators each public feed blocks, split into domains and IP addresses, with the update date each feed declares in its header.](figures/feeds.svg)

## Why

Anyone who blocks harmful domains (a DNS resolver, a browser extension, a mail filter) ends up combining lists from several maintainers. They arrive as hosts files, adblock rule lists, CSV exports and JSON from threat-intelligence platforms. Each format packs something next to the domain (a sinkhole address, a rule modifier, a confidence score, a ticket number), each has its own clutter (`localhost`, comments, rules aimed at one URL rather than a whole domain), and each list covers its own ground: malware in one, advertising and tracking in another.

threatfeeds reads all of them into one queryable model of what is blocked, by which list and since when. It is built to run unattended: a list that breaks or goes stale shows up as an alert while the other lists carry on.

## What the data says

<!-- BEGIN generated:snapshot -->
Snapshot of 2026-12-24; the SHA-256 of every file is in [`results/profile.json`](results/profile.json).
<!-- END generated:snapshot -->

<!-- BEGIN generated:findings -->
- **209,057 indicators are on the blocklist in this snapshot**: 190,533 domains and 18,524 IP addresses, from four public feeds and two small synthetic structured sources. 96.1% of them are listed, under the same normalised name, by one source only.
- **Comparing names understates the overlap with an adblock-style list.** Of the 91,974 names in StevenBlack hosts, 7,631 (8.3%) appear under the same name in 1Hosts Lite, but 20,428 (22.2%) are blocked by it, because a rule such as `||example.com^` also covers `ads.example.com`.
- The same holds for ad-wars: 20.0% of its names appear under the same name in 1Hosts Lite, 67.2% are blocked by it.
- **The malware feed is mostly addresses, the ad feeds are names.** 86.3% of the 21,454 entries of URLhaus filter are IP addresses.
- 8 indicators are listed, under the same name, both as malware and as ads or trackers.
- **6.4% of the combined list is redundant**: 13,368 names sit under a rule that already blocks one of their parents with every subdomain, 13,343 of them under another feed's rule. A list without them blocks exactly the same names. 12,803 come from StevenBlack hosts: a hosts file cannot say "and every subdomain", so it lists them one by one. The largest cluster is 1,725 names under `2o7.net`.
- **1Hosts Lite has not been updated for 112 days**: its header says it was last modified on 2026-09-03. The monitoring raises `feed_dormant` once its own date is more than 30 days old (the limit is set per source).
- ad-wars states no update date, so the age check, which reads the feed's header, cannot flag it.
<!-- END generated:findings -->

![Two heatmaps of the share of each feed's entries that another feed blocks: left, counting only the same name listed in both; right, following the other feed's rules, under which an adblock rule also covers subdomains.](figures/overlap.svg)

The second figure is the reason the pipeline records what a rule *means* and not only the string in it. In a hosts file, `0.0.0.0 ads.example.com` blocks exactly one name. In an adblock list, `||example.com^` blocks `example.com` and every name under it. Comparing names treats both as one name and misses most of what an adblock-style list blocks.

The same difference makes part of the combined list redundant. A hosts file can only name hosts, so to block a tracker's whole domain it lists every subdomain its maintainers have seen; one adblock rule does the same job, and covers the subdomains nobody has seen yet.

![Bar chart: the parent domains whose single subdomain rule makes the most separately listed names unnecessary.](figures/redundancy.svg)

## How it works

```mermaid
flowchart LR
    feeds["Public feeds<br/>hosts · adblock"] -->|fetch| validate{"validate"}
    files["Structured exports<br/>CSV · JSON"] -->|fetch| validate
    validate -->|accepted| bronze[("bronze<br/>raw snapshots")]
    validate -->|rejected| quarantine[("quarantine")]
    validate --> log[("fetch log<br/>every check, with reasons")]
    bronze -->|transform| silver[("silver<br/>Parquet per snapshot")]
    silver -->|build| gold[("gold<br/>DuckDB, rebuilt")]
    gold --> use["lookup · scan · profile"]
    log --> monitor{"health"}
    monitor --> alerts["alerts<br/>JSONL · webhook · exit code"]
```

Seven decisions shape the rest:

1. **Raw data is kept exactly as downloaded.** Every accepted download is stored byte for byte under the time it was fetched. A new snapshot is written only when the content changes; an unchanged feed costs one conditional request (`If-None-Match`). Fixing a parser means replaying bronze, not downloading history that no longer exists.
2. **A download is validated before it is accepted.** An HTML error page served with status 200, an empty body, a file where most lines are not entries, or a fall of more than half in the number of entries is moved to quarantine, and the reason goes to the fetch log and an alert. The previous snapshot stays in force, so one broken download cannot empty the blocklist.
3. **Every line is accounted for.** Silver keeps one row per entry and one per line the parser could not use, with the reason, and blank lines and comments are counted: every line of the file is counted once, as blank, comment, entry or unusable, so nothing disappears unexplained.
4. **A rule means what its format says.** Each entry records whether it blocks or allows (`@@||…^` exceptions) and whether it covers subdomains, and both the blocklist and lookups follow that. Each list keeps its own rules: an exception in one feed cancels that feed's blocks, not another feed's. Adblock modifiers such as `$important` are kept but not applied.
5. **Current means current.** An entry is active only while it is in its source's latest snapshot. When a maintainer removes a domain, it leaves the blocklist on the next run, and the warehouse keeps when it was first seen and when it was delisted.
6. **The warehouse is a build artifact.** `threatfeeds build` recreates the DuckDB file from silver and the fetch log and swaps it in atomically. It holds no state of its own, so deleting it loses nothing and there is no incremental state to drift.
7. **Two clocks, watched separately.** How long since a check of a source last succeeded (is our copy current?) and when the feed says it was last updated (is anyone still updating it?). An unchanged feed is not stale; a feed served every hour can still be years old.

## The model

**Silver**: `silver/observations/source=<name>/snapshot=<time>/part.parquet`, one row per entry (a hosts line with several names gives several) and one per line that could not be used.

| Column | Meaning |
|---|---|
| `source`, `snapshot`, `snapshot_at` | where and when the row comes from |
| `line_number`, `raw`, `raw_sha256` | the original line (or record), for lineage |
| `category` | from the source, or from the record if the source has a category field |
| `rule` | `block`, or `allow` for an exception rule |
| `scope` | `exact`, or `subdomains` for adblock `||…^` rules |
| `indicator`, `indicator_type` | the normalised domain or IP address |
| `status`, `reasons` | the quality verdict, below |
| `attributes` | extra fields kept from structured sources (`first_seen`, `confidence`, `tags`) and adblock modifiers, as JSON |

**Gold** (`gold/warehouse.duckdb`): `snapshots`, `source_entries` (every source/indicator/rule ever seen, rejected lines aside, with `first_seen`, `delisted_at`, `active` and `excepted`), `blocklist` (one row per indicator on the blocklist now, with all its categories and sources), `fetch_log`, and the view `observations` over silver.

### Quality rules

Normalisation is the same for every format: lower case, no trailing dot, defanging undone (`evil[.]example`, `hxxps://…`), a URL reduced to its host, internationalised names converted to punycode, IP addresses in canonical form. Then each indicator gets one of four verdicts:

| Status | In the blocklist | Rules |
|---|---|---|
| `valid` | yes | a well-formed public domain or IP address |
| `flagged` | yes | `punycode`, `underscore` (not allowed in host names, seen in practice), `non_global_ip` (private or reserved ranges) |
| `ignored` | no | `local_name` (`localhost`, `ip6-*`, `broadcasthost`), `single_label`, `placeholder_ip` (`0.0.0.0`, `127.0.0.1`, `::`, `::1`, `255.255.255.255`): hosts-file boilerplate |
| `rejected` | no | `empty`, `malformed_domain`, `wildcard`, `numeric_tld`, `too_long`, `invalid_idn`, and lines the parser could not use: `not_a_hosts_line`, `url_rule`, `regex_rule`, `cosmetic_rule`, `missing_indicator` |

<!-- BEGIN generated:quality -->
| Source | Valid | Flagged | Ignored | Rejected | Duplicates | Reasons |
|---|--:|--:|--:|--:|--:|---|
| StevenBlack hosts | 91,944 | 30 | 14 | 0 | 0 | `local_name` 13, `placeholder_ip` 1, `punycode` 29, `underscore` 1 |
| URLhaus filter | 21,436 | 18 | 0 | 0 | 0 | `non_global_ip` 15, `punycode` 3 |
| 1Hosts Lite | 102,223 | 36 | 0 | 0 | 0 | `punycode` 18, `underscore` 18 |
| ad-wars | 1,705 | 2 | 2 | 0 | 62 | `local_name` 2, `punycode` 2 |
| partner CSV (synthetic) | 3 | 2 | 0 | 2 | 0 | `malformed_domain` 1, `missing_indicator` 1, `non_global_ip` 1, `punycode` 1 |
| intel JSON (synthetic) | 2 | 2 | 0 | 1 | 0 | `missing_indicator` 1, `non_global_ip` 2 |
<!-- END generated:quality -->

## Sources

<!-- BEGIN generated:feeds -->
| Source | Format | Categories | Lines or records | Unique blocked | Domains | IPs | Feed says updated |
|---|---|---|--:|--:|--:|--:|---|
| StevenBlack hosts | hosts | ads_and_trackers | 98,808 | 91,974 | 91,974 | 0 | 2026-12-18 |
| URLhaus filter | adblock | malware | 21,460 | 21,454 | 2,933 | 18,521 | 2026-12-24 |
| 1Hosts Lite | adblock | ads_and_trackers | 102,275 | 102,259 | 102,259 | 0 | 2026-09-03 |
| ad-wars | hosts | ads_and_trackers | 1,738 | 1,645 | 1,645 | 0 | not stated |
| partner CSV (synthetic) | csv | ads_and_trackers, malware | 7 | 5 | 4 | 1 | – |
| intel JSON (synthetic) | json | ads_and_trackers, malware | 5 | 4 | 2 | 2 | – |
<!-- END generated:feeds -->

The four public feeds are the ones in [`config/sources.toml`](config/sources.toml); the pipeline downloads them, and this repository commits only counts and checksums, not the lists. 1Hosts Lite is read from the project's own GitHub Pages copy: a GitLab Pages copy that is still served stopped changing in May 2024. Until September 2026 the project published a new version almost every day, according to its git history. The two structured sources are small synthetic files in [`data/samples/`](data/samples/) that stand in for a partner's CSV export and a threat-intelligence platform's JSON. They use reserved documentation addresses and example names (`.example`, `example.org`, `example.net`), and include the awkward cases on purpose: a defanged URL, a Unicode name, a missing indicator, free text where a domain should be, and columns that are dropped.

ad-wars carries no date in the file. In its [repository](https://github.com/jdlingyu/ad-wars/commits/master/hosts), the hosts file had last changed in November 2023 when this snapshot was taken.

How much each feed overlaps with the others, name for name and rule for rule (pairs with no overlap are left out):

<!-- BEGIN generated:coverage -->
| Entries of | Blocked by | Same name | Rule-aware |
|---|---|--:|--:|
| StevenBlack hosts (91,974) | URLhaus filter | 5 (<0.1%) | 11 (<0.1%) |
| StevenBlack hosts (91,974) | 1Hosts Lite | 7,631 (8.3%) | 20,428 (22.2%) |
| StevenBlack hosts (91,974) | ad-wars | 409 (0.4%) | 409 (0.4%) |
| URLhaus filter (21,454) | StevenBlack hosts | 5 (<0.1%) | 5 (<0.1%) |
| URLhaus filter (21,454) | 1Hosts Lite | 4 (<0.1%) | 13 (<0.1%) |
| 1Hosts Lite (102,259) | StevenBlack hosts | 7,631 (7.5%) | 7,631 (7.5%) |
| 1Hosts Lite (102,259) | URLhaus filter | 4 (<0.1%) | 5 (<0.1%) |
| 1Hosts Lite (102,259) | ad-wars | 329 (0.3%) | 329 (0.3%) |
| ad-wars (1,645) | StevenBlack hosts | 409 (24.9%) | 409 (24.9%) |
| ad-wars (1,645) | 1Hosts Lite | 329 (20.0%) | 1,106 (67.2%) |
<!-- END generated:coverage -->

## Monitoring and alerts

Every run writes structured events, one JSON object per line, to `data/logs/<date>/<run_id>.jsonl`, and `threatfeeds run` also writes `data/runs/<run_id>.json` with what it checked, what it wrote, the size of the blocklist, the health of every source and the alerts it raised.

| Alert | Level | Raised when |
|---|---|---|
| `fetch_failed` | ERROR | the last download failed (connection errors, 429 and 5xx are first retried with backoff; other errors are not) |
| `snapshot_rejected` | ERROR | the last download was quarantined: `html_payload`, `empty_payload`, `no_entries`, `low_yield`, `volume_drop`, `parse_error` |
| `copy_stale` | WARN, ERROR at twice the limit | no check has succeeded for `freshness_hours` (12 h for the malware feed, 24 h for the others) |
| `feed_dormant` | WARN | the feed's header says it has not been updated for `max_source_age_days` |
| `transform_failed` | ERROR | a snapshot could not be turned into silver, in the run that tried; the other snapshots still are |
| `transform_pending` | ERROR | an accepted snapshot has no silver partition yet: a failed transform, or `fetch` run without `transform` |
| `never_checked`, `no_snapshot` | ERROR | a source in the catalog has no usable data at all |

Health of the sources at the time of the snapshot:

<!-- BEGIN generated:health -->
| Source | Health | Last check | Checked (UTC) | Feed age, days |
|---|---|---|---|--:|
| StevenBlack hosts | ok | created | 2026-12-24 22:41 | 7 |
| URLhaus filter | ok | created | 2026-12-24 22:41 | 0 |
| 1Hosts Lite | warn | created | 2026-12-24 22:41 | 112 |
| ad-wars | ok | created | 2026-12-24 22:41 | – |
| partner CSV (synthetic) | ok | created | 2026-12-24 22:41 | – |
| intel JSON (synthetic) | ok | created | 2026-12-24 22:41 | – |
<!-- END generated:health -->

Real-time alerts: set `THREATFEEDS_WEBHOOK_URL` and WARN and ERROR events are posted there as they happen (`THREATFEEDS_WEBHOOK_LEVELS` changes the levels). Delivery runs on a background thread, so a slow or unreachable endpoint does not hold up the stages; at the end the run waits at most 10 seconds for queued deliveries, and logs how many were delivered, failed or dropped. `threatfeeds run` exits with 1 when the run raised an ERROR (`--fail-on warn` or `never` to change that), which is what a scheduler alerts on.

## Run it

You need [uv](https://docs.astral.sh/uv/).

```bash
uv sync --locked
uv run threatfeeds run                       # fetch, transform, build, check health
uv run threatfeeds lookup ads.doubleclick.net 'hxxps://evil[.]example/x' 1.2.3.4
uv run threatfeeds scan names.txt --out verdicts.csv   # one SQL join for any number of names
uv run threatfeeds status                    # health from the fetch log, no download
```

`lookup` explains a verdict:

```text
BLOCK ads.doubleclick.net  [ads_and_trackers]
      onehosts_lite: ||doubleclick.net^
```

Everything the pipeline writes goes to `data/` (ignored by git). The stages also run one at a time (`fetch`, `transform`, `build`), and `make results` regenerates `results/profile.json`, the figures and the generated tables and findings in this README from the current snapshots. The warehouse can be queried directly with the DuckDB package the project installs (the file needs DuckDB 2.x):

```bash
uv run python -c "import duckdb; duckdb.connect('data/gold/warehouse.duckdb', read_only=True).sql(
    'SELECT categories, count(*) FROM blocklist GROUP BY ALL ORDER BY 2 DESC').show()"
```

### Add a source

A feed in a format the pipeline knows (`hosts`, `adblock`, `domains`, `csv`, `json`) is one block in [`config/sources.toml`](config/sources.toml):

```toml
[[source]]
name = "phishing_feed"
category = "malware"
format = "csv"
url = "https://example.org/export.csv"
indicator_field = "url"            # URLs are reduced to their host
category_field = "threat_type"     # optional: a category per record
keep_fields = ["first_seen", "confidence"]
freshness_hours = 6                # optional: override the defaults
```

A new format is one parser in [`parsing.py`](src/threatfeeds/parsing.py) that yields items, and its name in `catalog.Format`; normalisation, quality, storage and monitoring come with it.

### Schedule it

A cron line (`17 */3 * * * cd /srv/threatfeeds && uv run threatfeeds run`) is enough. An Airflow 3 DAG is in [`orchestration/airflow/dags/`](orchestration/airflow/dags/threatfeeds_dag.py): fetch → transform → build → health, where health fails the run when a source is in ERROR. It does not backfill and never overlaps itself. A feed that is down does not fail the fetch task, so the other feeds still update; the health task then fails the run.

## Scale

A full run over the four feeds takes seconds, so the design is about keeping it correct as it grows rather than about speed today:

- **Silver is columnar and partitioned** by source and snapshot. DuckDB reads only the columns and partitions a query needs. DuckDB reads the same layout from object storage (S3, GCS), but the code lists, reads and writes files on a local disk today, so moving there needs a storage layer for those.
- **A batch lookup is one join.** `scan` generates every candidate name (the name and its parents) in SQL and joins them against the active entries; normalising the input and assembling the verdicts from the matched rows run in Python.
- **What would change first**: silver grows by one full copy of a feed per changed snapshot. Past a few thousand snapshots it would pay to store only the entries that appear or disappear (a type-2 slowly changing dimension) and to build gold incrementally. A feed of several gigabytes would need a streamed download instead of one read into memory.

## Development

```bash
make ci        # ruff, strict mypy, pytest with coverage, README check, figure redraw
```

The tests run the whole pipeline offline through the command line, on fixture feeds in every supported format (hosts, adblock, domains, CSV, JSON), and cover quarantine, conditional requests, retries, delisting, exception rules, subdomain matching, freshness and the webhook. CI runs them on Python 3.12, 3.13 and 3.14, checks that this README shows the numbers in `results/profile.json` and that the figures can be redrawn from it, and loads the Airflow DAG in a separate job with a pinned Airflow version.

## Licence

MIT, for the code. The feeds belong to their maintainers and keep their own licences.
